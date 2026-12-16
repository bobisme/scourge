//! Record glue for `web.ssrf-callback.v1` (bn-3cnc).
//!
//! The same record path as the property oracles: the verifier evaluates the
//! observations of its own acquisition, writes the record, then rebuilds the
//! observations from the record and its retained originals alone and
//! requires the same evaluation (docs/adr/out-of-band-observer.md, the
//! 2026-12-16 plan).
//!
//! Tokens are stored as digests, like canaries: each round's `canaries` name
//! Tk, Tb and Ts by their flow (`K`, `B`, `S`) and field `token`. The
//! `out_of_band` block holds what the collector saw: the server, the class
//! of the callback address, the window, and per round the poll window, the
//! excluded set, when each flow was sent, the callback URL each of K, B and
//! S carried, and every interaction with its retained original. A callback
//! URL or interaction path names its token as `{token}` (hex) or `{label}`
//! (Teapot's base32 label), never in clear. Re-evaluation recovers each
//! token from the retained request that carried it, or from the
//! interaction's original bytes, and checks it against the digest.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};

use crate::{
    canonical::Sha256Digest,
    collector::{Minted, Protocol, Token},
    ids::RunId,
    rounds::{AcquiredCallback, AcquiredRound, RoundFlow},
    wire::{
        AddressClass, Canary as RecordCanary, Flow, Identity, OobFlow, OobInteraction, OobProtocol,
        OobRound, OutOfBand, Round, RoundPhase, VerificationV1, Window,
    },
};

use crate::verification::{
    CleanupRecord, Evaluation, OracleRef,
    observations::Subject,
    ssrf_callback::{
        self, CallbackEvaluation, CallbackFlowId, CallbackObservations, SavedCallbackFlow,
        SavedInteraction, registry,
    },
};

use super::{RecordError, RecordEvidence, selected_acquired, string_with_digest, wire_text};

/// The `canaries` field a token's digest is recorded under.
pub(super) const TOKEN_FIELD: &str = "token";
/// The identity principal of an outbound-fetch round.
pub(super) const ACTOR: &str = "actor";

const TOKEN_PLACEHOLDER: &str = "{token}";
const LABEL_PLACEHOLDER: &str = "{label}";

/// The acquisition flow of each oracle flow.
fn round_flow(flow: CallbackFlowId) -> RoundFlow {
    match flow {
        CallbackFlowId::I1 => RoundFlow::I1,
        CallbackFlowId::K => RoundFlow::K,
        CallbackFlowId::B => RoundFlow::B,
        CallbackFlowId::S => RoundFlow::S,
        CallbackFlowId::I2 => RoundFlow::I2,
    }
}

/// The callback a flow carried, for K, B and S.
fn callback_of(
    callback: &AcquiredCallback,
    flow: CallbackFlowId,
) -> Option<&crate::collector::Callback> {
    match flow {
        CallbackFlowId::K => Some(&callback.probe),
        CallbackFlowId::B => Some(&callback.baseline),
        CallbackFlowId::S => Some(&callback.stimulus),
        CallbackFlowId::I1 | CallbackFlowId::I2 => None,
    }
}

/// A token's recorded digest: the SHA-256 of its hex spelling.
pub(super) fn token_digest(token: &Token) -> Sha256Digest {
    Sha256Digest::of(token.as_str().as_bytes())
}

/// The oracle's evaluation in the record's shape: no exposure (the status
/// comes from the fetch policy), no fields and no cleanup.
pub(super) fn evaluation(callback: CallbackEvaluation) -> Evaluation {
    Evaluation {
        result: callback.result,
        exposure: None,
        after_owner_read: None,
        fields_crossed: Vec::new(),
        reason_codes: callback.reason_codes,
        evidence: Vec::new(),
        cleanup: CleanupRecord::default(),
        decoders: Vec::new(),
        fault: callback.fault,
    }
}

/// Evaluate one acquired round from the verifier's own acquisition.
pub(super) fn evaluate_acquired(
    run: &RunId,
    round: &AcquiredRound,
) -> Result<Evaluation, RecordError> {
    let observations =
        crate::rounds::callback_observations(run, round).map_err(|_| RecordError::InvalidRecord)?;
    Ok(evaluation(ssrf_callback::evaluate(&observations)))
}

/// An outbound-fetch round as the record cites it: the three token digests,
/// every flow, the actor's identity probes and the round's result.
pub(super) fn record_round(
    acquired: &AcquiredRound,
    evaluation: Evaluation,
) -> Result<Round, RecordError> {
    let callback = acquired
        .callback
        .as_ref()
        .ok_or(RecordError::InvalidRecord)?;
    let canaries = [CallbackFlowId::K, CallbackFlowId::B, CallbackFlowId::S]
        .into_iter()
        .map(|flow| {
            let minted = &callback_of(callback, flow)
                .ok_or(RecordError::InvalidRecord)?
                .minted;
            Ok(RecordCanary {
                object: wire_text(flow.as_str())?,
                field: wire_text(TOKEN_FIELD)?,
                digest: token_digest(&minted.token),
            })
        })
        .collect::<Result<Vec<_>, RecordError>>()?;
    let selected = selected_acquired(&acquired.flows);
    let identities = acquired
        .identities
        .iter()
        .map(|identity| {
            Ok(Identity {
                principal: wire_text(ACTOR)?,
                step: wire_text(identity.contract.as_str())?,
                subject_digest: identity.subject_digest.clone(),
                original: selected
                    .get(&identity.contract)
                    .and_then(|(_, flow)| flow.reference.original.clone()),
            })
        })
        .collect::<Result<_, RecordError>>()?;
    let flows = acquired
        .flows
        .iter()
        .map(|flow| Flow {
            step: flow.reference.step.clone(),
            flow_id: flow.reference.flow_id,
            original: flow.reference.original.clone(),
            completeness: flow.reference.completeness,
            decoder: None,
        })
        .collect();
    Ok(Round {
        number: acquired.number,
        phase: RoundPhase::Verify,
        canaries,
        flows,
        identities,
        result: evaluation.result.into(),
        exposure: None,
        after_owner_read: false,
        fields_crossed: Vec::new(),
        reason_codes: evaluation.reason_codes,
    })
}

/// The `out_of_band` block of a record citing `rounds`. Every round must name
/// the same server, callback address class and window.
pub(super) fn out_of_band(rounds: &[AcquiredRound]) -> Result<OutOfBand, RecordError> {
    let callbacks = rounds
        .iter()
        .map(|round| round.callback.as_ref().ok_or(RecordError::InvalidRecord))
        .collect::<Result<Vec<_>, _>>()?;
    let first = callbacks.first().ok_or(RecordError::InvalidRecord)?;
    let class = address_class(&first.stimulus.url);
    if callbacks.iter().any(|callback| {
        callback.server != first.server
            || callback.window_ms != first.window_ms
            || address_class(&callback.stimulus.url) != class
    }) {
        return Err(RecordError::InvalidRecord);
    }
    Ok(OutOfBand {
        server: wire_text(&first.server)?,
        callback_address: class,
        window_ms: first.window_ms,
        rounds: rounds
            .iter()
            .zip(&callbacks)
            .map(|(round, callback)| oob_round(round.number, callback))
            .collect::<Result<_, _>>()?,
    })
}

fn oob_round(number: u64, callback: &AcquiredCallback) -> Result<OobRound, RecordError> {
    let mut flows = Vec::with_capacity(CallbackFlowId::REQUIRED.len());
    for flow in CallbackFlowId::REQUIRED {
        let Some(sent_at) = callback.sent_at.get(&round_flow(flow)) else {
            continue;
        };
        let callback_url = callback_of(callback, flow)
            .map(|carried| wire_text(&redact(&carried.url, &carried.minted.token)))
            .transpose()?;
        flows.push(OobFlow {
            step: wire_text(flow.as_str())?,
            sent_at: sent_at.clone(),
            callback_url,
        });
    }
    let interactions = callback
        .interactions
        .iter()
        .map(|interaction| {
            Ok(OobInteraction {
                token_digest: interaction.token.as_ref().map(token_digest),
                received_at: interaction.received_at.clone(),
                source: wire_text(&interaction.source.to_string())?,
                protocol: match interaction.protocol {
                    Protocol::Http => OobProtocol::Http,
                },
                method: interaction.method.clone(),
                path: match &interaction.token {
                    Some(token) => wire_text(&redact(interaction.path.as_str(), token))?,
                    None => interaction.path.clone(),
                },
                truncated: interaction.truncated,
                raw_sha256: interaction.raw_sha256.clone(),
                original: interaction.original.clone(),
            })
        })
        .collect::<Result<_, RecordError>>()?;
    Ok(OobRound {
        number,
        poll: Window {
            start: callback.polled_from.clone(),
            end: callback.polled_until.clone(),
        },
        excluded: callback
            .excluded
            .iter()
            .map(|address| wire_text(&address.to_string()))
            .collect::<Result<_, _>>()?,
        flows,
        interactions,
    })
}

/// `text` with `token` named by placeholder in either spelling.
fn redact(text: &str, token: &Token) -> String {
    text.replace(token.as_str(), TOKEN_PLACEHOLDER)
        .replace(&token.label(), LABEL_PLACEHOLDER)
}

/// A redacted text with `token` put back.
fn restore(text: &str, token: &Token) -> String {
    text.replace(TOKEN_PLACEHOLDER, token.as_str())
        .replace(LABEL_PLACEHOLDER, &token.label())
}

/// The class of the host a callback URL names: an IP literal is loopback,
/// private or public; `localhost` is loopback; any other name is a hostname
/// the verifier did not resolve.
pub(super) fn address_class(url: &str) -> AddressClass {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(host, _)| host),
    };
    match host.parse::<IpAddr>() {
        Ok(address) => ip_class(address.to_canonical()),
        Err(_) if host.eq_ignore_ascii_case("localhost") => AddressClass::Loopback,
        Err(_) => AddressClass::Hostname,
    }
}

fn ip_class(address: IpAddr) -> AddressClass {
    let private = match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                // 100.64.0.0/10, shared address space.
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // fc00::/7 unique local, fe80::/10 link local.
            v6.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    };
    if address.is_loopback() {
        AddressClass::Loopback
    } else if private {
        AddressClass::Private
    } else {
        AddressClass::Public
    }
}

/// The token with digest `digest` in `bytes`, in either spelling.
fn token_in(bytes: &[u8], digest: &Sha256Digest) -> Option<Token> {
    const HEX: usize = crate::collector::TOKEN_BYTES * 2;
    const LABEL: usize = 26;
    let hex = bytes.windows(HEX).find_map(|window| {
        let text = std::str::from_utf8(window).ok()?;
        Token::parse(text).filter(|token| token_digest(token) == *digest)
    });
    hex.or_else(|| {
        bytes.windows(LABEL).find_map(|window| {
            let text = std::str::from_utf8(window).ok()?;
            Token::from_label(text).filter(|token| token_digest(token) == *digest)
        })
    })
}

/// Rebuild one round's observations from the record and its retained
/// originals alone.
pub(super) fn observations_from_record(
    evidence: &impl RecordEvidence,
    record: &VerificationV1,
    round: &Round,
) -> Result<CallbackObservations, RecordError> {
    let block = record
        .out_of_band
        .as_ref()
        .ok_or(RecordError::InvalidRecord)?;
    let mut recorded = block.rounds.iter().filter(|oob| oob.number == round.number);
    let oob = recorded.next().ok_or(RecordError::InvalidRecord)?;
    if recorded.next().is_some() {
        return Err(RecordError::InvalidRecord);
    }
    let mut digests = BTreeMap::new();
    for canary in &round.canaries {
        if canary.field.as_str() != TOKEN_FIELD
            || digests
                .insert(canary.object.as_str(), &canary.digest)
                .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut sent = BTreeMap::new();
    for flow in &oob.flows {
        if sent.insert(flow.step.as_str(), flow).is_some() {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut identities = BTreeMap::new();
    for identity in &round.identities {
        if identities
            .insert(identity.step.as_str(), identity)
            .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let selected = selected_flows(&round.flows);
    let mut flows = Vec::with_capacity(CallbackFlowId::REQUIRED.len());
    for id in CallbackFlowId::REQUIRED {
        let Some(&(position, flow)) = selected.get(id.as_str()) else {
            continue;
        };
        let timing = sent.get(id.as_str()).ok_or(RecordError::InvalidRecord)?;
        let mut saved = SavedCallbackFlow {
            flow: id,
            run: record.run_id.clone(),
            sequence: position as u64 + 1,
            completeness: flow.completeness,
            sent_at: timing.sent_at.clone(),
            original: None,
            body: Vec::new(),
            subject: None,
            token: None,
            callback_url: None,
        };
        // Without its original a flow carries nothing the oracle can use;
        // it names it unretained.
        if let Some(reference) = &flow.original {
            let read = evidence.read(reference)?;
            if !read.holds(reference) {
                return Err(RecordError::DigestMismatch);
            }
            let id_number = flow.flow_id.ok_or(RecordError::MissingOriginal)?;
            let retained = crate::teapot::decode_retained_flow(&read.bytes, id_number)
                .map_err(|_| RecordError::MalformedOriginal)?;
            let response = retained.retained_response();
            if response.completeness != flow.completeness {
                return Err(RecordError::DigestMismatch);
            }
            if id.is_identity() {
                saved.subject = subject(
                    &response.body,
                    reference,
                    identities.get(id.as_str()).copied(),
                )?;
            }
            if let Some(purpose) = id.purpose() {
                let digest = digests.get(id.as_str()).ok_or(RecordError::InvalidRecord)?;
                let token = token_in(&request_bytes(&retained), digest)
                    .ok_or(RecordError::DigestMismatch)?;
                let url = timing
                    .callback_url
                    .as_ref()
                    .ok_or(RecordError::InvalidRecord)?;
                saved.callback_url = Some(wire_text(&restore(url.as_str(), &token))?);
                saved.token = Some(Minted {
                    token,
                    round: round.number,
                    purpose,
                });
            }
            saved.original = Some(reference.clone());
            saved.body = response.body;
        }
        flows.push(saved);
    }
    let mut interactions = Vec::with_capacity(oob.interactions.len());
    for interaction in &oob.interactions {
        let token = match (&interaction.token_digest, &interaction.original) {
            (None, _) => None,
            (Some(digest), Some(original)) => {
                let read = evidence.read(original)?;
                if !read.holds(original) {
                    return Err(RecordError::DigestMismatch);
                }
                Some(token_in(&read.bytes, digest).ok_or(RecordError::DigestMismatch)?)
            }
            // A token the record cannot show was carried.
            (Some(_), None) => return Err(RecordError::InvalidRecord),
        };
        let path = match &token {
            Some(token) => wire_text(&restore(interaction.path.as_str(), token))?,
            None => interaction.path.clone(),
        };
        interactions.push(SavedInteraction {
            token,
            received_at: interaction.received_at.clone(),
            source: interaction
                .source
                .as_str()
                .parse::<SocketAddr>()
                .map_err(|_| RecordError::InvalidRecord)?,
            protocol: match interaction.protocol {
                OobProtocol::Http => Protocol::Http,
            },
            method: interaction.method.clone(),
            path,
            truncated: interaction.truncated,
            raw_sha256: interaction.raw_sha256.clone(),
            original: interaction.original.clone(),
        });
    }
    Ok(CallbackObservations {
        schema: wire_text(registry::OBSERVATION_SCHEMA)?,
        oracle: OracleRef {
            id: wire_text(registry::ORACLE_ID)?,
            version: wire_text(registry::ORACLE_VERSION)?,
        },
        run: record.run_id.clone(),
        round: round.number,
        anonymous: false,
        window_ms: block.window_ms,
        excluded: oob
            .excluded
            .iter()
            .map(|address| address.as_str().parse::<IpAddr>())
            .collect::<Result<_, _>>()
            .map_err(|_| RecordError::InvalidRecord)?,
        flows,
        interactions,
    })
}

/// Each oracle flow's terminal request or retry in a recorded round.
fn selected_flows(flows: &[Flow]) -> BTreeMap<&str, (usize, &Flow)> {
    let mut selected = BTreeMap::new();
    for (position, flow) in flows.iter().enumerate() {
        let step = flow.step.as_str();
        let contract = step.split('.').next().unwrap_or_default();
        if CallbackFlowId::REQUIRED
            .iter()
            .any(|id| id.as_str() == contract)
            && matches!(step.rsplit('.').next(), Some("request" | "retry"))
        {
            selected.insert(contract, (position, flow));
        }
    }
    selected
}

/// Everything a retained request sent: its URL, head and body.
fn request_bytes(flow: &crate::teapot::StoredFlow) -> Vec<u8> {
    let mut bytes = flow.url.clone().unwrap_or_default().into_bytes();
    bytes.push(b'\n');
    bytes.extend(
        flow.request
            .rendered_head
            .as_deref()
            .unwrap_or_default()
            .bytes(),
    );
    bytes.push(b'\n');
    if let Some(body) = flow
        .request
        .body
        .as_ref()
        .and_then(|body| body.bytes.as_ref())
    {
        bytes.extend(body);
    }
    bytes
}

/// The actor's subject an identity probe resolved, as the acquisition names
/// it: the digest the record pins, which the retained response must hold.
fn subject(
    body: &[u8],
    original: &crate::wire::Artifact,
    recorded: Option<&Identity>,
) -> Result<Option<Subject>, RecordError> {
    let recorded = recorded.ok_or(RecordError::InvalidRecord)?;
    if recorded.principal.as_str() != ACTOR || recorded.original.as_ref() != Some(original) {
        return Err(RecordError::DigestMismatch);
    }
    let Some(digest) = &recorded.subject_digest else {
        return Ok(None);
    };
    let document = serde_json::from_slice::<serde_json::Value>(body)
        .map_err(|_| RecordError::DigestMismatch)?;
    string_with_digest(&document, digest).ok_or(RecordError::DigestMismatch)?;
    Ok(Some(Subject::from(wire_text(digest.as_str())?)))
}

/// Every interaction original an acquired round retained.
pub(super) fn interaction_originals(
    round: &AcquiredRound,
) -> impl Iterator<Item = &crate::wire::Artifact> {
    round
        .callback
        .iter()
        .flat_map(|callback| &callback.interactions)
        .filter_map(|interaction| interaction.original.as_ref())
}

/// The record inputs one acquired round adds beyond its sends: one per
/// retained interaction.
pub(super) fn interaction_inputs(round: &AcquiredRound) -> u64 {
    interaction_originals(round).count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_callback_address_is_classed_by_its_host() {
        for (url, class) in [
            ("http://127.0.0.1:8080/t/x", AddressClass::Loopback),
            ("http://localhost/t/x", AddressClass::Loopback),
            ("http://[::1]:80/t/x", AddressClass::Loopback),
            ("http://10.1.2.3/t/x", AddressClass::Private),
            ("http://192.168.0.9:1/t/x", AddressClass::Private),
            ("http://100.64.0.1/t/x", AddressClass::Private),
            ("http://[fd00::1]/t/x", AddressClass::Private),
            ("http://203.0.113.5:9000/t/x", AddressClass::Public),
            ("http://[2001:db8::1]/t/x", AddressClass::Public),
            ("http://oob.example.com/t/x", AddressClass::Hostname),
        ] {
            assert_eq!(address_class(url), class, "{url}");
        }
    }

    #[test]
    fn a_token_is_redacted_in_either_spelling_and_found_again_by_its_digest() {
        let token = Token::parse("00112233445566778899aabbccddeeff").unwrap();
        let label = token.label();
        let url = format!("http://oob.example/{label}/x?t={}", token.as_str());
        let redacted = redact(&url, &token);
        assert_eq!(redacted, "http://oob.example/{label}/x?t={token}");
        assert_eq!(restore(&redacted, &token), url);
        let digest = token_digest(&token);
        assert_eq!(token_in(label.as_bytes(), &digest), Some(token.clone()));
        assert_eq!(
            token_in(
                format!("GET /t/{} HTTP/1.1", token.as_str()).as_bytes(),
                &digest
            ),
            Some(token.clone())
        );
        let other = Token::parse("ffeeddccbbaa99887766554433221100").unwrap();
        assert_eq!(token_in(other.as_str().as_bytes(), &digest), None);
    }
}
