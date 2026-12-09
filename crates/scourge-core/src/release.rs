//! Release of a verified lead's held reproduction (bn-23m6,
//! `docs/adr/verified-reproduction.md`).
//!
//! A verify run's final round holds its primary object so a third party can
//! replay the finding. The release is the removal that round's `C` step would
//! have sent, sent later in its own run: the DELETE fixed when the object was
//! held, under the owner session, then, for a 2xx other than `204`, exactly
//! one owner read of the object's read route (bn-3e9a). Its authority is the
//! plant's own established response, recorded by the holding run (INV-40).
//!
//! The release run and its request key are durable before any send (INV-12).
//! The hold is `in_flight` under the release run before the DELETE is sent,
//! so a release killed at any point leaves the object named and unresolved
//! for engagement close (INV-19). The run is refused by a stopped engagement
//! like any other run. The operator runs it (`run release`); a verify whose
//! finding is not verified runs it at once, as its own cleanup.

use serde_json::{Value, json};

use crate::{
    canonical::Sha256Digest,
    domain::{CleanupObjectOutcome, Run},
    engagement::RequiredEnforcement,
    engagement_check::{CheckIo, CheckReply, LiveCheckIo},
    ids::{RunId, SessionName, WireText},
    request::Invocation,
    rounds::{
        AcquiredRound, RequestAction, TargetOrigin, confirmed_removal_outcome,
        removal_needs_confirmation, removal_outcome,
    },
    store::{HeldReproduction, RELEASE_COMMAND, RequestScope, RunAcceptance, Store, StoreError},
    teapot::{GateRefusal, Teapot},
    template::{FrozenExperiment, Method},
    verification::oracle::Verdict,
    wire::{Effect, ErrorCode, Exposure, FindingStatus},
};

/// The schema of the reproduction block a verified lead exposes.
pub const REPRODUCTION_SCHEMA: &str = "scourge.reproduction.v1";

/// Whether a held object may be exposed at all: only when the published
/// finding is `verified`. The held round must also be `true` on its own, which
/// [`exposure`] decides from the round itself: an intermittent run is
/// verified with two true rounds, so its final round may not be one of them.
pub fn exposable(status: Option<FindingStatus>) -> bool {
    status == Some(FindingStatus::Verified)
}

/// The reproduction a verified lead exposes for its held object: where to
/// read it, through which registered read route, as whom, and the values
/// Scourge left there. `round` is the held
/// round as acquired. The round is evaluated again here, so the reader is the
/// held round's own exposure, never the record's, and a round that is not
/// `true` exposes nothing.
///
/// A read round's object holds P's canaries. A state-change round's object
/// holds what the owner's last read (R3) shows: V3 when the anonymous write
/// landed, otherwise V1 from the other principal.
///
/// The values are the run's own fresh canaries. The record publishes only
/// their digests, and every later run mints new ones and matches only those
/// (POR-06), so a value shown here can reach no later verdict.
pub fn exposure(
    held: &HeldReproduction,
    round: &AcquiredRound,
    experiment: &FrozenExperiment,
    oracle: &str,
) -> Option<Value> {
    exposure_for(held, round, experiment, oracle, false)
}

/// [`exposure`] for a run whose read route names an actor value when
/// `actor_route` is set (bn-3msb). The held `read_url` is then the URL of the
/// principal whose read the replay repeats, with that principal's own
/// container in its path: the cross principal's for a read, the owner's for
/// a state change's readback. The block says so in `read_url_container`.
/// A read round's anonymous reads (F0, F3) went to that same cross
/// principal's URL, so an `unauthenticated` exposure replays it too.
pub fn exposure_for(
    held: &HeldReproduction,
    round: &AcquiredRound,
    experiment: &FrozenExperiment,
    oracle: &str,
    actor_route: bool,
) -> Option<Value> {
    if round.number != held.round {
        return None;
    }
    let pair = |field: &str, canary: &str| (field.to_owned(), canary.to_owned());
    let (reader, planted): (Exposure, Vec<(String, String)>) = if round.writes.is_empty() {
        let observations = crate::verification::record::observations_from_acquired(
            &held.run_id,
            experiment,
            round,
        )
        .ok()?;
        let evaluation = crate::verification::oracle::evaluate(&observations);
        if evaluation.result != Verdict::True {
            return None;
        }
        let planted = round
            .primary
            .iter()
            .map(|planted| pair(planted.field.as_str(), planted.canary.as_str()))
            .collect();
        (evaluation.exposure?, planted)
    } else {
        let observations =
            crate::verification::record::state_change_observations(&held.run_id, experiment, round)
                .ok()?;
        let evaluation = crate::verification::state_change::evaluate(&observations);
        if evaluation.result != Verdict::True {
            return None;
        }
        (
            evaluation.exposure?,
            crate::verification::state_change::held_values(&observations)
                .iter()
                .map(|planted| pair(planted.field.as_str(), planted.canary.as_str()))
                .collect(),
        )
    };
    if planted.is_empty() {
        return None;
    }
    let container = match (actor_route, round.writes.is_empty(), reader) {
        (false, _, _) => None,
        (true, true, Exposure::CrossPrincipal) => Some(json!({
            "principal": "cross_principal",
            "note": "The read_url path holds the cross principal's own container, taken from that principal's identity probe, not the owner's; the object is the owner's. Replay it as the cross principal.",
        })),
        (true, true, _) => Some(json!({
            "principal": "cross_principal",
            "note": "The read_url path holds the cross principal's own container, taken from that principal's identity probe, not the owner's; the object is the owner's. The anonymous reads used this URL. Replay it without credentials.",
        })),
        (true, false, _) => Some(json!({
            "principal": "owner",
            "note": "The read_url path holds the owner's own container, taken from the owner's identity probe. Replay it as the owner.",
        })),
    };
    let fields = planted
        .iter()
        .map(|(field, canary)| json!({"field": field, "canary": canary}))
        .collect::<Vec<_>>();
    // The registered read route `read_url` expands: the property's own read,
    // or the documented alternate the lead named (bn-b9xy), and who chose it.
    let read = experiment
        .slots
        .iter()
        .find(|(name, _)| name.as_str() == "read")
        .map(|(_, binding)| binding)?;
    let mut block = json!({
        "schema": REPRODUCTION_SCHEMA,
        "name": held.name(),
        "run_id": held.run_id,
        "round": held.round,
        "oracle": oracle,
        "object_key": held.object_id,
        "read_url": held.read_url,
        "read_route": {"operation": read.value, "source": read.source},
        "reader": reader,
        "fields": fields,
    });
    if let Some(container) = container {
        block["read_url_container"] = container;
    }
    Some(block)
}

/// The verify run whose final round held an object, as `verify` settles it.
pub struct HeldRound<'a> {
    pub run: &'a RunId,
    pub rounds: &'a [AcquiredRound],
    pub experiment: &'a FrozenExperiment,
    pub oracle: &'a str,
    /// The published finding's status.
    pub status: Option<FindingStatus>,
    /// Whether the run's read route names an actor value (bn-3msb).
    pub actor_route: bool,
}

/// What `verify` does with the object its final round held, once the record
/// is published. Returns the response extension to add, if any.
///
/// - Verified, and the held round is itself `true`: the exposure is written
///   once and shown as `reproduction`, and the object stays held.
/// - Verified and exposable, but the exposure could not be written (a store
///   error): nothing is shown and the object stays held, owed and listed by
///   close. It is never removed because of a store error.
/// - Anything else: nothing is exposable, so nothing is shown and `release`
///   removes the object now, as the round's own cleanup would have.
pub fn settle_held(
    store: &mut Store,
    held: HeldRound<'_>,
    release: impl FnOnce(&mut Store) -> Result<ReleaseReport, ReleaseFailure>,
) -> Option<(&'static str, Value)> {
    let hold = store.held_reproduction(held.run).ok().flatten()?;
    if !matches!(hold.outcome, CleanupObjectOutcome::Owed) || hold.exposure.is_some() {
        return None;
    }
    let exposure = exposable(held.status)
        .then(|| {
            held.rounds
                .iter()
                .find(|round| round.number == hold.round)
                .and_then(|round| {
                    exposure_for(&hold, round, held.experiment, held.oracle, held.actor_route)
                })
        })
        .flatten();
    if let Some(exposure) = exposure {
        return Some(match store.expose_reproduction(held.run, &exposure) {
            Ok(_) => {
                let mut block = exposure;
                block["state"] = json!("held");
                block["release"] = json!(format!(
                    "The object stays in place until the operator runs: scourge run release {}. Cite it in the report; scourge report --kind reproduction marks it releasable.",
                    held.run.as_str()
                ));
                ("reproduction", block)
            }
            Err(_) => (
                "held_object",
                json!({
                    "name": hold.name(),
                    "exposed": false,
                    "state": "held",
                    "release_run": null,
                }),
            ),
        });
    }
    let released = release(store);
    let (state, release_run) = match &released {
        Ok(report) => (report.held.state(), Some(report.acceptance.run.id.clone())),
        Err(_) => (
            store
                .held_reproduction(held.run)
                .ok()
                .flatten()
                .map_or("held", |hold| hold.state()),
            None,
        ),
    };
    Some((
        "held_object",
        json!({
            "name": hold.name(),
            "exposed": false,
            "state": state,
            "release_run": release_run,
        }),
    ))
}

/// Mark each run whose held object a written reproduction report cites as
/// releasable (bn-23m6). It sends nothing. Returns the runs that are marked,
/// including any a former report already marked.
pub fn mark_cited(store: &mut Store, cited: &[RunId]) -> Vec<RunId> {
    cited
        .iter()
        .filter(|run| store.mark_releasable(run).is_ok())
        .cloned()
        .collect()
}

/// What one release established.
#[derive(Debug)]
pub struct ReleaseReport {
    pub acceptance: RunAcceptance,
    /// The hold after the release.
    pub held: HeldReproduction,
    pub effects: Effect,
    pub removal_status: Option<u16>,
    pub confirm_status: Option<u16>,
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseFailure {
    /// The run holds no object, or its release already completed or is
    /// unknown. Nothing was declared or sent.
    #[error("the run holds no object to release")]
    NotHeld,
    /// The held removal does not go to the operator-bound origin.
    #[error("the held removal does not match the bound target origin")]
    Origin,
    #[error("the instrument gate refused the release")]
    Gate(Box<GateRefusal>),
    #[error("the release could not be declared")]
    Declare(StoreError),
    /// Declared, and perhaps started or sent: the run and the hold say what
    /// is established.
    #[error("the release could not be recorded")]
    Record {
        acceptance: Box<RunAcceptance>,
        error: StoreError,
        effects: Effect,
    },
}

impl ReleaseFailure {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::NotHeld => ErrorCode::ObjectNotFound,
            Self::Origin => ErrorCode::IntegrityFailure,
            Self::Gate(refusal) => refusal.code(),
            Self::Declare(error) => error.error_code(),
            Self::Record { effects, error, .. } => {
                if *effects == Effect::Unknown {
                    ErrorCode::EffectUnknown
                } else {
                    error.error_code()
                }
            }
        }
    }
}

/// Release `held_run`'s object through the operator-bound Teapot.
pub fn release_live(
    store: &mut Store,
    scope: &RequestScope,
    held_run: &RunId,
    teapot: &Teapot,
    origin: &TargetOrigin,
    requirement: RequiredEnforcement,
) -> Result<ReleaseReport, ReleaseFailure> {
    release(
        store,
        scope,
        held_run,
        origin,
        |session| {
            teapot
                .verifier_preflight(std::slice::from_ref(session), requirement)
                .map(|_| ())
                .map_err(|refusal| ReleaseFailure::Gate(Box::new(refusal)))
        },
        &mut LiveCheckIo::new(teapot),
    )
}

pub(crate) fn release<I, G>(
    store: &mut Store,
    scope: &RequestScope,
    held_run: &RunId,
    origin: &TargetOrigin,
    gate: G,
    io: &mut I,
) -> Result<ReleaseReport, ReleaseFailure>
where
    I: CheckIo,
    G: FnOnce(&SessionName) -> Result<(), ReleaseFailure>,
{
    let held = store
        .held_reproduction(held_run)
        .map_err(ReleaseFailure::Declare)?
        .filter(|held| {
            matches!(
                held.outcome,
                CleanupObjectOutcome::Owed | CleanupObjectOutcome::Failed
            )
        })
        .ok_or(ReleaseFailure::NotHeld)?;
    let bound = |url: &str| {
        url.strip_prefix(origin.as_str())
            .is_some_and(|path| path.starts_with('/'))
    };
    let (Ok(removal), Ok(read), Ok(session)) = (
        WireText::try_from(held.removal_url.clone()),
        // The removal is confirmed on the item route recorded at hold time,
        // never on a lead-chosen replay route (bn-b9xy). A hold from before
        // migration 30 has no separate one: its read URL was the item route
        // or the property's own read.
        WireText::try_from(
            held.confirm_url
                .clone()
                .unwrap_or_else(|| held.read_url.clone()),
        ),
        held.session.parse::<SessionName>(),
    ) else {
        return Err(ReleaseFailure::Origin);
    };
    if !bound(removal.as_str()) || !bound(read.as_str()) {
        return Err(ReleaseFailure::Origin);
    }
    gate(&session)?;

    // INV-12: the run and its key are durable before any external effect.
    let input = Invocation::new(
        RELEASE_COMMAND,
        json!({
            "engagement_revision": null,
            "run": held_run,
            "round": held.round,
        }),
    )
    .normalize()
    .map_err(|_| ReleaseFailure::Declare(StoreError::Schema))?;
    let run = Run::declare(
        scope.engagement.clone(),
        Sha256Digest::of(held.name().as_bytes()),
    );
    let acceptance = store
        .declare_request(scope, &input, &run)
        .map_err(ReleaseFailure::Declare)?;
    let release = acceptance.run.id.clone();
    let record_failure = |error, effects| ReleaseFailure::Record {
        acceptance: Box::new(acceptance.clone()),
        error,
        effects,
    };
    // INV-19: the run starts and the object is in flight under it, in one
    // transaction, before its removal is sent, so a release killed from here
    // on leaves it named and unresolved. A release that loses the object to
    // another settles at once: it sent nothing.
    if let Err(error) = store.begin_release(held_run, &release) {
        let _ = store.abandon_release(&release);
        return Err(match error {
            StoreError::Conflict => ReleaseFailure::NotHeld,
            error => record_failure(error, Effect::None),
        });
    }

    let reply = io.send(&RequestAction::send(
        Method::Delete,
        removal,
        session.clone(),
    ));
    let mut effects = reply.effect;
    let mut outcome = removal_outcome(reply.effect, reply.status, reply.body.is_some());
    let mut confirm_status = None;
    // A 2xx other than 204 is observed, not trusted: exactly one owner read
    // of the object's read route, never repeated.
    if removal_needs_confirmation(reply.effect, reply.status, reply.body.is_some()) {
        let answer: CheckReply = io.send(&RequestAction::send(Method::Get, read, session));
        effects = merge(effects, answer.effect);
        outcome = confirmed_removal_outcome(answer.effect, answer.status, answer.body.is_some());
        confirm_status = answer.status;
    }
    store
        .finish_release(held_run, &release, outcome, reply.status, confirm_status)
        .map_err(|error| record_failure(error, effects))?;
    store
        .settle_release(&release, effects)
        .map_err(|error| record_failure(error, effects))?;
    let held = store
        .held_reproduction(held_run)
        .map_err(|error| record_failure(error, effects))?
        .ok_or_else(|| record_failure(StoreError::SelectorNotFound, effects))?;
    Ok(ReleaseReport {
        acceptance,
        held,
        effects,
        removal_status: reply.status,
        confirm_status,
    })
}

fn merge(current: Effect, next: Effect) -> Effect {
    match (current, next) {
        (Effect::Unknown, _) | (_, Effect::Unknown) => Effect::Unknown,
        (Effect::Observed, _) | (_, Effect::Observed) => Effect::Observed,
        _ => Effect::None,
    }
}
