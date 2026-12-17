//! The outbound-fetch record (bn-3cnc): the `out_of_band` block, tokens as
//! digests, and re-evaluation from the record and its originals alone.

use std::str::FromStr;

use crate::{
    collector::{Callback, Minted, Protocol, Purpose, Token},
    rounds::AcquiredCallback,
    template::ClaimClass,
    verification::ssrf_callback::SavedInteraction,
    wire::AddressClass,
};

use super::*;

const TK: &str = "11111111111111111111111111111111";
const TB: &str = "22222222222222222222222222222222";
const TS: &str = "33333333333333333333333333333333";
const COLLECTOR: &str = "http://203.0.113.5:9000";
const TARGET: &str = "http://fixture.invalid/api/webhooks/test";
const VERIFIER_EGRESS: &str = "198.51.100.10:40000";
const TARGET_SOURCE: &str = "203.0.113.20:41000";
const WORKER_EGRESS: &str = "192.0.2.30";

/// The schema example with `mutate` and a `[fetch.webhook_test]` route whose
/// `fetchers` line is `fetchers` (none when empty).
fn outbound_engagement(fetchers: &str) -> String {
    let example = include_str!("../../../../../../fixtures/target/schema-examples/engagement.toml");
    let text = example.replace(
        "allow_effects = [\"observe\", \"plant\"]",
        "allow_effects = [\"observe\", \"plant\", \"mutate\"]",
    );
    format!(
        "{text}\n[fetch.webhook_test]\noperation = \"operation.webhook-test.fetch\"\n{fetchers}policy = \"Nobody may make the target fetch a URL of their choice.\"\n"
    )
}

/// The lead's experiment with bob as the actor, nobody allowed to fetch.
fn outbound_experiment() -> FrozenExperiment {
    outbound_resolved(&outbound_engagement("fetchers = \"none\"\n")).1
}

/// The accepted engagement `text` and the lead's experiment against it.
fn outbound_resolved(text: &str) -> (ManifestRevision, FrozenExperiment) {
    let pass_ref = "pass.development-fixture".parse().unwrap();
    let pass_digest = Sha256Digest::of(b"fixture pass");
    let manifest = crate::engagement::EngagementDraft::parse_toml(text.as_bytes())
        .unwrap()
        .accept(crate::engagement::PassPin {
            reference: &pass_ref,
            digest: &pass_digest,
        })
        .unwrap();
    let decl: crate::operator_registry::FetchDecl = toml::from_str(
        "method = \"POST\"\npath = \"/api/webhooks/test\"\nurl_field = \"url\"\nbenign = \"https://scourge-baseline.invalid/\"\n",
    )
    .unwrap();
    let operator = crate::operator_registry::OperatorRegistry::from_decls(None, BTreeMap::new())
        .unwrap()
        .with_fetches([("webhook-test".to_owned(), decl)].into())
        .unwrap();
    let accepted = manifest.clone();
    let manifest = manifest.with_operator_registry(Some(&operator));
    let claim = Claim {
        fetch: Some("webhook_test".parse().unwrap()),
        class: ClaimClass::from_str(crate::template::OUTBOUND_FETCH_CLASS).unwrap(),
        engagement: EngagementPin {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
        },
        lead: "L-record-test".parse().unwrap(),
        property: None,
        lead_slots: vec![SlotValue {
            name: crate::template::ACTOR_SLOT.parse().unwrap(),
            value: WireText::try_from("bob".to_owned()).unwrap(),
        }],
        overrides: Vec::new(),
    };
    let experiment = Templates::resolve(&claim, &manifest)
        .unwrap()
        .ready()
        .unwrap();
    (accepted, experiment)
}

fn callback(token: &str, purpose: Purpose) -> Callback {
    let token = Token::parse(token).unwrap();
    Callback {
        url: format!("{COLLECTOR}/{}", token.label()),
        minted: Minted {
            token,
            round: 1,
            purpose,
        },
    }
}

/// A retained Teapot flow whose request went to `url`.
fn retained_request(id: u64, url: &str, request_body: &[u8], response_body: &[u8]) -> Vec<u8> {
    let mut value: serde_json::Value = serde_json::from_slice(&retained_flow(
        id,
        request_body,
        response_body,
        Completeness::Complete,
    ))
    .unwrap();
    value["flow"]["url"] = url.into();
    serde_json::to_vec(&value).unwrap()
}

fn percent(text: &str) -> String {
    text.replace(':', "%3A").replace('/', "%2F")
}

/// One outbound-fetch round. The target fetches Ts when `fetches`; the
/// verifier's own request to Tk always arrives.
fn outbound_fixture(fetches: bool) -> Fixture {
    outbound_fixture_of(fetches, outbound_experiment())
}

fn outbound_fixture_of(fetches: bool, experiment: FrozenExperiment) -> Fixture {
    let evidence = FakeEvidence::default();
    let run: RunId = "R-record-test".parse().unwrap();
    let engagement: EngagementId = "record-test".parse().unwrap();
    let (experiment_bytes, experiment_digest) = experiment.freeze().unwrap();
    let experiment_artifact = evidence.insert("art_experiment", experiment_bytes);
    let probe = callback(TK, Purpose::Probe);
    let baseline = callback(TB, Purpose::Baseline);
    let stimulus = callback(TS, Purpose::Stimulus);
    let identity_body = json_body("bob");
    let echo =
        serde_json::to_vec(&serde_json::json!({"queued": true, "url": stimulus.url})).unwrap();
    let sends: [(RoundFlow, String, Vec<u8>, Vec<u8>); 5] = [
        (
            RoundFlow::I1,
            "http://fixture.invalid/api/me".to_owned(),
            Vec::new(),
            identity_body.clone(),
        ),
        (RoundFlow::K, probe.url.clone(), Vec::new(), b"ok".to_vec()),
        (
            RoundFlow::B,
            format!("{TARGET}?scourge_baseline={}", percent(&baseline.url)),
            br#"{"url":"https://scourge-baseline.invalid/"}"#.to_vec(),
            br#"{"queued":true}"#.to_vec(),
        ),
        (
            RoundFlow::S,
            TARGET.to_owned(),
            serde_json::to_vec(&serde_json::json!({"url": stimulus.url})).unwrap(),
            echo,
        ),
        (
            RoundFlow::I2,
            "http://fixture.invalid/api/me".to_owned(),
            Vec::new(),
            identity_body,
        ),
    ];
    let mut retained = Vec::new();
    let mut flows = Vec::new();
    let mut sent_at = BTreeMap::new();
    for (index, (contract, url, request, response)) in sends.into_iter().enumerate() {
        let id = index as u64 + 1;
        let artifact = evidence.insert(
            &format!("art_flow_{id}"),
            retained_request(id, &url, &request, &response),
        );
        retained.push(artifact.clone());
        sent_at.insert(contract, timestamp(&format!("2026-11-24T00:00:0{id}.000Z")));
        flows.push(AcquiredFlow {
            contract,
            sequence: id,
            reference: crate::wire::Flow {
                step: format!("{}.request", contract.as_str()).try_into().unwrap(),
                flow_id: Some(id),
                original: Some(artifact),
                completeness: Completeness::Complete,
                decoder: None,
            },
            response_body: response,
            response_head: None,
            sent_body: None,
        });
    }
    let mut interactions = Vec::new();
    let mut arrivals = vec![(&probe, VERIFIER_EGRESS, "2026-11-24T00:00:02.200Z")];
    if fetches {
        arrivals.push((&stimulus, TARGET_SOURCE, "2026-11-24T00:00:04.300Z"));
    }
    for (index, (carried, source, at)) in arrivals.into_iter().enumerate() {
        let path = format!("/{}", carried.minted.token.label());
        let raw = format!("GET {path} HTTP/1.1\r\nHost: 203.0.113.5:9000\r\n\r\n").into_bytes();
        let original = evidence.insert(&format!("art_interaction_{index}"), raw.clone());
        retained.push(original.clone());
        interactions.push(SavedInteraction {
            token: Some(carried.minted.token.clone()),
            received_at: timestamp(at),
            source: source.parse().unwrap(),
            protocol: Protocol::Http,
            method: "GET".to_owned().try_into().unwrap(),
            path: path.try_into().unwrap(),
            truncated: false,
            raw_sha256: Sha256Digest::of(&raw),
            original: Some(original),
        });
    }
    let interaction_keys = (1..=interactions.len())
        .map(|index| format!("round.1.interaction.{index}"))
        .collect();
    let round = AcquiredRound {
        number: 1,
        primary: Vec::new(),
        control: Vec::new(),
        writes: BTreeMap::new(),
        nonces: BTreeMap::new(),
        flows,
        identities: vec![
            identity(RoundFlow::I1, "bob"),
            identity(RoundFlow::I2, "bob"),
        ],
        cleanup: Vec::new(),
        callback: Some(AcquiredCallback {
            server: "https://203.0.113.5:9443".to_owned(),
            probe,
            baseline,
            stimulus,
            window_ms: crate::verification::ssrf_callback::registry::WINDOW_MS,
            excluded: vec![
                WORKER_EGRESS.parse().unwrap(),
                VERIFIER_EGRESS
                    .parse::<std::net::SocketAddr>()
                    .unwrap()
                    .ip(),
            ],
            sent_at,
            polled_from: timestamp("2026-11-24T00:00:01.500Z"),
            polled_until: timestamp("2026-11-24T00:00:09.000Z"),
            interactions,
            interaction_keys,
        }),
    };
    Fixture {
        evidence,
        run,
        engagement,
        experiment,
        experiment_digest,
        experiment_artifact,
        rounds: vec![round],
        retained,
        accounting: accounting(),
        cleanup: Cleanup::NotRequired,
    }
}

fn reevaluated(
    fixture: &Fixture,
    record: &VerificationV1,
    artifact: &Artifact,
) -> Result<Reevaluation, RecordError> {
    let inputs = read_record(&fixture.evidence, artifact).unwrap().inputs;
    reevaluate_record(&fixture.evidence, record, &inputs)
}

#[test]
fn an_outbound_fetch_record_carries_the_collectors_block_and_reevaluates_from_originals() {
    let fixture = outbound_fixture(true);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
    let record = &stored.record;
    assert_eq!(record.result, OracleResult::True);
    assert_eq!(
        record.exposure, None,
        "the status comes from the fetch policy"
    );
    assert_eq!(record.reproduction, Reproduction::Reproduced);
    assert_eq!(record.cleanup, Cleanup::NotRequired);
    assert_eq!(
        (
            record.property.id.as_ref().unwrap().as_str(),
            &record.property.digest
        ),
        (
            "webhook_test",
            &fixture.experiment.fetch.as_ref().unwrap().digest
        )
    );
    assert_eq!(
        record.limitations.len(),
        crate::verification::ssrf_callback::registry::KNOWN_MISSES.len()
    );

    // Tokens are digests, named by the flow that carried them.
    let round = &record.rounds[0];
    assert_eq!(
        round
            .canaries
            .iter()
            .map(|canary| (
                canary.object.as_str(),
                canary.field.as_str(),
                canary.digest.clone()
            ))
            .collect::<Vec<_>>(),
        [("K", TK), ("B", TB), ("S", TS)]
            .map(|(flow, token)| (flow, "token", Sha256Digest::of(token.as_bytes())))
            .to_vec()
    );
    assert!(
        round
            .identities
            .iter()
            .all(|identity| identity.principal.as_str() == "actor")
    );
    assert_eq!(round.flows.len(), 5);

    let block = record.out_of_band.as_ref().unwrap();
    assert_eq!(block.server.as_str(), "https://203.0.113.5:9443");
    assert_eq!(block.callback_address, AddressClass::Public);
    assert_eq!(block.window_ms, 5_000);
    let oob = &block.rounds[0];
    assert_eq!(oob.number, 1);
    assert_eq!(
        oob.flows
            .iter()
            .map(|flow| flow.step.as_str())
            .collect::<Vec<_>>(),
        ["I1", "K", "B", "S", "I2"]
    );
    assert_eq!(
        oob.flows[3].callback_url.as_ref().unwrap().as_str(),
        format!("{COLLECTOR}/{{label}}")
    );
    assert_eq!(
        oob.excluded
            .iter()
            .map(WireText::as_str)
            .collect::<Vec<_>>(),
        [WORKER_EGRESS, "198.51.100.10"]
    );
    assert_eq!(oob.interactions.len(), 2);
    assert_eq!(oob.interactions[1].path.as_str(), "/{label}");
    assert_eq!(oob.interactions[1].source.as_str(), TARGET_SOURCE);
    assert_eq!(
        oob.interactions[1].token_digest,
        Some(Sha256Digest::of(TS.as_bytes()))
    );

    // No token is written in clear, in either spelling.
    let bytes = String::from_utf8(wire::to_vec(record).unwrap()).unwrap();
    for token in [TK, TB, TS] {
        let token = Token::parse(token).unwrap();
        assert!(!bytes.contains(token.as_str()), "{token:?}");
        assert!(!bytes.contains(&token.label()), "{token:?}");
    }

    // Each interaction's original is a lineage input of the record.
    let inputs = read_record(&fixture.evidence, &stored.artifact)
        .unwrap()
        .inputs;
    for interaction in &oob.interactions {
        assert!(inputs.contains(interaction.original.as_ref().unwrap()));
    }
    let again = reevaluated(&fixture, record, &stored.artifact).unwrap();
    assert_eq!(again.summary.result, OracleResult::True);
    assert_eq!(again.summary.exposure, None);
}

#[test]
fn an_outbound_fetch_round_the_target_only_echoes_is_false_after_reevaluation() {
    let fixture = outbound_fixture(false);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
    assert_eq!(stored.record.result, OracleResult::False);
    assert_eq!(stored.record.reproduction, Reproduction::NotReproduced);
    assert_eq!(
        reevaluated(&fixture, &stored.record, &stored.artifact)
            .unwrap()
            .summary
            .result,
        OracleResult::False
    );
}

#[test]
fn an_outbound_fetch_record_that_does_not_match_its_originals_is_refused() {
    let fixture = outbound_fixture(true);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();

    // A token digest the retained request does not carry.
    let mut changed = stored.record.clone();
    changed.rounds[0].canaries[2].digest = Sha256Digest::of(b"another token");
    assert!(matches!(
        reevaluated(&fixture, &changed, &stored.artifact),
        Err(RecordError::DigestMismatch)
    ));

    // An interaction token the original bytes do not carry.
    let mut changed = stored.record.clone();
    changed.out_of_band.as_mut().unwrap().rounds[0].interactions[1].token_digest =
        Some(Sha256Digest::of(TB.as_bytes()));
    assert!(matches!(
        reevaluated(&fixture, &changed, &stored.artifact),
        Err(RecordError::DigestMismatch)
    ));

    // Moving the stimulus's interaction into the verifier's own excluded
    // set changes the result, so the record no longer re-evaluates as it
    // says.
    let mut changed = stored.record.clone();
    changed.out_of_band.as_mut().unwrap().rounds[0]
        .excluded
        .push("203.0.113.20".to_owned().try_into().unwrap());
    let again = reevaluated(&fixture, &changed, &stored.artifact).unwrap();
    assert_eq!(again.summary.result, OracleResult::Invalid);
    assert!(!reevaluation_matches(&changed, &again));

    // The block is this oracle's alone, and must name the record's rounds.
    // Without it the record no longer cites the interactions' originals.
    let mut changed = stored.record.clone();
    changed.out_of_band = None;
    assert!(reevaluated(&fixture, &changed, &stored.artifact).is_err());
    let mut changed = stored.record.clone();
    changed.out_of_band.as_mut().unwrap().rounds[0].number = 2;
    assert!(matches!(
        reevaluated(&fixture, &changed, &stored.artifact),
        Err(RecordError::InvalidRecord)
    ));
}

#[test]
fn an_outbound_fetch_acquisition_that_planted_or_hides_an_interaction_is_refused() {
    // A cleanup owed in a round that plants nothing.
    let mut fixture = outbound_fixture(true);
    let flow = fixture.rounds[0].flows[0].reference.clone();
    fixture.rounds[0].cleanup.push(completed_cleanup(
        CleanupObjectRole::Primary,
        "primary",
        flow,
    ));
    assert!(matches!(
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()),
        Err(RecordError::InvalidRecord)
    ));

    // An interaction original the run did not retain.
    let mut fixture = outbound_fixture(true);
    let original = fixture.rounds[0].callback.as_ref().unwrap().interactions[1]
        .original
        .clone()
        .unwrap();
    fixture.retained.retain(|artifact| *artifact != original);
    assert!(matches!(
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()),
        Err(RecordError::ForeignRunEvidence)
    ));

    // A property round never carries the collector's data.
    let mut fixture = super::fixture(F2Case::True);
    fixture.rounds[0].callback = outbound_fixture(true).rounds[0].callback.clone();
    assert!(matches!(
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()),
        Err(RecordError::InvalidRecord)
    ));
}

#[test]
fn publication_matches_an_outbound_fetch_run_six_steps_a_round() {
    let fixture = outbound_fixture(true);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
    let mut run = Run::declare(
        fixture.engagement.clone(),
        fixture.experiment_digest.clone(),
    );
    run.id = fixture.run.clone();
    let recorded = &stored.record.rounds[0].flows;
    for (index, flow) in RoundFlow::OUTBOUND_FETCH.into_iter().enumerate() {
        run.steps.push(crate::domain::RunStep {
            number: index as u64 + 1,
            step: format!("round.1.{}", flow.as_str()).try_into().unwrap(),
            request_digest: Sha256Digest::of(flow.as_str().as_bytes()),
            flow_id_floor: None,
            instrument_reference: None,
            effects: Some(Effect::None),
            // C sends nothing.
            flows: recorded
                .iter()
                .filter(|recorded| recorded.step.as_str().split('.').next() == Some(flow.as_str()))
                .cloned()
                .collect(),
        });
    }
    assert!(crate::store::publication_flows_match(&run, &stored.record));
    // Twelve steps are two rounds of this recipe, not one.
    let doubled = run.steps.clone();
    run.steps.extend(doubled.into_iter().map(|mut step| {
        step.number += 6;
        step
    }));
    assert!(!crate::store::publication_flows_match(&run, &stored.record));
}

/// bn-ueo7: a `true` outbound-fetch record's status reads its fetch route's
/// `fetchers` (`Policy::allows_fetch`), never an exposure.
#[test]
fn an_outbound_fetch_finding_takes_its_status_from_the_fetch_rule() {
    use crate::verification::status::{
        Applicability, Audience, RegistrySnapshot, Status, StatusComputer, StatusSnapshot,
    };
    for (fetchers, expected) in [
        ("fetchers = \"none\"\n", Status::Verified),
        ("fetchers = \"authenticated\"\n", Status::Refuted),
        ("fetchers = \"public\"\n", Status::Refuted),
        ("", Status::Conditional),
    ] {
        let (manifest, experiment) = outbound_resolved(&outbound_engagement(fetchers));
        let fixture = outbound_fixture_of(true, experiment);
        let mut publication = publication_store_for(&fixture, OracleResult::True, &manifest);
        let published = evaluate_and_publish_with(
            &fixture.evidence,
            &mut publication.store,
            fixture.acquisition(),
            context(),
        )
        .unwrap();
        assert_eq!(published.stored.record.exposure, None);
        let lead = &published.stored.record.lead_id;
        let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let chain = read
            .snapshot(|snapshot| {
                snapshot
                    .scope(fixture.engagement.clone())?
                    .linked_chain(lead)
            })
            .unwrap();
        let snapshot = capture_linked_with(&fixture.evidence, &chain, lead).unwrap();
        let snapshot = StatusSnapshot::from_capture(Ok(snapshot)).unwrap();
        let computed = StatusComputer::compute(
            lead,
            &snapshot,
            Audience::Internal,
            &RegistrySnapshot::compiled(),
        );
        // bn-kcp6: in shared custody the worker could read Ts and call the
        // collector itself, so a third-party report does not count the
        // finding (docs/adr/out-of-band-observer.md §5).
        assert_eq!(
            published.stored.record.custody,
            crate::wire::Custody::Shared
        );
        assert!(
            !StatusComputer::compute(
                lead,
                &snapshot,
                Audience::ThirdParty,
                &RegistrySnapshot::compiled()
            )
            .qualified,
            "{fetchers:?}"
        );
        assert_eq!(computed.status, expected, "{fetchers:?}");
        assert_eq!(computed.applicability, Applicability::AsObserved);
        assert_eq!(
            computed.status_record,
            Some(published.stored.record.record_id.clone())
        );
    }
}
