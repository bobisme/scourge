use super::*;
use crate::{
    domain::{
        CleanupObjectOutcome, CleanupObjectRole, CleanupOwnership, LeadEventKind, RunCleanup,
    },
    ids::{LeadId, VerificationId},
    request::Invocation,
    wire::{Cleanup, Completeness, Effect, Flow, OracleResult, RunFlag, RunState, VersionedId},
};
use tempfile::TempDir;

fn open() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    (dir, store)
}

#[test]
fn cleanup_outcome_is_durable_without_erasing_an_oracle_result() {
    let (_dir, mut store) = open();
    let engagement = "local".parse().unwrap();
    let asset = artifact();
    store
        .append_manifest(&engagement, &asset, &asset.digest)
        .unwrap();
    let mut run = Run::declare(engagement, asset.digest);
    run.state = RunState::Finalized;
    run.oracle_result = Some(OracleResult::True);
    let finalized = store.seed_historical_run_fixture(&run).unwrap();
    let mut forged = run.clone();
    forged.oracle_result = Some(OracleResult::False);
    assert!(matches!(
        store.record_run(&forged, Some(finalized)),
        Err(StoreError::Conflict)
    ));
    forged.oracle_result = run.oracle_result;
    forged.reproduction = Reproduction::Reproduced;
    assert!(matches!(
        store.record_run(&forged, Some(finalized)),
        Err(StoreError::Conflict)
    ));
    assert_eq!(store.revision().unwrap(), finalized);
    assert_eq!(store.recover_run(&run.id).unwrap(), run);
    let plant_digest = Sha256Digest::of(b"plant intent");
    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: plant_digest,
        object_id: Some("run-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    assert_eq!(
        store.record_cleanup(&run.id, &cleanup).unwrap(),
        Cleanup::Unknown
    );
    cleanup.cleanup_step = Some(12);
    cleanup.cleanup_request_digest = Some(Sha256Digest::of(b"remove intent"));
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    assert!(store.record_cleanup(&run.id, &cleanup).is_err());
    let mut failed_without_step = cleanup.clone();
    failed_without_step.instrument_reference = Some("not-sent".parse().unwrap());
    failed_without_step.effects = Some(Effect::None);
    failed_without_step.outcome = CleanupObjectOutcome::Failed;
    assert!(store.record_cleanup(&run.id, &failed_without_step).is_err());
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET cleanup_step='12', cleanup_request_digest=?2,
                 instrument_reference='not-sent', effects='none', outcome='failed'
             WHERE run_id=?1 AND round='1' AND object='primary'",
                params![
                    run.id.as_str(),
                    cleanup.cleanup_request_digest.as_ref().unwrap().as_str()
                ],
            )
            .is_err()
    );
    store
        .record_step(
            &run.id,
            &RunStep {
                number: 12,
                step: "round.1.C".parse().unwrap(),
                request_digest: cleanup.cleanup_request_digest.clone().unwrap(),
                flow_id_floor: None,
                instrument_reference: None,
                effects: Some(Effect::None),
                flows: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(
        store.record_cleanup(&run.id, &cleanup).unwrap(),
        Cleanup::Unknown
    );
    for outcome in [
        CleanupObjectOutcome::InFlight,
        CleanupObjectOutcome::Unknown,
    ] {
        let mut observed_without_reference = cleanup.clone();
        observed_without_reference.effects = Some(Effect::Observed);
        observed_without_reference.outcome = outcome;
        assert!(
            store
                .record_cleanup(&run.id, &observed_without_reference)
                .is_err()
        );
    }
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET effects='observed', instrument_reference=NULL
             WHERE run_id=?1 AND round='1' AND object='primary'",
                [run.id.as_str()],
            )
            .is_err()
    );
    let complete_primary = Flow {
        step: "C.primary.request".parse().unwrap(),
        flow_id: Some(77),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    };
    let mut false_complete = cleanup.clone();
    false_complete.instrument_reference = Some("not-sent".parse().unwrap());
    false_complete.effects = Some(Effect::Observed);
    false_complete.response_status = Some(204);
    false_complete.flows = vec![complete_primary.clone()];
    false_complete.outcome = CleanupObjectOutcome::Complete;
    assert!(store.record_cleanup(&run.id, &false_complete).is_err());

    false_complete.instrument_reference = Some("flow:77".parse().unwrap());
    false_complete.flows[0].step = "C.control.request".parse().unwrap();
    assert!(store.record_cleanup(&run.id, &false_complete).is_err());

    false_complete.flows = vec![
        complete_primary.clone(),
        Flow {
            step: "C.primary.retry".parse().unwrap(),
            flow_id: None,
            original: None,
            completeness: Completeness::Missing,
            decoder: None,
        },
    ];
    assert!(store.record_cleanup(&run.id, &false_complete).is_err());

    // A removal answered 200 completes only through its confirming read's
    // complete terminal flow after the removal's own (bn-3e9a).
    let read = |object: &str, flow_id, completeness| Flow {
        step: format!("C.{object}.read.request").parse().unwrap(),
        flow_id,
        original: None,
        completeness,
        decoder: None,
    };
    false_complete.response_status = Some(200);
    for flows in [
        vec![complete_primary.clone()],
        vec![read("primary", Some(78), Completeness::Complete)],
        vec![
            complete_primary.clone(),
            read("control", Some(78), Completeness::Complete),
        ],
        vec![
            complete_primary.clone(),
            read("primary", Some(78), Completeness::Partial),
        ],
        vec![
            complete_primary.clone(),
            read("primary", None, Completeness::Missing),
        ],
    ] {
        false_complete.flows = flows;
        assert!(store.record_cleanup(&run.id, &false_complete).is_err());
    }
    false_complete.response_status = Some(204);
    false_complete.flows = vec![
        complete_primary.clone(),
        read("primary", Some(78), Completeness::Complete),
    ];
    assert!(store.record_cleanup(&run.id, &false_complete).is_err());

    let complete_primary_array = [complete_primary.clone()];
    let flow_json = json(&complete_primary_array).unwrap();
    let sibling_flow_json = json(&[Flow {
        step: "C.control.request".parse().unwrap(),
        ..complete_primary.clone()
    }])
    .unwrap();
    let sibling_then_terminal_json = json(&[
        Flow {
            step: "C.control.request".parse().unwrap(),
            flow_id: Some(76),
            ..complete_primary.clone()
        },
        complete_primary.clone(),
    ])
    .unwrap();
    let raw_step_flows = vec![
        Flow {
            step: "C.control.request".parse().unwrap(),
            flow_id: Some(76),
            ..complete_primary.clone()
        },
        complete_primary.clone(),
        Flow {
            step: "C.primary.retry".parse().unwrap(),
            flow_id: Some(78),
            ..complete_primary.clone()
        },
    ];
    let raw_step_json = json(&raw_step_flows).unwrap();
    // A raw terminal write cannot bypass the missing durable C-step boundary.
    assert!(
        store
            .db
            .execute(
                "INSERT INTO run_cleanup (
                     run_id, round, object, plant_step, plant_request_digest,
                     object_id, ownership, cleanup_step, cleanup_request_digest,
                     flow_id_floor, instrument_reference, effects, response_status,
                     flow_refs, outcome)
                 VALUES (?1, '2', 'primary', '15', ?2, 'raw-object', 'established',
                         '24', ?3, NULL, 'flow:78', 'observed', '204', ?4, 'complete')",
                params![
                    run.id.as_str(),
                    cleanup.plant_request_digest.as_str(),
                    Sha256Digest::of(b"raw remove intent").as_str(),
                    raw_step_json
                ],
            )
            .is_err()
    );
    let missing_terminal_json = json(&[
        complete_primary,
        Flow {
            step: "C.primary.retry".parse().unwrap(),
            flow_id: None,
            original: None,
            completeness: Completeness::Missing,
            decoder: None,
        },
    ])
    .unwrap();
    for (effects, status, reference, flows, outcome) in [
        (
            None,
            Some("204"),
            Some("flow:77"),
            flow_json.as_str(),
            "complete",
        ),
        (
            Some("observed"),
            None,
            Some("flow:77"),
            flow_json.as_str(),
            "complete",
        ),
        (Some("none"), Some("204"), Some("not-sent"), "[]", "failed"),
        (Some("none"), Some("500"), Some("not-sent"), "[]", "failed"),
    ] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_cleanup SET effects=?2, response_status=?3,
                     instrument_reference=?4, flow_refs=?5, outcome=?6
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                    params![run.id.as_str(), effects, status, reference, flows, outcome],
                )
                .is_err()
        );
    }
    for (reference, flows) in [
        ("not-sent", flow_json.as_str()),
        ("flow:77", sibling_flow_json.as_str()),
        ("flow:77", sibling_then_terminal_json.as_str()),
        ("flow:77", missing_terminal_json.as_str()),
    ] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_cleanup SET effects='observed', response_status='204',
                     instrument_reference=?2, flow_refs=?3, outcome='complete'
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                    params![run.id.as_str(), reference, flows],
                )
                .is_err()
        );
    }
    cleanup.instrument_reference = Some("not-sent".parse().unwrap());
    cleanup.effects = Some(Effect::None);
    cleanup.outcome = CleanupObjectOutcome::Failed;
    assert_eq!(
        store.record_cleanup(&run.id, &cleanup).unwrap(),
        Cleanup::Failed
    );

    let recovered = store.recover_run(&run.id).unwrap();
    assert_eq!(recovered.oracle_result, Some(OracleResult::True));
    assert_eq!(recovered.cleanup, Cleanup::Failed);
    let entry = super::read::entry_snapshot(&store.db, &run.engagement).unwrap();
    let attention = entry.attention.expect("failed cleanup must lead Next");
    assert_eq!(attention.reason, entry::AttentionReason::PendingCleanup);
    assert_eq!(attention.run.as_ref(), Some(&run.id));

    // A later finalization writer may carry a stale aggregate cleanup field.
    // Per-object cleanup remains authoritative and the finding remains true.
    run.cleanup = Cleanup::NotRequired;
    store.record_run(&run, Some(finalized)).unwrap();
    let recovered = store.recover_run(&run.id).unwrap();
    assert_eq!(recovered.oracle_result, Some(OracleResult::True));
    assert_eq!(recovered.cleanup, Cleanup::Failed);

    let mut impossible = cleanup.clone();
    impossible.object = CleanupObjectRole::Control;
    impossible.object_id = Some("other-object".parse().unwrap());
    impossible.instrument_reference = None;
    impossible.effects = None;
    impossible.outcome = CleanupObjectOutcome::Complete;
    assert!(store.record_cleanup(&run.id, &impossible).is_err());

    let mut false_completion = cleanup.clone();
    false_completion.outcome = CleanupObjectOutcome::Complete;
    assert!(store.record_cleanup(&run.id, &false_completion).is_err());

    let mut unknown = cleanup.clone();
    unknown.object = CleanupObjectRole::Control;
    unknown.object_id = Some("unknown-object".parse().unwrap());
    unknown.instrument_reference = Some("sent:no-flow".parse().unwrap());
    unknown.effects = Some(Effect::Unknown);
    unknown.outcome = CleanupObjectOutcome::Unknown;
    let mut queued_as_failed = unknown.clone();
    queued_as_failed.effects = Some(Effect::Observed);
    queued_as_failed.response_status = Some(202);
    queued_as_failed.outcome = CleanupObjectOutcome::Failed;
    assert!(store.record_cleanup(&run.id, &queued_as_failed).is_err());
    store.record_cleanup(&run.id, &unknown).unwrap();
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET effects=NULL
                 WHERE run_id=?1 AND round='1' AND object='control'",
                [run.id.as_str()],
            )
            .is_err()
    );
    unknown.effects = None;
    assert!(store.record_cleanup(&run.id, &unknown).is_err());
}

#[test]
fn cleanup_transition_settles_known_noncreation_and_preserves_inflight_evidence() {
    let (_dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant intent"),
        object_id: None,
        delete_key: None,
        ownership: CleanupOwnership::Pending,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(&run.id, &cleanup).unwrap();
    cleanup.ownership = CleanupOwnership::NotCreated;
    cleanup.outcome = CleanupObjectOutcome::NotRequired;
    assert_eq!(
        store.record_cleanup(&run.id, &cleanup).unwrap(),
        Cleanup::NotRequired
    );

    let mut inflight = RunCleanup {
        round: 2,
        object: CleanupObjectRole::Primary,
        plant_step: 15,
        plant_request_digest: Sha256Digest::of(b"second plant intent"),
        object_id: Some("created-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(&run.id, &inflight).unwrap();
    inflight.cleanup_step = Some(24);
    inflight.cleanup_request_digest = Some(Sha256Digest::of(b"second remove intent"));
    inflight.outcome = CleanupObjectOutcome::InFlight;
    assert!(store.record_cleanup(&run.id, &inflight).is_err());
    store
        .record_step(
            &run.id,
            &RunStep {
                number: 24,
                step: "round.2.C".parse().unwrap(),
                request_digest: inflight.cleanup_request_digest.clone().unwrap(),
                flow_id_floor: None,
                instrument_reference: None,
                effects: None,
                flows: Vec::new(),
            },
        )
        .unwrap();
    store.record_cleanup(&run.id, &inflight).unwrap();
    inflight.instrument_reference = Some("flow:88".parse().unwrap());
    inflight.effects = Some(Effect::Observed);
    inflight.response_status = Some(204);
    store.record_cleanup(&run.id, &inflight).unwrap();
    inflight.effects = Some(Effect::Unknown);
    assert!(store.record_cleanup(&run.id, &inflight).is_err());
    inflight.effects = Some(Effect::None);
    inflight.response_status = None;
    assert!(store.record_cleanup(&run.id, &inflight).is_err());
    for effect in ["unknown", "none"] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_cleanup SET effects=?2
                 WHERE run_id=?1 AND round='2' AND object='primary'",
                    params![run.id.as_str(), effect],
                )
                .is_err()
        );
    }
}

#[test]
fn cleanup_sql_identity_and_original_enrichment_are_monotonic() {
    let (dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant intent"),
        object_id: Some("created-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(&run.id, &cleanup).unwrap();
    cleanup.cleanup_step = Some(12);
    cleanup.cleanup_request_digest = Some(Sha256Digest::of(b"remove intent"));
    store.record_cleanup(&run.id, &cleanup).unwrap();
    let mut cleanup_step = RunStep {
        number: 12,
        step: "round.1.C".parse().unwrap(),
        request_digest: cleanup.cleanup_request_digest.clone().unwrap(),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &cleanup_step).unwrap();
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(&run.id, &cleanup).unwrap();
    cleanup.instrument_reference = Some("flow:91".parse().unwrap());
    cleanup.effects = Some(Effect::Observed);
    cleanup.response_status = Some(204);
    cleanup.flows = vec![
        Flow {
            step: "C.primary.request".parse().unwrap(),
            flow_id: Some(90),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        },
        Flow {
            step: "C.primary.retry".parse().unwrap(),
            flow_id: Some(91),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        },
    ];
    cleanup.outcome = CleanupObjectOutcome::Complete;
    // A terminal cleanup row cannot get ahead of its frozen C-step evidence.
    assert!(store.record_cleanup(&run.id, &cleanup).is_err());
    cleanup_step.flows = cleanup.flows.clone();
    store.record_step(&run.id, &cleanup_step).unwrap();
    let mut omitted = cleanup.clone();
    omitted.instrument_reference = Some("flow:90".parse().unwrap());
    omitted.flows.truncate(1);
    assert!(store.record_cleanup(&run.id, &omitted).is_err());
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET instrument_reference='flow:90', effects='observed',
                     response_status='204', flow_refs=?2, outcome='complete'
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), json(&omitted.flows).unwrap()],
            )
            .is_err()
    );
    let mut other_round = cleanup.clone();
    other_round.round = 2;
    other_round.plant_step = 15;
    assert!(store.record_cleanup(&run.id, &other_round).is_err());
    assert!(
        store
            .db
            .execute(
                "INSERT INTO run_cleanup (
                     run_id, round, object, plant_step, plant_request_digest,
                     object_id, ownership, cleanup_step, cleanup_request_digest,
                     flow_id_floor, instrument_reference, effects, response_status,
                     flow_refs, outcome)
                 VALUES (?1, '2', 'control', '15', ?2, 'cross-round', 'established',
                         '12', ?3, NULL, NULL, NULL, NULL, '[]', 'owed')",
                params![
                    run.id.as_str(),
                    cleanup.plant_request_digest.as_str(),
                    cleanup.cleanup_request_digest.as_ref().unwrap().as_str()
                ],
            )
            .is_err()
    );
    store.record_cleanup(&run.id, &cleanup).unwrap();

    let mut linked = cleanup.flows.clone();
    for flow in &mut linked {
        flow.original = Some(artifact());
    }
    cleanup_step.flows = linked.clone();
    assert!(store.record_step(&run.id, &cleanup_step).is_err());
    for malformed_original in [
        serde_json::json!({"artifact_id": "a1", "extra": "missing digest"}),
        serde_json::json!({"extra": "missing id", "digest": Sha256Digest::of(b"metadata")}),
    ] {
        let mut malformed_step = serde_json::to_value(&cleanup_step.flows).unwrap();
        malformed_step[0]["original"] = malformed_original;
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_steps SET flow_refs=?3
                     WHERE run_id=?1 AND number=?2",
                    params![run.id.as_str(), "12", malformed_step.to_string()],
                )
                .is_err()
        );
    }
    let mut missing_original = serde_json::to_value(&cleanup.flows).unwrap();
    let first = missing_original[0].as_object_mut().unwrap();
    first.remove("original").unwrap();
    first.insert("extra".into(), serde_json::Value::Null);
    let mut missing_decoder = serde_json::to_value(&cleanup.flows).unwrap();
    let first = missing_decoder[0].as_object_mut().unwrap();
    first.remove("decoder").unwrap();
    first.insert("extra".into(), serde_json::Value::Null);
    let mut nul_digest = serde_json::to_value(&cleanup.flows).unwrap();
    nul_digest[0]["original"] = serde_json::json!({
        "artifact_id": "a1",
        "digest": format!("{}\0x", "a".repeat(64)),
    });
    let mut surrogate = serde_json::to_value(&cleanup.flows).unwrap();
    surrogate[0]["original"] = serde_json::json!({
        "artifact_id": "SURROGATE_MARKER",
        "digest": "a".repeat(64),
    });
    let surrogate = surrogate
        .to_string()
        .replacen("\"SURROGATE_MARKER\"", "\"\\ud800\"", 1);
    for malformed_step in [
        missing_original.to_string(),
        missing_decoder.to_string(),
        nul_digest.to_string(),
        surrogate,
    ] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_steps SET flow_refs=?3
                     WHERE run_id=?1 AND number=?2",
                    params![run.id.as_str(), "12", malformed_step],
                )
                .is_err()
        );
    }

    let exact_flow_json = json(&cleanup.flows).unwrap();
    let trailing_comma = format!(
        "{},]",
        exact_flow_json
            .strip_suffix(']')
            .expect("serialized flow list ends in an array close")
    );
    let mut invalid_utf8 = exact_flow_json.as_bytes().to_vec();
    let invalid_at = invalid_utf8
        .windows(b"primary".len())
        .position(|window| window == b"primary")
        .expect("fixture flow contains its role");
    invalid_utf8[invalid_at] = 0xff;
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET flow_refs=?3
                 WHERE run_id=?1 AND number=?2",
                params![run.id.as_str(), "12", trailing_comma],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET flow_refs=?2
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), trailing_comma],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET flow_refs=CAST(?3 AS TEXT)
                 WHERE run_id=?1 AND number=?2",
                params![run.id.as_str(), "12", invalid_utf8.as_slice()],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET flow_refs=CAST(?3 AS TEXT)
                 WHERE run_id=?1 AND round=?2 AND object='primary'",
                params![run.id.as_str(), "1", invalid_utf8.as_slice()],
            )
            .is_err()
    );

    let max_flow = Flow {
        step: "F0.request".parse().unwrap(),
        flow_id: Some(u64::MAX),
        original: None,
        completeness: Completeness::Complete,
        decoder: Some(VersionedId {
            id: "http".parse().unwrap(),
            version: "1".parse().unwrap(),
        }),
    };
    let mut max_step = RunStep {
        number: 2,
        step: "maximum flow".parse().unwrap(),
        request_digest: Sha256Digest::of(b"maximum flow"),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &max_step).unwrap();
    let max_flows = [max_flow.clone()];
    let oversized =
        json(&max_flows)
            .unwrap()
            .replacen("18446744073709551615", "18446744073709551616", 1);
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET flow_refs=?3
                 WHERE run_id=?1 AND number=?2",
                params![run.id.as_str(), "2", oversized],
            )
            .is_err()
    );
    max_step.flows.push(max_flow);
    store.record_step(&run.id, &max_step).unwrap();
    let mut replacement = cleanup.flows.clone();
    replacement[0].flow_id = Some(7);
    assert!(
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO run_steps (
                     run_id, number, step, request_digest, flow_id_floor,
                     instrument_reference, effects, flow_refs)
                 VALUES (?1, '12', 'round.1.C', ?2, NULL, NULL, NULL, ?3)",
                params![
                    run.id.as_str(),
                    cleanup_step.request_digest.as_str(),
                    json(&replacement).unwrap()
                ],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "DELETE FROM run_steps WHERE run_id=?1 AND number='12'",
                [run.id.as_str()],
            )
            .is_err()
    );
    store.link_step_originals(&run.id, &cleanup_step).unwrap();

    let mut mismatched = cleanup.clone();
    mismatched.flows = linked.clone();
    mismatched.flows[0].original.as_mut().unwrap().digest = Sha256Digest::of(b"other artifact");
    assert!(store.link_cleanup_originals(&run.id, &mismatched).is_err());
    let mut omitted_link = cleanup.clone();
    omitted_link.flows = linked[..1].to_vec();
    assert!(
        store
            .link_cleanup_originals(&run.id, &omitted_link)
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET flow_refs=?2
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), json(&mismatched.flows).unwrap()],
            )
            .is_err()
    );

    let linked_json = json(&linked).unwrap();
    let mut malformed = serde_json::to_value(&linked).unwrap();
    malformed[0]["original"]["digest"] = serde_json::Value::String("not-a-digest".into());
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET flow_refs=?2
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), malformed.to_string()],
            )
            .is_err()
    );
    assert_eq!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET flow_refs=?2
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), linked_json],
            )
            .unwrap(),
        1
    );
    assert_eq!(store.recover_cleanup(&run.id).unwrap()[0].flows, linked);
    let mut exact = cleanup.clone();
    exact.flows = linked.clone();
    store.link_cleanup_originals(&run.id, &exact).unwrap();

    let mut rewrites = Vec::new();
    let mut changed = linked.clone();
    changed[0].original.as_mut().unwrap().digest = Sha256Digest::of(b"rewritten");
    rewrites.push(changed);
    let mut deleted = linked.clone();
    deleted[0].original = None;
    rewrites.push(deleted);
    let mut reordered = linked.clone();
    reordered.swap(0, 1);
    rewrites.push(reordered);
    let mut sibling = linked.clone();
    sibling[0].step = "C.control.request".parse().unwrap();
    rewrites.push(sibling);
    for rewrite in rewrites {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_cleanup SET flow_refs=?2
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                    params![run.id.as_str(), json(&rewrite).unwrap()],
                )
                .is_err()
        );
    }

    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET round='2'
             WHERE run_id=?1 AND round='1' AND object='primary'",
                [run.id.as_str()],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET object='control'
             WHERE run_id=?1 AND round='1' AND object='primary'",
                [run.id.as_str()],
            )
            .is_err()
    );

    let (other, _) = declared_run(&mut store);
    assert!(
        store
            .db
            .execute(
                "UPDATE run_cleanup SET run_id=?2
             WHERE run_id=?1 AND round='1' AND object='primary'",
                params![run.id.as_str(), other.id.as_str()],
            )
            .is_err()
    );

    drop(store);
    let store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let recovered = store.recover_run(&run.id).unwrap();
    assert!(
        recovered
            .steps
            .iter()
            .any(|step| { step.number == 2 && step.flows[0].flow_id == Some(u64::MAX) })
    );
    assert_eq!(store.recover_cleanup(&run.id).unwrap()[0].flows, linked);
}

#[test]
fn cleanup_rows_cannot_be_replaced_or_deleted_across_reopen() {
    let (dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant primary"),
        object_id: Some("primary-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: Some(12),
        cleanup_request_digest: Some(Sha256Digest::of(b"remove primary")),
        flow_id_floor: Some(10),
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(&run.id, &cleanup).unwrap();
    let mut step = RunStep {
        number: 12,
        step: "round.1.C".parse().unwrap(),
        request_digest: Sha256Digest::of(b"remove frozen batch"),
        flow_id_floor: Some(10),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &step).unwrap();
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(&run.id, &cleanup).unwrap();
    let retained = Flow {
        step: "C.primary.request".parse().unwrap(),
        flow_id: Some(77),
        original: None,
        completeness: Completeness::Complete,
        decoder: Some(VersionedId {
            id: "http".parse().unwrap(),
            version: "1".parse().unwrap(),
        }),
    };
    step.flows.push(retained.clone());
    store.record_step(&run.id, &step).unwrap();
    cleanup.instrument_reference = Some("flow:77".parse().unwrap());
    cleanup.effects = Some(Effect::Observed);
    cleanup.response_status = Some(202);
    cleanup.flows.push(retained);
    cleanup.outcome = CleanupObjectOutcome::Unknown;
    assert_eq!(
        store.record_cleanup(&run.id, &cleanup).unwrap(),
        Cleanup::Unknown
    );
    assert_eq!(pragma(&store.db, "recursive_triggers").unwrap(), 1);

    assert!(
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO run_cleanup (
                     run_id, round, object, plant_step, plant_request_digest,
                     object_id, ownership, cleanup_step, cleanup_request_digest,
                     flow_id_floor, instrument_reference, effects, response_status,
                     flow_refs, outcome)
                 VALUES (?1, '1', 'primary', '3', ?2, NULL, 'not_created',
                         NULL, NULL, NULL, NULL, NULL, NULL, '[]', 'not_required')",
                params![run.id.as_str(), cleanup.plant_request_digest.as_str()],
            )
            .is_err()
    );
    let cleanup_rowid: i64 = store
        .db
        .query_row(
            "SELECT rowid FROM run_cleanup
             WHERE run_id=?1 AND round='1' AND object='primary'",
            [run.id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO run_cleanup (
                     rowid, run_id, round, object, plant_step, plant_request_digest,
                     object_id, ownership, cleanup_step, cleanup_request_digest,
                     flow_id_floor, instrument_reference, effects, response_status,
                     flow_refs, outcome)
                 VALUES (?1, ?2, '1', 'control', '9', ?3, NULL, 'not_created',
                         NULL, NULL, NULL, NULL, NULL, NULL, '[]', 'not_required')",
                params![
                    cleanup_rowid,
                    run.id.as_str(),
                    cleanup.plant_request_digest.as_str()
                ],
            )
            .is_err()
    );
    let step_rowid: i64 = store
        .db
        .query_row(
            "SELECT rowid FROM run_steps WHERE run_id=?1 AND number='12'",
            [run.id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO run_steps (
                     rowid, run_id, number, step, request_digest, flow_id_floor,
                     instrument_reference, effects, flow_refs)
                 VALUES (?1, ?2, '24', 'round.2.C', ?3, NULL, NULL, NULL, '[]')",
                params![step_rowid, run.id.as_str(), step.request_digest.as_str()],
            )
            .is_err()
    );
    assert!(
        store
            .db
            .execute(
                "DELETE FROM run_cleanup
                 WHERE run_id=?1 AND round='1' AND object='primary'",
                [run.id.as_str()],
            )
            .is_err()
    );

    drop(store);
    let mut store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let recovered = store.recover_cleanup(&run.id).unwrap();
    assert_eq!(recovered, vec![cleanup.clone()]);
    assert_eq!(
        store.record_cleanup(&run.id, &recovered[0]).unwrap(),
        Cleanup::Unknown
    );
    assert_eq!(
        store.recover_run(&run.id).unwrap().cleanup,
        Cleanup::Unknown
    );
}

#[test]
fn cleanup_step_growth_is_scoped_to_the_objects_durable_boundary() {
    let (_dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    let cleanup_digest = Sha256Digest::of(b"remove one object");
    let mut primary = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant primary"),
        object_id: Some("primary-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: Some(12),
        cleanup_request_digest: Some(cleanup_digest.clone()),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    let mut control = RunCleanup {
        object: CleanupObjectRole::Control,
        plant_step: 9,
        plant_request_digest: Sha256Digest::of(b"plant control"),
        object_id: Some("control-object".parse().unwrap()),
        cleanup_request_digest: Some(Sha256Digest::of(b"remove other object")),
        ..primary.clone()
    };
    store.record_cleanup(&run.id, &primary).unwrap();
    store.record_cleanup(&run.id, &control).unwrap();
    let mut step = RunStep {
        number: 12,
        step: "round.1.C".parse().unwrap(),
        request_digest: Sha256Digest::of(b"remove frozen batch"),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &step).unwrap();

    primary.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(&run.id, &primary).unwrap();
    let primary_flow = Flow {
        step: "C.primary.request".parse().unwrap(),
        flow_id: Some(70),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    };
    step.flows.push(primary_flow.clone());
    store.record_step(&run.id, &step).unwrap();
    primary.instrument_reference = Some("flow:70".parse().unwrap());
    primary.effects = Some(Effect::Observed);
    primary.response_status = Some(204);
    primary.flows.push(primary_flow);
    primary.outcome = CleanupObjectOutcome::Complete;
    store.record_cleanup(&run.id, &primary).unwrap();

    // The still-owed sibling must cross its own in-flight boundary first, but
    // may then extend the open batch after primary has completed.
    control.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(&run.id, &control).unwrap();
    step.flows.push(Flow {
        step: "C.control.request".parse().unwrap(),
        flow_id: Some(71),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    store.record_step(&run.id, &step).unwrap();

    let mut late_primary_retry = step.clone();
    late_primary_retry.flows.push(Flow {
        step: "C.primary.retry".parse().unwrap(),
        flow_id: Some(72),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    assert!(store.record_step(&run.id, &late_primary_retry).is_err());
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET flow_refs=?3
             WHERE run_id=?1 AND number=?2",
                params![
                    run.id.as_str(),
                    step.number.to_string(),
                    json(&late_primary_retry.flows).unwrap()
                ],
            )
            .is_err()
    );
    let mut unsupported = step.clone();
    unsupported.flows.push(Flow {
        step: "C.primary.other".parse().unwrap(),
        flow_id: Some(73),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    assert!(store.record_step(&run.id, &unsupported).is_err());
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET flow_refs=?3
                 WHERE run_id=?1 AND number=?2",
                params![
                    run.id.as_str(),
                    step.number.to_string(),
                    json(&unsupported.flows).unwrap()
                ],
            )
            .is_err()
    );
    let mut inserted_before_control = step.flows.clone();
    inserted_before_control.insert(1, late_primary_retry.flows[2].clone());
    let mut replaced_primary = step.flows.clone();
    replaced_primary[0].flow_id = Some(7);
    let removed_primary = step.flows[1..].to_vec();
    for rewrite in [inserted_before_control, replaced_primary, removed_primary] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_steps SET flow_refs=?3
                     WHERE run_id=?1 AND number=?2",
                    params![
                        run.id.as_str(),
                        step.number.to_string(),
                        json(&rewrite).unwrap()
                    ],
                )
                .is_err()
        );
    }
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET step='round.2.C'
                 WHERE run_id=?1 AND number=?2",
                params![run.id.as_str(), step.number.to_string()],
            )
            .is_err()
    );
    assert_eq!(
        store.recover_run(&run.id).unwrap().steps[0].flows,
        step.flows
    );
    let cleanup = store.recover_cleanup(&run.id).unwrap();
    assert_eq!(cleanup[0].outcome, CleanupObjectOutcome::Complete);
    assert_eq!(cleanup[1].outcome, CleanupObjectOutcome::InFlight);
}

#[test]
fn a_flowless_unknown_step_can_bind_its_exact_first_recovered_flow() {
    let (_dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    let mut step = RunStep {
        number: 1,
        step: "receipt".parse().unwrap(),
        request_digest: artifact().digest,
        flow_id_floor: Some(10),
        instrument_reference: None,
        effects: Some(Effect::Unknown),
        flows: Vec::new(),
    };
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Observed);
    step.flows.push(Flow {
        step: "F0.request".parse().unwrap(),
        flow_id: Some(77),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    store.record_step(&run.id, &step).unwrap();
    let mut late = step.clone();
    late.flows.push(Flow {
        flow_id: Some(78),
        ..late.flows[0].clone()
    });
    assert!(store.record_step(&run.id, &late).is_err());

    let (other, _) = declared_run(&mut store);
    let mismatched = RunStep {
        number: 1,
        step: "receipt".parse().unwrap(),
        request_digest: artifact().digest,
        flow_id_floor: Some(10),
        instrument_reference: Some("flow:88".parse().unwrap()),
        effects: Some(Effect::Unknown),
        flows: Vec::new(),
    };
    store.record_step(&other.id, &mismatched).unwrap();
    assert!(
        store
            .db
            .execute(
                "UPDATE run_steps SET effects='observed', flow_refs=?3
                 WHERE run_id=?1 AND number=?2",
                params![other.id.as_str(), "1", json(&step.flows).unwrap()],
            )
            .is_err()
    );
}

#[test]
fn a_flowless_unknown_cleanup_can_bind_only_its_exact_recovered_flow() {
    for (floor, accepted) in [(10, true), (77, false), (78, false)] {
        let (_dir, mut store) = open();
        let (run, _) = declared_run(&mut store);
        let mut cleanup = RunCleanup {
            round: 1,
            object: CleanupObjectRole::Primary,
            plant_step: 3,
            plant_request_digest: Sha256Digest::of(b"plant primary"),
            object_id: Some("primary-object".parse().unwrap()),
            delete_key: None,
            ownership: CleanupOwnership::Established,
            cleanup_step: Some(12),
            cleanup_request_digest: Some(Sha256Digest::of(b"remove primary")),
            flow_id_floor: Some(floor),
            instrument_reference: None,
            effects: None,
            response_status: None,
            confirm_status: None,
            flows: Vec::new(),
            outcome: CleanupObjectOutcome::Owed,
        };
        store.record_cleanup(&run.id, &cleanup).unwrap();
        let mut step = RunStep {
            number: 12,
            step: "round.1.C".parse().unwrap(),
            request_digest: Sha256Digest::of(b"remove frozen batch"),
            flow_id_floor: Some(floor),
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        };
        store.record_step(&run.id, &step).unwrap();
        cleanup.outcome = CleanupObjectOutcome::InFlight;
        store.record_cleanup(&run.id, &cleanup).unwrap();
        step.instrument_reference = Some("flow:77".parse().unwrap());
        step.effects = Some(Effect::Unknown);
        store.record_step(&run.id, &step).unwrap();
        cleanup.instrument_reference = Some("flow:77".parse().unwrap());
        cleanup.effects = Some(Effect::Unknown);
        cleanup.outcome = CleanupObjectOutcome::Unknown;
        store.record_cleanup(&run.id, &cleanup).unwrap();

        step.effects = Some(Effect::Observed);
        step.flows.push(Flow {
            step: "C.primary.request".parse().unwrap(),
            flow_id: Some(77),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        });
        if !accepted {
            assert!(store.record_step(&run.id, &step).is_err(), "floor={floor}");
            assert!(
                store
                    .db
                    .execute(
                        "UPDATE run_steps SET effects='observed', flow_refs=?3
                     WHERE run_id=?1 AND number=?2",
                        params![
                            run.id.as_str(),
                            step.number.to_string(),
                            json(&step.flows).unwrap()
                        ],
                    )
                    .is_err()
            );
            assert_eq!(
                store.recover_cleanup(&run.id).unwrap()[0].outcome,
                CleanupObjectOutcome::Unknown
            );
            continue;
        }
        store.record_step(&run.id, &step).unwrap();
        cleanup.effects = Some(Effect::Observed);
        cleanup.response_status = Some(204);
        cleanup.flows = step.flows.clone();
        cleanup.outcome = CleanupObjectOutcome::Complete;
        assert_eq!(
            store.record_cleanup(&run.id, &cleanup).unwrap(),
            Cleanup::Complete
        );
    }
}

#[test]
fn reopened_inflight_cleanup_requires_a_flow_strictly_above_its_floor() {
    for (floor, accepted) in [(10, true), (77, false), (78, false)] {
        let (dir, mut store) = open();
        let (run, _) = declared_run(&mut store);
        let mut cleanup = RunCleanup {
            round: 1,
            object: CleanupObjectRole::Primary,
            plant_step: 3,
            plant_request_digest: Sha256Digest::of(b"plant primary"),
            object_id: Some("primary-object".parse().unwrap()),
            delete_key: None,
            ownership: CleanupOwnership::Established,
            cleanup_step: Some(12),
            cleanup_request_digest: Some(Sha256Digest::of(b"remove primary")),
            flow_id_floor: Some(floor),
            instrument_reference: None,
            effects: None,
            response_status: None,
            confirm_status: None,
            flows: Vec::new(),
            outcome: CleanupObjectOutcome::Owed,
        };
        store.record_cleanup(&run.id, &cleanup).unwrap();
        let mut step = RunStep {
            number: 12,
            step: "round.1.C".parse().unwrap(),
            request_digest: Sha256Digest::of(b"remove frozen batch"),
            flow_id_floor: Some(floor),
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        };
        store.record_step(&run.id, &step).unwrap();
        cleanup.outcome = CleanupObjectOutcome::InFlight;
        store.record_cleanup(&run.id, &cleanup).unwrap();
        cleanup.instrument_reference = Some("flow:77".parse().unwrap());
        cleanup.effects = Some(Effect::Observed);
        cleanup.response_status = Some(204);
        store.record_cleanup(&run.id, &cleanup).unwrap();

        drop(store);
        let mut store = Store::open(dir.path().join("state.sqlite3")).unwrap();
        step = store.recover_run(&run.id).unwrap().steps[0].clone();
        step.instrument_reference = Some("flow:77".parse().unwrap());
        step.effects = Some(Effect::Observed);
        step.flows.push(Flow {
            step: "C.primary.request".parse().unwrap(),
            flow_id: Some(77),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        });
        if !accepted {
            assert!(store.record_step(&run.id, &step).is_err(), "floor={floor}");
            assert!(
                store
                    .db
                    .execute(
                        "UPDATE run_steps SET instrument_reference='flow:77',
                             effects='observed', flow_refs=?3
                         WHERE run_id=?1 AND number=?2",
                        params![
                            run.id.as_str(),
                            step.number.to_string(),
                            json(&step.flows).unwrap()
                        ],
                    )
                    .is_err()
            );
            assert_eq!(
                store.recover_cleanup(&run.id).unwrap()[0].outcome,
                CleanupObjectOutcome::InFlight
            );
            continue;
        }
        store.record_step(&run.id, &step).unwrap();
        cleanup = store.recover_cleanup(&run.id).unwrap()[0].clone();
        cleanup.flows = step.flows.clone();
        cleanup.outcome = CleanupObjectOutcome::Complete;
        assert_eq!(
            store.record_cleanup(&run.id, &cleanup).unwrap(),
            Cleanup::Complete
        );
    }
}

fn artifact() -> Artifact {
    Artifact {
        artifact_id: "a1".parse().unwrap(),
        digest: Sha256Digest::of(b"metadata"),
    }
}

fn declared_run(s: &mut Store) -> (Run, u64) {
    let engagement = "local".parse().unwrap();
    let asset = artifact();
    s.append_manifest(&engagement, &asset, &asset.digest)
        .unwrap();
    let run = Run::declare(engagement, asset.digest);
    let revision = s.seed_historical_run_fixture(&run).unwrap();
    (run, revision)
}

fn finalize_run(s: &mut Store, run: &Run, revision: u64) -> Run {
    let mut run = run.clone();
    run.state = RunState::Finalized;
    s.record_run(&run, Some(revision)).unwrap();
    run
}

fn publication_candidate(
    s: &Store,
    index: &VerificationIndex,
    predecessor: Option<&Sha256Digest>,
) -> (Artifact, Vec<u8>) {
    let mut record = crate::canonical::parse(include_bytes!(
        "../../../../fixtures/contracts/scourge-v1/verification-record.json"
    ))
    .unwrap();
    let experiment: String =
        s.db.query_row(
            "SELECT experiment_digest FROM runs WHERE id=?",
            [index.run_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let lead_revision: i64 =
        s.db.query_row(
            "SELECT max(revision) FROM lead_revisions WHERE lead_id=?",
            [index.lead_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    record["record_id"] = serde_json::json!(index.record_id);
    record["engagement"] = serde_json::json!(index.engagement);
    record["sequence"] = serde_json::json!(index.sequence);
    record["prev_record_digest"] =
        predecessor.map_or(serde_json::Value::Null, |digest| serde_json::json!(digest));
    record["lead_id"] = serde_json::json!(index.lead_id);
    record["lead_revision"] = serde_json::json!(lead_revision);
    record["engagement_revision"] = serde_json::json!(1);
    record["run_id"] = serde_json::json!(index.run_id);
    record["experiment_digest"] = serde_json::json!(experiment);
    let bytes = crate::canonical::to_vec(&record).unwrap();
    (
        Artifact {
            artifact_id: index.record.artifact_id.clone(),
            digest: Sha256Digest::of(&bytes),
        },
        bytes,
    )
}

fn pending_cleanup() -> RunCleanup {
    RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant"),
        object_id: None,
        delete_key: None,
        ownership: CleanupOwnership::Pending,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    }
}

#[test]
fn a_verify_cleanup_obligation_is_listed_and_blocks_close_until_accepted_by_name() {
    let (_dir, mut store) = open();
    let (run, _) = declared_run(&mut store);
    store.record_cleanup(&run.id, &pending_cleanup()).unwrap();
    let name = format!("{}/round.1.primary", run.id.as_str());
    let obligations = store.run_obligations(&run.id).unwrap();
    assert_eq!(
        obligations
            .iter()
            .map(CleanupObligation::name)
            .collect::<Vec<_>>(),
        std::slice::from_ref(&name)
    );
    let engagement = run.engagement.clone();
    assert_eq!(
        store
            .close_engagement(&engagement, &BTreeSet::new())
            .unwrap(),
        EngagementClose::Refused {
            unresolved: obligations.clone(),
            unknown_effects: Vec::new(),
        }
    );
    assert!(matches!(
        store
            .close_engagement(&engagement, &BTreeSet::from([name]))
            .unwrap(),
        EngagementClose::Closed { accepted, .. } if accepted == obligations
    ));
}

fn metadata_candidate(
    store: &Store,
    run: &Run,
    lead: &LeadId,
) -> (PublicationIntentV1, Artifact, Vec<u8>) {
    let index = VerificationIndex {
        engagement: run.engagement.clone(),
        sequence: 1,
        record_id: VerificationId::generate(),
        run_id: run.id.clone(),
        lead_id: lead.clone(),
        record: artifact(),
    };
    let (artifact, bytes) = publication_candidate(store, &index, None);
    let intent = PublicationIntentV1 {
        schema: PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: PublicationIntentId::generate(),
        engagement: run.engagement.clone(),
        run_id: run.id.clone(),
        record_id: index.record_id,
        record_digest: artifact.digest.clone(),
        expected_head: store.checkpoint(&run.engagement).unwrap().1,
        state: PublicationState::Pending,
        artifact_id: None,
    };
    (intent, artifact, bytes)
}

#[test]
fn metadata_receipts_cannot_mutate_execution_cleanup_or_publication() {
    use super::request_tests::seed_recoverable_verification;

    for command in ["verify", "other"] {
        let (dir, mut store) = open();
        let scope = RequestScope::new("metadata".parse().unwrap(), "one".parse().unwrap());
        let (lead, _, _) = seed_recoverable_verification(&mut store, &scope);
        let input = Invocation::new(command, serde_json::json!({"lead_id": lead}))
            .normalize()
            .unwrap();
        let mut run = Run::declare(
            scope.engagement.clone(),
            Sha256Digest::of(b"metadata experiment"),
        );
        let accepted = if command == "verify" {
            let before = audit_state(&store);
            assert!(matches!(
                store.declare_request(&scope, &input, &run),
                Err(StoreError::Conflict)
            ));
            assert_eq!(audit_state(&store), before);
            // The verify replay comes from a receipt created before fencing.
            store
                .declare_metadata_fixture(&scope, &input, &run)
                .unwrap()
        } else {
            store.declare_request(&scope, &input, &run).unwrap()
        };
        let (intent, record, bytes) = metadata_candidate(&store, &run, &lead);
        let source = Artifact {
            artifact_id: "art_callers_experiment".parse().unwrap(),
            digest: run.experiment_digest.clone(),
        };
        let keys = BTreeSet::from(["resource:metadata".to_owned()]);
        let pending = pending_cleanup();
        let mut unknown = pending.clone();
        unknown.ownership = CleanupOwnership::Unknown;
        let mut established = pending.clone();
        established.ownership = CleanupOwnership::Established;
        established.object_id = Some("forged-object".parse().unwrap());
        let mut not_created = pending.clone();
        not_created.ownership = CleanupOwnership::NotCreated;
        not_created.outcome = CleanupObjectOutcome::NotRequired;
        let mut step = RunStep {
            number: 3,
            step: "round.1.P".parse().unwrap(),
            request_digest: pending.plant_request_digest.clone(),
            flow_id_floor: None,
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        };
        let mut latest = accepted.receipt;
        for state in [RunState::Declared, RunState::Finalized] {
            if state == RunState::Finalized {
                run.state = state;
                run.flags.push(RunFlag::FailedBeforeStart);
                latest = store.record_run(&run, Some(latest)).unwrap();
            }
            let before = audit_state(&store);
            let mut fabricated = run.clone();
            fabricated.effects = Effect::Unknown;
            fabricated.oracle_result = Some(OracleResult::True);
            fabricated.reproduction = Reproduction::Reproduced;
            fabricated.cleanup = Cleanup::Unknown;
            fabricated.flags.push(RunFlag::ReconciliationRequired);
            let mut bundled = run.clone();
            bundled.steps.push(step.clone());
            let mut aliased = fabricated.clone();
            aliased.id = RunId::generate();
            aliased.state = RunState::Finalized;
            for (operation, refused) in [
                ("claim", store.claim_conflicts(&run.id, &keys).is_err()),
                ("step intent", store.record_step(&run.id, &step).is_err()),
                (
                    "step reconciliation",
                    store.reconcile_recorded_step(&run.id, &step).is_err(),
                ),
                ("rebound receipt", store.record_run(&aliased, None).is_err()),
                (
                    "bundled step",
                    store.record_run(&bundled, Some(latest)).is_err(),
                ),
                (
                    "fabricated summary",
                    store.record_run(&fabricated, Some(latest)).is_err(),
                ),
                (
                    "pending cleanup",
                    store.record_cleanup(&run.id, &pending).is_err(),
                ),
                (
                    "unknown cleanup",
                    store.record_cleanup(&run.id, &unknown).is_err(),
                ),
                (
                    "established cleanup",
                    store.record_cleanup(&run.id, &established).is_err(),
                ),
                (
                    "cleanup reconciliation",
                    store
                        .reconcile_recorded_cleanup(&run.id, &established)
                        .is_err(),
                ),
                (
                    "no cleanup outcome",
                    store.record_cleanup(&run.id, &not_created).is_err(),
                ),
                (
                    "experiment",
                    store.link_experiment(&run.id, &source).is_err(),
                ),
                (
                    "step originals",
                    store.link_step_originals(&run.id, &step).is_err(),
                ),
                (
                    "cleanup originals",
                    store.link_cleanup_originals(&run.id, &established).is_err(),
                ),
                (
                    "standalone staging",
                    store
                        .stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&source))
                        .is_err(),
                ),
                (
                    "acquired staging",
                    store
                        .settle_and_stage_publication_fixture(
                            &accepted,
                            &fabricated,
                            &intent,
                            &bytes,
                            std::slice::from_ref(&source),
                        )
                        .is_err(),
                ),
                (
                    "completion",
                    store
                        .complete_publication_fixture(&intent.intent_id, &record, &bytes)
                        .is_err(),
                ),
            ] {
                assert!(refused, "{command} {state:?}: {operation}");
            }
            step.effects = Some(Effect::Observed);
            assert!(store.record_step(&run.id, &step).is_err());
            step.effects = None;
            assert_eq!(store.record_run(&run, Some(latest)).unwrap(), latest);
            store.release_unstarted_conflicts(&run.id).unwrap();
            let replay = store.declare_request(&scope, &input, &run).unwrap();
            assert_eq!(replay.receipt, accepted.receipt);
            assert_eq!(replay.run, run);
            assert_eq!(audit_state(&store), before);
            assert!(store.recover_cleanup(&run.id).unwrap().is_empty());
            assert!(!store.conflicts_held(&run.id).unwrap());
            assert!(
                store
                    .publication_for_reconciliation(&run.id)
                    .unwrap()
                    .is_empty()
            );
            let counts: (i64, i64, i64) = store
                .db
                .query_row(
                    "SELECT (SELECT count(*) FROM publication_intents),
                        (SELECT count(*) FROM publication_candidates),
                        (SELECT count(*) FROM verifications)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(counts, (0, 0, 0));
            assert_eq!(
                store.checkpoint(&scope.engagement).unwrap().1,
                intent.expected_head
            );
            let status = super::read::entry_snapshot(&store.db, &scope.engagement).unwrap();
            // Attention derives effects as list and show do (bn-23ed): no
            // capture handle was retained, so the evidence is untrusted and
            // the run's effects are unknown, whatever its stored column says.
            let listed = super::read::ReadStore::open(&dir.path().join("state.sqlite3"))
                .unwrap()
                .snapshot(|snapshot| {
                    let scope = snapshot.scope(scope.engagement.clone())?;
                    Ok(scope.runs(None, 10, 0)?[0].effects)
                })
                .unwrap();
            assert_eq!(listed, Effect::Unknown);
            assert_eq!(status.run_attention.unknown_effects, [run.id.clone()]);
            assert!(status.run_attention.owed_cleanup.is_empty());
            assert_eq!(status.attention_runs, 1);
            assert_eq!(
                status.attention.map(|attention| attention.reason),
                Some(entry::AttentionReason::UnknownEffects)
            );
        }

        // Re-open a pending candidate retained from before the fallback was
        // fenced. Visibility alone must never grant authority to resume it.
        store
            .db
            .execute(
                "INSERT INTO publication_intents
             (id, engagement_id, run_id, record_id, record_digest, expected_sequence,
              expected_digest, state, artifact_id, candidate_required)
             VALUES (?, ?, ?, ?, ?, 0, NULL, 'pending', NULL, 1)",
                params![
                    intent.intent_id.as_str(),
                    intent.engagement.as_str(),
                    run.id.as_str(),
                    intent.record_id.as_str(),
                    intent.record_digest.as_str()
                ],
            )
            .unwrap();
        store.db.execute(
            "INSERT INTO publication_candidates (intent_id, record_bytes, inputs) VALUES (?, ?, ?)",
            params![intent.intent_id.as_str(), bytes, encode_publication_inputs(std::slice::from_ref(&source)).unwrap()],
        ).unwrap();
        let before = audit_state(&store);
        assert_eq!(store.publication(&run.id).unwrap().as_ref(), Some(&intent));
        assert!(matches!(
            store.publication_for_reconciliation(&run.id),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&source)),
            Err(StoreError::Conflict)
        ));
        assert!(matches!(
            store.complete_publication_fixture(&intent.intent_id, &record, &bytes),
            Err(StoreError::Conflict)
        ));
        assert_eq!(store.publication(&run.id).unwrap().as_ref(), Some(&intent));
        assert_eq!(
            store.checkpoint(&scope.engagement).unwrap().1,
            intent.expected_head
        );
        assert_eq!(audit_state(&store), before);
    }
}

#[test]
fn fenced_cleanup_can_reserve_before_plant_but_requires_observed_plant_for_authority() {
    use super::request_tests::{
        admit_verification, seed_recoverable_verification, verification_claim, verification_run,
    };
    let (_dir, mut store) = open();
    let scope = RequestScope::new("cleanup".parse().unwrap(), "one".parse().unwrap());
    let (lead, manifest, manifest_artifact) = seed_recoverable_verification(&mut store, &scope);
    let claim = verification_claim(&lead, &manifest);
    let run = verification_run(&scope.engagement, &claim, &manifest);
    let input = Invocation::new("verify", serde_json::json!({"lead_id": lead}))
        .normalize()
        .unwrap();
    admit_verification(
        &mut store,
        &scope,
        &input,
        &run,
        &claim,
        &manifest,
        &manifest_artifact,
    )
    .unwrap();
    let pending = pending_cleanup();
    assert!(matches!(
        store.record_cleanup(&run.id, &pending),
        Err(StoreError::Conflict)
    ));
    store
        .claim_conflicts(&run.id, &BTreeSet::from(["resource:cleanup".to_owned()]))
        .unwrap();
    assert_eq!(
        store.record_cleanup(&run.id, &pending).unwrap(),
        Cleanup::Unknown
    );
    let mut established = pending.clone();
    established.ownership = CleanupOwnership::Established;
    established.object_id = Some("selected-object".parse().unwrap());
    let before = audit_state(&store);
    assert!(matches!(
        store.record_cleanup(&run.id, &established),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), before);
    let mut plant = RunStep {
        number: 3,
        step: "round.1.P".parse().unwrap(),
        request_digest: pending.plant_request_digest.clone(),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &plant).unwrap();
    assert!(matches!(
        store.record_cleanup(&run.id, &established),
        Err(StoreError::Conflict)
    ));
    plant.effects = Some(Effect::Observed);
    store.record_step(&run.id, &plant).unwrap();
    let mut wrong = established.clone();
    wrong.plant_request_digest = Sha256Digest::of(b"other plant");
    assert!(matches!(
        store.record_cleanup(&run.id, &wrong),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        store.record_cleanup(&run.id, &established).unwrap(),
        Cleanup::Unknown
    );
    assert_eq!(store.recover_cleanup(&run.id).unwrap(), [established]);
}

#[test]
fn a_linked_unkeyed_import_reserves_its_request_key_against_fresh_acceptance() {
    use super::request_tests::{
        admit_verification, seed_recoverable_verification, verification_claim, verification_run,
    };
    let (_dir, mut store) = open();
    let scope = RequestScope::new("reserved-key".parse().unwrap(), "one".parse().unwrap());
    let (lead, manifest, manifest_artifact) = seed_recoverable_verification(&mut store, &scope);
    let claim = verification_claim(&lead, &manifest);
    let mut imported = verification_run(&scope.engagement, &claim, &manifest);
    imported.state = RunState::Finalized;
    store.seed_historical_run_fixture(&imported).unwrap();
    let (intent, artifact, bytes) = metadata_candidate(&store, &imported, &lead);
    store
        .stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&artifact))
        .unwrap();
    store
        .complete_publication_fixture(&intent.intent_id, &artifact, &bytes)
        .unwrap();
    let before = (
        audit_state(&store),
        store.checkpoint(&scope.engagement).unwrap(),
    );

    let mut alias = verification_run(&scope.engagement, &claim, &manifest);
    alias.request_key = imported.request_key.clone();
    let metadata = Invocation::new("other", serde_json::json!({}))
        .normalize()
        .unwrap();
    assert!(matches!(
        store.declare_request(&scope, &metadata, &alias),
        Err(StoreError::Conflict)
    ));
    let verify = Invocation::new("verify", serde_json::json!({"lead_id": lead}))
        .normalize()
        .unwrap();
    assert!(matches!(
        admit_verification(
            &mut store,
            &scope,
            &verify,
            &alias,
            &claim,
            &manifest,
            &manifest_artifact
        ),
        Err(crate::preflight::PreflightError::Store(
            StoreError::Conflict
        ))
    ));
    assert!(
        store
            .find_request(&scope, &alias.request_key)
            .unwrap()
            .is_none()
    );
    assert_eq!(store.recover_run(&imported.id).unwrap(), imported);
    assert_eq!(
        (
            audit_state(&store),
            store.checkpoint(&scope.engagement).unwrap()
        ),
        before
    );
}

fn publish_test_record(
    store: &mut Store,
    run: &Run,
    lead: &LeadRevision,
    artifact_id: &str,
) -> PublicationReceipt {
    let (intent, index, bytes) = stage_test_record(store, run, lead, artifact_id);
    store
        .complete_publication_fixture(&intent.intent_id, &index.record, &bytes)
        .unwrap()
}

fn stage_test_record(
    store: &mut Store,
    run: &Run,
    lead: &LeadRevision,
    artifact_id: &str,
) -> (PublicationIntentV1, VerificationIndex, Vec<u8>) {
    let head = store.checkpoint(&run.engagement).unwrap().1;
    let mut index = VerificationIndex {
        engagement: run.engagement.clone(),
        sequence: head.sequence + 1,
        record_id: VerificationId::generate(),
        run_id: run.id.clone(),
        lead_id: lead.lead_id.clone(),
        record: Artifact {
            artifact_id: artifact_id.parse().unwrap(),
            digest: Sha256Digest::of(b"placeholder"),
        },
    };
    let (record, bytes) = publication_candidate(store, &index, head.record_digest.as_ref());
    index.record = record;
    let intent = PublicationIntentV1 {
        schema: crate::wire::PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: PublicationIntentId::generate(),
        engagement: run.engagement.clone(),
        run_id: run.id.clone(),
        record_id: index.record_id.clone(),
        record_digest: index.record.digest.clone(),
        expected_head: head,
        state: crate::wire::PublicationState::Pending,
        artifact_id: None,
    };
    store
        .stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&artifact()))
        .unwrap();
    (intent, index, bytes)
}

fn audit_state(s: &Store) -> (u64, i64) {
    (
        s.revision().unwrap(),
        s.db.query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap(),
    )
}

struct AcquiredPublication {
    acceptance: RunAcceptance,
    run: Run,
    intent: PublicationIntentV1,
    record: VerificationV1,
    inputs: Vec<Artifact>,
}

impl AcquiredPublication {
    fn stage(&self, store: &mut Store) -> Result<u64> {
        let bytes = crate::wire::to_vec(&self.record).unwrap();
        let mut intent = self.intent.clone();
        intent.record_digest = Sha256Digest::of(&bytes);
        store.settle_and_stage_publication_fixture(
            &self.acceptance,
            &self.run,
            &intent,
            &bytes,
            &self.inputs,
        )
    }
}

fn acquired_publication(store: &mut Store, effect: Effect) -> AcquiredPublication {
    acquired_publication_with_cleanup(store, effect, false)
}

fn acquired_publication_with_cleanup(
    store: &mut Store,
    effect: Effect,
    leave_cleanup_pending: bool,
) -> AcquiredPublication {
    use super::request_tests::{
        admit_verification, verification_claim, verification_lead_revision, verification_run,
    };

    let asset = artifact();
    let engagement = "local".parse().unwrap();
    let draft = crate::engagement::EngagementDraft::parse_toml(include_bytes!(
        "../../../../fixtures/target/schema-examples/engagement.toml"
    ))
    .unwrap();
    let pass_ref = draft.settings().pass_ref.clone();
    let manifest = draft
        .accept(crate::engagement::PassPin {
            reference: &pass_ref,
            digest: &asset.digest,
        })
        .unwrap();
    let manifest_artifact = Artifact {
        artifact_id: "art_manifest".parse().unwrap(),
        digest: manifest.digest().clone(),
    };
    store
        .append_manifest(&engagement, &manifest_artifact, manifest.pass_digest())
        .unwrap();
    let lead_id = LeadId::generate();
    let lead = verification_lead_revision(&lead_id, 1, "acquired publication", &manifest);
    store.append_lead_revision(&engagement, &lead).unwrap();
    let input = Invocation::new(
        "verify",
        serde_json::json!({"lead_id": lead.lead_id, "lead_revision": 1, "rounds": 1}),
    )
    .normalize()
    .unwrap();
    let claim = verification_claim(&lead.lead_id, &manifest);
    let run = verification_run(&engagement, &claim, &manifest);
    let asset = Artifact {
        digest: run.experiment_digest.clone(),
        ..asset
    };
    let scope = RequestScope::new(engagement, "primary".parse().unwrap());
    let acceptance = admit_verification(
        store,
        &scope,
        &input,
        &run,
        &claim,
        &manifest,
        &manifest_artifact,
    )
    .unwrap();
    store
        .claim_conflicts(
            &run.id,
            &BTreeSet::from(["resource:publication".to_owned()]),
        )
        .unwrap();
    store.link_experiment(&run.id, &asset).unwrap();
    let (_, expected_head) = store.checkpoint(&run.engagement).unwrap();
    let index = VerificationIndex {
        engagement: run.engagement.clone(),
        sequence: 1,
        record_id: VerificationId::generate(),
        run_id: run.id.clone(),
        lead_id: lead.lead_id,
        record: asset.clone(),
    };
    let (_, bytes) = publication_candidate(store, &index, None);
    let mut record: VerificationV1 = crate::wire::from_slice(&bytes).unwrap();
    record.lead_revision = acceptance.lead_revision.unwrap();
    record.cleanup = if leave_cleanup_pending {
        let mut cleanup = pending_cleanup();
        cleanup.plant_request_digest = asset.digest.clone();
        store.record_cleanup(&run.id, &cleanup).unwrap()
    } else {
        Cleanup::NotRequired
    };
    let flow = record.rounds[0].flows[0].clone();
    for (index, contract) in crate::rounds::RoundFlow::REQUIRED.into_iter().enumerate() {
        let mut step = RunStep {
            number: index as u64 + 1,
            step: format!("round.1.{}", contract.as_str()).try_into().unwrap(),
            request_digest: asset.digest.clone(),
            flow_id_floor: Some(0),
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        };
        store.record_step(&run.id, &step).unwrap();
        if contract == crate::rounds::RoundFlow::F2 {
            step.flows.push(Flow {
                original: None,
                decoder: None,
                ..flow.clone()
            });
            step.effects = Some(effect);
            store.record_step(&run.id, &step).unwrap();
            step.flows[0].original = flow.original.clone();
            store.link_step_originals(&run.id, &step).unwrap();
        } else {
            step.effects = Some(Effect::None);
            store.record_step(&run.id, &step).unwrap();
        }
    }
    let bytes = crate::wire::to_vec(&record).unwrap();
    let run = store.recover_run(&run.id).unwrap();
    let intent = PublicationIntentV1 {
        schema: PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: PublicationIntentId::generate(),
        engagement: run.engagement.clone(),
        run_id: run.id.clone(),
        record_id: record.record_id.clone(),
        record_digest: Sha256Digest::of(&bytes),
        expected_head,
        state: PublicationState::Pending,
        artifact_id: None,
    };
    let inputs = record.lineage_inputs(&asset).unwrap();
    AcquiredPublication {
        acceptance,
        run,
        intent,
        record,
        inputs,
    }
}

#[test]
fn settle_and_stage_publication_recovers_one_intent_and_link() {
    let (dir, mut store) = open();
    let acquisition = acquired_publication(&mut store, Effect::Observed);
    let (run, intent) = (&acquisition.run, &acquisition.intent);
    assert_eq!(run.state, RunState::Declared);
    assert!(store.conflicts_held(&run.id).unwrap());
    let previous = audit_state(&store);
    let staged_revision = acquisition.stage(&mut store).unwrap();
    assert_eq!(staged_revision, previous.0 + 2);
    drop(store);

    let mut reopened = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let settled = reopened.recover_run(&run.id).unwrap();
    assert_eq!(settled.state, RunState::Finalized);
    assert_eq!(settled.oracle_result, Some(acquisition.record.result));
    assert_eq!(settled.reproduction, acquisition.record.reproduction);
    assert_eq!(settled.cleanup, acquisition.record.cleanup);
    assert_eq!(settled.effects, acquisition.record.effects);
    assert_eq!(settled.steps, run.steps);
    assert!(!reopened.conflicts_held(&run.id).unwrap());
    assert!(matches!(
        reopened.record_run(run, Some(acquisition.acceptance.receipt)),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        reopened.publication(&run.id).unwrap().as_ref(),
        Some(intent)
    );
    assert_eq!(reopened.checkpoint(&run.engagement).unwrap().1.sequence, 0);

    let staged = reopened.staged_publication(intent).unwrap().unwrap();
    assert_eq!(staged.inputs, acquisition.inputs);
    let artifact = Artifact {
        artifact_id: "art_acquired_record".parse().unwrap(),
        digest: intent.record_digest.clone(),
    };
    let linked = reopened
        .complete_publication_fixture(&intent.intent_id, &artifact, &staged.record_bytes)
        .unwrap();
    let after = audit_state(&reopened);
    assert_eq!(acquisition.stage(&mut reopened).unwrap(), staged_revision);
    assert_eq!(
        reopened
            .complete_publication_fixture(&intent.intent_id, &artifact, &staged.record_bytes)
            .unwrap(),
        linked
    );
    assert_eq!(after, (staged_revision + 1, previous.1 + 3));
    assert_eq!(audit_state(&reopened), after);
    assert_eq!(reopened.checkpoint(&run.engagement).unwrap().1.sequence, 1);
}

#[test]
fn pending_publication_keeps_its_snapshot_after_cleanup_advances() {
    let (dir, mut store) = open();
    let acquisition = acquired_publication_with_cleanup(&mut store, Effect::Observed, true);
    let intent = &acquisition.intent;
    let run = &intent.run_id;
    assert_eq!(acquisition.record.cleanup, Cleanup::Unknown);
    let staged_revision = acquisition.stage(&mut store).unwrap();
    let mut cleanup = store.recover_cleanup(run).unwrap().remove(0);
    cleanup.ownership = CleanupOwnership::NotCreated;
    cleanup.outcome = CleanupObjectOutcome::NotRequired;
    assert_eq!(
        store.reconcile_recorded_cleanup(run, &cleanup).unwrap(),
        Cleanup::NotRequired
    );
    drop(store);
    let mut reopened = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert_eq!(acquisition.stage(&mut reopened).unwrap(), staged_revision);
    assert_eq!(
        reopened.publication_for_reconciliation(run).unwrap().last(),
        Some(intent)
    );
    let staged = reopened.staged_publication(intent).unwrap().unwrap();
    let artifact = Artifact {
        artifact_id: "art_snapshot_cleanup".parse().unwrap(),
        digest: intent.record_digest.clone(),
    };
    reopened
        .complete_publication_fixture(&intent.intent_id, &artifact, &staged.record_bytes)
        .unwrap();
    assert_eq!(
        reopened.recover_run(run).unwrap().cleanup,
        Cleanup::NotRequired
    );
    assert_eq!(reopened.recover_cleanup(run).unwrap(), [cleanup]);
    assert_eq!(
        decode_publication_record(intent, &staged.record_bytes)
            .unwrap()
            .cleanup,
        Cleanup::Unknown
    );
}

#[test]
fn only_the_acquired_candidate_may_replace_a_superseded_intent() {
    for (generic, unrelated) in [(false, false), (false, true), (true, false), (true, true)] {
        let (_dir, mut store) = open();
        let mut acquisition = acquired_publication(&mut store, Effect::Observed);
        acquisition.stage(&mut store).unwrap();
        let old = acquisition.intent.clone();
        let old_bytes = crate::wire::to_vec(&acquisition.record).unwrap();
        let artifact = Artifact {
            artifact_id: "art_old_intent".parse().unwrap(),
            digest: old.record_digest.clone(),
        };
        let mut other = Run::declare(old.engagement.clone(), Sha256Digest::of(b"unkeyed head"));
        other.state = RunState::Finalized;
        store.seed_historical_run_fixture(&other).unwrap();
        let (head_intent, head_artifact, head_bytes) =
            metadata_candidate(&store, &other, &acquisition.record.lead_id);
        store
            .stage_publication_fixture(
                &head_intent,
                &head_bytes,
                std::slice::from_ref(&head_artifact),
            )
            .unwrap();
        store
            .complete_publication_fixture(&head_intent.intent_id, &head_artifact, &head_bytes)
            .unwrap();
        assert!(matches!(
            store.complete_publication_fixture(&old.intent_id, &artifact, &old_bytes),
            Err(StoreError::HeadMoved)
        ));

        let head = store.checkpoint(&old.engagement).unwrap().1;
        acquisition.record.record_id = VerificationId::generate();
        acquisition.record.run_nonce = acquisition
            .record
            .record_id
            .as_str()
            .strip_prefix("V-")
            .unwrap()
            .parse()
            .unwrap();
        acquisition.record.sequence = head.sequence + 1;
        acquisition.record.prev_record_digest = head.record_digest.clone();
        acquisition.intent.intent_id = PublicationIntentId::generate();
        acquisition.intent.record_id = acquisition.record.record_id.clone();
        acquisition.intent.expected_head = head.clone();
        if unrelated {
            acquisition
                .record
                .limitations
                .push("unrelated candidate".parse().unwrap());
        }
        let bytes = crate::wire::to_vec(&acquisition.record).unwrap();
        acquisition.intent.record_digest = Sha256Digest::of(&bytes);
        let intent = &acquisition.intent;
        if unrelated && !generic {
            let before = audit_state(&store);
            assert!(matches!(
                acquisition.stage(&mut store),
                Err(StoreError::Conflict)
            ));
            assert!(store.publication(&intent.run_id).unwrap().is_none());
            assert_eq!(audit_state(&store), before);
            continue;
        }
        if generic {
            // The predecessor emitted a generic stage audit even for an
            // acquired rebuild. Direct completion cannot tell this apart
            // from its standalone fallback.
            let tx = store.db.transaction().unwrap();
            tx.execute(
                "INSERT INTO publication_intents (id, engagement_id, run_id, record_id, record_digest,
                 expected_sequence, expected_digest, state, artifact_id, candidate_required)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, 1)",
                params![
                    intent.intent_id.as_str(), intent.engagement.as_str(), intent.run_id.as_str(),
                    intent.record_id.as_str(), intent.record_digest.as_str(), integer(head.sequence).unwrap(),
                    head.record_digest.as_ref().map(Sha256Digest::as_str),
                ],
            ).unwrap();
            tx.execute(
                "INSERT INTO publication_candidates (intent_id, record_bytes, inputs) VALUES (?, ?, ?)",
                params![intent.intent_id.as_str(), bytes, encode_publication_inputs(&acquisition.inputs).unwrap()],
            ).unwrap();
            commit(tx, PUBLICATION_INTENT, intent.intent_id.as_str()).unwrap();
        } else {
            acquisition.stage(&mut store).unwrap();
            assert_eq!(
                store
                    .publication_for_reconciliation(&intent.run_id)
                    .unwrap()
                    .last(),
                Some(intent)
            );
        }
        let before = audit_state(&store);
        let artifact = Artifact {
            artifact_id: "art_replacement".parse().unwrap(),
            digest: intent.record_digest.clone(),
        };
        let result = store.complete_publication_fixture(&intent.intent_id, &artifact, &bytes);
        if generic {
            assert!(matches!(result, Err(StoreError::Conflict)));
            assert!(matches!(
                store.publication_for_reconciliation(&intent.run_id),
                Err(StoreError::Conflict)
            ));
            assert_eq!(store.checkpoint(&intent.engagement).unwrap().1, head);
            assert_eq!(audit_state(&store), before);
        } else {
            assert_eq!(result.unwrap().index.sequence, 2);
            assert_eq!(store.checkpoint(&intent.engagement).unwrap().1.sequence, 2);
        }
    }
}

#[test]
fn settle_and_stage_publication_refuses_stale_or_mismatched_material() {
    let (_dir, mut store) = open();
    let mut acquisition = acquired_publication(&mut store, Effect::Observed);
    let before = audit_state(&store);
    let receipt = acquisition.acceptance.receipt;
    acquisition.acceptance.receipt += 1;
    assert!(matches!(
        acquisition.stage(&mut store),
        Err(StoreError::Conflict)
    ));
    acquisition.acceptance.receipt = receipt;
    acquisition.record.lead_revision += 1;
    assert!(matches!(
        acquisition.stage(&mut store),
        Err(StoreError::Conflict)
    ));
    acquisition.record.lead_revision -= 1;
    acquisition.record.record_id = VerificationId::generate();
    assert!(matches!(
        acquisition.stage(&mut store),
        Err(StoreError::Integrity)
    ));
    acquisition.record.record_id = acquisition.intent.record_id.clone();
    assert_eq!(audit_state(&store), before);
    assert_eq!(
        store.recover_run(&acquisition.run.id).unwrap(),
        acquisition.run
    );
    assert!(store.publication(&acquisition.run.id).unwrap().is_none());
    assert!(store.conflicts_held(&acquisition.run.id).unwrap());

    // An intervening metadata CAS invalidates the original receipt even
    // when the current snapshot still has identical fields and steps.
    store.record_run(&acquisition.run, Some(receipt)).unwrap();
    let before = audit_state(&store);
    assert!(matches!(
        acquisition.stage(&mut store),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), before);
    assert_eq!(
        store.recover_run(&acquisition.run.id).unwrap(),
        acquisition.run
    );
    assert!(store.publication(&acquisition.run.id).unwrap().is_none());
    assert!(store.conflicts_held(&acquisition.run.id).unwrap());
}

#[test]
fn settle_and_stage_publication_refuses_unknown_step_effects() {
    let (_dir, mut store) = open();
    let acquisition = acquired_publication(&mut store, Effect::Unknown);
    let before = audit_state(&store);
    assert!(matches!(
        acquisition.stage(&mut store),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), before);
    assert_eq!(
        store.recover_run(&acquisition.run.id).unwrap(),
        acquisition.run
    );
    assert!(store.publication(&acquisition.run.id).unwrap().is_none());
    assert!(store.conflicts_held(&acquisition.run.id).unwrap());
}

#[test]
fn settle_and_stage_publication_requires_exact_ordered_record_lineage() {
    let (_dir, mut store) = open();
    let mut acquisition = acquired_publication(&mut store, Effect::Observed);
    let expected = acquisition.inputs.clone();
    assert_eq!(
        expected
            .iter()
            .map(|artifact| artifact.artifact_id.as_str())
            .collect::<Vec<_>>(),
        [
            "pass-after",
            "plan",
            "debit",
            "flow-index",
            "edit-surface-end",
            "edit-surface-start",
            "flow-17",
            "flow-16",
            "a1",
        ]
    );
    let mut extra = expected.clone();
    extra.push(Artifact {
        artifact_id: "unlinked".parse().unwrap(),
        digest: Sha256Digest::of(b"unlinked"),
    });
    let mut missing_edit_surface = expected.clone();
    missing_edit_surface.remove(4);
    let mut duplicate = expected.clone();
    duplicate.push(expected[1].clone());
    let mut swapped_digest = expected.clone();
    swapped_digest[0].digest = expected[1].digest.clone();
    let mut substituted_artifact_id = expected.clone();
    substituted_artifact_id[8].artifact_id = "different-experiment".parse().unwrap();
    let mut reordered = expected.clone();
    reordered.swap(0, 1);

    let before = audit_state(&store);
    let checkpoint = store.checkpoint(&acquisition.run.engagement).unwrap();
    for (reason, wrong) in [
        ("extra input", extra),
        ("omitted edit-surface input", missing_edit_surface),
        ("duplicate input", duplicate),
        ("swapped accounting digest", swapped_digest),
        (
            "substituted experiment artifact identity",
            substituted_artifact_id,
        ),
        ("reordered inputs", reordered),
    ] {
        acquisition.inputs = wrong;
        assert!(
            matches!(
                acquisition.stage(&mut store),
                Err(StoreError::Conflict | StoreError::Integrity)
            ),
            "{reason} must be refused"
        );
        assert_eq!(audit_state(&store), before, "{reason}");
        assert_eq!(
            store.recover_run(&acquisition.run.id).unwrap(),
            acquisition.run,
            "{reason}"
        );
        assert!(
            store.conflicts_held(&acquisition.run.id).unwrap(),
            "{reason}"
        );
        assert!(
            store.publication(&acquisition.run.id).unwrap().is_none(),
            "{reason}"
        );
        assert!(
            matches!(
                store.staged_publication(&acquisition.intent),
                Err(StoreError::SelectorNotFound)
            ),
            "{reason}"
        );
        assert_eq!(
            store.checkpoint(&acquisition.run.engagement).unwrap(),
            checkpoint,
            "{reason}"
        );
    }

    acquisition.inputs = expected;
    assert!(acquisition.stage(&mut store).is_ok());
}

#[test]
fn stale_writer_cannot_overwrite_run_outcomes_or_clear_a_finalized_run() {
    let (dir, mut writer) = open();
    let mut other = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let (original, declared) = declared_run(&mut writer);
    let mut finalized = original.clone();
    finalized.state = RunState::Finalized;
    finalized.flags.push(RunFlag::ReconciliationRequired);
    finalized.effects = Effect::Unknown;
    finalized.cleanup = Cleanup::Failed;
    let latest = writer.record_run(&finalized, Some(declared)).unwrap();
    let before = audit_state(&other);
    for revision in [None, Some(declared)] {
        assert!(matches!(
            other.record_run(&original, revision),
            Err(StoreError::Conflict)
        ));
    }
    // A stale update at the same state is still stale: flags/effects/cleanup
    // can change while the run remains finalized.
    let mut resolved = finalized.clone();
    resolved.cleanup = Cleanup::Complete;
    assert!(matches!(
        other.record_run(&resolved, Some(declared)),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&writer), before);
    let stored: (String, String, String, String) = other
        .db
        .query_row(
            "SELECT state,flags,effects,cleanup FROM runs WHERE id=?",
            [original.id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        stored,
        (
            "finalized".into(),
            r#"["reconciliation_required"]"#.into(),
            "unknown".into(),
            "failed".into()
        )
    );
    assert_eq!(
        other.record_run(&resolved, Some(latest)).unwrap(),
        latest + 1
    );
}

#[test]
fn acquired_step_receipts_survive_stale_and_conflicting_writes_through_both_paths() {
    let (_dir, mut s) = open();
    let (run, declared) = declared_run(&mut s);
    let pending = RunStep {
        number: 1,
        step: "receipt".parse().unwrap(),
        request_digest: artifact().digest,
        flow_id_floor: Some(7),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };
    s.record_step(&run.id, &pending).unwrap();
    let mut prelinked = pending.clone();
    prelinked.flows.push(
        serde_json::from_value(serde_json::json!({
            "step": "receipt", "flow_id": 8, "original": artifact(),
            "completeness": "complete", "decoder": null
        }))
        .unwrap(),
    );
    assert!(s.record_step(&run.id, &prelinked).is_err());
    let mut acquired = pending.clone();
    acquired.instrument_reference = Some("local-receipt".parse().unwrap());
    acquired.effects = Some(Effect::Observed);
    acquired.flows.push(serde_json::from_value(serde_json::json!({
        "step": "receipt", "flow_id": 8, "original": null, "completeness": "complete", "decoder": null
    })).unwrap());
    s.record_step(&run.id, &acquired).unwrap();
    let mut open_non_cleanup = RunStep {
        number: 2,
        step: "receipt.open".parse().unwrap(),
        request_digest: artifact().digest,
        flow_id_floor: Some(7),
        instrument_reference: None,
        effects: None,
        flows: acquired.flows.clone(),
    };
    s.record_step(&run.id, &open_non_cleanup).unwrap();
    open_non_cleanup.flows.push(
        serde_json::from_value(serde_json::json!({
            "step": "receipt", "flow_id": 9, "original": null,
            "completeness": "complete", "decoder": null
        }))
        .unwrap(),
    );
    assert!(s.record_step(&run.id, &open_non_cleanup).is_err());
    let before = audit_state(&s);
    let mut appended_after_settlement = acquired.clone();
    appended_after_settlement.flows.push(
        serde_json::from_value(serde_json::json!({
            "step": "receipt", "flow_id": 9, "original": artifact(),
            "completeness": "complete", "decoder": null
        }))
        .unwrap(),
    );
    assert!(s.record_step(&run.id, &appended_after_settlement).is_err());
    appended_after_settlement.flows[1].original = None;
    assert!(s.record_step(&run.id, &appended_after_settlement).is_err());
    let mut changed_reference = acquired.clone();
    changed_reference.instrument_reference = Some("other".parse().unwrap());
    let mut changed_effect = acquired.clone();
    changed_effect.effects = Some(Effect::None);
    let mut changed_flow = acquired.clone();
    changed_flow.flows[0].flow_id = Some(9);
    for conflict in [pending, changed_reference, changed_effect, changed_flow] {
        assert!(matches!(
            s.record_step(&run.id, &conflict),
            Err(StoreError::Conflict)
        ));
        let mut bundled = run.clone();
        bundled.cleanup = Cleanup::Failed;
        bundled.steps.push(conflict);
        assert!(matches!(
            s.record_run(&bundled, Some(declared)),
            Err(StoreError::Conflict)
        ));
        assert_eq!(audit_state(&s), before);
    }
    let receipt: (String,String,String,String) = s.db.query_row(
        "SELECT instrument_reference,s.effects,flow_refs,cleanup FROM run_steps s JOIN runs r ON r.id=s.run_id
         WHERE run_id=? AND number='1'", [run.id.as_str()],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
    ).unwrap();
    assert_eq!(
        receipt,
        (
            "local-receipt".into(),
            "observed".into(),
            json(&acquired.flows).unwrap(),
            "not_required".into()
        )
    );
}

#[test]
fn unknown_effects_can_settle_once_through_either_write_path() {
    for bundled in [false, true] {
        for (outcome, contrary) in [
            (Effect::Observed, Effect::None),
            (Effect::None, Effect::Observed),
        ] {
            let (_dir, mut store) = open();
            let (run, declared) = declared_run(&mut store);
            let mut step = RunStep {
                number: 1,
                step: "receipt".parse().unwrap(),
                request_digest: artifact().digest,
                flow_id_floor: Some(7),
                instrument_reference: Some("bound-receipt".parse().unwrap()),
                effects: Some(Effect::Unknown),
                flows: vec![],
            };
            store.record_step(&run.id, &step).unwrap();
            let write = |store: &mut Store, step: &RunStep, run_revision| {
                if bundled {
                    let mut update = run.clone();
                    update.steps.push(step.clone());
                    store.record_run(&update, Some(run_revision))
                } else {
                    store.record_step(&run.id, step)
                }
            };
            let before = audit_state(&store);
            step.effects = Some(outcome);
            let mut other_receipt = step.clone();
            other_receipt.instrument_reference = Some("other".parse().unwrap());
            assert!(matches!(
                write(&mut store, &other_receipt, declared),
                Err(StoreError::Conflict)
            ));
            assert_eq!(audit_state(&store), before);

            let committed = write(&mut store, &step, declared).unwrap();
            assert_eq!(committed, before.0 + 1);
            let settled = (committed, before.1 + 1);
            assert_eq!(audit_state(&store), settled);
            for invalid in [None, Some(Effect::Unknown), Some(contrary)] {
                step.effects = invalid;
                assert!(matches!(
                    write(&mut store, &step, committed),
                    Err(StoreError::Conflict)
                ));
                assert_eq!(audit_state(&store), settled);
            }
            let (reference, stored, operation): (String, String, String) = store
                .db
                .query_row(
                    "SELECT instrument_reference, effects, operation FROM run_steps, audit_events
                 WHERE run_id=? AND number='1' AND revision=?",
                    params![run.id.as_str(), integer(committed).unwrap()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(reference, "bound-receipt");
            assert_eq!(stored, tag(outcome).unwrap());
            assert_eq!(operation, if bundled { "run.record" } else { "run.step" });
        }
    }
}

#[test]
fn publication_retry_returns_original_receipt_after_reopen_and_later_head_advance() {
    let (dir, mut s) = open();
    let (run, declared) = declared_run(&mut s);
    let run = finalize_run(&mut s, &run, declared);
    let engagement = run.engagement.clone();
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "local".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    s.append_lead_revision(&engagement, &lead).unwrap();
    let mut first = None;
    for sequence in [1, 2] {
        let run_id = if sequence == 1 {
            run.id.clone()
        } else {
            let next = Run::declare(engagement.clone(), artifact().digest);
            let revision = s.seed_historical_run_fixture(&next).unwrap();
            finalize_run(&mut s, &next, revision).id
        };
        let expected_head = s.checkpoint(&engagement).unwrap().1;
        let mut index = VerificationIndex {
            engagement: engagement.clone(),
            sequence,
            record_id: VerificationId::generate(),
            run_id,
            lead_id: lead.lead_id.clone(),
            record: Artifact {
                artifact_id: format!("a{sequence}").parse().unwrap(),
                digest: Sha256Digest::of(b"placeholder"),
            },
        };
        let (record, bytes) =
            publication_candidate(&s, &index, expected_head.record_digest.as_ref());
        index.record = record;
        let intent: PublicationIntentV1 = serde_json::from_value(serde_json::json!({
            "schema": "scourge.publication-intent.v1", "intent_id": PublicationIntentId::generate(), "engagement": engagement,
            "run_id": index.run_id, "record_id": index.record_id, "record_digest": index.record.digest,
            "expected_head": expected_head, "state": "pending", "artifact_id": null
        })).unwrap();
        s.stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&artifact()))
            .unwrap();
        let receipt = s
            .complete_publication_fixture(&intent.intent_id, &index.record, &bytes)
            .unwrap()
            .revision;
        if sequence == 1 {
            first = Some((intent.intent_id, index, bytes, receipt));
        }
    }
    let latest = s.checkpoint(&engagement).unwrap();
    let before = audit_state(&s);
    drop(s);
    let mut reopened = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let (intent, index, bytes, original) = first.unwrap();
    assert_eq!(
        reopened
            .complete_publication_fixture(&intent, &index.record, &bytes)
            .unwrap()
            .revision,
        original
    );
    assert!(original < latest.0);
    let mut conflict = index;
    conflict.record.artifact_id = "other".parse().unwrap();
    assert!(matches!(
        reopened.complete_publication_fixture(&intent, &conflict.record, &bytes),
        Err(StoreError::Integrity)
    ));
    assert_eq!(latest.1.sequence, 2);
    assert_eq!(reopened.checkpoint(&engagement).unwrap(), latest);
    assert_eq!(audit_state(&reopened), before);
}

#[test]
fn exact_table_and_column_whitelist() {
    let (_dir, store) = open();
    let expected = [
        ("audit_events", "revision operation subject recorded_at"),
        (
            "coverage_cells",
            "id engagement_id resource operation owner actor reason added_by recorded_at",
        ),
        ("engagement_closures", "engagement_id accepted"),
        (
            "engagement_revisions",
            "engagement_id revision manifest_artifact_id manifest_digest pass_digest",
        ),
        ("engagement_stops", "engagement_id stopped_revision"),
        ("engagements", "id head_sequence head_digest"),
        (
            "lead_events",
            "id lead_id lead_revision kind actor reason evidence_refs recorded_at",
        ),
        ("lead_imports", "engagement_id source_ref lead_id"),
        (
            "lead_revisions",
            "lead_id revision text class slots proposed_policy property origin source_ref endpoint flow_ids producer_confidence fetch",
        ),
        ("leads", "id engagement_id"),
        ("legacy_keyed_runs", "run_id"),
        (
            "publication_candidates",
            "intent_id record_bytes inputs evidence_case_id",
        ),
        (
            "publication_intents",
            "id engagement_id run_id record_id record_digest expected_sequence expected_digest state artifact_id candidate_required part_index part_of",
        ),
        (
            "recorded_checks",
            "engagement_id stage observed_at code native_exit wrapper_exit run_id",
        ),
        (
            "request_keys",
            "key engagement_id binding command input input_digest run_id receipt_revision lead_id lead_revision engagement_revision",
        ),
        (
            "run_acquisition_failures",
            "run_id cause code recorded_at revision",
        ),
        (
            "run_check_cleanup",
            "run_id property object_id ownership outcome delete_key response_status confirm_status",
        ),
        (
            "run_cleanup",
            "run_id round object plant_step plant_request_digest object_id ownership cleanup_step cleanup_request_digest flow_id_floor instrument_reference effects response_status flow_refs outcome delete_key confirm_status",
        ),
        ("run_conflict_sets", "run_id set_digest claim_kind"),
        ("run_conflicts", "conflict_key run_id"),
        (
            "run_dispositions",
            "run_id actor reason disposed_at revision",
        ),
        (
            "run_held_reproduction",
            "run_id round object session removal_url read_url exposure releasable release_run outcome response_status confirm_status confirm_url",
        ),
        (
            "run_pre_dispatch_refusals",
            "receipt_digest reference run_id request_key step_number step request_digest action_index argv_digest instrument_digest target_digest lookup_digest source_commit binary_digest engine_instance project_id reason capture_handle attachment_key attachment_position attachment_request_digest artifact_id artifact_digest authority_original",
        ),
        (
            "run_recovery",
            "run_id request_key input_digest capture_handle trusted_evidence",
        ),
        (
            "run_recovery_queries",
            "run_id observed_at units_left live_jobs capture originals_linked leftovers_removed leftovers_bytes leftovers_of_capture",
        ),
        (
            "run_steps",
            "run_id number step request_digest flow_id_floor instrument_reference effects flow_refs",
        ),
        (
            "runs",
            "id engagement_id request_key experiment_digest state flags effects oracle_result reproduction cleanup experiment_artifact_id",
        ),
        ("store_revision", "singleton revision"),
        ("store_workspace", "singleton workspace_id"),
        (
            "teapot_entry_observations",
            "engagement_id route_digest observation",
        ),
        (
            "verifications",
            "record_id engagement_id sequence run_id lead_id artifact_id record_digest intent_id part_index part_of",
        ),
        (
            "work_links",
            "id engagement_id target_kind target item linked_by recorded_at",
        ),
    ];
    let mut tables = store
        .db
        .prepare(
            "SELECT s.name, group_concat(c.name, ' ' ORDER BY c.cid)
         FROM sqlite_schema s JOIN pragma_table_xinfo(s.name) c
         WHERE s.type IN ('table', 'view') AND s.name NOT GLOB 'sqlite_*'
         GROUP BY s.name ORDER BY s.name",
        )
        .unwrap();
    let actual = tables
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(actual, expected.map(|(t, c)| (t.to_owned(), c.to_owned())));
}

#[test]
fn every_new_staged_payload_is_typed_immutable_and_required_across_reopen() {
    fn setup(store: &mut Store) -> (Run, LeadRevision) {
        let (run, revision) = declared_run(store);
        let run = finalize_run(store, &run, revision);
        let lead = LeadRevision {
            fetch: None,
            lead_id: LeadId::generate(),
            revision: 1,
            text: "staging integrity witness".parse().unwrap(),
            class: None,
            property: None,
            slots: Default::default(),
            proposed_policy: None,
            origin: crate::domain::LeadOrigin::Local,
            source_ref: None,
            endpoint: None,
            flow_ids: Vec::new(),
            producer_confidence: None,
        };
        store.append_lead_revision(&run.engagement, &lead).unwrap();
        (run, lead)
    }

    // Completed staging stays immutable and authoritative enough that a raw,
    // non-canonical lineage payload makes the next open fail closed too.
    let (complete_dir, mut complete) = open();
    let complete_path = complete_dir.path().join("state.sqlite3");
    let (run, lead) = setup(&mut complete);
    publish_test_record(&mut complete, &run, &lead, "art_staged_complete");
    assert!(
        complete
            .db
            .execute("UPDATE publication_candidates SET inputs='[]'", [])
            .is_err()
    );
    drop(complete);
    let raw = Connection::open(&complete_path).unwrap();
    raw.execute_batch(
        "DROP TRIGGER publication_candidate_no_update;
         UPDATE publication_candidates SET inputs='[ ]'",
    )
    .unwrap();
    drop(raw);
    assert!(matches!(
        Store::open(&complete_path),
        Err(StoreError::Integrity)
    ));

    // The intent and replay source commit atomically. Simulate a hostile raw
    // partial deletion and prove reopen never admits the required live intent.
    let (pending_dir, mut pending) = open();
    let pending_path = pending_dir.path().join("state.sqlite3");
    let (run, lead) = setup(&mut pending);
    let (intent, _, bytes) = stage_test_record(&mut pending, &run, &lead, "art_staged_pending");
    assert!(pending.staged_publication(&intent).unwrap().is_some());
    let before_replay = audit_state(&pending);
    assert_eq!(
        pending
            .stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&artifact()))
            .unwrap(),
        before_replay.0
    );
    assert_eq!(audit_state(&pending), before_replay);
    let mut changed_bytes = bytes.clone();
    changed_bytes.push(b' ');
    assert!(matches!(
        pending.stage_publication_fixture(
            &intent,
            &changed_bytes,
            std::slice::from_ref(&artifact())
        ),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&pending), before_replay);
    drop(pending);
    let raw = Connection::open(&pending_path).unwrap();
    raw.execute_batch(
        "DROP TRIGGER publication_candidate_no_delete;
         DELETE FROM publication_candidates",
    )
    .unwrap();
    drop(raw);
    assert!(matches!(
        Store::open(&pending_path),
        Err(StoreError::Integrity)
    ));
}

#[test]
fn every_connection_verifies_wal_foreign_keys_full_sync_and_recursive_triggers() {
    let (dir, first) = open();
    let second = Store::open(dir.path().join("state.sqlite3")).unwrap();
    for s in [first, second] {
        assert_eq!(pragma(&s.db, "foreign_keys").unwrap(), 1);
        assert_eq!(pragma(&s.db, "synchronous").unwrap(), 2);
        assert_eq!(pragma(&s.db, "recursive_triggers").unwrap(), 1);
        let journal: String =
            s.db.pragma_query_value(None, "journal_mode", |r| r.get(0))
                .unwrap();
        assert_eq!(journal, "wal");
        assert_eq!(s.revision().unwrap(), 1);
    }
    assert!(matches!(
        Store::open(":memory:"),
        Err(StoreError::ConnectionSettings)
    ));
}

#[test]
fn the_wal_file_returns_under_its_size_limit_after_a_pinning_reader_exits() {
    let (dir, store) = open();
    let path = dir.path().join("state.sqlite3");
    let wal_len = || std::fs::metadata(path.with_file_name("state.sqlite3-wal")).map(|m| m.len());
    store
        .db
        .execute_batch("CREATE TABLE scratch (x BLOB)")
        .unwrap();
    let grow = || {
        store
            .db
            .execute("INSERT INTO scratch VALUES (zeroblob(1048576))", [])
            .unwrap();
    };
    let limit = WAL_SIZE_LIMIT as u64;
    let grown = read::ReadStore::open(&path)
        .unwrap()
        .snapshot(|_| {
            // Writers commit under the snapshot; SQLite cannot backfill past
            // the reader's read mark, so the log grows beyond the limit.
            for _ in 0..12 {
                grow();
            }
            Ok(wal_len().unwrap())
        })
        .unwrap();
    assert!(grown > limit, "the pinned log grew to {grown} bytes");
    // The first commit after the reader exits backfills the log (the
    // autocheckpoint); the next restarts it and SQLite truncates it.
    grow();
    grow();
    let after = wal_len().unwrap();
    assert!(after <= limit, "the log is {after} bytes, over {limit}");
    assert_eq!(
        pragma(&store.db, "journal_size_limit").unwrap(),
        WAL_SIZE_LIMIT
    );
    assert_eq!(sidecars(&path), [true, true], "the sidecars persist");
}

#[test]
fn existing_store_opens_for_readers_while_a_writer_holds_the_lock() {
    let (dir, mut store) = open();
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let observer = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert_eq!(observer.revision().unwrap(), 1);
    tx.rollback().unwrap();
}

#[test]
fn read_during_wal_initialization_does_not_create_sidecars() {
    use std::{fs, sync::mpsc::channel};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let state = dir.path().join("operator");
    fs::create_dir(&state).unwrap();
    let bound = crate::workspace::init(
        &root,
        &state,
        "one",
        include_bytes!("../../../../fixtures/target/schema-examples/engagement.toml"),
        crate::workspace::Authority::default(),
    )
    .unwrap();
    let path = root.join(".scourge/state.sqlite3");
    let wal = path.with_file_name("state.sqlite3-wal");
    let shm = path.with_file_name("state.sqlite3-shm");
    let (started_tx, started_rx) = channel();
    let (resume_tx, resume_rx) = channel();
    std::thread::scope(|scope| {
        let writer_path = &path;
        let writer = scope.spawn(move || {
            Store::open_with_initialization_hook(writer_path, None, || {
                started_tx.send(()).unwrap();
                let _ = resume_rx.recv_timeout(Duration::from_secs(2));
            })
            .unwrap()
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(!wal.exists() && !shm.exists());
        assert!(matches!(
            bound.open_coordination(),
            Err(crate::workspace::WorkspaceError::Coordination(
                StoreError::Busy
            ))
        ));
        assert!(!wal.exists() && !shm.exists());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        resume_tx.send(()).unwrap();
        let writer = writer.join().unwrap();

        let family = || [&path, &wal, &shm].map(|path| fs::read(path).unwrap());
        let before = family();
        bound
            .open_coordination()
            .unwrap()
            .snapshot(|snapshot| {
                let scope = snapshot.scope("one".parse().unwrap())?;
                assert!(scope.leads(1, 0)?.is_empty());
                Ok(())
            })
            .unwrap();
        assert_eq!(family(), before);
        assert_eq!(writer.revision().unwrap(), 3);
    });
}

/// A bound workspace whose store holds one lead, with no connection open.
fn sidecar_workspace(dir: &TempDir) -> (crate::workspace::BoundWorkspace, std::path::PathBuf) {
    let root = dir.path().join("root");
    let state = dir.path().join("operator");
    std::fs::create_dir(&state).unwrap();
    let bound = crate::workspace::init(
        &root,
        &state,
        "one",
        include_bytes!("../../../../fixtures/target/schema-examples/engagement.toml"),
        crate::workspace::Authority::default(),
    )
    .unwrap();
    append_local_lead(&bound, "first");
    (bound, root.join(".scourge/state.sqlite3"))
}

fn append_local_lead(bound: &crate::workspace::BoundWorkspace, text: &str) {
    let mut writer = bound.open_coordination_writer().unwrap();
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: text.parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    writer
        .append_lead_revision(&"one".parse().unwrap(), &lead)
        .unwrap();
}

fn lead_count(bound: &crate::workspace::BoundWorkspace) -> Result<usize> {
    bound
        .open_coordination()
        .map_err(|error| match error {
            crate::workspace::WorkspaceError::Coordination(error) => error,
            other => panic!("workspace error outside the store: {other:?}"),
        })?
        .snapshot(|snapshot| Ok(snapshot.scope("one".parse().unwrap())?.leads(10, 0)?.len()))
}

fn sidecars(path: &std::path::Path) -> [bool; 2] {
    ["-wal", "-shm"].map(|suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::path::PathBuf::from(name).exists()
    })
}

#[test]
fn a_store_the_sqlite3_cli_closed_cleanly_reads_and_writes_again() {
    let sqlite3 = std::path::Path::new("/usr/bin/sqlite3");
    if !sqlite3.is_file() {
        eprintln!(
            "skipping: /usr/bin/sqlite3 is absent, so no outside SQLite client can close the store"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bound, path) = sidecar_workspace(&dir);
    assert_eq!(sidecars(&path), [true, true]);

    // The outside client checkpoints on close and deletes both sidecars,
    // leaving a WAL-mode header on a main file that holds every commit.
    let output = std::process::Command::new(sqlite3)
        .arg(&path)
        .arg("select count(*) from leads;")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1");
    assert_eq!(sidecars(&path), [false, false]);
    let header = std::fs::read(&path).unwrap();
    assert_eq!(header[18..20], [2, 2]);

    // Reads see the checkpointed state and create nothing.
    let before = std::fs::read(&path).unwrap();
    assert_eq!(lead_count(&bound).unwrap(), 1);
    assert_eq!(sidecars(&path), [false, false]);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // The authorized writer reopens the WAL and commits.
    append_local_lead(&bound, "second");
    assert_eq!(sidecars(&path), [true, true]);
    assert_eq!(lead_count(&bound).unwrap(), 2);
}

#[test]
fn sidecars_removed_under_an_open_connection_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (bound, path) = sidecar_workspace(&dir);
    let mut live = Store::open(&path).unwrap();
    live.db
        .execute_batch("PRAGMA wal_autocheckpoint=0")
        .unwrap();
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "only in the WAL".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    live.append_lead_revision(&"one".parse().unwrap(), &lead)
        .unwrap();
    let workspace: String = live
        .db
        .query_row("SELECT workspace_id FROM store_workspace", [], |row| {
            row.get(0)
        })
        .unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::fs::remove_file(name).unwrap();
    }

    // The main file alone lacks the second lead. Neither a reader nor a
    // writer may treat it as the whole store while that connection is open.
    // (These calls open the store by path only: closing a descriptor for the
    // main file would drop this process's SQLite locks on it.)
    let refused = read::ReadStore::open(&path)
        .and_then(|store| store.verify_workspace(&workspace))
        .unwrap_err();
    let message = refused.file_problem().unwrap();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("still holds it open"), "{message}");
    assert_eq!(refused.error_code(), ErrorCode::IntegrityFailure);
    let writer = Store::open_workspace(&path, &workspace).map(|_| ());
    assert!(
        matches!(writer, Err(StoreError::Files { .. })),
        "{writer:?}"
    );
    assert_eq!(sidecars(&path), [false, false]);

    // Closing the last connection checkpoints its WAL into the main file.
    drop(live);
    assert_eq!(lead_count(&bound).unwrap(), 2);
}

/// A writer opens, commits, tries to checkpoint the log away and closes while
/// a reader is inside its snapshot. The reader's view does not move, the
/// sidecars stay, and the next snapshot sees the commit (bn-1bux).
#[test]
fn a_writer_commits_while_a_snapshot_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let (bound, path) = sidecar_workspace(&dir);
    // In one process SQLite shares the reader's read-only mapping of the
    // -shm with a later writer, so a writer stays attached here and the
    // reader maps the -shm. Separate processes with no writer attached are
    // `read_process`'s `wal::writer_beside_snapshot`.
    let attached = bound.open_coordination_writer().unwrap();
    let reader = bound.open_coordination().unwrap();
    let one = "one".parse().unwrap();
    let wal = {
        let mut name = path.as_os_str().to_owned();
        name.push("-wal");
        std::path::PathBuf::from(name)
    };
    reader
        .snapshot(|snapshot| {
            assert_eq!(snapshot.scope(one)?.leads(10, 0)?.len(), 1);
            let revision = snapshot.checkpoint(&"one".parse().unwrap())?.0;

            // Before bn-1bux this open was refused (Busy) for the whole
            // snapshot.
            append_local_lead(&bound, "committed during a snapshot");
            let writer = Store::open(&path).unwrap();
            assert_eq!(writer.revision().unwrap(), revision + 1);
            let (busy, _, _): (i64, i64, i64) = writer
                .db
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .unwrap();
            assert_eq!(busy, 1, "a checkpoint completed under an open reader");
            assert!(std::fs::metadata(&wal).unwrap().len() > 0);
            drop(writer);

            assert_eq!(sidecars(&path), [true, true]);
            assert_eq!(
                snapshot.scope("one".parse().unwrap())?.leads(10, 0)?.len(),
                1
            );
            assert_eq!(snapshot.checkpoint(&"one".parse().unwrap())?.0, revision);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        reader
            .snapshot(|snapshot| Ok(snapshot.scope("one".parse().unwrap())?.leads(10, 0)?.len()))
            .unwrap(),
        2
    );
    drop(attached);
    assert_eq!(sidecars(&path), [true, true]);
    assert_eq!(lead_count(&bound).unwrap(), 2);
}

/// With no writer attached, a `readonly_shm` reader reads from a private copy
/// of the WAL index under read mark 0. An outside client that does not
/// persist its WAL rebuilds the index, commits, asks for a TRUNCATE
/// checkpoint and closes; it cannot checkpoint or delete the sidecars under
/// the reader, whose view does not move.
#[test]
fn a_closing_outside_writer_leaves_a_private_index_snapshot_whole() {
    let sqlite3 = std::path::Path::new("/usr/bin/sqlite3");
    if !sqlite3.is_file() {
        eprintln!("skipping: /usr/bin/sqlite3 is absent, so no outside SQLite client can write");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bound, path) = sidecar_workspace(&dir);
    let reader = bound.open_coordination().unwrap();
    let engagements = |snapshot: &read::Snapshot<'_>| -> Result<i64> {
        Ok(snapshot
            .db()
            .query_row("SELECT count(*) FROM engagements", [], |row| row.get(0))?)
    };
    let before = reader
        .snapshot(|snapshot| {
            let before = engagements(&snapshot)?;
            let output = std::process::Command::new(sqlite3)
                .arg(&path)
                .arg(
                    "INSERT INTO engagements (id) VALUES ('outside'); \
                     PRAGMA wal_checkpoint(TRUNCATE);",
                )
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            // busy=1: the checkpoint could not finish under the reader.
            assert!(
                String::from_utf8_lossy(&output.stdout).starts_with("1|"),
                "{output:?}"
            );
            assert_eq!(sidecars(&path), [true, true]);
            assert_eq!(engagements(&snapshot)?, before);
            Ok(before)
        })
        .unwrap();
    assert_eq!(
        reader.snapshot(|snapshot| engagements(&snapshot)).unwrap(),
        before + 1
    );
    drop(reader);
    assert_eq!(lead_count(&bound).unwrap(), 1);
}

#[test]
fn foreign_database_is_refused_before_its_journal_mode_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foreign.sqlite3");
    let foreign = Connection::open(&path).unwrap();
    foreign
        .execute_batch("CREATE TABLE existing (id INTEGER)")
        .unwrap();
    assert!(matches!(Store::open(path), Err(StoreError::Schema)));
    let mode: String = foreign
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

fn legacy_step(effect: Effect) -> RunStep {
    RunStep {
        number: 1,
        step: "legacy.effect".parse().unwrap(),
        request_digest: Sha256Digest::of(b"legacy request"),
        flow_id_floor: None,
        instrument_reference: Some("legacy-receipt".parse().unwrap()),
        effects: Some(effect),
        flows: Vec::new(),
    }
}

fn migrate_v7_keyed_runs(runs: Vec<Run>) -> (TempDir, Store, Vec<(Run, u64)>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v7.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    for migration in &MIGRATIONS[..7] {
        tx.execute_batch(migration).unwrap();
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.pragma_update(None, "user_version", 7).unwrap();
    let input =
        r#"{"arguments":{},"command":"migration-fixture","schema":"scourge.request-input.v1"}"#;
    let mut accepted = Vec::with_capacity(runs.len());
    for run in runs {
        tx.execute(
            "INSERT INTO engagements (id) VALUES (?) ON CONFLICT (id) DO NOTHING",
            [run.engagement.as_str()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO engagement_revisions
             (engagement_id, revision, manifest_artifact_id, manifest_digest, pass_digest)
             VALUES (?1, 1, 'art_legacy_manifest', ?2, ?3)
             ON CONFLICT (engagement_id, revision) DO NOTHING",
            params![
                run.engagement.as_str(),
                Sha256Digest::of(b"legacy manifest").as_str(),
                Sha256Digest::of(b"legacy pass").as_str()
            ],
        )
        .unwrap();
        create_run(&tx, &run).unwrap();
        let receipt = advance(&tx, "request.accept", run.id.as_str()).unwrap();
        tx.execute(
            "INSERT INTO request_keys
             (key, engagement_id, binding, command, input, input_digest, run_id,
              receipt_revision, lead_id, lead_revision, engagement_revision)
             VALUES (?1, ?2, 'workspace:legacy', 'migration-fixture', ?3, ?4, ?5, ?6, NULL, NULL, 1)",
            params![
                run.request_key.as_str(),
                run.engagement.as_str(),
                input,
                Sha256Digest::of(input.as_bytes()).as_str(),
                run.id.as_str(),
                integer(receipt).unwrap()
            ],
        )
        .unwrap();
        accepted.push((run, receipt));
    }
    commit(tx, "schema.migrate", "7").unwrap();
    drop(db);
    let store = Store::open(path).unwrap();
    (dir, store, accepted)
}

fn migrate_v7_keyed(run: Run) -> (TempDir, Store, Run, u64) {
    let (dir, store, mut accepted) = migrate_v7_keyed_runs(vec![run]);
    let (run, receipt) = accepted.pop().unwrap();
    (dir, store, run, receipt)
}

fn v11_publication_database(
    engagement: &str,
    run: &str,
    lead: &str,
) -> (TempDir, std::path::PathBuf, Connection) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("v11-publication.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let transaction = db.transaction().unwrap();
    for migration in &MIGRATIONS[..11] {
        transaction.execute_batch(migration).unwrap();
    }
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    transaction.pragma_update(None, "user_version", 11).unwrap();
    transaction
        .execute(
            "INSERT INTO engagements (id, head_sequence, head_digest) VALUES (?1, 0, NULL)",
            [engagement],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO leads (id, engagement_id) VALUES (?1, ?2)",
            [lead, engagement],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO lead_revisions (lead_id, revision, text, class, slots, proposed_policy)
             VALUES (?1, 1, 'legacy', NULL, '{}', NULL)",
            [lead],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
                 effects, oracle_result, reproduction, cleanup)
             VALUES (?1, ?2, 'rk_legacy', ?3, 'finalized', '[]',
                 'none', 'invalid', 'not_attempted', 'unknown')",
            params![
                run,
                engagement,
                Sha256Digest::of(b"legacy experiment").as_str()
            ],
        )
        .unwrap();
    transaction.commit().unwrap();
    (directory, path, db)
}

fn legacy_audit(db: &Connection, revision: u64, operation: &str, subject: &str) {
    db.execute(
        "INSERT INTO audit_events (revision, operation, subject) VALUES (?1, ?2, ?3)",
        params![integer(revision).unwrap(), operation, subject],
    )
    .unwrap();
    db.execute(
        "UPDATE store_revision SET revision=?1",
        [integer(revision).unwrap()],
    )
    .unwrap();
}

#[test]
fn migration_v12_reconstructs_completed_intent_artifact_receipts() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("v11.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let transaction = db.transaction().unwrap();
    for migration in &MIGRATIONS[..11] {
        transaction.execute_batch(migration).unwrap();
    }
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    transaction.pragma_update(None, "user_version", 11).unwrap();
    let digest = Sha256Digest::of(b"legacy exact record bytes");
    let experiment = Sha256Digest::of(b"legacy experiment");
    transaction
        .execute(
            "INSERT INTO engagements (id, head_sequence, head_digest) VALUES ('legacy-publication', 0, NULL)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO leads (id, engagement_id) VALUES ('L-legacy', 'legacy-publication')",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO lead_revisions (lead_id, revision, text, class, slots, proposed_policy)
             VALUES ('L-legacy', 1, 'legacy', NULL, '{}', NULL)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
                 effects, oracle_result, reproduction, cleanup)
             VALUES ('R-legacy', 'legacy-publication', 'rk_legacy', ?1, 'finalized', '[]',
                 'none', 'invalid', 'not_attempted', 'unknown')",
            [experiment.as_str()],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO publication_intents
             (id, engagement_id, run_id, record_id, record_digest,
              expected_sequence, expected_digest, state)
             VALUES ('P-legacy', 'legacy-publication', 'R-legacy', 'V-legacy', ?1, 0, NULL, 'complete')",
            [digest.as_str()],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO verifications
             (record_id, engagement_id, sequence, run_id, lead_id, artifact_id, record_digest, intent_id)
             VALUES ('V-legacy', 'legacy-publication', 1, 'R-legacy', 'L-legacy',
                 'art_legacy', ?1, 'P-legacy')",
            [digest.as_str()],
        )
        .unwrap();
    transaction
        .execute(
            "UPDATE engagements SET head_sequence=1, head_digest=?1 WHERE id='legacy-publication'",
            [digest.as_str()],
        )
        .unwrap();
    transaction
        .execute("UPDATE store_revision SET revision=2", [])
        .unwrap();
    transaction
        .execute(
            "INSERT INTO audit_events (revision, operation, subject)
             VALUES (1, 'publication.intent', 'P-legacy'),
                    (2, 'publication.link', 'V-legacy')",
            [],
        )
        .unwrap();
    transaction.commit().unwrap();
    drop(db);

    // Before migration, the old read-only index remains usable without any
    // publication-candidate table or record bytes.
    let reader = read::ReadStore::open(&path).unwrap();
    let legacy_id: VerificationId = "V-legacy".parse().unwrap();
    let legacy = reader
        .snapshot(|snapshot| {
            snapshot
                .scope("legacy-publication".parse().unwrap())?
                .record(&legacy_id)
        })
        .unwrap();
    assert_eq!(legacy.run.as_str(), "R-legacy");
    assert_eq!(legacy.oracle_id, None);
    assert_eq!(legacy.limitations, None);
    drop(reader);

    let store = Store::open(&path).unwrap();
    let run: RunId = "R-legacy".parse().unwrap();
    let publication = store.publication(&run).unwrap().unwrap();
    assert_eq!(publication.state, PublicationState::Complete);
    assert_eq!(publication.artifact_id.unwrap().as_str(), "art_legacy");
    assert_eq!(
        store
            .checkpoint(&"legacy-publication".parse().unwrap())
            .unwrap()
            .1
            .record_digest,
        Some(digest)
    );
    drop(store);

    // Migration 12 marks these rows candidate_required=0 and must preserve the
    // same index-only fallback rather than inventing staged bytes.
    let reader = read::ReadStore::open(&path).unwrap();
    let legacy = reader
        .snapshot(|snapshot| {
            snapshot
                .scope("legacy-publication".parse().unwrap())?
                .record(&legacy_id)
        })
        .unwrap();
    assert_eq!(legacy.run.as_str(), "R-legacy");
    assert_eq!(legacy.oracle_id, None);
    assert_eq!(legacy.limitations, None);

    // Migration 20 (bn-2a1o): every earlier record is part 1 of 1 of its run,
    // the index keeps its rows, keys and head, and a run's records are unique
    // by part rather than by run.
    let records = reader
        .snapshot(|snapshot| {
            snapshot
                .scope("legacy-publication".parse().unwrap())?
                .run_records(&"R-legacy".parse().unwrap())
        })
        .unwrap();
    assert_eq!(
        records
            .iter()
            .map(|r| (
                r.record_id.as_str().to_owned(),
                r.sequence,
                r.part_index,
                r.part_of
            ))
            .collect::<Vec<_>>(),
        [("V-legacy".to_owned(), 1, 1, 1)]
    );
    drop(reader);
    let raw = Connection::open(&path).unwrap();
    let parts: (i64, i64, i64, i64) = raw
        .query_row(
            "SELECT v.part_index, v.part_of, i.part_index, i.part_of
             FROM verifications v JOIN publication_intents i ON i.id=v.intent_id
             WHERE v.record_id='V-legacy'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(parts, (1, 1, 1, 1));
    let indexes = raw
        .prepare(
            "SELECT name FROM sqlite_schema WHERE type='index' AND tbl_name='publication_intents'
             AND name LIKE 'publication_one_live_run%'",
        )
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(indexes, ["publication_one_live_run_part"]);
    let table: String = raw
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='verifications'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(table.contains("UNIQUE (run_id, part_index)"), "{table}");
    assert!(!table.contains("run_id TEXT NOT NULL UNIQUE"), "{table}");
    let violations: i64 = raw
        .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(violations, 0);
}

#[test]
fn migration_v12_keeps_latest_audited_pending_intent_after_interruption_and_reopen() {
    let engagement = "legacy-pending-duplicates";
    let run = "R-legacy-pending-duplicates";
    let (_directory, path, mut db) =
        v11_publication_database(engagement, run, "L-legacy-pending-duplicates");
    let old_digest = Sha256Digest::of(b"old pending record");
    let current_digest = Sha256Digest::of(b"current pending record");
    db.execute(
        "INSERT INTO publication_intents
         (id, engagement_id, run_id, record_id, record_digest,
          expected_sequence, expected_digest, state)
         VALUES ('P-legacy-old', ?1, ?2, 'V-legacy-old', ?3, 0, NULL, 'pending'),
                ('P-legacy-current', ?1, ?2, 'V-legacy-current', ?4, 0, NULL, 'pending')",
        params![
            engagement,
            run,
            old_digest.as_str(),
            current_digest.as_str()
        ],
    )
    .unwrap();
    legacy_audit(&db, 1, "publication.intent", "P-legacy-old");
    legacy_audit(&db, 2, "publication.intent", "P-legacy-current");

    // Simulate interruption anywhere before the migration transaction commits.
    // SQLite must restore both the table shape and the legacy rows, after which
    // ordinary open can apply the same migration exactly once.
    let interrupted = db.transaction().unwrap();
    interrupted.execute_batch(MIGRATIONS[11]).unwrap();
    interrupted.rollback().unwrap();
    assert_eq!(pragma(&db, "user_version").unwrap(), 11);
    assert!(
        !exists(
            &db,
            "SELECT 1 FROM pragma_table_info('publication_intents') WHERE name='artifact_id'",
            [],
        )
        .unwrap()
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM publication_intents WHERE state='pending'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        2
    );
    drop(db);

    let store = Store::open(&path).unwrap();
    let run: RunId = run.parse().unwrap();
    let live = store.publication(&run).unwrap().unwrap();
    assert_eq!(live.intent_id.as_str(), "P-legacy-current");
    assert_eq!(live.state, PublicationState::Pending);
    assert_eq!(live.artifact_id, None);
    // Version 11 had no durable byte source or verifier receipt to migrate.
    // The pending entry remains inspectable, and recovery cannot link it.
    assert_eq!(store.staged_publication(&live).unwrap(), None);
    assert!(matches!(
        store.publication_for_reconciliation(&run),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT state FROM publication_intents WHERE id='P-legacy-old'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "superseded"
    );
    assert!(
        store
            .db
            .query_row(
                "SELECT artifact_id IS NULL FROM publication_intents WHERE id='P-legacy-old'",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
    );
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_events
                 WHERE operation='schema.migrate' AND subject=?1",
                [MIGRATIONS.len().to_string()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
    drop(store);

    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened
            .publication(&run)
            .unwrap()
            .unwrap()
            .intent_id
            .as_str(),
        "P-legacy-current"
    );
    assert_eq!(
        reopened
            .db
            .query_row(
                "SELECT COUNT(*) FROM audit_events
                 WHERE operation='schema.migrate' AND subject=?1",
                [MIGRATIONS.len().to_string()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
}

#[test]
fn migration_v12_prefers_linked_complete_intent_over_later_pending_duplicate() {
    let engagement = "legacy-complete-pending";
    let run = "R-legacy-complete-pending";
    let lead = "L-legacy-complete-pending";
    let (_directory, path, db) = v11_publication_database(engagement, run, lead);
    let linked_digest = Sha256Digest::of(b"linked record");
    let pending_digest = Sha256Digest::of(b"later pending record");
    db.execute(
        "INSERT INTO publication_intents
         (id, engagement_id, run_id, record_id, record_digest,
          expected_sequence, expected_digest, state)
         VALUES ('P-legacy-linked', ?1, ?2, 'V-legacy-linked', ?3, 0, NULL, 'complete'),
                ('P-legacy-after-link', ?1, ?2, 'V-legacy-after-link', ?4, 1, ?3, 'pending')",
        params![
            engagement,
            run,
            linked_digest.as_str(),
            pending_digest.as_str()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO verifications
         (record_id, engagement_id, sequence, run_id, lead_id, artifact_id,
          record_digest, intent_id)
         VALUES ('V-legacy-linked', ?1, 1, ?2, ?3, 'art_legacy_linked', ?4,
                 'P-legacy-linked')",
        params![engagement, run, lead, linked_digest.as_str()],
    )
    .unwrap();
    db.execute(
        "UPDATE engagements SET head_sequence=1, head_digest=?1 WHERE id=?2",
        params![linked_digest.as_str(), engagement],
    )
    .unwrap();
    legacy_audit(&db, 1, "publication.intent", "P-legacy-linked");
    legacy_audit(&db, 2, "publication.link", "V-legacy-linked");
    legacy_audit(&db, 3, "publication.intent", "P-legacy-after-link");
    drop(db);

    let store = Store::open(&path).unwrap();
    let run: RunId = run.parse().unwrap();
    let live = store.publication(&run).unwrap().unwrap();
    assert_eq!(live.intent_id.as_str(), "P-legacy-linked");
    assert_eq!(live.state, PublicationState::Complete);
    assert_eq!(live.artifact_id.unwrap().as_str(), "art_legacy_linked");
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT state FROM publication_intents WHERE id='P-legacy-after-link'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "superseded"
    );
    assert_eq!(
        store
            .checkpoint(&engagement.parse().unwrap())
            .unwrap()
            .1
            .record_digest,
        Some(linked_digest)
    );
}

#[test]
fn migration_v12_refuses_to_guess_between_unaudited_pending_duplicates() {
    let engagement = "legacy-unaudited-duplicates";
    let run = "R-legacy-unaudited-duplicates";
    let (_directory, path, db) =
        v11_publication_database(engagement, run, "L-legacy-unaudited-duplicates");
    db.execute(
        "INSERT INTO publication_intents
         (id, engagement_id, run_id, record_id, record_digest,
          expected_sequence, expected_digest, state)
         VALUES ('P-audited', ?1, ?2, 'V-audited', ?3, 0, NULL, 'pending'),
                ('P-unaudited', ?1, ?2, 'V-unaudited', ?4, 0, NULL, 'pending')",
        params![
            engagement,
            run,
            Sha256Digest::of(b"audited").as_str(),
            Sha256Digest::of(b"unaudited").as_str()
        ],
    )
    .unwrap();
    legacy_audit(&db, 1, "publication.intent", "P-audited");
    drop(db);

    let Err(error) = Store::open(&path) else {
        panic!("unaudited duplicate intents must fail migration")
    };
    assert_eq!(error.error_code(), crate::wire::ErrorCode::IntegrityFailure);
    let raw = Connection::open(&path).unwrap();
    assert_eq!(pragma(&raw, "user_version").unwrap(), 11);
    assert!(
        !exists(
            &raw,
            "SELECT 1 FROM pragma_table_info('publication_intents') WHERE name='artifact_id'",
            [],
        )
        .unwrap()
    );
}

#[test]
fn broken_predecessor_head_and_index_are_integrity_failures_on_read() {
    let (directory, mut store) = open();
    let (first, revision) = declared_run(&mut store);
    let first = finalize_run(&mut store, &first, revision);
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "chain witness".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    store
        .append_lead_revision(&first.engagement, &lead)
        .unwrap();
    publish_test_record(&mut store, &first, &lead, "art_chain_one");
    let second = Run::declare(first.engagement.clone(), first.experiment_digest.clone());
    let revision = store.seed_historical_run_fixture(&second).unwrap();
    let second = finalize_run(&mut store, &second, revision);
    let second_receipt = publish_test_record(&mut store, &second, &lead, "art_chain_two");
    let good_head = store.checkpoint(&first.engagement).unwrap().1;
    drop(store);

    let path = directory.path().join("state.sqlite3");
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DROP TRIGGER publication_intent_transition;
         DROP TRIGGER verification_no_update;",
    )
    .unwrap();
    let bad = Sha256Digest::of(b"tampered chain metadata");
    let predecessor = good_head.record_digest.clone().unwrap();
    let first_digest: String = raw
        .query_row(
            "SELECT record_digest FROM verifications WHERE sequence=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let assert_broken = || {
        let store = match Store::open(&path) {
            Ok(store) => store,
            Err(error) => {
                assert!(matches!(error, StoreError::Integrity));
                assert_eq!(error.error_code(), crate::wire::ErrorCode::IntegrityFailure);
                return;
            }
        };
        let error = store.checkpoint(&first.engagement).unwrap_err();
        assert!(matches!(error, StoreError::Integrity));
        assert_eq!(error.error_code(), crate::wire::ErrorCode::IntegrityFailure);
        let snapshot = super::read::entry_snapshot(&store.db, &first.engagement).unwrap();
        assert!(snapshot.broken_chain);
    };

    raw.execute(
        "UPDATE publication_intents SET expected_digest=?1 WHERE id=?2",
        params![bad.as_str(), second_receipt.intent.intent_id.as_str()],
    )
    .unwrap();
    assert_broken();
    raw.execute(
        "UPDATE publication_intents SET expected_digest=?1 WHERE id=?2",
        params![first_digest, second_receipt.intent.intent_id.as_str()],
    )
    .unwrap();

    raw.execute(
        "UPDATE engagements SET head_digest=?1 WHERE id=?2",
        params![bad.as_str(), first.engagement.as_str()],
    )
    .unwrap();
    assert_broken();
    raw.execute(
        "UPDATE engagements SET head_digest=?1 WHERE id=?2",
        params![predecessor.as_str(), first.engagement.as_str()],
    )
    .unwrap();

    raw.execute(
        "UPDATE verifications SET record_digest=?1 WHERE sequence=2",
        [bad.as_str()],
    )
    .unwrap();
    assert_broken();
}

#[test]
fn migration_v10_resumes_an_unstarted_legacy_run_without_a_global_barrier() {
    use super::request_tests::{
        admit_verification, seed_recoverable_verification, verification_claim, verification_run,
    };
    let engagement: EngagementId = "legacy-unstarted".parse().unwrap();
    let run = Run::declare(engagement, Sha256Digest::of(b"legacy experiment"));
    let (_dir, mut store, run, _) = migrate_v7_keyed(run);
    assert!(!store.conflicts_held(&run.id).unwrap());

    let scope = RequestScope::new(
        "new-engagement".parse().unwrap(),
        "workspace:legacy".parse().unwrap(),
    );
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let input = Invocation::new("verify", serde_json::json!({"lead_id": lead.as_str()}))
        .normalize()
        .unwrap();
    let claim = verification_claim(&lead, &manifest);
    let contender = verification_run(&scope.engagement, &claim, &manifest);
    admit_verification(
        &mut store, &scope, &input, &contender, &claim, &manifest, &artifact,
    )
    .unwrap();
    store
        .claim_conflicts(
            &contender.id,
            &BTreeSet::from(["resource:unrelated".to_owned()]),
        )
        .unwrap();
    store.release_unstarted_conflicts(&contender.id).unwrap();

    let keys = BTreeSet::from(["resource:legacy".to_owned()]);
    store.claim_conflicts(&run.id, &keys).unwrap();
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT claim_kind FROM run_conflict_sets WHERE run_id=?",
                [run.id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        "exact"
    );
    store.release_unstarted_conflicts(&run.id).unwrap();
    assert!(!store.conflicts_held(&run.id).unwrap());
    store
        .record_step(&run.id, &legacy_step(Effect::Unknown))
        .unwrap();
    assert!(store.conflicts_held(&run.id).unwrap());
}

#[test]
fn migration_v10_multiple_unstarted_owners_make_ordered_cross_engagement_progress() {
    let first = Run::declare(
        "legacy-first".parse().unwrap(),
        Sha256Digest::of(b"first legacy experiment"),
    );
    let second = Run::declare(
        "legacy-second".parse().unwrap(),
        Sha256Digest::of(b"second legacy experiment"),
    );
    let (_dir, mut store, accepted) = migrate_v7_keyed_runs(vec![first.clone(), second.clone()]);
    let first_receipt = accepted[0].1;
    assert!(
        accepted
            .iter()
            .all(|(run, _)| !store.conflicts_held(&run.id).unwrap())
    );

    // Both safe owners can resume into their now-known exact, disjoint sets;
    // neither migration marker globally blocks the other engagement.
    store
        .claim_conflicts(&first.id, &BTreeSet::from(["resource:first".to_owned()]))
        .unwrap();
    store
        .claim_conflicts(&second.id, &BTreeSet::from(["resource:second".to_owned()]))
        .unwrap();
    store.release_unstarted_conflicts(&first.id).unwrap();

    // A direct legacy start has no exact keys, so it installs one global
    // barrier atomically with the step. It reclaims the other exact owner's
    // crash-safe zero-step claim in that same transaction. The other owner
    // cannot start until the first resolves, but it deterministically makes
    // progress after release.
    let mut first_step = legacy_step(Effect::Unknown);
    store.record_step(&first.id, &first_step).unwrap();
    assert!(!store.conflicts_held(&second.id).unwrap());
    assert!(matches!(
        store.record_step(&second.id, &legacy_step(Effect::Unknown)),
        Err(StoreError::Conflict)
    ));
    first_step.effects = Some(Effect::None);
    store.record_step(&first.id, &first_step).unwrap();
    let mut settled = first;
    settled.state = RunState::Finalized;
    settled.effects = Effect::None;
    settled.cleanup = Cleanup::Complete;
    settled.steps.push(first_step);
    store.record_run(&settled, Some(first_receipt)).unwrap();
    assert!(!store.conflicts_held(&settled.id).unwrap());
    store
        .record_step(&second.id, &legacy_step(Effect::Unknown))
        .unwrap();
}

#[test]
fn migration_v10_direct_start_refuses_after_ordinary_and_stop_amendments() {
    let ordinary = Run::declare(
        "legacy-amended".parse().unwrap(),
        Sha256Digest::of(b"ordinary amended legacy experiment"),
    );
    let stopped = Run::declare(
        "legacy-stopped".parse().unwrap(),
        Sha256Digest::of(b"stopped legacy experiment"),
    );
    let (_dir, mut store, _) = migrate_v7_keyed_runs(vec![ordinary.clone(), stopped.clone()]);

    store
        .append_manifest(
            &ordinary.engagement,
            &Artifact {
                artifact_id: "art_legacy_ordinary_amendment".parse().unwrap(),
                digest: Sha256Digest::of(b"legacy ordinary amendment"),
            },
            &Sha256Digest::of(b"legacy pass"),
        )
        .unwrap();
    store
        .append_stop_manifest(
            &stopped.engagement,
            &Artifact {
                artifact_id: "art_legacy_stop_amendment".parse().unwrap(),
                digest: Sha256Digest::of(b"legacy stop amendment"),
            },
            &Sha256Digest::of(b"legacy pass"),
        )
        .unwrap();

    assert!(matches!(
        store.record_step(&ordinary.id, &legacy_step(Effect::Unknown)),
        Err(StoreError::RevisionConflict)
    ));
    assert!(matches!(
        store.record_step(&stopped.id, &legacy_step(Effect::Unknown)),
        Err(StoreError::EngagementStopped)
    ));
    for run in [&ordinary, &stopped] {
        assert!(!store.conflicts_held(&run.id).unwrap());
    }
}

#[test]
fn migration_v10_keeps_started_unknown_reconciliation_and_releases_terminally() {
    let engagement: EngagementId = "legacy-started".parse().unwrap();
    let mut run = Run::declare(engagement.clone(), Sha256Digest::of(b"legacy experiment"));
    run.state = RunState::Running;
    run.effects = Effect::Unknown;
    run.cleanup = Cleanup::Unknown;
    run.steps.push(legacy_step(Effect::Unknown));
    let (_dir, mut store, mut run, receipt) = migrate_v7_keyed(run);
    assert!(store.conflicts_held(&run.id).unwrap());

    run.steps[0].effects = Some(Effect::Observed);
    store.record_step(&run.id, &run.steps[0]).unwrap();
    run.state = RunState::Finalized;
    run.effects = Effect::Observed;
    run.cleanup = Cleanup::Complete;
    store.record_run(&run, Some(receipt)).unwrap();
    assert!(!store.conflicts_held(&run.id).unwrap());

    let manifest = Artifact {
        artifact_id: "art_after_legacy".parse().unwrap(),
        digest: Sha256Digest::of(b"after legacy"),
    };
    store
        .append_manifest(&engagement, &manifest, &manifest.digest)
        .unwrap();
}

#[test]
fn migration_v10_allows_only_existing_resolved_terminal_steps_without_a_claim() {
    let engagement = "legacy-terminal".parse().unwrap();
    let mut run = Run::declare(engagement, Sha256Digest::of(b"legacy experiment"));
    run.state = RunState::Finalized;
    run.effects = Effect::Observed;
    run.cleanup = Cleanup::Complete;
    run.steps.push(legacy_step(Effect::Observed));
    let (_dir, mut store, run, receipt) = migrate_v7_keyed(run);
    assert!(!store.conflicts_held(&run.id).unwrap());
    let terminal_receipt = store.record_run(&run, Some(receipt)).unwrap();

    let mut unexpected = legacy_step(Effect::Observed);
    unexpected.number = 2;
    assert!(matches!(
        store.record_step(&run.id, &unexpected),
        Err(StoreError::Conflict)
    ));
    let mut bundled = run.clone();
    bundled.steps.push(unexpected);
    assert!(matches!(
        store.record_run(&bundled, Some(terminal_receipt)),
        Err(StoreError::Conflict)
    ));
}

#[test]
fn migration_indexes_existing_v1_receipts_and_advances_the_revision_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v1.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch(include_str!("001_initial.sql")).unwrap();
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.pragma_update(None, "user_version", 1).unwrap();
    assert_eq!(commit(tx, "schema.migrate", "1").unwrap(), 1);
    drop(db);
    let store = Store::open(&path).unwrap();
    assert_eq!(audit_state(&store), (2, 2));
    assert_eq!(
        pragma(&store.db, "user_version").unwrap() as usize,
        MIGRATIONS.len()
    );
    let original: i64 = store.db.query_row(
        "SELECT revision FROM audit_events INDEXED BY audit_receipts WHERE operation=? AND subject=?",
        ["schema.migrate", "1"], |r| r.get(0),
    ).unwrap();
    assert_eq!(original, 1);
    assert_eq!(audit_state(&Store::open(path).unwrap()), (2, 2));
}

#[test]
fn migration_to_the_request_key_integrity_schema_is_unique_and_audited_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v3.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch(include_str!("001_initial.sql")).unwrap();
    tx.execute_batch(include_str!("002_audit_receipts.sql"))
        .unwrap();
    tx.execute_batch(include_str!("003_request_keys.sql"))
        .unwrap();
    // The lane used to create this unused scope index; a store from it must be
    // migrated without either index being left behind.
    tx.execute_batch("CREATE INDEX request_key_scopes ON request_keys (engagement_id, binding);")
        .unwrap();
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.pragma_update(None, "user_version", 3).unwrap();
    assert_eq!(commit(tx, "schema.migrate", "3").unwrap(), 1);
    drop(db);

    let store = Store::open(&path).unwrap();
    assert_eq!(audit_state(&store), (2, 2));
    assert_eq!(
        pragma(&store.db, "user_version").unwrap() as usize,
        MIGRATIONS.len()
    );
    let indexes: Vec<String> = store
        .db
        .prepare("SELECT name FROM sqlite_schema WHERE type='index' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(indexes.iter().any(|name| name == "request_key_runs"));
    assert!(!indexes.iter().any(|name| name == "request_key_scopes"));
}

#[test]
fn newer_schema_is_refused_without_reinitializing_its_data() {
    let (dir, store) = open();
    store.db.pragma_update(None, "user_version", 2000).unwrap();
    drop(store);
    assert!(matches!(
        Store::open(dir.path().join("state.sqlite3")),
        Err(StoreError::Schema)
    ));
    let db = Connection::open(dir.path().join("state.sqlite3")).unwrap();
    assert_eq!(pragma(&db, "user_version").unwrap(), 2000);
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn audit_failure_rolls_back_the_data_and_counter() {
    let (_dir, mut store) = open();
    store
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_audit BEFORE INSERT ON audit_events
        BEGIN SELECT RAISE(ABORT, 'test fault'); END;",
        )
        .unwrap();
    let asset = artifact();
    let id = "local".parse().unwrap();
    assert!(store.append_manifest(&id, &asset, &asset.digest).is_err());
    assert_eq!(store.revision().unwrap(), 1);
    assert_eq!(
        store
            .db
            .query_row("SELECT COUNT(*) FROM engagements", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert!(store.checkpoint(&id).is_err());
}

#[test]
fn every_write_has_one_revision_and_audit_including_an_objection_after_publication() {
    let (dir, mut s) = open();
    let observer = Store::open(dir.path().join("state.sqlite3")).unwrap();
    let id: EngagementId = "local".parse().unwrap();
    let asset = artifact();
    let mut ops = vec!["schema.migrate"];
    macro_rules! commit {
        ($write:expr, $operation:literal) => {{
            ops.push($operation);
            let revision = $write.unwrap();
            assert_eq!(revision as usize, ops.len());
            assert_eq!(observer.revision().unwrap(), revision);
        }};
    }
    commit!(
        s.append_manifest(&id, &asset, &asset.digest),
        "engagement.revision"
    );
    commit!(
        s.append_manifest(&id, &asset, &asset.digest),
        "engagement.revision"
    );
    let mut lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "review".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    commit!(s.append_lead_revision(&id, &lead), "lead.revision");
    lead.revision = 2;
    lead.text = "updated".parse().unwrap();
    commit!(s.append_lead_revision(&id, &lead), "lead.revision");
    let mut run = Run::declare(id.clone(), asset.digest.clone());
    commit!(s.seed_historical_run_fixture(&run), "run.record");
    let run_revision = s.revision().unwrap();
    let mut step = RunStep {
        number: 1,
        step: "receipt".parse().unwrap(),
        request_digest: asset.digest.clone(),
        flow_id_floor: Some(u64::MAX),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };
    commit!(s.record_step(&run.id, &step), "run.step");
    step.effects = Some(Effect::None);
    commit!(s.record_step(&run.id, &step), "run.step");
    run.state = RunState::Finalized;
    run.cleanup = Cleanup::Complete;
    commit!(s.record_run(&run, Some(run_revision)), "run.record");
    let expected_head = s.checkpoint(&id).unwrap().1;
    let mut index = VerificationIndex {
        engagement: id.clone(),
        sequence: 1,
        record_id: VerificationId::generate(),
        run_id: run.id.clone(),
        lead_id: lead.lead_id.clone(),
        record: asset.clone(),
    };
    let (record, bytes) = publication_candidate(&s, &index, None);
    index.record = record;
    let intent: PublicationIntentV1 = serde_json::from_value(serde_json::json!({
        "schema": "scourge.publication-intent.v1", "intent_id": "P-one", "engagement": id, "run_id": run.id,
        "record_id": index.record_id, "record_digest": index.record.digest, "expected_head": expected_head,
        "state": "pending", "artifact_id": null
    })).unwrap();
    commit!(
        s.stage_publication_fixture(&intent, &bytes, std::slice::from_ref(&asset)),
        "fixture.publication.intent"
    );
    let mut wrong_bytes = bytes.clone();
    wrong_bytes.push(b' ');
    assert!(
        s.complete_publication_fixture(&intent.intent_id, &index.record, &wrong_bytes)
            .is_err()
    );
    assert_eq!(observer.revision().unwrap() as usize, ops.len());
    ops.push("publication.link");
    let revision = s
        .complete_publication_fixture(&intent.intent_id, &index.record, &bytes)
        .unwrap()
        .revision;
    assert_eq!(revision as usize, ops.len());
    assert_eq!(observer.revision().unwrap(), revision);
    let (before, head) = observer.checkpoint(&id).unwrap();
    assert_eq!(head.sequence, 1);
    assert_eq!(head.record_digest, Some(index.record.digest.clone()));
    let mut event = LeadEvent {
        lead_id: lead.lead_id,
        lead_revision: 2,
        kind: LeadEventKind::Objection {
            chain_sequence: head.sequence,
            chain_digest: head.record_digest.clone(),
        },
        actor: "operator".parse().unwrap(),
        reason: "review".parse().unwrap(),
        evidence: vec![asset],
        recorded_at: "2026-11-23T12:00:00Z".parse().unwrap(),
    };
    commit!(s.append_lead_event(&event), "lead.event");
    assert_eq!(observer.checkpoint(&id).unwrap(), (before + 1, head));
    event.kind = LeadEventKind::Deferred;
    commit!(s.append_lead_event(&event), "lead.event");
    let mut rows = observer
        .db
        .prepare("SELECT revision, operation FROM audit_events ORDER BY revision")
        .unwrap();
    let audits = rows
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        audits,
        ops.iter()
            .enumerate()
            .map(|(i, op)| ((i + 1) as i64, op.to_string()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn objections_bind_the_chain_head_and_only_the_objector_withdraws_append_only_history() {
    let (dir, mut s) = open();
    let id: EngagementId = "local".parse().unwrap();
    let asset = artifact();
    s.append_manifest(&id, &asset, &asset.digest).unwrap();
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "review".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    s.append_lead_revision(&id, &lead).unwrap();
    let head = s.checkpoint(&id).unwrap().1;
    let event = |kind, actor: &str| LeadEvent {
        lead_id: lead.lead_id.clone(),
        lead_revision: 1,
        kind,
        actor: actor.parse().unwrap(),
        reason: "review".parse().unwrap(),
        evidence: vec![],
        recorded_at: "2026-12-02T12:00:00Z".parse().unwrap(),
    };
    let objection = |sequence, digest: Option<Sha256Digest>| LeadEventKind::Objection {
        chain_sequence: sequence,
        chain_digest: digest,
    };
    // An objection that names a head other than the current one is a
    // revision conflict and writes nothing.
    let before = s.revision().unwrap();
    for stale in [
        objection(head.sequence + 1, head.record_digest.clone()),
        objection(head.sequence, Some(Sha256Digest::of(b"another head"))),
    ] {
        assert!(matches!(
            s.append_lead_event(&event(stale, "alice")),
            Err(StoreError::RevisionConflict)
        ));
    }
    // Nobody has an objection to withdraw yet.
    assert!(matches!(
        s.append_lead_event(&event(LeadEventKind::ObjectionWithdrawn, "alice")),
        Err(StoreError::SelectorNotFound)
    ));
    assert_eq!(s.revision().unwrap(), before);
    let current = objection(head.sequence, head.record_digest.clone());
    s.append_lead_event(&event(current.clone(), "alice"))
        .unwrap();
    // Another actor cannot withdraw alice's objection.
    assert!(matches!(
        s.append_lead_event(&event(LeadEventKind::ObjectionWithdrawn, "bob")),
        Err(StoreError::SelectorNotFound)
    ));
    s.append_lead_event(&event(LeadEventKind::ObjectionWithdrawn, "alice"))
        .unwrap();
    // A withdrawn objection cannot be withdrawn again; a new one can.
    assert!(matches!(
        s.append_lead_event(&event(LeadEventKind::ObjectionWithdrawn, "alice")),
        Err(StoreError::SelectorNotFound)
    ));
    s.append_lead_event(&event(current, "alice")).unwrap();
    s.append_lead_event(&event(LeadEventKind::ObjectionWithdrawn, "alice"))
        .unwrap();

    // The history is append-only: no write changes or removes an objection
    // or its withdrawal.
    let raw = rusqlite::Connection::open(dir.path().join("state.sqlite3")).unwrap();
    for statement in [
        "UPDATE lead_events SET kind='\"deferred\"' WHERE kind LIKE '%objection%'",
        "UPDATE lead_events SET reason='edited'",
        "DELETE FROM lead_events WHERE kind='\"objection_withdrawn\"'",
        "DELETE FROM lead_events",
    ] {
        let error = raw.execute(statement, []).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("lead event history is immutable"),
            "{statement}: {error}"
        );
    }
    let read = crate::store::read::ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let (view, detail) = read
        .snapshot(|snapshot| {
            let scope = snapshot.scope(id.clone())?;
            Ok((
                scope.lead(&lead.lead_id)?,
                scope.lead_detail(&lead.lead_id)?,
            ))
        })
        .unwrap();
    assert_eq!((view.objections, view.objection_withdrawals), (2, 2));
    assert_eq!(
        detail
            .events
            .iter()
            .map(|event| matches!(event.kind, LeadEventKind::Objection { .. }))
            .collect::<Vec<_>>(),
        [true, false, true, false]
    );
}

// ---- local index rebuild (bn-1o3) ----

struct IndexFixture {
    _dir: TempDir,
    path: std::path::PathBuf,
    engagement: EngagementId,
    originals: std::collections::BTreeMap<ArtifactId, Vec<u8>>,
}

impl IndexFixture {
    fn reader(
        &self,
    ) -> impl FnMut(&ArtifactId) -> std::result::Result<Vec<u8>, OriginalError> + '_ {
        move |id| {
            self.originals
                .get(id)
                .cloned()
                .ok_or(OriginalError::Missing)
        }
    }
}

/// A known-good store: a three-record chain, one pending publication, and a
/// run whose effects are unknown. Returns the fixture and a snapshot copy.
fn index_fixture() -> IndexFixture {
    let (dir, mut store) = open();
    let (first, revision) = declared_run(&mut store);
    let first = finalize_run(&mut store, &first, revision);
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "index witness".parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    };
    store
        .append_lead_revision(&first.engagement, &lead)
        .unwrap();
    let mut originals = std::collections::BTreeMap::new();
    let mut run = first.clone();
    for (n, artifact) in ["art_index_one", "art_index_two", "art_index_three"]
        .into_iter()
        .enumerate()
    {
        if n > 0 {
            run = Run::declare(first.engagement.clone(), first.experiment_digest.clone());
            let revision = store.seed_historical_run_fixture(&run).unwrap();
            run = finalize_run(&mut store, &run, revision);
        }
        let (intent, index, bytes) = stage_test_record(&mut store, &run, &lead, artifact);
        store
            .complete_publication_fixture(&intent.intent_id, &index.record, &bytes)
            .unwrap();
        originals.insert(index.record.artifact_id.clone(), bytes);
    }
    // Pending work: a staged publication that is not linked.
    let pending = Run::declare(first.engagement.clone(), first.experiment_digest.clone());
    let revision = store.seed_historical_run_fixture(&pending).unwrap();
    let pending = finalize_run(&mut store, &pending, revision);
    stage_test_record(&mut store, &pending, &lead, "art_index_pending");
    // An unfinished run with unknown effects.
    let mut unknown = Run::declare(first.engagement.clone(), first.experiment_digest.clone());
    unknown.effects = Effect::Unknown;
    store.seed_historical_run_fixture(&unknown).unwrap();
    let path = dir.path().join("state.sqlite3");
    let engagement = first.engagement.clone();
    drop(store);
    IndexFixture {
        _dir: dir,
        path,
        engagement,
        originals,
    }
}

/// Copy the store file family into a new directory, as an operator copies a
/// workspace before repairing it.
fn copy_store(from: &IndexFixture) -> (TempDir, std::path::PathBuf) {
    let copy = tempfile::tempdir().unwrap();
    let path = copy.path().join("state.sqlite3");
    Connection::open(&from.path)
        .unwrap()
        .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
        .unwrap();
    (copy, path)
}

fn table_rows(db: &Connection, table: &str, order: &str) -> Vec<Vec<String>> {
    let mut query = db
        .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
        .unwrap();
    let width = query.column_count();
    query
        .query_map([], |row| {
            (0..width)
                .map(|i| {
                    Ok(match row.get_ref(i)? {
                        ValueRef::Null => "NULL".to_owned(),
                        ValueRef::Integer(v) => v.to_string(),
                        ValueRef::Real(v) => v.to_string(),
                        ValueRef::Text(v) => String::from_utf8_lossy(v).into_owned(),
                        ValueRef::Blob(v) => format!("blob:{}", v.len()),
                    })
                })
                .collect()
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Everything the rebuild must never touch, and the index it rebuilds.
fn untouched(db: &Connection) -> Vec<Vec<Vec<String>>> {
    [
        ("runs", "id"),
        ("run_steps", "run_id, number"),
        ("publication_intents", "id"),
        ("publication_candidates", "intent_id"),
        ("leads", "id"),
        ("lead_revisions", "lead_id, revision"),
        ("lead_events", "id"),
    ]
    .into_iter()
    .map(|(table, order)| table_rows(db, table, order))
    .collect()
}

fn index_state(db: &Connection) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
    (
        table_rows(db, "verifications", "engagement_id, sequence"),
        table_rows(db, "engagements", "id"),
    )
}

/// Damage the derived index in the ways a bad edit, restore or crash could.
fn damage_index(path: &std::path::Path, how: &str) {
    let raw = Connection::open(path).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DROP TRIGGER verification_no_update;
         DROP TRIGGER verification_no_delete;",
    )
    .unwrap();
    match how {
        "empty" => {
            raw.execute_batch(
                "DELETE FROM verifications;
                 UPDATE engagements SET head_sequence=0, head_digest=NULL;",
            )
            .unwrap();
        }
        "corrupt" => {
            raw.execute_batch(
                "DELETE FROM verifications WHERE sequence=2;
                 UPDATE verifications SET record_digest=lower(hex(randomblob(32))) WHERE sequence=3;",
            )
            .unwrap();
        }
        "head" => {
            raw.execute_batch("UPDATE engagements SET head_digest=lower(hex(randomblob(32)));")
                .unwrap();
        }
        other => panic!("{other}"),
    }
}

#[test]
fn rebuild_restores_a_damaged_index_to_the_known_good_copy() {
    let good = index_fixture();
    let good_db = Connection::open(&good.path).unwrap();
    let want_index = index_state(&good_db);
    let want_rest = untouched(&good_db);
    let want_audit = table_rows(&good_db, "audit_events", "revision");
    assert_eq!(want_index.0.len(), 3);
    for how in ["empty", "corrupt", "head"] {
        let (_copy, path) = copy_store(&good);
        damage_index(&path, how);
        {
            let damaged = Connection::open(&path).unwrap();
            assert_ne!(index_state(&damaged), want_index, "{how}");
        }
        let mut store = Store::open(&path).unwrap();
        // The damage is visible as an integrity failure before the repair.
        assert!(
            matches!(
                store.checkpoint(&good.engagement),
                Err(StoreError::Integrity)
            ) || how == "empty",
            "{how}"
        );
        let rebuilt = store
            .rebuild_verification_index(&good.engagement, good.reader())
            .unwrap();
        assert_eq!(rebuilt.records.len(), 3, "{how}");
        assert_eq!(rebuilt.head.sequence, 3);
        assert!(rebuilt.revision.is_some());
        drop(store);
        let db = Connection::open(&path).unwrap();
        // Record IDs, heads and the index rows equal the known-good copy.
        assert_eq!(index_state(&db), want_index, "{how}");
        // Pending work, unknown effects, runs, leads and every intent and
        // staged candidate are exactly as they were.
        assert_eq!(untouched(&db), want_rest, "{how}");
        // History is the known-good history plus the one repair event.
        let audit = table_rows(&db, "audit_events", "revision");
        assert_eq!(audit[..want_audit.len()], want_audit[..], "{how}");
        assert_eq!(audit.len(), want_audit.len() + 1);
        assert_eq!(audit.last().unwrap()[1], "repair.index");
        // The immutability triggers are back and the chain reads as intact.
        // (the damage had also removed two of them; the repair restores them)
        let (_fresh_dir, fresh) = open();
        assert_eq!(
            super::repair::index_triggers(&db).unwrap(),
            super::repair::index_triggers(&fresh.db).unwrap(),
            "{how}"
        );
        assert!(db.execute("DELETE FROM verifications", []).is_err());
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.checkpoint(&good.engagement).unwrap().1.sequence,
            3,
            "{how}"
        );
    }
}

#[test]
fn repeat_rebuild_writes_nothing_and_gives_the_same_index() {
    let good = index_fixture();
    let (_copy, path) = copy_store(&good);
    damage_index(&path, "corrupt");
    let mut store = Store::open(&path).unwrap();
    let first = store
        .rebuild_verification_index(&good.engagement, good.reader())
        .unwrap();
    let after_first = (index_state(&store.db), audit_state(&store));
    let second = store
        .rebuild_verification_index(&good.engagement, good.reader())
        .unwrap();
    assert_eq!(second.revision, None);
    assert_eq!(second.rows_written, 0);
    assert_eq!(second.records, first.records);
    assert_eq!(second.head, first.head);
    assert_eq!((index_state(&store.db), audit_state(&store)), after_first);
    // An intact known-good index is never rewritten either.
    let mut intact = Store::open(&good.path).unwrap();
    let before = (index_state(&intact.db), audit_state(&intact));
    assert_eq!(
        intact
            .rebuild_verification_index(&good.engagement, good.reader())
            .unwrap()
            .revision,
        None
    );
    assert_eq!((index_state(&intact.db), audit_state(&intact)), before);
}

#[test]
fn interrupted_rebuild_leaves_the_visible_index_and_is_retryable() {
    let good = index_fixture();
    let good_db = Connection::open(&good.path).unwrap();
    let want = index_state(&good_db);
    let (_copy, path) = copy_store(&good);
    damage_index(&path, "empty");
    let damaged = index_state(&Connection::open(&path).unwrap());
    let rest = untouched(&Connection::open(&path).unwrap());
    // Interrupt after every write statement of the transaction in turn.
    for stop_at in 1..=5 {
        let mut store = Store::open(&path).unwrap();
        let audit = audit_state(&store);
        let error = store
            .rebuild_verification_index_with(&good.engagement, good.reader(), |step| {
                if step == stop_at {
                    Err(StoreError::Busy)
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(error, RebuildError::Store(StoreError::Busy)));
        // The visible index is exactly the pre-repair state, triggers
        // included, and nothing else moved.
        assert_eq!(index_state(&store.db), damaged, "stop {stop_at}");
        assert_eq!(untouched(&store.db), rest);
        assert_eq!(audit_state(&store), audit);
        assert_eq!(super::repair::index_triggers(&store.db).unwrap().len(), 1);
        drop(store);
        // Retrying from the same chain completes.
    }
    // Interrupted while reading originals, too.
    let mut store = Store::open(&path).unwrap();
    let mut reads = 0;
    let error = store
        .rebuild_verification_index(&good.engagement, |id| {
            reads += 1;
            if reads == 2 {
                Err(OriginalError::Unavailable)
            } else {
                good.originals
                    .get(id)
                    .cloned()
                    .ok_or(OriginalError::Missing)
            }
        })
        .unwrap_err();
    assert!(matches!(error, RebuildError::OriginalsUnavailable));
    assert_eq!(index_state(&store.db), damaged);
    store
        .rebuild_verification_index(&good.engagement, good.reader())
        .unwrap();
    assert_eq!(index_state(&store.db), want);
}

/// bn-2jkz: `repair index` drops an engagement revision row only when it is
/// provably the head copy a pre-bn-2vqc `engagement stop` indexed. The first
/// case is that shape and is dropped; every near miss keeps every row.
#[test]
fn stop_copy_repair_keeps_every_row_it_cannot_prove_was_copied() {
    const COPY: &str = "INSERT INTO engagement_revisions
         SELECT engagement_id, 2, manifest_artifact_id, manifest_digest, pass_digest
         FROM engagement_revisions WHERE engagement_id=?1 AND revision=1";
    const FENCE_COPY: &str =
        "UPDATE engagement_stops SET stopped_revision=2 WHERE engagement_id=?1";
    let good = index_fixture();
    let revisions = |db: &Connection| table_rows(db, "engagement_revisions", "revision");
    let fence = |db: &Connection| -> Option<i64> {
        db.query_row("SELECT stopped_revision FROM engagement_stops", [], |row| {
            row.get(0)
        })
        .optional()
        .unwrap()
    };
    for case in [
        "pre-fix-stop",
        "current-stop",
        "unfenced-copy",
        "buried-copy",
        "different-manifest",
        "no-stop-event",
        "admitted-request",
    ] {
        let (_copy, path) = copy_store(&good);
        if case != "no-stop-event" {
            Store::open(&path)
                .unwrap()
                .stop_engagement(&good.engagement)
                .unwrap();
        }
        let raw = Connection::open(&path).unwrap();
        let e = good.engagement.as_str();
        match case {
            "pre-fix-stop" | "buried-copy" | "admitted-request" => {
                raw.execute(COPY, [e]).unwrap();
                raw.execute(FENCE_COPY, [e]).unwrap();
            }
            "current-stop" => {}
            "unfenced-copy" => {
                raw.execute(COPY, [e]).unwrap();
            }
            "different-manifest" => {
                raw.execute(
                    "INSERT INTO engagement_revisions
                     SELECT engagement_id, 2, manifest_artifact_id,
                            lower(hex(randomblob(32))), pass_digest
                     FROM engagement_revisions WHERE engagement_id=?1 AND revision=1",
                    [e],
                )
                .unwrap();
                raw.execute(FENCE_COPY, [e]).unwrap();
            }
            "no-stop-event" => {
                raw.execute(COPY, [e]).unwrap();
                raw.execute(
                    "INSERT INTO engagement_stops (engagement_id, stopped_revision) VALUES (?1, 2)",
                    [e],
                )
                .unwrap();
            }
            other => panic!("{other}"),
        }
        match case {
            "buried-copy" => {
                // A later amendment indexes revision 3 above the copy.
                raw.execute(
                    "INSERT INTO engagement_revisions
                     SELECT engagement_id, 3, 'art_amended', lower(hex(randomblob(32))), pass_digest
                     FROM engagement_revisions WHERE engagement_id=?1 AND revision=1",
                    [e],
                )
                .unwrap();
            }
            "admitted-request" => {
                // A request admitted against revision 2, on a run that holds
                // no key yet.
                raw.execute(
                    "INSERT INTO request_keys (key, engagement_id, binding, command, input,
                         input_digest, run_id, receipt_revision, engagement_revision)
                     SELECT 'key-admitted', ?1, 'binding', 'verify', '{}', 'digest', id, 1, 2
                     FROM runs WHERE engagement_id=?1
                       AND id NOT IN (SELECT run_id FROM request_keys) LIMIT 1",
                    [e],
                )
                .map(|inserted| assert_eq!(inserted, 1))
                .unwrap();
            }
            _ => {}
        }
        let want = (revisions(&raw), fence(&raw));
        let audit = table_rows(&raw, "audit_events", "revision");
        let mut store = Store::open(&path).unwrap();
        let rebuilt = store
            .rebuild_verification_index(&good.engagement, good.reader())
            .unwrap();
        if case == "pre-fix-stop" {
            assert_eq!(
                rebuilt.dropped_stop_copy,
                Some(StopCopy {
                    dropped_revision: 2,
                    fenced_revision: 1,
                })
            );
            assert_eq!(rebuilt.rows_written, 0);
            assert_eq!(revisions(&raw), want.0[..1].to_vec());
            assert_eq!(fence(&raw), Some(1));
            let after = table_rows(&raw, "audit_events", "revision");
            assert_eq!(after[..audit.len()], audit[..]);
            assert_eq!(after.len(), audit.len() + 1);
            assert_eq!(after.last().unwrap()[1], "repair.index");
            let again = store
                .rebuild_verification_index(&good.engagement, good.reader())
                .unwrap();
            assert_eq!((again.revision, again.dropped_stop_copy), (None, None));
        } else {
            assert_eq!(rebuilt.dropped_stop_copy, None, "{case}");
            assert_eq!(rebuilt.revision, None, "{case}");
            assert_eq!((revisions(&raw), fence(&raw)), want, "{case}");
            assert_eq!(
                table_rows(&raw, "audit_events", "revision"),
                audit,
                "{case}"
            );
        }
    }
}

#[test]
fn broken_chain_or_missing_original_stays_an_integrity_failure() {
    let good = index_fixture();
    let first: ArtifactId = "art_index_one".parse().unwrap();
    let second: ArtifactId = "art_index_two".parse().unwrap();

    // A missing original: nothing is rewritten and the failure stays visible.
    let (_copy, path) = copy_store(&good);
    damage_index(&path, "corrupt");
    let damaged = index_state(&Connection::open(&path).unwrap());
    let mut store = Store::open(&path).unwrap();
    let error = store
        .rebuild_verification_index(&good.engagement, |id| {
            if *id == second {
                Err(OriginalError::Missing)
            } else {
                good.originals
                    .get(id)
                    .cloned()
                    .ok_or(OriginalError::Missing)
            }
        })
        .unwrap_err();
    match error {
        RebuildError::Chain(ChainFault::MissingOriginal {
            sequence,
            artifact_id,
        }) => assert_eq!((sequence, artifact_id), (2, second.clone())),
        other => panic!("{other:?}"),
    }
    assert_eq!(index_state(&store.db), damaged);
    assert!(matches!(
        store.checkpoint(&good.engagement),
        Err(StoreError::Integrity)
    ));

    // An original whose bytes changed.
    let mut tampered = good.originals.clone();
    tampered.get_mut(&first).unwrap().push(b' ');
    let error = store
        .rebuild_verification_index(&good.engagement, |id| {
            tampered.get(id).cloned().ok_or(OriginalError::Missing)
        })
        .unwrap_err();
    assert!(matches!(
        error,
        RebuildError::Chain(ChainFault::RecordMismatch { sequence: 1 })
    ));
    // An original that still describes the same record, run and position but
    // whose bytes differ: only its digest betrays it.
    let mut edited = good.originals.clone();
    let mut value = crate::canonical::parse(&edited[&first]).unwrap();
    value["engagement_revision"] = serde_json::json!(2);
    edited.insert(first.clone(), crate::canonical::to_vec(&value).unwrap());
    let error = store
        .rebuild_verification_index(&good.engagement, |id| {
            edited.get(id).cloned().ok_or(OriginalError::Missing)
        })
        .unwrap_err();
    assert!(matches!(
        error,
        RebuildError::Chain(ChainFault::RecordMismatch { sequence: 1 })
    ));
    // An original swapped for another record's valid bytes.
    let mut swapped = good.originals.clone();
    let other = swapped[&second].clone();
    swapped.insert(first.clone(), other);
    let error = store
        .rebuild_verification_index(&good.engagement, |id| {
            swapped.get(id).cloned().ok_or(OriginalError::Missing)
        })
        .unwrap_err();
    assert!(matches!(
        error,
        RebuildError::Chain(ChainFault::RecordMismatch { sequence: 1 })
    ));
    assert_eq!(index_state(&store.db), damaged);
    drop(store);

    // A broken ledger link (the write-ahead intent names another predecessor).
    let (_copy, path) = copy_store(&good);
    let mut store = Store::open(&path).unwrap();
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "DROP TRIGGER publication_intent_transition;
         PRAGMA foreign_keys=OFF;",
    )
    .unwrap();
    raw.execute(
        "UPDATE publication_intents SET expected_digest=?1 WHERE expected_sequence=1 AND state='complete'",
        [Sha256Digest::of(b"forged").as_str()],
    )
    .unwrap();
    let before = index_state(&raw);
    drop(raw);
    // A fresh connection already refuses the forged ledger at open.
    assert!(matches!(Store::open(&path), Err(StoreError::Integrity)));
    let error = store
        .rebuild_verification_index(&good.engagement, good.reader())
        .unwrap_err();
    assert!(matches!(
        error,
        RebuildError::Chain(ChainFault::BrokenLink { sequence: 2 })
    ));
    assert_eq!(index_state(&store.db), before);
    assert!(matches!(
        store.checkpoint(&good.engagement),
        Err(StoreError::Integrity)
    ));

    // A gap: a completed intent removed from the ledger.
    let (_copy, path) = copy_store(&good);
    let mut store = Store::open(&path).unwrap();
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DROP TRIGGER publication_intent_no_delete;
         DROP TRIGGER publication_candidate_no_delete;
         DELETE FROM publication_candidates WHERE intent_id IN
             (SELECT id FROM publication_intents WHERE expected_sequence=1 AND state='complete');
         DELETE FROM publication_intents WHERE expected_sequence=1 AND state='complete';",
    )
    .unwrap();
    drop(raw);
    let error = store
        .rebuild_verification_index(&good.engagement, good.reader())
        .unwrap_err();
    assert!(matches!(
        error,
        RebuildError::Chain(ChainFault::Gap { sequence: 2 })
    ));
}

// bn-158d: stores a crash left for SQLite to recover open without any
// operator step, for every command class.

fn lead_with(text: &str) -> LeadRevision {
    LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: text.parse().unwrap(),
        class: None,
        property: None,
        slots: Default::default(),
        proposed_policy: None,
        origin: crate::domain::LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    }
}

fn family_name(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

fn copy_family(from: &std::path::Path, to: &std::path::Path, suffixes: &[&str]) {
    for suffix in suffixes {
        std::fs::copy(family_name(from, suffix), family_name(to, suffix)).unwrap();
    }
}

fn workspace_of(path: &std::path::Path) -> String {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.query_row("SELECT workspace_id FROM store_workspace", [], |row| {
        row.get(0)
    })
    .unwrap()
}

/// What a crash while a writer was open leaves: the main file and the log
/// with a second lead only in the log. `keep` names the sidecars that
/// survive. Returns the image path and the workspace id.
fn wal_crash_image(
    dir: &TempDir,
    keep: &[&str],
    shm_len: Option<u64>,
) -> (std::path::PathBuf, String) {
    let (_bound, path) = sidecar_workspace(dir);
    let workspace = workspace_of(&path);
    let mut live = Store::open(&path).unwrap();
    live.db
        .execute_batch("PRAGMA wal_autocheckpoint=0")
        .unwrap();
    live.append_lead_revision(&"one".parse().unwrap(), &lead_with("only in the WAL"))
        .unwrap();
    let image = dir.path().join("image");
    std::fs::create_dir(&image).unwrap();
    let image = image.join("state.sqlite3");
    std::fs::copy(&path, &image).unwrap();
    copy_family(&path, &image, keep);
    if let Some(len) = shm_len {
        let shm = std::fs::OpenOptions::new()
            .write(true)
            .open(family_name(&image, "-shm"))
            .unwrap();
        shm.set_len(len).unwrap();
    }
    drop(live);
    (image, workspace)
}

/// A new store whose first writer was stopped switching it to WAL: staged in
/// rollback mode, with a hot journal. `header_switched` also leaves the WAL
/// bytes in the main file header, as when the switch had written them.
fn hot_journal_image(dir: &TempDir, header_switched: bool) -> (std::path::PathBuf, String) {
    let (_bound, path) = sidecar_workspace(dir);
    let workspace = workspace_of(&path);
    Store::open(&path).unwrap().checkpoint_new_file().unwrap();
    assert_eq!(sidecars(&path), [false, false]);
    let image = dir.path().join("image");
    std::fs::create_dir(&image).unwrap();
    let image = image.join("state.sqlite3");
    let raw = Connection::open(&path).unwrap();
    raw.execute_batch("PRAGMA cache_size=3; BEGIN; CREATE TABLE junk (x BLOB);")
        .unwrap();
    for _ in 0..200 {
        raw.execute("INSERT INTO junk VALUES (zeroblob(3000))", [])
            .unwrap();
    }
    raw.execute_batch("UPDATE store_revision SET revision = revision")
        .unwrap();
    std::fs::copy(&path, &image).unwrap();
    copy_family(&path, &image, &["-journal"]);
    assert!(family_name(&image, "-journal").metadata().unwrap().len() > 0);
    raw.execute_batch("ROLLBACK").unwrap();
    if header_switched {
        use std::os::unix::fs::FileExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&image)
            .unwrap();
        file.write_all_at(&[2, 2], 18).unwrap();
    }
    (image, workspace)
}

/// Copy the image for each command class, open it that way, and require the
/// acknowledged leads (and a following commit) to be there.
fn opens_for_every_command_class(image: &std::path::Path, workspace: &str, leads: u64) {
    let suffixes: Vec<&str> = ["-wal", "-shm", "-journal"]
        .into_iter()
        .filter(|suffix| family_name(image, suffix).exists())
        .collect();
    let engagement: EngagementId = "one".parse().unwrap();
    for class in ["read", "entry", "write"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite3");
        std::fs::copy(image, &path).unwrap();
        copy_family(image, &path, &suffixes);
        match class {
            "read" => {
                let seen = read::ReadStore::open(&path)
                    .unwrap()
                    .snapshot(|snapshot| {
                        Ok(snapshot.scope(engagement.clone())?.leads(10, 0)?.len())
                    })
                    .unwrap();
                assert_eq!(seen as u64, leads, "{class}");
            }
            "entry" => {
                let seen = read::ReadStore::open(&path)
                    .unwrap()
                    .snapshot(|snapshot| snapshot.scope(engagement.clone())?.entry_status())
                    .unwrap();
                assert_eq!(seen.leads, leads, "{class}");
            }
            _ => {
                let mut writer = Store::open_workspace(&path, workspace).unwrap();
                writer
                    .append_lead_revision(&engagement, &lead_with("after the crash"))
                    .unwrap();
                drop(writer);
                let seen = read::ReadStore::open(&path)
                    .unwrap()
                    .snapshot(|snapshot| {
                        Ok(snapshot.scope(engagement.clone())?.leads(10, 0)?.len())
                    })
                    .unwrap();
                assert_eq!(seen as u64, leads + 1, "{class}");
            }
        }
        // A rollback journal is gone and the store has the WAL a writer sets.
        assert!(!family_name(&path, "-journal").exists(), "{class}");
    }
}

#[test]
fn a_lone_wal_recovers_on_open_for_read_entry_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let (image, workspace) = wal_crash_image(&dir, &["-wal"], None);
    assert_eq!(sidecars(&image), [true, false]);
    opens_for_every_command_class(&image, &workspace, 2);
}

#[test]
fn an_shm_of_invalid_size_recovers_on_open_for_read_entry_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let (image, workspace) = wal_crash_image(&dir, &["-wal", "-shm"], Some(100));
    opens_for_every_command_class(&image, &workspace, 2);
}

#[test]
fn a_hot_rollback_journal_recovers_on_open_for_read_entry_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let (image, workspace) = hot_journal_image(&dir, false);
    opens_for_every_command_class(&image, &workspace, 1);
}

#[test]
fn a_new_store_stopped_in_the_wal_switch_recovers_on_open_for_read_entry_and_write() {
    let dir = tempfile::tempdir().unwrap();
    let (image, workspace) = hot_journal_image(&dir, true);
    opens_for_every_command_class(&image, &workspace, 1);
}

#[test]
fn a_rolled_back_wal_switch_leaves_no_log_that_blocks_reads() {
    // The switch created its log (a header of 32 bytes) and its index before
    // the stop; the journal rolls the file back to rollback mode.
    for shm_len in [None, Some(0), Some(32 * 1024)] {
        let dir = tempfile::tempdir().unwrap();
        let (image, workspace) = hot_journal_image(&dir, true);
        let sample = dir.path().join("sample.sqlite3");
        let live = Connection::open(&sample).unwrap();
        live.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1)")
            .unwrap();
        let log = std::fs::read(family_name(&sample, "-wal")).unwrap();
        std::fs::write(family_name(&image, "-wal"), &log[..32]).unwrap();
        if let Some(len) = shm_len {
            std::fs::write(family_name(&image, "-shm"), vec![0; len as usize]).unwrap();
        }
        drop(live);
        opens_for_every_command_class(&image, &workspace, 1);
    }
}

#[test]
fn recovery_leaves_a_file_without_the_sqlite_header_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite3");
    std::fs::write(&path, b"not a database at all").unwrap();
    std::fs::write(family_name(&path, "-wal"), b"stray").unwrap();
    assert!(read::ReadStore::open(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"not a database at all");
    assert_eq!(std::fs::read(family_name(&path, "-wal")).unwrap(), b"stray");
}

#[test]
fn a_wal_switch_stopped_after_its_header_recovers_on_open_for_read_entry_and_write() {
    // The store is in WAL mode, its log holds only a header, and the index is
    // missing, empty or still zero: the stop came while SQLite created them.
    for shm_len in [None, Some(0), Some(32 * 1024)] {
        let dir = tempfile::tempdir().unwrap();
        let (_bound, path) = sidecar_workspace(&dir);
        let workspace = workspace_of(&path);
        let sample = dir.path().join("sample.sqlite3");
        let live = Connection::open(&sample).unwrap();
        live.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1)")
            .unwrap();
        let log = std::fs::read(family_name(&sample, "-wal")).unwrap();
        let image = dir.path().join("image");
        std::fs::create_dir(&image).unwrap();
        let image = image.join("state.sqlite3");
        std::fs::copy(&path, &image).unwrap();
        assert_eq!(std::fs::read(&image).unwrap()[18..20], [2, 2]);
        std::fs::write(family_name(&image, "-wal"), &log[..32]).unwrap();
        if let Some(len) = shm_len {
            std::fs::write(family_name(&image, "-shm"), vec![0; len as usize]).unwrap();
        }
        drop(live);
        opens_for_every_command_class(&image, &workspace, 1);
    }
}

/// M2.9.2: every lead-scoped event read searches `lead_events_by_lead`. Without
/// the index each is a scan of the whole table, and a listing of N leads (the
/// objection counts of `Scope::leads`, which `next` runs) does N scans: with
/// 10,000 leads `next` took about 22 s. The statements are the ones in
/// `read.rs` (`Scope::leads`, `Scope::lead`, `Scope::lead_detail`).
#[test]
fn lead_scoped_event_reads_search_the_lead_event_index() {
    let (_dir, store) = open();
    for statement in [
        "SELECT lead_revision, kind, actor, reason, evidence_refs, recorded_at
         FROM lead_events WHERE lead_id=? ORDER BY id",
        "SELECT l.id, (SELECT MAX(revision) FROM lead_revisions WHERE lead_id=l.id),
                EXISTS(SELECT 1 FROM verifications WHERE engagement_id=l.engagement_id AND lead_id=l.id),
                (SELECT count(*) FROM lead_events
                 WHERE lead_id=l.id AND json_type(kind, '$.objection')='object'),
                (SELECT count(*) FROM lead_events
                 WHERE lead_id=l.id AND kind='\"objection_withdrawn\"')
         FROM leads l WHERE l.engagement_id=? ORDER BY l.id LIMIT ? OFFSET ?",
    ] {
        let plan: Vec<String> = store
            .db
            .prepare(&format!("EXPLAIN QUERY PLAN {statement}"))
            .unwrap()
            .query_map(
                rusqlite::params_from_iter(["L-0", "1", "0"].into_iter().take(statement.matches('?').count())),
                |row| row.get(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            !plan.iter().any(|step| step.contains("SCAN lead_events")),
            "{plan:#?}"
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("lead_events USING") && step.contains("lead_events_by_lead")),
            "{plan:#?}"
        );
    }
}

/// Migration 25 rebuilds `run_cleanup` to admit a removal confirmed by its
/// owner read (bn-3e9a): every row and every trigger survives the rebuild.
#[test]
fn migration_v25_keeps_cleanup_rows_and_their_triggers() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("v24.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    register_store_functions(&db).unwrap();
    let transaction = db.transaction().unwrap();
    for migration in &MIGRATIONS[..24] {
        transaction.execute_batch(migration).unwrap();
    }
    transaction
        .execute(
            "INSERT INTO engagements (id, head_sequence, head_digest) VALUES ('legacy', 0, NULL)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
                 effects, oracle_result, reproduction, cleanup)
             VALUES ('run_legacy', 'legacy', 'rk_legacy', ?1, 'finalized', '[]',
                 'none', 'invalid', 'not_attempted', 'unknown')",
            [Sha256Digest::of(b"legacy experiment").as_str()],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO run_cleanup (run_id, round, object, plant_step, plant_request_digest,
                 object_id, ownership, cleanup_step, cleanup_request_digest, flow_id_floor,
                 instrument_reference, effects, response_status, flow_refs, outcome)
             VALUES ('run_legacy', '1', 'primary', '3', ?1, NULL, 'pending', NULL, NULL, NULL,
                 NULL, NULL, NULL, '[]', 'owed')",
            [Sha256Digest::of(b"legacy plant").as_str()],
        )
        .unwrap();
    let triggers = |db: &rusqlite::Transaction<'_>| {
        db.prepare("SELECT name FROM sqlite_schema WHERE type='trigger' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let before = triggers(&transaction);
    transaction.execute_batch(MIGRATIONS[24]).unwrap();
    assert_eq!(triggers(&transaction), before);
    let (rows, table): (i64, String) = transaction
        .query_row(
            "SELECT (SELECT count(*) FROM run_cleanup WHERE run_id='run_legacy' AND outcome='owed'),
                    (SELECT sql FROM sqlite_schema WHERE name='run_cleanup')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(rows, 1);
    assert!(table.contains("C.primary.read.request"));
    // No trigger still names the table the rebuild dropped.
    let stale: i64 = transaction
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE sql LIKE '%run_cleanup_before_confirm%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stale, 0);
}

/// Migration 26 records an operator resource's delete key with its object
/// (bn-2pvh). A store from before it reads with no delete key, every row
/// survives with none, and the key is present only with the object key and
/// fixed once the object key is recorded.
#[test]
fn migration_v26_adds_a_delete_key_fixed_with_the_object_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("v25.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    register_store_functions(&db).unwrap();
    let transaction = db.transaction().unwrap();
    for migration in &MIGRATIONS[..25] {
        transaction.execute_batch(migration).unwrap();
    }
    transaction
        .execute(
            "INSERT INTO engagements (id, head_sequence, head_digest) VALUES ('legacy', 0, NULL)",
            [],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
                 effects, oracle_result, reproduction, cleanup)
             VALUES ('R-legacy', 'legacy', 'rk_legacy', ?1, 'finalized', '[]',
                 'none', 'invalid', 'not_attempted', 'unknown')",
            [Sha256Digest::of(b"legacy experiment").as_str()],
        )
        .unwrap();
    transaction
        .execute(
            "INSERT INTO run_cleanup (run_id, round, object, plant_step, plant_request_digest,
                 object_id, ownership, cleanup_step, cleanup_request_digest, flow_id_floor,
                 instrument_reference, effects, response_status, flow_refs, outcome)
             VALUES ('R-legacy', '1', 'primary', '3', ?1, 'o-1', 'established', NULL, NULL,
                 NULL, NULL, NULL, NULL, '[]', 'owed')",
            [Sha256Digest::of(b"legacy plant").as_str()],
        )
        .unwrap();
    let run: RunId = "R-legacy".parse().unwrap();
    // A reader of the older store sees the object with no delete key.
    let before = super::obligations::run_obligations(&transaction, &run, 25).unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].object_id.as_deref(), Some("o-1"));
    assert_eq!(before[0].delete_key, None);
    transaction.execute_batch(MIGRATIONS[25]).unwrap();
    assert_eq!(
        super::obligations::run_obligations(&transaction, &run, 26).unwrap(),
        before
    );
    // An object recorded without a delete key never gains one later.
    assert!(
        transaction
            .execute(
                "UPDATE run_cleanup SET delete_key='o-1.txt' WHERE run_id='R-legacy'",
                [],
            )
            .is_err()
    );
    // A delete key needs the object key, and a climbing value is refused.
    for (object_id, ownership, key) in [
        (None, "pending", "file-1.txt"),
        (Some("o-2"), "established", ".."),
        (Some("o-2"), "established", "a//b"),
        (Some("o-2"), "established", "a b"),
    ] {
        assert!(
            transaction
                .execute(
                    "INSERT INTO run_cleanup (run_id, round, object, plant_step,
                         plant_request_digest, object_id, ownership, flow_refs, outcome,
                         delete_key)
                     VALUES ('R-legacy', '1', 'control', '4', ?1, ?2, ?3, '[]', 'owed', ?4)",
                    rusqlite::params![
                        Sha256Digest::of(b"legacy control").as_str(),
                        object_id,
                        ownership,
                        key
                    ],
                )
                .is_err(),
            "{key}"
        );
    }
    transaction
        .execute(
            "INSERT INTO run_cleanup (run_id, round, object, plant_step, plant_request_digest,
                 object_id, ownership, flow_refs, outcome, delete_key)
             VALUES ('R-legacy', '1', 'control', '4', ?1, 'o-2', 'established', '[]', 'owed',
                 'file-2.txt')",
            [Sha256Digest::of(b"legacy control").as_str()],
        )
        .unwrap();
    let after = super::obligations::run_obligations(&transaction, &run, 26).unwrap();
    assert_eq!(after[1].delete_key.as_deref(), Some("file-2.txt"));
    // Fixed once recorded: never changed or dropped.
    for sql in [
        "UPDATE run_cleanup SET delete_key='file-9.txt' WHERE object='control'",
        "UPDATE run_cleanup SET delete_key=NULL WHERE object='control'",
    ] {
        assert!(transaction.execute(sql, []).is_err(), "{sql}");
    }
}

/// A store with one run whose primary removal was answered 200 and is in
/// flight, with its C step holding the removal's and the read's flows.
fn confirmed_removal_in_flight() -> (TempDir, std::path::PathBuf, Store, RunId, RunCleanup) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite3");
    let mut store = Store::open(&path).unwrap();
    let engagement = "local".parse().unwrap();
    let asset = artifact();
    store
        .append_manifest(&engagement, &asset, &asset.digest)
        .unwrap();
    let mut run = Run::declare(engagement, asset.digest);
    run.state = RunState::Finalized;
    run.oracle_result = Some(OracleResult::True);
    store.seed_historical_run_fixture(&run).unwrap();
    let flow = |step: &str, flow_id| Flow {
        step: step.parse().unwrap(),
        flow_id: Some(flow_id),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    };
    let flows = vec![
        flow("C.primary.request", 77),
        flow("C.primary.read.request", 78),
    ];
    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: 3,
        plant_request_digest: Sha256Digest::of(b"plant intent"),
        object_id: Some("run-object".parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(&run.id, &cleanup).unwrap();
    cleanup.cleanup_step = Some(12);
    cleanup.cleanup_request_digest = Some(Sha256Digest::of(b"remove intent"));
    let mut step = RunStep {
        number: 12,
        step: "round.1.C".parse().unwrap(),
        request_digest: cleanup.cleanup_request_digest.clone().unwrap(),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    store.record_step(&run.id, &step).unwrap();
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(&run.id, &cleanup).unwrap();
    step.instrument_reference = Some("flow:77".parse().unwrap());
    step.effects = Some(Effect::Observed);
    step.flows = flows.clone();
    store.record_step(&run.id, &step).unwrap();
    cleanup.instrument_reference = Some("flow:77".parse().unwrap());
    cleanup.effects = Some(Effect::Observed);
    cleanup.response_status = Some(200);
    cleanup.flows = flows;
    cleanup.outcome = CleanupObjectOutcome::Complete;
    (dir, path, store, run.id, cleanup)
}

/// A removal answered 200 is complete only when the row records that its
/// confirming read answered 404 or 410, in the store's own write check and
/// in SQL (bn-37lp). The recorded status is fixed once written.
#[test]
fn a_confirmed_removal_is_complete_only_with_a_404_or_410_read_status() {
    let (_dir, _path, mut store, run, complete) = confirmed_removal_in_flight();
    for status in [None, Some(200), Some(204), Some(500), Some(42)] {
        let mut unconfirmed = complete.clone();
        unconfirmed.confirm_status = status;
        // Refused by the write check before SQL sees it.
        assert!(
            matches!(
                store.record_cleanup(&run, &unconfirmed),
                Err(StoreError::Conflict)
            ),
            "{status:?}"
        );
    }
    // The same rows written directly are refused by the store itself.
    for status in [None, Some("200"), Some("500"), Some("4x4")] {
        assert!(
            store
                .db
                .execute(
                    "UPDATE run_cleanup SET instrument_reference='flow:77', effects='observed',
                         response_status='200', flow_refs=?2, outcome='complete',
                         confirm_status=?3
                     WHERE run_id=?1 AND object='primary'",
                    params![run.as_str(), json(&complete.flows).unwrap(), status],
                )
                .is_err(),
            "{status:?}"
        );
    }
    // A read status is never kept on a 204 removal or an in-flight row.
    let mut on_204 = complete.clone();
    on_204.response_status = Some(204);
    on_204.confirm_status = Some(404);
    assert!(store.record_cleanup(&run, &on_204).is_err());
    let mut in_flight = store.recover_cleanup(&run).unwrap()[0].clone();
    in_flight.confirm_status = Some(404);
    assert!(store.record_cleanup(&run, &in_flight).is_err());

    for gone in [404, 410] {
        let (_dir, _path, mut store, run, mut complete) = confirmed_removal_in_flight();
        complete.confirm_status = Some(gone);
        assert_eq!(
            store.record_cleanup(&run, &complete).unwrap(),
            Cleanup::Complete
        );
        assert_eq!(store.recover_cleanup(&run).unwrap(), [complete.clone()]);
        // Once recorded the read's status never changes or goes away.
        let mut changed = complete.clone();
        changed.confirm_status = Some(if gone == 404 { 410 } else { 404 });
        assert!(store.record_cleanup(&run, &changed).is_err());
        for sql in [
            "UPDATE run_cleanup SET confirm_status=NULL",
            "UPDATE run_cleanup SET confirm_status='200'",
            "UPDATE run_cleanup SET confirm_status=CASE confirm_status WHEN '404' THEN '410' ELSE '404' END",
        ] {
            assert!(store.db.execute(sql, []).is_err(), "{sql}");
        }
    }

    // A read that did not show the object gone keeps its status on an
    // unknown row.
    let (_dir, _path, mut store, run, complete) = confirmed_removal_in_flight();
    let mut unknown = complete.clone();
    unknown.outcome = CleanupObjectOutcome::Unknown;
    unknown.confirm_status = Some(200);
    assert_eq!(
        store.record_cleanup(&run, &unknown).unwrap(),
        Cleanup::Unknown
    );
    assert_eq!(store.recover_cleanup(&run).unwrap(), [unknown]);
}

/// Migration 27 adds the confirming read's status (bn-37lp). A removal
/// completed before it keeps no status and stays complete: it can be written
/// again unchanged and gain its originals, but never gains a status other
/// than 404 or 410.
#[test]
fn migration_v27_keeps_a_complete_removal_recorded_without_its_read_status() {
    let (_dir, path, mut store, run, mut complete) = confirmed_removal_in_flight();
    complete.confirm_status = Some(404);
    store.record_cleanup(&run, &complete).unwrap();
    drop(store);
    // Take the store back to schema 26, as a store written before the
    // migration: the row has no read status.
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "DROP TABLE work_links;
         ALTER TABLE lead_revisions DROP COLUMN fetch;
         DROP TABLE coverage_cells;
         DROP TABLE run_held_reproduction;
         DROP TRIGGER run_check_cleanup_status_insert;
         DROP TRIGGER run_check_cleanup_status_update;
         ALTER TABLE run_check_cleanup DROP COLUMN confirm_status;
         ALTER TABLE run_check_cleanup DROP COLUMN response_status;
         DROP TRIGGER run_cleanup_confirm_status_insert;
         DROP TRIGGER run_cleanup_confirm_status_update;
         ALTER TABLE run_cleanup DROP COLUMN confirm_status;
         PRAGMA user_version = 26;",
    )
    .unwrap();
    let mut legacy = complete.clone();
    legacy.confirm_status = None;
    assert_eq!(
        super::cleanup_objects_at(&db, &run, 26).unwrap(),
        [legacy.clone()]
    );
    drop(db);

    let mut store = Store::open(&path).unwrap();
    assert_eq!(
        pragma(&store.db, "user_version").unwrap() as usize,
        MIGRATIONS.len()
    );
    assert_eq!(store.recover_cleanup(&run).unwrap(), [legacy.clone()]);
    assert_eq!(store.recover_run(&run).unwrap().cleanup, Cleanup::Complete);
    // Written again unchanged, as reconciliation does.
    assert_eq!(
        store.reconcile_recorded_cleanup(&run, &legacy).unwrap(),
        Cleanup::Complete
    );
    // Its flows may still gain their retained originals.
    store
        .db
        .execute(
            "UPDATE run_cleanup SET flow_refs=flow_refs WHERE run_id=?1",
            [run.as_str()],
        )
        .unwrap();
    // It never gains a status that does not show the object gone.
    let mut wrong = legacy.clone();
    wrong.confirm_status = Some(200);
    assert!(store.record_cleanup(&run, &wrong).is_err());
    assert!(
        store
            .db
            .execute("UPDATE run_cleanup SET confirm_status='200'", [])
            .is_err()
    );
    // A new complete row without the status is still refused.
    let mut fresh = legacy.clone();
    fresh.round = 2;
    assert!(store.record_cleanup(&run, &fresh).is_err());
}

/// bn-23m6: a verify run that ends holding its reproduction object releases
/// its conflict claims, so the next verify in the engagement is admitted.
/// Any other unresolved object still keeps them.
#[test]
fn a_held_reproduction_object_does_not_block_the_next_verify() {
    use super::request_tests::{
        admit_verification, seed_recoverable_verification, verification_claim, verification_run,
    };
    fn held_then_next(hold: bool, control_owed: bool) -> bool {
        let (_dir, mut store) = open();
        let scope = RequestScope::new("held".parse().unwrap(), "one".parse().unwrap());
        let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
        let claim = verification_claim(&lead, &manifest);
        let keys = BTreeSet::from(["pass:held".to_owned(), "session:alice".to_owned()]);
        let first = verification_run(&scope.engagement, &claim, &manifest);
        let input = Invocation::new("verify", serde_json::json!({"lead_id": lead}))
            .normalize()
            .unwrap();
        admit_verification(
            &mut store, &scope, &input, &first, &claim, &manifest, &artifact,
        )
        .unwrap();
        store.claim_conflicts(&first.id, &keys).unwrap();
        let plant = |number: u64, step: &str, digest: &[u8]| RunStep {
            number,
            step: step.parse().unwrap(),
            request_digest: Sha256Digest::of(digest),
            flow_id_floor: None,
            instrument_reference: None,
            effects: Some(Effect::Observed),
            flows: Vec::new(),
        };
        store
            .record_step(&first.id, &plant(3, "round.1.P", b"plant"))
            .unwrap();
        store
            .record_step(&first.id, &plant(4, "round.1.P2", b"control"))
            .unwrap();
        let mut primary = pending_cleanup();
        primary.ownership = CleanupOwnership::Established;
        primary.object_id = Some("held-object".parse().unwrap());
        store.record_cleanup(&first.id, &primary).unwrap();
        if control_owed {
            let mut control = primary.clone();
            control.object = CleanupObjectRole::Control;
            control.plant_step = 4;
            control.plant_request_digest = Sha256Digest::of(b"control");
            control.object_id = Some("control-object".parse().unwrap());
            store.record_cleanup(&first.id, &control).unwrap();
        }
        if hold {
            ExecutionStore::fixture(&mut store)
                .hold_reproduction(
                    &first.id,
                    1,
                    "alice_verify",
                    "http://127.0.0.1:9/app/api/orders/held-object",
                    "http://127.0.0.1:9/app/api/orders/held-object",
                    "http://127.0.0.1:9/app/api/orders/held-object",
                )
                .unwrap();
        }
        store
            .db
            .execute(
                "UPDATE runs SET state='finalized', effects='observed', cleanup=?2 WHERE id=?1",
                [first.id.as_str(), "unknown"],
            )
            .unwrap();

        let second_scope = RequestScope::new("held".parse().unwrap(), "two".parse().unwrap());
        let second = verification_run(&scope.engagement, &claim, &manifest);
        admit_verification(
            &mut store,
            &second_scope,
            &input,
            &second,
            &claim,
            &manifest,
            &artifact,
        )
        .unwrap();
        store.claim_conflicts(&second.id, &keys).is_ok()
    }
    assert!(
        held_then_next(true, false),
        "a held object is not a conflict"
    );
    assert!(
        !held_then_next(false, false),
        "an owed object still conflicts"
    );
    assert!(
        !held_then_next(true, true),
        "an owed object beside the held one still conflicts"
    );
}

/// A store with one check obligation and one held reproduction in flight,
/// seeded past the begin guards, which are not under test.
fn in_flight_removals() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    store
        .db
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             DROP TRIGGER run_check_cleanup_intent;
             DROP TRIGGER run_held_reproduction_begin;
             INSERT INTO run_check_cleanup (run_id, property, object_id, ownership, outcome)
                 VALUES ('r1', 'orders', 'o-1', 'established', 'in_flight');
             INSERT INTO run_held_reproduction
                 (run_id, round, object, session, removal_url, read_url, release_run,
                  outcome)
                 VALUES ('r1', '1', 'primary', 's', 'http://t/o', 'http://t/o', 'r2',
                         'in_flight');",
        )
        .unwrap();
    (dir, store)
}

/// An SQL literal for a status column: text for the check's, a number for
/// the hold's.
fn status_literal(status: Option<u16>, text: bool) -> String {
    match (status, text) {
        (None, _) => "NULL".to_owned(),
        (Some(status), true) => format!("'{status}'"),
        (Some(status), false) => status.to_string(),
    }
}

fn settle_check(
    store: &Store,
    outcome: &str,
    status: Option<u16>,
    confirm: Option<u16>,
) -> rusqlite::Result<usize> {
    store.db.execute(
        &format!(
            "UPDATE run_check_cleanup SET outcome='{outcome}', response_status={},
                 confirm_status={}",
            status_literal(status, true),
            status_literal(confirm, true)
        ),
        [],
    )
}

fn settle_held(
    store: &Store,
    outcome: &str,
    status: Option<u16>,
    confirm: Option<u16>,
) -> rusqlite::Result<usize> {
    store.db.execute(
        &format!(
            "UPDATE run_held_reproduction SET outcome='{outcome}', response_status={},
                 confirm_status={}",
            status_literal(status, false),
            status_literal(confirm, false)
        ),
        [],
    )
}

/// A check obligation, or a held reproduction, is complete only with a 204
/// removal and no read, or a 2xx removal confirmed by a 404 or 410 read, in
/// SQL itself (bn-2pfw). Each status is fixed once recorded.
#[test]
fn migration_v29_holds_check_and_held_removals_to_the_confirming_read() {
    let (_dir, store) = in_flight_removals();
    for (status, confirm) in [
        (None, None),
        (Some(200), None),
        (Some(200), Some(200)),
        (Some(200), Some(500)),
        (Some(204), Some(404)),
        (Some(403), Some(404)),
    ] {
        assert!(
            settle_check(&store, "complete", status, confirm).is_err(),
            "{status:?} {confirm:?}"
        );
        assert!(
            settle_held(&store, "complete", status, confirm).is_err(),
            "{status:?} {confirm:?}"
        );
    }
    // A read status is never kept on a removal that was not a non-204 2xx.
    assert!(settle_check(&store, "unknown", Some(403), Some(404)).is_err());
    assert!(settle_held(&store, "unknown", Some(403), Some(404)).is_err());
    // A read that does not show the object gone settles the row unknown, and
    // the statuses are then fixed.
    assert_eq!(
        settle_check(&store, "unknown", Some(200), Some(200)).unwrap(),
        1
    );
    assert_eq!(
        settle_held(&store, "unknown", Some(200), Some(200)).unwrap(),
        1
    );
    assert!(settle_check(&store, "unknown", Some(200), Some(404)).is_err());
    assert!(settle_check(&store, "unknown", Some(200), None).is_err());
    assert!(settle_held(&store, "unknown", Some(200), Some(404)).is_err());

    // A refused removal keeps only its own status.
    let (_dir, store) = in_flight_removals();
    assert_eq!(settle_check(&store, "failed", Some(403), None).unwrap(), 1);
    assert_eq!(settle_held(&store, "failed", Some(403), None).unwrap(), 1);

    // What shows the object gone completes it.
    for (status, confirm) in [(204, None), (200, Some(404)), (201, Some(410))] {
        let (_dir, store) = in_flight_removals();
        assert_eq!(
            settle_check(&store, "complete", Some(status), confirm).unwrap(),
            1
        );
        assert_eq!(
            settle_held(&store, "complete", Some(status), confirm).unwrap(),
            1
        );
    }
}
