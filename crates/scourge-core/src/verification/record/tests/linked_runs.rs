//! A run with more rounds than one record can cite is published as linked
//! records that share its run ID (docs/adr/record-round-limit.md). These
//! tests publish such runs through the verifier and read them back through
//! every shared reader: the snapshot, status, the coherent finding and the
//! local index.

use super::*;
use crate::verification::status::{
    Audience, RegistrySnapshot, Status, StatusComputer, StatusSnapshot, standing_true_records,
};

/// Append one more round, taken from a fresh fixture of `case`, to `target`.
/// Its originals are copied under new artifact IDs so every round cites its
/// own evidence.
fn append_round(target: &mut Fixture, case: F2Case) {
    let number = target.rounds.len() as u64 + 1;
    let source = fixture(case);
    let copies: HashMap<String, Artifact> = source
        .evidence
        .bytes
        .lock()
        .unwrap()
        .iter()
        .map(|(id, bytes)| {
            (
                id.clone(),
                target
                    .evidence
                    .insert(&format!("r{number}_{id}"), bytes.clone()),
            )
        })
        .collect();
    let mut round = source.rounds[0].clone();
    round.number = number;
    for flow in &mut round.flows {
        if let Some(original) = &mut flow.reference.original {
            *original = copies[original.artifact_id.as_str()].clone();
        }
    }
    for cleanup in &mut round.cleanup {
        cleanup.round = number;
        for flow in &mut cleanup.flows {
            if let Some(original) = &mut flow.original {
                *original = copies[original.artifact_id.as_str()].clone();
            }
        }
    }
    target.retained.extend(
        source
            .retained
            .iter()
            .map(|artifact| copies[artifact.artifact_id.as_str()].clone()),
    );
    target.rounds.push(round);
}

/// A run of these rounds, in order, under one run ID.
pub(super) fn run_of(cases: &[F2Case]) -> Fixture {
    let (first, rest) = cases.split_first().unwrap();
    let mut run = fixture(*first);
    for case in rest {
        append_round(&mut run, *case);
    }
    run
}

/// Seven rounds, four of them true: three records of 3, 3 and 1 rounds.
pub(super) const SEVEN: [F2Case; 7] = [
    F2Case::True,
    F2Case::False,
    F2Case::True,
    F2Case::False,
    F2Case::True,
    F2Case::False,
    F2Case::True,
];

pub(super) fn intermittent() -> VerificationContext {
    let mut context = context();
    context.profile = Profile::RuntimeIntermittentV1;
    context
}

fn status_of(
    snapshot: &LinkedEvidenceSnapshot,
    lead: &crate::ids::LeadId,
) -> crate::verification::status::Computed {
    StatusComputer::compute(
        lead,
        &StatusSnapshot::from_capture(Ok(snapshot.clone())).unwrap(),
        Audience::Internal,
        &RegistrySnapshot::compiled(),
    )
}

fn capture(
    publication: &PublicationStore,
    run: &Fixture,
    lead: &crate::ids::LeadId,
) -> Result<LinkedEvidenceSnapshot, RecordError> {
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let chain = reader
        .snapshot(|s| s.scope(run.engagement.clone())?.linked_chain(lead))
        .map_err(|_| RecordError::InvalidRecord)?;
    capture_linked_with(&run.evidence, &chain, lead)
}

/// Whether `scourge status` reads the engagement's chain as broken.
fn entry_broken(publication: &PublicationStore, run: &Fixture) -> bool {
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    reader
        .snapshot(|s| s.scope(run.engagement.clone())?.entry_status())
        .unwrap()
        .broken_chain
}

#[test]
fn a_run_longer_than_one_record_is_published_as_linked_parts_and_judged_as_one_run() {
    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();

    // Three records, parts 1 to 3 of 3, on consecutive sequences, each
    // naming the one before it, with run-wide round numbers.
    let parts = &published.parts;
    assert_eq!(parts.len(), 3);
    let spans = parts
        .iter()
        .map(|part| {
            let declared = part.record.part.as_ref().unwrap();
            (
                part.record.sequence,
                declared.index,
                declared.of,
                declared.first_round,
                declared.last_round,
                part.record
                    .rounds
                    .iter()
                    .map(|r| r.number)
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        spans,
        [
            (1, 1, 3, 1, 3, vec![1, 2, 3]),
            (2, 2, 3, 4, 6, vec![4, 5, 6]),
            (3, 3, 3, 7, 7, vec![7]),
        ]
    );
    for pair in parts.windows(2) {
        assert_eq!(
            pair[1].record.prev_record_digest.as_ref(),
            Some(&pair[0].artifact.digest)
        );
        assert_eq!(pair[1].record.run_id, pair[0].record.run_id);
    }
    // Each part summarizes its own rounds and re-evaluates on its own.
    assert_eq!(parts[0].record.reproduction, Reproduction::Intermittent);
    assert_eq!(parts[2].record.reproduction, Reproduction::Reproduced);
    for part in parts {
        assert!(read_record(&run.evidence, &part.artifact).is_ok());
    }

    // The run is judged as one: k of n over all seven rounds, under the last
    // part's ID.
    assert_eq!(published.stored.artifact, parts[2].artifact);
    assert_eq!(published.stored.record.record_id, parts[2].record.record_id);
    assert_eq!(published.stored.record.rounds.len(), 7);
    assert_eq!(published.stored.record.part, None);
    assert_eq!(published.stored.record.result, OracleResult::True);
    assert_eq!(
        published.stored.record.reproduction,
        Reproduction::Intermittent
    );
    assert_eq!(
        publication
            .store
            .checkpoint(&run.engagement)
            .unwrap()
            .1
            .sequence,
        3
    );
    assert_eq!(publication.store.publications(&run.run).unwrap().len(), 3);

    let lead = published.stored.record.lead_id.clone();
    let linked = capture(&publication, &run, &lead).unwrap();
    let runs = linked.runs().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].record(), &published.stored.record);
    assert_eq!(
        linked.reevaluate(&published.stored.artifact).unwrap(),
        published.stored.record
    );
    let computed = status_of(&linked, &lead);
    assert_eq!(
        computed.status_record.as_ref(),
        Some(&parts[2].record.record_id)
    );
    assert!(!standing_true_records(&linked, &RegistrySnapshot::compiled()).is_empty());

    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let projected = crate::verification::coherent_read::read_with(
        &reader,
        &run.engagement,
        &lead,
        Audience::Internal,
        1,
        |_| Ok(Some(serde_json::json!({"sequence": 3}))),
        |_, _| Ok(linked.clone()),
    )
    .unwrap();
    let finding = projected.finding.expect("a verified intermittent finding");
    assert_eq!(
        (finding.true_rounds, finding.declared_rounds),
        (Some(4), Some(7))
    );

    // The local index lists the run's records in part order.
    let records = reader
        .snapshot(|s| s.scope(run.engagement.clone())?.run_records(&run.run))
        .unwrap();
    assert_eq!(
        records
            .iter()
            .map(|r| (r.sequence, r.part_index, r.part_of))
            .collect::<Vec<_>>(),
        [(1, 1, 3), (2, 2, 3), (3, 3, 3)]
    );
    let shown = reader
        .snapshot(|s| {
            s.scope(run.engagement.clone())?
                .record(&parts[1].record.record_id)
        })
        .unwrap();
    assert_eq!(shown.part, parts[1].record.part);
    assert_eq!(shown.run_records, records);
}

#[test]
fn a_run_that_fits_one_record_is_published_without_a_part() {
    let run = run_of(&SEVEN[..3]);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    assert_eq!(published.parts.len(), 1);
    assert_eq!(published.stored.record.part, None);
    assert_eq!(published.stored.record, published.parts[0].record);
}

#[test]
fn a_crash_between_part_writes_links_nothing_and_reconciliation_finishes_every_part() {
    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    // Investigation keeps the first part's record, then the process loses
    // its next write.
    *run.evidence.writes_left.lock().unwrap() = Some(1);
    let crashed = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    );
    assert!(matches!(
        crashed,
        Err(PublicationError::Record(RecordError::Evidence(
            EvidenceError::Backend
        )))
    ));
    drop(publication.store);
    publication.store = Store::open(&publication.path).unwrap();

    // Every part's intent was durable before the first write; none is linked.
    let pending = publication.store.publications(&run.run).unwrap();
    assert_eq!(pending.len(), 3);
    assert!(
        pending
            .iter()
            .all(|intent| intent.state == PublicationState::Pending)
    );
    assert_eq!(
        pending
            .iter()
            .map(|intent| intent.expected_head.sequence)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert_eq!(
        publication
            .store
            .checkpoint(&run.engagement)
            .unwrap()
            .1
            .sequence,
        0
    );
    assert_eq!(run.evidence.receipts.lock().unwrap().len(), 1);
    // No reader sees a partial run: the chain is empty, so no k is reported.
    let lead: crate::ids::LeadId = "L-record-test".parse().unwrap();
    let linked = capture(&publication, &run, &lead).unwrap();
    assert!(linked.records().is_empty());
    assert_eq!(status_of(&linked, &lead).status_record, None);

    // Reconciliation finishes the same parts from their intents.
    *run.evidence.writes_left.lock().unwrap() = None;
    let finished =
        reconcile_publication_with(&run.evidence, &mut publication.store, &run.run).unwrap();
    assert_eq!(
        finished
            .parts
            .iter()
            .map(|part| part.record.record_id.clone())
            .collect::<Vec<_>>(),
        pending
            .iter()
            .map(|intent| intent.record_id.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(finished.stored.record.rounds.len(), 7);
    assert_eq!(
        publication
            .store
            .checkpoint(&run.engagement)
            .unwrap()
            .1
            .sequence,
        3
    );
    let replay =
        reconcile_publication_with(&run.evidence, &mut publication.store, &run.run).unwrap();
    assert_eq!(replay.publication, finished.publication);
    assert_eq!(run.evidence.receipts.lock().unwrap().len(), 3);
}

#[test]
fn a_moved_head_supersedes_every_part_and_the_run_is_rebuilt_on_the_new_head() {
    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    *run.evidence.writes_left.lock().unwrap() = Some(1);
    assert!(
        evaluate_and_publish_with(
            &run.evidence,
            &mut publication.store,
            run.acquisition(),
            intermittent(),
        )
        .is_err()
    );
    *run.evidence.writes_left.lock().unwrap() = None;
    let staged = publication.store.publications(&run.run).unwrap();
    assert_eq!(staged.len(), 3);

    // Another run links first, so the staged parts no longer name the head.
    let mut other = fixture(F2Case::False);
    other.run = "R-head-race".parse().unwrap();
    add_fixture_run(&mut publication.store, &other, OracleResult::False);
    let first = evaluate_and_publish_with(
        &other.evidence,
        &mut publication.store,
        other.acquisition(),
        context(),
    )
    .unwrap();
    assert_eq!(first.publication.index.sequence, 1);
    assert!(matches!(
        reconcile_publication_with(&run.evidence, &mut publication.store, &run.run),
        Err(PublicationError::Store(StoreError::HeadMoved))
    ));
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    let states = staged
        .iter()
        .map(|intent| {
            raw.query_row(
                "SELECT state FROM publication_intents WHERE id=?",
                [intent.intent_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(states, ["superseded", "superseded", "superseded"]);
    let links: i64 = raw
        .query_row(
            "SELECT count(*) FROM verifications WHERE run_id=?",
            [run.run.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(links, 0);
    drop(raw);

    let rebuilt = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    assert_eq!(
        rebuilt
            .parts
            .iter()
            .map(|part| part.record.sequence)
            .collect::<Vec<_>>(),
        [2, 3, 4]
    );
    assert_eq!(
        rebuilt.parts[0].record.prev_record_digest,
        Some(first.stored.artifact.digest)
    );
}

#[test]
fn a_part_missing_duplicated_or_out_of_order_breaks_the_run_in_every_reader() {
    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    let lead = published.stored.record.lead_id.clone();
    let linked = capture(&publication, &run, &lead).unwrap();
    assert_ne!(status_of(&linked, &lead).status, Status::IntegrityFailure);
    // `scourge status` reads an intact part set as an intact chain.
    assert!(!entry_broken(&publication, &run));

    let broken = |records: Vec<(Artifact, VerificationV1)>| {
        let mut tampered = linked.clone();
        tampered.records = records;
        assert!(tampered.runs().is_err());
        assert_eq!(status_of(&tampered, &lead).status, Status::IntegrityFailure);
        assert!(standing_true_records(&tampered, &RegistrySnapshot::compiled()).is_empty());
    };
    let records = linked.records().to_vec();
    // Missing: the middle part, then the last.
    broken(vec![records[0].clone(), records[2].clone()]);
    broken(records[..2].to_vec());
    // Duplicated and reordered.
    broken(vec![
        records[0].clone(),
        records[1].clone(),
        records[1].clone(),
        records[2].clone(),
    ]);
    broken(vec![
        records[1].clone(),
        records[0].clone(),
        records[2].clone(),
    ]);
    broken(vec![
        records[0].clone(),
        records[2].clone(),
        records[1].clone(),
    ]);

    // The same in the local store: the last part's row is deleted and the
    // head rolled back, so the chain itself is intact but the run is not.
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    raw.execute_batch("PRAGMA foreign_keys=OFF; DROP TRIGGER verification_no_delete;")
        .unwrap();
    raw.execute(
        "DELETE FROM verifications WHERE record_id=?1",
        [published.parts[2].record.record_id.as_str()],
    )
    .unwrap();
    raw.execute(
        "UPDATE engagements SET head_sequence=2, head_digest=?1 WHERE id=?2",
        rusqlite::params![
            published.parts[1].artifact.digest.as_str(),
            run.engagement.as_str()
        ],
    )
    .unwrap();
    drop(raw);
    assert!(matches!(
        capture(&publication, &run, &lead),
        Err(RecordError::InvalidRecord)
    ));
    // `scourge status` reports the broken part set as a broken chain.
    assert!(entry_broken(&publication, &run));
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    for part in &published.parts[..2] {
        assert!(matches!(
            reader.snapshot(|s| s
                .scope(run.engagement.clone())?
                .record(&part.record.record_id)),
            Err(StoreError::Integrity)
        ));
    }
    assert!(matches!(
        reader.snapshot(|s| s.scope(run.engagement.clone())?.run_records(&run.run)),
        Err(StoreError::Integrity)
    ));
}

#[test]
fn the_index_refuses_a_part_out_of_order_or_out_of_its_run() {
    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    // The index's own triggers refuse a second link of any part.
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    let part = &published.parts[1];
    let relink = raw.execute(
        "INSERT INTO verifications (record_id, engagement_id, sequence, run_id, lead_id,
         artifact_id, record_digest, intent_id, part_index, part_of)
         SELECT 'V-relinked', engagement_id, 4, run_id, lead_id, artifact_id, record_digest,
                intent_id, part_index, part_of FROM verifications WHERE record_id=?1",
        [part.record.record_id.as_str()],
    );
    assert!(relink.is_err());
    // A tampered part number is caught by every index reader.
    raw.execute_batch("DROP TRIGGER verification_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE verifications SET part_index=part_index+10 WHERE record_id=?1",
        [part.record.record_id.as_str()],
    )
    .unwrap_err();
    raw.execute_batch("PRAGMA ignore_check_constraints=ON;")
        .unwrap();
    raw.execute(
        "UPDATE verifications SET part_of=4 WHERE record_id=?1",
        [published.parts[0].record.record_id.as_str()],
    )
    .unwrap();
    drop(raw);
    assert!(entry_broken(&publication, &run));
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    assert!(matches!(
        reader.snapshot(|s| s.scope(run.engagement.clone())?.run_records(&run.run)),
        Err(StoreError::Integrity)
    ));
    assert!(matches!(
        reader.snapshot(|s| s
            .scope(run.engagement.clone())?
            .record(&part.record.record_id)),
        Err(StoreError::Integrity)
    ));
}

/// A retest's baseline is a run: it names the run's last part and that
/// part's digest, which chains every part before it. bn-3jst's check stays
/// meaningful: naming any other part, or the right part with another digest,
/// is an integrity failure, and so is a baseline run with a part missing.
#[test]
fn a_retest_baseline_names_a_linked_run_as_one_record() {
    use crate::verification::status::Applicability;

    let run = run_of(&SEVEN);
    let mut publication = publication_store(&run, OracleResult::True);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        run.acquisition(),
        intermittent(),
    )
    .unwrap();
    let lead = published.stored.record.lead_id.clone();
    let linked = capture(&publication, &run, &lead).unwrap();
    let first = &published.parts[0];
    let last = &published.parts[2];

    let with_retest = |baseline: &VerificationV1,
                       digest: &Sha256Digest,
                       records: &[(Artifact, VerificationV1)]| {
        let mut snapshot = linked.clone();
        snapshot.records = records.to_vec();
        let mut retest = published.stored.record.clone();
        retest.run_id = "R-linked-retest".parse().unwrap();
        retest.record_id = "V-linked-retest".parse().unwrap();
        retest.sequence = 4;
        retest.prev_record_digest = Some(last.artifact.digest.clone());
        retest.kind = RecordKind::Retest;
        retest.retest = Some(crate::wire::Retest {
            baseline_record: baseline.record_id.clone(),
            baseline_digest: digest.clone(),
            mode: crate::wire::RetestMode::Sequential,
            property_result: crate::wire::PropertyResult::StillViolated,
            functional_result: crate::wire::FunctionalResult::PreservedWithinTestedScope,
            paired_baseline_target: None,
            intermittent_sampling: None,
        });
        snapshot.records.push((
            Artifact {
                artifact_id: "art_linked_retest".parse().unwrap(),
                digest: Sha256Digest::of(b"synthetic linked retest"),
            },
            retest,
        ));
        StatusComputer::compute_for_test(
            &lead,
            &snapshot,
            Audience::Internal,
            &RegistrySnapshot::compiled(),
            false,
            false,
            |_, _| Some(true),
        )
    };
    let records = linked.records().to_vec();
    let named = with_retest(&last.record, &last.artifact.digest, &records);
    assert_eq!(named.applicability, Applicability::StillViolated);
    assert_eq!(
        named.deciding_record.as_ref().map(|id| id.as_str()),
        Some("V-linked-retest")
    );
    assert_eq!(named.status_record.as_ref(), Some(&last.record.record_id));
    for computed in [
        with_retest(&first.record, &first.artifact.digest, &records),
        with_retest(&last.record, &first.artifact.digest, &records),
        with_retest(
            &last.record,
            &last.artifact.digest,
            &[records[0].clone(), records[2].clone()],
        ),
    ] {
        assert_eq!(computed.status, Status::IntegrityFailure);
    }
}

/// A retest longer than one record is one run too: its pair is decided over
/// every round, each part carries that same pair, and the run re-evaluates
/// as one. A part's pair alone could claim no more than its own rounds.
#[test]
fn a_linked_retest_decides_its_pair_over_every_part() {
    let run = run_of(&[F2Case::False; 5]);
    let executed = ExecutedRetest {
        run: retest_run(RetestMode::Sequential, 5),
        phases: vec![RoundPhase::RetestCandidate; 5],
        paired_target: None,
    };
    let mut publication = publication_store(&run, OracleResult::False);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        retest_acquisition(&run, &executed),
        context(),
    )
    .unwrap();
    assert_eq!(published.parts.len(), 2);
    let pair = published.stored.record.retest.clone().unwrap();
    assert_eq!(
        pair.property_result,
        PropertyResult::NoViolationWithinTestedScope
    );
    for part in &published.parts {
        assert_eq!(part.record.kind, RecordKind::Retest);
        assert_eq!(part.record.retest.as_ref(), Some(&pair));
    }
    let lead = published.stored.record.lead_id.clone();
    let linked = capture(&publication, &run, &lead).unwrap();
    assert_eq!(
        linked.reevaluate(&published.stored.artifact).unwrap(),
        published.stored.record
    );

    // Five rounds where the plan needed six leave the property inconclusive,
    // though each part on its own holds no true round either.
    let short = ExecutedRetest {
        run: retest_run(RetestMode::Sequential, 6),
        ..executed
    };
    let run = run_of(&[F2Case::False; 5]);
    let mut publication = publication_store(&run, OracleResult::False);
    let published = evaluate_and_publish_with(
        &run.evidence,
        &mut publication.store,
        retest_acquisition(&run, &short),
        context(),
    )
    .unwrap();
    assert_eq!(
        published.stored.record.retest.unwrap().property_result,
        PropertyResult::Inconclusive
    );
}
