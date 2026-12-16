use std::{
    io::{BufRead, BufReader, Write},
    panic::AssertUnwindSafe,
    process::{Command, Stdio},
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::*;
use crate::{
    domain::{CleanupObjectOutcome, CleanupObjectRole, CleanupOwnership, RunCleanup, RunStep},
    engagement::{EngagementDraft, PassPin},
    evidence::{
        Artifact as EvidenceArtifact, Attachment, Capture, CaptureState, Evidence, Finalized,
        InvestigationIdentity, Original,
    },
    ids::{LeadId, RequestKey, RunId},
    preflight::{self, PreflightDeclaration, PreflightError},
    request::Invocation,
    teapot::{BoundEngine, Environment, ExecutableKind, Teapot},
    template::{Claim, EngagementPin, SlotValue, Templates},
    wire::{
        Cleanup, Completeness, Effect, ErrorCode, Flow, GitCommit, OracleResult, RunFlag, RunState,
    },
};
use read::{ReadStore, RecoverySelector};

fn open() -> (TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    (dir, store)
}

fn open_v14(path: &std::path::Path) -> Store {
    let mut db = Connection::open(path).unwrap();
    db.busy_timeout(BUSY_TIMEOUT).unwrap();
    register_store_functions(&db).unwrap();
    let _: String = db
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    db.pragma_update(None, "foreign_keys", "ON").unwrap();
    db.pragma_update(None, "synchronous", "FULL").unwrap();
    db.pragma_update(None, "recursive_triggers", "ON").unwrap();
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    for migration in &MIGRATIONS[..14] {
        tx.execute_batch(migration).unwrap();
    }
    tx.pragma_update(None, "user_version", 14).unwrap();
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.commit().unwrap();
    Store {
        db,
        coordination_path: path.to_owned(),
        guard_recorded_leads: false,
        execution_effects: None,
    }
}

fn raw(dir: &TempDir) -> Connection {
    Connection::open(dir.path().join("state.sqlite3")).unwrap()
}

fn scope(engagement: &str, binding: &str) -> RequestScope {
    RequestScope::new(engagement.parse().unwrap(), binding.parse().unwrap())
}

fn normalized(command: &str, arguments: Value) -> NormalizedInput {
    Invocation::new(command, arguments).normalize().unwrap()
}

fn verify_input(lead: &str) -> NormalizedInput {
    normalized("verify", json!({ "lead_id": lead }))
}

fn when(engagement: &EngagementId) -> Run {
    Run::declare(engagement.clone(), Sha256Digest::of(b"experiment"))
}

fn manifest() -> Artifact {
    Artifact {
        artifact_id: "a1".parse().unwrap(),
        digest: Sha256Digest::of(b"manifest"),
    }
}

fn lead_revision(lead: &LeadId, revision: u64, text: &str) -> LeadRevision {
    LeadRevision {
        fetch: None,
        lead_id: lead.clone(),
        revision,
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

/// A usable engagement: one manifest revision and one lead revision.
fn seed(store: &mut Store, engagement: &EngagementId) -> LeadId {
    let asset = manifest();
    store
        .append_manifest(engagement, &asset, &asset.digest)
        .unwrap();
    let lead = LeadId::generate();
    store
        .append_lead_revision(engagement, &lead_revision(&lead, 1, "first"))
        .unwrap();
    lead
}

/// Append lead revisions 2..=last through the store's ordinary compare-and-set.
fn edit_lead(store: &mut Store, engagement: &EngagementId, lead: &LeadId, last: u64) {
    for revision in 2..=last {
        store
            .append_lead_revision(engagement, &lead_revision(lead, revision, "edit"))
            .unwrap();
    }
}

fn audit_state(s: &Store) -> (u64, i64) {
    (
        s.revision().unwrap(),
        s.db.query_row("SELECT count(*) FROM audit_events", [], |r| r.get(0))
            .unwrap(),
    )
}

fn accept_events(s: &Store) -> i64 {
    s.db.query_row(
        "SELECT count(*) FROM audit_events WHERE operation='request.accept'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

/// Run and request-key row counts, in that order.
fn row_counts(s: &Store) -> (i64, i64) {
    s.db.query_row(
        "SELECT (SELECT count(*) FROM runs), (SELECT count(*) FROM request_keys)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

fn verification_draft(max_runs: u64) -> EngagementDraft {
    let declaration = include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
    EngagementDraft::parse_toml(
        declaration
            .replace(
                "max_verify_runs = 50",
                &format!("max_verify_runs = {max_runs}"),
            )
            .as_bytes(),
    )
    .unwrap()
}

fn verification_manifest(max_runs: u64) -> ManifestRevision {
    let draft = verification_draft(max_runs);
    let reference = draft.settings().pass_ref.clone();
    draft
        .accept(PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
        })
        .unwrap()
}

fn append_verification_manifest(
    store: &mut Store,
    engagement: &EngagementId,
    manifest: &ManifestRevision,
) -> Artifact {
    let artifact = Artifact {
        artifact_id: format!("manifest-{}", manifest.revision()).parse().unwrap(),
        digest: manifest.digest().clone(),
    };
    store
        .append_manifest(engagement, &artifact, manifest.pass_digest())
        .unwrap();
    artifact
}

pub(super) fn verification_claim(lead: &LeadId, manifest: &ManifestRevision) -> Claim {
    Claim {
        fetch: None,
        class: "web-authz/private-object-read".parse().unwrap(),
        engagement: EngagementPin {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
        },
        lead: lead.clone(),
        property: Some("orders".parse().unwrap()),
        lead_slots: [("owner", "alice"), ("other", "bob")]
            .map(|(name, value)| SlotValue {
                name: name.parse().unwrap(),
                value: value.parse().unwrap(),
            })
            .into(),
        overrides: Vec::new(),
    }
}

pub(super) fn verification_lead_revision(
    lead: &LeadId,
    revision: u64,
    text: &str,
    manifest: &ManifestRevision,
) -> LeadRevision {
    let claim = verification_claim(lead, manifest);
    let mut stored = lead_revision(lead, revision, text);
    stored.class = Some(claim.class.as_str().parse().unwrap());
    stored.property = claim
        .property
        .map(|property| property.as_str().parse().unwrap());
    stored.slots = claim
        .lead_slots
        .into_iter()
        .map(|slot| {
            (
                slot.name.as_str().parse().unwrap(),
                Value::String(slot.value.as_str().to_owned()),
            )
        })
        .collect();
    stored
}

pub(super) fn verification_run(
    engagement: &EngagementId,
    claim: &Claim,
    manifest: &ManifestRevision,
) -> Run {
    let (_, digest) = Templates::resolve(claim, manifest)
        .unwrap()
        .ready()
        .unwrap()
        .freeze()
        .unwrap();
    Run::declare(engagement.clone(), digest)
}

pub(super) fn admit_verification(
    store: &mut Store,
    scope: &RequestScope,
    input: &NormalizedInput,
    run: &Run,
    claim: &Claim,
    manifest: &ManifestRevision,
    artifact: &Artifact,
) -> std::result::Result<RunAcceptance, PreflightError> {
    preflight::declare(
        store,
        PreflightDeclaration {
            scope,
            input,
            run,
            claim,
            lead_revision: 1,
            engagement: manifest,
            manifest_artifact: artifact,
        },
    )
    .map(|declaration| declaration.acceptance().clone())
}

#[test]
fn verification_allowance_fences_concurrent_keys_and_replays_exactly() {
    let (dir, mut store) = open();
    let engagement: EngagementId = "limited".parse().unwrap();
    let manifest = verification_manifest(1);
    let artifact = append_verification_manifest(&mut store, &engagement, &manifest);
    let lead = LeadId::generate();
    store
        .append_lead_revision(
            &engagement,
            &verification_lead_revision(&lead, 1, "first", &manifest),
        )
        .unwrap();
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest);
    let barrier = Barrier::new(2);
    let path = dir.path().join("state.sqlite3");
    // Open every connection before spawning any worker: a failed open must
    // fail the test, not strand a spawned worker at the barrier.
    let connections =
        ["binding-one", "binding-two"].map(|binding| (binding, Store::open(&path).unwrap()));
    let outcomes = thread::scope(|threads| {
        let workers = connections.map(|(binding, mut connection)| {
            let run = verification_run(&engagement, &claim, &manifest);
            let scope = scope(engagement.as_str(), binding);
            let (barrier, input, claim, manifest, artifact) =
                (&barrier, &input, &claim, &manifest, &artifact);
            threads.spawn(move || {
                barrier.wait();
                let outcome = admit_verification(
                    &mut connection,
                    &scope,
                    input,
                    &run,
                    claim,
                    manifest,
                    artifact,
                );
                (scope, outcome)
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    let mut winner = None;
    let mut refusals = 0;
    for (scope, outcome) in outcomes {
        match outcome {
            Ok(accepted) => assert!(winner.replace((scope, accepted)).is_none()),
            Err(refusal) => {
                assert_eq!(refusal.code(), ErrorCode::BudgetRefused);
                refusals += 1;
            }
        }
    }
    assert_eq!(refusals, 1);
    let (winner_scope, accepted) = winner.unwrap();
    let before_replay = audit_state(&store);
    let mut retry = when(&engagement);
    retry.request_key = accepted.run.request_key.clone();
    assert_eq!(
        admit_verification(
            &mut store,
            &winner_scope,
            &input,
            &retry,
            &claim,
            &manifest,
            &artifact
        )
        .unwrap(),
        accepted
    );
    let different = normalized("verify", json!({ "lead_id": lead, "rounds": 3 }));
    assert!(matches!(
        admit_verification(
            &mut store,
            &winner_scope,
            &different,
            &retry,
            &claim,
            &manifest,
            &artifact
        ),
        Err(PreflightError::Store(StoreError::IdempotencyKeyReused))
    ));
    retry.experiment_digest = Sha256Digest::of(b"different experiment");
    assert_eq!(
        admit_verification(
            &mut store,
            &winner_scope,
            &input,
            &retry,
            &claim,
            &manifest,
            &artifact
        )
        .unwrap(),
        accepted,
    );
    assert_eq!(audit_state(&store), before_replay);
    assert_eq!(row_counts(&store), (1, 1));
}

#[test]
fn identical_verification_writers_share_one_receipt_at_the_last_slot() {
    let (dir, mut store) = open();
    let scope = scope("limited", "one");
    let manifest = verification_manifest(1);
    let artifact = append_verification_manifest(&mut store, &scope.engagement, &manifest);
    let lead = LeadId::generate();
    store
        .append_lead_revision(
            &scope.engagement,
            &verification_lead_revision(&lead, 1, "first", &manifest),
        )
        .unwrap();
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest);
    let run = verification_run(&scope.engagement, &claim, &manifest);
    let barrier = Barrier::new(2);
    let path = dir.path().join("state.sqlite3");
    let before = audit_state(&store);
    let [first, second] = thread::scope(|threads| {
        // Open before spawning: a failed open must fail the test, not
        // strand the other worker at the barrier.
        let accept = |mut connection: Store| {
            barrier.wait();
            admit_verification(
                &mut connection,
                &scope,
                &input,
                &run,
                &claim,
                &manifest,
                &artifact,
            )
            .unwrap()
        };
        let (one, two) = (Store::open(&path).unwrap(), Store::open(&path).unwrap());
        let first = threads.spawn(move || accept(one));
        let second = threads.spawn(move || accept(two));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(first, second);
    assert_eq!(first.receipt, before.0 + 1);
    assert_eq!(audit_state(&store), (before.0 + 1, before.1 + 1));
    assert_eq!(row_counts(&store), (1, 1));
}

#[test]
fn historical_verification_keeps_existing_recovery_steps_but_cannot_start_another() {
    let (dir, mut store) = open();
    let scope = scope("historical", "one");
    let lead = seed(&mut store, &scope.engagement);
    let mut run = when(&scope.engagement);
    run.steps.push(RunStep {
        number: 1,
        step: "historical.intent".parse().unwrap(),
        request_digest: Sha256Digest::of(b"historical intent"),
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    });
    let input = verify_input(lead.as_str());
    // Seed the older database representation, including the pre-fence
    // receipt and its existing exact claim, through fixture SQL.
    let tx = store.db.transaction().unwrap();
    create_run(&tx, &run).unwrap();
    let receipt = advance(&tx, REQUEST_ACCEPT, run.id.as_str()).unwrap();
    tx.execute(
        "INSERT INTO request_keys
         (key, engagement_id, binding, command, input, input_digest, run_id,
          receipt_revision, lead_id, lead_revision, engagement_revision)
         VALUES (?1, ?2, ?3, 'verify', ?4, ?5, ?6, ?7, ?8, 1, 1)",
        params![
            run.request_key.as_str(),
            scope.engagement.as_str(),
            scope.binding.as_str(),
            String::from_utf8(input.to_bytes().unwrap()).unwrap(),
            input.digest().unwrap().as_str(),
            run.id.as_str(),
            integer(receipt).unwrap(),
            lead.as_str(),
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO run_recovery (run_id, request_key, input_digest) VALUES (?1, ?2, ?3)",
        params![
            run.id.as_str(),
            run.request_key.as_str(),
            input.digest().unwrap().as_str()
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO run_conflict_sets (run_id, set_digest, claim_kind) VALUES (?, 'historical', 'exact')",
        [run.id.as_str()],
    ).unwrap();
    tx.commit().unwrap();
    drop(store);
    let path = dir.path().join("state.sqlite3");
    let mut store = Store::open(&path).unwrap();
    let reader = ReadStore::open(&path).unwrap();
    assert!(
        reader
            .recover(&scope, RecoverySelector::Run(&run.id))
            .unwrap()
            .has_unresolved_dispatch()
    );
    drop(reader);

    let mut step = run.steps[0].clone();
    step.effects = Some(Effect::None);
    store.record_step(&run.id, &step).unwrap();
    let replay = store
        .reopen_request(&scope, &run.request_key, &input)
        .unwrap();
    assert_eq!(replay.receipt, receipt);
    assert_eq!(replay.run.steps, [step.clone()]);

    let before = audit_state(&store);
    step.number = 2;
    assert!(matches!(
        store.record_step(&run.id, &step),
        Err(StoreError::Conflict)
    ));
    let mut updated = replay.run;
    updated.steps.push(step);
    assert!(matches!(
        store.record_run(&updated, Some(receipt)),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), before);
    assert_eq!(store.recover_run(&run.id).unwrap().steps.len(), 1);
}

#[test]
fn fresh_metadata_requests_require_pristine_run_state() {
    let (_dir, mut store) = open();
    let scope = scope("local", "one");
    let lead = seed(&mut store, &scope.engagement);
    let before = audit_state(&store);
    let inputs = [verify_input(lead.as_str()), normalized("other", json!({}))];
    let step = RunStep {
        number: 1,
        step: "example.intent".parse().unwrap(),
        request_digest: Sha256Digest::of(b"step"),
        flow_id_floor: None,
        instrument_reference: None,
        effects: Some(Effect::Observed),
        flows: Vec::new(),
    };
    for input in inputs {
        let initial = when(&scope.engagement);
        let mut bundled = initial.clone();
        bundled.steps.push(step.clone());
        let mut running = initial.clone();
        running.state = RunState::Running;
        for run in [vec![bundled, running], non_pristine_outcomes(&initial)].concat() {
            assert!(matches!(
                store.declare_metadata_fixture(&scope, &input, &run),
                Err(StoreError::Conflict)
            ));
            assert!(
                store
                    .find_request(&scope, &run.request_key)
                    .unwrap()
                    .is_none()
            );
        }
    }
    assert_eq!(row_counts(&store), (0, 0));
    assert_eq!(audit_state(&store), before);
}

fn non_pristine_outcomes(initial: &Run) -> Vec<Run> {
    let mutations: [fn(&mut Run); 6] = [
        |run| run.effects = Effect::Unknown,
        |run| run.effects = Effect::Observed,
        |run| run.oracle_result = Some(OracleResult::True),
        |run| run.cleanup = Cleanup::Unknown,
        |run| run.reproduction = Reproduction::Reproduced,
        |run| run.flags.push(RunFlag::ReconciliationRequired),
    ];
    mutations
        .into_iter()
        .map(|mutate| {
            let mut run = initial.clone();
            mutate(&mut run);
            run
        })
        .collect()
}

#[test]
fn step_free_run_updates_cannot_fabricate_dispatch_or_outcomes() {
    let (dir, mut store) = open();
    let scope = scope("local", "one");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest);
    let metadata = verification_run(&scope.engagement, &claim, &manifest);
    let fenced = verification_run(&scope.engagement, &claim, &manifest);
    let other = when(&scope.engagement);
    let metadata = store
        .declare_metadata_fixture(&scope, &input, &metadata)
        .unwrap();
    let other = store
        .declare_metadata_fixture(&scope, &normalized("other", json!({})), &other)
        .unwrap();
    let keys = BTreeSet::from(["resource:fenced".to_owned()]);
    for accepted in [&metadata, &other] {
        assert!(matches!(
            store.claim_conflicts(&accepted.run.id, &keys),
            Err(StoreError::Conflict)
        ));
    }
    let fenced = admit_verification(
        &mut store, &scope, &input, &fenced, &claim, &manifest, &artifact,
    )
    .unwrap();
    store.claim_conflicts(&fenced.run.id, &keys).unwrap();
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let before = (audit_state(&store), row_counts(&store));
    for accepted in [metadata, other, fenced] {
        let mut refusal = accepted.run.clone();
        refusal.state = RunState::Finalized;
        refusal.flags.push(RunFlag::FailedBeforeStart);
        for update in non_pristine_outcomes(&refusal) {
            assert!(matches!(
                store.record_run(&update, Some(accepted.receipt)),
                Err(StoreError::Conflict)
            ));
        }
        let recovered = reader
            .recover(&scope, RecoverySelector::Run(&accepted.run.id))
            .unwrap();
        assert_eq!(recovered.acceptance, accepted);
        assert!(!recovered.has_unresolved_dispatch());
        reader
            .snapshot(|snapshot| {
                let detail = snapshot
                    .scope(scope.engagement.clone())?
                    .run(&accepted.run.id)?;
                // Untrusted evidence is unknown, as run show reports it.
                assert_eq!(detail.view.effects, Effect::Unknown);
                assert_eq!(detail.view.run.oracle_result, None);
                Ok(())
            })
            .unwrap();
    }
    assert_eq!((audit_state(&store), row_counts(&store)), before);
}

#[test]
fn verification_allowance_counts_older_requests_across_amendments_only_in_its_engagement() {
    let (_dir, mut store) = open();
    let original_scope = scope("limited", "original");
    let engagement = &original_scope.engagement;
    let original = verification_manifest(1);
    append_verification_manifest(&mut store, engagement, &original);
    let lead = LeadId::generate();
    store
        .append_lead_revision(
            engagement,
            &verification_lead_revision(&lead, 1, "first", &original),
        )
        .unwrap();
    let input = verify_input(lead.as_str());
    // A key already in the store before the fenced admission API was used.
    store
        .declare_metadata_fixture(&original_scope, &input, &when(engagement))
        .unwrap();
    let amended = original
        .amend(
            verification_draft(1),
            PassPin {
                reference: &original.settings().pass_ref,
                digest: original.pass_digest(),
            },
        )
        .unwrap();
    let artifact = append_verification_manifest(&mut store, engagement, &amended);
    let after_amendment = audit_state(&store);
    let claim = verification_claim(&lead, &amended);
    let result = admit_verification(
        &mut store,
        &scope(engagement.as_str(), "different-binding"),
        &input,
        &verification_run(engagement, &claim, &amended),
        &claim,
        &amended,
        &artifact,
    );
    assert!(matches!(
        result,
        Err(PreflightError::Store(StoreError::VerifyBudgetRefused))
    ));
    assert_eq!(audit_state(&store), after_amendment);
    assert_eq!(row_counts(&store), (1, 1));

    let independent = scope("independent", "original");
    let independent_asset =
        append_verification_manifest(&mut store, &independent.engagement, &original);
    let independent_lead = LeadId::generate();
    store
        .append_lead_revision(
            &independent.engagement,
            &verification_lead_revision(&independent_lead, 1, "first", &original),
        )
        .unwrap();
    store
        .declare_metadata_fixture(
            &independent,
            &normalized("other", json!({})),
            &when(&independent.engagement),
        )
        .unwrap();
    let claim = verification_claim(&independent_lead, &original);
    admit_verification(
        &mut store,
        &independent,
        &verify_input(independent_lead.as_str()),
        &verification_run(&independent.engagement, &claim, &original),
        &claim,
        &original,
        &independent_asset,
    )
    .unwrap();
    assert_eq!(row_counts(&store), (3, 3));
}

#[test]
fn experiment_artifact_links_only_with_fenced_claim_and_is_idempotent() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, manifest_artifact) = seed_recoverable_verification(&mut store, &scope);
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest);
    let run = verification_run(&scope.engagement, &claim, &manifest);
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

    let artifact = Artifact {
        artifact_id: "art_experiment".parse().unwrap(),
        digest: run.experiment_digest.clone(),
    };
    assert!(matches!(
        store.link_experiment(&run.id, &artifact),
        Err(StoreError::Conflict)
    ));
    store
        .claim_conflicts(&run.id, &BTreeSet::from(["resource:linked".to_owned()]))
        .unwrap();
    let linked = store.link_experiment(&run.id, &artifact).unwrap();
    let settled = audit_state(&store);
    assert_eq!(store.link_experiment(&run.id, &artifact).unwrap(), linked);
    assert_eq!(audit_state(&store), settled);

    let reopened = store
        .reopen_request(&scope, &run.request_key, &input)
        .unwrap();
    assert_eq!(reopened.run, run);
    let reader = read::ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    reader
        .snapshot(|snapshot| {
            let detail = snapshot.scope(scope.engagement.clone())?.run(&run.id)?;
            assert_eq!(detail.experiment_digest, artifact.digest);
            assert_eq!(
                detail.experiment_artifact_id,
                Some(artifact.artifact_id.clone())
            );
            Ok(())
        })
        .unwrap();

    for conflict in [
        Artifact {
            artifact_id: "art_other".parse().unwrap(),
            digest: artifact.digest.clone(),
        },
        Artifact {
            artifact_id: artifact.artifact_id.clone(),
            digest: Sha256Digest::of(b"wrong experiment"),
        },
    ] {
        assert!(matches!(
            store.link_experiment(&run.id, &conflict),
            Err(StoreError::Conflict)
        ));
        assert_eq!(audit_state(&store), settled);
    }

    let legacy = when(&scope.engagement);
    store.seed_historical_run_fixture(&legacy).unwrap();
    assert!(matches!(
        store.link_experiment(
            &legacy.id,
            &Artifact {
                artifact_id: "art_legacy".parse().unwrap(),
                digest: legacy.experiment_digest.clone(),
            },
        ),
        Err(StoreError::SelectorNotFound)
    ));
}

/// The durable run columns a declaration must never rewrite.
fn run_row(s: &Store, id: &RunId) -> (String, String, String, Option<String>, String, String) {
    s.db.query_row(
        "SELECT state, flags, effects, oracle_result, reproduction, cleanup FROM runs WHERE id=?",
        [id.as_str()],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )
    .unwrap()
}

#[test]
fn a_replay_compares_input_before_resolving_another_selector_revision() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let engagement = scope.engagement.clone();
    seed(&mut store, &engagement);
    let asset = manifest();
    store
        .append_manifest(&engagement, &asset, &asset.digest)
        .unwrap();
    let lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "first".parse().unwrap(),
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
    store.append_lead_revision(&engagement, &lead).unwrap();

    // A null selector is resolved once, on first acceptance, and snapshotted.
    let input = normalized("verify", json!({ "lead_id": lead.lead_id.as_str() }));
    let run = when(&engagement);
    let key = run.request_key.clone();
    let acceptance = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    assert_eq!(acceptance.lead_revision, Some(1));
    assert_eq!(acceptance.engagement_revision, 2);
    let settled = audit_state(&store);

    // A later lead edit does not move the snapshot and does not change what the
    // key matches. Naming the newly current revision is different input.
    let mut edit = lead.clone();
    edit.revision = 2;
    store.append_lead_revision(&engagement, &edit).unwrap();
    assert_eq!(
        store
            .find_request(&scope, &key)
            .unwrap()
            .unwrap()
            .lead_revision,
        Some(1)
    );
    let explicit = normalized(
        "verify",
        json!({ "lead_id": edit.lead_id.as_str(), "lead_revision": 2 }),
    );
    assert!(matches!(
        store.reopen_request(&scope, &key, &explicit),
        Err(StoreError::IdempotencyKeyReused)
    ));
    let replay = store.reopen_request(&scope, &key, &input).unwrap();
    assert_eq!(replay, acceptance);
    assert_eq!(audit_state(&store).1, settled.1 + 1);
}

#[test]
fn declare_commits_the_key_and_run_before_the_first_boundary() {
    let (dir, mut store) = open();
    let path = dir.path().join("state.sqlite3");
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let key = run.request_key.clone();
    assert_eq!(row_counts(&store), (0, 0));
    assert!(store.find_request(&scope, &key).unwrap().is_none());

    // The only external action in this test is a local counter. It increments
    // once, after a second connection has observed the committed row, and then
    // the process is killed by a panic.
    let effects = AtomicUsize::new(0);
    let killed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let acceptance = store
            .declare_metadata_fixture(&scope, &input, &run)
            .unwrap();
        let observer = Store::open(&path).unwrap();
        let durable = observer.find_request(&scope, &key).unwrap().unwrap();
        assert_eq!(durable, acceptance);
        assert!(durable.run.steps.is_empty());
        effects.fetch_add(1, Ordering::SeqCst);
        panic!("simulated kill after the first effect boundary");
    }));
    assert!(killed.is_err());
    assert_eq!(effects.load(Ordering::SeqCst), 1);

    // Nothing before the row: the acceptance is the only committed write, and
    // the lost response reopens that run instead of starting another.
    let mut store = Store::open(&path).unwrap();
    let reopened = store.reopen_request(&scope, &key, &input).unwrap();
    assert_eq!(reopened.run, run);
    assert_eq!(row_counts(&store), (1, 1));
    let committed = audit_state(&store);
    assert_eq!(
        committed.1, 4,
        "schema.migrate, two seed writes, acceptance"
    );
    assert_eq!(accept_events(&store), 1);
    assert_eq!(store.revision().unwrap(), reopened.receipt);
    let operation: String = store
        .db
        .query_row(
            "SELECT operation FROM audit_events WHERE revision=?",
            params![integer(reopened.receipt).unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(operation, "request.accept");
}

#[test]
fn reopen_after_a_lost_response_returns_the_current_run_and_original_receipt() {
    let (dir, mut store) = open();
    let path = dir.path().join("state.sqlite3");
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let key = run.request_key.clone();
    let acceptance = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    assert_eq!(acceptance.run.state, RunState::Declared);
    assert_eq!(acceptance.receipt, store.revision().unwrap());

    // The lost response is recovered from a run that closes before dispatch.
    let mut finalized = run.clone();
    finalized.state = RunState::Finalized;
    finalized.flags.push(RunFlag::FailedBeforeStart);
    store
        .record_run(&finalized, Some(acceptance.receipt))
        .unwrap();
    let settled = audit_state(&store);
    let steps_before = row_counts(&store);

    let reopened = store.reopen_request(&scope, &key, &input).unwrap();
    assert_eq!(reopened.run.id, run.id);
    assert_eq!(reopened.receipt, acceptance.receipt);
    assert_eq!(reopened.run.state, RunState::Finalized);
    assert_eq!(reopened.run.effects, Effect::None);
    assert_eq!(reopened.run.flags, [RunFlag::FailedBeforeStart]);
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), steps_before);

    // A replay after reopening the file is still the same receipt and state.
    drop(store);
    let mut store = Store::open(&path).unwrap();
    assert_eq!(
        store.reopen_request(&scope, &key, &input).unwrap(),
        reopened
    );
    assert_eq!(store.find_request(&scope, &key).unwrap(), Some(reopened));
    assert_eq!(audit_state(&store), settled);
}

#[test]
fn the_same_key_with_different_normalized_input_is_a_typed_conflict() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let key = run.request_key.clone();
    let acceptance = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    let settled = audit_state(&store);

    for other in [
        normalized("verify", json!({ "lead_id": lead.as_str(), "rounds": 3 })),
        normalized("verify", json!({ "lead_id": "L-2" })),
        normalized("report", json!({ "kind": "summary " })),
        normalized("retest", json!({ "finding_id": "L-1" })),
        normalized(
            "report",
            json!({ "kind": "summary", "items": [{"a": 1}, {"a": 2}] }),
        ),
        normalized(
            "report",
            json!({ "kind": "summary", "items": [{"a": 2}, {"a": 1}] }),
        ),
    ] {
        for error in [
            store.reopen_request(&scope, &key, &other).unwrap_err(),
            store
                .declare_metadata_fixture(&scope, &other, &run)
                .unwrap_err(),
        ] {
            assert!(
                matches!(error, StoreError::IdempotencyKeyReused),
                "{other:?}"
            );
            assert_eq!(error.error_code(), ErrorCode::IdempotencyKeyReused);
            assert_eq!(error.error_code().exit_code(), 4);
        }
        assert_eq!(audit_state(&store), settled);
        assert_eq!(
            store.find_request(&scope, &key).unwrap(),
            Some(acceptance.clone())
        );
    }
}

#[test]
fn unknown_and_foreign_keys_get_the_same_answer_and_create_nothing() {
    let (_dir, mut store) = open();
    let owner = scope("local", "workspace:local");
    let foreign_engagement = scope("second", "workspace:local");
    let foreign_binding = scope("local", "workspace:other");
    let lead = seed(&mut store, &owner.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&owner.engagement);
    let acceptance = store
        .declare_metadata_fixture(&owner, &input, &run)
        .unwrap();
    let settled = audit_state(&store);

    let unknown = RequestKey::generate();
    let missing = store.reopen_request(&owner, &unknown, &input).unwrap_err();
    assert!(matches!(missing, StoreError::RequestNotFound));
    for foreign in [&foreign_engagement, &foreign_binding] {
        let error = store
            .reopen_request(foreign, &run.request_key, &input)
            .unwrap_err();
        assert!(matches!(error, StoreError::RequestNotFound));
        assert_eq!(error.error_code(), missing.error_code());
        assert_eq!(error.error_code(), ErrorCode::ObjectNotFound);
        assert_eq!(error.error_code().exit_code(), 3);
        assert_eq!(error.to_string(), missing.to_string());
        assert!(
            store
                .find_request(foreign, &run.request_key)
                .unwrap()
                .is_none()
        );
        // Declaring with another scope's issued key is refused identically and
        // creates nothing: it must not reveal that the key exists elsewhere.
        let mut elsewhere = Run::declare(foreign.engagement.clone(), Sha256Digest::of(b"other"));
        elsewhere.request_key = run.request_key.clone();
        let refused = store
            .declare_metadata_fixture(foreign, &input, &elsewhere)
            .unwrap_err();
        assert!(matches!(refused, StoreError::RequestNotFound));
        assert_eq!(refused.to_string(), missing.to_string());
    }
    assert!(store.find_request(&owner, &unknown).unwrap().is_none());
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (1, 1));

    // An identical declaration of an issued key in its own scope is the
    // original acceptance; it never starts a second run.
    let mut reused = Run::declare(owner.engagement.clone(), Sha256Digest::of(b"other"));
    reused.request_key = run.request_key.clone();
    assert_eq!(
        store
            .declare_metadata_fixture(&owner, &input, &reused)
            .unwrap(),
        acceptance
    );
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (1, 1));
    assert_eq!(accept_events(&store), 1);
}

#[test]
fn stale_lead_edits_report_a_typed_revision_conflict() {
    let (_dir, mut store) = open();
    let engagement: EngagementId = "local".parse().unwrap();
    let asset = manifest();
    store
        .append_manifest(&engagement, &asset, &asset.digest)
        .unwrap();
    let mut lead = LeadRevision {
        fetch: None,
        lead_id: LeadId::generate(),
        revision: 1,
        text: "first".parse().unwrap(),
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
    store.append_lead_revision(&engagement, &lead).unwrap();
    let settled = audit_state(&store);

    for stale in [1, 3] {
        let mut edit = lead.clone();
        edit.revision = stale;
        edit.text = "second".parse().unwrap();
        let error = store.append_lead_revision(&engagement, &edit).unwrap_err();
        assert!(matches!(error, StoreError::RevisionConflict));
        assert_eq!(error.error_code(), ErrorCode::RevisionConflict);
        assert_eq!(error.error_code().exit_code(), 4);
        assert_eq!(audit_state(&store), settled);
    }

    lead.revision = 2;
    lead.text = "second".parse().unwrap();
    let committed = store
        .compare_and_set_lead_revision(&engagement, &lead, Some(1))
        .unwrap();
    assert_eq!(committed, settled.0 + 1);
    lead.revision = 3;
    assert!(matches!(
        store.compare_and_set_lead_revision(&engagement, &lead, Some(1)),
        Err(StoreError::RevisionConflict)
    ));
    let elsewhere: EngagementId = "second".parse().unwrap();
    assert!(matches!(
        store.compare_and_set_lead_revision(&elsewhere, &lead, Some(2)),
        Err(StoreError::RevisionConflict)
    ));
    let stored = (audit_state(&store), store.revision().unwrap());
    assert_eq!(stored, ((committed, settled.1 + 1), committed));
    let texts: Vec<String> = store
        .db
        .prepare("SELECT text FROM lead_revisions WHERE lead_id=? ORDER BY revision")
        .unwrap()
        .query_map([lead.lead_id.as_str()], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(texts, ["first", "second"]);
}

#[test]
fn a_failed_acceptance_leaves_no_run_key_audit_or_revision() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let settled = audit_state(&store);
    store
        .db
        .execute_batch(
            "CREATE TEMP TRIGGER refuse_key BEFORE INSERT ON request_keys
             BEGIN SELECT RAISE(ABORT, 'test fault'); END;",
        )
        .unwrap();
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &input, &run),
        Err(StoreError::Database(_))
    ));
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (0, 0));

    // A second declaration that cannot keep the run identity rolls back too.
    store.db.execute_batch("DROP TRIGGER refuse_key;").unwrap();
    store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    let accepted = audit_state(&store);
    let mut copy = run.clone();
    copy.request_key = RequestKey::generate();
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &input, &copy),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), accepted);
    assert_eq!(row_counts(&store), (1, 1));
}

#[test]
fn a_declaration_never_adopts_or_rewrites_an_existing_run_row() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);

    // M1.1.2 recorded the run first; the finalize path then settled an outcome
    // that is still unknown, which is exactly what must never be erased.
    let mut finalized = run.clone();
    finalized.state = RunState::Finalized;
    finalized.flags.push(RunFlag::ReconciliationRequired);
    finalized.oracle_result = Some(OracleResult::True);
    finalized.effects = Effect::Unknown;
    finalized.cleanup = Cleanup::Failed;
    store.seed_historical_run_fixture(&finalized).unwrap();
    let durable = run_row(&store, &run.id);
    let settled = audit_state(&store);
    assert!(matches!(
        store.reopen_request(&scope, &run.request_key, &input),
        Err(StoreError::RequestNotFound)
    ));

    // A declaration for that run identity is refused, and nothing about the
    // stored row, its outcome or the audit log changes.
    let error = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap_err();
    assert!(matches!(error, StoreError::Conflict), "{error:?}");
    assert_eq!(error.error_code(), ErrorCode::ConflictingRun);
    assert_eq!(error.error_code().exit_code(), 4);
    assert_eq!(run_row(&store, &run.id), durable);
    assert_eq!(durable.2, "unknown");
    assert_eq!(durable.5, "failed");
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (1, 0));
    assert!(
        store
            .find_request(&scope, &run.request_key)
            .unwrap()
            .is_none()
    );

    // The same refusal applies to a run that was only ever declared.
    let mut fresh = when(&scope.engagement);
    fresh.request_key = RequestKey::generate();
    store.seed_historical_run_fixture(&fresh).unwrap();
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &input, &fresh),
        Err(StoreError::Conflict)
    ));
    assert_eq!(row_counts(&store), (2, 0));
}

#[test]
fn a_migrated_legacy_run_is_never_adopted_by_a_declaration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v2.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute_batch(include_str!("001_initial.sql")).unwrap();
    tx.execute_batch(include_str!("002_audit_receipts.sql"))
        .unwrap();
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.pragma_update(None, "user_version", 2).unwrap();

    // Two runs from the previous schema: one settled and one only declared.
    let engagement: EngagementId = "local".parse().unwrap();
    let mut legacy = when(&engagement);
    legacy.id = "R-legacy".parse().unwrap();
    legacy.request_key = "rk_legacy".parse().unwrap();
    let mut pending = when(&engagement);
    pending.id = "R-pending".parse().unwrap();
    pending.request_key = "rk_pending".parse().unwrap();
    let digest = legacy.experiment_digest.clone();
    tx.execute("INSERT INTO engagements (id) VALUES ('local')", [])
        .unwrap();
    tx.execute(
        "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
             effects, oracle_result, reproduction, cleanup)
         VALUES (?1, 'local', ?2, ?3, 'finalized', '[\"reconciliation_required\"]', 'unknown',
             'true', 'not_attempted', 'failed')",
        params![
            legacy.id.as_str(),
            legacy.request_key.as_str(),
            digest.as_str()
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
             effects, oracle_result, reproduction, cleanup)
         VALUES (?1, 'local', ?2, ?3, 'declared', '[]', 'none', NULL, 'not_attempted', 'not_required')",
        params![pending.id.as_str(), pending.request_key.as_str(), digest.as_str()],
    )
    .unwrap();
    assert_eq!(commit(tx, "schema.migrate", "2").unwrap(), 1);
    drop(db);

    let mut store = Store::open(&path).unwrap();
    assert_eq!(
        pragma(&store.db, "user_version").unwrap() as usize,
        MIGRATIONS.len()
    );
    let migrated = audit_state(&store);
    assert_eq!(migrated, (2, 2), "one earlier migrate and one upgrade");
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let durable = run_row(&store, &legacy.id);
    let before = audit_state(&store);

    // The legacy rows carry a request key but no key row: there is nothing to
    // reopen, and nothing may be minted over them either.
    assert!(matches!(
        store.reopen_request(&scope, &legacy.request_key, &input),
        Err(StoreError::RequestNotFound)
    ));
    for run in [&legacy, &pending] {
        let error = store
            .declare_metadata_fixture(&scope, &input, run)
            .unwrap_err();
        assert!(matches!(error, StoreError::Conflict), "{error:?}");
        assert_eq!(error.error_code(), ErrorCode::ConflictingRun);
    }
    assert_eq!(run_row(&store, &legacy.id), durable);
    assert_eq!(audit_state(&store), before);
    assert_eq!(row_counts(&store).1, 0, "no key row was minted");
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM runs", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
}

/// One accepted request in a fresh store, plus a second run of the same
/// engagement that no key names.
struct Accepted {
    dir: TempDir,
    store: Store,
    scope: RequestScope,
    input: NormalizedInput,
    run: Run,
    receipt: u64,
    other: Run,
}

fn accepted() -> Accepted {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let receipt = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap()
        .receipt;
    let mut other = when(&scope.engagement);
    other.experiment_digest = Sha256Digest::of(b"other experiment");
    store.seed_historical_run_fixture(&other).unwrap();
    Accepted {
        dir,
        store,
        scope,
        input,
        run,
        receipt,
        other,
    }
}

impl Accepted {
    /// Apply a raw write to the coordination file, as a same-account writer
    /// with access to the database could.
    fn tamper(&self, change: impl FnOnce(&Connection, &RequestKey)) {
        change(&raw(&self.dir), &self.run.request_key);
    }

    /// A replay, a lookup and a resubmission of the tampered key all report one
    /// integrity failure and write nothing. They never report absence or reuse,
    /// so a tampered row cannot be mistaken for a miss or for other input.
    fn assert_integrity(&mut self, case: &str) {
        let settled = audit_state(&self.store);
        let rows = row_counts(&self.store);
        let reopened = self
            .store
            .reopen_request(&self.scope, &self.run.request_key, &self.input);
        let found = self
            .store
            .find_request(&self.scope, &self.run.request_key)
            .map(|found| found.expect("a tampered row is not absent"));
        let redeclared = self
            .store
            .declare_metadata_fixture(&self.scope, &self.input, &self.run);
        for (path, result) in [
            ("reopen", reopened),
            ("find", found),
            ("declare", redeclared),
        ] {
            let error = result.expect_err(case);
            assert!(
                matches!(error, StoreError::Integrity),
                "{case} via {path}: {error:?}"
            );
            assert_eq!(error.error_code(), ErrorCode::IntegrityFailure);
            assert_eq!(error.error_code().exit_code(), 6);
        }
        assert_eq!(audit_state(&self.store), settled, "{case}");
        assert_eq!(row_counts(&self.store), rows, "{case}");
    }
}

#[test]
fn a_tampered_stored_request_row_is_an_integrity_failure() {
    let canonical = String::from_utf8(accepted().input.to_bytes().unwrap()).unwrap();

    // Control: an untampered acceptance replays.
    let mut control = accepted();
    assert_eq!(
        control
            .store
            .reopen_request(&control.scope, &control.run.request_key, &control.input)
            .unwrap()
            .run
            .id,
        control.run.id
    );

    // 1. Semantically equal bytes in another member order, digest untouched.
    let mut case = accepted();
    let reordered = format!(
        r#"{{"command":"verify","schema":"scourge.request-input.v1","arguments":{}}}"#,
        r#"{"lead_revision":null,"engagement_revision":1,"lead_id":"L-1","rounds":2}"#
    );
    assert_ne!(reordered, canonical);
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET input=? WHERE key=?",
            params![reordered, key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("non-canonical stored bytes");

    // 2. The digest no longer covers the stored bytes.
    let mut case = accepted();
    let other_digest = Sha256Digest::of(b"unrelated bytes").as_str().to_owned();
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET input_digest=? WHERE key=?",
            params![other_digest, key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("digest mismatch");

    // 3. The key names a different run of the same engagement.
    let mut case = accepted();
    let other_run = case.other.id.clone();
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET run_id=? WHERE key=?",
            params![other_run.as_str(), key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("key-to-run binding");

    // 4. The run names a different key.
    let mut case = accepted();
    let run_id = case.run.id.clone();
    case.tamper(|db, _| {
        db.execute(
            "UPDATE runs SET request_key='rk_elsewhere' WHERE id=?",
            [run_id.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("run-to-key binding");

    // 5. The command column disagrees with the stored bytes.
    let mut case = accepted();
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET command='retest' WHERE key=?",
            [key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("command column");

    // 6. The receipt is not the audit event that accepted this run.
    let mut case = accepted();
    let receipt = integer(case.receipt).unwrap() + 1;
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET receipt_revision=? WHERE key=?",
            params![receipt, key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("receipt revision");

    // 7. The selector snapshot is not a snapshot an acceptance could write.
    let mut case = accepted();
    case.tamper(|db, key| {
        db.execute(
            "UPDATE request_keys SET lead_revision=NULL WHERE key=?",
            [key.as_str()],
        )
        .unwrap();
    });
    case.assert_integrity("selector snapshot");
}

#[test]
fn one_run_holds_at_most_one_request_key() {
    let accepted = accepted();
    let store = &accepted.store;
    let index_rows: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type='index' AND name='request_key_runs'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(index_rows, 1, "the uniqueness index is part of the schema");
    assert_eq!(row_counts(store), (2, 1));

    // A second key naming an accepted run is refused by the store itself, not
    // only by the read-time binding check.
    let duplicate = store.db.execute(
        "INSERT INTO request_keys (key, engagement_id, binding, command, input, input_digest,
             run_id, receipt_revision, lead_revision, engagement_revision)
         VALUES ('rk_duplicate', 'local', 'workspace:local', 'verify', ?, ?, ?, ?, NULL, 1)",
        params![
            String::from_utf8(accepted.input.to_bytes().unwrap()).unwrap(),
            accepted.input.digest().unwrap().as_str(),
            accepted.run.id.as_str(),
            integer(accepted.receipt).unwrap()
        ],
    );
    assert!(duplicate.is_err(), "a run holds exactly one key");
    assert_eq!(row_counts(store).1, 1);
}

#[test]
fn explicit_revisions_must_exist_in_the_selected_engagement() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let settled = audit_state(&store);

    // An engagement revision that was never written is not attested.
    let absent = normalized(
        "verify",
        json!({ "lead_id": lead.as_str(), "engagement_revision": 987_654u64 }),
    );
    let error = store
        .declare_metadata_fixture(&scope, &absent, &when(&scope.engagement))
        .unwrap_err();
    assert!(matches!(error, StoreError::SelectorNotFound), "{error:?}");
    assert_eq!(error.error_code(), ErrorCode::ObjectNotFound);
    assert_eq!(error.error_code().exit_code(), 3);
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (0, 0));

    // A lead revision that was never written is not attested either.
    let absent = normalized(
        "verify",
        json!({ "lead_id": lead.as_str(), "lead_revision": 3 }),
    );
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &absent, &when(&scope.engagement)),
        Err(StoreError::SelectorNotFound)
    ));
    assert_eq!(audit_state(&store), settled);

    // The revisions that do exist are accepted and snapshotted exactly.
    let present = normalized(
        "verify",
        json!({ "lead_id": lead.as_str(), "lead_revision": 1, "engagement_revision": 1 }),
    );
    let acceptance = store
        .declare_metadata_fixture(&scope, &present, &when(&scope.engagement))
        .unwrap();
    assert_eq!(acceptance.lead_revision, Some(1));
    assert_eq!(acceptance.engagement_revision, 1);
    assert_eq!(acceptance.lead_id, Some(lead));
}

#[test]
fn a_foreign_selector_is_indistinguishable_from_an_absent_one() {
    let (_dir, mut store) = open();
    let own = scope("local", "workspace:local");
    let foreign = scope("second", "workspace:local");
    seed(&mut store, &own.engagement);
    // Another engagement owns a lead with four revisions.
    let foreign_lead = seed(&mut store, &foreign.engagement);
    edit_lead(&mut store, &foreign.engagement, &foreign_lead, 4);
    let settled = audit_state(&store);

    let by_foreign_lead = normalized("verify", json!({ "lead_id": foreign_lead.as_str() }));
    let by_absent_lead = normalized("verify", json!({ "lead_id": LeadId::generate().as_str() }));
    let by_foreign_finding = normalized("retest", json!({ "finding_id": foreign_lead.as_str() }));
    let mut messages = Vec::new();
    for input in [by_foreign_lead, by_absent_lead, by_foreign_finding] {
        let error = store
            .declare_metadata_fixture(&own, &input, &when(&own.engagement))
            .unwrap_err();
        // The same answer as an absent object: no existence, no revision, no
        // lead ID and no engagement is revealed by the refusal.
        assert!(matches!(error, StoreError::SelectorNotFound), "{error:?}");
        assert_eq!(error.error_code(), ErrorCode::ObjectNotFound);
        messages.push(error.to_string());
    }
    assert_eq!(messages[0], messages[1]);
    assert_eq!(messages[0], messages[2]);
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (0, 0));

    // The same lead resolves inside its own engagement, so the refusal is a
    // scope decision and not a missing object.
    let owned = normalized("verify", json!({ "lead_id": foreign_lead.as_str() }));
    let acceptance = store
        .declare_metadata_fixture(&foreign, &owned, &when(&foreign.engagement))
        .unwrap();
    assert_eq!(acceptance.lead_revision, Some(4));
}

#[test]
fn concurrent_identical_acceptance_is_one_original_receipt() {
    for _ in 0..30 {
        let (dir, mut store) = open();
        let path = dir.path().join("state.sqlite3");
        let owner = scope("local", "workspace:local");
        let lead = seed(&mut store, &owner.engagement);
        let input = verify_input(lead.as_str());
        let run = when(&owner.engagement);
        drop(store);

        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let path = path.clone();
                let input = input.clone();
                let run = run.clone();
                let barrier = Arc::clone(&barrier);
                let mut store = Store::open(&path).unwrap();
                thread::spawn(move || {
                    let owner = scope("local", "workspace:local");
                    barrier.wait();
                    store.declare_metadata_fixture(&owner, &input, &run)
                })
            })
            .collect();
        let acceptances: Vec<RunAcceptance> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().expect("no caller is refused"))
            .collect();

        // Both callers get the one original acceptance: one run, one key, one
        // receipt and one audit event, with no extra revision.
        assert_eq!(acceptances[0], acceptances[1]);
        assert_eq!(acceptances[0].run.id, run.id);
        let store = Store::open(&path).unwrap();
        assert_eq!(row_counts(&store), (1, 1));
        assert_eq!(accept_events(&store), 1);
        assert_eq!(store.revision().unwrap(), acceptances[0].receipt);
        assert_eq!(acceptances[0].receipt, acceptances[1].receipt);
    }
}

#[test]
fn acceptance_waits_out_a_writer_lock_held_past_the_sqlite_busy_timeout() {
    // A loaded machine can keep another writer's lock past one SQLite busy
    // timeout. An acceptance that does not conflict with that writer waits it
    // out, rather than reporting a refusal for a request that is valid.
    let (dir, mut store) = open();
    let path = dir.path().join("state.sqlite3");
    let owner = scope("local", "workspace:local");
    let lead = seed(&mut store, &owner.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&owner.engagement);

    let (locked_tx, locked_rx) = mpsc::channel();
    let holder = thread::spawn(move || {
        let db = Connection::open(&path).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        locked_tx.send(()).unwrap();
        thread::sleep(BUSY_TIMEOUT + Duration::from_millis(300));
        db.execute_batch("ROLLBACK").unwrap();
    });
    locked_rx.recv().unwrap();
    let acceptance = store
        .declare_metadata_fixture(&owner, &input, &run)
        .expect("a writer lock that is released is waited out");
    holder.join().unwrap();
    assert_eq!(acceptance.run.id, run.id);
    assert_eq!(row_counts(&store), (1, 1));
    assert_eq!(accept_events(&store), 1);
}

#[test]
fn concurrent_mismatched_acceptance_is_reuse_not_absence() {
    for _ in 0..20 {
        let (dir, mut store) = open();
        let path = dir.path().join("state.sqlite3");
        let owner = scope("local", "workspace:local");
        let lead = seed(&mut store, &owner.engagement);
        let first = verify_input(lead.as_str());
        let second = normalized("verify", json!({ "lead_id": lead.as_str(), "rounds": 4 }));
        drop(store);

        let barrier = Arc::new(Barrier::new(2));
        let same_run = when(&owner.engagement);
        let handles: Vec<_> = [first.clone(), second]
            .into_iter()
            .enumerate()
            .map(|(index, input)| {
                let path = path.clone();
                let run = same_run.clone();
                let barrier = Arc::clone(&barrier);
                let mut store = Store::open(&path).unwrap();
                thread::spawn(move || {
                    let owner = scope("local", "workspace:local");
                    barrier.wait();
                    (index, store.declare_metadata_fixture(&owner, &input, &run))
                })
            })
            .collect();
        let mut accepted = 0;
        let mut reused = 0;
        for handle in handles {
            let (_index, result) = handle.join().unwrap();
            match result {
                Ok(_) => accepted += 1,
                Err(error) => {
                    assert!(
                        matches!(error, StoreError::IdempotencyKeyReused),
                        "{error:?}"
                    );
                    assert_eq!(error.error_code(), ErrorCode::IdempotencyKeyReused);
                    reused += 1;
                }
            }
        }
        assert_eq!((accepted, reused), (1, 1));
        let store = Store::open(&path).unwrap();
        assert_eq!(row_counts(&store), (1, 1));
        assert_eq!(accept_events(&store), 1);
    }
}

#[test]
fn a_held_write_lock_is_a_typed_conflict_and_replays_stay_readable() {
    let (dir, mut store) = open();
    let path = dir.path().join("state.sqlite3");
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let acceptance = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();

    // Another connection holds the only write lock.
    let holder = Connection::open(&path).unwrap();
    holder
        .execute_batch("BEGIN IMMEDIATE; UPDATE store_revision SET revision=revision;")
        .unwrap();

    // Reads on the read snapshot still answer, so a replay of a lost response
    // is never blocked by an unrelated writer.
    assert_eq!(
        store
            .reopen_request(&scope, &run.request_key, &input)
            .unwrap(),
        acceptance
    );
    assert_eq!(
        store.find_request(&scope, &run.request_key).unwrap(),
        Some(acceptance.clone())
    );

    // A mint waits only for the bounded acceptance wait, then reports a retryable
    // local conflict, not an integrity failure.
    let started = Instant::now();
    let error = store
        .declare_metadata_fixture(&scope, &input, &when(&scope.engagement))
        .unwrap_err();
    let waited = started.elapsed();
    assert!(matches!(error, StoreError::Busy), "{error:?}");
    assert_eq!(error.error_code(), ErrorCode::ConflictingRun);
    assert_eq!(error.error_code().exit_code(), 4);
    assert!(waited >= BUSY_TIMEOUT, "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");

    holder.execute_batch("COMMIT;").unwrap();
    assert!(
        store
            .declare_metadata_fixture(&scope, &input, &when(&scope.engagement))
            .is_ok()
    );
}

#[test]
fn a_run_names_each_step_once() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let mut run = when(&scope.engagement);
    let digest = run.experiment_digest.clone();
    for floor in [Some(1), Some(2)] {
        run.steps.push(RunStep {
            number: 1,
            step: "probe".parse().unwrap(),
            request_digest: digest.clone(),
            flow_id_floor: floor,
            instrument_reference: None,
            effects: None,
            flows: vec![],
        });
    }
    let settled = audit_state(&store);

    // Neither the mint path nor the recording path may collapse a repeated
    // step number into the last one.
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &input, &run),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (0, 0));
    assert!(matches!(
        store.record_run(&run, None),
        Err(StoreError::Conflict)
    ));
    assert_eq!(audit_state(&store), settled);
    assert_eq!(row_counts(&store), (0, 0));

    // Legacy run imports preserve valid steps in order. Keyed declarations
    // accept only a declared run with no bundled steps.
    run.steps[1].number = 2;
    assert!(matches!(
        store.declare_metadata_fixture(&scope, &input, &run),
        Err(StoreError::Conflict)
    ));
    store.seed_historical_run_fixture(&run).unwrap();
    let recovered = store.recover_run(&run.id).unwrap();
    assert_eq!(recovered.steps.len(), 2);
    assert_eq!(recovered.steps[1].number, 2);
}

#[test]
fn a_lookup_never_mixes_a_key_row_with_another_snapshot() {
    // A writer settles the run while lookups run. Every lookup reports the run
    // the key names with the receipt that accepted it, never a state read from
    // a different snapshot or another run's identity.
    let (dir, mut store) = open();
    let path = dir.path().join("state.sqlite3");
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&scope.engagement);
    let acceptance = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    let key = run.request_key.clone();
    let run_id = run.id.clone();
    let reader = Store::open(&path).unwrap();

    let writer_handle = thread::spawn(move || {
        let mut previous = acceptance.receipt;
        let mut update = acceptance.run;
        update.state = RunState::Finalized;
        update.flags.push(RunFlag::FailedBeforeStart);
        for _ in 0..20u64 {
            previous = store
                .record_run(&update, Some(previous))
                .expect("the writer owns the run receipt");
        }
    });
    for _ in 0..200 {
        if let Some(found) = reader.find_request(&scope, &key).unwrap() {
            assert_eq!(found.run.id, run_id);
            assert_eq!(found.run.request_key, key);
            assert_eq!(found.receipt, acceptance.receipt);
        }
    }
    writer_handle.join().unwrap();
}

pub(super) fn seed_recoverable_verification(
    store: &mut Store,
    scope: &RequestScope,
) -> (LeadId, ManifestRevision, Artifact) {
    let manifest = verification_manifest(50);
    let artifact = append_verification_manifest(store, &scope.engagement, &manifest);
    let lead = LeadId::generate();
    store
        .append_lead_revision(
            &scope.engagement,
            &verification_lead_revision(&lead, 1, "first", &manifest),
        )
        .unwrap();
    (lead, manifest, artifact)
}

/// bn-23ed: a verifier killed after the instrument answered leaves a step
/// intent with no outcome while the run row still stores `effects=none`.
/// Every reader must derive unknown from the steps; none is never reported.
#[test]
fn killed_run_reads_unknown_effects_in_list_and_show_alike() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let (killed, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "killed");
    let (settled, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "settled");
    let mut step = RunStep {
        number: 1,
        step: "round.1.P".parse().unwrap(),
        request_digest: Sha256Digest::of(b"plant"),
        flow_id_floor: Some(30),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };
    store.record_step(&killed.id, &step).unwrap();
    store.record_step(&settled.id, &step).unwrap();
    step.effects = Some(Effect::None);
    store.record_step(&settled.id, &step).unwrap();

    let recovered = reader
        .recover(&scope, RecoverySelector::Run(&killed.id))
        .unwrap();
    assert_eq!(
        recovered.acceptance.run.effects,
        Effect::None,
        "stored column"
    );
    assert!(recovered.trusted_evidence);
    assert_eq!(recovered.established_effects(), Effect::Unknown);

    reader
        .snapshot(|snapshot| {
            let scope = snapshot.scope(scope.engagement.clone())?;
            let listed = scope.runs(None, 100, 0)?;
            let effects = |id: &RunId| {
                listed
                    .iter()
                    .find(|view| view.run.id == *id)
                    .map(|view| view.effects)
            };
            assert_eq!(effects(&killed.id), Some(Effect::Unknown));
            assert_eq!(scope.run(&killed.id)?.view.effects, Effect::Unknown);
            // A step with a recorded outcome is not blanket unknown.
            assert_eq!(effects(&settled.id), Some(Effect::None));
            assert_eq!(scope.run(&settled.id)?.view.effects, Effect::None);
            Ok(())
        })
        .unwrap();
}

/// §7.5: a declared run with no step intent reads `unknown` because a crash
/// could have sent, but a refusal recorded before the first step proves it
/// did not. List, show, run recovery and status all read `none` then (bn-13a6).
#[test]
fn a_run_refused_before_any_step_reads_none_everywhere_and_a_crashed_one_unknown() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let (refused, _) =
        accepted_recovery_run_untrusted(&mut store, &scope, &lead, &manifest, &artifact, "refused");
    let (crashed, _) =
        accepted_recovery_run_untrusted(&mut store, &scope, &lead, &manifest, &artifact, "crashed");
    let (started, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "started");
    let step = RunStep {
        number: 1,
        step: "round.1.P".parse().unwrap(),
        request_digest: Sha256Digest::of(b"plant"),
        flow_id_floor: Some(30),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };
    store.record_step(&started.id, &step).unwrap();

    let effects_of = |reader: &ReadStore| {
        reader
            .snapshot(|snapshot| {
                let scope = snapshot.scope(scope.engagement.clone())?;
                let listed = scope.runs(None, 100, 0)?;
                let of = |id: &RunId| -> Result<Effect> {
                    let view = listed.iter().find(|view| view.run.id == *id).unwrap();
                    assert_eq!(scope.run(id)?.view.effects, view.effects);
                    Ok(view.effects)
                };
                let unknown = scope.run_attention()?.unknown_effects;
                Ok((
                    of(&refused.id)?,
                    of(&crashed.id)?,
                    of(&started.id)?,
                    unknown,
                ))
            })
            .unwrap()
    };
    let (before, ..) = effects_of(&reader);
    assert_eq!(before, Effect::Unknown, "declared with no refusal recorded");

    store.record_preflight_refusal(&refused.id).unwrap();
    // Recording again changes nothing.
    let revision = store.revision().unwrap();
    store.record_preflight_refusal(&refused.id).unwrap();
    assert_eq!(store.revision().unwrap(), revision);
    // A run that already has a step intent cannot be marked refused.
    assert!(matches!(
        store.record_preflight_refusal(&started.id),
        Err(StoreError::Conflict)
    ));

    let (refused_effects, crashed_effects, started_effects, unknown) = effects_of(&reader);
    assert_eq!(refused_effects, Effect::None);
    assert_eq!(crashed_effects, Effect::Unknown);
    assert_eq!(started_effects, Effect::Unknown);
    assert!(!unknown.contains(&refused.id));
    assert!(unknown.contains(&crashed.id) && unknown.contains(&started.id));

    let recovered = reader
        .recover(&scope, RecoverySelector::Run(&refused.id))
        .unwrap();
    assert!(recovered.refused_before_dispatch && !recovered.trusted_evidence);
    assert_eq!(recovered.established_effects(), Effect::None);
    assert!(!recovered.unresolved());
    let crashed = reader
        .recover(&scope, RecoverySelector::Run(&crashed.id))
        .unwrap();
    assert_eq!(crashed.established_effects(), Effect::Unknown);
    assert!(crashed.unresolved());
}

#[test]
fn a_run_with_unknown_effects_blocks_close_until_accepted_by_name() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (killed, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "killed");
    let (settled, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "settled");
    let mut step = RunStep {
        number: 1,
        step: "round.1.P".parse().unwrap(),
        request_digest: Sha256Digest::of(b"plant"),
        flow_id_floor: Some(30),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };
    store.record_step(&killed.id, &step).unwrap();
    store.record_step(&settled.id, &step).unwrap();
    step.effects = Some(Effect::None);
    store.record_step(&settled.id, &step).unwrap();

    let engagement = scope.engagement.clone();
    let name = effects_name(&killed.id);
    assert_eq!(name, format!("{}/effects", killed.id.as_str()));
    // Refused naming only the unsettled run, never the settled one.
    assert_eq!(
        store
            .close_engagement(&engagement, &BTreeSet::new())
            .unwrap(),
        EngagementClose::Refused {
            unresolved: Vec::new(),
            unknown_effects: vec![killed.id.clone()],
        }
    );
    // A name for a run whose effects are settled is not an unresolved item.
    assert!(matches!(
        store.close_engagement(&engagement, &BTreeSet::from([effects_name(&settled.id)])),
        Err(StoreError::SelectorNotFound)
    ));
    assert!(!store.engagement_closed(&engagement).unwrap());
    assert!(matches!(
        store
            .close_engagement(&engagement, &BTreeSet::from([name]))
            .unwrap(),
        EngagementClose::Closed { accepted_effects, .. } if accepted_effects == [killed.id.clone()]
    ));
    assert!(store.engagement_closed(&engagement).unwrap());
}

/// A run whose reconciled effects stay unknown, holding `resource:{label}`.
fn unknown_effects_run(
    store: &mut Store,
    scope: &RequestScope,
    seeded: &(LeadId, ManifestRevision, Artifact),
    label: &str,
    reconcile: bool,
) -> Run {
    let (lead, manifest, artifact) = seeded;
    let (run, _, _) = accepted_recovery_run(store, scope, lead, manifest, artifact, label);
    let mut step = recovery_step(&Sha256Digest::of(label.as_bytes()));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();
    if reconcile {
        let reconciled = store.reconcile_run(scope, &run.id).unwrap();
        assert_eq!(reconciled.effects, Effect::Unknown);
        assert_eq!(reconciled.acceptance.run.state, RunState::Finalized);
    }
    run
}

fn dispose(store: &mut Store, scope: &RequestScope, run: &RunId) -> Result<RunDisposal> {
    store.dispose_run(
        scope,
        run,
        &"operator".parse().unwrap(),
        &"checked the target by hand".parse().unwrap(),
    )
}

/// Plan §7.5 (bn-1duk): reconciliation ended with effects unknown, so the
/// run keeps its conflict keys and a following verification of the same
/// resource is refused. The operator's disposition releases them and the
/// next claim is admitted; the run's effects stay unknown for every reader.
#[test]
fn disposing_of_an_unknown_effects_run_releases_its_conflicts_and_keeps_effects_unknown() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let seeded = seed_recoverable_verification(&mut store, &scope);
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let blocker = unknown_effects_run(&mut store, &scope, &seeded, "shared", true);

    let (lead, manifest, artifact) = &seeded;
    let claim = verification_claim(lead, manifest);
    let next = verification_run(&scope.engagement, &claim, manifest);
    admit_verification(
        &mut store,
        &scope,
        &verify_input(lead.as_str()),
        &next,
        &claim,
        manifest,
        artifact,
    )
    .unwrap();
    let shared = BTreeSet::from(["resource:shared".to_owned()]);
    assert!(
        matches!(
            store.claim_conflicts(&next.id, &shared),
            Err(StoreError::Conflict)
        ),
        "an unknown-effects run blocks the conflicting run"
    );

    let before = audit_state(&store);
    let RunDisposal::Disposed {
        disposition,
        newly_disposed: true,
        released,
        run,
    } = dispose(&mut store, &scope, &blocker.id).unwrap()
    else {
        panic!("the run was not disposed of");
    };
    assert_eq!(released, ["resource:shared"]);
    assert_eq!(disposition.run_id, blocker.id);
    assert_eq!(disposition.actor.as_str(), "operator");
    assert_eq!(disposition.reason.as_str(), "checked the target by hand");
    assert_eq!(disposition.revision, before.0 + 1);
    assert_eq!(audit_state(&store), (before.0 + 1, before.1 + 1));
    assert_eq!(run.effects, Effect::Unknown, "never rewritten to none");

    // The conflicting verification is admitted now.
    store.claim_conflicts(&next.id, &shared).unwrap();

    // A second disposition by run ID returns the first and writes nothing,
    // whatever reason it gives.
    let after = audit_state(&store);
    let again = store
        .dispose_run(
            &scope,
            &blocker.id,
            &"someone-else".parse().unwrap(),
            &"another reason".parse().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        again,
        RunDisposal::Disposed { disposition: ref repeat, newly_disposed: false, ref released, .. }
            if *repeat == disposition && released.is_empty()
    ));
    assert_eq!(audit_state(&store), after);

    // Every reader keeps the run's effects unknown and names the disposition.
    let recovered = reader
        .recover(&scope, RecoverySelector::Run(&blocker.id))
        .unwrap();
    assert_eq!(recovered.established_effects(), Effect::Unknown);
    assert!(recovered.unresolved());
    assert_eq!(recovered.disposition, Some(disposition.clone()));
    assert!(
        recovered
            .audit
            .iter()
            .any(|event| event.operation.as_str() == "run.dispose")
    );
    reader
        .snapshot(|snapshot| {
            let scope = snapshot.scope(scope.engagement.clone())?;
            let view = scope.run(&blocker.id)?.view;
            assert_eq!(view.effects, Effect::Unknown);
            assert_eq!(view.disposition, Some(disposition.clone()));
            let attention = scope.run_attention()?;
            // The admitted next run is declared and unstarted, so it reads
            // unknown too; only the blocker is disposed of.
            assert!(attention.unknown_effects.contains(&blocker.id));
            assert_eq!(attention.disposed, std::slice::from_ref(&blocker.id));
            Ok(())
        })
        .unwrap();
    // Closing the engagement still needs the operator's acceptance by name.
    assert!(matches!(
        store
            .close_engagement(&scope.engagement, &BTreeSet::new())
            .unwrap(),
        EngagementClose::Refused { ref unknown_effects, .. }
            if unknown_effects.contains(&blocker.id)
    ));
}

/// Plan §7.5 (bn-1duk): only a finalized run with unknown effects is
/// disposed of. A run not yet reconciled and a run whose effects are
/// established are refused with nothing written, and keep their claims.
#[test]
fn a_disposition_is_refused_for_an_active_or_settled_run() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let seeded = seed_recoverable_verification(&mut store, &scope);

    let active = unknown_effects_run(&mut store, &scope, &seeded, "active", false);
    let before = audit_state(&store);
    assert!(matches!(
        dispose(&mut store, &scope, &active.id).unwrap(),
        RunDisposal::Refused { refusal: DisposalRefusal::NotFinalized, ref run }
            if run.state != RunState::Finalized
    ));
    assert_eq!(audit_state(&store), before);

    let (lead, manifest, artifact) = &seeded;
    let (mut settled, receipt, _) =
        accepted_recovery_run(&mut store, &scope, lead, manifest, artifact, "settled");
    let intent = recovery_step(&Sha256Digest::of(b"settled"));
    store.record_step(&settled.id, &intent).unwrap();
    let mut observed = intent.clone();
    observed.effects = Some(Effect::Observed);
    observed.instrument_reference = Some("flow:41".parse().unwrap());
    observed.flows.push(Flow {
        step: intent.step.clone(),
        flow_id: Some(41),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    store.record_step(&settled.id, &observed).unwrap();
    settled.effects = Effect::Observed;
    settled.state = RunState::Finalized;
    settled.steps.push(observed);
    store.record_run(&settled, Some(receipt)).unwrap();
    let before = audit_state(&store);
    assert!(matches!(
        dispose(&mut store, &scope, &settled.id).unwrap(),
        RunDisposal::Refused {
            refusal: DisposalRefusal::EffectsEstablished,
            ..
        }
    ));
    assert_eq!(audit_state(&store), before);

    // An unknown run ID, or one in another scope, is not found.
    assert!(matches!(
        dispose(&mut store, &scope, &"R-absent".parse().unwrap()),
        Err(StoreError::SelectorNotFound)
    ));
    let foreign =
        super::RequestScope::new(scope.engagement.clone(), "workspace:other".parse().unwrap());
    assert!(matches!(
        dispose(&mut store, &foreign, &active.id),
        Err(StoreError::SelectorNotFound)
    ));
    assert_eq!(audit_state(&store), before);
}

#[test]
fn read_store_recovery_keeps_intents_and_effects_bound_to_their_runs() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest);
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let intent = RunStep {
        number: 1,
        step: "probe".parse().unwrap(),
        request_digest: Sha256Digest::of(b"identical request"),
        flow_id_floor: Some(30),
        instrument_reference: None,
        effects: None,
        flows: vec![],
    };

    // Two established sends share the digest. The orphaned intent has no
    // instrument reference and cannot be assigned either flow by digest.
    for flow_id in [31, 32] {
        let mut run = verification_run(&scope.engagement, &claim, &manifest);
        let accepted = admit_verification(
            &mut store, &scope, &input, &run, &claim, &manifest, &artifact,
        )
        .unwrap();
        store
            .claim_conflicts(&run.id, &BTreeSet::from([format!("resource:{flow_id}")]))
            .unwrap();
        store.record_step(&run.id, &intent).unwrap();
        let mut observed = intent.clone();
        observed.effects = Some(Effect::Observed);
        observed.instrument_reference = Some(format!("flow:{flow_id}").parse().unwrap());
        observed.flows.push(Flow {
            step: intent.step.clone(),
            flow_id: Some(flow_id),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        });
        store.record_step(&run.id, &observed).unwrap();
        let interim = reader
            .recover(&scope, RecoverySelector::Run(&run.id))
            .unwrap();
        assert_eq!(interim.acceptance.run.effects, Effect::None);
        assert_eq!(
            interim.acceptance.run.steps,
            std::slice::from_ref(&observed)
        );
        run.effects = Effect::Observed;
        run.state = RunState::Finalized;
        run.steps.push(observed);
        store.record_run(&run, Some(accepted.receipt)).unwrap();
        let established = reader
            .recover(&scope, RecoverySelector::RequestKey(&run.request_key))
            .unwrap();
        assert_eq!(established.acceptance.run, run);
        assert!(!established.has_unresolved_dispatch());
    }

    let mut orphaned = verification_run(&scope.engagement, &claim, &manifest);
    let accepted = admit_verification(
        &mut store, &scope, &input, &orphaned, &claim, &manifest, &artifact,
    )
    .unwrap();
    let claim = store
        .claim_conflicts(
            &orphaned.id,
            &BTreeSet::from(["resource:orphaned".to_owned()]),
        )
        .unwrap();
    let intent_revision = store.record_step(&orphaned.id, &intent).unwrap();
    let before_read = (audit_state(&store), row_counts(&store));
    let missing = reader
        .recover(&scope, RecoverySelector::Run(&orphaned.id))
        .unwrap();
    assert_eq!(missing.acceptance.run.effects, Effect::None);
    assert_eq!(missing.acceptance.run.steps, std::slice::from_ref(&intent));
    assert!(missing.has_unresolved_dispatch());
    assert_eq!(missing.run_revision, accepted.receipt);
    assert_eq!(missing.store_revision, intent_revision);
    assert_eq!(
        missing
            .audit
            .iter()
            .map(|event| (event.revision, event.operation.as_str()))
            .collect::<Vec<_>>(),
        [
            (accepted.receipt, "request.accept"),
            (claim, "run.conflicts"),
            (intent_revision, "run.step")
        ]
    );
    assert_eq!((audit_state(&store), row_counts(&store)), before_read);

    let mut unobserved = intent;
    unobserved.effects = Some(Effect::Unknown);
    store.record_step(&orphaned.id, &unobserved).unwrap();
    orphaned.effects = Effect::Unknown;
    orphaned.state = RunState::Finalized;
    orphaned.steps.push(unobserved);
    let finalized = store.record_run(&orphaned, Some(accepted.receipt)).unwrap();
    let before_read = (audit_state(&store), row_counts(&store));
    let unresolved = reader
        .recover(&scope, RecoverySelector::RequestKey(&orphaned.request_key))
        .unwrap();
    assert_eq!(unresolved.acceptance.run, orphaned);
    assert_eq!(unresolved.run_revision, finalized);
    assert!(unresolved.has_unresolved_dispatch());
    assert!(store.conflicts_held(&orphaned.id).unwrap());
    assert_eq!((audit_state(&store), row_counts(&store)), before_read);
}

#[test]
fn read_store_recovery_reopens_exact_request_after_a_durable_refusal() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest_revision, manifest_artifact) =
        seed_recoverable_verification(&mut store, &scope);
    let input = verify_input(lead.as_str());
    let claim = verification_claim(&lead, &manifest_revision);
    let mut run = verification_run(&scope.engagement, &claim, &manifest_revision);
    let accepted = admit_verification(
        &mut store,
        &scope,
        &input,
        &run,
        &claim,
        &manifest_revision,
        &manifest_artifact,
    )
    .unwrap();
    let asset = Artifact {
        artifact_id: "art_recovery_experiment".parse().unwrap(),
        digest: run.experiment_digest.clone(),
    };
    let claim = store
        .claim_conflicts(&run.id, &BTreeSet::from(["resource:refused".to_owned()]))
        .unwrap();
    let linked = store.link_experiment(&run.id, &asset).unwrap();
    let mut step = RunStep {
        number: 1,
        step: "probe".parse().unwrap(),
        request_digest: Sha256Digest::of(b"refused request"),
        flow_id_floor: Some(30),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    let intent = store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::None);
    let outcome = store.record_step(&run.id, &step).unwrap();
    run.steps.push(step);
    run.state = RunState::Finalized;
    run.flags.push(RunFlag::Refused);
    run.flags.push(RunFlag::FailedBeforeStart);
    let refusal = store.record_run(&run, Some(accepted.receipt)).unwrap();
    edit_lead(&mut store, &scope.engagement, &lead, 2);
    let manifest = manifest();
    let amended = store
        .append_manifest(&scope.engagement, &manifest, &manifest.digest)
        .unwrap();
    let before_read = (audit_state(&store), row_counts(&store));

    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let recovered = reader
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(
        recovered,
        reader
            .recover(&scope, RecoverySelector::RequestKey(&run.request_key))
            .unwrap()
    );
    assert_eq!(recovered.acceptance.run, run);
    assert_eq!(recovered.acceptance.run.effects, Effect::None);
    assert_eq!(
        recovered.acceptance.run.steps[0].effects,
        Some(Effect::None)
    );
    assert!(recovered.acceptance.run.steps[0].flows.is_empty());
    assert!(!recovered.has_unresolved_dispatch());
    assert_eq!(recovered.experiment_artifact_id, Some(asset.artifact_id));
    assert_eq!(recovered.run_revision, refusal);
    assert_eq!(recovered.store_revision, amended);
    assert_eq!(
        recovered
            .audit
            .iter()
            .map(|event| event.revision)
            .collect::<Vec<_>>(),
        [accepted.receipt, claim, linked, intent, outcome, refusal]
    );
    assert_eq!(
        recovered.input.to_bytes().unwrap(),
        input.to_bytes().unwrap()
    );
    assert_eq!(recovered.acceptance.lead_id.as_ref(), Some(&lead));
    assert_eq!(recovered.acceptance.lead_revision, Some(1));
    assert_eq!(recovered.acceptance.engagement_revision, 1);

    let replay = normalized(" verify ", json!({"rounds": 2, "lead_id": lead}));
    assert_eq!(
        store
            .reopen_request(&scope, &run.request_key, &replay)
            .unwrap(),
        recovered.acceptance
    );
    let changed = normalized("verify", json!({"lead_id": lead, "lead_revision": 2}));
    assert!(matches!(
        store.reopen_request(&scope, &run.request_key, &changed),
        Err(StoreError::IdempotencyKeyReused)
    ));
    assert_eq!((audit_state(&store), row_counts(&store)), before_read);
}

fn accepted_recovery_run(
    store: &mut Store,
    scope: &RequestScope,
    lead: &LeadId,
    manifest: &ManifestRevision,
    artifact: &Artifact,
    label: &str,
) -> (Run, u64, crate::evidence::CaptureHandle) {
    let (run, receipt) =
        accepted_recovery_run_untrusted(store, scope, lead, manifest, artifact, label);
    let handle = format!("handle_{}", uuid::Uuid::new_v4()).parse().unwrap();
    ExecutionStore::fixture(store)
        .record_capture_handle(&run.id, &handle)
        .unwrap();
    (run, receipt, handle)
}

fn accepted_recovery_run_untrusted(
    store: &mut Store,
    scope: &RequestScope,
    lead: &LeadId,
    manifest: &ManifestRevision,
    artifact: &Artifact,
    label: &str,
) -> (Run, u64) {
    let input = verify_input(lead.as_str());
    let claim = verification_claim(lead, manifest);
    let run = verification_run(&scope.engagement, &claim, manifest);
    let accepted =
        admit_verification(store, scope, &input, &run, &claim, manifest, artifact).unwrap();
    store
        .claim_conflicts(&run.id, &BTreeSet::from([format!("resource:{label}")]))
        .unwrap();
    (run, accepted.receipt)
}

fn recovery_step(digest: &Sha256Digest) -> RunStep {
    RunStep {
        number: 1,
        step: "probe".parse().unwrap(),
        request_digest: digest.clone(),
        flow_id_floor: Some(40),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    }
}

#[test]
fn reconcile_keeps_lost_responses_and_equal_digests_unknown_without_repeating() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let digest = Sha256Digest::of(b"same bytes from two callers");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let before_runs = row_counts(&store).0;
    let mut ids = Vec::new();
    for label in ["first", "second"] {
        let (run, _, _) =
            accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, label);
        let mut step = recovery_step(&digest);
        store.record_step(&run.id, &step).unwrap();
        step.effects = Some(Effect::Unknown);
        store.record_step(&run.id, &step).unwrap();
        ids.push(run.id);
    }
    assert_eq!(row_counts(&store).0, before_runs + 2);

    let before = audit_state(&store);
    let first = store.reconcile_run(&scope, &ids[0]).unwrap();
    assert_eq!(first.effects, Effect::Unknown);
    assert!(first.committed);
    assert_eq!(first.acceptance.run.state, RunState::Finalized);
    assert_eq!(first.acceptance.run.effects, Effect::Unknown);
    assert!(
        first
            .acceptance
            .run
            .flags
            .contains(&RunFlag::ReconciliationRequired)
    );
    assert_eq!(row_counts(&store).0, before_runs + 2, "no run was minted");
    assert_eq!(audit_state(&store).1, before.1 + 1, "one local write");

    let replay = store.reconcile_run(&scope, &ids[0]).unwrap();
    assert!(!replay.committed);
    assert_eq!(replay.revision, first.revision);
    assert_eq!(audit_state(&store).1, before.1 + 1, "idempotent replay");
    let second = store.reconcile_run(&scope, &ids[1]).unwrap();
    assert_eq!(second.effects, Effect::Unknown);
    assert!(second.committed, "the other run is not inferred by digest");
}

#[test]
fn reconcile_rejects_legacy_refusal_words_and_accepts_observed_flow() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let digest = Sha256Digest::of(b"recovery request");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);

    let (refused, _) =
        accepted_recovery_run_untrusted(&mut store, &scope, &lead, &manifest, &artifact, "refused");
    let mut refusal = recovery_step(&digest);
    store.record_step(&refused.id, &refusal).unwrap();
    refusal.instrument_reference = Some("not-sent".parse().unwrap());
    refusal.effects = Some(Effect::Unknown);
    store.record_step(&refused.id, &refusal).unwrap();
    let none = store.reconcile_run(&scope, &refused.id).unwrap();
    assert_eq!(none.effects, Effect::Unknown);
    assert_eq!(none.acceptance.run.effects, Effect::Unknown);
    assert_eq!(none.acceptance.run.steps[0].effects, Some(Effect::Unknown));

    let (observed, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "observed");
    let mut flow = recovery_step(&digest);
    store.record_step(&observed.id, &flow).unwrap();
    flow.instrument_reference = Some("flow:41".parse().unwrap());
    flow.effects = Some(Effect::Unknown);
    flow.flows.push(Flow {
        step: "probe.request".parse().unwrap(),
        flow_id: Some(41),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    store.record_step(&observed.id, &flow).unwrap();
    let effect = store.reconcile_run(&scope, &observed.id).unwrap();
    assert_eq!(effect.effects, Effect::Observed);
    assert_eq!(effect.acceptance.run.effects, Effect::Observed);
    assert_eq!(
        effect.acceptance.run.steps[0].effects,
        Some(Effect::Observed)
    );
}

#[test]
fn retained_dispatch_failure_does_not_resolve_a_step_with_other_flows() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "unknown-dispatch-with-flow",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"compiled requests in one step"));
    store.record_step(&run.id, &step).unwrap();
    step.instrument_reference = Some(
        format!(
            "dispatch:{}",
            Sha256Digest::of(b"dispatch authority").as_str()
        )
        .try_into()
        .unwrap(),
    );
    step.effects = Some(Effect::Unknown);
    step.flows.push(Flow {
        step: "probe.request".parse().unwrap(),
        flow_id: Some(41),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
    store.record_step(&run.id, &step).unwrap();

    let reconciled = store.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(reconciled.capture_handle, Some(handle));
    assert_eq!(reconciled.effects, Effect::Unknown);
    assert_eq!(reconciled.acceptance.run.steps, [step]);
    assert!(store.conflicts_held(&run.id).unwrap());
}

fn observed_flow_outcome(step: &mut RunStep) {
    step.instrument_reference = Some("flow:41".parse().unwrap());
    step.effects = Some(Effect::Observed);
    step.flows.push(Flow {
        step: "probe.request".parse().unwrap(),
        flow_id: Some(41),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    });
}

#[test]
fn cancel_request_fences_new_step_intents_but_records_started_outcomes() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "fence");
    let mut started = recovery_step(&Sha256Digest::of(b"started before the request"));
    store.record_step(&run.id, &started).unwrap();

    assert!(store.request_cancel(&scope, &run.id).unwrap());
    assert!(
        !store.request_cancel(&scope, &run.id).unwrap(),
        "one durable request"
    );
    assert!(
        store
            .recover_run(&run.id)
            .unwrap()
            .flags
            .contains(&RunFlag::CancelRequested)
    );

    // The instrument's answer to the started step is still recorded.
    observed_flow_outcome(&mut started);
    store.record_step(&run.id, &started).unwrap();
    // No new step may start: the verifier stops at its next boundary.
    let mut next = recovery_step(&Sha256Digest::of(b"after the request"));
    next.number = 2;
    next.step = "probe.next".parse().unwrap();
    let refused = store.record_step(&run.id, &next).unwrap_err();
    assert!(
        matches!(refused, StoreError::CancelRequested),
        "{refused:?}"
    );
    assert_eq!(refused.error_code(), ErrorCode::ConflictingRun);
    assert_eq!(store.recover_run(&run.id).unwrap().steps, [started]);
}

#[test]
fn cancel_of_a_stopped_verifier_whose_steps_were_answered_observes_stopped_and_reconciles() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "stop");
    let mut step = recovery_step(&Sha256Digest::of(b"answered"));
    store.record_step(&run.id, &step).unwrap();
    observed_flow_outcome(&mut step);
    store.record_step(&run.id, &step).unwrap();

    let cancelled = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert!(cancelled.newly_requested);
    assert_eq!(cancelled.termination, JobTermination::Stopped);
    assert!(cancelled.unobserved_steps.is_empty());
    let reconciled = cancelled.reconciliation.unwrap();
    assert_eq!(reconciled.effects, Effect::Observed);
    assert_eq!(reconciled.acceptance.run.state, RunState::Finalized);
    assert!(cancelled.run.flags.contains(&RunFlag::CancelRequested));
    assert!(
        !store.conflicts_held(&run.id).unwrap(),
        "a resolved run releases its claims"
    );

    let again = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert!(
        !again.newly_requested,
        "a finalized run takes no new request"
    );
    assert_eq!(again.termination, JobTermination::Stopped);
    assert!(!again.reconciliation.unwrap().committed, "idempotent");
}

#[test]
fn cancel_after_a_killed_verifier_never_reports_stopped_and_keeps_the_run_blocked() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "killed");
    // The verifier persisted the intent and died before the outcome.
    store
        .record_step(&run.id, &recovery_step(&Sha256Digest::of(b"in flight")))
        .unwrap();

    let cancelled = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert_eq!(cancelled.termination, JobTermination::Unknown);
    assert_eq!(cancelled.unobserved_steps, [1]);
    let reconciled = cancelled.reconciliation.unwrap();
    assert_eq!(reconciled.effects, Effect::Unknown);
    assert_eq!(reconciled.acceptance.run.effects, Effect::Unknown);
    assert!(
        store.conflicts_held(&run.id).unwrap(),
        "the run stays blocked"
    );
    let again = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert_eq!(
        again.termination,
        JobTermination::Unknown,
        "never upgraded by repetition"
    );
}

#[test]
fn cancel_while_a_verifier_holds_the_run_reports_running_and_reconciles_nothing() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "live");
    let mut step = recovery_step(&Sha256Digest::of(b"answered"));
    store.record_step(&run.id, &step).unwrap();
    observed_flow_outcome(&mut step);
    store.record_step(&run.id, &step).unwrap();
    let live = store.acquire_execution_lease(&run.id).unwrap();

    let cancelled = store
        .cancel_run(&scope, &run.id, Duration::from_millis(20))
        .unwrap();
    assert_eq!(cancelled.termination, JobTermination::Running);
    assert!(cancelled.reconciliation.is_none());
    assert_eq!(cancelled.run.state, RunState::Declared);
    assert!(cancelled.run.flags.contains(&RunFlag::CancelRequested));

    drop(live);
    let after = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert!(!after.newly_requested);
    assert_eq!(after.termination, JobTermination::Stopped);
    assert_eq!(after.reconciliation.unwrap().effects, Effect::Observed);
}

/// `scourge engagement stop` (plan §7.1): the stop is durable at once. A new
/// run is refused with a typed authority error before any row exists; the
/// live run is flagged for cancellation, refused its next step, and observed
/// stopped through the `run cancel` path once its verifier lets go.
#[test]
fn engagement_stop_refuses_new_runs_and_requests_cancellation_of_the_active_one() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "active");
    let mut step = recovery_step(&Sha256Digest::of(b"answered"));
    store.record_step(&run.id, &step).unwrap();
    observed_flow_outcome(&mut step);
    store.record_step(&run.id, &step).unwrap();
    let live = store.acquire_execution_lease(&run.id).unwrap();
    let before = row_counts(&store).0;

    let stop = store.stop_engagement(&scope.engagement).unwrap();
    assert!(stop.newly_stopped);
    assert_eq!(stop.runs, std::slice::from_ref(&run.id));
    assert!(
        store
            .recover_run(&run.id)
            .unwrap()
            .flags
            .contains(&RunFlag::CancelRequested),
        "the stop transaction itself requests cancellation"
    );

    // A new run is refused at once, before any row exists.
    let claim = verification_claim(&lead, &manifest);
    let refused = admit_verification(
        &mut store,
        &scope,
        &verify_input(lead.as_str()),
        &verification_run(&scope.engagement, &claim, &manifest),
        &claim,
        &manifest,
        &artifact,
    )
    .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::AuthorityRequired);
    assert_eq!(row_counts(&store).0, before, "no run row was written");

    // The live verifier is refused its next step intent.
    let mut next = recovery_step(&Sha256Digest::of(b"next"));
    next.number = 2;
    assert!(matches!(
        store.record_step(&run.id, &next),
        Err(StoreError::CancelRequested)
    ));

    // Cancellation is observed through the bn-20fg path, never assumed.
    let running = store
        .cancel_run(&scope, &run.id, Duration::from_millis(20))
        .unwrap();
    assert!(!running.newly_requested, "the stop already requested it");
    assert_eq!(running.termination, JobTermination::Running);
    drop(live);
    let stopped = store.cancel_run(&scope, &run.id, Duration::ZERO).unwrap();
    assert_eq!(stopped.termination, JobTermination::Stopped);
    assert_eq!(stopped.run.state, RunState::Finalized);

    // A second stop keeps the stop revision and finds nothing active.
    let again = store.stop_engagement(&scope.engagement).unwrap();
    assert!(!again.newly_stopped);
    assert_eq!(again.revision, stop.revision);
    assert!(again.runs.is_empty());
}

fn refusal_lookup_bytes(reference: &str, engine: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "lookup": {
            "ref": reference,
            "state": "refused",
            "message": "refused before it was admitted (out-of-scope): nothing was sent",
            "reason": "out-of-scope",
            "flows": [],
            "evidence": {
                "last_recorded": "refused",
                "recorded_at": "2026-11-26T12:00:00Z",
                "dispatching_at": null,
                "ended_at": "2026-11-26T12:00:00Z",
                "units_admitted": 0,
                "units_used": null,
                "dial": "not-started",
                "engine": engine,
                "engine_running": true
            },
            "accounting": {
                "established": true,
                "message": "nothing was charged",
                "why": null,
                "pass": {"id": "pass.fixture", "path": "/fixture/pass.toml", "digest": null},
                "charges": [],
                "units": {"charged": 0, "used": 0, "unused": 0}
            }
        },
        "advice": []
    }))
    .unwrap()
}

fn refusal_fixture(run: &Run, step: &RunStep) -> PreDispatchRefusal {
    let instrument_digest = Sha256Digest::of(b"qualified instrument");
    let target = crate::rounds::RefusalTarget::fixture();
    let target_digest =
        Sha256Digest::of(&crate::canonical::to_vec(&target).expect("canonical target"));
    let reference = crate::rounds::pre_dispatch_reference(
        &run.id,
        &run.request_key,
        step.number,
        &step.step,
        &step.request_digest,
        1,
        &instrument_digest,
        &target_digest,
    )
    .unwrap();
    let lookup_original = refusal_lookup_bytes(reference.as_str(), "engine-fixture");
    let mut refusal = PreDispatchRefusal {
        receipt_digest: Sha256Digest::of(b"pending"),
        reference,
        run_id: run.id.clone(),
        request_key: run.request_key.clone(),
        step_number: step.number,
        step: step.step.clone(),
        request_digest: step.request_digest.clone(),
        action_index: 1,
        argv_digest: Sha256Digest::of(b"exact argv"),
        instrument_digest,
        target_digest,
        lookup_digest: Sha256Digest::of(&lookup_original),
        source_commit: GitCommit::try_from(crate::teapot::REQUEST_REFERENCE_SOURCE.to_owned())
            .unwrap(),
        binary_digest: crate::teapot::REQUEST_REFERENCE_BINARY_SHA256
            .to_owned()
            .try_into()
            .unwrap(),
        engine_instance: "engine-fixture".parse().unwrap(),
        project_id: "project-fixture".parse().unwrap(),
        reason: "out-of-scope".parse().unwrap(),
        lookup_original,
        target,
        start_observation_digest: None,
        end_observation_digest: None,
        authority_original: Vec::new(),
    };
    refusal.refresh_digest();
    refusal
}

fn refusal_original(refusal: &PreDispatchRefusal) -> Original {
    Original {
        attachment: Attachment {
            key: format!("pre-dispatch-refusal-{}", refusal.reference.as_str()),
            position: 1,
            digest: Sha256Digest::of(&refusal.authority_original),
            size_bytes: refusal.authority_original.len(),
            request_digest: Sha256Digest::of(b"service-issued attachment request"),
            accepted_at: "2026-11-26T12:00:00Z".to_owned(),
        },
        artifact: Artifact {
            artifact_id: "art_refusal_fixture".parse().unwrap(),
            digest: Sha256Digest::of(&refusal.authority_original),
        },
    }
}

fn refusal_runtime() -> (Teapot, crate::wire::Instrument) {
    let engine = BoundEngine {
        instance: "engine-fixture".parse().unwrap(),
        project_id: "project-fixture".parse().unwrap(),
        enforced: false,
        policy_locked: true,
    };
    let teapot = Teapot::new(
        "/tmp/qualified-teapot".parse().unwrap(),
        ExecutableKind::Native,
        "/tmp/qualified-project".parse().unwrap(),
        Environment {
            home: "/tmp".parse().unwrap(),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
        },
        engine.clone(),
    );
    let instrument = crate::wire::Instrument {
        name: "teapot".parse().unwrap(),
        version: "0.1.0".parse().unwrap(),
        commit: Some(
            crate::teapot::REQUEST_REFERENCE_SOURCE
                .to_owned()
                .try_into()
                .unwrap(),
        ),
        binary_digest: Some(
            crate::teapot::REQUEST_REFERENCE_BINARY_SHA256
                .to_owned()
                .try_into()
                .unwrap(),
        ),
        engine_instance: engine.instance,
        project_id: engine.project_id,
        protocol: crate::teapot::PROTOCOL_VERSION,
    };
    (teapot, instrument)
}

fn retained_original(
    key: &str,
    position: u64,
    bytes: Vec<u8>,
) -> (Original, EvidenceArtifact, Vec<u8>) {
    let digest = Sha256Digest::of(&bytes);
    let reference = Artifact {
        artifact_id: format!("art_refusal_{position}").parse().unwrap(),
        digest: digest.clone(),
    };
    (
        Original {
            attachment: Attachment {
                key: key.to_owned(),
                position,
                digest,
                size_bytes: bytes.len(),
                request_digest: Sha256Digest::of(format!("request-{position}").as_bytes()),
                accepted_at: "2026-11-26T12:00:00Z".to_owned(),
            },
            artifact: reference.clone(),
        },
        EvidenceArtifact {
            reference,
            revision: 1,
            size_bytes: bytes.len(),
            source_id: "retained-fixture".to_owned(),
            lineage: Vec::new(),
        },
        bytes,
    )
}

fn retained_instrument_original(
    key: &str,
    position: u64,
    instrument: &crate::wire::Instrument,
) -> (Original, EvidenceArtifact, Vec<u8>) {
    retained_original(
        key,
        position,
        crate::canonical::to_vec(&json!({
            "schema": "scourge.instrument-observation.v1",
            "boundary": key,
            "timestamp": "2026-11-26T12:00:00Z",
            "observation": {"admitted": {
                "identity": instrument,
                "enforcement": "unenforced",
                "policy_locked": true,
                "edit_surface": {"readings": []},
                "calls": []
            }}
        }))
        .unwrap(),
    )
}

#[test]
fn locally_copied_refusal_stays_unknown_and_receipt_row_is_immutable() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "typed-refusal",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"exact typed refusal request"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();

    let refusal = refusal_fixture(&run, &step);
    let original = refusal_original(&refusal);
    ExecutionStore::fixture(&mut store)
        .record_pre_dispatch_refusal(&run.id, &step, &refusal, &handle, &original)
        .unwrap();

    drop(store);
    let mut store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert!(
        store
            .db
            .execute(
                "UPDATE run_pre_dispatch_refusals SET reason=reason WHERE receipt_digest=?1",
                [refusal.receipt_digest.as_str()],
            )
            .is_err(),
        "the service-linked receipt is immutable after reopen"
    );
    assert!(
        store
            .db
            .execute(
                "DELETE FROM run_pre_dispatch_refusals WHERE receipt_digest=?1",
                [refusal.receipt_digest.as_str()],
            )
            .is_err(),
        "the service-linked receipt cannot be deleted after reopen"
    );
    assert!(
        store
            .db
            .execute(
                "INSERT OR REPLACE INTO run_pre_dispatch_refusals
                 SELECT * FROM run_pre_dispatch_refusals WHERE receipt_digest=?1",
                [refusal.receipt_digest.as_str()],
            )
            .is_err(),
        "replace cannot bypass receipt immutability"
    );

    let before = audit_state(&store);
    let reconciled = store.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(reconciled.acceptance.run.id, run.id);
    assert_eq!(reconciled.effects, Effect::Unknown);
    assert_eq!(
        reconciled.acceptance.run.steps[0].effects,
        Some(Effect::Unknown)
    );
    assert_eq!(
        audit_state(&store).1,
        before.1 + 1,
        "one local reconciliation write"
    );

    let replay = store.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(replay.effects, Effect::Unknown);
    assert!(!replay.committed);
}

#[test]
fn qualified_investigation_original_authenticates_refusal_and_rejects_nearby_captures() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "authenticated-refusal",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"authenticated refusal request"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();

    let (teapot, instrument) = refusal_runtime();
    let (start, start_artifact, start_bytes) =
        retained_instrument_original("edit-surface-start", 1, &instrument);
    let (end, end_artifact, end_bytes) =
        retained_instrument_original("edit-surface-end", 2, &instrument);
    let refusal = PreDispatchRefusal::authenticated_fixture(
        &run,
        &step,
        &teapot,
        &instrument,
        start.artifact.digest.clone(),
        end.artifact.digest.clone(),
    );
    let key = format!("pre-dispatch-refusal-{}", refusal.reference.as_str());
    let (refusal_original, refusal_artifact, refusal_bytes) =
        retained_original(&key, 3, refusal.authority_original.clone());
    assert!(refusal.validates());
    assert!(crate::teapot::decode_request_lookup_receipt(
        &refusal.lookup_original,
        refusal.reference.as_str(),
        &refusal.engine_instance,
    ));
    assert_eq!(store.recover_run(&run.id).unwrap().steps[0], step);
    assert_eq!(refusal.run_id, run.id);
    assert_eq!(refusal.request_key, run.request_key);
    assert_eq!(refusal.step_number, step.number);
    assert_eq!(refusal.step, step.step);
    assert_eq!(refusal.request_digest, step.request_digest);
    assert_eq!(refusal_original.attachment.key, key);
    assert_eq!(
        refusal_original.attachment.digest,
        Sha256Digest::of(&refusal.authority_original)
    );
    assert!(store
        .db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM run_recovery WHERE run_id=?1 AND capture_handle=?2 AND trusted_evidence=1)",
            params![run.id.as_str(), handle.as_str()],
            |row| row.get::<_, bool>(0),
        )
        .unwrap());
    ExecutionStore::fixture(&mut store)
        .record_pre_dispatch_refusal(&run.id, &step, &refusal, &handle, &refusal_original)
        .unwrap();

    let identity = InvestigationIdentity {
        version: "fixture".to_owned(),
        source_commit: "fixture".to_owned(),
        binary_sha256: Sha256Digest::of(b"fixture investigation"),
    };
    let finalized = Finalized {
        complete: false,
        original_artifacts: vec![start.clone(), end.clone(), refusal_original.clone()],
        manifest_digest: Sha256Digest::of(b"fixture manifest"),
        missing_positions: Vec::new(),
        transaction_id: "fixture transaction".to_owned(),
    };
    let capture = CaptureState {
        capture: Capture {
            handle: handle.clone(),
            investigation_run_id: "run_fixture_investigation".to_owned(),
            investigation: identity,
        },
        last_position: Some(3),
        attachments: vec![
            start.attachment.clone(),
            end.attachment.clone(),
            refusal_original.attachment.clone(),
        ],
        finalized: Some(finalized.clone()),
        sealed: false,
    };
    let reads = vec![
        (start_artifact.clone(), start_bytes.clone()),
        (end_artifact.clone(), end_bytes.clone()),
        (refusal_artifact.clone(), refusal_bytes.clone()),
    ];
    let evidence =
        Evidence::retained_capture_fixture(run.id.clone(), capture.clone(), reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_some()
    );

    let unavailable = Evidence::inert_fixture(None);
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(
            &store.db,
            &unavailable,
            &teapot,
            &run.id,
        )
        .unwrap()
        .is_none()
    );
    let mut incomplete = capture.clone();
    incomplete.finalized.as_mut().unwrap().missing_positions = vec![3];
    let evidence = Evidence::retained_capture_fixture(run.id.clone(), incomplete, reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_none()
    );
    let mut substituted_key = capture.clone();
    substituted_key
        .finalized
        .as_mut()
        .unwrap()
        .original_artifacts[2]
        .attachment
        .key = "pre-dispatch-refusal-substituted".to_owned();
    let evidence =
        Evidence::retained_capture_fixture(run.id.clone(), substituted_key, reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_none()
    );
    let mut substituted_position = capture.clone();
    substituted_position
        .finalized
        .as_mut()
        .unwrap()
        .original_artifacts[2]
        .attachment
        .position = 4;
    let evidence =
        Evidence::retained_capture_fixture(run.id.clone(), substituted_position, reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_none()
    );
    let mut substituted_artifact = capture.clone();
    substituted_artifact
        .finalized
        .as_mut()
        .unwrap()
        .original_artifacts[2]
        .artifact
        .artifact_id = "art_refusal_substituted".parse().unwrap();
    let evidence =
        Evidence::retained_capture_fixture(run.id.clone(), substituted_artifact, reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_none()
    );
    let foreign_run = Run::declare(run.engagement.clone(), run.experiment_digest.clone());
    let evidence =
        Evidence::retained_capture_fixture(foreign_run.id, capture.clone(), reads.clone());
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(&store.db, &evidence, &teapot, &run.id,)
            .unwrap()
            .is_none()
    );
    let wrong_teapot = Teapot::new(
        "/tmp/qualified-teapot".parse().unwrap(),
        ExecutableKind::Native,
        "/tmp/qualified-project".parse().unwrap(),
        Environment {
            home: "/tmp".parse().unwrap(),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
        },
        BoundEngine {
            instance: "engine-fixture".parse().unwrap(),
            project_id: "other-project".parse().unwrap(),
            enforced: false,
            policy_locked: true,
        },
    );
    let evidence = Evidence::retained_capture_fixture(run.id.clone(), capture, reads);
    assert!(
        super::recovery::authenticate_pre_dispatch_refusal(
            &store.db,
            &evidence,
            &wrong_teapot,
            &run.id,
        )
        .unwrap()
        .is_none()
    );

    let reconciled = store
        .reconcile_run_with_evidence(&scope, &run.id, &evidence, &teapot)
        .unwrap();
    assert_eq!(reconciled.effects, Effect::None);
    assert_eq!(
        reconciled.acceptance.run.steps[0].effects,
        Some(Effect::None)
    );
}

#[test]
fn nearby_unlinked_and_synthetic_refusal_receipts_never_prove_none() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "seeded-refusal",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"synthetic refusal request"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();
    let refusal = refusal_fixture(&run, &step);

    store
        .db
        .execute(
            "UPDATE run_steps SET instrument_reference=?1 WHERE run_id=?2 AND number=?3",
            params![
                format!("refusal:{}", refusal.receipt_digest.as_str()),
                run.id.as_str(),
                step.number.to_string()
            ],
        )
        .unwrap();
    let unresolved = store.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(
        unresolved.effects,
        Effect::Unknown,
        "unlinked seed is not authority"
    );

    let (nearby, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "nearby-refusal",
    );
    let mut nearby_step = recovery_step(&step.request_digest);
    store.record_step(&nearby.id, &nearby_step).unwrap();
    nearby_step.effects = Some(Effect::Unknown);
    store.record_step(&nearby.id, &nearby_step).unwrap();
    assert!(
        ExecutionStore::fixture(&mut store)
            .record_pre_dispatch_refusal(
                &nearby.id,
                &nearby_step,
                &refusal,
                &handle,
                &refusal_original(&refusal),
            )
            .is_err(),
        "a receipt from a nearby run cannot replay"
    );
}

fn missing_flow(step: &str) -> Flow {
    Flow {
        step: step.parse().unwrap(),
        flow_id: None,
        original: None,
        completeness: Completeness::Missing,
        decoder: None,
    }
}

fn retained_flow(step: &str, id: u64) -> Flow {
    Flow {
        step: step.parse().unwrap(),
        flow_id: Some(id),
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    }
}

fn persist_partial_cleanup_flow(store: &mut Store, run: &RunId) {
    let plant_digest = Sha256Digest::of(b"partial cleanup plant");
    let mut plant = RunStep {
        number: 3,
        step: "round.1.P".parse().unwrap(),
        request_digest: plant_digest.clone(),
        flow_id_floor: Some(40),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    let mut writer = ExecutionStore::fixture(store);
    writer.record_step(run, &plant).unwrap();
    plant.instrument_reference = Some("flow:45".parse().unwrap());
    plant.effects = Some(Effect::Observed);
    plant.flows = vec![retained_flow("P.request", 45)];
    writer.record_step(run, &plant).unwrap();

    let mut cleanup = RunCleanup {
        round: 1,
        object: CleanupObjectRole::Primary,
        plant_step: plant.number,
        plant_request_digest: plant_digest,
        object_id: Some("partial-cleanup-object".parse().unwrap()),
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
    writer.record_cleanup(run, &cleanup).unwrap();
    cleanup.cleanup_step = Some(12);
    cleanup.cleanup_request_digest = Some(Sha256Digest::of(b"partial cleanup request"));
    writer.record_cleanup(run, &cleanup).unwrap();

    let mut cleanup_step = RunStep {
        number: 12,
        step: "round.1.C".parse().unwrap(),
        request_digest: Sha256Digest::of(b"partial cleanup batch"),
        flow_id_floor: Some(50),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    writer.record_step(run, &cleanup_step).unwrap();
    cleanup.flow_id_floor = cleanup_step.flow_id_floor;
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    writer.record_cleanup(run, &cleanup).unwrap();
    cleanup.instrument_reference = Some("flow:51".parse().unwrap());
    cleanup.effects = Some(Effect::Observed);
    cleanup.response_status = Some(204);
    writer.record_cleanup(run, &cleanup).unwrap();
    cleanup_step.flows = vec![retained_flow("C.primary.request", 51)];
    writer.record_step(run, &cleanup_step).unwrap();
}

#[test]
fn authenticated_partial_cleanup_flow_reconciles_unknown_atomically_and_replays() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "partial-cleanup",
    );
    persist_partial_cleanup_flow(&mut store, &run.id);

    let mut malformed = store.recover_run(&run.id).unwrap();
    malformed.steps.last_mut().unwrap().flows[0].step = "P.request".parse().unwrap();
    assert!(matches!(
        store.classify_production_recovery_fixture(&mut malformed),
        Err(StoreError::Conflict)
    ));
    let mut duplicate = store.recover_run(&run.id).unwrap();
    let repeated = duplicate.steps.last().unwrap().flows[0].clone();
    duplicate.steps.last_mut().unwrap().flows.push(repeated);
    assert!(matches!(
        store.classify_production_recovery_fixture(&mut duplicate),
        Err(StoreError::Conflict)
    ));
    drop(store);

    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let path = dir.path().join("state.sqlite3");
        let scope = scope.clone();
        let run = run.id.clone();
        let barrier = Arc::clone(&barrier);
        let mut store = Store::open(path).unwrap();
        workers.push(thread::spawn(move || {
            barrier.wait();
            store.reconcile_run(&scope, &run).unwrap()
        }));
    }
    barrier.wait();
    let results = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.committed).count(), 1);
    assert!(
        results
            .iter()
            .all(|result| result.effects == Effect::Unknown)
    );

    let mut store = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert!(store.conflicts_held(&run.id).unwrap());
    let recovered = store.recover_run(&run.id).unwrap();
    let cleanup = recovered.steps.last().unwrap();
    assert_eq!(cleanup.effects, None);
    assert_eq!(cleanup.instrument_reference, None);
    assert_eq!(cleanup.flows, [retained_flow("C.primary.request", 51)]);
    let replay = store.reconcile_run(&scope, &run.id).unwrap();
    assert!(!replay.committed);
    assert_eq!(replay.effects, Effect::Unknown);
}

/// bn-1pn9: a reconciler queued behind a slow one (Investigation reads take
/// seconds; a loaded host can deschedule it) waits for its turn and then
/// replays, instead of mistaking the other reconciler for a live execution
/// writer and failing `CONFLICTING_RUN` after the writer deadline.
#[test]
fn queued_reconcile_outlasts_a_slow_reconciler_and_then_replays() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "slow-reconciler",
    );
    persist_partial_cleanup_flow(&mut store, &run.id);

    // Stand in for a slow first reconciler: its turn, then the lease.
    let locks = store.execution_locks().unwrap();
    let turn = locks.await_reconcile_turn(&run.id).unwrap();
    let lease = locks.acquire_recovery(&run.id).unwrap();

    let (ready, waiting) = mpsc::channel();
    let path = dir.path().join("state.sqlite3");
    let queued_scope = scope.clone();
    let queued_run = run.id.clone();
    let queued = thread::spawn(move || {
        let mut store = Store::open(path).unwrap();
        ready.send(()).unwrap();
        store.reconcile_run(&queued_scope, &queued_run)
    });
    waiting.recv().unwrap();
    // Not a wait for a condition: the slow reconciler deliberately holds its
    // turn past the execution-writer deadline. Before bn-1pn9 the queued
    // reconciler returned Conflict here; now it cannot finish while the turn
    // is held, however long that is.
    thread::sleep(BUSY_TIMEOUT * 2);
    assert!(!queued.is_finished());
    drop(lease);
    drop(turn);

    let queued = queued.join().unwrap().unwrap();
    assert!(queued.committed);
    assert_eq!(queued.effects, Effect::Unknown);
    let replay = store.reconcile_run(&scope, &run.id).unwrap();
    assert!(!replay.committed);
    assert_eq!(replay.revision, queued.revision);
    assert_eq!(replay.acceptance.run, queued.acceptance.run);
}

/// bn-1pn9: cancel takes the same reconciliation turn as reconcile. A cancel
/// queued behind a slow reconciler waits for it instead of mistaking it for a
/// live verifier (`Running`) or, from reconcile's side, `CONFLICTING_RUN`.
#[test]
fn queued_cancel_outlasts_a_slow_reconciler_and_then_replays() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "slow-reconciler-cancel",
    );
    persist_partial_cleanup_flow(&mut store, &run.id);

    let locks = store.execution_locks().unwrap();
    let turn = locks.await_reconcile_turn(&run.id).unwrap();
    let lease = locks.acquire_recovery(&run.id).unwrap();

    let (ready, waiting) = mpsc::channel();
    let path = dir.path().join("state.sqlite3");
    let queued_scope = scope.clone();
    let queued_run = run.id.clone();
    let queued = thread::spawn(move || {
        let mut store = Store::open(path).unwrap();
        ready.send(()).unwrap();
        store.cancel_run(&queued_scope, &queued_run, Duration::ZERO)
    });
    waiting.recv().unwrap();
    // A deliberate hold past the writer deadline, as in the reconcile case:
    // the queued cancel cannot finish while the turn is held.
    thread::sleep(BUSY_TIMEOUT * 2);
    assert!(!queued.is_finished());
    drop(lease);
    drop(turn);

    let cancelled = queued.join().unwrap().unwrap();
    assert!(cancelled.newly_requested);
    assert_ne!(cancelled.termination, JobTermination::Running);
    let reconciled = cancelled.reconciliation.unwrap();
    assert!(reconciled.committed);
    assert_eq!(reconciled.effects, Effect::Unknown);
    let replay = store.reconcile_run(&scope, &run.id).unwrap();
    assert!(!replay.committed);
    assert_eq!(replay.revision, reconciled.revision);
}

/// bn-2a7c: a reconciler descheduled inside its write transaction must not
/// make a concurrent `run cancel` exhaust SQLite's busy timeout. Cancel takes
/// the turn before its durable request, so it queues instead of failing Busy.
#[test]
fn cancel_queues_behind_a_reconciler_stalled_in_its_write_transaction() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "stalled-reconcile-transaction",
    );
    persist_partial_cleanup_flow(&mut store, &run.id);

    // Stand in for a reconciler stalled mid-commit: its turn, its lease and
    // an open write transaction on its own connection.
    let locks = store.execution_locks().unwrap();
    let turn = locks.await_reconcile_turn(&run.id).unwrap();
    let lease = locks.acquire_recovery(&run.id).unwrap();
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();

    let (ready, waiting) = mpsc::channel();
    let path = dir.path().join("state.sqlite3");
    let queued_scope = scope.clone();
    let queued_run = run.id.clone();
    let queued = thread::spawn(move || {
        let mut store = Store::open(path).unwrap();
        ready.send(()).unwrap();
        store.cancel_run(&queued_scope, &queued_run, Duration::ZERO)
    });
    waiting.recv().unwrap();
    // A deliberate hold past SQLite's busy timeout: before bn-2a7c the
    // queued cancel's request write failed Busy here.
    thread::sleep(BUSY_TIMEOUT * 2);
    assert!(!queued.is_finished());
    tx.rollback().unwrap();
    drop(lease);
    drop(turn);

    let cancelled = queued.join().unwrap().unwrap();
    assert!(cancelled.newly_requested);
    assert_ne!(cancelled.termination, JobTermination::Running);
    assert!(cancelled.reconciliation.unwrap().committed);
}

/// bn-1pn9: `run cancel` and `run reconcile` racing on one run both succeed;
/// exactly one commits the reconciliation and the other replays it.
#[test]
fn concurrent_cancel_and_reconcile_commit_once_and_replay() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "cancel-reconcile-race",
    );
    persist_partial_cleanup_flow(&mut store, &run.id);
    drop(store);

    let path = dir.path().join("state.sqlite3");
    let barrier = Arc::new(Barrier::new(3));
    let cancel = {
        let mut store = Store::open(&path).unwrap();
        let (scope, run, barrier) = (scope.clone(), run.id.clone(), Arc::clone(&barrier));
        thread::spawn(move || {
            barrier.wait();
            store.cancel_run(&scope, &run, Duration::ZERO)
        })
    };
    let reconcile = {
        let mut store = Store::open(&path).unwrap();
        let (scope, run, barrier) = (scope.clone(), run.id.clone(), Arc::clone(&barrier));
        thread::spawn(move || {
            barrier.wait();
            store.reconcile_run(&scope, &run)
        })
    };
    barrier.wait();
    let cancelled = cancel.join().unwrap().unwrap();
    let reconciled = reconcile.join().unwrap().unwrap();

    assert_ne!(cancelled.termination, JobTermination::Running);
    let by_cancel = cancelled.reconciliation.unwrap();
    assert_eq!(
        usize::from(by_cancel.committed) + usize::from(reconciled.committed),
        1
    );
    assert_eq!(by_cancel.effects, Effect::Unknown);
    assert_eq!(reconciled.effects, Effect::Unknown);
    let store = Store::open(&path).unwrap();
    let reconciles: i64 = store
        .db
        .query_row(
            "SELECT count(*) FROM audit_events WHERE subject=?1 AND operation=?2",
            params![run.id.as_str(), RUN_RECONCILE],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(reconciles, 1);
}

#[test]
fn production_no_flow_shapes_remain_unknown_and_not_sent_can_precede_an_observed_action() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let cases = [
        (
            "no-flow-only",
            "sent:no-flow",
            vec![missing_flow("probe.request")],
            Effect::Unknown,
        ),
        (
            "no-flow-before",
            "sent:no-flow",
            vec![
                missing_flow("probe.request"),
                retained_flow("probe.retry", 51),
            ],
            Effect::Unknown,
        ),
        (
            "no-flow-after",
            "flow:61",
            vec![
                retained_flow("probe.request", 61),
                missing_flow("probe.retry"),
            ],
            Effect::Unknown,
        ),
        (
            "not-sent-then-flow",
            "not-sent",
            vec![retained_flow("probe.retry", 71)],
            Effect::Observed,
        ),
    ];
    for (label, reference, flows, expected) in cases {
        let (run, _, _) =
            accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, label);
        let mut step = recovery_step(&Sha256Digest::of(label.as_bytes()));
        store.record_step(&run.id, &step).unwrap();
        step.instrument_reference = Some(reference.parse().unwrap());
        step.effects = Some(Effect::Unknown);
        step.flows = flows;
        store.record_step(&run.id, &step).unwrap();
        let reconciled = store.reconcile_run(&scope, &run.id).unwrap();
        assert_eq!(reconciled.effects, expected, "{label}");
        assert_eq!(
            reconciled.acceptance.run.known_effects(),
            expected,
            "{label}"
        );
        let replay = store.reconcile_run(&scope, &run.id).unwrap();
        assert!(!replay.committed, "{label} replay must be idempotent");
        assert_eq!(replay.effects, expected, "{label}");
    }
}

#[test]
fn v15_upgrade_never_trusts_steps_enriched_through_the_former_public_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite3");
    let scope = scope("legacy", "workspace:legacy");
    let mut legacy = open_v14(&path);
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut legacy, &scope);
    let (run, _) = accepted_recovery_run_untrusted(
        &mut legacy,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "former-public-writer",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"caller enriched legacy step"));
    legacy.record_step(&run.id, &step).unwrap();
    step.instrument_reference = Some("flow:101".parse().unwrap());
    step.effects = Some(Effect::Observed);
    step.flows = vec![retained_flow("probe.request", 101)];
    legacy.reconcile_recorded_step(&run.id, &step).unwrap();
    assert!(legacy.conflicts_held(&run.id).unwrap());
    drop(legacy);

    let mut upgraded = Store::open(&path).unwrap();
    assert_eq!(schema_version(&upgraded.db).unwrap(), MIGRATIONS.len());
    let result = upgraded.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(result.effects, Effect::Unknown);
    assert_eq!(result.acceptance.run.effects, Effect::Unknown);
    assert_eq!(
        result.acceptance.run.steps[0].effects,
        Some(Effect::Observed)
    );
    assert!(upgraded.conflicts_held(&run.id).unwrap());
    let reader = ReadStore::open(&path).unwrap();
    let recovery = reader
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert!(!recovery.trusted_evidence);
    assert_eq!(recovery.capture_handle, None);
}

#[test]
fn reconcile_blocks_malformed_or_cross_run_instrument_evidence() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let digest = Sha256Digest::of(b"conflicting recovery request");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let mut runs = Vec::new();
    for label in ["conflict-a", "conflict-b"] {
        let (run, _, _) =
            accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, label);
        let mut step = recovery_step(&digest);
        store.record_step(&run.id, &step).unwrap();
        step.instrument_reference = Some("flow:41".parse().unwrap());
        step.effects = Some(Effect::Observed);
        step.flows.push(Flow {
            step: "probe.request".parse().unwrap(),
            flow_id: Some(41),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        });
        store.record_step(&run.id, &step).unwrap();
        runs.push(run.id);
    }
    let before = audit_state(&store);
    for run in &runs {
        let error = store.reconcile_run(&scope, run).unwrap_err();
        assert_eq!(error.error_code(), ErrorCode::ConflictingRun);
    }
    assert_eq!(audit_state(&store), before);

    let (malformed, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "malformed");
    let mut step = recovery_step(&Sha256Digest::of(b"malformed"));
    store.record_step(&malformed.id, &step).unwrap();
    step.effects = Some(Effect::None);
    // A raw historical row can claim none without an authenticated refusal.
    raw_insert_step_outcome(&store, &malformed.id, &step);
    assert_eq!(
        store
            .reconcile_run(&scope, &malformed.id)
            .unwrap_err()
            .error_code(),
        ErrorCode::ConflictingRun
    );
}

#[test]
fn copied_flow_ids_conflict_across_engagements_in_one_workspace_store() {
    let (_dir, mut store) = open();
    let first_scope = scope("first", "workspace:shared");
    let second_scope = scope("second", "workspace:shared");
    let (first_lead, first_manifest, first_artifact) =
        seed_recoverable_verification(&mut store, &first_scope);
    let (second_lead, second_manifest, second_artifact) =
        seed_recoverable_verification(&mut store, &second_scope);
    let (first, _, _) = accepted_recovery_run(
        &mut store,
        &first_scope,
        &first_lead,
        &first_manifest,
        &first_artifact,
        "shared-runtime-first",
    );
    let mut first_step = recovery_step(&Sha256Digest::of(b"first shared runtime send"));
    store.record_step(&first.id, &first_step).unwrap();
    first_step.instrument_reference = Some("flow:81".parse().unwrap());
    first_step.effects = Some(Effect::Observed);
    first_step.flows = vec![retained_flow("probe.request", 81)];
    store.record_step(&first.id, &first_step).unwrap();

    let (second, _, _) = accepted_recovery_run(
        &mut store,
        &second_scope,
        &second_lead,
        &second_manifest,
        &second_artifact,
        "shared-runtime-second",
    );
    let mut copied = recovery_step(&Sha256Digest::of(b"copied shared runtime send"));
    store.record_step(&second.id, &copied).unwrap();
    copied.instrument_reference = Some("flow:81".parse().unwrap());
    copied.effects = Some(Effect::Observed);
    copied.flows = vec![retained_flow("probe.request", 81)];
    store.record_step(&second.id, &copied).unwrap();

    assert_eq!(
        store
            .reconcile_run(&second_scope, &second.id)
            .unwrap_err()
            .error_code(),
        ErrorCode::ConflictingRun
    );
}

fn raw_insert_step_outcome(store: &Store, run: &RunId, step: &RunStep) {
    store
        .db
        .execute(
            "UPDATE run_steps SET effects='none', instrument_reference=NULL
             WHERE run_id=?1 AND number=?2",
            params![run.as_str(), step.number.to_string()],
        )
        .unwrap();
}

#[test]
fn capture_identity_is_service_issued_durable_and_request_key_lookup_is_original_run() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "capture");
    {
        let mut writer = ExecutionStore::fixture(&mut store);
        writer.record_capture_handle(&run.id, &handle).unwrap();
        assert_eq!(
            writer.record_capture_handle(&run.id, &handle).unwrap(),
            store
                .find_request(&scope, &run.request_key)
                .unwrap()
                .unwrap()
                .receipt
        );
    }
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let by_key = reader
        .recover(&scope, RecoverySelector::RequestKey(&run.request_key))
        .unwrap();
    assert_eq!(by_key.acceptance.run.id, run.id);
    assert_eq!(by_key.capture_handle, Some(handle.clone()));
    assert!(by_key.trusted_evidence);
    assert_eq!(
        by_key.input,
        verify_input(by_key.acceptance.lead_id.as_ref().unwrap().as_str())
    );
    let (other, _) = accepted_recovery_run_untrusted(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "duplicate-capture",
    );
    assert!(matches!(
        ExecutionStore::fixture(&mut store).record_capture_handle(&other.id, &handle),
        Err(StoreError::Conflict)
    ));
    let other_recovery = reader
        .recover(&scope, RecoverySelector::Run(&other.id))
        .unwrap();
    assert_eq!(other_recovery.capture_handle, None);
    assert!(!other_recovery.trusted_evidence);
    let raw = raw(&dir);
    assert!(
        raw.execute(
            "UPDATE run_recovery SET capture_handle='handle_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
             WHERE run_id=?",
            [run.id.as_str()],
        )
        .is_err()
    );
    assert!(
        raw.execute("DELETE FROM run_recovery WHERE run_id=?", [run.id.as_str()])
            .is_err()
    );
}

#[test]
fn concurrent_reconcile_commits_once_and_returns_one_original_run() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "concurrent",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"concurrent refusal"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();
    let refusal = refusal_fixture(&run, &step);
    ExecutionStore::fixture(&mut store)
        .record_pre_dispatch_refusal(
            &run.id,
            &step,
            &refusal,
            &handle,
            &refusal_original(&refusal),
        )
        .unwrap();
    drop(store);

    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let path = dir.path().join("state.sqlite3");
        let barrier = barrier.clone();
        let scope = scope.clone();
        let run = run.id.clone();
        let mut store = Store::open(path).unwrap();
        workers.push(thread::spawn(move || {
            barrier.wait();
            store.reconcile_run(&scope, &run).unwrap()
        }));
    }
    barrier.wait();
    let results = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|result| result.committed).count(), 1);
    assert!(
        results.iter().all(|result| {
            result.acceptance.run.id == run.id && result.effects == Effect::Unknown
        })
    );
}

#[test]
fn live_execution_lease_blocks_reconcile_and_reconcile_fences_later_step_writes() {
    let (dir, mut owner) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut owner, &scope);

    for (label, outcome) in [
        ("before-first-dispatch", None),
        ("between-actions", Some(Effect::Unknown)),
        ("after-observed-step", Some(Effect::Observed)),
    ] {
        let (run, _, _) =
            accepted_recovery_run(&mut owner, &scope, &lead, &manifest, &artifact, label);
        let mut recovery = Store::open(dir.path().join("state.sqlite3")).unwrap();
        let mut live = owner.live_execution_fixture(&run.id).unwrap();
        if let Some(outcome) = outcome {
            let mut step = recovery_step(&Sha256Digest::of(label.as_bytes()));
            live.record_step(&run.id, &step).unwrap();
            if outcome == Effect::Observed {
                step.instrument_reference = Some("flow:91".parse().unwrap());
                step.effects = Some(Effect::Observed);
                step.flows = vec![retained_flow("probe.request", 91)];
                live.record_step(&run.id, &step).unwrap();
            }
        }
        let before = audit_state(&recovery);
        assert!(matches!(
            recovery.reconcile_run(&scope, &run.id),
            Err(StoreError::Conflict)
        ));
        assert_eq!(audit_state(&recovery), before, "{label}");

        // The still-authorized owner can finish its durable action while it
        // owns the lease; recovery has not claimed or changed the run.
        if outcome == Some(Effect::Unknown) {
            let mut step = recovery_step(&Sha256Digest::of(label.as_bytes()));
            step.instrument_reference = Some("sent:no-flow".parse().unwrap());
            step.effects = Some(Effect::Unknown);
            step.flows = vec![missing_flow("probe.request")];
            live.record_step(&run.id, &step).unwrap();
        }
        drop(live);

        if let Some(outcome) = outcome {
            let reconciled = recovery.reconcile_run(&scope, &run.id).unwrap();
            assert_eq!(reconciled.effects, outcome, "{label}");
            assert!(matches!(
                owner.record_step(&run.id, &recovery_step(&Sha256Digest::of(b"late write"))),
                Err(StoreError::Conflict)
            ));
            assert!(matches!(
                owner.live_execution_fixture(&run.id),
                Err(StoreError::Conflict)
            ));
            let after = recovery.recover_run(&run.id).unwrap();
            assert_eq!(after.steps.len(), 1);
            let late_steps: i64 = recovery
                .db
                .query_row(
                    "SELECT count(*) FROM audit_events
                     WHERE subject=?1 AND operation='run.step' AND revision>?2",
                    params![run.id.as_str(), i64::try_from(reconciled.revision).unwrap()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(late_steps, 0, "no run.step may follow run.reconcile");
        }
    }
}

#[cfg(unix)]
#[test]
fn sigkill_releases_live_execution_lease_before_reconcile_commits() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, _) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "lease-sigkill",
    );
    store
        .record_step(
            &run.id,
            &recovery_step(&Sha256Digest::of(b"intent before owner crash")),
        )
        .unwrap();
    drop(store);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::request_tests::live_recovery_lease_child",
            "--ignored",
            "--nocapture",
        ])
        .env(
            "SCOURGE_RECOVERY_LEASE_DB",
            dir.path().join("state.sqlite3"),
        )
        .env("SCOURGE_RECOVERY_LEASE_RUN", run.id.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| line.unwrap())
        .find(|line| line.contains("recovery-lease-ready"))
        .expect("child acquired the live execution lease");
    assert!(ready.contains(run.id.as_str()));

    let mut recovery = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert!(matches!(
        recovery.reconcile_run(&scope, &run.id),
        Err(StoreError::Conflict)
    ));
    child.kill().unwrap();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(child.wait().unwrap().signal(), Some(9));

    let reconciled = recovery.reconcile_run(&scope, &run.id).unwrap();
    assert_eq!(reconciled.effects, Effect::Unknown);
    assert!(reconciled.committed);
}

#[cfg(unix)]
#[test]
fn sigkill_after_capture_before_first_intent_commits_an_unknown_execution_fence() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _) = accepted_recovery_run_untrusted(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "capture-first-intent-sigkill",
    );
    let input = verify_input(lead.as_str());
    let handle = format!("handle_{}", uuid::Uuid::new_v4());
    drop(store);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::request_tests::capture_before_first_intent_child",
            "--ignored",
            "--nocapture",
        ])
        .env(
            "SCOURGE_RECOVERY_LEASE_DB",
            dir.path().join("state.sqlite3"),
        )
        .env("SCOURGE_RECOVERY_LEASE_RUN", run.id.as_str())
        .env("SCOURGE_RECOVERY_CAPTURE_HANDLE", &handle)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| line.unwrap())
        .find(|line| line.contains("capture-before-first-intent-ready"))
        .expect("child persisted the exact capture while owning execution");
    assert!(ready.contains(run.id.as_str()));

    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();
    let captured = reader
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert!(captured.trusted_evidence);
    assert_eq!(captured.capture_handle.unwrap().as_str(), handle);
    drop(reader);
    let mut recovery = Store::open(dir.path().join("state.sqlite3")).unwrap();
    assert!(matches!(
        recovery.reconcile_run(&scope, &run.id),
        Err(StoreError::Conflict)
    ));

    child.kill().unwrap();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(child.wait().unwrap().signal(), Some(9));

    let reconciled = recovery.reconcile_run(&scope, &run.id).unwrap();
    assert!(reconciled.committed);
    assert_eq!(reconciled.effects, Effect::Unknown);
    assert_eq!(reconciled.acceptance.run.state, RunState::Finalized);
    assert_eq!(reconciled.acceptance.run.effects, Effect::Unknown);
    assert!(reconciled.acceptance.run.steps.is_empty());
    assert!(
        reconciled
            .acceptance
            .run
            .flags
            .contains(&RunFlag::ReconciliationRequired)
    );
    assert!(recovery.conflicts_held(&run.id).unwrap());
    assert!(reconciled_run(&recovery.db, &run.id).unwrap());

    let replay = recovery.reconcile_run(&scope, &run.id).unwrap();
    assert!(!replay.committed);
    assert_eq!(replay.effects, Effect::Unknown);
    assert_eq!(
        recovery
            .reopen_request(&scope, &run.request_key, &input)
            .unwrap()
            .run,
        reconciled.acceptance.run
    );
    assert!(matches!(
        recovery.record_step(
            &run.id,
            &recovery_step(&Sha256Digest::of(b"late first intent"))
        ),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        recovery.live_execution_fixture(&run.id),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        recovery.claim_conflicts(
            &run.id,
            &BTreeSet::from(["resource:capture-first-intent-sigkill".to_owned()])
        ),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        recovery.release_unstarted_conflicts(&run.id),
        Err(StoreError::Conflict)
    ));
}

#[cfg(unix)]
#[test]
#[ignore = "subprocess helper for live recovery lease ownership"]
fn live_recovery_lease_child() {
    let path = std::env::var_os("SCOURGE_RECOVERY_LEASE_DB").unwrap();
    let run: RunId = std::env::var("SCOURGE_RECOVERY_LEASE_RUN")
        .unwrap()
        .parse()
        .unwrap();
    let mut store = Store::open(path).unwrap();
    let _live = store.live_execution_fixture(&run).unwrap();
    println!("recovery-lease-ready {}", run.as_str());
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

#[cfg(unix)]
#[test]
#[ignore = "subprocess helper for capture-to-first-intent SIGKILL"]
fn capture_before_first_intent_child() {
    let path = std::env::var_os("SCOURGE_RECOVERY_LEASE_DB").unwrap();
    let run: RunId = std::env::var("SCOURGE_RECOVERY_LEASE_RUN")
        .unwrap()
        .parse()
        .unwrap();
    let handle = std::env::var("SCOURGE_RECOVERY_CAPTURE_HANDLE")
        .unwrap()
        .parse()
        .unwrap();
    let mut store = Store::open(path).unwrap();
    let mut live = store.live_execution_fixture(&run).unwrap();
    live.record_capture_handle(&run, &handle).unwrap();
    println!("capture-before-first-intent-ready {}", run.as_str());
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn read_store_recovery_keeps_one_snapshot_during_a_writer_commit() {
    let (dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let lead = seed(&mut store, &scope.engagement);
    let input = verify_input(lead.as_str());
    let mut run = when(&scope.engagement);
    let accepted = store
        .declare_metadata_fixture(&scope, &input, &run)
        .unwrap();
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();

    let committed = reader
        .snapshot(|snapshot| {
            let before = snapshot.recover(&scope, RecoverySelector::Run(&run.id))?;
            run.state = RunState::Finalized;
            run.flags.push(RunFlag::FailedBeforeStart);
            let revision = store.record_run(&run, Some(accepted.receipt))?;
            assert_eq!(
                snapshot.recover(&scope, RecoverySelector::RequestKey(&run.request_key))?,
                before
            );
            assert_eq!(before.acceptance, accepted);
            Ok(revision)
        })
        .unwrap();
    let after = reader
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(after.acceptance.run, run);
    assert_eq!(after.acceptance.receipt, accepted.receipt);
    assert_eq!(after.store_revision, committed);
    assert_eq!(after.audit.last().unwrap().revision, committed);
}

#[test]
fn read_store_recovery_masks_foreign_and_unbound_selectors() {
    let (dir, mut store) = open();
    let local = scope("local", "workspace:local");
    let other_engagement = scope("foreign", "workspace:local");
    let other_binding = scope("local", "workspace:foreign");
    let lead = seed(&mut store, &local.engagement);
    seed(&mut store, &other_engagement.engagement);
    let input = verify_input(lead.as_str());
    let run = when(&local.engagement);
    store
        .declare_metadata_fixture(&local, &input, &run)
        .unwrap();
    let legacy = when(&local.engagement);
    store.seed_historical_run_fixture(&legacy).unwrap();
    let reader = ReadStore::open(&dir.path().join("state.sqlite3")).unwrap();

    // A corrupt foreign request remains absent; recovery must filter the
    // selected scope before decoding an acceptance's normalized input.
    raw(&dir)
        .execute(
            "UPDATE request_keys SET input_digest='corrupt' WHERE key=?",
            [run.request_key.as_str()],
        )
        .unwrap();
    for foreign in [&other_engagement, &other_binding] {
        for selector in [
            RecoverySelector::Run(&run.id),
            RecoverySelector::RequestKey(&run.request_key),
        ] {
            assert!(matches!(
                reader.recover(foreign, selector),
                Err(StoreError::SelectorNotFound)
            ));
            assert!(matches!(
                reader.recover(&local, selector),
                Err(StoreError::Integrity)
            ));
        }
    }
    let absent = when(&local.engagement);
    for run in [&legacy, &absent] {
        for selector in [
            RecoverySelector::Run(&run.id),
            RecoverySelector::RequestKey(&run.request_key),
        ] {
            assert!(matches!(
                reader.recover(&local, selector),
                Err(StoreError::SelectorNotFound)
            ));
        }
    }
    reader
        .snapshot(|snapshot| {
            assert!(
                snapshot
                    .scope(local.engagement.clone())?
                    .run(&legacy.id)
                    .is_ok()
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn read_store_recovery_masks_ambiguous_legacy_request_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v3.sqlite3");
    let mut db = Connection::open(&path).unwrap();
    let tx = db.transaction().unwrap();
    for migration in &MIGRATIONS[..3] {
        tx.execute_batch(migration).unwrap();
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    tx.pragma_update(None, "user_version", 3).unwrap();
    let scope = scope("local", "workspace:local");
    let run = when(&scope.engagement);
    tx.execute(
        "INSERT INTO engagements (id) VALUES (?)",
        [scope.engagement.as_str()],
    )
    .unwrap();
    create_run(&tx, &run).unwrap();
    let receipt = advance(&tx, "request.accept", run.id.as_str()).unwrap();
    let input = normalized("self-test", json!({}));
    let input_bytes = String::from_utf8(input.to_bytes().unwrap()).unwrap();
    tx.execute(
        "INSERT INTO request_keys VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, 0)",
        params![
            run.request_key.as_str(),
            scope.engagement.as_str(),
            scope.binding.as_str(),
            input.command(),
            input_bytes,
            input.digest().unwrap().as_str(),
            run.id.as_str(),
            integer(receipt).unwrap(),
        ],
    )
    .unwrap();
    tx.commit().unwrap();

    let reader = ReadStore::open(&path).unwrap();
    let recovered = reader
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(recovered.acceptance.run, run);
    assert_eq!(recovered.experiment_artifact_id, None);
    assert_eq!(recovered.input, input);
    let other = RequestKey::generate();
    db.execute(
        "INSERT INTO request_keys
         SELECT ?1, engagement_id, binding, command, input, input_digest,
                run_id, receipt_revision, lead_id, lead_revision, engagement_revision
         FROM request_keys WHERE key=?2",
        (other.as_str(), run.request_key.as_str()),
    )
    .unwrap();
    for selector in [
        RecoverySelector::Run(&run.id),
        RecoverySelector::RequestKey(&run.request_key),
        RecoverySelector::RequestKey(&other),
    ] {
        assert!(matches!(
            reader.recover(&scope, selector),
            Err(StoreError::SelectorNotFound)
        ));
    }
    let foreign = RequestScope::new(
        scope.engagement.clone(),
        "workspace:foreign".parse().unwrap(),
    );
    db.execute(
        "UPDATE request_keys SET binding=?1 WHERE key=?2",
        (foreign.binding.as_str(), other.as_str()),
    )
    .unwrap();
    for (scope, key) in [(&scope, &run.request_key), (&foreign, &other)] {
        for selector in [
            RecoverySelector::Run(&run.id),
            RecoverySelector::RequestKey(key),
        ] {
            assert!(matches!(
                reader.recover(scope, selector),
                Err(StoreError::SelectorNotFound)
            ));
        }
    }
}

/// Scripted plan §7.5 recovery services: an instrument query, an open or
/// finalized capture, and a record of every call reconciliation made.
struct ScriptedRecovery {
    units_left: Option<u64>,
    capture: Option<CaptureState>,
    attach_fails: bool,
    /// The resend of a sealed capture's finalize fails (bn-1qtz).
    finish_fails: bool,
    /// What removing a killed finalize's import leftovers reports.
    leftovers: Option<crate::evidence::ImportLeftovers>,
    refusal: Option<(Evidence, Teapot)>,
    calls: std::cell::RefCell<Vec<String>>,
}

impl ScriptedRecovery {
    fn new(units_left: Option<u64>, capture: Option<CaptureState>) -> Self {
        Self {
            units_left,
            capture,
            attach_fails: false,
            finish_fails: false,
            leftovers: None,
            refusal: None,
            calls: Default::default(),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn state(&self) -> Option<CaptureState> {
        self.capture.clone().map(|mut state| {
            for call in self.calls.borrow().iter() {
                if let Some(key) = call.strip_prefix("attach ") {
                    let (position, key) = key.split_once(' ').unwrap();
                    let position = position.parse().unwrap();
                    state.attachments.push(scripted_attachment(key, position));
                    state.last_position = Some(position);
                }
                if call.starts_with("finalize ") {
                    state.finalized = Some(scripted_finalized(&state.attachments));
                }
                if call.starts_with("finish ") && !self.finish_fails {
                    let mut finished = scripted_finalized(&state.attachments);
                    finished.complete = true;
                    state.finalized = Some(finished);
                    state.sealed = false;
                }
            }
            state
        })
    }
}

impl super::recovery::RecoveryServices for ScriptedRecovery {
    fn authenticate_refusal(
        &self,
        db: &rusqlite::Connection,
        run: &RunId,
    ) -> Option<super::recovery::AuthenticatedPreDispatchRefusal> {
        let (evidence, teapot) = self.refusal.as_ref()?;
        super::recovery::authenticate_pre_dispatch_refusal(db, evidence, teapot, run)
            .ok()
            .flatten()
    }

    fn query_instrument(&self) -> crate::teapot::InstrumentQuery {
        self.calls.borrow_mut().push("query".to_owned());
        crate::teapot::InstrumentQuery {
            observed_at: "2026-12-02T12:00:00Z".parse().unwrap(),
            units_left: self.units_left,
            live_jobs: Some(vec![9]),
            originals: vec![
                (crate::teapot::RECOVERY_UNITS_KEY, b"pass show".to_vec()),
                (crate::teapot::RECOVERY_JOBS_KEY, b"jobs list".to_vec()),
            ],
        }
    }

    fn recover_capture(
        &self,
        handle: &crate::evidence::CaptureHandle,
        _run: &RunId,
    ) -> Option<CaptureState> {
        self.state().filter(|state| &state.capture.handle == handle)
    }

    fn attach(&self, _capture: &Capture, position: u64, key: &str, _bytes: &[u8]) -> bool {
        if self.attach_fails {
            return false;
        }
        self.calls
            .borrow_mut()
            .push(format!("attach {position} {key}"));
        true
    }

    fn finalize_interrupted(
        &self,
        _capture: &Capture,
        last_position: Option<u64>,
        keys: &[&str],
    ) -> Option<Finalized> {
        self.calls
            .borrow_mut()
            .push(format!("finalize {last_position:?} {}", keys.join(",")));
        self.state().and_then(|state| state.finalized)
    }

    fn finish_sealed(&self, state: &CaptureState) -> Option<Finalized> {
        let keys = state
            .attachments
            .iter()
            .map(|attachment| attachment.key.as_str())
            .collect::<Vec<_>>();
        self.calls.borrow_mut().push(format!(
            "finish {:?} {}",
            state.last_position,
            keys.join(",")
        ));
        self.state().and_then(|state| state.finalized)
    }

    fn remove_import_leftovers(
        &self,
        finalized: &Finalized,
    ) -> Option<crate::evidence::ImportLeftovers> {
        self.calls
            .borrow_mut()
            .push(format!("leftovers {}", finalized.original_artifacts.len()));
        self.leftovers
    }

    fn link_originals(
        &self,
        _store: &mut Store,
        _handle: &crate::evidence::CaptureHandle,
        _run: &RunId,
        flows: &[(u64, u64)],
    ) -> u64 {
        let mut calls = self.calls.borrow_mut();
        for (step, flow) in flows {
            calls.push(format!("link {step} {flow}"));
        }
        flows.len() as u64
    }
}

fn scripted_attachment(key: &str, position: u64) -> Attachment {
    Attachment {
        key: key.to_owned(),
        position,
        digest: Sha256Digest::of(key.as_bytes()),
        size_bytes: key.len(),
        request_digest: Sha256Digest::of(format!("request {key}").as_bytes()),
        accepted_at: "2026-12-02T12:00:00Z".to_owned(),
    }
}

fn scripted_finalized(attachments: &[Attachment]) -> Finalized {
    Finalized {
        complete: false,
        original_artifacts: attachments
            .iter()
            .map(|attachment| Original {
                attachment: attachment.clone(),
                artifact: Artifact {
                    artifact_id: format!("art_scripted_{}", attachment.position)
                        .parse()
                        .unwrap(),
                    digest: attachment.digest.clone(),
                },
            })
            .collect(),
        manifest_digest: Sha256Digest::of(b"scripted manifest"),
        missing_positions: Vec::new(),
        transaction_id: "scripted transaction".to_owned(),
    }
}

fn scripted_capture(
    handle: &crate::evidence::CaptureHandle,
    keys: &[&str],
    finalized: bool,
) -> CaptureState {
    let attachments = keys
        .iter()
        .enumerate()
        .map(|(index, key)| scripted_attachment(key, index as u64 + 1))
        .collect::<Vec<_>>();
    CaptureState {
        capture: Capture {
            handle: handle.clone(),
            investigation_run_id: "run_scripted".to_owned(),
            investigation: InvestigationIdentity {
                version: "fixture".to_owned(),
                source_commit: "fixture".to_owned(),
                binary_sha256: Sha256Digest::of(b"fixture investigation"),
            },
        },
        last_position: (!attachments.is_empty()).then_some(attachments.len() as u64),
        finalized: finalized.then(|| scripted_finalized(&attachments)),
        attachments,
        sealed: false,
    }
}

/// An identity step of round 1 whose one flow the instrument retained.
fn observed_identity_step(flow: crate::rounds::RoundFlow, id: u64) -> RunStep {
    RunStep {
        number: flow
            .step_number(crate::operations::Recipe::ObjectRead, 1)
            .unwrap(),
        step: format!("round.1.{}", flow.as_str()).parse().unwrap(),
        request_digest: Sha256Digest::of(flow.as_str().as_bytes()),
        flow_id_floor: Some(id - 1),
        instrument_reference: Some(format!("flow:{id}").parse().unwrap()),
        effects: Some(Effect::Observed),
        flows: vec![Flow {
            step: format!("{}.request", flow.as_str()).parse().unwrap(),
            flow_id: Some(id),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        }],
    }
}

fn recorded_queries(store: &Store) -> i64 {
    store
        .db
        .query_row("SELECT count(*) FROM run_recovery_queries", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// F-13 and INV-14: the instrument drew budget and the send failed with no
/// evidence of what happened. Reconciliation records the units the
/// instrument reports, keeps the effect unknown, repeats nothing, and never
/// replaces that reading, so a later, higher count is not taken as a refund.
#[test]
fn budget_drawn_and_send_failed_keeps_the_charge_and_assumes_no_refund() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "f13");
    let mut step = recovery_step(&Sha256Digest::of(b"send that drew budget and failed"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();
    let runs = row_counts(&store).0;

    // Before the send 2000 units were left; the instrument now reports 1900.
    let drawn = ScriptedRecovery::new(
        Some(1900),
        Some(scripted_capture(&handle, &["edit-surface-start"], false)),
    );
    let first = store
        .reconcile_run_with_services(&scope, &run.id, &drawn)
        .unwrap();
    assert!(first.committed);
    assert_eq!(first.effects, Effect::Unknown, "no not-sent is inferred");
    assert_eq!(first.acceptance.run.steps, [step.clone()]);
    let query = first.query.clone().unwrap();
    assert_eq!(query.units_left, Some(1900), "the charge is preserved");
    assert_eq!(query.live_jobs, Some(vec![9]));
    assert_eq!(query.capture, super::CaptureSeal::Interrupted);
    assert_eq!(query.originals_linked, 0);
    assert_eq!(
        drawn.calls(),
        [
            "query",
            "attach 2 recovery-pass-show",
            "attach 3 recovery-jobs-list",
            "finalize Some(3) edit-surface-start,recovery-pass-show,recovery-jobs-list",
        ]
    );
    assert!(
        store.conflicts_held(&run.id).unwrap(),
        "conflicts stay blocked"
    );
    assert_eq!(row_counts(&store).0, runs, "nothing was repeated");

    // The instrument later reports the units back. Scourge neither queries
    // again nor replaces the recorded charge.
    let refunded = ScriptedRecovery::new(Some(2000), None);
    let again = store
        .reconcile_run_with_services(&scope, &run.id, &refunded)
        .unwrap();
    assert!(!again.committed);
    assert_eq!(again.revision, first.revision);
    assert_eq!(again.query, Some(query.clone()));
    assert!(refunded.calls().is_empty());
    let shown = ReadStore::open(&_dir.path().join("state.sqlite3"))
        .unwrap()
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(shown.recovery_query, Some(query));
    for statement in [
        "UPDATE run_recovery_queries SET units_left=2000",
        "DELETE FROM run_recovery_queries",
        "INSERT OR REPLACE INTO run_recovery_queries
             SELECT run_id, observed_at, 2000, live_jobs, capture, originals_linked
             FROM run_recovery_queries",
    ] {
        assert!(store.db.execute(statement, []).is_err(), "{statement}");
    }
}

/// F-13 with not-started evidence: a refusal recorded before dispatch
/// establishes that nothing was sent, and the units the instrument reports
/// after that draw stay recorded. Not started is not refunded.
#[test]
fn not_started_evidence_settles_the_effect_but_not_the_charge() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "f13-refused",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"refused after the draw"));
    store.record_step(&run.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&run.id, &step).unwrap();

    let (teapot, instrument) = refusal_runtime();
    let (start, start_artifact, start_bytes) =
        retained_instrument_original("edit-surface-start", 1, &instrument);
    let (end, end_artifact, end_bytes) =
        retained_instrument_original("edit-surface-end", 2, &instrument);
    let refusal = PreDispatchRefusal::authenticated_fixture(
        &run,
        &step,
        &teapot,
        &instrument,
        start.artifact.digest.clone(),
        end.artifact.digest.clone(),
    );
    let key = format!("pre-dispatch-refusal-{}", refusal.reference.as_str());
    let (refusal_original, refusal_artifact, refusal_bytes) =
        retained_original(&key, 3, refusal.authority_original.clone());
    ExecutionStore::fixture(&mut store)
        .record_pre_dispatch_refusal(&run.id, &step, &refusal, &handle, &refusal_original)
        .unwrap();
    let capture = CaptureState {
        capture: scripted_capture(&handle, &[], false).capture,
        last_position: Some(3),
        attachments: vec![
            start.attachment.clone(),
            end.attachment.clone(),
            refusal_original.attachment.clone(),
        ],
        finalized: Some(Finalized {
            complete: false,
            original_artifacts: vec![start, end, refusal_original],
            manifest_digest: Sha256Digest::of(b"fixture manifest"),
            missing_positions: Vec::new(),
            transaction_id: "fixture transaction".to_owned(),
        }),
        sealed: false,
    };
    let evidence = Evidence::retained_capture_fixture(
        run.id.clone(),
        capture.clone(),
        vec![
            (start_artifact, start_bytes),
            (end_artifact, end_bytes),
            (refusal_artifact, refusal_bytes),
        ],
    );
    let mut services = ScriptedRecovery::new(Some(1900), Some(capture));
    services.refusal = Some((evidence, teapot));

    let reconciled = store
        .reconcile_run_with_services(&scope, &run.id, &services)
        .unwrap();
    assert_eq!(reconciled.effects, Effect::None, "not started");
    assert_eq!(
        reconciled.acceptance.run.steps[0].effects,
        Some(Effect::None)
    );
    let query = reconciled.query.unwrap();
    assert_eq!(query.units_left, Some(1900), "the charge stays recorded");
    assert_eq!(query.capture, super::CaptureSeal::Finalized);
    assert_eq!(
        services.calls(),
        ["query"],
        "a sealed capture is left alone"
    );
}

/// Plan §7.5 "finalize with what was captured": reconciliation seals the
/// killed run's open capture exactly as Investigation accepted it and links
/// only the originals that capture retained. A finalized run is not queried.
#[test]
fn reconcile_seals_an_open_capture_and_links_only_retained_originals() {
    use crate::rounds::RoundFlow;
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "killed");
    let first = observed_identity_step(RoundFlow::I1, 41);
    let second = observed_identity_step(RoundFlow::I2, 42);
    for step in [&first, &second] {
        let mut intent = step.clone();
        intent.instrument_reference = None;
        intent.effects = None;
        intent.flows.clear();
        store.record_step(&run.id, &intent).unwrap();
        store.record_step(&run.id, step).unwrap();
    }
    // The verifier died after attaching I1's original and before I2's.
    let retained = crate::rounds::flow_original_key(1, first.number, "request", 41);
    let mut services = ScriptedRecovery::new(
        None,
        Some(scripted_capture(
            &handle,
            &["edit-surface-start", &retained],
            false,
        )),
    );
    services.attach_fails = true;
    let reconciled = store
        .reconcile_run_with_services(&scope, &run.id, &services)
        .unwrap();
    let query = reconciled.query.unwrap();
    assert_eq!(query.units_left, None, "an unreadable count stays absent");
    assert_eq!(query.capture, super::CaptureSeal::Interrupted);
    assert_eq!(query.originals_linked, 1);
    assert_eq!(
        services.calls(),
        [
            "query".to_owned(),
            format!("finalize Some(2) edit-surface-start,{retained}"),
            format!("link {} 41", first.number),
        ]
    );

    // A capture Investigation cannot read stays open and is recorded so.
    let (unread, _, _) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "unread");
    let mut step = recovery_step(&Sha256Digest::of(b"unread capture"));
    store.record_step(&unread.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&unread.id, &step).unwrap();
    let services = ScriptedRecovery::new(Some(7), None);
    let reconciled = store
        .reconcile_run_with_services(&scope, &unread.id, &services)
        .unwrap();
    let query = reconciled.query.unwrap();
    assert_eq!(query.capture, super::CaptureSeal::Open);
    assert_eq!(query.units_left, Some(7));

    // A run that finished normally is never queried or recorded.
    let queries = recorded_queries(&store);
    let (finished, receipt, finished_handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "finished");
    let mut done = finished.clone();
    done.state = RunState::Finalized;
    done.flags.push(RunFlag::FailedBeforeStart);
    store.record_run(&done, Some(receipt)).unwrap();
    let services = ScriptedRecovery::new(
        Some(1),
        Some(scripted_capture(&finished_handle, &[], false)),
    );
    let reconciled = store
        .reconcile_run_with_services(&scope, &finished.id, &services)
        .unwrap();
    assert_eq!(reconciled.query, None);
    assert!(services.calls().is_empty());
    assert_eq!(recorded_queries(&store), queries);
}

/// bn-1qtz: the verifier's `capture finalize` was killed after
/// Investigation sealed the handle (the 30-second bridge deadline in
/// scg-f46-ruou2kn7), so the run stayed declared with every step recorded and
/// its capture sealed but uncommitted. Nothing can be attached to a sealed
/// handle and it must not be re-sealed as interrupted: reconciliation resends
/// the verifier's own finalize, links the originals it retained, removes the
/// killed import's leftovers and records all of it once. A resend that fails
/// settles the run with the capture still sealed and nothing removed.
#[test]
fn reconcile_finishes_a_finalize_killed_after_the_seal() {
    use crate::{evidence::ImportLeftovers, rounds::RoundFlow};
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "sealed");
    let first = observed_identity_step(RoundFlow::I1, 41);
    let second = observed_identity_step(RoundFlow::I2, 42);
    for step in [&first, &second] {
        let mut intent = step.clone();
        intent.instrument_reference = None;
        intent.effects = None;
        intent.flows.clear();
        store.record_step(&run.id, &intent).unwrap();
        store.record_step(&run.id, step).unwrap();
    }
    let one = crate::rounds::flow_original_key(1, first.number, "request", 41);
    let two = crate::rounds::flow_original_key(1, second.number, "request", 42);
    let mut capture = scripted_capture(
        &handle,
        &["edit-surface-start", &one, &two, "edit-surface-end"],
        false,
    );
    capture.sealed = true;
    let leftovers = ImportLeftovers {
        removed: 90,
        bytes: 162_816,
        of_capture: 89,
    };
    let mut services = ScriptedRecovery::new(Some(1900), Some(capture.clone()));
    services.leftovers = Some(leftovers);

    let reconciled = store
        .reconcile_run_with_services(&scope, &run.id, &services)
        .unwrap();
    assert!(reconciled.committed);
    assert_eq!(reconciled.acceptance.run.state, RunState::Finalized);
    let query = reconciled.query.clone().unwrap();
    assert_eq!(query.capture, super::CaptureSeal::Finished);
    assert_eq!(query.originals_linked, 2);
    assert_eq!(query.import_leftovers, Some(leftovers));
    assert_eq!(query.units_left, Some(1900));
    assert_eq!(
        services.calls(),
        [
            "query".to_owned(),
            format!("finish Some(4) edit-surface-start,{one},{two},edit-surface-end"),
            "leftovers 4".to_owned(),
            format!("link {} 41", first.number),
            format!("link {} 42", second.number),
        ],
        "nothing is attached to the sealed handle and it is not re-sealed"
    );

    // A repeat replays the recorded outcome and calls nothing.
    let later = ScriptedRecovery::new(Some(2000), Some(capture.clone()));
    let again = store
        .reconcile_run_with_services(&scope, &run.id, &later)
        .unwrap();
    assert!(!again.committed);
    assert_eq!(again.revision, reconciled.revision);
    assert_eq!(again.query, Some(query.clone()));
    assert!(later.calls().is_empty());
    let shown = ReadStore::open(&_dir.path().join("state.sqlite3"))
        .unwrap()
        .recover(&scope, RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(shown.recovery_query, Some(query));

    // The resend fails: the run settles with the capture still sealed,
    // nothing linked, attached or removed.
    let (failed, _, failed_handle) = accepted_recovery_run(
        &mut store,
        &scope,
        &lead,
        &manifest,
        &artifact,
        "resend-fails",
    );
    let mut step = recovery_step(&Sha256Digest::of(b"sealed, resend fails"));
    store.record_step(&failed.id, &step).unwrap();
    step.effects = Some(Effect::Unknown);
    store.record_step(&failed.id, &step).unwrap();
    let mut capture = scripted_capture(&failed_handle, &["edit-surface-start"], false);
    capture.sealed = true;
    let mut services = ScriptedRecovery::new(None, Some(capture));
    services.finish_fails = true;
    services.leftovers = Some(leftovers);
    let reconciled = store
        .reconcile_run_with_services(&scope, &failed.id, &services)
        .unwrap();
    let query = reconciled.query.unwrap();
    assert_eq!(query.capture, super::CaptureSeal::Sealed);
    assert_eq!(query.originals_linked, 0);
    assert_eq!(query.import_leftovers, None);
    assert_eq!(
        services.calls(),
        ["query", "finish Some(1) edit-surface-start"]
    );
}

/// A cancel-triggered reconcile is plan §7.5's recovery too: it queries the
/// job, seals the open capture as interrupted, and records that once, so a
/// later reconcile or cancel keeps the first reading.
#[test]
fn cancel_of_a_killed_run_records_the_recovery_query_once() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "cancelled");
    store
        .record_step(&run.id, &recovery_step(&Sha256Digest::of(b"in flight")))
        .unwrap();

    let services = ScriptedRecovery::new(
        Some(1999),
        Some(scripted_capture(&handle, &["edit-surface-start"], false)),
    );
    let cancelled = store
        .cancel_run_with_services(&scope, &run.id, Duration::ZERO, &services)
        .unwrap();
    assert_eq!(cancelled.termination, JobTermination::Unknown);
    let reconciled = cancelled.reconciliation.unwrap();
    assert_eq!(reconciled.effects, Effect::Unknown);
    let query = reconciled.query.unwrap();
    assert_eq!(query.units_left, Some(1999));
    assert_eq!(query.capture, super::CaptureSeal::Interrupted);
    assert_eq!(services.calls()[0], "query");
    assert_eq!(recorded_queries(&store), 1);

    let later = ScriptedRecovery::new(Some(2000), None);
    let again = store
        .reconcile_run_with_services(&scope, &run.id, &later)
        .unwrap();
    assert!(!again.committed);
    assert_eq!(again.query, Some(query));
    assert!(later.calls().is_empty());
}

/// INV-45: a verification refused for its pass leaves no run and no
/// conflict, only an audit event naming the lead and the pass state.
#[test]
fn a_pass_refusal_is_an_audit_event_with_no_run_or_conflict() {
    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, _, _) = seed_recoverable_verification(&mut store, &scope);
    let before = row_counts(&store);
    let revision = store
        .record_pass_refusal(&lead, PassRefusal::Expired)
        .unwrap();
    assert_eq!(store.revision().unwrap(), revision);
    let (operation, subject): (String, String) = store
        .db
        .query_row(
            "SELECT operation, subject FROM audit_events WHERE revision=?",
            params![integer(revision).unwrap()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(operation, "verify.pass_refused.expired");
    assert_eq!(subject, lead.as_str());
    assert_eq!(row_counts(&store), before, "no run or request key");
    let conflicts: i64 = store
        .db
        .query_row("SELECT count(*) FROM run_conflicts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(conflicts, 0);
}

/// bn-txc2: reconciliation linked each retained original with its own full
/// `capture recover` (and with it a `show` of the whole capture manifest)
/// plus a fresh check of the run's experiment, so an 80-round run's 960
/// originals each re-read its 977-item inventory and the first reconcile took
/// 10m37s. The inventory and the experiment are now read once per reconcile;
/// each original still costs exactly its own checked read (the artifact
/// `show`, its lineage source and the `evidence read`), and every link is
/// verified against the inventory entry and the decoded bytes as before.
#[test]
fn reconcile_reads_the_capture_inventory_once_for_all_originals() {
    use crate::{evidence::EvidenceError, rounds::RoundFlow};
    use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
    const CASE: &str = "case_01a24021-c8ca-7c62-993d-be1261ec4d25";
    const INV_RUN: &str = "run_01a24026-fb7e-74e0-b870-198ffbd01b50";
    const ROUNDS: u64 = 6;
    let hash = |digest: &Sha256Digest| format!("sha256:{}", digest.as_str());
    let uuid_id =
        |prefix: &str, number: u128| format!("{prefix}_{}", uuid::Uuid::from_u128(number));

    let (_dir, mut store) = open();
    let scope = scope("local", "workspace:local");
    let (lead, manifest, artifact) = seed_recoverable_verification(&mut store, &scope);
    let (run, _, handle) =
        accepted_recovery_run(&mut store, &scope, &lead, &manifest, &artifact, "inventory");
    let experiment = Artifact {
        artifact_id: uuid_id("art", 1).parse().unwrap(),
        digest: run.experiment_digest.clone(),
    };
    store.link_experiment(&run.id, &experiment).unwrap();

    // Two identity flows per round, each retained under its own key.
    let read_flow: Value = serde_json::from_str(include_str!(
        "../../../../fixtures/contracts/teapot-main/read-flow.json"
    ))
    .unwrap();
    let mut items = vec![("edit-surface-start".to_owned(), b"start".to_vec())];
    let mut linked_flows = Vec::new();
    let mut id = 100;
    for round in 1..=ROUNDS {
        for flow in [RoundFlow::I1, RoundFlow::I2] {
            id += 1;
            let mut step = observed_identity_step(flow, id);
            step.number = flow
                .step_number(crate::operations::Recipe::ObjectRead, round)
                .unwrap();
            step.step = format!("round.{round}.{}", flow.as_str()).parse().unwrap();
            let mut intent = step.clone();
            intent.instrument_reference = None;
            intent.effects = None;
            intent.flows.clear();
            store.record_step(&run.id, &intent).unwrap();
            store.record_step(&run.id, &step).unwrap();
            let mut output = read_flow["output"].clone();
            output["flow"]["id"] = id.into();
            let bytes = serde_json::to_vec(&output).unwrap();
            assert_eq!(
                crate::teapot::decode_retained_flow(&bytes, id)
                    .unwrap()
                    .retained_response()
                    .completeness,
                Completeness::Complete
            );
            items.push((
                crate::rounds::flow_original_key(round, step.number, "request", id),
                bytes,
            ));
            linked_flows.push((step.number, id));
        }
    }
    items.push(("edit-surface-end".to_owned(), b"end".to_vec()));
    let originals = linked_flows.len();

    // A scripted Investigation holding the run's finalized capture.
    let source = uuid_id("src", 1);
    let mut records = BTreeMap::new();
    records.insert(
        experiment.artifact_id.as_str().to_owned(),
        (hash(&experiment.digest), 2_usize, Vec::new()),
    );
    let mut artifacts = Vec::new();
    let mut inventory = Vec::new();
    for (index, (key, bytes)) in items.iter().enumerate() {
        let digest = Sha256Digest::of(bytes);
        let art = uuid_id("art", 1000 + index as u128);
        records.insert(art.clone(), (hash(&digest), bytes.len(), bytes.clone()));
        artifacts.push(json!({
            "role": "original-output", "availability": "staged",
            "digest": hash(&digest), "size_bytes": bytes.len(),
            "receipt": {
                "handle": handle.as_str(), "run_id": INV_RUN, "result": "accepted",
                "key": key, "position": index + 1,
                "request_digest": hash(&Sha256Digest::of(key.as_bytes())),
                "accepted_at": "2026-12-04T08:23:46Z",
            },
        }));
        inventory.push(json!({
            "key": key, "position": index + 1,
            "retention": {
                "state": "retained", "digest": hash(&digest), "size_bytes": bytes.len(),
                "artifact_ref": {"id": art, "revision": 1},
            },
        }));
    }
    let manifest_digest = hash(&Sha256Digest::of(b"inventory manifest"));
    let receipt = json!({
        "handle": handle.as_str(), "run_id": INV_RUN, "finalization": "finalized",
        "manifest_digest": manifest_digest, "missing_positions": [],
        "commit": {"transaction_id": "tx_01a24026-fb7e-74e0-b870-1997ea50bea4"},
    });
    let identity = Evidence::scripted_fixture(CASE, |_, _, _| Err(EvidenceError::Protocol))
        .investigation()
        .clone();
    let head = json!({"head_hash": hash(&Sha256Digest::of(b"head")), "sequence": 1});
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let log = calls.clone();
    let scourge_run = run.id.as_str().to_owned();
    let recover_handle = handle.as_str().to_owned();
    let evidence = Evidence::scripted_fixture(CASE, move |args, payload, _| match args {
        ["capture", "recover", "--handle", requested] if *requested == recover_handle => {
            log.borrow_mut().push("capture recover".to_owned());
            Ok(json!({"handles": [{
                "case_id": CASE, "run_id": INV_RUN, "handle": recover_handle,
                "external_run_id": scourge_run,
                "producer": {"name": "scourge", "version": "0.1.0"},
                "artifacts": artifacts, "last_position": artifacts.len(),
                "seal": "finalized", "finalized": receipt,
            }]}))
        }
        ["--case", CASE, "show", INV_RUN, "--depth", "full"] => {
            log.borrow_mut().push("show capture run".to_owned());
            Ok(json!({
                "result": "record_shown", "id": INV_RUN,
                "record": {"header": {"case_id": CASE}, "body": {
                    "external_ref": scourge_run, "producer": "agent:scourge",
                    "capture": {
                        "handle": recover_handle, "protocol": "inv.capture.v1",
                        "metadata": {"scourge_investigation": identity},
                    },
                    "capture_finalization": {
                        "finalization": "finalized",
                        "manifest": {"digest": manifest_digest},
                        "artifacts": inventory,
                    },
                }},
            }))
        }
        ["--case", CASE, "show", target, "--depth", "full"] => {
            let body = if *target == source {
                log.borrow_mut().push("show source".to_owned());
                json!({})
            } else {
                let (digest, size, _) = records.get(*target).ok_or(EvidenceError::Missing)?;
                log.borrow_mut().push(format!("show {target}"));
                json!({
                    "availability": "retained", "digest": digest, "size_bytes": size,
                    "source": {"id": source, "revision": 1}, "transforms": [],
                })
            };
            Ok(json!({
                "result": "record_shown", "id": target, "snapshot": head, "historical": false,
                "record": {"header": {"id": target, "revision": 1, "case_id": CASE}, "body": body},
                "evidentiary_use": {"state": "in_use", "withdrawals": []},
            }))
        }
        [
            "--case",
            CASE,
            "evidence",
            "read",
            target,
            "--selector-file",
            "-",
        ] => {
            log.borrow_mut().push(format!("read {target}"));
            let (_, _, bytes) = records.get(*target).ok_or(EvidenceError::Missing)?;
            Ok(json!({
                "result": "evidence_read", "artifact": {"id": target, "revision": 1},
                "selector": payload.unwrap(), "snapshot": head,
                "evidentiary_use": {"state": "in_use", "withdrawals": []},
                "excerpt": {
                    "availability": "text", "start": 0, "end": bytes.len(),
                    "text": String::from_utf8(bytes.clone()).unwrap(),
                },
            }))
        }
        other => {
            log.borrow_mut().push(format!("unexpected {other:?}"));
            Err(EvidenceError::Protocol)
        }
    });
    let (teapot, _) = refusal_runtime();

    let reconciled = store
        .reconcile_run_with_evidence(&scope, &run.id, &evidence, &teapot)
        .unwrap();
    let query = reconciled.query.clone().unwrap();
    assert_eq!(query.capture, super::CaptureSeal::Finalized);
    assert_eq!(query.originals_linked, originals as u64);
    let steps = store.recover_run(&run.id).unwrap().steps;
    for (number, flow_id) in &linked_flows {
        let step = steps.iter().find(|step| step.number == *number).unwrap();
        assert!(
            step.flows
                .iter()
                .any(|flow| flow.flow_id == Some(*flow_id) && flow.original.is_some()),
            "step {number} flow {flow_id} is linked"
        );
    }

    let calls = calls.borrow();
    let count = |prefix: &str| calls.iter().filter(|call| call.starts_with(prefix)).count();
    assert_eq!(count("unexpected"), 0, "{calls:?}");
    // One inventory read to classify the capture and one to link from.
    assert_eq!(
        count("capture recover"),
        2,
        "the inventory is read once to link"
    );
    assert_eq!(count("show capture run"), 2);
    assert_eq!(
        count(&format!("show {}", experiment.artifact_id.as_str())),
        1,
        "the experiment is checked once"
    );
    // Each original: its artifact record, its lineage source, its bytes.
    assert_eq!(count("read "), originals);
    let fixed = 2 + 2 + 2;
    assert_eq!(
        calls.len(),
        fixed + 3 * originals,
        "Investigation calls per linked original: {}",
        (calls.len() as f64 - fixed as f64) / originals as f64
    );
}
