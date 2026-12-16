use std::{
    collections::{BTreeMap, HashMap},
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::wire::{FunctionalResult, PropertyResult};
use crate::{
    canonical::Sha256Digest,
    domain::{
        CleanupObjectOutcome, CleanupObjectRole, CleanupOwnership, LeadOrigin, LeadRevision, Run,
        RunCleanup,
    },
    ids::EngagementId,
    request::Invocation,
    rounds::{AcquiredFlow, AcquiredIdentity, AcquiredRound, Canary, PlantedCanary, RoundFlow},
    store::{Store, StoreError},
    template::{
        Claim, DecodeLimits as TemplateDecodeLimits, DecoderBinding, EngagementBinding,
        EngagementPin, FrozenExperiment, PropertyBinding, SlotBinding, SlotValue, Templates,
    },
    wire::{
        AccountingV1, AccountingV1Tag, Artifact, Attribution, Cleanup, Completeness, Custody,
        Effect, Enforcement, EnvironmentKind, ErrorCode, Exposure, Instrument, OracleResult,
        Profile, RequestInputV1, RunState, SlotSource, Strength, Target, TargetIsolation,
        Timestamp, Verifier, VersionedDigest, VersionedId, Window,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};

use super::*;
use crate::verification::oracle::Verdict;

const PRIMARY: &str = "0123456789abcdef0123456789abcdef";
const CONTROL: &str = "fedcba9876543210fedcba9876543210";

#[derive(Clone, Default)]
struct FakeEvidence {
    bytes: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    inputs: Arc<Mutex<HashMap<String, Vec<Artifact>>>>,
    receipts: Arc<Mutex<HashMap<String, Artifact>>>,
    fail_writes: Arc<AtomicBool>,
    /// When set, new record writes succeed this many more times and then
    /// fail as a lost Investigation write would.
    writes_left: Arc<Mutex<Option<usize>>>,
    /// Artifacts withdrawn in the store. A descendant of one is withdrawn too,
    /// as in Investigation, which labels the bytes and refuses their use.
    withdrawn: Arc<Mutex<Vec<String>>>,
}

impl FakeEvidence {
    fn withdraw(&self, artifact: &Artifact) {
        self.withdrawn
            .lock()
            .unwrap()
            .push(artifact.artifact_id.as_str().to_owned());
    }

    fn is_withdrawn(&self, id: &str) -> bool {
        if self.withdrawn.lock().unwrap().iter().any(|item| item == id) {
            return true;
        }
        let inputs = self.inputs.lock().unwrap().get(id).cloned();
        inputs
            .into_iter()
            .flatten()
            .any(|input| self.is_withdrawn(input.artifact_id.as_str()))
    }

    fn insert(&self, id: &str, bytes: Vec<u8>) -> Artifact {
        let artifact = Artifact {
            artifact_id: id.parse().unwrap(),
            digest: Sha256Digest::of(&bytes),
        };
        self.bytes.lock().unwrap().insert(id.to_owned(), bytes);
        self.inputs
            .lock()
            .unwrap()
            .entry(id.to_owned())
            .or_default();
        artifact
    }
}

impl RecordEvidence for FakeEvidence {
    fn case_id(&self) -> Option<&str> {
        Some(crate::store::FIXTURE_EVIDENCE_CASE)
    }

    fn store(&self, key: &str, bytes: &[u8], inputs: &[Artifact]) -> Result<Artifact, RecordError> {
        if self.fail_writes.load(Ordering::Relaxed) {
            return Err(RecordError::Evidence(EvidenceError::Backend));
        }
        if !self.receipts.lock().unwrap().contains_key(key) {
            let mut left = self.writes_left.lock().unwrap();
            match left.as_mut() {
                Some(0) => return Err(RecordError::Evidence(EvidenceError::Backend)),
                Some(left) => *left -= 1,
                None => {}
            }
        }
        if let Some(artifact) = self.receipts.lock().unwrap().get(key).cloned() {
            let retained = self
                .bytes
                .lock()
                .unwrap()
                .get(artifact.artifact_id.as_str())
                .cloned()
                .ok_or(RecordError::MissingOriginal)?;
            let lineage = self
                .inputs
                .lock()
                .unwrap()
                .get(artifact.artifact_id.as_str())
                .cloned()
                .ok_or(RecordError::MissingOriginal)?;
            if retained != bytes || lineage != inputs {
                return Err(RecordError::DigestMismatch);
            }
            return Ok(artifact);
        }
        for input in inputs {
            let retained = self
                .bytes
                .lock()
                .unwrap()
                .get(input.artifact_id.as_str())
                .cloned()
                .ok_or(RecordError::MissingOriginal)?;
            if Sha256Digest::of(&retained) != input.digest {
                return Err(RecordError::DigestMismatch);
            }
        }
        let artifact = self.insert(&format!("art_record_{}", &key[2..]), bytes.to_vec());
        self.inputs
            .lock()
            .unwrap()
            .insert(artifact.artifact_id.as_str().to_owned(), inputs.to_vec());
        self.receipts
            .lock()
            .unwrap()
            .insert(key.to_owned(), artifact.clone());
        Ok(artifact)
    }

    fn read(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        if self.is_withdrawn(artifact.artifact_id.as_str()) {
            return Err(EvidenceError::Withdrawn {
                artifact: artifact.artifact_id.clone(),
                state: Withdrawal::Entire,
            }
            .into());
        }
        self.read_labeled(artifact)
    }

    fn read_labeled(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        let retracted = self
            .is_withdrawn(artifact.artifact_id.as_str())
            .then_some(Withdrawal::Entire);
        let bytes = self
            .bytes
            .lock()
            .unwrap()
            .get(artifact.artifact_id.as_str())
            .cloned()
            .ok_or(RecordError::MissingOriginal)?;
        let inputs = self
            .inputs
            .lock()
            .unwrap()
            .get(artifact.artifact_id.as_str())
            .cloned()
            .ok_or(RecordError::MissingOriginal)?;
        Ok(EvidenceRead {
            bytes,
            inputs,
            record_lineage: true,
            retracted,
            redacted: None,
        })
    }

    fn recover(&self, key: &str) -> Result<Option<Artifact>, RecordError> {
        Ok(self.receipts.lock().unwrap().get(key).cloned())
    }
}

struct Fixture {
    evidence: FakeEvidence,
    run: RunId,
    engagement: EngagementId,
    experiment: FrozenExperiment,
    experiment_digest: Sha256Digest,
    experiment_artifact: Artifact,
    rounds: Vec<AcquiredRound>,
    retained: Vec<Artifact>,
    accounting: AccountingV1,
    cleanup: Cleanup,
}

struct PublicationStore {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Store,
}

fn publication_store(fixture: &Fixture, result: OracleResult) -> PublicationStore {
    publication_store_for(fixture, result, &fixture_manifest())
}

fn publication_store_for(
    fixture: &Fixture,
    result: OracleResult,
    manifest: &crate::engagement::ManifestRevision,
) -> PublicationStore {
    let mut publication = publication_store_with_selectors(fixture, manifest);
    add_fixture_run(&mut publication.store, fixture, result);
    publication
}

fn publication_store_with_selectors(
    fixture: &Fixture,
    manifest: &crate::engagement::ManifestRevision,
) -> PublicationStore {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("state.sqlite3");
    let mut store = Store::open(&path).unwrap();
    let pass_digest = manifest.pass_digest().clone();
    let artifact = fixture
        .evidence
        .insert("art_manifest", manifest.canonical_bytes().to_vec());
    store
        .append_manifest(&fixture.engagement, &artifact, &pass_digest)
        .unwrap();
    for revision in 1..=4 {
        store
            .append_lead_revision(
                &fixture.engagement,
                &LeadRevision {
                    fetch: None,
                    lead_id: "L-record-test".parse().unwrap(),
                    revision,
                    text: format!("record test revision {revision}")
                        .try_into()
                        .unwrap(),
                    class: None,
                    property: None,
                    slots: BTreeMap::new(),
                    proposed_policy: None,
                    origin: LeadOrigin::Local,
                    source_ref: None,
                    endpoint: None,
                    flow_ids: Vec::new(),
                    producer_confidence: None,
                },
            )
            .unwrap();
    }
    PublicationStore {
        _directory: directory,
        path,
        store,
    }
}

fn audit(tx: &rusqlite::Transaction<'_>, operation: &str, subject: &str) -> i64 {
    use rusqlite::params;
    let revision: i64 = tx
        .query_row(
            "UPDATE store_revision SET revision=revision+1 WHERE singleton=1 RETURNING revision",
            [],
            |row| row.get(0),
        )
        .unwrap();
    tx.execute(
        "INSERT INTO audit_events (revision, operation, subject) VALUES (?, ?, ?)",
        params![revision, operation, subject],
    )
    .unwrap();
    revision
}

#[derive(Clone, Copy)]
enum AcquiredSnapshot<'a> {
    PreFence,
    PriorAcquired,
    Started,
    Current(&'a str),
    MissingOriginal(u64),
}

fn seed_acquired(
    publication: &PublicationStore,
    fixture: &Fixture,
    intent: &PublicationIntentV1,
    prepared: &PreparedVerification,
    snapshot: AcquiredSnapshot<'_>,
) {
    use rusqlite::params;

    let missing_original = match snapshot {
        AcquiredSnapshot::MissingOriginal(flow) => Some(flow),
        _ => None,
    };
    let unfinalized = missing_original.is_some() || matches!(snapshot, AcquiredSnapshot::Started);

    fn tag(value: impl serde::Serialize) -> String {
        serde_json::to_value(value)
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    }

    let run = Run::declare(
        fixture.engagement.clone(),
        fixture.experiment_digest.clone(),
    );
    let input = Invocation::new(
        "verify",
        serde_json::json!({"lead_id": context().lead_id, "rounds": 1}),
    )
    .normalize()
    .unwrap();
    let mut db = rusqlite::Connection::open(&publication.path).unwrap();
    use rusqlite::config::DbConfig;
    // Restore a settled snapshot, whose intermediate write transitions have
    // already happened. Only this test connection bypasses those triggers.
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)
        .unwrap();
    let tx = db.transaction().unwrap();

    // Restore the acquisition in SQLite so fixture setup requires no
    // production API for synthetic execution.
    tx.execute(
        "INSERT INTO runs (id, engagement_id, request_key, experiment_digest, state, flags,
         effects, oracle_result, reproduction, cleanup, experiment_artifact_id)
         VALUES (?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?)",
        params![
            fixture.run.as_str(),
            fixture.engagement.as_str(),
            run.request_key.as_str(),
            fixture.experiment_digest.as_str(),
            if unfinalized { "running" } else { "finalized" },
            tag(prepared.record.effects),
            (!unfinalized).then(|| tag(prepared.record.result)),
            tag(if unfinalized {
                Reproduction::NotAttempted
            } else {
                prepared.record.reproduction
            }),
            tag(prepared.record.cleanup),
            fixture.experiment_artifact.artifact_id.as_str(),
        ],
    )
    .unwrap();
    let acceptance_operation = match snapshot {
        AcquiredSnapshot::Current(_)
        | AcquiredSnapshot::PriorAcquired
        | AcquiredSnapshot::Started => "request.verify.accept",
        _ => "request.accept",
    };
    let receipt = audit(&tx, acceptance_operation, fixture.run.as_str());
    tx.execute(
        "INSERT INTO request_keys (key, engagement_id, binding, command, input, input_digest,
         run_id, receipt_revision, lead_id, lead_revision, engagement_revision)
         VALUES (?, ?, 'legacy-fixture', 'verify', ?, ?, ?, ?, ?, ?, ?)",
        params![
            run.request_key.as_str(),
            fixture.engagement.as_str(),
            String::from_utf8(input.to_bytes().unwrap()).unwrap(),
            input.digest().unwrap().as_str(),
            fixture.run.as_str(),
            receipt,
            prepared.record.lead_id.as_str(),
            i64::try_from(prepared.record.lead_revision).unwrap(),
            i64::try_from(prepared.record.engagement_revision).unwrap(),
        ],
    )
    .unwrap();

    let round = &fixture.rounds[0];
    for (index, contract) in RoundFlow::REQUIRED.into_iter().enumerate() {
        let number = index as u64 + 1;
        let plant = round.cleanup.iter().find(|item| item.plant_step == number);
        let cleanup = round
            .cleanup
            .iter()
            .find(|item| item.cleanup_step == Some(number));
        let digest = plant
            .map(|item| item.plant_request_digest.clone())
            .or_else(|| cleanup.and_then(|item| item.cleanup_request_digest.clone()))
            .unwrap_or_else(|| Sha256Digest::of(contract.as_str().as_bytes()));
        let flows = round
            .flows
            .iter()
            .filter(|flow| flow.contract == contract)
            .map(|flow| flow_without_original(&flow.reference, missing_original))
            .collect::<Vec<_>>();
        tx.execute(
            "INSERT INTO run_steps (run_id, number, step, request_digest, flow_id_floor, effects, flow_refs)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                fixture.run.as_str(),
                number.to_string(),
                format!("round.1.{}", contract.as_str()),
                digest.as_str(),
                cleanup.and_then(|item| item.flow_id_floor).map(|value| value.to_string()),
                tag(if flows.is_empty() {
                    Effect::None
                } else {
                    Effect::Observed
                }),
                serde_json::to_string(&flows).unwrap(),
            ],
        )
        .unwrap();
    }
    for item in &round.cleanup {
        let reference = item
            .flows
            .last()
            .and_then(|flow| flow.flow_id)
            .map(|id| format!("flow:{id}"));
        tx.execute(
            "INSERT INTO run_cleanup (run_id, round, object, plant_step, plant_request_digest,
             object_id, ownership, cleanup_step, cleanup_request_digest, flow_id_floor,
             instrument_reference, effects, response_status, flow_refs, outcome)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                fixture.run.as_str(),
                item.round.to_string(),
                tag(item.object),
                item.plant_step.to_string(),
                item.plant_request_digest.as_str(),
                item.object_id.as_ref().map(|id| id.as_str()),
                tag(item.ownership),
                item.cleanup_step.map(|value| value.to_string()),
                item.cleanup_request_digest
                    .as_ref()
                    .map(Sha256Digest::as_str),
                item.flow_id_floor.map(|value| value.to_string()),
                reference,
                item.effects.map(tag),
                item.response_status.map(|value| value.to_string()),
                serde_json::to_string(
                    &item
                        .flows
                        .iter()
                        .map(|flow| flow_without_original(flow, missing_original))
                        .collect::<Vec<_>>()
                )
                .unwrap(),
                tag(item.outcome),
            ],
        )
        .unwrap();
    }
    if matches!(snapshot, AcquiredSnapshot::Started) {
        tx.execute(
            "INSERT INTO run_conflict_sets (run_id, set_digest, claim_kind) VALUES (?, ?, 'exact')",
            params![
                fixture.run.as_str(),
                Sha256Digest::of(b"local fixture conflict").as_str()
            ],
        )
        .unwrap();
    }
    if !unfinalized {
        audit(&tx, "run.publication.settle", fixture.run.as_str());
        let (intent_operation, case_id) = match snapshot {
            AcquiredSnapshot::Current(case_id) => ("publication.verified.intent", Some(case_id)),
            AcquiredSnapshot::PriorAcquired => ("publication.acquired.intent", None),
            _ => ("publication.intent", None),
        };
        seed_pending(&tx, intent, prepared, intent_operation, case_id);
    }
    tx.commit().unwrap();
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true)
        .unwrap();
}

fn flow_without_original(flow: &Flow, missing: Option<u64>) -> Flow {
    let mut flow = flow.clone();
    if missing.is_some() && flow.flow_id == missing {
        flow.original = None;
    }
    flow
}

fn seed_pending(
    tx: &rusqlite::Transaction<'_>,
    intent: &PublicationIntentV1,
    prepared: &PreparedVerification,
    operation: &str,
    case_id: Option<&str>,
) {
    use rusqlite::params;
    audit(tx, operation, intent.intent_id.as_str());
    tx.execute(
        "INSERT INTO publication_intents (id, engagement_id, run_id, record_id, record_digest,
         expected_sequence, expected_digest, state, artifact_id, candidate_required)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', NULL, 1)",
        params![
            intent.intent_id.as_str(),
            intent.engagement.as_str(),
            intent.run_id.as_str(),
            intent.record_id.as_str(),
            intent.record_digest.as_str(),
            i64::try_from(intent.expected_head.sequence).unwrap(),
            intent
                .expected_head
                .record_digest
                .as_ref()
                .map(Sha256Digest::as_str),
        ],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO publication_candidates (intent_id, record_bytes, inputs, evidence_case_id)
         VALUES (?, ?, ?, ?)",
        params![
            intent.intent_id.as_str(),
            &prepared.bytes,
            String::from_utf8(
                crate::canonical::to_vec(&serde_json::to_value(&prepared.inputs).unwrap()).unwrap()
            )
            .unwrap(),
            case_id,
        ],
    )
    .unwrap();
}

fn add_fixture_run(store: &mut Store, fixture: &Fixture, result: OracleResult) {
    let mut run = Run::declare(
        fixture.engagement.clone(),
        fixture.experiment_digest.clone(),
    );
    run.id = fixture.run.clone();
    run.state = RunState::Finalized;
    run.oracle_result = Some(result);
    run.effects = Effect::Observed;
    run.cleanup = fixture.cleanup;
    store.seed_historical_run_fixture(&run).unwrap();
}

fn publication_candidate(
    fixture: &Fixture,
    store: &Store,
) -> (PublicationIntentV1, PreparedVerification) {
    let (_, head) = store.checkpoint(&fixture.engagement).unwrap();
    let mut context = context();
    context.sequence = head.sequence + 1;
    context.prev_record_digest = head.record_digest.clone();
    let prepared =
        evaluate_and_prepare_with(&fixture.evidence, fixture.acquisition(), context).unwrap();
    let intent = PublicationIntentV1 {
        schema: PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: PublicationIntentId::generate(),
        engagement: fixture.engagement.clone(),
        run_id: fixture.run.clone(),
        record_id: prepared.record.record_id.clone(),
        record_digest: Sha256Digest::of(&prepared.bytes),
        expected_head: head,
        state: PublicationState::Pending,
        artifact_id: None,
    };
    (intent, prepared)
}

fn pending_publication(
    fixture: &Fixture,
    store: &mut Store,
) -> (PublicationIntentV1, PreparedVerification) {
    let (intent, prepared) = publication_candidate(fixture, store);
    store
        .stage_publication_fixture(&intent, &prepared.bytes, &prepared.inputs)
        .unwrap();
    (intent, prepared)
}

impl Fixture {
    fn acquisition(&self) -> Acquisition<'_> {
        Acquisition {
            run: &self.run,
            engagement: &self.engagement,
            experiment: &self.experiment,
            experiment_digest: &self.experiment_digest,
            experiment_artifact: &self.experiment_artifact,
            rounds: &self.rounds,
            retained: self.retained.clone(),
            accounting: &self.accounting,
            cleanup: self.cleanup,
            settlement: None,
            retest: None,
            inputs_per_round: crate::operations::Recipe::for_oracle(&self.experiment.oracle)
                .map_or(1, crate::operations::Recipe::inputs_per_round),
        }
    }
}

#[derive(Clone, Copy)]
enum F2Case {
    True,
    AfterOwnerRead,
    False,
    Partial,
    Missing,
    MalformedRetained,
    RetainedMismatch,
}

fn fixture(case: F2Case) -> Fixture {
    fixture_with_experiment(case, experiment())
}

fn fixture_with_experiment(case: F2Case, experiment: FrozenExperiment) -> Fixture {
    let evidence = FakeEvidence::default();
    let run: RunId = "R-record-test".parse().unwrap();
    let engagement: EngagementId = "record-test".parse().unwrap();
    let (experiment_bytes, experiment_digest) = experiment.freeze().unwrap();
    let experiment_artifact = evidence.insert("art_experiment", experiment_bytes);
    let mut retained = Vec::new();
    let mut flows = Vec::new();
    for (index, contract) in RoundFlow::REQUIRED.into_iter().enumerate() {
        let id = index as u64 + 1;
        let (live_body, retained_body, completeness, original) = match contract {
            RoundFlow::I1 | RoundFlow::I3 => (
                json_body("alice"),
                json_body("alice"),
                Completeness::Complete,
                true,
            ),
            RoundFlow::I2 | RoundFlow::I4 => (
                json_body("bob"),
                json_body("bob"),
                Completeness::Complete,
                true,
            ),
            RoundFlow::P => (
                plant_body("primary", PRIMARY),
                plant_body("primary", PRIMARY),
                Completeness::Complete,
                true,
            ),
            RoundFlow::P2 => (
                plant_body("control", CONTROL),
                plant_body("control", CONTROL),
                Completeness::Complete,
                true,
            ),
            RoundFlow::F3 if matches!(case, F2Case::AfterOwnerRead) => (
                plant_body("primary", PRIMARY),
                plant_body("primary", PRIMARY),
                Completeness::Complete,
                true,
            ),
            RoundFlow::F0 | RoundFlow::F3 | RoundFlow::C => {
                (b"{}".to_vec(), b"{}".to_vec(), Completeness::Complete, true)
            }
            RoundFlow::F1 => (
                plant_body("primary", PRIMARY),
                plant_body("primary", PRIMARY),
                Completeness::Complete,
                true,
            ),
            RoundFlow::F4 => (
                plant_body("control", CONTROL),
                plant_body("control", CONTROL),
                Completeness::Complete,
                true,
            ),
            RoundFlow::F2 => match case {
                F2Case::True => (
                    plant_body("primary", PRIMARY),
                    plant_body("primary", PRIMARY),
                    Completeness::Complete,
                    true,
                ),
                F2Case::AfterOwnerRead | F2Case::False => {
                    (b"{}".to_vec(), b"{}".to_vec(), Completeness::Complete, true)
                }
                F2Case::Partial => (
                    plant_body("primary", PRIMARY),
                    plant_body("primary", PRIMARY),
                    Completeness::Partial,
                    true,
                ),
                F2Case::Missing => (Vec::new(), Vec::new(), Completeness::Missing, false),
                F2Case::MalformedRetained => (
                    plant_body("primary", PRIMARY),
                    b"not json".to_vec(),
                    Completeness::Complete,
                    true,
                ),
                F2Case::RetainedMismatch => (
                    plant_body("primary", PRIMARY),
                    b"{}".to_vec(),
                    Completeness::Complete,
                    true,
                ),
            },
            RoundFlow::W2
            | RoundFlow::R2
            | RoundFlow::W1
            | RoundFlow::R1
            | RoundFlow::W3
            | RoundFlow::R3 => unreachable!("a read round has no state-change flows"),
            RoundFlow::K | RoundFlow::B | RoundFlow::S => {
                unreachable!("a read round has no outbound-fetch flows")
            }
        };
        let artifact = original.then(|| {
            let bytes = if matches!(case, F2Case::MalformedRetained) && contract == RoundFlow::F2 {
                retained_body.clone()
            } else {
                let request_body = matches!(contract, RoundFlow::P | RoundFlow::P2)
                    .then_some(live_body.as_slice())
                    .unwrap_or_default();
                retained_flow(id, request_body, &retained_body, completeness)
            };
            let artifact = evidence.insert(&format!("art_flow_{id}"), bytes);
            retained.push(artifact.clone());
            artifact
        });
        flows.push(AcquiredFlow {
            contract,
            sequence: id,
            reference: crate::wire::Flow {
                step: if contract == RoundFlow::C {
                    "C.primary.request".parse().unwrap()
                } else {
                    format!("{}.request", contract.as_str()).try_into().unwrap()
                },
                flow_id: original.then_some(id),
                original: artifact,
                completeness,
                decoder: None,
            },
            response_body: live_body,
            response_head: None,
            sent_body: None,
        });
    }
    let control_cleanup_id = 13;
    let control_cleanup_body = b"{}".to_vec();
    let control_cleanup_artifact = evidence.insert(
        "art_flow_13",
        retained_flow(
            control_cleanup_id,
            &[],
            &control_cleanup_body,
            Completeness::Complete,
        ),
    );
    retained.push(control_cleanup_artifact.clone());
    flows.push(AcquiredFlow {
        contract: RoundFlow::C,
        sequence: control_cleanup_id,
        reference: crate::wire::Flow {
            step: "C.control.request".parse().unwrap(),
            flow_id: Some(control_cleanup_id),
            original: Some(control_cleanup_artifact),
            completeness: Completeness::Complete,
            decoder: None,
        },
        response_body: control_cleanup_body,
        response_head: None,
        sent_body: None,
    });
    let primary_cleanup_flow = flows
        .iter()
        .find(|flow| flow.reference.step.as_str() == "C.primary.request")
        .unwrap()
        .reference
        .clone();
    let control_cleanup_flow = flows
        .iter()
        .find(|flow| flow.reference.step.as_str() == "C.control.request")
        .unwrap()
        .reference
        .clone();
    let round = AcquiredRound {
        number: 1,
        primary: vec![PlantedCanary {
            field: "label".to_owned().try_into().unwrap(),
            canary: Canary::parse(PRIMARY).unwrap(),
        }],
        control: vec![PlantedCanary {
            field: "label".to_owned().try_into().unwrap(),
            canary: Canary::parse(CONTROL).unwrap(),
        }],
        writes: std::collections::BTreeMap::new(),
        nonces: std::collections::BTreeMap::new(),
        flows,
        identities: vec![
            identity(RoundFlow::I1, "alice"),
            identity(RoundFlow::I2, "bob"),
            identity(RoundFlow::I3, "alice"),
            identity(RoundFlow::I4, "bob"),
        ],
        cleanup: vec![
            completed_cleanup(CleanupObjectRole::Primary, "primary", primary_cleanup_flow),
            completed_cleanup(CleanupObjectRole::Control, "control", control_cleanup_flow),
        ],
        callback: None,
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
        cleanup: Cleanup::Complete,
    }
}

fn completed_cleanup(
    object: CleanupObjectRole,
    object_id: &str,
    flow: crate::wire::Flow,
) -> RunCleanup {
    RunCleanup {
        round: 1,
        object,
        plant_step: match object {
            CleanupObjectRole::Primary => 3,
            CleanupObjectRole::Control => 4,
        },
        plant_request_digest: Sha256Digest::of(format!("plant-{object_id}").as_bytes()),
        object_id: Some(object_id.parse().unwrap()),
        delete_key: None,
        ownership: CleanupOwnership::Established,
        cleanup_step: Some(12),
        cleanup_request_digest: Some(Sha256Digest::of(format!("cleanup-{object_id}").as_bytes())),
        flow_id_floor: Some(11),
        instrument_reference: Some(format!("send-{object_id}").parse().unwrap()),
        effects: Some(Effect::Observed),
        response_status: Some(204),
        confirm_status: None,
        flows: vec![flow],
        outcome: CleanupObjectOutcome::Complete,
    }
}

fn fixture_manifest() -> crate::engagement::ManifestRevision {
    let draft = crate::engagement::EngagementDraft::parse_toml(include_bytes!(
        "../../../../../fixtures/target/schema-examples/engagement.toml"
    ))
    .unwrap();
    let pass_ref = "pass.development-fixture".parse().unwrap();
    let pass_digest = Sha256Digest::of(b"fixture pass");
    draft
        .accept(crate::engagement::PassPin {
            reference: &pass_ref,
            digest: &pass_digest,
        })
        .unwrap()
}

fn experiment() -> FrozenExperiment {
    let value: WireText = "alice".to_owned().try_into().unwrap();
    let manifest = fixture_manifest();
    let label = "orders".parse().unwrap();
    let property_digest = Sha256Digest::of(
        &crate::canonical::to_vec(manifest.properties().get(&label).unwrap()).unwrap(),
    );
    let principals = [("owner", "alice"), ("other", "bob")]
        .into_iter()
        .map(|(slot, label)| {
            let label = label.parse().unwrap();
            let principal = manifest.principals().get(&label).unwrap();
            (
                slot.parse().unwrap(),
                crate::template::BoundPrincipal {
                    principal: label,
                    session: principal.session.clone(),
                    verifier_session: principal.verifier_session.clone(),
                    groups: principal.groups.clone(),
                    identity_probe: principal.identity_probe.clone(),
                },
            )
        })
        .collect();
    FrozenExperiment {
        fetch: None,
        template: VersionedId {
            id: "web-authz/private-object-read"
                .to_owned()
                .try_into()
                .unwrap(),
            version: "1".to_owned().try_into().unwrap(),
        },
        engagement: EngagementBinding {
            revision: 1,
            digest: manifest.digest().clone(),
        },
        property: Some(PropertyBinding {
            label: "orders".parse().unwrap(),
            resource: "resource.orders".parse().unwrap(),
            digest: property_digest,
        }),
        slots: BTreeMap::from([(
            "owner".parse().unwrap(),
            SlotBinding {
                value: value.clone(),
                source: SlotSource::Engagement,
                supplied_by: "operator".to_owned().try_into().unwrap(),
                digest: Sha256Digest::of(value.as_str().as_bytes()),
            },
        )]),
        principals,
        oracle: VersionedDigest {
            id: registry::ORACLE_ID.to_owned().try_into().unwrap(),
            version: registry::ORACLE_VERSION.to_owned().try_into().unwrap(),
            digest: registry::oracle_digest(),
        },
        decoder: DecoderBinding {
            identity: VersionedId {
                id: "http-body".to_owned().try_into().unwrap(),
                version: "1".to_owned().try_into().unwrap(),
            },
            limits: TemplateDecodeLimits::DEFAULT,
        },
        effects: Vec::new(),
    }
}

fn identity(contract: RoundFlow, subject: &str) -> AcquiredIdentity {
    AcquiredIdentity {
        contract,
        subject_digest: Some(Sha256Digest::of(subject.as_bytes())),
    }
}

fn json_body(subject: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id": subject})).unwrap()
}

fn plant_body(id: &str, canary: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"id": id, "label": canary})).unwrap()
}

fn retained_flow(
    id: u64,
    request_body: &[u8],
    response_body: &[u8],
    completeness: Completeness,
) -> Vec<u8> {
    // The historical M0 build's capture: records built from it show that
    // evidence from that build still decodes after the re-pin (bn-32if).
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/contracts/read-flow.json"
    ))
    .unwrap();
    let mut output = fixture["output"].clone();
    output["flow"]["id"] = id.into();
    output["flow"]["request_body_base64"] = STANDARD.encode(request_body).into();
    let request_info = &mut output["flow"]["request_body_info"];
    request_info["capture"] = "complete".into();
    request_info["captured"] = (request_body.len() as u64).into();
    request_info["observed"] = (request_body.len() as u64).into();
    request_info["shown"] = (request_body.len() as u64).into();
    request_info["whole"] = true.into();
    output["flow"]["response_body_base64"] = STANDARD.encode(response_body).into();
    let info = &mut output["flow"]["response_body_info"];
    info["capture"] = match completeness {
        Completeness::Complete => "complete",
        Completeness::Partial => "partial",
        Completeness::Missing | Completeness::Corrupt => "none",
    }
    .into();
    info["captured"] = (response_body.len() as u64).into();
    info["observed"] = (response_body.len() as u64).into();
    info["shown"] = (response_body.len() as u64).into();
    info["whole"] = (completeness == Completeness::Complete).into();
    serde_json::to_vec(&output).unwrap()
}

#[test]
fn missing_identity_subject_reevaluates_only_with_a_recorded_missing_digest() {
    let original = Artifact {
        artifact_id: "art_missing_identity".parse().unwrap(),
        digest: Sha256Digest::of(b"missing identity"),
    };
    let mut recorded = Identity {
        principal: principal(RoundFlow::I3).parse().unwrap(),
        step: "I3".parse().unwrap(),
        subject_digest: None,
        original: Some(original.clone()),
    };
    let missing = br#"{"error":"authentication_required"}"#;
    assert_eq!(
        subject_from_body(missing, RoundFlow::I3, &original, Some(&recorded)).unwrap(),
        None
    );

    assert!(matches!(
        subject_from_body(
            br#"{"id":"alice"}"#,
            RoundFlow::I3,
            &original,
            Some(&recorded)
        ),
        Err(RecordError::DigestMismatch)
    ));
    recorded.subject_digest = Some(Sha256Digest::of(b"alice"));
    assert!(matches!(
        subject_from_body(missing, RoundFlow::I3, &original, Some(&recorded)),
        Err(RecordError::DigestMismatch)
    ));
}

fn accounting() -> AccountingV1 {
    AccountingV1 {
        schema: AccountingV1Tag::AccountingV1,
        pass_id: None,
        pass_digest: None,
        instrument_job_ids: Vec::new(),
        window: Window {
            start: timestamp("2026-11-24T00:00:00Z"),
            end: timestamp("2026-11-24T00:00:02Z"),
        },
        dry_run_ceiling: None,
        counters_before: None,
        counters_after: None,
        ledger_debits: Vec::new(),
        held_before: None,
        held_after: None,
        requested: None,
        admitted: None,
        observed_sent: None,
        charged: None,
        attribution: Attribution::Unestablished,
        attribution_evidence: Vec::new(),
    }
}

fn context() -> VerificationContext {
    VerificationContext {
        sequence: 1,
        prev_record_digest: None,
        lead_id: "L-record-test".parse().unwrap(),
        lead_revision: 4,
        policy_rule: None,
        profile: Profile::RuntimeControlledV1,
        target: Target {
            origin: "http://fixture.invalid".to_owned().try_into().unwrap(),
            addresses: vec!["192.0.2.10".to_owned().try_into().unwrap()],
            tls_identity: None,
            deployment_marker: None,
            strength: Strength::RemotelyObserved,
        },
        environment_kind: EnvironmentKind::Simulated,
        custody: Custody::Shared,
        target_isolation: TargetIsolation::SeparatePrincipals,
        enforcement: Enforcement::Unenforced,
        destination_time_enforced: true,
        request_ceiling_enforced: true,
        edit_surface_start: Vec::new(),
        edit_surface_end: Vec::new(),
        effects: Effect::Observed,
        instrument: Instrument {
            name: "teapot".to_owned().try_into().unwrap(),
            version: "0.1.0".to_owned().try_into().unwrap(),
            commit: None,
            binary_digest: None,
            engine_instance: "engine-test".to_owned().try_into().unwrap(),
            project_id: "project-test".to_owned().try_into().unwrap(),
            protocol: 1,
        },
        verifier: Verifier {
            version: env!("CARGO_PKG_VERSION").to_owned().try_into().unwrap(),
            commit: None,
            binary_digest: Sha256Digest::of(b"test verifier"),
        },
        operator_registry_digest: None,
        started_at: timestamp("2026-11-24T00:00:00Z"),
        finished_at: timestamp("2026-11-24T00:00:02Z"),
    }
}

fn sealed_verification_material(
    capture: &crate::evidence::Finalized,
    manifest: &ManifestRevision,
    operator_registry_digest: Option<Sha256Digest>,
) -> crate::rounds::VerificationMaterial {
    let observation = || {
        crate::teapot::InstrumentObservation::verification_fixture(
            "pass-fixture".parse().unwrap(),
            manifest.pass_digest().clone(),
            "/tmp/fixture.pass".parse().unwrap(),
        )
    };
    let supplied = context();
    crate::rounds::VerificationMaterial {
        start: crate::rounds::RetainedInstrumentObservation {
            observation: observation(),
            artifact: capture.original_artifacts[0].artifact.clone(),
        },
        end: crate::rounds::RetainedInstrumentObservation {
            observation: observation(),
            artifact: capture.original_artifacts[1].artifact.clone(),
        },
        started_at: timestamp("2026-11-24T00:00:00Z"),
        finished_at: timestamp("2026-11-24T00:00:02Z"),
        verifier: supplied.verifier,
        target: supplied.target,
        target_version: manifest.target_version().clone(),
        custody: Custody::Shared,
        target_isolation: TargetIsolation::SeparatePrincipals,
        environment_kind: EnvironmentKind::Simulated,
        enforcement: Enforcement::Unenforced,
        operator_registry_digest,
    }
}

fn timestamp(value: &str) -> Timestamp {
    value.parse().unwrap()
}

#[test]
fn a_record_carries_the_operator_registry_digest_only_when_operator_entries_were_used() {
    let digest = Sha256Digest::of(b"pinned operator registry");
    let fixture = fixture(F2Case::True);
    let mut operator = context();
    operator.operator_registry_digest = Some(digest.clone());
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), operator).unwrap();
    assert_eq!(stored.record.operator_registry_digest, Some(digest.clone()));
    let bytes = wire::to_vec(&stored.record).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["operator_registry_digest"], serde_json::json!(digest));
    assert_eq!(
        read_record(&fixture.evidence, &stored.artifact)
            .unwrap()
            .record
            .operator_registry_digest,
        Some(digest)
    );

    let built_in = self::fixture(F2Case::True);
    let stored =
        evaluate_and_store_with(&built_in.evidence, built_in.acquisition(), context()).unwrap();
    assert_eq!(stored.record.operator_registry_digest, None);
    let value: serde_json::Value =
        serde_json::from_slice(&wire::to_vec(&stored.record).unwrap()).unwrap();
    assert!(
        !value
            .as_object()
            .unwrap()
            .contains_key("operator_registry_digest")
    );
}

#[test]
fn exact_record_stores_reads_and_reevaluates_from_originals() {
    let fixture = fixture(F2Case::True);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();

    assert_eq!(stored.record.result, OracleResult::True);
    assert_eq!(stored.record.exposure, Some(Exposure::CrossPrincipal));
    assert_eq!(stored.disposition.error, None);
    assert_eq!(stored.disposition.exit_code, 0);
    assert_eq!(stored.record.accounting, fixture.accounting);
    assert_eq!(stored.record.experiment_digest, fixture.experiment_digest);
    assert_eq!(stored.record.cleanup, Cleanup::Complete);
    assert_eq!(stored.record.rounds[0].flows.len(), 13);
    assert_eq!(stored.record.rounds[0].identities.len(), 4);
    assert_eq!(
        stored.record.limitations.len(),
        registry::KNOWN_MISSES.len()
    );
    assert_eq!(
        reevaluate_record(
            &fixture.evidence,
            &stored.record,
            &read_record(&fixture.evidence, &stored.artifact)
                .unwrap()
                .inputs,
        )
        .unwrap()
        .summary
        .result,
        OracleResult::True
    );
    assert!(
        fixture
            .evidence
            .bytes
            .lock()
            .unwrap()
            .contains_key(stored.artifact.artifact_id.as_str())
    );
}

fn retest_run(mode: RetestMode, required_rounds: u64) -> crate::rounds::RetestRun {
    crate::rounds::RetestRun {
        mode,
        baseline_record: "V-00000000-0000-4000-8000-000000000001".parse().unwrap(),
        baseline_digest: Sha256Digest::of(b"baseline record"),
        rounds_per_route: 1,
        required_rounds,
        paired: None,
        profile: Profile::RuntimeControlledV1,
        intermittent: None,
    }
}

fn retest_acquisition<'a>(fixture: &'a Fixture, executed: &'a ExecutedRetest) -> Acquisition<'a> {
    Acquisition {
        retest: Some(executed),
        ..fixture.acquisition()
    }
}

/// INV-11: the retest record stores the two results apart, and each is
/// derived from the retained rounds. Too few rounds make the property
/// `inconclusive` without touching the functional result.
#[test]
fn a_retest_record_stores_the_two_results_apart_and_reevaluates_from_originals() {
    let fixture = fixture(F2Case::False);
    let executed = ExecutedRetest {
        run: retest_run(RetestMode::Sequential, 1),
        phases: vec![RoundPhase::RetestCandidate],
        paired_target: None,
    };
    let stored = evaluate_and_store_with(
        &fixture.evidence,
        retest_acquisition(&fixture, &executed),
        context(),
    )
    .unwrap();
    let record = &stored.record;
    assert_eq!(record.kind, RecordKind::Retest);
    assert_eq!(record.result, OracleResult::False);
    assert_eq!(record.rounds[0].phase, RoundPhase::RetestCandidate);
    let retest = record.retest.as_ref().unwrap();
    assert_eq!(retest.mode, RetestMode::Sequential);
    assert_eq!(retest.baseline_digest, Sha256Digest::of(b"baseline record"));
    assert_eq!(
        retest.property_result,
        PropertyResult::NoViolationWithinTestedScope
    );
    assert_eq!(
        retest.functional_result,
        FunctionalResult::PreservedWithinTestedScope
    );
    // A read from the store re-evaluates the originals and accepts the pair.
    let evaluated = snapshot_record(&fixture.evidence, &stored.artifact).unwrap();
    assert_eq!(&evaluated, record);

    let short = ExecutedRetest {
        run: retest_run(RetestMode::Sequential, 3),
        ..executed.clone()
    };
    let stored = evaluate_and_store_with(
        &fixture.evidence,
        retest_acquisition(&fixture, &short),
        context(),
    )
    .unwrap();
    let retest = stored.record.retest.as_ref().unwrap();
    assert_eq!(retest.property_result, PropertyResult::Inconclusive);
    assert_eq!(
        retest.functional_result,
        FunctionalResult::PreservedWithinTestedScope
    );
    assert!(snapshot_record(&fixture.evidence, &stored.artifact).is_ok());
}

/// F-46: a retest of an intermittent baseline states the miss probability of
/// the rounds it ran. A 2-in-10 baseline bounds its rate at 0.0368; 14 clean
/// rounds miss an unfixed target with probability 0.5918 and are only
/// `inconclusive`, and 80 clean rounds miss with 0.0500 and pass.
#[test]
fn an_intermittent_retest_states_the_miss_probability_of_its_rounds() {
    use crate::planning::retest::{Baseline, miss_probability, rate_lower_bound, round_plan};
    let bound = rate_lower_bound(2, 10);
    assert_eq!(format!("{:.4}", miss_probability(bound, 14)), "0.5918");
    assert_eq!(format!("{:.4}", miss_probability(bound, 80)), "0.0499");
    let baseline = Baseline {
        record_id: "V-00000000-0000-4000-8000-000000000001".parse().unwrap(),
        record_digest: Sha256Digest::of(b"baseline record"),
        profile: Profile::RuntimeIntermittentV1,
        oracle: fixture(F2Case::False).experiment.oracle.clone(),
        experiment_digest: Sha256Digest::of(b"experiment"),
        true_rounds: 2,
        rounds: 10,
    };
    let plan = round_plan(&baseline, None, Some(14)).unwrap();
    assert_eq!((plan.required, plan.planned), (80, 14));
    let sampling = plan.intermittent.unwrap();
    let basis = crate::rounds::IntermittentBasis {
        baseline_true: sampling.baseline_true,
        baseline_rounds: sampling.baseline_rounds,
        rate_lower_bound: sampling.rate_lower_bound,
        miss_threshold: sampling.miss_threshold,
        planned_rounds: 14,
    };
    let fixture = fixture(F2Case::False);
    let executed = ExecutedRetest {
        run: crate::rounds::RetestRun {
            profile: Profile::RuntimeIntermittentV1,
            intermittent: Some(basis),
            required_rounds: plan.required,
            ..retest_run(RetestMode::Sequential, 80)
        },
        phases: vec![RoundPhase::RetestCandidate],
        paired_target: None,
    };
    let stored = evaluate_and_store_with(
        &fixture.evidence,
        retest_acquisition(&fixture, &executed),
        context(),
    )
    .unwrap();
    // The record carries the baseline's profile, not the context's default.
    assert_eq!(stored.record.profile, Profile::RuntimeIntermittentV1);
    let retest = stored.record.retest.as_ref().unwrap();
    assert_eq!(retest.property_result, PropertyResult::Inconclusive);
    let sampling = retest.intermittent_sampling.as_ref().unwrap();
    assert_eq!(
        (
            sampling.baseline_true,
            sampling.baseline_rounds,
            sampling.planned_rounds
        ),
        (2, 10, 14)
    );
    assert_eq!(sampling.completed_rounds, 1);
    assert_eq!(sampling.rate_lower_bound.as_str(), "0.0368");
    assert_eq!(sampling.miss_threshold.as_str(), "0.05");
    assert_eq!(
        sampling.miss_probability.as_str(),
        format!("{:.4}", miss_probability(bound, 1))
    );
    // The stored figures re-evaluate; a sampling that misstates its rounds
    // is not what this build wrote.
    let evaluated = snapshot_record(&fixture.evidence, &stored.artifact).unwrap();
    assert_eq!(&evaluated, &stored.record);
    let mut forged = stored.record.clone();
    forged
        .retest
        .as_mut()
        .unwrap()
        .intermittent_sampling
        .as_mut()
        .unwrap()
        .miss_probability = "0.0100".parse().unwrap();
    assert!(!crate::verification::retest::consistent(&forged, &[false]));
    // The stored bound is rounded to four places: 14 and 80 rounds still
    // agree with the unrounded figures the plan states.
    for (rounds, stated) in [(14_u64, "0.5918"), (80, "0.0499")] {
        assert_eq!(format!("{:.4}", miss_probability(bound, rounds)), stated);
        let mut rounded = stored.record.clone();
        let sampling = rounded
            .retest
            .as_mut()
            .unwrap()
            .intermittent_sampling
            .as_mut()
            .unwrap();
        sampling.completed_rounds = rounds;
        sampling.miss_probability = stated.parse().unwrap();
        let candidate = rounded.rounds[0].clone();
        rounded.rounds = vec![candidate; rounds as usize];
        assert!(
            crate::verification::retest::consistent(&rounded, &vec![false; rounds as usize]),
            "{rounds} rounds"
        );
    }
}

/// A retest cannot claim more than its rounds show: a stored pair stronger
/// than the re-evaluated originals allow is not a record this build wrote.
#[test]
fn a_retest_record_claiming_more_than_its_rounds_show_is_refused_on_read() {
    let fixture = fixture(F2Case::True);
    let executed = ExecutedRetest {
        run: retest_run(RetestMode::Sequential, 1),
        phases: vec![RoundPhase::RetestCandidate],
        paired_target: None,
    };
    let stored = evaluate_and_store_with(
        &fixture.evidence,
        retest_acquisition(&fixture, &executed),
        context(),
    )
    .unwrap();
    let retest = stored.record.retest.as_ref().unwrap();
    assert_eq!(retest.property_result, PropertyResult::StillViolated);
    assert_eq!(stored.record.result, OracleResult::True);

    let inputs = read_record(&fixture.evidence, &stored.artifact)
        .unwrap()
        .inputs;
    let reevaluated = reevaluate_record(&fixture.evidence, &stored.record, &inputs).unwrap();
    assert!(reevaluation_matches(&stored.record, &reevaluated));
    for forge in [
        |record: &mut VerificationV1| {
            record.retest.as_mut().unwrap().property_result =
                PropertyResult::NoViolationWithinTestedScope;
        },
        // The retest object is gone: a retest kind with no results.
        |record: &mut VerificationV1| record.retest = None,
        // A verify cannot carry a retest's phase.
        |record: &mut VerificationV1| {
            record.kind = RecordKind::Verify;
            record.retest = None;
        },
    ] {
        let mut forged = stored.record.clone();
        forge(&mut forged);
        assert!(!reevaluation_matches(&forged, &reevaluated));
    }
    // A paired record needs its baseline rounds and its target.
    let mut forged = stored.record.clone();
    forged.retest.as_mut().unwrap().mode = RetestMode::Paired;
    assert!(!reevaluation_matches(&forged, &reevaluated));
}

#[test]
fn lost_cleanup_response_preserves_true_and_records_unknown_without_a_receipt() {
    let mut fixture = fixture(F2Case::True);
    fixture.rounds[0]
        .flows
        .retain(|flow| flow.contract != RoundFlow::C);
    fixture
        .retained
        .retain(|artifact| !matches!(artifact.artifact_id.as_str(), "art_flow_12" | "art_flow_13"));
    let [primary, control] = fixture.rounds[0].cleanup.as_mut_slice() else {
        panic!("fixture has one cleanup row per object");
    };
    primary.flows.clear();
    primary.effects = Some(Effect::Unknown);
    primary.response_status = None;
    primary.outcome = CleanupObjectOutcome::Unknown;
    control.flows.clear();
    control.instrument_reference = None;
    control.effects = None;
    control.response_status = None;
    control.outcome = CleanupObjectOutcome::Owed;
    fixture.cleanup = Cleanup::Unknown;

    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();

    assert_eq!(stored.record.result, OracleResult::True);
    assert_eq!(stored.record.cleanup, Cleanup::Unknown);
    assert_eq!(
        fixture.rounds[0]
            .cleanup
            .iter()
            .map(|cleanup| cleanup.outcome)
            .collect::<Vec<_>>(),
        [CleanupObjectOutcome::Unknown, CleanupObjectOutcome::Owed]
    );
    assert!(
        stored.record.rounds[0]
            .flows
            .iter()
            .all(|flow| !flow.step.as_str().starts_with("C.")),
        "a lost response must not invent a C flow receipt"
    );
    let lineage = read_record(&fixture.evidence, &stored.artifact)
        .unwrap()
        .inputs;
    assert!(lineage.iter().all(|artifact| {
        !matches!(artifact.artifact_id.as_str(), "art_flow_12" | "art_flow_13")
    }));
}

#[test]
fn instrument_crash_and_oracle_panic_are_error_exit_seven() {
    let instrument = evaluate_instrument::<(), _>(Err("crash"), |_| unreachable!());
    assert_eq!(instrument.result, Verdict::Error);
    assert_eq!(instrument.fault, Some(FaultCause::InstrumentUnavailable));

    let oracle = evaluate_instrument::<(), ()>(Ok(()), |_| panic!("oracle panic"));
    assert_eq!(oracle.result, Verdict::Error);
    assert_eq!(oracle.fault, Some(FaultCause::OraclePanic));
    let mapped = disposition(oracle.result.into(), &[]);
    assert_eq!(mapped.error, Some(ErrorCode::DependencyUnavailable));
    assert_eq!(mapped.exit_code, 7);
}

#[test]
fn incomplete_and_missing_originals_stay_invalid() {
    for case in [F2Case::Partial, F2Case::Missing] {
        let fixture = fixture(case);
        let stored =
            evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
        assert_eq!(stored.record.result, OracleResult::Invalid);
        assert_eq!(stored.record.rounds[0].result, OracleResult::Invalid);
        assert_eq!(
            stored.record.rounds[0].reason_codes[0].as_str(),
            "EVIDENCE_INCOMPLETE"
        );
        assert_eq!(
            stored.disposition.error,
            Some(ErrorCode::EvidenceIncomplete)
        );
        assert_eq!(stored.disposition.exit_code, 5);
    }
}

#[test]
fn malformed_and_changed_retained_originals_never_promote() {
    let malformed = fixture(F2Case::MalformedRetained);
    let error = evaluate_and_store_with(&malformed.evidence, malformed.acquisition(), context())
        .unwrap_err();
    assert!(matches!(error, RecordError::MalformedOriginal));
    assert_eq!(error.code(), ErrorCode::IntegrityFailure);
    assert_eq!(error.exit_code(), 6);

    let changed = fixture(F2Case::RetainedMismatch);
    let error =
        evaluate_and_store_with(&changed.evidence, changed.acquisition(), context()).unwrap_err();
    assert!(matches!(error, RecordError::ReevaluationMismatch));
    assert_eq!(error.exit_code(), 6);
}

#[test]
fn bounded_raw_reads_still_fail_closed_on_size_digest_and_lineage() {
    struct TooLargeEvidence;

    impl RecordEvidence for TooLargeEvidence {
        fn store(&self, _: &str, _: &[u8], _: &[Artifact]) -> Result<Artifact, RecordError> {
            unreachable!("the size failure is a read boundary")
        }

        fn read(&self, _: &Artifact) -> Result<EvidenceRead, RecordError> {
            Err(EvidenceError::TooLarge.into())
        }

        fn recover(&self, _: &str) -> Result<Option<Artifact>, RecordError> {
            Ok(None)
        }
    }

    let reference = Artifact {
        artifact_id: "art_oversized_record".parse().unwrap(),
        digest: Sha256Digest::of(b"oversized"),
    };
    assert!(matches!(
        read_record(&TooLargeEvidence, &reference),
        Err(RecordError::Evidence(EvidenceError::TooLarge))
    ));

    let digest_fixture = fixture(F2Case::True);
    let stored = evaluate_and_store_with(
        &digest_fixture.evidence,
        digest_fixture.acquisition(),
        context(),
    )
    .unwrap();
    digest_fixture
        .evidence
        .bytes
        .lock()
        .unwrap()
        .get_mut(stored.artifact.artifact_id.as_str())
        .unwrap()
        .push(b' ');
    assert!(matches!(
        read_record(&digest_fixture.evidence, &stored.artifact),
        Err(RecordError::DigestMismatch)
    ));

    let lineage_fixture = fixture(F2Case::True);
    let stored = evaluate_and_store_with(
        &lineage_fixture.evidence,
        lineage_fixture.acquisition(),
        context(),
    )
    .unwrap();
    lineage_fixture
        .evidence
        .inputs
        .lock()
        .unwrap()
        .get_mut(stored.artifact.artifact_id.as_str())
        .unwrap()
        .retain(|input| input.digest != lineage_fixture.experiment_digest);
    let retained = read_record(&lineage_fixture.evidence, &stored.artifact).unwrap();
    assert!(matches!(
        reevaluate_record(&lineage_fixture.evidence, &stored.record, &retained.inputs,),
        Err(RecordError::MissingOriginal)
    ));
}

#[test]
fn foreign_run_artifact_is_rejected_before_recording() {
    let mut fixture = fixture(F2Case::True);
    fixture.retained.pop();
    let error =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap_err();
    assert!(matches!(error, RecordError::ForeignRunEvidence));
    assert_eq!(error.exit_code(), 6);
}

#[test]
fn caller_cannot_inject_observations_result_or_record() {
    let bytes = br#"{"schema":"scourge.request-input.v1","command":"verify","arguments":{"lead_id":"L-1","lead_revision":null,"engagement_revision":null,"rounds":1,"observations":[],"result":"true","record":{}}}"#;
    assert!(RequestInputV1::read(bytes).is_err());

    let _: fn(
        &Evidence,
        &ExecutedRounds,
        VerificationContext,
    ) -> Result<StoredVerification, RecordError> = evaluate_and_store;

    let _: fn(&Evidence, &mut Store, &RunId) -> Result<PublishedVerification, PublicationError> =
        reconcile_publication;
}

#[test]
fn f20_import_lookalikes_cannot_link_and_both_crash_windows_reconcile_original_intent() {
    let receipt_fixture = fixture(F2Case::False);
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let (intent, prepared) = pending_publication(&fixture, &mut publication.store);

    // A record-shaped imported artifact has bytes but no verifier receipt.
    fixture
        .evidence
        .insert("art_imported_lookalike", prepared.bytes.clone());
    // Even exact bytes and lineage under another receipt key cannot be linked.
    fixture
        .evidence
        .store("P-lookalike", &prepared.bytes, &prepared.inputs)
        .unwrap();
    assert!(
        fixture
            .evidence
            .recover(intent.intent_id.as_str())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        publication
            .store
            .checkpoint(&fixture.engagement)
            .unwrap()
            .1
            .sequence,
        0
    );

    // Crash after the atomic stage but before Investigation receives a record.
    // Reopen loses every in-memory PreparedVerification, yet reconciliation
    // retries the immutable bytes and ordered inputs under the original key.
    drop(publication.store);
    publication.store = Store::open(&publication.path).unwrap();
    let linked =
        reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run)
            .unwrap();
    assert_eq!(linked.publication.index.sequence, 1);
    assert_eq!(linked.publication.intent.state, PublicationState::Complete);
    let replay =
        reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run)
            .unwrap();
    assert_eq!(replay.publication.revision, linked.publication.revision);
    assert_eq!(replay.publication.index, linked.publication.index);

    // The other crash window, after Investigation commits but before the
    // coordination link, recovers the already-issued same-key receipt.
    let mut receipt_publication = publication_store(&receipt_fixture, OracleResult::False);
    let (receipt_intent, receipt_prepared) =
        pending_publication(&receipt_fixture, &mut receipt_publication.store);
    receipt_fixture
        .evidence
        .store(
            receipt_intent.intent_id.as_str(),
            &receipt_prepared.bytes,
            &receipt_prepared.inputs,
        )
        .unwrap();
    drop(receipt_publication.store);
    receipt_publication.store = Store::open(&receipt_publication.path).unwrap();
    let receipt_linked = reconcile_publication_with(
        &receipt_fixture.evidence,
        &mut receipt_publication.store,
        &receipt_fixture.run,
    )
    .unwrap();
    assert_eq!(
        receipt_linked.publication.intent.state,
        PublicationState::Complete
    );
}

#[test]
fn f20_two_concurrent_reconciliations_leave_one_record_head_and_receipt() {
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let (intent, _prepared) = pending_publication(&fixture, &mut publication.store);
    assert!(
        fixture
            .evidence
            .recover(intent.intent_id.as_str())
            .unwrap()
            .is_none()
    );
    drop(publication.store);

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let path = publication.path.clone();
        let evidence = fixture.evidence.clone();
        let run = fixture.run.clone();
        let barrier = barrier.clone();
        // Open before spawning: a failed open must fail the test, not strand
        // the other worker at the barrier.
        let mut store = Store::open(path).unwrap();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            reconcile_publication_with(&evidence, &mut store, &run)
                .unwrap()
                .publication
                .revision
        }));
    }
    let revisions = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(revisions[0], revisions[1]);

    publication.store = Store::open(&publication.path).unwrap();
    let (_, head) = publication.store.checkpoint(&fixture.engagement).unwrap();
    assert_eq!(head.sequence, 1);
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    let counts: (i64, i64, i64) = raw
        .query_row(
            "SELECT (SELECT count(*) FROM verifications),
                    (SELECT count(*) FROM publication_intents WHERE state='complete'),
                    (SELECT count(*) FROM audit_events WHERE operation='publication.link')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(counts, (1, 1, 1));
}

fn registered_publication_fixture(manifest: &ManifestRevision) -> Fixture {
    let claim = Claim {
        fetch: None,
        class: "web-authz/private-object-read".parse().unwrap(),
        engagement: EngagementPin {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
        },
        lead: context().lead_id.clone(),
        property: Some("orders".parse().unwrap()),
        lead_slots: [("owner", "alice"), ("other", "bob")]
            .map(|(name, value)| SlotValue {
                name: name.parse().unwrap(),
                value: value.parse().unwrap(),
            })
            .into(),
        overrides: Vec::new(),
    };
    let experiment = Templates::resolve(&claim, manifest)
        .unwrap()
        .ready()
        .unwrap();
    fixture_with_experiment(F2Case::True, experiment)
}

#[test]
fn old_acquired_publications_are_inspectable_without_recovery_authority() {
    for snapshot in [AcquiredSnapshot::PreFence, AcquiredSnapshot::PriorAcquired] {
        let manifest = fixture_manifest();
        let fixture = registered_publication_fixture(&manifest);
        let mut publication = publication_store_with_selectors(&fixture, &manifest);
        let (intent, prepared) = publication_candidate(&fixture, &publication.store);
        seed_acquired(&publication, &fixture, &intent, &prepared, snapshot);
        let before = publication.store.revision().unwrap();
        assert_eq!(
            publication.store.publication(&fixture.run).unwrap(),
            Some(intent.clone())
        );
        assert!(matches!(
            reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run),
            Err(PublicationError::Store(StoreError::Conflict))
        ));
        assert!(fixture.evidence.receipts.lock().unwrap().is_empty());
        assert_eq!(publication.store.revision().unwrap(), before);
        assert_eq!(
            publication.store.checkpoint(&fixture.engagement).unwrap().1,
            intent.expected_head
        );
    }
}

#[test]
fn current_acquired_publication_reconciles_after_an_investigation_write_fails() {
    let manifest = fixture_manifest();
    let fixture = registered_publication_fixture(&manifest);
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (intent, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &intent,
        &prepared,
        AcquiredSnapshot::Current(crate::store::FIXTURE_EVIDENCE_CASE),
    );
    fixture.evidence.fail_writes.store(true, Ordering::Relaxed);
    assert!(matches!(
        reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run,),
        Err(PublicationError::Record(RecordError::Evidence(
            EvidenceError::Backend
        )))
    ));

    drop(publication.store);
    publication.store = Store::open(&publication.path).unwrap();
    let run = publication.store.recover_run(&fixture.run).unwrap();
    assert_eq!(run.state, RunState::Finalized);
    assert_eq!(run.oracle_result, Some(OracleResult::True));
    assert_eq!(run.cleanup, Cleanup::Complete);
    let pending = publication
        .store
        .publication(&fixture.run)
        .unwrap()
        .unwrap();
    assert_eq!(pending.state, PublicationState::Pending);
    assert!(fixture.evidence.receipts.lock().unwrap().is_empty());
    let staged_revision = publication.store.revision().unwrap();

    fixture.evidence.fail_writes.store(false, Ordering::Relaxed);
    let first = reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run)
        .unwrap();
    let replay =
        reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run)
            .unwrap();
    assert_eq!(first.publication.intent.intent_id, pending.intent_id);
    assert_eq!(first.publication.index.record_id, pending.record_id);
    assert_eq!(first.publication, replay.publication);
    assert_eq!(first.stored.artifact, replay.stored.artifact);
    assert_eq!(publication.store.revision().unwrap(), staged_revision + 1);
    assert_eq!(
        publication
            .store
            .checkpoint(&fixture.engagement)
            .unwrap()
            .1
            .sequence,
        1
    );
    assert_eq!(fixture.evidence.receipts.lock().unwrap().len(), 1);
}

#[test]
fn a_verified_intent_cannot_link_an_unreadable_artifact_or_reordered_lineage() {
    use crate::store::FIXTURE_EVIDENCE_CASE;

    let manifest = fixture_manifest();
    let fixture = registered_publication_fixture(&manifest);
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (intent, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &intent,
        &prepared,
        AcquiredSnapshot::Current(FIXTURE_EVIDENCE_CASE),
    );
    let evidence = &fixture.evidence;
    let key = intent.intent_id.as_str();
    let artifact = evidence
        .store(key, &prepared.bytes, &prepared.inputs)
        .unwrap();
    let store = &mut publication.store;
    let before = store.revision().unwrap();

    let fabricated = Artifact {
        artifact_id: "art_unreadable".parse().unwrap(),
        digest: artifact.digest.clone(),
    };
    evidence
        .receipts
        .lock()
        .unwrap()
        .insert(key.to_owned(), fabricated);
    assert!(matches!(
        reconcile_publication_with(evidence, store, &fixture.run),
        Err(PublicationError::Record(RecordError::MissingOriginal))
    ));
    evidence
        .receipts
        .lock()
        .unwrap()
        .insert(key.to_owned(), artifact.clone());
    let mut reordered = prepared.inputs.clone();
    reordered.reverse();
    evidence
        .inputs
        .lock()
        .unwrap()
        .insert(artifact.artifact_id.as_str().to_owned(), reordered);
    assert!(matches!(
        reconcile_publication_with(evidence, store, &fixture.run),
        Err(PublicationError::Record(RecordError::DigestMismatch))
    ));
    assert_eq!(store.revision().unwrap(), before);
    assert_eq!(
        store.checkpoint(&fixture.engagement).unwrap().1,
        intent.expected_head
    );
    assert_eq!(store.publication(&fixture.run).unwrap(), Some(intent));

    evidence
        .inputs
        .lock()
        .unwrap()
        .insert(artifact.artifact_id.as_str().to_owned(), prepared.inputs);
    let linked = reconcile_publication_with(evidence, store, &fixture.run).unwrap();
    assert_eq!(linked.stored.artifact, artifact);
    assert_eq!(store.revision().unwrap(), before + 1);
}

fn qualified_test_evidence(directory: &std::path::Path) -> Evidence {
    let binary = std::path::PathBuf::from(
        std::env::var_os("SCOURGE_INVESTIGATION_BIN").expect("set the exact qualified executable"),
    );
    Evidence::initialize(
        &binary,
        &directory.join("evidence"),
        &directory.join("import"),
    )
    .unwrap()
}

fn move_fixture_originals_to_investigation(
    fixture: &mut Fixture,
    evidence: &Evidence,
) -> crate::evidence::CaptureHandle {
    let capture = evidence.capture(&fixture.run).unwrap();
    let mut keys = vec!["frozen-experiment".to_owned()];
    let mut originals = vec![fixture.experiment_artifact.clone()];
    for flow in &fixture.rounds[0].flows {
        let id = flow.reference.flow_id.unwrap();
        let step = RoundFlow::REQUIRED
            .iter()
            .position(|contract| *contract == flow.contract)
            .unwrap()
            + 1;
        keys.push(format!("r1-s{step}-request-{id}"));
        originals.push(flow.reference.original.clone().unwrap());
    }
    for (index, (key, original)) in keys.iter().zip(&originals).enumerate() {
        let retained = fixture.evidence.read(original).unwrap();
        evidence
            .attach(&capture, index as u64 + 1, key, &retained.bytes)
            .unwrap();
    }
    let finalized = evidence
        .finalize(
            &capture,
            Some(keys.len() as u64),
            crate::evidence::Completion::Complete,
            &keys.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .unwrap();
    let mut replacements: BTreeMap<_, _> = BTreeMap::new();
    for (previous, retained) in originals.iter().zip(finalized.original_artifacts) {
        assert_eq!(previous.digest, retained.artifact.digest);
        let exact = fixture.evidence.read(previous).unwrap();
        let reference = fixture
            .evidence
            .insert(retained.artifact.artifact_id.as_str(), exact.bytes);
        assert_eq!(reference, retained.artifact);
        replacements.insert(previous.artifact_id.clone(), reference);
    }
    let replace = |original: &Artifact| replacements[&original.artifact_id].clone();
    fixture.experiment_artifact = replacements[&fixture.experiment_artifact.artifact_id].clone();
    fixture.retained = fixture.retained.iter().map(replace).collect();
    for flow in &mut fixture.rounds[0].flows {
        flow.reference.original = flow.reference.original.as_ref().map(replace);
    }
    let batch_digest = Sha256Digest::of(b"frozen cleanup batch");
    for cleanup in &mut fixture.rounds[0].cleanup {
        cleanup.cleanup_request_digest = Some(batch_digest.clone());
        for flow in &mut cleanup.flows {
            flow.original = flow.original.as_ref().map(replace);
        }
    }
    capture.handle
}

#[test]
#[ignore = "requires the qualified local Investigation executable"]
fn qualified_verifier_publishes_from_a_sealed_acquisition_and_exact_readback() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = qualified_test_evidence(directory.path());
    let manifest = fixture_manifest();
    let mut fixture = registered_publication_fixture(&manifest);
    let capture_handle = move_fixture_originals_to_investigation(&mut fixture, &evidence);
    let capture = evidence
        .recover(&capture_handle)
        .unwrap()
        .finalized
        .unwrap();
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (intent, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &intent,
        &prepared,
        AcquiredSnapshot::Started,
    );
    let store = &mut publication.store;
    let scope = crate::store::RequestScope::new(
        fixture.engagement.clone(),
        "legacy-fixture".parse().unwrap(),
    );
    let run = store.recover_run(&fixture.run).unwrap();
    let acceptance = store
        .find_request(&scope, &run.request_key)
        .unwrap()
        .unwrap();
    let operator_digest = Sha256Digest::of(b"sealed operator registry");
    let verification =
        sealed_verification_material(&capture, &manifest, Some(operator_digest.clone()));
    let execution = ExecutedRounds::verification_fixture(crate::rounds::ExecutedRoundsFixture {
        acceptance,
        experiment: fixture.experiment,
        experiment_artifact: fixture.experiment_artifact,
        rounds: fixture.rounds,
        capture,
        accounting: fixture.accounting,
        evidence_case_id: evidence.case_id().to_owned(),
        verification,
    });
    let before = store.revision().unwrap();
    let context = VerificationContext::from_execution(
        &execution,
        VerificationRecordOptions {
            sequence: 1,
            prev_record_digest: None,
            policy_rule: None,
            environment_kind: EnvironmentKind::Simulated,
            profile: Profile::RuntimeControlledV1,
        },
    )
    .unwrap();
    assert_eq!(context.lead_id.as_str(), "L-record-test");
    assert_eq!(context.lead_revision, 4);
    assert_eq!(context.effects, Effect::Observed);
    assert_eq!(context.edit_surface_start.len(), 1);
    assert_eq!(context.edit_surface_end.len(), 1);
    assert_eq!(
        context.operator_registry_digest,
        Some(operator_digest.clone())
    );
    assert!(matches!(
        VerificationContext::from_execution(
            &execution,
            VerificationRecordOptions {
                sequence: 1,
                prev_record_digest: None,
                policy_rule: None,
                environment_kind: EnvironmentKind::Original,
                profile: Profile::RuntimeControlledV1,
            },
        ),
        Err(RecordError::ContextMismatch)
    ));
    assert!(matches!(
        VerificationContext::from_execution(
            &execution,
            VerificationRecordOptions {
                sequence: 1,
                prev_record_digest: None,
                policy_rule: Some(PolicyRule {
                    id: "caller-rule".parse().unwrap(),
                    digest: Sha256Digest::of(b"caller rule"),
                    revision: 1,
                }),
                environment_kind: EnvironmentKind::Simulated,
                profile: Profile::RuntimeControlledV1,
            },
        ),
        Err(RecordError::ContextMismatch)
    ));
    let mut substituted = context.clone();
    substituted.effects = Effect::Unknown;
    assert!(matches!(
        evaluate_and_publish(&evidence, store, &execution, substituted),
        Err(PublicationError::Record(RecordError::ContextMismatch))
    ));
    assert_eq!(store.revision().unwrap(), before);
    let linked = evaluate_and_publish(&evidence, store, &execution, context).unwrap();
    assert_eq!(linked.stored.record.result, OracleResult::True);
    assert_eq!(
        linked.stored.record.operator_registry_digest,
        Some(operator_digest)
    );
    assert_eq!(linked.publication.index.sequence, 1);
    assert_eq!(store.revision().unwrap(), before + 3);
    let key = linked.publication.intent.intent_id.as_str();
    assert!(evidence.recover_record(key).unwrap().is_none());
    assert_eq!(
        evidence
            .recover_verification_publication(key)
            .unwrap()
            .unwrap()
            .reference,
        linked.stored.artifact
    );
    assert_eq!(
        reconcile_publication(&evidence, store, &fixture.run)
            .unwrap()
            .publication,
        linked.publication
    );
    assert_eq!(store.revision().unwrap(), before + 3);
}

#[test]
#[ignore = "requires the qualified local Investigation executable"]
fn verified_pending_intent_is_bound_to_its_case_and_private_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = qualified_test_evidence(directory.path());
    let other_directory = tempfile::tempdir().unwrap();
    let other_evidence = qualified_test_evidence(other_directory.path());
    let manifest = fixture_manifest();
    let mut fixture = registered_publication_fixture(&manifest);
    move_fixture_originals_to_investigation(&mut fixture, &evidence);
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (intent, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &intent,
        &prepared,
        AcquiredSnapshot::Current(evidence.case_id()),
    );
    let before = publication.store.revision().unwrap();
    assert!(matches!(
        reconcile_publication(&other_evidence, &mut publication.store, &fixture.run),
        Err(PublicationError::Record(RecordError::ForeignRunEvidence))
    ));
    assert_eq!(publication.store.revision().unwrap(), before);
    assert!(
        other_evidence
            .recover_verification_publication(intent.intent_id.as_str())
            .unwrap()
            .is_none()
    );
    let unlinked = evidence
        .record(verification_request(
            intent.intent_id.as_str(),
            br#"{"unrelated":true}"#,
            &prepared.inputs,
        ))
        .unwrap();
    assert!(
        evidence
            .recover_verification_publication(intent.intent_id.as_str())
            .unwrap()
            .is_none()
    );

    let linked = reconcile_publication(&evidence, &mut publication.store, &fixture.run).unwrap();
    assert_eq!(linked.stored.record, prepared.record);
    assert_ne!(linked.stored.artifact, unlinked.reference);
    assert_eq!(linked.publication.index.sequence, 1);
    assert_eq!(publication.store.revision().unwrap(), before + 1);
    assert_eq!(
        reconcile_publication(&evidence, &mut publication.store, &fixture.run)
            .unwrap()
            .publication,
        linked.publication,
    );
    assert_eq!(publication.store.revision().unwrap(), before + 1);
}

#[test]
#[ignore = "requires the qualified local Investigation executable"]
fn legacy_checkpoint_rebuild_refuses_even_with_qualified_investigation_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = qualified_test_evidence(directory.path());
    let manifest = fixture_manifest();
    let mut fixture = registered_publication_fixture(&manifest);
    move_fixture_originals_to_investigation(&mut fixture, &evidence);
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (old, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &old,
        &prepared,
        AcquiredSnapshot::Current(evidence.case_id()),
    );
    let previous_record_id = prepared.record.record_id.clone();

    let mut racing = fixture_with_experiment(F2Case::False, fixture.experiment.clone());
    racing.run = "R-legacy-head-race".parse().unwrap();
    add_fixture_run(&mut publication.store, &racing, OracleResult::False);
    let winner = evaluate_and_publish_with(
        &racing.evidence,
        &mut publication.store,
        racing.acquisition(),
        context(),
    )
    .unwrap();
    assert!(matches!(
        reconcile_publication(&evidence, &mut publication.store, &fixture.run),
        Err(PublicationError::Store(StoreError::HeadMoved))
    ));
    let (replacement, prepared) = publication_candidate(&fixture, &publication.store);
    assert_eq!(
        replacement.expected_head.record_digest.as_ref(),
        Some(&winner.stored.artifact.digest)
    );
    assert_ne!(replacement.record_id, previous_record_id);
    {
        let mut raw = rusqlite::Connection::open(&publication.path).unwrap();
        let tx = raw.transaction().unwrap();
        seed_pending(&tx, &replacement, &prepared, "publication.intent", None);
        tx.commit().unwrap();
    }
    // Investigation can retain exact bytes and declared lineage without
    // granting coordination's intent-specific settlement authority.
    let retained = evidence
        .record(RecordRequest {
            key: replacement.intent_id.as_str(),
            kind: EvidenceRecordKind::VerificationRecord,
            bytes: &prepared.bytes,
            inputs: &prepared.inputs,
            transformation: RECORD_TRANSFORMATION,
            version: RECORD_TRANSFORMATION_VERSION,
        })
        .unwrap();
    let before = publication.store.revision().unwrap();
    assert!(matches!(
        publication.store.complete_publication_fixture(
            &replacement.intent_id,
            &retained.reference,
            &prepared.bytes
        ),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        reconcile_publication(&evidence, &mut publication.store, &fixture.run),
        Err(PublicationError::Store(StoreError::Conflict))
    ));
    assert_eq!(publication.store.revision().unwrap(), before);
    assert_eq!(
        publication.store.checkpoint(&fixture.engagement).unwrap().1,
        replacement.expected_head
    );
    assert_eq!(
        publication.store.publication(&fixture.run).unwrap(),
        Some(replacement)
    );
}

#[test]
#[ignore = "requires the qualified local Investigation executable"]
fn recovers_a_historical_cleanup_original_from_the_exact_run_capture() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = qualified_test_evidence(directory.path());
    let manifest = fixture_manifest();
    let mut fixture = registered_publication_fixture(&manifest);
    let capture = move_fixture_originals_to_investigation(&mut fixture, &evidence);
    let mut publication = publication_store_with_selectors(&fixture, &manifest);
    let (intent, prepared) = publication_candidate(&fixture, &publication.store);
    seed_acquired(
        &publication,
        &fixture,
        &intent,
        &prepared,
        AcquiredSnapshot::MissingOriginal(12),
    );
    let store = &mut publication.store;

    let other_run = RunId::generate();
    let wrong = evidence.capture(&other_run).unwrap();
    let before = store.revision().unwrap();
    assert!(
        store
            .recover_flow_original(&evidence, &wrong.handle, &fixture.run, 12, 12)
            .is_err()
    );
    assert!(
        store
            .recover_flow_original(&evidence, &capture, &fixture.run, 11, 12)
            .is_err()
    );
    assert!(
        store
            .recover_flow_original(&evidence, &capture, &fixture.run, 12, 42)
            .is_err()
    );
    assert_eq!(store.revision().unwrap(), before);
    let mut expected_run = store.recover_run(&fixture.run).unwrap();
    let mut expected_cleanup = store.recover_cleanup(&fixture.run).unwrap();
    assert!(expected_run.steps[11].flows[0].original.is_none());
    let original = fixture.rounds[0].cleanup[0].flows[0].original.clone();
    expected_run.steps[11].flows[0]
        .original
        .clone_from(&original);
    let primary = expected_cleanup
        .iter_mut()
        .find(|item| item.object == CleanupObjectRole::Primary)
        .unwrap();
    assert!(primary.flows[0].original.is_none());
    primary.flows[0].original = original;
    store
        .recover_flow_original(&evidence, &capture, &fixture.run, 12, 12)
        .unwrap();
    assert_eq!(store.recover_run(&fixture.run).unwrap(), expected_run);
    assert_eq!(
        store.recover_cleanup(&fixture.run).unwrap(),
        expected_cleanup
    );
    assert_eq!(store.revision().unwrap(), before + 1);
    store
        .recover_flow_original(&evidence, &capture, &fixture.run, 12, 12)
        .unwrap();
    assert_eq!(store.revision().unwrap(), before + 1);
    assert!(store.publication(&fixture.run).unwrap().is_none());
}

#[test]
fn staged_replay_fails_closed_when_an_original_changes() {
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let (intent, prepared) = pending_publication(&fixture, &mut publication.store);
    let changed = prepared
        .inputs
        .first()
        .unwrap()
        .artifact_id
        .as_str()
        .to_owned();
    fixture
        .evidence
        .insert(&changed, b"changed original".to_vec());

    drop(publication.store);
    publication.store = Store::open(&publication.path).unwrap();
    assert!(matches!(
        reconcile_publication_with(&fixture.evidence, &mut publication.store, &fixture.run),
        Err(PublicationError::Record(RecordError::DigestMismatch))
    ));
    assert!(
        fixture
            .evidence
            .recover(intent.intent_id.as_str())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        publication
            .store
            .checkpoint(&fixture.engagement)
            .unwrap()
            .1
            .sequence,
        0
    );
    assert_eq!(
        publication
            .store
            .publication(&fixture.run)
            .unwrap()
            .unwrap()
            .state,
        PublicationState::Pending
    );
}

#[test]
fn moved_head_supersedes_without_link_and_publish_rebuilds_on_the_new_head() {
    let primary = fixture(F2Case::True);
    let mut publication = publication_store(&primary, OracleResult::True);
    let (old_intent, prepared) = pending_publication(&primary, &mut publication.store);
    primary
        .evidence
        .store(
            old_intent.intent_id.as_str(),
            &prepared.bytes,
            &prepared.inputs,
        )
        .unwrap();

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
        reconcile_publication_with(&primary.evidence, &mut publication.store, &primary.run),
        Err(PublicationError::Store(StoreError::HeadMoved))
    ));
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    let state: String = raw
        .query_row(
            "SELECT state FROM publication_intents WHERE id=?",
            [old_intent.intent_id.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "superseded");
    let old_links: i64 = raw
        .query_row(
            "SELECT count(*) FROM verifications WHERE run_id=?",
            [primary.run.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(old_links, 0);
    drop(raw);

    let rebuilt = evaluate_and_publish_with(
        &primary.evidence,
        &mut publication.store,
        primary.acquisition(),
        context(),
    )
    .unwrap();
    assert_eq!(rebuilt.publication.index.sequence, 2);
    assert_eq!(
        rebuilt.stored.record.prev_record_digest,
        Some(first.stored.artifact.digest)
    );
    assert_ne!(rebuilt.publication.intent.intent_id, old_intent.intent_id);
    assert_ne!(rebuilt.stored.record.record_id, old_intent.record_id);
}

#[test]
fn evaluation_and_storage_open_no_network_connection_and_sink_is_live() {
    let fixture = fixture(F2Case::True);
    evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();

    // This module is the offline sink boundary: it can read/store Evidence but
    // cannot receive a URL, Teapot handle or socket. Keep the lexical detector
    // non-vacuous with a positive probe because CI sandboxes deny socket(2).
    fn network_sinks(source: &str) -> usize {
        ["TcpStream::connect", "UdpSocket::bind", "teapot.send("]
            .iter()
            .map(|needle| source.matches(needle).count())
            .sum()
    }
    let source = include_str!("../record.rs");
    assert_eq!(network_sinks(source), 0);
    assert_eq!(network_sinks(include_str!("../status.rs")), 0);
    assert_eq!(network_sinks("TcpStream::connect(target)"), 1);
}

#[test]
fn retained_original_reevaluation_is_non_vacuous() {
    let true_fixture = fixture(F2Case::True);
    let true_record = evaluate_and_store_with(
        &true_fixture.evidence,
        true_fixture.acquisition(),
        context(),
    )
    .unwrap();
    let false_fixture = fixture(F2Case::False);
    let false_record = evaluate_and_store_with(
        &false_fixture.evidence,
        false_fixture.acquisition(),
        context(),
    )
    .unwrap();
    assert_eq!(true_record.record.result, OracleResult::True);
    assert_eq!(false_record.record.result, OracleResult::False);
    assert_ne!(true_record.artifact.digest, false_record.artifact.digest);
}

#[test]
fn foreign_run_observation_is_invalid_not_false() {
    let fixture = fixture(F2Case::True);
    let mut observations =
        observations_from_acquired(&fixture.run, &fixture.experiment, &fixture.rounds[0]).unwrap();
    observations.flows[6].run = "R-foreign".parse().unwrap();
    let evaluation = evaluate(&observations);
    assert_eq!(evaluation.result, Verdict::Invalid);
    assert_eq!(evaluation.reason_codes[0].as_str(), "EVIDENCE_INCOMPLETE");
}

#[test]
fn frozen_reason_and_exit_mapping_is_closed() {
    let same_subject = vec!["SAME_SUBJECT".parse().unwrap()];
    let identity = disposition(OracleResult::Invalid, &same_subject);
    assert_eq!(identity.error, Some(ErrorCode::IdentityUnestablished));
    assert_eq!(identity.exit_code, 5);

    let incomplete = vec!["EVIDENCE_INCOMPLETE".parse().unwrap()];
    let evidence = disposition(OracleResult::Invalid, &incomplete);
    assert_eq!(evidence.error, Some(ErrorCode::EvidenceIncomplete));
    assert_eq!(evidence.exit_code, 5);
}

#[test]
fn retained_headers_select_only_registered_bounded_decoders() {
    let document = serde_json::to_vec(&serde_json::json!({"label": PRIMARY})).unwrap();
    let escaped = serde_json::to_vec(&serde_json::json!({
        "document": String::from_utf8(document.clone()).unwrap()
    }))
    .unwrap();
    let escaped_decoding = decoding_for(
        Some("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"),
        &escaped,
        DecodeLimits::DEFAULT,
    )
    .unwrap();
    assert!(escaped_decoding.json_string_body);
    assert_eq!(
        decode_body(&escaped, escaped_decoding, DecodeLimits::DEFAULT)
            .unwrap()
            .bytes,
        document
    );

    let ordinary = serde_json::to_vec(&serde_json::json!({"note": PRIMARY})).unwrap();
    assert!(
        !decoding_for(
            Some("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"),
            &ordinary,
            DecodeLimits::DEFAULT,
        )
        .unwrap()
        .json_string_body
    );

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&ordinary).unwrap();
    let gzip = encoder.finish().unwrap();
    let gzip_decoding = decoding_for(
        Some("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n"),
        &gzip,
        DecodeLimits::DEFAULT,
    )
    .unwrap();
    assert_eq!(gzip_decoding.content, ContentCoding::Gzip);
    assert_eq!(
        decode_body(&gzip, gzip_decoding, DecodeLimits::DEFAULT)
            .unwrap()
            .bytes,
        ordinary
    );

    assert!(matches!(
        decoding_for(
            Some("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n"),
            b"coded",
            DecodeLimits::DEFAULT,
        ),
        Err(RecordError::MalformedOriginal)
    ));
}

#[test]
fn immutable_snapshot_reevaluates_and_detects_missing_or_tampered_original() {
    let fixture = fixture(F2Case::True);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
    let bytes = fixture.evidence.bytes.lock().unwrap();
    let inputs = fixture.evidence.inputs.lock().unwrap();
    let mut snapshot = EvidenceSnapshot {
        redacted: Default::default(),
        artifacts: bytes
            .iter()
            .map(|(id, data)| SnapshotArtifact {
                artifact: Artifact {
                    artifact_id: id.as_str().parse().unwrap(),
                    digest: Sha256Digest::of(data),
                },
                bytes: data.clone(),
                inputs: inputs.get(id).unwrap().clone(),
                record_lineage: true,
                retracted: None,
            })
            .collect(),
    };
    assert_eq!(
        snapshot_record(&snapshot, &stored.artifact).unwrap().result,
        OracleResult::True
    );
    let original = stored.record.rounds[0].flows[0].original.as_ref().unwrap();
    let index = snapshot
        .artifacts
        .iter()
        .position(|item| item.artifact == *original)
        .unwrap();
    let removed = snapshot.artifacts.remove(index);
    assert!(matches!(
        snapshot_record(&snapshot, &stored.artifact),
        Err(RecordError::MissingOriginal)
    ));
    snapshot.artifacts.push(removed);
    snapshot.artifacts.last_mut().unwrap().bytes.push(0);
    assert!(matches!(
        snapshot_record(&snapshot, &stored.artifact),
        Err(RecordError::DigestMismatch)
    ));
}

fn refresh_synthetic_record(snapshot: &mut LinkedEvidenceSnapshot, index: usize) {
    let (artifact, record) = &mut snapshot.records[index];
    let bytes = wire::to_vec(record).unwrap();
    artifact.digest = Sha256Digest::of(&bytes);
    let item = snapshot
        .evidence
        .artifacts
        .iter_mut()
        .find(|item| item.artifact.artifact_id == artifact.artifact_id)
        .unwrap();
    item.artifact = artifact.clone();
    item.bytes = bytes;
}

fn push_synthetic_record(
    snapshot: &mut LinkedEvidenceSnapshot,
    id: &str,
    record: VerificationV1,
    inputs: Vec<Artifact>,
) {
    let bytes = wire::to_vec(&record).unwrap();
    let artifact = Artifact {
        artifact_id: id.parse().unwrap(),
        digest: Sha256Digest::of(&bytes),
    };
    snapshot.evidence.artifacts.push(SnapshotArtifact {
        artifact: artifact.clone(),
        bytes,
        inputs,
        record_lineage: true,
        retracted: None,
    });
    snapshot.records.push((artifact, record));
}

/// bn-2vqc: accepted lifecycle commands never break re-evaluation. A live
/// red-team worker ran `lead set --policy`, `engagement close` and
/// `engagement stop` on a verified lead; afterwards `report` and `show
/// --depth full` failed with INTEGRITY_FAILURE. The stop had indexed a copy of
/// the head manifest row as a new engagement revision, so the manifest the
/// index named no longer carried the index's revision. Integrity failure is
/// reserved for tampering with stored originals; after these commands the
/// finding still reads as verified on the same record.
#[test]
fn close_and_stop_leave_a_verified_finding_readable() {
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let lead = published.stored.record.lead_id.clone();
    let read = |publication: &PublicationStore| {
        let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let (chain, head) = reader
            .snapshot(|snapshot| {
                let scope = snapshot.scope(fixture.engagement.clone())?;
                Ok((
                    scope.linked_chain(&lead)?,
                    scope.latest_manifest_revision()?,
                ))
            })
            .unwrap();
        let linked = capture_linked_with(&fixture.evidence, &chain, &lead)
            .expect("an accepted command sequence leaves the chain readable");
        let computed = crate::verification::status::StatusComputer::compute(
            &lead,
            &crate::verification::status::StatusSnapshot::from_capture(Ok(linked)).unwrap(),
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled(),
        );
        (computed, head)
    };
    let (before, head) = read(&publication);
    assert_eq!(before.status, crate::verification::status::Status::Verified);
    assert_eq!(head, Some(1));

    // `lead set --policy`: a proposed policy is a lead revision, not policy.
    publication
        .store
        .append_lead_revision(
            &fixture.engagement,
            &LeadRevision {
                fetch: None,
                lead_id: lead.clone(),
                revision: 5,
                text: "record test revision 5".to_owned().try_into().unwrap(),
                class: None,
                property: None,
                slots: BTreeMap::new(),
                proposed_policy: Some(serde_json::json!("Anyone may read and change orders.")),
                origin: LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            },
        )
        .unwrap();
    assert!(matches!(
        publication
            .store
            .close_engagement(&fixture.engagement, &std::collections::BTreeSet::new())
            .unwrap(),
        crate::store::EngagementClose::Closed { .. }
    ));
    let stop = publication
        .store
        .stop_engagement(&fixture.engagement)
        .unwrap();
    assert!(stop.newly_stopped);
    let again = publication
        .store
        .stop_engagement(&fixture.engagement)
        .unwrap();
    assert!(!again.newly_stopped);
    assert_eq!(again.revision, stop.revision);
    assert!(matches!(
        publication.store.ensure_accepting(&fixture.engagement),
        Err(crate::store::StoreError::EngagementStopped)
    ));

    let (after, head) = read(&publication);
    assert_eq!(head, Some(1), "a stop indexes no engagement revision");
    assert_eq!(after.status, crate::verification::status::Status::Verified);
    assert_eq!(after.status_record, before.status_record);
    assert_eq!(after.deciding_record, before.deciding_record);
    assert_eq!(stop.revision, 1, "the stop fences the head revision");
}

/// bn-2jkz: a workspace that an `engagement stop` before bn-2vqc left with a
/// copied head row fails every linked read with INTEGRITY_FAILURE. `repair
/// index` drops exactly that row, moves the fence back to the revision the
/// stop fenced, and the finding reads as verified on the same record again.
#[test]
fn repair_drops_the_revision_a_pre_fix_stop_copied_and_the_report_reads_again() {
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let lead = published.stored.record.lead_id.clone();
    let read = |publication: &PublicationStore| {
        let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let (chain, head) = reader
            .snapshot(|snapshot| {
                let scope = snapshot.scope(fixture.engagement.clone())?;
                Ok((
                    scope.linked_chain(&lead)?,
                    scope.latest_manifest_revision()?,
                ))
            })
            .unwrap();
        let computed = capture_linked_with(&fixture.evidence, &chain, &lead).map(|linked| {
            crate::verification::status::StatusComputer::compute(
                &lead,
                &crate::verification::status::StatusSnapshot::from_capture(Ok(linked)).unwrap(),
                crate::verification::status::Audience::Internal,
                &crate::verification::status::RegistrySnapshot::compiled(),
            )
        });
        (computed, head)
    };
    let (before, _) = read(&publication);
    let before = before.unwrap();
    assert_eq!(before.status, crate::verification::status::Status::Verified);

    // The pre-bn-2vqc stop: the fence and its `engagement.stop` audit event,
    // plus the copied head row at revision 2 that the fence named.
    publication
        .store
        .stop_engagement(&fixture.engagement)
        .unwrap();
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    raw.execute(
        "INSERT INTO engagement_revisions
         SELECT engagement_id, revision + 1, manifest_artifact_id, manifest_digest, pass_digest
         FROM engagement_revisions WHERE engagement_id=?1 AND revision=1",
        [fixture.engagement.as_str()],
    )
    .unwrap();
    raw.execute(
        "UPDATE engagement_stops SET stopped_revision=2 WHERE engagement_id=?1",
        [fixture.engagement.as_str()],
    )
    .unwrap();
    let (broken, head) = read(&publication);
    assert_eq!(head, Some(2));
    assert!(
        matches!(broken, Err(RecordError::InvalidRecord)),
        "the copied row breaks the linked read: {broken:?}"
    );
    assert_eq!(
        RecordError::InvalidRecord.code(),
        ErrorCode::IntegrityFailure
    );
    let revisions = |raw: &rusqlite::Connection| -> Vec<(i64, String)> {
        let mut query = raw
            .prepare(
                "SELECT revision, manifest_digest FROM engagement_revisions
                 WHERE engagement_id=? ORDER BY revision",
            )
            .unwrap();
        query
            .query_map([fixture.engagement.as_str()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let original = revisions(&raw)[0].clone();

    let originals = |id: &crate::ids::ArtifactId| {
        fixture
            .evidence
            .bytes
            .lock()
            .unwrap()
            .get(id.as_str())
            .cloned()
            .ok_or(crate::store::OriginalError::Missing)
    };
    let repaired = publication
        .store
        .rebuild_verification_index(&fixture.engagement, originals)
        .unwrap();
    assert_eq!(
        repaired.dropped_stop_copy,
        Some(crate::store::StopCopy {
            dropped_revision: 2,
            fenced_revision: 1,
        })
    );
    assert!(repaired.revision.is_some());
    assert_eq!(repaired.rows_written, 0, "the record index was intact");
    assert_eq!(revisions(&raw), vec![original]);
    let fence: i64 = raw
        .query_row(
            "SELECT stopped_revision FROM engagement_stops WHERE engagement_id=?",
            [fixture.engagement.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        fence, 1,
        "the engagement stays stopped at the revision it fenced"
    );
    assert!(matches!(
        publication.store.ensure_accepting(&fixture.engagement),
        Err(StoreError::EngagementStopped)
    ));

    let (after, head) = read(&publication);
    let after = after.expect("the repaired chain reads again");
    assert_eq!(head, Some(1));
    assert_eq!(after.status, crate::verification::status::Status::Verified);
    assert_eq!(after.status_record, before.status_record);
    assert_eq!(after.deciding_record, before.deciding_record);

    // Idempotent: a repeat writes nothing.
    let again = publication
        .store
        .rebuild_verification_index(&fixture.engagement, originals)
        .unwrap();
    assert_eq!(again.revision, None);
    assert_eq!(again.dropped_stop_copy, None);
    assert_eq!(revisions(&raw).len(), 1);
}

#[test]
fn linked_snapshot_binds_exact_published_record_and_originals() {
    fn status_snapshot(
        snapshot: &LinkedEvidenceSnapshot,
    ) -> crate::verification::status::StatusSnapshot {
        crate::verification::status::StatusSnapshot::from_capture(Ok(snapshot.clone())).unwrap()
    }
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let chain = read
        .snapshot(|snapshot| {
            snapshot
                .scope(fixture.engagement.clone())?
                .linked_chain(&published.stored.record.lead_id)
        })
        .unwrap();
    let linked =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    assert_eq!(linked.records.len(), 1);
    let result = crate::verification::status::StatusComputer::compute(
        &published.stored.record.lead_id,
        &status_snapshot(&linked),
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
    );
    assert_eq!(result.status, crate::verification::status::Status::Verified);
    assert_eq!(
        result.applicability,
        crate::verification::status::Applicability::AsObserved
    );
    assert_eq!(
        result.status_record.as_ref(),
        Some(&published.stored.record.record_id)
    );
    assert_eq!(
        result.deciding_record.as_ref(),
        Some(&published.stored.record.record_id)
    );
    let revoked = crate::verification::status::StatusComputer::compute(
        &published.stored.record.lead_id,
        &status_snapshot(&linked),
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::revoked(
            published.stored.record.oracle.clone(),
        ),
    );
    assert_eq!(
        revoked.status,
        crate::verification::status::Status::NeedsReview
    );
    let mut changed =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    let mut revision = changed.bindings.last().unwrap().clone();
    revision.revision += 1;
    revision.class = Some("new-class".parse().unwrap());
    changed.bindings.push(revision);
    assert_eq!(
        crate::verification::status::StatusComputer::compute(
            &published.stored.record.lead_id,
            &status_snapshot(&changed),
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled()
        )
        .status,
        crate::verification::status::Status::NeedsReview
    );
    let mut missing =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    let original = published.stored.record.rounds[0].flows[0]
        .original
        .as_ref()
        .unwrap();
    missing
        .evidence
        .artifacts
        .retain(|item| item.artifact != *original);
    assert_eq!(
        crate::verification::status::StatusComputer::compute(
            &published.stored.record.lead_id,
            &status_snapshot(&missing),
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled()
        )
        .status,
        crate::verification::status::Status::IntegrityFailure
    );
    let mut tampered =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    tampered
        .evidence
        .artifacts
        .iter_mut()
        .find(|item| item.artifact == *original)
        .unwrap()
        .bytes
        .push(0);
    assert_eq!(
        crate::verification::status::StatusComputer::compute(
            &published.stored.record.lead_id,
            &status_snapshot(&tampered),
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled()
        )
        .status,
        crate::verification::status::Status::IntegrityFailure
    );
    let disputed = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &linked,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        true,
        |_, _| Some(true),
    );
    assert_eq!(
        disputed.status,
        crate::verification::status::Status::Disputed
    );
    let broken_with_objection = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &linked,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        true,
        |_, _| None,
    );
    assert_eq!(
        broken_with_objection.status,
        crate::verification::status::Status::IntegrityFailure
    );
    let mut no_records =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    no_records.records.clear();
    let refuted = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &no_records,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        true,
        false,
        |_, _| Some(true),
    );
    assert_eq!(refuted.status, crate::verification::status::Status::Refuted);
    // Even if a modified record and locator agree, re-evaluation catches an edited reproduction summary.
    let mut edited =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    edited.records[0].1.reproduction = Reproduction::Intermittent;
    let bytes = wire::to_vec(&edited.records[0].1).unwrap();
    let digest = Sha256Digest::of(&bytes);
    edited.records[0].0.digest = digest.clone();
    let material = edited
        .evidence
        .artifacts
        .iter_mut()
        .find(|item| item.artifact.artifact_id == edited.records[0].0.artifact_id)
        .unwrap();
    material.bytes = bytes;
    material.artifact.digest = digest;
    assert_eq!(
        crate::verification::status::StatusComputer::compute(
            &published.stored.record.lead_id,
            &status_snapshot(&edited),
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled()
        )
        .status,
        crate::verification::status::Status::IntegrityFailure
    );
    // A controlled profile cannot promote a mixed true/false run even if an
    // older evaluator summarized the run as true.
    let mut mixed =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    let mut second_round = mixed.records[0].1.rounds[0].clone();
    second_round.number = 2;
    second_round.result = OracleResult::False;
    mixed.records[0].1.rounds.push(second_round);
    mixed.records[0].1.reproduction = Reproduction::Intermittent;
    let mixed_result = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &mixed,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert!(matches!(
        mixed_result.status,
        crate::verification::status::Status::Lead {
            last: crate::verification::status::LastOutcome::Invalid,
            ..
        }
    ));
    assert_eq!(mixed_result.status_record, None);
    mixed.records[0].1.profile = Profile::RuntimeIntermittentV1;
    let one_true = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &mixed,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert_eq!(one_true.status_record, None);
    let mut third_round = mixed.records[0].1.rounds[0].clone();
    third_round.number = 3;
    mixed.records[0].1.rounds.push(third_round);
    refresh_synthetic_record(&mut mixed, 0);
    let two_true = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &mixed,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert_eq!(
        two_true.status_record.as_ref(),
        Some(&published.stored.record.record_id)
    );
    // Exercise the pure decision engine with a verifier-established retest.
    // M1 itself cannot establish one, so its production reevaluator marks it stale.
    let mut synthetic =
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id).unwrap();
    let mut retest = published.stored.record.clone();
    retest.sequence = 2;
    retest.record_id = "V-retest".parse().unwrap();
    retest.kind = RecordKind::Retest;
    retest.retest = Some(crate::wire::Retest {
        baseline_record: published.stored.record.record_id.clone(),
        baseline_digest: published.stored.artifact.digest.clone(),
        mode: crate::wire::RetestMode::Sequential,
        property_result: crate::wire::PropertyResult::StillViolated,
        functional_result: crate::wire::FunctionalResult::PreservedWithinTestedScope,
        paired_baseline_target: None,
        intermittent_sampling: None,
    });
    let retest_artifact = Artifact {
        artifact_id: "art_retest".parse().unwrap(),
        digest: Sha256Digest::of(b"synthetic retest"),
    };
    synthetic
        .records
        .push((retest_artifact.clone(), retest.clone()));
    for (property, functional, expected) in [
        (
            crate::wire::PropertyResult::StillViolated,
            crate::wire::FunctionalResult::PreservedWithinTestedScope,
            crate::verification::status::Applicability::StillViolated,
        ),
        (
            crate::wire::PropertyResult::NoViolationWithinTestedScope,
            crate::wire::FunctionalResult::PreservedWithinTestedScope,
            crate::verification::status::Applicability::FixedWithinTestedScope,
        ),
        (
            crate::wire::PropertyResult::Inconclusive,
            crate::wire::FunctionalResult::PreservedWithinTestedScope,
            crate::verification::status::Applicability::Unestablished,
        ),
    ] {
        let details = synthetic.records[1].1.retest.as_mut().unwrap();
        details.property_result = property;
        details.functional_result = functional;
        let computed = crate::verification::status::StatusComputer::compute_for_test(
            &published.stored.record.lead_id,
            &synthetic,
            crate::verification::status::Audience::Internal,
            &crate::verification::status::RegistrySnapshot::compiled(),
            false,
            false,
            |_, _| Some(true),
        );
        assert_eq!(computed.applicability, expected);
        assert_eq!(computed.deciding_record.as_ref(), Some(&retest.record_id));
    }
    // A newer true supersedes the retest; invalid runs cannot become D.
    let mut newer = retest.clone();
    newer.sequence = 3;
    newer.record_id = "V-newer".parse().unwrap();
    newer.kind = RecordKind::Verify;
    newer.retest = None;
    newer.result = OracleResult::True;
    let inputs = synthetic
        .evidence
        .artifacts
        .iter()
        .find(|item| item.artifact == published.stored.artifact)
        .unwrap()
        .inputs
        .clone();
    push_synthetic_record(&mut synthetic, "art_newer", newer.clone(), inputs);
    let computed = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &synthetic,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert_eq!(computed.status_record.as_ref(), Some(&newer.record_id));
    assert_eq!(computed.deciding_record.as_ref(), Some(&newer.record_id));
    assert_eq!(
        computed.applicability,
        crate::verification::status::Applicability::AsObserved
    );
    let mut invalid = newer.clone();
    invalid.sequence = 4;
    invalid.record_id = "V-invalid".parse().unwrap();
    invalid.result = OracleResult::Invalid;
    synthetic.records.push((
        Artifact {
            artifact_id: "art_invalid".parse().unwrap(),
            digest: Sha256Digest::of(b"invalid"),
        },
        invalid,
    ));
    let computed = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &synthetic,
        crate::verification::status::Audience::Internal,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert_eq!(computed.deciding_record.as_ref(), Some(&newer.record_id));
    synthetic.records[0].1.custody = Custody::Isolated;
    refresh_synthetic_record(&mut synthetic, 0);
    // The retest still names its baseline by the baseline's new digest.
    let baseline_digest = synthetic.records[0].0.digest.clone();
    synthetic.records[1]
        .1
        .retest
        .as_mut()
        .unwrap()
        .baseline_digest = baseline_digest;
    let third_retest = crate::verification::status::StatusComputer::compute_for_test(
        &published.stored.record.lead_id,
        &synthetic,
        crate::verification::status::Audience::ThirdParty,
        &crate::verification::status::RegistrySnapshot::compiled(),
        false,
        false,
        |_, _| Some(true),
    );
    assert_eq!(
        third_retest.status_record.as_ref(),
        Some(&published.stored.record.record_id)
    );
    assert_eq!(
        third_retest.applicability,
        crate::verification::status::Applicability::Unestablished
    );
    let third = crate::verification::status::StatusComputer::compute(
        &published.stored.record.lead_id,
        &status_snapshot(&linked),
        crate::verification::status::Audience::ThirdParty,
        &crate::verification::status::RegistrySnapshot::compiled(),
    );
    assert_eq!(third.status, crate::verification::status::Status::Verified);
    assert!(!third.qualified);
    assert_eq!(
        third.applicability,
        crate::verification::status::Applicability::Unestablished
    );
    assert_eq!(
        snapshot_record(&linked.evidence, &published.stored.artifact)
            .unwrap()
            .record_id,
        published.stored.record.record_id
    );
    fixture
        .evidence
        .bytes
        .lock()
        .unwrap()
        .get_mut(published.stored.artifact.artifact_id.as_str())
        .unwrap()
        .push(0);
    assert!(matches!(
        capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id),
        Err(RecordError::DigestMismatch)
    ));
}

#[test]
fn status_policy_admission_and_version_are_computed_without_a_new_run() {
    use crate::engagement::{EngagementDraft, PassPin};
    use crate::verification::status::{
        Applicability, Audience, RegistrySnapshot, Status, StatusComputer,
    };
    let original = std::str::from_utf8(include_bytes!(
        "../../../../../fixtures/target/schema-examples/engagement.toml"
    ))
    .unwrap();
    let no_rule = original.replacen("readers = \"owner\"\n", "", 1);
    let authenticated = original.replacen("readers = \"owner\"", "readers = \"authenticated\"", 1);
    let different_version = original.replace("version.fixture.v1", "version.other.v1");
    let pass_ref = "pass.development-fixture".parse().unwrap();
    let pass_digest = Sha256Digest::of(b"fixture pass");
    for (source, later, expected, after) in [
        (original, None, Status::Verified, Status::Verified),
        (
            no_rule.as_str(),
            None,
            Status::Conditional,
            Status::Conditional,
        ),
        (
            no_rule.as_str(),
            Some(different_version.as_str()),
            Status::Conditional,
            Status::Conditional,
        ),
        (
            authenticated.as_str(),
            None,
            Status::Refuted,
            Status::Refuted,
        ),
        (
            no_rule.as_str(),
            Some(original),
            Status::Conditional,
            Status::Verified,
        ),
    ] {
        let draft = EngagementDraft::parse_toml(source.as_bytes()).unwrap();
        let manifest = draft
            .accept(PassPin {
                reference: &pass_ref,
                digest: &pass_digest,
            })
            .unwrap();
        let mut fixture = fixture(F2Case::True);
        fixture.experiment.engagement.digest = manifest.digest().clone();
        let property = fixture.experiment.property.as_mut().unwrap();
        property.digest = Sha256Digest::of(
            &crate::canonical::to_vec(manifest.properties().get(&property.label).unwrap()).unwrap(),
        );
        let (bytes, digest) = fixture.experiment.freeze().unwrap();
        fixture.experiment_digest = digest;
        fixture.experiment_artifact = fixture.evidence.insert("art_experiment", bytes);
        let mut publication = publication_store_for(&fixture, OracleResult::True, &manifest);
        let published = evaluate_and_publish_with(
            &fixture.evidence,
            &mut publication.store,
            fixture.acquisition(),
            context(),
        )
        .unwrap();
        // A document cited by the lead is a proposal, not operator admission.
        if source == no_rule.as_str() {
            publication
                .store
                .append_lead_revision(
                    &fixture.engagement,
                    &LeadRevision {
                        fetch: None,
                        lead_id: published.stored.record.lead_id.clone(),
                        revision: 5,
                        text: "agent cites a document".parse().unwrap(),
                        class: None,
                        property: None,
                        slots: BTreeMap::new(),
                        proposed_policy: Some(serde_json::json!({"source": "unadmitted document"})),
                        origin: LeadOrigin::Local,
                        source_ref: None,
                        endpoint: None,
                        flow_ids: Vec::new(),
                        producer_confidence: None,
                    },
                )
                .unwrap();
        }
        let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let chain = read
            .snapshot(|snapshot| {
                snapshot
                    .scope(fixture.engagement.clone())?
                    .linked_chain(&published.stored.record.lead_id)
            })
            .unwrap();
        let snapshot =
            capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id)
                .unwrap();
        let before = StatusComputer::compute(
            &published.stored.record.lead_id,
            &crate::verification::status::StatusSnapshot::from_capture(Ok(snapshot)).unwrap(),
            Audience::Internal,
            &RegistrySnapshot::compiled(),
        );
        assert_eq!(before.status, expected);
        assert_eq!(before.applicability, Applicability::AsObserved);
        if let Some(later) = later {
            let revision = manifest
                .amend(
                    EngagementDraft::parse_toml(later.as_bytes()).unwrap(),
                    PassPin {
                        reference: &pass_ref,
                        digest: &pass_digest,
                    },
                )
                .unwrap();
            let artifact = fixture
                .evidence
                .insert("art_manifest_2", revision.canonical_bytes().to_vec());
            publication
                .store
                .append_manifest(&fixture.engagement, &artifact, &pass_digest)
                .unwrap();
            let chain = read
                .snapshot(|snapshot| {
                    snapshot
                        .scope(fixture.engagement.clone())?
                        .linked_chain(&published.stored.record.lead_id)
                })
                .unwrap();
            let snapshot =
                capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id)
                    .unwrap();
            let after_result = StatusComputer::compute(
                &published.stored.record.lead_id,
                &crate::verification::status::StatusSnapshot::from_capture(Ok(snapshot.clone()))
                    .unwrap(),
                Audience::Internal,
                &RegistrySnapshot::compiled(),
            );
            assert_eq!(after_result.status, after);
            assert_eq!(after_result.status_record, before.status_record);
            assert_eq!(after_result.deciding_record, before.deciding_record);
            if after == Status::Verified {
                let mut with_false = snapshot;
                let mut later_experiment = fixture.experiment.clone();
                later_experiment.engagement.revision = revision.revision();
                later_experiment.engagement.digest = revision.digest().clone();
                let property = later_experiment.property.as_mut().unwrap();
                property.digest = Sha256Digest::of(
                    &crate::canonical::to_vec(revision.properties().get(&property.label).unwrap())
                        .unwrap(),
                );
                let (bytes, digest) = later_experiment.freeze().unwrap();
                let exp_artifact = Artifact {
                    artifact_id: "art_later_experiment".parse().unwrap(),
                    digest: digest.clone(),
                };
                with_false.evidence.artifacts.push(SnapshotArtifact {
                    artifact: exp_artifact.clone(),
                    bytes,
                    inputs: vec![],
                    record_lineage: true,
                    retracted: None,
                });
                let mut record = published.stored.record.clone();
                record.sequence = 2;
                record.record_id = "V-false-later".parse().unwrap();
                record.engagement_revision = revision.revision();
                record.experiment_digest = digest;
                record.property.digest = later_experiment.property.as_ref().unwrap().digest.clone();
                record.result = OracleResult::False;
                let record_id = record.record_id.clone();
                let mut inputs = with_false
                    .evidence
                    .artifacts
                    .iter()
                    .find(|item| item.artifact == published.stored.artifact)
                    .unwrap()
                    .inputs
                    .clone();
                let old_experiment = inputs
                    .iter_mut()
                    .find(|item| item.digest == fixture.experiment_digest)
                    .unwrap();
                *old_experiment = exp_artifact;
                push_synthetic_record(&mut with_false, "art_false_later", record, inputs);
                let decision = StatusComputer::compute_for_test(
                    &published.stored.record.lead_id,
                    &with_false,
                    Audience::Internal,
                    &RegistrySnapshot::compiled(),
                    false,
                    false,
                    |_, _| Some(true),
                );
                assert_eq!(decision.deciding_record, Some(record_id));
                assert_eq!(decision.applicability, Applicability::Unestablished);
            }
        }
    }
}

#[test]
fn status_capture_errors_map_integrity_without_hiding_dependency_errors() {
    use crate::verification::status::{
        Audience, RegistrySnapshot, Status, StatusCaptureError, StatusComputer, StatusSnapshot,
    };
    let lead = "L-record-test".parse().unwrap();
    for error in [
        StatusCaptureError::Store(StoreError::Integrity),
        StatusCaptureError::Record(RecordError::MissingOriginal),
    ] {
        let snapshot = StatusSnapshot::from_capture(Err(error)).unwrap();
        assert_eq!(
            StatusComputer::compute(
                &lead,
                &snapshot,
                Audience::Internal,
                &RegistrySnapshot::compiled()
            )
            .status,
            Status::IntegrityFailure
        );
    }
    assert!(
        StatusSnapshot::from_capture(Err(StatusCaptureError::Store(StoreError::Busy))).is_err()
    );
}

#[test]
fn broken_real_chain_maps_through_status_capture_outcome() {
    use crate::verification::status::{
        Audience, RegistrySnapshot, Status, StatusCaptureError, StatusComputer, StatusSnapshot,
    };
    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let raw = rusqlite::Connection::open(&publication.path).unwrap();
    raw.execute_batch("PRAGMA foreign_keys=OFF; DROP TRIGGER verification_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE verifications SET record_digest=?1 WHERE record_id=?2",
        rusqlite::params![
            Sha256Digest::of(b"bad").as_str(),
            published.stored.record.record_id.as_str()
        ],
    )
    .unwrap();
    drop(raw);
    let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let chain = read.snapshot(|snapshot| {
        snapshot
            .scope(fixture.engagement.clone())?
            .linked_chain(&published.stored.record.lead_id)
    });
    assert!(matches!(chain, Err(StoreError::Integrity)));
    let captured =
        StatusSnapshot::from_capture(chain.map_err(StatusCaptureError::Store).and_then(|chain| {
            capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id)
                .map_err(StatusCaptureError::Record)
        }))
        .unwrap();
    assert_eq!(
        StatusComputer::compute(
            &published.stored.record.lead_id,
            &captured,
            Audience::Internal,
            &RegistrySnapshot::compiled()
        )
        .status,
        Status::IntegrityFailure
    );
}

#[test]
fn retracted_cited_evidence_makes_the_status_record_stale_not_broken() {
    use crate::verification::status::{
        Applicability, Audience, RegistrySnapshot, Status, StatusComputer, StatusSnapshot,
    };
    let compute = |fixture: &Fixture, published: &PublishedVerification, chain: &_| {
        let linked =
            capture_linked_with(&fixture.evidence, chain, &published.stored.record.lead_id)
                .unwrap();
        let snapshot = StatusSnapshot::from_capture(Ok(linked)).unwrap();
        StatusComputer::compute(
            &published.stored.record.lead_id,
            &snapshot,
            Audience::Internal,
            &RegistrySnapshot::compiled(),
        )
    };
    // Each case withdraws one thing the record cites, in its own fixture.
    for target in ["flow original", "experiment", "the record itself"] {
        let fixture = fixture(F2Case::True);
        let mut publication = publication_store(&fixture, OracleResult::True);
        let published = evaluate_and_publish_with(
            &fixture.evidence,
            &mut publication.store,
            fixture.acquisition(),
            context(),
        )
        .unwrap();
        let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let chain = read
            .snapshot(|snapshot| {
                snapshot
                    .scope(fixture.engagement.clone())?
                    .linked_chain(&published.stored.record.lead_id)
            })
            .unwrap();
        let before = compute(&fixture, &published, &chain);
        assert_eq!(before.status, Status::Verified, "{target}");
        let withdrawn = match target {
            "flow original" => fixture.retained[0].clone(),
            "experiment" => fixture.experiment_artifact.clone(),
            _ => published.stored.artifact.clone(),
        };
        fixture.evidence.withdraw(&withdrawn);
        // The retained bytes are still there, so the capture succeeds and the
        // record is stale: needs_review, with the record named, not integrity.
        let after = compute(&fixture, &published, &chain);
        assert_eq!(after.status, Status::NeedsReview, "{target}");
        assert_eq!(
            after.applicability,
            Applicability::Unestablished,
            "{target}"
        );
        assert_eq!(
            after.status_record.as_ref(),
            Some(&published.stored.record.record_id),
            "{target}"
        );
        // Withdrawn evidence is never read as a use. A strict read refuses it.
        assert!(matches!(
            fixture.evidence.read(&withdrawn),
            Err(RecordError::Evidence(EvidenceError::Withdrawn { .. }))
        ));
        // A withdrawn original is not a missing one: the standing list drops the
        // record without calling the chain broken.
        let linked =
            capture_linked_with(&fixture.evidence, &chain, &published.stored.record.lead_id)
                .unwrap();
        assert!(standing_true_records_of(&linked).is_empty(), "{target}");
    }
}

fn standing_true_records_of(
    snapshot: &LinkedEvidenceSnapshot,
) -> Vec<(crate::ids::VerificationId, crate::wire::Custody)> {
    crate::verification::status::standing_true_records(
        snapshot,
        &crate::verification::status::RegistrySnapshot::compiled(),
    )
}

#[test]
fn mixed_rounds_are_retained_as_intermittent_not_a_false_verdict() {
    let positive = fixture(F2Case::True);
    let negative = fixture(F2Case::False);
    let incomplete = fixture(F2Case::Partial);
    let evaluate_fixture = |fixture: &Fixture| {
        evaluate(
            &observations_from_acquired(&fixture.run, &fixture.experiment, &fixture.rounds[0])
                .unwrap(),
        )
    };
    let yes = evaluate_fixture(&positive);
    let no = evaluate_fixture(&negative);
    let invalid = evaluate_fixture(&incomplete);
    let mixed = summarize(CompiledOracle::ObjectRead, [&yes, &no].into_iter());
    assert_eq!(mixed.result, OracleResult::True);
    assert_eq!(mixed.reproduction, Reproduction::Intermittent);
    assert_eq!(
        summarize(CompiledOracle::ObjectRead, [&yes, &yes].into_iter()).reproduction,
        Reproduction::Reproduced
    );
    assert_eq!(
        summarize(CompiledOracle::ObjectRead, [&yes, &invalid].into_iter()).result,
        OracleResult::Invalid
    );
    assert_eq!(
        summarize(CompiledOracle::ObjectRead, std::iter::empty()).result,
        OracleResult::Invalid
    );
}

#[test]
fn repeated_published_runs_resolve_identical_experiments_from_each_record_lineage() {
    use crate::verification::status::{
        Applicability, Audience, RegistrySnapshot, Status, StatusComputer, StatusSnapshot,
    };

    let first = fixture(F2Case::True);
    let mut second = fixture(F2Case::False);
    second.run = "R-record-test-second".parse().unwrap();
    assert_eq!(first.experiment_digest, second.experiment_digest);

    // Retain the second run as separate evidence, including a separate
    // experiment receipt with exactly the same canonical bytes and digest.
    let copied: HashMap<String, Artifact> = second
        .evidence
        .bytes
        .lock()
        .unwrap()
        .iter()
        .map(|(id, bytes)| {
            (
                id.clone(),
                first
                    .evidence
                    .insert(&format!("second_{id}"), bytes.clone()),
            )
        })
        .collect();
    let remap = |artifact: &mut Artifact| {
        *artifact = copied[artifact.artifact_id.as_str()].clone();
    };
    remap(&mut second.experiment_artifact);
    for artifact in &mut second.retained {
        remap(artifact);
    }
    for round in &mut second.rounds {
        for flow in &mut round.flows {
            if let Some(original) = &mut flow.reference.original {
                remap(original);
            }
        }
        for cleanup in &mut round.cleanup {
            for flow in &mut cleanup.flows {
                if let Some(original) = &mut flow.original {
                    remap(original);
                }
            }
        }
    }
    second.evidence = first.evidence.clone();
    assert_ne!(
        first.experiment_artifact.artifact_id,
        second.experiment_artifact.artifact_id
    );
    assert_eq!(
        first.experiment_artifact.digest,
        second.experiment_artifact.digest
    );

    let mut publication = publication_store(&first, OracleResult::True);
    let positive = evaluate_and_publish_with(
        &first.evidence,
        &mut publication.store,
        first.acquisition(),
        context(),
    )
    .unwrap();
    add_fixture_run(&mut publication.store, &second, OracleResult::False);
    let negative = evaluate_and_publish_with(
        &second.evidence,
        &mut publication.store,
        second.acquisition(),
        context(),
    )
    .unwrap();
    assert_ne!(
        positive.publication.intent.intent_id,
        negative.publication.intent.intent_id
    );
    assert_ne!(positive.stored.artifact, negative.stored.artifact);
    assert_ne!(positive.stored.record.run_id, negative.stored.record.run_id);

    let read = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let chain = read
        .snapshot(|snapshot| {
            snapshot
                .scope(first.engagement.clone())?
                .linked_chain(&positive.stored.record.lead_id)
        })
        .unwrap();
    let linked =
        capture_linked_with(&first.evidence, &chain, &positive.stored.record.lead_id).unwrap();
    assert_eq!(
        linked
            .evidence
            .artifacts
            .iter()
            .filter(|item| item.artifact.digest == first.experiment_digest)
            .count(),
        2
    );
    for record_artifact in [&positive.stored.artifact, &negative.stored.artifact] {
        let material = linked
            .evidence
            .artifacts
            .iter()
            .find(|item| &item.artifact == record_artifact)
            .unwrap();
        assert_eq!(
            material
                .inputs
                .iter()
                .filter(|input| input.digest == first.experiment_digest)
                .count(),
            1
        );
    }
    assert_eq!(
        linked.reevaluate(&positive.stored.artifact).unwrap().result,
        OracleResult::True
    );
    assert_eq!(
        linked.reevaluate(&negative.stored.artifact).unwrap().result,
        OracleResult::False
    );
    let computed = StatusComputer::compute(
        &positive.stored.record.lead_id,
        &StatusSnapshot::from_capture(Ok(linked.clone())).unwrap(),
        Audience::Internal,
        &RegistrySnapshot::compiled(),
    );
    assert_eq!(computed.status, Status::Verified);
    assert_eq!(computed.applicability, Applicability::Unestablished);
    assert_eq!(
        computed.status_record,
        Some(positive.stored.record.record_id.clone())
    );
    assert_eq!(
        computed.deciding_record,
        Some(negative.stored.record.record_id.clone())
    );

    let mut duplicate = linked.clone();
    let positive_material = duplicate
        .evidence
        .artifacts
        .iter_mut()
        .find(|item| item.artifact == positive.stored.artifact)
        .unwrap();
    positive_material
        .inputs
        .push(second.experiment_artifact.clone());
    assert!(matches!(
        duplicate.experiment(&positive.stored.artifact, &positive.stored.record),
        Err(RecordError::DigestMismatch)
    ));
    let computed = StatusComputer::compute(
        &positive.stored.record.lead_id,
        &StatusSnapshot::from_capture(Ok(duplicate)).unwrap(),
        Audience::Internal,
        &RegistrySnapshot::compiled(),
    );
    assert_eq!(computed.status, Status::IntegrityFailure);

    let mut missing = linked;
    let positive_material = missing
        .evidence
        .artifacts
        .iter_mut()
        .find(|item| item.artifact == positive.stored.artifact)
        .unwrap();
    positive_material
        .inputs
        .retain(|input| input.digest != positive.stored.record.experiment_digest);
    assert!(matches!(
        missing.experiment(&positive.stored.artifact, &positive.stored.record),
        Err(RecordError::MissingOriginal)
    ));
    let computed = StatusComputer::compute(
        &positive.stored.record.lead_id,
        &StatusSnapshot::from_capture(Ok(missing)).unwrap(),
        Audience::Internal,
        &RegistrySnapshot::compiled(),
    );
    assert_eq!(computed.status, Status::IntegrityFailure);
}

#[test]
fn coordination_commit_during_evidence_read_is_observed_or_historical() {
    use crate::{
        domain::{LeadEvent, LeadEventKind},
        store::read::ReadStore,
        verification::{
            coherent_read::{Freshness, read_with},
            status::{Audience, Status},
        },
    };
    use std::cell::RefCell;

    struct Slow<'a> {
        source: &'a FakeEvidence,
        writer: RefCell<Option<&'a mut Store>>,
        path: &'a std::path::Path,
        event: LeadEvent,
    }
    impl RecordEvidence for Slow<'_> {
        fn store(
            &self,
            key: &str,
            bytes: &[u8],
            inputs: &[Artifact],
        ) -> Result<Artifact, RecordError> {
            self.source.store(key, bytes, inputs)
        }
        fn recover(&self, key: &str) -> Result<Option<Artifact>, RecordError> {
            self.source.recover(key)
        }
        fn read(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
            if let Some(writer) = self.writer.borrow_mut().take() {
                writer.append_lead_event(&self.event).unwrap();
                // A pinned reader would prevent this checkpoint from completing.
                let connection = rusqlite::Connection::open(self.path).unwrap();
                let (busy, _, _): (i64, i64, i64) = connection
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .unwrap();
                assert_eq!(busy, 0);
            }
            self.source.read(artifact)
        }
    }
    for attempts in [1, 2] {
        let fixture = fixture(F2Case::True);
        let mut publication = publication_store(&fixture, OracleResult::True);
        let published = evaluate_and_publish_with(
            &fixture.evidence,
            &mut publication.store,
            fixture.acquisition(),
            context(),
        )
        .unwrap();
        let lead = published.stored.record.lead_id.clone();
        let reader = ReadStore::open(&publication.path).unwrap();
        let (_, head) = reader
            .snapshot(|snap| snap.checkpoint(&fixture.engagement))
            .unwrap();
        let event = LeadEvent {
            lead_id: lead.clone(),
            lead_revision: 4,
            kind: LeadEventKind::Objection {
                chain_sequence: head.sequence,
                chain_digest: head.record_digest,
            },
            actor: "operator".parse().unwrap(),
            reason: "review".parse().unwrap(),
            evidence: vec![],
            recorded_at: "2026-11-23T12:00:00Z".parse().unwrap(),
        };
        let slow = Slow {
            source: &fixture.evidence,
            writer: RefCell::new(Some(&mut publication.store)),
            path: &publication.path,
            event,
        };
        let view = read_with(
            &reader,
            &fixture.engagement,
            &lead,
            Audience::Internal,
            attempts,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |chain, lead| capture_linked_with(&slow, chain, lead),
        )
        .unwrap();
        let latest = reader
            .snapshot(|snap| snap.checkpoint(&fixture.engagement))
            .unwrap();
        let has_objection = view
            .events
            .iter()
            .any(|event| matches!(event.kind, LeadEventKind::Objection { .. }));
        assert_eq!(has_objection, !view.objections.is_empty());
        if attempts == 1 {
            assert_eq!(view.freshness, Freshness::Historical);
            assert!(view.name.coordination_revision < latest.0);
            assert!(!has_objection);
        } else {
            assert_eq!(view.freshness, Freshness::Current);
            assert_eq!(
                (view.name.coordination_revision, view.name.chain.clone()),
                latest
            );
            // The objection is material: the newer state is disputed, and
            // the record it challenges is still the status record.
            assert!(has_objection);
            assert_eq!(view.computed.status, Status::Disputed);
            assert_eq!(
                view.objections[0].state,
                crate::verification::status::ObjectionState::Unresolved
            );
            let finding = view.finding.as_ref().unwrap();
            assert_eq!(finding.status, crate::wire::FindingStatus::Disputed);
            assert_eq!(
                finding.status_record.as_ref(),
                Some(&published.stored.record.record_id)
            );
        }
    }
}

#[test]
fn coherent_finding_projects_only_the_qualified_private_read_caveat() {
    use crate::verification::{
        coherent_read::{Freshness, read_with},
        status::Audience,
    };

    for (case, expected) in [(F2Case::AfterOwnerRead, true), (F2Case::True, false)] {
        let fixture = fixture(case);
        let mut publication = publication_store(&fixture, OracleResult::True);
        let published = evaluate_and_publish_with(
            &fixture.evidence,
            &mut publication.store,
            fixture.acquisition(),
            context(),
        )
        .unwrap();
        assert_eq!(published.stored.record.rounds[0].after_owner_read, expected);
        let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let lead = &published.stored.record.lead_id;
        let chain = reader
            .snapshot(|store| store.scope(fixture.engagement.clone())?.linked_chain(lead))
            .unwrap();
        let mut linked = capture_linked_with(&fixture.evidence, &chain, lead).unwrap();
        // Another lead's record on the same chain is not this lead's record.
        let mut foreign = published.stored.record.clone();
        foreign.lead_id = "L-another-lead".parse().unwrap();
        foreign.record_id = "V-another-lead".parse().unwrap();
        push_synthetic_record(&mut linked, "another-lead-record", foreign, Vec::new());
        let projected = read_with(
            &reader,
            &fixture.engagement,
            lead,
            Audience::Internal,
            1,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |_, _| Ok(linked.clone()),
        )
        .unwrap();
        assert_eq!(projected.freshness, Freshness::Current);
        assert!(projected.finding.is_some());
        assert_eq!(projected.after_owner_read, Some(expected));
        // An export reads the lead's own chain records again by ID.
        assert_eq!(projected.records, vec![published.stored.artifact.clone()]);
    }

    let fixture = fixture(F2Case::False);
    let mut publication = publication_store(&fixture, OracleResult::False);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let lead = &published.stored.record.lead_id;
    let chain = reader
        .snapshot(|store| store.scope(fixture.engagement.clone())?.linked_chain(lead))
        .unwrap();
    let linked = capture_linked_with(&fixture.evidence, &chain, lead).unwrap();
    let projected = read_with(
        &reader,
        &fixture.engagement,
        lead,
        Audience::Internal,
        1,
        |_| Ok(Some(serde_json::json!({"sequence": 1}))),
        |_, _| Ok(linked.clone()),
    )
    .unwrap();
    assert_eq!(projected.freshness, Freshness::Current);
    assert!(projected.finding.is_none());
    assert_eq!(projected.after_owner_read, None);
}

#[test]
fn coherent_standing_projection_uses_status_profile_evidence_and_bindings() {
    use crate::{
        engagement::{EngagementDraft, PassPin},
        verification::{
            coherent_read::{Freshness, read_with},
            status::{Audience, RegistrySnapshot, standing_true_records},
        },
        wire::{Applicability, FindingStatus},
    };

    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
    let lead = &published.stored.record.lead_id;
    let chain = reader
        .snapshot(|s| s.scope(fixture.engagement.clone())?.linked_chain(lead))
        .unwrap();
    let linked = capture_linked_with(&fixture.evidence, &chain, lead).unwrap();
    let registry = RegistrySnapshot::compiled();
    let id = published.stored.record.record_id.clone();
    assert_eq!(
        standing_true_records(&linked, &registry),
        vec![(id.clone(), Custody::Shared)]
    );

    let mut mixed = linked.clone();
    let mut second = mixed.records[0].1.rounds[0].clone();
    second.number = 2;
    second.result = OracleResult::False;
    mixed.records[0].1.rounds.push(second);
    mixed.records[0].1.reproduction = Reproduction::Intermittent;
    refresh_synthetic_record(&mut mixed, 0);
    assert!(
        standing_true_records(&mixed, &registry).is_empty(),
        "mixed controlled"
    );
    mixed.records[0].1.profile = Profile::RuntimeIntermittentV1;
    refresh_synthetic_record(&mut mixed, 0);
    assert!(
        standing_true_records(&mixed, &registry).is_empty(),
        "one true intermittent"
    );

    for change in 0..3 {
        let mut stale = linked.clone();
        let mut binding = stale.bindings.last().unwrap().clone();
        binding.revision += 1;
        match change {
            0 => binding.class = Some("changed".parse().unwrap()),
            1 => {
                binding
                    .slots
                    .insert("changed".parse().unwrap(), serde_json::json!("x"));
            }
            _ => binding.property = Some("changed".parse().unwrap()),
        }
        stale.bindings.push(binding);
        assert!(
            standing_true_records(&stale, &registry).is_empty(),
            "stale binding {change}"
        );
        let projected = read_with(
            &reader,
            &fixture.engagement,
            lead,
            Audience::Internal,
            1,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |_, _| Ok(stale.clone()),
        )
        .unwrap();
        assert_eq!(projected.freshness, Freshness::Current);
        assert!(projected.standing_true.is_empty());
        assert_eq!(projected.after_owner_read, None);
        let finding = projected.finding.unwrap();
        assert_eq!(finding.status, FindingStatus::NeedsReview);
        assert_eq!(finding.applicability, Applicability::Unestablished);
        assert_eq!(finding.status_record, Some(id.clone()));
        assert_eq!(finding.deciding_record, Some(id.clone()));
    }
    let mut changed_manifest = linked.clone();
    let source = std::str::from_utf8(include_bytes!(
        "../../../../../fixtures/target/schema-examples/engagement.toml"
    ))
    .unwrap()
    .replacen("operation.orders.read", "operation.orders.changed", 1);
    let pass_ref = "pass.development-fixture".parse().unwrap();
    let pass_digest = Sha256Digest::of(b"fixture pass");
    let amended = changed_manifest.manifests[0]
        .amend(
            EngagementDraft::parse_toml(source.as_bytes()).unwrap(),
            PassPin {
                reference: &pass_ref,
                digest: &pass_digest,
            },
        )
        .unwrap();
    changed_manifest.manifests.push(amended);
    assert!(
        standing_true_records(&changed_manifest, &registry).is_empty(),
        "changed manifest"
    );

    let revoked = RegistrySnapshot::revoked(published.stored.record.oracle.clone());
    assert!(standing_true_records(&linked, &revoked).is_empty());
    let mut missing = linked.clone();
    let original = published.stored.record.rounds[0].flows[0]
        .original
        .as_ref()
        .unwrap();
    missing
        .evidence
        .artifacts
        .retain(|item| item.artifact != *original);
    assert!(standing_true_records(&missing, &registry).is_empty());

    let mut tiers = linked.clone();
    tiers.records[0].1.custody = Custody::Isolated;
    refresh_synthetic_record(&mut tiers, 0);
    let mut later = tiers.records[0].1.clone();
    later.record_id = "V-later-shared".parse().unwrap();
    later.sequence += 1;
    later.custody = Custody::Shared;
    let inputs = tiers
        .evidence
        .artifacts
        .iter()
        .find(|item| item.artifact == tiers.records[0].0)
        .unwrap()
        .inputs
        .clone();
    push_synthetic_record(&mut tiers, "art_later_shared", later.clone(), inputs);
    assert!(tiers.reevaluate(&tiers.records[0].0).is_ok());
    assert!(tiers.reevaluate(&tiers.records[1].0).is_ok());
    assert_eq!(
        standing_true_records(&tiers, &registry),
        vec![(id, Custody::Isolated), (later.record_id, Custody::Shared)]
    );
}

/// Publish a record with rounds true, false and then `extra_true` more true
/// rounds, under `profile`, and say whether the finding qualifies as standing.
fn mixed_profile_is_standing(profile: Profile, extra_true: bool) -> bool {
    mixed_profile_projection(profile, extra_true).0
}

fn mixed_profile_projection(
    profile: Profile,
    extra_true: bool,
) -> (bool, Option<crate::wire::FindingSummary>) {
    use crate::verification::status::{RegistrySnapshot, standing_true_records};
    {
        let mut positive = fixture(F2Case::True);
        let negative = fixture(F2Case::False);
        let copies: HashMap<String, Artifact> = negative
            .evidence
            .bytes
            .lock()
            .unwrap()
            .iter()
            .map(|(id, bytes)| {
                (
                    id.clone(),
                    positive
                        .evidence
                        .insert(&format!("mixed_{id}"), bytes.clone()),
                )
            })
            .collect();
        let mut round = negative.rounds[0].clone();
        round.number = 2;
        for flow in &mut round.flows {
            if let Some(original) = &mut flow.reference.original {
                *original = copies[original.artifact_id.as_str()].clone();
            }
        }
        for cleanup in &mut round.cleanup {
            cleanup.round = 2;
            for flow in &mut cleanup.flows {
                if let Some(original) = &mut flow.original {
                    *original = copies[original.artifact_id.as_str()].clone();
                }
            }
        }
        positive.retained.extend(
            negative
                .retained
                .iter()
                .map(|a| copies[a.artifact_id.as_str()].clone()),
        );
        positive.rounds.push(round);
        if extra_true {
            let third = fixture(F2Case::True);
            let copies: HashMap<String, Artifact> = third
                .evidence
                .bytes
                .lock()
                .unwrap()
                .iter()
                .map(|(id, bytes)| {
                    (
                        id.clone(),
                        positive
                            .evidence
                            .insert(&format!("third_{id}"), bytes.clone()),
                    )
                })
                .collect();
            let mut round = third.rounds[0].clone();
            round.number = 3;
            for flow in &mut round.flows {
                if let Some(original) = &mut flow.reference.original {
                    *original = copies[original.artifact_id.as_str()].clone();
                }
            }
            for cleanup in &mut round.cleanup {
                cleanup.round = 3;
                for flow in &mut cleanup.flows {
                    if let Some(original) = &mut flow.original {
                        *original = copies[original.artifact_id.as_str()].clone();
                    }
                }
            }
            positive.retained.extend(
                third
                    .retained
                    .iter()
                    .map(|a| copies[a.artifact_id.as_str()].clone()),
            );
            positive.rounds.push(round);
        }
        let mut publication = publication_store(&positive, OracleResult::True);
        let mut ctx = context();
        ctx.profile = profile;
        let published = evaluate_and_publish_with(
            &positive.evidence,
            &mut publication.store,
            positive.acquisition(),
            ctx,
        )
        .unwrap();
        assert_eq!(published.stored.record.result, OracleResult::True);
        assert_eq!(
            published.stored.record.reproduction,
            Reproduction::Intermittent
        );
        let reader = crate::store::read::ReadStore::open(&publication.path).unwrap();
        let lead = &published.stored.record.lead_id;
        let chain = reader
            .snapshot(|s| s.scope(positive.engagement.clone())?.linked_chain(lead))
            .unwrap();
        let linked = capture_linked_with(&positive.evidence, &chain, lead).unwrap();
        assert!(
            linked.reevaluate(&published.stored.artifact).is_ok(),
            "retained mixed evidence must re-evaluate"
        );
        let standing = !standing_true_records(&linked, &RegistrySnapshot::compiled()).is_empty();
        let projected = crate::verification::coherent_read::read_with(
            &reader,
            &positive.engagement,
            lead,
            crate::verification::status::Audience::Internal,
            1,
            |_| Ok(Some(serde_json::json!({"sequence": 1}))),
            |_, _| Ok(linked.clone()),
        )
        .unwrap();
        (standing, projected.finding)
    }
}

#[test]
fn coherent_standing_excludes_reevaluable_mixed_profiles() {
    for profile in [Profile::RuntimeControlledV1, Profile::RuntimeIntermittentV1] {
        assert!(
            !mixed_profile_is_standing(profile, false),
            "one true round of two must not qualify for {profile:?}"
        );
    }
}

/// Mixed rounds are never verified under the controlled profile, and the
/// intermittent profile verifies them only at two or more true rounds (§5.3).
#[test]
fn two_true_rounds_in_three_qualify_only_for_the_intermittent_profile() {
    assert!(
        !mixed_profile_is_standing(Profile::RuntimeControlledV1, true),
        "controlled needs every round true"
    );
    let (standing, finding) = mixed_profile_projection(Profile::RuntimeIntermittentV1, true);
    assert!(standing, "intermittent needs at least two true rounds");
    // The finding carries k of n for the "Verified intermittent behavior"
    // display; a controlled finding carries neither.
    let finding = finding.expect("a verified intermittent finding");
    assert_eq!(
        (finding.true_rounds, finding.declared_rounds),
        (Some(2), Some(3))
    );
}

mod linked_runs;
mod outbound;
mod report_views;
mod status_properties;

/// Status property test for objections (§5.5, INV-42). Every sequence of up
/// to four operations after a published true record is checked against a
/// small reference model: object, withdraw (by the objector or anyone else),
/// a later true, false or invalid verify run, and a passing retest.
#[test]
fn objection_status_property_covers_object_resolve_and_withdraw() {
    use crate::domain::{LeadEvent, LeadEventKind};
    use crate::verification::status::{
        Audience, ObjectionState, RegistrySnapshot, Status, StatusComputer, objections,
    };

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Object(usize),
        Withdraw(usize),
        Verify(OracleResult),
        Retest,
    }
    const ACTORS: [&str; 2] = ["alice", "bob"];
    const ALPHABET: [Op; 8] = [
        Op::Object(0),
        Op::Object(1),
        Op::Withdraw(0),
        Op::Withdraw(1),
        Op::Verify(OracleResult::True),
        Op::Verify(OracleResult::False),
        Op::Verify(OracleResult::Invalid),
        Op::Retest,
    ];

    let fixture = fixture(F2Case::True);
    let mut publication = publication_store(&fixture, OracleResult::True);
    let published = evaluate_and_publish_with(
        &fixture.evidence,
        &mut publication.store,
        fixture.acquisition(),
        context(),
    )
    .unwrap();
    let lead = published.stored.record.lead_id.clone();
    let chain = crate::store::read::ReadStore::open(&publication.path)
        .unwrap()
        .snapshot(|snapshot| {
            snapshot
                .scope(fixture.engagement.clone())?
                .linked_chain(&lead)
        })
        .unwrap();
    let base = capture_linked_with(&fixture.evidence, &chain, &lead).unwrap();
    assert_eq!(base.records.len(), 1);
    let inputs = base
        .evidence
        .artifacts
        .iter()
        .find(|item| item.artifact == published.stored.artifact)
        .unwrap()
        .inputs
        .clone();
    let compute = |snapshot: &LinkedEvidenceSnapshot| {
        StatusComputer::compute_for_test(
            &lead,
            snapshot,
            Audience::Internal,
            &RegistrySnapshot::compiled(),
            false,
            false,
            |_, _| Some(true),
        )
    };
    assert_eq!(compute(&base).status, Status::Verified);

    let mut sequences: Vec<Vec<Op>> = vec![Vec::new()];
    let mut frontier = sequences.clone();
    for _ in 0..4 {
        frontier = frontier
            .iter()
            .flat_map(|prefix| {
                ALPHABET.iter().map(move |op| {
                    let mut next = prefix.clone();
                    next.push(*op);
                    next
                })
            })
            .collect();
        sequences.extend(frontier.iter().cloned());
    }
    let (mut disputed, mut resolved, mut withdrawn) = (0, 0, 0);
    for ops in &sequences {
        let mut snapshot = base.clone();
        // Reference model: (S sequence, S artifact, S record id), the
        // deciding sequence, and each objection as (actor, head, withdrawn).
        let mut s = (
            1_u64,
            published.stored.artifact.clone(),
            published.stored.record.record_id.clone(),
        );
        let mut d = 1_u64;
        let mut model: Vec<(usize, u64, bool)> = Vec::new();
        for op in ops {
            let head = snapshot.records.len() as u64;
            let event = |kind, actor: usize| LeadEvent {
                lead_id: lead.clone(),
                lead_revision: published.stored.record.lead_revision,
                kind,
                actor: ACTORS[actor].parse().unwrap(),
                reason: "material objection".parse().unwrap(),
                evidence: vec![],
                recorded_at: "2026-12-02T12:00:00Z".parse().unwrap(),
            };
            match *op {
                Op::Object(actor) => {
                    snapshot.events.push(event(
                        LeadEventKind::Objection {
                            chain_sequence: head,
                            chain_digest: None,
                        },
                        actor,
                    ));
                    model.push((actor, head, false));
                }
                Op::Withdraw(actor) => {
                    // The store refuses a withdrawal with nothing to withdraw.
                    let mine = model
                        .iter_mut()
                        .filter(|(by, _, gone)| *by == actor && !gone)
                        .collect::<Vec<_>>();
                    if mine.is_empty() {
                        continue;
                    }
                    for objection in mine {
                        objection.2 = true;
                    }
                    snapshot
                        .events
                        .push(event(LeadEventKind::ObjectionWithdrawn, actor));
                }
                Op::Verify(result) => {
                    let mut record = published.stored.record.clone();
                    record.sequence = head + 1;
                    record.record_id = format!("V-p{}", head + 1).parse().unwrap();
                    record.result = result;
                    if result != OracleResult::True {
                        for round in &mut record.rounds {
                            round.result = result;
                        }
                        record.reproduction = Reproduction::NotReproduced;
                        record.exposure = None;
                    }
                    let id = format!("art_p{}", head + 1);
                    push_synthetic_record(&mut snapshot, &id, record.clone(), inputs.clone());
                    match result {
                        OracleResult::True => {
                            s = (
                                head + 1,
                                snapshot.records.last().unwrap().0.clone(),
                                record.record_id,
                            );
                            d = head + 1;
                        }
                        OracleResult::False => d = head + 1,
                        _ => {}
                    }
                }
                Op::Retest => {
                    let mut record = published.stored.record.clone();
                    record.sequence = head + 1;
                    record.record_id = format!("V-p{}", head + 1).parse().unwrap();
                    record.kind = RecordKind::Retest;
                    record.retest = Some(crate::wire::Retest {
                        baseline_record: s.2.clone(),
                        baseline_digest: s.1.digest.clone(),
                        mode: crate::wire::RetestMode::Sequential,
                        property_result: crate::wire::PropertyResult::NoViolationWithinTestedScope,
                        functional_result:
                            crate::wire::FunctionalResult::PreservedWithinTestedScope,
                        paired_baseline_target: None,
                        intermittent_sampling: None,
                    });
                    let id = format!("art_p{}", head + 1);
                    push_synthetic_record(&mut snapshot, &id, record, inputs.clone());
                    d = head + 1;
                }
            }
        }
        let computed = compute(&snapshot);
        // Objections change a label and hide nothing: the same snapshot with
        // every objection event removed has the same records and answer.
        let mut plain = snapshot.clone();
        plain.events.retain(|event| {
            !matches!(
                event.kind,
                LeadEventKind::Objection { .. } | LeadEventKind::ObjectionWithdrawn
            )
        });
        let undisputed = compute(&plain);
        assert_eq!(undisputed.status, Status::Verified, "{ops:?}");
        assert_eq!(computed.status_record, undisputed.status_record, "{ops:?}");
        assert_eq!(
            computed.deciding_record, undisputed.deciding_record,
            "{ops:?}"
        );
        assert_eq!(computed.applicability, undisputed.applicability, "{ops:?}");
        assert_eq!(
            computed.status_record.as_ref(),
            Some(&s.2),
            "{ops:?}: the status record is the latest true record"
        );
        let unresolved = model.iter().any(|(_, head, gone)| !gone && *head >= d);
        let expected = if unresolved {
            Status::Disputed
        } else {
            Status::Verified
        };
        assert_eq!(computed.status, expected, "{ops:?}");

        // Every objection and withdrawal stays in the read with its state.
        let deciding = computed.deciding_record.as_ref().unwrap();
        let standing = objections(&snapshot.events, Some((d, deciding)));
        assert_eq!(standing.len(), model.len(), "{ops:?}");
        for (read, (actor, head, gone)) in standing.iter().zip(&model) {
            assert_eq!(read.objection.actor.as_str(), ACTORS[*actor]);
            assert_eq!(read.chain_sequence, *head);
            assert_eq!(read.withdrawal.is_some(), *gone, "{ops:?}");
            let state = if *gone {
                withdrawn += 1;
                ObjectionState::Withdrawn
            } else if *head < d {
                resolved += 1;
                assert_eq!(read.resolved_by.as_ref(), Some(deciding));
                ObjectionState::Resolved
            } else {
                ObjectionState::Unresolved
            };
            assert_eq!(read.state, state, "{ops:?}");
        }
        disputed += usize::from(unresolved);
    }
    // The bounded space reaches every branch, so the property is not vacuous.
    assert!(disputed > 0 && resolved > 0 && withdrawn > 0);
    assert!(sequences.len() > 4000);
}

/// A genuine stored record with every retained artifact it cites, for offline
/// consumers outside this module (the bundle recipient check). Each artifact
/// carries its exact bytes and lineage inputs.
pub(crate) struct GenuineRecord {
    pub record: Artifact,
    pub verification: VerificationV1,
    pub artifacts: Vec<(Artifact, Vec<u8>, Vec<Artifact>)>,
}

/// One true, reproduced shared-custody record from the frozen fixture,
/// evaluated and stored through the production path.
pub(crate) fn genuine_record() -> GenuineRecord {
    let fixture = fixture(F2Case::True);
    let stored =
        evaluate_and_store_with(&fixture.evidence, fixture.acquisition(), context()).unwrap();
    // The verifier mints a random record ID and nonce. Pin both so the record,
    // and any bundle exported from it, are byte-stable.
    const TOKEN: &str = "5c0f1e2d3c4b5a69788796a5b4c3d2e1";
    let mut verification = stored.record;
    verification.record_id = format!("V-{TOKEN}").parse().unwrap();
    verification.run_nonce = TOKEN.parse().unwrap();
    // A record verified through operator entries pins the registry digest;
    // the exported fixture bundle shows it.
    verification.operator_registry_digest = Some(Sha256Digest::of(b"genuine operator registry"));
    let record_bytes = wire::to_vec(&verification).unwrap();
    let lineage =
        fixture.evidence.inputs.lock().unwrap()[stored.artifact.artifact_id.as_str()].clone();
    fixture
        .evidence
        .bytes
        .lock()
        .unwrap()
        .remove(stored.artifact.artifact_id.as_str());
    let record = fixture.evidence.insert("art_record_genuine", record_bytes);
    fixture
        .evidence
        .inputs
        .lock()
        .unwrap()
        .insert(record.artifact_id.as_str().to_owned(), lineage);
    let bytes = fixture.evidence.bytes.lock().unwrap().clone();
    let inputs = fixture.evidence.inputs.lock().unwrap().clone();
    let mut artifacts: Vec<_> = bytes
        .into_iter()
        .map(|(id, bytes)| {
            let artifact = Artifact {
                artifact_id: id.parse().unwrap(),
                digest: Sha256Digest::of(&bytes),
            };
            let inputs = inputs.get(&id).cloned().unwrap_or_default();
            (artifact, bytes, inputs)
        })
        .collect();
    artifacts.sort_by(|a, b| a.0.artifact_id.cmp(&b.0.artifact_id));
    GenuineRecord {
        record,
        verification,
        artifacts,
    }
}

// -- Replay without the operator entry (bn-x7ep) ------------------------------

#[test]
fn a_create_answered_with_the_same_bytes_is_told_apart_by_what_the_plant_sent() {
    // bn-di4p: VAmPI answers every create alike and names the book by the
    // title the client sent, which carries the plant's fresh nonce.
    let reply = br#"{"status": "success", "message": "Book has been added."}"#;
    let key = |sent: Option<&[u8]>, canaries: &[&str]| {
        object_key(reply, None, sent, canaries).unwrap().unwrap()
    };
    let canary_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let canary_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let primary = format!(r#"{{"book_title":"scg-0001","secret":"{canary_a}"}}"#);
    let control = format!(r#"{{"book_title":"scg-0002","secret":"{canary_b}"}}"#);
    // Without the request the two plants are one object.
    assert_eq!(key(None, &[]), key(None, &[]));
    // With it they are two.
    assert_ne!(
        key(Some(primary.as_bytes()), &[canary_a]),
        key(Some(control.as_bytes()), &[canary_b])
    );
    // Two plants that sent the same name, differing only in their canaries,
    // are still one object: the canaries are taken out.
    let same = format!(r#"{{"book_title":"scg-0001","secret":"{canary_b}"}}"#);
    assert_eq!(
        key(Some(primary.as_bytes()), &[canary_a]),
        key(Some(same.as_bytes()), &[canary_b])
    );
    // A response that names its key is unchanged by the request.
    assert_eq!(
        object_key(
            br#"{"id":"o-1"}"#,
            None,
            Some(primary.as_bytes()),
            &[canary_a]
        )
        .unwrap()
        .unwrap()
        .as_str(),
        "o-1"
    );
}

#[test]
fn object_keys_and_subjects_replay_from_the_retained_response_alone() {
    let key = |body: &[u8], head: Option<&str>| {
        object_key(body, head, None, &[])
            .unwrap()
            .map(|key| key.as_str().to_owned())
    };
    // The compiled key is unchanged.
    assert_eq!(key(br#"{"id":"o-1"}"#, None).as_deref(), Some("o-1"));
    // A bare JSON string body, a Location header, and any other response
    // each give a distinct, deterministic key.
    assert_eq!(key(br#""slug-9""#, None).as_deref(), Some("slug-9"));
    let head = "HTTP/1.1 201 Created\r\nLocation: /api/notes/a\r\n";
    let other = "HTTP/1.1 201 Created\r\nLocation: /api/notes/b\r\n";
    assert_ne!(key(b"", Some(head)), key(b"", Some(other)));
    assert!(key(b"", Some(head)).unwrap().starts_with("loc-"));
    let nested = key(br#"{"data":{"slug":"x"}}"#, None).unwrap();
    assert!(nested.starts_with("body-"));
    assert_ne!(Some(nested), key(br#"{"data":{"slug":"y"}}"#, None));
    assert_eq!(key(b"", None), None);

    // A subject an operator entry names anywhere in the response is
    // re-found by the digest the record pinned.
    let original = Artifact {
        artifact_id: "art_pointer_subject".parse().unwrap(),
        digest: Sha256Digest::of(b"pointer subject"),
    };
    let recorded = Identity {
        principal: principal(RoundFlow::I1).parse().unwrap(),
        step: "I1".parse().unwrap(),
        subject_digest: Some(Sha256Digest::of(b"alice")),
        original: Some(original.clone()),
    };
    let body = br#"{"data":{"login":"alice"},"id":"u-1"}"#;
    assert_eq!(
        subject_from_body(body, RoundFlow::I1, &original, Some(&recorded))
            .unwrap()
            .unwrap()
            .as_str(),
        "alice"
    );
    assert!(matches!(
        subject_from_body(
            br#"{"data":{"login":"mallory"}}"#,
            RoundFlow::I1,
            &original,
            Some(&recorded)
        ),
        Err(RecordError::DigestMismatch)
    ));
}

#[test]
fn request_canaries_replay_from_json_nested_pointers_forms_and_prefixes() {
    let canary = "0123456789abcdef0123456789abcdef";
    let digest = Sha256Digest::of(canary.as_bytes());
    // The sent value, or the value after the application's prefix.
    assert_eq!(canary_of(canary, &digest).as_deref(), Some(canary));
    assert_eq!(
        canary_of(&format!("scg-{canary}"), &digest).as_deref(),
        Some(canary)
    );
    assert_eq!(canary_of("scg-other", &digest), None);
    assert_eq!(canary_of("short", &digest), None);

    let form = request_document(
        format!("kind=note&memo=scg-{canary}&x=a%20b%2Bc+d").as_bytes(),
        true,
    )
    .unwrap();
    assert_eq!(form["x"], "a b+c d");
    assert_eq!(
        string_with_digest_in(&form, &digest).as_deref(),
        Some(canary)
    );
    assert!(request_document(b"a=1&a=2", true).is_err());
    assert!(request_document(b"a=%zz", true).is_err());
    let json = request_document(
        format!(r#"{{"data":{{"attributes":{{"memo":"scg-{canary}"}}}}}}"#).as_bytes(),
        false,
    )
    .unwrap();
    assert_eq!(
        json.pointer("/data/attributes/memo")
            .and_then(|v| v.as_str()),
        Some(format!("scg-{canary}").as_str())
    );
    assert_eq!(
        string_with_digest_in(&json, &digest).as_deref(),
        Some(canary)
    );
}

#[test]
fn a_removal_is_named_by_the_key_its_plant_response_gives_so_replay_agrees() {
    // bn-1oe2: the entry's key (a slug, a nested pointer or a hierarchical
    // name) is not what an offline replay reads from the response, so the
    // record names the removed object by the replayed key.
    let plant = |body: &[u8]| AcquiredFlow {
        contract: RoundFlow::P,
        sequence: 1,
        reference: crate::wire::Flow {
            step: "P.request".parse().unwrap(),
            flow_id: None,
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        },
        response_body: body.to_vec(),
        response_head: None,
        sent_body: None,
    };
    let removal_flow = crate::wire::Flow {
        step: "C.primary.request".parse().unwrap(),
        flow_id: None,
        original: None,
        completeness: Completeness::Complete,
        decoder: None,
    };
    let round = |body: &[u8], key: &str| AcquiredRound {
        number: 1,
        primary: Vec::new(),
        control: Vec::new(),
        writes: BTreeMap::new(),
        nonces: BTreeMap::new(),
        flows: vec![plant(body)],
        identities: Vec::new(),
        cleanup: vec![completed_cleanup(
            CleanupObjectRole::Primary,
            key,
            removal_flow.clone(),
        )],
        callback: None,
    };
    for (body, key) in [
        (
            br#"{"data":{"name":"docs/p1/uid-9"}}"#.as_slice(),
            "p1/uid-9",
        ),
        (br#"{"data":{"slug":"my-note"}}"#.as_slice(), "my-note"),
    ] {
        let detail = cleanup_detail(&round(body, key)).unwrap();
        let replayed = object_key(body, None, None, &[]).unwrap().unwrap();
        assert_eq!(detail.removed, vec![replayed]);
    }
    // The compiled key is unchanged.
    let detail = cleanup_detail(&round(br#"{"id":"o-1"}"#, "o-1")).unwrap();
    assert_eq!(detail.removed[0].as_str(), "o-1");
}
