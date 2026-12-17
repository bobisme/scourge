//! Coverage states derived from real coordination stores: leads, events,
//! runs and published records written through the store, then read back
//! through `Scope::coverage_inputs` and derived.

use std::collections::BTreeMap;

use serde_json::json;
use tempfile::TempDir;

use super::*;
use crate::{
    canonical::Sha256Digest,
    domain::{LeadEvent, LeadOrigin, Run},
    engagement::EngagementDraft,
    ids::{EngagementId, PublicationIntentId, WireText},
    operator_registry::{IdentityDecl, OperatorRegistry, ResourceDecl},
    store::{Store, StoreError, coverage::NewCoverageCell, read::ReadStore},
    verification::{registry as read_oracle, state_change::registry as write_oracle},
    wire::{Artifact, PublicationIntentV1, PublicationIntentV1Tag, PublicationState, Timestamp},
};

const DECLARATION: &str =
    include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
/// Carol shares alice's tenant group. `drafts` declares no audience. `notes`
/// and `memos` are operator resources with an actor route and an alternate.
const EXTRA: &str = r#"
[principal.carol]
session = "session.carol"
verifier_session = "session.carol.verify"
groups = ["group.tenant-a"]
identity_probe = { operation = "operation.identity.probe", subject = "selector.identity.subject" }

[property.drafts]
resource = "resource.drafts"
read = "operation.drafts.read"
plant = { operation = "operation.drafts.create", id_from = "selector.drafts.response.id", fields = ["selector.drafts.note"] }
remove = "operation.drafts.delete"
policy = "Drafts declare no audience."

[property.notes]
resource = "resource.notes"
read = "operation.notes.read"
plant = { operation = "operation.notes.create", id_from = "selector.notes.response.id", fields = ["selector.notes.note"] }
remove = "operation.notes.delete"
readers = "owner"
policy = "Note owners may read their notes."

[property.memos]
resource = "resource.memos"
read = "operation.memos.read"
plant = { operation = "operation.memos.create", id_from = "selector.memos.response.id", fields = ["selector.memos.note"] }
remove = "operation.memos.delete"
readers = "owner"
policy = "Memo owners may read their memos."
"#;
const ENGAGEMENT: &str = "local";
const READ_CLASS: &str = "web-authz/private-object-read";
const WRITE_CLASS: &str = "web-authz/state-change";

struct Fixture {
    dir: TempDir,
    store: Store,
    engagement: EngagementId,
    draft: EngagementDraft,
    operator_slots: BTreeMap<String, String>,
    registry: OperatorRegistry,
    audience: Audience,
}

fn text(value: &str) -> WireText {
    value.parse().unwrap()
}

fn manifest() -> Artifact {
    Artifact {
        artifact_id: "a1".parse().unwrap(),
        digest: Sha256Digest::of(b"coverage manifest"),
    }
}

/// `notes` reads through `/u/{actor.account}/notes/{id}`; `memos` reads
/// through `/memos/{id}` and documents the alternate `mirror`.
fn registry() -> OperatorRegistry {
    let decl = |text: &str| -> ResourceDecl { toml::from_str(text).unwrap() };
    OperatorRegistry::from_decls(
        Some(IdentityDecl {
            path: "/me".to_owned(),
            subject: None,
            fields: [("account".to_owned(), "/account".to_owned())].into(),
        }),
        [
            (
                "notes".to_owned(),
                decl(
                    r#"
fields = { note = "note" }
read = { method = "GET", path = "/u/{actor.account}/notes/{id}" }
create = { method = "POST", path = "/notes" }
delete = { method = "DELETE", path = "/notes/{id}" }
"#,
                ),
            ),
            (
                "memos".to_owned(),
                decl(
                    r#"
fields = { note = "note" }
read = { method = "GET", path = "/memos/{id}" }
create = { method = "POST", path = "/memos" }
delete = { method = "DELETE", path = "/memos/{id}" }

[alt_reads.mirror]
method = "GET"
path = "/mirror/memos/{id}"
"#,
                ),
            ),
        ]
        .into(),
    )
    .unwrap()
}

/// What a published record says it tested.
#[derive(Clone)]
struct Tested {
    property: String,
    write: bool,
    owner: Option<String>,
    other: Option<String>,
    read: Option<String>,
    kind: &'static str,
    custody: &'static str,
}

impl Tested {
    /// The pair a lead names now, as a record of it would.
    fn of(lead: &LeadRevision) -> Self {
        let slot = |name: &str| {
            lead.slots
                .iter()
                .find(|(key, _)| key.as_str() == name)
                .and_then(|(_, value)| value.as_str())
                .map(str::to_owned)
        };
        Self {
            property: lead.property.as_ref().unwrap().as_str().to_owned(),
            write: lead.class.as_ref().map(WireText::as_str) == Some(WRITE_CLASS),
            owner: slot("owner"),
            other: slot("other"),
            read: None,
            kind: "verify",
            custody: "shared",
        }
    }

    fn owner(mut self, owner: &str) -> Self {
        self.owner = Some(owner.to_owned());
        self
    }

    fn other(mut self, other: &str) -> Self {
        self.other = Some(other.to_owned());
        self
    }

    fn custody(mut self, custody: &'static str) -> Self {
        self.custody = custody;
        self
    }

    fn read(mut self, route: &str) -> Self {
        self.read = Some(route.to_owned());
        self
    }
}

/// How a fixture run reaches the chain.
enum Publish {
    /// Never published: a request key names the lead.
    No,
    /// Every part linked.
    Yes(Tested),
    /// Part 1 of 2 linked, the other never.
    Partly(Tested),
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path().join("state.sqlite3")).unwrap();
        let engagement: EngagementId = ENGAGEMENT.parse().unwrap();
        let asset = manifest();
        store
            .append_manifest(&engagement, &asset, &asset.digest)
            .unwrap();
        let declaration = format!("{DECLARATION}{EXTRA}");
        Self {
            dir,
            store,
            engagement,
            draft: EngagementDraft::parse_toml(declaration.as_bytes()).unwrap(),
            operator_slots: BTreeMap::new(),
            registry: registry(),
            audience: Audience::Internal,
        }
    }

    fn declared(&self) -> Declared<'_> {
        Declared {
            properties: self.draft.properties(),
            principals: self.draft.principals(),
            operator_slots: self.operator_slots.clone(),
            registry: Some(&self.registry),
            audience: self.audience,
        }
    }

    /// A lead revision with these slots.
    fn lead_with(
        &mut self,
        id: &str,
        revision: u64,
        class: &str,
        property: &str,
        slots: &[(&str, &str)],
    ) -> LeadRevision {
        let lead = LeadRevision {
            fetch: None,
            lead_id: id.parse().unwrap(),
            revision,
            text: text("coverage witness"),
            class: Some(text(class)),
            property: Some(text(property)),
            slots: slots
                .iter()
                .map(|(name, value)| (text(name), json!(value)))
                .collect(),
            proposed_policy: None,
            origin: LeadOrigin::Local,
            source_ref: None,
            endpoint: None,
            flow_ids: Vec::new(),
            producer_confidence: None,
        };
        self.store
            .append_lead_revision(&self.engagement, &lead)
            .unwrap();
        lead
    }

    /// A lead bound to a property with both principal slots.
    fn lead(
        &mut self,
        id: &str,
        class: &str,
        property: &str,
        owner: &str,
        other: &str,
    ) -> LeadRevision {
        self.lead_with(
            id,
            1,
            class,
            property,
            &[("owner", owner), ("other", other)],
        )
    }

    fn read_lead(&mut self, id: &str, property: &str) -> LeadRevision {
        self.lead(id, READ_CLASS, property, "alice", "bob")
    }

    /// A finalized run with this result. `publish` links its record, naming
    /// the lead's current pair, to the lead on the engagement chain;
    /// otherwise it stays unpublished.
    fn run(
        &mut self,
        lead: &LeadRevision,
        result: OracleResult,
        cleanup: Cleanup,
        publish: bool,
    ) -> Run {
        let how = if publish {
            Publish::Yes(Tested::of(lead))
        } else {
            Publish::No
        };
        self.run_with(lead, result, cleanup, how, "verify")
    }

    fn run_with(
        &mut self,
        lead: &LeadRevision,
        result: OracleResult,
        cleanup: Cleanup,
        publish: Publish,
        command: &str,
    ) -> Run {
        let mut run = Run::declare(self.engagement.clone(), manifest().digest);
        run.state = RunState::Finalized;
        run.oracle_result = Some(result);
        run.cleanup = cleanup;
        self.store.seed_historical_run_fixture(&run).unwrap();
        // A fixture publication is staged unkeyed; the key is recorded after.
        match publish {
            Publish::No => {}
            Publish::Yes(tested) => self.publish(&run, lead, &tested, 1),
            Publish::Partly(tested) => {
                self.publish(&run, lead, &tested, 1);
                self.index_as_part_one_of_two(&run);
            }
        }
        self.key(&run, lead, command);
        run
    }

    /// The request key that named the lead when the run was accepted.
    fn key(&self, run: &Run, lead: &LeadRevision, command: &str) {
        let db = rusqlite::Connection::open(self.dir.path().join("state.sqlite3")).unwrap();
        db.execute(
            "INSERT INTO request_keys (key, engagement_id, binding, command, input, input_digest,
                 run_id, receipt_revision, lead_id, lead_revision, engagement_revision)
             VALUES (?1, ?2, 'binding', ?3, '{}', 'digest', ?4, 1, ?5, 1, 1)",
            rusqlite::params![
                run.request_key.as_str(),
                self.engagement.as_str(),
                command,
                run.id.as_str(),
                lead.lead_id.as_str()
            ],
        )
        .unwrap();
    }

    /// Index the run's one linked record as part 1 of 2: what a reader
    /// finds when a run's second part never reached the chain.
    fn index_as_part_one_of_two(&self, run: &Run) {
        let mut db = rusqlite::Connection::open(self.dir.path().join("state.sqlite3")).unwrap();
        db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
            false,
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let changed = tx
            .execute(
                "UPDATE verifications SET part_index=1, part_of=2 WHERE run_id=?1",
                [run.id.as_str()],
            )
            .unwrap();
        assert_eq!(changed, 1);
        tx.commit().unwrap();
    }

    /// Stage and link the run's record, or its parts 1..=`of`.
    fn publish(&mut self, run: &Run, lead: &LeadRevision, tested: &Tested, of: u64) {
        let head = self.store.checkpoint(&run.engagement).unwrap().1;
        let mut intents = Vec::new();
        let mut staged = Vec::new();
        for index in 1..=of {
            let expected_head = match intents.last() {
                None => head.clone(),
                Some(previous) => {
                    let previous: &PublicationIntentV1 = previous;
                    crate::wire::Checkpoint {
                        engagement: run.engagement.clone(),
                        sequence: previous.expected_head.sequence + 1,
                        record_digest: Some(previous.record_digest.clone()),
                    }
                }
            };
            let record_id = VerificationId::generate();
            let mut record = crate::canonical::parse(include_bytes!(
                "../../../../fixtures/contracts/scourge-v1/verification-record.json"
            ))
            .unwrap();
            record["record_id"] = json!(record_id);
            record["kind"] = json!(tested.kind);
            record["engagement"] = json!(run.engagement);
            record["sequence"] = json!(expected_head.sequence + 1);
            record["prev_record_digest"] = expected_head
                .record_digest
                .as_ref()
                .map_or(serde_json::Value::Null, |digest| json!(digest));
            record["lead_id"] = json!(lead.lead_id);
            record["lead_revision"] = json!(lead.revision);
            record["engagement_revision"] = json!(1);
            record["run_id"] = json!(run.id);
            record["experiment_digest"] = json!(run.experiment_digest);
            record["property"]["id"] = json!(tested.property);
            let (id, version, digest, misses): (&str, &str, Sha256Digest, &[&str]) = if tested.write
            {
                (
                    write_oracle::ORACLE_ID,
                    write_oracle::ORACLE_VERSION,
                    write_oracle::oracle_digest(),
                    &write_oracle::KNOWN_MISSES,
                )
            } else {
                (
                    read_oracle::ORACLE_ID,
                    read_oracle::ORACLE_VERSION,
                    read_oracle::oracle_digest(),
                    &read_oracle::KNOWN_MISSES,
                )
            };
            record["oracle"] = json!({"id": id, "version": version, "digest": digest});
            record["custody"] = json!(tested.custody);
            record["limitations"] = json!(misses);
            if tested.kind == "retest" {
                record["retest"] = json!({
                    "baseline_digest": Sha256Digest::of(b"baseline"),
                    "baseline_record": VerificationId::generate(),
                    "functional_result": "not_tested",
                    "intermittent_sampling": null,
                    "mode": "sequential",
                    "paired_baseline_target": null,
                    "property_result": "no_violation_within_tested_scope",
                });
            }
            let slot = |name: &str, value: &str| {
                json!({
                    "name": name,
                    "source": "lead",
                    "supplied_by": "coverage-fixture",
                    "digest": Sha256Digest::of(value.as_bytes()),
                })
            };
            let mut slots = Vec::new();
            for (name, value) in [
                ("other", &tested.other),
                ("owner", &tested.owner),
                ("read", &tested.read),
            ] {
                if let Some(value) = value {
                    slots.push(slot(name, value));
                }
            }
            record["slots"] = json!(slots);
            record["part"] = if of == 1 {
                serde_json::Value::Null
            } else {
                json!({"index": index, "of": of, "first_round": index, "last_round": index})
            };
            let bytes = crate::canonical::to_vec(&record).unwrap();
            let artifact = Artifact {
                artifact_id: format!("art_{}_{index}", run.id.as_str()).parse().unwrap(),
                digest: Sha256Digest::of(&bytes),
            };
            intents.push(PublicationIntentV1 {
                schema: PublicationIntentV1Tag::PublicationIntentV1,
                intent_id: PublicationIntentId::generate(),
                engagement: run.engagement.clone(),
                run_id: run.id.clone(),
                record_id,
                record_digest: artifact.digest.clone(),
                expected_head,
                state: PublicationState::Pending,
                artifact_id: None,
            });
            staged.push((artifact, bytes));
        }
        let inputs = [manifest()];
        let parts = intents
            .iter()
            .zip(&staged)
            .map(|(intent, (_, bytes))| (intent, bytes.as_slice(), &inputs[..]))
            .collect::<Vec<_>>();
        self.store.stage_publication_parts_fixture(&parts).unwrap();
        for (intent, (artifact, bytes)) in intents.iter().zip(&staged) {
            self.store
                .complete_publication_fixture(&intent.intent_id, artifact, bytes)
                .unwrap();
        }
    }

    fn add(&mut self, cell: &NewCoverageCell) -> Result<u64, StoreError> {
        let declared = Declared {
            properties: self.draft.properties(),
            principals: self.draft.principals(),
            operator_slots: self.operator_slots.clone(),
            registry: Some(&self.registry),
            audience: self.audience,
        };
        self.store.add_coverage_cell(cell, &declared)
    }

    /// The record a published run was linked as.
    fn record_of(&self, run: &Run) -> Option<VerificationId> {
        let db = rusqlite::Connection::open(self.dir.path().join("state.sqlite3")).unwrap();
        let id: String = db
            .query_row(
                "SELECT record_id FROM verifications WHERE run_id=?1",
                [run.id.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        Some(id.parse().unwrap())
    }

    fn event(&mut self, lead: &LeadRevision, kind: LeadEventKind) {
        self.store
            .append_lead_event(&LeadEvent {
                lead_id: lead.lead_id.clone(),
                lead_revision: lead.revision,
                kind,
                actor: text("tester"),
                reason: text("coverage witness"),
                evidence: Vec::new(),
                recorded_at: Timestamp::now_utc(),
            })
            .unwrap();
    }

    fn coverage(&self, findings: &BTreeMap<LeadId, FindingRead>) -> Coverage {
        let inputs = self.inputs();
        derive(
            &self.declared(),
            &inputs.leads,
            &inputs.discovered,
            findings,
        )
    }

    fn inputs(&self) -> Inputs {
        let reader = ReadStore::open(&self.dir.path().join("state.sqlite3")).unwrap();
        let (leads, discovered) = reader
            .snapshot(|snapshot| snapshot.scope(self.engagement.clone())?.coverage_inputs())
            .unwrap();
        Inputs { leads, discovered }
    }
}

/// A finding whose status record is `record`.
fn finding(
    status: FindingStatus,
    exposure: Exposure,
    record: Option<VerificationId>,
) -> FindingRead {
    FindingRead::Finding {
        status,
        exposure: Some(exposure),
        status_record: record,
    }
}

fn verified(exposure: Exposure, record: Option<VerificationId>) -> FindingRead {
    finding(FindingStatus::Verified, exposure, record)
}

fn cell<'a>(
    coverage: &'a Coverage,
    resource: &str,
    operation: Operation,
    actor: Option<&str>,
) -> &'a Cell {
    coverage
        .cells
        .iter()
        .find(|cell| {
            cell.resource == resource
                && cell.operation == operation
                && cell.owner == "alice"
                && cell.actor.as_deref() == actor
        })
        .unwrap_or_else(|| panic!("no cell {resource} {operation:?} alice>{actor:?}"))
}

#[test]
fn declared_cells_are_the_forbidden_pairs_of_each_declared_operation() {
    let fixture = Fixture::new();
    let coverage = fixture.coverage(&BTreeMap::new());
    assert_eq!(coverage.schema, SCHEMA);
    assert_eq!(coverage.disclosure, DISCLOSURE);
    let count = |resource: &str| {
        coverage
            .cells
            .iter()
            .filter(|cell| cell.resource == resource)
            .count()
    };
    // orders: owner readers and writers, read and write, three owners, each
    // with the two other principals and no login.
    assert_eq!(count("resource.orders"), 18);
    // bulletins: readers = authenticated, so only no-login pairs are cells.
    let bulletins: Vec<_> = coverage
        .cells
        .iter()
        .filter(|cell| cell.resource == "resource.bulletins")
        .collect();
    assert_eq!(bulletins.len(), 3);
    assert!(bulletins.iter().all(|cell| cell.actor.is_none()));
    // catalog: readers = public, so no cell; every pair is listed as excluded.
    assert!(
        !coverage
            .cells
            .iter()
            .any(|cell| cell.resource == "resource.catalog")
    );
    assert_eq!(
        coverage
            .excluded_pairs
            .iter()
            .filter(|pair| pair.property == "catalog")
            .count(),
        9
    );
    // tenant_notes: readers = group. Alice and carol share tenant-a, so
    // those two pairs are excluded as group pairs; every pair with bob, and
    // every no-login pair, is a cell.
    assert_eq!(count("resource.tenant-notes"), 7);
    let group: Vec<_> = coverage
        .excluded_pairs
        .iter()
        .filter(|pair| pair.property == "tenant_notes")
        .map(|pair| (pair.owner.as_str(), pair.actor.as_deref(), pair.audience))
        .collect();
    assert_eq!(
        group,
        [
            ("alice", Some("carol"), "group"),
            ("carol", Some("alice"), "group")
        ]
    );
    // drafts declares no audience: nothing is allowed that can be told
    // apart, so every pair is a cell and none is excluded.
    assert_eq!(count("resource.drafts"), 9);
    assert!(
        !coverage
            .excluded_pairs
            .iter()
            .any(|pair| pair.property == "drafts")
    );
    assert!(
        coverage
            .cells
            .iter()
            .all(|cell| cell.state == CellState::Untested
                && cell.declared
                && cell.discoveries.is_empty()
                && cell.basis.is_empty())
    );
    assert_eq!(coverage.counts["untested"], coverage.cells.len());
    // Unknown denominators are stated, never counted as zero.
    let kinds: Vec<_> = coverage
        .not_inventoried
        .iter()
        .map(|item| item.kind)
        .collect();
    assert!(kinds.contains(&"undeclared_resource_classes"));
    assert!(kinds.contains(&"undeclared_principals"));
    assert!(kinds.contains(&"exploration"));
}

/// Every produced state from one real store, each derived only from leads
/// and runs. `explored` is reserved and never produced.
#[test]
fn each_state_derives_from_leads_and_runs_in_a_real_store() {
    let mut fixture = Fixture::new();
    let untested = fixture.read_lead("L-untested", "orders");
    let negative = fixture.read_lead("L-false", "invoices");
    let false_run = fixture.run(&negative, OracleResult::False, Cleanup::Complete, true);
    let invalid = fixture.read_lead("L-invalid", "private_reports");
    let invalid_run = fixture.run(&invalid, OracleResult::Invalid, Cleanup::Complete, true);
    let blocked = fixture.read_lead("L-blocked", "cached_reports");
    fixture.event(
        &blocked,
        LeadEventKind::Blocked {
            code: text("model_refused"),
        },
    );
    let violated = fixture.lead(
        "L-violated",
        "web-authz/state-change",
        "stale_reports",
        "alice",
        "bob",
    );
    let true_run = fixture.run(&violated, OracleResult::True, Cleanup::Complete, true);
    let refuted = fixture.read_lead("L-refuted", "login_reports");
    fixture.event(
        &refuted,
        LeadEventKind::Refuted {
            proposition: text("bob reads alice's login report"),
            premise: text("readers is owner"),
            examined: text("the admitted policy"),
            property: text("login_reports"),
            owner: text("alice"),
            actor: Some(text("bob")),
            claim_revision: 1,
            policy_revision: 1,
            policy_digest: Sha256Digest::of(b"policy"),
        },
    );
    let withdrawn = fixture.read_lead("L-withdrawn", "expiring_reports");
    fixture.event(&withdrawn, LeadEventKind::Withdrawn);

    let findings = BTreeMap::from([(
        violated.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&true_run)),
    )]);
    let coverage = fixture.coverage(&findings);

    let orders = cell(&coverage, "resource.orders", Operation::Read, Some("bob"));
    assert_eq!(orders.state, CellState::Untested);
    assert_eq!(orders.basis[0].lead, untested.lead_id);

    for actor in [Some("bob"), None] {
        let tested = cell(&coverage, "resource.invoices", Operation::Read, actor);
        assert_eq!(tested.state, CellState::TestedNoViolation);
        assert_eq!(tested.basis[0].runs[0].run, false_run.id);
        assert_eq!(
            tested.basis[0].runs[0].oracle_result,
            Some(OracleResult::False)
        );
        assert!(tested.basis[0].runs[0].counted);
        assert!(tested.basis[0].runs[0].record.is_some());
        assert!(
            tested.reasons[0].starts_with("valid false in run"),
            "{tested:?}"
        );
    }

    let invalid_cell = cell(
        &coverage,
        "resource.private-reports",
        Operation::Read,
        Some("bob"),
    );
    assert_eq!(invalid_cell.state, CellState::TestedInvalid);
    assert_eq!(invalid_cell.basis[0].runs[0].run, invalid_run.id);

    let blocked_cell = cell(
        &coverage,
        "resource.cached-reports",
        Operation::Read,
        Some("bob"),
    );
    assert_eq!(blocked_cell.state, CellState::Blocked);
    assert_eq!(blocked_cell.reasons, ["model_refused"]);

    let violated_cell = cell(
        &coverage,
        "resource.stale-reports",
        Operation::Write,
        Some("bob"),
    );
    assert_eq!(violated_cell.state, CellState::Violated);
    assert_eq!(violated_cell.basis[0].runs[0].run, true_run.id);
    assert_eq!(
        violated_cell.basis[0].finding_status,
        Some(FindingStatus::Verified)
    );
    // The finding's exposure is cross-principal: the no-login pair is not
    // decided by it.
    let other_pair = cell(&coverage, "resource.stale-reports", Operation::Write, None);
    assert_eq!(other_pair.state, CellState::Untested);
    // The read cells of the same property are untouched by a write lead.
    assert_eq!(
        cell(
            &coverage,
            "resource.stale-reports",
            Operation::Read,
            Some("bob")
        )
        .state,
        CellState::Untested
    );

    let refuted_cell = cell(
        &coverage,
        "resource.login-reports",
        Operation::Read,
        Some("bob"),
    );
    assert_eq!(refuted_cell.state, CellState::NotApplicable);
    assert!(refuted_cell.reasons[0].starts_with("refuted:"));
    assert_eq!(
        cell(&coverage, "resource.login-reports", Operation::Read, None).state,
        CellState::Untested
    );

    // A closed work item tests nothing.
    let withdrawn_cell = cell(
        &coverage,
        "resource.expiring-reports",
        Operation::Read,
        Some("bob"),
    );
    assert_eq!(withdrawn_cell.state, CellState::Untested);
    assert!(withdrawn_cell.basis[0].reason.starts_with("lead withdrawn"));

    assert!(
        coverage
            .cells
            .iter()
            .all(|cell| cell.state != CellState::Explored)
    );
    assert_eq!(coverage.counts["explored"], 0);
    assert_eq!(coverage.counts["violated"], 1);
    assert_eq!(coverage.counts["not_applicable"], 1);
}

#[test]
fn an_invalid_run_or_an_unpublished_run_never_marks_a_cell_tested() {
    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-invalid", "orders");
    for _ in 0..3 {
        fixture.run(&lead, OracleResult::Invalid, Cleanup::Complete, true);
    }
    fixture.run(&lead, OracleResult::Error, Cleanup::Complete, true);
    // An unpublished run sent its requests and records a false result, but
    // published nothing: it decides nothing.
    let unpublished = fixture.run(&lead, OracleResult::False, Cleanup::Complete, false);
    // A lead with only an unpublished run stays untested.
    let only_sent = fixture.read_lead("L-sent", "invoices");
    fixture.run(&only_sent, OracleResult::False, Cleanup::Complete, false);
    let coverage = fixture.coverage(&BTreeMap::new());

    let tested = cell(&coverage, "resource.orders", Operation::Read, Some("bob"));
    assert_eq!(tested.state, CellState::TestedInvalid);
    let runs = &tested.basis[0].runs;
    assert_eq!(runs.len(), 5);
    let sent = runs.iter().find(|run| run.run == unpublished.id).unwrap();
    assert!(!sent.counted && sent.record.is_none());
    assert_eq!(runs.iter().filter(|run| run.counted).count(), 4);

    let sent_only = cell(&coverage, "resource.invoices", Operation::Read, Some("bob"));
    assert_eq!(sent_only.state, CellState::Untested);
    assert!(!sent_only.basis[0].runs[0].counted);
    assert_eq!(coverage.counts["tested_no_violation"], 0);
}

/// Cleanup is recorded separately and never changes a result
/// (docs/adr/oracle-specifications.md): a run whose cleanup is unknown maps
/// by its result and carries the cleanup in its basis. A refuted lead or
/// finding is not applicable: the admitted policy allows the access.
#[test]
fn refuted_and_cleanup_unknown_runs_map_as_the_oracle_documents_say() {
    let mut fixture = Fixture::new();
    let negative = fixture.read_lead("L-false", "invoices");
    fixture.run(&negative, OracleResult::False, Cleanup::Unknown, true);
    let positive = fixture.read_lead("L-true", "orders");
    let positive_run = fixture.run(&positive, OracleResult::True, Cleanup::Unknown, true);
    let refuted = fixture.read_lead("L-refuted", "private_reports");
    let refuted_run = fixture.run(&refuted, OracleResult::True, Cleanup::Complete, true);
    let unread = fixture.read_lead("L-unread", "cached_reports");
    fixture.run(&unread, OracleResult::True, Cleanup::Complete, true);
    let findings = BTreeMap::from([
        (
            positive.lead_id.clone(),
            verified(Exposure::Unauthenticated, fixture.record_of(&positive_run)),
        ),
        (
            refuted.lead_id.clone(),
            finding(
                FindingStatus::Refuted,
                Exposure::CrossPrincipal,
                fixture.record_of(&refuted_run),
            ),
        ),
    ]);
    let coverage = fixture.coverage(&findings);

    let tested = cell(&coverage, "resource.invoices", Operation::Read, Some("bob"));
    assert_eq!(tested.state, CellState::TestedNoViolation);
    assert_eq!(tested.basis[0].runs[0].cleanup, Cleanup::Unknown);

    let violated = cell(&coverage, "resource.orders", Operation::Read, None);
    assert_eq!(violated.state, CellState::Violated);
    assert_eq!(violated.basis[0].runs[0].cleanup, Cleanup::Unknown);

    let refuted_cell = cell(
        &coverage,
        "resource.private-reports",
        Operation::Read,
        Some("bob"),
    );
    assert_eq!(refuted_cell.state, CellState::NotApplicable);
    assert_eq!(refuted_cell.reasons, ["finding_refuted"]);

    // A true result whose finding status was not read decides nothing: it
    // is blocked with the reason, never violated and never tested.
    for actor in [Some("bob"), None] {
        let blocked = cell(&coverage, "resource.cached-reports", Operation::Read, actor);
        assert_eq!(blocked.state, CellState::Blocked);
        assert_eq!(blocked.reasons, ["finding_status_unavailable"]);
    }
}

#[test]
fn a_discovery_added_cell_needs_a_reason_and_is_immutable() {
    let mut fixture = Fixture::new();
    let engagement = fixture.engagement.clone();
    let new = |owner: &str, actor: Option<&str>, reason: &str, added_by: &str| NewCoverageCell {
        engagement: engagement.clone(),
        resource: text("resource.exports"),
        operation: Operation::Read,
        owner: text(owner),
        actor: actor.map(text),
        reason: text(reason),
        added_by: text(added_by),
    };
    const WHY: &str = "Teapot site map lists /exports/{id}";
    let refusals = [
        // Blank after trimming every kind of whitespace.
        (
            new("alice", Some("bob"), " \t\n ", "discovery"),
            DiscoveryRefusal::ReasonRequired,
        ),
        (
            new("alice", Some("bob"), WHY, "\t"),
            DiscoveryRefusal::ReasonRequired,
        ),
        (
            new("mallory", Some("bob"), WHY, "discovery"),
            DiscoveryRefusal::UndeclaredPrincipal,
        ),
        (
            new("alice", Some("mallory"), WHY, "discovery"),
            DiscoveryRefusal::UndeclaredPrincipal,
        ),
        (
            new("alice", Some("alice"), WHY, "discovery"),
            DiscoveryRefusal::SamePrincipal,
        ),
        // bulletins readers = authenticated: bob may read alice's bulletins.
        (
            NewCoverageCell {
                resource: text("resource.bulletins"),
                ..new("alice", Some("bob"), WHY, "discovery")
            },
            DiscoveryRefusal::AllowedByAudience,
        ),
    ];
    let before = fixture.store.revision().unwrap();
    for (refused, refusal) in &refusals {
        let outcome = fixture.add(refused);
        assert!(
            matches!(outcome, Err(StoreError::CoverageCellRefused(found)) if found == *refusal),
            "{refusal:?}: {outcome:?}"
        );
    }
    assert_eq!(fixture.store.revision().unwrap(), before);
    let codes: Vec<_> = refusals
        .iter()
        .map(|(_, refusal)| StoreError::CoverageCellRefused(*refusal).error_code())
        .collect();
    assert_eq!(codes[0], crate::wire::ErrorCode::InputRequired);
    // Each refusal has its own cause, and the three declaration refusals
    // their own codes.
    let causes: BTreeSet<_> = refusals
        .iter()
        .map(|(_, refusal)| refusal.to_string())
        .collect();
    assert_eq!(causes.len(), 4);
    let distinct: BTreeSet<_> = codes[2..].iter().map(|code| format!("{code:?}")).collect();
    assert_eq!(distinct.len(), 3, "{codes:?}");
    // The no-login pair of bulletins is a cell, so discovery may add it.
    fixture
        .add(&NewCoverageCell {
            resource: text("resource.bulletins"),
            ..new("alice", None, WHY, "discovery")
        })
        .unwrap();
    // Reason and author are stored trimmed.
    fixture
        .add(&new(
            "alice",
            Some("bob"),
            &format!(" {WHY}\n"),
            " discovery ",
        ))
        .unwrap();

    // The table refuses a blank reason even past the API, and rows never
    // change or go away.
    let db = rusqlite::Connection::open(fixture.dir.path().join("state.sqlite3")).unwrap();
    assert!(
        db.execute(
            "INSERT INTO coverage_cells (engagement_id, resource, operation, owner, actor,
                 reason, added_by, recorded_at)
             VALUES ('local', 'resource.exports', 'read', 'alice', NULL, ' ', 'x', 'now')",
            [],
        )
        .is_err()
    );
    assert!(
        db.execute("UPDATE coverage_cells SET reason='other'", [])
            .is_err()
    );
    assert!(db.execute("DELETE FROM coverage_cells", []).is_err());
    // No state column: a cell's state cannot be stored, only derived.
    let columns: Vec<String> = db
        .prepare("SELECT name FROM pragma_table_info('coverage_cells')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(
        !columns.iter().any(|column| column == "state"),
        "{columns:?}"
    );

    let coverage = fixture.coverage(&BTreeMap::new());
    let discovered = cell(&coverage, "resource.exports", Operation::Read, Some("bob"));
    assert!(!discovered.declared && discovered.properties.is_empty());
    assert_eq!(discovered.discoveries.len(), 1);
    assert_eq!(
        discovered.discoveries[0].reason,
        "Teapot site map lists /exports/{id}"
    );
    assert_eq!(discovered.state, CellState::Untested);
}

#[test]
fn leads_that_name_no_cell_are_listed_with_a_reason() {
    let mut fixture = Fixture::new();
    fixture.lead(
        "L-catalog",
        "web-authz/private-object-read",
        "catalog",
        "alice",
        "bob",
    );
    fixture.lead(
        "L-nowrite",
        "web-authz/state-change",
        "invoices",
        "alice",
        "bob",
    );
    fixture.lead(
        "L-stranger",
        "web-authz/private-object-read",
        "orders",
        "alice",
        "mallory",
    );
    fixture.lead(
        "L-existence",
        "web-authz/existence",
        "orders",
        "alice",
        "bob",
    );
    let coverage = fixture.coverage(&BTreeMap::new());
    let reasons: BTreeMap<String, Vec<&str>> =
        coverage
            .unmapped_leads
            .iter()
            .fold(BTreeMap::new(), |mut found, item| {
                found
                    .entry(item.lead.as_str().to_owned())
                    .or_default()
                    .push(item.reason);
                found
            });
    assert_eq!(reasons["L-catalog"], ["pair_not_a_cell", "pair_not_a_cell"]);
    assert_eq!(reasons["L-nowrite"], ["no_declared_write"]);
    assert_eq!(reasons["L-stranger"], ["undeclared_principal"]);
    assert_eq!(reasons["L-existence"], ["class_without_oracle"]);
    assert!(coverage.cells.iter().all(|cell| cell.basis.is_empty()));
}

fn pair<'a>(coverage: &'a Coverage, resource: &str, owner: &str, actor: Option<&str>) -> &'a Cell {
    coverage
        .cells
        .iter()
        .find(|cell| {
            cell.resource == resource
                && cell.operation == Operation::Read
                && cell.owner == owner
                && cell.actor.as_deref() == actor
        })
        .unwrap_or_else(|| panic!("no cell {resource} read {owner}>{actor:?}"))
}

/// A run counts on the pair its record names. Re-targeting the lead moves
/// the lead's open claim, never the run's result.
#[test]
fn a_run_counts_on_the_pair_its_record_names_after_the_lead_changes() {
    let mut fixture = Fixture::new();
    let first = fixture.read_lead("L-moved", "orders");
    let run = fixture.run(&first, OracleResult::False, Cleanup::Complete, true);
    fixture.lead_with(
        "L-moved",
        2,
        READ_CLASS,
        "orders",
        &[("owner", "alice"), ("other", "carol")],
    );
    let coverage = fixture.coverage(&BTreeMap::new());
    let tested = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(tested.state, CellState::TestedNoViolation);
    assert_eq!(tested.basis[0].runs[0].run, run.id);
    assert!(tested.basis[0].runs[0].counted);
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", None).state,
        CellState::TestedNoViolation
    );
    let moved = pair(&coverage, "resource.orders", "alice", Some("carol"));
    assert_eq!(moved.state, CellState::Untested);
    assert_eq!(moved.basis[0].lead, first.lead_id);
    assert!(moved.basis[0].runs.is_empty(), "{moved:?}");
}

/// A lead that names no owner or other takes them from the operator's
/// binding, but a run on it still counts on the pair its record names.
#[test]
fn operator_bound_slots_place_a_lead_but_never_move_a_recorded_run() {
    let mut fixture = Fixture::new();
    // The template's operator-supplied owner and other.
    let bound = fixture.lead_with("L-bound", 1, READ_CLASS, "invoices", &[]);
    let only_owner = fixture.lead_with("L-owner", 1, READ_CLASS, "orders", &[("owner", "carol")]);
    let coverage = fixture.coverage(&BTreeMap::new());
    let reasons: Vec<_> = coverage
        .unmapped_leads
        .iter()
        .map(|item| (item.lead.as_str(), item.reason))
        .collect();
    assert!(reasons.contains(&("L-bound", "slots_incomplete")));
    assert!(reasons.contains(&("L-owner", "slots_incomplete")));

    fixture.operator_slots = [
        ("owner".to_owned(), "alice".to_owned()),
        ("other".to_owned(), "bob".to_owned()),
    ]
    .into();
    let coverage = fixture.coverage(&BTreeMap::new());
    assert!(
        coverage.unmapped_leads.is_empty(),
        "{:?}",
        coverage.unmapped_leads
    );
    assert_eq!(
        pair(&coverage, "resource.invoices", "alice", Some("bob")).basis[0].lead,
        bound.lead_id
    );
    // The lead's own owner wins; the operator supplies only `other`.
    assert_eq!(
        pair(&coverage, "resource.orders", "carol", Some("bob")).basis[0].lead,
        only_owner.lead_id
    );

    // A verified finding on a run recorded as alice>bob stays there after
    // the operator's owner binding moves to carol.
    let run = fixture.run_with(
        &bound,
        OracleResult::True,
        Cleanup::Complete,
        Publish::Yes(Tested::of(&bound).owner("alice").other("bob")),
        "verify",
    );
    fixture
        .operator_slots
        .insert("owner".to_owned(), "carol".to_owned());
    let coverage = fixture.coverage(&BTreeMap::from([(
        bound.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&run)),
    )]));
    let violated = pair(&coverage, "resource.invoices", "alice", Some("bob"));
    assert_eq!(violated.state, CellState::Violated);
    assert_eq!(violated.basis[0].runs[0].run, run.id);
    let current = pair(&coverage, "resource.invoices", "carol", Some("bob"));
    assert_eq!(current.state, CellState::Untested);
    assert!(current.basis[0].runs.is_empty());
}

/// Closing a lead tests nothing; its published runs still count.
#[test]
fn a_closed_leads_published_runs_still_count() {
    let mut fixture = Fixture::new();
    let withdrawn = fixture.read_lead("L-withdrawn", "orders");
    fixture.run(&withdrawn, OracleResult::False, Cleanup::Complete, true);
    fixture.event(&withdrawn, LeadEventKind::Withdrawn);
    let duplicate = fixture.read_lead("L-duplicate", "invoices");
    fixture.run(&duplicate, OracleResult::Invalid, Cleanup::Complete, true);
    let original = fixture.read_lead("L-original", "private_reports");
    fixture.event(
        &duplicate,
        LeadEventKind::Duplicate {
            lead_id: original.lead_id.clone(),
        },
    );
    let closed = fixture.read_lead("L-closed", "cached_reports");
    fixture.event(&closed, LeadEventKind::Withdrawn);
    let coverage = fixture.coverage(&BTreeMap::new());
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", Some("bob")).state,
        CellState::TestedNoViolation
    );
    assert_eq!(
        pair(&coverage, "resource.invoices", "alice", Some("bob")).state,
        CellState::TestedInvalid
    );
    let untested = pair(&coverage, "resource.cached-reports", "alice", Some("bob"));
    assert_eq!(untested.state, CellState::Untested);
    assert!(
        untested.basis[0]
            .reason
            .contains("closing a lead tests nothing")
    );
}

/// A run counts only when every part 1..of is linked, and only a verify run
/// decides a cell: a published retest's result goes to the finding status.
#[test]
fn a_partly_published_run_or_a_retest_never_marks_a_cell_tested() {
    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-parts", "orders");
    let partial = fixture.run_with(
        &lead,
        OracleResult::False,
        Cleanup::Complete,
        Publish::Partly(Tested::of(&lead)),
        "verify",
    );
    let retested = fixture.read_lead("L-retest", "invoices");
    let mut retest = Tested::of(&retested);
    retest.kind = "retest";
    fixture.run_with(
        &retested,
        OracleResult::False,
        Cleanup::Complete,
        Publish::Yes(retest),
        "retest",
    );
    let coverage = fixture.coverage(&BTreeMap::new());
    let parts = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(parts.state, CellState::Untested);
    let run = &parts.basis[0].runs[0];
    assert_eq!(run.run, partial.id);
    assert_eq!(run.publication, Publication::Incomplete);
    assert!(!run.counted && run.record.is_none());

    let retest_cell = pair(&coverage, "resource.invoices", "alice", Some("bob"));
    assert_eq!(retest_cell.state, CellState::Untested);
    let run = &retest_cell.basis[0].runs[0];
    assert_eq!(run.publication, Publication::Complete);
    assert!(!run.counted);
    assert_eq!(
        run.note,
        Some("not a verify run; the finding status covers it")
    );
    assert_eq!(coverage.counts["tested_no_violation"], 0);
}

/// A run's read route is in its basis. A false through an alternate route,
/// or through a route that names the actor, covers that route only.
#[test]
fn a_run_through_another_read_route_carries_a_caveat() {
    let mut fixture = Fixture::new();
    let plain = fixture.read_lead("L-plain", "memos");
    fixture.run(&plain, OracleResult::False, Cleanup::Complete, true);
    let mirror = fixture.lead("L-mirror", READ_CLASS, "memos", "bob", "alice");
    fixture.run_with(
        &mirror,
        OracleResult::False,
        Cleanup::Complete,
        Publish::Yes(Tested::of(&mirror).read("operation.memos.read.mirror")),
        "verify",
    );
    let actor = fixture.read_lead("L-actor", "notes");
    fixture.run(&actor, OracleResult::False, Cleanup::Complete, true);
    let coverage = fixture.coverage(&BTreeMap::new());

    let declared = pair(&coverage, "resource.memos", "alice", Some("bob"));
    assert_eq!(declared.state, CellState::TestedNoViolation);
    assert_eq!(
        declared.basis[0].runs[0].read_route.as_deref(),
        Some("operation.memos.read")
    );
    assert!(declared.caveats.is_empty(), "{declared:?}");

    for actor in [Some("alice"), None] {
        let alternate = pair(&coverage, "resource.memos", "bob", actor);
        assert_eq!(alternate.state, CellState::TestedNoViolation);
        assert_eq!(
            alternate.basis[0].runs[0].read_route.as_deref(),
            Some("operation.memos.read.mirror")
        );
        assert_eq!(alternate.caveats.len(), 1);
        assert!(alternate.caveats[0].contains("covers that route only"));
    }

    let named = pair(&coverage, "resource.notes", "alice", Some("bob"));
    assert_eq!(named.state, CellState::TestedNoViolation);
    assert_eq!(
        named.basis[0].runs[0].read_route.as_deref(),
        Some("operation.notes.read")
    );
    assert!(
        named.caveats[0].contains("operation.notes.read"),
        "{named:?}"
    );
}

/// Several leads on one cell: the highest contribution decides, in the
/// order violated > blocked finding > not_applicable > tested_no_violation
/// > tested_invalid > blocked lead > untested.
#[test]
fn contributions_on_one_cell_decide_in_a_fixed_order() {
    let mut fixture = Fixture::new();
    let mut findings = BTreeMap::new();
    let state = |fixture: &Fixture, findings: &BTreeMap<LeadId, FindingRead>| {
        pair(
            &fixture.coverage(findings),
            "resource.orders",
            "alice",
            Some("bob"),
        )
        .state
    };
    fixture.read_lead("L-1-untested", "orders");
    assert_eq!(state(&fixture, &findings), CellState::Untested);

    let blocked = fixture.read_lead("L-2-blocked", "orders");
    fixture.event(
        &blocked,
        LeadEventKind::Blocked {
            code: text("model_refused"),
        },
    );
    assert_eq!(state(&fixture, &findings), CellState::Blocked);

    let invalid = fixture.read_lead("L-3-invalid", "orders");
    fixture.run(&invalid, OracleResult::Invalid, Cleanup::Complete, true);
    assert_eq!(state(&fixture, &findings), CellState::TestedInvalid);

    let negative = fixture.read_lead("L-4-false", "orders");
    fixture.run(&negative, OracleResult::False, Cleanup::Complete, true);
    assert_eq!(state(&fixture, &findings), CellState::TestedNoViolation);

    let refuted = fixture.read_lead("L-5-refuted", "orders");
    let run = fixture.run(&refuted, OracleResult::True, Cleanup::Complete, true);
    findings.insert(
        refuted.lead_id.clone(),
        finding(
            FindingStatus::Refuted,
            Exposure::CrossPrincipal,
            fixture.record_of(&run),
        ),
    );
    assert_eq!(state(&fixture, &findings), CellState::NotApplicable);

    let conditional = fixture.read_lead("L-6-conditional", "orders");
    let run = fixture.run(&conditional, OracleResult::True, Cleanup::Complete, true);
    findings.insert(
        conditional.lead_id.clone(),
        finding(
            FindingStatus::Conditional,
            Exposure::CrossPrincipal,
            fixture.record_of(&run),
        ),
    );
    let coverage = fixture.coverage(&findings);
    let cell = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(cell.state, CellState::Blocked);
    assert_eq!(cell.reasons, ["finding_conditional"]);

    let positive = fixture.read_lead("L-7-true", "orders");
    let run = fixture.run(&positive, OracleResult::True, Cleanup::Complete, true);
    findings.insert(
        positive.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&run)),
    );
    let coverage = fixture.coverage(&findings);
    let cell = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(cell.state, CellState::Violated);
    assert_eq!(cell.basis.len(), 7);
    let contributed: Vec<_> = cell.basis.iter().map(|basis| basis.contributes).collect();
    assert_eq!(
        contributed,
        [
            CellState::Untested,
            CellState::Blocked,
            CellState::TestedInvalid,
            CellState::TestedNoViolation,
            CellState::NotApplicable,
            CellState::Blocked,
            CellState::Violated,
        ]
    );
}

/// A `true` on one lead and a valid `false` on another: the finding's
/// exposure decides its pair, and the false decides the other.
#[test]
fn a_true_on_one_lead_and_a_false_on_another_each_decide_their_pair() {
    let mut fixture = Fixture::new();
    let positive = fixture.read_lead("L-true", "orders");
    let positive_run = fixture.run(&positive, OracleResult::True, Cleanup::Complete, true);
    let negative = fixture.read_lead("L-false", "orders");
    fixture.run(&negative, OracleResult::False, Cleanup::Complete, true);
    let coverage = fixture.coverage(&BTreeMap::from([(
        positive.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&positive_run)),
    )]));
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", Some("bob")).state,
        CellState::Violated
    );
    let unauthenticated = pair(&coverage, "resource.orders", "alice", None);
    assert_eq!(unauthenticated.state, CellState::TestedNoViolation);
    assert_eq!(unauthenticated.basis.len(), 2);
}

/// Every way a finding read can fail blocks the cell with its own reason.
#[test]
fn each_failed_finding_read_blocks_with_its_own_reason() {
    for (read, reason) in [
        (FindingRead::Unavailable, "finding_status_unavailable"),
        (FindingRead::ReadFailed, "finding_read_failed"),
        (FindingRead::IntegrityFailure, "integrity_failure"),
        (FindingRead::NotEstablished, "finding_not_established"),
    ] {
        let mut fixture = Fixture::new();
        let lead = fixture.read_lead("L-true", "orders");
        fixture.run(&lead, OracleResult::True, Cleanup::Complete, true);
        let coverage = fixture.coverage(&BTreeMap::from([(lead.lead_id.clone(), read)]));
        for actor in [Some("bob"), None] {
            let cell = pair(&coverage, "resource.orders", "alice", actor);
            assert_eq!(cell.state, CellState::Blocked);
            assert_eq!(cell.reasons, [reason]);
        }
    }
}

/// `violated` only ever comes from the run the finding names. A verified
/// finding whose status record names no counted run of the lead is not
/// placed: every counted `true` run's pairs are blocked with
/// `finding_record_unmatched`, and each run's basis says why.
#[test]
fn a_finding_whose_record_names_no_counted_run_is_not_placed() {
    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-unmatched", "orders");
    let first = fixture.run(&lead, OracleResult::True, Cleanup::Complete, true);
    // The lead moves to carol, and a second true run tests alice>carol.
    let moved = fixture.lead_with(
        "L-unmatched",
        2,
        READ_CLASS,
        "orders",
        &[("owner", "alice"), ("other", "carol")],
    );
    let second = fixture.run(&moved, OracleResult::True, Cleanup::Complete, true);
    for record in [None, Some(VerificationId::generate())] {
        let coverage = fixture.coverage(&BTreeMap::from([(
            lead.lead_id.clone(),
            verified(Exposure::CrossPrincipal, record),
        )]));
        assert_eq!(coverage.counts["violated"], 0);
        for (actor, run) in [
            (Some("bob"), &first),
            (None, &first),
            (Some("carol"), &second),
        ] {
            let cell = pair(&coverage, "resource.orders", "alice", actor);
            assert_eq!(cell.state, CellState::Blocked, "{actor:?}");
            assert_eq!(cell.reasons, ["finding_record_unmatched"]);
            let basis = cell.basis[0]
                .runs
                .iter()
                .find(|basis| basis.run == run.id)
                .unwrap();
            assert!(basis.counted);
            assert_eq!(basis.note, Some(UNMATCHED_NOTE));
        }
    }
    // Naming the second run places the finding on alice>carol only; the
    // first run's pairs decide nothing from it.
    let coverage = fixture.coverage(&BTreeMap::from([(
        lead.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&second)),
    )]));
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", Some("carol")).state,
        CellState::Violated
    );
    assert_eq!(coverage.counts["violated"], 1);
    let first_pair = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(first_pair.state, CellState::Untested);
    assert!(first_pair.basis[0].runs[0].note.is_none());
}

fn seen(resource: &str, operation: Operation, owner: &str, actor: Option<&str>) -> Exploration {
    Exploration {
        resource: resource.to_owned(),
        operation,
        owner: owner.to_owned(),
        actor: actor.map(str::to_owned),
        evidence: format!(
            "Teapot authorization matrix: GET /{resource} as {} against reference {owner} (denied)",
            actor.unwrap_or("anon")
        ),
    }
}

impl Fixture {
    fn explored(&self, explored: &[Exploration]) -> Coverage {
        let reader = ReadStore::open(&self.dir.path().join("state.sqlite3")).unwrap();
        let (leads, discovered) = reader
            .snapshot(|snapshot| snapshot.scope(self.engagement.clone())?.coverage_inputs())
            .unwrap();
        derive_explored(
            &self.declared(),
            &leads,
            &discovered,
            &BTreeMap::new(),
            explored,
        )
    }
}

/// A matrix comparison of bob against alice's reference on an orders read
/// explores exactly alice>bob's read cell: not carol>bob, not bob's own
/// cells, not the no-login cell, not the write cell.
#[test]
fn explored_comes_only_from_a_comparison_for_the_cells_owner_and_actor() {
    let fixture = Fixture::new();
    // `derive` reads no exploration at all.
    assert_eq!(fixture.coverage(&BTreeMap::new()).counts["explored"], 0);
    let coverage = fixture.explored(&[seen(
        "resource.orders",
        Operation::Read,
        "alice",
        Some("bob"),
    )]);
    for cell in &coverage.cells {
        let expected = cell.resource == "resource.orders"
            && cell.operation == Operation::Read
            && cell.owner == "alice"
            && cell.actor.as_deref() == Some("bob");
        assert_eq!(
            cell.state == CellState::Explored,
            expected,
            "{:?} {:?} {}>{:?}",
            cell.resource,
            cell.operation,
            cell.owner,
            cell.actor
        );
        assert_eq!(!cell.explored.is_empty(), expected);
    }
    let cell = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(
        cell.reasons,
        [
            "Teapot's authorization matrix recorded bob sending alice's read request on this resource, with no valid test"
        ]
    );
    assert_eq!(
        cell.explored,
        [
            "Teapot authorization matrix: GET /resource.orders as bob against reference alice (denied)"
        ]
    );
    assert_eq!(coverage.counts["explored"], 1);
    // No login is its own actor.
    let coverage = fixture.explored(&[seen("resource.orders", Operation::Read, "alice", None)]);
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", None).state,
        CellState::Explored
    );
    assert_eq!(
        pair(&coverage, "resource.orders", "alice", Some("bob")).state,
        CellState::Untested
    );
    assert_eq!(
        pair(&coverage, "resource.orders", "carol", None).state,
        CellState::Untested
    );
}

/// Explored sits just above untested: every state a lead or run decides,
/// a blocked lead and an invalid test included, keeps its place, and the
/// exploration is still listed on the cell.
#[test]
fn explored_never_outranks_a_state_a_lead_or_run_decides() {
    let mut fixture = Fixture::new();
    let explored = [
        seen("resource.orders", Operation::Read, "alice", Some("bob")),
        seen("resource.invoices", Operation::Read, "alice", Some("bob")),
        seen("resource.bulletins", Operation::Read, "alice", None),
        seen(
            "resource.tenant-notes",
            Operation::Read,
            "alice",
            Some("bob"),
        ),
    ];
    // An open lead with no run decides nothing: explored takes the cell.
    fixture.read_lead("L-open", "tenant_notes");
    let negative = fixture.read_lead("L-false", "orders");
    fixture.run(&negative, OracleResult::False, Cleanup::Complete, true);
    let invalid = fixture.read_lead("L-invalid", "invoices");
    fixture.run(&invalid, OracleResult::Invalid, Cleanup::Complete, true);
    let blocked = fixture.lead("L-blocked", READ_CLASS, "bulletins", "alice", "bob");
    fixture.event(
        &blocked,
        LeadEventKind::Blocked {
            code: text("model_refused"),
        },
    );
    let coverage = fixture.explored(&explored);
    let orders = pair(&coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(orders.state, CellState::TestedNoViolation);
    assert!(!orders.explored.is_empty());
    let invoices = pair(&coverage, "resource.invoices", "alice", Some("bob"));
    assert_eq!(invoices.state, CellState::TestedInvalid);
    assert!(!invoices.explored.is_empty());
    let bulletins = pair(&coverage, "resource.bulletins", "alice", None);
    assert_eq!(bulletins.state, CellState::Blocked);
    assert_eq!(bulletins.reasons, ["model_refused"]);
    assert!(!bulletins.explored.is_empty());
    let notes = pair(&coverage, "resource.tenant-notes", "alice", Some("bob"));
    assert_eq!(notes.state, CellState::Explored);
    assert_eq!(notes.basis.len(), 1, "the open lead stays in the basis");
    // An unpublished run is a visited URL: it never marks a cell tested,
    // and exploration does not change that.
    let unpublished = fixture.read_lead("L-unpublished", "tenant_notes");
    fixture.run(&unpublished, OracleResult::False, Cleanup::Complete, false);
    let coverage = fixture.explored(&explored);
    assert_eq!(
        pair(&coverage, "resource.tenant-notes", "alice", Some("bob")).state,
        CellState::Explored
    );
}

/// bn-242l: the report's coverage section is the compact view of this
/// derivation over a store with every derivable state. Its counts are the
/// derivation's, each cell names the leads, counted runs and records that
/// decided it, and the disclosure and the not-inventoried list are present.
#[test]
fn the_reports_coverage_section_counts_each_state_of_a_mixed_store() {
    use crate::report::{ReportCoverage, SURFACE_NOT_READ};

    let mut fixture = Fixture::new();
    fixture.read_lead("L-untested", "orders");
    let negative = fixture.read_lead("L-false", "invoices");
    let false_run = fixture.run(&negative, OracleResult::False, Cleanup::Complete, true);
    let invalid = fixture.read_lead("L-invalid", "private_reports");
    fixture.run(&invalid, OracleResult::Invalid, Cleanup::Complete, true);
    let blocked = fixture.read_lead("L-blocked", "cached_reports");
    fixture.event(
        &blocked,
        LeadEventKind::Blocked {
            code: text("model_refused"),
        },
    );
    let violated = fixture.lead("L-violated", WRITE_CLASS, "stale_reports", "alice", "bob");
    let true_run = fixture.run(&violated, OracleResult::True, Cleanup::Complete, true);
    // `notes` reads through a route that names the actor: a caveat.
    let actor = fixture.read_lead("L-actor", "notes");
    fixture.run(&actor, OracleResult::False, Cleanup::Complete, true);
    let findings = BTreeMap::from([(
        violated.lead_id.clone(),
        verified(Exposure::CrossPrincipal, fixture.record_of(&true_run)),
    )]);
    let coverage = fixture.coverage(&findings);
    let section = ReportCoverage::of(&coverage);

    // Every state is counted, as the derivation counts it.
    assert_eq!(section.counts.len(), CellState::ALL.len());
    for state in CellState::ALL {
        assert_eq!(
            section.counts[&state],
            coverage.counts[state.as_str()],
            "{state:?}"
        );
    }
    assert_eq!(section.counts.values().sum::<usize>(), section.cells.len());
    assert_eq!(section.counts[&CellState::Violated], 1);
    assert_eq!(section.counts[&CellState::Explored], 0);
    assert!(section.counts[&CellState::TestedNoViolation] >= 2);
    assert!(section.counts[&CellState::TestedInvalid] >= 1);
    assert!(section.counts[&CellState::Blocked] >= 2);
    assert!(section.counts[&CellState::Untested] > 0);
    assert_eq!(section.surface, SURFACE_NOT_READ);
    assert_eq!(section.disclosure, DISCLOSURE);
    assert_eq!(section.excluded_pairs, coverage.excluded_pairs.len());

    let find = |resource: &str, operation: Operation, actor: Option<&str>| {
        section
            .cells
            .iter()
            .find(|cell| {
                cell.resource == resource
                    && cell.operation == operation
                    && cell.owner == "alice"
                    && cell.actor.as_deref() == actor
            })
            .unwrap()
    };
    let tested = find("resource.invoices", Operation::Read, Some("bob"));
    assert_eq!(tested.state, CellState::TestedNoViolation);
    assert_eq!(tested.leads, std::slice::from_ref(&negative.lead_id));
    assert_eq!(tested.runs, std::slice::from_ref(&false_run.id));
    assert_eq!(tested.records, [fixture.record_of(&false_run).unwrap()]);
    let hit = find("resource.stale-reports", Operation::Write, Some("bob"));
    assert_eq!(hit.state, CellState::Violated);
    assert_eq!(hit.runs, std::slice::from_ref(&true_run.id));
    assert_eq!(
        find("resource.cached-reports", Operation::Read, Some("bob")).reasons,
        ["model_refused"]
    );
    let mirrored = find("resource.notes", Operation::Read, Some("bob"));
    assert_eq!(mirrored.caveats.len(), 1, "{mirrored:?}");

    let markdown = section.render_markdown();
    assert!(
        markdown.starts_with(&format!(
            "## Coverage ({} cells)\n\n{DISCLOSURE}\n",
            section.cells.len()
        )),
        "{markdown}"
    );
    let counts = CellState::ALL
        .iter()
        .map(|state| format!("{} {}", state.as_str(), section.counts[state]))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(
        markdown.contains(&format!("- Counts: {counts}\n")),
        "{markdown}"
    );
    assert!(
        markdown.contains("scourge map shows exploration"),
        "{markdown}"
    );
    assert!(markdown.contains("Route caveats:"), "{markdown}");
    // A caveat is shown as code: nothing in it can break the Markdown.
    assert!(
        markdown.contains(&format!("`{}`\n", mirrored.caveats[0])),
        "{markdown}"
    );
    assert_eq!(
        markdown.matches("| `resource.").count(),
        section.cells.len(),
        "one row per cell"
    );
    for gap in &section.not_inventoried {
        assert!(markdown.contains(&format!("- `{}`: {}", gap.kind, gap.detail)));
    }
    assert!(
        !markdown.contains("coverage witness"),
        "lead text is withheld"
    );

    // The strict JSON is closed and decodes back to the same section, and
    // a second derivation of the same store gives the same bytes.
    let json = crate::canonical::encode(&serde_json::to_value(&section).unwrap(), None).unwrap();
    let decoded: ReportCoverage = crate::canonical::from_canonical_slice(&json).unwrap();
    assert_eq!(decoded, section);
    let again = ReportCoverage::of(&fixture.coverage(&findings));
    let again_json =
        crate::canonical::encode(&serde_json::to_value(&again).unwrap(), None).unwrap();
    assert_eq!(again_json, json);
    assert_eq!(again.render_markdown(), markdown);
}

/// bn-242l: an invalid or error run, or an unpublished false, never shows a
/// cell as tested in the report: the section shows `tested_invalid` and
/// counts no `tested_no_violation`.
#[test]
fn an_invalid_run_never_shows_a_cell_tested_in_the_report() {
    use crate::report::ReportCoverage;

    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-invalid", "orders");
    let invalid = fixture.run(&lead, OracleResult::Invalid, Cleanup::Complete, true);
    fixture.run(&lead, OracleResult::Error, Cleanup::Complete, true);
    let unpublished = fixture.run(&lead, OracleResult::False, Cleanup::Complete, false);
    let section = ReportCoverage::of(&fixture.coverage(&BTreeMap::new()));

    assert_eq!(section.counts[&CellState::TestedNoViolation], 0);
    let cell = section
        .cells
        .iter()
        .find(|cell| {
            cell.resource == "resource.orders"
                && cell.operation == Operation::Read
                && cell.owner == "alice"
                && cell.actor.as_deref() == Some("bob")
        })
        .unwrap();
    assert_eq!(cell.state, CellState::TestedInvalid);
    assert!(cell.runs.contains(&invalid.id));
    // The unpublished run sent requests and decides nothing: it is not
    // among the counted runs.
    assert!(!cell.runs.contains(&unpublished.id));
    let markdown = section.render_markdown();
    assert!(markdown.contains("| tested_invalid |"), "{markdown}");
    assert!(!markdown.contains("| tested_no_violation |"), "{markdown}");
}

/// bn-242l review 1: whose records count follows the audience, as the
/// status function rules. Under `third_party` a shared-custody run counts
/// for nothing, a `false` included; an isolated one counts. Internally
/// every custody counts.
#[test]
fn under_third_party_only_an_isolated_record_counts() {
    let mut fixture = Fixture::new();
    let shared = fixture.read_lead("L-shared", "orders");
    let shared_run = fixture.run(&shared, OracleResult::False, Cleanup::Complete, true);
    let isolated = fixture.read_lead("L-isolated", "invoices");
    fixture.run_with(
        &isolated,
        OracleResult::False,
        Cleanup::Complete,
        Publish::Yes(Tested::of(&isolated).custody("isolated")),
        "verify",
    );

    let internal = fixture.coverage(&BTreeMap::new());
    for resource in ["resource.orders", "resource.invoices"] {
        assert_eq!(
            cell(&internal, resource, Operation::Read, Some("bob")).state,
            CellState::TestedNoViolation
        );
    }

    fixture.audience = Audience::ThirdParty;
    let third = fixture.coverage(&BTreeMap::new());
    for actor in [Some("bob"), None] {
        let orders = cell(&third, "resource.orders", Operation::Read, actor);
        assert_eq!(orders.state, CellState::Untested, "{orders:?}");
        let run = &orders.basis[0].runs[0];
        assert_eq!(run.run, shared_run.id);
        assert!(!run.counted);
        assert_eq!(
            run.note,
            Some("shared custody: does not qualify for this audience")
        );
    }
    assert_eq!(
        cell(&third, "resource.invoices", Operation::Read, Some("bob")).state,
        CellState::TestedNoViolation
    );
}

/// bn-242l review 2: a run counts only when its record re-evaluates at the
/// snapshot. A stale record or one that failed re-evaluation is listed with
/// its note and counts for nothing; one that agrees counts. A counted run no
/// coherent read re-evaluated (`unchecked`) still counts, and the answer
/// says what that leaves unknown.
#[test]
fn a_record_that_does_not_reevaluate_never_counts() {
    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-false", "orders");
    fixture.run(&lead, OracleResult::False, Cleanup::Complete, true);
    let unchecked = fixture.coverage(&BTreeMap::new());
    assert_eq!(
        cell(&unchecked, "resource.orders", Operation::Read, Some("bob")).state,
        CellState::TestedNoViolation
    );
    assert_eq!(
        unchecked.not_inventoried.last(),
        Some(&REEVALUATION_UNCHECKED)
    );

    for (standing, state, note) in [
        (Standing::Agrees, CellState::TestedNoViolation, None),
        (
            Standing::Stale,
            CellState::Untested,
            Some("record stale at this snapshot"),
        ),
        (
            Standing::IntegrityFailure,
            CellState::Untested,
            Some("record failed re-evaluation at this snapshot"),
        ),
    ] {
        let mut inputs = fixture.inputs();
        inputs.leads[0].runs[0].standing = standing;
        let coverage = derive(
            &fixture.declared(),
            &inputs.leads,
            &inputs.discovered,
            &BTreeMap::new(),
        );
        let orders = cell(&coverage, "resource.orders", Operation::Read, Some("bob"));
        assert_eq!(orders.state, state, "{standing:?}");
        let run = &orders.basis[0].runs[0];
        assert_eq!(run.standing, standing);
        assert_eq!(run.note, note);
        assert_eq!(run.counted, note.is_none());
        // Every run was re-evaluated: no gap is stated.
        assert!(!coverage.not_inventoried.contains(&REEVALUATION_UNCHECKED));
    }
}

/// bn-242l review 3: a historical snapshot claims no current finding; its
/// counted `true` run blocks the pair with `historical_snapshot`. An
/// integrity failure still reads as one, historical or not.
#[test]
fn a_historical_finding_blocks_as_historical_not_integrity() {
    assert_eq!(finding_read(false, false, None), FindingRead::Historical);
    assert_eq!(
        finding_read(false, true, None),
        FindingRead::IntegrityFailure
    );
    assert_eq!(
        finding_read(true, true, None),
        FindingRead::IntegrityFailure
    );
    assert_eq!(finding_read(true, false, None), FindingRead::NotEstablished);

    let mut fixture = Fixture::new();
    let lead = fixture.read_lead("L-true", "orders");
    fixture.run(&lead, OracleResult::True, Cleanup::Complete, true);
    let coverage = fixture.coverage(&BTreeMap::from([(
        lead.lead_id.clone(),
        FindingRead::Historical,
    )]));
    for actor in [Some("bob"), None] {
        let orders = cell(&coverage, "resource.orders", Operation::Read, actor);
        assert_eq!(orders.state, CellState::Blocked);
        assert_eq!(orders.reasons, ["historical_snapshot"]);
    }
}

/// M3.6a: every cell is in exactly one slice, a resource class is never
/// split, the same inputs give the same slices, and recorded work or a
/// discovery-only resource never moves a declared resource.
#[test]
fn slices_partition_every_cell_by_resource_class_deterministically() {
    let fixture = Fixture::new();
    let declared = fixture.declared();
    let all = derive(&declared, &[], &[], &BTreeMap::new()).cells;
    let resources: std::collections::BTreeSet<&str> =
        all.iter().map(|cell| cell.resource.as_str()).collect();
    assert!(
        resources.len() >= 2,
        "the fixture declares several resources"
    );
    for of in [1, 2, 3, resources.len(), resources.len() + 2] {
        let slices = slices(&declared, &[], of);
        assert_eq!(slices.len(), of);
        assert_eq!(slices, super::slices(&declared, &[], of), "deterministic");
        let mut seen = Vec::new();
        for (index, slice) in slices.iter().enumerate() {
            assert_eq!((slice.index, slice.of), (index + 1, of));
            for cell in &slice.cells {
                assert!(slice.resources.contains(&cell.resource));
                seen.push(CellKey {
                    resource: cell.resource.clone(),
                    operation: cell.operation,
                    owner: cell.owner.clone(),
                    actor: cell.actor.clone(),
                });
            }
        }
        let mut expected: Vec<CellKey> = all
            .iter()
            .map(|cell| CellKey {
                resource: cell.resource.clone(),
                operation: cell.operation,
                owner: cell.owner.clone(),
                actor: cell.actor.clone(),
            })
            .collect();
        seen.sort();
        expected.sort();
        assert_eq!(seen, expected, "every cell exactly once (of {of})");
        let owners: Vec<&String> = slices.iter().flat_map(|slice| &slice.resources).collect();
        let unique: std::collections::BTreeSet<&&String> = owners.iter().collect();
        assert_eq!(owners.len(), unique.len(), "no resource in two slices");
    }
    // One slice holds everything; more slices than resources leaves some
    // empty rather than splitting a resource.
    assert_eq!(slices(&declared, &[], 1)[0].cells.len(), all.len());
    let many = slices(&declared, &[], resources.len() + 2);
    assert_eq!(
        many.iter().filter(|slice| slice.cells.is_empty()).count(),
        2
    );

    // A discovery-only resource lands in one slice and moves nothing else.
    let before = slices(&declared, &[], 2);
    let principal = |index: usize| {
        declared
            .principals
            .keys()
            .nth(index)
            .unwrap()
            .as_str()
            .to_owned()
    };
    let found = DiscoveredCell {
        key: CellKey {
            resource: "resource.discovered-only".to_owned(),
            operation: Operation::Read,
            owner: principal(0),
            actor: Some(principal(1)),
        },
        reason: "seen in the site map".to_owned(),
        added_by: "agent".to_owned(),
        recorded_at: "2026-12-16T00:00:00Z".to_owned(),
    };
    let after = slices(&declared, std::slice::from_ref(&found), 2);
    for (old, new) in before.iter().zip(&after) {
        for resource in &old.resources {
            assert!(new.resources.contains(resource), "{resource} moved");
        }
    }
    assert_eq!(
        after
            .iter()
            .filter(|slice| slice.resources.contains(&found.key.resource))
            .count(),
        1
    );
}
