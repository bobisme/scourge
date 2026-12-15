use std::{cell::RefCell, path::PathBuf, rc::Rc};

use super::*;
use crate::{
    engagement::{EngagementDraft, PassPin},
    ids::EngagementId,
    store::StoreError,
};

const ENGAGEMENT: &str =
    include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
const EXAMPLE: &str = include_str!("../../../../fixtures/target/referee/operations.toml");
const ORIGIN: &str = "http://127.0.0.1:3000";

/// F-51's first three stanzas: orders has no canary-capable field, invoices
/// has no remove route, and tenant_notes is registered but its plant response
/// (scripted below) does not establish creation.
fn f51_declaration() -> String {
    let declaration = ENGAGEMENT
        .replace(
            r#"plant = { operation = "operation.orders.create", id_from = "selector.orders.response.id", fields = ["selector.orders.note", "selector.orders.detail"] }"#,
            r#"plant = { operation = "operation.orders.create", id_from = "selector.orders.response.id", fields = ["selector.orders.total"] }"#,
        )
        .replace(
            r#"remove = "operation.invoices.delete""#,
            r#"remove = "operation.invoices.archive""#,
        );
    assert_ne!(declaration, ENGAGEMENT);
    declaration
}

fn manifest(declaration: &str) -> ManifestRevision {
    let draft = EngagementDraft::parse_toml(declaration.as_bytes()).unwrap();
    let reference = draft.settings().pass_ref.clone();
    draft
        .accept(PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
        })
        .unwrap()
}

fn plan(manifest: &ManifestRevision) -> CheckPlan {
    CheckPlan::new(
        manifest.settings(),
        manifest.principals(),
        manifest.properties(),
        Some(&"alice".parse().unwrap()),
    )
}

/// What every reader derives for one check run: its listed effects, `run
/// show`'s effects, and the attention status and `next` both read (bn-3ftz).
fn read_effects(
    path: &std::path::Path,
    scope: &RequestScope,
    run: &crate::ids::RunId,
) -> (Effect, Effect, crate::store::entry::RunAttention, bool) {
    let reader = crate::store::read::ReadStore::open(path).unwrap();
    let shown = reader
        .recover(scope, crate::store::read::RecoverySelector::Run(run))
        .unwrap()
        .established_effects();
    reader
        .snapshot(|snapshot| {
            let scope = snapshot.scope(scope.engagement.clone())?;
            let listed = scope
                .runs(None, 100, 0)?
                .into_iter()
                .find(|view| view.run.id == *run)
                .unwrap()
                .effects;
            let entry = scope.entry_status()?;
            let unknown_first = entry.attention.as_ref().is_some_and(|attention| {
                attention.reason == crate::store::entry::AttentionReason::UnknownEffects
            });
            Ok((listed, shown, entry.run_attention, unknown_first))
        })
        .unwrap()
}

struct Harness {
    _directory: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    scope: RequestScope,
}

impl Harness {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.sqlite3");
        let store = Store::open(&path).unwrap();
        let engagement: EngagementId = "demo".parse().unwrap();
        Self {
            _directory: directory,
            path,
            store,
            scope: RequestScope::new(engagement, "workspace:check-test".parse().unwrap()),
        }
    }

    fn run(
        &mut self,
        manifest: &ManifestRevision,
        plan: &CheckPlan,
        io: &mut FakeTarget,
    ) -> Result<CheckReport, CheckFailure> {
        let log = io.log.clone();
        let origin = TargetOrigin::parse(ORIGIN).unwrap();
        execute(
            &mut self.store,
            &self.scope,
            plan,
            Target {
                manifest,
                origin: &origin,
                emit: |plan: &CheckPlan| {
                    log.borrow_mut()
                        .push(format!("plan {}", plan.to_json()["effects"]));
                },
                gate: || {
                    log.borrow_mut().push("gate".to_owned());
                    Ok(())
                },
            },
            io,
        )
    }
}

/// A scripted development fixture behind a fake Teapot. Each send is logged
/// with the durable run state observed through a second connection at the
/// moment of the send.
struct FakeTarget {
    log: Rc<RefCell<Vec<String>>>,
    store: PathBuf,
    next_id: u64,
    plant: Box<dyn Fn(&str) -> CheckReply>,
    sends: Vec<(Method, String, String, Option<String>)>,
    identity: &'static str,
    /// What a DELETE answers. The development fixture answers 204.
    delete_status: u16,
    /// What an owner read of a removed object answers.
    read_status: u16,
}

impl FakeTarget {
    fn new(store: PathBuf) -> Self {
        Self {
            log: Rc::default(),
            store,
            next_id: 0,
            plant: Box::new(|_| CheckReply {
                effect: Effect::Observed,
                status: Some(201),
                body: None,
            }),
            sends: Vec::new(),
            identity: "/app/api/me",
            delete_status: 204,
            read_status: 404,
        }
    }

    fn durable(&self) -> String {
        let db = rusqlite::Connection::open(&self.store).unwrap();
        db.query_row(
            "SELECT r.state || ' ' || q.command FROM runs r JOIN request_keys q ON q.run_id = r.id",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap_or_else(|_| "absent".to_owned())
    }

    fn count(&self, method: Method, path: &str) -> usize {
        self.sends
            .iter()
            .filter(|(m, url, _, _)| *m == method && url.ends_with(path))
            .count()
    }
}

impl CheckIo for FakeTarget {
    fn send(&mut self, action: &RequestAction) -> CheckReply {
        let method = action.method();
        let url = action.url().unwrap().as_str().to_owned();
        let session = action.session().unwrap().as_str().to_owned();
        self.log
            .borrow_mut()
            .push(format!("{} {url} [{}]", method.as_str(), self.durable()));
        self.sends.push((
            method,
            url.clone(),
            session.clone(),
            action.body().map(str::to_owned),
        ));
        let path = url.strip_prefix(ORIGIN).unwrap();
        match method {
            Method::Get if path == self.identity => CheckReply {
                effect: Effect::Observed,
                status: Some(200),
                body: Some(
                    format!(
                        r#"{{"id":"user-{}","role":"user"}}"#,
                        session.replace('_', "-")
                    )
                    .into_bytes(),
                ),
            },
            Method::Post => {
                let mut reply = (self.plant)(path);
                if reply.status == Some(201) && reply.body.is_none() {
                    self.next_id += 1;
                    reply.body = Some(format!(r#"{{"id":"o-{}"}}"#, self.next_id).into_bytes());
                }
                reply
            }
            Method::Delete => CheckReply {
                effect: Effect::Observed,
                status: Some(self.delete_status),
                body: Some(Vec::new()),
            },
            Method::Get => CheckReply {
                effect: Effect::Observed,
                status: Some(self.read_status),
                body: Some(br#"{"note":"still here"}"#.to_vec()),
            },
            _ => CheckReply::unknown(),
        }
    }
}

fn reasons(report: &[StanzaFinding]) -> Vec<(&str, Unusable, ErrorCode)> {
    report
        .iter()
        .map(|finding| (finding.stanza.as_str(), finding.reason, finding.code))
        .collect()
}

#[test]
fn development_fixture_plan_resolves_every_stanza_in_the_verify_plan_form() {
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    assert!(plan.unusable.is_empty(), "{:?}", plan.unusable);
    assert_eq!(plan.probes.len(), 2);
    assert_eq!(plan.properties.len(), 12);
    assert_eq!(plan.effects(), [ActionEffect::Observe, ActionEffect::Plant]);
    // The frozen schema example and the referee's request map name the same
    // principals and properties (the schema check compares the rest).
    for label in manifest.properties().keys() {
        assert!(
            EXAMPLE.contains(&format!("[property.{}]", label.as_str())),
            "{label:?}"
        );
    }
    let json = plan.to_json();
    assert_eq!(json["effects"], json!(["observe", "plant"]));
    assert_eq!(json["target_traffic"], true);
    // Each property: a plant, its removal, and the one owner read that
    // confirms a removal answered with a 2xx other than 204 (bn-3e9a).
    assert_eq!(json["sends"], 2 + 3 * 12);
    assert_eq!(json["compiled_required_requests"], 3 * (2 + 3 * 12));
    let dispatches = json["dispatches"].as_array().unwrap();
    assert_eq!(dispatches.len(), 2 + 3 * 12);
    assert_eq!(json["sends"], json!(dispatches.len()));
    assert!(dispatches.iter().all(|dispatch| dispatch["actions"] == 1));
    assert!(dispatches.iter().any(|dispatch| {
        dispatch["flow"] == "C"
            && dispatch["stanza"] == "property.orders"
            && dispatch["operation"] == "operation.orders.delete"
            && dispatch["only_if"] == "creation_established"
    }));
    assert!(dispatches.iter().any(|dispatch| {
        dispatch["flow"] == "C"
            && dispatch["stanza"] == "property.orders"
            && dispatch["principal"] == "alice"
            && dispatch["operation"] == "operation.orders.read"
            && dispatch["effect"] == "observe"
            && dispatch["only_if"] == "removal_unconfirmed"
    }));
    assert!(json["summary"].as_array().unwrap().contains(&json!(
        "creates and removes one orders object as alice, and reads it once as alice if the removal answers a 2xx other than 204"
    )));
}

#[test]
fn static_gaps_are_named_before_any_send_and_are_never_planted() {
    let manifest = manifest(&f51_declaration());
    let plan = plan(&manifest);
    assert_eq!(
        reasons(&plan.unusable),
        [
            (
                "property.invoices",
                Unusable::NoRemoveRoute,
                ErrorCode::CapabilityUnavailable
            ),
            (
                "property.orders",
                Unusable::NoCanaryField,
                ErrorCode::CapabilityUnavailable
            ),
        ]
    );
    assert!(
        plan.properties
            .iter()
            .all(|property| !["orders", "invoices"].contains(&property.property.as_str()))
    );
    assert_eq!(plan.properties.len(), 10);
}

#[test]
fn every_registry_gap_is_one_the_verifier_resolver_would_refuse() {
    for (from, to, reason) in [
        (
            r#"resource = "resource.orders""#,
            r#"resource = "resource.ledgers""#,
            Unusable::UnregisteredResource,
        ),
        (
            r#"fields = ["selector.orders.note", "selector.orders.detail"] }
remove"#,
            r#"fields = ["selector.orders.note", "selector.orders.total"] }
remove"#,
            Unusable::UnregisteredField,
        ),
        (
            r#"read = "operation.orders.read""#,
            r#"read = "operation.orders.list""#,
            Unusable::UnregisteredOperation,
        ),
    ] {
        let declaration = ENGAGEMENT.replace(from, to);
        assert_ne!(declaration, ENGAGEMENT, "{from}");
        let manifest = manifest(&declaration);
        let plan = plan(&manifest);
        assert_eq!(
            reasons(&plan.unusable),
            [("property.orders", reason, ErrorCode::CapabilityUnavailable)]
        );
    }
    let manifest = manifest(&ENGAGEMENT.replacen(
        r#"identity_probe = { operation = "operation.identity.probe""#,
        r#"identity_probe = { operation = "operation.identity.whoami""#,
        1,
    ));
    assert_eq!(
        reasons(&plan(&manifest).unusable),
        [(
            "principal.alice",
            Unusable::UnregisteredOperation,
            ErrorCode::CapabilityUnavailable
        )]
    );
    let manifest = manifest_without_plant();
    let plan = plan(&manifest);
    assert!(plan.properties.is_empty());
    assert_eq!(plan.effects(), [ActionEffect::Observe]);
    assert!(
        plan.unusable
            .iter()
            .all(|finding| finding.reason == Unusable::PlantNotAllowed
                && finding.code == ErrorCode::ScopeRefused)
    );
    assert_eq!(plan.unusable.len(), 12);
}

fn manifest_without_plant() -> ManifestRevision {
    manifest(&ENGAGEMENT.replace(
        r#"allow_effects = ["observe", "plant"]"#,
        r#"allow_effects = ["observe"]"#,
    ))
}

#[test]
fn development_fixture_check_passes_probing_planting_and_removing_each_once() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    let report = harness.run(&manifest, &plan, &mut target).unwrap();

    assert!(report.unusable.is_empty(), "{:?}", report.unusable);
    assert_eq!(report.error_code(), None);
    assert_eq!(report.effects, Effect::Observed);
    assert_eq!(report.cleanup, Cleanup::Complete);
    assert_eq!(target.count(Method::Get, "/app/api/me"), 2);
    let me = target
        .sends
        .iter()
        .filter(|(_, url, _, _)| url.ends_with("/app/api/me"))
        .map(|(_, _, session, _)| session.as_str())
        .collect::<Vec<_>>();
    assert_eq!(me, ["alice_verify", "bob_verify"]);
    assert_eq!(target.sends.len(), 2 + 2 * 12);
    // Each property: one plant carrying a canary in every registered field,
    // then one removal of exactly the object the plant's response named.
    for property in &plan.properties {
        let plants = target
            .sends
            .iter()
            .enumerate()
            .filter(|(_, (method, url, _, _))| {
                *method == Method::Post && url.ends_with(&property.collection)
            })
            .collect::<Vec<_>>();
        assert_eq!(plants.len(), 1, "{}", property.stanza);
        let (index, (_, _, session, body)) = plants[0];
        assert_eq!(session, "alice_verify");
        let body: Value = serde_json::from_str(body.as_deref().unwrap()).unwrap();
        for field in &property.fields {
            assert!(
                crate::rounds::Canary::parse(body[field.json_name.as_str()].as_str().unwrap())
                    .is_ok()
            );
        }
        let outcome = report
            .properties
            .iter()
            .find(|outcome| outcome.stanza == property.stanza)
            .unwrap();
        assert_eq!(outcome.ownership, CleanupOwnership::Established);
        let id = outcome.object_id.as_deref().unwrap();
        let (method, url, _, _) = &target.sends[index + 1];
        assert_eq!(*method, Method::Delete);
        assert_eq!(url, &format!("{ORIGIN}{}/{id}", property.collection));
        assert_eq!(
            outcome.remove.as_ref().unwrap().outcome,
            CleanupObjectOutcome::Complete
        );
    }
    assert_eq!(report.run.state, crate::wire::RunState::Finalized);
    assert_eq!(report.run.effects, Effect::Observed);
    assert_eq!(report.run.cleanup, Cleanup::Complete);
    assert_eq!(
        harness
            .store
            .recover_run(&report.acceptance.run.id)
            .unwrap(),
        report.run
    );
    // A check has no steps and no capture handle by contract. Settled with
    // every object removed, it reads its settled effects in list, run show,
    // status and next: no unknown effects and no owed cleanup.
    let (listed, shown, attention, unknown_first) =
        read_effects(&harness.path, &harness.scope, &report.acceptance.run.id);
    assert_eq!((listed, shown), (Effect::Observed, Effect::Observed));
    assert_eq!(attention, crate::store::entry::RunAttention::default());
    assert!(!unknown_first);
}

/// A removal the target answers with a 2xx other than 204 is observed, not
/// trusted (bn-3e9a): one owner read of the object's read route follows it,
/// and only a 404 or 410 there completes the removal.
fn run_with_removal(delete_status: u16, read_status: u16) -> (FakeTarget, CheckPlan, CheckReport) {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    target.delete_status = delete_status;
    target.read_status = read_status;
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    (target, plan, report)
}

/// The same run, with the durable `run_check_cleanup` statuses read back
/// before the store goes away (bn-2pfw).
fn statuses_after_removal(delete_status: u16, read_status: u16) -> Vec<String> {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    target.delete_status = delete_status;
    target.read_status = read_status;
    harness.run(&manifest, &plan, &mut target).unwrap();
    durable_statuses(&harness.path)
}

/// The sends after each property's DELETE: the owner reads of the removed
/// object, by the property's read route.
fn confirming_reads(target: &FakeTarget, plan: &CheckPlan, report: &CheckReport) -> usize {
    let mut reads = 0;
    for property in &plan.properties {
        let id = report
            .properties
            .iter()
            .find(|outcome| outcome.stanza == property.stanza)
            .and_then(|outcome| outcome.object_id.clone())
            .unwrap();
        let removal = format!("{ORIGIN}{}/{id}", property.collection);
        let read = crate::rounds::item_url(
            &TargetOrigin::parse(ORIGIN).unwrap(),
            &property.read_path,
            &id,
        )
        .unwrap();
        let delete = target
            .sends
            .iter()
            .position(|(method, url, _, _)| *method == Method::Delete && *url == removal)
            .unwrap();
        let after = target.sends[delete + 1..]
            .iter()
            .filter(|(method, url, _, _)| *method == Method::Get && url == read.as_str())
            .collect::<Vec<_>>();
        if let Some((_, url, session, body)) = after.first() {
            assert_eq!(after.len(), 1, "{}", property.stanza);
            // The very next send, as the owner that planted it.
            assert_eq!(&target.sends[delete + 1].1, url);
            assert_eq!(session, "alice_verify");
            assert_eq!(*body, None);
            reads += 1;
        }
    }
    reads
}

/// Every `run_check_cleanup` row's `outcome removal-status read-status`, read
/// through a second connection (bn-2pfw).
fn durable_statuses(store: &std::path::Path) -> Vec<String> {
    let db = rusqlite::Connection::open(store).unwrap();
    let mut query = db
        .prepare(
            "SELECT outcome || ' ' || COALESCE(response_status, '-') || ' ' ||
                    COALESCE(confirm_status, '-') FROM run_check_cleanup",
        )
        .unwrap();
    query
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_removal_answered_200_is_confirmed_by_one_owner_read_that_answers_404() {
    for gone in [404, 410] {
        let (target, plan, report) = run_with_removal(200, gone);
        assert_eq!(confirming_reads(&target, &plan, &report), 12);
        assert_eq!(target.sends.len(), 2 + 3 * 12);
        assert_eq!(target.sends.len() as u64, plan.sends());
        for outcome in &report.properties {
            let remove = outcome.remove.as_ref().unwrap();
            assert_eq!(remove.status, Some(200));
            assert_eq!(remove.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(
                remove.confirm,
                Some(ConfirmOutcome {
                    effect: Effect::Observed,
                    status: Some(gone),
                })
            );
        }
        assert_eq!(report.cleanup, Cleanup::Complete);
        assert_eq!(report.run.cleanup, Cleanup::Complete);
        assert_eq!(report.error_code(), None);
        assert_eq!(
            report.to_json()["properties"][0]["remove"]["confirm"]["status"],
            gone
        );
    }
}

#[test]
fn a_removal_answered_200_whose_object_still_reads_stays_unknown() {
    let (target, plan, report) = run_with_removal(200, 200);
    assert_eq!(confirming_reads(&target, &plan, &report), 12);
    for outcome in &report.properties {
        let remove = outcome.remove.as_ref().unwrap();
        assert_eq!(remove.outcome, CleanupObjectOutcome::Unknown);
        assert_eq!(remove.confirm.as_ref().unwrap().status, Some(200));
    }
    assert_eq!(report.cleanup, Cleanup::Unknown);
    assert_eq!(report.error_code(), Some(ErrorCode::EffectUnknown));
}

#[test]
fn a_204_removal_and_a_refused_removal_send_no_confirming_read() {
    for status in [204, 403, 500] {
        let (target, plan, report) = run_with_removal(status, 404);
        assert_eq!(confirming_reads(&target, &plan, &report), 0, "{status}");
        assert_eq!(target.sends.len(), 2 + 2 * 12, "{status}");
        assert!(
            report.properties.iter().all(|outcome| outcome
                .remove
                .as_ref()
                .unwrap()
                .confirm
                .is_none())
        );
        assert_eq!(
            report.cleanup,
            if status == 204 {
                Cleanup::Complete
            } else {
                Cleanup::Failed
            }
        );
    }
}

#[test]
fn f51_names_all_three_stanzas_after_printing_effects_and_persisting_the_run() {
    let mut harness = Harness::new();
    let manifest = manifest(&f51_declaration());
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    // The tenant-notes plant answers 200 with an ID: an observed effect that
    // does not establish creation.
    target.plant = Box::new(|path| {
        if path == "/app/api/tenant-notes" {
            CheckReply {
                effect: Effect::Observed,
                status: Some(200),
                body: Some(br#"{"id":"n-1"}"#.to_vec()),
            }
        } else {
            CheckReply {
                effect: Effect::Observed,
                status: Some(201),
                body: None,
            }
        }
    });
    let report = harness.run(&manifest, &plan, &mut target).unwrap();

    let log = target.log.borrow().clone();
    assert_eq!(log[0], r#"plan ["observe","plant"]"#, "{log:#?}");
    assert_eq!(log[1], "gate");
    assert!(log.len() > 2);
    for send in &log[2..] {
        assert!(send.ends_with("[running engagement check]"), "{send}");
    }
    assert_eq!(
        reasons(&report.unusable),
        [
            (
                "property.invoices",
                Unusable::NoRemoveRoute,
                ErrorCode::CapabilityUnavailable
            ),
            (
                "property.orders",
                Unusable::NoCanaryField,
                ErrorCode::CapabilityUnavailable
            ),
            (
                "property.tenant_notes",
                Unusable::CreationUnestablished,
                ErrorCode::EffectUnknown
            ),
        ]
    );
    // Nothing was planted for the static gaps, and the unestablished object
    // was never removed: its cleanup stays owed.
    assert_eq!(target.count(Method::Post, "/app/api/orders"), 0);
    assert_eq!(target.count(Method::Post, "/app/api/invoices"), 0);
    assert_eq!(target.count(Method::Post, "/app/api/tenant-notes"), 1);
    assert!(
        !target
            .sends
            .iter()
            .any(|(method, url, _, _)| *method == Method::Delete && url.contains("tenant-notes"))
    );
    let notes = report
        .properties
        .iter()
        .find(|outcome| outcome.stanza == "property.tenant_notes")
        .unwrap();
    assert_eq!(notes.ownership, CleanupOwnership::Unknown);
    assert_eq!(notes.object_id, None);
    assert_eq!(notes.remove, None);
    assert_eq!(report.cleanup, Cleanup::Unknown);
    assert_eq!(report.error_code(), Some(ErrorCode::EffectUnknown));
    assert_eq!(report.run.cleanup, Cleanup::Unknown);
    let message = stanza_list(&report.unusable).unwrap();
    for stanza in [
        "property.orders (no-canary-field)",
        "property.invoices (no-remove-route)",
        "property.tenant_notes (creation-unestablished)",
    ] {
        assert!(message.as_str().contains(stanza), "{message:?}");
    }
}

#[test]
fn refused_plant_creates_nothing_and_is_named_without_owing_cleanup() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    target.plant = Box::new(|path| CheckReply {
        effect: if path == "/app/api/catalog" {
            Effect::None
        } else {
            Effect::Observed
        },
        status: if path == "/app/api/catalog" {
            None
        } else {
            Some(201)
        },
        body: None,
    });
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    assert_eq!(
        reasons(&report.unusable),
        [(
            "property.catalog",
            Unusable::CreationUnestablished,
            ErrorCode::CapabilityUnavailable
        )]
    );
    assert_eq!(report.cleanup, Cleanup::Complete);
    assert_eq!(report.error_code(), Some(ErrorCode::CapabilityUnavailable));
}

#[test]
fn lost_plant_response_removes_nothing_and_leaves_effects_unknown() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    target.plant = Box::new(|_| CheckReply::unknown());
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    assert_eq!(target.count(Method::Delete, ""), 0);
    assert_eq!(report.effects, Effect::Unknown);
    assert_eq!(report.cleanup, Cleanup::Unknown);
    assert_eq!(report.unusable.len(), 12);
    assert!(
        report
            .unusable
            .iter()
            .all(|finding| finding.code == ErrorCode::EffectUnknown)
    );
    assert_eq!(report.run.effects, Effect::Unknown);
}

#[test]
fn probes_without_a_subject_or_with_a_shared_subject_are_named() {
    struct Identity(FakeTarget, &'static [u8]);
    impl CheckIo for Identity {
        fn send(&mut self, action: &RequestAction) -> CheckReply {
            let mut reply = self.0.send(action);
            if action.url().unwrap().as_str().ends_with("/app/api/me")
                && action.session().unwrap().as_str() == "bob_verify"
            {
                reply.body = Some(self.1.to_vec());
            }
            reply
        }
    }
    for (body, reason) in [
        (&br#"{"id":"user-alice-verify"}"#[..], Unusable::SameSubject),
        (
            &b"<html>sign in</html>"[..],
            Unusable::IdentityUnestablished,
        ),
    ] {
        let mut harness = Harness::new();
        let manifest = manifest(ENGAGEMENT);
        let plan = plan(&manifest);
        let mut target = Identity(FakeTarget::new(harness.path.clone()), body);
        let origin = TargetOrigin::parse(ORIGIN).unwrap();
        let report = execute(
            &mut harness.store,
            &harness.scope,
            &plan,
            Target {
                manifest: &manifest,
                origin: &origin,
                emit: |_: &CheckPlan| {},
                gate: || Ok(()),
            },
            &mut target,
        )
        .unwrap();
        assert_eq!(
            reasons(&report.unusable),
            [("principal.bob", reason, ErrorCode::IdentityUnestablished)]
        );
        assert_eq!(report.error_code(), Some(ErrorCode::IdentityUnestablished));
    }
}

#[test]
fn a_gate_refusal_stops_before_any_declaration_or_send() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    let origin = TargetOrigin::parse(ORIGIN).unwrap();
    let printed = RefCell::new(false);
    let failure = execute(
        &mut harness.store,
        &harness.scope,
        &plan,
        Target {
            manifest: &manifest,
            origin: &origin,
            emit: |_: &CheckPlan| *printed.borrow_mut() = true,
            gate: || Err(CheckFailure::Declare(StoreError::Conflict)),
        },
        &mut target,
    )
    .unwrap_err();
    assert!(matches!(failure, CheckFailure::Declare(_)));
    assert!(*printed.borrow());
    assert!(target.sends.is_empty());
    assert_eq!(target.durable(), "absent");
}

#[test]
fn check_run_transitions_are_limited_to_engagement_check_runs() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    let run = &report.acceptance.run.id;
    // A finalized check cannot be restarted or settled again.
    assert!(matches!(
        harness.store.start_engagement_check(run),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        harness.store.settle_engagement_check(run, Effect::None),
        Err(StoreError::Conflict)
    ));
    // A declared run for another command cannot use the check transitions.
    let input = Invocation::new("status", json!({})).normalize().unwrap();
    let other = Run::declare(harness.scope.engagement.clone(), Sha256Digest::of(b"x"));
    let accepted = harness
        .store
        .declare_request(&harness.scope, &input, &other)
        .unwrap();
    assert!(matches!(
        harness.store.start_engagement_check(&accepted.run.id),
        Err(StoreError::Conflict)
    ));
}

/// The `run_check_cleanup` row for the stanza's property, read through a
/// second connection: `ownership outcome object_id`, or `absent`.
fn durable_obligation(store: &std::path::Path, property: &str) -> String {
    let db = rusqlite::Connection::open(store).unwrap();
    db.query_row(
        "SELECT ownership || ' ' || outcome || ' ' || COALESCE(object_id, '-')
         FROM run_check_cleanup WHERE property = ?1",
        [property],
        |row| row.get::<_, String>(0),
    )
    .unwrap_or_else(|_| "absent".to_owned())
}

#[test]
fn each_plant_obligation_is_durable_before_its_plant_and_names_the_object_before_its_remove() {
    struct Observed(FakeTarget, Vec<String>);
    impl CheckIo for Observed {
        fn send(&mut self, action: &RequestAction) -> CheckReply {
            let url = action.url().unwrap().as_str().to_owned();
            if action.method() != Method::Get {
                let path = url.strip_prefix(ORIGIN).unwrap();
                let collection = path.split('/').nth(3).unwrap().replace('-', "_");
                let state = durable_obligation(&self.0.store, &collection);
                self.1.push(format!(
                    "{} {collection} [{state}]",
                    action.method().as_str()
                ));
            }
            self.0.send(action)
        }
    }
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = Observed(FakeTarget::new(harness.path.clone()), Vec::new());
    let origin = TargetOrigin::parse(ORIGIN).unwrap();
    let report = execute(
        &mut harness.store,
        &harness.scope,
        &plan,
        Target {
            manifest: &manifest,
            origin: &origin,
            emit: |_: &CheckPlan| {},
            gate: || Ok(()),
        },
        &mut target,
    )
    .unwrap();
    // The fixture's collections are the property labels with dashes.
    let first = plan.properties[0].property.as_str();
    assert_eq!(
        target.1[..2],
        [
            format!("POST {first} [pending owed -]"),
            format!("DELETE {first} [established in_flight o-1]"),
        ]
    );
    assert_eq!(target.1.len(), 2 * plan.properties.len());
    for send in &target.1 {
        let expected = if send.starts_with("POST") {
            "[pending owed -]"
        } else {
            "[established in_flight o-"
        };
        assert!(send.contains(expected), "{send}");
    }
    // Every obligation is resolved, so the engagement closes without any
    // acceptance and recovery lists each removed object.
    let obligations = harness
        .store
        .run_obligations(&report.acceptance.run.id)
        .unwrap();
    assert_eq!(obligations.len(), plan.properties.len());
    assert!(obligations.iter().all(|obligation| {
        obligation.outcome == CleanupObjectOutcome::Complete && obligation.object_id.is_some()
    }));
    assert!(matches!(
        harness
            .store
            .close_engagement(&harness.scope.engagement, &BTreeSet::new())
            .unwrap(),
        crate::store::EngagementClose::Closed { accepted, .. } if accepted.is_empty()
    ));
}

#[test]
fn an_unestablished_plant_stays_owed_and_blocks_close_until_accepted_by_name() {
    let mut harness = Harness::new();
    let manifest = manifest(&f51_declaration());
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    target.plant = Box::new(|path| CheckReply {
        effect: Effect::Observed,
        status: Some(if path == "/app/api/tenant-notes" {
            200
        } else {
            201
        }),
        body: (path == "/app/api/tenant-notes").then(|| br#"{"id":"n-1"}"#.to_vec()),
    });
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    let run = &report.acceptance.run.id;
    let name = format!("{}/property.tenant_notes", run.as_str());
    let engagement = harness.scope.engagement.clone();
    let crate::store::EngagementClose::Refused { unresolved, .. } = harness
        .store
        .close_engagement(&engagement, &BTreeSet::new())
        .unwrap()
    else {
        panic!("an owed object must block close");
    };
    assert_eq!(
        unresolved
            .iter()
            .map(|obligation| (
                obligation.name(),
                obligation.ownership,
                obligation.outcome,
                obligation.object_id.clone()
            ))
            .collect::<Vec<_>>(),
        [(
            name.clone(),
            CleanupOwnership::Unknown,
            CleanupObjectOutcome::Owed,
            None
        )]
    );
    assert!(!harness.store.engagement_closed(&engagement).unwrap());
    // The check's effects are unknown as well (the plant's response did not
    // establish creation), so that is a second item to accept by name.
    let accepted = BTreeSet::from([name.clone()]);
    let crate::store::EngagementClose::Refused {
        unresolved,
        unknown_effects,
    } = harness
        .store
        .close_engagement(&engagement, &accepted)
        .unwrap()
    else {
        panic!("the run's unknown effects must still block close");
    };
    assert!(unresolved.is_empty());
    assert_eq!(unknown_effects, std::slice::from_ref(run));
    let accepted = BTreeSet::from([name.clone(), crate::store::effects_name(run)]);
    let crate::store::EngagementClose::Closed { accepted, .. } = harness
        .store
        .close_engagement(&engagement, &accepted)
        .unwrap()
    else {
        panic!("the accepted obligation was the only one unresolved");
    };
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].name(), name);
    assert!(harness.store.engagement_closed(&engagement).unwrap());
}

#[test]
fn check_obligations_are_recorded_only_monotonically_by_a_running_check() {
    let mut harness = Harness::new();
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let mut target = FakeTarget::new(harness.path.clone());
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    let run = &report.acceptance.run.id;
    let property = plan.properties[0].property.clone();
    // A finalized check records nothing more, not even an intent.
    let other: Label = "unplanted".parse().unwrap();
    assert!(matches!(
        harness
            .store
            .record_check_cleanup(run, &CheckCleanup::intent(other.clone())),
        Err(StoreError::Conflict)
    ));
    // Nor does a run for another command.
    let input = Invocation::new("status", json!({})).normalize().unwrap();
    let declared = harness
        .store
        .declare_request(
            &harness.scope,
            &input,
            &Run::declare(harness.scope.engagement.clone(), Sha256Digest::of(b"y")),
        )
        .unwrap();
    assert!(matches!(
        harness
            .store
            .record_check_cleanup(&declared.run.id, &CheckCleanup::intent(other)),
        Err(StoreError::Conflict)
    ));
    // SQL cannot erase or rewind a recorded obligation.
    let db = rusqlite::Connection::open(&harness.path).unwrap();
    for statement in [
        "DELETE FROM run_check_cleanup",
        "UPDATE run_check_cleanup SET outcome = 'in_flight'",
        "UPDATE run_check_cleanup SET object_id = 'other'",
    ] {
        assert!(db.execute(statement, []).is_err(), "{statement}");
    }
    assert_eq!(
        durable_obligation(&harness.path, property.as_str()),
        "established complete o-1"
    );
}

/// A fake target that parks the process at the first removal: the plant
/// was answered and its obligation is durable, the remove is not sent.
struct ParkBeforeRemove(FakeTarget);

impl CheckIo for ParkBeforeRemove {
    fn send(&mut self, action: &RequestAction) -> CheckReply {
        if action.method() == Method::Delete {
            use std::io::Write as _;
            println!("check-remove-ready {}", action.url().unwrap().as_str());
            std::io::stdout().flush().unwrap();
            loop {
                std::thread::park();
            }
        }
        self.0.send(action)
    }
}

const KILL_DB: &str = "SCOURGE_CHECK_KILL_DB";

#[test]
#[ignore = "subprocess helper for the engagement check plant/remove SIGKILL point"]
fn check_remove_kill_child() {
    let path = PathBuf::from(std::env::var_os(KILL_DB).expect("child DB path"));
    let mut store = Store::open(&path).unwrap();
    let scope = RequestScope::new(
        "demo".parse().unwrap(),
        "workspace:check-test".parse().unwrap(),
    );
    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let origin = TargetOrigin::parse(ORIGIN).unwrap();
    let _ = execute(
        &mut store,
        &scope,
        &plan,
        Target {
            manifest: &manifest,
            origin: &origin,
            emit: |_: &CheckPlan| {},
            gate: || Ok(()),
        },
        &mut ParkBeforeRemove(FakeTarget::new(path.clone())),
    );
    unreachable!("the parent must kill this process before the remove is sent")
}

#[cfg(unix)]
#[test]
fn sigkill_between_plant_and_remove_leaves_a_named_obligation_that_blocks_close() {
    use std::{
        io::{BufRead as _, BufReader},
        os::unix::process::ExitStatusExt as _,
        process::{Command, Stdio},
    };

    let harness = Harness::new();
    let path = harness.path.clone();
    let scope = harness.scope.clone();
    drop(harness.store);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "engagement_check::tests::check_remove_kill_child",
            "--ignored",
            "--nocapture",
        ])
        .env(KILL_DB, &path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|line| line.unwrap())
        .find(|line| line.starts_with("check-remove-ready "))
        .expect("the child planted and reached the pre-remove kill point");
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));

    let manifest = manifest(ENGAGEMENT);
    let plan = plan(&manifest);
    let property = &plan.properties[0];
    assert_eq!(
        ready,
        format!("check-remove-ready {ORIGIN}{}/o-1", property.collection)
    );
    let mut store = Store::open(&path).unwrap();
    // The run is still running with unknown effects, and its cleanup is not
    // reported as done.
    let obligations = store.engagement_obligations(&scope.engagement).unwrap();
    assert_eq!(obligations.len(), 1, "{obligations:#?}");
    let obligation = &obligations[0];
    let run = store.recover_run(&obligation.run_id).unwrap();
    assert_eq!(run.state, crate::wire::RunState::Running);
    assert_eq!(run.effects, Effect::Unknown);
    assert_eq!(run.cleanup, Cleanup::Unknown);
    // The durable obligation names the property and the planted object.
    let name = format!("{}/{}", run.id.as_str(), property.stanza);
    assert_eq!(obligation.name(), name);
    assert_eq!(obligation.object_id.as_deref(), Some("o-1"));
    assert_eq!(obligation.ownership, CleanupOwnership::Established);
    assert_eq!(obligation.outcome, CleanupObjectOutcome::InFlight);
    assert!(obligation.unresolved());
    // Recovery lists it.
    let recovery = crate::store::read::ReadStore::open(&path)
        .unwrap()
        .recover(&scope, crate::store::read::RecoverySelector::Run(&run.id))
        .unwrap();
    assert_eq!(recovery.cleanup, obligations);
    // Every reader, status and next included, reads the killed check's
    // effects as unknown, not its stored column.
    let (listed, shown, attention, unknown_first) = read_effects(&path, &scope, &run.id);
    assert_eq!((listed, shown), (Effect::Unknown, Effect::Unknown));
    assert_eq!(attention.unknown_effects, std::slice::from_ref(&run.id));
    assert!(unknown_first);
    // The engagement cannot close until the operator accepts it by name.
    let refused = store
        .close_engagement(&scope.engagement, &BTreeSet::new())
        .unwrap();
    assert_eq!(
        refused,
        crate::store::EngagementClose::Refused {
            unresolved: obligations.clone(),
            unknown_effects: vec![run.id.clone()],
        }
    );
    for wrong in [
        format!("{}/property.other", run.id.as_str()),
        property.stanza.clone(),
    ] {
        assert!(matches!(
            store.close_engagement(&scope.engagement, &BTreeSet::from([wrong])),
            Err(StoreError::SelectorNotFound)
        ));
    }
    assert!(!store.engagement_closed(&scope.engagement).unwrap());
    // Accepting only the object leaves the run's unknown effects unaccepted.
    assert!(matches!(
        store
            .close_engagement(&scope.engagement, &BTreeSet::from([name.clone()]))
            .unwrap(),
        crate::store::EngagementClose::Refused { ref unresolved, ref unknown_effects }
            if unresolved.is_empty() && *unknown_effects == [run.id.clone()]
    ));
    let closed = store
        .close_engagement(
            &scope.engagement,
            &BTreeSet::from([name, crate::store::effects_name(&run.id)]),
        )
        .unwrap();
    assert!(matches!(
        closed,
        crate::store::EngagementClose::Closed { ref accepted, .. } if *accepted == obligations
    ));
    assert!(store.engagement_closed(&scope.engagement).unwrap());
    assert!(matches!(
        store.close_engagement(&scope.engagement, &BTreeSet::new()),
        Err(StoreError::Conflict)
    ));
}

// -- Operator-declared registry entries (bn-cdn2) ----------------------------

/// The development fixture's orders, served by an external target under other
/// route names: `purchases` at `/edge/v2/purchases`, identity at
/// `/edge/v2/whoami`, canaries in `memo` and `remarks`.
fn purchases_declaration() -> String {
    let declaration = ENGAGEMENT
        .replace("resource.orders", "resource.purchases")
        .replace("operation.orders.", "operation.purchases.")
        .replace("selector.orders.note", "selector.purchases.note")
        .replace("selector.orders.detail", "selector.purchases.detail")
        .replace(
            "selector.orders.response.id",
            "selector.purchases.response.id",
        );
    assert_ne!(declaration, ENGAGEMENT);
    declaration
}

fn operator_entries() -> crate::operator_registry::OperatorRegistry {
    use crate::operator_registry::{OperatorRegistry, Resource, Route};
    let route = |method: &str, path: &str| Route {
        method: method.to_owned(),
        path: path.to_owned(),
    };
    OperatorRegistry::build(
        Some("/edge/v2/whoami".to_owned()),
        [(
            "purchases".to_owned(),
            Resource {
                fields: [
                    ("note".to_owned(), "memo".to_owned()),
                    ("detail".to_owned(), "remarks".to_owned()),
                ]
                .into(),
                read: route("GET", "/edge/v2/purchases/{id}"),
                create: route("POST", "/edge/v2/purchases"),
                delete: route("DELETE", "/edge/v2/purchases/{id}"),
            },
        )]
        .into(),
    )
    .unwrap()
}

fn operator_plan(
    manifest: &ManifestRevision,
    entries: Option<&crate::operator_registry::OperatorRegistry>,
) -> CheckPlan {
    CheckPlan::with_registry(
        entries,
        manifest.settings(),
        manifest.principals(),
        manifest.properties(),
        Some(&"alice".parse().unwrap()),
    )
}

#[test]
fn an_operator_entry_makes_an_unregistered_property_plannable_and_pins_its_digest() {
    let manifest = manifest(&purchases_declaration());
    let compiled = plan(&manifest);
    assert_eq!(
        reasons(&compiled.unusable),
        [(
            "property.orders",
            Unusable::UnregisteredResource,
            ErrorCode::CapabilityUnavailable
        )]
    );
    assert!(compiled.to_json().get("registry_digest").is_none());

    let entries = operator_entries();
    let extended = operator_plan(&manifest, Some(&entries));
    assert!(extended.unusable.is_empty(), "{:?}", extended.unusable);
    assert_eq!(extended.properties.len(), 12);
    let purchases = extended
        .properties
        .iter()
        .find(|property| property.property.as_str() == "orders")
        .unwrap();
    assert_eq!(purchases.collection, "/edge/v2/purchases");
    assert_eq!(
        purchases
            .fields
            .iter()
            .map(|field| field.json_name.as_str())
            .collect::<Vec<_>>(),
        ["remarks", "memo"]
    );
    assert_ne!(
        extended.to_json()["registry_digest"],
        json!(crate::operations::Registry::compiled().digest())
    );
    assert_eq!(
        extended.to_json()["registry_digest"],
        json!(crate::operations::Registry::extended(Some(&entries)).digest())
    );
    // The compiled stanzas are unaffected by the extension.
    assert!(
        extended
            .properties
            .iter()
            .any(|property| property.collection == "/app/api/invoices")
    );
}

#[test]
fn the_live_check_sends_to_the_operator_routes() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = operator_entries();
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = FakeTarget::new(harness.path.clone());
    target.identity = "/edge/v2/whoami";
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    assert!(report.unusable.is_empty(), "{:?}", report.unusable);
    assert_eq!(target.count(Method::Get, "/edge/v2/whoami"), 2);
    assert_eq!(target.count(Method::Get, "/app/api/me"), 0);
    assert_eq!(target.count(Method::Post, "/edge/v2/purchases"), 1);
    assert_eq!(target.count(Method::Post, "/app/api/orders"), 0);
    let plant = target
        .sends
        .iter()
        .find(|(method, url, _, _)| *method == Method::Post && url.ends_with("/edge/v2/purchases"))
        .unwrap();
    let body: Value = serde_json::from_str(plant.3.as_deref().unwrap()).unwrap();
    assert!(
        body["memo"].is_string() && body["remarks"].is_string(),
        "{body}"
    );
    assert!(body.get("note").is_none());
    assert!(
        target
            .sends
            .iter()
            .any(|(method, url, _, _)| *method == Method::Delete
                && url.starts_with(&format!("{ORIGIN}/edge/v2/purchases/")))
    );
}

// -- Delete key (bn-2pvh) ----------------------------------------------------

/// The orders resource served by a target that reads a purchase only by its
/// server ID and deletes it only by name, as `purchases`. With `delete_key`
/// the registry names the create response's `name` as the delete key.
fn by_name_entries(delete_key: bool) -> crate::operator_registry::OperatorRegistry {
    let delete = if delete_key {
        r#"delete = { method = "DELETE", path = "/edge/v2/drive/root:/{id}:", key = "/purchase/name" }"#
    } else {
        r#"delete = { method = "DELETE", path = "/edge/v2/drive/root:/{id}:" }"#
    };
    let text = format!(
        r#"
fields = {{ note = "memo", detail = "remarks" }}
read = {{ method = "GET", path = "/edge/v2/purchases/{{id}}" }}
create = {{ method = "POST", path = "/edge/v2/purchases", key = "/purchase/id" }}
{delete}
"#
    );
    let decl: crate::operator_registry::ResourceDecl = toml::from_str(&text).unwrap();
    crate::operator_registry::OperatorRegistry::from_decls(
        Some(crate::operator_registry::IdentityDecl {
            path: "/edge/v2/whoami".to_owned(),
            subject: None,
            fields: std::collections::BTreeMap::new(),
        }),
        [("purchases".to_owned(), decl)].into(),
    )
    .unwrap()
}

/// The by-name target in front of the scripted development fixture: a
/// purchase is created as `{"purchase": {"id": ID, "name": NAME}}`, a DELETE
/// by name removes it and answers 200, a DELETE by ID answers 200 and removes
/// nothing, and a read takes the ID only. `crash_at_delete` kills the check
/// at the purchase's removal, before it is sent.
struct ByNameTarget {
    inner: FakeTarget,
    /// Server ID by name, of the purchases that still exist.
    live: BTreeMap<String, String>,
    next: u64,
    crash_at_delete: bool,
}

impl ByNameTarget {
    fn new(store: PathBuf) -> Self {
        let mut inner = FakeTarget::new(store);
        inner.identity = "/edge/v2/whoami";
        Self {
            inner,
            live: BTreeMap::new(),
            next: 0,
            crash_at_delete: false,
        }
    }

    fn removals(&self) -> Vec<String> {
        self.inner
            .sends
            .iter()
            .filter(|(method, url, _, _)| *method == Method::Delete && url.contains("/drive/"))
            .map(|(_, url, _, _)| url.strip_prefix(ORIGIN).unwrap().to_owned())
            .collect()
    }
}

impl CheckIo for ByNameTarget {
    fn send(&mut self, action: &RequestAction) -> CheckReply {
        let url = action.url().unwrap().as_str().to_owned();
        let path = url.strip_prefix(ORIGIN).unwrap().to_owned();
        let method = action.method();
        let mine = path.starts_with("/edge/v2/purchases") || path.starts_with("/edge/v2/drive/");
        if !mine {
            return self.inner.send(action);
        }
        self.inner.sends.push((
            method,
            url,
            action.session().unwrap().as_str().to_owned(),
            action.body().map(str::to_owned),
        ));
        let reply = |status: u16, body: String| CheckReply {
            effect: Effect::Observed,
            status: Some(status),
            body: Some(body.into_bytes()),
        };
        match method {
            Method::Post => {
                self.next += 1;
                let (id, name) = (
                    format!("p-{}", self.next),
                    format!("receipt-{}.txt", self.next),
                );
                self.live.insert(name.clone(), id.clone());
                reply(
                    201,
                    json!({"purchase": {"id": id, "name": name}}).to_string(),
                )
            }
            Method::Delete => {
                if self.crash_at_delete {
                    panic!("killed between the plant and its removal");
                }
                let key = path
                    .strip_prefix("/edge/v2/drive/root:/")
                    .and_then(|rest| rest.strip_suffix(':'))
                    .unwrap();
                self.live.remove(key);
                reply(200, String::new())
            }
            Method::Get => {
                let id = path
                    .strip_prefix("/edge/v2/purchases/")
                    .unwrap()
                    .split('?')
                    .next()
                    .unwrap();
                if self.live.values().any(|live| live == id) {
                    reply(200, r#"{"memo":"still here"}"#.to_owned())
                } else {
                    reply(404, String::new())
                }
            }
            _ => CheckReply::unknown(),
        }
    }
}

fn run_by_name(
    harness: &mut Harness,
    manifest: &ManifestRevision,
    plan: &CheckPlan,
    target: &mut ByNameTarget,
) -> Result<CheckReport, CheckFailure> {
    let origin = TargetOrigin::parse(ORIGIN).unwrap();
    execute(
        &mut harness.store,
        &harness.scope,
        plan,
        Target {
            manifest,
            origin: &origin,
            emit: |_: &CheckPlan| {},
            gate: || Ok(()),
        },
        target,
    )
}

fn orders(report: &CheckReport) -> &PropertyOutcome {
    report
        .properties
        .iter()
        .find(|outcome| outcome.stanza == "property.orders")
        .unwrap()
}

#[test]
fn without_a_delete_key_a_target_that_deletes_by_name_leaves_the_check_unknown() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = by_name_entries(false);
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = ByNameTarget::new(harness.path.clone());
    let report = run_by_name(&mut harness, &manifest, &plan, &mut target).unwrap();
    let orders = orders(&report);
    // The DELETE by server ID answered 200 and deleted nothing; the owner's
    // confirming read by ID still found the purchase.
    assert_eq!(target.removals(), ["/edge/v2/drive/root:/p-1:"]);
    assert_eq!(target.live.len(), 1);
    assert_eq!(orders.delete_key, None);
    let remove = orders.remove.as_ref().unwrap();
    assert_eq!(remove.status, Some(200));
    assert_eq!(remove.confirm.as_ref().unwrap().status, Some(200));
    assert_eq!(remove.outcome, CleanupObjectOutcome::Unknown);
    assert_eq!(report.cleanup, Cleanup::Unknown);
    assert_eq!(report.error_code(), Some(ErrorCode::EffectUnknown));
}

#[test]
fn with_a_delete_key_the_live_check_removes_by_name_and_confirms_by_the_object_key() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = by_name_entries(true);
    let plan = operator_plan(&manifest, Some(&entries));
    // The plan names the delete key on the removal; the counts are those of
    // the same plan with no delete key.
    let unkeyed = operator_plan(&manifest, Some(&by_name_entries(false)));
    assert_eq!(plan.sends(), unkeyed.sends());
    let json = plan.to_json();
    assert_eq!(json["sends"], unkeyed.to_json()["sends"]);
    let removals = json["dispatches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|dispatch| dispatch["flow"] == "C" && dispatch["only_if"] == "creation_established")
        .collect::<Vec<_>>();
    assert_eq!(removals.len(), 12);
    for dispatch in removals {
        if dispatch["stanza"] == "property.orders" {
            assert_eq!(dispatch["delete_key"], "/purchase/name");
        } else {
            assert!(dispatch.get("delete_key").is_none(), "{dispatch}");
        }
    }

    let mut target = ByNameTarget::new(harness.path.clone());
    let report = run_by_name(&mut harness, &manifest, &plan, &mut target).unwrap();
    let orders = orders(&report);
    assert_eq!(orders.object_id.as_deref(), Some("p-1"));
    assert_eq!(orders.delete_key.as_deref(), Some("receipt-1.txt"));
    assert_eq!(target.removals(), ["/edge/v2/drive/root:/receipt-1.txt:"]);
    assert!(target.live.is_empty());
    // The confirming read is the very next send, by server ID, and it
    // answered 404: the removal is complete.
    let delete = target
        .inner
        .sends
        .iter()
        .position(|(method, url, _, _)| *method == Method::Delete && url.contains("/drive/"))
        .unwrap();
    let (method, url, session, _) = &target.inner.sends[delete + 1];
    assert_eq!(*method, Method::Get);
    assert_eq!(url, &format!("{ORIGIN}/edge/v2/purchases/p-1"));
    assert_eq!(session, "alice_verify");
    let remove = orders.remove.as_ref().unwrap();
    assert_eq!(remove.status, Some(200));
    assert_eq!(
        remove.confirm,
        Some(ConfirmOutcome {
            effect: Effect::Observed,
            status: Some(404),
        })
    );
    assert_eq!(remove.outcome, CleanupObjectOutcome::Complete);
    assert_eq!(report.cleanup, Cleanup::Complete);
    assert_eq!(report.error_code(), None);
    assert_eq!(
        report.to_json()["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|outcome| outcome["stanza"] == "property.orders")
            .unwrap()["delete_key"],
        "receipt-1.txt"
    );
    // The value is recorded with the planted object.
    let obligations = harness
        .store
        .run_obligations(&report.acceptance.run.id)
        .unwrap();
    let recorded = obligations
        .iter()
        .find(|item| item.object == "property.orders")
        .unwrap();
    assert_eq!(recorded.object_id.as_deref(), Some("p-1"));
    assert_eq!(recorded.delete_key.as_deref(), Some("receipt-1.txt"));
    assert_eq!(recorded.outcome, CleanupObjectOutcome::Complete);
}

#[test]
fn a_plant_whose_response_names_no_delete_key_establishes_nothing_and_removes_nothing() {
    struct Nameless(ByNameTarget);
    impl CheckIo for Nameless {
        fn send(&mut self, action: &RequestAction) -> CheckReply {
            let mut reply = self.0.send(action);
            if action.method() == Method::Post
                && action
                    .url()
                    .unwrap()
                    .as_str()
                    .ends_with("/edge/v2/purchases")
            {
                reply.body = Some(br#"{"purchase":{"id":"p-1"}}"#.to_vec());
            }
            reply
        }
    }
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = by_name_entries(true);
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = Nameless(ByNameTarget::new(harness.path.clone()));
    let origin = TargetOrigin::parse(ORIGIN).unwrap();
    let report = execute(
        &mut harness.store,
        &harness.scope,
        &plan,
        Target {
            manifest: &manifest,
            origin: &origin,
            emit: |_: &CheckPlan| {},
            gate: || Ok(()),
        },
        &mut target,
    )
    .unwrap();
    let orders = orders(&report);
    // Never a removal by the object key in its place.
    assert!(target.0.removals().is_empty());
    assert_eq!(orders.ownership, CleanupOwnership::Unknown);
    assert_eq!(orders.object_id, None);
    assert!(orders.remove.is_none());
    assert_eq!(report.error_code(), Some(ErrorCode::EffectUnknown));
}

#[test]
fn a_check_killed_between_plant_and_removal_keeps_the_recorded_delete_key_for_recovery() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = by_name_entries(true);
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = ByNameTarget::new(harness.path.clone());
    target.crash_at_delete = true;
    let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_by_name(&mut harness, &manifest, &plan, &mut target)
    }));
    assert!(killed.is_err(), "the check died at the removal");
    assert_eq!(target.live.len(), 1);
    let Harness {
        _directory,
        path,
        store,
        scope,
    } = harness;
    drop(store);
    // A fresh process: the obligation names the object and the recorded
    // delete key, from the store alone.
    let store = Store::open(&path).unwrap();
    let obligations = store.engagement_obligations(&scope.engagement).unwrap();
    let orders = obligations
        .iter()
        .find(|item| item.object == "property.orders")
        .unwrap();
    assert_eq!(orders.object_id.as_deref(), Some("p-1"));
    assert_eq!(orders.delete_key.as_deref(), Some("receipt-1.txt"));
    assert_eq!(orders.outcome, CleanupObjectOutcome::InFlight);
    assert!(orders.unresolved());
    let recovery = crate::store::read::ReadStore::open(&path)
        .unwrap()
        .recover(
            &scope,
            crate::store::read::RecoverySelector::Run(&orders.run_id),
        )
        .unwrap();
    assert_eq!(recovery.cleanup, obligations);
    // The recorded value is never rewritten or dropped.
    let db = rusqlite::Connection::open(&path).unwrap();
    for sql in [
        "UPDATE run_check_cleanup SET delete_key='receipt-9.txt' WHERE property='orders'",
        "UPDATE run_check_cleanup SET delete_key=NULL WHERE property='orders'",
        "UPDATE run_check_cleanup SET object_id=NULL, ownership='pending', outcome='owed' WHERE property='orders'",
    ] {
        assert!(db.execute(sql, []).is_err(), "{sql}");
    }
}

/// bn-2pfw: the live check records the removal's status and its confirming
/// read's status on the obligation, and the store holds a removal complete
/// only on a 204 or on a 404 or 410 read.
#[test]
fn a_non_204_removal_confirmed_by_a_404_is_complete_and_carries_the_read_status() {
    for gone in [404, 410] {
        let statuses = statuses_after_removal(200, gone);
        assert_eq!(statuses.len(), 12);
        assert!(
            statuses
                .iter()
                .all(|row| *row == format!("complete 200 {gone}")),
            "{statuses:?}"
        );
    }
    let statuses = statuses_after_removal(204, 404);
    assert!(
        statuses.iter().all(|row| row == "complete 204 -"),
        "{statuses:?}"
    );
}

#[test]
fn a_confirming_read_that_still_finds_the_object_is_not_complete() {
    let statuses = statuses_after_removal(200, 200);
    assert_eq!(statuses.len(), 12);
    assert!(
        statuses.iter().all(|row| row == "unknown 200 200"),
        "{statuses:?}"
    );
    // A refused removal sends no read and records only its own status.
    let statuses = statuses_after_removal(403, 404);
    assert!(
        statuses.iter().all(|row| row == "failed 403 -"),
        "{statuses:?}"
    );
}

// -- Actor routes (bn-3msb) ---------------------------------------------------

/// The by-name purchases whose read route names the reader's own identity
/// value: the subject, and a declared field at `pointer`.
fn actor_entries(route: &str, pointer: &str) -> crate::operator_registry::OperatorRegistry {
    let text = format!(
        r#"
fields = {{ note = "memo", detail = "remarks" }}
read = {{ method = "GET", path = "/edge/v2/purchases/{{id}}?as={route}" }}
create = {{ method = "POST", path = "/edge/v2/purchases", key = "/purchase/id" }}
delete = {{ method = "DELETE", path = "/edge/v2/drive/root:/{{id}}:", key = "/purchase/name" }}
"#
    );
    let decl: crate::operator_registry::ResourceDecl = toml::from_str(&text).unwrap();
    crate::operator_registry::OperatorRegistry::from_decls(
        Some(crate::operator_registry::IdentityDecl {
            path: "/edge/v2/whoami".to_owned(),
            subject: None,
            fields: [("role".to_owned(), pointer.to_owned())].into(),
        }),
        [("purchases".to_owned(), decl)].into(),
    )
    .unwrap()
}

#[test]
fn an_actor_routes_confirming_read_is_the_owners_in_the_owners_container() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = actor_entries("{actor.subject}", "/role");
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = ByNameTarget::new(harness.path.clone());
    let report = run_by_name(&mut harness, &manifest, &plan, &mut target).unwrap();
    let orders = orders(&report);
    let delete = target
        .inner
        .sends
        .iter()
        .position(|(method, url, _, _)| *method == Method::Delete && url.contains("/drive/"))
        .unwrap();
    let (method, url, session, _) = &target.inner.sends[delete + 1];
    assert_eq!(*method, Method::Get);
    assert_eq!(
        url,
        &format!("{ORIGIN}/edge/v2/purchases/p-1?as=user-alice-verify")
    );
    assert_eq!(session, "alice_verify");
    assert_eq!(
        orders.remove.as_ref().unwrap().outcome,
        CleanupObjectOutcome::Complete
    );
    assert!(
        report
            .unusable
            .iter()
            .all(|finding| finding.stanza != "property.orders")
    );
}

#[test]
fn an_actor_route_whose_owner_probe_lacks_the_field_plants_nothing() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = actor_entries("{actor.role}", "/no/such/field");
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = ByNameTarget::new(harness.path.clone());
    let report = run_by_name(&mut harness, &manifest, &plan, &mut target).unwrap();
    assert!(
        report
            .unusable
            .iter()
            .any(|finding| finding.stanza == "property.orders"
                && finding.reason == Unusable::IdentityUnestablished),
        "{:?}",
        report.unusable
    );
    assert!(
        report
            .properties
            .iter()
            .all(|outcome| outcome.stanza != "property.orders")
    );
    assert!(
        target
            .inner
            .sends
            .iter()
            .all(|(_, url, _, _)| !url.contains("/edge/v2/purchases")
                && !url.contains("/edge/v2/drive/")),
        "nothing planted or removed for the actor route"
    );
}

// -- Setup steps (M3.7, bn-3807) ---------------------------------------------

/// The orders resource behind a checkout: a purchase exists only once a cart
/// with an item is checked out.
fn checkout_entries() -> crate::operator_registry::OperatorRegistry {
    let text = r#"
fields = { note = "memo", detail = "remarks" }
read = { method = "GET", path = "/edge/v2/purchases/{id}" }
create = { method = "POST", path = "/edge/v2/carts/{setup.cart}/checkout" }
delete = { method = "DELETE", path = "/edge/v2/purchases/{id}" }

[[setup]]
method = "POST"
path = "/edge/v2/carts"
bind = { cart = "/id" }

[[setup]]
method = "POST"
path = "/edge/v2/carts/{setup.cart}/items"
extra = { sku = "fixture-sku" }
"#;
    let decl: crate::operator_registry::ResourceDecl = toml::from_str(text).unwrap();
    crate::operator_registry::OperatorRegistry::from_decls(
        Some(crate::operator_registry::IdentityDecl {
            path: "/edge/v2/whoami".to_owned(),
            subject: None,
            fields: std::collections::BTreeMap::new(),
        }),
        [("purchases".to_owned(), decl)].into(),
    )
    .unwrap()
}

fn checkout_target(store: PathBuf, cart_status: u16) -> FakeTarget {
    let mut target = FakeTarget::new(store);
    target.identity = "/edge/v2/whoami";
    target.plant = Box::new(move |path| match path {
        "/edge/v2/carts" => CheckReply {
            effect: Effect::Observed,
            status: Some(cart_status),
            body: Some(br#"{"id":"cart-7"}"#.to_vec()),
        },
        "/edge/v2/carts/cart-7/items" => CheckReply {
            effect: Effect::Observed,
            status: Some(201),
            body: Some(br#"{"items":1}"#.to_vec()),
        },
        _ => CheckReply {
            effect: Effect::Observed,
            status: Some(201),
            body: None,
        },
    });
    target
}

fn posts(target: &FakeTarget) -> Vec<&str> {
    target
        .sends
        .iter()
        .filter(|(method, _, _, _)| *method == Method::Post)
        .map(|(_, url, _, _)| url.strip_prefix(ORIGIN).unwrap())
        .filter(|path| path.starts_with("/edge/"))
        .collect()
}

#[test]
fn the_live_check_sends_a_resources_setup_steps_before_its_create() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = checkout_entries();
    let plan = operator_plan(&manifest, Some(&entries));
    assert!(plan.unusable.is_empty(), "{:?}", plan.unusable);
    let mut target = checkout_target(harness.path.clone(), 201);
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    assert!(report.unusable.is_empty(), "{:?}", report.unusable);
    assert_eq!(
        posts(&target),
        [
            "/edge/v2/carts",
            "/edge/v2/carts/cart-7/items",
            "/edge/v2/carts/cart-7/checkout"
        ]
    );
    let outcome = report
        .properties
        .iter()
        .find(|outcome| outcome.stanza == "property.orders")
        .unwrap();
    assert_eq!(outcome.ownership, CleanupOwnership::Established);
    // The object is the checkout's, not the cart the first step made.
    let id = outcome.object_id.clone().unwrap();
    assert!(id.starts_with("o-"), "{id}");
    assert_eq!(target.count(Method::Delete, &format!("/purchases/{id}")), 1);
    assert_eq!(target.count(Method::Delete, "/carts/cart-7"), 0);
}

#[test]
fn a_setup_step_the_target_refuses_leaves_the_checks_create_unsent() {
    let mut harness = Harness::new();
    let manifest = manifest(&purchases_declaration());
    let entries = checkout_entries();
    let plan = operator_plan(&manifest, Some(&entries));
    let mut target = checkout_target(harness.path.clone(), 422);
    let report = harness.run(&manifest, &plan, &mut target).unwrap();
    assert_eq!(posts(&target), ["/edge/v2/carts"]);
    let outcome = report
        .properties
        .iter()
        .find(|outcome| outcome.stanza == "property.orders")
        .unwrap();
    assert_eq!(outcome.ownership, CleanupOwnership::NotCreated);
    assert_eq!(outcome.object_id, None);
    assert_eq!(outcome.plant_status, Some(422));
    assert!(
        !target
            .sends
            .iter()
            .any(|(method, url, _, _)| *method == Method::Delete && url.contains("/edge/"))
    );
}
