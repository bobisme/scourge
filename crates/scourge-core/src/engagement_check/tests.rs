use std::{cell::RefCell, path::PathBuf, rc::Rc};

use super::*;
use crate::{
    engagement::{EngagementDraft, PassPin},
    ids::EngagementId,
    store::StoreError,
};

const ENGAGEMENT: &str =
    include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
const EXAMPLE: &str = include_str!("../../../../fixtures/target/example/engagement.toml");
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
            Method::Get if path == "/app/api/me" => CheckReply {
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
                status: Some(204),
                body: Some(Vec::new()),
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
    // The frozen schema example and the request-line example name the same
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
    assert_eq!(json["sends"], 2 + 2 * 12);
    assert_eq!(json["compiled_required_requests"], 3 * (2 + 2 * 12));
    let dispatches = json["dispatches"].as_array().unwrap();
    assert_eq!(dispatches.len(), 2 + 2 * 12);
    assert!(dispatches.iter().all(|dispatch| dispatch["actions"] == 1));
    assert!(dispatches.iter().any(|dispatch| {
        dispatch["flow"] == "C"
            && dispatch["stanza"] == "property.orders"
            && dispatch["operation"] == "operation.orders.delete"
            && dispatch["only_if"] == "creation_established"
    }));
    assert!(
        json["summary"]
            .as_array()
            .unwrap()
            .contains(&json!("creates and removes one orders object as alice"))
    );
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
                *method == Method::Post && url.ends_with(property.collection)
            })
            .collect::<Vec<_>>();
        assert_eq!(plants.len(), 1, "{}", property.stanza);
        let (index, (_, _, session, body)) = plants[0];
        assert_eq!(session, "alice_verify");
        let body: Value = serde_json::from_str(body.as_deref().unwrap()).unwrap();
        for field in &property.fields {
            assert!(crate::rounds::Canary::parse(body[field.json_name].as_str().unwrap()).is_ok());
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
        harness
            .store
            .settle_engagement_check(run, Effect::None, Cleanup::NotRequired),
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
