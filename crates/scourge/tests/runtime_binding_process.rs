//! `scourge engagement add` and the workspace's verifier runtime, as a
//! process: an added engagement that differs from the runtime is added
//! unbound, and `engagement add`, `status`, `engagement check` and `verify`
//! all name the differing item and the operator's repair. No path in the
//! bound runtime exists, so nothing here opens an adapter or a socket.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use scourge_core::{
    engagement::{EngagementDraft, PassPin},
    operator_registry::{OperatorRegistry, ResourceDecl},
    rounds::TargetOrigin,
    teapot::BoundEngine,
    wire::{Custody, EnvironmentKind, TargetIsolation},
    workspace::{
        self, Authority, InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin,
        ManifestAuthority, PassAuthority, TeapotProjectAuthority, TrustedPrincipalSlot,
        VerifierRuntimeAuthority,
    },
};
use serde_json::Value;

const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

fn runtime(declaration: &[u8]) -> VerifierRuntimeAuthority {
    let draft = EngagementDraft::parse_toml(declaration).unwrap();
    let reference = draft.settings().pass_ref.clone();
    let digest = scourge_core::canonical::Sha256Digest::of(b"pass");
    let manifest = draft
        .accept(PassPin {
            reference: &reference,
            digest: &digest,
        })
        .unwrap();
    VerifierRuntimeAuthority {
        oob: None,
        manifest: ManifestAuthority {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
            canonical_bytes: manifest.canonical_bytes().to_vec(),
            artifact: ManifestArtifactPin {
                kind: ManifestArtifactKind::EngagementManifest,
                reference: scourge_core::wire::Artifact {
                    artifact_id: "art_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                revision: 1,
                size_bytes: manifest.canonical_bytes().len(),
                source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
            },
        },
        pass: PassAuthority {
            path: "/never-open/pass".into(),
            digest,
        },
        teapot: TeapotProjectAuthority {
            executable: "/never-open/teapot".into(),
            project: "/never-open/project".into(),
            home: "/never-open/home".into(),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
            wrapper: false,
        },
        engine: BoundEngine {
            instance: "engine".parse().unwrap(),
            project_id: "project".parse().unwrap(),
            enforced: true,
            policy_locked: true,
        },
        investigation: InvestigationAuthority {
            executable: "/never-open/investigation".into(),
            case_root: "/never-open/evidence".into(),
            workspace_root: "/never-open/evidence/workspace".into(),
            import_root: "/never-open/import".into(),
            scratch_root: "/never-open/scratch".into(),
        },
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: EnvironmentKind::Simulated,
        custody: Custody::Shared,
        target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
        registry: None,
        principal_slots: [(
            "owner".parse().unwrap(),
            TrustedPrincipalSlot {
                principal: "alice".parse().unwrap(),
                provenance: "operator".parse().unwrap(),
            },
        )]
        .into(),
        hallpass: None,
        exploration: None,
    }
}

struct World {
    temporary: tempfile::TempDir,
    workspace: PathBuf,
    state: PathBuf,
}

impl World {
    fn new() -> Self {
        Self::with(DECLARATION)
    }

    fn with(declaration: &[u8]) -> Self {
        Self::bound(declaration, None)
    }

    /// A workspace whose runtime pins `registry` as its operator entries.
    fn bound(declaration: &[u8], registry: Option<OperatorRegistry>) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let workspace = temporary.path().join("workspace");
        let state = temporary.path().join("state");
        fs::create_dir(&state).unwrap();
        let mut runtime = runtime(declaration);
        runtime.registry = registry;
        let authority = Authority {
            verifier_runtime: [("demo".to_owned(), runtime)].into(),
            ..Authority::default()
        };
        workspace::init(&workspace, &state, "demo", declaration, authority).unwrap();
        Self {
            temporary,
            workspace,
            state,
        }
    }

    fn json(&self, args: &[&str]) -> (bool, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .current_dir(self.temporary.path())
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .args(["--format", "json", "--workspace"])
            .arg(&self.workspace)
            .args(args)
            .output()
            .unwrap();
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?} {output:?}"));
        (output.status.success(), value)
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.temporary.path().join(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

fn edited(from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(DECLARATION).unwrap();
    assert!(text.contains(from));
    text.replacen(from, to, 1).into_bytes()
}

fn path(value: &Path) -> &str {
    value.to_str().unwrap()
}

#[test]
fn a_differing_engagement_is_added_unbound_and_every_live_command_names_the_item() {
    let world = World::new();
    let other = world.file(
        "other.toml",
        &edited(
            "pass = \"pass.development-fixture\"",
            "pass = \"pass.other-fixture\"",
        ),
    );
    let (ok, added) = world.json(&["engagement", "add", path(&other), "--name", "other"]);
    assert!(ok, "{added:#}");
    assert_eq!(
        added["engagements"],
        serde_json::json!(["demo", "other"]),
        "{added:#}"
    );
    let runtime = &added["verifier_runtime"];
    assert_eq!(runtime["status"], "unbound", "{added:#}");
    assert_eq!(runtime["item"], "engagement.pass");
    assert_eq!(runtime["runtime_of"], "demo");
    assert_eq!(runtime["expected"], "pass.development-fixture");
    assert_eq!(runtime["found"], "pass.other-fixture");
    assert!(runtime["repair"].as_str().unwrap().contains("new name"));
    assert_eq!(added["advice"][0]["type"], "verifier-runtime-unbound");

    let (ok, status) = world.json(&["--engagement", "other", "status"]);
    assert!(ok, "{status:#}");
    assert_eq!(status["verifier_runtime"], *runtime, "{status:#}");
    // The demo's own engagement is bound and reports no mismatch.
    let (_, demo) = world.json(&["--engagement", "demo", "status"]);
    assert!(demo["verifier_runtime"].is_null(), "{demo:#}");

    let (ok, check) = world.json(&["--engagement", "other", "engagement", "check"]);
    assert!(!ok);
    assert_eq!(
        check["error"]["code"], "CAPABILITY_UNAVAILABLE",
        "{check:#}"
    );
    assert_eq!(check["verifier_runtime"], *runtime, "{check:#}");
}

#[test]
fn a_matching_engagement_attempts_the_bind_and_reports_an_unreachable_evidence_case() {
    // Everything matches, so `engagement add` reaches the runtime's evidence
    // case, which does not exist here. The engagement is still added, and
    // the repair is to add it again once the case is reachable.
    let world = World::new();
    let copy = world.file("copy.toml", DECLARATION);
    let (ok, added) = world.json(&["engagement", "add", path(&copy), "--name", "copy"]);
    assert!(ok, "{added:#}");
    assert_eq!(added["verifier_runtime"]["status"], "unbound", "{added:#}");
    assert_eq!(added["verifier_runtime"]["item"], "evidence");
    let (_, status) = world.json(&["--engagement", "copy", "status"]);
    assert_eq!(status["verifier_runtime"]["item"], "verifier_runtime");
    assert!(
        status["verifier_runtime"]["repair"]
            .as_str()
            .unwrap()
            .contains("--name copy"),
        "{status:#}"
    );
}

#[test]
fn a_workspace_without_a_runtime_says_so_on_add() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("workspace");
    let state = temporary.path().join("state");
    fs::create_dir(&state).unwrap();
    workspace::init(&root, &state, "first", DECLARATION, Authority::default()).unwrap();
    let file = temporary.path().join("second.toml");
    fs::write(&file, DECLARATION).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .current_dir(temporary.path())
        .env_clear()
        .env("XDG_STATE_HOME", &state)
        .args(["--format", "json", "--workspace", path(&root)])
        .args(["engagement", "add", path(&file), "--name", "second"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let added: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(added["verifier_runtime"]["item"], "verifier_runtime");
    assert!(added["verifier_runtime"]["runtime_of"].is_null());
}

// bn-hnf5: a state-change experiment needs `mutate`. The development
// engagement allows only observe and plant, so `verify --plan` names every
// effect with SCOPE_REFUSED as its blocker, and live verify refuses before
// any run, adapter or socket. Every runtime path here is `/never-open`, so
// any attempt to reach the instrument would fail with a different code.
#[test]
fn a_state_change_lead_without_mutate_is_refused_before_any_traffic() {
    let world = World::new();
    let (ok, added) = world.json(&[
        "--engagement",
        "demo",
        "lead",
        "add",
        "Another account can edit my order note",
        "--class",
        "web-authz/state-change",
        "--property",
        "orders",
        "--slot",
        "other=bob",
    ]);
    assert!(ok, "{added:#}");
    let id = added["lead"]["id"].as_str().unwrap().to_owned();

    let (ok, planned) = world.json(&["--engagement", "demo", "verify", &id, "--plan"]);
    assert!(ok, "{planned:#}");
    assert_eq!(
        planned["experiment"]["effects"],
        serde_json::json!(["plant", "observe", "mutate"]),
        "{planned:#}"
    );
    assert_eq!(planned["blockers"], serde_json::json!(["SCOPE_REFUSED"]));
    assert_eq!(planned["experiment"]["complete"], false);
    assert!(
        planned["next"]
            .as_array()
            .unwrap()
            .iter()
            .all(|action| !action["argv"]
                .as_array()
                .unwrap()
                .contains(&"--rounds".into())),
        "a refused plan offers no live verify: {planned:#}"
    );

    let (ok, refused) = world.json(&["--engagement", "demo", "verify", &id]);
    assert!(!ok);
    assert_eq!(refused["error"]["code"], "SCOPE_REFUSED", "{refused:#}");
    assert_eq!(refused["effect_not_allowed"], "mutate");
    assert_eq!(refused["effects"], "none");
    assert!(refused["run_id"].is_null(), "{refused:#}");
}

// bn-esx7: `verify --profile intermittent --rounds N` declares N before the
// run. The plan records the profile and the round count, and an intermittent
// run of fewer than two rounds is refused as a usage error (nothing is sent;
// no run exists). The controlled plan carries no profile declaration.
#[test]
fn an_intermittent_plan_records_its_declared_rounds_and_refuses_fewer_than_two() {
    let world = World::new();
    let (ok, added) = world.json(&[
        "--engagement",
        "demo",
        "lead",
        "add",
        "Another account can edit my order note",
        "--class",
        "web-authz/state-change",
        "--property",
        "orders",
        "--slot",
        "other=bob",
    ]);
    assert!(ok, "{added:#}");
    let id = added["lead"]["id"].as_str().unwrap().to_owned();

    let (ok, planned) = world.json(&[
        "--engagement",
        "demo",
        "verify",
        &id,
        "--plan",
        "--profile",
        "intermittent",
        "--rounds",
        "3",
    ]);
    assert!(ok, "{planned:#}");
    assert_eq!(planned["experiment"]["profile"], "runtime-intermittent.v1");
    assert_eq!(planned["experiment"]["declared_rounds"], 3);
    assert_eq!(planned["experiment"]["early_stop"], false);

    let (ok, controlled) = world.json(&["--engagement", "demo", "verify", &id, "--plan"]);
    assert!(ok, "{controlled:#}");
    assert!(
        controlled["experiment"].get("profile").is_none(),
        "{controlled:#}"
    );

    for extra in [&["--plan"][..], &[][..]] {
        let mut words = vec!["--engagement", "demo", "verify", id.as_str()];
        words.extend(extra);
        words.extend(["--profile", "intermittent", "--rounds", "1"]);
        let (ok, refused) = world.json(&words);
        assert!(!ok, "{refused:#}");
        assert_eq!(refused["error"]["code"], "USAGE_ERROR", "{refused:#}");
        assert!(refused["run_id"].is_null(), "{refused:#}");
    }
}

// A verify of more rounds than one record can cite is admitted (bn-2a1o):
// the run is published as linked records of at most the oracle's per-record
// rounds, which share its run ID. The plan says how many records, for both
// profiles and both oracles; admission goes on and fails only on the
// unreachable runtime, as it does at the per-record maximum.
#[test]
fn a_verify_with_more_rounds_than_one_record_can_cite_plans_linked_records() {
    let world = World::with(&edited(
        "allow_effects = [\"observe\", \"plant\"]",
        "allow_effects = [\"observe\", \"plant\", \"mutate\"]",
    ));
    let mut leads = Vec::new();
    for class in ["web-authz/private-object-read", "web-authz/state-change"] {
        let (ok, added) = world.json(&[
            "--engagement",
            "demo",
            "lead",
            "add",
            "Another account can reach my order",
            "--class",
            class,
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ]);
        assert!(ok, "{added:#}");
        leads.push((class, added["lead"]["id"].as_str().unwrap().to_owned()));
    }
    for (class, id) in &leads {
        // Each round's actions plus the confirming reads its removals may
        // add (bn-3e9a).
        let per_round = if class.ends_with("state-change") {
            13
        } else {
            15
        };
        for profile in ["controlled", "intermittent"] {
            for (rounds, records) in [("3", 1), ("4", 2), ("10", 4)] {
                let label = format!("{class} {profile} rounds={rounds}");
                let (ok, planned) = world.json(&[
                    "--engagement",
                    "demo",
                    "verify",
                    id,
                    "--plan",
                    "--profile",
                    profile,
                    "--rounds",
                    rounds,
                ]);
                assert!(ok, "{label}: {planned:#}");
                assert!(planned.get("record_rounds").is_none(), "{planned:#}");
                let plan = &planned["experiment"]["record_plan"];
                assert_eq!(plan["records"], records, "{label}: {planned:#}");
                assert_eq!(plan["max_rounds_per_record"], 3, "{label}");
                assert_eq!(plan["max_inputs"], 64, "{label}");
                assert_eq!(plan["fixed_inputs"], 18, "{label}");
                assert_eq!(plan["inputs_per_round"], per_round, "{label}");
                let (ok, admitted) = world.json(&[
                    "--engagement",
                    "demo",
                    "verify",
                    id,
                    "--profile",
                    profile,
                    "--rounds",
                    rounds,
                ]);
                assert!(!ok, "{label}: {admitted:#}");
                assert_ne!(
                    admitted["error"]["code"], "CAPABILITY_UNAVAILABLE",
                    "{label}: {admitted:#}"
                );
                assert!(admitted.get("record_rounds").is_none(), "{admitted:#}");
                assert!(admitted["run_id"].is_null(), "{admitted:#}");
            }
        }
    }
    let (ok, runs) = world.json(&["--engagement", "demo", "list", "runs"]);
    assert!(ok, "{runs:#}");
    assert_eq!(runs["runs"], serde_json::json!([]), "{runs:#}");
}

// -- A lead-named read route (bn-b9xy) ------------------------------------

/// An operator entry for the orders routes with one documented alternate
/// read, `operation.ledger.read.lookup`; the engagement names it in place of
/// the compiled orders entry.
fn ledger_world() -> World {
    ledger_world_with(std::str::from_utf8(DECLARATION).unwrap())
}

fn ledger_world_with(declaration: &str) -> World {
    let decls: std::collections::BTreeMap<String, ResourceDecl> =
        serde_json::from_value(serde_json::json!({
            "ledger": {
                "fields": {"note": "note", "detail": "detail"},
                "read": {"method": "GET", "path": "/app/api/orders/{id}"},
                "create": {"method": "POST", "path": "/app/api/orders"},
                "delete": {"method": "DELETE", "path": "/app/api/orders/{id}"},
                "write": {"method": "PATCH", "path": "/app/api/orders/{id}",
                          "fields": {"note": "note", "detail": "detail"}},
                "alt_reads": {"lookup": {"method": "GET", "path": "/app/api/order-lookup/{id}"}}
            }
        }))
        .unwrap();
    let registry = OperatorRegistry::from_decls(None, decls).unwrap();
    let declaration = declaration
        .replace("resource.orders", "resource.ledger")
        .replace("operation.orders.", "operation.ledger.")
        .replace("selector.orders.", "selector.ledger.");
    World::bound(declaration.as_bytes(), Some(registry))
}

const ALTERNATE: &str = "operation.ledger.read.lookup";
const PRIMARY: &str = "operation.ledger.read";

fn read_slot(planned: &Value) -> Value {
    planned["experiment"]["resolved_slots"]["read"].clone()
}

#[test]
fn a_lead_names_a_documented_alternate_read_and_verify_plans_it() {
    let world = ledger_world();
    let lead = |extra: &[&str]| {
        let mut args = vec![
            "--engagement",
            "demo",
            "lead",
            "add",
            "Another account can read my order through the lookup",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ];
        args.extend_from_slice(extra);
        world.json(&args)
    };
    let (ok, added) = lead(&["--slot", &format!("read={ALTERNATE}")]);
    assert!(ok, "{added:#}");
    let id = added["lead"]["id"].as_str().unwrap().to_owned();

    // The plan accepts the documented alternate and records it as the
    // lead's, with nothing missing.
    let (ok, planned) = world.json(&["--engagement", "demo", "verify", &id, "--plan"]);
    assert!(ok, "{planned:#}");
    assert_eq!(planned["experiment"]["complete"], true, "{planned:#}");
    let read = read_slot(&planned);
    assert_eq!(read["value"], ALTERNATE, "{planned:#}");
    assert_eq!(read["source"], "lead", "{planned:#}");

    // A route the bound registry does not document is refused by name,
    // with the documented routes listed; nothing is stored.
    let (ok, refused) = lead(&["--slot", "read=operation.ledger.read.export"]);
    assert!(!ok);
    assert_eq!(refused["error"]["code"], "METHOD_REFUSED", "{refused:#}");
    let route = &refused["refused_read_route"];
    assert_eq!(route["reason"], "read_route_undocumented");
    assert_eq!(route["value"], "operation.ledger.read.export");
    assert_eq!(route["documented"], serde_json::json!([PRIMARY, ALTERNATE]));
    assert_eq!(refused["effects"], "none");

    // `lead set` moves the route both ways, each time re-checked.
    let (ok, plain) = lead(&[]);
    assert!(ok, "{plain:#}");
    let plain = plain["lead"]["id"].as_str().unwrap().to_owned();
    let (ok, planned) = world.json(&["--engagement", "demo", "verify", &plain, "--plan"]);
    assert!(ok, "{planned:#}");
    let read = read_slot(&planned);
    assert_eq!(read["value"], PRIMARY, "{planned:#}");
    assert_eq!(read["source"], "engagement", "{planned:#}");
    // bn-2ccs: the plan names the documented route it does not read, and
    // how to read through it; the lead that chose the alternate is told the
    // item read is untested.
    assert_eq!(
        planned["experiment"]["untested_read_routes"],
        serde_json::json!([ALTERNATE]),
        "{planned:#}"
    );
    let advice = planned["advice"]
        .as_array()
        .unwrap()
        .iter()
        .find(|advice| advice["type"] == "untested-read-routes")
        .unwrap_or_else(|| panic!("no untested-read-routes advice: {planned:#}"));
    let message = advice["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("lead set {plain} --slot read={ALTERNATE}")),
        "{message}"
    );
    let (ok, chosen) = world.json(&["--engagement", "demo", "verify", &id, "--plan"]);
    assert!(ok, "{chosen:#}");
    assert_eq!(
        chosen["experiment"]["untested_read_routes"],
        serde_json::json!([PRIMARY]),
        "{chosen:#}"
    );
    for (target, route) in [(&plain, ALTERNATE), (&id, PRIMARY)] {
        let slot = format!("read={route}");
        let (ok, set) = world.json(&[
            "--engagement",
            "demo",
            "lead",
            "set",
            target,
            "--slot",
            &slot,
        ]);
        assert!(ok, "{set:#}");
        let (ok, planned) = world.json(&["--engagement", "demo", "verify", target, "--plan"]);
        assert!(ok, "{planned:#}");
        let read = read_slot(&planned);
        assert_eq!(read["value"], route, "{planned:#}");
        assert_eq!(read["source"], "lead", "{planned:#}");
    }
    let (ok, refused) = world.json(&[
        "--engagement",
        "demo",
        "lead",
        "set",
        &id,
        "--slot",
        "read=operation.orders.read",
    ]);
    assert!(!ok);
    assert_eq!(refused["error"]["code"], "METHOD_REFUSED", "{refused:#}");
    assert_eq!(
        refused["refused_read_route"]["reason"],
        "read_route_undocumented"
    );

    // The handoff names the documented route a lead chose.
    let (ok, handoff) = world.json(&["--engagement", "demo", "handoff"]);
    assert!(ok, "{handoff:#}");
    assert!(
        handoff.to_string().contains(ALTERNATE),
        "the handoff omits the lead's read route: {handoff:#}"
    );
}

/// bn-2ccs: a state-change experiment reads only through the property's own
/// read, so its plan names no untested read route even where the registry
/// documents an alternate.
#[test]
fn a_state_change_plan_names_no_untested_read_route() {
    let declaration = edited(
        "allow_effects = [\"observe\", \"plant\"]",
        "allow_effects = [\"observe\", \"plant\", \"mutate\"]",
    );
    let world = ledger_world_with(std::str::from_utf8(&declaration).unwrap());
    let (ok, added) = world.json(&[
        "--engagement",
        "demo",
        "lead",
        "add",
        "Another account can change my order",
        "--class",
        "web-authz/state-change",
        "--property",
        "orders",
        "--slot",
        "other=bob",
    ]);
    assert!(ok, "{added:#}");
    let id = added["lead"]["id"].as_str().unwrap();
    let (ok, planned) = world.json(&["--engagement", "demo", "verify", id, "--plan"]);
    assert!(ok, "{planned:#}");
    assert_eq!(planned["experiment"]["complete"], true, "{planned:#}");
    assert!(
        planned["experiment"].get("untested_read_routes").is_none(),
        "{planned:#}"
    );
    assert!(
        !planned.to_string().contains("untested-read-routes"),
        "{planned:#}"
    );
}
