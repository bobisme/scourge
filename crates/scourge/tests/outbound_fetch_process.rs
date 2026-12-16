//! The outbound-fetch class as a process (bn-24uj): a lead names an
//! engagement fetch route with `--fetch`, and `verify` with no bound
//! collector is refused with `CAPABILITY_UNAVAILABLE` before any run is
//! declared.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, PassPin},
    rounds::TargetOrigin,
    teapot::BoundEngine,
    wire::{Artifact, Custody, EnvironmentKind, TargetIsolation},
    workspace::{
        self, Authority, InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin,
        ManifestAuthority, PassAuthority, TeapotProjectAuthority, VerifierRuntimeAuthority,
    },
};
use serde_json::Value;
use tempfile::TempDir;

const EXAMPLE: &str = include_str!("../../../fixtures/target/schema-examples/engagement.toml");

/// The schema example with `mutate` allowed and one fetch route.
fn engagement() -> String {
    let text = EXAMPLE.replace(
        "allow_effects = [\"observe\", \"plant\"]",
        "allow_effects = [\"observe\", \"plant\", \"mutate\"]",
    );
    assert_ne!(text, EXAMPLE, "the example names its effects");
    format!(
        "{text}\n[fetch.webhook_test]\noperation = \"operation.webhook-test.fetch\"\nfetchers = \"none\"\npolicy = \"Nobody may make the target fetch a URL of their choice.\"\n"
    )
}

struct World {
    temporary: TempDir,
    workspace: PathBuf,
    state: PathBuf,
    log: PathBuf,
}

impl World {
    fn new() -> Self {
        Self::with_registry(false)
    }

    /// `registry`: the runtime's registry declares the fetch route.
    fn with_registry(registry: bool) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let workspace = root.join("workspace");
        let state = root.join("state");
        let project = root.join("teapot-project");
        let home = root.join("home");
        for path in [&workspace, &state, &project, &home] {
            fs::create_dir_all(path).unwrap();
        }
        // A Teapot that records every call and answers none: nothing in
        // these tests may reach it.
        let log = root.join("teapot.log");
        let wrapper = root.join("teapot-wrapper");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/bash\nprintf '%s\\n' \"$*\" >> '{}'\nexit 77\n",
                log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let teapot = TeapotProjectAuthority {
            executable: wrapper,
            project,
            home,
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
            wrapper: true,
        };
        let text = engagement();
        let authority = Authority {
            teapot_projects: [("project.teapot.development".to_owned(), teapot.clone())].into(),
            verifier_runtime: [("demo".to_owned(), {
                let mut runtime = runtime(root, &text, teapot);
                if registry {
                    runtime.registry = Some(fetch_registry());
                    // The operator binds the owner, as a real runtime does;
                    // the outbound-fetch template has no owner slot, so the
                    // claim must not carry it (bn-1p7v).
                    runtime.principal_slots.insert(
                        "owner".parse().unwrap(),
                        workspace::TrustedPrincipalSlot {
                            principal: "alice".parse().unwrap(),
                            provenance: "operator".parse().unwrap(),
                        },
                    );
                }
                runtime
            })]
            .into(),
            ..Authority::default()
        };
        workspace::init(&workspace, &state, "demo", text.as_bytes(), authority).unwrap();
        Self {
            temporary,
            workspace,
            state,
            log,
        }
    }

    fn json(&self, args: &[&str]) -> (Output, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .current_dir(self.temporary.path())
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .args(["--format", "json", "--workspace"])
            .arg(&self.workspace)
            .args(args)
            .output()
            .unwrap();
        let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "{args:?}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        });
        (output, value)
    }

    fn teapot_calls(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

/// An operator registry that declares `fetches.webhook-test`.
fn fetch_registry() -> scourge_core::operator_registry::OperatorRegistry {
    let decl: scourge_core::operator_registry::FetchDecl =
        serde_json::from_value(serde_json::json!({
            "method": "POST",
            "path": "/api/webhooks/test",
            "url_field": "url",
            "benign": "https://scourge-baseline.invalid/",
        }))
        .unwrap();
    scourge_core::operator_registry::OperatorRegistry::from_decls(None, Default::default())
        .unwrap()
        .with_fetches([("webhook-test".to_owned(), decl)].into())
        .unwrap()
}

/// A verifier runtime for `text` with no `[oob]` collector. Nothing it names
/// is started.
fn runtime(root: &Path, text: &str, teapot: TeapotProjectAuthority) -> VerifierRuntimeAuthority {
    let draft = EngagementDraft::parse_toml(text.as_bytes()).unwrap();
    let reference = draft.settings().pass_ref.clone();
    let manifest = draft
        .accept(PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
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
                reference: Artifact {
                    artifact_id: "art_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                revision: manifest.revision(),
                size_bytes: manifest.canonical_bytes().len(),
                source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
            },
        },
        pass: PassAuthority {
            path: root.join("pass"),
            digest: manifest.pass_digest().clone(),
        },
        teapot,
        engine: BoundEngine {
            instance: "engine".parse().unwrap(),
            project_id: "project".parse().unwrap(),
            enforced: true,
            policy_locked: true,
        },
        investigation: InvestigationAuthority {
            executable: root.join("no investigation"),
            case_root: root.join("no evidence"),
            workspace_root: root.join("no evidence/workspace"),
            import_root: root.join("no import"),
            scratch_root: root.join("scratch"),
        },
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: EnvironmentKind::Simulated,
        custody: Custody::Shared,
        target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
        registry: None,
        principal_slots: Default::default(),
        hallpass: None,
        exploration: None,
    }
}

#[test]
fn a_fetch_lead_names_a_declared_fetch_route_and_no_property() {
    let world = World::new();
    let class = "web-authz/outbound-fetch";
    let (output, added) = world.json(&[
        "lead",
        "add",
        "the webhook test fetches any URL",
        "--class",
        class,
        "--fetch",
        "webhook_test",
        "--slot",
        "actor=bob",
    ]);
    assert!(output.status.success(), "{added:#}");
    let lead = added["lead"]["id"].as_str().unwrap().to_owned();
    let (_, plan) = world.json(&["verify", &lead, "--plan"]);
    assert_eq!(plan["experiment"]["fetch"], "webhook_test", "{plan:#}");
    assert!(plan["experiment"]["property"].is_null(), "{plan:#}");

    let (output, refused) = world.json(&[
        "lead",
        "add",
        "x",
        "--class",
        class,
        "--fetch",
        "nope",
        "--slot",
        "actor=bob",
    ]);
    assert_eq!(output.status.code(), Some(3), "{refused:#}");
    assert_eq!(refused["error"]["code"], "OBJECT_NOT_FOUND");
    assert_eq!(refused["not_found"]["kind"], "fetch");
    assert_eq!(refused["not_found"]["declared"][0], "webhook_test");

    // The class names a fetch route, not a property; another class names a
    // property, not a fetch route.
    let (output, refused) =
        world.json(&["lead", "add", "x", "--class", class, "--property", "orders"]);
    assert!(!output.status.success());
    assert_eq!(refused["error"]["code"], "USAGE_ERROR", "{refused:#}");
    let (output, refused) = world.json(&[
        "lead",
        "add",
        "x",
        "--class",
        "web-authz/private-object-read",
        "--fetch",
        "webhook_test",
    ]);
    assert!(!output.status.success());
    assert_eq!(refused["error"]["code"], "USAGE_ERROR", "{refused:#}");
    assert_eq!(world.teapot_calls(), "");
}

#[test]
fn verify_with_no_bound_collector_is_capability_unavailable_before_any_run() {
    let world = World::new();
    let (output, added) = world.json(&[
        "lead",
        "add",
        "the webhook test fetches any URL",
        "--class",
        "web-authz/outbound-fetch",
        "--fetch",
        "webhook_test",
        "--slot",
        "actor=bob",
    ]);
    assert!(output.status.success(), "{added:#}");
    let lead = added["lead"]["id"].as_str().unwrap().to_owned();

    let (output, refused) = world.json(&["verify", &lead]);
    assert!(!output.status.success(), "{refused:#}");
    assert_eq!(
        refused["error"]["code"], "CAPABILITY_UNAVAILABLE",
        "{refused:#}"
    );
    assert_eq!(refused["collector"]["status"], "unbound", "{refused:#}");
    assert_eq!(refused["error"]["commit_status"], "not_committed");

    let (_, runs) = world.json(&["list", "runs"]);
    assert_eq!(runs["runs"].as_array().map(Vec::len), Some(0), "{runs:#}");

    let (_, plan) = world.json(&["verify", &lead, "--plan"]);
    let blockers = plan.to_string();
    assert!(blockers.contains("CAPABILITY_UNAVAILABLE"), "{plan:#}");
    assert_eq!(world.teapot_calls(), "");
}

/// bn-ueo7: with the route registered, the plan names the round and the
/// status a `true`
/// result takes under `fetchers`. No exposure ceiling applies.
#[test]
fn the_plan_of_a_registered_fetch_route_names_its_round_and_fetch_status() {
    let world = World::with_registry(true);
    let (output, added) = world.json(&[
        "lead",
        "add",
        "the webhook test fetches any URL",
        "--class",
        "web-authz/outbound-fetch",
        "--fetch",
        "webhook_test",
        "--slot",
        "actor=bob",
    ]);
    assert!(output.status.success(), "{added:#}");
    let lead = added["lead"]["id"].as_str().unwrap().to_owned();
    let (_, plan) = world.json(&["verify", &lead, "--plan"]);
    let experiment = &plan["experiment"];
    assert_eq!(experiment["complete"], true, "{plan:#}");
    assert_eq!(experiment["fetch_status"], "verified", "{plan:#}");
    assert_eq!(experiment["highest_status"], "verified", "{plan:#}");
    assert_eq!(experiment["declared_fetchers"], "none", "{plan:#}");
    assert!(experiment["policy_ceiling"].is_null(), "{plan:#}");
    // I1, K, B, S, I2 send once each; C sends nothing.
    assert_eq!(experiment["actions_per_round"], 5, "{plan:#}");
    assert_eq!(experiment["compiled_requests_per_round"], 13, "{plan:#}");
    let text = plan.to_string();
    // The collector is unbound: live verify would be refused.
    assert!(text.contains("CAPABILITY_UNAVAILABLE"), "{plan:#}");
    let (_, runs) = world.json(&["list", "runs"]);
    assert_eq!(runs["runs"].as_array().map(Vec::len), Some(0), "{runs:#}");
}
