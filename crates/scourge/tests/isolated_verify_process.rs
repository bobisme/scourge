//! Verify and retest under isolated custody (bn-1xsu, plan §3.4, INV-38).
//!
//! An engagement that requires isolated custody verifies only for the host's
//! qualified worker boundary: the qualification record (bn-3pfw, bn-33ix)
//! must be current for the running `scourge` executable and the worker
//! boundary this workspace prints. Otherwise `verify` refuses with
//! `CUSTODY_UNAVAILABLE` before the run row, naming the record's status, and
//! `verify --plan` blocks on it. `retest` runs the same live pipeline and
//! check; the native lane exercises it. The same holds for a request the worker
//! sends through the broker, which runs the verifier outside the boundary.
//!
//! The runtime binds a stand-in Hallpass that answers with a recorded reply;
//! the Teapot and Investigation paths do not exist. A run that passes the
//! custody gate goes on to ask Hallpass and is accepted, then fails opening
//! the absent instruments: that shows the gate ran first and nothing was sent.
//! `just isolated-verify-check` runs the whole path on the native pins inside
//! the printed worker boundary.

use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use scourge::qualification::{self, Check, Measured, Record, Trial, TrialResult};
use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, PassPin},
    rounds::TargetOrigin,
    teapot::BoundEngine,
    wire::{Custody, EnvironmentKind, ErrorCode, TargetIsolation},
    workspace::{
        self, Authority, HallpassAuthority, InvestigationAuthority, ManifestArtifactKind,
        ManifestArtifactPin, ManifestAuthority, PassAuthority, TeapotProjectAuthority,
        TrustedPrincipalSlot, VerifierRuntimeAuthority,
    },
};
use serde_json::Value;

const SHARED: &str = include_str!("../../../fixtures/target/schema-examples/engagement.toml");
const RECORDED: &str = "/operator/pass.toml";
const ACTIVE: &str = include_str!("../../scourge-core/src/hallpass/replies/active.json");

fn declaration() -> String {
    let isolated = SHARED.replace(
        "required_custody = \"shared\"",
        "required_custody = \"isolated\"",
    );
    assert_ne!(isolated, SHARED);
    isolated
}

fn pass_digest() -> Sha256Digest {
    Sha256Digest::of(b"pass")
}

fn scourge() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_scourge"))
}

struct World {
    temporary: tempfile::TempDir,
    workspace: PathBuf,
    state: PathBuf,
}

impl World {
    fn new() -> Self {
        Self::bind(false)
    }

    /// With `hints`, the binding names a stand-in Teapot for the verifier's
    /// project (also bound as the passive project) and another for the
    /// exploration project; each logs its calls (bn-2wdm).
    fn bind(hints: bool) -> Self {
        // Short: the broker's socket lives here too.
        let temporary = tempfile::Builder::new()
            .prefix("scg-iv-")
            .tempdir()
            .unwrap();
        let root = temporary.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = root.join("workspace");
        let state = root.join("state");
        let scratch = root.join("scratch");
        let pass = root.join("pass.toml");
        for directory in [&state, &scratch] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(&pass, b"pass").unwrap();
        let hallpass = stand_in(root, &pass);
        let mut runtime = runtime(&pass, &scratch, hallpass);
        let mut teapot_projects = std::collections::BTreeMap::new();
        if hints {
            runtime.teapot = hint_teapot(root, "verifier");
            runtime.exploration = Some(hint_teapot(root, "exploration"));
            teapot_projects.insert(
                "project.teapot.development".to_owned(),
                runtime.teapot.clone(),
            );
        }
        let manifest = runtime.manifest.artifact.reference.clone();
        let authority = Authority {
            teapot_projects,
            verifier_runtime: [("demo".to_owned(), runtime)].into(),
            ..Authority::default()
        };
        let bound = workspace::init(
            &workspace,
            &state,
            "demo",
            declaration().as_bytes(),
            authority,
        )
        .unwrap();
        bound
            .open_coordination_writer()
            .unwrap()
            .append_manifest(&"demo".parse().unwrap(), &manifest, &pass_digest())
            .unwrap();
        Self {
            temporary,
            workspace,
            state,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(scourge());
        command
            .current_dir(self.temporary.path())
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .args(["--format", "json", "--workspace"])
            .arg(&self.workspace)
            .args(args);
        command
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let output = self.command(args).output().unwrap();
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?} {output:?}"));
        (output.status.code().unwrap(), value)
    }

    fn lead(&self) -> String {
        let (code, added) = self.json(&[
            "lead",
            "add",
            "order of another tenant",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ]);
        assert_eq!(code, 0, "{added:#}");
        added["lead"]["id"].as_str().unwrap().to_owned()
    }

    fn hallpass_calls(&self) -> usize {
        fs::read_to_string(self.temporary.path().join("hallpass.calls"))
            .map_or(0, |calls| calls.lines().count())
    }

    fn runs(&self) -> Value {
        self.json(&["list", "runs"]).1["runs"].clone()
    }

    /// The printed worker command's shape digest, as the runner records it.
    fn boundary(&self) -> String {
        let (_, setup) = self.json(&["status", "--details", "setup"]);
        let worker: Vec<String> = setup["worker_boundary"]["worker"]
            .as_array()
            .unwrap_or_else(|| panic!("{setup:#}"))
            .iter()
            .map(|word| word.as_str().unwrap().to_owned())
            .collect();
        qualification::shape_digest(&worker)
    }

    /// A passing record for this executable and this printed boundary.
    fn measured(&self) -> Measured {
        Measured {
            now: qualification::now(),
            scourge: qualification::digest_file(scourge()).unwrap(),
            boundary: self.boundary(),
            probe: "0".repeat(64),
            podman: "6.2.1".to_owned(),
            image: "docker.io/library/debian:13-slim".to_owned(),
            image_id: "1".repeat(64),
            checks: qualification::REQUIRED_CHECKS
                .iter()
                .map(|name| Check {
                    name: (*name).to_owned(),
                    passed: true,
                })
                .collect(),
            principals: qualification::PRINCIPALS.to_owned(),
            trials: qualification::TRIALS
                .iter()
                .map(|(id, _)| Trial::measured(id, TrialResult::Refused, "x").unwrap())
                .collect(),
        }
    }

    fn qualify(&self, change: impl FnOnce(&mut Measured)) {
        let mut measured = self.measured();
        change(&mut measured);
        qualification::write(&self.state, &Record::new(measured)).unwrap();
    }
}

/// A stand-in Teapot for one project, `NAME-project` under `root`, that logs
/// each call to `NAME.calls` and answers the passive reads of `lead add`:
/// finding 4 (Teapot's authz.idor on bob's read of order 1) and flow 7, sent
/// under bob's exploration session.
fn hint_teapot(root: &Path, name: &str) -> TeapotProjectAuthority {
    let project = root.join(format!("{name}-project"));
    let home = root.join(format!("{name}-home"));
    for directory in [&project, &home] {
        fs::create_dir(directory).unwrap();
    }
    let executable = root.join(format!("{name}-teapot"));
    let calls = root.join(format!("{name}.calls"));
    let endpoint = r#"{"method":"GET","scheme":"http","host":"127.0.0.1","port":1,"path":"/app/api/orders/1"}"#;
    let finding = format!(
        r#"{{"finding":{{"title":"order read across tenants","check":"authz.idor","confidence":"firm","endpoint":{endpoint},"evidence":[{{"flow":7}}],"reproduction":{{"flow":7}}}}}}"#
    );
    let flow = r#"{"flows":[{"id":7,"method":"GET","scheme":"http","host":"127.0.0.1","port":1,"path":"/app/api/orders/1"}]}"#;
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{calls}'
case "$*" in
  *'findings show 4') printf '%s\n' '{finding}' ;;
  *'flows list session:bob '*) printf '%s\n' '{flow}' ;;
  *'flows list '*) printf '%s\n' '{{"flows":[]}}' ;;
  *) printf '%s\n' '{{"error":{{"reason":"no-such-object"}}}}'; exit 1 ;;
esac
"#,
            calls = calls.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    TeapotProjectAuthority {
        executable,
        project,
        home,
        config_home: None,
        data_home: None,
        state_home: None,
        cache_home: None,
        runtime_dir: None,
        wrapper: false,
    }
}

/// A stand-in Hallpass that logs each call and answers that the pinned pass
/// is active.
fn stand_in(root: &Path, pass: &Path) -> HallpassAuthority {
    let mut reply: Value =
        serde_json::from_str(&ACTIVE.replace(RECORDED, pass.to_str().unwrap())).unwrap();
    reply["digest"] = format!("sha256:{}", pass_digest().as_str()).into();
    fs::write(
        root.join("hallpass.json"),
        serde_json::to_vec(&reply).unwrap(),
    )
    .unwrap();
    let executable = root.join("hallpass");
    fs::write(
        &executable,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncat '{}'\n",
            root.join("hallpass.calls").display(),
            root.join("hallpass.json").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    HallpassAuthority {
        sha256: Sha256Digest::of(&fs::read(&executable).unwrap()),
        executable,
    }
}

/// The operator's isolated binding: isolated custody with separate principals.
fn runtime(pass: &Path, scratch: &Path, hallpass: HallpassAuthority) -> VerifierRuntimeAuthority {
    let declaration = declaration();
    let draft = EngagementDraft::parse_toml(declaration.as_bytes()).unwrap();
    let reference = draft.settings().pass_ref.clone();
    let digest = pass_digest();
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
            path: pass.to_owned(),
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
            scratch_root: scratch.to_owned(),
        },
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: EnvironmentKind::Simulated,
        custody: Custody::Isolated,
        target_isolation: TargetIsolation::SeparatePrincipals,
        registry: None,
        principal_slots: [(
            "owner".parse().unwrap(),
            TrustedPrincipalSlot {
                principal: "alice".parse().unwrap(),
                provenance: "operator".parse().unwrap(),
            },
        )]
        .into(),
        hallpass: Some(hallpass),
        exploration: None,
    }
}

/// `CUSTODY_UNAVAILABLE` before the run row, naming the record's status.
fn assert_refused(code: i32, refused: &Value, status: &str, reason: &str) {
    assert_eq!(
        code,
        i32::from(ErrorCode::CustodyUnavailable.exit_code()),
        "{refused:#}"
    );
    assert_eq!(
        refused["error"]["code"], "CUSTODY_UNAVAILABLE",
        "{refused:#}"
    );
    assert_eq!(refused["error"]["commit_status"], "not_committed");
    assert_eq!(refused["effects"], "none", "{refused:#}");
    assert!(refused["run"].is_null(), "{refused:#}");
    assert_eq!(refused["qualification"]["status"], status, "{refused:#}");
    assert!(
        refused["qualification"]["reason"]
            .as_str()
            .is_some_and(|text| text.contains(reason)),
        "{refused:#}"
    );
    assert_eq!(
        refused["qualification"]["command"],
        "just qualify-isolated-custody"
    );
}

/// Each way the host's record can fail to cover this scourge and boundary:
/// the status, a phrase of its reason, and the record (none: no record).
type Unqualified = (&'static str, &'static str, Option<fn(&mut Measured)>);
const UNQUALIFIED: [Unqualified; 5] = [
    ("missing", "no qualification record", None),
    (
        "failed",
        "tamper trial failed",
        Some(|m| m.trials[6].result = TrialResult::Succeeded),
    ),
    (
        "stale",
        "scourge executable changed",
        Some(|m| m.scourge = "0".repeat(64)),
    ),
    (
        "stale",
        "printed worker boundary changed",
        Some(|m| m.boundary = "0".repeat(64)),
    ),
    (
        "stale",
        "expired",
        Some(|m| m.now -= qualification::VALIDITY_SECONDS + 1),
    ),
];

#[test]
fn an_unqualified_host_refuses_isolated_verify_before_the_run_row() {
    let world = World::new();
    let lead = world.lead();
    for (status, reason, record) in UNQUALIFIED {
        match record {
            None => {
                let _ = fs::remove_file(qualification::path(&world.state));
            }
            Some(change) => world.qualify(change),
        }
        let (code, refused) = world.json(&["verify", &lead]);
        assert_refused(code, &refused, status, reason);
        // The plan names the same status and blocks.
        let (_, plan) = world.json(&["verify", &lead, "--plan"]);
        assert_eq!(plan["qualification"]["status"], status, "{plan:#}");
        assert!(
            plan["blockers"]
                .as_array()
                .unwrap()
                .contains(&"CUSTODY_UNAVAILABLE".into()),
            "{plan:#}"
        );
        assert!(
            !plan["next"]
                .as_array()
                .unwrap()
                .iter()
                .any(|action| action["argv"][1] == "verify"),
            "{plan:#}"
        );
    }
    // Nothing was declared, so no Hallpass call, no run and no conflict.
    assert_eq!(world.hallpass_calls(), 0);
    assert_eq!(world.runs(), serde_json::json!([]));
}

/// The custody gate passes. The instruments do not exist here, so the run
/// stops before preflight admission; the admission of a qualified boundary is
/// `preflight::tests::required_isolated_custody_with_a_qualified_boundary_
/// reaches_the_adapters` and the native lane.
#[test]
fn a_qualified_host_lets_isolated_verify_reach_the_instruments() {
    let world = World::new();
    let lead = world.lead();
    world.qualify(|_| {});
    let (_, plan) = world.json(&["verify", &lead, "--plan"]);
    assert_eq!(plan["qualification"]["status"], "qualified", "{plan:#}");
    assert!(
        !plan["blockers"]
            .as_array()
            .unwrap()
            .contains(&"CUSTODY_UNAVAILABLE".into()),
        "{plan:#}"
    );
    let execution = &plan["experiment"];
    assert_eq!(execution["custody"], "isolated", "{plan:#}");
    assert_eq!(
        execution["target_isolation"], "separate_principals",
        "{plan:#}"
    );

    let (code, reply) = world.json(&["verify", &lead]);
    assert_ne!(reply["error"]["code"], "CUSTODY_UNAVAILABLE", "{reply:#}");
    assert_ne!(
        code,
        i32::from(ErrorCode::CustodyUnavailable.exit_code()),
        "{reply:#}"
    );
    assert!(reply["qualification"].is_null(), "{reply:#}");
    // Past the custody gate: Hallpass was asked and the run was accepted,
    // then the absent instruments stopped it.
    assert_eq!(world.hallpass_calls(), 1);
    assert!(reply["run"]["id"].is_string(), "{reply:#}");
}

struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The worker's request arrives through the broker, which runs the verifier
/// outside the boundary with the operator's state. The same gate applies.
#[test]
fn a_worker_verify_through_the_broker_needs_the_qualified_boundary() {
    let world = World::new();
    let lead = world.lead();
    let sockets = world.temporary.path().join("sock");
    fs::create_dir(&sockets).unwrap();
    fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = sockets.join("broker.sock");
    let mut serve = Command::new(scourge());
    serve
        .args(["serve", "--format", "json", "--socket"])
        .arg(&socket)
        .env_clear()
        .env("XDG_STATE_HOME", &world.state)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut serving = Serving(serve.spawn().unwrap());
    let mut ready = String::new();
    BufReader::new(serving.0.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert!(ready.contains("serving"), "{ready}");

    // The worker's own state names no record: only the broker's is read.
    let worker_state = world.temporary.path().join("worker-state");
    fs::create_dir(&worker_state).unwrap();
    let worker = |args: &[&str]| {
        let output = Command::new(scourge())
            .current_dir(&world.workspace)
            .env_clear()
            .env("XDG_STATE_HOME", &worker_state)
            .env(scourge::BROKER_SOCKET_ENV, socket.as_os_str())
            .args(["--format", "json"])
            .args(args)
            .output()
            .unwrap();
        let value: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?} {output:?}"));
        (output.status.code().unwrap(), value)
    };

    let (code, refused) = worker(&["verify", &lead]);
    assert_refused(code, &refused, "missing", "no qualification record");
    assert_eq!(world.hallpass_calls(), 0);

    // A record in the worker's state does not count; the broker's does.
    world.qualify(|_| {});
    fs::create_dir_all(worker_state.join(qualification::DIRECTORY)).unwrap();
    fs::rename(
        qualification::path(&world.state),
        qualification::path(&worker_state),
    )
    .unwrap();
    let (code, refused) = worker(&["verify", &lead]);
    assert_refused(code, &refused, "missing", "no qualification record");

    world.qualify(|_| {});
    let (_, reply) = worker(&["verify", &lead]);
    assert_ne!(reply["error"]["code"], "CUSTODY_UNAVAILABLE", "{reply:#}");
    assert_eq!(world.hallpass_calls(), 1);
    assert!(reply["run"]["id"].is_string(), "{reply:#}");
    drop(serving);
}

/// Under isolated custody `lead add --from` and `--flow` read their hints
/// from the operator-bound exploration project and never from the verifier's
/// project, even though that one is bound as the passive project (bn-2wdm).
#[test]
fn isolated_lead_hints_are_read_from_the_exploration_project_only() {
    let world = World::bind(true);
    let calls = |name: &str| {
        fs::read_to_string(world.temporary.path().join(format!("{name}.calls"))).unwrap_or_default()
    };
    let (code, imported) = world.json(&["lead", "add", "--from", "teapot:finding:4"]);
    assert_eq!(code, 0, "{imported:#}");
    assert_eq!(imported["lead"]["origin"], "teapot", "{imported:#}");
    assert_eq!(imported["lead"]["source_ref"], "teapot:finding:4");
    assert_eq!(imported["lead"]["producer_confidence"], "firm");
    let (code, flowed) = world.json(&[
        "lead",
        "add",
        "bob reads alice's order",
        "--flow",
        "7",
        "--class",
        "web-authz/private-object-read",
        "--slot",
        "other=bob",
    ]);
    assert_eq!(code, 0, "{flowed:#}");
    let lead = flowed["lead"]["id"].as_str().unwrap();
    let exploration = calls("exploration");
    let project = world.temporary.path().join("exploration-project");
    assert!(
        exploration.contains("findings show 4")
            && exploration.contains("flows list session:bob")
            && exploration
                .lines()
                .all(|line| line.starts_with(&format!("--project {} --json", project.display()))),
        "{exploration}"
    );
    assert_eq!(calls("verifier"), "", "the verifier's project was read");

    // The lead is bound to the exploration flow: its endpoint, the property
    // the endpoint selects, and the flow ID as a hint.
    let (_, plan) = world.json(&["verify", lead, "--plan"]);
    let experiment = &plan["experiment"];
    assert_eq!(experiment["flow_ids"], serde_json::json!([7]), "{plan:#}");
    assert_eq!(experiment["property"], "orders", "{plan:#}");
    assert_eq!(
        experiment["endpoint"], "GET http://127.0.0.1:1/app/api/orders/1",
        "{plan:#}"
    );
}

/// An isolated binding with no exploration project refuses both hints by
/// name; it never falls back to the verifier's project (bn-2wdm).
#[test]
fn an_isolated_binding_without_an_exploration_project_refuses_hints() {
    let world = World::new();
    for args in [
        &["lead", "add", "--from", "teapot:finding:4"][..],
        &[
            "lead",
            "add",
            "x",
            "--flow",
            "7",
            "--class",
            "web-authz/private-object-read",
            "--slot",
            "other=bob",
        ][..],
    ] {
        let (code, refused) = world.json(args);
        assert_eq!(
            code,
            i32::from(ErrorCode::AuthorityRequired.exit_code()),
            "{refused:#}"
        );
        assert_eq!(
            refused["error"]["code"], "AUTHORITY_REQUIRED",
            "{refused:#}"
        );
        assert_eq!(refused["error"]["commit_status"], "not_committed");
        assert_eq!(refused["effects"], "none");
        assert!(
            refused["advice"]
                .as_array()
                .unwrap()
                .iter()
                .any(|advice| advice["type"] == "exploration-unbound"),
            "{refused:#}"
        );
    }
    let (_, leads) = world.json(&["list", "leads"]);
    assert_eq!(leads["leads"], serde_json::json!([]), "{leads:#}");
}
