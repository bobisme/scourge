//! Broker refusals (bn-3qi8; INV-39, INV-49, F-49). Every worker command here
//! goes through a real `scourge serve` and the socket client. Each refusal is
//! `AUTHORITY_REQUIRED` (or `BUDGET_REFUSED` for the verification-run cap)
//! with a typed advice reason, and leaves the coordination store revision
//! unchanged and the instrument uninvoked: the bound Teapot executable is a
//! script that records every call it gets.

use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
};

use scourge_core::{
    canonical::Sha256Digest,
    domain::{Run, RunStep, VerificationIndex},
    engagement::{EngagementDraft, ManifestRevision, PassPin},
    rounds::TargetOrigin,
    store::Store,
    teapot::BoundEngine,
    wire::{
        self, Artifact, Completeness, Custody, Effect, EnvironmentKind, ErrorCode, Flow,
        PublicationIntentV1, PublicationIntentV1Tag, PublicationState, ResponseV1, RunState,
        TargetIsolation,
    },
    workspace::{
        self, Authority, InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin,
        ManifestAuthority, PassAuthority, TeapotProjectAuthority, TrustedPrincipalSlot,
        VerifierRuntimeAuthority,
    },
};
use serde_json::Value;

#[path = "fixtures/historical_run.rs"]
mod historical_run;
#[path = "support/transport.rs"]
mod transport;

const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const ENGAGEMENT: &str = "orders";
/// The instrument project the engagement declares for exploration.
const PROJECT: &str = "project.teapot.development";
/// A flow a verifier run recorded.
const VERIFIER_FLOW: u64 = 4242;
const ARTIFACT: &str = "art_12345678-1234-4234-8234-123456789abc";

/// The engagement as the operator wrote it, with a cap of one verification run.
fn declaration() -> Vec<u8> {
    let text = std::str::from_utf8(DECLARATION).unwrap();
    assert!(text.contains("max_verify_runs = 50"));
    text.replacen("max_verify_runs = 50", "max_verify_runs = 1", 1)
        .into_bytes()
}

fn manifest(declaration: &[u8]) -> ManifestRevision {
    let draft = EngagementDraft::parse_toml(declaration).unwrap();
    let reference = draft.settings().pass_ref.clone();
    draft
        .accept(PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
        })
        .unwrap()
}

/// A Teapot binding whose executable only records that it was called.
fn teapot(root: &Path) -> TeapotProjectAuthority {
    TeapotProjectAuthority {
        executable: root.join("teapot"),
        project: root.join("teapot project"),
        home: root.join("teapot home"),
        config_home: None,
        data_home: None,
        state_home: None,
        cache_home: None,
        runtime_dir: None,
        wrapper: false,
    }
}

fn runtime(root: &Path, manifest: &ManifestRevision) -> VerifierRuntimeAuthority {
    VerifierRuntimeAuthority {
        manifest: ManifestAuthority {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
            canonical_bytes: manifest.canonical_bytes().to_vec(),
            artifact: ManifestArtifactPin {
                kind: ManifestArtifactKind::EngagementManifest,
                reference: Artifact {
                    artifact_id: ARTIFACT.parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                revision: 1,
                size_bytes: manifest.canonical_bytes().len(),
                source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
            },
        },
        pass: PassAuthority {
            path: root.join("pass"),
            digest: manifest.pass_digest().clone(),
        },
        teapot: teapot(root),
        engine: BoundEngine {
            instance: "engine".parse().unwrap(),
            project_id: "project".parse().unwrap(),
            enforced: true,
            policy_locked: true,
        },
        // The evidence case does not exist, so an admitted verify stops
        // before its first send.
        investigation: InvestigationAuthority {
            executable: root.join("no investigation"),
            case_root: root.join("no evidence"),
            workspace_root: root.join("no evidence/workspace"),
            import_root: root.join("no import"),
            scratch_root: root.join("scratch"),
        },
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
        environment_kind: EnvironmentKind::Simulated,
        // Runtime authority accepts only these labels until the isolated
        // tier records its own (bn-2ds1); the broker's refusals do not read
        // them.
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
    }
}

struct World {
    _temporary: tempfile::TempDir,
    _sockets: tempfile::TempDir,
    root: PathBuf,
    workspace: PathBuf,
    state: PathBuf,
    socket: PathBuf,
    broker: Child,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.broker.kill();
        let _ = self.broker.wait();
    }
}

impl World {
    /// An isolated-custody workspace bound by the operator, with its broker.
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let state = root.join("state");
        fs::create_dir(&state).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("scratch"))
            .unwrap();
        let script = root.join("teapot");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\nexit 1\n",
                root.join("teapot.calls").display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let declaration = declaration();
        let manifest = manifest(&declaration);
        let workspace = root.join("workspace");
        workspace::init(
            &workspace,
            &state,
            ENGAGEMENT,
            &declaration,
            Authority {
                verifier_runtime: [(ENGAGEMENT.to_owned(), runtime(&root, &manifest))].into(),
                teapot_projects: [(PROJECT.to_owned(), teapot(&root))].into(),
                ..Authority::default()
            },
        )
        .unwrap();
        // The operator's admitted manifest revision that verify pins.
        let mut store = Store::open(workspace.join(".scourge/state.sqlite3")).unwrap();
        store
            .append_manifest(
                &ENGAGEMENT.parse().unwrap(),
                &Artifact {
                    artifact_id: ARTIFACT.parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                manifest.pass_digest(),
            )
            .unwrap();
        drop(store);

        let sockets = tempfile::Builder::new()
            .prefix("scourge-refusal-")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = sockets.path().join("b.sock");
        let mut broker = Command::new(transport::direct())
            .args(["serve", "--format", "json", "--socket"])
            .arg(&socket)
            .env_clear()
            .env("XDG_STATE_HOME", &state)
            .env("HOME", &state)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(broker.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.contains("\"result\":\"serving\""), "{line}");
        Self {
            _temporary: temporary,
            _sockets: sockets,
            root,
            workspace,
            state,
            socket,
            broker,
        }
    }

    fn command(&self, worker: bool, args: &[&str]) -> Output {
        let mut command = Command::new(transport::direct());
        command
            .current_dir(&self.root)
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .env("HOME", &self.state)
            .args([
                "--format",
                "json",
                "--engagement",
                ENGAGEMENT,
                "--workspace",
            ])
            .arg(&self.workspace)
            .args(args)
            .stdin(Stdio::null());
        if worker {
            command.env("SCOURGE_BROKER_SOCKET", &self.socket);
        }
        command.output().unwrap()
    }

    /// The worker's `scourge`, a client of the broker.
    fn worker(&self, args: &[&str]) -> (Output, Value) {
        let output = self.command(true, args);
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?} {output:?}"));
        (output, value)
    }

    /// The operator's own `scourge`, outside the worker boundary.
    fn operator(&self, args: &[&str]) -> (Output, Value) {
        let output = self.command(false, args);
        let value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?} {output:?}"));
        (output, value)
    }

    fn store_path(&self) -> PathBuf {
        self.workspace.join(".scourge/state.sqlite3")
    }

    fn revision(&self) -> u64 {
        Store::open(self.store_path()).unwrap().revision().unwrap()
    }

    fn teapot_calls(&self) -> Option<String> {
        fs::read_to_string(self.root.join("teapot.calls")).ok()
    }

    fn add_lead(&self, text: &str) -> String {
        let (output, added) = self.worker(&[
            "lead",
            "add",
            text,
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ]);
        assert!(output.status.success(), "{added:#}");
        added["lead"]["id"].as_str().unwrap().to_owned()
    }

    /// A finished verifier run of `lead` that recorded [`VERIFIER_FLOW`] and
    /// linked one verification record to the lead.
    fn seed_verified(&self, lead: &str) {
        let path = self.store_path();
        let digest = Sha256Digest::of(b"verifier run");
        let mut run = Run::declare(ENGAGEMENT.parse().unwrap(), digest.clone());
        run.state = RunState::Finalized;
        run.steps.push(RunStep {
            number: 1,
            step: "victim-read".parse().unwrap(),
            request_digest: digest.clone(),
            flow_id_floor: None,
            instrument_reference: None,
            effects: Some(Effect::Observed),
            flows: vec![Flow {
                step: "victim-read".parse().unwrap(),
                flow_id: Some(VERIFIER_FLOW),
                original: None,
                completeness: Completeness::Complete,
                decoder: None,
            }],
        });
        historical_run::seed(&path, &run);
        let (_, head) = Store::open(&path)
            .unwrap()
            .checkpoint(&run.engagement)
            .unwrap();
        let index = VerificationIndex {
            engagement: run.engagement.clone(),
            sequence: head.sequence + 1,
            record_id: "V-verified".parse().unwrap(),
            run_id: run.id.clone(),
            lead_id: lead.parse().unwrap(),
            record: Artifact {
                artifact_id: "art-verified-record".parse().unwrap(),
                digest: digest.clone(),
            },
        };
        let intent = PublicationIntentV1 {
            schema: PublicationIntentV1Tag::PublicationIntentV1,
            intent_id: "P-verified".parse().unwrap(),
            run_id: run.id.clone(),
            engagement: run.engagement.clone(),
            expected_head: head,
            record_id: index.record_id.clone(),
            record_digest: digest,
            state: PublicationState::Pending,
            artifact_id: None,
        };
        historical_run::seed_linked_record(&path, &intent, &index, None);
    }
}

/// The worker's request was refused with `code` and the typed `reason`, and
/// neither the store nor the instrument saw it.
fn assert_refused(world: &World, args: &[&str], code: ErrorCode, reason: &str) -> ResponseV1 {
    let before = world.revision();
    let calls = world.teapot_calls();
    let output = world.command(true, args);
    assert_eq!(
        output.status.code(),
        Some(i32::from(code.exit_code())),
        "{args:?} {output:?}"
    );
    let response: ResponseV1 = wire::from_slice(&output.stdout).unwrap();
    let error = response.error.as_ref().unwrap();
    assert_eq!(error.code, code, "{args:?}");
    assert_eq!(error.commit_status, wire::CommitStatus::NotCommitted);
    assert_eq!(response.effects, Effect::None);
    assert!(
        response
            .advice
            .iter()
            .any(|advice| advice.r#type.as_str() == reason),
        "{args:?} {response:?}"
    );
    assert_eq!(world.revision(), before, "{args:?} committed");
    assert_eq!(
        world.teapot_calls(),
        calls,
        "{args:?} reached the instrument"
    );
    response
}

#[test]
fn the_worker_cannot_amend_the_engagement_or_admit_policy() {
    let world = World::new();
    let configuration = fs::read(world.workspace.join("scourge.toml")).unwrap();
    // A revision of this engagement that admits a broader read rule for
    // orders, and a second engagement: both are amendments.
    let text = String::from_utf8(declaration()).unwrap();
    let admitting = world.root.join("admitting.toml");
    fs::write(
        &admitting,
        text.replacen("readers = \"owner\"", "readers = \"public\"", 1),
    )
    .unwrap();
    for name in [ENGAGEMENT, "second"] {
        assert_refused(
            &world,
            &[
                "engagement",
                "add",
                admitting.to_str().unwrap(),
                "--name",
                name,
            ],
            ErrorCode::AuthorityRequired,
            "worker-engagement-amendment",
        );
    }
    let fresh = world.root.join("fresh");
    assert_refused(
        &world,
        &["init", fresh.to_str().unwrap()],
        ErrorCode::AuthorityRequired,
        "worker-engagement-amendment",
    );
    assert!(!fresh.exists());
    // A forwarded init cannot carry operator runtime entries (bn-cdn2): the
    // runtime file, and the registry it declares, are operator authority.
    let entries = world.root.join("entries-runtime.toml");
    fs::write(
        &entries,
        "[registry.resources.gadgets]\nfields = { note = \"memo\" }\n",
    )
    .unwrap();
    assert_refused(
        &world,
        &[
            "init",
            fresh.to_str().unwrap(),
            "--engagement",
            admitting.to_str().unwrap(),
            "--runtime",
            entries.to_str().unwrap(),
        ],
        ErrorCode::AuthorityRequired,
        "worker-engagement-amendment",
    );
    assert!(!fresh.exists());
    for args in [
        &["demo", fresh.to_str().unwrap()][..],
        &["engagement", "draft", "--from-teapot"],
    ] {
        assert_refused(
            &world,
            args,
            ErrorCode::AuthorityRequired,
            "worker-operator-setup",
        );
    }
    assert!(!fresh.exists());
    assert_eq!(
        fs::read(world.workspace.join("scourge.toml")).unwrap(),
        configuration
    );
    let (_, status) = world.worker(&["engagement", "show"]);
    assert_eq!(status["engagements"], serde_json::json!([ENGAGEMENT]));

    // The operator still amends directly.
    let (output, added) = world.operator(&[
        "engagement",
        "add",
        admitting.to_str().unwrap(),
        "--name",
        "second",
    ]);
    assert!(output.status.success(), "{added:#}");
}

#[test]
fn the_worker_cannot_dispose_of_or_rebind_a_lead_with_verification_records() {
    let world = World::new();
    let verified = world.add_lead("verified lead");
    let open = world.add_lead("open lead");
    world.seed_verified(&verified);
    for args in [
        &["lead", "withdraw", verified.as_str()][..],
        &["lead", "defer", verified.as_str()],
        &[
            "lead",
            "block",
            verified.as_str(),
            "--code",
            "model_refused",
        ],
        &[
            "lead",
            "duplicate",
            verified.as_str(),
            "--of",
            open.as_str(),
        ],
        &["lead", "set", verified.as_str(), "--slot", "other=alice"],
        &["lead", "set", verified.as_str(), "--property", "invoices"],
    ] {
        assert_refused(
            &world,
            args,
            ErrorCode::AuthorityRequired,
            "worker-recorded-lead",
        );
    }

    // Without records the same dispositions are the worker's to make, and a
    // text revision or an objection to the finding changes no binding.
    let (output, value) = world.worker(&["lead", "set", verified.as_str(), "--text", "renamed"]);
    assert!(output.status.success(), "{value:#}");
    let (output, value) = world.worker(&[
        "finding",
        "object",
        verified.as_str(),
        "--reason",
        "the read was allowed",
    ]);
    assert!(output.status.success(), "{value:#}");
    let (output, value) = world.worker(&[
        "lead",
        "duplicate",
        open.as_str(),
        "--of",
        verified.as_str(),
    ]);
    assert!(output.status.success(), "{value:#}");
    let (output, value) = world.worker(&["lead", "defer", open.as_str()]);
    assert!(output.status.success(), "{value:#}");

    // The operator disposes directly.
    let (output, value) = world.operator(&["lead", "withdraw", verified.as_str()]);
    assert!(output.status.success(), "{value:#}");
}

/// F-49, isolated tier: the worker asks the broker for a verifier run's
/// flows, and for a send under a verifier session. Both are refused and no
/// verifier credential reaches the worker.
#[test]
fn f49_verifier_flows_and_sessions_stay_outside_the_worker() {
    let world = World::new();
    let lead = world.add_lead("verified lead");
    world.seed_verified(&lead);
    let flow = format!("teapot:flow:{VERIFIER_FLOW}");
    let flow_id = VERIFIER_FLOW.to_string();
    for (args, reason) in [
        (&["show", flow.as_str()][..], "worker-verifier-flow"),
        (
            &["show", flow.as_str(), "--depth", "full"],
            "worker-verifier-flow",
        ),
        (
            &["lead", "add", "replay", "--flow", flow_id.as_str()],
            "worker-verifier-flow",
        ),
        (&["engagement", "check"], "worker-verifier-session"),
        (
            &["engagement", "check", "--plan"],
            "worker-verifier-session",
        ),
    ] {
        assert_refused(&world, args, ErrorCode::AuthorityRequired, reason);
    }
    assert_eq!(world.teapot_calls(), None);

    // The flow is recorded: the operator reads it directly, and the run's
    // metadata stays readable to the worker.
    let (output, shown) = world.operator(&["show", flow.as_str()]);
    assert!(output.status.success(), "{shown:#}");
    let run = shown["flow"]["run_id"].as_str().unwrap().to_owned();
    let (output, value) = world.worker(&["show", run.as_str()]);
    assert!(output.status.success(), "{value:#}");

    // An exploration flow the verifier never recorded is still a hint the
    // worker may look up through its own project.
    let (output, _) = world.worker(&["lead", "add", "explored", "--flow", "7"]);
    assert!(!output.status.success());
    assert!(world.teapot_calls().is_some(), "the passive lookup ran");
}

#[test]
fn the_worker_past_the_verification_run_cap_is_refused_and_nothing_is_sent() {
    let world = World::new();
    let lead = world.add_lead("capped lead");
    // The first run is admitted: it is declared, then stops at the missing
    // evidence case before any send.
    let (output, first) = world.worker(&["verify", lead.as_str()]);
    assert!(!output.status.success(), "{first:#}");
    assert_ne!(first["error"]["code"], "BUDGET_REFUSED", "{first:#}");
    assert!(first["request_key"].is_string(), "{first:#}");
    assert_eq!(world.teapot_calls(), None);

    let refused = assert_refused(
        &world,
        &["verify", lead.as_str()],
        ErrorCode::BudgetRefused,
        "verify-run-cap",
    );
    assert!(refused.request_key.is_none());
    assert!(refused.run.is_none());
    // Engagement check sends under the verifier's sessions outside the cap,
    // so the worker cannot use it to go past the cap either.
    assert_refused(
        &world,
        &["engagement", "check"],
        ErrorCode::AuthorityRequired,
        "worker-verifier-session",
    );
    assert_eq!(world.teapot_calls(), None);

    // The same check from the operator does reach the instrument.
    let (output, _) = world.operator(&["engagement", "check"]);
    assert!(!output.status.success());
    assert!(world.teapot_calls().is_some());
}
