//! INV-45 and the engagement stop as a process (plan §7.1, M2.7.1).
//!
//! The runtime binds a stand-in Hallpass that answers with a reply recorded
//! from the pinned Hallpass. Teapot and Investigation paths do not exist, so
//! a run that got past the pass gate would fail opening them; a refusal here
//! shows the gate ran first and nothing was sent. `just pass-check` runs the
//! same refusals against the real instruments.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, PassPin},
    rounds::TargetOrigin,
    teapot::BoundEngine,
    wire::{Custody, EnvironmentKind, TargetIsolation},
    workspace::{
        self, Authority, HallpassAuthority, InvestigationAuthority, ManifestArtifactKind,
        ManifestArtifactPin, ManifestAuthority, PassAuthority, TeapotProjectAuthority,
        TrustedPrincipalSlot, VerifierRuntimeAuthority,
    },
};
use serde_json::Value;

const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const RECORDED: &str = "/operator/pass.toml";
const ACTIVE: &str = include_str!("../../scourge-core/src/hallpass/replies/active.json");
const EXPIRED: &str = include_str!("../../scourge-core/src/hallpass/replies/expired.json");
const REVOKED: &str = include_str!("../../scourge-core/src/hallpass/replies/revoked.json");

fn pass_digest() -> Sha256Digest {
    Sha256Digest::of(b"pass")
}

struct World {
    temporary: tempfile::TempDir,
    workspace: PathBuf,
    state: PathBuf,
    pass: PathBuf,
}

/// What the stand-in Hallpass answers: a recorded reply for this pass file.
enum Reply {
    /// The recorded bytes, whose digest is not the pin.
    Recorded(&'static str, i32),
    /// The recorded reply with its digest set to the pin.
    Pinned(&'static str, i32),
}

impl World {
    fn new(hallpass: Option<Reply>) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let workspace = root.join("workspace");
        let state = root.join("state");
        let scratch = root.join("scratch");
        let pass = root.join("pass.toml");
        for directory in [&state, &scratch] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(&pass, b"pass").unwrap();
        let hallpass = hallpass.map(|reply| stand_in(root, &pass, reply));
        let runtime = runtime(&pass, &scratch, hallpass);
        let manifest = runtime.manifest.artifact.reference.clone();
        let authority = Authority {
            verifier_runtime: [("demo".to_owned(), runtime)].into(),
            ..Authority::default()
        };
        let bound = workspace::init(&workspace, &state, "demo", DECLARATION, authority).unwrap();
        // The accepted manifest revision every new run binds.
        bound
            .open_coordination_writer()
            .unwrap()
            .append_manifest(&"demo".parse().unwrap(), &manifest, &pass_digest())
            .unwrap();
        Self {
            temporary,
            workspace,
            state,
            pass,
        }
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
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

    /// Change what the stand-in Hallpass answers from now on, as when the
    /// operator restores the pass; the admitted executable is unchanged.
    fn answer(&self, reply: Reply) {
        write_answer(self.temporary.path(), &self.pass, reply);
    }

    fn hallpass_calls(&self) -> usize {
        fs::read_to_string(self.temporary.path().join("hallpass.calls"))
            .map_or(0, |calls| calls.lines().count())
    }
}

/// A stand-in Hallpass at an admitted digest that logs each call and prints
/// one recorded reply rewritten for this pass file.
fn stand_in(root: &Path, pass: &Path, reply: Reply) -> HallpassAuthority {
    write_answer(root, pass, reply);
    let executable = root.join("hallpass");
    fs::write(
        &executable,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncat '{}'\nexit \"$(cat '{}')\"\n",
            root.join("hallpass.calls").display(),
            root.join("hallpass.json").display(),
            root.join("hallpass.exit").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    HallpassAuthority {
        sha256: Sha256Digest::of(&fs::read(&executable).unwrap()),
        executable,
    }
}

fn write_answer(root: &Path, pass: &Path, reply: Reply) {
    let (text, exit, pinned) = match reply {
        Reply::Recorded(text, exit) => (text, exit, false),
        Reply::Pinned(text, exit) => (text, exit, true),
    };
    let mut value: Value =
        serde_json::from_str(&text.replace(RECORDED, pass.to_str().unwrap())).unwrap();
    if pinned {
        value["digest"] = format!("sha256:{}", pass_digest().as_str()).into();
    }
    fs::write(
        root.join("hallpass.json"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    fs::write(root.join("hallpass.exit"), exit.to_string()).unwrap();
}

fn runtime(
    pass: &Path,
    scratch: &Path,
    hallpass: Option<HallpassAuthority>,
) -> VerifierRuntimeAuthority {
    let draft = EngagementDraft::parse_toml(DECLARATION).unwrap();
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
        hallpass,
        exploration: None,
    }
}

/// A verify refused for the pass: typed, before any run row or conflict,
/// recorded as an audit event, and with no target effect. Returns the lead.
fn assert_refused_by_pass(world: &World, state: &str) -> String {
    let lead = world.lead();
    let calls = world.hallpass_calls();
    let (code, refused) = world.json(&["verify", &lead]);
    assert_eq!(code, 8, "{refused:#}");
    assert_eq!(
        refused["error"]["code"], "AUTHORITY_REQUIRED",
        "{refused:#}"
    );
    assert_eq!(refused["pass"]["observed_by"], "hallpass", "{refused:#}");
    assert_eq!(refused["pass"]["state"], state, "{refused:#}");
    assert!(
        refused["pass"]["audit_revision"].is_u64(),
        "the refusal is recorded: {refused:#}"
    );
    assert_eq!(refused["effects"], "none", "{refused:#}");
    assert_eq!(world.hallpass_calls(), calls + 1, "Hallpass was asked once");
    assert_eq!(
        refused["error"]["commit_status"], "not_committed",
        "{refused:#}"
    );
    // No run, so nothing can have started and nothing holds the lead.
    assert!(refused["run"].is_null(), "{refused:#}");
    let (_, runs) = world.json(&["list", "runs"]);
    assert_eq!(runs["runs"], serde_json::json!([]), "{runs:#}");
    lead
}

#[test]
fn a_changed_pass_stops_a_new_run_before_any_instrument() {
    // A valid pass whose bytes are not the pinned ones.
    let world = World::new(Some(Reply::Recorded(ACTIVE, 0)));
    assert_refused_by_pass(&world, "changed");
}

#[test]
fn an_expired_pass_stops_a_new_run_before_any_instrument() {
    let world = World::new(Some(Reply::Pinned(EXPIRED, 2)));
    assert_refused_by_pass(&world, "expired");
}

#[test]
fn a_revoked_pass_stops_a_new_run_before_any_instrument() {
    let world = World::new(Some(Reply::Recorded(REVOKED, 2)));
    assert_refused_by_pass(&world, "revoked");
}

#[test]
fn an_active_pass_passes_the_gate_to_the_instruments() {
    // The control: the pinned pass in its window is not refused, and the run
    // goes on to the instruments, which do not exist here.
    let world = World::new(Some(Reply::Pinned(ACTIVE, 0)));
    let lead = world.lead();
    let (code, reply) = world.json(&["verify", &lead]);
    assert_ne!(code, 8, "{reply:#}");
    assert!(reply["pass"].is_null(), "{reply:#}");
    assert_eq!(world.hallpass_calls(), 1);
    assert!(world.pass.exists());
}

#[test]
fn a_restored_pass_lets_the_same_lead_verify_again() {
    // The refusal leaves no conflict: once the operator restores the pinned
    // pass, the same lead reaches the instruments with no CONFLICTING_RUN.
    let world = World::new(Some(Reply::Recorded(ACTIVE, 0)));
    let lead = assert_refused_by_pass(&world, "changed");
    world.answer(Reply::Pinned(ACTIVE, 0));
    let (code, again) = world.json(&["verify", &lead]);
    assert_ne!(code, 8, "{again:#}");
    assert_ne!(again["error"]["code"], "CONFLICTING_RUN", "{again:#}");
    assert_ne!(again["error"]["code"], "AUTHORITY_REQUIRED", "{again:#}");
    assert!(again["pass"].is_null(), "{again:#}");
    assert_eq!(world.hallpass_calls(), 2);
    // It got past the gate to the instruments: a run was accepted.
    assert!(again["run"]["id"].is_string(), "{again:#}");
}

#[test]
fn engagement_stop_refuses_new_runs_and_cancels_the_unfinished_one() {
    // A run that passed the gate and stopped at the absent instruments is
    // accepted and unfinished.
    let world = World::new(Some(Reply::Pinned(ACTIVE, 0)));
    let lead = world.lead();
    let (_, accepted) = world.json(&["verify", &lead]);
    let unfinished = accepted["run"]["id"].as_str().unwrap().to_owned();
    assert_eq!(world.hallpass_calls(), 1);

    // No verifier holds that run, so its work is observed stopped. Nothing
    // durable establishes its effects in this world without evidence, so
    // the stop says so rather than reporting them settled.
    let (code, stopped) = world.json(&["engagement", "stop", "--wait", "0"]);
    assert_eq!(code, 7, "{stopped:#}");
    assert_eq!(stopped["error"]["code"], "EFFECT_UNKNOWN", "{stopped:#}");
    assert_eq!(stopped["error"]["commit_status"], "committed");
    let stop = &stopped["stop"];
    assert_eq!(stop["newly_stopped"], true);
    assert_eq!(stop["new_runs"], "refused");
    assert_eq!(stop["target_requests"], 0);
    assert_eq!(stop["runs"].as_array().unwrap().len(), 1, "{stopped:#}");
    let entry = &stop["runs"][0];
    assert_eq!(entry["run_id"], unfinished.as_str());
    assert_eq!(entry["termination"], "stopped", "{stopped:#}");
    assert_eq!(
        entry["unobserved_steps"],
        serde_json::json!([]),
        "{stopped:#}"
    );
    assert_eq!(entry["effects"], "unknown", "{stopped:#}");
    let (_, shown) = world.json(&["run", "show", &unfinished]);
    assert!(
        shown["run"]["flags"]
            .as_array()
            .unwrap()
            .contains(&"cancel_requested".into()),
        "{shown:#}"
    );

    // A new run is refused by the stop before a run row exists or Hallpass
    // is asked again.
    let (_, before) = world.json(&["list", "runs"]);
    let lead = world.lead();
    let (code, refused) = world.json(&["verify", &lead]);
    assert_eq!(code, 8, "{refused:#}");
    assert_eq!(refused["error"]["code"], "AUTHORITY_REQUIRED");
    assert_eq!(refused["error"]["commit_status"], "not_committed");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("engagement is stopped"),
        "{refused:#}"
    );
    assert!(refused["run"].is_null(), "{refused:#}");
    assert_eq!(world.hallpass_calls(), 1);
    let (_, after) = world.json(&["list", "runs"]);
    assert_eq!(before["runs"], after["runs"]);

    // A repeated stop keeps the stop revision and reports the same run.
    let (_, again) = world.json(&["engagement", "stop", "--wait", "0"]);
    assert_eq!(again["stop"]["newly_stopped"], false, "{again:#}");
    assert_eq!(again["stop"]["revision"], stop["revision"]);
    assert_eq!(again["stop"]["runs"][0]["run_id"], unfinished.as_str());
    assert_eq!(again["stop"]["runs"][0]["newly_requested"], false);
}

#[test]
fn engagement_close_waits_for_unknown_effects_until_accepted_by_name() {
    // F-27, INV-19: a run whose effects are unknown blocks the close. The
    // refusal names it, a wrong name closes nothing, and accepting the exact
    // name closes once.
    let world = World::new(Some(Reply::Pinned(ACTIVE, 0)));
    let lead = world.lead();
    let (_, accepted) = world.json(&["verify", &lead]);
    let unfinished = accepted["run"]["id"].as_str().unwrap().to_owned();
    // The verify was refused before any step intent and recorded as such
    // (plan 7.5): the run provably sent nothing and reads effects none. Only
    // a recorded unknown effect, as an interrupted dispatch leaves, makes it
    // unknown, so write that one.
    let (_, shown) = world.json(&["run", "show", &unfinished]);
    assert_eq!(shown["run_effects"], "none", "{shown:#}");
    let db = rusqlite::Connection::open(world.workspace.join(".scourge/state.sqlite3")).unwrap();
    db.execute(
        "UPDATE runs SET effects='unknown' WHERE id=?1",
        [&unfinished],
    )
    .unwrap();
    drop(db);
    let (_, shown) = world.json(&["run", "show", &unfinished]);
    assert_eq!(shown["run_effects"], "unknown", "{shown:#}");
    let (_, _) = world.json(&["engagement", "stop", "--wait", "0"]);
    let name = format!("{unfinished}/effects");

    let (code, refused) = world.json(&["engagement", "close"]);
    assert_eq!(code, 7, "{refused:#}");
    assert_eq!(refused["error"]["code"], "EFFECT_UNKNOWN", "{refused:#}");
    assert_eq!(refused["error"]["commit_status"], "not_committed");
    assert_eq!(refused["close"]["closed"], false);
    let listed = refused["close"]["unresolved"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{refused:#}");
    assert_eq!(listed[0]["name"], name.as_str());
    assert_eq!(listed[0]["kind"], "unknown_effects");

    let (code, wrong) = world.json(&["engagement", "close", "--accept", "nope/effects"]);
    assert_eq!(code, 3, "{wrong:#}");
    assert_eq!(wrong["error"]["code"], "OBJECT_NOT_FOUND", "{wrong:#}");

    let (code, closed) = world.json(&["engagement", "close", "--accept", &name]);
    assert_eq!(code, 0, "{closed:#}");
    assert_eq!(closed["result"], "engagement-closed");
    assert_eq!(closed["close"]["closed"], true);
    assert_eq!(closed["close"]["accepted"][0]["name"], name.as_str());
    assert_eq!(closed["close"]["target_requests"], 0);

    let (code, again) = world.json(&["engagement", "close", "--accept", &name]);
    assert_eq!(code, 4, "{again:#}");
    assert_eq!(again["error"]["code"], "CONFLICTING_RUN", "{again:#}");
}

#[test]
fn engagement_close_with_nothing_unresolved_closes_without_acceptance() {
    let world = World::new(Some(Reply::Pinned(ACTIVE, 0)));
    let (code, closed) = world.json(&["engagement", "close"]);
    assert_eq!(code, 0, "{closed:#}");
    assert_eq!(closed["close"]["accepted"], serde_json::json!([]));
}
