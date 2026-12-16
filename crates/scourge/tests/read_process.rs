//! Stock binary witnesses for binding and local reads. A separate fixed-clock
//! child exercises the same SQLite projection for age and storage edge cases.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{self, Command, Output},
};

use scourge::BoundReads;
use scourge_core::{
    canonical::{self, Sha256Digest},
    domain::{LeadRevision, Run, RunStep, VerificationIndex},
    request::Invocation,
    store::{RequestScope, Store, read::ReadStore},
    verification::registry,
    wire::{
        self, Artifact, Cleanup, Completeness, Effect, ErrorCode, Flow, OracleResult,
        PublicationIntentV1, PublicationIntentV1Tag, PublicationState, Reproduction, ResponseV1,
        RunFlag, RunState,
    },
};
use serde_json::{Value, json};

#[path = "read_process/doctor.rs"]
mod doctor;
#[path = "fixtures/historical_run.rs"]
mod historical_run;
#[path = "read_process/qualified.rs"]
mod qualified;
#[path = "support/transport.rs"]
mod transport;
#[path = "read_process/wal.rs"]
mod wal;

const CHILD: &str = "SCOURGE_READ_TEST_CHILD";
const SCOPE: &str = "selected engagement";
const FOREIGN: &str = "foreign engagement";
const SECRET: &str = "seeded-secret-a8FsvJs5";
const FLOW_ID: u64 = u64::MAX;
const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

fn main() {
    if let Some(mode) = env::var_os(CHILD) {
        run_child(mode.to_str().unwrap());
    }

    if env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--qualified")
    {
        qualified::native_cases();
        return;
    }

    let fixture = Fixture::seed();
    cli_grammar_and_envelope(&fixture);
    views_and_blockers(&fixture);
    absent_and_foreign_are_identical(&fixture);
    list_pages(&fixture);
    store_selection(&fixture);
    one_snapshot(&fixture);
    doctor::cases(&fixture);
    wal::damaged_sidecars(&fixture);
    bound_process(&fixture);
    objection_history_stays_in_every_read(&fixture);
    run_recovery_commands(&fixture);
    #[cfg(target_os = "linux")]
    no_native_reads(&fixture);
    #[cfg(not(target_os = "linux"))]
    eprintln!("read_process: skipped the Linux seccomp guard on this host");
    doctor::stock_regressions(&fixture);
    qualified::passive_reads_stay_local();
    staged_record_integrity();
    staged_record_oracle_provenance();
    invalid_results_name_the_oracles_reason_codes();
    mutable_legacy_markers_do_not_hide_current_candidate_corruption();
}

fn run_child(mode: &str) -> ! {
    match mode {
        #[cfg(target_os = "linux")]
        "network-witness" => {
            let _ = std::net::TcpStream::connect("127.0.0.1:1");
            process::exit(0);
        }
        #[cfg(target_os = "linux")]
        "process-witness" => {
            let _ = Command::new("/bin/true").status();
            process::exit(0);
        }
        #[cfg(target_os = "linux")]
        "credential-witness" => {
            let _ = fs::read(env::var_os("SCOURGE_READ_TEST_CREDENTIAL").unwrap());
            process::exit(0);
        }
        "read" => {
            let bound = BoundReads::from_resolved_paths_and_binding(
                env::var("SCOURGE_READ_TEST_WORKSPACE")
                    .unwrap()
                    .parse()
                    .unwrap(),
                env::var("SCOURGE_READ_TEST_STORE")
                    .unwrap()
                    .parse()
                    .unwrap(),
                env::var("SCOURGE_READ_TEST_BINDING")
                    .unwrap()
                    .parse()
                    .unwrap(),
            );
            let exit = scourge::run(
                env::args_os(),
                env::var_os("FORMAT").as_deref(),
                false,
                |invocation| {
                    scourge::dispatch_read_at(
                        invocation,
                        Some(&bound),
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000),
                    )
                },
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            )
            .unwrap();
            process::exit(i32::from(exit));
        }
        _ => panic!("unknown test mode"),
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    working: PathBuf,
    path: PathBuf,
    binding: String,
    writer: Store,
}

impl Fixture {
    fn seed() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("scourge paths ")
            .tempdir()
            .unwrap();
        let root = dir.path().join("inspected tree");
        let working = root.join("nested");
        fs::create_dir_all(&working).unwrap();
        let state = dir.path().join("operator state");
        let declaration = dir.path().join(format!("{SCOPE}.toml"));
        fs::write(&declaration, DECLARATION).unwrap();
        let path = root.join(".scourge/state.sqlite3");
        let init = stock_command(dir.path(), &state)
            .args(["--json", "init"])
            .arg(&root)
            .arg("--engagement")
            .arg(&declaration)
            .output()
            .unwrap();
        assert!(response(&init, 0).0.ok);
        let empty_before = stock_command(&working, &state)
            .args(["list", "--json"])
            .output()
            .unwrap();
        let (envelope, json) = response(&empty_before, 0);
        assert_eq!(envelope.engagement.unwrap().as_str(), SCOPE);
        assert_eq!(json["leads"], json!([]));
        let files: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, ["state.sqlite3"]);
        let parked = dir.path().join("parked coordination");
        fs::rename(path.parent().unwrap(), &parked).unwrap();
        let legacy = stock_command(&working, &state)
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        let (legacy, _) = response(&legacy, 0);
        assert_eq!(legacy.blockers, [ErrorCode::CapabilityUnavailable]);
        assert!(!path.parent().unwrap().exists());
        fs::rename(parked, path.parent().unwrap()).unwrap();
        let idle_writer = Store::open(&path).unwrap();
        let initial = wal::snapshot_family(&path);
        let empty_with_idle_writer = stock_command(&working, &state)
            .args(["list", "--json"])
            .output()
            .unwrap();
        let (_, json) = response(&empty_with_idle_writer, 0);
        assert_eq!(json["leads"], json!([]));
        assert_eq!(wal::snapshot_family(&path), initial);
        let before_first_write = idle_writer.revision().unwrap();
        drop(idle_writer);
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.revision().unwrap(), before_first_write);
        drop(reopened);
        let closed_family = wal::snapshot_family(&path);
        let after_close = stock_command(&working, &state)
            .args(["list", "--json"])
            .output()
            .unwrap();
        assert_eq!(response(&after_close, 0).1["leads"], json!([]));
        assert_eq!(wal::snapshot_family(&path), closed_family);
        for engagement in [FOREIGN, "empty"] {
            let add = stock_command(&working, &state)
                .args(["--json", "engagement", "add"])
                .arg(&declaration)
                .args(["--name", engagement])
                .output()
                .unwrap();
            assert!(response(&add, 0).0.ok);
        }
        let mut writer = Store::open(&path).unwrap();
        let digest = Sha256Digest::of(b"seeded manifest");
        for engagement in [SCOPE, FOREIGN, "empty"] {
            writer
                .append_manifest(
                    &engagement.parse().unwrap(),
                    &Artifact {
                        artifact_id: SECRET.parse().unwrap(),
                        digest: digest.clone(),
                    },
                    &digest,
                )
                .unwrap();
        }
        for number in (0..305).rev() {
            seed_lead(&mut writer, SCOPE, &format!("L-{number:04}"), 1);
        }
        seed_lead(&mut writer, FOREIGN, "L-foreign", 1);
        for (engagement, label, lead, flow_id) in [
            (SCOPE, "local", "L-0000", FLOW_ID),
            (FOREIGN, "foreign", "L-foreign", 88),
        ] {
            let engagement = engagement.parse().unwrap();
            let mut run = Run::declare(engagement, digest.clone());
            run.id = format!("R-{label}").parse().unwrap();
            run.request_key = format!("rk_{label}").parse().unwrap();
            run.state = RunState::Finalized;
            run.effects = Effect::Unknown;
            run.flags = vec![RunFlag::ReconciliationRequired];
            run.oracle_result = Some(OracleResult::Invalid);
            run.reproduction = Reproduction::NotReproduced;
            run.cleanup = Cleanup::Unknown;
            run.steps.push(RunStep {
                number: 1,
                step: SECRET.parse().unwrap(),
                request_digest: digest.clone(),
                flow_id_floor: None,
                instrument_reference: Some(SECRET.parse().unwrap()),
                effects: Some(run.effects),
                flows: vec![Flow {
                    step: SECRET.parse().unwrap(),
                    flow_id: Some(flow_id),
                    original: Some(Artifact {
                        artifact_id: SECRET.parse().unwrap(),
                        digest: digest.clone(),
                    }),
                    completeness: Completeness::Partial,
                    decoder: None,
                }],
            });
            historical_run::seed(&path, &run);
            let (_, head) = writer.checkpoint(&run.engagement).unwrap();
            let record_id: scourge_core::ids::VerificationId =
                format!("V-{label}").parse().unwrap();
            let mut index = VerificationIndex {
                engagement: run.engagement.clone(),
                sequence: head.sequence + 1,
                record_id: record_id.clone(),
                run_id: run.id.clone(),
                lead_id: lead.parse().unwrap(),
                record: Artifact {
                    artifact_id: format!("artifact-{label}").parse().unwrap(),
                    digest: digest.clone(),
                },
            };
            let record_bytes = verification_bytes(&index, &run, head.record_digest.as_ref());
            index.record.digest = Sha256Digest::of(&record_bytes);
            let intent = PublicationIntentV1 {
                schema: PublicationIntentV1Tag::PublicationIntentV1,
                intent_id: format!("P-{label}").parse().unwrap(),
                run_id: run.id.clone(),
                engagement: run.engagement.clone(),
                expected_head: head,
                record_id,
                record_digest: index.record.digest.clone(),
                state: PublicationState::Pending,
                artifact_id: None,
            };
            historical_run::seed_linked_record(&path, &intent, &index, Some(&record_bytes));
        }
        let configuration = fs::read_to_string(root.join("scourge.toml")).unwrap();
        let workspace_id = configuration
            .lines()
            .find_map(|line| {
                line.strip_prefix("workspace_id = \"")
                    .and_then(|value| value.strip_suffix('"'))
            })
            .unwrap();
        let binding = format!("workspace:{workspace_id}");
        let recovery_scope = RequestScope::new(SCOPE.parse().unwrap(), binding.parse().unwrap());
        let input = Invocation::new("recovery-fixture", json!({"case": "act-then-drop"}))
            .normalize()
            .unwrap();
        let mut recovery_run = Run::declare(
            recovery_scope.engagement.clone(),
            Sha256Digest::of(b"recovery experiment"),
        );
        recovery_run.id = "R-recovery".parse().unwrap();
        recovery_run.request_key = "rk_recovery".parse().unwrap();
        writer
            .declare_request(&recovery_scope, &input, &recovery_run)
            .unwrap();
        historical_run::seed_step(
            &path,
            &recovery_run,
            &RunStep {
                number: 1,
                step: "act-then-drop".parse().unwrap(),
                request_digest: Sha256Digest::of(b"identical request bytes"),
                flow_id_floor: Some(99),
                instrument_reference: None,
                effects: Some(Effect::Unknown),
                flows: Vec::new(),
            },
        );
        doctor::seed(&mut writer);
        Self {
            dir,
            root,
            state,
            working,
            path,
            binding,
            writer,
        }
    }

    fn configure(&self, command: &mut Command) {
        command
            .current_dir(&self.working)
            .env_remove("FORMAT")
            .env(CHILD, "read")
            .env("SCOURGE_READ_TEST_WORKSPACE", &self.root)
            .env("SCOURGE_READ_TEST_STORE", &self.path)
            .env("SCOURGE_READ_TEST_BINDING", &self.binding);
    }

    fn child(&self) -> Command {
        let mut cmd = Command::new(env::current_exe().unwrap());
        self.configure(&mut cmd);
        cmd
    }

    fn stock(&self) -> Command {
        stock_command(&self.working, &self.state)
    }

    fn read(&self, args: &[&str]) -> Output {
        self.child()
            .args(["--engagement", SCOPE])
            .args(args)
            .output()
            .unwrap()
    }

    fn json(&self, args: &[&str], code: i32) -> (ResponseV1, Value) {
        let output = self.read(&[args, &["--format=json"]].concat());
        response(&output, code)
    }
}

fn run_recovery_commands(fixture: &Fixture) {
    let before = rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .query_row("SELECT count(*) FROM runs", [], |row| row.get::<_, i64>(0))
        .unwrap();
    let (shown, json) = response(
        &fixture
            .stock()
            .args(["--engagement", SCOPE, "--json", "run", "show", "R-recovery"])
            .output()
            .unwrap(),
        0,
    );
    assert!(shown.ok);
    assert_eq!(shown.request_key.unwrap().as_str(), "rk_recovery");
    assert_eq!(json["run_effects"], "unknown");
    assert_eq!(json["reconciliation"]["target_requests"], 0);
    assert_eq!(json["reconciliation"]["new_runs"], 0);

    let (by_key, json) = response(
        &fixture
            .stock()
            .args([
                "--engagement",
                SCOPE,
                "--json",
                "run",
                "show",
                "--request-key",
                "rk_recovery",
            ])
            .output()
            .unwrap(),
        0,
    );
    assert_eq!(by_key.run.unwrap().id.as_str(), "R-recovery");
    assert_eq!(
        json["accepted_request"]["schema"],
        "scourge.request-input.v1"
    );

    let reconcile = fixture
        .stock()
        .args([
            "--engagement",
            SCOPE,
            "--json",
            "run",
            "reconcile",
            "R-recovery",
        ])
        .output()
        .unwrap();
    assert_eq!(
        reconcile.status.code(),
        Some(i32::from(ErrorCode::EffectUnknown.exit_code()))
    );
    assert!(reconcile.stderr.is_empty());
    assert_redacted(&reconcile);
    let reconciled: ResponseV1 = wire::from_slice(&reconcile.stdout).unwrap();
    let json: Value = serde_json::from_slice(&reconcile.stdout).unwrap();
    assert_eq!(
        reconciled.error.unwrap().commit_status,
        scourge_core::wire::CommitStatus::Committed
    );
    assert_eq!(json["effects"], "unknown");
    assert_eq!(json["reconciliation"]["committed"], true);
    assert_eq!(json["reconciliation"]["target_requests"], 0);
    assert_eq!(json["reconciliation"]["new_runs"], 0);
    assert_eq!(
        json["next"][0]["argv"].as_array().unwrap().last().unwrap(),
        "R-recovery"
    );
    assert!(!String::from_utf8_lossy(&reconcile.stderr).contains("verify"));

    let replay = fixture
        .stock()
        .args([
            "--engagement",
            SCOPE,
            "--json",
            "run",
            "reconcile",
            "R-recovery",
        ])
        .output()
        .unwrap();
    assert_eq!(
        replay.status.code(),
        Some(i32::from(ErrorCode::EffectUnknown.exit_code()))
    );
    assert!(replay.stderr.is_empty());
    assert_redacted(&replay);
    let replay: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay["reconciliation"]["committed"], false);
    let after = rusqlite::Connection::open(&fixture.path)
        .unwrap()
        .query_row("SELECT count(*) FROM runs", [], |row| row.get::<_, i64>(0))
        .unwrap();
    assert_eq!(after, before, "lookup/reconcile never creates a run");
}

fn stock_command(cwd: &Path, state: &Path) -> Command {
    let mut process = Command::new(transport::scourge());
    process
        .current_dir(cwd)
        .env("XDG_STATE_HOME", state)
        .env_remove("FORMAT");
    process
}

fn seed_lead(store: &mut Store, engagement: &str, id: &str, revision: u64) {
    store
        .append_lead_revision(
            &engagement.parse().unwrap(),
            &LeadRevision {
                fetch: None,
                lead_id: id.parse().unwrap(),
                revision,
                text: format!("{SECRET}\n\u{1b}[2J{}", "oversize".repeat(1024))
                    .parse()
                    .unwrap(),
                class: Some(SECRET.parse().unwrap()),
                property: None,
                slots: [(SECRET.parse().unwrap(), json!(SECRET))].into(),
                proposed_policy: Some(json!({"credentials": SECRET})),
                origin: scourge_core::domain::LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            },
        )
        .unwrap();
}

fn verification_bytes(
    index: &VerificationIndex,
    run: &Run,
    predecessor: Option<&Sha256Digest>,
) -> Vec<u8> {
    let mut record = canonical::parse(include_bytes!(
        "../../../fixtures/contracts/scourge-v1/verification-record.json"
    ))
    .unwrap();
    record["record_id"] = json!(index.record_id);
    record["engagement"] = json!(index.engagement);
    record["sequence"] = json!(index.sequence);
    record["prev_record_digest"] = predecessor.map_or(Value::Null, |digest| json!(digest));
    record["lead_id"] = json!(index.lead_id);
    record["lead_revision"] = json!(1);
    record["engagement_revision"] = json!(1);
    record["run_id"] = json!(index.run_id);
    record["experiment_digest"] = json!(run.experiment_digest);
    record["oracle"]["digest"] = json!(registry::oracle_digest());
    record["limitations"] = json!(registry::KNOWN_MISSES);
    canonical::to_vec(&record).unwrap()
}

fn response(output: &Output, code: i32) -> (ResponseV1, Value) {
    assert!(output.stderr.is_empty(), "{output:?}");
    envelope(output, code)
}

fn envelope(output: &Output, code: i32) -> (ResponseV1, Value) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stdout.ends_with(b"\n"));
    assert_eq!(output.stdout.iter().filter(|&&b| b == b'\n').count(), 1);
    assert_redacted(output);
    let envelope: ResponseV1 = wire::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope.effects, Effect::None);
    (envelope, serde_json::from_slice(&output.stdout).unwrap())
}

fn assert_redacted(output: &Output) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = str::from_utf8(bytes).unwrap();
        assert!(!text.contains(SECRET));
        assert!(!text.contains('\u{1b}'));
    }
}

fn cli_grammar_and_envelope(fixture: &Fixture) {
    for args in [
        &["show"][..],
        &["show", "last"],
        &["show", "L-0001", "R-local"],
        &["show", "L-0001", "--depth", SECRET],
        &["show", "finding:R-1"],
        &["show", "teapot:flow:+1"],
        &["show", "teapot:flow:18446744073709551616"],
        &["list", "records"],
        &["list", "leads", "--status", "finalized"],
        &["list", "runs", "--limit", "0"],
        &["list", "runs", "--limit", "101"],
        &["list", "runs", "--offset", "-1"],
    ] {
        let (envelope, _) = fixture.json(args, 2);
        assert_eq!(envelope.error.unwrap().code, ErrorCode::UsageError);
        assert!(envelope.workspace.is_none());
    }
    for command in ["show", "list"] {
        let (envelope, json) = fixture.json(&[command, "--help"], 0);
        assert_eq!(envelope.command.unwrap().as_str(), command);
        assert!(json["help"].as_str().unwrap().contains("Examples:"));
    }
    let output = fixture.child().args(["list", "--json"]).output().unwrap();
    let (envelope, json) = response(&output, 3);
    assert_eq!(envelope.error.unwrap().code, ErrorCode::EngagementRequired);
    assert!(envelope.engagement.is_none());
    assert_eq!(json["engagements"], json!(["empty", FOREIGN, SCOPE]));
}

fn views_and_blockers(fixture: &Fixture) {
    let (envelope, json) = fixture.json(&["show", "L-0001", "--depth", "full"], 0);
    assert_eq!(envelope.engagement.unwrap().as_str(), SCOPE);
    assert_eq!(
        envelope.workspace.unwrap().as_str(),
        fixture.root.to_str().unwrap()
    );
    assert_eq!(json["result"], "shown");
    assert_eq!(
        json["lead"],
        json!({
            "id": "L-0001", "revision": 1, "has_records": false, "text_withheld": true
        })
    );
    assert!(json["transport"].is_null());
    assert_eq!(json["diagnostics"], json!([]));

    let text = fixture.read(&["show", "L-0001", "--format", "text"]);
    assert_redacted(&text);
    let text = str::from_utf8(&text.stdout).unwrap();
    let (object, next) = text.split_once('\n').unwrap();
    assert_eq!(object, "L-0001  lead  rev 1  text withheld");
    assert!(
        next.starts_with("next  scourge --format json --workspace "),
        "{text}"
    );
    assert!(next.ends_with(" verify L-0001 --plan\n"), "{text}");
    let pretty = fixture.read(&["show", "L-0001", "--format", "pretty"]);
    assert_redacted(&pretty);
    assert!(
        str::from_utf8(&pretty.stdout)
            .unwrap()
            .starts_with("L-0001  │  lead  │  rev 1  │  text withheld\nnext  ")
    );

    let (envelope, json) = fixture.json(&["show", "R-local", "--depth", "full"], 0);
    assert_eq!(envelope.request_key.unwrap().as_str(), "rk_local");
    assert_eq!(
        json["run"],
        json!({
            "id": "R-local", "state": "finalized", "flags": ["reconciliation_required"],
            "oracle_result": "invalid", "reproduction": "not_reproduced", "cleanup": "unknown"
        })
    );
    assert_eq!(json["run_effects"], "unknown");
    assert_eq!(json["experiment_digest"].as_str().unwrap().len(), 64);
    let run = fixture.read(&["list", "runs", "--format", "text"]);
    assert_eq!(
        run.stdout,
        concat!(
            "R-local  run  finalized  invalid  not_reproduced  unknown  reconciliation_required  effects=unknown\n",
            "R-recovery  run  declared  -  not_attempted  not_required  -  effects=unknown\n"
        )
        .as_bytes()
    );
    let run = fixture.read(&["list", "runs", "--format", "pretty"]);
    assert_eq!(
        str::from_utf8(&run.stdout).unwrap(),
        concat!(
            "R-local  │  run  │  finalized  │  invalid  │  not_reproduced  │  unknown  │  reconciliation_required  │  effects=unknown\n",
            "R-recovery  │  run  │  declared  │  -  │  not_attempted  │  not_required  │  -  │  effects=unknown\n"
        )
    );

    let (_, json) = fixture.json(&["show", "V-local"], 0);
    assert_eq!(json["record"]["run_id"], "R-local");
    assert_eq!(json["record"]["sequence"], 1);
    assert!(json["record"]["oracle_guide"].is_null());
    assert!(json["record"]["known_misses"].is_null());
    let record_text = fixture.read(&["show", "V-local", "--format", "text"]);
    assert_eq!(
        record_text.stdout,
        b"V-local  record  seq 1  R-local  L-0000\nV-local  oracle reason  EVIDENCE_INCOMPLETE\n"
    );
    let record_title = fixture.read(&["show", "V-local", "--depth", "title", "--format", "text"]);
    assert_eq!(record_title.stdout, b"V-local  record\n");
    let (_, title_json) = fixture.json(&["show", "V-local", "--depth", "title"], 0);
    assert!(title_json["record"]["oracle_guide"].is_null());
    assert!(title_json["record"]["known_misses"].is_null());
    let (_, full_json) = fixture.json(&["show", "V-local", "--depth", "full"], 0);
    assert_eq!(
        full_json["record"]["oracle_guide"],
        "docs/oracles/web.private-object-read.v1.md"
    );
    assert_eq!(
        full_json["record"]["known_misses"],
        json!(registry::KNOWN_MISSES)
    );
    let full = fixture.read(&["show", "V-local", "--depth", "full", "--format", "text"]);
    let full = String::from_utf8(full.stdout).unwrap();
    let misses = registry::KNOWN_MISSES
        .iter()
        .map(|miss| format!("V-local  known miss  {miss}\n"))
        .collect::<String>();
    assert_eq!(
        full,
        format!(
            "V-local  record  seq 1  R-local  L-0000\nV-local  record digest  {}\nV-local  oracle guide  docs/oracles/web.private-object-read.v1.md\nV-local  oracle reason  EVIDENCE_INCOMPLETE\n{misses}",
            json["record"]["record_digest"].as_str().unwrap()
        )
    );
    let (_, json) = fixture.json(&["show", &format!("teapot:flow:{FLOW_ID}")], 0);
    assert_eq!(json["flow"]["flow_id"], FLOW_ID);
    assert_eq!(json["flow"]["run_id"], "R-local");
    assert_eq!(json["flow"]["completeness"], "partial");

    // A summary of a lead with linked records is complete without a status
    // read. It points at the full-depth read instead of reporting a blocker.
    for (args, id) in [
        (&["show", "finding:L-0000"][..], "finding:L-0000"),
        (&["show", "L-0000"], "L-0000"),
    ] {
        let (envelope, json) = fixture.json(args, 0);
        assert!(envelope.ok && envelope.error.is_none());
        assert_eq!(json["result"], "shown");
        assert!(envelope.blockers.is_empty());
        assert!(envelope.finding.is_none());
        assert_eq!(json["advice"][0]["type"], "finding-status-at-full-depth");
        assert_eq!(envelope.next.len(), 1);
        let argv = envelope.next[0]
            .argv
            .iter()
            .map(|word| word.as_str())
            .collect::<Vec<_>>();
        assert!(argv.ends_with(&["show", id, "--depth", "full"]), "{argv:?}");
        assert!(argv.windows(2).any(|pair| pair == ["--engagement", SCOPE]));
        let followed = fixture.child().args(&argv[1..]).output().unwrap();
        response(&followed, 0);
    }
    for args in [
        &["list", "findings", "--status", "verified"][..],
        &["list", "leads", "--status", "open"],
        &["show", "V-local", "--rederive"],
    ] {
        let (envelope, json) = fixture.json(args, 0);
        assert!(envelope.ok && envelope.error.is_none());
        assert_eq!(json["result"], "blocked");
        assert_eq!(envelope.blockers, [ErrorCode::CapabilityUnavailable]);
        assert!(envelope.finding.is_none());
        assert_eq!(envelope.advice.len(), 1);
    }
}

fn absent_and_foreign_are_identical(fixture: &Fixture) {
    for (foreign, absent) in [
        ("L-foreign", "L-absent"),
        ("R-foreign", "R-absent"),
        ("V-foreign", "V-absent"),
        ("finding:L-foreign", "finding:L-absent"),
        ("teapot:flow:88", "teapot:flow:99"),
    ] {
        let foreign = fixture.read(&["show", foreign, "--json"]);
        let absent = fixture.read(&["show", absent, "--json"]);
        let (envelope, _) = response(&foreign, 3);
        response(&absent, 3);
        assert_eq!(envelope.error.unwrap().code, ErrorCode::ObjectNotFound);
        assert_eq!(envelope.run, None);
        assert_eq!(envelope.request_key, None);
        assert_eq!(foreign.stdout, absent.stdout);
        assert_eq!(foreign.stderr, absent.stderr);
    }
}

fn list_pages(fixture: &Fixture) {
    let (first, json) = fixture.json(&["list"], 0);
    assert_eq!(json["leads"].as_array().unwrap().len(), 20);
    assert_eq!(json["leads"][0]["id"], "L-0000");
    assert_eq!(json["leads"][19]["id"], "L-0019");
    assert_eq!(json["page"]["next_offset"], 20);
    // Plans for the first unrecorded leads come before the page action.
    let plans = first
        .next
        .iter()
        .filter(|action| action.argv.iter().any(|word| word.as_str() == "verify"))
        .map(|action| {
            let argv = action
                .argv
                .iter()
                .map(|word| word.as_str())
                .collect::<Vec<_>>();
            assert!(argv.windows(2).any(|pair| pair == ["--engagement", SCOPE]));
            assert_eq!(argv.last(), Some(&"--plan"));
            argv[argv.len() - 2].to_owned()
        })
        .collect::<Vec<_>>();
    let unrecorded = json["leads"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|lead| lead["has_records"] == false)
        .take(3)
        .map(|lead| lead["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(plans, unrecorded);
    assert_eq!(first.next.len(), plans.len() + 1);
    let action = first.next.last().unwrap();
    assert!(action.argv.iter().any(|word| word.as_str() == "list"));
    let next = fixture
        .child()
        .args(action.argv[1..].iter().map(|arg| arg.as_str()))
        .output()
        .unwrap();
    let (_, json) = response(&next, 0);
    assert_eq!(json["leads"][0]["id"], "L-0020");
    let (_, json) = fixture.json(&["list", "leads", "--limit", "100", "--offset", "300"], 0);
    assert_eq!(json["leads"].as_array().unwrap().len(), 5);
    assert_eq!(json["leads"][4]["id"], "L-0304");
    assert!(json["page"]["next_offset"].is_null());
    let (_, json) = fixture.json(&["list", "runs", "--status", "finalized"], 0);
    let records = json["runs"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], "R-local");
    let (_, json) = fixture.json(&["list", "runs", "--status", "declared"], 0);
    assert_eq!(json["runs"][0]["id"], "R-recovery");
    let empty = fixture
        .child()
        .args(["list", "--engagement", "empty", "--json"])
        .output()
        .unwrap();
    let (_, json) = response(&empty, 0);
    assert_eq!(json["leads"], json!([]));
    assert!(json["page"]["next_offset"].is_null());
    // An empty engagement points at recording a lead, with a template whose
    // values are placeholders for the declared catalog.
    assert_eq!(
        json["next"],
        json!([{"argv": ["scourge", "--format", "json", "lead", "add", "--help"], "effects": "none"}])
    );
    let template = json["lead_template"]["argv"].as_array().unwrap();
    let words = template
        .iter()
        .skip_while(|word| *word != "lead")
        .map(|word| word.as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        words,
        [
            "lead",
            "add",
            "TEXT",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "PROPERTY",
            "--slot",
            "other=PRINCIPAL",
            "--slot",
            "owner=PRINCIPAL",
        ]
    );
    assert_eq!(json["lead_template"]["explore"], "teapot guide");
}

fn store_selection(fixture: &Fixture) {
    let missing = fixture.dir.path().join("missing coordination.sqlite");
    let output = fixture
        .child()
        .env("SCOURGE_READ_TEST_STORE", &missing)
        .args(["list", "--json"])
        .output()
        .unwrap();
    let (envelope, _) = response(&output, 6);
    assert_eq!(envelope.error.unwrap().code, ErrorCode::IntegrityFailure);
    assert!(!missing.exists());

    let path = fixture.dir.path().join("single engagement.sqlite");
    let mut writer = Store::open(&path).unwrap();
    let digest = Sha256Digest::of(b"manifest");
    writer
        .append_manifest(
            &SCOPE.parse().unwrap(),
            &Artifact {
                artifact_id: SECRET.parse().unwrap(),
                digest: digest.clone(),
            },
            &digest,
        )
        .unwrap();
    drop(writer);
    let output = fixture
        .child()
        .env("SCOURGE_READ_TEST_STORE", &path)
        .args(["list", "--json"])
        .output()
        .unwrap();
    let (envelope, _) = response(&output, 0);
    assert_eq!(envelope.engagement.unwrap().as_str(), SCOPE);
}

fn staged_record_integrity() {
    for tamper in [
        "DROP TRIGGER publication_candidate_no_delete;
         DELETE FROM publication_candidates WHERE intent_id='P-local';",
        "DROP TRIGGER publication_candidate_no_update;
         UPDATE publication_candidates SET record_bytes=x'7b7d' WHERE intent_id='P-local';",
    ] {
        let fixture = Fixture::seed();
        let connection = rusqlite::Connection::open(&fixture.path).unwrap();
        connection.execute_batch(tamper).unwrap();
        drop(connection);
        let (envelope, _) = fixture.json(&["show", "V-local"], 6);
        assert_eq!(
            envelope.error.unwrap().code,
            ErrorCode::IntegrityFailure,
            "required staged bytes that are missing or fail the record digest are not legacy"
        );
    }
}

fn staged_record_oracle_provenance() {
    let mutations = [
        (
            "wrong oracle digest",
            json!({
                "oracle_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        ),
        (
            "unknown limitation",
            json!({
                "limitations": ["unregistered limitation"]
            }),
        ),
        (
            "duplicate limitation",
            json!({
                "limitations": [
                    registry::KNOWN_MISSES[0], registry::KNOWN_MISSES[0],
                    registry::KNOWN_MISSES[1], registry::KNOWN_MISSES[2],
                    registry::KNOWN_MISSES[3], registry::KNOWN_MISSES[4],
                    registry::KNOWN_MISSES[5], registry::KNOWN_MISSES[6]
                ]
            }),
        ),
        ("empty applicable limitations", json!({"limitations": []})),
        (
            "incomplete applicable limitations",
            json!({
                "limitations": [registry::KNOWN_MISSES[0]]
            }),
        ),
        ("malformed limitation", json!({"limitations": [1]})),
    ];

    for (case, mutation) in mutations {
        let fixture = Fixture::seed();
        let connection = rusqlite::Connection::open(&fixture.path).unwrap();
        let bytes: Vec<u8> = connection
            .query_row(
                "SELECT record_bytes FROM publication_candidates WHERE intent_id='P-local'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let mut record = canonical::parse(&bytes).unwrap();
        if let Some(digest) = mutation.get("oracle_digest") {
            record["oracle"]["digest"] = digest.clone();
        }
        if let Some(limitations) = mutation.get("limitations") {
            record["limitations"] = limitations.clone();
        }
        let bytes = canonical::to_vec(&record).unwrap();
        let digest = Sha256Digest::of(&bytes);
        assert_eq!(Sha256Digest::of(&bytes), digest);
        if case != "malformed limitation" {
            canonical::from_digest::<scourge_core::wire::VerificationV1>(&bytes, &digest).unwrap();
        }

        connection
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 DROP TRIGGER publication_candidate_no_update;
                 DROP TRIGGER publication_intent_transition;
                 DROP TRIGGER verification_no_update;",
            )
            .unwrap();
        connection
            .execute(
                "UPDATE publication_candidates SET record_bytes=?1 WHERE intent_id='P-local'",
                [&bytes],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE publication_intents SET record_digest=?1 WHERE id='P-local'",
                [digest.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE verifications SET record_digest=?1 WHERE record_id='V-local'",
                [digest.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE engagements SET head_digest=?1 WHERE id=?2",
                (digest.as_str(), SCOPE),
            )
            .unwrap();
        drop(connection);

        let (envelope, json) = fixture.json(&["show", "V-local", "--depth", "full"], 6);
        assert_eq!(
            envelope.error.unwrap().code,
            ErrorCode::IntegrityFailure,
            "{case}: valid outer digest and coordination references cannot authenticate inner oracle provenance: {json}"
        );
        assert!(json["record"].is_null(), "{case}");
    }
}

/// bn-1hx0: an invalid result's own reason codes reach `show` of the record
/// and of the run, in JSON and in text. Each code is a separate seeded record.
fn invalid_results_name_the_oracles_reason_codes() {
    for codes in [
        &["SAME_SUBJECT"][..],
        &["OBSERVER_INVALID"],
        &["CANARY_NOT_SPECIFIC"],
        &["OWNER_VIEW_LOST"],
        &["SESSION_DRIFT"],
        &["EVIDENCE_INCOMPLETE"],
        &["OBSERVER_INVALID", "SESSION_DRIFT"],
    ] {
        let fixture = Fixture::seed();
        let connection = rusqlite::Connection::open(&fixture.path).unwrap();
        let bytes: Vec<u8> = connection
            .query_row(
                "SELECT record_bytes FROM publication_candidates WHERE intent_id='P-local'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let mut record = canonical::parse(&bytes).unwrap();
        record["rounds"][0]["reason_codes"] = json!(codes);
        let bytes = canonical::to_vec(&record).unwrap();
        let digest = Sha256Digest::of(&bytes);
        connection
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 DROP TRIGGER publication_candidate_no_update;
                 DROP TRIGGER publication_intent_transition;
                 DROP TRIGGER verification_no_update;",
            )
            .unwrap();
        connection
            .execute(
                "UPDATE publication_candidates SET record_bytes=?1 WHERE intent_id='P-local'",
                [&bytes],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE publication_intents SET record_digest=?1 WHERE id='P-local'",
                [digest.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE verifications SET record_digest=?1 WHERE record_id='V-local'",
                [digest.as_str()],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE engagements SET head_digest=?1 WHERE id=?2",
                (digest.as_str(), SCOPE),
            )
            .unwrap();
        drop(connection);

        let (_, record_json) = fixture.json(&["show", "V-local"], 0);
        assert_eq!(record_json["record"]["reason_codes"], json!(codes));
        let (run, run_json) = fixture.json(&["show", "R-local"], 0);
        assert_eq!(run.run.unwrap().oracle_result, Some(OracleResult::Invalid));
        assert_eq!(run_json["oracle_reasons"], json!(codes));
        for (format, subject) in [("--format=text", "V-local"), ("--format=text", "R-local")] {
            let output = fixture.read(&["show", subject, format]);
            assert!(output.status.success(), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            for code in codes {
                assert!(
                    text.lines()
                        .any(|line| line.contains("oracle reason") && line.contains(code)),
                    "{subject} text names {code}: {text}"
                );
            }
        }
    }
}

fn mutable_legacy_markers_do_not_hide_current_candidate_corruption() {
    for tamper in [
        // A v12 schema cannot become historical just because its mutable
        // user_version header was lowered, even when candidate bytes vanish.
        "PRAGMA user_version=11;
         DROP TRIGGER publication_candidate_no_delete;
         DELETE FROM publication_candidates WHERE intent_id='P-local';",
        // A current intent cannot opt into the migration fallback by lowering
        // its mutable flag and deleting the staged bytes.
        "DROP TRIGGER publication_intent_transition;
         UPDATE publication_intents SET candidate_required=0 WHERE id='P-local';
         DROP TRIGGER publication_candidate_no_delete;
         DELETE FROM publication_candidates WHERE intent_id='P-local';",
    ] {
        let fixture = Fixture::seed();
        rusqlite::Connection::open(&fixture.path)
            .unwrap()
            .execute_batch(tamper)
            .unwrap();
        let (envelope, _) = fixture.json(&["show", "V-local"], 6);
        assert_eq!(
            envelope.error.unwrap().code,
            ErrorCode::IntegrityFailure,
            "mutable schema markers cannot route a current record through legacy fallback"
        );
    }
}

fn one_snapshot(fixture: &Fixture) {
    let mut writer = Store::open(&fixture.path).unwrap();
    let reader = ReadStore::open(&fixture.path).unwrap();
    let id = "L-0001".parse().unwrap();
    reader
        .snapshot(|snapshot| {
            let scope = snapshot.scope(SCOPE.parse().unwrap())?;
            assert_eq!(scope.lead(&id)?.revision, 1);
            seed_lead(&mut writer, SCOPE, "L-0001", 2);
            assert_eq!(scope.lead(&id)?.revision, 1);
            Ok(())
        })
        .unwrap();
    reader
        .snapshot(|snapshot| {
            let scope = snapshot.scope(SCOPE.parse().unwrap())?;
            assert_eq!(scope.lead(&id)?.revision, 2);
            Ok(())
        })
        .unwrap();
}

fn bound_process(fixture: &Fixture) {
    let output = fixture.stock().args(["list", "--json"]).output().unwrap();
    let (scope_required, json) = response(&output, 3);
    assert_eq!(
        scope_required.error.unwrap().code,
        ErrorCode::EngagementRequired
    );
    assert_eq!(json["engagements"], json!(["empty", FOREIGN, SCOPE]));

    let show = fixture
        .stock()
        .args(["--engagement", SCOPE, "show", "L-0001", "--json"])
        .output()
        .unwrap();
    let (view, json) = response(&show, 0);
    assert_eq!(
        view.workspace.unwrap().as_str(),
        fixture.root.to_str().unwrap()
    );
    assert_eq!(json["lead"]["revision"], 2);
    let text = fixture
        .stock()
        .args(["--engagement", SCOPE, "show", "L-0001", "--format", "text"])
        .output()
        .unwrap();
    assert_eq!(text.status.code(), Some(0));
    assert!(
        text.stdout
            .starts_with(b"L-0001  lead  rev 2  text withheld\nnext  scourge --format json ")
    );
    assert!(text.stderr.is_empty());

    let other = fixture
        .stock()
        .args(["--engagement", FOREIGN, "list", "leads", "--json"])
        .output()
        .unwrap();
    let (_, json) = response(&other, 0);
    assert_eq!(json["leads"].as_array().unwrap().len(), 1);
    assert_eq!(json["leads"][0]["id"], "L-foreign");
    let absent = fixture
        .stock()
        .args(["--engagement", SCOPE, "show", "L-absent", "--json"])
        .output()
        .unwrap();
    let foreign = fixture
        .stock()
        .args(["--engagement", SCOPE, "show", "L-foreign", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        response(&absent, 3).0.error.unwrap().code,
        ErrorCode::ObjectNotFound
    );
    assert_eq!(absent.stdout, foreign.stdout);

    // A row prepared before an interrupted binding publication has no
    // authority until that engagement is in the operator-selected binding.
    let mut writer = Store::open(&fixture.path).unwrap();
    let digest = Sha256Digest::of(b"unpublished binding fixture");
    writer
        .append_manifest(
            &"database-only".parse().unwrap(),
            &Artifact {
                artifact_id: SECRET.parse().unwrap(),
                digest: digest.clone(),
            },
            &digest,
        )
        .unwrap();
    let output = fixture
        .stock()
        .args(["--engagement", "database-only", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        response(&output, 3).0.error.unwrap().code,
        ErrorCode::ObjectNotFound
    );
}

#[cfg(target_os = "linux")]
fn no_native_reads(fixture: &Fixture) {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let guard = fixture.dir.path().join("read guard");
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&guard)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/read_guard.c"))
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{compiled:?}");

    let credentials = fixture.dir.path().join(format!("credentials-{SECRET}"));
    let originals = fixture.dir.path().join(format!("evidence-{SECRET}"));
    let original = originals.join("original.json");
    let exposed_path = fixture.working.join("evidence link");
    let teapot = fixture.dir.path().join(format!("teapot-{SECRET}"));
    let investigation = fixture.dir.path().join(format!("inv-{SECRET}"));
    let config = fixture.working.join("scourge.toml");
    let socket = fixture.dir.path().join(format!("engine-{SECRET}.sock"));
    fs::write(&credentials, SECRET).unwrap();
    fs::create_dir(&originals).unwrap();
    fs::write(&original, SECRET).unwrap();
    symlink(&originals, &exposed_path).unwrap();
    for adapter in [&teapot, &investigation] {
        fs::write(adapter, "#!/bin/sh\nexit 121\n").unwrap();
        fs::set_permissions(adapter, fs::Permissions::from_mode(0o700)).unwrap();
    }
    // A network sink the hostile config names as its target. A guarded read
    // that connected anywhere would be killed; this also shows the sink
    // itself never sees a connection.
    let sink = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sink.set_nonblocking(true).unwrap();
    let target = format!("http://{}/{SECRET}", sink.local_addr().unwrap());
    fs::write(&config, format!(
        "teapot = {teapot:?}\ninvestigation = {investigation:?}\ncredentials = {credentials:?}\nevidence_root = {exposed_path:?}\nsocket = {socket:?}\ntarget = '{target}'\n"
    )).unwrap();

    let guarded = |binary: &Path| {
        let mut command = Command::new(&guard);
        command
            .args([&credentials, &originals, &original, &teapot, &investigation])
            .arg("--")
            .arg(binary);
        fixture.configure(&mut command);
        command.env("XDG_STATE_HOME", &fixture.state);
        command
    };
    let child = env::current_exe().unwrap();
    for (witness, code, message) in [
        ("network-witness", 125, "signal"),
        ("process-witness", 125, "signal"),
        ("credential-witness", 126, "watched path"),
    ] {
        let output = guarded(&child)
            .env(CHILD, witness)
            .env("SCOURGE_READ_TEST_CREDENTIAL", &credentials)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(str::from_utf8(&output.stderr).unwrap().contains(message));
    }

    let revision = fixture.writer.revision().unwrap();
    let db_before = fs::read(&fixture.path).unwrap();
    let wal = fixture.path.with_file_name("state.sqlite3-wal");
    let wal_before = fs::read(&wal).unwrap();
    let shm = fixture.path.with_file_name("state.sqlite3-shm");
    let shm_before = fs::read(&shm).unwrap();
    let evidence_before = fs::read(&original).unwrap();
    // The seccomp guard confines the handler process. Through the broker the
    // handler is the broker's child running this same binary, while the client
    // opens a socket by design, so the guard always wraps the binary itself.
    let binary = transport::direct();
    let root = fixture.root.to_str().unwrap();
    let flow = format!("teapot:flow:{FLOW_ID}");
    for (args, projection, expected) in [
        (
            &["show", "L-0001", "--depth", "full"][..],
            "/lead/id",
            "L-0001",
        ),
        (&["show", "finding:L-0000"][..], "/finding_id", "L-0000"),
        (&["show", "R-local"][..], "/run/id", "R-local"),
        (
            &["show", "V-local", "--rederive"][..],
            "/record/id",
            "V-local",
        ),
        (&["show", &flow][..], "/flow/id", flow.as_str()),
        (&["list", "leads"][..], "/leads/0/id", "L-0000"),
        (&["list", "runs"][..], "/runs/0/id", "R-local"),
        (
            &["list", "findings"][..],
            "/blockers/0",
            "CAPABILITY_UNAVAILABLE",
        ),
        // `next` reads runs, chain and leads only from coordination metadata.
        (&["next"][..], "/suggestions/0/category", "unknown_effects"),
        // `coverage` derives every cell from coordination metadata only: no
        // lead here has a published true result, so no finding is read.
        (&["coverage"][..], "/coverage/schema", "scourge.coverage.v1"),
        (
            &["coverage"][..],
            "/coverage/disclosure",
            "Coverage discloses what was examined. It is not a completeness claim.",
        ),
        // `map` with no bound Teapot project starts no process: it answers
        // from the declaration, the registry and coordination metadata,
        // with the surface unknown and a blocker.
        (&["map"][..], "/map/surface", "unknown"),
        (&["map"][..], "/blockers/0", "AUTHORITY_REQUIRED"),
        (&["map"][..], "/coverage/schema", "scourge.coverage.v1"),
        // `handoff` is built from the same read: it names the unknown effects.
        (&["handoff"][..], "/handoff/caveat/code", "unknown_effects"),
        (
            &["handoff"][..],
            "/handoff/unknown_effects/runs/0",
            "R-local",
        ),
    ] {
        let output = guarded(binary)
            .args(["--workspace", root, "--engagement", SCOPE, "--json"])
            .args(args)
            .output()
            .unwrap();
        let (view, json) = response(&output, 0);
        assert!(view.ok && view.engagement.unwrap().as_str() == SCOPE);
        assert_eq!(
            json.pointer(projection).and_then(Value::as_str),
            Some(expected),
            "{args:?} {json}"
        );
    }
    // Under the same guard, coverage derives real cells from the declaration
    // and the leads, each with a state, and places the leads it cannot map.
    let output = guarded(binary)
        .args([
            "--workspace",
            root,
            "--engagement",
            SCOPE,
            "--json",
            "coverage",
        ])
        .output()
        .unwrap();
    let (view, json) = response(&output, 0);
    assert!(view.ok);
    let coverage = &json["coverage"];
    let cells = coverage["cells"].as_array().unwrap();
    assert!(!cells.is_empty(), "{json}");
    assert_eq!(
        coverage["counts"]["untested"].as_u64(),
        Some(cells.len() as u64),
        "{json}"
    );
    assert!(cells.iter().all(|cell| {
        cell["state"] == "untested"
            && cell["declared"] == true
            && cell["resource"]
                .as_str()
                .is_some_and(|resource| resource.starts_with("resource."))
    }));
    assert!(
        coverage["unmapped_leads"]
            .as_array()
            .unwrap()
            .iter()
            .any(|lead| lead["lead"] == "L-0000"),
        "{json}"
    );
    let populated = guarded(binary)
        .args([
            "--workspace",
            root,
            "doctor",
            "--engagement",
            SCOPE,
            "--json",
        ])
        .output()
        .unwrap();
    doctor::stock_populated(&populated);
    let empty = guarded(binary)
        .args([
            "--workspace",
            root,
            "doctor",
            "--engagement",
            "empty",
            "--json",
        ])
        .output()
        .unwrap();
    doctor::empty(&empty);
    // The report and the bundle commands join the read-only surface (INV-15).
    // This workspace has no verifier runtime, so `report` and `bundle export`
    // refuse before they read anything; `bundle check` needs no workspace and
    // checks the checked-in complete bundle. None of them reaches the sink,
    // starts a process or opens a watched path, and none changes a store.
    let complete =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/contracts/bundle/complete");
    for (args, code, error) in [
        (
            vec![
                "--workspace",
                root,
                "--engagement",
                SCOPE,
                "--json",
                "report",
            ],
            ErrorCode::CapabilityUnavailable,
            true,
        ),
        (
            vec![
                "--workspace",
                root,
                "--engagement",
                SCOPE,
                "--json",
                "report",
                "--audience",
                "third_party",
            ],
            ErrorCode::CapabilityUnavailable,
            true,
        ),
        (
            vec![
                "--workspace",
                root,
                "--engagement",
                SCOPE,
                "--json",
                "bundle",
                "export",
            ],
            ErrorCode::CapabilityUnavailable,
            true,
        ),
        (
            vec!["--json", "bundle", "check", complete.to_str().unwrap()],
            ErrorCode::UsageError,
            false,
        ),
    ] {
        let output = guarded(binary).args(&args).output().unwrap();
        let envelope: ResponseV1 = wire::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!("{args:?} printed no response: {output:?}");
        });
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("read guard"),
            "{args:?} {output:?}"
        );
        assert_eq!(envelope.effects, Effect::None, "{args:?}");
        if error {
            assert_eq!(envelope.error.unwrap().code, code, "{args:?} {output:?}");
        } else {
            // The recipient's check reads the bundle and says integrity passed.
            assert!(envelope.ok, "{args:?} {output:?}");
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["bundle_check"]["integrity"]["status"], "passed");
            let _ = code;
        }
    }
    for (args, code) in [
        (&[][..], 0),
        (&["status"][..], 0),
        (&["help"][..], 0),
        (&["show", "L-0001"][..], 3),
        (&["list"][..], 3),
        (&["doctor"][..], 3),
    ] {
        let output = guarded(binary).arg("--json").args(args).output().unwrap();
        let (envelope, _) = response(&output, code);
        assert!(envelope.workspace.is_none());
        assert!(envelope.engagement.is_none());
        if code == 3 {
            assert_eq!(envelope.error.unwrap().code, ErrorCode::WorkspaceUnbound);
        }
    }
    assert_eq!(fixture.writer.revision().unwrap(), revision);
    assert_eq!(fs::read(&fixture.path).unwrap(), db_before);
    assert_eq!(fs::read(wal).unwrap(), wal_before);
    assert_eq!(fs::read(shm).unwrap(), shm_before);
    assert_eq!(fs::read(&original).unwrap(), evidence_before);
    assert_eq!(
        sink.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a guarded read reached the network sink"
    );
    wal::concurrent_doctor(fixture, || guarded(binary));
}

/// `finding object` records an objection bound to the chain head, only the
/// objector withdraws it, and both stay in the stock show and list reads.
fn objection_history_stays_in_every_read(fixture: &Fixture) {
    let stock = |args: &[&str], code: i32| {
        let output = fixture
            .stock()
            .args(["--json", "--engagement", SCOPE, "finding", "object"])
            .args(args)
            .output()
            .unwrap();
        response(&output, code)
    };
    let lead_objections = || {
        let (_, shown) = fixture.json(&["show", "L-0000"], 0);
        let (_, listed) = fixture.json(&["list", "leads", "--limit", "1"], 0);
        assert_eq!(listed["leads"][0]["id"], "L-0000");
        assert_eq!(
            shown["lead"]["objections"],
            listed["leads"][0]["objections"]
        );
        shown["lead"]["objections"].clone()
    };
    assert!(lead_objections().is_null());
    // A lead without linked records is not a finding.
    let (refused, _) = stock(&["L-0001", "--reason", "not a finding"], 3);
    assert_eq!(refused.error.unwrap().code, ErrorCode::ObjectNotFound);
    let (refused, _) = stock(&["L-0000", "--withdraw", "--reason", "none yet"], 3);
    assert_eq!(refused.error.unwrap().code, ErrorCode::ObjectNotFound);

    let (_, head) = fixture.writer.checkpoint(&SCOPE.parse().unwrap()).unwrap();
    let (objected, json) = stock(
        &[
            "finding:L-0000",
            "--reason",
            "owner fixture is shared",
            "--actor",
            "alice",
        ],
        0,
    );
    assert_eq!(objected.result.unwrap().as_str(), "finding-objected");
    assert_eq!(
        json["objection"],
        json!({"lead_id": "L-0000", "number": 1, "chain_sequence": head.sequence,
               "state": "unresolved"})
    );
    let next = objected.next[0]
        .argv
        .iter()
        .map(|word| word.as_str())
        .collect::<Vec<_>>();
    assert!(next.ends_with(&["show", "finding:L-0000", "--depth", "full"]));
    assert_eq!(lead_objections(), json!({"recorded": 1, "withdrawals": 0}));
    // Another actor cannot withdraw alice's objection.
    let (refused, _) = stock(
        &[
            "L-0000",
            "--withdraw",
            "--reason",
            "not mine",
            "--actor",
            "bob",
        ],
        3,
    );
    assert_eq!(refused.error.unwrap().code, ErrorCode::ObjectNotFound);
    let (withdrawn, json) = stock(
        &[
            "L-0000",
            "--withdraw",
            "--reason",
            "fixture is per-principal",
            "--actor",
            "alice",
        ],
        0,
    );
    assert_eq!(
        withdrawn.result.unwrap().as_str(),
        "finding-objection-withdrawn"
    );
    assert_eq!(json["objection"]["withdrawn"], json!([1]));
    assert_eq!(lead_objections(), json!({"recorded": 1, "withdrawals": 1}));
    let text = fixture.read(&["show", "L-0000", "--format", "text"]);
    assert_redacted(&text);
    assert!(str::from_utf8(&text.stdout).unwrap().starts_with(
        "L-0000  lead  rev 1  text withheld  records linked  objections=1 withdrawals=1\n"
    ));
    // The stored objection names the exact head it was recorded against.
    let db = rusqlite::Connection::open(&fixture.path).unwrap();
    let kind: String = db
        .query_row(
            "SELECT kind FROM lead_events WHERE lead_id='L-0000' ORDER BY id LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&kind).unwrap(),
        json!({"objection": {"chain_sequence": head.sequence, "chain_digest": head.record_digest}})
    );
}
