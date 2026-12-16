use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use serde_json::Value;

#[path = "support/doc_examples.rs"]
mod doc_examples;

struct Fixture {
    root: tempfile::TempDir,
    state: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        Self {
            state: root.path().join("state"),
            workspace: root.path().join("demo workspace"),
            root,
        }
    }

    fn run(&self, args: &[&str], exit: i32) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .current_dir(self.root.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{:?} {} {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
        assert_eq!(out.stdout.iter().filter(|&&byte| byte == b'\n').count(), 1);
        let value: Value = scourge_core::wire::from_slice(&out.stdout).unwrap();
        assert_eq!(value["schema"], "scourge.response.v1");
        value
    }

    fn next(&self, response: &Value) -> Value {
        self.argv(&response["next"][0]["argv"])
    }

    fn argv(&self, argv: &Value) -> Value {
        let argv = argv.as_array().unwrap();
        assert_eq!(argv[0], "scourge");
        assert_eq!(argv[1], "--format");
        assert_eq!(argv[2], "json");
        let args: Vec<_> = argv[1..].iter().map(|arg| arg.as_str().unwrap()).collect();
        self.run(&args, 0)
    }
}

#[test]
fn demo_refuses_unqualified_executable_without_creating_state_or_executing_it() {
    let fixture = Fixture::new();
    let binary = fixture.root.path().join("teapot");
    fs::write(&binary, b"#!/bin/sh\ntouch started\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let value = fixture.run(
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--teapot",
            binary.to_str().unwrap(),
        ],
        7,
    );
    assert_eq!(value["command"], "demo");
    assert_eq!(value["error"]["code"], "DEPENDENCY_UNAVAILABLE");
    assert_eq!(value["error"]["commit_status"], "not_committed");
    assert_eq!(value["effects"], "none");
    for key in ["workspace", "engagement", "run", "request_key", "finding"] {
        assert!(value[key].is_null(), "{key}");
    }
    assert!(!fixture.state.exists());
    assert!(!fixture.workspace.exists());
    assert!(!fixture.root.path().join("started").exists());
}

#[test]
fn real_cli_refuses_evaluator_owned_start_without_pid_one_parent() {
    let fixture = Fixture::new();
    let value = fixture.run(
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--evaluator-owned",
        ],
        2,
    );
    assert_eq!(value["error"]["code"], "USAGE_ERROR");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("pinned worker supervisor")
    );
    assert_eq!(value["error"]["commit_status"], "not_committed");
    assert!(!fixture.workspace.exists());
    assert!(!fixture.state.exists());
}

#[test]
fn demo_help_usage_and_workspace_collision_are_inert() {
    let fixture = Fixture::new();
    let help = fixture.run(&["--format", "json", "demo", "--help"], 0);
    assert!(
        help["help"]
            .as_str()
            .unwrap()
            .contains("scourge demo ./scourge-demo")
    );
    let missing = fixture.run(&["--format", "json", "demo"], 2);
    assert_eq!(missing["error"]["code"], "USAGE_ERROR");
    fs::create_dir(&fixture.workspace).unwrap();
    fs::write(fixture.workspace.join("scourge.toml"), b"operator content").unwrap();
    let collision = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            fixture.workspace.to_str().unwrap(),
        ],
        3,
    );
    assert_eq!(collision["error"]["code"], "WORKSPACE_UNBOUND");
    assert_eq!(collision["error"]["commit_status"], "not_committed");
    assert_eq!(
        fs::read(fixture.workspace.join("scourge.toml")).unwrap(),
        b"operator content"
    );
    assert!(!fixture.state.exists());
}

#[test]
fn cold_trial_preparation_refuses_unprotected_roots_and_visible_workspace_content() {
    let fixture = Fixture::new();
    let unsafe_root = fixture.root.path().join("unsafe-referee");
    fs::create_dir(&unsafe_root).unwrap();
    fs::set_permissions(&unsafe_root, fs::Permissions::from_mode(0o755)).unwrap();
    let refused = fixture.run(
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--referee-root",
            unsafe_root.to_str().unwrap(),
        ],
        2,
    );
    assert_eq!(refused["error"]["code"], "USAGE_ERROR");
    assert!(!fixture.workspace.exists());
    assert!(!fixture.state.exists());

    let protected = fixture.root.path().join("protected-referee");
    fs::create_dir(&protected).unwrap();
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(&fixture.workspace).unwrap();
    fs::write(fixture.workspace.join("foreign"), b"preserve").unwrap();
    let refused = fixture.run(
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--managed-guide",
            "false",
            "--referee-root",
            protected.to_str().unwrap(),
        ],
        3,
    );
    assert_eq!(refused["error"]["code"], "WORKSPACE_UNBOUND");
    assert_eq!(
        fs::read(fixture.workspace.join("foreign")).unwrap(),
        b"preserve"
    );
    assert_eq!(fs::read_dir(&protected).unwrap().count(), 0);
}

struct Running<'a> {
    fixture: &'a Fixture,
    active: bool,
}

impl Running<'_> {
    fn stop(&mut self, argv: &Value) {
        let reply = self.fixture.argv(argv);
        self.active = false;
        assert_eq!(reply["result"], "demo-stopped");
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new(env!("CARGO_BIN_EXE_scourge"))
                .env_clear()
                .env("XDG_STATE_HOME", &self.fixture.state)
                .args(["--format", "json", "demo", "--stop", "--"])
                .arg(&self.fixture.workspace)
                .output();
        }
    }
}

fn qualified_path(key: &str) -> PathBuf {
    fs::canonicalize(std::env::var_os(key).unwrap_or_else(|| panic!("set {key}"))).unwrap()
}

// Native-only: the child test harness is PID 1 in a disposable user/PID
// namespace, so the real Scourge process sees the required supervisor peer.
#[test]
#[ignore = "requires user/PID namespaces, exact qualified native binaries, and disposable loopback sockets"]
fn real_evaluator_owned_demo_starts_and_stops_under_pid_one() {
    if std::env::var_os("SCOURGE_TEST_PID1_DEMO_CHILD").is_none() {
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--pid", "--fork", "--"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "real_evaluator_owned_demo_starts_and_stops_under_pid_one",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("SCOURGE_TEST_PID1_DEMO_CHILD", "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    assert_eq!(std::process::id(), 1);
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    fs::create_dir(&fixture.state).unwrap();
    let referee = fixture.root.path().join("referee");
    fs::create_dir(&referee).unwrap();
    fs::set_permissions(&referee, fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = fs::metadata(&referee).unwrap();
    let mut root_record = b"SCGPR001".to_vec();
    root_record.extend_from_slice(&metadata.dev().to_be_bytes());
    root_record.extend_from_slice(&metadata.ino().to_be_bytes());
    root_record.extend_from_slice(&metadata.uid().to_be_bytes());
    root_record.extend_from_slice(&metadata.gid().to_be_bytes());
    root_record.extend_from_slice(&(metadata.mode() & 0o7777).to_be_bytes());
    root_record.extend_from_slice(&1_u32.to_be_bytes());

    let (status, start, capability) = evaluator_command(
        &fixture,
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--evaluator-owned",
            "--managed-guide",
            "false",
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        &root_record,
        Some(&referee),
    );
    assert_eq!(status, 0, "{start}");
    assert_eq!(start["result"], "demo-ready");
    assert_eq!(&capability[..8], b"SCGCP001");
    let stop_socket = Path::new(std::str::from_utf8(&capability[34..]).unwrap());
    let bound = scourge_core::workspace::select(
        fixture.root.path(),
        Some(&fixture.workspace),
        &fixture.state,
    )
    .unwrap();
    let teapot_runtime = bound.authority.teapot_projects["project.teapot.development"]
        .runtime_dir
        .as_ref()
        .unwrap();
    assert_eq!(
        bound.authority.verifier_runtime["demo"]
            .teapot
            .runtime_dir
            .as_ref(),
        Some(teapot_runtime),
    );
    assert!(!stop_socket.starts_with(teapot_runtime));
    assert!(!teapot_runtime.starts_with(stop_socket.parent().unwrap()));
    assert!(!tree_contains_bytes(
        &fixture.state,
        stop_socket.as_os_str().as_encoded_bytes()
    ));
    assert!(!tree_contains_bytes(
        &fixture.workspace,
        stop_socket.as_os_str().as_encoded_bytes()
    ));
    // This ordinary worker command has neither evaluator descriptor. It must
    // find the Teapot engine from the committed workspace authority alone.
    let workspace = fixture.workspace.to_str().unwrap();
    let lead = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ],
        0,
    );
    let lead_id = lead["lead"]["id"].as_str().unwrap();
    let worker = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .args([
            "--json",
            "--workspace",
            workspace,
            "verify",
            lead_id,
            "--rounds",
            "1",
        ])
        .output()
        .unwrap();
    let worker_reply: Value = scourge_core::wire::from_slice(&worker.stdout).unwrap();
    let mut stop_record = capability;
    stop_record[..8].copy_from_slice(b"SCGST001");
    for wrong in [
        {
            let mut record = stop_record.clone();
            record[16] ^= 1; // token
            record
        },
        {
            let mut record = stop_record.clone();
            *record.last_mut().unwrap() ^= 1; // socket
            record
        },
        {
            let mut record = stop_record.clone();
            record[15] ^= 1; // expiry
            record
        },
    ] {
        let (_, refusal, _) = evaluator_command(
            &fixture,
            &[
                "--json",
                "demo",
                fixture.workspace.to_str().unwrap(),
                "--stop",
                "--evaluator-owned",
            ],
            &wrong,
            None,
        );
        assert_eq!(refusal["error"]["code"], "INTEGRITY_FAILURE", "{refusal}");
    }
    let (status, stopped, _) = evaluator_command(
        &fixture,
        &[
            "--json",
            "demo",
            fixture.workspace.to_str().unwrap(),
            "--stop",
            "--evaluator-owned",
        ],
        &stop_record,
        None,
    );
    assert_eq!(status, 0, "{stopped}");
    assert_eq!(stopped["result"], "demo-stopped");
    assert_eq!(worker.status.code(), Some(0), "{worker_reply}");
    assert!(
        worker_reply["verification"]["record_id"].is_string(),
        "{worker_reply}"
    );
}

fn high_fd(source: i32) -> File {
    // SAFETY: fcntl returns a new owned descriptor, or a negative error.
    let fd = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, 20) };
    assert!(fd >= 20, "{}", std::io::Error::last_os_error());
    // SAFETY: fcntl returned this new descriptor and ownership moves to File.
    unsafe { File::from_raw_fd(fd) }
}

fn tree_contains_bytes(root: &Path, needle: &[u8]) -> bool {
    fs::read_dir(root).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            tree_contains_bytes(&path, needle)
        } else if metadata.is_file() {
            fs::read(&path)
                .unwrap()
                .windows(needle.len())
                .any(|part| part == needle)
        } else {
            false
        }
    })
}

fn evaluator_command(
    fixture: &Fixture,
    args: &[&str],
    record: &[u8],
    referee: Option<&Path>,
) -> (i32, Value, Vec<u8>) {
    let (mut parent, child) = UnixStream::pair().unwrap();
    let channel = high_fd(child.as_raw_fd());
    drop(child);
    let directory = referee.map(|path| high_fd(File::open(path).unwrap().as_raw_fd()));
    let channel_fd = channel.as_raw_fd();
    let directory_fd = directory.as_ref().map(AsRawFd::as_raw_fd);
    let mut command = Command::new(env!("CARGO_BIN_EXE_scourge"));
    command
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .args(args);
    // SAFETY: this runs in the isolated child just before exec. dup2 installs
    // the two explicit evaluator descriptors from owned high-numbered sources.
    unsafe {
        command.pre_exec(move || {
            if let Some(fd) = directory_fd
                && libc::dup2(fd, 9) != 9
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(channel_fd, 10) != 10 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(channel);
    drop(directory);
    parent
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    parent.write_all(record).unwrap();
    parent.shutdown(std::net::Shutdown::Write).unwrap();
    let mut capability = Vec::new();
    parent.read_to_end(&mut capability).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    let response: Value = scourge_core::wire::from_slice(&output.stdout).unwrap();
    (output.status.code().unwrap(), response, capability)
}

fn assert_closed(address: SocketAddr) {
    assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_err());
}

fn wait_closed(address: SocketAddr) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "fixture remained live"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn qualified_demo_follows_generated_argv_and_stops_owned_fixture() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let alias = format!(
        "//{}///demo workspace//",
        fixture
            .root
            .path()
            .display()
            .to_string()
            .trim_start_matches('/')
    );
    let original = b"# User text\n<!-- another tool's guide -->\n";
    fs::create_dir(&fixture.workspace).unwrap();
    fs::write(fixture.workspace.join("AGENTS.md"), original).unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            &alias,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    assert_eq!(start["result"], "demo-ready");
    assert_eq!(start["workspace"], workspace);
    assert_eq!(
        start["demo"]["stop_argv"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        workspace
    );
    assert_eq!(start["engagement"], "demo");
    assert_eq!(start["effects"], "none");
    assert!(start["finding"].is_null() && start["run"].is_null());
    assert_eq!(start["managed_guide"]["status"], "installed");
    let guide = fs::read(fixture.workspace.join("AGENTS.md")).unwrap();
    assert!(guide.starts_with(original));
    assert_eq!(
        String::from_utf8_lossy(&guide)
            .matches("scourge:managed-start")
            .count(),
        1,
    );
    let origin = start["demo"]["target"].as_str().unwrap();
    let address: SocketAddr = origin.strip_prefix("http://").unwrap().parse().unwrap();
    assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
    assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok());
    let status = fixture.run(&["--json", "--workspace", &alias, "status"], 0);
    assert_eq!(status["workspace"], workspace);
    assert!(status["run"].is_null());
    let lead = fixture.next(&start);
    let lead_id = lead["lead"]["id"].as_str().unwrap();
    let plan = fixture.next(&lead);
    assert_eq!(plan["experiment"]["target_traffic"], false);
    assert_eq!(plan["experiment"]["pass_requests_spent"], 0);
    assert_eq!(plan["experiment"]["highest_status"], "verified");
    assert_eq!(plan["next"][0]["effects"], "plant");
    let verification = fixture.next(&plan);
    assert_eq!(verification["finding"]["status"], "verified");
    assert_eq!(verification["finding_caveats"]["after_owner_read"], false);
    // The final round's primary object is held for the verified lead's
    // reproduction until `run release` (bn-23m6), so cleanup is partial.
    assert_eq!(verification["run"]["cleanup"], "partial");
    assert_eq!(
        verification["reproduction"]["run_id"],
        verification["run"]["id"]
    );
    let run_id = verification["run"]["id"].as_str().unwrap();
    let request_key = verification["request_key"].as_str().unwrap();
    let record = verification["verification"]["record_id"].as_str().unwrap();
    let finding_id = format!("finding:{lead_id}");
    let finding = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "show",
            &finding_id,
            "--depth",
            "full",
        ],
        0,
    );
    assert_eq!(finding["finding_caveats"]["after_owner_read"], false);
    let full = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "show",
            record,
            "--depth",
            "full",
        ],
        0,
    );
    assert_eq!(
        full["record"]["oracle_guide"],
        "docs/oracles/web.private-object-read.v1.md"
    );
    for args in [
        vec!["status", "--details", "setup"],
        vec!["list", "leads", "--limit", "10"],
        vec!["list", "runs", "--status", "finalized"],
        vec!["show", lead_id, "--depth", "summary"],
        vec!["show", run_id],
        vec!["run", "show", run_id],
        vec!["run", "show", "--request-key", request_key],
        vec!["doctor", "--engagement", "demo"],
        vec!["version"],
    ] {
        fixture.run(
            &[&["--json", "--workspace", workspace], args.as_slice()].concat(),
            0,
        );
    }
    let guide_witness = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/target/example/private-object-read-workflow.sh");
    let witness = Command::new("/bin/bash")
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .env("SCOURGE_BIN", env!("CARGO_BIN_EXE_scourge"))
        .env("PATH", "/usr/bin:/bin")
        .arg(guide_witness)
        .args([workspace, "demo"])
        .output()
        .unwrap();
    assert!(witness.status.success(), "{witness:?}");
    running.stop(&start["demo"]["stop_argv"]);
    assert_closed(address);
    assert!(Path::new(workspace).join("scourge.toml").is_file());
    assert!(!guide.is_empty());
}

#[test]
#[ignore = "requires exact qualified native executables and disposable loopback sockets"]
fn qualified_cold_trial_preparation_exports_native_artifacts_for_both_guide_modes() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    for managed in [false, true] {
        let fixture = Fixture::new();
        let referee = fixture.root.path().join(if managed {
            "managed-referee"
        } else {
            "executable-referee"
        });
        fs::create_dir(&referee).unwrap();
        fs::set_permissions(&referee, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = fixture.workspace.to_str().unwrap();
        let start = fixture.run(
            &[
                "--format",
                "json",
                "demo",
                workspace,
                "--teapot",
                teapot.to_str().unwrap(),
                "--investigation",
                investigation.to_str().unwrap(),
                "--managed-guide",
                if managed { "true" } else { "false" },
                "--referee-root",
                referee.to_str().unwrap(),
            ],
            0,
        );
        let mut running = Running {
            fixture: &fixture,
            active: true,
        };
        assert_eq!(start["result"], "demo-ready");
        assert_eq!(start["preparation"]["settled"], true);
        assert_eq!(start["preparation"]["managed_guide"], managed);
        assert!(start["next"].as_array().unwrap().is_empty());
        assert_eq!(fixture.workspace.join("AGENTS.md").exists(), managed);
        let leads = fixture.run(&["--json", "--workspace", workspace, "list", "leads"], 0);
        assert!(leads["leads"].as_array().unwrap().is_empty());

        for name in [
            "transaction.json",
            "reset.json",
            "target.json",
            "engagement.toml",
            "pass.toml",
            "manifest-r1.json",
            "manifest-history.json",
            "session-access.json",
            "accounting.json",
            "preparation.json",
            "workspace.json",
            "settlement.json",
        ] {
            let path = referee.join(name);
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file(), "{name}");
            assert_eq!(metadata.permissions().mode() & 0o077, 0, "{name}");
        }
        let access: Value =
            scourge_core::wire::from_slice(&fs::read(referee.join("session-access.json")).unwrap())
                .unwrap();
        assert_eq!(access["schema"], "scourge.skeleton-preparation.v1");
        let sessions = access["sessions"].as_array().unwrap();
        assert_eq!(sessions.len(), 7);
        for session in sessions {
            let original = &session["original"];
            let path = referee.join(original["path"].as_str().unwrap());
            assert_eq!(
                fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let bytes = fs::read(path).unwrap();
            assert_eq!(original["size_bytes"], bytes.len());
            assert_eq!(
                original["sha256"],
                scourge_core::canonical::Sha256Digest::of(&bytes).as_str()
            );
            assert_eq!(session["response_sha256"], original["sha256"]);
        }
        let session = |name: &str| sessions.iter().find(|row| row["name"] == name).unwrap();
        for (left, right) in [
            ("alice", "alice_same"),
            ("alice_verify", "alice_verify_same"),
        ] {
            assert_ne!(
                session(left)["cookie_sha256"],
                session(right)["cookie_sha256"]
            );
            assert_eq!(
                session(left)["subject_sha256"],
                session(right)["subject_sha256"]
            );
        }
        assert_eq!(access["cases"]["same_subject"]["other"], "alice_same");
        assert_eq!(
            access["cases"]["same_subject"]["verifier_other"],
            "alice_verify_same"
        );
        let accounting: Value =
            scourge_core::wire::from_slice(&fs::read(referee.join("accounting.json")).unwrap())
                .unwrap();
        assert_eq!(accounting["before"]["spent"], 0);
        assert!(accounting["after"]["spent"].as_u64().unwrap() > 0);
        assert_eq!(
            accounting["before"]["native_pass_digest"],
            accounting["after"]["native_pass_digest"]
        );
        assert_eq!(
            accounting["native_pass_digest"],
            accounting["before"]["native_pass_digest"]
        );
        assert_eq!(accounting["attribution"], "unestablished");
        assert_eq!(
            accounting["completeness_claim"],
            "fixture-specific-lower-bound"
        );
        let workspace_receipt: Value =
            scourge_core::wire::from_slice(&fs::read(referee.join("workspace.json")).unwrap())
                .unwrap();
        assert_eq!(workspace_receipt["managed_guide"], managed);
        assert_eq!(
            workspace_receipt["files"].get("AGENTS.md").is_some(),
            managed
        );
        running.stop(&start["demo"]["stop_argv"]);
    }
}

// No offline path exists: `verify` is live-only (it needs the pinned Teapot
// adapter and Investigation evidence backend), so this runs under
// `just demo-check TEAPOT INVESTIGATION`, or directly with
// `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=... cargo test -p scourge
// --test demo_process -- --ignored false_oracle_verify_reports_not_verified`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn false_oracle_verify_reports_not_verified_as_success_with_no_finding() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    // The fixture's invoices are owner-only, so Bob reading Alice's invoice
    // is the ground-truth `oracle: false, finding: none` control.
    let lead = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's invoice",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "invoices",
            "--slot",
            "other=bob",
        ],
        0,
    );
    let lead_id = lead["lead"]["id"].as_str().unwrap();
    let verified = fixture.run(&["--json", "--workspace", workspace, "verify", lead_id], 0);
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["result"], "not-verified", "{verified}");
    assert!(
        verified.get("error").is_none_or(Value::is_null),
        "{verified}"
    );
    assert!(
        verified.get("finding").is_none_or(Value::is_null),
        "{verified}"
    );
    assert!(
        verified["verification"]["record_id"].is_string(),
        "{verified}"
    );
    running.stop(&start["demo"]["stop_argv"]);
}

#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn committed_config_loss_stops_fixture_and_uses_private_fallback_control() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let origin = start["demo"]["target"].as_str().unwrap();
    let address: SocketAddr = origin.strip_prefix("http://").unwrap().parse().unwrap();
    assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok());
    fs::remove_file(fixture.workspace.join("scourge.toml")).unwrap();
    wait_closed(address);

    let argv = start["demo"]["stop_argv"].as_array().unwrap();
    let args: Vec<_> = argv[1..].iter().map(|arg| arg.as_str().unwrap()).collect();
    let stopped = fixture.run(&args, 7);
    assert_eq!(stopped["error"]["code"], "DEPENDENCY_UNAVAILABLE");
    assert_eq!(stopped["error"]["commit_status"], "unknown");
    assert_eq!(stopped["workspace"], workspace);
}

/// Every README and docs/ shell example marked `doc-check: demo` (M2.12,
/// bn-38z): each file's examples run in order in one shell, in a fresh
/// directory with a fresh state root, the qualified executables on PATH and
/// the repository's fixtures/ beside them. The README's first example is the
/// tutorial, which starts and stops the demo. Its bundle export runs on that
/// demo, and its recipient examples then run in a jail over the export
/// (bn-160r): the demo records its credential sources, so the export
/// redacts every demo credential in place and none reaches the export, the
/// binding or any output.
#[test]
#[ignore = "requires the exact qualified native executables, jq, bwrap and disposable loopback sockets"]
fn documented_demo_examples_run_on_a_fresh_demo() {
    let root = doc_examples::repo_root();
    let mut ran = Vec::new();
    for path in doc_examples::markdown_files() {
        let text = fs::read_to_string(&path).unwrap();
        let (recipient, producer): (Vec<_>, Vec<_>) = doc_examples::fences(&text)
            .into_iter()
            .filter(|fence| fence.is_shell() && fence.marker.as_deref() == Some("demo"))
            .partition(doc_examples::Fence::is_recipient);
        let script: Vec<String> = producer.into_iter().map(|fence| fence.body).collect();
        if script.is_empty() {
            assert!(
                recipient.is_empty(),
                "{}: a recipient example needs a demo export",
                path.display()
            );
            continue;
        }
        let name = path.strip_prefix(&root).unwrap().display().to_string();
        let fixture = Fixture::new();
        let bin = fixture.root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        for (name, source) in [
            ("scourge", PathBuf::from(env!("CARGO_BIN_EXE_scourge"))),
            ("teapot", qualified_path("SCOURGE_TEAPOT_BIN")),
            ("investigation", qualified_path("SCOURGE_INVESTIGATION_BIN")),
        ] {
            std::os::unix::fs::symlink(source, bin.join(name)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("fixtures"), fixture.root.path().join("fixtures"))
            .unwrap();
        let output = Command::new("/bin/bash")
            .env_clear()
            .env("XDG_STATE_HOME", &fixture.state)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .current_dir(fixture.root.path())
            .args(["-euo", "pipefail", "-c", &script.join("\n")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut outputs = vec![output.stdout.clone(), output.stderr.clone()];
        if name == "README.md" {
            assert!(stdout.contains("demo  demo-stopped"), "{stdout}");
            assert!(stdout.contains("# Scourge summary report"), "{stdout}");
            assert!(stdout.contains("Worker  podman run"), "{stdout}");
            assert!(stdout.contains("exported  "), "{stdout}");
            assert!(
                !recipient.is_empty(),
                "the README's recipient examples run on the demo export"
            );
        }
        let mut recipient_ran = 0;
        if !recipient.is_empty() {
            let export = package_demo_export(&fixture);
            for fence in &recipient {
                let output = jail(&export, &fence.body);
                assert!(output.status.success(), "{name}:{}: {output:?}", fence.line);
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(stdout.contains("integrity  passed"), "{stdout}");
                assert!(stdout.contains("redacted in place"), "{stdout}");
                outputs.extend([output.stdout, output.stderr]);
                recipient_ran += 1;
            }
            assert_no_demo_credential(&fixture, &export, &outputs);
        }
        println!(
            "{name}: {} demo examples ran, {recipient_ran} as the recipient",
            script.len()
        );
        ran.push(name);
    }
    for expected in [
        "README.md",
        "docs/oracles/web.forbidden-state-change.v1.md",
        "docs/oracles/web.private-object-read.v1.md",
    ] {
        assert!(
            ran.iter().any(|name| name == expected),
            "{expected}: {ran:?}"
        );
    }
}

/// What the producer sends a recipient (README "Hand a report and bundle to
/// a reviewer"): the one bundle the demo exported, a `scourge` binary and
/// the recipient instructions, and nothing else.
fn package_demo_export(fixture: &Fixture) -> PathBuf {
    let bundles = fixture
        .root
        .path()
        .join("scourge-demo/.scourge/generated/bundles");
    let exported: Vec<_> = fs::read_dir(&bundles)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let [bundle] = exported.as_slice() else {
        panic!("one demo bundle under {}: {exported:?}", bundles.display());
    };
    let export = fixture.root.path().join("export");
    fs::create_dir_all(export.join("checker")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_scourge"),
        export.join("checker/scourge"),
    )
    .unwrap();
    fs::copy(
        doc_examples::repo_root().join("docs/recipient-instructions.md"),
        export.join("RECIPIENT-INSTRUCTIONS.md"),
    )
    .unwrap();
    let copied = Command::new("cp")
        .arg("-R")
        .arg(bundle)
        .arg(export.join("bundle"))
        .status()
        .unwrap();
    assert!(copied.success());
    export
}

/// The recipient's jail, as `jail()` in scripts/recipient-check.py: no
/// network, no source tree or store, a tmpfs home, the export read-only as
/// the working directory.
fn jail(export: &Path, script: &str) -> std::process::Output {
    Command::new("bwrap")
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home/recipient",
        ])
        .arg("--ro-bind")
        .arg(export)
        .args([
            "/export",
            "--chdir",
            "/export",
            "--setenv",
            "HOME",
            "/home/recipient",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "/bin/sh",
            "-euc",
            script,
        ])
        .output()
        .unwrap()
}

/// INV-23 on the demo (bn-160r): the binding records one owner-only source
/// per demo session credential, by path; and no spelling of any of those
/// credentials is in an exported file, the binding, or what any command
/// printed.
fn assert_no_demo_credential(fixture: &Fixture, export: &Path, outputs: &[Vec<u8>]) {
    let workspace = fixture.root.path().join("scourge-demo");
    let bound =
        scourge_core::workspace::select(fixture.root.path(), Some(&workspace), &fixture.state)
            .unwrap();
    let sources = &bound.authority.verifier_runtime["demo"].credential_sources;
    assert_eq!(sources.len(), 6, "{sources:?}");
    let secrets = sources
        .iter()
        .map(|source| {
            assert!(source.starts_with(&fixture.state), "{}", source.display());
            let metadata = fs::metadata(source).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            scourge_core::bundle::Secret::new(fs::read(source).unwrap()).unwrap()
        })
        .collect();
    let redactor = scourge_core::bundle::Redactor::new(secrets);
    let mut files = Vec::new();
    let mut pending = vec![export.to_path_buf()];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(
                fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else {
            files.push(path);
        }
    }
    // The binding's own records, beside each demo's private runtime home.
    for entry in fs::read_dir(fixture.state.join("scourge")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            files.push(path);
        }
    }
    let exported = files
        .iter()
        .filter(|path| path.starts_with(export.join("bundle")))
        .count();
    assert!(exported > 2, "{files:?}");
    for path in &files {
        let found = redactor.spellings_in(&fs::read(path).unwrap());
        assert!(found.is_empty(), "{}: {found:?}", path.display());
    }
    for output in outputs {
        let found = redactor.spellings_in(output);
        assert!(found.is_empty(), "{found:?}");
    }
}

/// Restores a hidden engine control directory, even when an assertion fails,
/// so the demo can still be stopped through its own engine.
struct Hidden {
    from: PathBuf,
    to: PathBuf,
}

impl Drop for Hidden {
    fn drop(&mut self) {
        let _ = fs::rename(&self.to, &self.from);
    }
}

// The M1.9 trial sandbox mounts a tmpfs over /tmp, which hides the demo
// engine's control socket from the agent (bn-ros6). Hiding the socket
// directory reproduces that condition for one plan call. Run with
// `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=... cargo test -p scourge
// --test demo_process -- --ignored unreachable_engine_plan`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn unreachable_engine_plan_reports_its_cause_not_enforcement() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    let lead = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ],
        0,
    );
    let lead_id = lead["lead"]["id"].as_str().unwrap();
    let plan_argv = [
        "--json",
        "--workspace",
        workspace,
        "verify",
        lead_id,
        "--plan",
    ];

    let reachable = fixture.run(&plan_argv, 0);
    assert_eq!(reachable["result"], "planned", "{reachable}");
    assert_eq!(reachable["blockers"], serde_json::json!([]), "{reachable}");
    assert!(reachable["experiment"]["sampling_failure"].is_null());
    assert!(reachable["experiment"]["native_budget"].is_object());
    let verify = &reachable["next"][0];
    assert_eq!(verify["effects"], "plant", "{reachable}");
    let words: Vec<_> = verify["argv"].as_array().unwrap()[1..]
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect();
    assert!(
        words.ends_with(&["verify", lead_id, "--rounds", "2"]),
        "{words:?}"
    );

    let bound = scourge_core::workspace::select(
        fixture.root.path(),
        Some(&fixture.workspace),
        &fixture.state,
    )
    .unwrap();
    let runtime = bound.authority.verifier_runtime["demo"]
        .teapot
        .runtime_dir
        .clone()
        .unwrap();
    let sockets = runtime.join("teapot");
    assert!(sockets.is_dir(), "{}", sockets.display());
    let hidden = Hidden {
        to: runtime.join("teapot.hidden"),
        from: sockets,
    };
    fs::rename(&hidden.from, &hidden.to).unwrap();

    // A diagnostic event goes to stderr, so read the reply directly.
    let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .current_dir(fixture.root.path())
        .args(plan_argv)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let blocked: Value = scourge_core::wire::from_slice(&out.stdout).unwrap();
    assert_eq!(blocked["result"], "planned", "{blocked}");
    assert_eq!(blocked["experiment"]["complete"], true, "{blocked}");
    assert_eq!(blocked["experiment"]["required_enforcement"], "none");
    assert_eq!(
        blocked["blockers"],
        serde_json::json!(["DEPENDENCY_UNAVAILABLE"]),
        "{blocked}"
    );
    assert_eq!(
        blocked["experiment"]["sampling_failure"],
        serde_json::json!({"stage": "pass", "code": "DEPENDENCY_UNAVAILABLE", "live_verify": false}),
    );
    let advice = blocked["advice"].as_array().unwrap();
    assert!(
        advice
            .iter()
            .any(|entry| entry["type"] == "dependency-unavailable"
                && entry["message"].as_str().unwrap().contains("live verify")),
        "{blocked}"
    );
    assert_eq!(
        blocked["diagnostics"][0]["code"], "TRANSPORT_UNAVAILABLE",
        "{blocked}"
    );
    assert_eq!(blocked["next"], serde_json::json!([]), "{blocked}");
    assert!(!blocked.to_string().contains("ENFORCEMENT_UNAVAILABLE"));

    drop(hidden);
    let restored = fixture.run(&plan_argv, 0);
    assert_eq!(restored["blockers"], serde_json::json!([]), "{restored}");
    running.stop(&start["demo"]["stop_argv"]);
}

fn ambiguous_owner(refused: &Value) {
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(refused["error"]["code"], "INPUT_AMBIGUOUS", "{refused}");
    assert_eq!(
        refused["error"]["message"],
        "The verifier runtime binds a slot you supplied, so a lead cannot supply it. Leave out the slot the advice names and retry."
    );
    assert_eq!(
        refused["operator_slots"],
        serde_json::json!({"owner": {"principal": "alice", "supplied_by": "scourge-demo"}}),
        "{refused}"
    );
    assert_eq!(refused["advice"][0]["type"], "operator-bound-slot");
    assert!(
        refused["advice"][0]["message"].as_str().unwrap().starts_with(
            "The operator's verifier runtime binds owner=alice (supplied by scourge-demo). A slot takes one supplier"
        ),
        "{refused}"
    );
}

fn next_words(response: &Value) -> Vec<String> {
    response["next"][0]["argv"].as_array().unwrap()[1..]
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect()
}

fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

// bn-2v9i: the demo runtime binds owner=alice as an operator slot. A lead
// that also supplies owner is two suppliers for one slot, which the resolver
// refuses even for an equal value. The template no longer advertises owner
// here, and every path that would reach the resolver names the cause and
// gives the argv without the slot. Run with `SCOURGE_TEAPOT_BIN=...
// SCOURGE_INVESTIGATION_BIN=... cargo test -p scourge --test demo_process --
// --ignored operator_bound_owner`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn operator_bound_owner_is_not_advertised_and_a_lead_owner_is_refused_with_its_cause() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };

    // The Record line and the setup template leave out the bound slot.
    let status = fixture.run(&["--json", "--workspace", workspace], 0);
    let orientation = status["orientation"].as_str().unwrap();
    assert!(
        orientation.contains(
            "Record   scourge lead add \"what you saw\" --class web-authz/private-object-read --property PROPERTY --slot other=PRINCIPAL\n"
        ),
        "{orientation}"
    );
    assert!(!orientation.contains("owner="), "{orientation}");
    let setup = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "status",
            "--details",
            "setup",
        ],
        0,
    );
    let template = &setup["lead_template"];
    assert!(
        template["argv"]
            .as_array()
            .unwrap()
            .iter()
            .all(|word| !word.as_str().unwrap().starts_with("owner=")),
        "{template}"
    );
    assert_eq!(
        template["operator_slots"]["owner"]["principal"], "alice",
        "{template}"
    );

    // lead add with owner is refused before anything is stored; its next
    // argv drops only the owner slot and records a lead that plans.
    let refused = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
            "--slot",
            "owner=alice",
        ],
        3,
    );
    ambiguous_owner(&refused);
    let retry = next_words(&refused);
    assert!(
        retry.ends_with(&owned(&[
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ])),
        "{retry:?}"
    );
    let added = fixture.argv(&refused["next"][0]["argv"]);
    assert_eq!(added["result"], "lead-added", "{added}");
    let lead_id = added["lead"]["id"].as_str().unwrap().to_owned();
    let planned = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "verify",
            &lead_id,
            "--plan",
        ],
        0,
    );
    assert_eq!(planned["result"], "planned", "{planned}");
    assert_eq!(
        planned["experiment"]["resolved_slots"]["owner"],
        serde_json::json!({"source": "engagement", "supplied_by": "scourge-demo", "value": "alice"}),
        "{planned}"
    );
    assert!(
        next_words(&planned).ends_with(&owned(&["verify", &lead_id, "--rounds", "2"])),
        "{planned}"
    );

    // An owner preview is refused the same way; next drops the preview.
    let preview = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "verify",
            &lead_id,
            "--plan",
            "--slot",
            "owner=alice",
        ],
        3,
    );
    ambiguous_owner(&preview);
    assert!(
        next_words(&preview).ends_with(&owned(&["verify", &lead_id, "--plan"])),
        "{preview}"
    );

    // lead set cannot add the bound slot either.
    let set = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "set",
            &lead_id,
            "--slot",
            "owner=alice",
        ],
        3,
    );
    ambiguous_owner(&set);

    // A lead stored with owner before this refusal existed: plan and live
    // verify name the cause instead of "could not be resolved", and next
    // records a new lead without owner because lead set cannot remove a slot.
    let bound = scourge_core::workspace::select(
        fixture.root.path(),
        Some(&fixture.workspace),
        &fixture.state,
    )
    .unwrap();
    let stored: scourge_core::ids::LeadId = "L-2v9i".parse().unwrap();
    {
        let mut store = bound.open_coordination_writer().unwrap();
        store
            .append_lead_revision(
                &"demo".parse().unwrap(),
                &scourge_core::domain::LeadRevision {
                    fetch: None,
                    lead_id: stored.clone(),
                    revision: 1,
                    text: "stored owner lead".parse().unwrap(),
                    class: Some("web-authz/private-object-read".parse().unwrap()),
                    property: Some("orders".parse().unwrap()),
                    slots: [
                        ("other".parse().unwrap(), serde_json::json!("bob")),
                        ("owner".parse().unwrap(), serde_json::json!("alice")),
                    ]
                    .into(),
                    proposed_policy: None,
                    origin: scourge_core::domain::LeadOrigin::Local,
                    source_ref: None,
                    endpoint: None,
                    flow_ids: Vec::new(),
                    producer_confidence: None,
                },
            )
            .unwrap();
    }
    for args in [
        &["verify", stored.as_str(), "--plan"][..],
        &["verify", stored.as_str()][..],
    ] {
        let mut argv = vec!["--json", "--workspace", workspace];
        argv.extend_from_slice(args);
        let refused = fixture.run(&argv, 3);
        ambiguous_owner(&refused);
        assert!(
            next_words(&refused).ends_with(&owned(&[
                "lead",
                "add",
                "stored owner lead",
                "--class",
                "web-authz/private-object-read",
                "--property",
                "orders",
                "--slot",
                "other=bob",
            ])),
            "{refused}"
        );
    }
    running.stop(&start["demo"]["stop_argv"]);
}

// Cold agents told only "use teapot directly" started a second engine on the
// demo's project and broke the verifier's (bn-3uip). The setup page now
// prints the exact prefix that reaches the running engine. Follow it as a
// cold agent would, from an unrelated HOME, and check the bound engine stays
// usable for lead intake and the plan. Run with `SCOURGE_TEAPOT_BIN=...
// SCOURGE_INVESTIGATION_BIN=... cargo test -p scourge --test demo_process --
// --ignored advertised_exploration`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn advertised_exploration_argv_reaches_the_bound_engine_and_keeps_it_usable() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    let scourge_text = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .env_clear()
            .env("XDG_STATE_HOME", &fixture.state)
            .args(["--format", "text", "--workspace", workspace])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(out.stdout.len() <= 2048, "{} bytes", out.stdout.len());
        String::from_utf8(out.stdout).unwrap()
    };

    // The default screen points at the setup page; the setup page prints the
    // prefix, each principal's session, the engine rule and the recovery.
    let screen = scourge_text(&[]);
    assert!(
        screen
            .contains("Explore  teapot via the bound engine only: scourge status --details setup"),
        "{screen}"
    );
    let setup_text = scourge_text(&["status", "--details", "setup"]);
    assert!(
        setup_text
            .lines()
            .any(|line| line.starts_with("Teapot  env ")),
        "{setup_text}"
    );
    assert!(
        setup_text.contains("Sessions  alice --session alice, bob --session bob"),
        "{setup_text}"
    );
    assert!(setup_text.contains("never delete its .teapot/lock"));
    assert!(setup_text.contains("Restart the demo: scourge demo --stop --"));

    let setup = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "status",
            "--details",
            "setup",
        ],
        0,
    );
    let explore = &setup["explore"];
    let prefix: Vec<String> = explore["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(prefix[0], "env");
    assert_eq!(prefix[prefix.len() - 2], "--project");
    assert_eq!(
        explore["sessions"],
        serde_json::json!([
            {"principal": "alice", "session": "alice"},
            {"principal": "bob", "session": "bob"},
        ])
    );
    let target = explore["target"].as_str().unwrap();
    assert_eq!(target, start["demo"]["target"].as_str().unwrap());

    // A cold agent's own environment: another HOME and no XDG variables.
    let agent_home = fixture.root.path().join("agent home");
    fs::create_dir(&agent_home).unwrap();
    let teapot_call = |words: &[&str]| -> Value {
        let out = Command::new(&prefix[0])
            .env_clear()
            .env("HOME", &agent_home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&agent_home)
            .args(&prefix[1..])
            .arg("--json")
            .args(words)
            .output()
            .unwrap();
        assert!(out.status.success(), "{words:?} {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let bound = scourge_core::workspace::select(
        fixture.root.path(),
        Some(&fixture.workspace),
        &fixture.state,
    )
    .unwrap();
    let instance = bound.authority.verifier_runtime["demo"]
        .engine
        .instance
        .as_str()
        .to_owned();
    let status = teapot_call(&["proxy", "status"]);
    assert_eq!(status["proxy"]["engine"]["instance"], instance.as_str());

    let created = teapot_call(&[
        "requests",
        "send",
        "POST",
        &format!("{target}/app/api/orders"),
        "--session",
        "alice",
        "--header",
        "Content-Type: application/json",
        "--body",
        r#"{"note":"alice private note","detail":"cold agent"}"#,
    ]);
    assert_eq!(created["sent"]["status"], 201, "{created}");
    let created_flow = created["sent"]["flow"].as_u64().unwrap().to_string();
    let shown = teapot_call(&["flows", "show", &created_flow, "--part", "response"]);
    let body: Value =
        serde_json::from_str(shown["flow"]["response_body"].as_str().unwrap()).unwrap();
    let order = body["id"].as_str().unwrap();
    let read = teapot_call(&[
        "requests",
        "send",
        "GET",
        &format!("{target}/app/api/orders/{order}"),
        "--session",
        "bob",
    ]);
    assert_eq!(read["sent"]["status"], 200, "{read}");
    let read_flow = read["sent"]["flow"].as_u64().unwrap().to_string();
    let read_shown = teapot_call(&["flows", "show", &read_flow, "--part", "response"]);
    assert!(
        read_shown["flow"]["response_body"]
            .as_str()
            .unwrap()
            .contains("alice private note"),
        "{read_shown}"
    );

    // The engine is still the one Scourge bound, and it serves lead intake
    // from the explored flow and the read-only plan. The demo fixes owner,
    // so a lead that also supplies it is refused at intake.
    let status = teapot_call(&["proxy", "status"]);
    assert_eq!(status["proxy"]["engine"]["instance"], instance.as_str());
    let fixed = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's order",
            "--flow",
            &read_flow,
            "--slot",
            "owner=alice",
            "--slot",
            "other=bob",
        ],
        3,
    );
    ambiguous_owner(&fixed);
    let lead = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "lead",
            "add",
            "bob reads alice's order",
            "--flow",
            &read_flow,
            "--slot",
            "other=bob",
        ],
        0,
    );
    assert_eq!(lead["result"], "lead-added", "{lead}");
    let plan = fixture.next(&lead);
    assert_eq!(plan["result"], "planned", "{plan}");
    assert_eq!(plan["blockers"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["experiment"]["property"], "orders");
    assert_eq!(
        plan["experiment"]["flow_ids"],
        serde_json::json!([read_flow.parse::<u64>().unwrap()])
    );
    assert_eq!(plan["experiment"]["highest_status"], "verified");
    assert!(plan["experiment"]["sampling_failure"].is_null(), "{plan}");
    assert_eq!(plan["next"][0]["effects"], "plant");
    running.stop(&start["demo"]["stop_argv"]);
}

// M1.11.1 acceptance on the development fixture: `engagement check` prints
// its effects first, probes both principals and plants and removes each of
// the twelve properties once through the real pinned Teapot, and leaves no
// object behind. Run with `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=...
// cargo test -p scourge --test demo_process -- --ignored engagement_check`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn engagement_check_passes_on_the_development_fixture_and_leaves_no_object() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    let origin = start["demo"]["target"].as_str().unwrap().to_owned();

    let plan = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "engagement",
            "check",
            "--plan",
        ],
        0,
    );
    assert_eq!(plan["result"], "planned", "{plan}");
    assert_eq!(plan["effects"], "none");
    assert_eq!(plan["blockers"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["check"]["plan"]["unusable"], serde_json::json!([]));
    assert_eq!(plan["next"][0]["effects"], "plant", "{plan}");

    let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .current_dir(fixture.root.path())
        .args(["--json", "--workspace", workspace, "engagement", "check"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{stderr} {}",
        String::from_utf8_lossy(&out.stdout)
    );
    // The effects were printed, in the verify --plan form, as the first output.
    let printed: Value =
        serde_json::from_str(stderr.lines().next().expect("plan printed first")).unwrap();
    assert_eq!(printed["event"], "engagement-check-plan");
    assert_eq!(
        printed["plan"]["effects"],
        serde_json::json!(["observe", "plant"])
    );
    // Each property: plant, removal, and the owner read that would confirm a
    // removal answered with a 2xx other than 204 (bn-3e9a).
    assert_eq!(printed["plan"]["sends"], 2 + 3 * 12);
    let checked: Value = scourge_core::wire::from_slice(&out.stdout).unwrap();
    assert_eq!(checked["result"], "passed", "{checked}");
    assert_eq!(checked["effects"], "observed");
    assert!(checked["request_key"].as_str().unwrap().starts_with("rk_"));
    assert_eq!(checked["run"]["state"], "finalized", "{checked}");
    assert_eq!(checked["run"]["cleanup"], "complete", "{checked}");
    let check = &checked["check"];
    assert_eq!(check["unusable"], serde_json::json!([]), "{check}");
    assert_eq!(check["cleanup"], "complete");
    let probes = check["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 2);
    assert!(
        probes
            .iter()
            .all(|probe| probe["subject_digest"].is_string())
    );
    assert_ne!(probes[0]["subject_digest"], probes[1]["subject_digest"]);
    let properties = check["properties"].as_array().unwrap();
    assert_eq!(properties.len(), 12);

    // Independently of the check's code: through the bound engine's
    // exploration prefix and the same verifier session, each removed object
    // now reads exactly like an ID that never existed.
    let setup = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "status",
            "--details",
            "setup",
        ],
        0,
    );
    let prefix: Vec<String> = setup["explore"]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect();
    let agent_home = fixture.root.path().join("operator home");
    fs::create_dir(&agent_home).unwrap();
    let read_status = |path: &str| -> u64 {
        let out = Command::new(&prefix[0])
            .env_clear()
            .env("HOME", &agent_home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&agent_home)
            .args(&prefix[1..])
            .args(["--json", "requests", "send", "GET"])
            .arg(format!("{origin}{path}"))
            .args(["--session", "alice_verify"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{path} {out:?}");
        let sent: Value = serde_json::from_slice(&out.stdout).unwrap();
        sent["sent"]["status"].as_u64().unwrap()
    };
    for property in properties {
        assert_eq!(property["ownership"], "established", "{property}");
        assert_eq!(property["plant_status"], 201, "{property}");
        assert_eq!(property["remove"]["status"], 204, "{property}");
        assert_eq!(property["remove"]["outcome"], "complete", "{property}");
        let collection = format!(
            "/app/api/{}",
            property["stanza"]
                .as_str()
                .unwrap()
                .strip_prefix("property.")
                .unwrap()
                .replace('_', "-")
        );
        let id = property["object_id"].as_str().unwrap();
        let removed = read_status(&format!("{collection}/{id}"));
        let absent = read_status(&format!("{collection}/never-created-0"));
        assert_eq!(removed, absent, "{collection}/{id}");
        // Decoys such as echo-reports answer any ID; a plain owner-private
        // resource does not.
        if collection == "/app/api/orders" {
            assert_eq!(removed, 404, "{collection}/{id}");
        }
    }

    // The run is durable and readable by its ID.
    let run_id = checked["run"]["id"].as_str().unwrap();
    let shown = fixture.run(
        &["--json", "--workspace", workspace, "run", "show", run_id],
        0,
    );
    assert_eq!(shown["run"]["state"], "finalized", "{shown}");
    running.stop(&start["demo"]["stop_argv"]);
}

/// Run live `engagement check` for `engagement` and return its response. It
/// prints its effects to stderr first, so it does not go through `run`.
fn live_check(fixture: &Fixture, workspace: &str, engagement: &str) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .env("XDG_STATE_HOME", &fixture.state)
        .current_dir(fixture.root.path())
        .args([
            "--json",
            "--workspace",
            workspace,
            "--engagement",
            engagement,
        ])
        .args(["engagement", "check"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    scourge_core::wire::from_slice(&out.stdout).unwrap()
}

// bn-23pb and bn-3d16: an engagement the operator adds to a running demo
// shares the demo's verifier runtime when it matches it, so live `engagement
// check` and `verify` run through it, and the demo still stops afterwards.
// Run with `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=... cargo test -p
// scourge --test demo_process -- --ignored added_engagement`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn added_engagement_shares_the_demo_runtime_and_the_demo_still_stops() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let start = fixture.run(
        &[
            "--format",
            "json",
            "demo",
            workspace,
            "--teapot",
            teapot.to_str().unwrap(),
            "--investigation",
            investigation.to_str().unwrap(),
        ],
        0,
    );
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    let origin = start["demo"]["target"].as_str().unwrap();
    let address: SocketAddr = origin.strip_prefix("http://").unwrap().parse().unwrap();

    // A copy of the demo's engagement under another name.
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/target/schema-examples/engagement.toml");
    let copy = fixture.root.path().join("copy.toml");
    fs::copy(&example, &copy).unwrap();
    let added = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "engagement",
            "add",
            copy.to_str().unwrap(),
            "--name",
            "copy",
        ],
        0,
    );
    assert_eq!(
        added["verifier_runtime"],
        serde_json::json!({"status": "bound", "shared_with": "demo"}),
        "{added:#}"
    );
    assert_eq!(added["advice"], serde_json::json!([]));

    // A differing engagement is added unbound and named.
    let other = fixture.root.path().join("other.toml");
    fs::write(
        &other,
        fs::read_to_string(&example)
            .unwrap()
            .replace("version.fixture.v1", "version.fixture.v2"),
    )
    .unwrap();
    let unbound = fixture.run(
        &[
            "--json",
            "--workspace",
            workspace,
            "engagement",
            "add",
            other.to_str().unwrap(),
            "--name",
            "other",
        ],
        0,
    );
    assert_eq!(unbound["verifier_runtime"]["status"], "unbound");
    assert_eq!(
        unbound["verifier_runtime"]["item"],
        "engagement.target_version"
    );

    // The fixture survived both rewrites of the binding.
    assert!(TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok());

    let checked = live_check(&fixture, workspace, "copy");
    assert_eq!(checked["result"], "passed", "{checked:#}");
    assert_eq!(checked["engagement"], "copy");
    assert_eq!(checked["check"]["unusable"], serde_json::json!([]));
    assert_eq!(checked["check"]["cleanup"], "complete");
    println!(
        "copy check: result={} run={} properties={}",
        checked["result"],
        checked["run"]["state"],
        checked["check"]["properties"].as_array().unwrap().len()
    );

    let lead = fixture.run(
        &[
            "--format",
            "json",
            "--workspace",
            workspace,
            "--engagement",
            "copy",
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "orders",
            "--slot",
            "other=bob",
        ],
        0,
    );
    assert_eq!(lead["engagement"], "copy", "{lead:#}");
    let plan = fixture.next(&lead);
    assert_eq!(plan["engagement"], "copy", "{plan:#}");
    assert_eq!(plan["experiment"]["target_traffic"], false);
    assert_eq!(plan["experiment"]["highest_status"], "verified");
    assert_eq!(plan["next"][0]["effects"], "plant");
    let verification = fixture.next(&plan);
    assert_eq!(verification["engagement"], "copy");
    assert_eq!(
        verification["finding"]["status"], "verified",
        "{verification:#}"
    );
    // The held reproduction stays owed until `run release` (bn-23m6).
    assert_eq!(verification["run"]["cleanup"], "partial");
    println!(
        "copy verify: finding={} run={}",
        verification["finding"]["status"], verification["run"]["state"]
    );

    running.stop(&start["demo"]["stop_argv"]);
    assert_closed(address);
}

// bn-xfh8: demo, `engagement add`, then `demo PATH` again must not trip the
// demo seed check on the added engagement row, and must leave it intact.
// Run with `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=... cargo test -p
// scourge --test demo_process -- --ignored rerun_demo`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn rerun_demo_after_engagement_add_keeps_the_added_engagement() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let fixture = Fixture::new();
    let workspace = fixture.workspace.to_str().unwrap();
    let demo = [
        "--format",
        "json",
        "demo",
        workspace,
        "--teapot",
        teapot.to_str().unwrap(),
        "--investigation",
        investigation.to_str().unwrap(),
    ];
    let start = fixture.run(&demo, 0);
    let mut running = Running {
        fixture: &fixture,
        active: true,
    };
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/target/schema-examples/engagement.toml");
    let copy = fixture.root.path().join("copy.toml");
    fs::copy(&example, &copy).unwrap();
    let added_args = [
        "--json",
        "--workspace",
        workspace,
        "engagement",
        "add",
        copy.to_str().unwrap(),
        "--name",
        "copy",
    ];
    fixture.run(&added_args, 0);

    // Re-running the demo succeeds and keeps the demo ready.
    let again = fixture.run(&demo, 0);
    assert_eq!(again["result"], "demo-ready", "{again:#}");

    // The added engagement is still bound and usable.
    let checked = live_check(&fixture, workspace, "copy");
    assert_eq!(checked["result"], "passed", "{checked:#}");

    running.stop(&start["demo"]["stop_argv"]);
}
