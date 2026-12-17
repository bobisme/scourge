use scourge_core::{
    canonical::Sha256Digest,
    domain::{LeadOrigin, LeadRevision, Run},
    request::Invocation,
    store::{RequestScope, Store},
    wire::{self, CommitStatus, Effect, ErrorCode, ResponseV1},
};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

#[path = "fixtures/historical_run.rs"]
mod historical_run;
#[path = "support/transport.rs"]
mod transport;

const E: &[u8] = include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
fn run(cwd: &Path, state: &Path, args: &[&str]) -> Output {
    run_with_home(cwd, state, args, cwd)
}
fn run_with_home(cwd: &Path, state: &Path, args: &[&str], home: &Path) -> Output {
    bounded(
        Command::new(transport::scourge())
            .current_dir(cwd)
            .env("XDG_STATE_HOME", state)
            .env("HOME", home)
            .env_remove("FORMAT")
            .args(args),
    )
}
/// Run the CLI and fail on a hang. The limit catches a CLI that never exits,
/// not a slow one: under a loaded machine an ordinary call can take several
/// seconds (bn-2ogh). Output is drained while the child runs, so a long
/// answer cannot fill a pipe and stall it.
fn bounded(command: &mut Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut pipe: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            bytes
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let until = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= until {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("CLI did not exit within 60 s");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}
fn json(out: Output, code: i32) -> ResponseV1 {
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    wire::from_slice(&out.stdout).unwrap()
}

#[test]
fn optional_guide_preserves_owned_and_user_bytes_across_retries() {
    const DIGEST: &str = "38942b2d2fc934381f3c7633c7d236e35143da0dc6644812e5edc8d746bc1710";
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let declaration = t.path().join("orders-api.toml");
    let root = t.path().join("work");
    let guide = root.join("AGENTS.md");
    fs::write(&declaration, E).unwrap();
    let init = [
        "--json",
        "init",
        root.to_str().unwrap(),
        "--engagement",
        declaration.to_str().unwrap(),
    ];
    let with_guide = [init.as_slice(), &["--managed-guide"]].concat();

    assert!(json(run(t.path(), &state, &init), 0).ok);
    assert!(!guide.exists());
    let installed = json(run(t.path(), &state, &with_guide), 0);
    assert_eq!(
        installed.extensions["managed_guide"],
        serde_json::json!({ "status": "installed", "sha256": DIGEST }),
    );
    let created = fs::read(&guide).unwrap();
    let text = std::str::from_utf8(&created).unwrap();
    let mut lines = text.splitn(3, '\n');
    assert_eq!(lines.next().unwrap(), "<!-- scourge:managed-start -->");
    assert_eq!(
        lines.next().unwrap(),
        format!("<!-- scourge:managed-sha256 {DIGEST} -->")
    );
    let body = lines
        .next()
        .unwrap()
        .strip_suffix("<!-- scourge:managed-end -->\n")
        .unwrap();
    assert_eq!(Sha256Digest::of(body.as_bytes()).as_str(), DIGEST);

    let user_before = b"# Local notes\r\n\r\n<!-- edict:managed-start -->\r\nEdict text\r\n<!-- edict:managed-end -->\r\n<!-- investigation:managed-start -->\nInvestigation text\n<!-- investigation:managed-end -->\nUser text \xff";
    fs::write(&guide, user_before).unwrap();
    let installed = json(run(t.path(), &state, &with_guide), 0);
    assert_eq!(installed.extensions["managed_guide"]["status"], "installed");
    let user_after = b"\nUser footer without a newline";
    let appended = [user_before.as_slice(), b"\n\n", &created].concat();
    assert_eq!(fs::read(&guide).unwrap(), appended);
    let combined = [appended.as_slice(), user_after.as_slice()].concat();
    fs::write(&guide, &combined).unwrap();

    let repeat = json(run(t.path(), &state, &with_guide), 0);
    assert_eq!(
        repeat.extensions["managed_guide"],
        serde_json::json!({ "status": "unchanged", "sha256": DIGEST }),
    );
    assert_eq!(fs::read(&guide).unwrap(), combined);

    let altered = text.replace("next step", "edited step");
    let rehashed = altered.replace(
        DIGEST,
        Sha256Digest::of(body.replace("next step", "edited step").as_bytes()).as_str(),
    );
    let edited_digest = text.replace(DIGEST, &"0".repeat(64));
    let duplicate = format!("{text}{text}");
    let wrapped = format!("    {text}");
    let missing_close = text.strip_suffix("<!-- scourge:managed-end -->\n").unwrap();
    let reversed = format!("<!-- scourge:managed-end -->\n{text}");
    for (block, status) in [
        (altered.as_str(), "edited"),
        (rehashed.as_str(), "edited"),
        (edited_digest.as_str(), "edited"),
        (duplicate.as_str(), "ambiguous"),
        (wrapped.as_str(), "ambiguous"),
        (missing_close, "ambiguous"),
        (reversed.as_str(), "ambiguous"),
    ] {
        let bytes = [
            user_before.as_slice(),
            b"\n\n",
            block.as_bytes(),
            user_after.as_slice(),
        ]
        .concat();
        fs::write(&guide, &bytes).unwrap();
        let refused = run(t.path(), &state, &with_guide);
        let refused = json(refused, ErrorCode::IntegrityFailure.exit_code().into());
        let error = refused.error.unwrap();
        assert_eq!(error.code, ErrorCode::IntegrityFailure);
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert_eq!(refused.extensions["managed_guide"]["status"], status);
        assert_eq!(fs::read(&guide).unwrap(), bytes);
        let bound = json(run(&root, &state, &["--json", "status"]), 0);
        assert_eq!(bound.result.unwrap().as_str(), "bound");
    }
    fs::write(&guide, &combined).unwrap();
    assert!(json(run(t.path(), &state, &with_guide), 0).ok);
    assert_eq!(fs::read(&guide).unwrap(), combined);
}

#[test]
fn guide_short_write_never_changes_existing_file_and_identical_retry_installs() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("work");
    fs::create_dir(&root).unwrap();
    let declaration = t.path().join("orders-api.toml");
    fs::write(&declaration, E).unwrap();
    let guide = root.join("AGENTS.md");
    let original = vec![b'x'; 129 * 1024 - 48];
    fs::write(&guide, &original).unwrap();
    fs::set_permissions(&guide, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(&guide).unwrap();
    let init = [
        "--json",
        "init",
        root.to_str().unwrap(),
        "--engagement",
        declaration.to_str().unwrap(),
    ];
    assert!(json(run(t.path(), &state, &init), 0).ok);
    let args = [init.as_slice(), &["--managed-guide"]].concat();

    // The 129 KiB limit allows 48 bytes of the new guide in the staged image.
    // Ignore SIGXFSZ so the following write reports a typed I/O error.
    let limited = bounded(
        Command::new("/bin/bash")
            .env_clear()
            .env("XDG_STATE_HOME", &state)
            .current_dir(t.path())
            .args([
                "-c",
                "ulimit -f 129 || exit 125\ntrap '' XFSZ\nexec \"$@\"",
                "limited-init",
            ])
            .arg(transport::scourge())
            .args(&args),
    );
    let refused = json(limited, ErrorCode::DependencyUnavailable.exit_code().into());
    assert_eq!(refused.extensions["managed_guide"]["status"], "io-error");
    assert_eq!(
        refused.error.unwrap().commit_status,
        CommitStatus::Committed
    );
    assert_eq!(fs::read(&guide).unwrap(), original);
    assert_eq!(fs::metadata(&guide).unwrap().ino(), before.ino());
    assert!(fs::read_dir(&root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".scourge-guide-")
    }));

    let installed = json(run(t.path(), &state, &args), 0);
    assert_eq!(installed.extensions["managed_guide"]["status"], "installed");
    let updated = fs::read(&guide).unwrap();
    assert_eq!(&updated[..original.len()], original);
    assert!(updated[original.len()..].starts_with(b"\n\n<!-- scourge:managed-start -->\n"));
    let after = fs::metadata(&guide).unwrap();
    assert_eq!(
        (after.mode(), after.uid(), after.gid()),
        (before.mode(), before.uid(), before.gid())
    );
    let repeat = json(run(t.path(), &state, &args), 0);
    assert_eq!(repeat.extensions["managed_guide"]["status"], "unchanged");
    assert_eq!(fs::read(&guide).unwrap(), updated);
}

#[test]
fn guide_rejects_redirected_paths_after_committing_the_binding() {
    use std::os::unix::fs::symlink;

    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("work");
    fs::create_dir(&root).unwrap();
    let declaration = t.path().join("orders-api.toml");
    fs::write(&declaration, E).unwrap();
    let foreign = t.path().join("foreign.md");
    fs::write(&foreign, b"foreign").unwrap();
    let guide = root.join("AGENTS.md");
    let args = [
        "--json",
        "init",
        root.to_str().unwrap(),
        "--engagement",
        declaration.to_str().unwrap(),
        "--managed-guide",
    ];
    symlink(&foreign, &guide).unwrap();
    for link in [true, false] {
        let refused = json(
            run(t.path(), &state, &args),
            ErrorCode::IntegrityFailure.exit_code().into(),
        );
        assert_eq!(refused.extensions["managed_guide"]["status"], "unsafe-path");
        assert_eq!(
            refused.error.unwrap().commit_status,
            CommitStatus::Committed
        );
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
        fs::remove_file(&guide).unwrap();
        if link {
            fs::hard_link(&foreign, &guide).unwrap();
        }
    }
    assert!(json(run(t.path(), &state, &args), 0).ok);
    assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
}

#[test]
fn generated_help_examples_run_against_passive_local_rows() {
    use std::collections::BTreeSet;

    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("work");
    fs::create_dir(&state).unwrap();
    let engagement = "demo".parse().unwrap();
    scourge_core::workspace::init(&root, &state, "demo", E, Default::default()).unwrap();
    let db = root.join(".scourge/state.sqlite3");
    let mut store = Store::open(&db).unwrap();
    store
        .append_lead_revision(
            &engagement,
            &LeadRevision {
                fetch: None,
                lead_id: "L-1".parse().unwrap(),
                revision: 1,
                text: "Example lead".parse().unwrap(),
                class: None,
                property: None,
                slots: Default::default(),
                proposed_policy: None,
                origin: LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            },
        )
        .unwrap();
    let mut record = Run::declare(engagement, Sha256Digest::of(b"example experiment"));
    record.id = "R-4".parse().unwrap();
    historical_run::seed(&db, &record);
    let configuration = fs::read_to_string(root.join("scourge.toml")).unwrap();
    let workspace_id = configuration
        .lines()
        .find_map(|line| {
            line.strip_prefix("workspace_id = \"")
                .and_then(|value| value.strip_suffix('"'))
        })
        .unwrap();
    let scope = RequestScope::new(
        "demo".parse().unwrap(),
        format!("workspace:{workspace_id}").parse().unwrap(),
    );
    let input = Invocation::new("recovery-example", serde_json::json!({}))
        .normalize()
        .unwrap();
    let mut recovery = Run::declare(
        scope.engagement.clone(),
        Sha256Digest::of(b"recovery example"),
    );
    recovery.id = "R-1".parse().unwrap();
    recovery.request_key = "rk_example".parse().unwrap();
    store.declare_request(&scope, &input, &recovery).unwrap();
    drop(store);

    let run_with = |binary: &Path, args: &[&str]| {
        bounded(
            Command::new(binary)
                .env_clear()
                .env("XDG_STATE_HOME", &state)
                .env("PATH", t.path())
                .current_dir(&root)
                .args(args),
        )
    };
    let run = |args: &[&str]| run_with(transport::scourge(), args);
    // Operator commands run outside any worker boundary, so never through
    // the broker lane's transport.
    let operator = |args: &[&str]| run_with(transport::direct(), args);
    let mut seen = BTreeSet::new();
    let mut demo_examples = BTreeSet::new();
    let mut report_examples = BTreeSet::new();
    for seed in scourge::cli_action_discovery_seeds()
        .iter()
        .filter(|argv| argv.last().is_some_and(|argument| argument == "--help"))
    {
        let help = json(
            run(&["--format", "json", "help"]
                .into_iter()
                .chain(seed[..seed.len() - 1].iter().map(String::as_str))
                .collect::<Vec<_>>()),
            0,
        );
        let help = help.extensions["help"].as_str().unwrap();
        let Some((_, examples)) = help.split_once("Examples:\n") else {
            continue;
        };
        for line in examples.lines().take_while(|line| !line.is_empty()) {
            let example = line.strip_prefix("  scourge ").expect("plain argv example");
            if matches!(
                example,
                "demo ./scourge-demo" | "demo --stop ./scourge-demo"
            ) {
                // The qualified loopback tests launch these effectful examples.
                demo_examples.insert(example.to_owned());
                continue;
            }
            if matches!(
                example,
                "report"
                    | "report --kind summary"
                    | "report --kind reproduction --audience third_party --format json"
                    | "bundle export --audience third_party"
                    | "bundle export --omit flow --secret-file ~/creds/alice"
            ) {
                // A report re-evaluates retained originals: this passive
                // workspace has no verifier runtime, so it refuses and
                // writes nothing. The native retest-fixture-check lane runs
                // it against a bound runtime.
                if report_examples.insert(example.to_owned()) {
                    let mut argv: Vec<&str> = example.split_ascii_whitespace().collect();
                    if !argv.contains(&"--format") {
                        argv.splice(0..0, ["--format", "json"]);
                    }
                    let expected = ErrorCode::CapabilityUnavailable;
                    let response = json(run(&argv), i32::from(expected.exit_code()));
                    let error = response.error.unwrap();
                    assert_eq!(error.code, expected, "{example}");
                    assert_eq!(response.effects, Effect::None, "{example}");
                    assert!(!root.join(".scourge/generated").exists(), "{example}");
                }
                continue;
            }
            // Exact allowlist checked before executing any rendered example.
            // Adding a command requires a separate check of its effects.
            let result = match example {
                "status"
                | "status --format json"
                | "--format json status"
                | "status --details setup" => "bound",
                "show \"$lead_id\" --depth summary" | "show \"$run_id\" --format json" => "shown",
                "run show \"$run_id\"" | "run show --request-key \"$request_key\"" => "shown",
                "list leads --limit 10" | "list runs --status finalized --format json" => "listed",
                "doctor" | "doctor --engagement demo --format json" => "checked",
                // Next reads coordination metadata only. R-1 has no trusted
                // evidence, so it suggests that run.
                "next" | "next --engagement demo --format json" => "next",
                // A slice handoff reads the same metadata and the declared cells.
                "handoff"
                | "handoff --engagement demo --format json"
                | "handoff --slice 2 --of 4" => "handoff",
                // Coverage reads coordination metadata and derives every
                // cell; it sends nothing and changes nothing.
                "coverage" | "coverage --engagement demo --format json" => "covered",
                // Map binds no Teapot project here, so it starts no process:
                // it answers from Scourge's records with the surface unknown.
                "map" | "map --engagement demo --format json" => "mapped",
                // A work link is local operational metadata: it sends
                // nothing, never calls bn and changes no lead, run or finding.
                "work link slice:2/4 --item bn-3k85" => "work-linked",
                "work list" | "work list --format json" => "work-links",
                // A plan starts nothing and needs no Vessel.
                "work start --slices 2 --plan -- worker-agent" => "workers-planned",
                "verify \"$lead_id\" --plan" => "planned",
                "engagement check --plan" => "planned",
                "version" | "version --format json" => "version",
                other => panic!("Unapproved or malformed help example {other:?}"),
            };
            if seen.insert(example.to_owned()) {
                let argv = example
                    .split_ascii_whitespace()
                    .map(|word| match word {
                        "\"$lead_id\"" => "L-1",
                        "\"$run_id\"" => "R-1",
                        "\"$request_key\"" => "rk_example",
                        other => other,
                    })
                    .collect::<Vec<_>>();
                let run = |argv: &[&str]| {
                    if argv.windows(2).any(|pair| pair == ["work", "start"]) {
                        operator(argv)
                    } else {
                        run(argv)
                    }
                };
                let out = run(&argv);
                assert!(out.status.success(), "{example}: {out:?}");
                let machine = if argv.contains(&"--format") {
                    out
                } else {
                    run(&["--format", "json"]
                        .into_iter()
                        .chain(argv)
                        .collect::<Vec<_>>())
                };
                let response = json(machine, 0);
                assert_eq!(response.effects, Effect::None, "{example}");
                assert_eq!(response.result.unwrap().as_str(), result, "{example}");
            }
        }
    }
    assert_eq!(seen.len(), 29);
    assert_eq!(demo_examples.len(), 2);
    assert_eq!(report_examples.len(), 5);
}
#[test]
fn init_add_select_and_invalid_binding_are_process_visible() {
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("work");
    let first = t.path().join("my.engagement.toml");
    let second = t.path().join("second.toml");
    fs::write(&first, E).unwrap();
    fs::write(&second, E).unwrap();
    let root = root.to_str().unwrap();
    let first = first.to_str().unwrap();
    let second = second.to_str().unwrap();
    let initialized = json(
        run(
            t.path(),
            &state,
            &["--json", "init", root, "--engagement", first],
        ),
        0,
    );
    assert_eq!(
        initialized.extensions["engagements"],
        serde_json::json!(["my.engagement"])
    );
    let store = state.join("scourge");
    let binding = fs::read_dir(&store)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            !path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pending-")
        })
        .unwrap();
    fs::remove_file(binding).unwrap();
    assert!(
        json(
            run(
                t.path(),
                &state,
                &["--json", "init", root, "--engagement", first]
            ),
            0
        )
        .ok
    );
    let nested = Path::new(root).join("nested");
    fs::create_dir(&nested).unwrap();
    assert_eq!(
        json(run(&nested, &state, &["status", "--json"]), 0)
            .result
            .unwrap()
            .as_str(),
        "bound"
    );
    let added = json(
        run(
            t.path(),
            &state,
            &[
                "--json",
                "--workspace",
                root,
                "engagement",
                "add",
                second,
                "--name",
                "second",
            ],
        ),
        0,
    );
    assert_eq!(
        added.extensions["engagements"],
        serde_json::json!(["my.engagement", "second"])
    );
    assert_eq!(
        json(run(&nested, &state, &["--json", "engagement", "show"]), 3)
            .error
            .unwrap()
            .code,
        ErrorCode::EngagementRequired
    );
    assert_eq!(
        json(
            run(
                &nested,
                &state,
                &["--json", "--engagement", "second", "engagement", "show"]
            ),
            0
        )
        .engagement
        .unwrap()
        .as_str(),
        "second"
    );
    assert!(
        json(
            run(
                &nested,
                &state,
                &["--json", "engagement", "add", second, "--name", "second"]
            ),
            0
        )
        .ok
    );
    let chosen = json(
        run(
            &nested,
            &state,
            &["--json", "status", "--engagement", "second"],
        ),
        0,
    );
    assert_eq!(chosen.engagement.unwrap().as_str(), "second");
    assert_eq!(
        json(
            run(
                &nested,
                &state,
                &["--json", "status", "--engagement", "missing"]
            ),
            3
        )
        .error
        .unwrap()
        .code,
        ErrorCode::ObjectNotFound
    );
    let cfg = fs::read(Path::new(root).join("scourge.toml")).unwrap();
    fs::write(
        Path::new(root).join("scourge.toml"),
        [cfg.as_slice(), b"\n# changed"].concat(),
    )
    .unwrap();
    assert_eq!(
        json(
            run(&nested, &state, &["--json", "--workspace", root, "status"]),
            3
        )
        .error
        .unwrap()
        .code,
        ErrorCode::WorkspaceUnbound
    );
    let blocked = json(run(&nested, &state, &["--json"]), 0);
    assert_eq!(blocked.blockers, [ErrorCode::WorkspaceUnbound]);
    assert!(blocked.extensions.contains_key("orientation"));
}
#[cfg(unix)]
#[test]
fn hostile_nested_config_never_dispatches_or_reads_foreign_fifo() {
    use std::os::unix::{
        fs::{OpenOptionsExt, symlink},
        net::{UnixListener, UnixStream},
    };
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("root");
    let nested = root.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir(&state).unwrap();
    let engagement = t.path().join("initial.toml");
    fs::write(&engagement, E).unwrap();
    assert!(
        json(
            run(
                t.path(),
                &state,
                &[
                    "--json",
                    "init",
                    root.to_str().unwrap(),
                    "--engagement",
                    engagement.to_str().unwrap()
                ]
            ),
            0
        )
        .ok
    );
    let fifo = t.path().join("foreign");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut witness = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(2048)
        .open(&fifo)
        .unwrap();
    witness.write_all(b"foreign-secret").unwrap();
    let secret = t.path().join("secret");
    assert!(
        Command::new("mkfifo")
            .arg(&secret)
            .status()
            .unwrap()
            .success()
    );
    let mut secret_witness = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(2048)
        .open(&secret)
        .unwrap();
    secret_witness.write_all(b"credential").unwrap();
    let sock = t.path().join("socket");
    let target = t.path().join("target");
    let socket_listener = UnixListener::bind(&sock).unwrap();
    let target_listener = UnixListener::bind(&target).unwrap();
    socket_listener.set_nonblocking(true).unwrap();
    target_listener.set_nonblocking(true).unwrap();
    drop(UnixStream::connect(&sock).unwrap());
    drop(socket_listener.accept().unwrap());
    drop(UnixStream::connect(&target).unwrap());
    drop(target_listener.accept().unwrap());
    let sentinel = t.path().join("invoked");
    let adapter = t.path().join("adapter");
    fs::write(
        t.path().join(".scourge-test-script"),
        ": > \"$HOME/invoked\"\n",
    )
    .unwrap();
    let launcher = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scourge-core/tests/fixtures/test-script-launcher.sh");
    symlink(&launcher, &adapter).unwrap();
    for program in ["teapot", "uname"] {
        symlink(&launcher, t.path().join(program)).unwrap();
    }
    assert!(
        Command::new(&adapter)
            .env("PATH", t.path())
            .env("HOME", t.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(sentinel.exists());
    fs::remove_file(&sentinel).unwrap();
    symlink(&fifo, nested.join("evidence")).unwrap();
    fs::write(nested.join("scourge.toml"),format!("version = 1\nworkspace_id = \"00000000-0000-4000-8000-000000000001\"\nadapter = \"{}\"\nsocket = \"{}\"\ncredential = \"{}\"\nevidence_root = \"{}\"\ntarget = \"{}\"\n",adapter.display(),sock.display(),secret.display(),nested.join("evidence").display(),target.display())).unwrap();
    let config = nested.join("scourge.toml");
    let held = nested.join("hostile.config");
    fs::rename(&config, &held).unwrap();
    assert_eq!(
        json(
            run_with_home(&nested, &state, &["--json", "status"], t.path()),
            0
        )
        .result
        .unwrap()
        .as_str(),
        "bound"
    );
    assert!(
        !sentinel.exists(),
        "ancestor binding must not dispatch the hostile nested adapter"
    );
    fs::rename(&held, &config).unwrap();
    assert_eq!(
        json(
            run_with_home(
                &nested,
                &state,
                &["--json", "--workspace", root.to_str().unwrap(), "status"],
                t.path(),
            ),
            0
        )
        .result
        .unwrap()
        .as_str(),
        "bound"
    );
    assert!(
        !sentinel.exists(),
        "explicit ancestor selection must not dispatch the nested adapter"
    );
    assert_eq!(
        json(
            run_with_home(
                &nested,
                &state,
                &["--json", "--workspace", ".", "status"],
                t.path(),
            ),
            3
        )
        .error
        .unwrap()
        .code,
        ErrorCode::WorkspaceUnbound
    );
    assert!(
        !sentinel.exists(),
        "unbound nested selection must not dispatch the adapter"
    );
    for (args, code) in [
        (&["--json"][..], 0),
        (&["--json", "status"][..], 0),
        (&["--json", "--help"][..], 0),
        (&["--json", "--workspace", ".", "status"][..], 3),
    ] {
        let out = bounded(
            Command::new(transport::scourge())
                .current_dir(&nested)
                .env("XDG_STATE_HOME", &state)
                .env("HOME", t.path())
                .env("PATH", t.path())
                .env_remove("FORMAT")
                .args(args),
        );
        let response = json(out, code);
        if args.contains(&"--help") {
            assert_eq!(response.result.unwrap().as_str(), "help");
        } else {
            if code == 0 {
                assert_eq!(response.blockers, [ErrorCode::WorkspaceUnbound]);
            } else {
                assert_eq!(response.error.unwrap().code, ErrorCode::WorkspaceUnbound);
            }
            assert!(response.extensions.contains_key("orientation"));
        }
    }
    assert!(!sentinel.exists());
    assert_eq!(
        socket_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        target_listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut secret_remaining = [0u8; 10];
    secret_witness.read_exact(&mut secret_remaining).unwrap();
    assert_eq!(&secret_remaining, b"credential");
    let mut remaining = [0u8; 14];
    witness.read_exact(&mut remaining).unwrap();
    assert_eq!(&remaining, b"foreign-secret");
}
#[test]
fn orientation_formats_and_missing_input_are_typed() {
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    for format in ["text", "pretty"] {
        let o = run(t.path(), &state, &["--format", format, "status"]);
        assert!(o.status.success());
        assert!(
            String::from_utf8(o.stdout)
                .unwrap()
                .contains("scourge init PATH --engagement FILE")
        );
    }
    let response = json(run(t.path(), &state, &["--json", "init", "workspace"]), 3);
    assert_eq!(response.error.unwrap().code, ErrorCode::InputRequired);
    for args in [
        &["--json", "--workspace", ".", "status"][..],
        &["--json", "--engagement", "x", "engagement", "show"],
    ] {
        let response = json(run(t.path(), Path::new("relative-state"), args), 3);
        assert_eq!(response.error.unwrap().code, ErrorCode::WorkspaceUnbound);
        assert!(response.extensions.contains_key("orientation"));
    }
    let text = run(
        t.path(),
        Path::new("relative-state"),
        &["--format", "text", "--workspace", ".", "status"],
    );
    assert!(
        String::from_utf8(text.stderr)
            .unwrap()
            .contains("scourge init PATH --engagement FILE")
    );
    for args in [
        &["--json", "engagement", "show", "--help"][..],
        &["--json", "help", "engagement", "show"],
    ] {
        let response = json(run(t.path(), &state, args), 0);
        assert_eq!(response.command.unwrap().as_str(), "engagement show");
        assert!(
            response.extensions["help"]
                .as_str()
                .unwrap()
                .contains("Usage: scourge engagement show")
        );
    }
    let help = run(
        t.path(),
        &state,
        &["--format", "text", "engagement", "show", "--help"],
    );
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("Usage: scourge engagement show")
    );
}

#[test]
fn engagement_group_help_is_rendered_before_workspace_resolution() {
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("not-created");
    for args in [
        &["--json", "engagement", "--help"][..],
        &["--json", "--workspace", "missing", "engagement", "--help"],
        &["--json", "help", "engagement"],
    ] {
        let response = json(run(t.path(), &state, args), 0);
        assert_eq!(response.command.unwrap().as_str(), "engagement");
        assert_eq!(response.result.unwrap().as_str(), "help");
        let help = response.extensions["help"].as_str().unwrap();
        assert!(help.contains("Usage: scourge engagement"));
        assert!(help.contains("show") && help.contains("add"));
    }
    let text = run(
        t.path(),
        &state,
        &["--format", "text", "engagement", "--help"],
    );
    assert!(text.status.success());
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("Usage: scourge engagement")
    );
    let usage = json(run(t.path(), &state, &["--json", "engagement"]), 2);
    assert_eq!(usage.error.unwrap().code, ErrorCode::UsageError);
    assert!(!state.exists());
}

#[test]
fn engagement_names_preserve_json_identity_and_escape_human_controls() {
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    let root = t.path().join("root");
    let declaration = t.path().join("one.toml");
    fs::write(&declaration, E).unwrap();
    let root = root.to_str().unwrap();
    let file = declaration.to_str().unwrap();
    assert!(
        json(
            run(
                t.path(),
                &state,
                &["--json", "init", root, "--engagement", file]
            ),
            0
        )
        .ok
    );
    let name = "line\nforged\tescape\u{1b}";
    assert!(
        json(
            run(
                t.path(),
                &state,
                &[
                    "--json",
                    "--workspace",
                    root,
                    "engagement",
                    "add",
                    file,
                    "--name",
                    name
                ]
            ),
            0
        )
        .ok
    );
    let response = json(
        run(t.path(), &state, &["--json", "--workspace", root, "status"]),
        0,
    );
    assert!(
        response.extensions["engagements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(name))
    );
    for format in ["text", "pretty"] {
        let output = run(
            t.path(),
            &state,
            &["--format", format, "--workspace", root, "status"],
        );
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("line\\nforged\\tescape\\u{1b}"));
        assert!(!text.contains(name));
        assert!(!text.contains('\u{1b}'));
    }
}

#[cfg(unix)]
#[test]
fn unbound_add_does_not_open_a_fifo_or_its_symlink() {
    use std::os::unix::fs::symlink;
    let t = tempfile::tempdir().unwrap();
    let state = t.path().join("state");
    fs::create_dir(&state).unwrap();
    let fifo = t.path().join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let link = t.path().join("link");
    symlink(&fifo, &link).unwrap();
    for path in [&fifo, &link] {
        let response = json(
            run(
                t.path(),
                &state,
                &[
                    "--json",
                    "engagement",
                    "add",
                    path.to_str().unwrap(),
                    "--name",
                    "x",
                ],
            ),
            3,
        );
        assert_eq!(response.error.unwrap().code, ErrorCode::WorkspaceUnbound);
    }
}
