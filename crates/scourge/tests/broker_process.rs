//! `scourge serve` and the socket client (bn-2v48, isolated custody).
//!
//! The M1 process suites also run through the client with
//! `SCOURGE_TEST_TRANSPORT=broker` (see `support/transport.rs` and the
//! `test` recipe). This file proves byte identity directly: every catalogued
//! argv runs once directly and once through the broker against the same
//! restored workspace, and stdout, stderr and the exit status must match.

use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

use scourge_core::wire::{self, ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1};

#[path = "support/transport.rs"]
mod transport;

const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const ENGAGEMENT: &str = "orders";

/// A private directory short enough for a socket address.
fn socket_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("scourge-broker-test-")
        .tempdir_in(std::env::temp_dir())
        .unwrap()
}

struct Broker {
    child: Child,
    socket: PathBuf,
}

impl Broker {
    /// Start `scourge serve` with exactly `env` and wait for its ready line.
    fn start(socket: &Path, env: &[(&str, &OsStr)]) -> Self {
        let mut child = Command::new(transport::direct())
            .args(["serve", "--format", "json", "--socket"])
            .arg(socket)
            .env_clear()
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let ready: ResponseV1 = wire::from_slice(line.as_bytes()).unwrap();
        assert_eq!(ready.result.unwrap().as_str(), "serving", "{line}");
        let transport = ready.transport.unwrap();
        assert_eq!(transport.endpoint.as_str(), socket.to_str().unwrap());
        let mode = fs::metadata(socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the socket is owner-only");
        Self {
            child,
            socket: socket.to_owned(),
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn client(socket: &Path) -> Command {
    let mut command = Command::new(transport::direct());
    command
        .env_clear()
        .env("SCOURGE_BROKER_SOCKET", socket)
        .stdin(Stdio::null());
    command
}

fn envelope(output: &Output, exit: u8) -> ResponseV1 {
    assert_eq!(output.status.code(), Some(i32::from(exit)), "{output:?}");
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    wire::from_slice(&output.stdout).unwrap()
}

#[test]
fn a_client_without_a_broker_gets_dependency_unavailable_with_the_repair() {
    let directory = socket_directory();
    let socket = directory.path().join("broker.sock");
    // A stale socket file that nobody serves behaves like a missing one.
    let stale = directory.path().join("stale.sock");
    drop(UnixListener::bind(&stale).unwrap());
    for path in [&socket, &stale] {
        let output = client(path).args(["--json", "status"]).output().unwrap();
        let response = envelope(&output, ErrorCode::DependencyUnavailable.exit_code());
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(response.command.unwrap().as_str(), "status");
        assert_eq!(response.workspace, None);
        let error = response.error.unwrap();
        assert_eq!(error.code, ErrorCode::DependencyUnavailable);
        assert_eq!(error.commit_status, CommitStatus::NotCommitted);
        assert_eq!(response.effects, Effect::None);
        let repair = [
            "scourge",
            "--format",
            "json",
            "serve",
            "--socket",
            path.to_str().unwrap(),
        ];
        let transport = response.transport.unwrap();
        assert_eq!(transport.kind, wire::TransportKind::Broker);
        assert_eq!(transport.endpoint.as_str(), path.to_str().unwrap());
        let transport_action = transport.action.unwrap();
        assert_eq!(transport_action.effects, ActionEffect::None);
        assert_eq!(
            transport_action
                .argv
                .iter()
                .map(|w| w.as_str())
                .collect::<Vec<_>>(),
            repair
        );
        assert_eq!(response.next, [transport_action]);
        assert_eq!(response.advice[0].r#type.as_str(), "broker-unavailable");
    }

    // Text mode reports the same code and the repair on stderr.
    let text = client(&socket).arg("status").output().unwrap();
    assert_eq!(text.status.code(), Some(7));
    assert!(text.stdout.is_empty());
    let stderr = String::from_utf8(text.stderr).unwrap();
    assert!(stderr.starts_with("DEPENDENCY_UNAVAILABLE  "), "{stderr}");
    assert!(stderr.contains("next  scourge --format json serve --socket /"));

    // Following the repair makes the same client invocation succeed.
    let state = directory.path().join("state");
    let _broker = Broker::start(&socket, &[("XDG_STATE_HOME", state.as_os_str())]);
    let output = client(&socket).args(["--json", "status"]).output().unwrap();
    assert!(envelope(&output, 0).ok);
}

#[test]
fn serve_refuses_unsafe_sockets_and_nested_brokers() {
    let directory = socket_directory();
    let serve = |socket: &Path| {
        Command::new(transport::direct())
            .args(["--json", "serve", "--socket"])
            .arg(socket)
            .env_remove("SCOURGE_BROKER_SOCKET")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let open = directory.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let refused = envelope(
        &serve(&open.join("b.sock")),
        ErrorCode::CustodyUnavailable.exit_code(),
    );
    assert_eq!(refused.error.unwrap().code, ErrorCode::CustodyUnavailable);
    assert!(!open.join("b.sock").exists());

    let file = directory.path().join("file");
    fs::write(&file, b"keep").unwrap();
    let refused = envelope(&serve(&file), 2);
    assert_eq!(refused.error.unwrap().code, ErrorCode::UsageError);
    assert_eq!(fs::read(&file).unwrap(), b"keep");

    let long = directory.path().join("x".repeat(120));
    assert_eq!(
        envelope(&serve(&long), 2).error.unwrap().code,
        ErrorCode::UsageError
    );

    let socket = directory.path().join("b.sock");
    let _broker = Broker::start(&socket, &[]);
    let second = envelope(&serve(&socket), 7);
    assert_eq!(
        second.error.unwrap().code,
        ErrorCode::DependencyUnavailable,
        "a served socket is never replaced"
    );
    let nested = client(&socket)
        .args(["--json", "serve", "--socket", "/tmp/nested.sock"])
        .output()
        .unwrap();
    let nested = envelope(&nested, ErrorCode::AuthorityRequired.exit_code());
    assert_eq!(nested.command.unwrap().as_str(), "serve");
    assert_eq!(nested.error.unwrap().code, ErrorCode::AuthorityRequired);
    assert!(!Path::new("/tmp/nested.sock").exists());
}

#[test]
fn malformed_and_oversized_requests_run_nothing() {
    let directory = socket_directory();
    let socket = directory.path().join("b.sock");
    let marker = directory.path().join("work");
    let broker = Broker::start(&socket, &[]);

    // An announced frame beyond the request limit is dropped unread.
    let mut stream = UnixStream::connect(&broker.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream.write_all(&(2_u32 << 20).to_be_bytes()).unwrap();
    let mut rest = Vec::new();
    assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0);

    // A complete frame with a foreign payload gets a usage error and runs nothing.
    let mut stream = UnixStream::connect(&broker.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let payload = b"not a scourge request";
    stream
        .write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .unwrap();
    stream.write_all(payload).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    let text = String::from_utf8_lossy(&reply);
    assert!(text.contains("\"code\":\"USAGE_ERROR\""), "{text}");

    // The broker keeps serving, and an argv over the limit is refused by the
    // client before anything is sent.
    // Linux caps one argument at 128 KiB, so spread the megabyte over many.
    let word = "x".repeat(64 << 10);
    let output = client(&socket)
        .current_dir(directory.path())
        .args(["--json", "init"])
        .arg(&marker)
        .args(std::iter::repeat_n(&word, 17))
        .output()
        .unwrap();
    assert_eq!(
        envelope(&output, 2).error.unwrap().code,
        ErrorCode::UsageError
    );
    assert!(!marker.exists());
    let output = client(&socket)
        .args(["--json", "version"])
        .output()
        .unwrap();
    assert!(envelope(&output, 0).ok);
}

/// Copy a directory tree, keeping symlinks as links.
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(entry.path()).unwrap(), &target).unwrap();
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn expand(seed: &[String], fixture: &Path) -> Vec<Vec<String>> {
    let mut expanded = vec![Vec::new()];
    for word in seed {
        let values: Vec<String> = match word.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some("ID" | "LEAD") => vec!["L-1".into(), "L-absent".into()],
            Some("FINDING") => vec!["finding:L-1".into(), "finding:L-absent".into()],
            Some("STATUS") => vec!["open".into()],
            Some("LIMIT") => vec!["5".into()],
            Some("OFFSET") => vec!["1".into()],
            Some("PATH") => vec![fixture.join("work").to_str().unwrap().into()],
            Some("FILE") => vec![fixture.join("declaration.toml").to_str().unwrap().into()],
            Some("NAME") => vec!["catalog-extra".into()],
            Some("TEXT") => vec!["catalog lead".into()],
            Some("SOURCE") => vec!["teapot:finding:1".into()],
            Some("CLASS") => vec!["web-authz/private-object-read".into()],
            Some("PROPERTY") => vec!["orders".into()],
            Some("FETCH") => vec!["webhook_test".into()],
            Some("NAME=VALUE") => vec!["owner=alice".into()],
            Some("ACTOR") => vec!["catalog-agent".into()],
            Some("ROUNDS") => vec!["2".into()],
            Some("N") => vec!["1".into()],
            Some("K") => vec!["1".into()],
            Some("TARGET") => vec!["slice:1/2".into(), "finding:L-absent".into()],
            Some("ITEM") => vec!["bn-1".into()],
            Some("COMMAND") => vec!["true".into()],
            Some("REF") => vec!["teapot:flow:1".into()],
            Some("RUN") => vec!["R-absent".into()],
            Some("KEY") => vec!["rk_absent".into()],
            Some("SECS") => vec!["1".into()],
            Some("BYTES") => vec!["4096".into()],
            Some("HOST:PORT") => vec!["10.0.0.1:80".into()],
            Some("CHANNEL") => vec!["flow".into()],
            Some(name) => panic!("new CLI fixture value {name:?} needs a seed here"),
            None => vec![word.clone()],
        };
        expanded = expanded
            .into_iter()
            .flat_map(|prefix| {
                values.iter().map(move |value| {
                    let mut seed = prefix.clone();
                    seed.push(value.clone());
                    seed
                })
            })
            .collect();
    }
    expanded
}

/// Every catalogued worker argv, in a bound workspace and from an unrelated
/// directory, in JSON, text and FORMAT=pretty, gives the same stdout, stderr
/// and exit status through the broker as directly. Every operator argv is
/// refused with `AUTHORITY_REQUIRED`. Effectful argv (lead
/// mutations, `engagement add`) run against the same restored snapshot, so
/// the two runs see identical state.
#[test]
fn envelopes_are_byte_identical_through_the_broker() {
    let base = tempfile::tempdir().unwrap();
    let pristine = base.path().join("pristine");
    let live = base.path().join("live");
    let sockets = socket_directory();
    let socket = sockets.path().join("b.sock");
    let state = live.join("state");
    let path = std::env::var_os("PATH").unwrap();
    let env: Vec<(&str, &OsStr)> = vec![
        ("PATH", &path),
        ("HOME", state.as_os_str()),
        ("XDG_STATE_HOME", state.as_os_str()),
        ("AGENT", OsStr::new("differential-agent")),
    ];

    // Build the workspace once with the direct binary, then snapshot it.
    fs::create_dir(&live).unwrap();
    fs::create_dir(&state).unwrap();
    fs::write(live.join("declaration.toml"), DECLARATION).unwrap();
    let direct = |cwd: &Path, args: &[&str], format: Option<&str>| {
        let mut command = Command::new(transport::direct());
        command
            .env_clear()
            .envs(env.iter().copied())
            .current_dir(cwd);
        if let Some(format) = format {
            command.env("FORMAT", format);
        }
        command.args(args).stdin(Stdio::null()).output().unwrap()
    };
    let work = live.join("work");
    let declaration = live.join("declaration.toml");
    fs::copy(&declaration, live.join(format!("{ENGAGEMENT}.toml"))).unwrap();
    let init = direct(
        &live,
        &[
            "--json",
            "init",
            work.to_str().unwrap(),
            "--engagement",
            &format!("{ENGAGEMENT}.toml"),
        ],
        None,
    );
    assert!(envelope(&init, 0).ok);
    let added = direct(
        &work,
        &[
            "--json",
            "lead",
            "add",
            "seeded lead",
            "--class",
            "web-authz/private-object-read",
        ],
        None,
    );
    assert!(envelope(&added, 0).ok, "{added:?}");
    let unrelated = live.join("unrelated dir");
    fs::create_dir(&unrelated).unwrap();
    copy_tree(&live, &pristine);
    let restore = || {
        fs::remove_dir_all(&live).unwrap();
        copy_tree(&pristine, &live);
    };

    let broker = Broker::start(&socket, &env);
    let brokered = |cwd: &Path, args: &[&str], format: Option<&str>| {
        let mut command = client(&broker.socket);
        command.envs(env.iter().copied()).current_dir(cwd);
        if let Some(format) = format {
            command.env("FORMAT", format);
        }
        command.args(args).output().unwrap()
    };

    let mut identical = 0;
    let mut minted = 0;
    let mut refused = 0;
    let mut read_only_next = 0;
    let mut read_only_handoff = 0;
    for seed in scourge::cli_action_discovery_seeds() {
        for seed in expand(&seed, &live) {
            let scoped: Vec<String> = ["--engagement", ENGAGEMENT]
                .into_iter()
                .map(str::to_owned)
                .chain(seed.iter().cloned())
                .collect();
            let json: Vec<String> = ["--format", "json"]
                .into_iter()
                .map(str::to_owned)
                .chain(scoped.iter().cloned())
                .collect();
            for (cwd, args, format) in [
                (&work, &json, None),
                (&work, &scoped, None),
                (&work, &scoped, Some("pretty")),
                (&unrelated, &seed, Some("json")),
            ] {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let expected = direct(cwd, &args, format);
                restore();
                let actual = brokered(cwd, &args, format);
                restore();
                // Operator commands are refused from the worker and only
                // they are; help and parse errors reach no handler.
                // An argv the client itself rejects as a usage error is
                // never forwarded, so it reaches neither the broker nor a
                // handler on either path.
                if operator_only(&seed)
                    && actual.status.code() == Some(2)
                    && expected.status.code() == Some(2)
                {
                    assert!(
                        String::from_utf8_lossy(&[&actual.stdout[..], &actual.stderr[..]].concat())
                            .contains("USAGE_ERROR"),
                        "{args:?} {actual:?}"
                    );
                    continue;
                }
                if operator_only(&seed) {
                    assert_eq!(actual.status.code(), Some(8), "{args:?} {actual:?}");
                    let both = [&actual.stdout[..], &actual.stderr[..]].concat();
                    let both = String::from_utf8_lossy(&both);
                    assert!(both.contains("AUTHORITY_REQUIRED"), "{args:?} {both}");
                    refused += 1;
                    continue;
                }
                assert_eq!(expected.status.code(), actual.status.code(), "{args:?}");
                assert_eq!(expected.stderr, actual.stderr, "{args:?}");
                if expected.stdout == actual.stdout {
                    identical += 1;
                    read_only_next += usize::from(seed == ["next"]);
                    read_only_handoff += usize::from(seed == ["handoff"]);
                    continue;
                }
                // Two executions of a command that mints a lead draw two
                // fresh IDs. Nothing else may differ.
                assert_eq!(
                    without_minted_ids(&expected.stdout),
                    without_minted_ids(&actual.stdout),
                    "{args:?} from {cwd:?} with FORMAT={format:?}"
                );
                minted += 1;
            }
        }
    }
    assert!(identical > 200, "identical {identical}");
    assert!(refused > 20, "refused {refused}");
    // `next` is a read-only worker command: it passes through unchanged.
    assert_eq!(read_only_next, 4, "next in every transport case");
    // So is `handoff`: a worker may read it, and it is byte-identical.
    assert_eq!(read_only_handoff, 4, "handoff in every transport case");
    assert!(minted > 0 && minted < identical / 10, "minted {minted}");
}

/// The operator commands the broker refuses from the worker (bn-3qi8),
/// stated here apart from the broker's own classifier. A seed that asks for
/// help or does not parse reaches no handler and passes through unchanged.
fn operator_only(seed: &[String]) -> bool {
    let dispatched = !seed
        .iter()
        .any(|word| word == "--help" || word == "--scourge-action-catalog-invalid");
    let words: Vec<&str> = seed.iter().map(String::as_str).collect();
    dispatched
        && matches!(
            words.as_slice(),
            ["serve" | "init" | "demo" | "repair", ..]
                | [
                    "engagement",
                    "add" | "check" | "draft" | "close" | "stop",
                    ..
                ]
                | ["bundle", "export", ..]
                | ["run", "release", ..]
        )
}

/// Replace each minted lead ID (`L-` and 32 lowercase hex digits).
fn without_minted_ids(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let id = bytes[index..].starts_with(b"L-")
            && bytes.len() >= index + 34
            && bytes[index + 2..index + 34]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
        if id {
            out.extend_from_slice(b"L-<minted>");
            index += 34;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    out
}
