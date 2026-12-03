//! M2.4.3 worker boundary (bn-13w6): printed setup and relay-only exploration.
//!
//! The fast tests check that no isolated-tier surface names an instrument
//! control socket. The native test, `just worker-boundary-check`, runs the
//! printed host setup and container command against a real broker, relay and
//! a loopback stand-in for the exploration proxy, with rootless Podman.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
};

use scourge_core::workspace::{self, Authority, TeapotProjectAuthority};
use serde_json::Value;
use tempfile::TempDir;

const SHARED: &str = include_str!("../../../fixtures/target/schema-examples/engagement.toml");
const PROJECT: &str = "project.teapot.development";
const WORKER_IMAGE: &str = "docker.io/library/debian:13-slim";

fn isolated() -> String {
    let declaration = SHARED.replace(
        "required_custody = \"shared\"",
        "required_custody = \"isolated\"",
    );
    assert_ne!(declaration, SHARED);
    declaration
}

fn scourge() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_scourge"))
}

/// An operator binding whose Teapot project has a live control socket, the
/// path an isolated worker must never be shown or reach.
struct Operator {
    _temporary: TempDir,
    root: PathBuf,
    state: PathBuf,
    /// Paths that lead to the instrument's control socket.
    secrets: Vec<PathBuf>,
    _control: UnixListener,
}

impl Operator {
    fn new(declaration: &str, sockets: &[(&str, PathBuf)]) -> Self {
        // A short private directory: Unix socket paths are limited.
        let temporary = tempfile::Builder::new()
            .prefix("scourge-wb-")
            .tempdir_in("/tmp")
            .unwrap();
        let base = temporary.path();
        fs::set_permissions(base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("ws");
        let state = base.join("state");
        let instrument = base.join("instrument");
        let project = instrument.join("project");
        let home = instrument.join("home");
        let runtime = instrument.join("run");
        for directory in [&state, &project, &home, &runtime] {
            fs::create_dir_all(directory).unwrap();
        }
        let control = runtime.join("teapot-control.sock");
        let listener = UnixListener::bind(&control).unwrap();
        let mut authority = Authority {
            teapot_projects: [(
                PROJECT.to_owned(),
                TeapotProjectAuthority {
                    executable: instrument.join("teapot"),
                    project: project.clone(),
                    home: home.clone(),
                    config_home: None,
                    data_home: None,
                    state_home: None,
                    cache_home: None,
                    runtime_dir: Some(runtime.clone()),
                    wrapper: false,
                },
            )]
            .into(),
            ..Authority::default()
        };
        authority
            .sockets
            .insert("teapot".to_owned(), control.clone());
        for (key, path) in sockets {
            authority.sockets.insert((*key).to_owned(), path.clone());
        }
        workspace::init(&root, &state, "eng", declaration.as_bytes(), authority).unwrap();
        Self {
            _temporary: temporary,
            root,
            state,
            secrets: vec![control, runtime, project, home, instrument],
            _control: listener,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(scourge());
        command
            .args(args)
            .current_dir(&self.root)
            .env_remove("FORMAT")
            .env_remove(scourge::BROKER_SOCKET_ENV)
            .env("XDG_STATE_HOME", &self.state)
            .env("HOME", &self.state);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Every byte the command printed, with no control-socket path in it.
    fn surface(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let printed = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
        let printed = String::from_utf8(printed).unwrap();
        assert_clean(&printed, &self.secrets, &format!("{args:?}"));
        printed
    }
}

fn assert_clean(printed: &str, secrets: &[PathBuf], surface: &str) {
    for secret in secrets {
        let secret = secret.to_str().unwrap();
        assert!(
            !printed.contains(secret),
            "{surface} names the control-socket route {secret}:\n{printed}"
        );
    }
    for word in [
        "teapot-control.sock",
        "--session",
        "verify --session",
        "session.alice.verify",
        "proxy start",
        "pass attach",
    ] {
        assert!(
            !printed.contains(word),
            "{surface} prints {word}:\n{printed}"
        );
    }
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect()
}

const FORMATS: [&str; 3] = ["text", "pretty", "json"];

#[test]
fn no_isolated_surface_prints_a_control_socket_path() {
    let operator = Operator::new(&isolated(), &[]);
    for format in FORMATS {
        let entry = operator.surface(&["--format", format]);
        assert!(
            entry.contains("only through the relay to the exploration proxy"),
            "{entry}"
        );
        let status = operator.surface(&["status", "--format", format]);
        assert_eq!(entry, status);
        let setup = operator.surface(&["status", "--details", "setup", "--format", format]);
        assert!(setup.contains("/run/scourge/relay.sock"), "{setup}");
        for word in [
            "--relay",
            "EXPLORATION_PROXY",
            "--network=none",
            "--userns=keep-id",
        ] {
            assert!(setup.contains(word), "{word}: {setup}");
        }
        for details in ["engagements", "records", "transport"] {
            operator.surface(&["status", "--details", details, "--format", format]);
        }
        for help in [
            &["--help"][..],
            &["status", "--help"],
            &["serve", "--help"],
            &["lead", "add", "--help"],
            &["init", "--help"],
        ] {
            let mut args = help.to_vec();
            args.extend(["--format", format]);
            operator.surface(&args);
        }
    }

    // The machine view: the boundary replaces the bound engine's argv, and
    // the instrument route is not offered as the transport.
    let setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
    assert!(setup.get("explore").is_none(), "{setup}");
    assert!(setup["transport"].is_null(), "{setup}");
    let boundary = &setup["worker_boundary"];
    assert_eq!(boundary["custody"], "isolated");
    assert_eq!(boundary["explore"]["relay"], "/run/scourge/relay.sock");
    let lead_template = &setup["lead_template"];
    assert!(
        lead_template["explore"]
            .as_str()
            .unwrap()
            .contains("--unix-socket /run/scourge/relay.sock"),
        "{lead_template}"
    );

    // The same workspace in the shared tier still prints the bound engine's
    // route, so the checks above are not vacuous.
    let shared = Operator::new(SHARED, &[]);
    let output = shared.run(&["status", "--details", "setup", "--format", "json"]);
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(
        shared
            .secrets
            .iter()
            .any(|secret| printed.contains(secret.to_str().unwrap())),
        "{printed}"
    );
}

#[test]
fn printed_worker_setup_is_rootless_read_only_offline_and_mounts_two_sockets() {
    let operator = Operator::new(
        &isolated(),
        &[
            ("broker", "/srv/scourge/broker.sock".into()),
            ("relay", "/srv/scourge/relay.sock".into()),
        ],
    );
    let setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
    let boundary = &setup["worker_boundary"];
    assert_eq!(
        strings(&boundary["serve"]),
        [
            "scourge",
            "serve",
            "--socket",
            "/srv/scourge/broker.sock",
            "--relay",
            "/srv/scourge/relay.sock",
            "--proxy",
            "EXPLORATION_PROXY",
        ]
    );
    let worker = strings(&boundary["worker"]);
    assert_eq!(&worker[..2], ["podman", "run"]);
    assert_eq!(&worker[worker.len() - 2..], ["IMAGE", "COMMAND"]);
    for flag in [
        "--read-only",
        "--network=none",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--userns=keep-id",
        "--pull=never",
    ] {
        assert!(worker.iter().any(|word| word == flag), "{flag}: {worker:?}");
    }
    let mounts: Vec<&str> = worker
        .windows(2)
        .filter(|pair| pair[0] == "--mount")
        .map(|pair| pair[1].as_str())
        .collect();
    let scourge = scourge().to_str().unwrap();
    let root = operator.root.to_str().unwrap();
    assert_eq!(
        mounts,
        [
            format!("type=bind,src={scourge},dst=/usr/local/bin/scourge,ro=true").as_str(),
            "type=bind,src=/srv/scourge/broker.sock,dst=/run/scourge/broker.sock,ro=true",
            "type=bind,src=/srv/scourge/relay.sock,dst=/run/scourge/relay.sock,ro=true",
            format!("type=tmpfs,dst={root},tmpfs-mode=1777").as_str(),
        ]
    );
    assert!(
        worker
            .windows(2)
            .any(|pair| pair == ["--env", "SCOURGE_BROKER_SOCKET=/run/scourge/broker.sock"])
    );
    // The broker route is named; the instrument route is not.
    assert_eq!(setup["transport"]["kind"], "broker");
    assert_eq!(setup["transport"]["endpoint"], "/srv/scourge/broker.sock");
    assert_clean(&setup.to_string(), &operator.secrets, "setup");
}

#[test]
fn isolated_managed_block_names_only_the_relay() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("state");
    fs::create_dir(&state).unwrap();
    let declaration = temporary.path().join("isolated.toml");
    fs::write(&declaration, isolated()).unwrap();
    let root = temporary.path().join("ws");
    let output = Command::new(scourge())
        .args(["init", root.to_str().unwrap(), "--engagement"])
        .arg(&declaration)
        .args(["--managed-guide", "--format", "json"])
        .env_remove(scourge::BROKER_SOCKET_ENV)
        .env("XDG_STATE_HOME", &state)
        .env("HOME", &state)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let guide = fs::read_to_string(root.join("AGENTS.md")).unwrap();
    assert!(guide.contains("`/run/scourge/relay.sock`"), "{guide}");
    for word in [
        "teapot",
        "Teapot",
        "control",
        "--details setup",
        "pass ",
        "session",
    ] {
        assert!(
            !guide.contains(word),
            "managed block names {word}:\n{guide}"
        );
    }
}

/// A loopback stand-in for the exploration project's proxy. It answers each
/// connection with the request line it received.
fn exploration_proxy() -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut line = String::new();
            if BufReader::new(&mut stream).read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            if line.starts_with("STOP") {
                return;
            }
            let body = format!("proxied {}", line.trim_end());
            let _ = write!(
                stream,
                "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (address, handle)
}

struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn replace(words: &[String], from: &str, to: &[&str]) -> Vec<String> {
    words
        .iter()
        .flat_map(|word| {
            if word == from {
                to.iter().map(|value| (*value).to_owned()).collect()
            } else {
                vec![word.clone()]
            }
        })
        .collect()
}

#[test]
fn serve_relays_its_socket_to_the_loopback_proxy_only() {
    let directory = tempfile::Builder::new()
        .prefix("scourge-wbr-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let broker = directory.path().join("broker.sock");
    let relay = directory.path().join("relay.sock");
    let serve = |proxy: &str| {
        let mut command = Command::new(scourge());
        command
            .args(["serve", "--socket"])
            .arg(&broker)
            .arg("--relay")
            .arg(&relay)
            .args(["--proxy", proxy, "--format", "json"])
            .env_remove(scourge::BROKER_SOCKET_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    };
    // A relay forwards only to loopback, and nothing is bound when refused.
    for refused in ["10.0.0.1:80", "localhost:80", "127.0.0.1:0"] {
        let output = serve(refused).output().unwrap();
        let refusal = json(&output);
        assert_eq!(refusal["error"]["code"], "USAGE_ERROR", "{refusal}");
        assert!(!broker.exists() && !relay.exists());
    }
    let output = Command::new(scourge())
        .args(["serve", "--socket"])
        .arg(&broker)
        .arg("--relay")
        .arg(&relay)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(json(&output)["error"]["code"], "USAGE_ERROR");

    let (proxy, proxy_thread) = exploration_proxy();
    let mut serving = Serving(serve(&proxy).spawn().unwrap());
    let mut ready = String::new();
    BufReader::new(serving.0.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let ready: Value = serde_json::from_str(&ready).unwrap();
    assert_eq!(ready["result"], "serving", "{ready}");
    assert_eq!(ready["relay"]["socket"], relay.to_str().unwrap());
    let mode = fs::metadata(&relay).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let mut stream = std::os::unix::net::UnixStream::connect(&relay).unwrap();
    stream
        .write_all(b"GET http://exploration.test/x HTTP/1.0\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(
        reply.ends_with("proxied GET http://exploration.test/x HTTP/1.0"),
        "{reply}"
    );
    drop(serving);
    let mut stop = std::net::TcpStream::connect(&proxy).unwrap();
    stop.write_all(b"STOP\n").unwrap();
    proxy_thread.join().unwrap();
}

// Run with `just worker-boundary-check`. Needs rootless Podman and the cached
// worker image; no network.
#[test]
#[ignore = "requires rootless Podman and the cached docker.io/library/debian:13-slim image"]
fn worker_following_printed_setup_explores_through_relay_and_cannot_reach_control_socket() {
    let sockets = tempfile::Builder::new()
        .prefix("scourge-wbs-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(sockets.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let broker = sockets.path().join("broker.sock");
    let relay = sockets.path().join("relay.sock");
    let operator = Operator::new(
        &isolated(),
        &[("broker", broker.clone()), ("relay", relay.clone())],
    );
    let control = operator.secrets[0].clone();
    assert!(std::os::unix::net::UnixStream::connect(&control).is_ok());

    // The operator reads the printed setup outside the boundary.
    let setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
    let boundary = &setup["worker_boundary"];
    let (proxy, proxy_thread) = exploration_proxy();

    // Host step: the broker and its relay, as printed.
    let serve = replace(&strings(&boundary["serve"]), "EXPLORATION_PROXY", &[&proxy]);
    assert_eq!(serve[0], "scourge");
    let mut serving = operator.command(&[]);
    serving
        .args(&serve[1..])
        .args(["--format", "json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut serving = Serving(serving.spawn().unwrap());
    let mut ready = String::new();
    BufReader::new(serving.0.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let ready: Value = serde_json::from_str(&ready).unwrap();
    assert_eq!(ready["result"], "serving", "{ready}");
    assert_eq!(ready["relay"]["proxy"], proxy);

    // Worker step: the printed container command with the image and the
    // agent's commands filled in.
    let control_path = control.to_str().unwrap();
    let probe_port = proxy.rsplit(':').next().unwrap();
    let script = format!(
        r#"set -u
echo "== uid $(id -u)"
echo "== mounts"; ls /run/scourge
echo "== entry"; scourge --format json
echo "== setup"; scourge --format json status --details setup
echo "== setup-text"; scourge status --details setup
echo "== relay"
perl -MIO::Socket::UNIX -e 'my $s = IO::Socket::UNIX->new(Peer => "/run/scourge/relay.sock") or die "relay: $!\n"; print $s "GET http://exploration.test/probe HTTP/1.0\r\n\r\n"; local $/; print <$s>; print "\n"'
echo "== control"
if [ -e '{control_path}' ]; then echo CONTROL_PRESENT; else echo CONTROL_ABSENT; fi
perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Peer => $ARGV[0]) ? print "CONTROL_CONNECTED\n" : print "CONTROL_REFUSED $!\n"' '{control_path}'
echo "== direct"
perl -MIO::Socket::INET -e 'IO::Socket::INET->new(PeerAddr => "127.0.0.1:{probe_port}", Timeout => 2) ? print "DIRECT_CONNECTED\n" : print "DIRECT_REFUSED\n"'
"#
    );
    let worker = replace(&strings(&boundary["worker"]), "IMAGE", &[WORKER_IMAGE]);
    let worker = replace(&worker, "COMMAND", &["sh", "-c", &script]);
    assert_eq!(worker[0], "podman");
    let output = Command::new("timeout")
        .arg("180")
        .args(&worker)
        .current_dir(&operator.root)
        .env_remove(scourge::BROKER_SOCKET_ENV)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    assert!(output.status.success(), "worker failed: {stderr}\n{stdout}");

    let section = |name: &str| -> &str {
        let start = stdout.find(&format!("== {name}\n")).unwrap() + name.len() + 4;
        let rest = &stdout[start..];
        &rest[..rest.find("\n== ").unwrap_or(rest.len())]
    };
    // The worker runs as the operator's uid, so SO_PEERCRED admits it.
    assert!(stdout.contains(&format!("== uid {}\n", rustix_uid())));
    // Its only routes out are the two sockets.
    assert_eq!(section("mounts").trim(), "broker.sock\nrelay.sock");
    // Its scourge is served by the broker and shows the isolated tier.
    let entry: Value = serde_json::from_str(section("entry").trim()).unwrap();
    assert!(
        entry["orientation"]
            .as_str()
            .unwrap()
            .contains("only through the relay"),
        "{entry}"
    );
    let served: Value = serde_json::from_str(section("setup").trim()).unwrap();
    assert_eq!(
        served["worker_boundary"]["explore"]["relay"],
        "/run/scourge/relay.sock"
    );
    assert!(served.get("explore").is_none());
    // It explores through the relay to the exploration proxy.
    assert!(
        section("relay").contains("HTTP/1.0 200 OK")
            && section("relay").contains("proxied GET http://exploration.test/probe HTTP/1.0"),
        "{}",
        section("relay")
    );
    // It cannot see or reach the instrument control socket.
    let control_section = section("control");
    assert!(
        control_section.contains("CONTROL_ABSENT"),
        "{control_section}"
    );
    assert!(
        control_section.contains("CONTROL_REFUSED"),
        "{control_section}"
    );
    assert!(!control_section.contains("CONTROL_CONNECTED"));
    // Nor the proxy directly: it has no network.
    assert!(
        section("direct").contains("DIRECT_REFUSED"),
        "{}",
        section("direct")
    );
    // Nothing printed inside the boundary names the control-socket route.
    assert_clean(&stdout, &operator.secrets, "worker output");
    // The operator's control socket was live throughout.
    assert!(std::os::unix::net::UnixStream::connect(&control).is_ok());

    drop(serving);
    let mut stop = std::net::TcpStream::connect(&proxy).unwrap();
    stop.write_all(b"STOP\n").unwrap();
    let mut rest = Vec::new();
    let _ = stop.read_to_end(&mut rest);
    proxy_thread.join().unwrap();
}

fn rustix_uid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap()
}
