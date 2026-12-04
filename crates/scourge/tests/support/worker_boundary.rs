//! Shared harness for the worker-boundary suites (bn-13w6, bn-3pfw): an
//! operator workspace with a live instrument control socket, a loopback
//! stand-in for the exploration proxy, and the printed-command helpers.
#![allow(dead_code)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    thread,
};

use scourge_core::workspace::{self, Authority, TeapotProjectAuthority};
use serde_json::Value;
use tempfile::TempDir;

pub const SHARED: &str =
    include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
pub const PROJECT: &str = "project.teapot.development";
pub const WORKER_IMAGE: &str = "docker.io/library/debian:13-slim";

pub fn isolated() -> String {
    let declaration = SHARED.replace(
        "required_custody = \"shared\"",
        "required_custody = \"isolated\"",
    );
    assert_ne!(declaration, SHARED);
    declaration
}

pub fn scourge() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_scourge"))
}

/// An operator binding whose Teapot project has a live control socket, the
/// path an isolated worker must never be shown or reach.
pub struct Operator {
    _temporary: TempDir,
    pub root: PathBuf,
    pub state: PathBuf,
    /// Paths that lead to the instrument's control socket.
    pub secrets: Vec<PathBuf>,
    _control: UnixListener,
}

impl Operator {
    pub fn new(declaration: &str, sockets: &[(&str, PathBuf)]) -> Self {
        // A short private directory: Unix socket paths are limited.
        let temporary = tempfile::Builder::new()
            .prefix("scourge-wb-")
            .tempdir_in(std::env::temp_dir())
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

    /// A second handle on the live control listener, for a stand-in that
    /// answers (the qualification referee, bn-33ix).
    pub fn control_listener(&self) -> UnixListener {
        self._control.try_clone().unwrap()
    }

    pub fn command(&self, args: &[&str]) -> Command {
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

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Every byte the command printed, with no control-socket path in it.
    pub fn surface(&self, args: &[&str]) -> String {
        let output = self.run(args);
        let printed = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
        let printed = String::from_utf8(printed).unwrap();
        assert_clean(&printed, &self.secrets, &format!("{args:?}"));
        printed
    }
}

pub fn assert_clean(printed: &str, secrets: &[PathBuf], surface: &str) {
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

pub fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

pub fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect()
}

/// A loopback stand-in for the exploration project's proxy. It answers each
/// connection with the request line it received.
pub fn exploration_proxy() -> (String, thread::JoinHandle<()>) {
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

pub struct Serving(pub Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn replace(words: &[String], from: &str, to: &[&str]) -> Vec<String> {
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

pub fn rustix_uid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap()
}
