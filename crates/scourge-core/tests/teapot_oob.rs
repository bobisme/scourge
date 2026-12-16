//! The Teapot collector against a real `teapot oob serve` on loopback
//! (bn-3pt6): two projects with clients of their own, each reading only the
//! labels it minted.

#![cfg(target_os = "linux")]

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use scourge_core::{
    canonical::Sha256Digest,
    collector::{
        Collector, CollectorError, Protocol, Purpose, Token, Window, teapot::TeapotCollector,
    },
    teapot::{BoundEngine, Environment, ExecutableKind, Teapot},
    wire::AbsolutePath,
    workspace::OobAuthority,
};
use serde_json::Value;
use time::OffsetDateTime;

fn path(path: &Path) -> AbsolutePath {
    path.to_str().unwrap().parse().unwrap()
}

fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

fn command(binary: &Path, home: &Path) -> Command {
    let mut command = Command::new(binary);
    command
        .env_clear()
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", home.join("r"))
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .arg("--json")
        .stdin(Stdio::null());
    command
}

fn run(mut command: Command) -> Value {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// `teapot oob serve` on loopback, stopped on drop.
struct Serve {
    child: Child,
    api: SocketAddr,
    http: SocketAddr,
    pin: String,
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One project bound to the server with a client of its own.
struct Project {
    binary: PathBuf,
    home: PathBuf,
    project: PathBuf,
    started: bool,
}

impl Project {
    fn teapot(&self) -> Command {
        let mut command = command(&self.binary, &self.home);
        command.arg("--project").arg(&self.project);
        command
    }

    fn run(&self, words: &[&str]) -> Value {
        let mut command = self.teapot();
        command.args(words);
        run(command)
    }

    /// Add the project's client to the server's data, before it starts.
    fn add_client(binary: &Path, root: &Path, name: &str, data: &Path) -> Self {
        let home = private_dir(&root.join(name));
        private_dir(&home.join("r"));
        let mut add = command(binary, &home);
        add.args(["oob", "client", "add", name, "--data"]).arg(data);
        let client = run(add);
        let secret = home.join("client.secret");
        let text = client["secret"]
            .as_str()
            .or_else(|| client["result"]["secret"].as_str())
            .expect("oob client add returns the secret");
        fs::write(&secret, text).unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            binary: binary.to_owned(),
            project: private_dir(&home.join("project")),
            home,
            started: false,
        }
    }

    fn bind(&mut self, serve: &Serve) -> Teapot {
        let project = self;
        let binary = project.binary.clone();
        let secret = project.home.join("client.secret");
        let server = format!("https://{}", serve.api);
        project.run(&["projects", "init"]);
        // As `scourge operator` provisions it: the secret on standard input.
        let mut create = project.teapot();
        create
            .args(["sessions", "create", "scourge_oob", "--origin", &server])
            .args(["--secret", "client=-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null());
        let mut child = create.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&fs::read(&secret).unwrap())
            .unwrap();
        assert!(child.wait().unwrap().success(), "sessions create");
        fs::remove_file(&secret).unwrap();
        project.run(&["config", "set", "oob.server", &server]);
        project.run(&["config", "set", "oob.pin", &serve.pin]);
        project.run(&["config", "set", "oob.client", "scourge_oob.client"]);
        project.started = true;
        let started = project.run(&["proxy", "start", "--listen", "127.0.0.1:0", "--detach"]);
        let engine = &started["proxy"]["engine"];
        let engine = BoundEngine {
            instance: engine["instance"].as_str().unwrap().parse().unwrap(),
            project_id: engine["project_id"].as_str().unwrap().parse().unwrap(),
            enforced: engine["enforced"].as_bool().unwrap(),
            policy_locked: engine["policy_locked"].as_bool().unwrap(),
        };
        Teapot::new(
            path(&binary),
            ExecutableKind::Native,
            path(&project.project),
            Environment {
                home: path(&project.home),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: Some(path(&project.home.join("r"))),
            },
            engine,
        )
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        if self.started {
            let mut stop = self.teapot();
            stop.args(["proxy", "stop"]);
            let _ = stop.output();
        }
    }
}

fn serve(binary: &Path, root: &Path, data: &Path) -> Serve {
    let home = private_dir(&root.join("server"));
    private_dir(&home.join("r"));
    let mut command = command(binary, &home);
    command
        .args(["oob", "serve", "--data"])
        .arg(data)
        .args(["--http", "127.0.0.1:0", "--api", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let started: Value = serde_json::Deserializer::from_reader(stdout)
        .into_iter()
        .next()
        .expect("oob serve reports its listeners")
        .unwrap();
    let addr = |role: &str| started[role]["addr"].as_str().unwrap().parse().unwrap();
    Serve {
        api: addr("api"),
        http: addr("http"),
        pin: started["pin"].as_str().unwrap().to_owned(),
        child,
    }
}

/// Send `request` to the interaction listener and read the reply.
fn send(to: SocketAddr, request: &[u8]) {
    let mut stream = TcpStream::connect(to).unwrap();
    stream.write_all(request).unwrap();
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
}

fn since(from: OffsetDateTime) -> Window {
    Window {
        from,
        until: OffsetDateTime::now_utc() + time::Duration::hours(1),
    }
}

#[test]
#[ignore = "requires SCOURGE_PINNED_TEAPOT (Teapot main with oob) and loopback listeners"]
fn the_teapot_collector_reads_only_its_own_projects_labels() {
    let binary = fs::canonicalize(
        std::env::var_os("SCOURGE_PINNED_TEAPOT")
            .expect("set SCOURGE_PINNED_TEAPOT to the frozen executable"),
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = private_dir(&root.path().join("serve-data")).join("oob");
    let mut verifier_project = Project::add_client(&binary, root.path(), "verifier", &data);
    let mut worker_project = Project::add_client(&binary, root.path(), "worker", &data);
    let serve = serve(&binary, root.path(), &data);
    let verifier_teapot = verifier_project.bind(&serve);
    let worker_teapot = worker_project.bind(&serve);

    let binding = OobAuthority {
        server: format!("https://{}", serve.api),
        pin: serve.pin.clone(),
        excluded_sources: Vec::new(),
    };
    // A project that names another server or pin than the operator bound
    // is refused before anything is minted or read.
    let elsewhere = OobAuthority {
        pin: format!("sha256:{}", "0".repeat(64)),
        ..binding.clone()
    };
    let mut misbound = TeapotCollector::new(worker_teapot.clone(), elsewhere, "R-worker");
    assert!(matches!(misbound.probe(), Err(CollectorError::Refused(_))));
    assert!(matches!(
        misbound.mint(1, Purpose::Probe),
        Err(CollectorError::Refused(_))
    ));
    let mut verifier = TeapotCollector::new(verifier_teapot, binding.clone(), "R-oob-test");
    let mut worker = TeapotCollector::new(worker_teapot, binding, "R-worker");
    let reach = verifier.probe().expect("probe");
    assert_eq!(reach.listener, serve.http);
    assert!(reach.callback_base.ends_with('/'));

    let start = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let stimulus = verifier.mint(2, Purpose::Stimulus).expect("mint");
    let baseline = verifier.mint(2, Purpose::Baseline).expect("mint");
    let theirs = worker.mint(1, Purpose::Stimulus).expect("mint");
    assert_ne!(stimulus.minted.token, baseline.minted.token);
    assert!(stimulus.url.starts_with(&reach.callback_base));
    assert!(stimulus.minted.token.carried_by(&stimulus.url));
    let label = stimulus.minted.token.label();
    assert_eq!(
        Token::from_label(&label),
        Some(stimulus.minted.token.clone())
    );

    let request = format!(
        "POST /{label}/x?y=1 HTTP/1.1\r\nHost: {}\r\nX-Test: 1\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello=world",
        serve.http
    );
    send(serve.http, request.as_bytes());
    let worker_label = theirs.minted.token.label();
    send(
        serve.http,
        format!(
            "GET /{worker_label}/ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            serve.http
        )
        .as_bytes(),
    );
    send(
        serve.http,
        b"GET /no-label-here HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let seen = loop {
        let seen = verifier.interactions(since(start)).expect("poll");
        if !seen.is_empty() || Instant::now() > deadline {
            break seen;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(seen.len(), 1, "{seen:?}");
    let interaction = &seen[0];
    assert_eq!(interaction.token.as_ref(), Some(&stimulus.minted.token));
    assert_eq!(interaction.protocol, Protocol::Http);
    assert_eq!(interaction.method, "POST");
    assert_eq!(interaction.path, format!("/{label}/x?y=1"));
    assert_eq!(interaction.body, b"hello=world");
    assert!(!interaction.truncated);
    assert_eq!(interaction.raw, request.as_bytes());
    assert_eq!(interaction.raw_sha256, Sha256Digest::of(request.as_bytes()));
    assert!(interaction.source.ip().is_loopback());
    assert!(since(start).contains(interaction.received_at));

    // Isolation by project: the worker sees its own label only.
    let deadline = Instant::now() + Duration::from_secs(10);
    let theirs_seen = loop {
        let seen = worker.interactions(since(start)).expect("poll");
        if !seen.is_empty() || Instant::now() > deadline {
            break seen;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(theirs_seen.len(), 1, "{theirs_seen:?}");
    assert_eq!(theirs_seen[0].token.as_ref(), Some(&theirs.minted.token));

    // A window that ends before the request reads nothing.
    let before = Window {
        from: start,
        until: start,
    };
    assert!(verifier.interactions(before).expect("poll").is_empty());
}
