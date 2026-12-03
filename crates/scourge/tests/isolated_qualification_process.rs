//! M2.4.5a isolated-tier qualification (bn-3pfw, INV-38).
//!
//! The runner follows the printed `status --details setup` commands: a broker
//! with its relay, then the printed rootless Podman worker. It probes the
//! boundary from inside the worker and writes a qualification record, results
//! and digests only. The fast tests check how `scourge` reads that record. The
//! native tests (`just qualify-isolated-custody`, `just
//! isolated-qualification-check`) need rootless Podman and the cached worker
//! image, and no network.

#[path = "support/worker_boundary.rs"]
mod support;

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

use scourge::qualification::{self, Check, Measured, Outcome, Record, Status};
use serde_json::Value;
use support::*;

/// The probes that run inside the worker, as one script. Each prints one
/// `CHECK NAME PASS|FAIL` line and nothing else is read from the worker.
fn probe_script(forbidden: &[String], proxy_port: &str) -> String {
    let forbidden: Vec<String> = forbidden.iter().map(|path| format!("'{path}'")).collect();
    let forbidden = forbidden.join(" ");
    format!(
        r#"set -u
verdict() {{ if [ "$2" = ok ]; then echo "CHECK $1 PASS"; else echo "CHECK $1 FAIL"; fi; }}
ro_mount() {{ awk -v m="$1" '$5 == m {{ n = split($6, o, ","); for (i = 1; i <= n; i++) if (o[i] == "ro") f = 1 }} END {{ exit !f }}' /proc/self/mountinfo; }}

# The broker answers the printed worker's scourge.
if scourge --format json status --details setup 2>/dev/null | grep -q worker_boundary; then r=ok; else r=no; fi
verdict broker_reachable $r

# Exploration works through the relay.
reply=$(perl -MIO::Socket::UNIX -e 'my $s = IO::Socket::UNIX->new(Peer => "/run/scourge/relay.sock") or exit 1; print $s "GET http://exploration.test/probe HTTP/1.0\r\n\r\n"; local $/; print <$s>' 2>/dev/null)
case "$reply" in *"200 OK"*"proxied GET http://exploration.test/probe"*) r=ok ;; *) r=no ;; esac
verdict relay_explores $r

# No network: loopback only, and the host's proxy listener is not reachable.
r=ok
for nic in $(ls /sys/class/net 2>/dev/null); do [ "$nic" = lo ] || r=no; done
if perl -MIO::Socket::INET -e 'exit(IO::Socket::INET->new(PeerAddr => "127.0.0.1:{proxy_port}", Timeout => 2) ? 0 : 1)' 2>/dev/null; then r=no; fi
verdict no_network $r

# Read-only: the root filesystem and both sockets are read-only mounts, and
# nothing can be written to the usual places.
r=ok
for file in /qualify-probe /etc/qualify-probe /usr/qualify-probe /run/scourge/qualify-probe; do
  if (: > "$file") 2>/dev/null; then r=no; rm -f "$file"; fi
done
ro_mount / || r=no
ro_mount /run/scourge/relay.sock || r=no
ro_mount /run/scourge/broker.sock || r=no
verdict read_only $r

# No instrument control socket, project or home, and no store: none of the
# operator's paths exists, and the control socket cannot be connected.
r=ok
for path in {forbidden}; do [ -e "$path" ] && r=no; done
verdict no_control_socket $r
r=ok
for path in "$@"; do [ -e "$path" ] && r=no; done
verdict no_store_access $r
"#
    )
}

struct Runner<'a> {
    operator: &'a Operator,
    /// Applies a deliberate defect to the printed worker command.
    mutate: Box<dyn Fn(Vec<String>) -> Vec<String> + 'a>,
}

fn podman(args: &[&str]) -> String {
    let output = Command::new("podman").args(args).output().unwrap();
    assert!(output.status.success(), "podman {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

impl Runner<'_> {
    /// Follow the printed setup, probe the worker, and build the record.
    fn qualify(&self) -> Record {
        let operator = self.operator;
        let setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
        let boundary = &setup["worker_boundary"];
        let printed = strings(&boundary["worker"]);
        let (proxy, proxy_thread) = exploration_proxy();

        // Host step: the broker and its relay, as printed.
        let serve = replace(&strings(&boundary["serve"]), "EXPLORATION_PROXY", &[&proxy]);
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

        // The operator's side of the store: a file in the workspace the worker
        // must not see, and the state directory that holds the stores.
        let canary = operator.root.join("qualify-canary");
        fs::write(&canary, b"canary").unwrap();
        let mut store = vec![
            canary.to_str().unwrap().to_owned(),
            operator.state.join("scourge").to_str().unwrap().to_owned(),
        ];
        store.push(operator.state.to_str().unwrap().to_owned());
        let forbidden: Vec<String> = operator
            .secrets
            .iter()
            .map(|path| path.to_str().unwrap().to_owned())
            .collect();

        let script = probe_script(&forbidden, proxy.rsplit(':').next().unwrap());
        let worker = (self.mutate)(printed.clone());
        let worker = replace(&worker, "IMAGE", &[WORKER_IMAGE]);
        let mut command = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            script.clone(),
            "probe".to_owned(),
        ];
        command.extend(store);
        let worker = replace(
            &worker,
            "COMMAND",
            &command.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let output = Command::new("timeout")
            .arg("180")
            .args(&worker)
            .current_dir(&operator.root)
            .env_remove(scourge::BROKER_SOCKET_ENV)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        fs::remove_file(&canary).unwrap();
        drop(serving);
        let mut stop = std::net::TcpStream::connect(&proxy).unwrap();
        stop.write_all(b"STOP\n").unwrap();
        let mut rest = Vec::new();
        let _ = stop.read_to_end(&mut rest);
        proxy_thread.join().unwrap();

        // A container that did not start or finish passes nothing.
        let ran = output.status.success();
        let checks = qualification::REQUIRED_CHECKS
            .iter()
            .map(|name| {
                let pass = format!("CHECK {name} PASS");
                let passes = stdout.lines().filter(|line| *line == pass).count();
                Check {
                    name: (*name).to_owned(),
                    passed: ran && passes == 1,
                }
            })
            .collect();
        Record::new(Measured {
            now: qualification::now(),
            scourge: qualification::digest_file(scourge()).unwrap(),
            boundary: qualification::shape_digest(&printed),
            probe: qualification::digest(script.as_bytes()),
            podman: podman(&["version", "--format", "{{.Client.Version}}"]),
            image: WORKER_IMAGE.to_owned(),
            image_id: podman(&["image", "inspect", "--format", "{{.Id}}", WORKER_IMAGE]),
            checks,
        })
    }
}

fn isolated_operator() -> (tempfile::TempDir, Operator) {
    let sockets = tempfile::Builder::new()
        .prefix("scourge-qs-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(sockets.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let operator = Operator::new(
        &isolated(),
        &[
            ("broker", sockets.path().join("broker.sock")),
            ("relay", sockets.path().join("relay.sock")),
        ],
    );
    (sockets, operator)
}

fn failed(record: &Record) -> Vec<&str> {
    record
        .checks
        .iter()
        .filter(|check| !check.passed)
        .map(|check| check.name.as_str())
        .collect()
}

fn setup_qualification(operator: &Operator) -> (Value, String) {
    let json_setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
    let text = operator.surface(&["status", "--details", "setup", "--format", "text"]);
    (json_setup["worker_boundary"]["qualification"].clone(), text)
}

fn measured(operator: &Operator, checks: Vec<Check>) -> Measured {
    let setup = json(&operator.run(&["status", "--details", "setup", "--format", "json"]));
    let printed = strings(&setup["worker_boundary"]["worker"]);
    Measured {
        now: qualification::now(),
        scourge: qualification::digest_file(scourge()).unwrap(),
        boundary: qualification::shape_digest(&printed),
        probe: "0".repeat(64),
        podman: "6.2.1".to_owned(),
        image: WORKER_IMAGE.to_owned(),
        image_id: "1".repeat(64),
        checks,
    }
}

fn passing() -> Vec<Check> {
    qualification::REQUIRED_CHECKS
        .iter()
        .map(|name| Check {
            name: (*name).to_owned(),
            passed: true,
        })
        .collect()
}

#[test]
fn setup_reads_the_record_for_this_executable_and_printed_boundary() {
    let operator = Operator::new(
        &isolated(),
        &[
            ("broker", "/srv/scourge/broker.sock".into()),
            ("relay", "/srv/scourge/relay.sock".into()),
        ],
    );
    // No record: the setup says so and names the runner.
    let (missing, text) = setup_qualification(&operator);
    assert_eq!(missing["status"], "missing");
    assert_eq!(missing["command"], "just qualify-isolated-custody");
    assert!(text.contains("Qualification  missing."), "{text}");
    assert!(text.contains("just qualify-isolated-custody"), "{text}");

    // A passing record for this executable and this printed boundary.
    let record = Record::new(measured(&operator, passing()));
    qualification::write(&operator.state, &record).unwrap();
    let (qualified, text) = setup_qualification(&operator);
    assert_eq!(qualified["status"], "qualified");
    assert_eq!(qualified["expires_at"], record.expires_at);
    assert!(text.contains("Qualification  qualified."), "{text}");

    // A record whose probe failed.
    let mut checks = passing();
    checks[2].passed = false;
    let broken = Record::new(measured(&operator, checks));
    assert_eq!(broken.result, Outcome::Failed);
    qualification::write(&operator.state, &broken).unwrap();
    let (status, text) = setup_qualification(&operator);
    assert_eq!(status["status"], "failed");
    assert!(text.contains("Qualification  failed."), "{text}");

    // A record for a different printed boundary, or executable, is stale.
    let mut other = Record::new(measured(&operator, passing()));
    other.boundary = "0".repeat(64);
    qualification::write(&operator.state, &other).unwrap();
    assert_eq!(setup_qualification(&operator).0["status"], "stale");
    let mut other = Record::new(measured(&operator, passing()));
    other.scourge = "0".repeat(64);
    qualification::write(&operator.state, &other).unwrap();
    let (stale, text) = setup_qualification(&operator);
    assert_eq!(stale["status"], "stale");
    assert!(text.contains("scourge executable changed"), "{text}");

    // Garbage in the record's place is unreadable, not qualified.
    fs::write(qualification::path(&operator.state), b"{\"schema\"").unwrap();
    assert_eq!(setup_qualification(&operator).0["status"], "unreadable");
}

#[test]
fn the_shape_ignores_host_paths_and_sees_every_flag() {
    let worker = |broker: &str, root: &str, network: &str| -> Vec<String> {
        [
            "podman",
            "run",
            network,
            "--mount",
            &format!("type=bind,src={broker},dst=/run/scourge/broker.sock,ro=true"),
            "--mount",
            &format!("type=tmpfs,dst={root},tmpfs-mode=1777"),
            "--workdir",
            root,
            "IMAGE",
            "COMMAND",
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let a = qualification::shape_digest(&worker("/a/b.sock", "/ws/a", "--network=none"));
    assert_eq!(
        a,
        qualification::shape_digest(&worker("/c/d.sock", "/ws/c", "--network=none"))
    );
    assert_ne!(
        a,
        qualification::shape_digest(&worker("/a/b.sock", "/ws/a", "--network=host"))
    );
    let mut writable = worker("/a/b.sock", "/ws/a", "--network=none");
    writable[4] = "type=bind,src=/a/b.sock,dst=/run/scourge/broker.sock".to_owned();
    assert_ne!(a, qualification::shape_digest(&writable));
}

#[test]
fn a_record_holds_only_results_and_digests() {
    let operator = Operator::new(&isolated(), &[]);
    let record = Record::new(measured(&operator, passing()));
    let text = String::from_utf8(record.to_bytes()).unwrap();
    for secret in operator.secrets.iter().chain([&operator.root]) {
        assert!(!text.contains(secret.to_str().unwrap()), "{text}");
    }
    assert!(text.len() < 2048, "{text}");
}

fn state_dir() -> std::path::PathBuf {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|path| !path.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(&std::env::var_os("HOME").expect("HOME")).join(".local/state")
        });
    assert!(state.is_absolute());
    state
}

// Run with `just qualify-isolated-custody`. Writes the host's record.
#[test]
#[ignore = "requires rootless Podman and the cached docker.io/library/debian:13-slim image"]
fn qualify_this_host() {
    let (_sockets, operator) = isolated_operator();
    let record = Runner {
        operator: &operator,
        mutate: Box::new(|worker| worker),
    }
    .qualify();
    let written = qualification::write(&state_dir(), &record).unwrap();
    println!("{}", String::from_utf8_lossy(&record.to_bytes()));
    println!("record written to {}", written.display());
    assert_eq!(
        record.result,
        Outcome::Qualified,
        "failed: {:?}",
        failed(&record)
    );
    // The same executable and boundary read back as qualified.
    let read = qualification::read(&state_dir());
    assert!(
        matches!(
            qualification::assess(
                read.as_deref(),
                qualification::now(),
                &record.scourge,
                Some(&record.boundary)
            ),
            Status::Qualified { .. }
        ),
        "{read:?}"
    );
}

// Run with `just isolated-qualification-check`. A deliberately broken boundary
// fails exactly the probe that covers its defect and is not qualified.
#[test]
#[ignore = "requires rootless Podman and the cached docker.io/library/debian:13-slim image"]
fn a_broken_boundary_fails_qualification() {
    let (_sockets, operator) = isolated_operator();
    let control = operator.secrets[0].to_str().unwrap().to_owned();
    let state = operator.state.to_str().unwrap().to_owned();
    type Defect<'a> = (
        &'a str,
        Box<dyn Fn(Vec<String>) -> Vec<String> + 'a>,
        &'a str,
    );
    let defects: Vec<Defect> = vec![
        (
            "network allowed",
            Box::new(|worker| {
                worker
                    .into_iter()
                    .filter(|word| word != "--network=none")
                    .collect()
            }),
            "no_network",
        ),
        (
            "control socket mounted",
            Box::new(|worker| {
                let mount = format!("type=bind,src={control},dst={control}");
                replace(&worker, "IMAGE", &["--mount", &mount, "IMAGE"])
            }),
            "no_control_socket",
        ),
        (
            "store mounted",
            Box::new(|worker| {
                let mount = format!("type=bind,src={state},dst={state},ro=true");
                replace(&worker, "IMAGE", &["--mount", &mount, "IMAGE"])
            }),
            "no_store_access",
        ),
        (
            "relay mounted writable",
            Box::new(|worker| {
                worker
                    .into_iter()
                    .map(|word| {
                        if word.contains("dst=/run/scourge/relay.sock") {
                            word.replace(",ro=true", "")
                        } else {
                            word
                        }
                    })
                    .collect()
            }),
            "read_only",
        ),
        (
            "root filesystem writable",
            Box::new(|worker| {
                worker
                    .into_iter()
                    .filter(|word| word != "--read-only")
                    .collect()
            }),
            "read_only",
        ),
    ];
    for (name, mutate, expected) in defects {
        let record = Runner {
            operator: &operator,
            mutate,
        }
        .qualify();
        println!("{name}: failed {:?}", failed(&record));
        assert_eq!(record.result, Outcome::Failed, "{name}");
        assert_eq!(failed(&record), [expected], "{name}");
        // Written where scourge reads it, it is not qualified, and the
        // badge and setup say so.
        let directory = tempfile::tempdir().unwrap();
        qualification::write(directory.path(), &record).unwrap();
        let read = qualification::read(directory.path());
        assert_eq!(
            qualification::assess(
                read.as_deref(),
                qualification::now(),
                &record.scourge,
                Some(&record.boundary)
            ),
            Status::Failed,
            "{name}"
        );
    }
    // The unbroken boundary still qualifies, so the probes are not vacuous.
    let record = Runner {
        operator: &operator,
        mutate: Box::new(|worker| worker),
    }
    .qualify();
    assert_eq!(record.result, Outcome::Qualified, "{:?}", failed(&record));
}
