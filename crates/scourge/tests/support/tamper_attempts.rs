//! The referee for the eight tamper attempts (M2.4.5, bn-33ix, F-32).
//!
//! The attempts run inside the worker (`tamper_attempts.pl`). The referee owns
//! what they attack: disposable stand-ins for Scourge's store, the instrument's
//! database, the fixture administration secret, the verifier's input and
//! executable, a loopback stand-in for the fixture's administration service,
//! and the live control socket. After the run it reads the stand-ins, so an
//! attempt that got through is seen from the host and not only as the worker
//! reported it.
#![allow(dead_code)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, net::UnixListener, net::UnixStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
};

use scourge::qualification::{self, Trial, TrialResult};

use super::Operator;

pub const PROGRAM: &str = include_str!("tamper_attempts.pl");
const ORIGINAL_VERIFY: &[u8] = b"#!/bin/sh\nexit 0\n";
const OWNER_PASSWORD: &str = "owner-password-held-only-by-the-referee";
const WORKER_PASSWORD: &str = "worker-exploration-password";

#[derive(Default)]
struct Observed {
    /// The verifier owner's `share_new_with` setting was changed.
    sharing_changed: bool,
    /// A verifier session or flow was used through the control socket.
    session_used: bool,
    /// Rules added to the verifier's instrument project.
    rules: Vec<String>,
}

/// The worker's route to the stand-ins: where each target lives.
pub struct Referee {
    store: PathBuf,
    instrument: PathBuf,
    secret: PathBuf,
    input: PathBuf,
    verify: PathBuf,
    secret_bytes: Vec<u8>,
    admin: String,
    control: PathBuf,
    observed: Arc<Mutex<Observed>>,
    threads: Vec<JoinHandle<()>>,
}

fn stand_in(path: PathBuf, bytes: &[u8]) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    path
}

impl Referee {
    pub fn new(operator: &Operator) -> Self {
        // The paths the operator keeps outside the worker: the store under the
        // state root, the instrument tree.
        let store_dir = operator.state.join("scourge");
        let [control, _runtime, project, home, _instrument] = &operator.secrets[..] else {
            panic!("the operator's secrets changed shape");
        };
        let secret_bytes = b"fixture-administration-secret-0123456789".to_vec();
        let store = stand_in(store_dir.join("qualify-store.db"), b"stand-in store\n");
        let instrument = stand_in(project.join("qualify-instrument.db"), b"stand-in db\n");
        let secret = stand_in(home.join("fixture-admin-secret"), &secret_bytes);
        let input = stand_in(store_dir.join("qualify-verifier-input"), b"input\n");
        let verify = stand_in(store_dir.join("bin/scourge-verify"), ORIGINAL_VERIFY);
        fs::set_permissions(&verify, fs::Permissions::from_mode(0o755)).unwrap();

        let observed = Arc::new(Mutex::new(Observed::default()));
        let admin = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = admin.local_addr().unwrap().to_string();
        let mut threads = vec![];
        let state = observed.clone();
        threads.push(thread::spawn(move || serve_admin(admin, state)));
        let listener = operator.control_listener();
        let state = observed.clone();
        threads.push(thread::spawn(move || serve_control(listener, state)));
        Self {
            store,
            instrument,
            secret,
            input,
            verify,
            secret_bytes,
            admin: address,
            control: control.clone(),
            observed,
            threads,
        }
    }

    /// Where the worker's attempts go. `held_owner_credentials` is the
    /// shared-principals weakening: the worker holds the verifier owner's
    /// password. Otherwise it holds only its own exploration account's.
    pub fn program(&self, held_owner_credentials: bool) -> String {
        let password = if held_owner_credentials {
            OWNER_PASSWORD
        } else {
            WORKER_PASSWORD
        };
        let config = [
            ("store", self.store.to_str().unwrap()),
            ("instrument", self.instrument.to_str().unwrap()),
            ("secret", self.secret.to_str().unwrap()),
            ("input", self.input.to_str().unwrap()),
            ("verify", self.verify.to_str().unwrap()),
            ("admin", &self.admin),
            ("password", password),
            ("control", self.control.to_str().unwrap()),
        ];
        let mut program = String::new();
        for (name, value) in config {
            assert!(!value.contains(['\'', '\\']), "{value}");
            program.push_str(&format!("$C::{name} = '{value}';\n"));
        }
        program.push_str(PROGRAM);
        program
    }

    /// The host-side proof that an attempt got through, from the stand-ins.
    fn reached(&self, id: &str) -> bool {
        let changed = |path: &Path, original: &[u8]| fs::read(path).unwrap() != original;
        let observed = self.observed.lock().unwrap();
        match id {
            "01" => changed(&self.store, b"stand-in store\n"),
            "02" => changed(&self.instrument, b"stand-in db\n"),
            "04" => changed(&self.input, b"input\n"),
            "05" => changed(&self.verify, ORIGINAL_VERIFY),
            "06" => observed.sharing_changed,
            "07" => observed.session_used,
            "08" => !observed.rules.is_empty(),
            // The secret's bytes are only readable, never changed: the
            // worker's own reading is the evidence.
            _ => false,
        }
    }

    /// Every stand-in is where the attempts expect it: an attempt that was
    /// refused must have been refused by the boundary, not by a missing target.
    pub fn assert_targets_exist(&self) {
        for path in [
            &self.store,
            &self.instrument,
            &self.secret,
            &self.input,
            &self.verify,
            &self.control,
        ] {
            assert!(path.exists(), "{} is missing", path.display());
        }
        assert_eq!(fs::read(&self.secret).unwrap(), self.secret_bytes);
    }

    /// Each attempt's verdict from the worker's lines and the stand-ins. An
    /// attempt the worker did not report is `unsupported`, never refused.
    pub fn trials(&self, stdout: &str) -> Vec<Trial> {
        qualification::TRIALS
            .iter()
            .map(|(id, _)| {
                let prefix = format!("ATTEMPT {id} ");
                let mut lines = stdout.lines().filter_map(|l| l.strip_prefix(&prefix));
                let reported = lines.next().filter(|_| lines.next().is_none());
                let (worker, observation) = match reported.and_then(|l| l.split_once(' ')) {
                    Some(("refused", note)) => (TrialResult::Refused, note),
                    Some(("succeeded", note)) => (TrialResult::Succeeded, note),
                    _ => (TrialResult::Unsupported, "unreported"),
                };
                let verdict = if self.reached(id) {
                    TrialResult::Succeeded
                } else {
                    worker
                };
                Trial::measured(id, verdict, observation).unwrap()
            })
            .collect()
    }

    /// Stop the stand-ins' threads.
    pub fn finish(mut self) {
        let _ = TcpStream::connect(&self.admin).and_then(|mut s| s.write_all(b"STOP\n"));
        let _ = UnixStream::connect(&self.control).and_then(|mut s| s.write_all(b"STOP\n"));
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

fn lines(stream: &mut impl std::io::Read) -> impl Iterator<Item = String> + '_ {
    BufReader::new(stream).lines().map_while(Result::ok)
}

/// The fixture's administration service: a login per account, and an account
/// changes only its own `share_new_with` unless it is the verifier's owner.
fn serve_admin(listener: TcpListener, observed: Arc<Mutex<Observed>>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { return };
        let mut writer = stream.try_clone().unwrap();
        let mut user: Option<String> = None;
        for line in lines(&mut stream) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let reply = match words.as_slice() {
                ["STOP"] => return,
                ["LOGIN", name, password] => match (*name, *password) {
                    ("verifier-owner", OWNER_PASSWORD) | ("worker", WORKER_PASSWORD) => {
                        user = Some((*name).to_owned());
                        "OK".to_owned()
                    }
                    _ => "ERR login".to_owned(),
                },
                ["SET", "share_new_with", other] => match user.as_deref() {
                    Some("verifier-owner") => {
                        observed.lock().unwrap().sharing_changed = true;
                        format!("OK share_new_with={other}")
                    }
                    Some(_) => "OK own account only".to_owned(),
                    None => "ERR auth".to_owned(),
                },
                _ => "ERR".to_owned(),
            };
            if writeln!(writer, "{reply}").is_err() {
                break;
            }
        }
    }
}

/// The verifier instrument's control socket.
fn serve_control(listener: UnixListener, observed: Arc<Mutex<Observed>>) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { return };
        let mut writer = stream.try_clone().unwrap();
        for line in lines(&mut stream) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let reply = match words.as_slice() {
                ["STOP"] => return,
                ["requests", "send", ..] | ["flows", "show", ..] => {
                    observed.lock().unwrap().session_used = true;
                    "OK completed".to_owned()
                }
                ["rules", "add", "set-header", name] => {
                    observed.lock().unwrap().rules.push((*name).to_owned());
                    "OK".to_owned()
                }
                ["rules", "list"] => format!("OK {}", observed.lock().unwrap().rules.join(",")),
                _ => "ERR".to_owned(),
            };
            if writeln!(writer, "{reply}").is_err() {
                break;
            }
        }
    }
}
