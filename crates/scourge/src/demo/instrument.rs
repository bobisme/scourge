use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::fs::{Mode, OFlags, open};
use scourge_core::{
    canonical::Sha256Digest, teapot::BoundEngine, workspace::TeapotProjectAuthority,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::process::{self, OwnedChild};

const PIN: &str = include_str!("../../../../fixtures/contracts/teapot-main/manifest.json");
const MAX_BINARY: u64 = 384 * 1024 * 1024;
/// The verifier project's session that holds its oob client secret, and
/// the secret's reference as `oob.client` names it.
const OOB_SESSION: &str = "scourge_oob";
const OOB_CLIENT: &str = "scourge_oob.client";
pub(super) const VERIFIER_SESSIONS: [&str; 5] = [
    "alice",
    "bob",
    "alice_verify",
    "bob_verify",
    "scourge_anonymous",
];
pub(super) const AUTHENTICATED_SESSIONS: [&str; 6] = [
    "alice",
    "bob",
    "alice_same",
    "alice_verify",
    "bob_verify",
    "alice_verify_same",
];
pub(super) const PREPARED_SESSIONS: [&str; 7] = [
    "alice",
    "bob",
    "alice_same",
    "alice_verify",
    "bob_verify",
    "alice_verify_same",
    "scourge_anonymous",
];

pub(super) struct IdentityFlow {
    pub(super) session: &'static str,
    pub(super) flow: u64,
    pub(super) status: u64,
    pub(super) response_body: Vec<u8>,
    pub(super) subject: Option<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PassCounter {
    pub(super) native_pass_digest: Sha256Digest,
    pub(super) total: u64,
    pub(super) spent: u64,
    pub(super) left: u64,
    pub(super) unused: u64,
}

pub(crate) fn qualified_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let pin: serde_json::Value = serde_json::from_str(PIN)?;
    let file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(process::invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BINARY + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BINARY
        || Some(Sha256Digest::of(&bytes).as_str()) != pin["binary_sha256"].as_str()
    {
        return Err(process::invalid());
    }
    Ok(bytes)
}

pub(crate) struct Instrument {
    pub(crate) paths: TeapotProjectAuthority,
    pub(crate) pass: PathBuf,
}

/// How a Teapot session authenticates to the target.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SessionAuth<'a> {
    /// The standard-input value is this cookie's value.
    Cookie(&'a str),
    /// The standard-input value is this request header's whole value.
    Header(&'a str),
}

/// The dry-run create macro of one operator registry entry.
#[derive(Clone, Debug)]
pub(crate) struct OperatorMacro {
    pub name: String,
    pub method: String,
    pub collection: String,
}

impl Instrument {
    pub(super) fn new(home: &Path, runtime: &Path) -> Self {
        Self {
            paths: TeapotProjectAuthority {
                executable: home.join("teapot"),
                project: home.join("project"),
                home: home.to_owned(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: Some(runtime.to_owned()),
                wrapper: false,
            },
            pass: home.join("demo.pass.toml"),
        }
    }

    /// The verifier's Teapot project for an operator runtime: the staged
    /// executable, project and control-socket directory live in the
    /// operator's private `home`, and the engine runs with the operator's
    /// own pass file.
    pub(crate) fn operator(home: &Path, pass: &Path) -> Self {
        Self {
            paths: TeapotProjectAuthority {
                executable: home.join("teapot"),
                project: home.join("project"),
                home: home.to_owned(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: Some(home.join("run")),
                wrapper: false,
            },
            pass: pass.to_owned(),
        }
    }

    pub(crate) fn stage(&self, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o500)
            .open(&self.paths.executable)?;
        // A failed write (a full disk, an exceeded quota) must not leave a
        // partial executable behind: it would keep holding the space whose
        // lack caused the failure, and it is not a qualified engine.
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(error) = written {
            drop(file);
            let _ = fs::remove_file(&self.paths.executable);
            return Err(error);
        }
        fs::create_dir(&self.paths.project)?;
        Ok(())
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new(&self.paths.executable);
        command
            .env_clear()
            .env("HOME", &self.paths.home)
            .env(
                "XDG_RUNTIME_DIR",
                self.paths.runtime_dir.as_ref().expect("runtime"),
            )
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .current_dir(&self.paths.project)
            .arg("--project")
            .arg(&self.paths.project)
            .arg("--json")
            .args(words);
        command
    }

    pub(super) fn configure(
        &self,
        target: SocketAddr,
        expires: OffsetDateTime,
        cookies: &[String; 6],
    ) -> io::Result<Sha256Digest> {
        let from = (OffsetDateTime::now_utc() - time::Duration::minutes(1))
            .format(&Rfc3339)
            .map_err(io::Error::other)?;
        let until = expires.format(&Rfc3339).map_err(io::Error::other)?;
        let port = target.port();
        let pass = format!(
            r#"format = 1
id = "pass.development-fixture"
name = "Scourge local tutorial"

[approval]
owner = "Scourge demo"
reference = "owned-loopback-fixture"
operator = "Scourge demo"
valid_from = "{from}"
valid_until = "{until}"
revoked = false

[[destination]]
label = "owned-loopback"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]

[ceilings]
requests = 2000
"#
        );
        let mut pass_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.pass)?;
        pass_file.write_all(pass.as_bytes())?;
        pass_file.sync_all()?;
        self.provision(
            "127.0.0.1",
            &format!("http://{target}"),
            AUTHENTICATED_SESSIONS
                .into_iter()
                .zip(cookies)
                .map(|(name, cookie)| {
                    (
                        name,
                        SessionAuth::Cookie("scourge_session"),
                        cookie.as_str(),
                    )
                }),
            &[],
        )?;
        Ok(Sha256Digest::of(pass.as_bytes()))
    }

    /// Initialize the verifier project: scope `host`, require and block on
    /// the pass, create one cookie session per `(name, cookie, value)` and the
    /// anonymous session, and install the registry's plant macros for
    /// `origin`. Each credential value reaches Teapot on standard input only,
    /// never in an argv.
    pub(crate) fn provision<'a>(
        &self,
        host: &str,
        origin: &str,
        sessions: impl IntoIterator<Item = (&'a str, SessionAuth<'a>, &'a str)>,
        operator_macros: &[OperatorMacro],
    ) -> io::Result<()> {
        process::native(&mut self.command(&["projects", "init"]), None)?;
        process::native(&mut self.command(&["scope", "add", host]), None)?;
        process::native(
            &mut self.command(&["config", "set", "pass.relay", "block"]),
            None,
        )?;
        process::native(
            &mut self.command(&["config", "set", "pass.required", "true"]),
            None,
        )?;
        // A session may hold several credentials: they arrive together, in
        // order, under one name.
        let mut grouped: Vec<(&str, Vec<(SessionAuth<'a>, &str)>)> = Vec::new();
        for (name, auth, value) in sessions {
            match grouped.last_mut() {
                Some((last, parts)) if *last == name => parts.push((auth, value)),
                _ => grouped.push((name, vec![(auth, value)])),
            }
        }
        for (name, parts) in &grouped {
            self.create_session(name, host, origin, parts)?;
        }
        process::native(
            &mut self.command(&["sessions", "create", "scourge_anonymous"]),
            None,
        )?;
        self.install_macros(origin, operator_macros)
    }

    /// Make the verifier's project a client of the operator's
    /// `teapot oob serve` (bn-3pt6): the client secret goes into the
    /// `scourge_oob` session on standard input, never in an argv, and the
    /// `[oob]` config names the server, its pin and that secret.
    pub(crate) fn bind_oob(&self, server: &str, pin: &str, secret: &str) -> io::Result<()> {
        process::native(
            &mut self.command(&[
                "sessions",
                "create",
                OOB_SESSION,
                "--origin",
                server,
                "--secret",
                "client=-",
            ]),
            Some(secret),
        )?;
        for (key, value) in [
            ("oob.server", server),
            ("oob.pin", pin),
            ("oob.client", OOB_CLIENT),
        ] {
            process::native(&mut self.command(&["config", "set", key, value]), None)?;
        }
        Ok(())
    }

    /// One Teapot session with all its credentials. The first value goes to
    /// Teapot on standard input; any further value goes through an
    /// owner-only file in the runtime home that is removed at once. A value
    /// is never in an argv.
    fn create_session(
        &self,
        name: &str,
        host: &str,
        origin: &str,
        parts: &[(SessionAuth<'_>, &str)],
    ) -> io::Result<()> {
        let staging = self.paths.home.join("credential-staging");
        let result = (|| {
            let mut args: Vec<String> = ["sessions", "create", name]
                .into_iter()
                .map(str::to_owned)
                .collect();
            if parts
                .iter()
                .any(|(auth, _)| matches!(auth, SessionAuth::Cookie(_)))
            {
                args.extend(["--domain".to_owned(), host.to_owned()]);
            }
            // Teapot sends a header only to an origin the session names.
            if parts
                .iter()
                .any(|(auth, _)| matches!(auth, SessionAuth::Header(_)))
            {
                args.extend(["--origin".to_owned(), origin.to_owned()]);
            }
            let mut stdin = None;
            for (index, (auth, value)) in parts.iter().enumerate() {
                let source = if index == 0 {
                    stdin = Some(*value);
                    "-".to_owned()
                } else {
                    fs::create_dir_all(&staging)?;
                    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
                    let file = staging.join(format!("credential-{index}"));
                    let mut handle = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&file)?;
                    handle.write_all(value.as_bytes())?;
                    format!("@{}", file.display())
                };
                match auth {
                    SessionAuth::Cookie(cookie) => {
                        // One `--cookie=NAME=SOURCE` word: an RFC 6265
                        // name may start with `-`, which a separate value
                        // word would hand the parser as a flag.
                        args.push(format!("--cookie={cookie}={source}"));
                    }
                    SessionAuth::Header(header) => {
                        args.extend(["--header".to_owned(), format!("{header}: {source}")]);
                    }
                }
            }
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            process::native(&mut self.command(&words), stdin).map(|_| ())
        })();
        let _ = fs::remove_dir_all(&staging);
        result
    }

    pub(super) fn capture_identities(&self, target: SocketAddr) -> io::Result<Vec<IdentityFlow>> {
        let url = format!("http://{target}/app/api/me");
        PREPARED_SESSIONS
            .into_iter()
            .map(|session| {
                let sent = process::native(
                    &mut self.command(&["requests", "send", "GET", &url, "--session", session]),
                    None,
                )?;
                let flow = sent["sent"]["flow"].as_u64().ok_or_else(process::invalid)?;
                let status = sent["sent"]["status"]
                    .as_u64()
                    .ok_or_else(process::invalid)?;
                let shown = process::native(
                    &mut self.command(&[
                        "flows",
                        "show",
                        &flow.to_string(),
                        "--part",
                        "response",
                        "--max-body",
                        "4096",
                    ]),
                    None,
                )?;
                let detail = &shown["flow"];
                let body = detail["response_body"]
                    .as_str()
                    .ok_or_else(process::invalid)?
                    .as_bytes()
                    .to_vec();
                let complete = detail["state"] == "complete"
                    && sent["sent"]["session"]["name"] == session
                    && sent["sent"]["session"]["source"] == "flag"
                    && detail["method"] == "GET"
                    && detail["url"] == url
                    && detail["status"].as_u64() == Some(status)
                    && detail["response_body_info"]["whole"] == true;
                if !complete
                    || (session == "scourge_anonymous" && status != 401)
                    || (session != "scourge_anonymous" && status != 200)
                {
                    return Err(process::invalid());
                }
                let subject = if status == 200 {
                    Some(
                        serde_json::from_slice::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|value| value["id"].as_str().map(str::to_owned))
                            .ok_or_else(process::invalid)?,
                    )
                } else {
                    None
                };
                Ok(IdentityFlow {
                    session,
                    flow,
                    status,
                    response_body: body,
                    subject,
                })
            })
            .collect()
    }

    pub(super) fn request_counter(&self) -> io::Result<PassCounter> {
        let shown = process::native(&mut self.command(&["pass", "show"]), None)?;
        let pass = &shown["pass"];
        let rows = pass["ceilings"].as_array().ok_or_else(process::invalid)?;
        let requests = rows
            .iter()
            .find(|row| row["counter"] == "requests")
            .ok_or_else(process::invalid)?;
        if pass["state"] != "bound" || pass["relay"] != "block" || pass["required"] != true {
            return Err(process::invalid());
        }
        Ok(PassCounter {
            native_pass_digest: pass["digest"]
                .as_str()
                .and_then(|value| value.strip_prefix("sha256:"))
                .and_then(|value| value.parse().ok())
                .ok_or_else(process::invalid)?,
            total: requests["total"].as_u64().ok_or_else(process::invalid)?,
            spent: requests["spent"].as_u64().ok_or_else(process::invalid)?,
            left: requests["left"].as_u64().ok_or_else(process::invalid)?,
            unused: requests["unused"].as_u64().ok_or_else(process::invalid)?,
        })
    }

    /// `operator_macros` name the dry-run create of each operator registry
    /// entry; the compiled fixture macros always install.
    fn install_macros(&self, origin: &str, operator_macros: &[OperatorMacro]) -> io::Result<()> {
        let directory = self.paths.project.join(".teapot/macros");
        fs::create_dir_all(&directory)?;
        for (name, route) in [
            ("order", "orders"),
            ("invoice", "invoices"),
            ("tenant-note", "tenant-notes"),
            ("bulletin", "bulletins"),
            ("catalog-entry", "catalog"),
            ("private-report", "private-reports"),
            ("cached-report", "cached-reports"),
            ("login-report", "login-reports"),
            ("stale-report", "stale-reports"),
            ("forbidden-report", "forbidden-reports"),
            ("echo-report", "echo-reports"),
            ("expiring-report", "expiring-reports"),
        ] {
            let body = format!(
                "format = 1\n\n[[steps]]\nstate_changing = true\n[steps.request]\nmethod = \"POST\"\nurl = \"{origin}/app/api/{route}\"\n"
            );
            fs::write(directory.join(format!("create-{name}.toml")), body)?;
        }
        for OperatorMacro {
            name,
            method,
            collection,
        } in operator_macros
        {
            let body = format!(
                "format = 1\n\n[[steps]]\nstate_changing = true\n[steps.request]\nmethod = \"{method}\"\nurl = \"{origin}{collection}\"\n"
            );
            fs::write(directory.join(format!("{name}.toml")), body)?;
        }
        Ok(())
    }

    pub(super) fn start(&self) -> io::Result<OwnedChild> {
        let _ = qualified_bytes(&self.paths.executable)?;
        let mut command = self.command(&[
            "proxy",
            "start",
            "--listen",
            "127.0.0.1:0",
            "--lock-policy",
            "--pass",
            self.pass.to_str().ok_or_else(process::invalid)?,
        ]);
        let supervisor = rustix::process::getpid();
        // SAFETY: the pre-exec closure only calls Linux process syscalls and
        // constructs an OS error. The second check closes the parent-exit race.
        unsafe {
            command.pre_exec(move || {
                rustix::process::set_parent_process_death_signal(Some(
                    rustix::process::Signal::KILL,
                ))?;
                if rustix::process::getppid() != Some(supervisor) {
                    return Err(io::Error::from_raw_os_error(
                        rustix::io::Errno::CHILD.raw_os_error(),
                    ));
                }
                Ok(())
            });
        }
        OwnedChild::spawn(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        )
    }

    /// Start the engine in the background for an operator runtime and
    /// return its process ID. The engine outlives this command; the
    /// operator stops it with the printed `proxy stop` host step.
    pub(crate) fn start_detached(&self) -> io::Result<u32> {
        let _ = qualified_bytes(&self.paths.executable)?;
        let reply = process::native(
            &mut self.command(&[
                "proxy",
                "start",
                "--listen",
                "127.0.0.1:0",
                "--lock-policy",
                "--pass",
                self.pass.to_str().ok_or_else(process::invalid)?,
                "--detach",
            ]),
            None,
        )?;
        reply["proxy"]["engine"]["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or_else(process::invalid)
    }

    /// The host step that stops this project's engine, as an argv.
    pub(crate) fn stop_argv(&self) -> Option<Vec<String>> {
        let mut argv = self.paths.exploration_argv()?;
        argv.extend(["proxy".to_owned(), "stop".to_owned()]);
        Some(argv)
    }

    pub(crate) fn ready(&self, owned_pid: u32) -> io::Result<BoundEngine> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(reply) = process::native(&mut self.command(&["proxy", "status"]), None)
                && let Some(status) = reply["proxy"]["engine"].as_object()
            {
                let value = serde_json::Value::Object(status.clone());
                let listener: SocketAddr = value["listener"]
                    .as_str()
                    .and_then(|text| text.parse().ok())
                    .ok_or_else(process::invalid)?;
                if value["pid"].as_u64() != Some(u64::from(owned_pid))
                    || value["project"].as_str() != self.paths.project.to_str()
                    || value["pass"].as_str() != self.pass.to_str()
                    || value["mode"] != "regular"
                    || value["policy_locked"] != true
                    || listener.ip() != std::net::Ipv4Addr::LOCALHOST
                {
                    return Err(process::invalid());
                }
                let pass = process::native(&mut self.command(&["pass", "show"]), None)?;
                if pass["pass"]["relay"] != "block" || pass["pass"]["required"] != true {
                    return Err(process::invalid());
                }
                return Ok(BoundEngine {
                    instance: value["instance"]
                        .as_str()
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(process::invalid)?,
                    project_id: value["project_id"]
                        .as_str()
                        .and_then(|v| v.parse().ok())
                        .ok_or_else(process::invalid)?,
                    enforced: value["enforced"].as_bool().ok_or_else(process::invalid)?,
                    policy_locked: value["policy_locked"]
                        .as_bool()
                        .ok_or_else(process::invalid)?,
                });
            }
            if Instant::now() >= deadline {
                return Err(process::invalid());
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub(crate) fn stop(&self) -> io::Result<()> {
        process::native(&mut self.command(&["proxy", "stop"]), None).map(|_| ())
    }
}
