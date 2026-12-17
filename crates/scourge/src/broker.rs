//! `scourge serve` and its socket client (isolated custody, M2.4.1).
//!
//! The broker runs outside the worker boundary under the operator's account.
//! It owns the stores and the operator binding: every forwarded command runs
//! as a fresh `scourge` process started by the broker, with the broker's own
//! environment, so the verifier and every native tool are started outside the
//! worker boundary. The worker's `scourge` is a client selected by
//! [`SOCKET_ENV`]. It sends its argv, directory and presentation inputs and
//! prints the broker's stdout, stderr and exit status unchanged.
//!
//! Frames are a 4-byte big-endian length and a payload. Requests are limited
//! to [`MAX_REQUEST`] bytes and must arrive within [`REQUEST_TIMEOUT`];
//! each captured output stream is limited to [`MAX_STREAM`] bytes.

use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Read, Write},
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use clap::{Args as ClapArgs, ValueEnum};
use scourge_core::{
    ids::WireText,
    response::Context,
    wire::{
        ActionEffect, Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, ResponseV1, Transport,
        TransportKind,
    },
};

use crate::{
    Command, EngagementCommand, Format, ObjectId, command_name, dispatched_command, emit_response,
    format_selection,
};

/// Set by the operator's worker setup to the mounted broker socket. When it
/// is present, `scourge` forwards every command to that socket.
pub const SOCKET_ENV: &str = "SCOURGE_BROKER_SOCKET";
/// The largest request payload: argv, directory and presentation inputs.
pub const MAX_REQUEST: usize = 1 << 20;
/// The largest stdout or stderr the broker relays for one command.
pub const MAX_STREAM: usize = 8 << 20;
const MAX_RESPONSE: usize = 2 * MAX_STREAM + 64;
/// A client must deliver its whole request within this time.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client waits for the command's outcome. A verify run is bounded
/// by its own native timeouts well inside this.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(3600);
/// Connections handled at once. Further connections wait in the backlog.
const MAX_CONNECTIONS: usize = 16;
const MAGIC: &[u8] = b"scourge.broker.v1\n";

#[derive(Clone, Debug, Eq, PartialEq, ClapArgs)]
pub struct ServeArgs {
    /// Unix socket to create. Its directory must belong to this account and
    /// be closed to other users.
    #[arg(long, value_name = "PATH")]
    pub socket: Option<PathBuf>,
    /// Also serve the worker's exploration relay: a Unix socket forwarded to
    /// --proxy. Same directory rules as --socket.
    #[arg(long, value_name = "PATH", requires = "proxy")]
    pub relay: Option<PathBuf>,
    /// The exploration project's proxy listener, HOST:PORT on loopback.
    #[arg(long, value_name = "HOST:PORT", requires = "relay")]
    pub proxy: Option<String>,
}

/// One forwarded invocation. Every field is raw bytes so the broker sees
/// exactly what a direct invocation would.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Request {
    cwd: OsString,
    format: Option<OsString>,
    terminal: bool,
    agent: Option<OsString>,
    args: Vec<OsString>,
}

/// The relayed outcome: exit status and both streams, byte for byte.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Reply {
    exit: u8,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_optional(out: &mut Vec<u8>, bytes: Option<&OsStr>) {
    match bytes {
        Some(bytes) => {
            out.push(1);
            put(out, bytes.as_bytes());
        }
        None => out.push(0),
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        Some(Self {
            bytes: bytes.strip_prefix(MAGIC)?,
        })
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        if self.bytes.len() < length {
            return None;
        }
        let (head, tail) = self.bytes.split_at(length);
        self.bytes = tail;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn length(&mut self) -> Option<usize> {
        let bytes = self.take(4)?;
        usize::try_from(u32::from_be_bytes(bytes.try_into().ok()?)).ok()
    }

    fn field(&mut self) -> Option<&'a [u8]> {
        let length = self.length()?;
        self.take(length)
    }

    fn os(&mut self) -> Option<OsString> {
        let bytes = self.field()?;
        // Process arguments, paths and environment values never hold NUL.
        (!bytes.contains(&0)).then(|| OsString::from_vec(bytes.to_vec()))
    }

    fn optional(&mut self) -> Option<Option<OsString>> {
        match self.byte()? {
            0 => Some(None),
            1 => self.os().map(Some),
            _ => None,
        }
    }

    fn finish<T>(self, value: T) -> Option<T> {
        self.bytes.is_empty().then_some(value)
    }
}

impl Request {
    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put(&mut out, self.cwd.as_bytes());
        put_optional(&mut out, self.format.as_deref());
        out.push(u8::from(self.terminal));
        put_optional(&mut out, self.agent.as_deref());
        out.extend_from_slice(
            &u32::try_from(self.args.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for arg in &self.args {
            put(&mut out, arg.as_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut decoder = Decoder::new(bytes)?;
        let cwd = decoder.os()?;
        let format = decoder.optional()?;
        let terminal = match decoder.byte()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let agent = decoder.optional()?;
        let count = decoder.length()?;
        // Each argument needs at least its length prefix.
        if count > decoder.bytes.len() / 4 {
            return None;
        }
        let args = (0..count)
            .map(|_| decoder.os())
            .collect::<Option<Vec<_>>>()?;
        decoder.finish(Self {
            cwd,
            format,
            terminal,
            agent,
            args,
        })
    }

    fn argv(&self) -> Vec<OsString> {
        std::iter::once(OsString::from("scourge"))
            .chain(self.args.iter().cloned())
            .collect()
    }
}

impl Reply {
    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.exit);
        put(&mut out, &self.stdout);
        put(&mut out, &self.stderr);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut decoder = Decoder::new(bytes)?;
        let exit = decoder.byte()?;
        let stdout = decoder.field()?.to_vec();
        let stderr = decoder.field()?.to_vec();
        if stdout.len() > MAX_STREAM || stderr.len() > MAX_STREAM {
            return None;
        }
        decoder.finish(Self {
            exit,
            stdout,
            stderr,
        })
    }

    /// Render a broker-side envelope exactly as a direct invocation would.
    fn render(response: ResponseV1, format: Format) -> Self {
        let mut reply = Self::default();
        reply.exit = emit_response(response, format, &mut reply.stdout, &mut reply.stderr)
            .unwrap_or_else(|_| ErrorCode::DependencyUnavailable.exit_code());
        reply
    }
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

/// Read one frame of at most `limit` bytes before `deadline`. The length is
/// checked before any payload is buffered.
fn read_frame(stream: &mut UnixStream, limit: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    read_until(stream, &mut length, deadline)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut payload = vec![0; length];
    read_until(stream, &mut payload, deadline)?;
    Ok(payload)
}

fn read_until(stream: &mut UnixStream, buffer: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid response text")
}

fn context_for(argv: &[OsString]) -> Context {
    Context {
        command: command_name(argv).map(text),
        ..Context::default()
    }
}

fn status_next(context: &Context, mut response: ResponseV1) -> ResponseV1 {
    response
        .next
        .push(context.action(ActionEffect::None, [text("status")]));
    response
}

fn refuse(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    status_next(
        context,
        context.failure(code, message, CommitStatus::NotCommitted, Effect::None),
    )
}

/// The command may have run, but its outcome did not reach the caller.
fn outcome_unknown(context: &Context, message: &'static str) -> ResponseV1 {
    status_next(
        context,
        context.failure(
            ErrorCode::EffectUnknown,
            message,
            CommitStatus::Unknown,
            Effect::Unknown,
        ),
    )
}

/// Why the broker refuses a worker's command. Every refusal is
/// `AUTHORITY_REQUIRED` with nothing committed and nothing sent; the advice
/// type names the reason. The worker/operator split is documented in the
/// custody ADR's "Broker socket" section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WorkerRefusal {
    /// `serve`: the broker never starts a broker for a client.
    NestedBroker,
    /// `init` and `engagement add`: creating or amending an engagement, which
    /// is also the only route to admitting a policy rule (INV-39).
    EngagementAmendment,
    /// `demo` and `engagement draft`: operator setup that binds runtime
    /// authority or reads operator files and the bound Teapot project.
    OperatorSetup,
    /// `engagement check`: sends identity probes and plants under the
    /// verifier's sessions, outside the verification-run cap (INV-49).
    VerifierSession,
    /// `show teapot:flow:N`, or `lead add --flow N` for a flow a verifier run
    /// recorded: the verifier's flows stay outside the boundary (INV-49).
    VerifierFlow,
    /// `bundle export`: the bundle ships the verifier's flows and identity
    /// probes, which carry its session material (INV-49, INV-23).
    VerifierExport,
    /// A disposition of a lead with linked verification records, or a change
    /// to the class, property or slots those records bind (INV-39).
    RecordedLead,
    /// `repair index`: a local write to the coordination store's derived
    /// state, run on the operator's side only.
    LocalRepair,
    /// `run dispose`: the operator disposes of a run whose effects stay
    /// unknown and releases its conflict keys (plan §7.5).
    RunDisposition,
    /// `run release`: removes a verified lead's held reproduction under the
    /// verifier's owner session (bn-23m6). The agent only marks the object
    /// releasable by writing its report; no worker exemption (INV-49).
    HeldRelease,
    /// `engagement close` and `engagement stop`: the operator ends the
    /// engagement or fences its runs (plan §7.1, §7.7). Close can accept
    /// owed cleanup and unknown effects by name (INV-19); neither is on the
    /// agent's path.
    EngagementLifecycle,
}

impl WorkerRefusal {
    pub(crate) fn advice_type(self) -> &'static str {
        match self {
            Self::NestedBroker => "worker-nested-broker",
            Self::EngagementAmendment => "worker-engagement-amendment",
            Self::OperatorSetup => "worker-operator-setup",
            Self::VerifierSession => "worker-verifier-session",
            Self::VerifierFlow => "worker-verifier-flow",
            Self::VerifierExport => "worker-verifier-export",
            Self::RecordedLead => "worker-recorded-lead",
            Self::LocalRepair => "worker-local-repair",
            Self::RunDisposition => "worker-run-disposition",
            Self::HeldRelease => "worker-verifier-session",
            Self::EngagementLifecycle => "worker-engagement-lifecycle",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::NestedBroker => "The broker does not start a broker for a client.",
            Self::EngagementAmendment => {
                "Creating or amending an engagement, and admitting a policy rule with it, is an operator action. The broker refuses it from the worker."
            }
            Self::OperatorSetup => {
                "This is operator setup, run outside the worker boundary. The broker refuses it from the worker."
            }
            Self::VerifierSession => {
                "Engagement check sends under the verifier's sessions. Only the operator runs it; the worker reaches the target through verify."
            }
            Self::VerifierFlow => {
                "Flows recorded by verifier runs stay outside the worker boundary. Use run show for run metadata."
            }
            Self::VerifierExport => {
                "A bundle ships the flows the verifier recorded. Only the operator exports one, outside the worker boundary."
            }
            Self::LocalRepair => {
                "Repairing the local record index rewrites coordination state from the evidence store. Only the operator runs it, outside the worker boundary."
            }
            Self::RunDisposition => {
                "Disposing of a run whose effects are unknown releases the conflicts that block later runs. Only the operator does it, outside the worker boundary; use run show for the run."
            }
            Self::HeldRelease => {
                "Releasing a held reproduction sends a removal under the verifier's owner session. Only the operator runs it; the worker's reproduction report marks the object releasable."
            }
            Self::EngagementLifecycle => {
                "Closing or stopping the engagement is an operator action, run outside the worker boundary. The broker refuses it from the worker."
            }
            Self::RecordedLead => {
                "This lead has verification records. Only the operator disposes of it or changes its class, property or slots; record an objection with finding object instead."
            }
        }
    }

    /// The typed refusal: nothing committed, nothing sent.
    pub(crate) fn refuse(self, context: &Context) -> ResponseV1 {
        let mut response = refuse(context, ErrorCode::AuthorityRequired, self.message());
        response.advice.push(Advice {
            level: AdviceLevel::Error,
            r#type: self.advice_type().parse().expect("valid advice type"),
            message: text(self.message()),
        });
        response
    }

    /// The refusal that depends only on the command line.
    fn of(command: &Command) -> Option<Self> {
        match command {
            Command::Serve(_) => Some(Self::NestedBroker),
            Command::Init { .. }
            | Command::Engagement {
                action: Some(EngagementCommand::Add { .. }),
            } => Some(Self::EngagementAmendment),
            Command::Demo(_)
            | Command::Engagement {
                action: Some(EngagementCommand::Draft(_)),
            }
            | Command::Work {
                action: Some(crate::work::WorkCommand::Start(_)),
            } => Some(Self::OperatorSetup),
            Command::Engagement {
                action: Some(EngagementCommand::Check(_)),
            } => Some(Self::VerifierSession),
            Command::Engagement {
                action: Some(EngagementCommand::Close(_) | EngagementCommand::Stop(_)),
            } => Some(Self::EngagementLifecycle),
            Command::Repair { .. } => Some(Self::LocalRepair),
            Command::Run {
                action: Some(crate::run::RunCommand::Dispose { .. }),
            } => Some(Self::RunDisposition),
            Command::Run {
                action: Some(crate::run::RunCommand::Release { .. }),
            } => Some(Self::HeldRelease),
            Command::Bundle {
                action: Some(crate::bundle::BundleCommand::Export(_)),
            } => Some(Self::VerifierExport),
            Command::Show {
                id: Some(ObjectId::TeapotFlow(_)),
                ..
            } => Some(Self::VerifierFlow),
            _ => None,
        }
    }
}

/// Set by the broker on every command it runs for the worker, after removing
/// any inherited value. Handlers read it only to refuse more: dispositions of
/// recorded leads and verifier flows, which need the stores to decide. It
/// grants nothing, so a value set outside the broker only restricts.
pub(crate) const CALLER_ENV: &str = "SCOURGE_BROKER_CALLER";

/// Whether this process runs a command the broker accepted from the worker.
pub(crate) fn from_worker() -> bool {
    env::var_os(CALLER_ENV).is_some_and(|value| value == "worker")
}

/// Decide whether the broker runs a forwarded command. This is the one place
/// for worker-side refusals that the command line decides: the broker is
/// outside the worker boundary, so a refusal here cannot be bypassed from
/// inside it, and nothing is started. Refusals that depend on stored state
/// are made by the handler the broker starts, which sees [`CALLER_ENV`].
/// Help, a version and a parse error reach no handler, so they pass.
fn admit(argv: &[OsString], context: &Context) -> Option<ResponseV1> {
    WorkerRefusal::of(&dispatched_command(argv)?).map(|refusal| refusal.refuse(context))
}

/// `scourge serve`. Returns only when the broker cannot start; once it is
/// listening it prints one ready envelope and serves until it is stopped.
pub(crate) fn serve(context: Context, args: &ServeArgs, format: Format) -> ResponseV1 {
    let Some(socket) = &args.socket else {
        return refuse(&context, ErrorCode::UsageError, "Provide --socket PATH.");
    };
    let endpoint = match socket_endpoint(socket) {
        Ok(endpoint) => endpoint,
        Err(message) => return refuse(&context, ErrorCode::UsageError, message),
    };
    // The exploration relay (bn-13w6) is checked before anything is bound.
    let relay = match (&args.relay, &args.proxy) {
        (Some(relay), Some(proxy)) => {
            let target = match crate::relay::check_target(proxy) {
                Ok(target) => target,
                Err(message) => return refuse(&context, ErrorCode::UsageError, message),
            };
            let relay_endpoint = match socket_endpoint(relay) {
                Ok(endpoint) => endpoint,
                Err(message) => return refuse(&context, ErrorCode::UsageError, message),
            };
            if relay == socket {
                return refuse(
                    &context,
                    ErrorCode::UsageError,
                    "The relay and broker sockets must differ.",
                );
            }
            Some((relay, relay_endpoint, target))
        }
        _ => None,
    };
    let listener = match bind(socket) {
        Ok(listener) => listener,
        Err(refusal) => return refuse(&context, refusal.0, refusal.1),
    };
    let relayed = match relay {
        Some((path, relay_endpoint, target)) => {
            let started = bind(path).and_then(|relay| {
                crate::relay::start(relay, target).map_err(|_| {
                    (
                        ErrorCode::DependencyUnavailable,
                        "The relay could not be started.",
                    )
                })
            });
            if let Err(refusal) = started {
                return refuse(&context, refusal.0, refusal.1);
            }
            Some((relay_endpoint, target))
        }
        None => None,
    };
    let mut ready = context.success("serving");
    if let Some((relay_endpoint, target)) = relayed {
        ready.extensions.insert(
            "relay".into(),
            serde_json::json!({"socket": relay_endpoint, "proxy": target.to_string()}),
        );
    }
    ready.transport = Some(Transport {
        kind: TransportKind::Broker,
        endpoint,
        action: Some(context.action(ActionEffect::None, [text("status")])),
    });
    {
        let mut stdout = io::stdout().lock();
        // The operator's supervisor reads this line to learn the broker is
        // listening. A closed stdout does not stop the broker.
        let _ = emit_response(ready, format, &mut stdout, &mut io::stderr().lock());
        let _ = stdout.flush();
    }
    accept(&listener, MAX_CONNECTIONS, handle);
    // Accepting failed for good. The ready envelope was the only output.
    std::process::exit(i32::from(ErrorCode::DependencyUnavailable.exit_code()));
}

/// An absolute UTF-8 socket path that fits a Unix socket address.
fn socket_endpoint(socket: &Path) -> Result<WireText, &'static str> {
    let endpoint = socket
        .to_str()
        .filter(|_| socket.is_absolute())
        .and_then(|path| path.parse::<WireText>().ok())
        .ok_or("The socket must be an absolute UTF-8 path.")?;
    // sockaddr_un holds 108 bytes including the terminating NUL.
    if endpoint.as_str().len() > 107 {
        return Err("The socket path is longer than a Unix socket address allows.");
    }
    Ok(endpoint)
}

type Refusal = (ErrorCode, &'static str);

/// Create the socket with owner-only permissions in a directory that only
/// this account can change, replacing a stale socket that nobody serves.
pub(crate) fn bind(socket: &Path) -> Result<UnixListener, Refusal> {
    const UNSAFE_DIRECTORY: Refusal = (
        ErrorCode::CustodyUnavailable,
        "The socket directory must belong to this account and be closed to other users.",
    );
    let directory = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or(UNSAFE_DIRECTORY)?;
    let metadata = std::fs::symlink_metadata(directory).map_err(|_| {
        (
            ErrorCode::DependencyUnavailable,
            "The socket directory does not exist.",
        )
    })?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
    {
        return Err(UNSAFE_DIRECTORY);
    }
    match std::fs::symlink_metadata(socket) {
        Ok(existing) if existing.file_type().is_socket() => match UnixStream::connect(socket) {
            Ok(_) => {
                return Err((
                    ErrorCode::DependencyUnavailable,
                    "Another broker already serves this socket.",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(socket).map_err(|_| {
                    (
                        ErrorCode::DependencyUnavailable,
                        "The stale socket could not be removed.",
                    )
                })?;
            }
            Err(_) => {
                return Err((
                    ErrorCode::DependencyUnavailable,
                    "The existing socket could not be checked.",
                ));
            }
        },
        Ok(_) => {
            return Err((
                ErrorCode::UsageError,
                "The socket path exists and is not a socket.",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err((
                ErrorCode::DependencyUnavailable,
                "The socket path could not be checked.",
            ));
        }
    }
    // The socket is created owner-only; nothing else runs in this process yet.
    let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let bound = UnixListener::bind(socket);
    rustix::process::umask(previous);
    let listener = bound.map_err(|_| {
        (
            ErrorCode::DependencyUnavailable,
            "The broker socket could not be created.",
        )
    })?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600)).map_err(|_| {
        (
            ErrorCode::DependencyUnavailable,
            "The broker socket could not be restricted.",
        )
    })?;
    Ok(listener)
}

/// Accept connections and run `handle` on each, at most `limit` at once.
pub(crate) fn accept(
    listener: &UnixListener,
    limit: usize,
    handle: impl Fn(UnixStream) + Clone + Send + 'static,
) {
    let slots = Arc::new((Mutex::new(0_usize), Condvar::new()));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => continue,
            Err(_) => return,
        };
        {
            let (count, freed) = &*slots;
            let mut active = count.lock().unwrap_or_else(|poison| poison.into_inner());
            while *active >= limit {
                active = freed
                    .wait(active)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            *active += 1;
        }
        let worker = Arc::clone(&slots);
        let handle = handle.clone();
        let spawned = thread::Builder::new().spawn(move || {
            handle(stream);
            let (count, freed) = &*worker;
            *count.lock().unwrap_or_else(|poison| poison.into_inner()) -= 1;
            freed.notify_one();
        });
        if spawned.is_err() {
            let (count, _) = &*slots;
            *count.lock().unwrap_or_else(|poison| poison.into_inner()) -= 1;
        }
    }
}

fn handle(mut stream: UnixStream) {
    if stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err() {
        return;
    }
    let Ok(payload) = read_frame(&mut stream, MAX_REQUEST, Instant::now() + REQUEST_TIMEOUT) else {
        return;
    };
    let reply = match Request::decode(&payload) {
        Some(request) => respond(&stream, &request),
        None => Reply::render(
            refuse(
                &Context::default(),
                ErrorCode::UsageError,
                "The broker request is malformed.",
            ),
            Format::Json,
        ),
    };
    let _ = write_frame(&mut stream, &reply.encode());
}

/// The broker accepts requests only from its own account. A rootless worker
/// container maps its user to the operator's account, so its peer credential
/// matches; any other local account is refused even if it can reach the path.
pub(crate) fn peer_is_owner(stream: &UnixStream) -> bool {
    peer_allowed(
        rustix::net::sockopt::socket_peercred(stream)
            .ok()
            .map(|credential| credential.uid.as_raw()),
        rustix::process::geteuid().as_raw(),
    )
}

fn peer_allowed(peer: Option<u32>, owner: u32) -> bool {
    peer == Some(owner)
}

fn respond(stream: &UnixStream, request: &Request) -> Reply {
    let argv = request.argv();
    let (format, _) = format_selection(&argv, request.format.as_deref(), request.terminal);
    let context = context_for(&argv);
    if !peer_is_owner(stream) {
        return Reply::render(
            refuse(
                &context,
                ErrorCode::AuthorityRequired,
                "The broker serves only its own account.",
            ),
            format,
        );
    }
    if let Some(refusal) = admit(&argv, &context) {
        return Reply::render(refusal, format);
    }
    match execute(request) {
        Ok(reply) => reply,
        Err(response) => Reply::render(response(&context), format),
    }
}

type Deferred = fn(&Context) -> ResponseV1;

/// Run the command as a direct `scourge` process with the broker's own
/// environment. Only the caller's directory, presentation inputs and
/// attribution are taken from the request.
fn execute(request: &Request) -> Result<Reply, Deferred> {
    fn not_started(context: &Context) -> ResponseV1 {
        refuse(
            context,
            ErrorCode::DependencyUnavailable,
            "The broker could not start the command.",
        )
    }
    fn unsettled(context: &Context) -> ResponseV1 {
        outcome_unknown(
            context,
            "The command ended without a relayable outcome. It may have run.",
        )
    }
    if !Path::new(&request.cwd).is_absolute() {
        return Err(not_started);
    }
    let executable = env::current_exe().map_err(|_| not_started as Deferred)?;
    let mut process = Process::new(executable);
    process
        .args(&request.args)
        .current_dir(&request.cwd)
        .env_remove(SOCKET_ENV)
        .env_remove("FORMAT")
        .env_remove("AGENT")
        .env(CALLER_ENV, "worker")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(format) = child_format(request.format.as_deref(), request.terminal) {
        process.env("FORMAT", format);
    }
    if let Some(agent) = &request.agent {
        process.env("AGENT", agent);
    }
    let mut child = process.spawn().map_err(|_| not_started as Deferred)?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stderr = thread::spawn(move || stderr.map(capture));
    let stdout = stdout.map(capture);
    let stderr = stderr.join().ok().flatten();
    let status = child.wait().map_err(|_| unsettled as Deferred)?;
    let (Some(Some(stdout)), Some(Some(stderr)), Some(exit)) = (
        stdout,
        stderr,
        status.code().and_then(|code| u8::try_from(code).ok()),
    ) else {
        return Err(unsettled);
    };
    Ok(Reply {
        exit,
        stdout,
        stderr,
    })
}

/// Read a stream to its end, keeping at most [`MAX_STREAM`] bytes. The rest
/// is drained so the command is never blocked or killed mid-effect.
fn capture(stream: impl Read) -> Option<Vec<u8>> {
    let mut kept = Vec::new();
    let mut stream = stream;
    let read = (&mut stream)
        .take(u64::try_from(MAX_STREAM).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut kept);
    let overflow = kept.len() > MAX_STREAM;
    let _ = io::copy(&mut stream, &mut io::sink());
    (read.is_ok() && !overflow).then_some(kept)
}

/// The FORMAT a direct invocation would have resolved, for a child whose
/// stdout is a pipe: a valid caller FORMAT as given, else `pretty` when the
/// caller's stdout was a terminal.
fn child_format(format: Option<&OsStr>, terminal: bool) -> Option<OsString> {
    let valid = format.filter(|value| {
        value
            .to_str()
            .is_some_and(|value| Format::from_str(value, false).is_ok())
    });
    match (valid, terminal) {
        (Some(value), _) => Some(value.to_owned()),
        (None, true) => Some("pretty".into()),
        (None, false) => None,
    }
}

/// The typed failure for a client whose broker is not serving, with the
/// operator's repair as the transport action and the next step.
fn unavailable(context: &Context, socket: &str, endpoint: WireText) -> ResponseV1 {
    let mut response = context.failure(
        ErrorCode::DependencyUnavailable,
        "The Scourge broker is not serving the configured socket. Nothing was sent.",
        CommitStatus::NotCommitted,
        Effect::None,
    );
    let repair = Context::default().action(
        ActionEffect::None,
        [text("serve"), text("--socket"), endpoint.clone()],
    );
    response.transport = Some(Transport {
        kind: TransportKind::Broker,
        endpoint,
        action: Some(repair.clone()),
    });
    response.advice.push(Advice {
        level: AdviceLevel::Error,
        r#type: "broker-unavailable".parse().expect("valid advice type"),
        message: text(&format!(
            "The operator starts the broker outside the worker boundary: scourge serve --socket {socket}"
        )),
    });
    response.next.push(repair);
    response
}

/// Forward one invocation to the broker at `socket` and print its outcome
/// unchanged. Failures before the request is complete were not executed.
pub fn client(
    socket: &OsStr,
    argv: impl IntoIterator<Item = OsString>,
    format_env: Option<&OsStr>,
    stdout_is_terminal: bool,
    agent: Option<OsString>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<u8> {
    let argv: Vec<_> = argv.into_iter().collect();
    let (format, _) = format_selection(&argv, format_env, stdout_is_terminal);
    let context = context_for(&argv);
    let emit =
        |response, stdout: &mut _, stderr: &mut _| emit_response(response, format, stdout, stderr);
    let Some((socket, endpoint)) = socket
        .to_str()
        .filter(|path| Path::new(path).is_absolute())
        .and_then(|path| Some((path, path.parse::<WireText>().ok()?)))
    else {
        return emit(
            refuse(
                &context,
                ErrorCode::UsageError,
                "SCOURGE_BROKER_SOCKET must name an absolute UTF-8 socket path.",
            ),
            stdout,
            stderr,
        );
    };
    let Ok(cwd) = env::current_dir() else {
        return emit(
            refuse(
                &context,
                ErrorCode::DependencyUnavailable,
                "Current directory unavailable.",
            ),
            stdout,
            stderr,
        );
    };
    let request = Request {
        cwd: cwd.into_os_string(),
        format: format_env.map(OsStr::to_owned),
        terminal: stdout_is_terminal,
        agent,
        args: argv.iter().skip(1).cloned().collect(),
    }
    .encode();
    if request.len() > MAX_REQUEST {
        return emit(
            refuse(
                &context,
                ErrorCode::UsageError,
                "The command exceeds the broker request limit.",
            ),
            stdout,
            stderr,
        );
    }
    let sent = UnixStream::connect(socket).and_then(|mut stream| {
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        write_frame(&mut stream, &request)?;
        Ok(stream)
    });
    // The broker runs nothing until it holds the whole request.
    let Ok(mut stream) = sent else {
        return emit(unavailable(&context, socket, endpoint), stdout, stderr);
    };
    let reply = read_frame(&mut stream, MAX_RESPONSE, Instant::now() + RESPONSE_TIMEOUT)
        .ok()
        .and_then(|payload| Reply::decode(&payload));
    let Some(reply) = reply else {
        return emit(
            outcome_unknown(
                &context,
                "The broker connection ended before the outcome arrived. The command may have run.",
            ),
            stdout,
            stderr,
        );
    };
    let printed = stdout
        .write_all(&reply.stdout)
        .and_then(|()| stdout.flush());
    // A closed stdout must not hide the relayed stderr, as in direct mode.
    let _ = stderr.write_all(&reply.stderr);
    printed.map(|()| reply.exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            cwd: "/work dir".into(),
            format: Some("json".into()),
            terminal: true,
            agent: None,
            args: vec![
                "status".into(),
                OsString::from_vec(vec![0xff, b'x']),
                String::new().into(),
            ],
        }
    }

    #[test]
    fn requests_and_replies_round_trip_raw_bytes() {
        let request = request();
        assert_eq!(Request::decode(&request.encode()), Some(request));
        let reply = Reply {
            exit: 7,
            stdout: b"{}\n".to_vec(),
            stderr: vec![0xff],
        };
        assert_eq!(Reply::decode(&reply.encode()), Some(reply));
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let encoded = request().encode();
        for cut in 0..encoded.len() {
            assert_eq!(Request::decode(&encoded[..cut]), None, "prefix {cut}");
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(Request::decode(&trailing), None);
        let mut nul = Request::default();
        nul.args.push("a".into());
        let mut bytes = nul.encode();
        *bytes.last_mut().unwrap() = 0;
        assert_eq!(Request::decode(&bytes), None);
        let mut huge = MAGIC.to_vec();
        put(&mut huge, b"/");
        huge.extend([0, 0, 0]);
        huge.extend(u32::MAX.to_be_bytes());
        assert_eq!(
            Request::decode(&huge),
            None,
            "argument count beyond payload"
        );
    }

    #[test]
    fn frame_reads_are_bounded_in_size_and_time() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client
            .write_all(&u32::try_from(MAX_REQUEST + 1).unwrap().to_be_bytes())
            .unwrap();
        let error =
            read_frame(&mut server, MAX_REQUEST, Instant::now() + REQUEST_TIMEOUT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // A peer that announces a frame and stalls is cut off at the deadline.
        client.write_all(&8_u32.to_be_bytes()).unwrap();
        client.write_all(b"half").unwrap();
        let started = Instant::now();
        let error = read_frame(
            &mut server,
            MAX_REQUEST,
            started + Duration::from_millis(50),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn only_the_broker_account_is_a_peer() {
        assert!(peer_allowed(Some(1000), 1000));
        assert!(!peer_allowed(Some(1001), 1000));
        assert!(!peer_allowed(None, 1000));
        let (client, _server) = UnixStream::pair().unwrap();
        assert!(peer_is_owner(&client));
    }

    #[test]
    fn child_format_matches_direct_resolution() {
        assert_eq!(
            child_format(Some(OsStr::new("json")), true),
            Some("json".into())
        );
        assert_eq!(
            child_format(Some(OsStr::new("bogus")), true),
            Some("pretty".into())
        );
        assert_eq!(child_format(Some(OsStr::new("bogus")), false), None);
        assert_eq!(child_format(None, false), None);
    }

    #[test]
    fn captured_streams_are_bounded_and_drained() {
        let big = vec![b'x'; MAX_STREAM + 10];
        assert_eq!(capture(&big[..]), None);
        assert_eq!(capture(&b"ok"[..]), Some(b"ok".to_vec()));
    }

    #[test]
    fn admission_refuses_operator_commands_by_reason() {
        let argv = |words: &[&str]| -> Vec<OsString> {
            std::iter::once("scourge")
                .chain(words.iter().copied())
                .map(OsString::from)
                .collect()
        };
        for (words, reason) in [
            (&["serve"][..], WorkerRefusal::NestedBroker),
            (&["init", "/w"], WorkerRefusal::EngagementAmendment),
            (
                &["--json", "engagement", "add", "f.toml"],
                WorkerRefusal::EngagementAmendment,
            ),
            (&["demo", "/w"], WorkerRefusal::OperatorSetup),
            (
                &["work", "start", "--slices", "2", "--plan", "--", "agent"],
                WorkerRefusal::OperatorSetup,
            ),
            (
                &["engagement", "draft", "--from-teapot"],
                WorkerRefusal::OperatorSetup,
            ),
            (
                &["engagement", "check", "--plan"],
                WorkerRefusal::VerifierSession,
            ),
            (&["engagement", "check"], WorkerRefusal::VerifierSession),
            (&["repair", "index"], WorkerRefusal::LocalRepair),
            (
                &["--engagement", "demo", "repair", "index"],
                WorkerRefusal::LocalRepair,
            ),
            (
                &["show", "teapot:flow:7", "--depth", "full"],
                WorkerRefusal::VerifierFlow,
            ),
            (
                &["run", "dispose", "R-1", "--reason", "checked by hand"],
                WorkerRefusal::RunDisposition,
            ),
            (&["run", "release", "R-1"], WorkerRefusal::HeldRelease),
            (&["engagement", "close"], WorkerRefusal::EngagementLifecycle),
            (
                &["engagement", "close", "--accept", "R-1/effects"],
                WorkerRefusal::EngagementLifecycle,
            ),
            (&["engagement", "stop"], WorkerRefusal::EngagementLifecycle),
            (
                &["--engagement", "demo", "engagement", "stop", "--wait", "0"],
                WorkerRefusal::EngagementLifecycle,
            ),
        ] {
            let argv = argv(words);
            let refusal = admit(&argv, &context_for(&argv)).unwrap();
            let error = refusal.error.unwrap();
            assert_eq!(error.code, ErrorCode::AuthorityRequired, "{words:?}");
            assert_eq!(error.commit_status, CommitStatus::NotCommitted);
            assert_eq!(refusal.effects, Effect::None);
            assert_eq!(refusal.advice[0].r#type.as_str(), reason.advice_type());
        }
        for words in [
            &["status"][..],
            &["next"],
            &["show", "R-1"],
            &["run", "show", "R-1"],
            &["lead", "withdraw", "L-1"],
            &["verify", "L-1"],
            &["init", "--help"],
            &["help", "init"],
            &["engagement", "add", "--bogus"],
            &["engagement", "show"],
            &["engagement", "close", "--help"],
        ] {
            let argv = argv(words);
            assert!(admit(&argv, &context_for(&argv)).is_none(), "{words:?}");
        }
    }
}
