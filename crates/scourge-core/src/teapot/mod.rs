//! Structured calls to an operator-bound Teapot project.
//!
//! Create a binding only from trusted operator state. The explicit directory
//! environment also selects Teapot's control socket namespace. Passive probes
//! use version and proxy status. Session checks are a separate, traffic-capable
//! call and require the caller's authorization.

pub mod accounting;
mod cancel;
mod flow;
#[cfg(feature = "hostile-input")]
pub mod hostile;
pub mod oob;
pub mod passive;
pub(crate) mod process;
mod schema;
mod send;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod verifier_gate;

pub use verifier_gate::{
    EditSurface, EditSurfaceReading, EditSurfaceReport, EnforcementStatus, GateCall, GateOperation,
    GateRefusal, GateRefusalReason, InstrumentObservation, PreviewPass, RuleStatus, SampleFailure,
    ScriptState, SessionSurface,
};

use std::{
    collections::HashSet,
    fmt,
    path::Path,
    process::{Command, Output, Stdio},
    sync::LazyLock,
    time::Duration,
};

#[cfg(target_os = "linux")]
use rustix::fs::{Mode, OFlags, open};
#[cfg(target_os = "linux")]
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Seek, Write},
    os::unix::process::CommandExt as _,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt, unix::fs::PermissionsExt},
    sync::{Arc, OnceLock},
};

use serde::Deserialize;
use serde_json::Value;

pub(crate) use self::send::{
    RequestLookupState, decode_request_lookup_receipt, decode_retained_request_lookup,
};
pub use self::{
    cancel::{CancelAcknowledgment, CancelError, Cancellation, OwnedJob},
    flow::{
        BodyCapture, BodyWindow, RetainedFlowError, RetainedResponse, StoredBody, StoredFlow,
        StoredMessage, decode_retained_flow,
    },
    send::{
        DispatchEvidence, FlowReference, FlowRole, MacroOutcome, MacroReplay, MacroReplayReceipt,
        MacroRun, NotSentReason, ReloginAction, ReloginUsed, SendOptions, SendOutcome, SentHop,
        SentRequest, SessionSource, SessionUsed, StepFlow, StepOutcome, StepRun, VariableBy,
        VariableSet, WithheldHeaders,
    },
};

use crate::{
    canonical::Sha256Digest,
    ids::{SessionName, WireText},
    json_input,
    template::Method,
    wire::{self, AbsolutePath, Diagnostic, DiagnosticCode, DiagnosticV1, ErrorCode, Timestamp},
};

/// Limits of the pinned Teapot control protocol and jobs endpoint.
pub const PROTOCOL_VERSION: u64 = 2;
pub const MAX_CLIENT_FRAME_BYTES: usize = 1 << 20;
pub const MAX_SERVER_FRAME_BYTES: usize = 16 << 20;
pub const MAX_JOBS_LIMIT: u16 = 1000;

/// The native Teapot session name that a declared `session.*` reference
/// names, as the verifier resolves it (`session.alice.verify` is
/// `alice_verify`). `None` for a reference outside that registry.
pub fn native_session(reference: &str) -> Option<SessionName> {
    crate::operations::instrument_session(reference).ok()
}

/// Limits for each local invocation, independent of Teapot's socket limits.
/// Teapot renders its result on one compact JSON line, including a newline.
pub const MAX_SUBPROCESS_STREAM_BYTES: usize = MAX_SERVER_FRAME_BYTES + 1;
pub const SUBPROCESS_DEADLINE: Duration = Duration::from_secs(120);

/// Exact supplemental Teapot source qualified for durable request references.
/// Historical M0 evidence remains pinned to its original source separately.
pub(crate) const REQUEST_REFERENCE_SOURCE: &str = "25b14a21b37f0aca3f0c400fbf2b5b3af6b1bc9d";
pub(crate) const REQUEST_REFERENCE_BINARY_SHA256: &str =
    "5cc3b20d9ca926486976425efdf479a5f52e6b8bef66d757106e7cd4bf0260de";

/// Teapot's directory settings from the operator. An omitted XDG path uses
/// Teapot's normal fallback under `home`, never the invoking process's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    pub home: AbsolutePath,
    pub config_home: Option<AbsolutePath>,
    pub data_home: Option<AbsolutePath>,
    pub state_home: Option<AbsolutePath>,
    pub cache_home: Option<AbsolutePath>,
    pub runtime_dir: Option<AbsolutePath>,
}

impl Environment {
    fn apply(&self, command: &mut Command) {
        command.env_clear().env("HOME", self.home.as_str());
        for (name, path) in [
            ("XDG_CONFIG_HOME", &self.config_home),
            ("XDG_DATA_HOME", &self.data_home),
            ("XDG_STATE_HOME", &self.state_home),
            ("XDG_CACHE_HOME", &self.cache_home),
            ("XDG_RUNTIME_DIR", &self.runtime_dir),
        ] {
            if let Some(path) = path {
                command.env(name, path.as_str());
            }
        }
        command.env("NO_COLOR", "1").env("TERM", "dumb");
    }
}

/// Whether the operator's executable is Teapot itself or a trusted wrapper.
/// A wrapper may forward native envelopes unchanged and report a wrapper-only
/// failure as one `scourge.diagnostic.v1` event on stderr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutableKind {
    Native,
    Wrapper,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundEngine {
    pub instance: WireText,
    pub project_id: WireText,
    pub enforced: bool,
    pub policy_locked: bool,
}

#[derive(Clone, Debug)]
pub struct Teapot {
    executable: AbsolutePath,
    executable_kind: ExecutableKind,
    project: AbsolutePath,
    environment: Environment,
    engine: BoundEngine,
    #[cfg(target_os = "linux")]
    bound_executable: Arc<OnceLock<Arc<BoundExecutable>>>,
    #[cfg(test)]
    execution_effects: Option<crate::execution_effects::ExecutionEffects>,
}

impl Teapot {
    /// Open and hash the configured path once. The exact supplemental lane
    /// snapshots these bytes before it parses any reply, then executes only
    /// that private open file for the rest of the adapter lifetime.
    fn pin_request_reference_executable(&self) -> Result<Sha256Digest, InvocationError> {
        #[cfg(target_os = "linux")]
        if let Some(bound) = self.bound_executable.get() {
            return Ok(bound.digest.clone());
        }
        let file = File::open(self.executable.as_str())
            .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))?;
        #[cfg(target_os = "linux")]
        {
            let (digest, bytes) = read_executable(file, MAX_REQUEST_REFERENCE_EXECUTABLE_BYTES)
                .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))?;
            if digest.as_str() == REQUEST_REFERENCE_BINARY_SHA256 {
                let bytes = bytes.ok_or_else(|| {
                    spawn_failure(&VERSION, self.executable_kind, io::ErrorKind::InvalidData)
                })?;
                let bound = BoundExecutable::from_bytes(bytes, digest.clone())
                    .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))?;
                let _ = self.bound_executable.set(Arc::new(bound));
                return Ok(self
                    .bound_executable
                    .get()
                    .expect("the exact executable pin was installed concurrently or locally")
                    .digest
                    .clone());
            }
            Ok(digest)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let digest = Sha256Digest::of_reader(file)
                .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))?;
            if digest.as_str() == REQUEST_REFERENCE_BINARY_SHA256 {
                return Err(spawn_failure(
                    &VERSION,
                    self.executable_kind,
                    std::io::ErrorKind::Unsupported,
                ));
            }
            Ok(digest)
        }
    }

    fn executable_digest(&self) -> Result<Sha256Digest, InvocationError> {
        #[cfg(target_os = "linux")]
        if let Some(bound) = self.bound_executable.get() {
            return Ok(bound.digest.clone());
        }
        let file = std::fs::File::open(self.executable.as_str())
            .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))?;
        Sha256Digest::of_reader(file)
            .map_err(|error| spawn_failure(&VERSION, self.executable_kind, error.kind()))
    }

    fn command(&self) -> Command {
        #[cfg(target_os = "linux")]
        if let Some(bound) = self.bound_executable.get() {
            let mut command = Command::new(bound.program());
            command.arg0(self.executable.as_str());
            return command;
        }
        Command::new(self.executable.as_str())
    }
    pub(crate) fn same_binding(&self, other: &Self) -> bool {
        self.executable == other.executable
            && self.executable_kind == other.executable_kind
            && self.project == other.project
            && self.environment == other.environment
            && self.engine == other.engine
    }

    pub(crate) fn matches_request_reference_instrument(
        &self,
        instrument: &crate::wire::Instrument,
    ) -> bool {
        instrument.engine_instance == self.engine.instance
            && instrument.project_id == self.engine.project_id
            && instrument.protocol == PROTOCOL_VERSION
            && instrument
                .commit
                .as_ref()
                .is_some_and(|commit| commit.as_str() == REQUEST_REFERENCE_SOURCE)
            && instrument
                .binary_digest
                .as_ref()
                .is_some_and(|digest| digest.as_str() == REQUEST_REFERENCE_BINARY_SHA256)
    }

    /// Construct the adapter from a selected operator runtime. This only
    /// copies and validates path spellings and starts no process.
    pub fn from_runtime(
        runtime: &crate::workspace::VerifierRuntimeAuthority,
    ) -> Result<Self, InvocationError> {
        fn absolute(path: &Path) -> Result<AbsolutePath, InvocationError> {
            path.to_str()
                .and_then(|path| path.parse().ok())
                .ok_or(InvocationError::InvalidArgument)
        }
        let binding = &runtime.teapot;
        Ok(Self::new(
            absolute(&binding.executable)?,
            if binding.wrapper {
                ExecutableKind::Wrapper
            } else {
                ExecutableKind::Native
            },
            absolute(&binding.project)?,
            Environment {
                home: absolute(&binding.home)?,
                config_home: binding.config_home.as_deref().map(absolute).transpose()?,
                data_home: binding.data_home.as_deref().map(absolute).transpose()?,
                state_home: binding.state_home.as_deref().map(absolute).transpose()?,
                cache_home: binding.cache_home.as_deref().map(absolute).transpose()?,
                runtime_dir: binding.runtime_dir.as_deref().map(absolute).transpose()?,
            },
            runtime.engine.clone(),
        ))
    }

    /// Expects absolute, already resolved operator paths. The caller is
    /// responsible for verifying the provenance of the binding.
    pub fn new(
        executable: AbsolutePath,
        executable_kind: ExecutableKind,
        project: AbsolutePath,
        environment: Environment,
        engine: BoundEngine,
    ) -> Self {
        Self {
            executable,
            executable_kind,
            project,
            environment,
            engine,
            #[cfg(target_os = "linux")]
            bound_executable: Arc::new(OnceLock::new()),
            #[cfg(test)]
            execution_effects: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_execution_effects(
        mut self,
        effects: crate::execution_effects::ExecutionEffects,
    ) -> Self {
        self.execution_effects = Some(effects);
        self
    }

    /// Metadata-only view of this exact executable, project and environment.
    /// Passive reads do not carry an engine claim; effectful calls still check
    /// the bound engine on both sides of every dispatch.
    pub fn passive(&self) -> passive::PassiveTeapot {
        let passive = passive::PassiveTeapot::new(
            self.executable.clone(),
            self.executable_kind,
            self.project.clone(),
            self.environment.clone(),
        );
        #[cfg(target_os = "linux")]
        let passive = passive.with_bound_executable(self.bound_executable.clone());
        passive
    }

    /// Complete passive probe argv for orientation and operator troubleshooting.
    pub fn version_argv(&self) -> Vec<String> {
        self.argv(&["version"])
    }

    pub fn describe(&self) -> Result<Description, InvocationError> {
        let version = self.verify_engine()?;
        let status = self.invoke(&PROXY_STATUS, &["proxy", "status"])?;
        let proxy = status.result();
        if proxy["project"].as_str() != Some(self.project.as_str()) {
            return Err(status.fail(DiagnosticCode::WrongListener));
        }
        if proxy["running"] != true {
            let code = if proxy["engine"].is_object() {
                DiagnosticCode::InvalidNativeOutput
            } else {
                DiagnosticCode::TransportUnavailable
            };
            return Err(status.fail(code));
        }
        self.verify_identity(&status, &proxy["engine"])?;
        Ok(Description { version, status })
    }

    /// Teapot checks a named session and an anonymous control. This may send
    /// two requests and spend units. Use only after admission for this probe.
    pub fn check_session(
        &self,
        session: &SessionName,
        url: &WireText,
    ) -> Result<Observation<SessionState>, InvocationError> {
        let session = argument(session.as_str())?;
        let url = argument(url.as_str())?;
        let evidence = self.invoke_live(
            &SESSION_CHECK,
            &["sessions", "check", session, "--url", url],
        )?;
        let check = evidence.result();
        if check["name"].as_str() != Some(session)
            || check["saved"] != false
            || check["dry_run"] != false
        {
            return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
        }
        let value = match check["state"].as_str() {
            Some("logged-in") => SessionState::LoggedIn,
            Some("logged-out") => SessionState::LoggedOut,
            Some("unknown") => SessionState::Unknown,
            _ => return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput)),
        };
        Ok(Observation { value, evidence })
    }

    pub fn dry_run_macro(
        &self,
        name: &WireText,
        session: &SessionName,
    ) -> Result<Observation<DryRun>, InvocationError> {
        let observed = self.dry_run_macro_with_units(name, session)?;
        Ok(Observation {
            value: observed.value.dry_run,
            evidence: observed.evidence,
        })
    }

    /// Observe the native macro dry run and its separate remaining-unit value.
    pub fn dry_run_macro_with_units(
        &self,
        name: &WireText,
        session: &SessionName,
    ) -> Result<Observation<MacroDryRun>, InvocationError> {
        let words = macro_dry_run_words(name, session)?;
        let evidence = self.invoke_live(&MACRO_DRY_RUN, &words)?;
        let (dry_run, units_left) = macro_dry_run_result(&evidence, name, session)?;
        let value = MacroDryRun {
            dry_run,
            units_left,
        };
        Ok(Observation { value, evidence })
    }

    pub fn dry_run_request(
        &self,
        method: Method,
        url: &WireText,
        session: &SessionName,
    ) -> Result<Observation<DryRun>, InvocationError> {
        let url = argument(url.as_str())?;
        let session = argument(session.as_str())?;
        let evidence = self.invoke_live(
            &SEND_DRY_RUN,
            &[
                "requests",
                "send",
                method.as_str(),
                url,
                "--session",
                session,
                "--dry-run",
            ],
        )?;
        let sent = evidence.result();
        if sent["dry_run"] != true
            || !sent["flow"].is_null()
            || sent["hops"].as_array().is_none_or(|hops| !hops.is_empty())
            || sent["session"]["name"].as_str() != Some(session)
        {
            return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
        }
        let value = DryRun {
            request_count: 1,
            within_ceiling: None,
            scope_would_refuse: Some(!sent["would_refuse"].is_null()),
        };
        Ok(Observation { value, evidence })
    }

    /// Teapot's request ceiling view. An unbound pass or unreadable ledger
    /// leaves the observation absent.
    pub fn units_left(&self) -> Result<Observation<Option<u64>>, InvocationError> {
        let evidence = self.invoke_live(&PASS_SHOW, &["pass", "show"])?;
        let value = request_ceiling(&evidence)?.and_then(|ceiling| ceiling["left"].as_u64());
        Ok(Observation { value, evidence })
    }

    /// The passive reads `run reconcile` makes of the bound engine for an
    /// interrupted run (plan §7.5): the pass's units left, and the live jobs
    /// this engine can see. Each read that fails stays absent, never zero,
    /// and nothing here sends target traffic or spends units.
    pub fn recovery_query(&self) -> InstrumentQuery {
        let observed_at = Timestamp::now_utc();
        let mut originals = Vec::new();
        let units_left = self.units_left().ok().and_then(|observation| {
            originals.push((RECOVERY_UNITS_KEY, observation.evidence.stdout().to_vec()));
            observation.value
        });
        let live_jobs = self.list_jobs(MAX_JOBS_LIMIT, None).ok().map(|page| {
            originals.push((RECOVERY_JOBS_KEY, page.evidence.stdout().to_vec()));
            page.value
                .iter()
                .filter(|job| job.live)
                .map(|job| job.id)
                .collect()
        });
        InstrumentQuery {
            observed_at,
            units_left,
            live_jobs,
            originals,
        }
    }

    /// One page of job records, retaining native timestamps for the caller's
    /// observation window. `before` is an exclusive job ID cursor.
    pub fn list_jobs(
        &self,
        limit: u16,
        before: Option<u64>,
    ) -> Result<Observation<Vec<Job>>, InvocationError> {
        if !(1..=MAX_JOBS_LIMIT).contains(&limit) {
            return Err(InvocationError::InvalidArgument);
        }
        let limit_arg = limit.to_string();
        let cursor = before.map(|id| id.to_string());
        let mut words = vec!["jobs", "list", "--limit", &limit_arg];
        if let Some(cursor) = &cursor {
            words.extend(["--before", cursor.as_str()]);
        }
        let evidence = self.invoke_live(&JOBS_LIST, &words)?;
        let value = job_page(&evidence, limit, before)?;
        Ok(Observation { value, evidence })
    }

    fn verify_engine(&self) -> Result<NativeReply, InvocationError> {
        let version = self.invoke(&VERSION, &["version"])?;
        self.check_engine(&version)?;
        Ok(version)
    }

    fn check_engine(&self, version: &NativeReply) -> Result<(), InvocationError> {
        check_engine(&self.project, &self.engine, version)
    }

    fn verify_identity(&self, reply: &NativeReply, engine: &Value) -> Result<(), InvocationError> {
        verify_identity(reply, engine, &self.project, &self.engine)
    }

    fn invoke_live(
        &self,
        spec: &'static Spec,
        words: &[&str],
    ) -> Result<NativeReply, InvocationError> {
        // Native argv has no expected-instance flag. Check both sides of the
        // call to reject an observed restart, without claiming atomic pinning.
        self.verify_engine()?;
        #[cfg(feature = "fault-injection")]
        let _spending = [&SEND, &MACRO_RUN, &MACRO_REPLAY]
            .into_iter()
            .any(|spending| std::ptr::eq(spending, spec))
            .then(crate::fault::spending);
        let reply = self.invoke(spec, words)?;
        self.verify_engine()?;
        Ok(reply)
    }

    fn argv(&self, words: &[&str]) -> Vec<String> {
        [
            self.executable.as_str(),
            "--project",
            self.project.as_str(),
            "--json",
        ]
        .into_iter()
        .chain(words.iter().copied())
        .map(str::to_owned)
        .collect()
    }

    fn invoke(&self, spec: &'static Spec, words: &[&str]) -> Result<NativeReply, InvocationError> {
        self.invoke_with_limits(spec, words, process::LIMITS)
    }

    fn run(&self, words: &[&str]) -> Result<Output, process::RunError> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.teapot_process();
        }
        let argv = self.argv(words);
        let mut command = self.command();
        command
            .args(&argv[1..])
            .current_dir("/")
            .stdin(Stdio::null());
        self.environment.apply(&mut command);
        process::run(&mut command, process::LIMITS)
    }

    fn invoke_with_limits(
        &self,
        spec: &'static Spec,
        words: &[&str],
        limits: process::Limits,
    ) -> Result<NativeReply, InvocationError> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.teapot_process();
            return Err(failure(
                spec,
                DiagnosticCode::ToolUnavailable,
                Exits::default(),
                None,
            ));
        }
        let argv = self.argv(words);
        let mut command = self.command();
        command
            .args(&argv[1..])
            .current_dir("/")
            .stdin(Stdio::null());
        self.environment.apply(&mut command);
        let output = process::run(&mut command, limits)
            .map_err(|error| process_failure(spec, self.executable_kind, error))?;
        decode_output(
            spec,
            self.executable_kind,
            output.status.code().map(i64::from),
            &output.stdout,
            &output.stderr,
        )
    }
}

#[cfg(target_os = "linux")]
const MAX_REQUEST_REFERENCE_EXECUTABLE_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(target_os = "linux")]
fn read_executable(
    mut file: File,
    staging_limit: u64,
) -> io::Result<(Sha256Digest, Option<Vec<u8>>)> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a file"));
    }

    if metadata.len() <= staging_limit {
        let mut bytes = Vec::new();
        (&mut file)
            .take(staging_limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 <= staging_limit {
            return Ok((Sha256Digest::of(&bytes), Some(bytes)));
        }
        // The file grew after the metadata read. Hash all of the same open file.
        file.rewind()?;
    }
    Ok((Sha256Digest::of_reader(file)?, None))
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct BoundExecutable {
    _scratch: tempfile::TempDir,
    file: File,
    digest: Sha256Digest,
}

#[cfg(target_os = "linux")]
impl BoundExecutable {
    fn from_bytes(bytes: Vec<u8>, digest: Sha256Digest) -> io::Result<Self> {
        let scratch = tempfile::Builder::new()
            .prefix("scourge-teapot-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        fs::set_permissions(scratch.path(), Permissions::from_mode(0o700))?;
        let path = scratch.path().join("teapot");
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        output.write_all(&bytes)?;
        output.set_permissions(Permissions::from_mode(0o500))?;
        output.sync_all()?;
        let written = output.metadata()?;
        drop(output);
        let file = File::from(
            open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?,
        );
        let reopened = file.metadata()?;
        use std::os::unix::fs::MetadataExt as _;
        if written.dev() != reopened.dev() || written.ino() != reopened.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "executable inode changed",
            ));
        }
        Ok(Self {
            _scratch: scratch,
            file,
            digest,
        })
    }

    pub(super) fn program(&self) -> String {
        format!("/proc/self/fd/{}", self.file.as_raw_fd())
    }
}

fn argument(value: &str) -> Result<&str, InvocationError> {
    if value.starts_with('-') {
        return Err(InvocationError::InvalidArgument);
    }
    Ok(value)
}

fn macro_dry_run_words<'a>(
    name: &'a WireText,
    session: &'a SessionName,
) -> Result<[&'a str; 6], InvocationError> {
    Ok([
        "macros",
        "run",
        argument(name.as_str())?,
        "--session",
        argument(session.as_str())?,
        "--dry-run",
    ])
}

fn macro_dry_run_result(
    evidence: &NativeReply,
    name: &WireText,
    session: &SessionName,
) -> Result<(DryRun, Option<u64>), InvocationError> {
    let run = evidence.result();
    let steps_are_passive = run["steps"].as_array().is_some_and(|steps| {
        steps.iter().all(|step| {
            matches!(step["outcome"].as_str(), Some("planned" | "not-run"))
                && step["flow"].is_null()
                && step["status"].is_null()
        })
    });
    if run["dry_run"] != true
        || run["outcome"] != "planned"
        || !run["job"].is_null()
        || run["name"].as_str() != Some(name.as_str())
        || run["session"]["name"].as_str() != Some(session.as_str())
        || !steps_are_passive
    {
        return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
    }
    let Some(request_count) = run["units"].as_u64() else {
        return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
    };
    let units_left = match run.get("units_left") {
        Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or_else(|| evidence.fail(DiagnosticCode::InvalidNativeOutput))?,
        ),
        None => return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput)),
    };
    let value = DryRun {
        request_count,
        within_ceiling: units_left.map(|left| request_count <= left),
        scope_would_refuse: None,
    };
    Ok((value, units_left))
}

pub(super) fn request_ceiling(evidence: &NativeReply) -> Result<Option<&Value>, InvocationError> {
    let mut ceilings = evidence.result()["ceilings"]
        .as_array()
        .ok_or_else(|| evidence.fail(DiagnosticCode::InvalidNativeOutput))?
        .iter()
        .filter(|ceiling| ceiling["counter"] == "requests");
    let requests = ceilings.next();
    if ceilings.next().is_some() {
        return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
    }
    Ok(requests)
}

pub(super) fn job_page(
    evidence: &NativeReply,
    limit: u16,
    before: Option<u64>,
) -> Result<Vec<Job>, InvocationError> {
    let jobs: Vec<Job> = serde_json::from_value(evidence.result().clone())
        .map_err(|_| evidence.fail(DiagnosticCode::InvalidNativeOutput))?;
    let mut ids = HashSet::new();
    if jobs.len() > usize::from(limit)
        || jobs
            .iter()
            .any(|job| before.is_some_and(|cursor| job.id >= cursor) || !ids.insert(job.id))
    {
        return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
    }
    Ok(jobs)
}

/// Successful native response with the original JSON retained for evidence.
/// Treat the payload as untrusted data and redact it at presentation boundaries.
pub struct NativeReply {
    envelope: Value,
    spec: &'static Spec,
    exits: Exits,
    stdout: Vec<u8>,
    stderr_empty: bool,
}

impl NativeReply {
    pub fn result(&self) -> &Value {
        &self.envelope[self.spec.result_key]
    }

    pub fn envelope(&self) -> &Value {
        &self.envelope
    }

    pub fn exits(&self) -> Exits {
        self.exits
    }

    /// Exact successful stdout bytes retained before JSON decoding. These are
    /// the original adapter observation that Evidence stores and digests.
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    fn fail(&self, code: DiagnosticCode) -> InvocationError {
        failure(self.spec, code, self.exits, None)
    }
}

impl fmt::Debug for NativeReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeReply")
            .field("stage", &self.spec.stage)
            .field("exits", &self.exits)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Description {
    pub version: NativeReply,
    pub status: NativeReply,
}

#[derive(Debug)]
pub struct Observation<T> {
    pub value: T,
    pub evidence: NativeReply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    LoggedIn,
    LoggedOut,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DryRun {
    pub request_count: u64,
    pub within_ceiling: Option<bool>,
    pub scope_would_refuse: Option<bool>,
}

/// A passive macro observation; `None` means Teapot reported no metered ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacroDryRun {
    pub dry_run: DryRun,
    pub units_left: Option<u64>,
}

#[cfg(test)]
mod macro_observation_tests {
    use super::*;
    use serde_json::json;

    fn parse(output: &Value) -> Result<(DryRun, Option<u64>), InvocationError> {
        let bytes = serde_json::to_vec(output).unwrap();
        let reply = decode_output(
            &MACRO_DRY_RUN,
            ExecutableKind::Wrapper,
            Some(0),
            &bytes,
            b"",
        )?;
        macro_dry_run_result(&reply, &"plant".parse().unwrap(), &"alice".parse().unwrap())
    }

    #[test]
    fn native_units_are_preserved_and_malformed_units_refused() {
        let capture: Value = serde_json::from_str(include_str!(
            "../../../../fixtures/contracts/teapot-main/dry-run.json"
        ))
        .unwrap();
        let mut output = capture["output"].clone();
        output["run"]["units_left"] = json!(9876);
        let (dry_run, left) = parse(&output).unwrap();
        assert_eq!(left, Some(9876));
        assert_eq!(dry_run.request_count, 2);
        assert_eq!(dry_run.within_ceiling, Some(true));
        output["run"]["units_left"] = Value::Null;
        assert_eq!(parse(&output).unwrap().1, None);
        for value in [json!(-1), json!("12"), json!(1.5), json!(true)] {
            output["run"]["units_left"] = value;
            assert!(parse(&output).is_err());
        }
        output["run"].as_object_mut().unwrap().remove("units_left");
        assert!(parse(&output).is_err());
        output["run"]["units_left"] = json!(1);
        output["run"]["units"] = json!(-1);
        assert!(parse(&output).is_err());
    }
}

/// Capture keys for the native replies a recovery query retains.
pub const RECOVERY_UNITS_KEY: &str = "recovery-pass-show";
pub const RECOVERY_JOBS_KEY: &str = "recovery-jobs-list";

/// What [`Teapot::recovery_query`] read. `units_left` is the pass-wide count
/// at `observed_at`; it is not a run's charge. `live_jobs` lists only the
/// jobs visible to this engine. `originals` are the exact native replies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstrumentQuery {
    pub observed_at: Timestamp,
    pub units_left: Option<u64>,
    pub live_jobs: Option<Vec<u64>>,
    pub originals: Vec<(&'static str, Vec<u8>)>,
}

/// Convenience fields from a job. The full record is in the page evidence.
#[derive(Deserialize)]
pub struct Job {
    pub id: u64,
    pub state: String,
    pub started: String,
    pub ended: Option<String>,
    pub live: bool,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("id", &self.id)
            .field("live", &self.live)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Exits {
    pub native: Option<i64>,
    pub wrapper: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFailure {
    /// The child or a helper holding its pipes outlived the local deadline.
    Timeout,
    /// Capture was discarded because this pipe exceeded its byte limit.
    OutputLimit(OutputStream),
    /// Failed to read or close the subprocess transport cleanly.
    Io,
}

#[derive(Debug, thiserror::Error)]
pub enum InvocationError {
    #[error("Invalid argument for the bound Teapot command.")]
    InvalidArgument,
    #[error("The bound Teapot dependency did not complete the operation.")]
    DependencyUnavailable {
        diagnostic: Diagnostic,
        /// A stable native reason, when the original error envelope supplied one.
        native_reason: Option<wire::KebabCase>,
        /// Local transport failure. For a session check, this does not show
        /// whether the engine dispatched either probe.
        transport_failure: Option<TransportFailure>,
    },
}

impl InvocationError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidArgument => ErrorCode::UsageError,
            Self::DependencyUnavailable { .. } => ErrorCode::DependencyUnavailable,
        }
    }

    pub fn diagnostic(&self) -> Option<&Diagnostic> {
        match self {
            Self::InvalidArgument => None,
            Self::DependencyUnavailable { diagnostic, .. } => Some(diagnostic),
        }
    }
}

struct Spec {
    stage: &'static str,
    result_key: &'static str,
    schema: LazyLock<Value>,
}

macro_rules! spec {
    ($name:ident, $stage:literal, $key:literal, $fixture:literal) => {
        static $name: Spec = Spec {
            stage: $stage,
            result_key: $key,
            schema: LazyLock::new(|| {
                let bytes = include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../fixtures/contracts/teapot-main/schema-",
                    $fixture,
                    ".json"
                ));
                json_input::parse(bytes, None).expect("valid embedded Teapot schema")
            }),
        };
    };
}

/// A result schema of the historical M0 build (6238d5a7), kept so evidence
/// that build wrote still decodes (bn-32if). The live binding uses the
/// pinned build's schemas.
macro_rules! historical_schema {
    ($name:ident, $fixture:literal) => {
        static $name: LazyLock<Value> = LazyLock::new(|| {
            let bytes = include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/contracts/schema-",
                $fixture,
                ".json"
            ));
            let mut value = json_input::parse(bytes, None).expect("valid embedded Teapot schema");
            value["output"]["schema"]["result"].take()
        });
    };
}

historical_schema!(HISTORICAL_READ_FLOW, "flows-show");

spec!(VERSION, "describe", "version", "version");
spec!(PROXY_STATUS, "describe", "proxy", "proxy-status");
spec!(SESSION_CHECK, "check_session", "check", "sessions-check");
spec!(MACRO_DRY_RUN, "dry_run", "run", "macros-run");
spec!(SEND_DRY_RUN, "dry_run", "sent", "requests-send");
spec!(
    REQUESTS_LOOKUP,
    "lookup_request",
    "lookup",
    "requests-lookup"
);
spec!(PASS_SHOW, "units_left", "pass", "pass-show");
spec!(JOBS_LIST, "list_jobs", "jobs", "jobs-list");
spec!(RULES_LIST, "edit_surface", "rules", "rules-list");
spec!(
    INTERCEPT_STATUS,
    "edit_surface",
    "intercept",
    "intercept-status"
);
spec!(
    INTERCEPT_RULES,
    "edit_surface",
    "rules",
    "intercept-rules-list"
);
spec!(SCRIPTS_LIST, "edit_surface", "scripts", "scripts-list");
spec!(SESSION_SHOW, "edit_surface", "session", "sessions-show");
spec!(CONFIG_LIST, "edit_surface", "settings", "config-list");
spec!(SEND, "send", "sent", "requests-send");
spec!(MACRO_RUN, "macro_run", "run", "macros-run");
spec!(MACRO_REPLAY, "macro_replay", "flow", "flows-replay");
spec!(READ_FLOW, "read_flow", "flow", "flows-show");
spec!(JOB_STOP, "cancel", "stopped", "jobs-stop");
// The out-of-band collector (bn-3pt6), outside the section 7.2 argv
// registry: `teapot/oob.rs`.
spec!(OOB_STATUS, "oob_status", "status", "oob-status");
spec!(OOB_MINT, "oob_mint", "label", "oob-mint");
spec!(OOB_POLL, "oob_poll", "polled", "oob-poll");
spec!(OOB_EXPORT, "oob_export", "exported", "oob-export");

spec!(
    REQUEST_REFERENCE_VERSION,
    "describe",
    "version",
    "request-reference-version"
);
spec!(
    REQUEST_REFERENCE_PROXY_STATUS,
    "describe",
    "proxy",
    "request-reference-proxy-status"
);
spec!(
    REQUEST_REFERENCE_PASS_SHOW,
    "units_left",
    "pass",
    "request-reference-pass-show"
);
spec!(
    REQUEST_REFERENCE_RULES_LIST,
    "edit_surface",
    "rules",
    "request-reference-rules-list"
);
spec!(
    REQUEST_REFERENCE_INTERCEPT_STATUS,
    "edit_surface",
    "intercept",
    "request-reference-intercept-status"
);
spec!(
    REQUEST_REFERENCE_INTERCEPT_RULES,
    "edit_surface",
    "rules",
    "request-reference-intercept-rules-list"
);
spec!(
    REQUEST_REFERENCE_SCRIPTS_LIST,
    "edit_surface",
    "scripts",
    "request-reference-scripts-list"
);
spec!(
    REQUEST_REFERENCE_SESSION_SHOW,
    "edit_surface",
    "session",
    "request-reference-sessions-show"
);
spec!(
    REQUEST_REFERENCE_CONFIG_LIST,
    "edit_surface",
    "settings",
    "request-reference-config-list"
);

/// Frozen output shapes consumed by the Teapot adapter.
///
/// Every shape names one `scourge.teapot-argv.v1` operation and its schema
/// fixture, so a parser is selected by the command that produced the output and
/// never by a guess about the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeOutput {
    Version,
    ProxyStatus,
    SessionCheck,
    MacroDryRun,
    SendDryRun,
    PassShow,
    JobsList,
    RulesList,
    InterceptStatus,
    InterceptRules,
    ScriptsList,
    SessionShow,
    ConfigList,
    /// `requests lookup`, the passive durable-send receipt.
    RequestsLookup,
    /// `requests send`, which also has a typed trailing shape parser.
    Send,
    /// `macros run`, which also has a typed trailing shape parser.
    MacroRun,
    /// `flows replay`, which also has a typed trailing shape parser.
    MacroReplay,
    /// `flows show`, which also has a typed trailing shape parser.
    ReadFlow,
    /// `jobs stop`, which also has a typed trailing shape parser.
    JobStop,
}

impl NativeOutput {
    /// Every shape this build parses, for exhaustive checks and corpus sweeps.
    pub const ALL: [Self; 19] = [
        Self::Version,
        Self::ProxyStatus,
        Self::SessionCheck,
        Self::MacroDryRun,
        Self::SendDryRun,
        Self::PassShow,
        Self::JobsList,
        Self::RulesList,
        Self::InterceptStatus,
        Self::InterceptRules,
        Self::ScriptsList,
        Self::SessionShow,
        Self::ConfigList,
        Self::RequestsLookup,
        Self::Send,
        Self::MacroRun,
        Self::MacroReplay,
        Self::ReadFlow,
        Self::JobStop,
    ];

    /// The stable contract name of the shape, for records and test corpora.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::ProxyStatus => "proxy_status",
            Self::SessionCheck => "session_check",
            Self::MacroDryRun => "macro_dry_run",
            Self::SendDryRun => "send_dry_run",
            Self::PassShow => "pass_show",
            Self::JobsList => "jobs_list",
            Self::RulesList => "rules_list",
            Self::InterceptStatus => "intercept_status",
            Self::InterceptRules => "intercept_rules",
            Self::ScriptsList => "scripts_list",
            Self::SessionShow => "session_show",
            Self::ConfigList => "config_list",
            Self::RequestsLookup => "requests_lookup",
            Self::Send => "send",
            Self::MacroRun => "macro_run",
            Self::MacroReplay => "macro_replay",
            Self::ReadFlow => "read_flow",
            Self::JobStop => "job_stop",
        }
    }

    /// Whether this shape a live action performs, and therefore also has a
    /// typed trailing shape parser beyond the schema check.
    pub const fn is_action(self) -> bool {
        matches!(
            self,
            Self::Send | Self::MacroRun | Self::MacroReplay | Self::ReadFlow | Self::JobStop
        )
    }

    fn spec(self) -> &'static Spec {
        match self {
            Self::Version => &VERSION,
            Self::ProxyStatus => &PROXY_STATUS,
            Self::SessionCheck => &SESSION_CHECK,
            Self::MacroDryRun => &MACRO_DRY_RUN,
            Self::SendDryRun => &SEND_DRY_RUN,
            Self::PassShow => &PASS_SHOW,
            Self::JobsList => &JOBS_LIST,
            Self::RulesList => &RULES_LIST,
            Self::InterceptStatus => &INTERCEPT_STATUS,
            Self::InterceptRules => &INTERCEPT_RULES,
            Self::ScriptsList => &SCRIPTS_LIST,
            Self::SessionShow => &SESSION_SHOW,
            Self::ConfigList => &CONFIG_LIST,
            Self::RequestsLookup => &REQUESTS_LOOKUP,
            Self::Send => &SEND,
            Self::MacroRun => &MACRO_RUN,
            Self::MacroReplay => &MACRO_REPLAY,
            Self::ReadFlow => &READ_FLOW,
            Self::JobStop => &JOB_STOP,
        }
    }

    /// Whether a parsed envelope satisfies the frozen result contract.
    ///
    /// This is the check [`decode_output`] applies: unlisted fields are
    /// tolerated so a newer engine can add one without breaking a run.
    pub fn accepts(self, envelope: &Value) -> bool {
        schema::accepts(self.result_schema(), envelope)
    }

    /// The stricter check the verifier preflight applies, which also rejects
    /// unlisted fields at every depth.
    pub fn accepts_strict(self, envelope: &Value) -> bool {
        schema::accepts_strict(self.result_schema(), envelope)
    }

    pub(crate) fn accepts_request_reference_strict(self, envelope: &Value) -> bool {
        let spec = match self {
            Self::Version => &REQUEST_REFERENCE_VERSION,
            Self::ProxyStatus => &REQUEST_REFERENCE_PROXY_STATUS,
            Self::PassShow => &REQUEST_REFERENCE_PASS_SHOW,
            Self::RulesList => &REQUEST_REFERENCE_RULES_LIST,
            Self::InterceptStatus => &REQUEST_REFERENCE_INTERCEPT_STATUS,
            Self::InterceptRules => &REQUEST_REFERENCE_INTERCEPT_RULES,
            Self::ScriptsList => &REQUEST_REFERENCE_SCRIPTS_LIST,
            Self::SessionShow => &REQUEST_REFERENCE_SESSION_SHOW,
            Self::ConfigList => &REQUEST_REFERENCE_CONFIG_LIST,
            _ => return false,
        };
        schema::accepts_strict(&spec.schema["output"]["schema"]["result"], envelope)
    }

    fn result_schema(self) -> &'static Value {
        &self.spec().schema["output"]["schema"]["result"]
    }

    /// Validate captured streams and the exit code. A missing code denotes a
    /// signal exit. Command-specific checks against the binding and argv are
    /// applied by the adapter after this step.
    pub fn decode(
        self,
        kind: ExecutableKind,
        status: Option<i64>,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<NativeReply, InvocationError> {
        decode_output(self.spec(), kind, status, stdout, stderr)
    }
}

/// Whether a `version` reply came from the engine this binding expects.
///
/// The reply body is untrusted data: a wrong listener, an unavailable engine, a
/// different protocol or a changed enforcement state is a typed failure, never a
/// pass. The binding is the trusted side and is supplied by the caller.
pub(super) fn check_engine(
    project: &AbsolutePath,
    engine: &BoundEngine,
    version: &NativeReply,
) -> Result<(), InvocationError> {
    let info = version.result();
    if info["answered_by"] == "cli" && info["engine"].is_null() {
        return Err(version.fail(DiagnosticCode::TransportUnavailable));
    }
    if info["answered_by"] != "engine" {
        return Err(version.fail(DiagnosticCode::InvalidNativeOutput));
    }
    verify_identity(version, &info["engine"], project, engine)?;
    if info["protocol"].as_u64() != Some(PROTOCOL_VERSION) {
        return Err(version.fail(DiagnosticCode::NativeFailure));
    }
    Ok(())
}

fn verify_identity(
    reply: &NativeReply,
    engine_value: &Value,
    project: &AbsolutePath,
    engine: &BoundEngine,
) -> Result<(), InvocationError> {
    if !engine_value.is_object() {
        return Err(reply.fail(DiagnosticCode::InvalidNativeOutput));
    }
    if engine_value["project"].as_str() != Some(project.as_str())
        || engine_value["instance"].as_str() != Some(engine.instance.as_str())
        || engine_value["project_id"].as_str() != Some(engine.project_id.as_str())
    {
        return Err(reply.fail(DiagnosticCode::WrongListener));
    }
    if engine_value["enforced"].as_bool() != Some(engine.enforced)
        || engine_value["policy_locked"].as_bool() != Some(engine.policy_locked)
    {
        return Err(reply.fail(DiagnosticCode::NativeFailure));
    }
    Ok(())
}

fn process_failure(
    spec: &'static Spec,
    kind: ExecutableKind,
    error: process::RunError,
) -> InvocationError {
    match error {
        process::RunError::Spawn(reason) => spawn_failure(spec, kind, reason),
        #[cfg(target_os = "linux")]
        process::RunError::Capture {
            kind: cause,
            status,
        } => {
            let status = status.and_then(|status| status.code()).map(i64::from);
            let exits = process_exits(kind, status);
            let (code, message) = match cause {
                TransportFailure::Timeout => (
                    DiagnosticCode::TransportUnavailable,
                    "The bound Teapot command exceeded its local deadline.",
                ),
                TransportFailure::OutputLimit(OutputStream::Stdout) => (
                    DiagnosticCode::InvalidNativeOutput,
                    "Teapot subprocess stdout exceeded its byte limit.",
                ),
                TransportFailure::OutputLimit(OutputStream::Stderr) => (
                    DiagnosticCode::InvalidNativeOutput,
                    "Teapot subprocess stderr exceeded its byte limit.",
                ),
                TransportFailure::Io => (
                    DiagnosticCode::TransportUnavailable,
                    "Teapot subprocess capture or cleanup failed.",
                ),
            };
            dependency_failure(spec, code, exits, message, None, Some(cause))
        }
    }
}

fn spawn_failure(
    spec: &'static Spec,
    kind: ExecutableKind,
    // Kept at the boundary for deterministic coverage; all OS spawn errors
    // mean the bound executable could not be started.
    _reason: std::io::ErrorKind,
) -> InvocationError {
    // A native or wrapper process never ran, so this is an availability
    // failure even when the OS reports transient resource pressure.
    failure(
        spec,
        DiagnosticCode::ToolUnavailable,
        process_exits(kind, None),
        None,
    )
}

fn process_exits(kind: ExecutableKind, status: Option<i64>) -> Exits {
    match kind {
        ExecutableKind::Native => Exits {
            native: status,
            wrapper: None,
        },
        ExecutableKind::Wrapper => Exits {
            native: None,
            wrapper: status,
        },
    }
}

fn decode_output(
    spec: &'static Spec,
    kind: ExecutableKind,
    status: Option<i64>,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
) -> Result<NativeReply, InvocationError> {
    let mut exits = process_exits(kind, status);
    let stdout = json_input::parse(stdout_bytes, None).ok();
    let stderr = json_input::parse(stderr_bytes, None).ok();
    let contract = &spec.schema["output"]["schema"];

    if kind == ExecutableKind::Wrapper
        && let Ok(event) = wire::from_slice::<DiagnosticV1>(stderr_bytes)
    {
        exits.native = event.diagnostic.native_exit;
        return Err(failure(spec, event.diagnostic.code, exits, None));
    }

    // Teapot writes failure envelopes on stderr. Accept a forwarded envelope
    // on either stream, including when an outer wrapper masks the exit.
    if let Some(error) = [stderr.as_ref(), stdout.as_ref()]
        .into_iter()
        .flatten()
        .find(|value| schema::accepts(&contract["error"], value))
    {
        let error = &error["error"];
        if kind == ExecutableKind::Wrapper {
            exits.native = error["code"].as_i64();
        }
        let reason = error["reason"].as_str().unwrap_or_default();
        let code = match reason {
            "wrong-project" | "wrong-engine" => DiagnosticCode::WrongListener,
            "engine-not-running" | "engine-unreachable" | "engine-busy" | "engine-stopping"
            | "connection-lost" | "idle-timeout" => DiagnosticCode::TransportUnavailable,
            "malformed-frame" => DiagnosticCode::InvalidNativeOutput,
            _ => DiagnosticCode::NativeFailure,
        };
        return Err(failure(spec, code, exits, reason.parse().ok()));
    }

    let envelope = stdout.filter(|value| schema::accepts(&contract["result"], value));
    if kind == ExecutableKind::Wrapper && envelope.is_some() {
        exits.native = Some(0);
    }
    if status != Some(0) {
        return Err(failure(spec, DiagnosticCode::NativeFailure, exits, None));
    }
    let envelope =
        envelope.ok_or_else(|| failure(spec, DiagnosticCode::InvalidNativeOutput, exits, None))?;
    Ok(NativeReply {
        envelope,
        spec,
        exits,
        stdout: stdout_bytes.to_vec(),
        stderr_empty: stderr_bytes.iter().all(u8::is_ascii_whitespace),
    })
}

fn failure(
    spec: &'static Spec,
    code: DiagnosticCode,
    exits: Exits,
    native_reason: Option<wire::KebabCase>,
) -> InvocationError {
    let message = match code {
        DiagnosticCode::WrongListener => "The peer did not match the configured Teapot engine.",
        DiagnosticCode::ToolUnavailable => "The bound Teapot executable was unavailable.",
        DiagnosticCode::InvalidNativeOutput => "Teapot did not return the expected JSON result.",
        DiagnosticCode::NativeFailure => "The bound Teapot command failed its native checks.",
        DiagnosticCode::TransportUnavailable => "The bound Teapot engine could not be reached.",
    };
    dependency_failure(spec, code, exits, message, native_reason, None)
}

fn dependency_failure(
    spec: &'static Spec,
    code: DiagnosticCode,
    exits: Exits,
    message: &'static str,
    native_reason: Option<wire::KebabCase>,
    transport_failure: Option<TransportFailure>,
) -> InvocationError {
    InvocationError::DependencyUnavailable {
        diagnostic: Diagnostic {
            code,
            message: message.parse().expect("static diagnostic"),
            stage: spec.stage.parse().expect("static stage"),
            native_exit: exits.native,
            wrapper_exit: exits.wrapper,
        },
        native_reason,
        transport_failure,
    }
}
