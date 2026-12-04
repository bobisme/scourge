//! Scourge's local evidence interface backed by the qualified Investigation CLI.

mod capture;
mod lineage;
mod read_scope;
mod transport;

use std::{
    fmt,
    ops::Range,
    path::Path,
    process::ExitStatus,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

pub use capture::{
    Attachment, Capture, CaptureHandle, CaptureState, Completion, Finalized, ImportLeftovers,
    Original,
};
pub(crate) use read_scope::ReadScope;
use transport::Investigation;

use crate::workspace::InvestigationAuthority;
use crate::{canonical::Sha256Digest, ids::ArtifactId, wire::Artifact as ArtifactRef};

const ACTOR: &str = "agent:scourge";
const CASE_KEY: &str = "scourge/evidence/case-v1";
const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXCERPT_BYTES: usize = 32 * 1024;
// One input can require several Investigation show calls to establish its
// complete current lineage. Bound each input independently, while also
// bounding the whole pre-ingest walk (including the 256-input maximum).
const RECORD_INPUT_TIMEOUT: Duration = Duration::from_secs(10 * 60);
// A derived record can have hundreds of current ancestors. A standalone
// describe/read/recovery must finish the complete walk, but cannot run forever.
const ARTIFACT_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

type Result<T> = std::result::Result<T, EvidenceError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationIdentity {
    pub version: String,
    pub source_commit: String,
    pub binary_sha256: Sha256Digest,
}

/// Native status of an Investigation child, when this bridge observed it.
///
/// A status produced by the bridge's own kill is never reported: it says
/// nothing about the backend. An unobserved status stays absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendStatus {
    /// The child exited normally with this code.
    Exited(i32),
    /// The child was terminated by this signal and reported no exit code.
    Signaled(i32),
}

impl BackendStatus {
    /// Read the native status of a terminated child, or `None` when it has
    /// no exit code and no terminating signal.
    pub(crate) fn of(status: &ExitStatus) -> Option<Self> {
        use std::os::unix::process::ExitStatusExt as _;

        if let Some(signal) = status.signal() {
            return Some(Self::Signaled(signal));
        }
        status.code().map(Self::Exited)
    }
}

/// Which bounded condition ended an Investigation child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendFault {
    /// The child terminated unsuccessfully: a nonzero exit or a fatal signal.
    Terminated,
    /// The call deadline expired while the leader or a descendant held a pipe.
    Timeout,
    /// A captured stream exceeded its byte cap.
    OutputTooLarge,
}

/// Bounded, redacted evidence about one failed Investigation child.
///
/// Raw backend bytes are never exposed. Captured stderr is reduced to its
/// exact length, a digest of those bytes and one redacted single line, so an
/// operator keeps actionable failure evidence without echoing untrusted
/// content, terminal escapes or binary data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDiagnostic {
    /// The native status, when it was observed before this bridge ended the
    /// child. A status caused by the bridge's own kill is never included.
    pub status: Option<BackendStatus>,
    /// What ended the child or its capture.
    pub fault: BackendFault,
    /// Captured stderr bytes, within the existing stream cap.
    pub stderr_bytes: usize,
    /// Digest of exactly those captured stderr bytes.
    pub stderr_digest: Sha256Digest,
    /// A redacted, single-line, length-capped prefix of the captured stderr.
    pub stderr_excerpt: String,
}

impl BackendDiagnostic {
    pub(super) fn new(status: Option<BackendStatus>, fault: BackendFault, stderr: &[u8]) -> Self {
        Self {
            status,
            fault,
            stderr_bytes: stderr.len(),
            stderr_digest: Sha256Digest::of(stderr),
            stderr_excerpt: redact(stderr),
        }
    }
}

impl fmt::Display for BackendDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.fault {
            BackendFault::Terminated => "the child terminated unsuccessfully",
            BackendFault::Timeout => "the deadline expired",
            BackendFault::OutputTooLarge => "a captured stream exceeded its byte cap",
        })?;
        f.write_str("; ")?;
        match self.status {
            Some(BackendStatus::Exited(code)) => write!(f, "exit code {code}")?,
            Some(BackendStatus::Signaled(signal)) => write!(f, "terminated by signal {signal}")?,
            None => f.write_str("exit status not observed")?,
        }
        write!(
            f,
            "; stderr {} bytes sha256:{}",
            self.stderr_bytes,
            self.stderr_digest.as_str()
        )?;
        if !self.stderr_excerpt.is_empty() {
            write!(f, "; stderr {:?}", self.stderr_excerpt)?;
        }
        Ok(())
    }
}

/// Longest redacted stderr excerpt kept in a [`BackendDiagnostic`].
const MAX_DIAGNOSTIC_CHARS: usize = 200;

/// Reduce captured stderr to one line of printable ASCII.
///
/// Everything that is not an ASCII graphic character or a space becomes a
/// single space, so control bytes, terminal escapes and binary data are never
/// echoed. The result is length-capped.
fn redact(bytes: &[u8]) -> String {
    let mut text = String::new();
    for character in String::from_utf8_lossy(bytes).chars() {
        if character.is_ascii_graphic() {
            text.push(character);
        } else if !text.is_empty() && !text.ends_with(' ') {
            text.push(' ');
        }
        if text.len() >= MAX_DIAGNOSTIC_CHARS {
            break;
        }
    }
    text.truncate(MAX_DIAGNOSTIC_CHARS);
    text.truncate(text.trim_end().len());
    text
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    #[error("Investigation executable did not match the qualified build")]
    UnqualifiedInvestigation,
    #[error("the Investigation import root must be the configured private directory")]
    ImportRoot,
    #[error("the Investigation workspace is outside its approved case root or uses an unsafe path")]
    CaseRoot,
    #[error("evidence or capture not found")]
    Missing,
    #[error("evidence request or capture state conflicts")]
    Conflict,
    #[error("invalid evidence request")]
    InvalidInput,
    #[error("invalid evidence byte range")]
    InvalidRange,
    #[error("invalid or over-limit strict JSON evidence")]
    InvalidJson,
    #[error("evidence byte limit exceeded")]
    TooLarge,
    #[error("evidence digest or retained inventory did not match")]
    Integrity,
    #[error("evidence snapshot changed during the read")]
    ChangedSnapshot,
    #[error("the complete current evidence lineage could not be established")]
    LineageUnverified,
    #[error("evidence control request exceeds the transport limit")]
    RequestTooLarge,
    #[error("Investigation exceeded the response size limit ({diagnostic})")]
    BackendOutputTooLarge { diagnostic: BackendDiagnostic },
    #[error("Investigation did not exit before the evidence deadline ({diagnostic})")]
    BackendTimeout { diagnostic: BackendDiagnostic },
    #[error("the evidence staging directory remained locked")]
    StagingBusy,
    #[error("the evidence scratch parent is not private enough to stage the executable")]
    ScratchUnsafe,
    #[error("evidentiary use refused for {artifact:?}: {state}")]
    Withdrawn {
        artifact: ArtifactId,
        state: Withdrawal,
    },
    #[error("Investigation refused the evidence operation")]
    Refused,
    #[error("Investigation could not complete the evidence operation")]
    Backend,
    /// Investigation answered with an error code this bridge has no typed
    /// mapping for (a full disk, a busy database). The code is kept so the
    /// diagnostic names it; it is a bounded `[A-Z0-9_]` token.
    #[error("Investigation reported {reported} and could not complete the evidence operation")]
    BackendReported { reported: String },
    #[error("Investigation failed ({diagnostic})")]
    BackendFailed { diagnostic: BackendDiagnostic },
    #[error("Investigation returned an unexpected evidence response")]
    Protocol,
    #[error("evidence transport I/O failed ({0})")]
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for EvidenceError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl EvidenceError {
    /// Classification for readers and writers of run evidence.
    pub const fn code(&self) -> crate::wire::ErrorCode {
        use crate::wire::ErrorCode;
        match self {
            Self::UnqualifiedInvestigation
            | Self::ImportRoot
            | Self::BackendOutputTooLarge { .. }
            | Self::BackendTimeout { .. }
            | Self::StagingBusy
            | Self::ScratchUnsafe
            | Self::Backend
            | Self::BackendReported { .. }
            | Self::BackendFailed { .. }
            | Self::Io(_) => ErrorCode::DependencyUnavailable,
            Self::InvalidInput
            | Self::InvalidRange
            | Self::InvalidJson
            | Self::TooLarge
            | Self::RequestTooLarge
            | Self::Refused => ErrorCode::EvidenceIncomplete,
            Self::Missing
            | Self::Conflict
            | Self::CaseRoot
            | Self::Integrity
            | Self::ChangedSnapshot
            | Self::LineageUnverified
            | Self::Withdrawn { .. }
            | Self::Protocol => ErrorCode::IntegrityFailure,
        }
    }

    /// A deadline that expired before this bridge observed a child status.
    pub(super) fn timeout() -> Self {
        Self::BackendTimeout {
            diagnostic: BackendDiagnostic::new(None, BackendFault::Timeout, &[]),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawal {
    Partial,
    Entire,
}

impl fmt::Display for Withdrawal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Partial => "partially withdrawn",
            Self::Entire => "withdrawn",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub reference: ArtifactRef,
    pub revision: u64,
    pub size_bytes: usize,
    pub source_id: String,
    pub lineage: Vec<Lineage>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    pub input: ArtifactRef,
    pub revision: u64,
    pub transformation: String,
    pub version: String,
}

/// The excerpt bytes are evidence and deliberately omitted from Debug.
pub struct Read {
    pub artifact: Artifact,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for Read {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Read")
            .field("artifact", &self.artifact)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    EngagementManifest,
    Experiment,
    VerificationRecord,
    Redaction,
}

impl RecordKind {
    fn title(self) -> &'static str {
        match self {
            Self::EngagementManifest => "Scourge engagement manifest",
            Self::Experiment => "Scourge experiment",
            Self::VerificationRecord => "Scourge verification record",
            Self::Redaction => "Scourge redaction",
        }
    }
}

pub struct RecordRequest<'a> {
    /// The durable publication intent ID, or an equivalent stable caller key.
    pub key: &'a str,
    pub kind: RecordKind,
    pub bytes: &'a [u8],
    pub inputs: &'a [ArtifactRef],
    pub transformation: &'a str,
    pub version: &'a str,
}

/// One private Investigation workspace and recording case per Scourge workspace.
pub struct Evidence {
    backend: Investigation,
    case_id: String,
    #[cfg(test)]
    execution_effects: Option<crate::execution_effects::ExecutionEffects>,
    #[cfg(test)]
    probe_artifact: Option<Artifact>,
    #[cfg(test)]
    retained_capture: Option<(crate::ids::RunId, CaptureState)>,
    #[cfg(test)]
    retained_reads: Vec<(Artifact, Vec<u8>)>,
}

impl Evidence {
    /// Set up the Investigation workspace and its record case. Repeating
    /// initialization with the same paths reuses the original case receipt.
    pub fn initialize(binary: &Path, workspace: &Path, import_root: &Path) -> Result<Self> {
        let backend = Investigation::new(binary, workspace, import_root)?;
        Self::initialize_backend(backend)
    }

    /// Read and authenticate the exact admitted executable without starting it.
    pub fn qualified_executable_bytes(executable: &Path) -> Result<Vec<u8>> {
        Investigation::checked_executable(executable).map(|(_, bytes)| bytes)
    }

    /// Provision an existing operator-owned set of directories for a runtime.
    pub fn initialize_qualified(authority: &InvestigationAuthority) -> Result<Self> {
        Self::initialize_backend(Investigation::qualified(authority)?)
    }

    fn initialize_backend(backend: Investigation) -> Result<Self> {
        backend.initialize()?;
        let reply = backend.call(
            &[
                "case",
                "new",
                "Scourge evidence",
                "--mode",
                "record",
                "--command-id",
                CASE_KEY,
            ],
            None,
        )?;
        Self::from_case_receipt(backend, &reply)
    }

    /// Reopen an initialized workspace using only the stored case receipt.
    pub fn open(binary: &Path, workspace: &Path, import_root: &Path) -> Result<Self> {
        Self::reopen(Investigation::new(binary, workspace, import_root)?)
    }

    pub(crate) fn open_qualified(authority: &InvestigationAuthority) -> Result<Self> {
        Self::reopen(Investigation::qualified(authority)?)
    }

    fn reopen(backend: Investigation) -> Result<Self> {
        backend.check_config()?;
        let reply = backend.call(&["receipt", CASE_KEY], None)?;
        Self::from_case_receipt(backend, &reply)
    }

    fn from_case_receipt(backend: Investigation, reply: &Value) -> Result<Self> {
        matches_field(reply, "command_id", CASE_KEY)?;
        let created: [RecordRef; 1] = field(reply, "created")?;
        let [case] = created;
        if case.revision != 1 || !full_id(&case.id, "case_") {
            return Err(EvidenceError::Protocol);
        }
        Ok(Self {
            backend,
            case_id: case.id,
            #[cfg(test)]
            execution_effects: None,
            #[cfg(test)]
            probe_artifact: None,
            #[cfg(test)]
            retained_capture: None,
            #[cfg(test)]
            retained_reads: Vec::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn execution_probe(
        reference: ArtifactRef,
        effects: crate::execution_effects::ExecutionEffects,
    ) -> Self {
        Self {
            backend: Investigation::execution_probe(),
            case_id: "case_execution_probe".to_owned(),
            execution_effects: Some(effects),
            probe_artifact: Some(Artifact {
                reference,
                revision: 1,
                size_bytes: 1,
                source_id: "execution-probe".to_owned(),
                lineage: Vec::new(),
            }),
            retained_capture: None,
            retained_reads: Vec::new(),
        }
    }

    pub fn investigation(&self) -> &InvestigationIdentity {
        &self.backend.identity
    }

    /// Compare the exact selection used to open this backend without calling it.
    pub(crate) fn matches_authority(&self, authority: &InvestigationAuthority) -> bool {
        self.backend.authority.as_ref() == Some(authority)
    }

    #[cfg(test)]
    pub(crate) fn inert_fixture(authority: Option<InvestigationAuthority>) -> Self {
        Self {
            backend: Investigation::inert_fixture(authority),
            case_id: "offline fixture".into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: None,
            retained_reads: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn retained_capture_fixture(
        run: crate::ids::RunId,
        capture: CaptureState,
        reads: Vec<(Artifact, Vec<u8>)>,
    ) -> Self {
        Self {
            backend: Investigation::inert_fixture(None),
            case_id: "retained capture fixture".into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: Some((run, capture)),
            retained_reads: reads,
        }
    }

    /// Evidence over a scripted Investigation: `call` answers every command
    /// the real bridge would run, with the full reply checks applied.
    #[cfg(test)]
    pub(crate) fn scripted_fixture(
        case_id: &str,
        call: impl Fn(&[&str], Option<&Value>, Instant) -> Result<Value> + 'static,
    ) -> Self {
        Self {
            backend: Investigation::fake_fixture(call),
            case_id: case_id.into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: None,
            retained_reads: Vec::new(),
        }
    }

    pub fn case_id(&self) -> &str {
        &self.case_id
    }

    /// Read the current evidence checkpoint from an existing case artifact.
    pub fn checkpoint_for(&self, id: &ArtifactId) -> Result<serde_json::Value> {
        snapshot(&self.show(id.as_str())?)
    }

    /// Check current evidentiary use and return an immutable reference, size,
    /// source and ordered transform inputs. Unknown states fail closed.
    pub fn describe(&self, id: &ArtifactId) -> Result<Artifact> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.evidence_access();
            return self
                .probe_artifact
                .as_ref()
                .filter(|artifact| &artifact.reference.artifact_id == id)
                .cloned()
                .ok_or(EvidenceError::Integrity);
        }
        self.artifact_snapshot(id).map(|(artifact, _)| artifact)
    }

    pub fn read(&self, id: &ArtifactId) -> Result<Read> {
        self.read_with(id, |id| self.artifact_snapshot(id))
    }

    /// Read retained bytes even when the artifact or an ancestor was withdrawn,
    /// and say which. Investigation keeps withdrawn bytes readable and labeled.
    /// This is for a status read that must report retracted evidence. Any other
    /// use of the bytes still goes through `read`, which refuses them.
    pub(crate) fn read_labeled_with(
        &self,
        id: &ArtifactId,
        snapshot: impl FnOnce(&ArtifactId) -> Result<(Artifact, Value, Option<Withdrawal>)>,
    ) -> Result<(Read, Option<Withdrawal>)> {
        let (artifact, head, withdrawal) = snapshot(id)?;
        let read = self.read_bytes(artifact, &head, None, false, true)?;
        Ok((read, withdrawal))
    }

    pub fn read_labeled(&self, id: &ArtifactId) -> Result<(Read, Option<Withdrawal>)> {
        self.read_labeled_with(id, |id| {
            self.artifact_snapshot_labeled(
                id,
                Instant::now() + ARTIFACT_SNAPSHOT_TIMEOUT,
                |id, until| self.show_until(id, until),
            )
        })
    }

    fn read_with(
        &self,
        id: &ArtifactId,
        artifact_snapshot: impl FnOnce(&ArtifactId) -> Result<(Artifact, Value)>,
    ) -> Result<Read> {
        #[cfg(test)]
        if let Some((artifact, bytes)) = self
            .retained_reads
            .iter()
            .find(|(artifact, _)| &artifact.reference.artifact_id == id)
        {
            return Ok(Read {
                artifact: artifact.clone(),
                bytes: bytes.clone(),
            });
        }
        let (artifact, head) = artifact_snapshot(id)?;
        self.read_bytes(artifact, &head, None, false, false)
    }

    pub fn read_range(&self, id: &ArtifactId, part: Range<usize>) -> Result<Read> {
        let (artifact, head) = self.artifact_snapshot(id)?;
        self.read_bytes(artifact, &head, Some(part), false, false)
    }

    /// Validate as strict JSON through Investigation and return the exact
    /// original spelling and whitespace instead of a reserialization.
    pub fn read_json(&self, id: &ArtifactId) -> Result<Read> {
        let (artifact, head) = self.artifact_snapshot(id)?;
        self.read_bytes(artifact, &head, None, true, false)
    }

    /// Check the retained metadata before allocating or requesting bytes.
    pub(crate) fn read_checked(
        &self,
        id: &ArtifactId,
        check: impl FnOnce(&Artifact) -> Result<()>,
    ) -> Result<Read> {
        let (artifact, head) = self.artifact_snapshot(id)?;
        check(&artifact)?;
        self.read_bytes(artifact, &head, None, false, false)
    }

    fn artifact_snapshot(&self, id: &ArtifactId) -> Result<(Artifact, Value)> {
        self.artifact_snapshot_until(id, Instant::now() + ARTIFACT_SNAPSHOT_TIMEOUT)
    }

    fn artifact_snapshot_until(
        &self,
        id: &ArtifactId,
        deadline: Instant,
    ) -> Result<(Artifact, Value)> {
        self.artifact_snapshot_with(id, deadline, |id, until| self.show_until(id, until))
    }

    fn artifact_snapshot_with(
        &self,
        id: &ArtifactId,
        deadline: Instant,
        show: impl FnMut(&str, Instant) -> Result<Value>,
    ) -> Result<(Artifact, Value)> {
        let (artifact, head, withdrawal) = self.artifact_snapshot_labeled(id, deadline, show)?;
        match withdrawal {
            None => Ok((artifact, head)),
            Some(state) => Err(EvidenceError::Withdrawn {
                artifact: id.clone(),
                state,
            }),
        }
    }

    /// The same checked snapshot, with a withdrawal anywhere in the complete
    /// current lineage reported instead of refused. Only a status read, which
    /// must say that cited evidence was retracted, may use this.
    fn artifact_snapshot_labeled(
        &self,
        id: &ArtifactId,
        deadline: Instant,
        mut show: impl FnMut(&str, Instant) -> Result<Value>,
    ) -> Result<(Artifact, Value, Option<Withdrawal>)> {
        if !full_id(id.as_str(), "art_") {
            return Err(EvidenceError::InvalidInput);
        }
        let response = show(id.as_str(), self.backend.deadline().min(deadline))?;
        let head = snapshot(&response)?;
        let withdrawal = lineage::walk_lineage(
            id,
            &response,
            &head,
            deadline,
            transport::COMMAND_TIMEOUT,
            show,
        )?;
        let header = &response["record"]["header"];
        let record: RecordRef = serde_json::from_value(header.clone()).map_err(bad_reply)?;
        if record.id != id.as_str() || record.revision == 0 {
            return Err(EvidenceError::Protocol);
        }
        let body = &response["record"]["body"];
        matches_field(body, "availability", "retained")?;
        let size_bytes: usize = field(body, "size_bytes")?;
        let reference = ArtifactRef {
            artifact_id: id.clone(),
            digest: digest(body, "digest")?,
        };
        let source_id = field(&body["source"], "id")?;
        let transforms: Vec<Transform> = field(body, "transforms")?;
        let lineage = transforms
            .into_iter()
            .map(Transform::lineage)
            .collect::<Result<_>>()?;
        if Instant::now() >= deadline {
            return Err(EvidenceError::timeout());
        }
        Ok((
            Artifact {
                reference,
                revision: record.revision,
                size_bytes,
                source_id,
                lineage,
            },
            head,
            withdrawal,
        ))
    }

    fn read_bytes(
        &self,
        artifact: Artifact,
        head: &Value,
        part: Option<Range<usize>>,
        json: bool,
        labeled: bool,
    ) -> Result<Read> {
        if artifact.size_bytes > MAX_ARTIFACT_BYTES {
            return Err(EvidenceError::TooLarge);
        }
        if json {
            let selector =
                json!({"type": "json_pointer", "pointer": "", "parser": "serde_json-strict-v1"});
            let reply =
                self.select(&artifact, head, selector, labeled)
                    .map_err(|error| match error {
                        EvidenceError::InvalidInput => EvidenceError::InvalidJson,
                        error => error,
                    })?;
            matches_field(&reply, "availability", "json_value")?;
        }
        let whole = part.is_none();
        let part = match part {
            Some(part) if part.start >= part.end || part.end > artifact.size_bytes => {
                return Err(EvidenceError::InvalidRange);
            }
            Some(part) => part,
            None => 0..artifact.size_bytes,
        };
        let mut bytes = Vec::with_capacity(part.len());
        if whole && part.len() <= MAX_EXCERPT_BYTES {
            let reply = self.select(&artifact, head, json!({"type": "whole"}), labeled)?;
            extend(&mut bytes, reply, part)?;
        } else {
            for start in (part.start..part.end).step_by(MAX_EXCERPT_BYTES) {
                let end = (start + MAX_EXCERPT_BYTES).min(part.end);
                let selector = json!({"type": "byte_range", "start": start, "end": end});
                extend(
                    &mut bytes,
                    self.select(&artifact, head, selector, labeled)?,
                    start..end,
                )?;
            }
        }
        if whole && Sha256Digest::of(&bytes) != artifact.reference.digest {
            return Err(EvidenceError::Integrity);
        }
        Ok(Read { artifact, bytes })
    }

    fn select(
        &self,
        artifact: &Artifact,
        head: &Value,
        selector: Value,
        labeled: bool,
    ) -> Result<Value> {
        let id = &artifact.reference.artifact_id;
        let request = json!({
            "schema_version": "inv.selector.v1",
            "artifact_digest": hash(&artifact.reference.digest),
            "selector": selector,
        });
        let reply = self.backend.call(
            &[
                "--case",
                &self.case_id,
                "evidence",
                "read",
                id.as_str(),
                "--selector-file",
                "-",
            ],
            Some(&request),
        )?;
        matches_field(&reply, "result", "evidence_read")?;
        // `artifact_snapshot` already completed the whole-lineage check. This
        // bounded report can only add a refusal; the snapshot equality below
        // is what prevents a use-only change from slipping in afterwards.
        if labeled {
            // Withdrawal is reported by the lineage walk. The reply must
            // still carry a well-formed use state.
            reported_withdrawal(&reply)?;
        } else {
            require_use(id, &reply)?;
        }
        let read: RecordRef = field(&reply, "artifact")?;
        if read.id != id.as_str() || reply["selector"] != request {
            return Err(EvidenceError::Protocol);
        }
        if read.revision != artifact.revision || snapshot(&reply)? != *head {
            return Err(EvidenceError::ChangedSnapshot);
        }
        Ok(reply["excerpt"].clone())
    }

    /// Create a derivative from existing, digest-bound artifacts. Redaction is
    /// a derivative operation and never overwrites or lowers the classification
    /// of any input.
    pub fn record(&self, request: RecordRequest<'_>) -> Result<Artifact> {
        self.record_in("record", request)
    }

    pub(crate) fn record_verification_publication(
        &self,
        request: RecordRequest<'_>,
    ) -> Result<Artifact> {
        self.record_in("verification-publication", request)
    }

    fn record_in(&self, namespace: &str, request: RecordRequest<'_>) -> Result<Artifact> {
        let key = command_key(namespace, request.key)?;
        if request.inputs.is_empty() {
            return Err(EvidenceError::InvalidInput);
        }
        if request.inputs.len() > 256
            || request.transformation.len() > 256
            || request.version.len() > 256
            || request
                .inputs
                .iter()
                .any(|input| input.artifact_id.as_str().len() > 40)
        {
            return Err(EvidenceError::RequestTooLarge);
        }
        if request.bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(EvidenceError::TooLarge);
        }
        let scope = (request.inputs.len() > 1).then(|| ReadScope::new(self));
        let input_deadline = Instant::now() + RECORD_INPUT_TIMEOUT;
        let (inputs, lineage) = record_inputs(
            &request,
            transport::COMMAND_TIMEOUT,
            input_deadline,
            |id, deadline| match &scope {
                Some(scope) => scope.artifact_snapshot_until(id, deadline),
                None => self.artifact_snapshot_until(id, deadline),
            },
        )?;
        if let Some(scope) = scope {
            scope.finish_until(input_deadline)?;
        }
        let expected = Sha256Digest::of(request.bytes);
        let format = if request.kind == RecordKind::Redaction {
            "text/plain"
        } else {
            "application/json"
        };
        let mut wire = json!({
            "schema_version": "inv.ingest.v1",
            "command_id": key,
            "actor": ACTOR,
            "case_id": self.case_id,
            "source": {"title": request.kind.title(), "format": format},
            "content": {"kind": "stdin", "name": "scourge-derived-artifact"},
            "derived_from": {
                "transformation": request.transformation, "version": request.version, "inputs": inputs,
            },
        });
        if request.kind != RecordKind::Redaction {
            wire["validate_as"] = json!("strict_json");
        }
        let receipt = self.backend.ingest(&wire, request.bytes)?;
        // §7.5 "evidence stored, acknowledgment lost": Investigation has
        // committed the record under `key`, and its receipt dies unread. The
        // site is the namespace, so the runner selects the publication write.
        #[cfg(feature = "fault-injection")]
        crate::fault::reach(crate::fault::EVIDENCE_STORED_ACK_LOST, namespace);
        matches_field(&receipt, "command_id", &key)?;
        let [item]: [Value; 1] = field(&receipt, "items")?;
        matches_field(&item, "outcome", "derived")?;
        let artifact = self.describe(&field(&item, "artifact_id")?)?;
        if artifact.reference.digest != expected
            || artifact.size_bytes != request.bytes.len()
            || artifact.lineage != lineage
        {
            return Err(EvidenceError::Integrity);
        }
        Ok(artifact)
    }

    /// Recover the durable receipt for a record write without resubmitting its
    /// bytes. The caller supplies the same stable key used by [`Self::record`].
    /// This is a local Investigation receipt/read path; it cannot start target
    /// traffic or turn an arbitrary record-shaped artifact into a receipt.
    pub fn recover_record(&self, key: &str) -> Result<Option<Artifact>> {
        self.recover_record_in("record", key)
    }

    pub(crate) fn recover_verification_publication(&self, key: &str) -> Result<Option<Artifact>> {
        self.recover_record_in("verification-publication", key)
    }

    fn recover_record_in(&self, namespace: &str, key: &str) -> Result<Option<Artifact>> {
        let key = command_key(namespace, key)?;
        let reply = self.backend.call(&["receipt", &key], None)?;
        matches_field(&reply, "command_id", &key)?;
        match reply["result"].as_str() {
            Some("not_found_at_snapshot") => return Ok(None),
            Some("committed" | "already_committed") => {}
            _ => return Err(EvidenceError::Protocol),
        }
        // A generic receipt lists every retained Artifact created by the
        // transaction. Ingest also retains its canonical manifest, so the
        // record is not identified by transaction-artifact cardinality. The
        // durable `artifact:0` client reference is the same identity from
        // which the original ingest response constructed `items[0]`.
        let created: Vec<RecordChange> = field(&reply, "created")?;
        let mut items = created
            .iter()
            .filter(|change| change.client_ref.as_deref() == Some("artifact:0"));
        let item = items.next().ok_or(EvidenceError::Protocol)?;
        if items.next().is_some() || !full_id(&item.id, "art_") || item.revision == 0 {
            return Err(EvidenceError::Protocol);
        }

        let receipts: Vec<ReceiptArtifact> = field(&reply, "artifacts")?;
        let mut selected = None;
        for receipt in receipts {
            if !full_id(&receipt.artifact.id, "art_") || receipt.artifact.revision == 0 {
                return Err(EvidenceError::Protocol);
            }
            let digest = parse_digest(&receipt.digest)?;
            let size_bytes = usize::try_from(receipt.size_bytes).map_err(bad_reply)?;
            if receipt.artifact.id == item.id
                && receipt.artifact.revision == item.revision
                && selected.replace((digest, size_bytes)).is_some()
            {
                return Err(EvidenceError::Protocol);
            }
        }
        let (digest, size_bytes) = selected.ok_or(EvidenceError::Protocol)?;
        let id: ArtifactId = item.id.parse().map_err(bad_reply)?;
        let artifact = self.describe(&id)?;
        if artifact.reference.artifact_id != id
            || artifact.reference.digest != digest
            || artifact.revision != item.revision
            || artifact.size_bytes != size_bytes
        {
            return Err(EvidenceError::Integrity);
        }
        Ok(Some(artifact))
    }

    fn show(&self, id: &str) -> Result<Value> {
        self.show_until(id, self.backend.deadline())
    }

    fn show_until(&self, id: &str, deadline: Instant) -> Result<Value> {
        let reply = self.backend.call_until(
            &["--case", &self.case_id, "show", id, "--depth", "full"],
            None,
            deadline,
        )?;
        matches_field(&reply, "result", "record_shown")?;
        matches_field(&reply, "id", id)?;
        matches_field(&reply["record"]["header"], "case_id", &self.case_id)?;
        Ok(reply)
    }
}

/// Check every input against one Investigation head, with a fresh per-input
/// child deadline and an independent aggregate bound. Neither bound can turn
/// a partial walk into an ingest: all snapshots and digests must pass first.
fn record_inputs(
    request: &RecordRequest<'_>,
    per_input: Duration,
    overall_deadline: Instant,
    mut artifact_snapshot: impl FnMut(&ArtifactId, Instant) -> Result<(Artifact, Value)>,
) -> Result<(Vec<Value>, Vec<Lineage>)> {
    let mut inputs = Vec::with_capacity(request.inputs.len());
    let mut lineage = Vec::with_capacity(request.inputs.len());
    let mut input_head = None;
    for reference in request.inputs {
        let now = Instant::now();
        if now >= overall_deadline {
            return Err(EvidenceError::timeout());
        }
        let deadline = (now + per_input).min(overall_deadline);
        let (artifact, head) = artifact_snapshot(&reference.artifact_id, deadline)?;
        if Instant::now() > overall_deadline {
            return Err(EvidenceError::timeout());
        }
        if input_head.as_ref().is_some_and(|prior| *prior != head) {
            return Err(EvidenceError::ChangedSnapshot);
        }
        input_head = Some(head);
        if artifact.reference.digest != reference.digest {
            return Err(EvidenceError::Integrity);
        }
        lineage.push(Lineage {
            input: reference.clone(),
            revision: artifact.revision,
            transformation: request.transformation.into(),
            version: request.version.into(),
        });
        inputs.push(json!({
            "artifact_ref": {"id": reference.artifact_id, "revision": artifact.revision},
            "digest": hash(&reference.digest),
        }));
    }
    Ok((inputs, lineage))
}

#[derive(Clone, Deserialize)]
struct RecordRef {
    id: String,
    revision: u64,
}

#[derive(Deserialize)]
struct RecordChange {
    id: String,
    revision: u64,
    client_ref: Option<String>,
}

#[derive(Deserialize)]
struct ReceiptArtifact {
    artifact: RecordRef,
    digest: String,
    size_bytes: u64,
}

#[derive(Deserialize)]
struct Transform {
    input: RecordRef,
    input_digest: String,
    transformation: String,
    version: String,
}

impl Transform {
    fn lineage(self) -> Result<Lineage> {
        if !full_id(&self.input.id, "art_") || self.input.revision == 0 {
            return Err(EvidenceError::Protocol);
        }
        Ok(Lineage {
            input: ArtifactRef {
                artifact_id: self.input.id.parse().map_err(bad_reply)?,
                digest: parse_digest(&self.input_digest)?,
            },
            revision: self.input.revision,
            transformation: self.transformation,
            version: self.version,
        })
    }
}

fn reported_withdrawal(reply: &Value) -> Result<Option<Withdrawal>> {
    let use_state = &reply["evidentiary_use"];
    let withdrawals = use_state["withdrawals"]
        .as_array()
        .ok_or(EvidenceError::Protocol)?;
    let state = match use_state["state"].as_str() {
        Some("in_use") if withdrawals.is_empty() => return Ok(None),
        Some("partially_withdrawn") if !withdrawals.is_empty() => Withdrawal::Partial,
        Some("withdrawn") if !withdrawals.is_empty() => Withdrawal::Entire,
        _ => return Err(EvidenceError::Protocol),
    };
    Ok(Some(state))
}

fn require_use(id: &ArtifactId, reply: &Value) -> Result<()> {
    match reported_withdrawal(reply)? {
        None => Ok(()),
        Some(state) => Err(EvidenceError::Withdrawn {
            artifact: id.clone(),
            state,
        }),
    }
}

fn extend(bytes: &mut Vec<u8>, excerpt: Value, part: Range<usize>) -> Result<()> {
    let start: usize = field(&excerpt, "start")?;
    let end: usize = field(&excerpt, "end")?;
    let data = match excerpt["availability"].as_str() {
        Some("text") => field::<String>(&excerpt, "text")?.into_bytes(),
        Some("binary") => STANDARD
            .decode(field::<String>(&excerpt, "bytes_base64")?)
            .map_err(bad_reply)?,
        _ => return Err(EvidenceError::Protocol),
    };
    if (start..end) != part || data.len() != part.len() {
        return Err(EvidenceError::Integrity);
    }
    bytes.extend(data);
    Ok(())
}

fn snapshot(reply: &Value) -> Result<Value> {
    let head = &reply["snapshot"];
    digest(head, "head_hash")?;
    field::<u64>(head, "sequence")?;
    Ok(head.clone())
}

fn field<T: DeserializeOwned>(value: &Value, key: &str) -> Result<T> {
    serde_json::from_value(value.get(key).ok_or(EvidenceError::Protocol)?.clone())
        .map_err(bad_reply)
}

fn matches_field(value: &Value, key: &str, expected: &str) -> Result<()> {
    if value[key].as_str() == Some(expected) {
        Ok(())
    } else {
        Err(EvidenceError::Protocol)
    }
}

fn bad_reply<T>(_: T) -> EvidenceError {
    EvidenceError::Protocol
}

pub(crate) fn full_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|payload| {
        payload.len() == 36
            && uuid::Uuid::parse_str(payload).is_ok_and(|id| id.to_string() == payload)
    })
}

fn command_key(operation: &str, key: &str) -> Result<String> {
    if key.trim().is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
        return Err(EvidenceError::InvalidInput);
    }
    Ok(format!(
        "scourge/{operation}/{}",
        Sha256Digest::of(key.as_bytes()).as_str()
    ))
}

fn hash(digest: &Sha256Digest) -> String {
    format!("sha256:{}", digest.as_str())
}

fn parse_digest(value: &str) -> Result<Sha256Digest> {
    value
        .strip_prefix("sha256:")
        .ok_or(EvidenceError::Protocol)?
        .parse()
        .map_err(bad_reply)
}

fn digest(value: &Value, key: &str) -> Result<Sha256Digest> {
    parse_digest(value[key].as_str().ok_or(EvidenceError::Protocol)?)
}

/// Canonical derivation metadata for retained verification records.
pub const VERIFICATION_TRANSFORMATION: &str =
    "evaluate compiled oracle and build verification record";
/// Version paired with [`VERIFICATION_TRANSFORMATION`].
pub const VERIFICATION_TRANSFORMATION_VERSION: &str = "scourge.verification.v1";

#[cfg(test)]
mod wide_lineage_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    fn id(prefix: &str, number: u128) -> String {
        format!("{prefix}_{}", uuid::Uuid::from_u128(number))
    }

    #[test]
    fn forty_four_parent_derived_record_is_described_read_and_recovered() {
        let root = id("art", 1);
        let source = id("src", 100);
        let parents: Vec<String> = (2..46).map(|index| id("art", index)).collect();
        let head = json!({
            "head_hash": hash(&Sha256Digest::of(b"shared head")), "sequence": 1,
        });
        let root_digest = Sha256Digest::of(b"{}");
        let show_count = Arc::new(AtomicUsize::new(0));
        let read_count = Arc::new(AtomicUsize::new(0));
        let head_revision = Arc::new(AtomicUsize::new(1));
        let calls = Arc::clone(&show_count);
        let reads = Arc::clone(&read_count);
        let revision = Arc::clone(&head_revision);
        let case_id = "case_wide_lineage";
        let root_for_fake = root.clone();
        let backend = Investigation::fake_fixture(move |args, payload, _deadline| {
            let sequence = revision.load(Ordering::Relaxed);
            let mut head = head.clone();
            head["sequence"] = json!(sequence);
            if let Some(index) = args.iter().position(|arg| *arg == "show") {
                calls.fetch_add(1, Ordering::Relaxed);
                let target = args[index + 1];
                if target == source && sequence == 4 {
                    return Err(EvidenceError::Missing);
                }
                let use_state = if target == source && sequence == 3 {
                    json!({"state": "withdrawn", "withdrawals": [{"extent": "entire"}]})
                } else {
                    json!({"state": "in_use", "withdrawals": []})
                };
                let transforms: Vec<Value> = if target == root_for_fake {
                    parents
                        .iter()
                        .map(|parent| {
                            json!({
                                "input": {"id": parent, "revision": 1},
                                "input_digest": hash(&Sha256Digest::of(parent.as_bytes())),
                                "transformation": "test", "version": "1",
                            })
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let body = if target.starts_with("src_") {
                    json!({})
                } else {
                    json!({
                        "availability": "retained",
                        "digest": hash(&if target == root_for_fake { root_digest.clone() } else { Sha256Digest::of(target.as_bytes()) }),
                        "size_bytes": 2,
                        "source": {"id": source, "revision": 1},
                        "transforms": transforms,
                    })
                };
                return Ok(json!({
                    "result": "record_shown", "id": target,
                    "snapshot": head, "historical": false,
                    "record": {"header": {"id": target, "revision": 1, "case_id": case_id}, "body": body},
                    "evidentiary_use": use_state,
                }));
            }
            if let Some(index) = args.iter().position(|arg| *arg == "evidence")
                && args.get(index + 1) == Some(&"read")
            {
                reads.fetch_add(1, Ordering::Relaxed);
                let selector = payload.unwrap();
                return Ok(json!({
                    "result": "evidence_read", "artifact": {"id": root_for_fake, "revision": 1},
                    "selector": selector, "snapshot": head,
                    "evidentiary_use": {"state": "in_use", "withdrawals": []},
                    "excerpt": {"availability": "text", "start": 0, "end": 2, "text": "{}"},
                }));
            }
            if args.first() == Some(&"receipt") {
                return Ok(json!({
                    "command_id": args[1], "result": "committed",
                    "created": [{"id": root_for_fake, "revision": 1, "client_ref": "artifact:0"}],
                    "artifacts": [{"artifact": {"id": root_for_fake, "revision": 1},
                        "digest": hash(&root_digest), "size_bytes": 2}],
                }));
            }
            Err(EvidenceError::Protocol)
        });
        let evidence = Evidence {
            backend,
            case_id: case_id.into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: None,
            retained_reads: Vec::new(),
        };
        let root_id: ArtifactId = root.parse().unwrap();
        let described = evidence.describe(&root_id).unwrap();
        assert_eq!(described.lineage.len(), 44);
        assert_eq!(described.reference.digest, Sha256Digest::of(b"{}"));
        assert_eq!(evidence.read(&root_id).unwrap().bytes, b"{}");
        assert_eq!(
            evidence.recover_record("wide-record").unwrap().unwrap(),
            described
        );
        assert_eq!(show_count.load(Ordering::Relaxed), 46 * 3);

        let scope = ReadScope::new(&evidence);
        assert_eq!(scope.read(&root_id).unwrap().bytes, b"{}");
        assert_eq!(scope.read(&root_id).unwrap().bytes, b"{}");
        scope.finish().unwrap();
        // One complete walk and one uncached checkpoint, with both byte reads.
        assert_eq!(show_count.load(Ordering::Relaxed), 46 * 3 + 47);
        assert_eq!(read_count.load(Ordering::Relaxed), 3);

        let scope = ReadScope::new(&evidence);
        scope.read(&root_id).unwrap();
        head_revision.store(2, Ordering::Relaxed);
        // The selector must reject a new head even when metadata is cached.
        assert!(matches!(
            scope.read(&root_id),
            Err(EvidenceError::ChangedSnapshot)
        ));
        // The final check catches the change even when no selector follows it.
        assert!(matches!(
            scope.finish(),
            Err(EvidenceError::ChangedSnapshot)
        ));

        head_revision.store(3, Ordering::Relaxed);
        assert!(matches!(
            ReadScope::new(&evidence).read(&root_id),
            Err(EvidenceError::Withdrawn { .. })
        ));
        head_revision.store(4, Ordering::Relaxed);
        assert!(matches!(
            ReadScope::new(&evidence).read(&root_id),
            Err(EvidenceError::LineageUnverified)
        ));
    }
}

#[cfg(test)]
mod record_input_tests {
    use super::*;

    fn references(count: u128) -> Vec<ArtifactRef> {
        (1..=count)
            .map(|index| ArtifactRef {
                artifact_id: format!("art_{}", uuid::Uuid::from_u128(index))
                    .parse()
                    .unwrap(),
                digest: Sha256Digest::of(&index.to_le_bytes()),
            })
            .collect()
    }

    fn checked_input(id: &ArtifactId, references: &[ArtifactRef]) -> (Artifact, Value) {
        let reference = references
            .iter()
            .find(|reference| &reference.artifact_id == id)
            .unwrap()
            .clone();
        (
            Artifact {
                reference,
                revision: 1,
                size_bytes: 0,
                source_id: "src_test".into(),
                lineage: Vec::new(),
            },
            json!({"head_hash": hash(&Sha256Digest::of(b"same head")), "sequence": 1}),
        )
    }

    #[test]
    fn delayed_inputs_can_exceed_one_child_deadline_without_exceeding_total() {
        let references = references(44);
        let request = RecordRequest {
            key: "delayed-inputs",
            kind: RecordKind::VerificationRecord,
            bytes: b"{}",
            inputs: &references,
            transformation: "test",
            version: "1",
        };
        let started = Instant::now();
        let (inputs, lineage) = record_inputs(
            &request,
            Duration::from_millis(100),
            started + Duration::from_secs(2),
            |id, deadline| {
                std::thread::sleep(Duration::from_millis(10));
                if Instant::now() >= deadline {
                    return Err(EvidenceError::timeout());
                }
                Ok(checked_input(id, &references))
            },
        )
        .unwrap();
        assert!(started.elapsed() > Duration::from_millis(100));
        assert_eq!(inputs.len(), 44);
        assert_eq!(lineage.len(), 44);
    }

    #[test]
    fn aggregate_deadline_refuses_delayed_backend_before_partial_ingest() {
        let references = references(4);
        let request = RecordRequest {
            key: "slow-inputs",
            kind: RecordKind::VerificationRecord,
            bytes: b"{}",
            inputs: &references,
            transformation: "test",
            version: "1",
        };
        let mut calls = 0;
        let result = record_inputs(
            &request,
            Duration::from_millis(250),
            Instant::now() + Duration::from_millis(140),
            |id, deadline| {
                calls += 1;
                std::thread::sleep(Duration::from_millis(60));
                if Instant::now() >= deadline {
                    return Err(EvidenceError::timeout());
                }
                Ok(checked_input(id, &references))
            },
        );
        assert!(matches!(result, Err(EvidenceError::BackendTimeout { .. })));
        assert!(calls < references.len());
    }
}
