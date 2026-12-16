//! Effect-free verifier preflight and custody of its conflict locks.
//!
//! The coordinator deliberately has no dispatch API. It freezes a registered
//! experiment, durably declares the keyed run, takes all local conflict locks,
//! checks the pinned engagement and instrument, and retains the experiment in
//! Evidence. A caller can only receive [`Prepared`] after every check succeeds;
//! target traffic belongs to the later execution step.

use std::{collections::BTreeSet, fmt, fs::File, path::Path};

use rustix::fs::{self as rfs, FileType, Mode, OFlags};

use crate::{
    canonical::{JsonError, Sha256Digest},
    domain::Run,
    engagement::{
        ManifestRevision, PassRef, PassRefusal, PassState, RequiredAccounting, RequiredEnforcement,
    },
    evidence::{Evidence, EvidenceError, RecordKind, RecordRequest},
    hallpass::Hallpass,
    ids::{ArtifactId, SessionName, WireText},
    json_input::MAX_SAFE_INTEGER,
    operations::{
        ANONYMOUS_SESSION, DispatchPrincipal, RegisteredOperations, RegistryError,
        instrument_session,
    },
    request::NormalizedInput,
    rounds::TargetOrigin,
    store::{RequestScope, RunAcceptance, Store, StoreError, VerificationPins},
    teapot::{
        GateRefusal, InstrumentObservation, Teapot,
        accounting::{
            AccountingBinding, AccountingCapture, AccountingFailure, AccountingRefusal, MacroPlan,
            ledger_capacity,
        },
    },
    template::{Claim, FrozenExperiment, MissingSlots, ResolveError, Templates},
    wire::{
        AbsolutePath, Artifact, Custody, EnvironmentKind, ErrorCode, RunState, TargetIsolation,
        Timestamp,
    },
    workspace::VerifierRuntimeAuthority,
};

const LOCK_DIRECTORY: &str = "run-locks";
const EXPERIMENT_TRANSFORMATION: &str = "freeze registered verifier experiment";
const EXPERIMENT_VERSION: &str = "scourge.preflight.v1";

mod sealed {
    pub trait Sealed {}
}

/// A private local lock namespace. Every instance opened on the same directory
/// contends through kernel `flock`, including independent Scourge processes.
pub struct RunLocks {
    directory: File,
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("the verifier lock namespace is unavailable or unsafe")]
    Unsafe,
    #[error("another run holds a required verifier conflict lock")]
    Busy,
}

impl LockError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Unsafe => ErrorCode::IntegrityFailure,
            Self::Busy => ErrorCode::ConflictingRun,
        }
    }
}

impl RunLocks {
    /// Open (and, on first use, create) the private lock directory beneath an
    /// operator-owned parent that is not group/world writable. Symlinks fail
    /// closed.
    pub fn open(root: &Path) -> Result<Self, LockError> {
        let root = File::from(
            rfs::open(
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| LockError::Unsafe)?,
        );
        trusted_parent(&root)?;
        match rfs::mkdirat(&root, LOCK_DIRECTORY, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(_) => return Err(LockError::Unsafe),
        }
        let directory = File::from(
            rfs::openat(
                &root,
                LOCK_DIRECTORY,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| LockError::Unsafe)?,
        );
        private_directory(&directory)?;
        Ok(Self { directory })
    }

    fn acquire(&self, keys: &BTreeSet<String>) -> Result<RunLease, LockError> {
        self.lock(keys, rfs::FlockOperation::NonBlockingLockExclusive)
    }

    fn lock(
        &self,
        keys: &BTreeSet<String>,
        operation: rfs::FlockOperation,
    ) -> Result<RunLease, LockError> {
        let mut files = Vec::with_capacity(keys.len());
        for key in keys {
            let name = format!("lock-{}", Sha256Digest::of(key.as_bytes()).as_str());
            let file = File::from(
                rfs::openat(
                    &self.directory,
                    name,
                    OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|_| LockError::Unsafe)?,
            );
            private_file(&file)?;
            loop {
                match rfs::flock(&file, operation) {
                    Ok(()) => break,
                    // A signal interrupted a blocking wait; nothing was taken.
                    Err(rustix::io::Errno::INTR) => {}
                    Err(rustix::io::Errno::WOULDBLOCK) => return Err(LockError::Busy),
                    Err(_) => return Err(LockError::Unsafe),
                }
            }
            files.push(file);
        }
        Ok(RunLease { files })
    }

    /// Serialize one live execution writer with lost-response reconciliation.
    /// The key is independent of the compiled conflict set so recovery can
    /// acquire it from the durable run selector without reopening adapters.
    pub(crate) fn acquire_recovery(&self, run: &crate::ids::RunId) -> Result<RunLease, LockError> {
        self.acquire(&BTreeSet::from([format!("recovery-run:{}", run.as_str())]))
    }

    /// Wait, without a deadline, for this run's reconciliation turn.
    ///
    /// Concurrent reconcilers of one run queue here before they contend for
    /// the execution lease, so a slow or descheduled reconciler can never
    /// make the next one mistake it for a live execution writer. Only
    /// reconciliation takes this key and its holder never waits unboundedly
    /// for anything else, so the queue always drains; process death releases
    /// the kernel lock. Take it before [`Self::acquire_recovery`].
    pub(crate) fn await_reconcile_turn(
        &self,
        run: &crate::ids::RunId,
    ) -> Result<RunLease, LockError> {
        self.lock(
            &BTreeSet::from([format!("reconcile-run:{}", run.as_str())]),
            rfs::FlockOperation::LockExclusive,
        )
    }
}

fn private_directory(file: &File) -> Result<(), LockError> {
    let stat = rfs::fstat(file).map_err(|_| LockError::Unsafe)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
    {
        return Err(LockError::Unsafe);
    }
    Ok(())
}

fn trusted_parent(file: &File) -> Result<(), LockError> {
    let stat = rfs::fstat(file).map_err(|_| LockError::Unsafe)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o022 != 0
    {
        return Err(LockError::Unsafe);
    }
    Ok(())
}

fn private_file(file: &File) -> Result<(), LockError> {
    let stat = rfs::fstat(file).map_err(|_| LockError::Unsafe)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
    {
        return Err(LockError::Unsafe);
    }
    Ok(())
}

/// Ownership of every pass/session/resource lock for one prepared run.
#[derive(Debug)]
pub struct RunLease {
    files: Vec<File>,
}

impl Drop for RunLease {
    fn drop(&mut self) {
        for file in &self.files {
            let _ = rfs::flock(file, rfs::FlockOperation::Unlock);
        }
    }
}

/// The locally resolved request and revisions, before opening any adapters.
/// A retry reuses the service-minted request key carried by `run`.
pub struct PreflightDeclaration<'a> {
    pub scope: &'a RequestScope,
    pub input: &'a NormalizedInput,
    pub run: &'a Run,
    pub claim: &'a Claim,
    pub lead_revision: u64,
    pub engagement: &'a ManifestRevision,
    pub manifest_artifact: &'a Artifact,
}

impl PreflightDeclaration<'_> {
    fn pins<'a>(&'a self, experiment: &'a FrozenExperiment) -> VerificationPins<'a> {
        VerificationPins {
            lead: &self.claim.lead,
            lead_revision: self.lead_revision,
            manifest: self.engagement,
            manifest_artifact: self.manifest_artifact,
            claim: self.claim,
            experiment,
        }
    }
}

/// Proof that this exact request passed canonical resolution and the compiled
/// plan checks. Only the preflight module can construct it.
pub(crate) struct ValidatedDeclaration<'a> {
    request: &'a PreflightDeclaration<'a>,
}

impl<'a> ValidatedDeclaration<'a> {
    pub(crate) fn parts(
        self,
        experiment: &'a FrozenExperiment,
    ) -> (
        &'a RequestScope,
        &'a NormalizedInput,
        &'a Run,
        VerificationPins<'a>,
    ) {
        let request = self.request;
        (
            request.scope,
            request.input,
            request.run,
            request.pins(experiment),
        )
    }
}

/// The pass observation made by the bound adapter after local declaration.
pub struct PreflightPass<'a> {
    pub pass_reference: &'a PassRef,
    pub pass_state: PassState<'a>,
    pub pass_file: &'a AbsolutePath,
}

pub struct PreflightRequest<'a> {
    pub declaration: PreflightDeclaration<'a>,
    pub pass: PreflightPass<'a>,
}

/// A durable acceptance. Only a subsequent live preparation can acquire
/// conflicts and open the dependencies.
pub struct DeclaredPreflight<'a> {
    acceptance: RunAcceptance,
    request: PreflightDeclaration<'a>,
    resolved: Option<ResolvedPreflight>,
}

struct ResolvedPreflight {
    experiment: FrozenExperiment,
    bytes: Vec<u8>,
    plan: RegisteredExecutionPlan,
    sessions: Vec<SessionName>,
    keys: BTreeSet<String>,
}

impl std::fmt::Debug for DeclaredPreflight<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeclaredPreflight")
            .field("acceptance", &self.acceptance)
            .finish_non_exhaustive()
    }
}

impl DeclaredPreflight<'_> {
    pub fn acceptance(&self) -> &RunAcceptance {
        &self.acceptance
    }
}

/// The passive ceiling probe and conservative request bound derived from the
/// exact compiled recipe named by the frozen experiment. Nothing here is
/// caller-selectable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredExecutionPlan {
    pub registry_digest: Sha256Digest,
    /// The binding's operator-entries digest when they extend the registry;
    /// `None` for built-in entries.
    pub operator_registry_digest: Option<Sha256Digest>,
    pub round_count: u64,
    /// Ordered dispatches in each frozen round.
    pub dispatches: Vec<PlannedDispatch>,
    pub requests_per_round: u64,
    pub required_requests: u64,
    /// Passive dry-run probe only; execution uses compiled direct requests.
    pub macro_name: WireText,
    pub macro_session: SessionName,
    pub expected_macro_requests: u64,
    /// The delete key rule the removal's route takes its value from, when the
    /// operator resource declares one (bn-2pvh): the create response
    /// selector. `None` deletes by the object key.
    pub delete_key: Option<String>,
}

/// One compiled dispatch, in execution order within a round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedDispatch {
    pub flow: &'static str,
    pub principal: PlannedPrincipal,
    pub session: SessionName,
    pub actions: u64,
    /// The confirming reads the step may add after its removals (bn-3e9a):
    /// one owner read per removal answered with a 2xx other than `204`.
    pub confirm_reads: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannedPrincipal {
    Owner,
    Other,
    Anonymous,
    /// The outbound-fetch template's actor.
    Actor,
}

/// Accepted run and pass pins supplied to the passive adapter check.
pub struct PreflightAccounting<'a> {
    run: &'a Run,
    pass_digest: &'a Sha256Digest,
    pass_file: &'a AbsolutePath,
    /// The engagement demands exact per-run accounting (plan section 7.4).
    exact_per_run: bool,
}

/// The host's qualified worker boundary, as the verifying process found it
/// before declaring the run (plan §3.4, INV-38, INV-49).
///
/// The caller outside the worker boundary reads the host's qualification
/// record and judges it for the running `scourge` executable and the worker
/// boundary this workspace prints. Only a current, passing record yields this
/// value. Preflight refuses an engagement that requires isolated custody
/// without it, and a run admitted with it records `custody = isolated`. It
/// says that this boundary configuration passed the probes and the eight
/// tamper attempts on this host; it does not observe where the agent ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualifiedBoundary {
    /// SHA-256 of the printed worker command's shape that qualified.
    pub boundary: String,
    /// When the record stops qualifying, in seconds since the Unix epoch.
    pub expires_at: u64,
}

/// The checks whose implementations own the qualified Teapot and Evidence
/// adapters. Test implementations can prove ordering without opening a process
/// or a network path.
pub trait PreflightServices: sealed::Sealed {
    type Admission;

    /// Whether the verifier runs for a qualified worker boundary. Preflight
    /// refuses an engagement that requires isolated custody without one,
    /// before any binding check or adapter call.
    fn qualified_boundary(&self) -> Option<&QualifiedBoundary> {
        None
    }

    fn check_runtime_binding(
        &self,
        _manifest: &ManifestRevision,
        _manifest_artifact: &Artifact,
        _claim: &Claim,
        _pass_file: &AbsolutePath,
    ) -> Result<(), PreflightError> {
        Ok(())
    }

    fn admit(
        &self,
        sessions: &[SessionName],
        plan: &RegisteredExecutionPlan,
        requirement: RequiredEnforcement,
        binding: PreflightAccounting<'_>,
    ) -> Result<Self::Admission, PreflightError>;

    fn record_experiment(
        &self,
        request_key: &str,
        bytes: &[u8],
        manifest: &Artifact,
    ) -> Result<Artifact, PreflightError>;

    fn read_experiment(&self, artifact: &ArtifactId)
    -> Result<(Artifact, Vec<u8>), PreflightError>;
}

/// Production adapter bundle. Its admission retains both the passive gate
/// observation and the before-accounting capture for the execution phase.
pub struct LiveServices<'a> {
    teapot: &'a Teapot,
    evidence: &'a Evidence,
    /// Operator runtime resolved for the selected engagement before opening adapters.
    runtime: &'a VerifierRuntimeAuthority,
    /// The host's qualified worker boundary, when the caller found one.
    boundary: Option<QualifiedBoundary>,
}

impl<'a> LiveServices<'a> {
    /// Check the already bound adapters without performing a command or read.
    pub fn new(
        teapot: &'a Teapot,
        evidence: &'a Evidence,
        runtime: &'a VerifierRuntimeAuthority,
    ) -> Result<Self, PreflightError> {
        if !Teapot::from_runtime(runtime).is_ok_and(|expected| expected.same_binding(teapot))
            || !evidence.matches_authority(&runtime.investigation)
        {
            return Err(PreflightError::RuntimeBinding);
        }
        Ok(Self {
            teapot,
            evidence,
            runtime,
            boundary: None,
        })
    }

    /// Run for the host's qualified worker boundary (isolated custody). The
    /// caller judged the qualification record before declaring the run.
    #[must_use]
    pub fn with_qualified_boundary(mut self, boundary: QualifiedBoundary) -> Self {
        self.boundary = Some(boundary);
        self
    }

    fn check_pass_file(&self, pass_file: &AbsolutePath) -> Result<(), PreflightError> {
        if Path::new(pass_file.as_str()).as_os_str() != self.runtime.pass.path.as_os_str() {
            return Err(PreflightError::RuntimeBinding);
        }
        Ok(())
    }
}

impl sealed::Sealed for LiveServices<'_> {}

/// Production admission is opaque outside this crate. In particular, an
/// external caller cannot replace the accounting capture after preflight.
pub struct LiveAdmission<'a> {
    pub(crate) instrument: InstrumentObservation,
    pub(crate) accounting: AccountingCapture<'a>,
    pub(crate) sessions: Vec<SessionName>,
    pub(crate) requirement: RequiredEnforcement,
    pub(crate) started_at: Timestamp,
    pub(crate) target_origin: TargetOrigin,
    /// The operator's vulnerable-build origin for paired retests, if bound.
    pub(crate) paired_origin: Option<TargetOrigin>,
    pub(crate) target_version: crate::engagement::VersionRef,
    pub(crate) custody: Custody,
    pub(crate) target_isolation: TargetIsolation,
    pub(crate) environment_kind: EnvironmentKind,
    teapot: &'a Teapot,
    evidence: &'a Evidence,
}

impl fmt::Debug for LiveAdmission<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LiveAdmission")
            .field("instrument", &self.instrument)
            .finish_non_exhaustive()
    }
}

impl LiveAdmission<'_> {
    pub(crate) fn matches(&self, teapot: &Teapot, evidence: &Evidence) -> bool {
        std::ptr::eq(self.teapot, teapot) && std::ptr::eq(self.evidence, evidence)
    }

    /// Read-only passive instrument observation retained at admission.
    pub fn instrument(&self) -> &InstrumentObservation {
        &self.instrument
    }

    /// Read-only accounting evidence retained at admission.
    pub fn accounting(&self) -> &AccountingCapture<'_> {
        &self.accounting
    }
}

impl<'a> PreflightServices for LiveServices<'a> {
    type Admission = LiveAdmission<'a>;

    fn qualified_boundary(&self) -> Option<&QualifiedBoundary> {
        self.boundary.as_ref()
    }

    fn check_runtime_binding(
        &self,
        manifest: &ManifestRevision,
        manifest_artifact: &Artifact,
        claim: &Claim,
        pass_file: &AbsolutePath,
    ) -> Result<(), PreflightError> {
        self.check_pass_file(pass_file)?;
        let runtime = self.runtime;
        if runtime.manifest.revision != manifest.revision()
            || &runtime.manifest.digest != manifest.digest()
            || runtime.manifest.canonical_bytes != manifest.canonical_bytes()
            || &runtime.manifest.artifact.reference != manifest_artifact
            || &runtime.pass.digest != manifest.pass_digest()
            || &runtime.target != manifest.target_version()
            || runtime.custody != manifest.settings().required_custody
            || claim.overrides.len()
                != runtime
                    .principal_slots
                    .keys()
                    .filter(|name| claim_declares(claim, name))
                    .count()
            || claim.overrides.iter().any(|slot| {
                runtime
                    .principal_slots
                    .get(&slot.name)
                    .is_none_or(|binding| slot.value.as_str() != binding.principal.as_str())
            })
        {
            return Err(PreflightError::RuntimeBinding);
        }
        Ok(())
    }

    fn admit(
        &self,
        sessions: &[SessionName],
        plan: &RegisteredExecutionPlan,
        requirement: RequiredEnforcement,
        binding: PreflightAccounting<'_>,
    ) -> Result<Self::Admission, PreflightError> {
        self.check_pass_file(binding.pass_file)?;
        // Isolated custody is recorded only for a qualified boundary.
        if self.runtime.custody == Custody::Isolated && self.boundary.is_none() {
            return Err(PreflightError::CustodyUnavailable);
        }
        let started_at = Timestamp::now_utc();
        let instrument = self
            .teapot
            .verifier_preflight(sessions, requirement)
            .map_err(PreflightError::Gate)?;
        let observed = instrument
            .pass
            .as_ref()
            .ok_or(PreflightError::AccountingPreflight(
                AccountingRefusal::PassUnavailable,
            ))?;
        if &observed.digest != binding.pass_digest || &observed.file != binding.pass_file {
            return Err(PreflightError::AccountingPreflight(
                AccountingRefusal::PassMismatch,
            ));
        }
        let mut accounting = self
            .teapot
            .begin_accounting(
                AccountingBinding {
                    run_id: binding.run.id.clone(),
                    request_key: binding.run.request_key.clone(),
                    pass_id: observed.id.clone(),
                    pass_digest: binding.pass_digest.clone(),
                    pass_file: binding.pass_file.clone(),
                },
                Some(MacroPlan {
                    name: &plan.macro_name,
                    session: &plan.macro_session,
                }),
            )
            .map_err(PreflightError::Accounting)?;
        // An engagement that demands exact per-run accounting is refused until
        // the instrument can attribute units to a run (F-44, INV-16). It is
        // refused before the ceiling is weighed: affordability does not
        // establish who spent.
        if binding.exact_per_run {
            accounting
                .preflight(true)
                .map_err(PreflightError::AccountingPreflight)?;
        }
        // Hallpass's ledger is the pass-wide count: another Teapot spending on
        // the same pass is invisible to this engine's counters. A run the
        // ledger cannot cover is refused before any send, and a ledger that
        // cannot be read leaves the accounting unestablished.
        if let Some(hallpass) = Hallpass::from_runtime(self.runtime) {
            let remaining = hallpass
                .requests_remaining(Path::new(binding.pass_file.as_str()))
                .map_err(|_| {
                    PreflightError::AccountingPreflight(AccountingRefusal::PassUnavailable)
                })?;
            ledger_capacity(plan.required_requests, remaining)
                .map_err(PreflightError::AccountingPreflight)?;
        }
        accounting
            .preflight_registered(plan.required_requests, plan.expected_macro_requests)
            .map_err(PreflightError::AccountingPreflight)?;
        Ok(LiveAdmission {
            instrument,
            accounting,
            sessions: sessions.to_vec(),
            requirement,
            started_at,
            target_origin: self.runtime.origin.clone(),
            paired_origin: self.runtime.paired_origin.clone(),
            target_version: self.runtime.target.clone(),
            custody: self.runtime.custody,
            target_isolation: self.runtime.target_isolation,
            environment_kind: self.runtime.environment_kind,
            teapot: self.teapot,
            evidence: self.evidence,
        })
    }

    fn record_experiment(
        &self,
        request_key: &str,
        bytes: &[u8],
        manifest: &Artifact,
    ) -> Result<Artifact, PreflightError> {
        let input = [manifest.clone()];
        self.evidence
            .record(RecordRequest {
                key: request_key,
                kind: RecordKind::Experiment,
                bytes,
                inputs: &input,
                transformation: EXPERIMENT_TRANSFORMATION,
                version: EXPERIMENT_VERSION,
            })
            .map(|artifact| artifact.reference)
            .map_err(PreflightError::Evidence)
    }

    fn read_experiment(
        &self,
        artifact: &ArtifactId,
    ) -> Result<(Artifact, Vec<u8>), PreflightError> {
        self.evidence
            .read_json(artifact)
            .map(|read| (read.artifact.reference, read.bytes))
            .map_err(PreflightError::Evidence)
    }
}

/// A fully admitted run. Keeping this value alive keeps its deterministic
/// conflict locks alive; dropping it safely releases them on every error path.
/// Authority-bearing fields are private so external callers can inspect but
/// cannot replace an accepted run, experiment, artifact, plan, or admission.
#[derive(Debug)]
pub struct Prepared<A> {
    pub(crate) acceptance: RunAcceptance,
    pub(crate) experiment: FrozenExperiment,
    pub(crate) artifact: Artifact,
    pub(crate) execution_plan: RegisteredExecutionPlan,
    pub(crate) admission: A,
    pub(crate) authority: ExecutionAuthority,
    lease: RunLease,
    recovery_lease: RunLease,
}

#[derive(Debug)]
pub(crate) struct ExecutionAuthority {
    scope: RequestScope,
    acceptance: RunAcceptance,
}

impl ExecutionAuthority {
    pub(crate) fn identity(&self) -> (&RequestScope, &RunAcceptance) {
        (&self.scope, &self.acceptance)
    }
}

impl<A> Prepared<A> {
    /// Immutable durable acceptance admitted for this execution.
    pub fn acceptance(&self) -> &RunAcceptance {
        &self.acceptance
    }

    /// Immutable frozen experiment admitted for this execution.
    pub fn experiment(&self) -> &FrozenExperiment {
        &self.experiment
    }

    /// Immutable retained experiment artifact admitted for this execution.
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }

    /// Immutable service admission retained for this execution.
    pub fn admission(&self) -> &A {
        &self.admission
    }

    /// Immutable exact dispatch budget admitted with this prepared run.
    pub fn execution_plan(&self) -> &RegisteredExecutionPlan {
        &self.execution_plan
    }

    /// Explicitly expose that this value still owns its lock lease without
    /// exposing lock file descriptors or paths.
    pub fn holds_locks(&self) -> bool {
        !self.lease.files.is_empty() && !self.recovery_lease.files.is_empty()
    }

    /// Explicitly abandon a successfully prepared run before its first step.
    /// The store verifies that no step intent exists before releasing durable
    /// ownership; consuming `self` then releases the live-process flocks. A
    /// crash that cannot call this method is recovered by the same predicate
    /// inside the ordered manifest-amendment transaction.
    pub fn abandon(self, store: &mut Store) -> Result<(), StoreError> {
        store.release_unstarted_conflicts(&self.acceptance.run.id)
    }
}

impl Prepared<LiveAdmission<'_>> {
    /// Re-establish every authority-sensitive admission binding immediately
    /// before the first durable execution write or target request.
    pub(crate) fn validate_live_execution(
        &self,
        manifest: &ManifestRevision,
        teapot: &Teapot,
    ) -> Result<(), PreflightError> {
        let (bytes, digest) = self
            .experiment
            .freeze()
            .map_err(PreflightError::Canonical)?;
        if bytes.is_empty()
            || digest != self.acceptance.run.experiment_digest
            || self.artifact.digest != digest
            || self.experiment.engagement.revision != manifest.revision()
            || self.experiment.engagement.digest != *manifest.digest()
            || self.acceptance.engagement_revision != manifest.revision()
        {
            return Err(PreflightError::ExecutionMismatch);
        }
        let plan =
            registered_execution_plan(&self.experiment, manifest, self.execution_plan.round_count)?;
        if plan != self.execution_plan {
            return Err(PreflightError::ExecutionMismatch);
        }
        let (scope, authority_acceptance) = self.authority.identity();
        if authority_acceptance != &self.acceptance
            || scope.engagement != self.acceptance.run.engagement
            || !std::ptr::eq(self.admission.teapot, teapot)
        {
            return Err(PreflightError::ExecutionMismatch);
        }
        let observed = self
            .admission
            .instrument
            .pass
            .as_ref()
            .ok_or(PreflightError::ExecutionMismatch)?;
        let binding = AccountingBinding {
            run_id: self.acceptance.run.id.clone(),
            request_key: self.acceptance.run.request_key.clone(),
            pass_id: observed.id.clone(),
            pass_digest: manifest.pass_digest().clone(),
            pass_file: observed.file.clone(),
        };
        // The engagement names the operator's project reference. The engine
        // reports its native ID, which was checked against the bound adapter.
        let engine = self.admission.accounting.evidence().engine();
        let instrument = &self.admission.instrument.identity;
        if observed.digest != *manifest.pass_digest()
            || engine.project_id != instrument.project_id
            || engine.instance != instrument.engine_instance
            || !self.admission.accounting.matches_registered(
                teapot,
                &binding,
                self.execution_plan.required_requests,
            )
        {
            return Err(PreflightError::ExecutionMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PreflightError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("this request key already crossed the local execution-start boundary")]
    Replay,
    #[error("the declared run does not bind the resolved frozen experiment")]
    ExperimentMismatch,
    #[error("the admitted round count must be positive and fit the compiled request budget")]
    RoundCount,
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error("the registered experiment has unresolved required slots")]
    MissingSlots(MissingSlots),
    #[error("the verifier runtime does not match the accepted engagement and claim")]
    RuntimeBinding,
    #[error("isolated custody is not established for this verifier")]
    CustodyUnavailable,
    #[error(transparent)]
    Pass(#[from] PassRefusal),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Gate(GateRefusal),
    #[error(transparent)]
    Accounting(Box<AccountingFailure>),
    #[error(transparent)]
    AccountingPreflight(AccountingRefusal),
    #[error(transparent)]
    Evidence(EvidenceError),
    #[error("the retained experiment did not match the exact frozen bytes and digest")]
    EvidenceMismatch,
    #[error("the registered experiment could not be encoded canonically")]
    Canonical(JsonError),
    #[error("a frozen instrument session is not usable by the bound adapter")]
    Session,
    #[error("the live execution does not match the exact admitted authority")]
    ExecutionMismatch,
}

impl PreflightError {
    /// The engagement demands exact per-run accounting and the instrument
    /// cannot attribute units to a run (plan section 7.4, F-44).
    pub fn is_exact_accounting_unavailable(&self) -> bool {
        matches!(
            self,
            Self::AccountingPreflight(AccountingRefusal::ExactAttributionUnavailable)
        )
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Store(error) => error.error_code(),
            Self::Replay | Self::Lock(LockError::Busy) => ErrorCode::ConflictingRun,
            Self::ExperimentMismatch | Self::ExecutionMismatch => ErrorCode::IntegrityFailure,
            Self::RuntimeBinding => ErrorCode::IntegrityFailure,
            Self::CustodyUnavailable => ErrorCode::CustodyUnavailable,
            Self::RoundCount => ErrorCode::UsageError,
            Self::Resolve(error) => error.code(),
            Self::MissingSlots(_) => ErrorCode::SlotsIncomplete,
            Self::Pass(PassRefusal::WrongReference) => ErrorCode::ScopeRefused,
            Self::Pass(
                PassRefusal::Changed
                | PassRefusal::Expired
                | PassRefusal::Revoked
                | PassRefusal::NotYetValid,
            ) => ErrorCode::AuthorityRequired,
            Self::Lock(error) => error.code(),
            Self::Gate(error) => error.code(),
            Self::Accounting(error) => error.error().code(),
            Self::AccountingPreflight(error) => error.code(),
            Self::Evidence(error) => evidence_code(error),
            Self::EvidenceMismatch | Self::Canonical(_) => ErrorCode::IntegrityFailure,
            Self::Session => ErrorCode::ScopeRefused,
        }
    }
}

fn evidence_code(error: &EvidenceError) -> ErrorCode {
    match error {
        EvidenceError::Integrity
        | EvidenceError::CaseRoot
        | EvidenceError::ChangedSnapshot
        | EvidenceError::Protocol
        | EvidenceError::LineageUnverified => ErrorCode::IntegrityFailure,
        EvidenceError::UnqualifiedInvestigation
        | EvidenceError::ImportRoot
        | EvidenceError::BackendOutputTooLarge { .. }
        | EvidenceError::BackendTimeout { .. }
        | EvidenceError::StagingBusy
        | EvidenceError::ScratchUnsafe
        | EvidenceError::Backend
        | EvidenceError::BackendReported { .. }
        | EvidenceError::BackendFailed { .. }
        | EvidenceError::Io(_) => ErrorCode::DependencyUnavailable,
        _ => ErrorCode::EvidenceIncomplete,
    }
}

/// Reopen the original receipt for exact scoped input, or resolve the
/// experiment and atomically charge a new run against the current allowance.
pub fn declare<'a>(
    store: &mut Store,
    request: PreflightDeclaration<'a>,
) -> Result<DeclaredPreflight<'a>, PreflightError> {
    if let Some(acceptance) =
        store.replay_existing_request(request.scope, &request.run.request_key, request.input)?
    {
        return Ok(DeclaredPreflight {
            acceptance,
            request,
            resolved: None,
        });
    }
    let (validated, resolved) = validate_new_declaration(&request)?;
    let acceptance = store.declare_verification(validated, &resolved.experiment)?;
    // The acceptance may belong to a concurrent identical caller. Cache
    // only a resolution that matches the accepted experiment.
    let resolved =
        (acceptance.run.experiment_digest == request.run.experiment_digest).then_some(resolved);
    Ok(DeclaredPreflight {
        acceptance,
        request,
        resolved,
    })
}

fn validate_new_declaration<'a>(
    request: &'a PreflightDeclaration<'a>,
) -> Result<(ValidatedDeclaration<'a>, ResolvedPreflight), PreflightError> {
    if request.input.command() != "verify" {
        return Err(StoreError::Schema.into());
    }
    let resolved = resolve_preflight(request, &request.run.experiment_digest)?;
    Ok((ValidatedDeclaration { request }, resolved))
}

fn resolve_preflight(
    request: &PreflightDeclaration<'_>,
    expected_digest: &Sha256Digest,
) -> Result<ResolvedPreflight, PreflightError> {
    let experiment = Templates::resolve(request.claim, request.engagement)?
        .ready()
        .map_err(PreflightError::MissingSlots)?;
    let (bytes, digest) = experiment.freeze().map_err(PreflightError::Canonical)?;
    if &digest != expected_digest
        || experiment.engagement.revision != request.engagement.revision()
        || experiment.engagement.digest != *request.engagement.digest()
        || request.manifest_artifact.digest != *request.engagement.digest()
    {
        return Err(PreflightError::ExperimentMismatch);
    }

    let round_count = request
        .input
        .arguments()
        .get("rounds")
        .and_then(serde_json::Value::as_u64)
        .ok_or(PreflightError::RoundCount)?;
    let plan = registered_execution_plan(&experiment, request.engagement, round_count)?;
    let (sessions, keys) = lock_inputs(&experiment, request.engagement)?;
    Ok(ResolvedPreflight {
        experiment,
        bytes,
        plan,
        sessions,
        keys,
    })
}

/// Local conflict ownership for the exact canonical plan.
struct LockedPreflight<'a> {
    acceptance: RunAcceptance,
    request: PreflightDeclaration<'a>,
    resolved: ResolvedPreflight,
    lease: RunLease,
    recovery_lease: RunLease,
}

/// Acquire the compiled conflict set and fence engagement amendments and stops.
fn lock_declared<'a>(
    store: &mut Store,
    locks: &RunLocks,
    declared: DeclaredPreflight<'a>,
) -> Result<LockedPreflight<'a>, PreflightError> {
    let DeclaredPreflight {
        acceptance,
        request,
        resolved,
    } = declared;
    if acceptance.run.state != RunState::Declared || !acceptance.run.steps.is_empty() {
        return Err(PreflightError::Replay);
    }
    if request.engagement.revision() != acceptance.engagement_revision {
        return Err(StoreError::RevisionConflict.into());
    }
    let resolved = match resolved {
        Some(resolved) => resolved,
        None => resolve_preflight(&request, &acceptance.run.experiment_digest)?,
    };
    let recovery_lease = store.acquire_execution_lease(&acceptance.run.id)?;
    let lease = locks.acquire(&resolved.keys)?;
    store.claim_verification_conflicts(
        request.scope,
        &acceptance,
        &request.pins(&resolved.experiment),
        &resolved.keys,
    )?;
    Ok(LockedPreflight {
        acceptance,
        request,
        resolved,
        lease,
        recovery_lease,
    })
}

/// Acquire local conflict ownership before invoking the adapter opener.
///
/// ```compile_fail
/// use scourge_core::preflight::lock_declared;
/// ```
///
/// ```compile_fail
/// use scourge_core::store::Store;
/// let _ = Store::record_step;
/// ```
pub fn prepare_declared<'s, 'p, S: PreflightServices + 's>(
    store: &mut Store,
    locks: &RunLocks,
    declared: DeclaredPreflight<'_>,
    open: impl FnOnce() -> Result<(&'s S, PreflightPass<'p>), PreflightError>,
) -> Result<Prepared<S::Admission>, PreflightError> {
    let LockedPreflight {
        acceptance,
        request,
        resolved,
        lease,
        recovery_lease,
    } = lock_declared(store, locks, declared)?;
    let ResolvedPreflight {
        experiment,
        bytes,
        plan,
        sessions,
        ..
    } = resolved;
    let engagement = request.engagement;
    let run_id = acceptance.run.id.clone();

    let outcome = (|| {
        let (services, pass) = open()?;
        // Isolated custody needs the host's qualified worker boundary, found
        // by the caller before the run was declared (INV-38). Without it the
        // run is refused before any binding check, adapter call or send.
        if engagement.settings().required_custody == Custody::Isolated
            && services.qualified_boundary().is_none()
        {
            return Err(PreflightError::CustodyUnavailable);
        }
        services.check_runtime_binding(
            request.engagement,
            request.manifest_artifact,
            request.claim,
            pass.pass_file,
        )?;
        engagement.check_new_run(pass.pass_reference, pass.pass_state)?;

        let admission = services.admit(
            &sessions,
            &plan,
            engagement.settings().required_enforcement,
            PreflightAccounting {
                run: &acceptance.run,
                pass_digest: engagement.pass_digest(),
                pass_file: pass.pass_file,
                exact_per_run: engagement.settings().required_accounting
                    == Some(RequiredAccounting::ExactPerRun),
            },
        )?;
        let authority = ExecutionAuthority {
            scope: request.scope.clone(),
            acceptance: acceptance.clone(),
        };

        let artifact = services.record_experiment(
            acceptance.run.request_key.as_str(),
            &bytes,
            request.manifest_artifact,
        )?;
        if artifact.digest != acceptance.run.experiment_digest {
            return Err(PreflightError::EvidenceMismatch);
        }
        let (read_reference, read_bytes) = services.read_experiment(&artifact.artifact_id)?;
        if read_reference != artifact
            || read_bytes != bytes
            || Sha256Digest::of(&read_bytes) != artifact.digest
        {
            return Err(PreflightError::EvidenceMismatch);
        }
        store
            .execution_store(&authority)?
            .link_experiment(&acceptance.run.id, &artifact)?;

        Ok(Prepared {
            acceptance,
            experiment,
            artifact,
            execution_plan: plan,
            admission,
            authority,
            lease,
            recovery_lease,
        })
    })();
    if outcome.is_err() {
        store.release_unstarted_conflicts(&run_id)?;
    }
    outcome
}

/// Prepare with adapters and a pass observation that are already available.
/// Use [`declare`] and [`prepare_declared`] to open dependencies after the
/// local declaration and conflict claim.
pub fn prepare<S: PreflightServices>(
    store: &mut Store,
    locks: &RunLocks,
    services: &S,
    request: PreflightRequest<'_>,
) -> Result<Prepared<S::Admission>, PreflightError> {
    let declared = declare(store, request.declaration)?;
    prepare_declared(store, locks, declared, || Ok((services, request.pass)))
}

/// The `target_isolation` one run records (plan §3.4, INV-38, INV-49).
///
/// The operator's runtime binding admits the strongest value the boundary
/// supports. The frozen experiment says which accounts the verifier logs in
/// as. A principal without a `verifier_session` sends under the session the
/// worker explores with, so the run records `shared_principals`: the worker
/// held that account and could change its state before the run (F-40).
/// `separate_principals` needs isolated custody as well as private verifier
/// accounts for every role; shared custody with private accounts is only
/// `separate_principals_unconfined`. `clean_instance` rests on a reset, not
/// on the accounts, and also needs isolated custody.
pub fn run_target_isolation(
    custody: Custody,
    admitted: TargetIsolation,
    experiment: &FrozenExperiment,
) -> TargetIsolation {
    if custody == Custody::Isolated && admitted == TargetIsolation::CleanInstance {
        return TargetIsolation::CleanInstance;
    }
    let exploration: BTreeSet<_> = experiment
        .principals
        .values()
        .map(|principal| &principal.session)
        .collect();
    let mut verifier = BTreeSet::new();
    let own_accounts = !experiment.principals.is_empty()
        && experiment.principals.values().all(|principal| {
            principal
                .verifier_session
                .as_ref()
                .is_some_and(|session| !exploration.contains(session) && verifier.insert(session))
        });
    match (own_accounts, custody, admitted) {
        (false, _, _) | (_, _, TargetIsolation::SharedPrincipals) => {
            TargetIsolation::SharedPrincipals
        }
        (true, Custody::Isolated, TargetIsolation::SeparatePrincipals) => {
            TargetIsolation::SeparatePrincipals
        }
        (true, _, _) => TargetIsolation::SeparatePrincipalsUnconfined,
    }
}

fn lock_inputs(
    experiment: &FrozenExperiment,
    engagement: &ManifestRevision,
) -> Result<(Vec<SessionName>, BTreeSet<String>), PreflightError> {
    let project = engagement.settings().instrument.project.as_str();
    let mut sessions: BTreeSet<SessionName> = BTreeSet::new();
    // Only the sessions the verifier sends under are observed and locked. A
    // principal with a verifier session never uses its exploration session,
    // which lives in the worker's project and is optional (bn-1hx0).
    for principal in experiment.principals.values() {
        let session = principal
            .verifier_session
            .as_ref()
            .unwrap_or(&principal.session);
        sessions.insert(instrument_session(session.as_str()).map_err(registry_preflight_error)?);
    }
    sessions.insert(
        ANONYMOUS_SESSION
            .parse()
            .map_err(|_| PreflightError::Session)?,
    );
    let mut keys = BTreeSet::from([format!("pass:{}", engagement.settings().pass_ref.as_str())]);
    for session in &sessions {
        keys.insert(format!("session:{project}:{}", session.as_str()));
    }
    if let Some(property) = &experiment.property {
        keys.insert(format!("resource:{}", property.resource.as_str()));
    }
    if let Some(fetch) = &experiment.fetch {
        keys.insert(format!("fetch:{}", fetch.label.as_str()));
    }
    Ok((sessions.into_iter().collect(), keys))
}

/// Whether the template of `claim`'s class declares the slot `name`: the
/// operator's principal bindings that a claim carries (bn-1p7v).
fn claim_declares(claim: &Claim, name: &crate::template::SlotName) -> bool {
    Templates::template(&claim.class)
        .is_some_and(|compiled| compiled.template.slots.contains_key(name))
}

/// Resolve the same frozen plan and conservative bound used by live admission.
/// This performs no adapter calls or other effects.
pub fn registered_execution_plan(
    experiment: &FrozenExperiment,
    engagement: &ManifestRevision,
    round_count: u64,
) -> Result<RegisteredExecutionPlan, PreflightError> {
    let operations =
        RegisteredOperations::resolve(experiment, engagement).map_err(registry_preflight_error)?;
    // Live admission dry-runs one macro to size the run against the pass. A
    // property recipe's is its plant; the outbound-fetch recipe plants
    // nothing, so `init` installs a dry-run macro of the fetch route
    // (`fetch-NAME`, never sent) and the actor's session dry-runs it.
    let (macro_name, macro_session, delete_key) = match &operations.part {
        crate::operations::OperationsPart::Property(property) => (
            property.macro_name.clone(),
            property.owner_session.clone(),
            property
                .shape
                .delete_key
                .as_ref()
                .map(|delete| delete.key.clone()),
        ),
        crate::operations::OperationsPart::Outbound(outbound) => (
            crate::engagement::fetch_name(&outbound.fetch_operation)
                .map(crate::operator_registry::fetch_macro)
                .and_then(|name| name.parse().ok())
                .ok_or(PreflightError::ExperimentMismatch)?,
            outbound.actor_session.clone(),
            None,
        ),
    };
    if round_count == 0 || round_count > MAX_SAFE_INTEGER {
        return Err(PreflightError::RoundCount);
    }
    let (requests_per_round, required_requests) = operations
        .request_bound(round_count)
        .ok_or(PreflightError::RoundCount)?;
    if requests_per_round > MAX_SAFE_INTEGER || required_requests > MAX_SAFE_INTEGER {
        return Err(PreflightError::RoundCount);
    }
    Ok(RegisteredExecutionPlan {
        registry_digest: operations.registry_digest.clone(),
        operator_registry_digest: operations.operator_registry_digest.clone(),
        round_count,
        dispatches: operations
            .dispatches()
            .iter()
            .map(|spec| {
                Some(PlannedDispatch {
                    flow: spec.flow,
                    principal: match spec.principal {
                        DispatchPrincipal::Owner => PlannedPrincipal::Owner,
                        DispatchPrincipal::Other => PlannedPrincipal::Other,
                        DispatchPrincipal::Anonymous => PlannedPrincipal::Anonymous,
                        DispatchPrincipal::Actor => PlannedPrincipal::Actor,
                    },
                    session: operations.session(spec.principal)?.clone(),
                    actions: spec.actions,
                    confirm_reads: spec.confirm_reads,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(PreflightError::ExperimentMismatch)?,
        requests_per_round,
        required_requests,
        delete_key,
        macro_name,
        macro_session,
        expected_macro_requests: 1,
    })
}

/// Registered session references are namespace-qualified. Teapot's native
/// names omit `session.` and reserve underscore, so underscore is an injective
/// separator for the remaining registered segments (which themselves permit
/// lower alphanumeric and hyphen only).
fn registry_preflight_error(error: RegistryError) -> PreflightError {
    match error {
        RegistryError::Session => PreflightError::Session,
        RegistryError::Unsupported | RegistryError::EngagementMismatch => {
            PreflightError::ExperimentMismatch
        }
    }
}

#[cfg(test)]
mod tests;
