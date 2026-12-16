//! Verifier-owned evaluation and the unlinked `scourge.verification.v1` record.
//!
//! The public entry point consumes [`ExecutedRounds`], a sealed value that only
//! the compiled live acquisition path can construct. Callers may supply the
//! non-verdict context already admitted by coordination, but no API in this
//! module accepts observations, an oracle result, a verdict, or record bytes
//! (INV-01, INV-03). The record is stored as an Investigation derivative over
//! its retained originals and exact experiment. Publication uses a durable
//! verifier intent before the Investigation write and never accepts record
//! bytes or a verdict from its caller.

use std::collections::BTreeMap;

use crate::{
    canonical::{JsonError, Sha256Digest},
    domain::{CleanupObjectOutcome, CleanupObjectRole, LeadEvent, RunCleanup},
    engagement::ManifestRevision,
    evidence::{
        Evidence, EvidenceError, ReadScope, RecordKind as EvidenceRecordKind, RecordRequest,
        VERIFICATION_TRANSFORMATION as RECORD_TRANSFORMATION,
        VERIFICATION_TRANSFORMATION_VERSION as RECORD_TRANSFORMATION_VERSION, Withdrawal,
    },
    ids::{LeadId, PublicationIntentId, RunId, RunNonce, VerificationId, WireText},
    rounds::{
        AcquiredFlow, AcquiredRound, ExecutedRetest, ExecutedRounds, PlantedCanary, RoundFlow,
    },
    store::{
        PublicationReceipt, Store, StoreError,
        read::{LeadBinding, LinkedChain},
    },
    teapot::decode_retained_flow,
    template::FrozenExperiment,
    wire::{
        self, AccountingV1, Artifact, Canary as RecordCanary, Cleanup, Completeness, Custody,
        DeterministicTag, Effect, Enforcement, EnvironmentKind, ErrorCode, Exposure, Flow,
        Identity, Instrument, OracleResult, PolicyRule, Profile, Property, PublicationIntentV1,
        PublicationIntentV1Tag, PublicationState, RecordKind, Reproduction, Retest as WireRetest,
        RetestMode, Round, RoundPhase, Slot, Target, TargetIsolation, Timestamp, VerificationV1,
        VerificationV1Tag, Verifier,
    },
};

use crate::verification::{
    CleanupDetail, CompiledOracle, ContentCoding, DecodeLimits, Decoding, Evaluation, FaultCause,
    FieldName, FlowId, ObjectKey, OracleRef, PlantDetail, PlantedCanary as ObservationCanary,
    SavedFlow, SavedObservations, Subject, decode as decode_body, evaluate, registry, retest,
    supervise,
};

mod outbound;
mod state_change;

const PRIMARY_OBJECT: &str = "primary";
const CONTROL_OBJECT: &str = "control";
const REGISTERED_ID_FIELD: &str = "id";

/// Non-verdict context admitted by coordination or observed around this run.
///
/// The verifier mints `record_id` and `run_nonce`, derives the experiment,
/// oracle, accounting and every round from [`ExecutedRounds`], and fixes the
/// record kind/validation itself. Nothing here can inject a result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationContext {
    pub sequence: u64,
    pub prev_record_digest: Option<Sha256Digest>,
    pub lead_id: LeadId,
    pub lead_revision: u64,
    pub policy_rule: Option<PolicyRule>,
    pub profile: Profile,
    pub target: Target,
    pub environment_kind: EnvironmentKind,
    pub custody: Custody,
    pub target_isolation: TargetIsolation,
    pub enforcement: Enforcement,
    pub destination_time_enforced: bool,
    pub request_ceiling_enforced: bool,
    pub edit_surface_start: Vec<Artifact>,
    pub edit_surface_end: Vec<Artifact>,
    pub effects: Effect,
    pub instrument: Instrument,
    pub verifier: Verifier,
    /// The binding's operator-entries digest when operator entries extended the compiled
    /// table; absent from the record for built-in entries.
    pub operator_registry_digest: Option<Sha256Digest>,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
}

/// Record policy, environment classification and chain position supplied by
/// the verifier coordinator. Publication chooses its own current chain head.
#[derive(Clone, Debug)]
pub struct VerificationRecordOptions {
    pub sequence: u64,
    pub prev_record_digest: Option<Sha256Digest>,
    pub policy_rule: Option<PolicyRule>,
    pub environment_kind: EnvironmentKind,
    /// The profile declared with the request, before any round ran.
    pub profile: Profile,
}

impl VerificationContext {
    pub fn from_execution(
        execution: &ExecutedRounds,
        options: VerificationRecordOptions,
    ) -> Result<Self, RecordError> {
        let (acceptance, acquired) = execution.settlement();
        if acceptance.run.id != *execution.run()
            || acceptance.run.engagement != *execution.engagement()
            || acceptance.run.experiment_digest != *execution.experiment_digest()
            || acquired.id != acceptance.run.id
            || acquired.engagement != acceptance.run.engagement
            || acquired.experiment_digest != acceptance.run.experiment_digest
        {
            return Err(RecordError::ContextMismatch);
        }
        let observed = execution.verification();
        if options.environment_kind != observed.environment_kind || options.policy_rule.is_some() {
            return Err(RecordError::ContextMismatch);
        }
        Ok(Self {
            sequence: options.sequence,
            prev_record_digest: options.prev_record_digest,
            lead_id: acceptance
                .lead_id
                .clone()
                .ok_or(RecordError::ContextMismatch)?,
            lead_revision: acceptance
                .lead_revision
                .ok_or(RecordError::ContextMismatch)?,
            policy_rule: options.policy_rule,
            profile: options.profile,
            target: observed.target.clone(),
            environment_kind: observed.environment_kind,
            custody: observed.custody,
            target_isolation: observed.target_isolation,
            enforcement: observed.enforcement,
            destination_time_enforced: observed.enforcement == Enforcement::EgressEnforced,
            // Admission observes accounting and estimates a ceiling; it does
            // not prove an enforced per-run request ceiling.
            request_ceiling_enforced: false,
            edit_surface_start: vec![observed.start.artifact.clone()],
            edit_surface_end: vec![observed.end.artifact.clone()],
            effects: acquired.known_effects(),
            instrument: observed.start.observation.identity.clone(),
            verifier: observed.verifier.clone(),
            operator_registry_digest: observed.operator_registry_digest.clone(),
            started_at: observed.started_at.clone(),
            finished_at: observed.finished_at.clone(),
        })
    }

    fn check_execution(&self, execution: &ExecutedRounds) -> Result<(), RecordError> {
        let expected = Self::from_execution(
            execution,
            VerificationRecordOptions {
                sequence: self.sequence,
                prev_record_digest: self.prev_record_digest.clone(),
                policy_rule: self.policy_rule.clone(),
                environment_kind: self.environment_kind,
                profile: self.profile,
            },
        )?;
        if *self != expected {
            return Err(RecordError::ContextMismatch);
        }
        Ok(())
    }
}

/// Frozen command projection for one oracle outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disposition {
    pub result: OracleResult,
    pub error: Option<ErrorCode>,
    pub exit_code: u8,
}

/// A successfully stored but deliberately unpublished verification record.
#[derive(Clone, Debug)]
pub struct StoredVerification {
    pub artifact: Artifact,
    pub record: VerificationV1,
    pub disposition: Disposition,
}

/// A run durably linked to its engagement chain through its verifier-owned
/// write-ahead intents.
///
/// `stored` is the run as every reader judges it: for a run of one record,
/// that record; for a linked run, the run's view over its parts
/// ([`crate::verification::linked`]) under the last part's artifact and
/// record ID. `publication` is the last part's receipt. `parts` lists every
/// record the run was published as, in chain order.
#[derive(Clone, Debug)]
pub struct PublishedVerification {
    pub stored: StoredVerification,
    pub publication: PublicationReceipt,
    pub parts: Vec<StoredVerification>,
}

/// Typed failures at the record boundary. No failure can be promoted to a
/// positive or negative oracle result.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("the compiled experiment does not bind the private-object-read oracle")]
    OracleUnavailable,
    #[error("the compiled experiment has no bound property")]
    PropertyUnavailable,
    #[error("an acquired flow is not retained by this run's capture")]
    ForeignRunEvidence,
    #[error("a required retained original is missing")]
    MissingOriginal,
    #[error("a retained original is malformed")]
    MalformedOriginal,
    #[error("a retained original or record digest does not match its reference")]
    DigestMismatch,
    #[error("the retained record is invalid or non-canonical")]
    InvalidRecord,
    #[error("the verification context does not match the sealed execution")]
    ContextMismatch,
    #[error("retained-original oracle re-evaluation disagrees with the stored result")]
    ReevaluationMismatch,
    #[error("the verification record cannot be represented by the frozen schema")]
    Schema,
    #[error("the evidence bridge failed: {0}")]
    Evidence(#[from] EvidenceError),
}

impl RecordError {
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::OracleUnavailable => ErrorCode::OracleUnavailable,
            Self::PropertyUnavailable => ErrorCode::SlotsIncomplete,
            Self::Evidence(error) => evidence_code(error),
            Self::ForeignRunEvidence
            | Self::MissingOriginal
            | Self::MalformedOriginal
            | Self::DigestMismatch
            | Self::InvalidRecord
            | Self::ContextMismatch
            | Self::ReevaluationMismatch
            | Self::Schema => ErrorCode::IntegrityFailure,
        }
    }

    pub const fn exit_code(&self) -> u8 {
        self.code().exit_code()
    }
}

/// Typed failures from the two-store publication state machine.
#[derive(Debug, thiserror::Error)]
pub enum PublicationError {
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("a legacy durable publication intent has no matching evidence receipt")]
    ArtifactPending,
    #[error("the publication checkpoint kept moving while the record was rebuilt")]
    HeadMoved,
    #[error("the run has unresolved effects and cannot be published")]
    EffectsUnknown,
}

impl PublicationError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Record(error) => error.code(),
            Self::Store(error) => error.error_code(),
            Self::ArtifactPending => ErrorCode::EvidenceIncomplete,
            Self::HeadMoved => ErrorCode::ConflictingRun,
            Self::EffectsUnknown => ErrorCode::EffectUnknown,
        }
    }

    pub fn exit_code(&self) -> u8 {
        self.code().exit_code()
    }
}

pub(crate) const fn evidence_code(error: &EvidenceError) -> ErrorCode {
    match error {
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
        EvidenceError::InvalidInput
        | EvidenceError::InvalidRange
        | EvidenceError::InvalidJson
        | EvidenceError::TooLarge
        | EvidenceError::RequestTooLarge
        | EvidenceError::Refused => ErrorCode::EvidenceIncomplete,
        EvidenceError::Missing
        | EvidenceError::Conflict
        | EvidenceError::CaseRoot
        | EvidenceError::Integrity
        | EvidenceError::ChangedSnapshot
        | EvidenceError::LineageUnverified
        | EvidenceError::Withdrawn { .. }
        | EvidenceError::Protocol => ErrorCode::IntegrityFailure,
    }
}

/// Map a failed instrument call and a panicking oracle to `error` (F-14).
///
/// This helper is also the narrow fault boundary used by orchestration code:
/// target/instrument failures never enter the predicate as fabricated evidence.
pub fn evaluate_instrument<T, E>(
    instrument: Result<T, E>,
    oracle: impl FnOnce(T) -> Evaluation,
) -> Evaluation {
    match instrument {
        Ok(value) => supervise(|| oracle(value)),
        Err(_) => Evaluation::fault(FaultCause::InstrumentUnavailable),
    }
}

/// Build, store, read back and independently re-evaluate one verification
/// record. The returned artifact is not linked to any engagement chain.
pub fn evaluate_and_store(
    evidence: &Evidence,
    execution: &ExecutedRounds,
    context: VerificationContext,
) -> Result<StoredVerification, RecordError> {
    context.check_execution(execution)?;
    let source = LiveEvidence::new(evidence);
    evaluate_and_store_with(&source, Acquisition::from(execution), context)
}

/// Evaluate and publish one verifier-owned record through the write-ahead
/// state machine. A head race rebuilds from the same sealed execution with a
/// fresh record and intent; no target or instrument handle enters this path.
pub fn evaluate_and_publish(
    evidence: &Evidence,
    store: &mut Store,
    execution: &ExecutedRounds,
    context: VerificationContext,
) -> Result<PublishedVerification, PublicationError> {
    context.check_execution(execution)?;
    if context.effects == Effect::Unknown {
        return Err(PublicationError::EffectsUnknown);
    }
    evaluate_and_publish_with(
        &LiveEvidence::new(evidence),
        store,
        Acquisition::from(execution),
        context,
    )
}

/// Finish only the live verifier intent for `run` from Investigation's
/// original same-key receipt or its immutable verifier-staged replay source.
/// This local recovery path neither accepts record bytes from its caller nor
/// has any target-traffic capability.
pub fn reconcile_publication(
    evidence: &Evidence,
    store: &mut Store,
    run: &RunId,
) -> Result<PublishedVerification, PublicationError> {
    reconcile_publication_with(&LiveEvidence::new(evidence), store, run)
}

/// Frozen result/error/exit mapping. Oracle reason codes stay inside rounds;
/// this projection never turns `invalid` or `error` into a verdict.
pub fn disposition(result: OracleResult, reasons: &[crate::wire::ReasonCode]) -> Disposition {
    let error = match result {
        OracleResult::True | OracleResult::False => None,
        OracleResult::Invalid
            if reasons.first().is_some_and(|reason| {
                matches!(reason.as_str(), "SAME_SUBJECT" | "SESSION_DRIFT")
            }) =>
        {
            Some(ErrorCode::IdentityUnestablished)
        }
        OracleResult::Invalid => Some(ErrorCode::EvidenceIncomplete),
        OracleResult::Error => Some(ErrorCode::DependencyUnavailable),
    };
    Disposition {
        result,
        exit_code: error.map_or(0, ErrorCode::exit_code),
        error,
    }
}

#[derive(Clone)]
struct Acquisition<'a> {
    run: &'a RunId,
    engagement: &'a crate::ids::EngagementId,
    experiment: &'a FrozenExperiment,
    experiment_digest: &'a Sha256Digest,
    experiment_artifact: &'a Artifact,
    rounds: &'a [AcquiredRound],
    retained: Vec<Artifact>,
    accounting: &'a AccountingV1,
    cleanup: Cleanup,
    settlement: Option<&'a ExecutedRounds>,
    /// What a retest planned for these rounds, if this is one.
    retest: Option<&'a ExecutedRetest>,
    /// The inputs each round adds: one per send, setup steps included.
    inputs_per_round: u64,
}

impl<'a> From<&'a ExecutedRounds> for Acquisition<'a> {
    fn from(execution: &'a ExecutedRounds) -> Self {
        Self {
            run: execution.run(),
            engagement: execution.engagement(),
            experiment: execution.experiment(),
            experiment_digest: execution.experiment_digest(),
            experiment_artifact: execution.experiment_artifact(),
            rounds: execution.rounds(),
            retained: execution
                .capture()
                .original_artifacts
                .iter()
                .map(|original| original.artifact.clone())
                .collect(),
            accounting: execution.accounting().record(),
            cleanup: execution.cleanup(),
            settlement: Some(execution),
            retest: execution.retest(),
            inputs_per_round: execution.inputs_per_round(),
        }
    }
}

trait RecordEvidence {
    fn case_id(&self) -> Option<&str> {
        None
    }

    fn store(&self, key: &str, bytes: &[u8], inputs: &[Artifact]) -> Result<Artifact, RecordError>;
    fn read(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError>;
    /// Like `read`, but a withdrawn artifact, or one with a withdrawn ancestor,
    /// still returns its retained bytes with the withdrawal named. Only status
    /// capture uses this, to record that cited evidence was retracted.
    fn read_labeled(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        self.read(artifact)
    }
    fn recover(&self, key: &str) -> Result<Option<Artifact>, RecordError>;

    fn read_scope<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, RecordError>,
    ) -> Result<T, RecordError> {
        read(self)
    }

    fn store_publication(
        &self,
        key: &str,
        bytes: &[u8],
        inputs: &[Artifact],
    ) -> Result<Artifact, RecordError> {
        self.store(key, bytes, inputs)
    }

    fn recover_publication(&self, key: &str) -> Result<Option<Artifact>, RecordError> {
        self.recover(key)
    }
}

struct EvidenceRead {
    bytes: Vec<u8>,
    inputs: Vec<Artifact>,
    record_lineage: bool,
    /// Set only by `read_labeled`; `read` refuses withdrawn evidence instead.
    retracted: Option<Withdrawal>,
    /// Set only for a bundle file redacted in place (`OfflineArtifact`): the
    /// bytes are the declared derivative with this digest, read in place of
    /// the original the record cites.
    redacted: Option<Sha256Digest>,
}

impl EvidenceRead {
    /// Whether the bytes are the ones `reference` names: its own digest, or
    /// for a declared in-place redaction the derivative's digest.
    fn holds(&self, reference: &Artifact) -> bool {
        Sha256Digest::of(&self.bytes) == *self.redacted.as_ref().unwrap_or(&reference.digest)
    }
}

/// One item loaded from Investigation at a single evidence snapshot. The
/// loader must preserve the exact artifact identity and verified lineage; the
/// status calculation never opens the evidence store.
#[derive(Clone, Debug)]
struct SnapshotArtifact {
    artifact: Artifact,
    bytes: Vec<u8>,
    inputs: Vec<Artifact>,
    record_lineage: bool,
    /// Withdrawn at capture. Its bytes were kept for the status read, but no
    /// other use of them is allowed.
    retracted: Option<Withdrawal>,
}

/// Immutable retained material for offline re-evaluation.
#[derive(Clone, Debug, Default)]
pub struct EvidenceSnapshot {
    artifacts: Vec<SnapshotArtifact>,
    /// Offline only: artifacts whose bytes are a declared in-place redaction,
    /// with the derivative's digest.
    redacted: BTreeMap<crate::ids::ArtifactId, Sha256Digest>,
}

impl EvidenceSnapshot {
    /// Capture a chain returned by the coordination read transaction, then
    /// verify every linked record against its index and predecessor. Originals
    /// for this lead are loaded before the pure status calculation begins.
    pub fn capture_linked(
        evidence: &Evidence,
        chain: &LinkedChain,
        lead: &LeadId,
    ) -> Result<LinkedEvidenceSnapshot, RecordError> {
        LiveEvidence::new(evidence).read_scope(|source| capture_linked_with(source, chain, lead))
    }
}

/// A chain whose exact published record bytes match the coordination indexes.
/// Fields stay private so an unlinked artifact cannot be supplied as a record.
#[derive(Clone)]
pub struct LinkedEvidenceSnapshot {
    pub(crate) evidence: EvidenceSnapshot,
    pub(crate) records: Vec<(Artifact, VerificationV1)>,
    pub(crate) manifests: Vec<ManifestRevision>,
    pub(crate) lead: LeadId,
    pub(crate) bindings: Vec<LeadBinding>,
    pub(crate) events: Vec<LeadEvent>,
}

impl LinkedEvidenceSnapshot {
    /// Exact records authenticated by the coordination chain, in sequence order.
    pub fn records(&self) -> &[(Artifact, VerificationV1)] {
        &self.records
    }

    /// Validated engagement revision lineage captured at the same store snapshot.
    pub fn manifests(&self) -> &[ManifestRevision] {
        &self.manifests
    }

    pub fn lead(&self) -> &LeadId {
        &self.lead
    }

    pub fn bindings(&self) -> &[LeadBinding] {
        &self.bindings
    }

    pub fn events(&self) -> &[LeadEvent] {
        &self.events
    }

    /// The chain's records grouped into runs, in sequence order
    /// ([`crate::verification::linked::runs`]). A run with a missing,
    /// duplicated or out-of-order part is an error, which every reader
    /// reports as an integrity failure.
    pub fn runs(
        &self,
    ) -> Result<
        Vec<crate::verification::linked::LinkedRun<'_>>,
        crate::verification::linked::LinkError,
    > {
        crate::verification::linked::runs(&self.records)
    }

    /// The exact linked record that `(artifact, record)` names: a record on
    /// the chain itself, or a run's view under its last part's artifact. A
    /// run's parts share one experiment, so the last part stands for all.
    fn linked_record(
        &self,
        artifact: &Artifact,
        record: &VerificationV1,
    ) -> Result<&VerificationV1, RecordError> {
        if let Some((_, stored)) = self
            .records
            .iter()
            .find(|(linked, stored)| linked == artifact && stored == record)
        {
            return Ok(stored);
        }
        let runs = self.runs().map_err(|_| RecordError::InvalidRecord)?;
        let run = runs
            .iter()
            .find(|run| run.artifact() == artifact && run.record() == record)
            .ok_or(RecordError::InvalidRecord)?;
        Ok(&run.parts().last().ok_or(RecordError::InvalidRecord)?.1)
    }

    pub(crate) fn experiment(
        &self,
        artifact: &Artifact,
        record: &VerificationV1,
    ) -> Result<FrozenExperiment, RecordError> {
        let record = self.linked_record(artifact, record)?;
        let retained = read_record(&self.evidence, artifact)?;
        if &retained.record != record {
            return Err(RecordError::InvalidRecord);
        }
        let reference = experiment_reference(record, &retained.inputs)?;
        let read = self.evidence.read(reference)?;
        FrozenExperiment::from_canonical_bytes(&read.bytes, &record.experiment_digest)
            .map_err(|_| RecordError::InvalidRecord)
    }

    /// Re-evaluate a retained record entirely from this immutable snapshot.
    ///
    /// The last part of a linked run stands for the run: every part is
    /// re-evaluated from its own originals and the run's standing is the
    /// worst of them. A part that is broken makes the run broken; otherwise a
    /// retracted part, or one this build cannot evaluate, makes it stale. A
    /// retest's pair must then be no stronger than all the run's rounds
    /// allow. The run's view is returned.
    pub fn reevaluate(&self, artifact: &Artifact) -> Result<VerificationV1, RecordError> {
        if !self.records.iter().any(|(linked, _)| linked == artifact) {
            return Err(RecordError::InvalidRecord);
        }
        let runs = self.runs().map_err(|_| RecordError::InvalidRecord)?;
        let Some(run) = runs
            .iter()
            .find(|run| run.is_linked() && run.artifact() == artifact)
        else {
            return snapshot_record(&self.evidence, artifact);
        };
        let mut stale = None;
        let mut owner_failed = Vec::new();
        for (part, _) in run.parts() {
            match snapshot_record_evaluated(&self.evidence, part) {
                Ok((_, failed)) => owner_failed.extend(failed),
                Err(error)
                    if matches!(
                        error,
                        RecordError::OracleUnavailable
                            | RecordError::Evidence(EvidenceError::Withdrawn { .. })
                    ) =>
                {
                    stale.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        if let Some(error) = stale {
            return Err(error);
        }
        if !retest::consistent(run.record(), &owner_failed) {
            return Err(RecordError::ReevaluationMismatch);
        }
        Ok(run.record().clone())
    }
}

fn capture_linked_with(
    source: &impl RecordEvidence,
    chain: &LinkedChain,
    lead: &LeadId,
) -> Result<LinkedEvidenceSnapshot, RecordError> {
    if chain.lead() != lead {
        return Err(RecordError::InvalidRecord);
    }
    for (position, binding) in chain.bindings().iter().enumerate() {
        if binding.revision != u64::try_from(position).map_err(|_| RecordError::InvalidRecord)? + 1
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut snapshot = EvidenceSnapshot::default();
    let mut records = Vec::new();
    let mut manifests = Vec::new();
    let mut manifest_parent = None;
    for (position, index) in chain.manifests().iter().enumerate() {
        let read = source.read(index.artifact())?;
        let manifest =
            ManifestRevision::from_canonical_bytes(&read.bytes, &index.artifact().digest)
                .map_err(|_| RecordError::InvalidRecord)?;
        let revision = u64::try_from(position).map_err(|_| RecordError::InvalidRecord)? + 1;
        if manifest.revision() != index.revision()
            || manifest.revision() != revision
            || manifest.parent_digest() != manifest_parent.as_ref()
            || manifest.pass_digest() != index.pass_digest()
        {
            return Err(RecordError::InvalidRecord);
        }
        manifest_parent = Some(manifest.digest().clone());
        manifests.push(manifest);
    }
    if manifests.is_empty() {
        return Err(RecordError::InvalidRecord);
    }
    let mut predecessor = None;
    for (position, index) in chain.records().iter().enumerate() {
        let (retained, retracted) = read_record_labeled(source, &index.record)?;
        let record = retained.record;
        let expected_sequence =
            u64::try_from(position).map_err(|_| RecordError::InvalidRecord)? + 1;
        if index.engagement != *chain.engagement()
            || record.engagement != index.engagement
            || record.sequence != index.sequence
            || record.sequence != expected_sequence
            || record.record_id != index.record_id
            || record.run_id != index.run_id
            || record.lead_id != index.lead_id
            || record.prev_record_digest != predecessor
        {
            return Err(RecordError::InvalidRecord);
        }
        predecessor = Some(index.record.digest.clone());
        snapshot.artifacts.push(SnapshotArtifact {
            artifact: index.record.clone(),
            bytes: retained.bytes,
            inputs: retained.inputs.clone(),
            record_lineage: true,
            retracted,
        });
        if &record.lead_id == lead {
            for input in retained.inputs {
                if snapshot.artifacts.iter().any(|item| item.artifact == input) {
                    continue;
                }
                let read = match source.read_labeled(&input) {
                    Ok(read) => read,
                    Err(
                        RecordError::MissingOriginal
                        | RecordError::Evidence(EvidenceError::Missing),
                    ) => continue,
                    Err(error) => return Err(error),
                };
                if Sha256Digest::of(&read.bytes) != input.digest {
                    return Err(RecordError::DigestMismatch);
                }
                snapshot.artifacts.push(SnapshotArtifact {
                    artifact: input,
                    bytes: read.bytes,
                    inputs: read.inputs,
                    record_lineage: read.record_lineage,
                    retracted: read.retracted,
                });
            }
        }
        records.push((index.record.clone(), record));
    }
    // The chain is read as whole runs: a run with a missing, duplicated or
    // out-of-order part breaks the chain's check and is never read as a
    // shorter run.
    crate::verification::linked::runs(&records).map_err(|_| RecordError::InvalidRecord)?;
    Ok(LinkedEvidenceSnapshot {
        evidence: snapshot,
        records,
        manifests,
        lead: lead.clone(),
        bindings: chain.bindings().to_vec(),
        events: chain.events().to_vec(),
    })
}

impl RecordEvidence for EvidenceSnapshot {
    fn store(&self, _: &str, _: &[u8], _: &[Artifact]) -> Result<Artifact, RecordError> {
        Err(RecordError::InvalidRecord)
    }

    fn read(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        let mut matches = self
            .artifacts
            .iter()
            .filter(|item| item.artifact.artifact_id == artifact.artifact_id);
        let item = matches.next().ok_or(RecordError::MissingOriginal)?;
        let redacted = self.redacted.get(&artifact.artifact_id).cloned();
        if matches.next().is_some()
            || item.artifact != *artifact
            || Sha256Digest::of(&item.bytes) != *redacted.as_ref().unwrap_or(&artifact.digest)
        {
            return Err(RecordError::DigestMismatch);
        }
        // Retracted evidence is never read as input. Its standing is decided
        // from this refusal.
        if let Some(state) = item.retracted {
            return Err(EvidenceError::Withdrawn {
                artifact: artifact.artifact_id.clone(),
                state,
            }
            .into());
        }
        Ok(EvidenceRead {
            bytes: item.bytes.clone(),
            inputs: item.inputs.clone(),
            record_lineage: item.record_lineage,
            retracted: None,
            redacted,
        })
    }

    fn recover(&self, _: &str) -> Result<Option<Artifact>, RecordError> {
        Err(RecordError::InvalidRecord)
    }
}

/// One retained artifact that arrived from outside the evidence store, such as
/// a file in a reproduction bundle. The caller has already checked its bytes
/// against `artifact.digest`; the re-evaluation checks them again.
#[derive(Clone, Debug)]
pub(crate) struct OfflineArtifact {
    pub artifact: Artifact,
    pub bytes: Vec<u8>,
    /// Lineage inputs; the record's are recomputed from the record itself.
    pub inputs: Vec<Artifact>,
    /// Whether this artifact is a verification record.
    pub record_lineage: bool,
    /// Withdrawn as far as the supplier can say. A v1 bundle declares no
    /// withdrawal and its exporter refuses withdrawn evidence, so a shipped
    /// original was not withdrawn at export; the bundle check passes `None`.
    /// A withdrawn artifact is never read as input here either.
    pub retracted: Option<Withdrawal>,
    /// A bundle file redacted in place: `bytes` are the declared derivative
    /// with this digest, standing for `artifact`. Only a flow or identity
    /// probe original; a record read this way is refused.
    pub redacted: Option<Sha256Digest>,
}

/// Re-evaluate one record from offline originals with the compiled oracle.
/// No I/O and no stored verdict: the same path as a coherent snapshot read.
/// `OracleUnavailable` means this build cannot evaluate the recorded oracle;
/// `ReevaluationMismatch` means the originals do not support the record.
pub(crate) fn reevaluate_offline(
    artifacts: Vec<OfflineArtifact>,
    record: &Artifact,
) -> Result<VerificationV1, RecordError> {
    let redacted = artifacts
        .iter()
        .filter_map(|item| Some((item.artifact.artifact_id.clone(), item.redacted.clone()?)))
        .collect();
    let snapshot = EvidenceSnapshot {
        redacted,
        artifacts: artifacts
            .into_iter()
            .map(|item| SnapshotArtifact {
                artifact: item.artifact,
                bytes: item.bytes,
                inputs: item.inputs,
                record_lineage: item.record_lineage,
                retracted: item.retracted,
            })
            .collect(),
    };
    snapshot_record(&snapshot, record)
}

/// Re-evaluate an exact retained record without I/O or cached verdicts.
fn snapshot_record(
    evidence: &impl RecordEvidence,
    artifact: &Artifact,
) -> Result<VerificationV1, RecordError> {
    snapshot_record_evaluated(evidence, artifact).map(|(record, _)| record)
}

/// As [`snapshot_record`], also giving which rounds showed the owner's path
/// failing, so a linked retest's pair can be judged over the whole run.
fn snapshot_record_evaluated(
    evidence: &impl RecordEvidence,
    artifact: &Artifact,
) -> Result<(VerificationV1, Vec<bool>), RecordError> {
    let retained = read_record(evidence, artifact)?;
    // Missing originals are integrity failures even when the oracle is unavailable.
    for input in &retained.inputs {
        let _ = evidence.read(input)?;
    }
    // A retest is read like a verify: its rounds are re-evaluated from the
    // retained originals, and its stored pair must be no stronger than they
    // allow (`reevaluation_matches`). A record whose kind and retest object
    // disagree is not a record this build wrote.
    if (retained.record.kind == RecordKind::Verify) != retained.record.retest.is_none() {
        return Err(RecordError::OracleUnavailable);
    }
    let evaluated = reevaluate_record(evidence, &retained.record, &retained.inputs)?;
    if !reevaluation_matches(&retained.record, &evaluated) {
        return Err(RecordError::ReevaluationMismatch);
    }
    let owner_failed = evaluated
        .rounds
        .iter()
        .map(retest::owner_path_failed)
        .collect();
    Ok((retained.record, owner_failed))
}

struct LiveEvidence<'a> {
    evidence: &'a Evidence,
    scope: Option<ReadScope<'a>>,
}

impl<'a> LiveEvidence<'a> {
    fn new(evidence: &'a Evidence) -> Self {
        Self {
            evidence,
            scope: None,
        }
    }

    fn evidence_read(
        &self,
        artifact: &Artifact,
        read: crate::evidence::Read,
        retracted: Option<Withdrawal>,
    ) -> Result<EvidenceRead, RecordError> {
        if read.artifact.reference != *artifact {
            return Err(RecordError::DigestMismatch);
        }
        Ok(EvidenceRead {
            bytes: read.bytes,
            inputs: read
                .artifact
                .lineage
                .iter()
                .map(|lineage| lineage.input.clone())
                .collect(),
            record_lineage: read.artifact.lineage.iter().all(|lineage| {
                lineage.transformation == RECORD_TRANSFORMATION
                    && lineage.version == RECORD_TRANSFORMATION_VERSION
            }),
            retracted,
            redacted: None,
        })
    }
}

fn verification_request<'a>(
    key: &'a str,
    bytes: &'a [u8],
    inputs: &'a [Artifact],
) -> RecordRequest<'a> {
    RecordRequest {
        key,
        kind: EvidenceRecordKind::VerificationRecord,
        bytes,
        inputs,
        transformation: RECORD_TRANSFORMATION,
        version: RECORD_TRANSFORMATION_VERSION,
    }
}

impl RecordEvidence for LiveEvidence<'_> {
    fn case_id(&self) -> Option<&str> {
        Some(self.evidence.case_id())
    }

    fn store(&self, key: &str, bytes: &[u8], inputs: &[Artifact]) -> Result<Artifact, RecordError> {
        self.evidence
            .record(verification_request(key, bytes, inputs))
            .map(|artifact| artifact.reference)
            .map_err(Into::into)
    }

    fn store_publication(
        &self,
        key: &str,
        bytes: &[u8],
        inputs: &[Artifact],
    ) -> Result<Artifact, RecordError> {
        self.evidence
            .record_verification_publication(verification_request(key, bytes, inputs))
            .map(|artifact| artifact.reference)
            .map_err(Into::into)
    }

    fn recover_publication(&self, key: &str) -> Result<Option<Artifact>, RecordError> {
        self.evidence
            .recover_verification_publication(key)
            .map(|artifact| artifact.map(|artifact| artifact.reference))
            .map_err(Into::into)
    }

    fn read_labeled(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        let (read, retracted) = match &self.scope {
            Some(scope) => scope.read_labeled(&artifact.artifact_id),
            None => self.evidence.read_labeled(&artifact.artifact_id),
        }?;
        self.evidence_read(artifact, read, retracted)
    }

    fn read(&self, artifact: &Artifact) -> Result<EvidenceRead, RecordError> {
        // Keep the exact bounded bytes. Each consumer below applies its own
        // strict typed parser and, for records and experiments, canonical-byte
        // equality. Investigation's generic JSON selector has a smaller input
        // ceiling than a qualified 1 MiB Teapot body encoded in its envelope.
        let read = match &self.scope {
            Some(scope) => scope.read(&artifact.artifact_id),
            None => self.evidence.read(&artifact.artifact_id),
        }?;
        self.evidence_read(artifact, read, None)
    }

    fn recover(&self, key: &str) -> Result<Option<Artifact>, RecordError> {
        self.evidence
            .recover_record(key)
            .map(|artifact| artifact.map(|artifact| artifact.reference))
            .map_err(Into::into)
    }

    fn read_scope<T>(
        &self,
        read: impl FnOnce(&Self) -> Result<T, RecordError>,
    ) -> Result<T, RecordError> {
        if self.scope.is_some() {
            return read(self);
        }
        let scoped = LiveEvidence {
            evidence: self.evidence,
            scope: Some(ReadScope::new(self.evidence)),
        };
        let result = read(&scoped)?;
        scoped.scope.expect("read scope was installed").finish()?;
        Ok(result)
    }
}

/// A candidate derived by this module from the sealed acquisition and
/// re-evaluated against its retained originals before it can be staged.
pub(crate) struct PreparedVerification {
    bytes: Vec<u8>,
    inputs: Vec<Artifact>,
    record: VerificationV1,
    disposition: Disposition,
    evidence_case_id: Option<String>,
}

impl PreparedVerification {
    pub(crate) fn staged_material(&self) -> (&[u8], &[Artifact], Option<&str>) {
        (&self.bytes, &self.inputs, self.evidence_case_id.as_deref())
    }
}

/// Checked in this module against qualified Evidence before the Store may
/// link it. Its constructor and captured bytes never come from consumers.
pub(crate) struct VerifiedPublication {
    intent: PublicationIntentId,
    artifact: Artifact,
    retained: RetainedRecord,
    evidence_case_id: Option<String>,
}

impl VerifiedPublication {
    pub(crate) fn staged_material(
        &self,
    ) -> (
        &PublicationIntentId,
        &Artifact,
        &[u8],
        &[Artifact],
        Option<&str>,
    ) {
        (
            &self.intent,
            &self.artifact,
            &self.retained.bytes,
            &self.retained.inputs,
            self.evidence_case_id.as_deref(),
        )
    }
}

fn evaluate_and_prepare_with(
    evidence: &impl RecordEvidence,
    acquisition: Acquisition<'_>,
    context: VerificationContext,
) -> Result<PreparedVerification, RecordError> {
    let mut parts = evaluate_and_prepare_run_with(evidence, acquisition, context)?;
    if parts.len() != 1 {
        return Err(RecordError::Schema);
    }
    Ok(parts.remove(0))
}

/// The sampling a retest of an intermittent baseline states: the baseline's
/// k of n, the bound of its rate, and the probability that an unfixed target
/// shows no true round in the rounds the build under test actually ran (F-46).
fn intermittent_sampling(
    basis: Option<crate::rounds::IntermittentBasis>,
    rounds: &[Round],
) -> Result<Option<wire::IntermittentSampling>, RecordError> {
    let Some(basis) = basis else {
        return Ok(None);
    };
    let completed = rounds
        .iter()
        .filter(|round| round.phase == RoundPhase::RetestCandidate)
        .count() as u64;
    let probability = |value: f64| {
        format!("{value:.4}")
            .parse()
            .map_err(|_| RecordError::Schema)
    };
    Ok(Some(wire::IntermittentSampling {
        baseline_true: basis.baseline_true,
        baseline_rounds: basis.baseline_rounds,
        planned_rounds: basis.planned_rounds,
        completed_rounds: completed,
        rate_lower_bound: probability(basis.rate_lower_bound)?,
        miss_threshold: basis
            .miss_threshold
            .to_string()
            .parse()
            .map_err(|_| RecordError::Schema)?,
        miss_probability: probability(crate::planning::retest::miss_probability(
            basis.rate_lower_bound,
            completed,
        ))?,
    }))
}

/// The most rounds one record of this run cites; a longer run is written as
/// linked records of at most this many rounds each. A resource's setup steps
/// add their sends to every round (M3.7), so the run's own per-round inputs
/// decide it, not the oracle alone.
fn part_rounds(
    oracle: &crate::wire::VersionedDigest,
    inputs_per_round: u64,
) -> Result<usize, RecordError> {
    crate::rounds::RecordRoundLimit::for_oracle(oracle)
        .map(|_| crate::rounds::RecordRoundLimit::for_inputs(inputs_per_round))
        .and_then(|limit| usize::try_from(limit.max_rounds).ok())
        .filter(|rounds| *rounds > 0)
        .ok_or(RecordError::OracleUnavailable)
}

/// Evaluate a sealed acquisition once and prepare every record its run is
/// published as. A run that fits one record gives one candidate without
/// `part`. A longer run gives one candidate per part, in chain order: part
/// `k` takes the sequence after part `k - 1` and names its digest as its
/// predecessor, so every part is fixed before any is written.
fn evaluate_and_prepare_run_with(
    evidence: &impl RecordEvidence,
    acquisition: Acquisition<'_>,
    context: VerificationContext,
) -> Result<Vec<PreparedVerification>, RecordError> {
    let evidence_case_id = evidence.case_id();
    if acquisition
        .settlement
        .is_some_and(|execution| Some(execution.evidence_case_id()) != evidence_case_id)
    {
        return Err(RecordError::ForeignRunEvidence);
    }
    let oracle = validate_acquisition(&acquisition)?;
    let mut evaluated = Vec::with_capacity(acquisition.rounds.len());
    for round in acquisition.rounds {
        let evaluation = match oracle {
            CompiledOracle::ObjectRead => evaluate(&observations_from_acquired(
                acquisition.run,
                acquisition.experiment,
                round,
            )?),
            CompiledOracle::StateChange => {
                state_change::without_detail(crate::verification::state_change::evaluate(
                    &state_change::observations_from_acquired(
                        acquisition.run,
                        acquisition.experiment,
                        round,
                    )?,
                ))
            }
            CompiledOracle::SsrfCallback => outbound::evaluate_acquired(acquisition.run, round)?,
        };
        evaluated.push((round, evaluation));
    }
    if evaluated.is_empty() {
        return Err(RecordError::Schema);
    }

    let retest_run = acquisition.retest;
    if retest_run.is_some_and(|retest| retest.phases.len() != evaluated.len()) {
        return Err(RecordError::ContextMismatch);
    }
    let candidate_only = |index: usize| {
        retest_run.is_none_or(|retest| retest.phases[index] == RoundPhase::RetestCandidate)
    };
    let property = record_property(acquisition.experiment)?;
    let owner_failed = evaluated
        .iter()
        .map(|(_, evaluation)| retest::owner_path_failed(evaluation))
        .collect::<Vec<_>>();
    let evaluations = evaluated
        .iter()
        .map(|(_, evaluation)| evaluation.clone())
        .collect::<Vec<_>>();
    let mut rounds = evaluated
        .into_iter()
        .map(|(round, evaluation)| record_round(round, evaluation, acquisition.experiment, oracle))
        .collect::<Result<Vec<_>, _>>()?;
    // A retest's two results are the run's, decided over every round of the
    // run; each part of a linked retest carries the same pair.
    let retest = match retest_run {
        None => None,
        Some(executed) => {
            for (round, phase) in rounds.iter_mut().zip(&executed.phases) {
                round.phase = *phase;
            }
            let results = retest::decide(
                &rounds,
                &owner_failed,
                retest::Basis {
                    required_rounds: executed.run.required_rounds,
                    paired: executed.run.mode == RetestMode::Paired,
                },
            );
            Some(WireRetest {
                baseline_digest: executed.run.baseline_digest.clone(),
                baseline_record: executed.run.baseline_record.clone(),
                functional_result: results.functional,
                intermittent_sampling: intermittent_sampling(executed.run.intermittent, &rounds)?,
                mode: executed.run.mode,
                paired_baseline_target: executed.paired_target.clone(),
                property_result: results.property,
            })
        }
    };
    let slots = slots(acquisition.experiment)?;
    let limitations = oracle
        .known_misses()
        .iter()
        .map(|miss| wire_text(miss))
        .collect::<Result<Vec<_>, _>>()?;
    let ranges = crate::verification::linked::part_ranges(
        rounds.len(),
        part_rounds(
            &acquisition.experiment.oracle,
            acquisition.inputs_per_round
                + acquisition
                    .rounds
                    .iter()
                    .map(outbound::interaction_inputs)
                    .max()
                    .unwrap_or(0),
        )?,
    );
    let of = u64::try_from(ranges.len()).map_err(|_| RecordError::Schema)?;
    let mut sequence = context.sequence;
    let mut predecessor = context.prev_record_digest.clone();
    let mut prepared = Vec::with_capacity(ranges.len());
    for (index, range) in ranges.into_iter().enumerate() {
        let summary = summarize(
            oracle,
            range
                .clone()
                .filter(|index| candidate_only(*index))
                .map(|index| &evaluations[index]),
        );
        let out_of_band = match oracle {
            CompiledOracle::SsrfCallback => {
                Some(outbound::out_of_band(&acquisition.rounds[range.clone()])?)
            }
            CompiledOracle::ObjectRead | CompiledOracle::StateChange => None,
        };
        let part_rounds = rounds[range.clone()].to_vec();
        let part = (of > 1).then(|| crate::wire::RecordPart {
            index: index as u64 + 1,
            of,
            first_round: part_rounds.first().map_or(0, |round| round.number),
            last_round: part_rounds.last().map_or(0, |round| round.number),
        });
        let record_id = VerificationId::generate();
        let run_nonce: RunNonce = record_id
            .as_str()
            .strip_prefix("V-")
            .expect("generated verification ID has its prefix")
            .parse()
            .expect("generated UUID token is a 128-bit lowercase nonce");
        let record = VerificationV1 {
            schema: VerificationV1Tag::VerificationV1,
            record_id: record_id.clone(),
            kind: if retest.is_some() {
                RecordKind::Retest
            } else {
                RecordKind::Verify
            },
            engagement: acquisition.engagement.clone(),
            sequence,
            prev_record_digest: predecessor.clone(),
            lead_id: context.lead_id.clone(),
            lead_revision: context.lead_revision,
            engagement_revision: acquisition.experiment.engagement.revision,
            property: property.clone(),
            policy_rule: context.policy_rule.clone(),
            slots: slots.clone(),
            // A retest is published under the profile of its baseline.
            profile: retest_run.map_or(context.profile, |executed| executed.run.profile),
            template: acquisition.experiment.template.clone(),
            experiment_digest: acquisition.experiment_digest.clone(),
            oracle: acquisition.experiment.oracle.clone(),
            validation: DeterministicTag::Deterministic,
            run_id: acquisition.run.clone(),
            run_nonce,
            rounds: part_rounds,
            result: summary.result,
            exposure: summary.exposure,
            reproduction: summary.reproduction,
            target: context.target.clone(),
            environment_kind: context.environment_kind,
            custody: context.custody,
            target_isolation: context.target_isolation,
            enforcement: context.enforcement,
            destination_time_enforced: context.destination_time_enforced,
            request_ceiling_enforced: context.request_ceiling_enforced,
            accounting: acquisition.accounting.clone(),
            edit_surface_start: context.edit_surface_start.clone(),
            edit_surface_end: context.edit_surface_end.clone(),
            effects: context.effects,
            cleanup: acquisition.cleanup,
            instrument: context.instrument.clone(),
            verifier: context.verifier.clone(),
            retest: retest.clone(),
            operator_registry_digest: context.operator_registry_digest.clone(),
            part,
            out_of_band,
            limitations: limitations.clone(),
            started_at: context.started_at.clone(),
            finished_at: context.finished_at.clone(),
        };

        let bytes = wire::to_vec(&record).map_err(|_| RecordError::Schema)?;
        let inputs = record
            .lineage_inputs(acquisition.experiment_artifact)
            .map_err(lineage_error)?;
        // Preparation verifies that the referenced originals remain readable,
        // but does not store the candidate record. Publication can therefore
        // persist every part's intent before the first record write.
        let reevaluated = evidence.read_scope(|reader| {
            check_readable_inputs(reader, &inputs)?;
            reevaluate_record(reader, &record, &inputs)
        })?;
        if !reevaluation_matches(&record, &reevaluated) {
            return Err(RecordError::ReevaluationMismatch);
        }
        let reasons = retest::deciding_rounds(&record)
            .flat_map(|(_, round)| round.reason_codes.iter().cloned())
            .collect::<Vec<_>>();
        predecessor = Some(Sha256Digest::of(&bytes));
        sequence = sequence.checked_add(1).ok_or(RecordError::Schema)?;
        prepared.push(PreparedVerification {
            bytes,
            inputs,
            disposition: disposition(record.result, &reasons),
            evidence_case_id: evidence_case_id.map(str::to_owned),
            record,
        });
    }
    // The run is judged as one record: its parts must link, and a retest's
    // pair must be no stronger than every round of the run allows.
    if prepared.len() > 1 {
        let linked = prepared
            .iter()
            .map(|part| {
                (
                    Artifact {
                        artifact_id: "art_prepared_part"
                            .parse()
                            .expect("a valid placeholder artifact ID"),
                        digest: Sha256Digest::of(&part.bytes),
                    },
                    part.record.clone(),
                )
            })
            .collect::<Vec<_>>();
        let runs = crate::verification::linked::runs(&linked).map_err(|_| RecordError::Schema)?;
        let [run] = runs.as_slice() else {
            return Err(RecordError::Schema);
        };
        if !retest::consistent(run.record(), &owner_failed) {
            return Err(RecordError::ReevaluationMismatch);
        }
    }
    Ok(prepared)
}

fn store_prepared(
    evidence: &impl RecordEvidence,
    key: &str,
    prepared: PreparedVerification,
) -> Result<StoredVerification, RecordError> {
    let artifact = evidence.store(key, &prepared.bytes, &prepared.inputs)?;
    if artifact.digest != Sha256Digest::of(&prepared.bytes) {
        return Err(RecordError::DigestMismatch);
    }
    let (read_record, reevaluated) = evidence.read_scope(|reader| {
        let retained = read_record(reader, &artifact)?;
        let reevaluated = reevaluate_record(reader, &retained.record, &retained.inputs)?;
        Ok((retained, reevaluated))
    })?;
    if evidence.recover(key)?.as_ref() != Some(&artifact)
        || read_record.bytes != prepared.bytes
        || read_record.inputs != prepared.inputs
        || read_record.record != prepared.record
        || !reevaluation_matches(&prepared.record, &reevaluated)
    {
        return Err(RecordError::ReevaluationMismatch);
    }
    Ok(StoredVerification {
        artifact,
        disposition: prepared.disposition,
        record: prepared.record,
    })
}

fn evaluate_and_store_with(
    evidence: &impl RecordEvidence,
    acquisition: Acquisition<'_>,
    context: VerificationContext,
) -> Result<StoredVerification, RecordError> {
    let prepared = evaluate_and_prepare_with(evidence, acquisition, context)?;
    let key = prepared.record.record_id.as_str().to_owned();
    store_prepared(evidence, &key, prepared)
}

const MAX_HEAD_REBUILDS: usize = 8;

fn evaluate_and_publish_with(
    evidence: &impl RecordEvidence,
    store: &mut Store,
    acquisition: Acquisition<'_>,
    mut context: VerificationContext,
) -> Result<PublishedVerification, PublicationError> {
    for _ in 0..MAX_HEAD_REBUILDS {
        let (_, head) = store.checkpoint(acquisition.engagement)?;
        context.sequence = head
            .sequence
            .checked_add(1)
            .ok_or(StoreError::CounterRange)?;
        context.prev_record_digest = head.record_digest.clone();
        let prepared =
            evaluate_and_prepare_run_with(evidence, acquisition.clone(), context.clone())?;
        // Each part names the part before it as its expected head, so the
        // intents for every part are durable before the first link.
        let mut intents: Vec<PublicationIntentV1> = Vec::with_capacity(prepared.len());
        for part in &prepared {
            let expected_head = match intents.last() {
                None => head.clone(),
                Some(previous) => crate::wire::Checkpoint {
                    engagement: acquisition.engagement.clone(),
                    sequence: previous
                        .expected_head
                        .sequence
                        .checked_add(1)
                        .ok_or(StoreError::CounterRange)?,
                    record_digest: Some(previous.record_digest.clone()),
                },
            };
            intents.push(PublicationIntentV1 {
                schema: PublicationIntentV1Tag::PublicationIntentV1,
                intent_id: PublicationIntentId::generate(),
                engagement: acquisition.engagement.clone(),
                run_id: acquisition.run.clone(),
                record_id: part.record.record_id.clone(),
                record_digest: Sha256Digest::of(&part.bytes),
                expected_head,
                state: PublicationState::Pending,
                artifact_id: None,
            });
        }
        let staged = if let Some(execution) = acquisition.settlement {
            let parts = intents.iter().zip(&prepared).collect::<Vec<_>>();
            store.settle_and_stage_publication(execution, &parts)
        } else {
            #[cfg(test)]
            {
                let parts = intents
                    .iter()
                    .zip(&prepared)
                    .map(|(intent, part)| (intent, part.bytes.as_slice(), part.inputs.as_slice()))
                    .collect::<Vec<_>>();
                store.stage_publication_parts_fixture(&parts)
            }
            #[cfg(not(test))]
            {
                Err(StoreError::Conflict)
            }
        };
        match staged {
            Ok(_) => {}
            Err(StoreError::HeadMoved) => continue,
            Err(error) => return Err(error.into()),
        }
        match finish_staged_publication(evidence, store, &intents) {
            Ok(published) => return Ok(published),
            Err(PublicationError::Store(StoreError::HeadMoved)) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(PublicationError::HeadMoved)
}

fn reconcile_publication_with(
    evidence: &impl RecordEvidence,
    store: &mut Store,
    run: &RunId,
) -> Result<PublishedVerification, PublicationError> {
    let intents = store.publication_for_reconciliation(run)?;
    if intents.is_empty() {
        return Err(StoreError::SelectorNotFound.into());
    }
    finish_staged_publication(evidence, store, &intents)
}

/// Write every part of a run to Investigation under its own intent key, read
/// each back and re-evaluate it, then link all parts in one coordination
/// transaction. A crash between two Investigation writes leaves nothing on
/// the chain; reconciliation finishes the same parts from their durable
/// intents and staged bytes.
fn finish_staged_publication(
    evidence: &impl RecordEvidence,
    store: &mut Store,
    intents: &[PublicationIntentV1],
) -> Result<PublishedVerification, PublicationError> {
    let mut checked = Vec::with_capacity(intents.len());
    for intent in intents {
        checked.push(check_staged_publication(evidence, store, intent)?);
    }
    // §7.5 "record stored, chain head not advanced": every part is retained
    // and checked, and every intent is still pending.
    #[cfg(feature = "fault-injection")]
    crate::fault::reach(crate::fault::RECORD_STORED_HEAD_NOT_ADVANCED, "publication");
    let receipts = store.complete_publications(&checked)?;
    let mut parts = Vec::with_capacity(checked.len());
    for publication in checked {
        let record = publication.retained.record;
        let reasons = retest::deciding_rounds(&record)
            .flat_map(|(_, round)| round.reason_codes.iter().cloned())
            .collect::<Vec<_>>();
        parts.push(StoredVerification {
            artifact: publication.artifact,
            disposition: disposition(record.result, &reasons),
            record,
        });
    }
    let publication = receipts.into_iter().last().ok_or(StoreError::Integrity)?;
    let stored = if let [single] = parts.as_slice() {
        single.clone()
    } else {
        let linked = parts
            .iter()
            .map(|part| (part.artifact.clone(), part.record.clone()))
            .collect::<Vec<_>>();
        let runs =
            crate::verification::linked::runs(&linked).map_err(|_| RecordError::InvalidRecord)?;
        let [run] = runs.as_slice() else {
            return Err(RecordError::InvalidRecord.into());
        };
        let record = run.record().clone();
        let reasons = retest::deciding_rounds(&record)
            .flat_map(|(_, round)| round.reason_codes.iter().cloned())
            .collect::<Vec<_>>();
        StoredVerification {
            artifact: run.artifact().clone(),
            disposition: disposition(record.result, &reasons),
            record,
        }
    };
    Ok(PublishedVerification {
        stored,
        publication,
        parts,
    })
}

fn check_staged_publication(
    evidence: &impl RecordEvidence,
    store: &mut Store,
    intent: &PublicationIntentV1,
) -> Result<VerifiedPublication, PublicationError> {
    let staged = store.staged_publication(intent)?;
    let evidence_case_id = evidence.case_id();
    if staged
        .as_ref()
        .and_then(|staged| staged.evidence_case_id.as_deref())
        .is_some_and(|case_id| Some(case_id) != evidence_case_id)
    {
        return Err(RecordError::ForeignRunEvidence.into());
    }
    let key = intent.intent_id.as_str();
    let artifact = if intent.state == PublicationState::Pending {
        if let Some(artifact) = evidence.recover_publication(key)? {
            artifact
        } else {
            let staged = staged.as_ref().ok_or(PublicationError::ArtifactPending)?;
            let retained = evidence.store_publication(key, &staged.record_bytes, &staged.inputs)?;
            if evidence.recover_publication(key)?.as_ref() != Some(&retained) {
                return Err(RecordError::DigestMismatch.into());
            }
            retained
        }
    } else {
        let retained = if store.uses_verifier_publication_receipt(&intent.intent_id)? {
            evidence.recover_publication(key)?
        } else {
            evidence.recover(key)?
        };
        retained.ok_or(PublicationError::ArtifactPending)?
    };
    let retained = evidence.read_scope(|reader| {
        let retained = read_record(reader, &artifact)?;
        if retained.record.record_id != intent.record_id
            || retained.record.run_id != intent.run_id
            || retained.record.engagement != intent.engagement
            || artifact.digest != intent.record_digest
            || staged.as_ref().is_some_and(|staged| {
                retained.bytes != staged.record_bytes || retained.inputs != staged.inputs
            })
        {
            return Err(RecordError::DigestMismatch);
        }
        check_readable_inputs(reader, &retained.inputs)?;
        let reevaluated = reevaluate_record(reader, &retained.record, &retained.inputs)?;
        if !reevaluation_matches(&retained.record, &reevaluated) {
            return Err(RecordError::ReevaluationMismatch);
        }
        Ok(retained)
    })?;
    Ok(VerifiedPublication {
        intent: intent.intent_id.clone(),
        artifact,
        retained,
        evidence_case_id: evidence_case_id.map(str::to_owned),
    })
}

fn check_readable_inputs(
    evidence: &impl RecordEvidence,
    inputs: &[Artifact],
) -> Result<(), RecordError> {
    for input in inputs {
        let retained = evidence.read(input)?;
        if Sha256Digest::of(&retained.bytes) != input.digest {
            return Err(RecordError::DigestMismatch);
        }
    }
    Ok(())
}

fn validate_acquisition(acquisition: &Acquisition<'_>) -> Result<CompiledOracle, RecordError> {
    let oracle = compiled_oracle(&acquisition.experiment.oracle)?;
    if acquisition.experiment_digest != &acquisition.experiment.freeze().map_err(schema)?.1 {
        return Err(RecordError::DigestMismatch);
    }
    for flow in acquisition.rounds.iter().flat_map(|round| &round.flows) {
        if let Some(original) = &flow.reference.original
            && !acquisition.retained.contains(original)
        {
            return Err(RecordError::ForeignRunEvidence);
        }
    }
    // Only an outbound-fetch round carries the collector's data.
    if acquisition
        .rounds
        .iter()
        .any(|round| round.callback.is_some() != (oracle == CompiledOracle::SsrfCallback))
    {
        return Err(RecordError::InvalidRecord);
    }
    for original in acquisition
        .rounds
        .iter()
        .flat_map(outbound::interaction_originals)
    {
        if !acquisition.retained.contains(original) {
            return Err(RecordError::ForeignRunEvidence);
        }
    }
    for round in acquisition.rounds {
        validate_round_cleanup(round, oracle)?;
    }
    Ok(oracle)
}

fn compiled_oracle(oracle: &crate::wire::VersionedDigest) -> Result<CompiledOracle, RecordError> {
    CompiledOracle::of(oracle.id.as_str(), oracle.version.as_str(), &oracle.digest)
        .ok_or(RecordError::OracleUnavailable)
}

/// Each round owes one cleanup per object it planted: the primary and the
/// control object in a read round, the one planted object in a state-change
/// round. An outbound-fetch round plants nothing, so it owes none and its
/// cleanup step sent nothing.
pub(crate) fn validate_round_cleanup(
    round: &AcquiredRound,
    oracle: CompiledOracle,
) -> Result<(), RecordError> {
    if oracle == CompiledOracle::SsrfCallback {
        if !round.cleanup.is_empty() || round.flows.iter().any(|flow| flow.contract == RoundFlow::C)
        {
            return Err(RecordError::InvalidRecord);
        }
        return Ok(());
    }
    let has_control = oracle == CompiledOracle::ObjectRead;
    if round.cleanup.len() != 1 + usize::from(has_control) {
        return Err(RecordError::InvalidRecord);
    }
    let mut primary = false;
    let mut control = false;
    let mut acquired = round
        .flows
        .iter()
        .filter(|flow| flow.contract == RoundFlow::C)
        .map(|flow| (&flow.reference, false))
        .collect::<Vec<_>>();
    for cleanup in &round.cleanup {
        if cleanup.round != round.number {
            return Err(RecordError::InvalidRecord);
        }
        let seen = match cleanup.object {
            CleanupObjectRole::Primary => &mut primary,
            CleanupObjectRole::Control => &mut control,
        };
        if *seen {
            return Err(RecordError::InvalidRecord);
        }
        *seen = true;
        validate_cleanup_flows(cleanup, &mut acquired)?;
    }
    if !primary || control != has_control || acquired.iter().any(|(_, used)| !used) {
        return Err(RecordError::InvalidRecord);
    }
    Ok(())
}

fn validate_cleanup_flows(
    cleanup: &RunCleanup,
    acquired: &mut [(&Flow, bool)],
) -> Result<(), RecordError> {
    for flow in &cleanup.flows {
        let Some((_, used)) = acquired
            .iter_mut()
            .find(|(candidate, used)| !*used && **candidate == *flow)
        else {
            return Err(RecordError::ForeignRunEvidence);
        };
        *used = true;
    }
    Ok(())
}

fn schema(_: JsonError) -> RecordError {
    RecordError::Schema
}

pub(crate) fn observations_from_acquired(
    run: &RunId,
    experiment: &FrozenExperiment,
    round: &AcquiredRound,
) -> Result<SavedObservations, RecordError> {
    let limits = DecodeLimits::new(
        experiment.decoder.limits.max_decoded_bytes,
        experiment.decoder.limits.max_expansion_ratio,
    );
    let selected = selected_acquired(&round.flows);
    let acquired_cleanup = cleanup_detail(round)?;
    let mut identities = BTreeMap::new();
    for identity in &round.identities {
        if identities
            .insert(identity.contract, identity.subject_digest.as_ref())
            .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut flows = Vec::with_capacity(FlowId::REQUIRED.len());
    for required in FlowId::REQUIRED {
        let contract = round_flow(required);
        let Some((position, flow)) = selected.get(&contract).copied() else {
            if required != FlowId::C {
                flows.push(missing_flow(run, required, flows.len() as u64 + 1));
            }
            continue;
        };
        let plant = match contract {
            RoundFlow::P => Some(plant_detail(flow, &round.primary)?),
            RoundFlow::P2 => Some(plant_detail(flow, &round.control)?),
            _ => None,
        };
        let subject = identities
            .get(&contract)
            .and_then(|digest| *digest)
            .map(|digest| wire_text(digest.as_str()))
            .transpose()?
            .map(Subject::from);
        let cleanup = (contract == RoundFlow::C).then(|| acquired_cleanup.clone());
        let decoding = decoding_for(flow.response_head.as_deref(), &flow.response_body, limits)?;
        flows.push(SavedFlow {
            flow: required,
            run: run.clone(),
            sequence: position as u64 + 1,
            completeness: flow.reference.completeness,
            decoding,
            decoder: decoding.decoder_name(),
            original: flow.reference.original.clone(),
            body: flow.response_body.clone(),
            subject,
            plant,
            cleanup,
        });
    }
    Ok(SavedObservations {
        schema: wire_text(crate::verification::OBSERVATION_SCHEMA)?,
        oracle: OracleRef {
            id: wire_text(registry::ORACLE_ID)?,
            version: wire_text(registry::ORACLE_VERSION)?,
        },
        run: run.clone(),
        round: round.number,
        limits,
        flows,
    })
}

fn cleanup_detail(round: &AcquiredRound) -> Result<CleanupDetail, RecordError> {
    let mut attempted = false;
    let mut removed = Vec::new();
    for cleanup in &round.cleanup {
        match cleanup.outcome {
            CleanupObjectOutcome::Owed | CleanupObjectOutcome::NotRequired => {}
            CleanupObjectOutcome::InFlight | CleanupObjectOutcome::Failed => attempted = true,
            CleanupObjectOutcome::Unknown => {
                attempted |= cleanup.effects.is_some()
                    || cleanup.instrument_reference.is_some()
                    || !cleanup.flows.is_empty();
            }
            CleanupObjectOutcome::Complete => {
                attempted = true;
                let object = cleanup
                    .object_id
                    .clone()
                    .ok_or(RecordError::InvalidRecord)?;
                // The record names an object by the key the retained plant
                // response gives (see `object_key`), the same key an offline
                // replay derives, so a slug, a nested pointer or a
                // hierarchical key still ties the removal to its plant.
                let (plant, planted) = match cleanup.object {
                    CleanupObjectRole::Primary => (RoundFlow::P, &round.primary),
                    CleanupObjectRole::Control => (RoundFlow::P2, &round.control),
                };
                let key = round
                    .flows
                    .iter()
                    .rev()
                    .find(|flow| {
                        flow.contract == plant
                            && !crate::rounds::is_setup_label(flow.reference.step.as_str())
                    })
                    .and_then(|flow| {
                        object_key(
                            &flow.response_body,
                            flow.response_head.as_deref(),
                            flow.sent_body.as_deref(),
                            &acquired_canaries(planted),
                        )
                        .ok()
                        .flatten()
                    })
                    .unwrap_or_else(|| ObjectKey::from(object));
                removed.push(key);
            }
        }
    }
    Ok(CleanupDetail { attempted, removed })
}

fn selected_acquired(flows: &[AcquiredFlow]) -> BTreeMap<RoundFlow, (usize, &AcquiredFlow)> {
    let mut selected = BTreeMap::new();
    for (position, flow) in flows.iter().enumerate() {
        let role = flow.reference.step.as_str().rsplit('.').next();
        // A removal's confirming read (`C.OBJECT.read.ROLE`, bn-3e9a) is
        // cleanup evidence, never the round's C observation.
        let confirming = flow.contract == RoundFlow::C
            && flow.reference.step.as_str().split('.').nth(2) == Some("read");
        // A plant step's setup flows (`P.setup.N.ROLE`, M3.7) are evidence of
        // the step, never the plant's observation: that is its create.
        let setup = crate::rounds::is_setup_label(flow.reference.step.as_str());
        if matches!(role, Some("request" | "retry")) && !confirming && !setup {
            selected.insert(flow.contract, (position, flow));
        }
    }
    selected
}

fn missing_flow(run: &RunId, flow: FlowId, sequence: u64) -> SavedFlow {
    SavedFlow {
        flow,
        run: run.clone(),
        sequence,
        completeness: Completeness::Missing,
        decoding: Decoding::default(),
        decoder: None,
        original: None,
        body: Vec::new(),
        subject: None,
        plant: None,
        cleanup: None,
    }
}

fn acquired_canaries(planted: &[PlantedCanary]) -> Vec<&str> {
    planted
        .iter()
        .map(|planted| planted.canary.as_str())
        .collect()
}

fn plant_detail(
    flow: &AcquiredFlow,
    planted: &[PlantedCanary],
) -> Result<PlantDetail, RecordError> {
    let object = object_key(
        &flow.response_body,
        flow.response_head.as_deref(),
        flow.sent_body.as_deref(),
        &acquired_canaries(planted),
    )?;
    let canaries = planted
        .iter()
        .map(|planted| {
            Ok(ObservationCanary {
                field: FieldName::from(wire_text(planted.field.as_str())?),
                canary: planted.canary.clone(),
            })
        })
        .collect::<Result<_, RecordError>>()?;
    Ok(PlantDetail { object, canaries })
}

/// The identity of the object a plant response established. It reads no
/// operator entry, so a live record and its offline re-evaluation derive the
/// same key from the same retained flow: a top-level `id` string, a bare
/// JSON string, the `Location` header, and otherwise the digest of the
/// response with the digest of the request the plant sent, its canaries
/// taken out. Whether the plant established an object is decided when it is
/// sent; this key only tells two established objects apart.
///
/// The request is part of the last form because a target may answer every
/// create with the same body and name the object by what the client sent
/// (VAmPI's books, by a title carrying the plant's fresh nonce; bn-di4p).
/// Two plants that sent the same request apart from their canaries, and got
/// the same response, still share a key.
fn object_key(
    body: &[u8],
    head: Option<&str>,
    sent: Option<&[u8]>,
    canaries: &[&str],
) -> Result<Option<ObjectKey>, RecordError> {
    let document: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let key = match (document.get(REGISTERED_ID_FIELD), &document) {
        (Some(serde_json::Value::String(id)), _) => id.clone(),
        (_, serde_json::Value::String(text)) => text.clone(),
        _ => match head.and_then(crate::operator_registry::location_of) {
            Some(location) => format!("loc-{}", Sha256Digest::of(location.as_bytes()).as_str()),
            None if body.is_empty() && head.is_none() => return Ok(None),
            None => match sent {
                Some(sent) => format!(
                    "body-{}-sent-{}",
                    Sha256Digest::of(body).as_str(),
                    sent_digest(sent, canaries).as_str()
                ),
                None => format!("body-{}", Sha256Digest::of(body).as_str()),
            },
        },
    };
    Ok(Some(ObjectKey::from(wire_text(&key)?)))
}

/// The digest of a plant's request bytes with each of its canaries taken
/// out, so it differs between two plants only where they sent different
/// names (a fresh nonce), never because each carries its own canaries.
fn sent_digest(sent: &[u8], canaries: &[&str]) -> Sha256Digest {
    let mut bytes = sent.to_vec();
    for canary in canaries.iter().filter(|canary| !canary.is_empty()) {
        let needle = canary.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at..].starts_with(needle) {
                at += needle.len();
            } else {
                out.push(bytes[at]);
                at += 1;
            }
        }
        bytes = out;
    }
    Sha256Digest::of(&bytes)
}

/// The request body Teapot retained whole for `flow`: the bytes a plant
/// sent, or `None` when the capture is partial.
pub(crate) fn sent_body(flow: &crate::teapot::StoredFlow) -> Option<&[u8]> {
    flow.request
        .body
        .as_ref()
        .filter(|body| {
            body.whole && body.capture == crate::teapot::BodyCapture::Complete && !flow.head_cut
        })
        .and_then(|body| body.bytes.as_deref())
}

/// The state-change oracle's evaluation of one acquired round, as a record's
/// publication evaluates it.
/// The typed observations of one acquired state-change round.
pub(crate) fn state_change_observations(
    run: &RunId,
    experiment: &FrozenExperiment,
    round: &AcquiredRound,
) -> Result<crate::verification::state_change::ChangeObservations, RecordError> {
    state_change::observations_from_acquired(run, experiment, round)
}

#[cfg(test)]
pub(crate) fn evaluate_state_change_round(
    run: &RunId,
    experiment: &FrozenExperiment,
    round: &AcquiredRound,
) -> Result<Evaluation, RecordError> {
    Ok(state_change::without_detail(
        crate::verification::state_change::evaluate(&state_change::observations_from_acquired(
            run, experiment, round,
        )?),
    ))
}

pub(crate) fn record_round(
    acquired: &AcquiredRound,
    evaluation: Evaluation,
    experiment: &FrozenExperiment,
    oracle: CompiledOracle,
) -> Result<Round, RecordError> {
    if oracle == CompiledOracle::SsrfCallback {
        return outbound::record_round(acquired, evaluation);
    }
    let mut canaries = Vec::new();
    if oracle == CompiledOracle::StateChange {
        canaries = state_change::record_canaries(acquired)?;
    } else {
        for (object, planted) in [
            (PRIMARY_OBJECT, &acquired.primary),
            (CONTROL_OBJECT, &acquired.control),
        ] {
            for value in planted {
                canaries.push(RecordCanary {
                    object: wire_text(object)?,
                    field: wire_text(value.field.as_str())?,
                    digest: Sha256Digest::of(value.canary.as_str().as_bytes()),
                });
            }
        }
    }
    let selected = selected_acquired(&acquired.flows);
    let identities = acquired
        .identities
        .iter()
        .map(|identity| {
            let original = selected
                .get(&identity.contract)
                .and_then(|(_, flow)| flow.reference.original.clone());
            Ok(Identity {
                principal: wire_text(principal(identity.contract))?,
                step: wire_text(identity.contract.as_str())?,
                subject_digest: identity.subject_digest.clone(),
                original,
            })
        })
        .collect::<Result<_, RecordError>>()?;
    let flows = acquired
        .flows
        .iter()
        .map(|flow| Flow {
            step: flow.reference.step.clone(),
            flow_id: flow.reference.flow_id,
            original: flow.reference.original.clone(),
            completeness: flow.reference.completeness,
            decoder: matches!(
                flow.contract,
                RoundFlow::F0
                    | RoundFlow::F1
                    | RoundFlow::F2
                    | RoundFlow::F3
                    | RoundFlow::F4
                    | RoundFlow::R2
                    | RoundFlow::R1
                    | RoundFlow::R3
            )
            .then(|| experiment.decoder.identity.clone()),
        })
        .collect();
    Ok(Round {
        number: acquired.number,
        phase: RoundPhase::Verify,
        canaries,
        flows,
        identities,
        result: evaluation.result.into(),
        exposure: evaluation.exposure,
        after_owner_read: evaluation.after_owner_read.unwrap_or(false),
        fields_crossed: evaluation
            .fields_crossed
            .iter()
            .map(|field| wire_text(field.as_str()))
            .collect::<Result<_, _>>()?,
        reason_codes: evaluation.reason_codes,
    })
}

fn slots(experiment: &FrozenExperiment) -> Result<Vec<Slot>, RecordError> {
    experiment
        .slots
        .iter()
        .map(|(name, binding)| slot(name.as_str(), binding))
        .collect()
}

fn validate_record_experiment(
    record: &VerificationV1,
    experiment: &FrozenExperiment,
) -> Result<(), RecordError> {
    let expected_property = record_property(experiment)?;
    if record.engagement_revision != experiment.engagement.revision
        || record.property != expected_property
        || record.slots != slots(experiment)?
        || record.template != experiment.template
        || record.oracle != experiment.oracle
    {
        return Err(RecordError::DigestMismatch);
    }
    Ok(())
}

fn slot(name: &str, binding: &crate::template::SlotBinding) -> Result<Slot, RecordError> {
    Ok(Slot {
        name: wire_text(name)?,
        source: binding.source,
        supplied_by: binding.supplied_by.clone(),
        digest: binding.digest.clone(),
    })
}

/// What a record names as its property: the experiment's property, or for
/// an outbound-fetch experiment the engagement fetch route it binds, by label
/// and declaration digest.
fn record_property(experiment: &FrozenExperiment) -> Result<Property, RecordError> {
    match (&experiment.property, &experiment.fetch) {
        (Some(property), None) => Ok(Property {
            id: Some(wire_text(property.label.as_str())?),
            digest: property.digest.clone(),
        }),
        (None, Some(fetch)) => Ok(Property {
            id: Some(wire_text(fetch.label.as_str())?),
            digest: fetch.digest.clone(),
        }),
        _ => Err(RecordError::PropertyUnavailable),
    }
}

struct Summary {
    result: OracleResult,
    exposure: Option<Exposure>,
    reproduction: Reproduction,
}

/// The record's result over its deciding rounds. An outbound-fetch record
/// names no exposure: its status comes from the fetch policy.
fn summarize<'a>(
    oracle: CompiledOracle,
    evaluations: impl Iterator<Item = &'a Evaluation>,
) -> Summary {
    let (result, exposure, reproduction) = crate::verification::linked::summarize(
        evaluations.map(|evaluation| (OracleResult::from(evaluation.result), evaluation.exposure)),
    );
    let exposure = exposure.filter(|_| oracle != CompiledOracle::SsrfCallback);
    Summary {
        result,
        exposure,
        reproduction,
    }
}

struct RetainedRecord {
    bytes: Vec<u8>,
    record: VerificationV1,
    inputs: Vec<Artifact>,
}

fn read_record(
    evidence: &impl RecordEvidence,
    artifact: &Artifact,
) -> Result<RetainedRecord, RecordError> {
    let read = evidence.read(artifact)?;
    parse_record(artifact, read)
}

/// Read a published record even if it, or evidence it cites, was retracted.
fn read_record_labeled(
    evidence: &impl RecordEvidence,
    artifact: &Artifact,
) -> Result<(RetainedRecord, Option<Withdrawal>), RecordError> {
    let read = evidence.read_labeled(artifact)?;
    let retracted = read.retracted;
    Ok((parse_record(artifact, read)?, retracted))
}

fn parse_record(artifact: &Artifact, read: EvidenceRead) -> Result<RetainedRecord, RecordError> {
    if Sha256Digest::of(&read.bytes) != artifact.digest
        || !read.record_lineage
        || read.redacted.is_some()
    {
        return Err(RecordError::DigestMismatch);
    }
    let record: VerificationV1 =
        wire::from_slice(&read.bytes).map_err(|_| RecordError::InvalidRecord)?;
    let canonical = wire::to_vec(&record).map_err(|_| RecordError::InvalidRecord)?;
    if canonical != read.bytes {
        return Err(RecordError::InvalidRecord);
    }
    Ok(RetainedRecord {
        bytes: read.bytes,
        record,
        inputs: read.inputs,
    })
}

fn experiment_reference<'a>(
    record: &VerificationV1,
    lineage_inputs: &'a [Artifact],
) -> Result<&'a Artifact, RecordError> {
    let mut matches = lineage_inputs
        .iter()
        .filter(|input| input.digest == record.experiment_digest);
    let reference = matches.next().ok_or(RecordError::MissingOriginal)?;
    if matches.next().is_some() {
        return Err(RecordError::DigestMismatch);
    }
    Ok(reference)
}

fn reevaluate_record(
    evidence: &impl RecordEvidence,
    record: &VerificationV1,
    lineage_inputs: &[Artifact],
) -> Result<Reevaluation, RecordError> {
    let oracle = compiled_oracle(&record.oracle)?;
    let experiment_reference = experiment_reference(record, lineage_inputs)?;
    let expected_inputs = record
        .lineage_inputs(experiment_reference)
        .map_err(lineage_error)?;
    if expected_inputs != lineage_inputs {
        return Err(RecordError::DigestMismatch);
    }
    let experiment_read = evidence.read(experiment_reference)?;
    if Sha256Digest::of(&experiment_read.bytes) != record.experiment_digest {
        return Err(RecordError::DigestMismatch);
    }
    let experiment =
        FrozenExperiment::from_canonical_bytes(&experiment_read.bytes, &record.experiment_digest)
            .map_err(|_| RecordError::InvalidRecord)?;
    validate_record_experiment(record, &experiment)?;
    let limits = DecodeLimits::new(
        experiment.decoder.limits.max_decoded_bytes,
        experiment.decoder.limits.max_expansion_ratio,
    );
    let mut evaluations = Vec::with_capacity(record.rounds.len());
    for round in &record.rounds {
        evaluations.push(match oracle {
            CompiledOracle::ObjectRead => {
                evaluate(&observations_from_record(evidence, record, round, limits)?)
            }
            CompiledOracle::StateChange => {
                state_change::without_detail(crate::verification::state_change::evaluate(
                    &state_change::observations_from_record(evidence, record, round, limits)?,
                ))
            }
            CompiledOracle::SsrfCallback => {
                outbound::evaluation(crate::verification::ssrf_callback::evaluate(
                    &outbound::observations_from_record(evidence, record, round)?,
                ))
            }
        });
    }
    // The collector's block belongs to this oracle's records only, and names
    // exactly the record's rounds.
    let block_matches = match (&record.out_of_band, oracle) {
        (Some(block), CompiledOracle::SsrfCallback) => block
            .rounds
            .iter()
            .map(|round| round.number)
            .eq(record.rounds.iter().map(|round| round.number)),
        (None, CompiledOracle::ObjectRead | CompiledOracle::StateChange) => true,
        _ => false,
    };
    if !block_matches {
        return Err(RecordError::InvalidRecord);
    }
    let summary = summarize(
        oracle,
        retest::deciding_rounds(record).map(|(index, _)| &evaluations[index]),
    );
    Ok(Reevaluation {
        summary,
        rounds: evaluations,
    })
}

struct Reevaluation {
    summary: Summary,
    rounds: Vec<Evaluation>,
}

fn reevaluation_matches(record: &VerificationV1, reevaluated: &Reevaluation) -> bool {
    retest::consistent(
        record,
        &reevaluated
            .rounds
            .iter()
            .map(retest::owner_path_failed)
            .collect::<Vec<_>>(),
    ) && record.result == reevaluated.summary.result
        && record.exposure == reevaluated.summary.exposure
        && record.reproduction == reevaluated.summary.reproduction
        && record.rounds.len() == reevaluated.rounds.len()
        && record
            .rounds
            .iter()
            .zip(&reevaluated.rounds)
            .all(|(round, evaluation)| {
                round.result == OracleResult::from(evaluation.result)
                    && round.exposure == evaluation.exposure
                    && round.after_owner_read == evaluation.after_owner_read.unwrap_or(false)
                    && round.fields_crossed.len() == evaluation.fields_crossed.len()
                    && round
                        .fields_crossed
                        .iter()
                        .zip(&evaluation.fields_crossed)
                        .all(|(recorded, observed)| recorded.as_str() == observed.as_str())
                    && round.reason_codes == evaluation.reason_codes
            })
}

fn observations_from_record(
    evidence: &impl RecordEvidence,
    record: &VerificationV1,
    round: &Round,
    limits: DecodeLimits,
) -> Result<SavedObservations, RecordError> {
    let selected = selected_record(&round.flows);
    let mut identities = BTreeMap::new();
    for identity in &round.identities {
        if identities
            .insert(identity.step.as_str(), identity)
            .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut flows = Vec::with_capacity(FlowId::REQUIRED.len());
    for required in FlowId::REQUIRED {
        let Some((position, flow)) = selected.get(required.as_str()).copied() else {
            if required != FlowId::C {
                flows.push(missing_flow(
                    &record.run_id,
                    required,
                    flows.len() as u64 + 1,
                ));
            }
            continue;
        };
        let Some(reference) = &flow.original else {
            if required != FlowId::C {
                flows.push(missing_flow(&record.run_id, required, position as u64 + 1));
            }
            continue;
        };
        let read = evidence.read(reference)?;
        if !read.holds(reference) {
            return Err(RecordError::DigestMismatch);
        }
        let id = flow.flow_id.ok_or(RecordError::MissingOriginal)?;
        let retained =
            decode_retained_flow(&read.bytes, id).map_err(|_| RecordError::MalformedOriginal)?;
        let response = retained.retained_response();
        if response.completeness != flow.completeness {
            return Err(RecordError::DigestMismatch);
        }
        let subject = if required.is_identity() {
            subject_from_body(
                &response.body,
                round_flow(required),
                reference,
                identities.get(required.as_str()).copied(),
            )?
        } else {
            None
        };
        let plant = match required {
            FlowId::P => Some(plant_from_record(
                &retained,
                &response.body,
                round,
                PRIMARY_OBJECT,
            )?),
            FlowId::P2 => Some(plant_from_record(
                &retained,
                &response.body,
                round,
                CONTROL_OBJECT,
            )?),
            _ => None,
        };
        let cleanup = (required == FlowId::C).then(|| CleanupDetail {
            attempted: true,
            removed: Vec::new(),
        });
        let decoding = decoding_for(
            retained.response.rendered_head.as_deref(),
            &response.body,
            limits,
        )?;
        flows.push(SavedFlow {
            flow: required,
            run: record.run_id.clone(),
            sequence: position as u64 + 1,
            completeness: flow.completeness,
            decoding,
            decoder: decoding.decoder_name(),
            original: Some(reference.clone()),
            body: response.body,
            subject,
            plant,
            cleanup,
        });
    }
    Ok(SavedObservations {
        schema: wire_text(crate::verification::OBSERVATION_SCHEMA)?,
        oracle: OracleRef {
            id: wire_text(registry::ORACLE_ID)?,
            version: wire_text(registry::ORACLE_VERSION)?,
        },
        run: record.run_id.clone(),
        round: round.number,
        limits,
        flows,
    })
}

/// Select the frozen, bounded decoder from the retained response metadata.
///
/// Teapot has already removed HTTP transfer framing before it stores a body,
/// so `Transfer-Encoding` is deliberately not reapplied. Content codings are
/// accepted only from the compiled registry. The JSON-string stage is selected
/// only when an application/json response contains a string which itself is a
/// complete JSON document; ordinary one-field JSON objects are not wrappers.
fn decoding_for(
    response_head: Option<&str>,
    body: &[u8],
    limits: DecodeLimits,
) -> Result<Decoding, RecordError> {
    let content = match single_header(response_head, "content-encoding")? {
        None | Some("") => ContentCoding::Identity,
        Some(value) if value.eq_ignore_ascii_case("identity") => ContentCoding::Identity,
        Some(value) if value.eq_ignore_ascii_case("gzip") => ContentCoding::Gzip,
        Some(value) if value.eq_ignore_ascii_case("deflate") => ContentCoding::Deflate,
        Some(_) => return Err(RecordError::MalformedOriginal),
    };
    let mut decoding = Decoding {
        content,
        ..Decoding::default()
    };
    let json = single_header(response_head, "content-type")?
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("application/json")
                || value.to_ascii_lowercase().ends_with("+json")
        });
    if json
        && let Ok(decoded) = decode_body(body, decoding, limits)
        && is_json_document_wrapper(&decoded.bytes)
    {
        decoding.json_string_body = true;
    }
    Ok(decoding)
}

fn single_header<'a>(
    response_head: Option<&'a str>,
    name: &str,
) -> Result<Option<&'a str>, RecordError> {
    let Some(head) = response_head else {
        return Ok(None);
    };
    let mut values = head.lines().filter_map(|line| {
        let (candidate, value) = line.trim_end_matches('\r').split_once(':')?;
        candidate
            .trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    });
    let first = values.next();
    if values.next().is_some() {
        return Err(RecordError::MalformedOriginal);
    }
    Ok(first)
}

fn is_json_document_wrapper(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let document = match &value {
        serde_json::Value::String(document) => Some(document.as_str()),
        serde_json::Value::Object(object) if object.len() == 1 => {
            object.values().next().and_then(serde_json::Value::as_str)
        }
        _ => None,
    };
    document.is_some_and(|document| serde_json::from_str::<serde_json::Value>(document).is_ok())
}

fn selected_record(flows: &[Flow]) -> BTreeMap<&str, (usize, &Flow)> {
    let mut selected = BTreeMap::new();
    for (position, flow) in flows.iter().enumerate() {
        let mut parts = flow.step.as_str().split('.');
        let Some(contract) = parts.next() else {
            continue;
        };
        let role = flow.step.as_str().rsplit('.').next();
        if !FlowId::REQUIRED
            .iter()
            .any(|required| required.as_str() == contract)
        {
            continue;
        }
        if matches!(role, Some("request" | "retry"))
            && !crate::rounds::is_setup_label(flow.step.as_str())
        {
            selected.insert(contract, (position, flow));
        }
    }
    selected
}

fn subject_from_body(
    body: &[u8],
    flow: RoundFlow,
    original: &Artifact,
    recorded: Option<&Identity>,
) -> Result<Option<Subject>, RecordError> {
    let recorded = recorded.ok_or(RecordError::InvalidRecord)?;
    if recorded.principal.as_str() != principal(flow)
        || recorded.original.as_ref() != Some(original)
    {
        return Err(RecordError::DigestMismatch);
    }
    let document = serde_json::from_slice::<serde_json::Value>(body).ok();
    let subject = document
        .as_ref()
        .and_then(|value| value.get(REGISTERED_ID_FIELD)?.as_str().map(str::to_owned));
    match (subject, recorded.subject_digest.as_ref()) {
        (None, None) => Ok(None),
        (Some(subject), Some(digest)) if *digest == Sha256Digest::of(subject.as_bytes()) => {
            Ok(Some(Subject::from(wire_text(&subject)?)))
        }
        // An operator entry may name the subject elsewhere than the top-level
        // `id`. The record pins the subject's digest; the response must hold
        // a string with exactly that digest.
        (_, Some(digest)) => document
            .as_ref()
            .and_then(|value| string_with_digest(value, digest))
            .map(|subject| Ok(Some(Subject::from(wire_text(&subject)?))))
            .unwrap_or(Err(RecordError::DigestMismatch)),
        _ => Err(RecordError::DigestMismatch),
    }
}

/// A string anywhere in `value` that carries the canary with digest `digest`.
fn string_with_digest_in(value: &serde_json::Value, digest: &Sha256Digest) -> Option<String> {
    match value {
        serde_json::Value::String(text) => canary_of(text, digest),
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|item| string_with_digest_in(item, digest)),
        serde_json::Value::Object(members) => members
            .values()
            .find_map(|item| string_with_digest_in(item, digest)),
        _ => None,
    }
}

/// A string anywhere in `value` whose digest is `digest`.
fn string_with_digest(value: &serde_json::Value, digest: &Sha256Digest) -> Option<String> {
    match value {
        serde_json::Value::String(text) => {
            (Sha256Digest::of(text.as_bytes()) == *digest).then(|| text.clone())
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|item| string_with_digest(item, digest)),
        serde_json::Value::Object(members) => members
            .values()
            .find_map(|item| string_with_digest(item, digest)),
        _ => None,
    }
}

/// A request body as a JSON document: a JSON body as it is, a form body as
/// an object of its decoded fields.
fn request_document(body: &[u8], form: bool) -> Result<serde_json::Value, RecordError> {
    if !form {
        return serde_json::from_slice(body).map_err(|_| RecordError::MalformedOriginal);
    }
    let text = std::str::from_utf8(body).map_err(|_| RecordError::MalformedOriginal)?;
    let mut members = serde_json::Map::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(name).ok_or(RecordError::MalformedOriginal)?;
        let value = percent_decode(value).ok_or(RecordError::MalformedOriginal)?;
        if members
            .insert(name, serde_json::Value::String(value))
            .is_some()
        {
            return Err(RecordError::MalformedOriginal);
        }
    }
    Ok(serde_json::Value::Object(members))
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let pair = text.get(index + 1..index + 3)?;
                out.push(u8::from_str_radix(pair, 16).ok()?);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// The canary a sent value carries: the value, or the value after the
/// application's required prefix. A canary is exactly 32 characters.
fn canary_of(value: &str, digest: &Sha256Digest) -> Option<String> {
    if Sha256Digest::of(value.as_bytes()) == *digest {
        return Some(value.to_owned());
    }
    let tail = value.get(value.len().checked_sub(32)?..)?;
    (Sha256Digest::of(tail.as_bytes()) == *digest).then(|| tail.to_owned())
}

fn plant_from_record(
    retained: &crate::teapot::StoredFlow,
    response_body: &[u8],
    round: &Round,
    object: &str,
) -> Result<PlantDetail, RecordError> {
    let request_body = sent_body(retained).ok_or(RecordError::MissingOriginal)?;
    let form = single_header(retained.request.rendered_head.as_deref(), "content-type")?
        .is_some_and(|value| value.to_ascii_lowercase().contains("x-www-form-urlencoded"));
    let request = request_document(request_body, form)?;
    let mut canaries = Vec::new();
    for expected in round
        .canaries
        .iter()
        .filter(|canary| canary.object.as_str() == object)
    {
        let named = if expected.field.as_str().starts_with('/') {
            request.pointer(expected.field.as_str())
        } else {
            request.get(expected.field.as_str())
        }
        .and_then(serde_json::Value::as_str);
        let value = match named {
            Some(value) => canary_of(value, &expected.digest).ok_or(RecordError::DigestMismatch)?,
            // A write may carry the canary in a different body location than
            // the plant did: find the value by its pinned digest.
            None => match string_with_digest_in(&request, &expected.digest) {
                Some(value) => value,
                None => continue,
            },
        };
        let canary = value.try_into().map_err(|_| RecordError::InvalidRecord)?;
        canaries.push(ObservationCanary {
            field: FieldName::from(expected.field.clone()),
            canary,
        });
    }
    let values: Vec<&str> = canaries
        .iter()
        .map(|planted: &ObservationCanary| planted.canary.as_str())
        .collect();
    let object = object_key(
        response_body,
        retained.response.rendered_head.as_deref(),
        Some(request_body),
        &values,
    )?;
    Ok(PlantDetail { object, canaries })
}

fn lineage_error(error: JsonError) -> RecordError {
    match error {
        JsonError::Serialize => RecordError::Schema,
        JsonError::DigestMismatch => RecordError::DigestMismatch,
        _ => RecordError::InvalidRecord,
    }
}

fn round_flow(flow: FlowId) -> RoundFlow {
    match flow {
        FlowId::I1 => RoundFlow::I1,
        FlowId::I2 => RoundFlow::I2,
        FlowId::P => RoundFlow::P,
        FlowId::P2 => RoundFlow::P2,
        FlowId::F0 => RoundFlow::F0,
        FlowId::F1 => RoundFlow::F1,
        FlowId::F2 => RoundFlow::F2,
        FlowId::F3 => RoundFlow::F3,
        FlowId::F4 => RoundFlow::F4,
        FlowId::I3 => RoundFlow::I3,
        FlowId::I4 => RoundFlow::I4,
        FlowId::C => RoundFlow::C,
    }
}

fn principal(flow: RoundFlow) -> &'static str {
    match flow {
        RoundFlow::I1 | RoundFlow::I3 => "owner",
        RoundFlow::I2 | RoundFlow::I4 => "other",
        _ => "none",
    }
}

fn wire_text(value: &str) -> Result<WireText, RecordError> {
    value.to_owned().try_into().map_err(|_| RecordError::Schema)
}

#[cfg(test)]
pub(crate) mod tests;
