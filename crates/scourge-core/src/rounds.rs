//! Effectful acquisition for the frozen private-object-read,
//! forbidden-state-change and outbound-fetch rounds. An outbound-fetch round
//! also reads the operator's bound out-of-band collector and retains every
//! interaction it reports (bn-3qqc).
//!
//! The caller supplies no request grammar, observations, or verdict.  Request
//! shapes come from the compiled operation registry after it binds the exact
//! frozen experiment to the retained engagement.  Every step records an
//! intent before the first possible target effect, and every Teapot flow the
//! step reports (including login and retry flows) is read by exact ID and
//! attached to one Investigation capture.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::IpAddr,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    canonical::{self, Sha256Digest},
    collector::{Callback, Collector, CollectorError, Interaction, Purpose, Window},
    domain::{CleanupObjectOutcome, CleanupObjectRole, CleanupOwnership, RunCleanup, RunStep},
    engagement::{ManifestRevision, VersionRef},
    evidence::{Capture, CaptureHandle, Completion, Evidence, EvidenceError, Finalized},
    ids::{RequestKey, RunId, SessionName, WireText},
    operations::{FieldSpec, REGISTRY_ID, Recipe, RegisteredOperations, RegistryError},
    operator_registry,
    preflight::{LiveAdmission, Prepared},
    store::{ExecutionStore, RunRecovery, Store, StoreError},
    teapot::{
        BodyWindow, DispatchEvidence, EnforcementStatus, FlowReference, FlowRole, GateRefusal,
        GateRefusalReason, InstrumentObservation, InvocationError, SendOptions, StepFlow, Teapot,
        accounting::{AccountingFailure, AccountingObservation},
        passive::PassiveError,
    },
    template::{FrozenExperiment, Method},
    verification::ssrf_callback::{CallbackObservations, SavedCallbackFlow, SavedInteraction},
    wire::{
        Artifact, Cleanup, Completeness, Custody, Effect, Enforcement, EnvironmentKind, ErrorCode,
        Flow, GitCommit, Instrument, OracleResult, RetestMode, RoundPhase, Strength, Target,
        TargetIsolation, Timestamp, Verifier,
    },
};

mod dispatch_failure;

pub(crate) use dispatch_failure::DispatchFailure;
use dispatch_failure::DispatchFailureAuthority;

/// Frozen acquisition order from `scourge.oracle-specifications.v1`.
///
/// The first twelve are the private-object-read round. `W2` to `R3` are the
/// flows only the state-change round has; its identity probes, plant and
/// cleanup reuse `I1`, `I2`, `P`, `I3`, `I4` and `C`, which sit at the same
/// round positions in both frozen orders. `K`, `B` and `S` are the
/// outbound-fetch round's own flows; it reuses `I1`, `I2` and `C` at its own
/// positions (`[I1, K, B, S, I2, C]`), so its step numbers depend on the
/// recipe (bn-3qqc).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RoundFlow {
    I1,
    I2,
    P,
    P2,
    F0,
    F1,
    F2,
    F3,
    F4,
    I3,
    I4,
    C,
    W2,
    R2,
    W1,
    R1,
    W3,
    R3,
    /// The verifier's anonymous request to the probe token's callback URL.
    K,
    /// The baseline fetch: the registry's benign URL, Tb where the route
    /// ignores it.
    B,
    /// The stimulus fetch: Ts's callback URL in the URL field.
    S,
}

impl RoundFlow {
    pub const REQUIRED: [Self; 12] = [
        Self::I1,
        Self::I2,
        Self::P,
        Self::P2,
        Self::F0,
        Self::F1,
        Self::F2,
        Self::F3,
        Self::F4,
        Self::I3,
        Self::I4,
        Self::C,
    ];

    /// The frozen `web.forbidden-state-change.v1` acquisition order.
    pub const STATE_CHANGE: [Self; 12] = [
        Self::I1,
        Self::I2,
        Self::P,
        Self::W2,
        Self::R2,
        Self::W1,
        Self::R1,
        Self::W3,
        Self::R3,
        Self::I3,
        Self::I4,
        Self::C,
    ];

    /// The `web.ssrf-callback.v1` acquisition order (bn-3qqc): the actor's
    /// identity probes around K, B and S, then a cleanup step that sends
    /// nothing.
    pub const OUTBOUND_FETCH: [Self; 6] = [Self::I1, Self::K, Self::B, Self::S, Self::I2, Self::C];

    /// The frozen order of the round `recipe` runs.
    pub(crate) const fn order(recipe: Recipe) -> &'static [Self] {
        match recipe {
            Recipe::ObjectRead => &Self::REQUIRED,
            Recipe::StateChange => &Self::STATE_CHANGE,
            Recipe::OutboundFetch => &Self::OUTBOUND_FETCH,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I1 => "I1",
            Self::I2 => "I2",
            Self::P => "P",
            Self::P2 => "P2",
            Self::F0 => "F0",
            Self::F1 => "F1",
            Self::F2 => "F2",
            Self::F3 => "F3",
            Self::F4 => "F4",
            Self::I3 => "I3",
            Self::I4 => "I4",
            Self::C => "C",
            Self::W2 => "W2",
            Self::R2 => "R2",
            Self::W1 => "W1",
            Self::R1 => "R1",
            Self::W3 => "W3",
            Self::R3 => "R3",
            Self::K => "K",
            Self::B => "B",
            Self::S => "S",
        }
    }

    /// The flow with this frozen name in any round.
    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::REQUIRED
            .into_iter()
            .chain(Self::STATE_CHANGE)
            .chain(Self::OUTBOUND_FETCH)
            .find(|flow| flow.as_str() == name)
    }

    /// The flow's position in the round `recipe` runs. The read and
    /// state-change orders have twelve flows and agree on every flow they
    /// share, so for them one step number names one round position whichever
    /// of the two the run executes, exactly as before the outbound-fetch
    /// round. That round has its own six positions. `None` for a flow the
    /// recipe's round does not have.
    const fn round_index(self, recipe: Recipe) -> Option<u64> {
        match recipe {
            Recipe::ObjectRead | Recipe::StateChange => match self {
                Self::I1 => Some(0),
                Self::I2 => Some(1),
                Self::P => Some(2),
                Self::P2 | Self::W2 => Some(3),
                Self::F0 | Self::R2 => Some(4),
                Self::F1 | Self::W1 => Some(5),
                Self::F2 | Self::R1 => Some(6),
                Self::F3 | Self::W3 => Some(7),
                Self::F4 | Self::R3 => Some(8),
                Self::I3 => Some(9),
                Self::I4 => Some(10),
                Self::C => Some(11),
                Self::K | Self::B | Self::S => None,
            },
            Recipe::OutboundFetch => match self {
                Self::I1 => Some(0),
                Self::K => Some(1),
                Self::B => Some(2),
                Self::S => Some(3),
                Self::I2 => Some(4),
                Self::C => Some(5),
                _ => None,
            },
        }
    }

    /// The step number of this flow in round `round` of a run of `recipe`:
    /// the round's stride is its recipe's flow count (twelve, or six for
    /// the outbound-fetch round).
    pub(crate) fn step_number(self, recipe: Recipe, round: u64) -> Option<u64> {
        round
            .checked_sub(1)?
            .checked_mul(Self::order(recipe).len() as u64)?
            .checked_add(self.round_index(recipe)? + 1)
    }

    /// Whether `number` is this flow's step number in round `round` of a run
    /// of any recipe whose round has the flow. Recovery reads a stored step
    /// without its run's frozen experiment, so it cannot know the recipe; a
    /// name only the outbound-fetch round has (`K`, `B`, `S`) is still held
    /// to that round's numbering, and a shared name (`I1`, `I2`, `C`) to
    /// either numbering.
    pub(crate) fn numbered(self, round: u64, number: u64) -> bool {
        [
            Recipe::ObjectRead,
            Recipe::StateChange,
            Recipe::OutboundFetch,
        ]
        .into_iter()
        .any(|recipe| self.step_number(recipe, round) == Some(number))
    }
}

/// A verifier-minted 128-bit value in the frozen lowercase hexadecimal form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Canary(WireText);

impl Canary {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err("canary must be 32 lowercase hexadecimal characters");
        }
        Ok(Self(
            value
                .to_owned()
                .try_into()
                .map_err(|_| "canary must be nonempty")?,
        ))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn occurs_in(&self, body: &[u8]) -> bool {
        let needle = self.as_str().as_bytes();
        body.windows(needle.len()).any(|window| window == needle)
    }
}

impl TryFrom<String> for Canary {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Canary> for String {
    fn from(value: Canary) -> Self {
        value.0.as_str().to_owned()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlantedCanary {
    pub field: WireText,
    pub canary: Canary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquiredFlow {
    pub contract: RoundFlow,
    pub sequence: u64,
    pub reference: Flow,
    /// Exact stored response-body window. Empty is distinct from a missing or
    /// incomplete body through `reference.completeness`.
    pub response_body: Vec<u8>,
    /// Teapot's rendered response head, used only to select a compiled body
    /// decoder. It is not proof of wire bytes and is never passed to an oracle.
    pub response_head: Option<String>,
    /// The request body Teapot retained whole for this flow, when it did. A
    /// plant's names the object when the response does not (bn-di4p).
    pub sent_body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquiredIdentity {
    pub contract: RoundFlow,
    pub subject_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquiredRound {
    pub number: u64,
    /// The primary plant's canaries: the read round's primary object, or the
    /// state-change round's V0 values.
    pub primary: Vec<PlantedCanary>,
    /// The read round's control-object canaries; empty in a state-change round.
    pub control: Vec<PlantedCanary>,
    /// The fresh values each state-change write sent (`W2` = V2, `W1` = V1,
    /// `W3` = V3); empty in a read round.
    pub writes: BTreeMap<RoundFlow, Vec<PlantedCanary>>,
    /// The fresh nonce each plant put in where its create names `{nonce}`,
    /// by plant flow (`P`, and `P2` for a read round's control); empty when
    /// the create names none. Minted with the canaries, so no nonce is ever
    /// a canary or another plant's nonce.
    pub nonces: BTreeMap<RoundFlow, String>,
    pub flows: Vec<AcquiredFlow>,
    pub identities: Vec<AcquiredIdentity>,
    /// Exact per-object cleanup authority and outcome for this round.
    pub cleanup: Vec<RunCleanup>,
    /// What the bound collector minted and received in an outbound-fetch
    /// round (bn-3qqc); `None` in every other round.
    pub callback: Option<AcquiredCallback>,
}

/// One outbound-fetch round's out-of-band data: the three callbacks the
/// collector minted, when each flow was sent, and every interaction the
/// collector reported in the round's poll window, with its retained
/// original.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquiredCallback {
    /// The collector's API, as the operator bound it (`oob.server`).
    pub server: String,
    /// Tk, the verifier's own request (K).
    pub probe: Callback,
    /// Tb, in the baseline's ignored query parameter (B).
    pub baseline: Callback,
    /// Ts, in the stimulus's URL field (S).
    pub stimulus: Callback,
    /// How long after S the round waited before it polled.
    pub window_ms: u64,
    /// The round's excluded set: the source of each interaction carrying Tk
    /// and the operator's `excluded_sources`, canonical, sorted and unique.
    pub excluded: Vec<IpAddr>,
    /// When the verifier sent each flow of the round, by flow.
    pub sent_at: BTreeMap<RoundFlow, Timestamp>,
    /// The poll's window.
    pub polled_from: Timestamp,
    pub polled_until: Timestamp,
    /// Every interaction the collector reported in the window, for any token
    /// or none, in the collector's order. `original` is filled from the
    /// finalized capture.
    pub interactions: Vec<SavedInteraction>,
    /// The capture key each interaction's original bytes were attached under,
    /// one per interaction.
    pub interaction_keys: Vec<String>,
}

/// The bound out-of-band collector an outbound-fetch run reads, with the
/// operator's `[oob] excluded_sources` (bn-3qqc).
pub struct CallbackObserver<'a> {
    pub collector: &'a mut dyn Collector,
    /// The collector's API, as the operator bound it (`oob.server`): the
    /// record names it.
    pub server: String,
    pub excluded_sources: Vec<IpAddr>,
}

impl std::fmt::Debug for CallbackObserver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallbackObserver")
            .field("server", &self.server)
            .field("excluded_sources", &self.excluded_sources)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct ExecutedRounds {
    acceptance: crate::store::RunAcceptance,
    acquired_run: crate::domain::Run,
    experiment: FrozenExperiment,
    experiment_artifact: Artifact,
    evidence_case_id: String,
    rounds: Vec<AcquiredRound>,
    capture: Finalized,
    accounting: AccountingObservation,
    verification: VerificationMaterial,
    retest: Option<ExecutedRetest>,
    /// The inputs each round adds to its record: one per send of the run's
    /// dispatch table, a resource's setup steps included (M3.7).
    inputs_per_round: u64,
    _trusted_acquisition: TrustedAcquisition,
}

/// What a retest asks of the live acquisition (plan 6.8). The retest never
/// names a target: every round runs against the operator-bound origin, and
/// a paired baseline against the operator's paired origin.
#[derive(Clone, Debug)]
pub struct RetestRun {
    pub mode: RetestMode,
    pub baseline_record: crate::ids::VerificationId,
    pub baseline_digest: Sha256Digest,
    /// Rounds on each read route of the build under test.
    pub rounds_per_route: u64,
    /// The fewest rounds the plan needs on the build under test.
    pub required_rounds: u64,
    /// Rounds on the vulnerable build, in paired mode only.
    pub paired: Option<PairedRun>,
    /// The baseline's profile. A retest runs, and its record is published,
    /// under the profile its baseline declared (F-46).
    pub profile: crate::wire::Profile,
    /// What an intermittent baseline's sampling plan rests on; `None` for a
    /// controlled baseline.
    pub intermittent: Option<IntermittentBasis>,
}

/// The facts of an intermittent baseline that the retest's record states its
/// miss probability from (plan 6.8, F-46).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IntermittentBasis {
    pub baseline_true: u64,
    pub baseline_rounds: u64,
    /// The one-sided 95% lower bound of the baseline's rate.
    pub rate_lower_bound: f64,
    pub miss_threshold: f64,
    /// The rounds the plan asked for on the build under test.
    pub planned_rounds: u64,
}

/// The paired baseline: where the vulnerable build answers and how many
/// rounds it is asked.
#[derive(Clone, Debug)]
pub struct PairedRun {
    pub origin: TargetOrigin,
    pub rounds: u64,
}

/// The most input Artifact revisions the pinned Investigation accepts for one
/// derivation ("Name 1–64 exact input Artifact revisions"). A verification
/// record is one derivation over every artifact it cites.
pub const INVESTIGATION_MAX_INPUTS: u64 = 64;

/// The inputs a record cites whatever its round count: the frozen
/// experiment, the instrument's edit-surface observations at start and end,
/// and the run's accounting readings. A reading Investigation retains under
/// an artifact another one already has counts once, so a record may cite
/// fewer.
pub const RECORD_FIXED_INPUTS: u64 = 1 + 2 + crate::teapot::accounting::MAX_RUN_READINGS;

/// How many rounds one record of an oracle can cite (plan §5.3). Plan,
/// admission and a retest's fit all use this one bound, so a run that one
/// record could not cite is refused before it sends anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RecordRoundLimit {
    /// The most rounds one record can cite.
    pub max_rounds: u64,
    /// The inputs each round adds: one original per dispatched action.
    pub inputs_per_round: u64,
    /// The inputs every record cites.
    pub fixed_inputs: u64,
    /// The pinned Investigation's per-record input limit.
    pub max_inputs: u64,
}

impl RecordRoundLimit {
    /// The limit for a registered oracle identity; `None` for an oracle the
    /// compiled registry does not run.
    pub fn for_oracle(oracle: &crate::wire::VersionedDigest) -> Option<Self> {
        let inputs_per_round = crate::operations::Recipe::for_oracle(oracle)
            .ok()?
            .inputs_per_round();
        Some(Self::from_counts(inputs_per_round, RECORD_FIXED_INPUTS))
    }

    /// The limit for the run an experiment resolves to against its
    /// engagement: a resource's setup steps (M3.7) add their sends to each
    /// round. An experiment the registry does not resolve takes its
    /// oracle's limit; the run is refused before it sends anything.
    pub fn for_experiment(
        experiment: &FrozenExperiment,
        manifest: &ManifestRevision,
    ) -> Option<Self> {
        match RegisteredOperations::resolve(experiment, manifest) {
            Ok(operations) => Some(Self::for_inputs(operations.inputs_per_round())),
            Err(_) => Self::for_oracle(&experiment.oracle),
        }
    }

    /// The limit for a planned run: one input per send of its dispatch table.
    pub fn for_plan(plan: &crate::preflight::RegisteredExecutionPlan) -> Self {
        Self::for_inputs(
            plan.dispatches
                .iter()
                .map(|dispatch| dispatch.actions + dispatch.confirm_reads)
                .sum(),
        )
    }

    pub(crate) fn for_inputs(inputs_per_round: u64) -> Self {
        Self::from_counts(inputs_per_round, RECORD_FIXED_INPUTS)
    }

    fn from_counts(inputs_per_round: u64, fixed_inputs: u64) -> Self {
        Self {
            max_rounds: INVESTIGATION_MAX_INPUTS.saturating_sub(fixed_inputs)
                / inputs_per_round.max(1),
            inputs_per_round,
            fixed_inputs,
            max_inputs: INVESTIGATION_MAX_INPUTS,
        }
    }

    /// Whether one record can cite `rounds` rounds.
    pub fn admits(&self, rounds: u64) -> bool {
        rounds <= self.max_rounds
    }
}

impl RetestRun {
    /// This run, fitted to what one record can cite (`max_rounds`, from
    /// [`RecordRoundLimit`]). The candidate rounds the plan needs are spread
    /// over the primary route and its alternates, so their total still
    /// reaches the plan's count; a paired baseline that does not fit is cut
    /// to a single round. `None` when no fit exists.
    pub fn fit(&self, alternate_routes: u64, max_rounds: u64) -> Option<Self> {
        let routes = alternate_routes.checked_add(1)?;
        let mut fitted = self.clone();
        fitted.rounds_per_route = self.rounds_per_route.div_ceil(routes).max(1);
        if fitted.total_rounds(alternate_routes)? > max_rounds
            && let Some(paired) = &mut fitted.paired
        {
            paired.rounds = 1;
        }
        (fitted.total_rounds(alternate_routes)? <= max_rounds).then_some(fitted)
    }

    /// Every round the run executes: the paired baseline, then the build
    /// under test through its primary route and each alternate.
    pub fn total_rounds(&self, alternate_routes: u64) -> Option<u64> {
        self.rounds_per_route
            .checked_mul(alternate_routes.checked_add(1)?)?
            .checked_add(self.paired.as_ref().map_or(0, |paired| paired.rounds))
    }
}

/// The retest facts a sealed acquisition carries into its record.
#[derive(Clone, Debug)]
pub struct ExecutedRetest {
    pub run: RetestRun,
    /// The phase of each round, in round order.
    pub phases: Vec<RoundPhase>,
    pub paired_target: Option<Target>,
}

/// How many read routes besides the primary one the registry declares for
/// the experiment's resource.
pub fn alternate_read_routes(
    experiment: &FrozenExperiment,
    manifest: &ManifestRevision,
) -> Result<u64, ErrorCode> {
    RegisteredOperations::resolve(experiment, manifest)
        .and_then(|operations| Ok(operations.property()?.alternates.len() as u64))
        .map_err(|_| ErrorCode::OracleUnavailable)
}

/// Whether the read route the experiment's run reads through names an actor
/// value (bn-3msb), so its held reproduction says whose container the
/// replay URL holds.
pub fn read_route_names_actor(experiment: &FrozenExperiment, manifest: &ManifestRevision) -> bool {
    RegisteredOperations::resolve(experiment, manifest).is_ok_and(|operations| {
        operations
            .property()
            .is_ok_and(|property| operator_registry::names_actor(&property.read_path))
    })
}

/// An unconstructible marker proving [`ExecutedRounds`] came from the live,
/// compiled acquisition path rather than caller-supplied observations.
#[derive(Debug)]
struct TrustedAcquisition;

#[cfg(test)]
pub(crate) struct ExecutedRoundsFixture {
    pub acceptance: crate::store::RunAcceptance,
    pub experiment: FrozenExperiment,
    pub experiment_artifact: Artifact,
    pub rounds: Vec<AcquiredRound>,
    pub capture: Finalized,
    pub accounting: crate::wire::AccountingV1,
    pub evidence_case_id: String,
    pub verification: VerificationMaterial,
}

/// Redacted passive observation and its original in this run's capture.
#[derive(Debug)]
pub struct RetainedInstrumentObservation {
    pub observation: InstrumentObservation,
    pub artifact: Artifact,
}

/// Non-verdict context established by the sealed live acquisition.
#[derive(Debug)]
pub struct VerificationMaterial {
    pub start: RetainedInstrumentObservation,
    pub end: RetainedInstrumentObservation,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub verifier: Verifier,
    pub target: Target,
    /// Target selector admitted by the operator. It is not a deployment marker.
    pub target_version: VersionRef,
    pub custody: Custody,
    pub target_isolation: TargetIsolation,
    pub environment_kind: EnvironmentKind,
    pub enforcement: Enforcement,
    /// The binding's operator-entries digest when operator entries extended the compiled
    /// table for this run; `None` for built-in entries.
    pub operator_registry_digest: Option<Sha256Digest>,
}

impl ExecutedRounds {
    #[cfg(test)]
    pub(crate) fn verification_fixture(fixture: ExecutedRoundsFixture) -> Self {
        let ExecutedRoundsFixture {
            acceptance,
            experiment,
            experiment_artifact,
            rounds,
            capture,
            accounting,
            evidence_case_id,
            verification,
        } = fixture;
        let acquired_run = acceptance.run.clone();
        let inputs_per_round = Recipe::for_oracle(&experiment.oracle)
            .map_or(1, crate::operations::Recipe::inputs_per_round);
        Self {
            acceptance,
            accounting: AccountingObservation::verification_fixture(&acquired_run, accounting),
            acquired_run,
            experiment,
            experiment_artifact,
            evidence_case_id,
            rounds,
            capture,
            verification,
            retest: None,
            inputs_per_round,
            _trusted_acquisition: TrustedAcquisition,
        }
    }

    /// The inputs each round adds to its record (see [`RecordRoundLimit`]).
    pub(crate) fn inputs_per_round(&self) -> u64 {
        self.inputs_per_round
    }

    /// The retest this acquisition ran, if it was one.
    pub fn retest(&self) -> Option<&ExecutedRetest> {
        self.retest.as_ref()
    }

    /// The durable run every acquired flow is bound to.
    pub fn run(&self) -> &RunId {
        &self.acquired_run.id
    }

    /// Engagement identity accepted in the same durable run declaration.
    pub fn engagement(&self) -> &crate::ids::EngagementId {
        &self.acquired_run.engagement
    }

    /// The retained, compiled experiment that produced every request.
    pub fn experiment(&self) -> &FrozenExperiment {
        &self.experiment
    }

    /// Digest of the exact canonical experiment bytes accepted for the run.
    pub fn experiment_digest(&self) -> &Sha256Digest {
        &self.acquired_run.experiment_digest
    }

    /// Investigation artifact retaining those exact experiment bytes.
    pub fn experiment_artifact(&self) -> &Artifact {
        &self.experiment_artifact
    }

    pub(crate) fn evidence_case_id(&self) -> &str {
        &self.evidence_case_id
    }

    /// Typed observations acquired by the compiled recipe in this run.
    pub fn rounds(&self) -> &[AcquiredRound] {
        &self.rounds
    }

    /// The complete Investigation capture that retained the flow originals.
    pub fn capture(&self) -> &Finalized {
        &self.capture
    }

    /// Accounting observed around exactly this acquisition window.
    pub fn accounting(&self) -> &AccountingObservation {
        &self.accounting
    }

    /// Passive observations, runtime identity and record qualification for
    /// the exact acquisition window.
    pub fn verification(&self) -> &VerificationMaterial {
        &self.verification
    }

    /// Run-wide cleanup summary recovered after per-object originals were
    /// linked to their exact durable steps.
    pub fn cleanup(&self) -> Cleanup {
        self.acquired_run.cleanup
    }

    /// Original request acceptance and the exact durable acquisition snapshot
    /// that publication must compare before settling this run.
    pub fn settlement(&self) -> (&crate::store::RunAcceptance, &crate::domain::Run) {
        (&self.acceptance, &self.acquired_run)
    }
}

/// An acquisition that could not produce a sealed execution. The selectors
/// locate durable state even when the capture or the instrument failed.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct ExecutionFailure {
    #[source]
    pub error: Box<RoundError>,
    pub recovery: RunRecovery,
    pub capture_handle: Option<CaptureHandle>,
    pub effects: Effect,
}

impl ExecutionFailure {
    pub fn code(&self) -> ErrorCode {
        if self.effects == Effect::Unknown {
            ErrorCode::EffectUnknown
        } else {
            self.error.code()
        }
    }

    pub fn result(&self) -> OracleResult {
        match self.code() {
            ErrorCode::IdentityUnestablished | ErrorCode::EvidenceIncomplete => {
                OracleResult::Invalid
            }
            _ => OracleResult::Error,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RoundError {
    #[error("the frozen experiment is not executable by the compiled operation registry")]
    Registry,
    #[error("the target origin is not an absolute HTTP origin")]
    InvalidOrigin,
    #[error("the number of rounds must be positive")]
    InvalidRounds,
    #[error("the execution did not match the exact admitted compiled dispatch plan")]
    AdmissionMismatch,
    #[error("isolated custody is not established for this verifier")]
    CustodyUnavailable,
    #[error("the running verifier executable could not be identified")]
    VerifierUnavailable(#[source] std::io::Error),
    #[error("the bound instrument identity changed during acquisition")]
    InstrumentChanged,
    #[error("the wall clock moved backward during acquisition")]
    ClockDiscontinuity,
    #[error("the run has a durable step with unknown effects")]
    EffectsUnknown,
    #[error(transparent)]
    EndGate(Box<GateRefusal>),
    /// The run's own sends, or its start and end observations, show an edit
    /// the gate refuses that only appears during the run (bn-22su).
    #[error("the instrument edited the run ({0:?})")]
    InstrumentEdit(GateRefusalReason),
    #[error("the operating system could not mint a canary")]
    Random,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Instrument(#[from] InvocationError),
    #[error(transparent)]
    Passive(#[from] PassiveError),
    #[error(transparent)]
    Accounting(Box<AccountingFailure>),
    #[error("the instrument reported a retained flow at or below the pre-send floor")]
    FlowBeforeFloor,
    #[error("the instrument reported one retained flow more than once in a step")]
    DuplicateFlow,
    #[error("the exact flow read-back did not match the registered request")]
    ReadbackMismatch,
    #[error("the plant response did not establish a new object identity")]
    ObjectNotEstablished,
    #[error("the target answered the plant with HTTP {0}, so no object was created")]
    PlantRefused(u16),
    /// The owner's identity probe named a subject in an earlier round and
    /// names none now: the target ended the owner's session during the run
    /// (the development fixture's expiring reports end it on the owner's own
    /// read). No plant is sent under a session that cannot create (bn-2w4w).
    #[error(
        "the owner's session ended during the run: its identity probe named no subject, so no further object was planted"
    )]
    OwnerSessionEnded,
    #[error("an identity response did not contain the registered subject")]
    IdentityNotEstablished,
    #[error("the evidence capture did not publish every attached original")]
    CaptureMismatch,
    #[error("an internal acquisition value did not fit the frozen wire shape")]
    Wire,
    /// An outbound-fetch run has no bound collector: nothing is sent.
    #[error("no out-of-band collector is bound for this outbound-fetch run, so nothing was sent")]
    CollectorUnavailable,
    /// The bound collector failed during the run.
    #[error("the out-of-band collector failed during the run")]
    Collector(#[from] CollectorError),
    /// The recipe has no retest yet.
    #[error("this oracle's recipe has no retest")]
    RetestUnsupported,
}

impl From<RegistryError> for RoundError {
    fn from(_: RegistryError) -> Self {
        Self::Registry
    }
}

/// Longest [`RoundError::cause`] path, in identifier segments.
const MAX_CAUSE_SEGMENTS: usize = 4;

impl RoundError {
    /// The variant path that names this failure's cause, such as
    /// `Evidence.BackendTimeout` or `Store.Busy`: the enum variants from the
    /// outermost error inward, and nothing else. It never carries a payload
    /// value (a status code, a message, stderr, a request), so it is safe to
    /// store in the run record and to print in a response (bn-1hxx).
    pub fn cause(&self) -> String {
        cause_path(&format!("{self:?}"))
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidOrigin | Self::InvalidRounds => ErrorCode::UsageError,
            Self::Registry
            | Self::AdmissionMismatch
            | Self::InstrumentChanged
            | Self::ReadbackMismatch
            | Self::CaptureMismatch
            | Self::Wire => ErrorCode::IntegrityFailure,
            Self::Store(error) => error.error_code(),
            Self::Instrument(error) => error.code(),
            Self::CustodyUnavailable => ErrorCode::CustodyUnavailable,
            Self::EffectsUnknown => ErrorCode::EffectUnknown,
            Self::EndGate(error) => error.code(),
            Self::InstrumentEdit(_) => ErrorCode::InstrumentEditsActive,
            Self::Accounting(error) => error.error().code(),
            Self::CollectorUnavailable => ErrorCode::CapabilityUnavailable,
            Self::RetestUnsupported => ErrorCode::OracleUnavailable,
            Self::PlantRefused(_)
            | Self::Collector(_)
            | Self::Passive(_)
            | Self::Random
            | Self::VerifierUnavailable(_)
            | Self::ClockDiscontinuity => ErrorCode::DependencyUnavailable,
            Self::Evidence(error) => error.code(),
            Self::FlowBeforeFloor | Self::DuplicateFlow => ErrorCode::EvidenceIncomplete,
            Self::ObjectNotEstablished | Self::IdentityNotEstablished | Self::OwnerSessionEnded => {
                ErrorCode::IdentityUnestablished
            }
        }
    }
}

/// Read the variant path from an error's derived `Debug` text. A segment is
/// an identifier that starts with an uppercase ASCII letter; the walk enters
/// a tuple variant's first field and stops at anything else (a struct body,
/// a number, a quoted string), so no field value is ever copied.
fn cause_path(debug: &str) -> String {
    let mut segments = Vec::new();
    let mut rest = debug;
    while segments.len() < MAX_CAUSE_SEGMENTS {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let segment = &rest[..end];
        if !segment.starts_with(|c: char| c.is_ascii_uppercase()) {
            break;
        }
        segments.push(segment);
        match rest[end..].strip_prefix('(') {
            Some(inner) => rest = inner,
            None => break,
        }
    }
    segments.join(".")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOrigin(WireText);

impl serde::Serialize for TargetOrigin {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> serde::Deserialize<'de> for TargetOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

impl TargetOrigin {
    pub fn parse(value: &str) -> Result<Self, RoundError> {
        let authority = value
            .strip_prefix("http://")
            .or_else(|| value.strip_prefix("https://"))
            .ok_or(RoundError::InvalidOrigin)?;
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) || value.ends_with('.')
        {
            return Err(RoundError::InvalidOrigin);
        }
        Ok(Self(
            value
                .to_owned()
                .try_into()
                .map_err(|_| RoundError::InvalidOrigin)?,
        ))
    }

    /// Exact already-validated origin used by the compiled request recipe.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn join(&self, path: &str) -> Result<WireText, RoundError> {
        format!("{}{path}", self.0.as_str())
            .try_into()
            .map_err(|_| RoundError::Wire)
    }
}

pub(crate) trait Entropy {
    fn fill(&mut self, bytes: &mut [u8; 16]) -> Result<(), RoundError>;
}

pub(crate) struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8; 16]) -> Result<(), RoundError> {
        rustix::rand::getrandom(bytes.as_mut_slice(), rustix::rand::GetRandomFlags::empty())
            .map(|_| ())
            .map_err(|_| RoundError::Random)
    }
}

pub(crate) struct CanaryMint<E> {
    entropy: E,
    seen: HashSet<Canary>,
}

impl<E: Entropy> CanaryMint<E> {
    pub(crate) fn new(entropy: E) -> Self {
        Self {
            entropy,
            seen: HashSet::new(),
        }
    }

    pub(crate) fn mint(&mut self) -> Result<Canary, RoundError> {
        loop {
            let mut bytes = [0_u8; 16];
            self.entropy.fill(&mut bytes)?;
            let mut text = String::with_capacity(32);
            for byte in bytes {
                use std::fmt::Write as _;
                write!(&mut text, "{byte:02x}").expect("writing to a String cannot fail");
            }
            let canary = Canary::parse(&text).map_err(|_| RoundError::Wire)?;
            if self.seen.insert(canary.clone()) {
                return Ok(canary);
            }
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct RequestIntent<'a> {
    registry: &'static str,
    registry_digest: &'a Sha256Digest,
    round: u64,
    flow: &'static str,
    actions: &'a [RequestAction],
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct RequestAction {
    kind: &'static str,
    method: Method,
    url: String,
    session: String,
    headers: Vec<String>,
    body: Option<String>,
    #[serde(skip)]
    cleanup_object: Option<CleanupObjectRole>,
    /// A removal's confirming read: the owner `GET` of the object's read
    /// route, sent only when the removal is answered with a 2xx other than
    /// `204` (bn-3e9a). Its own request is bound when it is sent.
    #[serde(skip)]
    confirm: Option<String>,
    /// This action is a removal's confirming read.
    #[serde(skip)]
    confirming: bool,
    /// A plant step's setup step or the create that follows them (M3.7):
    /// planned with `{setup.NAME}` as written, so the step intent names the
    /// registered templates, and sent with the values earlier steps bound
    /// put in. Each send is still bound to its own exact request.
    #[serde(skip)]
    setup: Option<Box<SetupLink>>,
}

/// How a planned setup or create action is completed at send time.
#[derive(Clone, Debug)]
pub(crate) struct SetupLink {
    origin: TargetOrigin,
    kind: SetupKind,
}

#[derive(Clone, Debug)]
enum SetupKind {
    /// Setup step `index` (from 1): its response binds the values later
    /// steps and the create name.
    Step {
        index: usize,
        step: operator_registry::SetupShape,
    },
    /// The create, sent only once every setup step bound its values.
    Create {
        shape: Box<operator_registry::Shape>,
        collection: String,
        canaries: Vec<PlantedCanary>,
    },
}

impl SetupLink {
    /// The action as sent: the planned one with the bound values put in.
    /// `None` when a value it names was not bound.
    fn resolve(
        &self,
        planned: &RequestAction,
        values: &BTreeMap<String, String>,
    ) -> Option<RequestAction> {
        let session = planned.session().ok()?;
        let mut action = match &self.kind {
            SetupKind::Step { step, .. } => {
                setup_request(&step.with_values(values)?, &self.origin, session).ok()?
            }
            SetupKind::Create {
                shape,
                collection,
                canaries,
            } => {
                let url = self
                    .origin
                    .join(&operator_registry::put_setup(collection, values)?)
                    .ok()?;
                plant_action(&shape.with_setup(values)?, url, session, canaries).ok()?
            }
        };
        action.setup = None;
        Some(action)
    }

    fn step(&self) -> Option<(usize, &operator_registry::SetupShape)> {
        match &self.kind {
            SetupKind::Step { index, step } => Some((*index, step)),
            SetupKind::Create { .. } => None,
        }
    }
}

/// The request of one setup step: a `GET` sends no body; any other method
/// sends its declared body.
fn setup_request(
    step: &operator_registry::SetupShape,
    origin: &TargetOrigin,
    session: SessionName,
) -> Result<RequestAction, RoundError> {
    let url = origin.join(&step.path)?;
    if step.method == Method::Get {
        return Ok(RequestAction::send(Method::Get, url, session));
    }
    RequestAction::shaped(step.method, url, session, step.body, &step.extra)
}

/// Whether a flow label is a plant step's setup flow (`P.setup.N.ROLE`):
/// evidence of the step, never the plant's own observation.
pub(crate) fn is_setup_label(step: &str) -> bool {
    step.split('.').nth(1) == Some("setup")
}

/// The values a setup step's answer binds: an observed `2xx` whose complete
/// terminal body is strict JSON naming every value. `None` otherwise.
fn setup_binding(
    step: &operator_registry::SetupShape,
    effect: Effect,
    status: Option<u16>,
    body: Option<&[u8]>,
) -> Option<BTreeMap<String, String>> {
    if effect != Effect::Observed || !status.is_some_and(|status| (200..300).contains(&status)) {
        return None;
    }
    if step.bind.is_empty() {
        return Some(BTreeMap::new());
    }
    let document = crate::wire::from_slice::<serde_json::Value>(body?).ok()?;
    step.bound(&document)
}

/// Exact effectful action retained inside Investigation for refusal recovery.
/// Unlike `RequestAction`, this is an owned, strict wire shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefusalTarget {
    kind: String,
    method: Method,
    url: WireText,
    session: SessionName,
    headers: Vec<String>,
    body: Option<String>,
}

impl canonical::sealed::Sealed for RefusalTarget {}

impl RefusalTarget {
    fn from_action(action: &RequestAction) -> Result<Self, RoundError> {
        let target = Self {
            kind: action.kind.to_owned(),
            method: action.method,
            url: action.url()?,
            session: action.session()?,
            headers: action.headers.clone(),
            body: action.body.clone(),
        };
        if canonical::to_vec(&target).map_err(|_| RoundError::Wire)?
            != canonical::to_vec(action).map_err(|_| RoundError::Wire)?
        {
            return Err(RoundError::Wire);
        }
        Ok(target)
    }

    fn valid(&self) -> bool {
        self.kind == "send"
    }

    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self {
            kind: "send".to_owned(),
            method: Method::Get,
            url: "https://example.invalid/app/api/me".parse().unwrap(),
            session: "fixture".parse().unwrap(),
            headers: Vec::new(),
            body: None,
        }
    }
}

impl canonical::sealed::Sealed for RequestAction {}

impl RequestAction {
    pub(crate) fn send(method: Method, url: WireText, session: SessionName) -> Self {
        Self {
            kind: "send",
            method,
            url: url.as_str().to_owned(),
            session: session.as_str().to_owned(),
            headers: Vec::new(),
            body: None,
            cleanup_object: None,
            confirm: None,
            confirming: false,
            setup: None,
        }
    }

    fn cleanup(
        url: WireText,
        session: SessionName,
        object: CleanupObjectRole,
        confirm: WireText,
    ) -> Self {
        let mut action = Self::send(Method::Delete, url, session);
        action.cleanup_object = Some(object);
        action.confirm = Some(confirm.as_str().to_owned());
        action
    }

    /// The confirming read of this removal: the same owner session and
    /// object, `GET` of the object's read route.
    fn confirmation(&self) -> Option<Self> {
        let url = self.confirm.as_ref()?;
        Some(Self {
            kind: "send",
            method: Method::Get,
            url: url.clone(),
            session: self.session.clone(),
            headers: Vec::new(),
            body: None,
            cleanup_object: self.cleanup_object,
            confirm: None,
            confirming: true,
            setup: None,
        })
    }

    pub(crate) fn plant(
        url: WireText,
        session: SessionName,
        canaries: &[PlantedCanary],
    ) -> Result<Self, RoundError> {
        Self::fields(Method::Post, url, session, canaries)
    }

    /// The registered field write: `PATCH` of the object with one JSON member
    /// per registered field.
    pub(crate) fn write(
        url: WireText,
        session: SessionName,
        canaries: &[PlantedCanary],
    ) -> Result<Self, RoundError> {
        Self::fields(Method::Patch, url, session, canaries)
    }

    /// A create or write whose method, body encoding, constants and body
    /// locations come from an operator entry. `pairs` are body location and
    /// value, constants included.
    pub(crate) fn shaped(
        method: Method,
        url: WireText,
        session: SessionName,
        body: operator_registry::Body,
        pairs: &[(String, String)],
    ) -> Result<Self, RoundError> {
        let mut pairs = pairs.to_vec();
        pairs.sort();
        let encoded = operator_registry::encode_body(body, &pairs).ok_or(RoundError::Wire)?;
        Ok(Self {
            kind: "send",
            method,
            url: url.as_str().to_owned(),
            session: session.as_str().to_owned(),
            headers: vec![format!("Content-Type: {}", body.content_type())],
            body: Some(encoded),
            cleanup_object: None,
            confirm: None,
            confirming: false,
            setup: None,
        })
    }

    fn fields(
        method: Method,
        url: WireText,
        session: SessionName,
        canaries: &[PlantedCanary],
    ) -> Result<Self, RoundError> {
        let body = canaries
            .iter()
            .map(|planted| (planted.field.as_str(), planted.canary.as_str()))
            .collect::<BTreeMap<_, _>>();
        Ok(Self {
            kind: "send",
            method,
            url: url.as_str().to_owned(),
            session: session.as_str().to_owned(),
            headers: vec!["Content-Type: application/json".to_owned()],
            body: Some(serde_json::to_string(&body).map_err(|_| RoundError::Wire)?),
            cleanup_object: None,
            confirm: None,
            confirming: false,
            setup: None,
        })
    }

    pub(crate) fn method(&self) -> Method {
        self.method
    }

    /// This planned action as it is sent: a setup step or create (M3.7)
    /// with the values earlier steps bound put in, any other action as is.
    /// `None` when it names a value that was not bound.
    pub(crate) fn sent_with(&self, bound: &BTreeMap<String, String>) -> Option<Self> {
        match &self.setup {
            Some(link) => link.resolve(self, bound),
            None => Some(self.clone()),
        }
    }

    /// For a setup step, the values its answer binds: `Some(None)` when it
    /// binds none and the plant step stops there. `None` for any other
    /// action. `body` is the complete response body, when there is one.
    pub(crate) fn setup_answer(
        &self,
        effect: Effect,
        status: Option<u16>,
        body: Option<&[u8]>,
    ) -> Option<Option<BTreeMap<String, String>>> {
        let (_, step) = self.setup.as_ref()?.step()?;
        Some(setup_binding(step, effect, status, body))
    }

    pub(crate) fn url(&self) -> Result<WireText, RoundError> {
        self.url.clone().try_into().map_err(|_| RoundError::Wire)
    }

    #[cfg(test)]
    pub(crate) fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }

    pub(crate) fn session(&self) -> Result<SessionName, RoundError> {
        self.session.parse().map_err(|_| RoundError::Wire)
    }
}

#[derive(Debug)]
pub(crate) struct DispatchReceipt {
    pub(crate) dispatch: DispatchEvidence,
    pub(crate) flows: Vec<StepFlow>,
    pub(crate) status: Option<u16>,
    /// Teapot's session CSRF tracking edited this send (bn-22su).
    pub(crate) csrf_edited: bool,
}

#[derive(Clone, Debug)]
struct StepDispatchBinding {
    run_id: RunId,
    request_key: RequestKey,
    step_number: u64,
    step: WireText,
    request_digest: Sha256Digest,
}

#[derive(Serialize)]
struct SendReferenceMaterial<'a> {
    schema: &'static str,
    run_id: &'a RunId,
    request_key: &'a RequestKey,
    step_number: u64,
    step: &'a WireText,
    request_digest: &'a Sha256Digest,
    action_index: u64,
    instrument_digest: &'a Sha256Digest,
    target_digest: &'a Sha256Digest,
}

impl canonical::sealed::Sealed for SendReferenceMaterial<'_> {}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pre_dispatch_reference(
    run_id: &RunId,
    request_key: &RequestKey,
    step_number: u64,
    step: &WireText,
    request_digest: &Sha256Digest,
    action_index: u64,
    instrument_digest: &Sha256Digest,
    target_digest: &Sha256Digest,
) -> Result<WireText, RoundError> {
    let material = SendReferenceMaterial {
        schema: "scourge.send-reference.v1",
        run_id,
        request_key,
        step_number,
        step,
        request_digest,
        action_index,
        instrument_digest,
        target_digest,
    };
    format!(
        "scourge:{}",
        Sha256Digest::of(&canonical::to_vec(&material).map_err(|_| RoundError::Wire)?).as_str()
    )
    .try_into()
    .map_err(|_| RoundError::Wire)
}

#[derive(Serialize)]
struct RefusalReceiptMaterial<'a> {
    schema: &'static str,
    reference: &'a WireText,
    run_id: &'a RunId,
    request_key: &'a RequestKey,
    step_number: u64,
    step: &'a WireText,
    request_digest: &'a Sha256Digest,
    action_index: u64,
    argv_digest: &'a Sha256Digest,
    instrument_digest: &'a Sha256Digest,
    target_digest: &'a Sha256Digest,
    lookup_digest: &'a Sha256Digest,
    source_commit: &'a GitCommit,
    binary_digest: &'a Sha256Digest,
    engine_instance: &'a WireText,
    project_id: &'a WireText,
    reason: &'a WireText,
    start_observation_digest: &'a Sha256Digest,
    end_observation_digest: &'a Sha256Digest,
}

impl canonical::sealed::Sealed for RefusalReceiptMaterial<'_> {}

/// Private, production-adapter-issued proof that one exact action was refused
/// before admission. Store recovery revalidates every binding before using it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreDispatchRefusal {
    pub(crate) receipt_digest: Sha256Digest,
    pub(crate) reference: WireText,
    pub(crate) run_id: RunId,
    pub(crate) request_key: RequestKey,
    pub(crate) step_number: u64,
    pub(crate) step: WireText,
    pub(crate) request_digest: Sha256Digest,
    pub(crate) action_index: u64,
    pub(crate) argv_digest: Sha256Digest,
    pub(crate) instrument_digest: Sha256Digest,
    pub(crate) target_digest: Sha256Digest,
    pub(crate) lookup_digest: Sha256Digest,
    pub(crate) source_commit: GitCommit,
    pub(crate) binary_digest: Sha256Digest,
    pub(crate) engine_instance: WireText,
    pub(crate) project_id: WireText,
    pub(crate) reason: WireText,
    pub(crate) lookup_original: Vec<u8>,
    pub(crate) target: RefusalTarget,
    pub(crate) start_observation_digest: Option<Sha256Digest>,
    pub(crate) end_observation_digest: Option<Sha256Digest>,
    pub(crate) authority_original: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreDispatchRefusalAuthority {
    schema: String,
    receipt_digest: Sha256Digest,
    reference: WireText,
    run_id: RunId,
    request_key: RequestKey,
    step_number: u64,
    step: WireText,
    request_digest: Sha256Digest,
    action_index: u64,
    target: RefusalTarget,
    lookup_base64: String,
    start_observation_digest: Sha256Digest,
    end_observation_digest: Sha256Digest,
}

impl canonical::sealed::Sealed for PreDispatchRefusalAuthority {}

impl PreDispatchRefusal {
    fn reference_material(&self) -> SendReferenceMaterial<'_> {
        SendReferenceMaterial {
            schema: "scourge.send-reference.v1",
            run_id: &self.run_id,
            request_key: &self.request_key,
            step_number: self.step_number,
            step: &self.step,
            request_digest: &self.request_digest,
            action_index: self.action_index,
            instrument_digest: &self.instrument_digest,
            target_digest: &self.target_digest,
        }
    }

    fn material(&self) -> RefusalReceiptMaterial<'_> {
        RefusalReceiptMaterial {
            schema: "scourge.pre-dispatch-refusal.v1",
            reference: &self.reference,
            run_id: &self.run_id,
            request_key: &self.request_key,
            step_number: self.step_number,
            step: &self.step,
            request_digest: &self.request_digest,
            action_index: self.action_index,
            argv_digest: &self.argv_digest,
            instrument_digest: &self.instrument_digest,
            target_digest: &self.target_digest,
            lookup_digest: &self.lookup_digest,
            source_commit: &self.source_commit,
            binary_digest: &self.binary_digest,
            engine_instance: &self.engine_instance,
            project_id: &self.project_id,
            reason: &self.reason,
            start_observation_digest: self
                .start_observation_digest
                .as_ref()
                .expect("authorized refusal has a start observation"),
            end_observation_digest: self
                .end_observation_digest
                .as_ref()
                .expect("authorized refusal has an end observation"),
        }
    }

    fn authorize(
        &mut self,
        start_observation_digest: Sha256Digest,
        end_observation_digest: Sha256Digest,
    ) -> Result<(), RoundError> {
        self.start_observation_digest = Some(start_observation_digest.clone());
        self.end_observation_digest = Some(end_observation_digest.clone());
        self.receipt_digest =
            Sha256Digest::of(&canonical::to_vec(&self.material()).map_err(|_| RoundError::Wire)?);
        self.authority_original = canonical::to_vec(&PreDispatchRefusalAuthority {
            schema: "scourge.pre-dispatch-refusal-authority.v1".to_owned(),
            receipt_digest: self.receipt_digest.clone(),
            reference: self.reference.clone(),
            run_id: self.run_id.clone(),
            request_key: self.request_key.clone(),
            step_number: self.step_number,
            step: self.step.clone(),
            request_digest: self.request_digest.clone(),
            action_index: self.action_index,
            target: self.target.clone(),
            lookup_base64: STANDARD.encode(&self.lookup_original),
            start_observation_digest,
            end_observation_digest,
        })
        .map_err(|_| RoundError::Wire)?;
        Ok(())
    }

    pub(crate) fn validates(&self) -> bool {
        let (Some(start_observation_digest), Some(end_observation_digest)) =
            (&self.start_observation_digest, &self.end_observation_digest)
        else {
            return false;
        };
        let reference_matches = canonical::to_vec(&self.reference_material()).is_ok_and(|bytes| {
            self.reference.as_str() == format!("scourge:{}", Sha256Digest::of(&bytes).as_str())
        });
        self.source_commit.as_str() == crate::teapot::REQUEST_REFERENCE_SOURCE
            && self.binary_digest.as_str() == crate::teapot::REQUEST_REFERENCE_BINARY_SHA256
            && reference_matches
            && self.action_index == 1
            && self.reason.as_str() == "out-of-scope"
            && self.target.valid()
            && canonical::to_vec(&self.target)
                .is_ok_and(|bytes| Sha256Digest::of(&bytes) == self.target_digest)
            && !self.engine_instance.as_str().is_empty()
            && !self.project_id.as_str().is_empty()
            && canonical::to_vec(&self.material())
                .is_ok_and(|bytes| Sha256Digest::of(&bytes) == self.receipt_digest)
            && Sha256Digest::of(&self.lookup_original) == self.lookup_digest
            && canonical::from_canonical_slice::<PreDispatchRefusalAuthority>(
                &self.authority_original,
            )
            .is_ok_and(|authority| {
                authority.schema == "scourge.pre-dispatch-refusal-authority.v1"
                    && authority.receipt_digest == self.receipt_digest
                    && authority.reference == self.reference
                    && authority.run_id == self.run_id
                    && authority.request_key == self.request_key
                    && authority.step_number == self.step_number
                    && authority.step == self.step
                    && authority.request_digest == self.request_digest
                    && authority.action_index == self.action_index
                    && authority.target == self.target
                    && STANDARD
                        .decode(authority.lookup_base64)
                        .is_ok_and(|lookup| lookup == self.lookup_original)
                    && &authority.start_observation_digest == start_observation_digest
                    && &authority.end_observation_digest == end_observation_digest
            })
    }

    #[cfg(test)]
    pub(crate) fn refresh_digest(&mut self) {
        if self.start_observation_digest.is_none() {
            self.start_observation_digest = Some(Sha256Digest::of(b"fixture start observation"));
        }
        if self.end_observation_digest.is_none() {
            self.end_observation_digest = Some(Sha256Digest::of(b"fixture end observation"));
        }
        self.receipt_digest = Sha256Digest::of(
            &canonical::to_vec(&self.material()).expect("fixture receipt is canonical"),
        );
        self.authority_original = canonical::to_vec(&PreDispatchRefusalAuthority {
            schema: "scourge.pre-dispatch-refusal-authority.v1".to_owned(),
            receipt_digest: self.receipt_digest.clone(),
            reference: self.reference.clone(),
            run_id: self.run_id.clone(),
            request_key: self.request_key.clone(),
            step_number: self.step_number,
            step: self.step.clone(),
            request_digest: self.request_digest.clone(),
            action_index: self.action_index,
            target: self.target.clone(),
            lookup_base64: STANDARD.encode(&self.lookup_original),
            start_observation_digest: self.start_observation_digest.clone().unwrap(),
            end_observation_digest: self.end_observation_digest.clone().unwrap(),
        })
        .expect("fixture authority is canonical");
    }

    #[cfg(test)]
    pub(crate) fn authenticated_fixture(
        run: &crate::domain::Run,
        step: &RunStep,
        teapot: &Teapot,
        instrument: &Instrument,
        start_observation_digest: Sha256Digest,
        end_observation_digest: Sha256Digest,
    ) -> Self {
        let target = RefusalTarget::fixture();
        let instrument_digest =
            Sha256Digest::of(&canonical::to_vec(instrument).expect("canonical instrument"));
        let target_digest =
            Sha256Digest::of(&canonical::to_vec(&target).expect("canonical target"));
        let reference = pre_dispatch_reference(
            &run.id,
            &run.request_key,
            step.number,
            &step.step,
            &step.request_digest,
            1,
            &instrument_digest,
            &target_digest,
        )
        .unwrap();
        let argv_digest = teapot
            .send_argv_digest(
                target.method,
                &target.url,
                &target.session,
                SendOptions::default(),
                reference.as_str(),
            )
            .unwrap();
        let lookup_original = serde_json::to_vec(&serde_json::json!({
            "lookup": {
                "ref": reference,
                "state": "refused",
                "message": "refused before it was admitted (out-of-scope): nothing was sent",
                "reason": "out-of-scope",
                "flows": [],
                "evidence": {
                    "last_recorded": "refused",
                    "recorded_at": "2026-11-26T12:00:00Z",
                    "dispatching_at": null,
                    "ended_at": "2026-11-26T12:00:00Z",
                    "units_admitted": 0,
                    "units_used": null,
                    "dial": "not-started",
                    "engine": instrument.engine_instance,
                    "engine_running": true
                },
                "accounting": {
                    "established": true,
                    "message": "nothing was charged",
                    "why": null,
                    "pass": {"id": "pass.fixture", "path": "/fixture/pass.toml", "digest": null},
                    "charges": [],
                    "units": {"charged": 0, "used": 0, "unused": 0}
                }
            },
            "advice": []
        }))
        .unwrap();
        let mut refusal = Self {
            receipt_digest: Sha256Digest::of(b"pending"),
            reference,
            run_id: run.id.clone(),
            request_key: run.request_key.clone(),
            step_number: step.number,
            step: step.step.clone(),
            request_digest: step.request_digest.clone(),
            action_index: 1,
            argv_digest,
            instrument_digest,
            target_digest,
            lookup_digest: Sha256Digest::of(&lookup_original),
            source_commit: instrument.commit.clone().unwrap(),
            binary_digest: instrument.binary_digest.clone().unwrap(),
            engine_instance: instrument.engine_instance.clone(),
            project_id: instrument.project_id.clone(),
            reason: "out-of-scope".parse().unwrap(),
            lookup_original,
            target,
            start_observation_digest: None,
            end_observation_digest: None,
            authority_original: Vec::new(),
        };
        refusal
            .authorize(start_observation_digest, end_observation_digest)
            .unwrap();
        refusal
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RetainedRefusalInstrument {
    pub(crate) identity: Instrument,
    enforcement: String,
    policy_locked: bool,
}

pub(crate) fn decode_retained_refusal_instrument(
    bytes: &[u8],
    boundary: &str,
) -> Option<RetainedRefusalInstrument> {
    let value: serde_json::Value = canonical::from_canonical_slice(bytes).ok()?;
    let top = value.as_object()?;
    if top.len() != 4
        || top.get("schema")?.as_str()? != "scourge.instrument-observation.v1"
        || top.get("boundary")?.as_str()? != boundary
        || top.get("timestamp")?.as_str()?.is_empty()
    {
        return None;
    }
    let observation = top.get("observation")?.as_object()?;
    if observation.len() != 1 {
        return None;
    }
    let admitted = observation.get("admitted")?.as_object()?;
    let keys = admitted
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    if keys
        != [
            "calls",
            "edit_surface",
            "enforcement",
            "identity",
            "policy_locked",
        ]
        .into_iter()
        .collect()
        || !admitted.get("calls")?.is_array()
        || !admitted.get("edit_surface")?.is_object()
    {
        return None;
    }
    Some(RetainedRefusalInstrument {
        identity: canonical::decode(admitted.get("identity")?.clone()).ok()?,
        enforcement: admitted.get("enforcement")?.as_str()?.to_owned(),
        policy_locked: admitted.get("policy_locked")?.as_bool()?,
    })
}

pub(crate) fn refusal_from_authority(
    bytes: &[u8],
    start: &RetainedRefusalInstrument,
    end: &RetainedRefusalInstrument,
    teapot: &Teapot,
) -> Option<PreDispatchRefusal> {
    if start != end || !runtime_matches_request_reference_instrument(teapot, &start.identity) {
        return None;
    }
    let authority: PreDispatchRefusalAuthority = canonical::from_canonical_slice(bytes).ok()?;
    if authority.schema != "scourge.pre-dispatch-refusal-authority.v1"
        || authority.action_index != 1
        || !authority.target.valid()
    {
        return None;
    }
    let lookup_original = STANDARD.decode(&authority.lookup_base64).ok()?;
    let instrument_digest = Sha256Digest::of(&canonical::to_vec(&start.identity).ok()?);
    let target_digest = Sha256Digest::of(&canonical::to_vec(&authority.target).ok()?);
    let reference = pre_dispatch_reference(
        &authority.run_id,
        &authority.request_key,
        authority.step_number,
        &authority.step,
        &authority.request_digest,
        authority.action_index,
        &instrument_digest,
        &target_digest,
    )
    .ok()?;
    if reference != authority.reference {
        return None;
    }
    let argv_digest = teapot
        .send_argv_digest(
            authority.target.method,
            &authority.target.url,
            &authority.target.session,
            SendOptions {
                headers: &authority.target.headers,
                body: authority.target.body.as_deref(),
                ..SendOptions::default()
            },
            reference.as_str(),
        )
        .ok()?;
    let lookup_digest = Sha256Digest::of(&lookup_original);
    if !crate::teapot::decode_request_lookup_receipt(
        &lookup_original,
        reference.as_str(),
        &start.identity.engine_instance,
    ) {
        return None;
    }
    let refusal = PreDispatchRefusal {
        receipt_digest: authority.receipt_digest,
        reference,
        run_id: authority.run_id,
        request_key: authority.request_key,
        step_number: authority.step_number,
        step: authority.step,
        request_digest: authority.request_digest,
        action_index: authority.action_index,
        argv_digest,
        instrument_digest,
        target_digest,
        lookup_digest,
        source_commit: start.identity.commit.clone()?,
        binary_digest: start.identity.binary_digest.clone()?,
        engine_instance: start.identity.engine_instance.clone(),
        project_id: start.identity.project_id.clone(),
        reason: "out-of-scope".parse().ok()?,
        lookup_original,
        target: authority.target,
        start_observation_digest: Some(authority.start_observation_digest),
        end_observation_digest: Some(authority.end_observation_digest),
        authority_original: bytes.to_vec(),
    };
    let expected = Sha256Digest::of(&canonical::to_vec(&refusal.material()).ok()?);
    if expected != refusal.receipt_digest || !refusal.validates() {
        return None;
    }
    Some(refusal)
}

#[derive(Clone, Debug)]
struct ActionExecution {
    reference: WireText,
    effect: Effect,
    status: Option<u16>,
    flows: Vec<AcquiredFlow>,
}

#[derive(Debug)]
struct StepExecution {
    flows: Vec<AcquiredFlow>,
    actions: Vec<ActionExecution>,
}

#[derive(Debug)]
pub(crate) struct Readback {
    pub(crate) id: u64,
    url: Option<String>,
    method: Option<String>,
    pub(crate) status: Option<u16>,
    pub(crate) response_body: Vec<u8>,
    pub(crate) response_head: Option<String>,
    pub(crate) sent_body: Option<Vec<u8>>,
    pub(crate) completeness: Completeness,
    original: Vec<u8>,
}

enum UnresolvedDispatch {
    WithoutOriginal,
    WithOriginal(Box<DispatchFailure>),
}

trait RoundIo {
    fn bind_step(&mut self, _binding: StepDispatchBinding) -> Result<(), RoundError> {
        Ok(())
    }
    fn flow_floor(&mut self) -> Result<Option<u64>, RoundError>;
    fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError>;
    fn take_pre_dispatch_refusal(&mut self) -> Option<PreDispatchRefusal> {
        None
    }
    fn take_dispatch_failure(&mut self) -> Option<UnresolvedDispatch> {
        None
    }
    fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError>;
    fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError>;
    fn after_cleanup_flow_commit(&mut self, _step: &RunStep) -> Result<(), RoundError> {
        Ok(())
    }
    fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError>;
    /// The verifier's clock, in UTC: when a flow was sent, and the bounds of
    /// a collector poll.
    fn now(&mut self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
    /// Wait out an out-of-band window before the collector is polled.
    fn wait(&mut self, duration: std::time::Duration) {
        std::thread::sleep(duration);
    }
}

struct LiveRoundIo<'a> {
    teapot: &'a Teapot,
    evidence: &'a Evidence,
    capture: Capture,
    position: u64,
    keys: Vec<String>,
    reference_instrument: Option<Instrument>,
    step_binding: Option<StepDispatchBinding>,
    action_index: u64,
    pending_refusal: Option<PreDispatchRefusal>,
    pending_dispatch_failure: Option<UnresolvedDispatch>,
}

impl LiveRoundIo<'_> {
    fn new<'a>(teapot: &'a Teapot, evidence: &'a Evidence, capture: Capture) -> LiveRoundIo<'a> {
        LiveRoundIo {
            teapot,
            evidence,
            capture,
            position: 0,
            keys: Vec::new(),
            reference_instrument: None,
            step_binding: None,
            action_index: 0,
            pending_refusal: None,
            pending_dispatch_failure: None,
        }
    }

    fn enable_request_references(&mut self, instrument: &Instrument) {
        if qualified_request_reference_instrument(instrument) {
            self.reference_instrument = Some(instrument.clone());
        }
    }
}

fn qualified_request_reference_instrument(instrument: &Instrument) -> bool {
    instrument
        .commit
        .as_ref()
        .is_some_and(|commit| commit.as_str() == crate::teapot::REQUEST_REFERENCE_SOURCE)
        && instrument
            .binary_digest
            .as_ref()
            .is_some_and(|digest| digest.as_str() == crate::teapot::REQUEST_REFERENCE_BINARY_SHA256)
}

fn runtime_matches_request_reference_instrument(teapot: &Teapot, instrument: &Instrument) -> bool {
    qualified_request_reference_instrument(instrument)
        && teapot.matches_request_reference_instrument(instrument)
}

impl RoundIo for LiveRoundIo<'_> {
    fn bind_step(&mut self, binding: StepDispatchBinding) -> Result<(), RoundError> {
        self.step_binding = Some(binding);
        self.action_index = 0;
        self.pending_refusal = None;
        self.pending_dispatch_failure = None;
        Ok(())
    }

    fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
        self.teapot.passive().highest_flow_id().map_err(Into::into)
    }

    fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
        let Some(instrument) = self.reference_instrument.as_ref() else {
            return teapot_dispatch(self.teapot, action, None);
        };
        let binding = self
            .step_binding
            .as_ref()
            .ok_or(RoundError::AdmissionMismatch)?;
        self.action_index = self.action_index.checked_add(1).ok_or(RoundError::Wire)?;
        let instrument_digest =
            Sha256Digest::of(&canonical::to_vec(instrument).map_err(|_| RoundError::Wire)?);
        let target_digest =
            Sha256Digest::of(&canonical::to_vec(action).map_err(|_| RoundError::Wire)?);
        let reference = pre_dispatch_reference(
            &binding.run_id,
            &binding.request_key,
            binding.step_number,
            &binding.step,
            &binding.request_digest,
            self.action_index,
            &instrument_digest,
            &target_digest,
        )?;
        let argv_digest = self.teapot.send_argv_digest(
            action.method(),
            &action.url()?,
            &action.session()?,
            SendOptions {
                headers: &action.headers,
                body: action.body.as_deref(),
                ..SendOptions::default()
            },
            reference.as_str(),
        )?;
        match teapot_dispatch(self.teapot, action, Some(reference.as_str())) {
            Ok(receipt) => Ok(receipt),
            Err(RoundError::Instrument(error)) => {
                let Ok(lookup) = self.teapot.lookup_request(reference.as_str()) else {
                    self.pending_dispatch_failure = Some(UnresolvedDispatch::WithoutOriginal);
                    return Err(RoundError::Instrument(error));
                };
                if !lookup.value.proves_not_sent() {
                    let original = lookup.evidence.stdout();
                    let failure = (|| {
                        DispatchFailureAuthority {
                            schema: DispatchFailureAuthority::SCHEMA.to_owned(),
                            reference,
                            run_id: binding.run_id.clone(),
                            request_key: binding.request_key.clone(),
                            step_number: binding.step_number,
                            step: binding.step.clone(),
                            request_digest: binding.request_digest.clone(),
                            action_index: self.action_index,
                            argv_digest,
                            instrument_digest,
                            target_digest,
                            lookup_digest: Sha256Digest::of(original),
                            instrument: instrument.clone(),
                            target: RefusalTarget::from_action(action)?,
                            native_state: lookup.value.state,
                            native_reason: lookup.value.reason,
                            lookup_base64: STANDARD.encode(original),
                        }
                        .encode(self.teapot)
                    })();
                    self.pending_dispatch_failure = Some(match failure {
                        Ok(failure) => UnresolvedDispatch::WithOriginal(Box::new(failure)),
                        Err(_) => UnresolvedDispatch::WithoutOriginal,
                    });
                    return Err(RoundError::Instrument(error));
                }
                let source_commit = instrument
                    .commit
                    .clone()
                    .ok_or(RoundError::AdmissionMismatch)?;
                let binary_digest = instrument
                    .binary_digest
                    .clone()
                    .ok_or(RoundError::AdmissionMismatch)?;
                let reason = lookup
                    .value
                    .reason
                    .clone()
                    .ok_or(RoundError::AdmissionMismatch)?;
                let lookup_original = lookup.evidence.stdout().to_vec();
                let lookup_digest = Sha256Digest::of(&lookup_original);
                let refusal = PreDispatchRefusal {
                    receipt_digest: Sha256Digest::of(b"pending"),
                    reference,
                    run_id: binding.run_id.clone(),
                    request_key: binding.request_key.clone(),
                    step_number: binding.step_number,
                    step: binding.step.clone(),
                    request_digest: binding.request_digest.clone(),
                    action_index: self.action_index,
                    argv_digest,
                    instrument_digest,
                    target_digest,
                    lookup_digest,
                    source_commit,
                    binary_digest,
                    engine_instance: lookup.value.engine,
                    project_id: instrument.project_id.clone(),
                    reason,
                    lookup_original,
                    target: RefusalTarget::from_action(action)?,
                    start_observation_digest: None,
                    end_observation_digest: None,
                    authority_original: Vec::new(),
                };
                self.pending_refusal = Some(refusal);
                Err(RoundError::Instrument(error))
            }
            Err(error) => Err(error),
        }
    }

    fn take_pre_dispatch_refusal(&mut self) -> Option<PreDispatchRefusal> {
        self.pending_refusal.take()
    }

    fn take_dispatch_failure(&mut self) -> Option<UnresolvedDispatch> {
        self.pending_dispatch_failure.take()
    }

    fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
        teapot_read(self.teapot, id)
    }

    fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
        self.position = self.position.checked_add(1).ok_or(RoundError::Wire)?;
        self.evidence
            .attach(&self.capture, self.position, key, bytes)?;
        self.keys.push(key.to_owned());
        Ok(())
    }

    fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
        let keys = self.keys.iter().map(String::as_str).collect::<Vec<_>>();
        self.evidence
            .finalize(
                &self.capture,
                (self.position > 0).then_some(self.position),
                completion,
                &keys,
            )
            .map_err(Into::into)
    }
}

pub(crate) fn teapot_dispatch(
    teapot: &Teapot,
    action: &RequestAction,
    reference: Option<&str>,
) -> Result<DispatchReceipt, RoundError> {
    let session = action.session()?;
    let url = action.url()?;
    let options = SendOptions {
        headers: &action.headers,
        body: action.body.as_deref(),
        ..SendOptions::default()
    };
    let observation = match reference {
        Some(reference) => {
            teapot.send_referenced(action.method(), &url, &session, options, reference)?
        }
        None => teapot.send(action.method(), &url, &session, options)?,
    };
    Ok(DispatchReceipt {
        csrf_edited: observation.value.csrf_edited,
        dispatch: observation.value.dispatch(),
        flows: observation.value.flows(),
        status: observation.value.status,
    })
}

pub(crate) fn teapot_read(teapot: &Teapot, id: u64) -> Result<Readback, RoundError> {
    let window = BodyWindow::new(0, 1024 * 1024)?;
    let observation = teapot.read_flow(id, Some(window))?;
    let retained = observation.value.retained_response();
    let sent_body = crate::verification::record::sent_body(&observation.value).map(<[u8]>::to_vec);
    Ok(Readback {
        id,
        url: observation.value.url,
        method: observation.value.method,
        status: observation.value.status,
        response_body: retained.body,
        sent_body,
        response_head: observation.value.response.rendered_head,
        completeness: retained.completeness,
        original: observation.evidence.stdout().to_vec(),
    })
}

#[derive(Debug)]
struct PendingOriginal {
    step: u64,
    flow: usize,
    key: String,
}

#[derive(Debug)]
struct PendingRefusal {
    key: String,
    refusal: PreDispatchRefusal,
}

#[derive(Default)]
struct AcquisitionState {
    steps: BTreeMap<u64, RunStep>,
    pending: Vec<PendingOriginal>,
    pending_refusals: Vec<PendingRefusal>,
    pending_dispatch_failures: Vec<DispatchFailure>,
    /// The capture keys of the out-of-band interactions' originals.
    interaction_keys: Vec<String>,
    sequence: u64,
}

/// Execute one or more complete frozen rounds after successful preflight.
/// The prepared value keeps all live and durable conflict claims held through
/// the final passive observation. `origin` is the operator-bound request
/// origin. No target request can be supplied by a caller. `observer` is the
/// operator's bound collector, which only an outbound-fetch run reads; that
/// run without one fails before it sends anything.
#[allow(clippy::too_many_arguments)]
pub fn execute_live(
    store: &mut Store,
    prepared: Prepared<LiveAdmission<'_>>,
    manifest: &ManifestRevision,
    teapot: &Teapot,
    evidence: &Evidence,
    origin: &TargetOrigin,
    observer: Option<CallbackObserver<'_>>,
) -> Result<ExecutedRounds, ExecutionFailure> {
    execute_live_as(
        store, prepared, manifest, teapot, evidence, origin, None, observer,
    )
}

/// [`execute_live`] for a retest: the same acquisition over the rounds the
/// retest plans. `retest` fixes only counts and phases; the target and every
/// request still come from the operator's binding and the compiled registry.
/// The outbound-fetch recipe has no retest yet and is refused before any send.
#[allow(clippy::too_many_arguments)]
pub fn execute_live_retest(
    store: &mut Store,
    prepared: Prepared<LiveAdmission<'_>>,
    manifest: &ManifestRevision,
    teapot: &Teapot,
    evidence: &Evidence,
    origin: &TargetOrigin,
    retest: &RetestRun,
    observer: Option<CallbackObserver<'_>>,
) -> Result<ExecutedRounds, ExecutionFailure> {
    execute_live_as(
        store,
        prepared,
        manifest,
        teapot,
        evidence,
        origin,
        Some(retest),
        observer,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_live_as(
    store: &mut Store,
    prepared: Prepared<LiveAdmission<'_>>,
    manifest: &ManifestRevision,
    teapot: &Teapot,
    evidence: &Evidence,
    origin: &TargetOrigin,
    retest: Option<&RetestRun>,
    observer: Option<CallbackObserver<'_>>,
) -> Result<ExecutedRounds, ExecutionFailure> {
    let recovery = prepared.acceptance().recovery();
    with_execution_recovery(store, recovery, |store, capture_handle| {
        execute_live_inner(
            store,
            prepared,
            manifest,
            teapot,
            evidence,
            origin,
            retest,
            observer,
            capture_handle,
        )
    })
}

fn with_execution_recovery<T>(
    store: &mut Store,
    recovery: RunRecovery,
    execute: impl FnOnce(&mut Store, &mut Option<CaptureHandle>) -> Result<T, RoundError>,
) -> Result<T, ExecutionFailure> {
    let mut capture_handle = None;
    execute(store, &mut capture_handle).map_err(|error| {
        let stored = store.recover_run(&recovery.run_id);
        let started = stored.as_ref().is_ok_and(|run| !run.steps.is_empty());
        let failure = ExecutionFailure {
            effects: stored.map_or(Effect::Unknown, |run| run.known_effects()),
            error: Box::new(error),
            recovery,
            capture_handle,
        };
        // Name the cause in the run record once the run has a step (bn-1hxx).
        // A refusal before the first step intent writes nothing, as before.
        // The failure itself is the answer; a store that cannot take this row
        // changes nothing about it, and `run show` then shows no cause.
        if started {
            let _ = store.record_acquisition_failure(
                &failure.recovery.run_id,
                &failure.error.cause(),
                failure.code(),
            );
        }
        failure
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_live_inner(
    store: &mut Store,
    prepared: Prepared<LiveAdmission<'_>>,
    manifest: &ManifestRevision,
    teapot: &Teapot,
    evidence: &Evidence,
    origin: &TargetOrigin,
    retest: Option<&RetestRun>,
    mut observer: Option<CallbackObserver<'_>>,
    capture_handle: &mut Option<CaptureHandle>,
) -> Result<ExecutedRounds, RoundError> {
    // Preflight admits isolated custody only for a qualified worker boundary
    // (INV-38); an admission that does not carry the required tier never
    // reaches a send.
    if manifest.settings().required_custody == Custody::Isolated
        && prepared.admission().custody != Custody::Isolated
    {
        return Err(RoundError::CustodyUnavailable);
    }
    if !prepared.admission().matches(teapot, evidence)
        || prepared.acceptance().lead_id.is_none()
        || prepared.acceptance().lead_revision.is_none()
    {
        return Err(RoundError::AdmissionMismatch);
    }
    check_target_binding(
        &prepared.admission().target_origin,
        &prepared.admission().target_version,
        origin,
        manifest.target_version(),
    )?;
    prepared
        .validate_live_execution(manifest, teapot)
        .map_err(|_| RoundError::AdmissionMismatch)?;
    let operations = RegisteredOperations::resolve(prepared.experiment(), manifest)?;
    if prepared.execution_plan().registry_digest != operations.registry_digest {
        return Err(RoundError::AdmissionMismatch);
    }
    // An outbound-fetch run reads the bound collector, and has no retest
    // yet: either refusal comes before the capture opens or anything is sent.
    if operations.recipe == Recipe::OutboundFetch {
        if retest.is_some() {
            return Err(RoundError::RetestUnsupported);
        }
        if observer.is_none() {
            return Err(RoundError::CollectorUnavailable);
        }
    }
    let round_count = prepared.execution_plan().round_count;
    let Some((requests_per_round, required_requests)) = operations.request_bound(round_count)
    else {
        return Err(RoundError::AdmissionMismatch);
    };
    if requests_per_round != prepared.execution_plan().requests_per_round
        || required_requests != prepared.execution_plan().required_requests
    {
        return Err(RoundError::AdmissionMismatch);
    }
    let run = prepared.acceptance().run.id.clone();
    let experiment = prepared.experiment().clone();
    let experiment_artifact = prepared.artifact().clone();
    let target_origin = prepared.admission().target_origin.clone();
    let bound_paired_origin = prepared.admission().paired_origin.clone();
    let target_version = prepared.admission().target_version.clone();
    let custody = prepared.admission().custody;
    // The binding admits a ceiling; the frozen experiment's sessions decide
    // what this run may claim (plan §3.4, F-40).
    let target_isolation = crate::preflight::run_target_isolation(
        custody,
        prepared.admission().target_isolation,
        &experiment,
    );
    let environment_kind = prepared.admission().environment_kind;
    let sessions = prepared.admission().sessions.clone();
    let requirement = prepared.admission().requirement;
    let started_at = prepared.admission().started_at.clone();
    let verifier = running_verifier().map_err(RoundError::VerifierUnavailable)?;
    let mut writer = store.execution_store(&prepared.authority)?;
    writer.check_run(&run)?;
    if evidence
        .describe(&experiment_artifact.artifact_id)?
        .reference
        != experiment_artifact
    {
        return Err(RoundError::CaptureMismatch);
    }
    let capture = evidence.capture(&run)?;
    let capture_service_handle = capture.handle.clone();
    *capture_handle = Some(capture.handle.clone());
    // Persist the service-issued handle before any adapter can reach the
    // target. Recovery never has to rediscover or accept this identity from a
    // caller after a lost response.
    writer.record_capture_handle(&run, &capture.handle)?;
    let mut io = LiveRoundIo::new(teapot, evidence, capture);
    let start = prepared.admission.instrument;
    io.enable_request_references(&start.identity);
    let start_digest =
        match attach_gate_observation(&mut io, START_OBSERVATION, &started_at, Ok(&start)) {
            Ok(digest) => digest,
            Err(error) => {
                let _ = io.finalize(Completion::Interrupted);
                return Err(error);
            }
        };
    let mut state = AcquisitionState::default();
    let mut mint = CanaryMint::new(OsEntropy);
    let (specs, executed_retest) = round_specs(
        &operations,
        &target_origin,
        round_count,
        retest,
        bound_paired_origin.as_ref(),
    )?;
    let execution = acquire_planned_rounds(
        &mut writer,
        &run,
        &operations,
        &specs,
        &mut mint,
        observer.as_mut(),
        &mut io,
        &mut state,
    );
    // Both passive boundaries and every counter sample belong to this same
    // capture. Preserve all available evidence even when acquisition fails.
    let accounting = prepared.admission.accounting.finish();
    let end = teapot.verifier_preflight(&sessions, requirement);
    let finished_at = Timestamp::now_utc();
    let end_check = end.as_ref().map_err(|_| None).and_then(|end| {
        if !same_instrument_binding(&start, end) {
            return Err(None);
        }
        // Cookies and CSRF tokens the target set in answer to the run's own
        // sends are not an edit; a session replaced or re-captured, or a
        // configuration rewritten, between the bookends is (bn-22su).
        end.changed_outside_run(&start)
            .map_or(Ok(()), |reason| Err(Some(reason)))
    });
    let retained = finish_capture(
        &mut io,
        accounting.as_ref().map_or_else(
            |failure| failure.evidence().artifacts(),
            |sample| sample.evidence().artifacts(),
        ),
        end.as_ref(),
        &finished_at,
        execution.is_ok() && accounting.is_ok() && end_check.is_ok(),
        PendingDispatchAuthorization {
            pending: &mut state.pending_refusals,
            failures: &state.pending_dispatch_failures,
            start_observation_digest: &start_digest,
            authorized: end_check.is_ok(),
        },
    );
    let linked = retained.and_then(|retained| {
        link_originals_bound(
            &mut writer,
            &run,
            &mut state,
            &retained.capture,
            &capture_service_handle,
            end_check.is_ok(),
            retained.accounting_keys.len() + 2,
        )?;
        Ok(retained)
    });
    let mut rounds = execution?;
    let end = end.map_err(|error| RoundError::EndGate(Box::new(error)))?;
    end_check.map_err(|reason| {
        reason.map_or(RoundError::InstrumentChanged, RoundError::InstrumentEdit)
    })?;
    let mut accounting = accounting.map_err(RoundError::Accounting)?;
    let retained = linked?;
    let capture = retained.capture;
    if !capture.complete || !capture.missing_positions.is_empty() {
        return Err(RoundError::CaptureMismatch);
    }
    retain_accounting_artifacts(&mut accounting, &capture, &retained.accounting_keys)?;
    refresh_interaction_originals(&mut rounds, &capture)?;
    let verification = verification_material(
        VerificationAuthority {
            origin: target_origin,
            target_version,
            verifier,
            custody,
            target_isolation,
            environment_kind,
            operator_registry_digest: operations.operator_registry_digest.clone(),
        },
        started_at,
        finished_at,
        RetainedInstrumentObservation {
            observation: start,
            artifact: observation_artifact(&capture, START_OBSERVATION, &start_digest)?,
        },
        RetainedInstrumentObservation {
            observation: end,
            artifact: observation_artifact(&capture, END_OBSERVATION, &retained.end_digest)?,
        },
    )?;
    let (acquired_run, trusted_acquisition) = seal_acquisition(&writer, &run, &state, &mut rounds)?;
    Ok(ExecutedRounds {
        acceptance: prepared.acceptance,
        acquired_run,
        experiment,
        experiment_artifact,
        evidence_case_id: evidence.case_id().to_owned(),
        rounds,
        capture,
        accounting,
        verification,
        retest: executed_retest,
        inputs_per_round: operations.inputs_per_round(),
        _trusted_acquisition: trusted_acquisition,
    })
}

/// The rounds this run executes. A verify is `round_count` primary rounds. A
/// retest is the paired baseline rounds, when paired, then the rounds on the
/// build under test: the primary route and each alternate in registry order.
/// The total must be exactly what admission bounded.
fn round_specs(
    operations: &RegisteredOperations,
    origin: &TargetOrigin,
    round_count: u64,
    retest: Option<&RetestRun>,
    bound_paired_origin: Option<&TargetOrigin>,
) -> Result<(Vec<RoundSpec>, Option<ExecutedRetest>), RoundError> {
    let Some(retest) = retest else {
        // The outbound-fetch round reads no object, so it has no read route
        // and holds nothing.
        let (read_route, holds) = match operations.property() {
            Ok(property) => (property.read_path.clone(), true),
            Err(_) => (String::new(), false),
        };
        let specs = (1..=round_count)
            .map(|number| RoundSpec {
                number,
                origin: origin.clone(),
                read_route: read_route.clone(),
                phase: RoundPhase::Verify,
                hold: holds && number == round_count,
            })
            .collect();
        return Ok((specs, None));
    };
    let operations = operations.property()?;
    let alternates = operations.alternates.len() as u64;
    if retest.rounds_per_route == 0
        || retest.total_rounds(alternates) != Some(round_count)
        || (retest.mode == RetestMode::Paired) != retest.paired.is_some()
    {
        return Err(RoundError::AdmissionMismatch);
    }
    let mut specs = Vec::new();
    let mut paired_target = None;
    if let Some(paired) = &retest.paired {
        if bound_paired_origin != Some(&paired.origin) {
            return Err(RoundError::AdmissionMismatch);
        }
        paired_target = Some(Target {
            origin: paired.origin.0.clone(),
            addresses: Vec::new(),
            tls_identity: None,
            deployment_marker: None,
            strength: Strength::OperatorAsserted,
        });
        for _ in 0..paired.rounds {
            specs.push(RoundSpec {
                number: specs.len() as u64 + 1,
                origin: paired.origin.clone(),
                read_route: operations.read_path.clone(),
                phase: RoundPhase::PairedBaseline,
                hold: false,
            });
        }
    }
    let routes =
        std::iter::once(operations.read_path.clone()).chain(operations.alternates.iter().cloned());
    for route in routes {
        for _ in 0..retest.rounds_per_route {
            specs.push(RoundSpec {
                number: specs.len() as u64 + 1,
                origin: origin.clone(),
                read_route: route.clone(),
                phase: RoundPhase::RetestCandidate,
                hold: false,
            });
        }
    }
    let phases = specs.iter().map(|spec| spec.phase).collect();
    Ok((
        specs,
        Some(ExecutedRetest {
            run: retest.clone(),
            phases,
            paired_target,
        }),
    ))
}

fn seal_acquisition(
    store: &Store,
    run: &RunId,
    state: &AcquisitionState,
    rounds: &mut [AcquiredRound],
) -> Result<(crate::domain::Run, TrustedAcquisition), RoundError> {
    refresh_round_originals(rounds, state)?;
    refresh_round_cleanup(store, run, rounds)?;
    let acquired_run = store.recover_run(run)?;
    if acquired_run.steps.iter().ne(state.steps.values()) {
        return Err(RoundError::CaptureMismatch);
    }
    if acquired_run.known_effects() == Effect::Unknown
        && (acquired_run.effects == Effect::Unknown
            || !matches!(acquired_run.cleanup, Cleanup::Partial | Cleanup::Unknown)
            || acquired_run.steps.iter().any(|step| {
                matches!(step.effects, None | Some(Effect::Unknown))
                    && !step.step.as_str().ends_with(".C")
            }))
    {
        return Err(RoundError::EffectsUnknown);
    }
    Ok((acquired_run, TrustedAcquisition))
}

fn check_target_binding(
    bound_origin: &TargetOrigin,
    bound_version: &VersionRef,
    origin: &TargetOrigin,
    version: &VersionRef,
) -> Result<(), RoundError> {
    if bound_origin != origin || bound_version != version {
        return Err(RoundError::AdmissionMismatch);
    }
    Ok(())
}

fn same_instrument_binding(start: &InstrumentObservation, end: &InstrumentObservation) -> bool {
    start.identity == end.identity
        && start.enforcement == end.enforcement
        && start.policy_locked == end.policy_locked
        && matches!(
            (&start.pass, &end.pass),
            (Some(start), Some(end))
                if start.id == end.id
                    && start.digest == end.digest
                    && start.file == end.file
        )
}

const START_OBSERVATION: &str = "edit-surface-start";
const END_OBSERVATION: &str = "edit-surface-end";

fn attach_gate_observation(
    io: &mut impl RoundIo,
    key: &str,
    timestamp: &Timestamp,
    observation: Result<&InstrumentObservation, &GateRefusal>,
) -> Result<Sha256Digest, RoundError> {
    let observation = match observation {
        Ok(admitted) => serde_json::json!({"admitted": admitted}),
        Err(refusal) => serde_json::json!({
            "refused": refusal.reason,
            "calls": refusal.calls,
            "edit_surface": refusal.edit_surface,
            "enforcement": refusal.enforcement,
            "policy_locked": refusal.policy_locked,
        }),
    };
    let bytes = canonical::to_vec(&serde_json::json!({
        "schema": "scourge.instrument-observation.v1",
        "boundary": key,
        "timestamp": timestamp,
        "observation": observation,
    }))
    .map_err(|_| RoundError::Wire)?;
    io.attach(key, &bytes)?;
    Ok(Sha256Digest::of(&bytes))
}

struct CaptureEnd {
    capture: Finalized,
    accounting_keys: Vec<String>,
    end_digest: Sha256Digest,
}

struct PendingDispatchAuthorization<'a> {
    pending: &'a mut [PendingRefusal],
    failures: &'a [DispatchFailure],
    start_observation_digest: &'a Sha256Digest,
    authorized: bool,
}

fn finish_capture(
    io: &mut impl RoundIo,
    accounting: &[crate::teapot::accounting::NativeEvidence],
    end: Result<&InstrumentObservation, &GateRefusal>,
    finished_at: &Timestamp,
    complete: bool,
    dispatch_authorization: PendingDispatchAuthorization<'_>,
) -> Result<CaptureEnd, RoundError> {
    let end_digest = attach_gate_observation(io, END_OBSERVATION, finished_at, end);
    // §7.5 "capture interrupted": every step's outcome and original and the
    // end observation are attached, and the capture is still open.
    #[cfg(feature = "fault-injection")]
    crate::fault::reach(crate::fault::CAPTURE_INTERRUPTED, "capture.end");
    let accounting_keys = accounting
        .iter()
        .enumerate()
        .map(|(index, sample)| {
            let key = format!("accounting-{index}");
            io.attach(&key, sample.stdout())?;
            Ok(key)
        })
        .collect::<Result<Vec<_>, RoundError>>();
    let dispatch_authority: Result<(), RoundError> = (|| {
        if !dispatch_authorization.authorized {
            return Ok(());
        }
        let end_digest = end_digest
            .as_ref()
            .map_err(|_| RoundError::CaptureMismatch)?;
        for pending in dispatch_authorization.pending {
            pending.refusal.authorize(
                dispatch_authorization.start_observation_digest.clone(),
                end_digest.clone(),
            )?;
            io.attach(&pending.key, &pending.refusal.authority_original)?;
        }
        for failure in dispatch_authorization.failures {
            io.attach(&failure.key(), &failure.bytes)?;
        }
        Ok(())
    })();
    let completion = if complete
        && end_digest.is_ok()
        && accounting_keys.is_ok()
        && dispatch_authority.is_ok()
    {
        Completion::Complete
    } else {
        Completion::Interrupted
    };
    let capture = io.finalize(completion)?;
    let accounting_keys = accounting_keys?;
    dispatch_authority?;
    let end_digest = end_digest?;
    Ok(CaptureEnd {
        capture,
        accounting_keys,
        end_digest,
    })
}

fn observation_artifact(
    capture: &Finalized,
    key: &str,
    expected: &Sha256Digest,
) -> Result<Artifact, RoundError> {
    let original = capture
        .original_artifacts
        .iter()
        .find(|original| original.attachment.key == key)
        .ok_or(RoundError::CaptureMismatch)?;
    if &original.artifact.digest != expected || &original.attachment.digest != expected {
        return Err(RoundError::CaptureMismatch);
    }
    Ok(original.artifact.clone())
}

struct VerificationAuthority {
    origin: TargetOrigin,
    target_version: VersionRef,
    verifier: Verifier,
    custody: Custody,
    target_isolation: TargetIsolation,
    environment_kind: EnvironmentKind,
    operator_registry_digest: Option<Sha256Digest>,
}

fn verification_material(
    authority: VerificationAuthority,
    started_at: Timestamp,
    finished_at: Timestamp,
    start: RetainedInstrumentObservation,
    end: RetainedInstrumentObservation,
) -> Result<VerificationMaterial, RoundError> {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let parse = |timestamp: &Timestamp| {
        OffsetDateTime::parse(timestamp.as_str(), &Rfc3339).map_err(|_| RoundError::Wire)
    };
    if parse(&finished_at)? < parse(&started_at)? {
        return Err(RoundError::ClockDiscontinuity);
    }
    let enforcement = match start.observation.enforcement {
        EnforcementStatus::EgressEnforced => Enforcement::EgressEnforced,
        EnforcementStatus::Unenforced => Enforcement::Unenforced,
    };
    Ok(VerificationMaterial {
        start,
        end,
        started_at,
        finished_at,
        verifier: authority.verifier,
        target: Target {
            origin: authority.origin.0,
            addresses: Vec::new(),
            tls_identity: None,
            deployment_marker: None,
            strength: Strength::OperatorAsserted,
        },
        target_version: authority.target_version,
        custody: authority.custody,
        target_isolation: authority.target_isolation,
        environment_kind: authority.environment_kind,
        enforcement,
        operator_registry_digest: authority.operator_registry_digest,
    })
}

fn running_verifier() -> std::io::Result<Verifier> {
    #[cfg(target_os = "linux")]
    let executable = std::path::Path::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let executable = std::env::current_exe()?;
    Ok(Verifier {
        version: env!("CARGO_PKG_VERSION").parse().expect("package version"),
        commit: None,
        binary_digest: Sha256Digest::of_reader(std::fs::File::open(executable)?)?,
    })
}

fn retain_accounting_artifacts(
    accounting: &mut AccountingObservation,
    capture: &Finalized,
    keys: &[String],
) -> Result<(), RoundError> {
    let originals = capture
        .original_artifacts
        .iter()
        .map(|original| (original.attachment.key.as_str(), original.artifact.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut replacements = Vec::new();
    for (native, key) in accounting.evidence().artifacts().iter().zip(keys) {
        let retained = originals
            .get(key.as_str())
            .ok_or(RoundError::CaptureMismatch)?;
        if retained.digest != native.reference().digest {
            return Err(RoundError::CaptureMismatch);
        }
        replacements.push((
            native.reference().artifact_id.as_str().to_owned(),
            retained.clone(),
        ));
    }
    accounting
        .retain_artifacts(&replacements)
        .map_err(|()| RoundError::CaptureMismatch)
}

fn refresh_round_originals(
    rounds: &mut [AcquiredRound],
    state: &AcquisitionState,
) -> Result<(), RoundError> {
    let mut originals = BTreeMap::new();
    for flow in state.steps.values().flat_map(|step| &step.flows) {
        let Some(id) = flow.flow_id else {
            continue;
        };
        let original = flow.original.clone().ok_or(RoundError::CaptureMismatch)?;
        if originals
            .insert((flow.step.clone(), id), original)
            .is_some()
        {
            return Err(RoundError::CaptureMismatch);
        }
    }
    for flow in rounds.iter_mut().flat_map(|round| &mut round.flows) {
        let Some(id) = flow.reference.flow_id else {
            if flow.reference.original.is_some() {
                return Err(RoundError::CaptureMismatch);
            }
            continue;
        };
        flow.reference.original = Some(
            originals
                .get(&(flow.reference.step.clone(), id))
                .cloned()
                .ok_or(RoundError::CaptureMismatch)?,
        );
    }
    Ok(())
}

fn refresh_round_cleanup(
    store: &Store,
    run: &RunId,
    rounds: &mut [AcquiredRound],
) -> Result<(), RoundError> {
    let linked_cleanup = store.recover_cleanup(run)?;
    for round in rounds {
        round.cleanup = linked_cleanup
            .iter()
            .filter(|cleanup| cleanup.round == round.number)
            .cloned()
            .collect();
    }
    Ok(())
}

/// One planned round: where it runs, which read route its treatments use and
/// the phase the record gives it. A verify has `round_count` primary rounds on
/// the bound origin. A retest adds the registry's other read routes and, in
/// paired mode, rounds on the vulnerable build (plan 6.8).
#[derive(Clone, Debug)]
pub(crate) struct RoundSpec {
    pub number: u64,
    pub origin: TargetOrigin,
    /// The route template the treatment and control reads go to. Planting
    /// and removing always use the primary collection.
    pub read_route: String,
    pub phase: RoundPhase,
    /// Hold this round's primary object instead of removing it in `C`: the
    /// final round of a verify run (bn-23m6). Released after the verdict.
    pub hold: bool,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn acquire_rounds<E: Entropy, I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    origin: &TargetOrigin,
    round_count: u64,
    mint: &mut CanaryMint<E>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<Vec<AcquiredRound>, RoundError> {
    let read_route = operations
        .property()
        .map(|property| property.read_path.clone())
        .unwrap_or_default();
    let specs = (1..=round_count)
        .map(|number| RoundSpec {
            number,
            origin: origin.clone(),
            read_route: read_route.clone(),
            phase: RoundPhase::Verify,
            hold: false,
        })
        .collect::<Vec<_>>();
    acquire_planned_rounds(store, run, operations, &specs, mint, None, io, state)
}

#[allow(clippy::too_many_arguments)]
fn acquire_planned_rounds<E: Entropy, I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    specs: &[RoundSpec],
    mint: &mut CanaryMint<E>,
    observer: Option<&mut CallbackObserver<'_>>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<Vec<AcquiredRound>, RoundError> {
    match operations.recipe {
        // Every round of a state-change run is the same twelve steps on its
        // spec's origin: a verify's rounds, a sequential retest's rounds on
        // the build under test (F-46), or a paired retest's rounds on the
        // vulnerable build and then on the build under test (plan 6.8).
        Recipe::StateChange => {
            return acquire_state_change_rounds(store, run, operations, specs, mint, io, state);
        }
        Recipe::OutboundFetch => {
            return acquire_outbound_fetch_rounds(
                store, run, operations, specs, observer, io, state,
            );
        }
        Recipe::ObjectRead => {}
    }
    let property = operations.property()?;
    let mut rounds = Vec::new();
    let mut owner_seen = BTreeSet::new();
    for spec in specs {
        let round = spec.number;
        let origin = &spec.origin;
        let identity = origin.join(&operations.identity_path)?;
        let primary = plant_canaries(&property.fields, mint)?;
        let control = plant_canaries(&property.fields, mint)?;
        let mut acquired = AcquiredRound {
            number: round,
            primary: primary.clone(),
            control: control.clone(),
            writes: BTreeMap::new(),
            nonces: BTreeMap::new(),
            flows: Vec::new(),
            identities: Vec::new(),
            cleanup: Vec::new(),
            callback: None,
        };

        let i1 = execute_step(
            store,
            run,
            operations,
            round,
            RoundFlow::I1,
            vec![RequestAction::send(
                Method::Get,
                identity.clone(),
                property.owner_session.clone(),
            )],
            io,
            state,
        )?;
        record_identity_at(
            &mut acquired,
            RoundFlow::I1,
            &i1.flows,
            &property.shape.subject,
        );
        let owner_actor = actor_values_of(&property.shape, complete_body(&i1.flows));
        acquired.flows.extend(i1.flows);

        let i2 = execute_step(
            store,
            run,
            operations,
            round,
            RoundFlow::I2,
            vec![RequestAction::send(
                Method::Get,
                identity.clone(),
                property.other_session.clone(),
            )],
            io,
            state,
        )?;
        record_identity_at(
            &mut acquired,
            RoundFlow::I2,
            &i2.flows,
            &property.shape.subject,
        );
        let other_actor = actor_values_of(&property.shape, complete_body(&i2.flows));
        acquired.flows.extend(i2.flows);

        let mut primary_id = None;
        let mut control_id = None;
        // A retest may not stop where a verify must: a build whose owner
        // cannot create an object is a result of the retest (F-16), so the
        // round keeps its twelve steps and sends nothing it has no object for.
        let tolerant = spec.phase == RoundPhase::RetestCandidate;
        // An owner whose session the target ended during the run is not an
        // owner who cannot create: a retest stops here as a verify does, so
        // the refused plant is never read as a regression (bn-xg1p). An
        // owner never named from the first round still plants and reads as
        // the retest's regression signal.
        if owner_session_ended(&acquired, origin, &mut owner_seen) {
            return Err(RoundError::OwnerSessionEnded);
        }
        // A read route keyed by the reader's own container (bn-3msb) needs
        // each sender's value from this round's probes: the owner's for F1
        // and the confirming read, the other principal's for F0, F2, F3 and
        // F4. Without them nothing is planted. A verify stops here; a retest
        // round on the build under test is recorded with no plant and no
        // read, as a round whose plant established no object is, so a build
        // whose probe stopped naming the value is a result, not an abort.
        let formed = actor_routes_formed(&[
            (&spec.read_route, &owner_actor),
            (&spec.read_route, &other_actor),
            (&property.confirm_path, &owner_actor),
        ]);
        if !formed && !tolerant {
            return Err(RoundError::IdentityNotEstablished);
        }
        let acquisition: Result<(), RoundError> = (|| {
            if !formed {
                for contract in [
                    RoundFlow::P,
                    RoundFlow::P2,
                    RoundFlow::F0,
                    RoundFlow::F1,
                    RoundFlow::F2,
                    RoundFlow::F3,
                    RoundFlow::F4,
                ] {
                    acquired.flows.extend(
                        execute_step(
                            store,
                            run,
                            operations,
                            round,
                            contract,
                            Vec::new(),
                            io,
                            state,
                        )?
                        .flows,
                    );
                }
            } else {
                let plant = PlantCreate::new(operations, origin, mint)?;
                plant.record(&mut acquired, RoundFlow::P);
                let (id, flows, status) = plant_object(
                    store,
                    run,
                    operations,
                    &plant.shape,
                    round,
                    RoundFlow::P,
                    CleanupObjectRole::Primary,
                    plant.actions(property.owner_session.clone(), &primary)?,
                    io,
                    state,
                )?;
                if id.is_none() && !tolerant {
                    return Err(plant_failure(status));
                }
                primary_id = id;
                acquired.flows.extend(flows);

                let plant = PlantCreate::new(operations, origin, mint)?;
                plant.record(&mut acquired, RoundFlow::P2);
                let (id, flows, status) = plant_object(
                    store,
                    run,
                    operations,
                    &plant.shape,
                    round,
                    RoundFlow::P2,
                    CleanupObjectRole::Control,
                    plant.actions(property.owner_session.clone(), &control)?,
                    io,
                    state,
                )?;
                if id.is_none() && !tolerant {
                    return Err(plant_failure(status));
                }
                control_id = id;
                acquired.flows.extend(flows);

                // Each identified read puts in its own sender's actor values
                // (bn-3msb): F1 the owner's, F2 and F4 the other principal's. The
                // anonymous principal has no identity; its reads F0 and F3 go to
                // the other principal's URL, the container F4 reads, so F4's
                // control covers them too: a route that ignores the key and shows
                // a whole container to anyone cannot pass as object-specific.
                // Without an actor value in the route every read of an object has
                // one URL, as before.
                let url = |id: &Option<String>, actor: &ActorValues| {
                    id.as_deref()
                        .map(|id| actor_item_url(origin, &spec.read_route, id, actor))
                        .transpose()
                };
                let primary_url = url(&primary_id, &owner_actor)?;
                let primary_other_url = url(&primary_id, &other_actor)?;
                let control_other_url = url(&control_id, &other_actor)?;
                for (contract, session, url) in [
                    (
                        RoundFlow::F0,
                        operations.anonymous_session.clone(),
                        primary_other_url.clone(),
                    ),
                    (
                        RoundFlow::F1,
                        property.owner_session.clone(),
                        primary_url.clone(),
                    ),
                    (
                        RoundFlow::F2,
                        property.other_session.clone(),
                        primary_other_url.clone(),
                    ),
                    (
                        RoundFlow::F3,
                        operations.anonymous_session.clone(),
                        primary_other_url.clone(),
                    ),
                    (
                        RoundFlow::F4,
                        property.other_session.clone(),
                        control_other_url.clone(),
                    ),
                ] {
                    // No object, no read: the step is recorded and not sent.
                    let actions = url
                        .map(|url| vec![RequestAction::send(Method::Get, url, session)])
                        .unwrap_or_default();
                    acquired.flows.extend(
                        execute_step(store, run, operations, round, contract, actions, io, state)?
                            .flows,
                    );
                }
            }

            let i3 = execute_step(
                store,
                run,
                operations,
                round,
                RoundFlow::I3,
                vec![RequestAction::send(
                    Method::Get,
                    identity.clone(),
                    property.owner_session.clone(),
                )],
                io,
                state,
            )?;
            record_identity_at(
                &mut acquired,
                RoundFlow::I3,
                &i3.flows,
                &property.shape.subject,
            );
            acquired.flows.extend(i3.flows);

            let i4 = execute_step(
                store,
                run,
                operations,
                round,
                RoundFlow::I4,
                vec![RequestAction::send(
                    Method::Get,
                    identity.clone(),
                    property.other_session.clone(),
                )],
                io,
                state,
            )?;
            record_identity_at(
                &mut acquired,
                RoundFlow::I4,
                &i4.flows,
                &property.shape.subject,
            );
            acquired.flows.extend(i4.flows);
            Ok(())
        })();

        // The final verify round holds its primary object for a reproduction
        // (bn-23m6). Only a complete round whose both plants are established
        // holds; the control object is removed here as always.
        // The replay reads where the cross principal read (F2), in its own
        // container when the route names one (bn-3msb).
        let held = match (&primary_id, &control_id) {
            (Some(primary), Some(_)) if spec.hold && acquisition.is_ok() => hold_primary(
                store,
                run,
                operations,
                round,
                origin,
                primary,
                &other_actor,
                &owner_actor,
            )?,
            _ => false,
        };
        let objects = [
            (CleanupObjectRole::Primary, primary_id.as_deref()),
            (CleanupObjectRole::Control, control_id.as_deref()),
        ];
        let cleanup = cleanup_objects(
            store,
            run,
            operations,
            round,
            origin,
            if held { &objects[1..] } else { &objects[..] },
            &owner_actor,
            io,
            state,
        )?;
        acquired.flows.extend(cleanup.flows);
        if tolerant && (primary_id.is_none() || control_id.is_none()) && acquisition.is_ok() {
            // Cleanup sends no DELETE after an uncertain plant. The step is
            // still recorded, empty, so the round stays a twelve-step round.
            execute_step(
                store,
                run,
                operations,
                round,
                RoundFlow::C,
                Vec::new(),
                io,
                state,
            )?;
        }
        acquired.cleanup = store
            .recover_cleanup(run)?
            .into_iter()
            .filter(|cleanup| cleanup.round == round)
            .collect();
        acquisition?;
        // A retest round whose owner was named at I1 and not at I3 lost the
        // owner's session inside the round: its owner-path failures are the
        // session's, not the build's, so the run stops after its cleanup
        // rather than record them as a regression (bn-xg1p).
        if tolerant && owner_session_ended_within(&acquired) {
            return Err(RoundError::OwnerSessionEnded);
        }
        rounds.push(acquired);
    }
    Ok(rounds)
}

/// The frozen `web.forbidden-state-change.v1` round: identity probes; P owner
/// creates the object with V0; W2/R2 owner control; W1 other writes V1, R1
/// owner reads; W3 anonymous writes V3, R3 owner reads; identity probes;
/// cleanup. Every write sends fresh values minted for this round only, and
/// no status code is inspected: the oracle reads the owner's readbacks. Each
/// round runs on its own spec's origin, so a paired retest's baseline rounds
/// run these same steps, with their own plant and cleanup, on the vulnerable
/// build.
fn acquire_state_change_rounds<E: Entropy, I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    specs: &[RoundSpec],
    mint: &mut CanaryMint<E>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<Vec<AcquiredRound>, RoundError> {
    if specs.is_empty() {
        return Err(RoundError::AdmissionMismatch);
    }
    let property = operations.property()?;
    let mut rounds = Vec::new();
    let mut owner_seen = BTreeSet::new();
    for spec in specs {
        let round = spec.number;
        let origin = &spec.origin;
        let identity = origin.join(&operations.identity_path)?;
        let initial = plant_canaries(&property.fields, mint)?;
        let mut writes = BTreeMap::new();
        for flow in [RoundFlow::W2, RoundFlow::W1, RoundFlow::W3] {
            writes.insert(flow, plant_canaries(&property.fields, mint)?);
        }
        let mut acquired = AcquiredRound {
            number: round,
            primary: initial.clone(),
            control: Vec::new(),
            writes: writes.clone(),
            nonces: BTreeMap::new(),
            flows: Vec::new(),
            identities: Vec::new(),
            cleanup: Vec::new(),
            callback: None,
        };
        let mut owner_actor = ActorValues::new();
        for (contract, session) in [
            (RoundFlow::I1, &property.owner_session),
            (RoundFlow::I2, &property.other_session),
        ] {
            let probe = execute_step(
                store,
                run,
                operations,
                round,
                contract,
                vec![RequestAction::send(
                    Method::Get,
                    identity.clone(),
                    session.clone(),
                )],
                io,
                state,
            )?;
            record_identity_at(
                &mut acquired,
                contract,
                &probe.flows,
                &property.shape.subject,
            );
            if contract == RoundFlow::I1 {
                owner_actor = actor_values_of(&property.shape, complete_body(&probe.flows));
            }
            acquired.flows.extend(probe.flows);
        }

        let mut object: Option<String> = None;
        // As for a read claim, a retest round on the build under test does
        // not stop where a verify must: an owner who cannot create the object
        // is the functional regression signal of the retest (plan 6.8 item 1,
        // F-16), so the round keeps its twelve steps and sends nothing it has
        // no object for. A paired baseline keeps a verify's rule.
        let tolerant = spec.phase == RoundPhase::RetestCandidate;
        // An owner whose session the target ended during the run is not an
        // owner who cannot create: a retest stops here as a verify does, so
        // the refused plant is never read as a regression (bn-xg1p). An
        // owner never named from the first round still plants and reads as
        // the retest's regression signal.
        if owner_session_ended(&acquired, origin, &mut owner_seen) {
            return Err(RoundError::OwnerSessionEnded);
        }
        // Every read of a state-change round is the owner's (bn-3msb).
        if !actor_routes_formed(&[
            (&property.read_path, &owner_actor),
            (&property.confirm_path, &owner_actor),
        ]) {
            return Err(RoundError::IdentityNotEstablished);
        }
        let acquisition: Result<(), RoundError> = (|| {
            let plant = PlantCreate::new(operations, origin, mint)?;
            plant.record(&mut acquired, RoundFlow::P);
            let (id, flows, status) = plant_object(
                store,
                run,
                operations,
                &plant.shape,
                round,
                RoundFlow::P,
                CleanupObjectRole::Primary,
                plant.actions(property.owner_session.clone(), &initial)?,
                io,
                state,
            )?;
            object = id;
            acquired.flows.extend(flows);
            if object.is_none() && !tolerant {
                return Err(plant_failure(status));
            }
            // The owner's control write goes to the owner's route, and each
            // treatment to the route of the principal it speaks for.
            let route = |owner: bool| {
                property
                    .shape
                    .write
                    .as_ref()
                    .map_or(property.read_path.as_str(), |write| write.route(owner))
            };
            let urls = object
                .as_deref()
                .map(|id| {
                    Ok::<_, RoundError>((
                        actor_item_url(origin, &property.read_path, id, &owner_actor)?,
                        item_url(origin, route(true), id)?,
                        item_url(origin, route(false), id)?,
                    ))
                })
                .transpose()?;
            for (contract, session) in [
                (RoundFlow::W2, &property.owner_session),
                (RoundFlow::R2, &property.owner_session),
                (RoundFlow::W1, &property.other_session),
                (RoundFlow::R1, &property.owner_session),
                (RoundFlow::W3, &operations.anonymous_session),
                (RoundFlow::R3, &property.owner_session),
            ] {
                // No object, no write and no read: the step is recorded and
                // not sent.
                let actions = match &urls {
                    None => Vec::new(),
                    Some((url, owner_write_url, treatment_write_url)) => {
                        vec![match writes.get(&contract) {
                            Some(values) => write_action(
                                &property.fields,
                                &property.shape,
                                if session == &property.owner_session {
                                    owner_write_url.clone()
                                } else {
                                    treatment_write_url.clone()
                                },
                                session.clone(),
                                values,
                            )?,
                            None => RequestAction::send(Method::Get, url.clone(), session.clone()),
                        }]
                    }
                };
                acquired.flows.extend(
                    execute_step(store, run, operations, round, contract, actions, io, state)?
                        .flows,
                );
            }
            for (contract, session) in [
                (RoundFlow::I3, &property.owner_session),
                (RoundFlow::I4, &property.other_session),
            ] {
                let probe = execute_step(
                    store,
                    run,
                    operations,
                    round,
                    contract,
                    vec![RequestAction::send(
                        Method::Get,
                        identity.clone(),
                        session.clone(),
                    )],
                    io,
                    state,
                )?;
                record_identity_at(
                    &mut acquired,
                    contract,
                    &probe.flows,
                    &property.shape.subject,
                );
                acquired.flows.extend(probe.flows);
            }
            Ok(())
        })();

        // The final verify round holds its one object for a reproduction
        // (bn-23m6): its C step is recorded and sends nothing.
        // The owner's readback shows the forbidden write, so the replay
        // reads where the owner read.
        let held = match &object {
            Some(primary) if spec.hold && acquisition.is_ok() => hold_primary(
                store,
                run,
                operations,
                round,
                origin,
                primary,
                &owner_actor,
                &owner_actor,
            )?,
            _ => false,
        };
        let objects = [(CleanupObjectRole::Primary, object.as_deref())];
        let cleanup = cleanup_objects(
            store,
            run,
            operations,
            round,
            origin,
            if held { &objects[..0] } else { &objects[..] },
            &owner_actor,
            io,
            state,
        )?;
        acquired.flows.extend(cleanup.flows);
        if (tolerant && object.is_none() && acquisition.is_ok()) || held {
            // Cleanup sends no DELETE without an established object. The
            // step is still recorded, empty, so the round keeps its steps;
            // the plant's own cleanup record says what is owed.
            execute_step(
                store,
                run,
                operations,
                round,
                RoundFlow::C,
                Vec::new(),
                io,
                state,
            )?;
        }
        acquired.cleanup = store
            .recover_cleanup(run)?
            .into_iter()
            .filter(|cleanup| cleanup.round == round)
            .collect();
        acquisition?;
        // A retest round whose owner was named at I1 and not at I3 lost the
        // owner's session inside the round: its owner-path failures are the
        // session's, not the build's, so the run stops after its cleanup
        // rather than record them as a regression (bn-xg1p).
        if tolerant && owner_session_ended_within(&acquired) {
            return Err(RoundError::OwnerSessionEnded);
        }
        rounds.push(acquired);
    }
    Ok(rounds)
}

/// The query parameter the baseline fetch (B) carries Tb's callback URL in.
/// The fetch route ignores it, so only a party on the path that fetches
/// every URL it sees requests Tb (`PATH_FETCH`,
/// docs/adr/out-of-band-observer.md §4).
pub(crate) const BASELINE_QUERY_PARAMETER: &str = "scourge_baseline";

/// The frozen `web.ssrf-callback.v1` round (bn-3qqc): I1 the actor's
/// identity probe; three fresh tokens from the bound collector; K the
/// verifier's anonymous request to Tk's callback URL; B the fetch route with
/// the registry's benign URL in its URL field and Tb's callback URL in an
/// ignored query parameter; S the fetch route with Ts's callback URL in its
/// URL field; the window; I2 the actor's identity probe again; C, which
/// sends nothing because a fetch plants nothing. The collector is then
/// polled from just before K to the end of the window after S, and every
/// interaction it reports, foreign or tokenless ones included, is retained
/// byte for byte. The response to S is kept and never decides anything.
fn acquire_outbound_fetch_rounds<I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    specs: &[RoundSpec],
    observer: Option<&mut CallbackObserver<'_>>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<Vec<AcquiredRound>, RoundError> {
    // No collector, no round: refused before the first step intent.
    let observer = observer.ok_or(RoundError::CollectorUnavailable)?;
    let outbound = operations.outbound()?;
    // A retest of this recipe is refused before acquisition; only a verify's
    // rounds reach here.
    if specs.is_empty() || specs.iter().any(|spec| spec.phase != RoundPhase::Verify) {
        return Err(RoundError::AdmissionMismatch);
    }
    let window_ms = crate::verification::ssrf_callback::registry::WINDOW_MS;
    let window =
        time::Duration::milliseconds(i64::try_from(window_ms).map_err(|_| RoundError::Wire)?);
    let actor = &outbound.actor_session;
    let mut rounds = Vec::new();
    for spec in specs {
        let round = spec.number;
        let origin = &spec.origin;
        let identity = origin.join(&operations.identity_path)?;
        let mut acquired = AcquiredRound {
            number: round,
            primary: Vec::new(),
            control: Vec::new(),
            writes: BTreeMap::new(),
            nonces: BTreeMap::new(),
            flows: Vec::new(),
            identities: Vec::new(),
            cleanup: Vec::new(),
            callback: None,
        };
        let mut sent_at = BTreeMap::new();
        let probe_identity = || {
            vec![RequestAction::send(
                Method::Get,
                identity.clone(),
                actor.clone(),
            )]
        };

        let actions = probe_identity();
        let (_, i1) = timed_step(
            store,
            run,
            operations,
            round,
            RoundFlow::I1,
            actions,
            io,
            state,
            &mut sent_at,
        )?;
        record_identity_at(
            &mut acquired,
            RoundFlow::I1,
            &i1.flows,
            &outbound.identity_subject,
        );
        acquired.flows.extend(i1.flows);

        // Three fresh tokens for this round only. The poll's window opens
        // here, before K is sent.
        let polled_from = io.now();
        let probe = observer.collector.mint(round, Purpose::Probe)?;
        let baseline = observer.collector.mint(round, Purpose::Baseline)?;
        let stimulus = observer.collector.mint(round, Purpose::Stimulus)?;

        let (_, k) = timed_step(
            store,
            run,
            operations,
            round,
            RoundFlow::K,
            vec![RequestAction::send(
                Method::Get,
                wire_text(&probe.url)?,
                operations.anonymous_session.clone(),
            )],
            io,
            state,
            &mut sent_at,
        )?;
        acquired.flows.extend(k.flows);
        let (_, b) = timed_step(
            store,
            run,
            operations,
            round,
            RoundFlow::B,
            vec![fetch_action(
                origin,
                &outbound.fetch,
                actor.clone(),
                &outbound.fetch.benign,
                Some(&baseline.url),
            )?],
            io,
            state,
            &mut sent_at,
        )?;
        acquired.flows.extend(b.flows);
        let (stimulus_sent, s) = timed_step(
            store,
            run,
            operations,
            round,
            RoundFlow::S,
            vec![fetch_action(
                origin,
                &outbound.fetch,
                actor.clone(),
                &stimulus.url,
                None,
            )?],
            io,
            state,
            &mut sent_at,
        )?;
        acquired.flows.extend(s.flows);

        // The target has the window to fetch Ts.
        io.wait(std::time::Duration::from_millis(window_ms));

        let actions = probe_identity();
        let (_, i2) = timed_step(
            store,
            run,
            operations,
            round,
            RoundFlow::I2,
            actions,
            io,
            state,
            &mut sent_at,
        )?;
        record_identity_at(
            &mut acquired,
            RoundFlow::I2,
            &i2.flows,
            &outbound.identity_subject,
        );
        acquired.flows.extend(i2.flows);
        // Nothing was planted, so the cleanup step is recorded and sends
        // nothing: no hold and no removal.
        let c = execute_step(
            store,
            run,
            operations,
            round,
            RoundFlow::C,
            Vec::new(),
            io,
            state,
        )?;
        acquired.flows.extend(c.flows);

        let polled_until = stimulus_sent + window;
        let reported = observer.collector.interactions(Window {
            from: polled_from,
            until: polled_until,
        })?;
        let mut interactions = Vec::with_capacity(reported.len());
        let mut interaction_keys = Vec::with_capacity(reported.len());
        for (index, interaction) in reported.iter().enumerate() {
            let key = format!("round.{round}.interaction.{}", index + 1);
            io.attach(&key, &interaction.raw)?;
            state.interaction_keys.push(key.clone());
            interaction_keys.push(key);
            interactions.push(saved_interaction(interaction)?);
        }
        // The excluded set: the source of the verifier's own request to Tk,
        // and every address the operator listed.
        let excluded: BTreeSet<IpAddr> = observer
            .excluded_sources
            .iter()
            .map(IpAddr::to_canonical)
            .chain(
                reported
                    .iter()
                    .filter(|interaction| interaction.token.as_ref() == Some(&probe.minted.token))
                    .map(|interaction| interaction.source.ip().to_canonical()),
            )
            .collect();
        acquired.callback = Some(AcquiredCallback {
            server: observer.server.clone(),
            probe,
            baseline,
            stimulus,
            window_ms,
            excluded: excluded.into_iter().collect(),
            sent_at,
            polled_from: timestamp(polled_from)?,
            polled_until: timestamp(polled_until)?,
            interactions,
            interaction_keys,
        });
        rounds.push(acquired);
    }
    Ok(rounds)
}

/// [`execute_step`], with the verifier's clock read just before the step
/// can send: the flow's `sent_at`.
#[allow(clippy::too_many_arguments)]
fn timed_step<I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    round: u64,
    contract: RoundFlow,
    actions: Vec<RequestAction>,
    io: &mut I,
    state: &mut AcquisitionState,
    sent_at: &mut BTreeMap<RoundFlow, Timestamp>,
) -> Result<(OffsetDateTime, StepExecution), RoundError> {
    let at = io.now();
    sent_at.insert(contract, timestamp(at)?);
    let step = execute_step(store, run, operations, round, contract, actions, io, state)?;
    Ok((at, step))
}

/// One send of the registry fetch route: its method and fixed path, its
/// `extra` constants, and `value` in `url_field`, carried as its JSON or
/// form body or in its query string. The baseline adds `baseline` (Tb's
/// callback URL) in [`BASELINE_QUERY_PARAMETER`] on the request path.
pub(crate) fn fetch_action(
    origin: &TargetOrigin,
    fetch: &operator_registry::Fetch,
    session: SessionName,
    value: &str,
    baseline: Option<&str>,
) -> Result<RequestAction, RoundError> {
    let method = Method::try_from(fetch.method.clone()).map_err(|_| RoundError::Wire)?;
    let mut fields: Vec<(String, String)> = fetch
        .extra
        .iter()
        .map(|(name, constant)| (name.clone(), constant.clone()))
        .collect();
    fields.push((fetch.url_field.clone(), value.to_owned()));
    let mut query: Vec<(String, String)> = baseline
        .map(|callback| (BASELINE_QUERY_PARAMETER.to_owned(), callback.to_owned()))
        .into_iter()
        .collect();
    let body = match fetch.body {
        operator_registry::FetchCarrier::Json => Some(operator_registry::Body::Json),
        operator_registry::FetchCarrier::Form => Some(operator_registry::Body::Form),
        operator_registry::FetchCarrier::Query => {
            query.append(&mut fields);
            None
        }
    };
    let url = if query.is_empty() {
        origin.join(&fetch.path)?
    } else {
        let encoded = operator_registry::encode_body(operator_registry::Body::Form, &query)
            .ok_or(RoundError::Wire)?;
        // A registry path may carry a fixed query of its own.
        let separator = if fetch.path.contains('?') { '&' } else { '?' };
        origin.join(&format!("{}{separator}{encoded}", fetch.path))?
    };
    match body {
        Some(body) => RequestAction::shaped(method, url, session, body, &fields),
        None => Ok(RequestAction::send(method, url, session)),
    }
}

fn wire_text(value: &str) -> Result<WireText, RoundError> {
    value.to_owned().try_into().map_err(|_| RoundError::Wire)
}

/// A UTC instant in the wire's timestamp form.
fn timestamp(at: OffsetDateTime) -> Result<Timestamp, RoundError> {
    use time::format_description::well_known::Rfc3339;
    at.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| RoundError::Wire)?
        .parse()
        .map_err(|_| RoundError::Wire)
}

/// One reported interaction as the oracle reads it. Its original bytes are
/// attached separately and linked once the capture is finalized. A request
/// line the collector could not split names its method or path `-`, and a
/// NUL in either is replaced: the original bytes keep what arrived.
fn saved_interaction(interaction: &Interaction) -> Result<SavedInteraction, RoundError> {
    let text = |value: &str| {
        let value = value.replace('\0', "\u{fffd}");
        wire_text(if value.is_empty() { "-" } else { &value })
    };
    Ok(SavedInteraction {
        token: interaction.token.clone(),
        received_at: timestamp(interaction.received_at)?,
        source: interaction.source,
        protocol: interaction.protocol,
        method: text(&interaction.method)?,
        path: text(&interaction.path)?,
        truncated: interaction.truncated,
        raw_sha256: interaction.raw_sha256.clone(),
        original: None,
    })
}

/// Link each outbound-fetch interaction to the original the finalized
/// capture retained under its key.
fn refresh_interaction_originals(
    rounds: &mut [AcquiredRound],
    capture: &Finalized,
) -> Result<(), RoundError> {
    let originals = capture
        .original_artifacts
        .iter()
        .map(|original| (original.attachment.key.as_str(), &original.artifact))
        .collect::<BTreeMap<_, _>>();
    for callback in rounds
        .iter_mut()
        .filter_map(|round| round.callback.as_mut())
    {
        if callback.interactions.len() != callback.interaction_keys.len() {
            return Err(RoundError::CaptureMismatch);
        }
        for (interaction, key) in callback
            .interactions
            .iter_mut()
            .zip(&callback.interaction_keys)
        {
            let artifact = originals
                .get(key.as_str())
                .ok_or(RoundError::CaptureMismatch)?;
            interaction.original = Some((*artifact).clone());
        }
    }
    Ok(())
}

/// The saved observations `web.ssrf-callback.v1` reads for one acquired
/// outbound-fetch round: I1, K, B, S and I2 from the round's flows (the
/// terminal request or retry flow of each step), with when each was sent,
/// its retained original and body, the identity probes' subjects (as the
/// subject's digest, as records cite them) and the token and callback URL
/// each of K, B and S carried; and every interaction the collector reported,
/// with the round's window and excluded set. A flow the round does not have
/// is left out, so the oracle names it missing.
pub fn callback_observations(
    run: &RunId,
    round: &AcquiredRound,
) -> Result<CallbackObservations, RoundError> {
    use crate::verification::{
        observations::{OracleRef, Subject},
        ssrf_callback::{CallbackFlowId, registry},
    };
    let callback = round.callback.as_ref().ok_or(RoundError::Wire)?;
    let mut selected: BTreeMap<RoundFlow, &AcquiredFlow> = BTreeMap::new();
    for flow in &round.flows {
        if matches!(
            flow.reference.step.as_str().rsplit('.').next(),
            Some("request" | "retry")
        ) {
            selected.insert(flow.contract, flow);
        }
    }
    let subjects = round
        .identities
        .iter()
        .map(|identity| (identity.contract, identity.subject_digest.as_ref()))
        .collect::<BTreeMap<_, _>>();
    let mut flows = Vec::with_capacity(CallbackFlowId::REQUIRED.len());
    for (id, contract, token) in [
        (CallbackFlowId::I1, RoundFlow::I1, None),
        (CallbackFlowId::K, RoundFlow::K, Some(&callback.probe)),
        (CallbackFlowId::B, RoundFlow::B, Some(&callback.baseline)),
        (CallbackFlowId::S, RoundFlow::S, Some(&callback.stimulus)),
        (CallbackFlowId::I2, RoundFlow::I2, None),
    ] {
        let Some(flow) = selected.get(&contract) else {
            continue;
        };
        let subject = match subjects.get(&contract).copied().flatten() {
            Some(digest) if id.is_identity() => Some(Subject::from(wire_text(digest.as_str())?)),
            _ => None,
        };
        flows.push(SavedCallbackFlow {
            flow: id,
            run: run.clone(),
            sequence: flow.sequence,
            completeness: flow.reference.completeness,
            sent_at: callback
                .sent_at
                .get(&contract)
                .cloned()
                .ok_or(RoundError::Wire)?,
            original: flow.reference.original.clone(),
            body: flow.response_body.clone(),
            subject,
            token: token.map(|callback| callback.minted.clone()),
            callback_url: token.map(|callback| wire_text(&callback.url)).transpose()?,
        });
    }
    Ok(CallbackObservations {
        schema: wire_text(registry::OBSERVATION_SCHEMA)?,
        oracle: OracleRef {
            id: wire_text(registry::ORACLE_ID)?,
            version: wire_text(registry::ORACLE_VERSION)?,
        },
        run: run.clone(),
        round: round.number,
        // A run with no login waits for a later bone (bn-2bzi plan): the
        // actor always has a session here.
        anonymous: false,
        window_ms: callback.window_ms,
        excluded: callback.excluded.clone(),
        flows,
        interactions: callback.interactions.clone(),
    })
}

/// What a plant gave: the object's key when it was created, the step's flows,
/// and the status the target answered.
type Planted = (Option<String>, Vec<AcquiredFlow>, Option<u16>);

/// The create of one plant: the entry's shape with a fresh nonce put in
/// where the create names `{nonce}`, and the collection URL it is sent to.
pub(crate) struct PlantCreate {
    pub(crate) shape: operator_registry::Shape,
    pub(crate) url: WireText,
    pub(crate) nonce: Option<String>,
    /// The create's collection with the nonce put in; a create after setup
    /// steps still names their `{setup.NAME}` values (M3.7).
    collection: String,
    origin: TargetOrigin,
}

impl PlantCreate {
    /// A nonce is minted only for a create that names `{nonce}`, so every
    /// other create's request bytes and canaries are unchanged. The mint never
    /// repeats a value, so no two plants, in a round or across rounds, share
    /// a nonce, and no nonce is a canary.
    pub(crate) fn new<E: Entropy>(
        operations: &RegisteredOperations,
        origin: &TargetOrigin,
        mint: &mut CanaryMint<E>,
    ) -> Result<Self, RoundError> {
        let property = operations.property()?;
        Self::of(&property.shape, &property.collection, origin, mint)
    }

    pub(crate) fn of<E: Entropy>(
        shape: &operator_registry::Shape,
        collection: &str,
        origin: &TargetOrigin,
        mint: &mut CanaryMint<E>,
    ) -> Result<Self, RoundError> {
        if !shape.uses_nonce() {
            return Ok(Self {
                shape: shape.clone(),
                url: origin.join(collection)?,
                nonce: None,
                collection: collection.to_owned(),
                origin: origin.clone(),
            });
        }
        let nonce = String::from(mint.mint()?);
        let collection = operator_registry::put_nonce(collection, &nonce);
        Ok(Self {
            shape: shape.with_nonce(&nonce),
            url: origin.join(&collection)?,
            nonce: Some(nonce),
            collection,
            origin: origin.clone(),
        })
    }

    fn record(&self, acquired: &mut AcquiredRound, contract: RoundFlow) {
        if let Some(nonce) = &self.nonce {
            acquired.nonces.insert(contract, nonce.clone());
        }
    }

    /// The plant step's actions: the create alone, or each setup step and
    /// then the create (M3.7). Setup steps and a create that name a bound
    /// value are planned with `{setup.NAME}` as written and completed when
    /// they are sent.
    pub(crate) fn actions(
        &self,
        session: SessionName,
        canaries: &[PlantedCanary],
    ) -> Result<Vec<RequestAction>, RoundError> {
        let mut create = plant_action(&self.shape, self.url.clone(), session.clone(), canaries)?;
        if self.shape.setup.is_empty() {
            return Ok(vec![create]);
        }
        let link = |kind| {
            Some(Box::new(SetupLink {
                origin: self.origin.clone(),
                kind,
            }))
        };
        let mut actions = Vec::with_capacity(self.shape.setup.len() + 1);
        for (index, step) in self.shape.setup.iter().enumerate() {
            let mut action = setup_request(step, &self.origin, session.clone())?;
            action.setup = link(SetupKind::Step {
                index: index + 1,
                step: step.clone(),
            });
            actions.push(action);
        }
        create.setup = link(SetupKind::Create {
            shape: Box::new(self.shape.clone()),
            collection: self.collection.clone(),
            canaries: canaries.to_vec(),
        });
        actions.push(create);
        Ok(actions)
    }
}

#[allow(clippy::too_many_arguments)]
fn plant_object<I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    shape: &operator_registry::Shape,
    round: u64,
    contract: RoundFlow,
    object: CleanupObjectRole,
    actions: Vec<RequestAction>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<Planted, RoundError> {
    let (plant_step, plant_request_digest) = step_identity(operations, round, contract, &actions)?;
    let mut cleanup = RunCleanup {
        round,
        object,
        plant_step,
        plant_request_digest,
        object_id: None,
        delete_key: None,
        ownership: CleanupOwnership::Pending,
        cleanup_step: None,
        cleanup_request_digest: None,
        flow_id_floor: None,
        instrument_reference: None,
        effects: None,
        response_status: None,
        confirm_status: None,
        flows: Vec::new(),
        outcome: CleanupObjectOutcome::Owed,
    };
    store.record_cleanup(run, &cleanup)?;
    let execution = match execute_step(store, run, operations, round, contract, actions, io, state)
    {
        Ok(execution) => execution,
        Err(error) => {
            if state.steps.contains_key(&plant_step) {
                cleanup.ownership = CleanupOwnership::Unknown;
            } else {
                cleanup.ownership = CleanupOwnership::NotCreated;
                cleanup.outcome = CleanupObjectOutcome::NotRequired;
            }
            store.record_cleanup(run, &cleanup)?;
            return Err(error);
        }
    };
    // The create is the step's last action, after any setup steps (M3.7).
    // A setup step that bound no value stops the step before its create:
    // the create was never sent, so it created nothing. What setup steps
    // made is the target's, not a planted object, and is not removed.
    let setup = shape.setup.len();
    let Some(action) = execution.actions.get(setup) else {
        let status = execution.actions.last().ok_or(RoundError::Wire)?.status;
        cleanup.ownership = CleanupOwnership::NotCreated;
        cleanup.outcome = CleanupObjectOutcome::NotRequired;
        store.record_cleanup(run, &cleanup)?;
        return Ok((None, execution.flows, status));
    };
    let created = &action.flows;
    // The plant's own shape: its key pointer may name the plant's nonce. A
    // declared delete key the response does not name leaves creation
    // unestablished: no removal could reach the object (bn-2pvh).
    let delete_key = delete_key_for(created, shape);
    match plant_ownership(
        shape,
        action.effect,
        action.status,
        object_id_for(created, shape)
            .ok()
            .filter(|_| delete_key.is_ok()),
    ) {
        (CleanupOwnership::Established, Some(id)) => {
            cleanup.object_id = Some(id.clone().try_into().map_err(|_| RoundError::Wire)?);
            // Recorded with the object key, in the same write, so a removal
            // and any recovery use this value and never derive it again.
            cleanup.delete_key = delete_key
                .ok()
                .flatten()
                .map(WireText::try_from)
                .transpose()
                .map_err(|_| RoundError::Wire)?;
            cleanup.ownership = CleanupOwnership::Established;
            store.record_cleanup(run, &cleanup)?;
            Ok((Some(id), execution.flows, action.status))
        }
        (ownership, _) => {
            cleanup.ownership = ownership;
            if ownership == CleanupOwnership::NotCreated {
                cleanup.outcome = CleanupObjectOutcome::NotRequired;
            }
            store.record_cleanup(run, &cleanup)?;
            // The step is complete and its flows are evidence. A verify
            // cannot go on without the object; a retest records that the
            // owner could not create one (the legitimate path failed).
            Ok((None, execution.flows, action.status))
        }
    }
}

/// Whether this round's owner identity probe (`I1`) named no subject although
/// an earlier round's did: the target ended the owner's session during the
/// run. The round then stops before its plant rather than send a create the
/// target can only refuse, which would leave that plant's cleanup owed and
/// blame the create (bn-2w4w), or in a retest read as the build's regression
/// (bn-xg1p). `owner_seen` carries the origins whose owner an earlier round
/// named: a paired retest's two builds hold separate sessions, so an owner
/// named on the vulnerable build says nothing of the build under test.
fn owner_session_ended(
    round: &AcquiredRound,
    origin: &TargetOrigin,
    owner_seen: &mut BTreeSet<String>,
) -> bool {
    let named = round
        .identities
        .iter()
        .any(|identity| identity.contract == RoundFlow::I1 && identity.subject_digest.is_some());
    let origin = origin.0.as_str();
    if named {
        owner_seen.insert(origin.to_owned());
        false
    } else {
        owner_seen.contains(origin)
    }
}

/// Whether this round's owner identity probe named a subject at `I1` and
/// none at `I3`: the target ended the owner's session inside the round.
fn owner_session_ended_within(round: &AcquiredRound) -> bool {
    let named = |contract: RoundFlow| {
        round
            .identities
            .iter()
            .find(|identity| identity.contract == contract)
            .map(|identity| identity.subject_digest.is_some())
    };
    named(RoundFlow::I1) == Some(true) && named(RoundFlow::I3) == Some(false)
}

/// Why a plant gave no object: a 4xx or 5xx answer is the target refusing or
/// failing the create and names its status; any other answer (a 2xx without a
/// usable key, no answer) leaves the object's identity unestablished.
fn plant_failure(status: Option<u16>) -> RoundError {
    match status {
        Some(status) if (400..600).contains(&status) => RoundError::PlantRefused(status),
        _ => RoundError::ObjectNotEstablished,
    }
}

/// The M1.5.2.3 creation rule. Only an observed `201` whose complete terminal
/// body names a valid object ID establishes that this send created the
/// object, and only that carries removal authority (INV-40). A send with no
/// effect created nothing. Anything else leaves creation unknown: nothing is
/// removed and cleanup stays owed.
pub(crate) fn plant_ownership(
    shape: &operator_registry::Shape,
    effect: Effect,
    status: Option<u16>,
    id: Option<String>,
) -> (CleanupOwnership, Option<String>) {
    match id {
        Some(id)
            if effect == Effect::Observed
                && creation_status_accepted(shape, status)
                && operator_registry::valid_key(&id, shape.key_slashes) =>
        {
            (CleanupOwnership::Established, Some(id))
        }
        _ if effect == Effect::None => (CleanupOwnership::NotCreated, None),
        _ => (CleanupOwnership::Unknown, None),
    }
}

/// The statuses that can establish a creation. The compiled fixture answers
/// `201`. An operator entry may answer `200` or `201` when its key rule
/// extracts a key, and `204` only when the key rule is `location`.
pub(crate) fn creation_status_accepted(
    shape: &operator_registry::Shape,
    status: Option<u16>,
) -> bool {
    match status {
        Some(201) => true,
        Some(200) => shape.lenient,
        Some(204) => shape.lenient && shape.key == "location",
        _ => false,
    }
}

/// Hold a final verify round's primary object (bn-23m6): fix its removal
/// and confirming read now, from the values recorded with its plant, exactly
/// as `C` would send them. A removal that cannot be formed is not held; the
/// round's `C` then removes the object as before. `reader` is the actor
/// values of the principal whose read the replay repeats, `owner` the
/// owner's, who confirms the removal (bn-3msb).
#[allow(clippy::too_many_arguments)]
fn hold_primary(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    round: u64,
    origin: &TargetOrigin,
    id: &str,
    reader: &ActorValues,
    owner: &ActorValues,
) -> Result<bool, RoundError> {
    let property = operations.property()?;
    let Some(stored) = store
        .recover_cleanup(run)?
        .into_iter()
        .find(|item| item.round == round && item.object == CleanupObjectRole::Primary)
    else {
        return Ok(false);
    };
    if stored.object_id.as_ref().map(WireText::as_str) != Some(id) {
        return Ok(false);
    }
    let removal = match (&property.shape.delete_key, &stored.delete_key) {
        (None, None) => item_url(origin, &property.shape.delete, id),
        (Some(_), Some(key)) => delete_url(origin, &property.shape.delete, key.as_str()),
        _ => return Ok(false),
    };
    // The replay reads where the treatment read; the release confirms its
    // removal on the item route (bn-b9xy).
    let (Ok(removal), Ok(read), Ok(confirm)) = (
        removal,
        actor_item_url(origin, &property.read_path, id, reader),
        actor_item_url(origin, &property.confirm_path, id, owner),
    ) else {
        return Ok(false);
    };
    store.hold_reproduction(
        run,
        round,
        property.owner_session.as_str(),
        removal.as_str(),
        read.as_str(),
        confirm.as_str(),
    )?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn cleanup_objects<I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    round: u64,
    origin: &TargetOrigin,
    objects: &[(CleanupObjectRole, Option<&str>)],
    owner_actor: &ActorValues,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<StepExecution, RoundError> {
    let property = operations.property()?;
    // A round with any uncertain plant response sends no DELETE at all.
    // Any sibling whose creation was established remains explicitly owed.
    if objects.iter().any(|(_, id)| id.is_none()) {
        return Ok(StepExecution {
            flows: Vec::new(),
            actions: Vec::new(),
        });
    }
    let eligible = objects
        .iter()
        .filter_map(|(object, id)| id.map(|id| (*object, id)))
        .collect::<Vec<_>>();
    if eligible.is_empty() {
        return Ok(StepExecution {
            flows: Vec::new(),
            actions: Vec::new(),
        });
    }
    // The removal fills the delete route from the value recorded with the
    // plant: the delete key when the resource declares one (bn-2pvh), else
    // the object key. The confirming read always takes the object key.
    let recorded = store.recover_cleanup(run)?;
    let actions = eligible
        .iter()
        .map(|(object, id)| {
            let stored = recorded
                .iter()
                .find(|item| item.round == round && item.object == *object)
                .ok_or(RoundError::Store(StoreError::SelectorNotFound))?;
            if stored.object_id.as_ref().map(WireText::as_str) != Some(*id) {
                return Err(RoundError::Store(StoreError::Conflict));
            }
            let removal = match (&property.shape.delete_key, &stored.delete_key) {
                (None, None) => item_url(origin, &property.shape.delete, id)?,
                (Some(_), Some(key)) => delete_url(origin, &property.shape.delete, key.as_str())?,
                _ => return Err(RoundError::Store(StoreError::Conflict)),
            };
            Ok(RequestAction::cleanup(
                removal,
                property.owner_session.clone(),
                *object,
                // Confirmed on the item route, never a lead-chosen one, as
                // the owner, in the owner's container (bn-3msb).
                actor_item_url(origin, &property.confirm_path, id, owner_actor)?,
            ))
        })
        .collect::<Result<Vec<_>, RoundError>>()?;
    let (cleanup_step, _) = step_identity(operations, round, RoundFlow::C, &actions)?;
    // The RunStep below binds the frozen batch and order. Each object also
    // binds its own one-action request so recovery never has to infer which
    // DELETE crossed a dispatch boundary.
    for ((object, _), action) in eligible.iter().zip(&actions) {
        let (_, cleanup_request_digest) = step_identity(
            operations,
            round,
            RoundFlow::C,
            std::slice::from_ref(action),
        )?;
        let mut cleanup = store
            .recover_cleanup(run)?
            .into_iter()
            .find(|item| item.round == round && item.object == *object)
            .ok_or(RoundError::Store(StoreError::SelectorNotFound))?;
        cleanup.cleanup_step = Some(cleanup_step);
        cleanup.cleanup_request_digest = Some(cleanup_request_digest);
        store.record_cleanup(run, &cleanup)?;
    }
    match execute_step(
        store,
        run,
        operations,
        round,
        RoundFlow::C,
        actions,
        io,
        state,
    ) {
        Ok(execution) => Ok(execution),
        Err(RoundError::Passive(_)) if !state.steps.contains_key(&cleanup_step) => {
            Ok(StepExecution {
                flows: Vec::new(),
                actions: Vec::new(),
            })
        }
        Err(error) => Err(error),
    }
}

fn cleanup_record(
    store: &Store,
    run: &RunId,
    round: u64,
    object: CleanupObjectRole,
) -> Result<RunCleanup, RoundError> {
    store
        .recover_cleanup(run)?
        .into_iter()
        .find(|item| item.round == round && item.object == object)
        .ok_or(RoundError::Store(StoreError::SelectorNotFound))
}

fn begin_cleanup_action(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    round: u64,
    object: CleanupObjectRole,
    floor: Option<u64>,
) -> Result<(), RoundError> {
    let mut cleanup = cleanup_record(store, run, round, object)?;
    cleanup.flow_id_floor = floor;
    cleanup.effects = None;
    cleanup.outcome = CleanupObjectOutcome::InFlight;
    store.record_cleanup(run, &cleanup)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_cleanup_action(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    round: u64,
    object: CleanupObjectRole,
    reference: WireText,
    effect: Effect,
    status: Option<u16>,
    confirm_status: Option<u16>,
    flows: &[AcquiredFlow],
    outcome: CleanupObjectOutcome,
) -> Result<(), RoundError> {
    let mut cleanup = cleanup_record(store, run, round, object)?;
    cleanup.instrument_reference = Some(reference);
    cleanup.effects = Some(effect);
    cleanup.response_status = status;
    cleanup.confirm_status = confirm_status;
    cleanup.flows = flows.iter().map(|flow| flow.reference.clone()).collect();
    cleanup.outcome = outcome;
    store.record_cleanup(run, &cleanup)?;
    Ok(())
}

fn cleanup_outcome(
    effect: Effect,
    status: Option<u16>,
    flows: &[AcquiredFlow],
) -> CleanupObjectOutcome {
    removal_outcome(effect, status, terminal_complete(flows))
}

fn terminal_complete(flows: &[AcquiredFlow]) -> bool {
    terminal_flow(flows).is_some_and(|flow| flow.reference.completeness == Completeness::Complete)
}

/// Whether a removal's answer is confirmed by one owner read before it can
/// clear the obligation: an observed 2xx other than `204` whose terminal flow
/// is complete (bn-3e9a). Many targets answer DELETE with `200`; the status
/// alone says nothing about whether the object is gone.
pub(crate) fn removal_needs_confirmation(
    effect: Effect,
    status: Option<u16>,
    terminal_complete: bool,
) -> bool {
    effect == Effect::Observed
        && terminal_complete
        && status.is_some_and(|status| (200..300).contains(&status) && status != 204)
}

/// The outcome of a removal the owner's confirming read observed: an observed
/// `404` or `410` with a complete terminal flow shows the object gone.
/// Anything else, including no observation, leaves the removal unknown; the
/// read is never repeated.
pub(crate) fn confirmed_removal_outcome(
    effect: Effect,
    status: Option<u16>,
    terminal_complete: bool,
) -> CleanupObjectOutcome {
    match (effect, status) {
        (Effect::Observed, Some(404 | 410)) if terminal_complete => CleanupObjectOutcome::Complete,
        _ => CleanupObjectOutcome::Unknown,
    }
}

/// One removal's outcome. Only an observed `204` with a complete terminal
/// flow clears the obligation by itself; a removal for which
/// [`removal_needs_confirmation`] holds is settled by its confirming read.
pub(crate) fn removal_outcome(
    effect: Effect,
    status: Option<u16>,
    terminal_complete: bool,
) -> CleanupObjectOutcome {
    match (effect, status) {
        (Effect::Observed, Some(204)) if terminal_complete => CleanupObjectOutcome::Complete,
        (Effect::Observed, Some(204)) => CleanupObjectOutcome::Unknown,
        (Effect::Observed, Some(status)) if (200..300).contains(&status) => {
            CleanupObjectOutcome::Unknown
        }
        (Effect::Observed, None) => CleanupObjectOutcome::Unknown,
        (Effect::Observed | Effect::None, _) => CleanupObjectOutcome::Failed,
        (Effect::Unknown, _) => CleanupObjectOutcome::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_step<I: RoundIo>(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    operations: &RegisteredOperations,
    round: u64,
    contract: RoundFlow,
    actions: Vec<RequestAction>,
    io: &mut I,
    state: &mut AcquisitionState,
) -> Result<StepExecution, RoundError> {
    let dispatch = operations
        .dispatch_spec(contract.as_str())
        .ok_or(RoundError::AdmissionMismatch)?;
    let expected_session = operations
        .session(dispatch.principal)
        .ok_or(RoundError::AdmissionMismatch)?
        .as_str();
    let valid_action_count = actions.len() as u64 == dispatch.actions
        || contract == RoundFlow::C && (1..=dispatch.actions).contains(&(actions.len() as u64))
        // A step recorded and not sent: only a retest round whose owner could
        // not create the object it would read plans one.
        || actions.is_empty();
    if !valid_action_count
        || actions
            .iter()
            .any(|action| action.kind != "send" || action.session != expected_session)
        || actions
            .iter()
            .any(|action| (contract == RoundFlow::C) != action.cleanup_object.is_some())
    {
        return Err(RoundError::AdmissionMismatch);
    }
    let (number, request_digest) = step_identity(operations, round, contract, &actions)?;
    let floor = io.flow_floor()?;
    let mut step = RunStep {
        number,
        step: format!("round.{round}.{}", contract.as_str())
            .try_into()
            .map_err(|_| RoundError::Wire)?,
        request_digest,
        flow_id_floor: floor,
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    };
    // A pause for `scourge run cancel` (M2.3.4): earlier step outcomes are
    // durable and no store transaction is open.
    #[cfg(feature = "fault-injection")]
    crate::fault::pause(crate::fault::CANCEL_WINDOW, step.step.as_str());
    // The durable recovery boundary. No call below this line may reach the
    // target until this transaction commits. A requested cancellation
    // refuses a new step intent here.
    store.record_step(run, &step)?;
    state.steps.insert(number, step.clone());
    let accepted = store.recover_run(run)?;
    if accepted.id != *run || accepted.request_key.as_str().is_empty() {
        return Err(RoundError::AdmissionMismatch);
    }
    io.bind_step(StepDispatchBinding {
        run_id: run.clone(),
        request_key: accepted.request_key,
        step_number: number,
        step: step.step.clone(),
        request_digest: step.request_digest.clone(),
    })?;

    // §7.5 "during the instrument's budget draw" and "step intent persisted,
    // response unavailable" stop inside this step's spending calls.
    #[cfg(feature = "fault-injection")]
    let _fault_site = crate::fault::step(step.step.as_str());
    let mut retained = HashSet::new();
    let mut acquired = Vec::new();
    let mut action_executions = Vec::new();
    let mut effect = Effect::None;
    let mut primary_reference = None;
    macro_rules! fail_step {
        ($error:expr, $object:expr) => {{ fail_step!($error, $object, None) }};
        ($error:expr, $object:expr, $refusal:expr) => {{
            return finish_failed_step(
                store,
                run,
                round,
                contract,
                $object,
                state,
                step,
                primary_reference,
                acquired,
                action_executions,
                $refusal,
                $error,
            );
        }};
    }
    // A removal answered with a 2xx other than 204 is followed at once by
    // its confirming read (bn-3e9a). The read is queued here, never planned
    // again, so a step is the only place it is ever sent.
    let mut queue = actions
        .into_iter()
        .collect::<std::collections::VecDeque<_>>();
    let mut unconfirmed: Option<ActionExecution> = None;
    // The values a plant step's setup steps bound (M3.7), put into each
    // later setup step and the create as it is sent.
    let mut bound = BTreeMap::new();
    while let Some(planned) = queue.pop_front() {
        let link = planned.setup.clone();
        let resolved;
        let action = match &link {
            Some(link) => match link.resolve(&planned, &bound) {
                Some(action) => {
                    resolved = action;
                    &resolved
                }
                // Every value a step names was bound before it, or the step
                // stopped there; nothing is sent that names an unbound one.
                None => fail_step!(RoundError::Wire, None),
            },
            None => &planned,
        };
        let object = action.cleanup_object;
        let read = if action.confirming { "read." } else { "" };
        if let Some(object) = object
            && !action.confirming
        {
            begin_cleanup_action(store, run, round, object, floor)?;
        }
        let action_start = acquired.len();
        let receipt = match io.dispatch(action) {
            Ok(receipt) => {
                // §7.5 "verifier killed mid-run": the instrument has sent
                // and answered, and nothing of its reply is persisted yet.
                #[cfg(feature = "fault-injection")]
                crate::fault::reach(crate::fault::VERIFIER_KILLED_MID_RUN, step.step.as_str());
                receipt
            }
            Err(error) => {
                if let Some(failure) = io.take_dispatch_failure() {
                    // Keep the step unlinked until Investigation publishes
                    // the authority. For a partial cleanup batch, mark the
                    // current action's missing observation separately from
                    // the original flows of earlier successful actions.
                    primary_reference = None;
                    if !step.flows.is_empty() {
                        let role = match object {
                            Some(CleanupObjectRole::Primary) => "primary",
                            Some(CleanupObjectRole::Control) => "control",
                            None => fail_step!(RoundError::AdmissionMismatch, object),
                        };
                        let missing = Flow {
                            step: format!("C.{role}.{read}request")
                                .parse()
                                .expect("compiled cleanup role"),
                            flow_id: None,
                            original: None,
                            completeness: Completeness::Missing,
                            decoder: None,
                        };
                        state.sequence = match state.sequence.checked_add(1) {
                            Some(sequence) => sequence,
                            None => fail_step!(RoundError::Wire, object),
                        };
                        step.flows.push(missing.clone());
                        acquired.push(AcquiredFlow {
                            contract,
                            sequence: state.sequence,
                            reference: missing,
                            response_body: Vec::new(),
                            response_head: None,
                            sent_body: None,
                        });
                    }
                    if let UnresolvedDispatch::WithOriginal(failure) = failure {
                        state.pending_dispatch_failures.push(*failure);
                    }
                }
                let typed_refusal = match attach_eligible_pre_dispatch_refusal(
                    io,
                    primary_reference.is_some(),
                    &acquired,
                    &action_executions,
                ) {
                    Ok(refusal) => refusal,
                    Err(attach_error) => fail_step!(attach_error, object),
                };
                fail_step!(error, object, typed_refusal)
            }
        };
        let action_effect = combine_effect(Effect::None, receipt.dispatch);
        let action_reference = match dispatch_reference(receipt.dispatch) {
            Ok(reference) => reference,
            Err(error) => fail_step!(error, object),
        };
        effect = combine_effect(effect, receipt.dispatch);
        if primary_reference.is_none() {
            primary_reference = Some(action_reference.clone());
        }
        if let Some(object) = object
            && !action.confirming
        {
            update_cleanup_action(
                store,
                run,
                round,
                object,
                action_reference.clone(),
                action_effect,
                receipt.status,
                None,
                &[],
                CleanupObjectOutcome::InFlight,
            )?;
        }
        let terminal_response = receipt
            .flows
            .iter()
            .rposition(|flow| matches!(flow.role, FlowRole::Request | FlowRole::Retry));
        for (sent_index, sent) in receipt.flows.into_iter().enumerate() {
            let label = if contract == RoundFlow::C {
                let object = match action.cleanup_object {
                    Some(CleanupObjectRole::Primary) => "primary",
                    Some(CleanupObjectRole::Control) => "control",
                    None => fail_step!(RoundError::AdmissionMismatch, object),
                };
                format!("C.{object}.{read}{}", flow_role(sent.role))
            } else if let Some((index, _)) = link.as_ref().and_then(|link| link.step()) {
                format!(
                    "{}.setup.{index}.{}",
                    contract.as_str(),
                    flow_role(sent.role)
                )
            } else {
                format!("{}.{}", contract.as_str(), flow_role(sent.role))
            };
            match sent.reference {
                FlowReference::Missing => {
                    state.sequence = match state.sequence.checked_add(1) {
                        Some(sequence) => sequence,
                        None => fail_step!(RoundError::Wire, object),
                    };
                    let reference = Flow {
                        step: match label.clone().try_into() {
                            Ok(label) => label,
                            Err(_) => fail_step!(RoundError::Wire, object),
                        },
                        flow_id: None,
                        original: None,
                        completeness: Completeness::Missing,
                        decoder: None,
                    };
                    step.flows.push(reference.clone());
                    acquired.push(AcquiredFlow {
                        contract,
                        sequence: state.sequence,
                        reference,
                        response_body: Vec::new(),
                        response_head: None,
                        sent_body: None,
                    });
                }
                FlowReference::Retained(id) => {
                    if floor.is_some_and(|floor| id <= floor) {
                        fail_step!(RoundError::FlowBeforeFloor, object);
                    }
                    if !retained.insert(id) {
                        fail_step!(RoundError::DuplicateFlow, object);
                    }
                    let readback = match io.read_flow(id) {
                        Ok(readback) => readback,
                        Err(error) => fail_step!(error, object),
                    };
                    if readback.id != id
                        || matches!(sent.role, FlowRole::Request | FlowRole::Retry)
                            && (readback.url.as_deref() != Some(action.url.as_str())
                                || readback.method.as_deref() != Some(action.method.as_str()))
                        || terminal_response == Some(sent_index)
                            && readback.status != receipt.status
                    {
                        fail_step!(RoundError::ReadbackMismatch, object);
                    }
                    let key = flow_original_key(round, number, flow_role(sent.role), id);
                    if let Err(error) = io.attach(&key, &readback.original) {
                        fail_step!(error, object);
                    }
                    state.sequence = match state.sequence.checked_add(1) {
                        Some(sequence) => sequence,
                        None => fail_step!(RoundError::Wire, object),
                    };
                    let reference = Flow {
                        step: match label.try_into() {
                            Ok(label) => label,
                            Err(_) => fail_step!(RoundError::Wire, object),
                        },
                        flow_id: Some(id),
                        original: None,
                        completeness: readback.completeness,
                        decoder: None,
                    };
                    let flow_index = step.flows.len();
                    step.flows.push(reference.clone());
                    state.pending.push(PendingOriginal {
                        step: number,
                        flow: flow_index,
                        key,
                    });
                    acquired.push(AcquiredFlow {
                        contract,
                        sequence: state.sequence,
                        reference,
                        response_body: readback.response_body,
                        response_head: readback.response_head,
                        sent_body: readback.sent_body,
                    });
                }
            }
        }
        let action_execution = ActionExecution {
            reference: action_reference,
            effect: action_effect,
            status: receipt.status,
            flows: acquired[action_start..].to_vec(),
        };
        // Persist this action's exact C flows before its terminal per-object
        // cleanup outcome. Recovery must never observe a completed removal
        // whose dispatch evidence is absent from the frozen batch step.
        if object.is_some() {
            store.record_step(run, &step)?;
            state.steps.insert(number, step.clone());
            io.after_cleanup_flow_commit(&step)?;
        }
        if let Some(object) = object {
            // The removal's own answer is kept on its object; a confirming
            // read adds its flows after the removal's and decides the
            // outcome. Only an observed 404 or 410 shows the object gone.
            let (removal, flows, outcome, confirm_status) = if action.confirming {
                let removal = match unconfirmed.take() {
                    Some(removal) => removal,
                    None => fail_step!(RoundError::AdmissionMismatch, Some(object)),
                };
                let outcome = confirmed_removal_outcome(
                    action_execution.effect,
                    action_execution.status,
                    terminal_complete(&action_execution.flows),
                );
                let flows = [removal.flows.as_slice(), action_execution.flows.as_slice()].concat();
                // The read's own status is kept with the removal's, so the
                // store can check a complete row was confirmed (bn-37lp).
                let confirm_status = action_execution
                    .status
                    .filter(|_| action_execution.effect == Effect::Observed);
                (removal, flows, Some(outcome), confirm_status)
            } else if removal_needs_confirmation(
                action_execution.effect,
                action_execution.status,
                terminal_complete(&action_execution.flows),
            ) && let Some(confirmation) = action.confirmation()
            {
                queue.push_front(confirmation);
                unconfirmed = Some(action_execution.clone());
                (action_execution.clone(), Vec::new(), None, None)
            } else {
                let outcome = cleanup_outcome(
                    action_execution.effect,
                    action_execution.status,
                    &action_execution.flows,
                );
                (
                    action_execution.clone(),
                    action_execution.flows.clone(),
                    Some(outcome),
                    None,
                )
            };
            if let Some(outcome) = outcome {
                update_cleanup_action(
                    store,
                    run,
                    round,
                    object,
                    removal.reference,
                    removal.effect,
                    removal.status,
                    confirm_status,
                    &flows,
                    outcome,
                )?;
            }
        }
        // A setup step that binds no value stops the plant step here: its
        // later steps and its create are not sent (M3.7).
        if let Some((_, step)) = link.as_ref().and_then(|link| link.step()) {
            match setup_binding(
                step,
                action_execution.effect,
                action_execution.status,
                complete_body(&action_execution.flows),
            ) {
                Some(values) => bound.extend(values),
                None => queue.clear(),
            }
        }
        action_executions.push(action_execution);
        // Teapot's session CSRF tracking replaced a token value this send
        // carried, or fetched a page first: an instrument edit of the
        // verifier's send, refused once its flows are kept (bn-22su).
        if receipt.csrf_edited {
            fail_step!(
                RoundError::InstrumentEdit(GateRefusalReason::SessionBehavior),
                object
            );
        }
    }
    step.instrument_reference = primary_reference;
    step.effects = Some(effect);
    store.record_step(run, &step)?;
    state.steps.insert(number, step);
    Ok(StepExecution {
        flows: acquired,
        actions: action_executions,
    })
}

fn step_identity(
    operations: &RegisteredOperations,
    round: u64,
    contract: RoundFlow,
    actions: &[RequestAction],
) -> Result<(u64, Sha256Digest), RoundError> {
    let number = contract
        .step_number(operations.recipe, round)
        .ok_or(RoundError::Wire)?;
    let intent = RequestIntent {
        registry: REGISTRY_ID,
        registry_digest: &operations.registry_digest,
        round,
        flow: contract.as_str(),
        actions,
    };
    let request = serde_json::to_vec(&intent).map_err(|_| RoundError::Wire)?;
    Ok((number, Sha256Digest::of(&request)))
}

#[allow(clippy::too_many_arguments)]
fn finish_failed_step(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    round: u64,
    contract: RoundFlow,
    object: Option<CleanupObjectRole>,
    state: &mut AcquisitionState,
    mut step: RunStep,
    instrument_reference: Option<WireText>,
    acquired: Vec<AcquiredFlow>,
    actions: Vec<ActionExecution>,
    typed_refusal: Option<PreDispatchRefusal>,
    error: RoundError,
) -> Result<StepExecution, RoundError> {
    step.instrument_reference = instrument_reference;
    step.effects = Some(Effect::Unknown);
    let typed_refusal = typed_refusal.filter(|refusal| {
        step.instrument_reference.is_none()
            && acquired.is_empty()
            && actions.is_empty()
            && refusal.action_index == 1
    });
    if let Some(refusal) = typed_refusal {
        store.record_step(run, &step)?;
        state.pending_refusals.push(PendingRefusal {
            key: refusal_evidence_key(&refusal),
            refusal,
        });
    } else {
        store.record_step(run, &step)?;
    }
    state.steps.insert(step.number, step.clone());
    if let Some(object) = object {
        let mut cleanup = cleanup_record(store, run, round, object)?;
        let prefix = match object {
            CleanupObjectRole::Primary => "C.primary.",
            CleanupObjectRole::Control => "C.control.",
        };
        cleanup.flows = step
            .flows
            .iter()
            .filter(|flow| flow.step.as_str().starts_with(prefix))
            .cloned()
            .collect();
        cleanup.effects = Some(match cleanup.effects {
            Some(Effect::Observed) => Effect::Observed,
            _ => Effect::Unknown,
        });
        cleanup.outcome = CleanupObjectOutcome::Unknown;
        store.record_cleanup(run, &cleanup)?;
    }
    if contract == RoundFlow::C {
        Ok(StepExecution {
            flows: acquired,
            actions,
        })
    } else {
        Err(error)
    }
}

fn attach_eligible_pre_dispatch_refusal<I: RoundIo>(
    io: &mut I,
    has_primary_reference: bool,
    acquired: &[AcquiredFlow],
    actions: &[ActionExecution],
) -> Result<Option<PreDispatchRefusal>, RoundError> {
    let refusal = io.take_pre_dispatch_refusal().filter(|refusal| {
        !has_primary_reference
            && acquired.is_empty()
            && actions.is_empty()
            && refusal.action_index == 1
    });
    Ok(refusal)
}

pub(crate) fn combine_effect(current: Effect, dispatch: DispatchEvidence) -> Effect {
    match (current, dispatch) {
        (_, DispatchEvidence::NoFlow { .. }) => Effect::Unknown,
        (Effect::Unknown, _) => Effect::Unknown,
        (_, DispatchEvidence::Flow { .. }) => Effect::Observed,
        (effect, DispatchEvidence::NotSent { .. }) => effect,
    }
}

fn dispatch_reference(dispatch: DispatchEvidence) -> Result<WireText, RoundError> {
    let value = match dispatch {
        DispatchEvidence::Flow { flow } => format!("flow:{flow}"),
        DispatchEvidence::NoFlow { .. } => "sent:no-flow".to_owned(),
        DispatchEvidence::NotSent { .. } => "not-sent".to_owned(),
    };
    value.try_into().map_err(|_| RoundError::Wire)
}

pub(crate) fn flow_original_key(round: u64, step: u64, role: &str, id: u64) -> String {
    format!("r{round}-s{step}-{role}-{id}")
}

fn flow_role(role: FlowRole) -> &'static str {
    match role {
        FlowRole::Request => "request",
        FlowRole::Redirect => "redirect",
        FlowRole::Login => "login",
        FlowRole::Retry => "retry",
    }
}

pub(crate) fn plant_canaries<E: Entropy>(
    fields: &[FieldSpec],
    mint: &mut CanaryMint<E>,
) -> Result<Vec<PlantedCanary>, RoundError> {
    fields
        .iter()
        .map(|field| {
            Ok(PlantedCanary {
                field: field
                    .json_name
                    .to_owned()
                    .try_into()
                    .map_err(|_| RoundError::Wire)?,
                canary: mint.mint()?,
            })
        })
        .collect()
}

/// An item route with the key put in. A route that names an actor value is
/// never formed here: it needs its sender's values ([`actor_item_url`]).
pub(crate) fn item_url(
    origin: &TargetOrigin,
    template: &str,
    id: &str,
) -> Result<WireText, RoundError> {
    if operator_registry::names_actor(template) {
        return Err(RoundError::IdentityNotEstablished);
    }
    if !valid_object_id(id) {
        return Err(RoundError::ObjectNotEstablished);
    }
    origin.join(&operator_registry::expand(template, id))
}

/// The values an identity probe of one principal named, by actor name
/// (bn-3msb): read only from the verifier's own probe of the session that
/// sends the request, never from a lead or a worker.
pub(crate) type ActorValues = BTreeMap<String, String>;

/// The actor values a complete identity probe response names under `shape`'s
/// subject pointer and declared identity fields. Empty when the probe has no
/// complete JSON body.
pub(crate) fn actor_values_of(
    shape: &operator_registry::Shape,
    body: Option<&[u8]>,
) -> ActorValues {
    body.and_then(|body| serde_json::from_slice::<serde_json::Value>(body).ok())
        .map(|document| {
            operator_registry::actor_values(&shape.subject, &shape.actor_fields, &document)
        })
        .unwrap_or_default()
}

/// An item route sent by the principal whose identity values are `actor`:
/// each `{actor.NAME}` takes that sender's own value, then `{id}` the key.
/// A route that names a value the sender's probe did not name is not formed.
pub(crate) fn actor_item_url(
    origin: &TargetOrigin,
    template: &str,
    id: &str,
    actor: &ActorValues,
) -> Result<WireText, RoundError> {
    if !operator_registry::names_actor(template) {
        return item_url(origin, template, id);
    }
    let template =
        operator_registry::put_actor(template, actor).ok_or(RoundError::IdentityNotEstablished)?;
    item_url(origin, &template, id)
}

/// Whether every route `routes` names can be formed for its sender: a run
/// checks this before it plants, so a route keyed by an actor value never
/// leaves an object it cannot read or confirm.
fn actor_routes_formed(routes: &[(&str, &ActorValues)]) -> bool {
    routes.iter().all(|(template, actor)| {
        !operator_registry::names_actor(template)
            || operator_registry::put_actor(template, actor).is_some()
    })
}

/// A delete route with a recorded delete key put in (bn-2pvh). A delete key
/// may hold `.` and `~` inside a segment (a file name), never a `.` or `..`
/// segment.
pub(crate) fn delete_url(
    origin: &TargetOrigin,
    template: &str,
    key: &str,
) -> Result<WireText, RoundError> {
    if !operator_registry::valid_delete_key(key, true) {
        return Err(RoundError::ObjectNotEstablished);
    }
    origin.join(&operator_registry::expand(template, key))
}

/// The create request of `shape`: the compiled one for a classic shape, so
/// its bytes never change, and the shaped one otherwise.
pub(crate) fn plant_action(
    shape: &operator_registry::Shape,
    url: WireText,
    session: SessionName,
    canaries: &[PlantedCanary],
) -> Result<RequestAction, RoundError> {
    if shape.is_classic()
        && canaries
            .iter()
            .all(|planted| !planted.field.as_str().starts_with('/'))
    {
        return RequestAction::plant(url, session, canaries);
    }
    let mut pairs: Vec<(String, String)> = canaries
        .iter()
        .map(|planted| {
            (
                planted.field.as_str().to_owned(),
                format!("{}{}", shape.prefix, planted.canary.as_str()),
            )
        })
        .collect();
    pairs.extend(shape.extra.iter().cloned());
    RequestAction::shaped(shape.create_method, url, session, shape.body, &pairs)
}

/// The registered write request: the operator entry's own method, body and
/// body locations, or the compiled `PATCH` of the object.
pub(crate) fn write_action(
    fields: &[FieldSpec],
    shape: &operator_registry::Shape,
    url: WireText,
    session: SessionName,
    canaries: &[PlantedCanary],
) -> Result<RequestAction, RoundError> {
    let Some(write) = &shape.write else {
        return Err(RoundError::Wire);
    };
    if shape.is_classic() && write.method == Method::Patch && write.extra.is_empty() {
        return RequestAction::write(url, session, canaries);
    }
    let mut pairs = Vec::new();
    for (spec, planted) in fields.iter().zip(canaries) {
        let location = write.fields.get(&spec.selector).ok_or(RoundError::Wire)?;
        pairs.push((
            location.clone(),
            format!("{}{}", shape.prefix, planted.canary.as_str()),
        ));
    }
    pairs.extend(write.extra.iter().cloned());
    RequestAction::shaped(write.method, url, session, write.body, &pairs)
}

/// Whether `id` can stand in an item route at all. Whether an entry's key
/// rule may name a key with `/` is the shape's to say, where the key is read.
fn valid_object_id(id: &str) -> bool {
    operator_registry::valid_key(id, true)
}

fn terminal_flow(flows: &[AcquiredFlow]) -> Option<&AcquiredFlow> {
    flows.last().filter(|flow| {
        matches!(
            flow.reference.step.as_str().rsplit('.').next(),
            Some("request" | "retry")
        )
    })
}

fn complete_body(flows: &[AcquiredFlow]) -> Option<&[u8]> {
    terminal_flow(flows)
        .filter(|flow| flow.reference.completeness == Completeness::Complete)
        .map(|flow| flow.response_body.as_slice())
}

fn object_id(flows: &[AcquiredFlow]) -> Result<String, RoundError> {
    struct ObjectIdReply {
        id: String,
    }

    impl<'de> Deserialize<'de> for ObjectIdReply {
        fn deserialize<D>(decoder: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Fields {
                id: String,
            }

            let Fields { id } = crate::wire::deserialize_object(decoder)?;
            Ok(Self { id })
        }
    }

    let body = complete_body(flows).ok_or(RoundError::ObjectNotEstablished)?;
    crate::wire::from_slice::<ObjectIdReply>(body)
        .ok()
        .map(|reply| reply.id)
        .ok_or(RoundError::ObjectNotEstablished)
}

/// The object key the plant step's terminal flow names under `shape`. The
/// compiled fixture's response is exactly `{"id": ...}`; an operator entry's
/// key comes from the body by JSON pointer or from the `Location` header.
fn object_id_for(
    flows: &[AcquiredFlow],
    shape: &operator_registry::Shape,
) -> Result<String, RoundError> {
    if !shape.lenient {
        return object_id(flows);
    }
    let flow = terminal_flow(flows).ok_or(RoundError::ObjectNotEstablished)?;
    plant_key(shape, complete_body(flows), flow.response_head.as_deref())
        .ok_or(RoundError::ObjectNotEstablished)
}

/// The delete key the plant step's terminal flow names under `shape`:
/// `Ok(None)` when the shape declares none, `Err` when it declares one the
/// response does not name (bn-2pvh).
fn delete_key_for(
    flows: &[AcquiredFlow],
    shape: &operator_registry::Shape,
) -> Result<Option<String>, operator_registry::DeleteKeyMissing> {
    if shape.delete_key.is_none() {
        return Ok(None);
    }
    let flow = terminal_flow(flows).ok_or(operator_registry::DeleteKeyMissing)?;
    plant_delete_key(shape, complete_body(flows), flow.response_head.as_deref())
}

/// The delete key a plant response names under an operator entry's delete
/// key rule, read as strictly as the object key.
pub(crate) fn plant_delete_key(
    shape: &operator_registry::Shape,
    body: Option<&[u8]>,
    head: Option<&str>,
) -> Result<Option<String>, operator_registry::DeleteKeyMissing> {
    if shape.delete_key.is_none() {
        return Ok(None);
    }
    let document = body.and_then(|body| crate::wire::from_slice::<serde_json::Value>(body).ok());
    operator_registry::extract_delete_key_of(shape, document.as_ref(), head)
}

/// The key a plant response names under an operator entry's rule. The body
/// is read strictly, so a duplicated member is never guessed at.
pub(crate) fn plant_key(
    shape: &operator_registry::Shape,
    body: Option<&[u8]>,
    head: Option<&str>,
) -> Option<String> {
    let document = body.and_then(|body| crate::wire::from_slice::<serde_json::Value>(body).ok());
    operator_registry::extract_key_of(shape, document.as_ref(), head)
}

/// The object ID a complete plant response body names, read exactly as the
/// verifier's plant step reads it.
pub(crate) fn plant_response_id(body: &[u8]) -> Option<String> {
    let flow = AcquiredFlow {
        contract: RoundFlow::P,
        sequence: 1,
        reference: Flow {
            step: "P.request".parse().ok()?,
            flow_id: None,
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        },
        response_body: body.to_vec(),
        response_head: None,
        sent_body: None,
    };
    object_id(std::slice::from_ref(&flow)).ok()
}

/// The subject an identity probe's complete response body names at the JSON
/// pointer an operator entry declares.
pub(crate) fn identity_subject_at(body: &[u8], pointer: &str) -> Option<String> {
    let document = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    operator_registry::extract_subject(pointer, &document)
}

#[cfg(test)]
fn record_identity(round: &mut AcquiredRound, contract: RoundFlow, flows: &[AcquiredFlow]) {
    record_identity_at(round, contract, flows, operator_registry::DEFAULT_POINTER);
}

fn record_identity_at(
    round: &mut AcquiredRound,
    contract: RoundFlow,
    flows: &[AcquiredFlow],
    pointer: &str,
) {
    let subject_digest = complete_body(flows)
        .and_then(|body| identity_subject_at(body, pointer))
        .map(|subject| Sha256Digest::of(subject.as_bytes()));
    round.identities.push(AcquiredIdentity {
        contract,
        subject_digest,
    });
}

fn link_originals_bound(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    state: &mut AcquisitionState,
    finalized: &Finalized,
    capture_handle: &CaptureHandle,
    authorize_dispatch_evidence: bool,
    additional_originals: usize,
) -> Result<(), RoundError> {
    let originals = finalized
        .original_artifacts
        .iter()
        .map(|original| (original.attachment.key.as_str(), original.artifact.clone()))
        .collect::<BTreeMap<_, _>>();
    let expected_dispatch_originals = if authorize_dispatch_evidence {
        state.pending_refusals.len() + state.pending_dispatch_failures.len()
    } else {
        0
    };
    let expected_originals = state
        .pending
        .len()
        .checked_add(state.interaction_keys.len())
        .and_then(|total| total.checked_add(expected_dispatch_originals))
        .and_then(|total| total.checked_add(additional_originals))
        .ok_or(RoundError::CaptureMismatch)?;
    if originals.len() != expected_originals
        || originals.len() != finalized.original_artifacts.len()
    {
        return Err(RoundError::CaptureMismatch);
    }
    for pending in &state.pending {
        let artifact = originals
            .get(pending.key.as_str())
            .ok_or(RoundError::CaptureMismatch)?;
        let step = state
            .steps
            .get_mut(&pending.step)
            .ok_or(RoundError::CaptureMismatch)?;
        step.flows
            .get_mut(pending.flow)
            .ok_or(RoundError::CaptureMismatch)?
            .original = Some(Artifact {
            artifact_id: artifact.artifact_id.clone(),
            digest: artifact.digest.clone(),
        });
    }
    for step in state.steps.values() {
        store.link_step_originals(run, step)?;
    }
    if authorize_dispatch_evidence {
        for pending in &state.pending_refusals {
            let original = finalized
                .original_artifacts
                .iter()
                .find(|original| original.attachment.key == pending.key)
                .ok_or(RoundError::CaptureMismatch)?;
            let step = state
                .steps
                .get(&pending.refusal.step_number)
                .ok_or(RoundError::CaptureMismatch)?;
            store.record_pre_dispatch_refusal(
                run,
                step,
                &pending.refusal,
                capture_handle,
                original,
            )?;
            state
                .steps
                .get_mut(&pending.refusal.step_number)
                .ok_or(RoundError::CaptureMismatch)?
                .instrument_reference = Some(
                format!("refusal:{}", pending.refusal.receipt_digest.as_str())
                    .try_into()
                    .map_err(|_| RoundError::Wire)?,
            );
        }
    }
    if authorize_dispatch_evidence && !state.pending_dispatch_failures.is_empty() {
        if !finalized.missing_positions.is_empty() {
            return Err(RoundError::CaptureMismatch);
        }
        for failure in &state.pending_dispatch_failures {
            let key = failure.key();
            let original = finalized
                .original_artifacts
                .iter()
                .find(|original| original.attachment.key == key)
                .ok_or(RoundError::CaptureMismatch)?;
            let step = state
                .steps
                .get_mut(&failure.step_number())
                .ok_or(RoundError::CaptureMismatch)?;
            step.instrument_reference = Some(store.record_dispatch_failure(
                run,
                step,
                failure,
                capture_handle,
                original,
            )?);
        }
    }
    for mut cleanup in store.recover_cleanup(run)? {
        let Some(step_number) = cleanup.cleanup_step else {
            continue;
        };
        if cleanup.flows.is_empty() {
            continue;
        }
        let step = state
            .steps
            .get(&step_number)
            .ok_or(RoundError::CaptureMismatch)?;
        for flow in &mut cleanup.flows {
            let linked = step
                .flows
                .iter()
                .find(|candidate| candidate.step == flow.step && candidate.flow_id == flow.flow_id)
                .ok_or(RoundError::CaptureMismatch)?;
            flow.original = linked.original.clone();
        }
        store.link_cleanup_originals(run, &cleanup)?;
    }
    Ok(())
}

#[cfg(test)]
fn link_originals(
    store: &mut ExecutionStore<'_>,
    run: &RunId,
    state: &mut AcquisitionState,
    finalized: &Finalized,
    additional_originals: usize,
) -> Result<(), RoundError> {
    let unused_handle: CaptureHandle = "handle_00000000-0000-0000-0000-000000000000"
        .parse()
        .expect("fixed capture handle");
    link_originals_bound(
        store,
        run,
        state,
        finalized,
        &unused_handle,
        false,
        additional_originals,
    )
}

fn refusal_evidence_key(refusal: &PreDispatchRefusal) -> String {
    format!("pre-dispatch-refusal-{}", refusal.reference.as_str())
}

#[cfg(test)]
mod tests {

    // -- Operator request shapes (bn-x7ep) -------------------------------------

    fn shape_of(text: &str) -> operator_registry::Shape {
        let decl: operator_registry::ResourceDecl = toml::from_str(text).unwrap();
        operator_registry::OperatorRegistry::from_decls(None, [("notes".to_owned(), decl)].into())
            .unwrap()
            .shape("notes")
            .unwrap()
    }

    const FORM_NOTES: &str = r#"
fields = { note = "memo", detail = "remarks" }
canary_prefix = "scg-"
read = { method = "GET", path = "/api/p/{id}/n/" }
create = { method = "PUT", path = "/api/p", body = "form", key = "/data/slug", extra = { kind = "note" } }
delete = { method = "DELETE", path = "/api/p/{id}/n/" }
write = { method = "POST", path = "/api/p/{id}/edit", body = "json", fields = { note = "/f/memo", detail = "/f/remarks" } }
"#;

    fn planted(fields: &[&str]) -> Vec<PlantedCanary> {
        let mut mint = CanaryMint::new(OsEntropy);
        fields
            .iter()
            .map(|field| PlantedCanary {
                field: (*field).to_owned().try_into().unwrap(),
                canary: mint.mint().unwrap(),
            })
            .collect()
    }

    #[test]
    fn a_classic_shape_sends_the_compiled_bytes_and_an_extended_one_its_own() {
        let url: WireText = "http://127.0.0.1:1/x".to_owned().try_into().unwrap();
        let session: SessionName = "alice".parse().unwrap();
        let canaries = planted(&["note"]);
        let classic = operator_registry::Shape::compiled("/app/api/orders", None);
        let compiled = plant_action(&classic, url.clone(), session.clone(), &canaries).unwrap();
        let direct = RequestAction::plant(url.clone(), session.clone(), &canaries).unwrap();
        assert_eq!(
            canonical::to_vec(&compiled).unwrap(),
            canonical::to_vec(&direct).unwrap()
        );

        let shape = shape_of(FORM_NOTES);
        let canaries = planted(&["memo", "remarks"]);
        let put = plant_action(&shape, url.clone(), session.clone(), &canaries).unwrap();
        assert_eq!(put.method(), Method::Put);
        assert_eq!(
            put.headers,
            ["Content-Type: application/x-www-form-urlencoded"]
        );
        let expected = format!(
            "kind=note&memo=scg-{}&remarks=scg-{}",
            canaries[0].canary.as_str(),
            canaries[1].canary.as_str()
        );
        assert_eq!(put.body(), Some(expected.as_str()));

        // The write uses its own method, body and body locations.
        let fields = vec![
            FieldSpec {
                selector: "note".into(),
                json_name: "memo".into(),
            },
            FieldSpec {
                selector: "detail".into(),
                json_name: "remarks".into(),
            },
        ];
        let write = write_action(&fields, &shape, url, session, &canaries).unwrap();
        assert_eq!(write.method(), Method::Post);
        assert_eq!(write.headers, ["Content-Type: application/json"]);
        let sent: serde_json::Value = serde_json::from_str(write.body().unwrap()).unwrap();
        assert_eq!(
            sent["f"]["memo"],
            format!("scg-{}", canaries[0].canary.as_str())
        );
        assert_eq!(
            sent["f"]["remarks"],
            format!("scg-{}", canaries[1].canary.as_str())
        );
    }

    #[test]
    fn an_operator_key_comes_from_the_pointer_or_the_location_header_of_the_terminal_flow() {
        let flow = |body: &[u8], head: Option<&str>| AcquiredFlow {
            contract: RoundFlow::P,
            sequence: 1,
            reference: Flow {
                step: "P.request".parse().unwrap(),
                flow_id: None,
                original: None,
                completeness: Completeness::Complete,
                decoder: None,
            },
            response_body: body.to_vec(),
            response_head: head.map(str::to_owned),
            sent_body: None,
        };
        let by_pointer = shape_of(FORM_NOTES);
        // A real application's answer carries more than the key.
        let body = br#"{"data":{"slug":"my-note","title":"x"},"links":{}}"#;
        assert_eq!(
            object_id_for(&[flow(body, None)], &by_pointer).unwrap(),
            "my-note"
        );
        assert!(object_id_for(&[flow(br#"{"id":"o-1"}"#, None)], &by_pointer).is_err());
        // The compiled fixture's answer is exactly `{"id": ...}`.
        let compiled = operator_registry::Shape::compiled("/app/api/orders", None);
        assert!(object_id_for(&[flow(body, None)], &compiled).is_err());
        assert_eq!(
            object_id_for(&[flow(br#"{"id":"o-1"}"#, None)], &compiled).unwrap(),
            "o-1"
        );

        let located = shape_of(&FORM_NOTES.replace("/data/slug", "location"));
        let head = "HTTP/1.1 201 Created\r\nLocation: /api/p/s-4/n/\r\n";
        assert_eq!(
            object_id_for(&[flow(b"", Some(head))], &located).unwrap(),
            "s-4"
        );
        assert!(object_id_for(&[flow(b"", None)], &located).is_err());
        let bare = shape_of(&FORM_NOTES.replace("\"/data/slug\"", "\"\""));
        assert_eq!(
            object_id_for(&[flow(br#""abc-1""#, None)], &bare).unwrap(),
            "abc-1"
        );
        // A key outside the safe alphabet is never a URL part.
        assert!(
            item_url(
                &TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
                "/api/p/{id}/n/",
                "../x"
            )
            .is_err()
        );
    }

    // -- Round 2 keys (bn-1oe2) ----------------------------------------------

    const SLASH_NOTES: &str = r#"
fields = { note = "memo" }
read = { method = "GET", path = "/api/{id%}/n" }
create = { method = "POST", path = "/api/p", key = "/name", key_pattern = "projects/{key}", key_slashes = true }
delete = { method = "DELETE", path = "/api/{id%}/n" }
"#;

    #[test]
    fn a_hierarchical_key_is_captured_and_put_in_encoded_where_the_template_says() {
        let flow = |body: &[u8]| AcquiredFlow {
            contract: RoundFlow::P,
            sequence: 1,
            reference: Flow {
                step: "P.request".parse().unwrap(),
                flow_id: None,
                original: None,
                completeness: Completeness::Complete,
                decoder: None,
            },
            response_body: body.to_vec(),
            response_head: None,
            sent_body: None,
        };
        let shape = shape_of(SLASH_NOTES);
        let key = object_id_for(&[flow(br#"{"name":"projects/p1/uid-9"}"#)], &shape).unwrap();
        assert_eq!(key, "p1/uid-9");
        let origin = TargetOrigin::parse("http://127.0.0.1:1").unwrap();
        assert_eq!(
            item_url(&origin, &shape.item, &key).unwrap().as_str(),
            "http://127.0.0.1:1/api/p1%2Fuid-9/n"
        );
        assert_eq!(
            item_url(&origin, "/api/{id}/n", &key).unwrap().as_str(),
            "http://127.0.0.1:1/api/p1/uid-9/n"
        );
        // Traversal and empty segments are refused in any template.
        for bad in ["../x", "a/../b", "a//b", "/a", "a/", "a/./b"] {
            assert!(item_url(&origin, "/api/{id}/n", bad).is_err(), "{bad}");
        }
        // A value the pattern does not match names no key.
        assert!(object_id_for(&[flow(br#"{"name":"folders/p1"}"#)], &shape).is_err());
    }

    #[test]
    fn a_plant_whose_key_the_rule_cannot_use_establishes_no_ownership_and_stays_owed() {
        // Without key_slashes a key with '/' is unusable: the plant may have
        // created the object, so nothing is removed and cleanup stays owed
        // (an Unknown ownership is recorded as owed by plant_object).
        let flat = shape_of(&SLASH_NOTES.replace("key_slashes = true", "key_slashes = false"));
        let slash = shape_of(SLASH_NOTES);
        for (shape, key, expected) in [
            (&flat, "p1/uid", CleanupOwnership::Unknown),
            (&flat, "p1", CleanupOwnership::Established),
            (&slash, "p1/uid", CleanupOwnership::Established),
            (&slash, "p1//uid", CleanupOwnership::Unknown),
            (&slash, "p1/../uid", CleanupOwnership::Unknown),
            (&slash, "p1/uid/", CleanupOwnership::Unknown),
        ] {
            let (ownership, id) =
                plant_ownership(shape, Effect::Observed, Some(201), Some(key.to_owned()));
            assert_eq!(ownership, expected, "{key}");
            assert_eq!(id.is_some(), expected == CleanupOwnership::Established);
        }
        // No key at all after an observed send: unknown, never "not created".
        assert_eq!(
            plant_ownership(&slash, Effect::Observed, Some(201), None).0,
            CleanupOwnership::Unknown
        );
        // The compiled fixture never accepts a key with a slash.
        let compiled = operator_registry::Shape::compiled("/app/api/orders", None);
        assert_eq!(
            plant_ownership(&compiled, Effect::Observed, Some(201), Some("a/b".into())).0,
            CleanupOwnership::Unknown
        );
    }

    #[test]
    fn a_retest_is_fitted_to_the_rounds_one_record_can_cite() {
        let run = |per_route, paired: Option<u64>| RetestRun {
            mode: if paired.is_some() {
                RetestMode::Paired
            } else {
                RetestMode::Sequential
            },
            baseline_record: "V-baseline".parse().unwrap(),
            baseline_digest: Sha256Digest::of(b"baseline"),
            rounds_per_route: per_route,
            required_rounds: per_route,
            paired: paired.map(|rounds| PairedRun {
                origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
                rounds,
            }),
            profile: crate::wire::Profile::RuntimeControlledV1,
            intermittent: None,
        };
        let max = record_limit(crate::verification::registry::ORACLE_ID).max_rounds;
        // Two rounds over a primary and one alternate route: one each.
        assert_eq!(run(2, None).fit(1, max).unwrap().total_rounds(1), Some(2));
        // A paired baseline of two is cut to one when it would not fit.
        let fitted = run(2, Some(2)).fit(1, max).unwrap();
        assert_eq!(fitted.paired.as_ref().unwrap().rounds, 1);
        assert_eq!(fitted.total_rounds(1), Some(3));
        // No fit at all: three rounds on the primary route and a baseline.
        assert!(run(3, Some(2)).fit(0, max).is_none());
        assert!(run(4, None).fit(0, max).is_none());
        // The fit follows the limit it is given, not a constant of its own.
        assert!(run(4, None).fit(0, 4).is_some());
        // Operator alternates count as routes: two alternates still fit one
        // round each, three alternates leave no fit before any traffic.
        assert_eq!(run(2, None).fit(2, max).unwrap().total_rounds(2), Some(3));
        assert!(run(1, None).fit(3, max).is_none());
        // A paired baseline leaves no room beside three routes.
        assert!(run(2, Some(2)).fit(2, max).is_none());
    }

    fn record_limit(oracle_id: &str) -> RecordRoundLimit {
        let template = crate::template::Templates::registry()
            .iter()
            .find(|template| template.oracle.id.as_str() == oracle_id)
            .expect("a shipped template runs the oracle");
        RecordRoundLimit::for_oracle(&template.oracle).expect("a compiled recipe")
    }

    /// The pinned Investigation refuses a record past 64 inputs. Each
    /// oracle's limit comes from its own dispatch table and the record's
    /// fixed inputs. Natively, a state-change record of three rounds cites
    /// 53 inputs and one of four cites 65, which Investigation refuses.
    #[test]
    fn each_oracle_record_round_limit_comes_from_its_dispatch_table() {
        let read = record_limit(crate::verification::registry::ORACLE_ID);
        let change = record_limit(crate::verification::state_change::registry::ORACLE_ID);
        assert_eq!(
            (read.inputs_per_round, read.fixed_inputs, read.max_inputs),
            (15, 18, 64)
        );
        assert_eq!(
            (
                change.inputs_per_round,
                change.fixed_inputs,
                change.max_inputs
            ),
            (13, 18, 64)
        );
        for limit in [read, change] {
            assert_eq!(limit.max_rounds, 3);
            assert!(limit.fixed_inputs + limit.inputs_per_round * limit.max_rounds <= 64);
            assert!(limit.fixed_inputs + limit.inputs_per_round * (limit.max_rounds + 1) > 64);
            assert!(limit.admits(limit.max_rounds) && !limit.admits(limit.max_rounds + 1));
        }
        // Another round shape gets another limit from the same rule.
        assert_eq!(RecordRoundLimit::from_counts(5, 18).max_rounds, 9);
        assert_eq!(RecordRoundLimit::from_counts(5, 70).max_rounds, 0);
        let mut unknown = crate::template::Templates::registry()[0].oracle.clone();
        unknown.id = "web.unregistered".parse().unwrap();
        assert_eq!(RecordRoundLimit::for_oracle(&unknown), None);
    }

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
        str::FromStr,
        thread,
    };

    use super::*;
    use crate::{
        domain::Run,
        engagement::{EngagementDraft, PassPin, PassRef},
        evidence::{Attachment, Original},
        ids::{ArtifactId, EngagementId, LeadId},
        teapot::{BoundEngine, Environment, ExecutableKind},
        template::{Claim, ClaimClass, EngagementPin, SlotName, SlotValue, Templates},
        wire::AbsolutePath,
    };

    const ENGAGEMENT: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

    fn fixture() -> (ManifestRevision, crate::template::FrozenExperiment) {
        fixture_from(ENGAGEMENT)
    }

    fn fixture_from(engagement: &[u8]) -> (ManifestRevision, crate::template::FrozenExperiment) {
        fixture_of_class(engagement, "web-authz/private-object-read")
    }

    fn fixture_of_class(
        engagement: &[u8],
        class: &str,
    ) -> (ManifestRevision, crate::template::FrozenExperiment) {
        fixture_of_property(engagement, class, "orders")
    }

    fn fixture_of_property(
        engagement: &[u8],
        class: &str,
        property: &str,
    ) -> (ManifestRevision, crate::template::FrozenExperiment) {
        let pass: PassRef = "pass.development-fixture".parse().unwrap();
        let digest = Sha256Digest::of(b"fixture pass");
        let manifest = EngagementDraft::parse_toml(engagement)
            .unwrap()
            .accept(PassPin {
                reference: &pass,
                digest: &digest,
            })
            .unwrap();
        let experiment = resolve_lead(&manifest, class, property, &[])
            .unwrap()
            .ready()
            .unwrap();
        (manifest, experiment)
    }

    /// Resolve the fixture lead's claim, with `extra` lead slots beside the
    /// owner and other principals.
    fn resolve_lead(
        manifest: &ManifestRevision,
        class: &str,
        property: &str,
        extra: &[(&str, &str)],
    ) -> Result<crate::template::Resolution, crate::template::ResolveError> {
        let slot = |name: &str, value: &str| SlotValue {
            name: SlotName::from_str(name).unwrap(),
            value: WireText::try_from(value.to_owned()).unwrap(),
        };
        let claim = Claim {
            fetch: None,
            class: ClaimClass::from_str(class).unwrap(),
            engagement: EngagementPin {
                revision: manifest.revision(),
                digest: manifest.digest().clone(),
            },
            lead: LeadId::from_str("L-rounds").unwrap(),
            property: Some(property.parse().unwrap()),
            lead_slots: [("owner", "alice"), ("other", "bob")]
                .iter()
                .chain(extra)
                .map(|(name, value)| slot(name, value))
                .collect(),
            overrides: Vec::new(),
        };
        Templates::resolve(&claim, manifest)
    }

    /// bn-b9xy: the development fixture's orders as an operator entry,
    /// `ledger`, that documents the order lookup as an alternate read route.
    const LEDGER: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/orders/{id}" }
create = { method = "POST", path = "/app/api/orders" }
delete = { method = "DELETE", path = "/app/api/orders/{id}" }

[alt_reads.lookup]
method = "GET"
path = "/app/api/order-lookup/{id}"
"#;

    /// The `ledger` engagement, bound to the operator entry, and two
    /// experiments for one lead: through the property's own read route, and
    /// through the alternate the lead named with `read=`.
    fn alternate_read_fixture() -> (
        ManifestRevision,
        crate::template::FrozenExperiment,
        crate::template::FrozenExperiment,
    ) {
        let decl: operator_registry::ResourceDecl = toml::from_str(LEDGER).unwrap();
        let operator = operator_registry::OperatorRegistry::from_decls(
            None,
            [("ledger".to_owned(), decl)].into(),
        )
        .unwrap();
        let text = std::str::from_utf8(ENGAGEMENT)
            .unwrap()
            .replace("resource.orders", "resource.ledger")
            .replace("operation.orders.", "operation.ledger.")
            .replace("selector.orders.", "selector.ledger.");
        let (manifest, _) = fixture_from(text.as_bytes());
        let manifest = manifest.with_operator_registry(Some(&operator));
        let class = "web-authz/private-object-read";
        let primary = resolve_lead(&manifest, class, "orders", &[])
            .unwrap()
            .ready()
            .unwrap();
        let alternate = resolve_lead(
            &manifest,
            class,
            "orders",
            &[("read", "operation.ledger.read.lookup")],
        )
        .unwrap()
        .ready()
        .unwrap();
        (manifest, primary, alternate)
    }

    /// bn-3msb: the development fixture's orders as an operator entry,
    /// `ledger`, whose identity table declares the probe's `username` as the
    /// actor value `login`. `routes` are the entry's read route lines.
    fn actor_registry(
        routes: &str,
    ) -> Result<operator_registry::OperatorRegistry, operator_registry::EntryRefusal> {
        let decl: operator_registry::ResourceDecl = toml::from_str(&format!(
            r#"
fields = {{ note = "note", detail = "detail" }}
create = {{ method = "POST", path = "/app/api/orders", body = "json" }}
delete = {{ method = "DELETE", path = "/app/api/orders/{{id}}" }}
{routes}
"#
        ))
        .unwrap();
        operator_registry::OperatorRegistry::from_decls(
            Some(operator_registry::IdentityDecl {
                path: "/app/api/me".to_owned(),
                subject: None,
                fields: [("login".to_owned(), "/username".to_owned())].into(),
            }),
            [("ledger".to_owned(), decl)].into(),
        )
    }

    /// The `ledger` engagement bound to `operator`, and the fixture lead's
    /// experiment with `extra` lead slots.
    fn actor_fixture(
        operator: &operator_registry::OperatorRegistry,
        extra: &[(&str, &str)],
    ) -> (ManifestRevision, crate::template::FrozenExperiment) {
        let text = std::str::from_utf8(ENGAGEMENT)
            .unwrap()
            .replace("resource.orders", "resource.ledger")
            .replace("operation.orders.", "operation.ledger.")
            .replace("selector.orders.", "selector.ledger.");
        let (manifest, _) = fixture_from(text.as_bytes());
        let manifest = manifest.with_operator_registry(Some(operator));
        let experiment = resolve_lead(&manifest, "web-authz/private-object-read", "orders", extra)
            .unwrap()
            .ready()
            .unwrap();
        (manifest, experiment)
    }

    struct CounterEntropy {
        next: u128,
    }

    impl Entropy for CounterEntropy {
        fn fill(&mut self, bytes: &mut [u8; 16]) -> Result<(), RoundError> {
            *bytes = self.next.to_be_bytes();
            self.next = self.next.checked_add(1).ok_or(RoundError::Random)?;
            Ok(())
        }
    }

    #[test]
    fn deterministic_large_canary_sample_is_unique_lowercase_hex_across_runs() {
        let mut all = BTreeSet::new();
        for base in [0_u128, 50_000] {
            let mut mint = CanaryMint::new(CounterEntropy { next: base });
            for _round in 0..100 {
                for _object in 0..2 {
                    for _field in 0..250 {
                        let canary = mint.mint().unwrap();
                        assert_eq!(canary.as_str().len(), 32);
                        assert!(
                            canary.as_str().bytes().all(|byte| {
                                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
                            })
                        );
                        assert!(all.insert(canary.as_str().to_owned()));
                    }
                }
            }
        }
        assert_eq!(all.len(), 100_000);
    }

    #[test]
    fn acquired_round_originals_are_hydrated_from_the_finalized_step_capture() {
        let artifact = Artifact {
            artifact_id: "art_finalized_flow".parse().unwrap(),
            digest: Sha256Digest::of(b"finalized flow"),
        };
        let stored = Flow {
            step: "F2.request".parse().unwrap(),
            flow_id: Some(42),
            original: Some(artifact.clone()),
            completeness: Completeness::Complete,
            decoder: None,
        };
        let mut rounds = vec![AcquiredRound {
            number: 1,
            primary: Vec::new(),
            control: Vec::new(),
            writes: BTreeMap::new(),
            nonces: BTreeMap::new(),
            flows: vec![AcquiredFlow {
                contract: RoundFlow::F2,
                sequence: 1,
                reference: Flow {
                    original: None,
                    ..stored.clone()
                },
                response_body: b"finalized flow".to_vec(),
                response_head: None,
                sent_body: None,
            }],
            identities: Vec::new(),
            cleanup: Vec::new(),
            callback: None,
        }];
        let state = AcquisitionState {
            steps: BTreeMap::from([(
                1,
                RunStep {
                    number: 1,
                    step: "F2".parse().unwrap(),
                    request_digest: Sha256Digest::of(b"request"),
                    flow_id_floor: Some(41),
                    instrument_reference: None,
                    effects: Some(Effect::Observed),
                    flows: vec![stored.clone()],
                },
            )]),
            pending: Vec::new(),
            pending_refusals: Vec::new(),
            pending_dispatch_failures: Vec::new(),
            interaction_keys: Vec::new(),
            sequence: 1,
        };

        refresh_round_originals(&mut rounds, &state).unwrap();
        assert_eq!(rounds[0].flows[0].reference.original, Some(artifact));

        let mut missing = rounds.clone();
        missing[0].flows[0].reference.original = None;
        assert!(refresh_round_originals(&mut missing, &AcquisitionState::default()).is_err());

        let mut duplicate_state = state;
        duplicate_state.steps.insert(
            2,
            RunStep {
                number: 2,
                step: "F2-duplicate".parse().unwrap(),
                request_digest: Sha256Digest::of(b"request duplicate"),
                flow_id_floor: Some(41),
                instrument_reference: None,
                effects: Some(Effect::Observed),
                flows: vec![stored],
            },
        );
        assert!(refresh_round_originals(&mut rounds, &duplicate_state).is_err());
    }

    #[test]
    fn missing_identity_subject_is_retained_for_oracle_session_drift_evaluation() {
        let flow = AcquiredFlow {
            contract: RoundFlow::I3,
            sequence: 1,
            reference: Flow {
                step: "I3.request".parse().unwrap(),
                flow_id: Some(42),
                original: Some(Artifact {
                    artifact_id: "art_missing_identity".parse().unwrap(),
                    digest: Sha256Digest::of(b"missing identity"),
                }),
                completeness: Completeness::Complete,
                decoder: None,
            },
            response_body: br#"{"error":"authentication_required"}"#.to_vec(),
            response_head: None,
            sent_body: None,
        };
        let mut round = AcquiredRound {
            number: 1,
            primary: Vec::new(),
            control: Vec::new(),
            writes: BTreeMap::new(),
            nonces: BTreeMap::new(),
            flows: Vec::new(),
            identities: Vec::new(),
            cleanup: Vec::new(),
            callback: None,
        };

        record_identity(&mut round, RoundFlow::I3, &[flow]);

        assert_eq!(
            round.identities,
            vec![AcquiredIdentity {
                contract: RoundFlow::I3,
                subject_digest: None,
            }]
        );
    }

    #[derive(Default)]
    struct FakeIo {
        highest: u64,
        floor_calls: usize,
        fail_floor_at: Option<usize>,
        requests: Vec<RequestAction>,
        reads: BTreeMap<u64, Readback>,
        attached: Vec<(String, Vec<u8>)>,
        objects: BTreeMap<String, BTreeMap<String, String>>,
        next_object: u64,
        drop_plant: Option<u64>,
        plant_statuses: Vec<u16>,
        plant_existing: Option<String>,
        plant_response: Option<Vec<u8>>,
        plant_readback_status: Option<u16>,
        delete_statuses: Vec<u16>,
        /// Every 2xx removal takes the object away, not only a `204`.
        delete_gone: bool,
        delete_readback_status: Option<u16>,
        delete_statusless: Option<usize>,
        delete_not_sent: Option<crate::teapot::NotSentReason>,
        delete_native_refusal: Option<&'static str>,
        partial_delete: Option<usize>,
        drop_delete: Option<usize>,
        deletes: usize,
        /// Teapot's CSRF tracking edits every send of this method (bn-22su).
        csrf_edit_on: Option<Method>,
        /// A target that upserts by the client-chosen `name` in the create
        /// body and answers `{"items": {NAME: {"item": {"id": ID}}}}`: the
        /// object each name has (bn-ce96).
        upserts: Option<BTreeMap<String, String>>,
        /// A target that reads an object only by its server ID and deletes
        /// it only by name (bn-2pvh): a create answers
        /// `{"file": {"id": ID, "name": NAME}}`, a DELETE whose last segment
        /// (less a trailing `:`) is a name removes that object, and one by
        /// ID removes nothing. The object each name has.
        by_name: Option<BTreeMap<String, String>>,
        /// The process dies at the first removal, before it is sent.
        crash_at_delete: bool,
        /// A VAmPI-shaped target (bn-di4p): a create stores the object under
        /// the `book_title` it sent and answers every create with the same
        /// body, naming no key; Teapot retains each request body.
        titles: bool,
        /// A checkout target (M3.7): `POST /app/api/carts` answers a new
        /// cart's `{"id"}`, `POST .../items` adds an item, and only `POST
        /// .../checkout` of a cart with items creates the object. The items
        /// each cart has.
        carts: Option<BTreeMap<String, u64>>,
        /// The status every cart and item request is answered with.
        setup_status: Option<u16>,
        /// An outbound-fetch target (bn-3qqc) and the collector its fetches
        /// reach.
        outbound: Option<OutboundTarget>,
        /// The fake clock `now` and `wait` read and move: no test sleeps.
        clock: Option<time::OffsetDateTime>,
    }

    /// The development fixture's webhook test route as a target: every send
    /// to it is answered `202` with the URL it carried echoed back, and the
    /// target fetches that URL only when `fetches`. The verifier's own
    /// requests reach the collector from `VERIFIER_EGRESS`, the target's from
    /// `TARGET_SOURCE`.
    struct OutboundTarget {
        collector: std::rc::Rc<std::cell::RefCell<crate::collector::fixture::FixtureCollector>>,
        fetches: bool,
    }

    const VERIFIER_EGRESS: &str = "198.51.100.10:40000";
    const TARGET_SOURCE: &str = "203.0.113.20:41000";
    const WORKER_EGRESS: &str = "192.0.2.30";
    const FETCH_PATH: &str = "/api/webhooks/test";

    /// The fixture collector, shared with the fake target that reaches it.
    struct SharedCollector(
        std::rc::Rc<std::cell::RefCell<crate::collector::fixture::FixtureCollector>>,
    );

    impl Collector for SharedCollector {
        fn mint(
            &mut self,
            round: u64,
            purpose: Purpose,
        ) -> Result<Callback, crate::collector::CollectorError> {
            self.0.borrow_mut().mint(round, purpose)
        }

        fn interactions(
            &self,
            window: Window,
        ) -> Result<Vec<Interaction>, crate::collector::CollectorError> {
            self.0.borrow().interactions(window)
        }

        fn probe(
            &self,
        ) -> Result<crate::collector::Reachability, crate::collector::CollectorError> {
            self.0.borrow().probe()
        }
    }

    impl FakeIo {
        fn tick(&mut self) -> time::OffsetDateTime {
            let now = self.clock.unwrap_or_else(|| {
                time::OffsetDateTime::from_unix_timestamp(1_797_415_200).expect("a fixed instant")
            });
            self.clock = Some(now + time::Duration::milliseconds(1));
            now
        }

        /// A callback request as the collector would record it.
        fn arrive(&mut self, url: &str, source: &str) {
            let Some(target) = &self.outbound else {
                return;
            };
            let collector = std::rc::Rc::clone(&target.collector);
            let (_, rest) = url.split_once("://").unwrap();
            let path = format!("/{}", rest.split_once('/').unwrap().1);
            let raw = format!("GET {path} HTTP/1.1\r\nHost: collector\r\n\r\n").into_bytes();
            let received_at = self.tick();
            collector.borrow().inject(Interaction {
                token: crate::collector::fixture::token_in(&path),
                received_at,
                source: source.parse().unwrap(),
                protocol: crate::collector::Protocol::Http,
                method: "GET".to_owned(),
                path,
                head: raw.clone(),
                body: Vec::new(),
                truncated: false,
                raw_sha256: Sha256Digest::of(&raw),
                raw,
            });
        }

        /// The outbound-fetch target's answer, or `None` for a send it does
        /// not model.
        fn outbound_dispatch(&mut self, action: &RequestAction) -> Option<DispatchReceipt> {
            let target = self.outbound.as_ref()?;
            let base = format!("http://{}/t/", target.collector.borrow().address());
            let fetches = target.fetches;
            let (status, response) = if action.url.starts_with(&base) {
                // K: the instrument's own request reaches the collector.
                self.arrive(&action.url, VERIFIER_EGRESS);
                (204, Vec::new())
            } else if action.url.contains(FETCH_PATH) {
                let fields: BTreeMap<String, String> =
                    serde_json::from_str(action.body.as_deref().unwrap()).unwrap();
                let url = fields["url"].clone();
                if fetches && url.starts_with(&base) {
                    self.arrive(&url, TARGET_SOURCE);
                }
                // The response echoes the URL: never evidence (SSRF-07).
                (
                    202,
                    serde_json::to_vec(&serde_json::json!({"queued": true, "url": url})).unwrap(),
                )
            } else {
                return None;
            };
            self.highest += 1;
            let id = self.highest;
            self.reads.insert(
                id,
                Readback {
                    id,
                    url: Some(action.url.clone()),
                    method: Some(action.method.as_str().to_owned()),
                    status: Some(status),
                    response_body: response,
                    response_head: None,
                    sent_body: None,
                    completeness: Completeness::Complete,
                    original: format!("exact-flow-{id}\n").into_bytes(),
                },
            );
            self.requests.push(action.clone());
            Some(DispatchReceipt {
                csrf_edited: false,
                dispatch: DispatchEvidence::Flow { flow: id },
                flows: vec![StepFlow {
                    step: 1,
                    role: FlowRole::Request,
                    reference: FlowReference::Retained(id),
                }],
                status: Some(status),
            })
        }

        /// A checkout target's cart or item request: a setup step.
        fn setup_request(&self, action: &RequestAction) -> bool {
            self.carts.is_some()
                && action.method == Method::Post
                && !action.url.ends_with("/checkout")
        }

        fn response(&mut self, action: &RequestAction) -> Vec<u8> {
            if action.method == Method::Post
                && let Some(carts) = self.carts.as_mut()
            {
                let path = action.url.split_once("/app/api/").unwrap().1;
                assert!(!path.contains('{'), "an unresolved setup value: {path}");
                if path == "carts" {
                    let id = format!("cart-{}", carts.len() + 1);
                    carts.insert(id.clone(), 0);
                    return serde_json::to_vec(&serde_json::json!({"id": id})).unwrap();
                }
                let rest = path.strip_prefix("carts/").unwrap();
                if let Some(cart) = rest.strip_suffix("/items") {
                    let items = carts.get_mut(cart).unwrap();
                    *items += 1;
                    return serde_json::to_vec(&serde_json::json!({"items": *items})).unwrap();
                }
                let cart = rest.strip_suffix("/checkout").unwrap();
                assert!(carts[cart] > 0, "a checkout of an empty cart");
            }
            if action.method == Method::Post
                && let Some(names) = self.by_name.as_mut()
            {
                self.next_object += 1;
                let id = format!("object-{}", self.next_object);
                let name = format!("file-{}.txt", self.next_object);
                let fields: BTreeMap<String, String> =
                    serde_json::from_str(action.body.as_deref().unwrap()).unwrap();
                self.objects.insert(id.clone(), fields);
                names.insert(name.clone(), id.clone());
                return serde_json::to_vec(&serde_json::json!({"file": {"id": id, "name": name}}))
                    .unwrap();
            }
            if action.method == Method::Post && self.titles {
                self.next_object += 1;
                let fields: BTreeMap<String, String> =
                    serde_json::from_str(action.body.as_deref().unwrap()).unwrap();
                self.objects.insert(fields["book_title"].clone(), fields);
                return br#"{"status": "success", "message": "Book has been added."}"#.to_vec();
            }
            if action.method == Method::Post
                && let Some(upserts) = self.upserts.as_mut()
            {
                self.next_object += 1;
                let fields: BTreeMap<String, String> =
                    serde_json::from_str(action.body.as_deref().unwrap()).unwrap();
                let name = fields["name"].clone();
                let id = upserts
                    .entry(name.clone())
                    .or_insert_with(|| format!("object-{}", self.next_object))
                    .clone();
                // The same name lands on the same object: the later create
                // overwrites the earlier one's values.
                self.objects.insert(id.clone(), fields);
                return serde_json::to_vec(
                    &serde_json::json!({"items": {name: {"item": {"id": id}}}}),
                )
                .unwrap();
            }
            if action.method == Method::Post {
                self.next_object += 1;
                if let Some(id) = self.plant_existing.take() {
                    return serde_json::to_vec(&serde_json::json!({"id": id})).unwrap();
                }
                let id = format!("object-{}", self.next_object);
                let fields: BTreeMap<String, String> =
                    serde_json::from_str(action.body.as_deref().unwrap()).unwrap();
                self.objects.insert(id.clone(), fields);
                if let Some(response) = self.plant_response.take() {
                    return response;
                }
                return serde_json::to_vec(&serde_json::json!({"id": id})).unwrap();
            }
            if action.url.ends_with("/app/api/me") {
                let id = if action.session.contains("bob") {
                    "user-bob-verify"
                } else {
                    "user-alice-verify"
                };
                return serde_json::to_vec(&serde_json::json!({"id": id})).unwrap();
            }
            if action.method == Method::Get {
                let id = action.url.rsplit('/').next().unwrap();
                // A removed object reads as a 404 with an empty body.
                return self
                    .objects
                    .get(id)
                    .map(|object| serde_json::to_vec(object).unwrap())
                    .unwrap_or_default();
            }
            Vec::new()
        }
    }

    impl RoundIo for FakeIo {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            self.floor_calls += 1;
            if self.fail_floor_at == Some(self.floor_calls) {
                return Err(RoundError::Passive(PassiveError::Unavailable));
            }
            Ok((self.highest > 0).then_some(self.highest))
        }

        fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            if let Some(receipt) = self.outbound_dispatch(action) {
                return Ok(receipt);
            }
            if action.method == Method::Delete {
                if self.crash_at_delete {
                    self.requests.push(action.clone());
                    panic!("killed between the plant and its removal");
                }
                if let Some(names) = &self.by_name {
                    let segment = action.url.rsplit('/').next().unwrap();
                    if let Some(id) = names.get(segment.trim_end_matches(':')) {
                        self.objects.remove(id);
                    }
                }
                self.deletes += 1;
                if self.drop_delete == Some(self.deletes) {
                    let object = action.url.rsplit('/').next().unwrap();
                    self.objects.remove(object);
                    self.requests.push(action.clone());
                    return Err(RoundError::ReadbackMismatch);
                }
                if let Some(reason) = self.delete_native_refusal {
                    return Err(RoundError::Instrument(
                        InvocationError::DependencyUnavailable {
                            diagnostic: crate::wire::Diagnostic {
                                code: crate::wire::DiagnosticCode::NativeFailure,
                                message: "native request refusal".parse().unwrap(),
                                native_exit: Some(4),
                                stage: "send".parse().unwrap(),
                                wrapper_exit: None,
                            },
                            native_reason: Some(reason.parse().unwrap()),
                            transport_failure: None,
                        },
                    ));
                }
                if let Some(reason) = self.delete_not_sent {
                    self.requests.push(action.clone());
                    return Ok(DispatchReceipt {
                        csrf_edited: false,
                        dispatch: DispatchEvidence::NotSent { reason },
                        flows: Vec::new(),
                        status: None,
                    });
                }
            }
            self.highest += 1;
            let id = self.highest;
            let response = self.response(action);
            if action.method == Method::Post && self.drop_plant == Some(self.next_object) {
                self.requests.push(action.clone());
                return Ok(DispatchReceipt {
                    csrf_edited: false,
                    dispatch: DispatchEvidence::NoFlow {
                        outcome: crate::teapot::SendOutcome::Unknown,
                    },
                    flows: vec![StepFlow {
                        step: 1,
                        role: FlowRole::Request,
                        reference: FlowReference::Missing,
                    }],
                    status: None,
                });
            }
            let status = if action.method == Method::Delete {
                self.delete_statuses
                    .get(self.deletes - 1)
                    .copied()
                    .unwrap_or(204)
            } else if self.setup_request(action) {
                self.setup_status.unwrap_or(201)
            } else if action.method == Method::Post {
                self.plant_statuses
                    .get(self.next_object as usize - 1)
                    .copied()
                    .unwrap_or(201)
            } else if action.method == Method::Get
                && !action.url.ends_with("/app/api/me")
                && !self
                    .objects
                    .contains_key(action.url.rsplit('/').next().unwrap())
            {
                404
            } else {
                200
            };
            let statusless =
                action.method == Method::Delete && self.delete_statusless == Some(self.deletes);
            if action.method == Method::Delete
                && (status == 204 || self.delete_gone && (200..300).contains(&status))
            {
                let object = action.url.rsplit('/').next().unwrap();
                self.objects.remove(object);
            }
            self.reads.insert(
                id,
                Readback {
                    id,
                    url: Some(action.url.clone()),
                    method: Some(action.method.as_str().to_owned()),
                    status: (!statusless).then(|| {
                        if action.method == Method::Post {
                            self.plant_readback_status.unwrap_or(status)
                        } else if action.method == Method::Delete {
                            self.delete_readback_status.unwrap_or(status)
                        } else {
                            status
                        }
                    }),
                    response_body: response,
                    response_head: None,
                    sent_body: self
                        .titles
                        .then(|| action.body.clone().map(String::into_bytes))
                        .flatten(),
                    completeness: if action.method == Method::Delete
                        && self.partial_delete == Some(self.deletes)
                    {
                        Completeness::Partial
                    } else {
                        Completeness::Complete
                    },
                    original: format!("exact-flow-{id}\n").into_bytes(),
                },
            );
            self.requests.push(action.clone());
            Ok(DispatchReceipt {
                csrf_edited: self.csrf_edit_on == Some(action.method),
                dispatch: DispatchEvidence::Flow { flow: id },
                flows: vec![StepFlow {
                    step: 1,
                    role: FlowRole::Request,
                    reference: FlowReference::Retained(id),
                }],
                status: (!statusless).then_some(status),
            })
        }

        fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
            self.reads.remove(&id).ok_or(RoundError::ReadbackMismatch)
        }

        fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
            self.attached.push((key.to_owned(), bytes.to_vec()));
            Ok(())
        }

        fn after_cleanup_flow_commit(&mut self, step: &RunStep) -> Result<(), RoundError> {
            if std::env::var_os("SCOURGE_CLEANUP_FLOW_KILL").is_some() {
                println!("cleanup-flow-ready {}", step.number);
                std::io::stdout().flush().unwrap();
                loop {
                    thread::park();
                }
            }
            Ok(())
        }

        fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
            Ok(finalize_attached(&self.attached, completion))
        }

        fn now(&mut self) -> time::OffsetDateTime {
            self.tick()
        }

        fn wait(&mut self, duration: std::time::Duration) {
            let now = self.tick();
            self.clock = Some(now + duration);
        }
    }

    fn finalize_attached(attached: &[(String, Vec<u8>)], completion: Completion) -> Finalized {
        let originals = attached
            .iter()
            .enumerate()
            .map(|(index, (key, bytes))| {
                let position = index as u64 + 1;
                let digest = Sha256Digest::of(bytes);
                Original {
                    attachment: Attachment {
                        key: key.clone(),
                        position,
                        digest: digest.clone(),
                        size_bytes: bytes.len(),
                        request_digest: Sha256Digest::of(key.as_bytes()),
                        accepted_at: "2026-11-24T00:00:00Z".to_owned(),
                    },
                    artifact: Artifact {
                        artifact_id: ArtifactId::try_from(format!("art_round_{position}")).unwrap(),
                        digest,
                    },
                }
            })
            .collect();
        Finalized {
            complete: completion == Completion::Complete,
            original_artifacts: originals,
            manifest_digest: Sha256Digest::of(b"manifest"),
            missing_positions: Vec::new(),
            transaction_id: "tx-round".to_owned(),
        }
    }

    fn gate_observation() -> InstrumentObservation {
        InstrumentObservation {
            identity: crate::wire::Instrument {
                name: "teapot".parse().unwrap(),
                version: "0.1.0".parse().unwrap(),
                commit: None,
                binary_digest: None,
                engine_instance: "bound-instance".parse().unwrap(),
                project_id: "bound-project".parse().unwrap(),
                protocol: crate::teapot::PROTOCOL_VERSION,
            },
            enforcement: EnforcementStatus::Unenforced,
            policy_locked: true,
            edit_surface: crate::teapot::EditSurface::default(),
            calls: Vec::new(),
            pass: None,
        }
    }

    #[test]
    fn ending_instrument_binding_rejects_pass_substitution() {
        let digest = Sha256Digest::of(b"admitted pass");
        let start = InstrumentObservation::verification_fixture(
            "pass-admitted".parse().unwrap(),
            digest.clone(),
            "/tmp/admitted.pass".parse().unwrap(),
        );
        let matching = InstrumentObservation::verification_fixture(
            "pass-admitted".parse().unwrap(),
            digest.clone(),
            "/tmp/admitted.pass".parse().unwrap(),
        );
        assert!(same_instrument_binding(&start, &matching));

        let substituted = InstrumentObservation::verification_fixture(
            "pass-substituted".parse().unwrap(),
            digest,
            "/tmp/admitted.pass".parse().unwrap(),
        );
        assert!(!same_instrument_binding(&start, &substituted));
    }

    #[test]
    fn request_reference_authority_requires_exact_binary_and_matching_end_identity() {
        let instrument = |binary: &str| InstrumentObservation {
            identity: crate::wire::Instrument {
                name: "teapot".parse().unwrap(),
                version: "0.1.0".parse().unwrap(),
                commit: Some(
                    GitCommit::try_from(crate::teapot::REQUEST_REFERENCE_SOURCE.to_owned())
                        .unwrap(),
                ),
                binary_digest: Some(binary.to_owned().try_into().unwrap()),
                engine_instance: "engine-fixture".parse().unwrap(),
                project_id: "project-fixture".parse().unwrap(),
                protocol: crate::teapot::PROTOCOL_VERSION,
            },
            enforcement: EnforcementStatus::Unenforced,
            policy_locked: true,
            edit_surface: crate::teapot::EditSurface::default(),
            calls: Vec::new(),
            pass: None,
        };
        let exact = instrument(crate::teapot::REQUEST_REFERENCE_BINARY_SHA256);
        let replacement =
            instrument("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert!(qualified_request_reference_instrument(&exact.identity));
        assert!(!qualified_request_reference_instrument(
            &replacement.identity
        ));
        assert!(!same_instrument_binding(&exact, &replacement));
    }

    #[test]
    fn refusal_authority_is_strict_and_rederives_target_argv_instrument_and_runtime() {
        let run = Run::declare(
            "engagement-refusal".parse().unwrap(),
            Sha256Digest::of(b"experiment"),
        );
        let step = RunStep {
            number: 1,
            step: "r1.I1".parse().unwrap(),
            request_digest: Sha256Digest::of(b"request"),
            flow_id_floor: None,
            instrument_reference: None,
            effects: Some(Effect::Unknown),
            flows: Vec::new(),
        };
        let engine = BoundEngine {
            instance: "engine-fixture".parse().unwrap(),
            project_id: "project-fixture".parse().unwrap(),
            enforced: false,
            policy_locked: true,
        };
        let teapot = Teapot::new(
            "/tmp/qualified-teapot".parse().unwrap(),
            ExecutableKind::Native,
            "/tmp/qualified-project".parse().unwrap(),
            Environment {
                home: "/tmp".parse().unwrap(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: None,
            },
            engine.clone(),
        );
        let instrument = Instrument {
            name: "teapot".parse().unwrap(),
            version: "0.1.0".parse().unwrap(),
            commit: Some(
                crate::teapot::REQUEST_REFERENCE_SOURCE
                    .to_owned()
                    .try_into()
                    .unwrap(),
            ),
            binary_digest: Some(
                crate::teapot::REQUEST_REFERENCE_BINARY_SHA256
                    .to_owned()
                    .try_into()
                    .unwrap(),
            ),
            engine_instance: engine.instance,
            project_id: engine.project_id,
            protocol: crate::teapot::PROTOCOL_VERSION,
        };
        let start = RetainedRefusalInstrument {
            identity: instrument.clone(),
            enforcement: "unenforced".to_owned(),
            policy_locked: true,
        };
        let end = RetainedRefusalInstrument {
            identity: instrument.clone(),
            enforcement: "unenforced".to_owned(),
            policy_locked: true,
        };
        let refusal = PreDispatchRefusal::authenticated_fixture(
            &run,
            &step,
            &teapot,
            &instrument,
            Sha256Digest::of(b"start observation"),
            Sha256Digest::of(b"end observation"),
        );
        assert!(
            refusal_from_authority(&refusal.authority_original, &start, &end, &teapot).is_some()
        );

        let mut changed_target: serde_json::Value =
            canonical::from_canonical_slice(&refusal.authority_original).unwrap();
        changed_target["target"]["url"] = "https://example.invalid/nearby".into();
        let changed_target = canonical::to_vec(&changed_target).unwrap();
        assert!(refusal_from_authority(&changed_target, &start, &end, &teapot).is_none());

        let mut forward: serde_json::Value =
            canonical::from_canonical_slice(&refusal.authority_original).unwrap();
        forward["future"] = true.into();
        let forward = canonical::to_vec(&forward).unwrap();
        assert!(refusal_from_authority(&forward, &start, &end, &teapot).is_none());
        assert!(refusal_from_authority(b"not json", &start, &end, &teapot).is_none());

        let mut changed_end = end;
        changed_end.identity.project_id = "changed-project".parse().unwrap();
        assert!(
            refusal_from_authority(&refusal.authority_original, &start, &changed_end, &teapot,)
                .is_none()
        );
        let changed_runtime = Teapot::new(
            "/tmp/qualified-teapot".parse().unwrap(),
            ExecutableKind::Native,
            "/tmp/qualified-project".parse().unwrap(),
            Environment {
                home: "/tmp".parse().unwrap(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: None,
            },
            BoundEngine {
                instance: "engine-fixture".parse().unwrap(),
                project_id: "changed-project".parse().unwrap(),
                enforced: false,
                policy_locked: true,
            },
        );
        assert!(
            refusal_from_authority(
                &refusal.authority_original,
                &start,
                &start,
                &changed_runtime,
            )
            .is_none()
        );
    }

    #[test]
    fn capture_keeps_both_passive_edges_with_exact_originals() {
        let mut io = FakeIo::default();
        let start = gate_observation();
        let mut end = gate_observation();
        end.edit_surface
            .readings
            .push(crate::teapot::EditSurfaceReading {
                operation: crate::teapot::GateOperation::ConfigList,
                session: None,
                result_sha256: Some(Sha256Digest::of(b"[]")),
                report: Some(crate::teapot::EditSurfaceReport::Config { settings: 0 }),
            });
        let started_at = "2026-11-25T07:00:00Z".parse().unwrap();
        let finished_at = "2026-11-25T07:00:00.5Z".parse().unwrap();
        let start_digest =
            attach_gate_observation(&mut io, START_OBSERVATION, &started_at, Ok(&start)).unwrap();
        io.attach("r1-s1-request-1", b"fake flow").unwrap();
        let retained = finish_capture(
            &mut io,
            &[],
            Ok(&end),
            &finished_at,
            true,
            PendingDispatchAuthorization {
                pending: &mut [],
                failures: &[],
                start_observation_digest: &start_digest,
                authorized: false,
            },
        )
        .unwrap();
        assert!(retained.capture.complete);
        assert_eq!(
            io.attached
                .iter()
                .map(|(key, _)| key.as_str())
                .collect::<Vec<_>>(),
            [START_OBSERVATION, "r1-s1-request-1", END_OBSERVATION]
        );
        let start_artifact =
            observation_artifact(&retained.capture, START_OBSERVATION, &start_digest).unwrap();
        let end_artifact =
            observation_artifact(&retained.capture, END_OBSERVATION, &retained.end_digest).unwrap();
        assert_ne!(start_artifact, end_artifact);
        assert!(matches!(
            observation_artifact(&retained.capture, END_OBSERVATION, &start_digest),
            Err(RoundError::CaptureMismatch)
        ));
        let end_bytes = canonical::parse(&io.attached[2].1).unwrap();
        assert_eq!(end_bytes["timestamp"], finished_at.as_str());
        assert_eq!(
            end_bytes["observation"]["admitted"]["identity"]["version"],
            "0.1.0"
        );
        assert_eq!(
            end_bytes["observation"]["admitted"]["edit_surface"]["readings"][0]["operation"],
            "config_list"
        );

        let (manifest, _) = fixture();
        let origin: TargetOrigin = TargetOrigin::parse("https://admitted.invalid").unwrap();
        let verifier = Verifier {
            version: "testing".parse().unwrap(),
            commit: None,
            binary_digest: Sha256Digest::of(b"example verifier"),
        };
        let material = verification_material(
            VerificationAuthority {
                origin: origin.clone(),
                target_version: manifest.target_version().clone(),
                verifier,
                custody: Custody::Shared,
                target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
                environment_kind: EnvironmentKind::Simulated,
                operator_registry_digest: None,
            },
            started_at,
            finished_at,
            RetainedInstrumentObservation {
                observation: start,
                artifact: start_artifact,
            },
            RetainedInstrumentObservation {
                observation: end,
                artifact: end_artifact,
            },
        )
        .unwrap();
        assert_eq!(material.target.origin.as_str(), origin.as_str());
        assert_eq!(&material.target_version, manifest.target_version());
        assert!(material.target.deployment_marker.is_none());
        assert_eq!(material.target.strength, Strength::OperatorAsserted);
        assert!(material.target.addresses.is_empty());
        assert!(material.target.tls_identity.is_none());
        assert_eq!(material.custody, Custody::Shared);
        assert_eq!(
            material.target_isolation,
            TargetIsolation::SeparatePrincipalsUnconfined
        );
        assert_eq!(material.enforcement, Enforcement::Unenforced);
        assert_eq!(material.environment_kind, EnvironmentKind::Simulated);
        assert!(io.requests.is_empty());
    }

    #[test]
    fn runtime_target_binding_refuses_a_late_origin_or_target_selector_change() {
        let (manifest, _) = fixture();
        let bound = TargetOrigin::parse("https://admitted.invalid").unwrap();
        let late = TargetOrigin::parse("https://different.invalid").unwrap();
        let selected = manifest.target_version();
        let other = "version.other".parse().unwrap();
        check_target_binding(&bound, selected, &bound, selected).unwrap();
        for (origin, version) in [(&late, selected), (&bound, &other)] {
            assert!(matches!(
                check_target_binding(&bound, selected, origin, version),
                Err(RoundError::AdmissionMismatch)
            ));
        }
    }

    #[test]
    fn evidence_failures_preserve_dependency_integrity_and_incompleteness_codes() {
        for (error, code) in [
            (
                EvidenceError::Io(std::io::ErrorKind::PermissionDenied),
                ErrorCode::DependencyUnavailable,
            ),
            (EvidenceError::Integrity, ErrorCode::IntegrityFailure),
            (EvidenceError::TooLarge, ErrorCode::EvidenceIncomplete),
        ] {
            assert_eq!(RoundError::Evidence(error).code(), code);
        }
    }

    #[test]
    fn refused_ending_gate_retains_the_passive_observation_and_its_typed_failure() {
        let mut io = FakeIo::default();
        let refusal = GateRefusal {
            reason: crate::teapot::GateRefusalReason::ActiveRule,
            calls: Vec::new(),
            edit_surface: crate::teapot::EditSurface::default(),
            enforcement: Some(EnforcementStatus::Unenforced),
            policy_locked: Some(false),
            invocation: None,
        };
        let timestamp = "2026-11-25T07:00:00Z".parse().unwrap();
        attach_gate_observation(
            &mut io,
            START_OBSERVATION,
            &timestamp,
            Ok(&gate_observation()),
        )
        .unwrap();
        let retained = finish_capture(
            &mut io,
            &[],
            Err(&refusal),
            &timestamp,
            false,
            PendingDispatchAuthorization {
                pending: &mut [],
                failures: &[],
                start_observation_digest: &Sha256Digest::of(b"start"),
                authorized: false,
            },
        )
        .unwrap();
        assert!(!retained.capture.complete);
        let end =
            observation_artifact(&retained.capture, END_OBSERVATION, &retained.end_digest).unwrap();
        assert_eq!(end.digest, Sha256Digest::of(&io.attached[1].1));
        let bytes = canonical::parse(&io.attached[1].1).unwrap();
        assert_eq!(bytes["observation"]["refused"], "active_rule");
        assert_eq!(
            RoundError::EndGate(Box::new(refusal)).code(),
            ErrorCode::InstrumentEditsActive
        );
        assert!(io.requests.is_empty());
    }

    fn open_run(
        manifest: &ManifestRevision,
        experiment: &crate::template::FrozenExperiment,
    ) -> (tempfile::TempDir, std::path::PathBuf, Store, Run) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite3");
        let mut store = Store::open(&path).unwrap();
        let engagement = EngagementId::try_from("round-test".to_owned()).unwrap();
        store
            .append_manifest(
                &engagement,
                &Artifact {
                    artifact_id: "art_manifest_rounds".parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                manifest.pass_digest(),
            )
            .unwrap();
        let run = Run::declare(engagement, experiment.freeze().unwrap().1);
        store.seed_historical_run_fixture(&run).unwrap();
        (dir, path, store, run)
    }

    #[test]
    fn operator_entries_resolve_a_property_the_compiled_registry_refuses_and_pin_the_digest() {
        use crate::operator_registry::{OperatorRegistry, Resource, Route};
        let route = |method: &str, path: &str| Route {
            method: method.to_owned(),
            path: path.to_owned(),
        };
        let operator = OperatorRegistry::build(
            Some("/edge/v2/whoami".to_owned()),
            [(
                "purchases".to_owned(),
                Resource {
                    fields: [
                        ("note".to_owned(), "memo".to_owned()),
                        ("detail".to_owned(), "remarks".to_owned()),
                    ]
                    .into(),
                    read: route("GET", "/edge/v2/purchases/{id}"),
                    create: route("POST", "/edge/v2/purchases"),
                    delete: route("DELETE", "/edge/v2/purchases/{id}"),
                },
            )]
            .into(),
        )
        .unwrap();
        let text = std::str::from_utf8(ENGAGEMENT)
            .unwrap()
            .replace("resource.orders", "resource.purchases")
            .replace("operation.orders.", "operation.purchases.")
            .replace("selector.orders.", "selector.purchases.");
        let (manifest, experiment) = fixture_from(text.as_bytes());
        assert_eq!(
            RegisteredOperations::resolve(&experiment, &manifest),
            Err(RegistryError::Unsupported)
        );
        let manifest = manifest.with_operator_registry(Some(&operator));
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        assert_eq!(
            operations.property().unwrap().collection,
            "/edge/v2/purchases"
        );
        assert_eq!(operations.identity_path, "/edge/v2/whoami");
        assert_eq!(
            operations.property().unwrap().macro_name.as_str(),
            "create-purchases"
        );
        assert_eq!(
            operations
                .property()
                .unwrap()
                .fields
                .iter()
                .map(|field| field.json_name.as_str())
                .collect::<Vec<_>>(),
            ["remarks", "memo"]
        );
        // The digest every verification record cites covers the entries, and
        // the execution plan admission froze carries the same one.
        assert_eq!(
            operations.registry_digest,
            crate::operations::Registry::extended(Some(&operator)).digest()
        );
        let plan = crate::preflight::registered_execution_plan(&experiment, &manifest, 1).unwrap();
        assert_eq!(plan.registry_digest, operations.registry_digest);
        // The binding's operator-entries digest is what a verification record
        // and `verify --plan` report; built-in entries report none.
        assert_eq!(
            operations.operator_registry_digest.as_ref(),
            Some(&operator.digest)
        );
        assert_ne!(
            operations.operator_registry_digest,
            Some(operations.registry_digest.clone())
        );
        assert_eq!(
            plan.operator_registry_digest,
            operations.operator_registry_digest
        );
        // An admission frozen against other entries no longer matches.
        let compiled_plan = fixture();
        let compiled = RegisteredOperations::resolve(&compiled_plan.1, &compiled_plan.0).unwrap();
        assert_ne!(compiled.registry_digest, operations.registry_digest);
        assert_eq!(compiled.operator_registry_digest, None);
        let built_in_plan =
            crate::preflight::registered_execution_plan(&compiled_plan.1, &compiled_plan.0, 1)
                .unwrap();
        assert_eq!(built_in_plan.operator_registry_digest, None);
    }

    #[test]
    fn complete_cross_user_round_persists_exact_flow_ids_digests_and_frozen_order() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 1 });
        let mut io = FakeIo::default();
        let preexisting = BTreeMap::from([
            ("note".to_owned(), "same-name".to_owned()),
            ("detail".to_owned(), "untouched bytes".to_owned()),
        ]);
        io.objects
            .insert("preexisting-object".to_owned(), preexisting.clone());
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();

        assert_eq!(rounds.len(), 1);
        assert_eq!(rounds[0].flows.len(), 13, "cleanup sends two removals");
        assert_eq!(rounds[0].identities.len(), 4);
        let crossed = rounds[0]
            .flows
            .iter()
            .find(|flow| flow.contract == RoundFlow::F2)
            .unwrap();
        assert!(rounds[0].primary.iter().all(|planted| {
            crossed
                .response_body
                .windows(32)
                .any(|window| window == planted.canary.as_str().as_bytes())
        }));

        let recovered = store.recover_run(&run.id).unwrap();
        assert_eq!(recovered.steps.len(), 12);
        assert_eq!(
            recovered
                .steps
                .iter()
                .map(|step| step.step.as_str().rsplit('.').next().unwrap())
                .collect::<Vec<_>>(),
            RoundFlow::REQUIRED
                .iter()
                .map(|flow| flow.as_str())
                .collect::<Vec<_>>()
        );
        let mut ids = BTreeSet::new();
        for step in recovered.steps {
            assert_eq!(step.effects, Some(Effect::Observed));
            for flow in step.flows {
                let id = flow.flow_id.unwrap();
                assert!(ids.insert(id));
                let original = flow.original.unwrap();
                assert_eq!(
                    original.digest,
                    Sha256Digest::of(format!("exact-flow-{id}\n").as_bytes())
                );
            }
        }
        assert_eq!(ids.len(), 13);
        assert_eq!(finalized.original_artifacts.len(), 13);
        assert_eq!(
            io.objects.get("preexisting-object"),
            Some(&preexisting),
            "cleanup must preserve an earlier same-name object byte-for-byte"
        );
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Complete
        );
        let cleanup = store.recover_cleanup(&run.id).unwrap();
        assert_eq!(rounds[0].cleanup, cleanup);
        assert_eq!(cleanup.len(), 2);
        assert!(cleanup.iter().all(|item| {
            item.ownership == CleanupOwnership::Established
                && item.outcome == CleanupObjectOutcome::Complete
                && item.object_id.is_some()
                && item.cleanup_request_digest.is_some()
                && item.instrument_reference.is_some()
                && item.flows.iter().all(|flow| flow.original.is_some())
        }));
        assert_ne!(
            cleanup[0].cleanup_request_digest, cleanup[1].cleanup_request_digest,
            "each object binds its own one-action DELETE intent"
        );
    }

    #[test]
    fn cleanup_floor_failure_keeps_round_and_finalizes_existing_originals() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 40 });
        let mut io = FakeIo {
            fail_floor_at: Some(RoundFlow::REQUIRED.len()),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();

        assert_eq!(rounds.len(), 1);
        assert_eq!(io.deletes, 0);
        assert_eq!(rounds[0].flows.len(), 11);
        assert!(
            rounds[0]
                .cleanup
                .iter()
                .all(|cleanup| cleanup.outcome == CleanupObjectOutcome::Owed)
        );
        assert_eq!(finalized.original_artifacts.len(), 11);
    }

    /// bn-1hxx: a cause is the variant path only. Payload values (a status
    /// code, stderr text, a message) never appear in it.
    #[test]
    fn round_error_cause_is_the_variant_path_without_payload_values() {
        use crate::evidence::{BackendDiagnostic, BackendFault};
        let secret_stderr = BackendDiagnostic {
            status: None,
            fault: BackendFault::Timeout,
            stderr_bytes: 21,
            stderr_digest: crate::canonical::Sha256Digest::of(b"Authorization: hunter2"),
            stderr_excerpt: "Authorization: hunter2".into(),
        };
        for (error, cause) in [
            (
                RoundError::Evidence(EvidenceError::BackendTimeout {
                    diagnostic: secret_stderr,
                }),
                "Evidence.BackendTimeout",
            ),
            (RoundError::PlantRefused(409), "PlantRefused"),
            (RoundError::OwnerSessionEnded, "OwnerSessionEnded"),
            (
                RoundError::InstrumentEdit(GateRefusalReason::SessionBehavior),
                "InstrumentEdit.SessionBehavior",
            ),
            (RoundError::Store(StoreError::Busy), "Store.Busy"),
            (
                RoundError::Evidence(EvidenceError::Io(std::io::ErrorKind::NotFound)),
                "Evidence.Io.NotFound",
            ),
            (RoundError::CaptureMismatch, "CaptureMismatch"),
        ] {
            assert_eq!(error.cause(), cause, "{error:?}");
        }
    }

    /// bn-1hxx: an acquisition that fails after the run was accepted names
    /// its cause in the run record, and keeps the first cause recorded.
    #[test]
    fn an_acquisition_failure_names_its_cause_in_the_run_record() {
        use crate::evidence::{BackendDiagnostic, BackendFault};
        let (manifest, experiment) = fixture();
        let (_dir, path, mut store, run) = open_run(&manifest, &experiment);
        let recovery = RunRecovery {
            run_id: run.id.clone(),
            request_key: run.request_key.clone(),
        };
        // A refusal before the first step intent writes nothing.
        let revision = store.revision().unwrap();
        with_execution_recovery(&mut store, recovery.clone(), |_, _| {
            Err::<(), _>(RoundError::AdmissionMismatch)
        })
        .unwrap_err();
        assert_eq!(store.revision().unwrap(), revision);
        let failure = with_execution_recovery(&mut store, recovery.clone(), |store, _| {
            store
                .record_step(
                    &run.id,
                    &crate::domain::RunStep {
                        number: 1,
                        step: "round.1.I1".parse().unwrap(),
                        request_digest: crate::canonical::Sha256Digest::of(b"step intent"),
                        flow_id_floor: None,
                        instrument_reference: None,
                        effects: None,
                        flows: Vec::new(),
                    },
                )
                .unwrap();
            Err::<(), _>(RoundError::Evidence(EvidenceError::BackendTimeout {
                diagnostic: BackendDiagnostic {
                    status: None,
                    fault: BackendFault::Timeout,
                    stderr_bytes: 0,
                    stderr_digest: crate::canonical::Sha256Digest::of(b""),
                    stderr_excerpt: String::new(),
                },
            }))
        })
        .unwrap_err();
        let stored = |path: &std::path::Path| -> (String, String) {
            rusqlite::Connection::open(path)
                .unwrap()
                .query_row(
                    "SELECT cause, code FROM run_acquisition_failures WHERE run_id=?1",
                    [run.id.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
        };
        let expected = (
            "Evidence.BackendTimeout".to_owned(),
            failure.code().as_str().to_owned(),
        );
        assert_eq!(stored(&path), expected);
        let again = with_execution_recovery(&mut store, recovery, |_, _| {
            Err::<(), _>(RoundError::Random)
        })
        .unwrap_err();
        assert_eq!(again.error.cause(), "Random");
        assert_eq!(stored(&path), expected, "the first cause is kept");
    }

    #[test]
    fn lost_plant_response_leaves_cleanup_owed_and_sends_no_delete() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 40 });
        let preexisting = BTreeMap::from([
            ("note".to_owned(), "same-name".to_owned()),
            ("detail".to_owned(), "original".to_owned()),
        ]);
        let mut io = FakeIo {
            drop_plant: Some(1),
            ..FakeIo::default()
        };
        io.objects
            .insert("preexisting-object".to_owned(), preexisting.clone());
        let mut state = AcquisitionState::default();

        let recovery = RunRecovery {
            run_id: run.id.clone(),
            request_key: run.request_key.clone(),
        };
        let capture_handle: CaptureHandle = "handle_12345678-1234-4234-8234-123456789abc"
            .parse()
            .unwrap();
        let error = with_execution_recovery(&mut store, recovery.clone(), |store, handle| {
            *handle = Some(capture_handle.clone());
            acquire_rounds(
                &mut ExecutionStore::fixture(store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
        })
        .unwrap_err();
        assert_eq!(error.recovery, recovery);
        assert_eq!(error.capture_handle, Some(capture_handle));
        assert_eq!(error.effects, Effect::Unknown);
        assert_eq!(error.code(), ErrorCode::EffectUnknown);
        assert_eq!(error.result(), OracleResult::Error);
        assert!(matches!(*error.error, RoundError::ObjectNotEstablished));
        assert_eq!(
            io.deletes, 0,
            "an unknown plant receipt grants no delete authority"
        );
        assert_eq!(io.objects.get("preexisting-object"), Some(&preexisting));
        assert_eq!(
            io.objects.len(),
            2,
            "the acted plant remains for reconciliation"
        );
        let cleanup = store.recover_cleanup(&run.id).unwrap();
        assert_eq!(cleanup.len(), 1);
        assert_eq!(cleanup[0].ownership, CleanupOwnership::Unknown);
        assert_eq!(cleanup[0].outcome, CleanupObjectOutcome::Owed);
        assert!(cleanup[0].object_id.is_none());
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Unknown
        );
        let mut production = store.recover_run(&run.id).unwrap();
        let missing = production
            .steps
            .iter()
            .find(|step| {
                step.instrument_reference.as_ref().map(WireText::as_str) == Some("sent:no-flow")
            })
            .expect("production persisted the sent-without-flow action");
        assert!(
            missing.flows.iter().any(|flow| {
                flow.flow_id.is_none() && flow.completeness == Completeness::Missing
            })
        );
        assert_eq!(
            store
                .classify_production_recovery_fixture(&mut production)
                .unwrap(),
            Effect::Unknown
        );
    }

    /// F-27 and INV-40 together: the engagement does not close over owed
    /// cleanup, closing and accepting it send nothing, and an object that
    /// existed before the run is identical before, during and after.
    #[test]
    fn owed_cleanup_blocks_close_and_the_earlier_object_survives_every_step() {
        use crate::store::{EngagementClose, StoreError, effects_name};
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let earlier = BTreeMap::from([
            ("note".to_owned(), "same-name".to_owned()),
            ("detail".to_owned(), "original".to_owned()),
        ]);

        // A completed run leaves nothing owed: it closes with no acceptance.
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut io = FakeIo::default();
        io.objects.insert("earlier".to_owned(), earlier.clone());
        acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut CanaryMint::new(CounterEntropy { next: 90 }),
            &mut io,
            &mut AcquisitionState::default(),
        )
        .unwrap();
        assert_eq!(io.deletes, 2);
        assert_eq!(io.objects.get("earlier"), Some(&earlier));
        assert_eq!(io.objects.len(), 1, "only this run's objects were removed");
        assert!(matches!(
            store.close_engagement(&run.engagement, &BTreeSet::new()).unwrap(),
            EngagementClose::Closed { accepted, accepted_effects, .. }
                if accepted.is_empty() && accepted_effects.is_empty()
        ));

        // A lost plant response leaves cleanup owed: close refuses by name.
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut io = FakeIo {
            drop_plant: Some(1),
            ..FakeIo::default()
        };
        io.objects.insert("earlier".to_owned(), earlier.clone());
        acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut CanaryMint::new(CounterEntropy { next: 91 }),
            &mut io,
            &mut AcquisitionState::default(),
        )
        .unwrap_err();
        let sent = io.requests.len();
        let owed = store.run_obligations(&run.id).unwrap();
        assert_eq!(owed.len(), 1);
        assert!(owed[0].unresolved());
        let EngagementClose::Refused {
            unresolved,
            unknown_effects,
        } = store
            .close_engagement(&run.engagement, &BTreeSet::new())
            .unwrap()
        else {
            panic!("owed cleanup must block close");
        };
        assert_eq!(unresolved, owed);
        assert_eq!(unknown_effects, std::slice::from_ref(&run.id));
        // Naming only the object leaves the run's unknown effects.
        assert!(matches!(
            store
                .close_engagement(&run.engagement, &BTreeSet::from([owed[0].name()]))
                .unwrap(),
            EngagementClose::Refused { .. }
        ));
        assert!(matches!(
            store.close_engagement(
                &run.engagement,
                &BTreeSet::from(["bogus/object".to_owned()])
            ),
            Err(StoreError::SelectorNotFound)
        ));
        assert!(!store.engagement_closed(&run.engagement).unwrap());
        assert_eq!(io.objects.get("earlier"), Some(&earlier));
        let accepted = BTreeSet::from([owed[0].name(), effects_name(&run.id)]);
        assert!(matches!(
            store.close_engagement(&run.engagement, &accepted).unwrap(),
            EngagementClose::Closed { .. }
        ));
        assert!(store.engagement_closed(&run.engagement).unwrap());
        assert_eq!(io.requests.len(), sent, "close sends nothing");
        assert_eq!(io.deletes, 0, "close removes nothing");
        assert_eq!(io.objects.get("earlier"), Some(&earlier));
    }

    #[test]
    fn lost_second_plant_response_abstains_from_all_cleanup() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 60 });
        let mut io = FakeIo {
            drop_plant: Some(2),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();

        let error = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap_err();
        assert!(matches!(error, RoundError::ObjectNotEstablished));
        assert_eq!(
            io.deletes, 0,
            "one uncertain plant aborts the whole C batch"
        );
        assert_eq!(
            io.objects.len(),
            2,
            "neither possibly created object is deleted"
        );
        let cleanup = store.recover_cleanup(&run.id).unwrap();
        assert_eq!(cleanup.len(), 2);
        assert_eq!(cleanup[0].ownership, CleanupOwnership::Established);
        assert_eq!(cleanup[0].outcome, CleanupObjectOutcome::Owed);
        assert_eq!(cleanup[1].ownership, CleanupOwnership::Unknown);
        assert_eq!(cleanup[1].outcome, CleanupObjectOutcome::Owed);
        let mut production = store.recover_run(&run.id).unwrap();
        let missing = production
            .steps
            .iter()
            .find(|step| step.flows.iter().any(|flow| flow.flow_id.is_none()))
            .expect("production persisted the second sent-without-flow action");
        assert_eq!(
            missing.instrument_reference.as_ref().map(WireText::as_str),
            Some("sent:no-flow")
        );
        assert_eq!(
            store
                .classify_production_recovery_fixture(&mut production)
                .unwrap(),
            Effect::Unknown
        );
    }

    #[test]
    fn non_created_plant_status_never_grants_delete_authority() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        for status in [200, 202] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy {
                next: u128::from(status),
            });
            let preexisting = BTreeMap::from([
                ("note".to_owned(), "same-name".to_owned()),
                ("detail".to_owned(), "byte-exact".to_owned()),
            ]);
            let mut io = FakeIo {
                plant_statuses: vec![status],
                plant_existing: (status == 200).then(|| "preexisting-object".to_owned()),
                ..FakeIo::default()
            };
            io.objects
                .insert("preexisting-object".to_owned(), preexisting.clone());
            let mut state = AcquisitionState::default();
            let error = acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
            .unwrap_err();
            assert!(matches!(error, RoundError::ObjectNotEstablished));
            assert_eq!(io.deletes, 0);
            assert_eq!(io.objects.get("preexisting-object"), Some(&preexisting));
            let cleanup = store.recover_cleanup(&run.id).unwrap();
            assert_eq!(cleanup.len(), 1);
            assert_eq!(cleanup[0].ownership, CleanupOwnership::Unknown);
            assert!(cleanup[0].object_id.is_none());
        }
    }

    // -- Per-plant nonce (bn-ce96) -------------------------------------------

    /// A create that names the object by a client-chosen name, which the
    /// response's key pointer contains.
    const UPSERT: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/orders/{id}" }
create = { method = "POST", path = "/app/api/upsert", key = "/items/n-{nonce}/item/id", extra = { name = "n-{nonce}" } }
delete = { method = "DELETE", path = "/app/api/orders/{id}" }
"#;

    fn upsert_rounds(entry: &str, rounds: u64) -> (Result<Vec<AcquiredRound>, RoundError>, FakeIo) {
        let (manifest, experiment) = fixture();
        let mut operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        operations.property_mut().shape = shape_of(entry);
        operations.property_mut().collection =
            operations.property().unwrap().shape.collection.clone();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 1 });
        let mut io = FakeIo {
            upserts: Some(BTreeMap::new()),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let result = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            rounds,
            &mut mint,
            &mut io,
            &mut state,
        );
        (result, io)
    }

    #[test]
    fn each_plant_puts_its_own_fresh_nonce_in_the_body_and_reads_its_key_under_it() {
        let (result, io) = upsert_rounds(UPSERT, 2);
        let rounds = result.unwrap();
        let creates: Vec<&RequestAction> = io
            .requests
            .iter()
            .filter(|action| action.method == Method::Post)
            .collect();
        assert_eq!(creates.len(), 4);
        let mut nonces = Vec::new();
        for round in &rounds {
            assert_eq!(
                round.nonces.keys().copied().collect::<Vec<_>>(),
                [RoundFlow::P, RoundFlow::P2]
            );
            nonces.extend(round.nonces.values().cloned());
            // No nonce is one of the round's canaries.
            for planted in round.primary.iter().chain(&round.control) {
                assert!(!round.nonces.values().any(|n| n == planted.canary.as_str()));
            }
            // Each plant established its own object, and both were removed.
            let ids: BTreeSet<_> = round
                .cleanup
                .iter()
                .map(|cleanup| cleanup.object_id.clone().unwrap())
                .collect();
            assert_eq!(ids.len(), 2, "{:?}", round.cleanup);
        }
        // Fresh for every plant, never reused across plants or rounds.
        assert_eq!(nonces.iter().collect::<BTreeSet<_>>().len(), 4);
        // The body sent the recorded nonce, the same value in the name.
        for (create, nonce) in creates.iter().zip(&nonces) {
            let body: serde_json::Value =
                serde_json::from_str(create.body.as_deref().unwrap()).unwrap();
            assert_eq!(body["name"], format!("n-{nonce}"));
            assert!(!create.body.as_deref().unwrap().contains("{nonce}"));
            assert!(create.url.ends_with("/app/api/upsert"));
        }
        assert_eq!(io.deletes, 4);
    }

    #[test]
    fn without_a_nonce_both_plants_land_on_one_object() {
        // The same entry with a constant name: the second plant overwrites
        // the first, which is what the nonce prevents.
        let fixed = UPSERT.replace("n-{nonce}", "n-fixed");
        let (result, io) = upsert_rounds(&fixed, 1);
        let rounds = result.unwrap();
        assert!(rounds[0].nonces.is_empty());
        let ids: BTreeSet<_> = rounds[0]
            .cleanup
            .iter()
            .map(|cleanup| cleanup.object_id.clone().unwrap())
            .collect();
        assert_eq!(ids.len(), 1);
        assert_eq!(io.upserts.unwrap().len(), 1);
    }

    // -- A key the plant sent (bn-di4p) ---------------------------------------

    /// VAmPI's books: the create answers only a status message, and the
    /// object is read by the title the client chose.
    const TITLED: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/books/{id}" }
create = { method = "POST", path = "/app/api/books", key = "sent:book_title", extra = { book_title = "scg-{nonce}" } }
delete = { method = "DELETE", path = "/app/api/books/{id}" }
"#;

    fn titled_rounds(entry: &str, rounds: u64) -> Result<Vec<AcquiredRound>, RoundError> {
        let (manifest, experiment) = fixture();
        let mut operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        operations.property_mut().shape = shape_of(entry);
        operations.property_mut().collection =
            operations.property().unwrap().shape.collection.clone();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 1 });
        // VAmPI answers a create `200`.
        let mut io = FakeIo {
            titles: true,
            plant_statuses: vec![200; 8],
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            rounds,
            &mut mint,
            &mut io,
            &mut state,
        )?;
        // Every round's plants are two distinct objects to the oracle, though
        // the target answered both creates with the same bytes.
        for round in &rounds {
            let observations = crate::verification::record::observations_from_acquired(
                &run.id,
                &experiment,
                round,
            )
            .unwrap();
            let objects: Vec<_> = observations
                .flows
                .iter()
                .filter(|flow| flow.flow.is_plant())
                .map(|flow| flow.plant.as_ref().unwrap().object.clone().unwrap())
                .collect();
            assert_eq!(objects.len(), 2);
            assert_ne!(objects[0], objects[1], "{objects:?}");
        }
        Ok(rounds)
    }

    #[test]
    fn a_create_that_names_no_key_is_keyed_by_the_title_the_plant_sent() {
        let rounds = titled_rounds(TITLED, 2).unwrap();
        for round in &rounds {
            for (contract, role) in [
                (RoundFlow::P, CleanupObjectRole::Primary),
                (RoundFlow::P2, CleanupObjectRole::Control),
            ] {
                let nonce = &round.nonces[&contract];
                let cleanup = round
                    .cleanup
                    .iter()
                    .find(|cleanup| cleanup.object == role)
                    .unwrap();
                assert_eq!(cleanup.ownership, CleanupOwnership::Established);
                assert_eq!(
                    cleanup.object_id.as_ref().map(WireText::as_str),
                    Some(format!("scg-{nonce}").as_str())
                );
            }
        }
    }

    #[test]
    fn a_response_pointer_where_the_create_names_no_key_leaves_the_object_unestablished() {
        // The bn-di4p failure: the key rule points into a response that has
        // no key, so the verify stops before any read.
        let pointer = TITLED.replace("key = \"sent:book_title\"", "key = \"/book_title\"");
        let error = titled_rounds(&pointer, 1).unwrap_err();
        assert!(
            matches!(error, RoundError::ObjectNotEstablished),
            "{error:?}"
        );
    }

    #[test]
    fn a_nonce_in_the_create_path_and_key_is_the_same_value_in_each() {
        let entry = UPSERT
            .replace(
                "path = \"/app/api/upsert\"",
                "path = \"/app/api/upsert/{nonce}\"",
            )
            .replace(", extra = { name = \"n-{nonce}\" }", "");
        let shape = shape_of(&entry);
        assert!(shape.uses_nonce());
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 7 });
        let first = PlantCreate::of(&shape, &shape.collection, &origin, &mut mint).unwrap();
        let second = PlantCreate::of(&shape, &shape.collection, &origin, &mut mint).unwrap();
        let nonce = first.nonce.clone().unwrap();
        assert_ne!(Some(nonce.clone()), second.nonce);
        assert_eq!(
            first.url.as_str(),
            format!("http://127.0.0.1:3000/app/api/upsert/{nonce}")
        );
        assert_eq!(first.shape.key, format!("/items/n-{nonce}/item/id"));
        assert!(!first.shape.uses_nonce());
        // A create that names no nonce mints nothing.
        let plain = shape_of(&UPSERT.replace("n-{nonce}", "n-fixed"));
        let before = mint.seen.len();
        let create = PlantCreate::of(&plain, &plain.collection, &origin, &mut mint).unwrap();
        assert_eq!((create.nonce, mint.seen.len()), (None, before));
    }

    // -- Setup steps (M3.7, bn-3807) ------------------------------------------

    /// A checkout: the object exists only once a cart with an item is
    /// checked out.
    const CHECKOUT: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/orders/{id}" }
create = { method = "POST", path = "/app/api/carts/{setup.cart}/checkout" }
delete = { method = "DELETE", path = "/app/api/orders/{id}" }

[[setup]]
method = "POST"
path = "/app/api/carts"
bind = { cart = "/id" }

[[setup]]
method = "POST"
path = "/app/api/carts/{setup.cart}/items"
extra = { sku = "fixture-sku" }
"#;

    fn checkout_rounds(
        rounds: u64,
        setup_status: Option<u16>,
    ) -> (
        Result<Vec<AcquiredRound>, RoundError>,
        FakeIo,
        Vec<RunCleanup>,
        RegisteredOperations,
        RunId,
    ) {
        let (manifest, experiment) = fixture();
        let mut operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        operations.property_mut().shape = shape_of(CHECKOUT);
        operations.property_mut().collection =
            operations.property().unwrap().shape.collection.clone();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 1 });
        let mut io = FakeIo {
            carts: Some(BTreeMap::new()),
            setup_status,
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let result = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            rounds,
            &mut mint,
            &mut io,
            &mut state,
        );
        let cleanup = store.recover_cleanup(&run.id).unwrap();
        (result, io, cleanup, operations, run.id)
    }

    #[test]
    fn setup_steps_are_sent_in_the_plant_step_before_the_create_with_their_bound_values() {
        let (result, io, _, operations, run) = checkout_rounds(2, None);
        let (manifest, experiment) = fixture();
        let classic = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let rounds = result.unwrap();
        // Admission and the plan count each setup step as an owner send of
        // the plant step, and each round's record cites its originals.
        for flow in ["P", "P2"] {
            assert_eq!(operations.dispatch_spec(flow).unwrap().actions, 3);
        }
        assert_eq!(operations.dispatch_spec("F0").unwrap().actions, 1);
        assert_eq!(
            operations.request_bound(1).unwrap().0,
            classic.request_bound(1).unwrap().0 + 2 * 2 * 3
        );
        assert_eq!(
            operations.inputs_per_round(),
            classic.inputs_per_round() + 4
        );
        assert_eq!(RecordRoundLimit::for_inputs(19).max_rounds, 2);
        // Each plant: a new cart, an item in that cart, then its checkout.
        let posts: Vec<&str> = io
            .requests
            .iter()
            .filter(|action| action.method == Method::Post)
            .map(|action| action.url.split_once("/app/api/").unwrap().1)
            .collect();
        assert_eq!(posts.len(), 12);
        for (plant, sent) in posts.chunks(3).enumerate() {
            let cart = format!("cart-{}", plant + 1);
            assert_eq!(
                sent,
                [
                    "carts".to_owned(),
                    format!("carts/{cart}/items"),
                    format!("carts/{cart}/checkout"),
                ]
            );
        }
        for action in &io.requests {
            assert!(!action.url.contains("{setup."), "{}", action.url);
            assert!(
                !action.body.as_deref().unwrap_or("").contains("{setup."),
                "{action:?}"
            );
        }
        let items = io
            .requests
            .iter()
            .find(|action| action.url.ends_with("/items"))
            .unwrap();
        assert_eq!(items.body.as_deref(), Some(r#"{"sku":"fixture-sku"}"#));
        for round in &rounds {
            // The step's setup flows are named, and come before its create.
            let labels: Vec<&str> = round
                .flows
                .iter()
                .filter(|flow| matches!(flow.contract, RoundFlow::P | RoundFlow::P2))
                .map(|flow| flow.reference.step.as_str())
                .collect();
            assert_eq!(
                labels,
                [
                    "P.setup.1.request",
                    "P.setup.2.request",
                    "P.request",
                    "P2.setup.1.request",
                    "P2.setup.2.request",
                    "P2.request",
                ]
            );
            // The plant's observation is its create, never a setup answer.
            let observations =
                crate::verification::record::observations_from_acquired(&run, &experiment, round)
                    .unwrap();
            for cleanup in &round.cleanup {
                assert_eq!(cleanup.ownership, CleanupOwnership::Established);
                assert_eq!(cleanup.outcome, CleanupObjectOutcome::Complete);
            }
            let objects: Vec<_> = observations
                .flows
                .iter()
                .filter(|flow| flow.flow.is_plant())
                .map(|flow| flow.plant.as_ref().unwrap().object.clone().unwrap())
                .collect();
            assert_eq!(objects.len(), 2);
            assert!(
                objects
                    .iter()
                    .all(|object| object.as_str().starts_with("object-"))
            );
        }
        // The planted objects were removed; the carts were not.
        assert_eq!(io.deletes, 4);
        assert_eq!(io.carts.as_ref().unwrap().len(), 4);
    }

    #[test]
    fn a_setup_step_the_target_refuses_stops_the_plant_before_its_create() {
        let (result, io, cleanup, _, _) = checkout_rounds(1, Some(422));
        let error = result.unwrap_err();
        assert!(matches!(error, RoundError::PlantRefused(422)), "{error:?}");
        // Only the first setup step was sent: nothing names a cart it
        // never bound, and no create was sent.
        let posts: Vec<&str> = io
            .requests
            .iter()
            .filter(|action| action.method == Method::Post)
            .map(|action| action.url.as_str())
            .collect();
        assert_eq!(posts, ["http://127.0.0.1:3000/app/api/carts"]);
        // The create created nothing: no cleanup is owed for it.
        assert_eq!(cleanup.len(), 1);
        assert_eq!(cleanup[0].ownership, CleanupOwnership::NotCreated);
        assert_eq!(cleanup[0].outcome, CleanupObjectOutcome::NotRequired);
    }

    #[test]
    fn a_plant_answered_4xx_or_5xx_is_a_plant_failure_naming_the_status() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        for status in [500, 503, 404, 422] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy {
                next: u128::from(status),
            });
            let mut io = FakeIo {
                plant_statuses: vec![status],
                ..FakeIo::default()
            };
            let mut state = AcquisitionState::default();
            let error = acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
            .unwrap_err();
            assert!(
                matches!(error, RoundError::PlantRefused(got) if got == status),
                "{error:?}"
            );
            assert_eq!(error.code(), ErrorCode::DependencyUnavailable);
            assert!(error.to_string().contains(&format!("HTTP {status}")));
            assert_eq!(io.deletes, 0);
        }
    }

    /// bn-22su: a send Teapot's session CSRF tracking edited is refused as
    /// `session_behavior` once its flow is kept; it is never accepted as the
    /// verifier's request.
    #[test]
    fn a_send_edited_by_session_csrf_tracking_is_refused_with_its_flow_kept() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 75 });
        let mut state = AcquisitionState::default();
        let mut io = FakeIo {
            csrf_edit_on: Some(Method::Get),
            ..FakeIo::default()
        };
        let result = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        );
        assert!(matches!(
            result,
            Err(RoundError::InstrumentEdit(
                GateRefusalReason::SessionBehavior
            ))
        ));
        assert_eq!(
            RoundError::InstrumentEdit(GateRefusalReason::SessionBehavior).code(),
            ErrorCode::InstrumentEditsActive
        );
        let edited = io
            .requests
            .iter()
            .position(|request| request.method == Method::Get)
            .expect("a GET was sent");
        assert_eq!(
            io.requests.len(),
            edited + 1,
            "nothing is sent after the edit"
        );
        let recovered = store.recover_run(&run.id).unwrap();
        assert!(
            recovered
                .steps
                .last()
                .unwrap()
                .flows
                .iter()
                .any(|flow| flow.flow_id.is_some()),
            "the edited send's flow is kept"
        );
    }

    #[test]
    fn ambiguous_or_status_contradictory_plant_response_never_grants_authority() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        for mut io in [
            FakeIo {
                plant_response: Some(br#"{"id":"preexisting-object","id":"new-object"}"#.to_vec()),
                ..FakeIo::default()
            },
            FakeIo {
                plant_response: Some(br#"["new-object"]"#.to_vec()),
                ..FakeIo::default()
            },
            FakeIo {
                plant_readback_status: Some(200),
                ..FakeIo::default()
            },
        ] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy { next: 75 });
            let mut state = AcquisitionState::default();
            assert!(matches!(
                acquire_rounds(
                    &mut ExecutionStore::fixture(&mut store),
                    &run.id,
                    &operations,
                    &origin,
                    1,
                    &mut mint,
                    &mut io,
                    &mut state,
                ),
                Err(RoundError::ObjectNotEstablished | RoundError::ReadbackMismatch)
            ));
            assert_eq!(io.deletes, 0);
            let cleanup = store.recover_cleanup(&run.id).unwrap();
            assert_eq!(cleanup.len(), 1);
            assert_eq!(cleanup[0].ownership, CleanupOwnership::Unknown);
            assert_eq!(cleanup[0].outcome, CleanupObjectOutcome::Owed);
            assert!(cleanup[0].object_id.is_none());
        }
    }

    #[test]
    fn contradictory_cleanup_receipt_and_original_status_remains_unknown() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 77 });
        let mut io = FakeIo {
            delete_readback_status: Some(202),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        assert_eq!(io.deletes, 1);
        assert_eq!(
            rounds[0]
                .cleanup
                .iter()
                .map(|cleanup| cleanup.outcome)
                .collect::<Vec<_>>(),
            [CleanupObjectOutcome::Unknown, CleanupObjectOutcome::Owed]
        );
    }

    #[test]
    fn statusless_observed_cleanup_preserves_the_round_and_exact_evidence() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 79 });
        let mut io = FakeIo {
            delete_statusless: Some(1),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();
        assert_eq!(rounds.len(), 1);
        assert_eq!(rounds[0].cleanup[0].outcome, CleanupObjectOutcome::Unknown);
        assert_eq!(rounds[0].cleanup[0].effects, Some(Effect::Observed));
        assert_eq!(rounds[0].cleanup[0].response_status, None);
        assert!(
            rounds[0].cleanup[0]
                .flows
                .iter()
                .all(|flow| flow.original.is_some())
        );
        assert_eq!(rounds[0].cleanup[1].outcome, CleanupObjectOutcome::Complete);
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Partial
        );
    }

    #[test]
    fn cleanup_failure_is_per_object_and_does_not_discard_the_round() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 80 });
        let mut io = FakeIo {
            delete_statuses: vec![500, 204],
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();

        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        assert_eq!(rounds.len(), 1, "cleanup failure is not an oracle failure");
        assert_eq!(
            rounds[0]
                .cleanup
                .iter()
                .map(|item| item.outcome)
                .collect::<Vec<_>>(),
            [CleanupObjectOutcome::Failed, CleanupObjectOutcome::Complete]
        );
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Partial
        );
        assert_eq!(io.objects.len(), 1, "only the failed removal remains");
    }

    #[test]
    fn accepted_cleanup_is_unknown_and_cannot_clear_the_obligation() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 110 });
        let mut io = FakeIo {
            delete_statuses: vec![202, 204],
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();

        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        assert_eq!(
            rounds[0]
                .cleanup
                .iter()
                .map(|item| (item.outcome, item.response_status))
                .collect::<Vec<_>>(),
            [
                (CleanupObjectOutcome::Unknown, Some(202)),
                (CleanupObjectOutcome::Complete, Some(204)),
            ]
        );
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Partial
        );
        assert_eq!(io.objects.len(), 1);
        // The 202 was confirmed by one owner read, which found the object
        // still there (bn-3e9a); the 204 was not.
        assert_eq!(confirming_reads(&io), [CleanupObjectRole::Primary]);
        assert_eq!(
            rounds[0].cleanup[0]
                .flows
                .iter()
                .map(|flow| flow.step.as_str())
                .collect::<Vec<_>>(),
            ["C.primary.request", "C.primary.read.request"]
        );
    }

    /// The owner reads sent after a removal in a round's cleanup, by the
    /// object each one read.
    fn confirming_reads(io: &FakeIo) -> Vec<CleanupObjectRole> {
        io.requests
            .windows(2)
            .filter(|pair| pair[0].method == Method::Delete && pair[1].method == Method::Get)
            .map(|pair| {
                assert!(pair[1].confirming);
                assert_eq!(pair[1].session, pair[0].session);
                assert_eq!(
                    pair[1].url.rsplit('/').next(),
                    pair[0].url.rsplit('/').next()
                );
                pair[1].cleanup_object.unwrap()
            })
            .collect()
    }

    #[test]
    fn round_cleanup_confirms_a_200_removal_by_one_owner_read() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        // The object is gone: the read answers 404 and the removal is complete.
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut io = FakeIo {
            delete_statuses: vec![200, 200],
            delete_gone: true,
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut CanaryMint::new(CounterEntropy { next: 300 }),
            &mut io,
            &mut state,
        )
        .unwrap();
        assert_eq!(
            confirming_reads(&io),
            [CleanupObjectRole::Primary, CleanupObjectRole::Control]
        );
        let reads = io
            .requests
            .iter()
            .filter(|action| action.confirming)
            .collect::<Vec<_>>();
        for read in &reads {
            assert_eq!(
                read.session,
                operations.property().unwrap().owner_session.as_str()
            );
            assert!(read.url.starts_with("http://127.0.0.1:3000"));
            let id = read.url.rsplit('/').next().unwrap();
            assert_eq!(
                read.url,
                item_url(&origin, &operations.property().unwrap().read_path, id)
                    .unwrap()
                    .as_str()
            );
        }
        for (cleanup, object) in rounds[0].cleanup.iter().zip(["primary", "control"]) {
            assert_eq!(cleanup.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(cleanup.response_status, Some(200));
            // The read's own status is on the row with the removal's
            // (bn-37lp).
            assert_eq!(cleanup.confirm_status, Some(404));
            assert_eq!(cleanup.effects, Some(Effect::Observed));
            assert_eq!(
                cleanup
                    .flows
                    .iter()
                    .map(|flow| flow.step.as_str().to_owned())
                    .collect::<Vec<_>>(),
                [
                    format!("C.{object}.request"),
                    format!("C.{object}.read.request")
                ]
            );
            // The removal's own flow stays its reference; the read's flow is
            // its evidence.
            assert_eq!(
                cleanup.instrument_reference.as_ref().unwrap().as_str(),
                format!("flow:{}", cleanup.flows[0].flow_id.unwrap())
            );
        }
        assert!(io.objects.is_empty());
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Complete
        );
        // The C step holds both removals and both reads, each original
        // retained under its own key.
        let finalized = io.finalize(Completion::Complete).unwrap();
        let mut rounds = rounds;
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();
        assert!(
            rounds[0]
                .cleanup
                .iter()
                .flat_map(|cleanup| &cleanup.flows)
                .all(|flow| flow.original.is_some())
        );
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Complete
        );
        // The round's C observation is still a removal, never a read, and
        // its cleanup names both objects removed.
        refresh_round_originals(&mut rounds, &state).unwrap();
        let observations = crate::verification::record::observations_from_acquired(
            &run.id,
            &experiment,
            &rounds[0],
        )
        .unwrap();
        let c = observations
            .flows
            .iter()
            .find(|flow| flow.flow == crate::verification::FlowId::C)
            .unwrap();
        assert_eq!(c.original, rounds[0].cleanup[1].flows[0].original);
        assert_eq!(c.cleanup.as_ref().unwrap().removed.len(), 2);

        // The object is still there: the read answers 200 and the removal
        // stays unknown. The read is sent once and never repeated.
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut io = FakeIo {
            delete_statuses: vec![200, 200],
            ..FakeIo::default()
        };
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut CanaryMint::new(CounterEntropy { next: 300 }),
            &mut io,
            &mut AcquisitionState::default(),
        )
        .unwrap();
        assert_eq!(
            confirming_reads(&io),
            [CleanupObjectRole::Primary, CleanupObjectRole::Control]
        );
        assert_eq!(
            io.requests
                .iter()
                .filter(|action| action.confirming)
                .count(),
            2
        );
        assert!(rounds[0].cleanup.iter().all(|cleanup| cleanup.outcome
            == CleanupObjectOutcome::Unknown
            && cleanup.response_status == Some(200)
            && cleanup.confirm_status == Some(200)
            && cleanup.flows.len() == 2));
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Unknown
        );

        // A 204 removal sends no read.
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut io = FakeIo::default();
        acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut CanaryMint::new(CounterEntropy { next: 300 }),
            &mut io,
            &mut AcquisitionState::default(),
        )
        .unwrap();
        assert!(confirming_reads(&io).is_empty());
        assert!(io.requests.iter().all(|action| !action.confirming));
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Complete
        );
    }

    // -- Delete key (bn-2pvh) ---------------------------------------------

    /// A target that reads a file by server ID and deletes it only by name:
    /// the delete key names the create response's `name`.
    const BY_NAME: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/orders/{id}" }
create = { method = "POST", path = "/app/api/files", key = "/file/id" }
delete = { method = "DELETE", path = "/app/api/drive/root:/{id}:", key = "/file/name" }
"#;

    /// The same target registered with no delete key: every route, the
    /// delete included, takes the server ID.
    fn by_id_only() -> String {
        BY_NAME.replace(", key = \"/file/name\" }", " }")
    }

    /// One round against the by-name target, every removal answered 200.
    fn by_name_round(
        entry: &str,
        crash_at_delete: bool,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        RunId,
        RegisteredOperations,
        FakeIo,
        Option<Vec<AcquiredRound>>,
    ) {
        let (manifest, experiment) = fixture();
        let mut operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        operations.property_mut().shape = shape_of(entry);
        operations.property_mut().collection =
            operations.property().unwrap().shape.collection.clone();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let (dir, path, mut store, run) = open_run(&manifest, &experiment);
        let mut io = FakeIo {
            by_name: Some(BTreeMap::new()),
            delete_statuses: vec![200, 200],
            crash_at_delete,
            ..FakeIo::default()
        };
        let rounds = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut CanaryMint::new(CounterEntropy { next: 500 }),
                &mut io,
                &mut AcquisitionState::default(),
            )
            .unwrap()
        }))
        .ok();
        drop(store);
        (dir, path, run.id, operations, io, rounds)
    }

    #[test]
    fn without_a_delete_key_a_target_that_deletes_by_name_leaves_cleanup_unknown() {
        let (_dir, path, run, _, io, rounds) = by_name_round(&by_id_only(), false);
        let rounds = rounds.unwrap();
        // DELETE by server ID answered 200 and removed nothing; the owner
        // read by ID still finds each object (today's behaviour).
        let deletes = io
            .requests
            .iter()
            .filter(|action| action.method == Method::Delete)
            .map(|action| action.url.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            deletes,
            [
                "http://127.0.0.1:3000/app/api/drive/root:/object-1:",
                "http://127.0.0.1:3000/app/api/drive/root:/object-2:"
            ]
        );
        assert_eq!(io.objects.len(), 2);
        for cleanup in &rounds[0].cleanup {
            assert_eq!(cleanup.outcome, CleanupObjectOutcome::Unknown);
            assert_eq!(cleanup.delete_key, None);
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.recover_run(&run).unwrap().cleanup, Cleanup::Unknown);
    }

    #[test]
    fn round_cleanup_deletes_by_the_recorded_delete_key_and_confirms_by_the_object_key() {
        let (_dir, path, run, operations, io, rounds) = by_name_round(BY_NAME, false);
        let rounds = rounds.unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        // Each removal took the name its plant's response named, and its
        // confirming read the server ID, as the owner, right after it.
        let names = io.by_name.as_ref().unwrap();
        assert_eq!(names.len(), 2);
        let pairs = io
            .requests
            .windows(2)
            .filter(|pair| pair[0].method == Method::Delete)
            .collect::<Vec<_>>();
        assert_eq!(pairs.len(), 2);
        for (pair, cleanup) in pairs.iter().zip(&rounds[0].cleanup) {
            let id = cleanup.object_id.as_ref().unwrap().as_str();
            let name = cleanup.delete_key.as_ref().unwrap().as_str();
            assert_eq!(names[name], id);
            assert_eq!(
                pair[0].url,
                format!("http://127.0.0.1:3000/app/api/drive/root:/{name}:")
            );
            assert!(pair[1].confirming);
            assert_eq!(pair[1].method, Method::Get);
            assert_eq!(pair[1].session, pair[0].session);
            assert_eq!(
                pair[1].url,
                item_url(&origin, &operations.property().unwrap().read_path, id)
                    .unwrap()
                    .as_str()
            );
            assert_eq!(cleanup.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(cleanup.response_status, Some(200));
        }
        assert!(io.objects.is_empty());
        // The value is durable with the object, and the run's cleanup is done.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.recover_run(&run).unwrap().cleanup, Cleanup::Complete);
        assert_eq!(store.recover_cleanup(&run).unwrap(), rounds[0].cleanup);
        assert_eq!(
            store
                .run_obligations(&run)
                .unwrap()
                .iter()
                .map(|obligation| obligation.delete_key.clone().unwrap())
                .collect::<BTreeSet<_>>(),
            names.keys().cloned().collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn a_crash_between_plant_and_removal_keeps_the_recorded_delete_key_for_recovery() {
        let (_dir, path, run, _, io, rounds) = by_name_round(BY_NAME, true);
        assert!(rounds.is_none(), "the process died at the removal");
        // The one removal that reached the send used the recorded name.
        let names = io.by_name.as_ref().unwrap();
        let removal = io.requests.last().unwrap();
        assert_eq!(removal.method, Method::Delete);
        assert_eq!(io.objects.len(), 2);
        // Recovery reads both objects' recorded values from the store alone:
        // the target is never asked again.
        let mut store = Store::open(&path).unwrap();
        let cleanup = store.recover_cleanup(&run).unwrap();
        assert_eq!(cleanup.len(), 2);
        for item in &cleanup {
            assert_eq!(item.ownership, CleanupOwnership::Established);
            let name = item.delete_key.as_ref().unwrap().as_str();
            assert_eq!(names[name], item.object_id.as_ref().unwrap().as_str());
        }
        let first = cleanup[0].delete_key.as_ref().unwrap().as_str();
        assert_eq!(
            removal.url,
            format!("http://127.0.0.1:3000/app/api/drive/root:/{first}:")
        );
        let obligations = store.run_obligations(&run).unwrap();
        assert!(obligations.iter().all(|item| item.unresolved()));
        assert_eq!(
            obligations
                .iter()
                .map(|item| item.delete_key.clone())
                .collect::<Vec<_>>(),
            cleanup
                .iter()
                .map(|item| item.delete_key.as_ref().map(|key| key.as_str().to_owned()))
                .collect::<Vec<_>>()
        );
        // The recorded value cannot be changed or dropped afterwards.
        for changed in [Some("file-9.txt"), None] {
            let mut tampered = cleanup[1].clone();
            tampered.delete_key = changed.map(|key| key.parse().unwrap());
            assert!(
                ExecutionStore::fixture(&mut store)
                    .record_cleanup(&run, &tampered)
                    .is_err()
            );
        }
        let db = rusqlite::Connection::open(&path).unwrap();
        for sql in [
            "UPDATE run_cleanup SET delete_key='file-9.txt' WHERE object='control'",
            "UPDATE run_cleanup SET delete_key=NULL WHERE object='control'",
        ] {
            assert!(db.execute(sql, []).is_err(), "{sql}");
        }
    }

    #[test]
    fn incomplete_terminal_cleanup_receipt_never_clears_the_obligation() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 115 });
        let mut io = FakeIo {
            partial_delete: Some(1),
            ..FakeIo::default()
        };
        let mut state = AcquisitionState::default();
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        assert_eq!(rounds[0].cleanup[0].response_status, Some(204));
        assert_eq!(rounds[0].cleanup[0].outcome, CleanupObjectOutcome::Unknown);
        assert_eq!(
            store.recover_run(&run.id).unwrap().cleanup,
            Cleanup::Partial
        );
    }

    #[test]
    fn cancelled_or_expired_cleanup_is_typed_failed_and_remains_owed() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        for reason in [
            crate::teapot::NotSentReason::NotRun,
            crate::teapot::NotSentReason::Refused,
        ] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
            let mut mint = CanaryMint::new(CounterEntropy { next: 120 });
            let mut io = FakeIo {
                delete_not_sent: Some(reason),
                ..FakeIo::default()
            };
            let mut state = AcquisitionState::default();
            let mut rounds = acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
            .unwrap();
            let finalized = io.finalize(Completion::Complete).unwrap();
            link_originals(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &mut state,
                &finalized,
                0,
            )
            .unwrap();
            refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();
            assert!(
                rounds[0]
                    .cleanup
                    .iter()
                    .all(|item| item.outcome == CleanupObjectOutcome::Failed)
            );
            assert_eq!(store.recover_run(&run.id).unwrap().cleanup, Cleanup::Failed);
            assert_eq!(io.objects.len(), 2);
        }
    }

    #[test]
    fn native_exit_four_is_unknown_without_typed_not_sent_evidence() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        for reason in ["pass-expired", "cancel-requested"] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy { next: 145 });
            let mut io = FakeIo {
                delete_native_refusal: Some(reason),
                ..FakeIo::default()
            };
            let mut state = AcquisitionState::default();
            let rounds = acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
            .unwrap();
            assert_eq!(
                rounds[0]
                    .cleanup
                    .iter()
                    .map(|cleanup| cleanup.outcome)
                    .collect::<Vec<_>>(),
                [CleanupObjectOutcome::Unknown, CleanupObjectOutcome::Owed]
            );
            assert_eq!(rounds[0].cleanup[0].effects, Some(Effect::Unknown));
            assert_eq!(
                store
                    .recover_run(&run.id)
                    .unwrap()
                    .steps
                    .last()
                    .unwrap()
                    .effects,
                Some(Effect::Unknown)
            );
            assert_eq!(rounds[0].cleanup[0].instrument_reference, None, "{reason}");
        }
    }

    #[test]
    fn each_lost_cleanup_response_preserves_other_objects_exactly() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        for (drop_delete, outcomes, summary) in [
            (
                1,
                [CleanupObjectOutcome::Unknown, CleanupObjectOutcome::Owed],
                Cleanup::Unknown,
            ),
            (
                2,
                [
                    CleanupObjectOutcome::Complete,
                    CleanupObjectOutcome::Unknown,
                ],
                Cleanup::Partial,
            ),
        ] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy { next: 160 });
            let mut io = FakeIo {
                drop_delete: Some(drop_delete),
                ..FakeIo::default()
            };
            let mut state = AcquisitionState::default();
            let mut rounds = acquire_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &origin,
                1,
                &mut mint,
                &mut io,
                &mut state,
            )
            .unwrap();
            let finalized = io.finalize(Completion::Complete).unwrap();
            link_originals(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &mut state,
                &finalized,
                0,
            )
            .unwrap();
            let (acquired_run, TrustedAcquisition) =
                seal_acquisition(&store, &run.id, &state, &mut rounds).unwrap();
            assert_eq!(rounds.len(), 1, "lost cleanup reply cannot erase the round");
            assert_eq!(acquired_run.known_effects(), Effect::Unknown);
            assert!(rounds[0].flows.iter().any(|flow| flow.contract == RoundFlow::F2 && flow.reference.original.is_some()));
            assert_eq!(
                io.deletes, drop_delete,
                "an unknown delete stops the batch and is never retried"
            );
            assert_eq!(
                rounds[0]
                    .cleanup
                    .iter()
                    .map(|item| item.outcome)
                    .collect::<Vec<_>>(),
                outcomes
            );
            assert_eq!(acquired_run.cleanup, summary);
            if drop_delete == 2 {
                assert!(
                    rounds[0].cleanup[0]
                        .flows
                        .iter()
                        .all(|flow| flow.original.is_some())
                );
            }
        }
    }

    struct ReloginIo {
        action: Option<RequestAction>,
        reads: BTreeMap<u64, Readback>,
        attached: Vec<(String, Vec<u8>)>,
    }

    impl ReloginIo {
        fn new() -> Self {
            Self {
                action: None,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            }
        }
    }

    impl RoundIo for ReloginIo {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok(Some(7))
        }

        fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            self.action = Some(action.clone());
            for (id, url, method, body) in [
                (
                    8,
                    action.url.clone(),
                    action.method.as_str().to_owned(),
                    br#"{"id":"logged-out"}"#.to_vec(),
                ),
                (
                    9,
                    "http://127.0.0.1:3000/app/login".to_owned(),
                    "POST".to_owned(),
                    br#"{"ok":true}"#.to_vec(),
                ),
                (
                    10,
                    action.url.clone(),
                    action.method.as_str().to_owned(),
                    br#"{"id":"user-bob-verify"}"#.to_vec(),
                ),
            ] {
                self.reads.insert(
                    id,
                    Readback {
                        id,
                        url: Some(url),
                        method: Some(method),
                        status: Some(if id == 8 { 401 } else { 200 }),
                        response_body: body,
                        response_head: None,
                        sent_body: None,
                        completeness: Completeness::Complete,
                        original: format!("exact-relogin-flow-{id}\n").into_bytes(),
                    },
                );
            }
            Ok(DispatchReceipt {
                csrf_edited: false,
                dispatch: DispatchEvidence::Flow { flow: 10 },
                flows: vec![
                    StepFlow {
                        step: 1,
                        role: FlowRole::Request,
                        reference: FlowReference::Retained(8),
                    },
                    StepFlow {
                        step: 1,
                        role: FlowRole::Login,
                        reference: FlowReference::Retained(9),
                    },
                    StepFlow {
                        step: 1,
                        role: FlowRole::Retry,
                        reference: FlowReference::Retained(10),
                    },
                ],
                status: Some(200),
            })
        }

        fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
            self.reads.remove(&id).ok_or(RoundError::ReadbackMismatch)
        }

        fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
            self.attached.push((key.to_owned(), bytes.to_vec()));
            Ok(())
        }

        fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
            Ok(finalize_attached(&self.attached, completion))
        }
    }

    #[test]
    fn login_and_retry_flows_are_read_and_bound_to_the_triggering_step() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let identity: WireText = "http://127.0.0.1:3000/app/api/me".parse().unwrap();
        let mut io = ReloginIo::new();
        let mut state = AcquisitionState::default();
        let acquired = execute_step(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            1,
            RoundFlow::I2,
            vec![RequestAction::send(
                Method::Get,
                identity,
                operations.property().unwrap().other_session.clone(),
            )],
            &mut io,
            &mut state,
        )
        .unwrap();
        assert!(io.reads.is_empty());
        assert_eq!(
            acquired
                .flows
                .iter()
                .map(|flow| flow.reference.step.as_str())
                .collect::<Vec<_>>(),
            ["I2.request", "I2.login", "I2.retry"]
        );
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        let recovered = store.recover_run(&run.id).unwrap();
        assert_eq!(recovered.steps[0].flow_id_floor, Some(7));
        assert_eq!(
            recovered.steps[0]
                .flows
                .iter()
                .map(|flow| flow.flow_id.unwrap())
                .collect::<Vec<_>>(),
            [8, 9, 10]
        );
        assert!(
            recovered.steps[0]
                .flows
                .iter()
                .all(|flow| flow.original.is_some())
        );
    }

    #[test]
    fn incomplete_terminal_retry_never_borrows_an_earlier_object_id() {
        let flows = vec![
            AcquiredFlow {
                contract: RoundFlow::P,
                sequence: 1,
                reference: Flow {
                    step: "P.request".parse().unwrap(),
                    flow_id: Some(10),
                    original: None,
                    completeness: Completeness::Complete,
                    decoder: None,
                },
                response_body: br#"{"id":"preexisting-object"}"#.to_vec(),
                response_head: None,
                sent_body: None,
            },
            AcquiredFlow {
                contract: RoundFlow::P,
                sequence: 2,
                reference: Flow {
                    step: "P.retry".parse().unwrap(),
                    flow_id: Some(11),
                    original: None,
                    completeness: Completeness::Partial,
                    decoder: None,
                },
                response_body: br#"{"id":"new-object""#.to_vec(),
                response_head: None,
                sent_body: None,
            },
        ];
        assert!(matches!(
            object_id(&flows),
            Err(RoundError::ObjectNotEstablished)
        ));
        let duplicate = [br#"{"id":"first","id":"second"}"#.as_slice()];
        let duplicate = flows
            .iter()
            .take(1)
            .cloned()
            .map(|mut flow| {
                flow.response_body = duplicate[0].to_vec();
                flow
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            object_id(&duplicate),
            Err(RoundError::ObjectNotEstablished)
        ));
    }

    struct DispatchSink {
        evidence: DispatchEvidence,
        dispatches: usize,
        reads: usize,
        attaches: usize,
    }

    #[derive(Default)]
    struct LaterRefusalSink {
        binding: Option<StepDispatchBinding>,
        dispatches: usize,
        pending: Option<PreDispatchRefusal>,
        attaches: usize,
    }

    impl LaterRefusalSink {
        fn refusal(binding: &StepDispatchBinding) -> PreDispatchRefusal {
            let lookup_original = br#"{"lookup":"later-action-fixture"}"#.to_vec();
            PreDispatchRefusal {
                receipt_digest: Sha256Digest::of(b"ineligible-later-action"),
                reference: format!("scourge:{}", Sha256Digest::of(b"later-action").as_str())
                    .try_into()
                    .unwrap(),
                run_id: binding.run_id.clone(),
                request_key: binding.request_key.clone(),
                step_number: binding.step_number,
                step: binding.step.clone(),
                request_digest: binding.request_digest.clone(),
                action_index: 1,
                argv_digest: Sha256Digest::of(b"argv"),
                instrument_digest: Sha256Digest::of(b"instrument"),
                target_digest: Sha256Digest::of(b"target"),
                lookup_digest: Sha256Digest::of(&lookup_original),
                source_commit: crate::teapot::REQUEST_REFERENCE_SOURCE
                    .to_owned()
                    .try_into()
                    .unwrap(),
                binary_digest: crate::teapot::REQUEST_REFERENCE_BINARY_SHA256
                    .to_owned()
                    .try_into()
                    .unwrap(),
                engine_instance: "engine-fixture".parse().unwrap(),
                project_id: "project-fixture".parse().unwrap(),
                reason: "out-of-scope".parse().unwrap(),
                lookup_original,
                target: RefusalTarget::fixture(),
                start_observation_digest: None,
                end_observation_digest: None,
                authority_original: Vec::new(),
            }
        }
    }

    impl RoundIo for LaterRefusalSink {
        fn bind_step(&mut self, binding: StepDispatchBinding) -> Result<(), RoundError> {
            self.binding = Some(binding);
            Ok(())
        }

        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok(None)
        }

        fn dispatch(&mut self, _: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            self.dispatches += 1;
            if self.dispatches == 1 {
                return Ok(DispatchReceipt {
                    csrf_edited: false,
                    dispatch: DispatchEvidence::NotSent {
                        reason: crate::teapot::NotSentReason::Refused,
                    },
                    flows: Vec::new(),
                    status: None,
                });
            }
            self.pending = Some(Self::refusal(self.binding.as_ref().unwrap()));
            Err(RoundError::Instrument(InvocationError::InvalidArgument))
        }

        fn take_pre_dispatch_refusal(&mut self) -> Option<PreDispatchRefusal> {
            self.pending.take()
        }

        fn read_flow(&mut self, _: u64) -> Result<Readback, RoundError> {
            unreachable!()
        }

        fn attach(&mut self, _: &str, _: &[u8]) -> Result<(), RoundError> {
            self.attaches += 1;
            Ok(())
        }

        fn finalize(&mut self, _: Completion) -> Result<Finalized, RoundError> {
            unreachable!()
        }
    }

    #[test]
    fn later_action_refusal_is_not_attached_or_promoted_to_authority() {
        let (manifest, experiment) = fixture();
        let (_dir, _path, store, run) = open_run(&manifest, &experiment);
        let binding = StepDispatchBinding {
            run_id: run.id,
            request_key: run.request_key,
            step_number: 1,
            step: "round.1.I1".parse().unwrap(),
            request_digest: Sha256Digest::of(b"two-action-step"),
        };
        let mut io = LaterRefusalSink {
            binding: Some(binding.clone()),
            dispatches: 1,
            pending: Some(LaterRefusalSink::refusal(&binding)),
            attaches: 0,
        };
        let refusal = attach_eligible_pre_dispatch_refusal(&mut io, true, &[], &[]).unwrap();
        assert!(refusal.is_none());
        assert_eq!(io.attaches, 0);
        assert!(io.pending.is_none());
        drop(store);
    }

    impl RoundIo for DispatchSink {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok(None)
        }

        fn dispatch(&mut self, _: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            self.dispatches += 1;
            let flows = self.evidence.is_no_flow().then_some(StepFlow {
                step: 1,
                role: FlowRole::Request,
                reference: FlowReference::Missing,
            });
            Ok(DispatchReceipt {
                csrf_edited: false,
                dispatch: self.evidence,
                flows: flows.into_iter().collect(),
                status: None,
            })
        }

        fn read_flow(&mut self, _: u64) -> Result<Readback, RoundError> {
            self.reads += 1;
            unreachable!("a missing flow must never be read by guessed ID")
        }

        fn attach(&mut self, _: &str, _: &[u8]) -> Result<(), RoundError> {
            self.attaches += 1;
            unreachable!("a missing flow has no exact original to attach")
        }

        fn finalize(&mut self, _: Completion) -> Result<Finalized, RoundError> {
            unreachable!()
        }
    }

    #[test]
    fn sent_without_flow_is_unknown_while_typed_refusal_is_no_effect() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        for (dispatch, expected_effect, expected_flows) in [
            (
                DispatchEvidence::NoFlow {
                    outcome: crate::teapot::SendOutcome::Complete,
                },
                Effect::Unknown,
                1,
            ),
            (
                DispatchEvidence::NotSent {
                    reason: crate::teapot::NotSentReason::Refused,
                },
                Effect::None,
                0,
            ),
        ] {
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let identity: WireText = "http://127.0.0.1:3000/app/api/me".parse().unwrap();
            let mut io = DispatchSink {
                evidence: dispatch,
                dispatches: 0,
                reads: 0,
                attaches: 0,
            };
            let mut state = AcquisitionState::default();
            let acquired = execute_step(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                1,
                RoundFlow::I1,
                vec![RequestAction::send(
                    Method::Get,
                    identity,
                    operations.property().unwrap().owner_session.clone(),
                )],
                &mut io,
                &mut state,
            )
            .unwrap();
            assert_eq!(io.dispatches, 1);
            assert_eq!(io.reads, 0);
            assert_eq!(io.attaches, 0);
            assert_eq!(acquired.flows.len(), expected_flows);
            let recovered = store.recover_run(&run.id).unwrap();
            assert_eq!(recovered.steps[0].effects, Some(expected_effect));
            assert_eq!(recovered.steps[0].flows.len(), expected_flows);
            if expected_flows == 1 {
                assert_eq!(
                    recovered.steps[0].flows[0].completeness,
                    Completeness::Missing
                );
                assert_eq!(recovered.steps[0].flows[0].flow_id, None);
            }
        }
    }

    struct StaleFlowSink {
        reads: usize,
        attaches: usize,
    }

    impl RoundIo for StaleFlowSink {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok(Some(10))
        }

        fn dispatch(&mut self, _: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            Ok(DispatchReceipt {
                csrf_edited: false,
                dispatch: DispatchEvidence::Flow { flow: 10 },
                flows: vec![StepFlow {
                    step: 1,
                    role: FlowRole::Request,
                    reference: FlowReference::Retained(10),
                }],
                status: Some(200),
            })
        }

        fn read_flow(&mut self, _: u64) -> Result<Readback, RoundError> {
            self.reads += 1;
            unreachable!("a stale flow ID must be rejected before readback")
        }

        fn attach(&mut self, _: &str, _: &[u8]) -> Result<(), RoundError> {
            self.attaches += 1;
            unreachable!("a stale flow ID must never enter Evidence")
        }

        fn finalize(&mut self, _: Completion) -> Result<Finalized, RoundError> {
            unreachable!()
        }
    }

    #[test]
    fn flow_at_the_pre_send_floor_is_typed_failure_with_uncertain_effect() {
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let identity: WireText = "http://127.0.0.1:3000/app/api/me".parse().unwrap();
        let mut io = StaleFlowSink {
            reads: 0,
            attaches: 0,
        };
        let mut state = AcquisitionState::default();
        let error = execute_step(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            1,
            RoundFlow::I1,
            vec![RequestAction::send(
                Method::Get,
                identity,
                operations.property().unwrap().owner_session.clone(),
            )],
            &mut io,
            &mut state,
        )
        .unwrap_err();
        assert!(matches!(error, RoundError::FlowBeforeFloor));
        assert_eq!(error.code(), ErrorCode::EvidenceIncomplete);
        assert_eq!(io.reads, 0);
        assert_eq!(io.attaches, 0);
        let recovered = store.recover_run(&run.id).unwrap();
        assert_eq!(recovered.steps[0].effects, Some(Effect::Unknown));
        assert_eq!(
            recovered.steps[0]
                .instrument_reference
                .as_ref()
                .map(WireText::as_str),
            Some("flow:10")
        );
    }

    #[test]
    fn unregistered_request_binding_is_rejected_before_an_io_can_be_constructed() {
        let (manifest, mut experiment) = fixture();
        let read = experiment
            .slots
            .iter_mut()
            .find(|(slot, _)| slot.as_str() == "read")
            .unwrap()
            .1;
        read.value = "operation.orders.untrusted".parse().unwrap();
        assert!(matches!(
            RegisteredOperations::resolve(&experiment, &manifest),
            Err(RegistryError::Unsupported)
        ));
    }

    #[test]
    fn plant_request_is_complete_compiled_grammar_with_no_macro_execution_surface() {
        let action = RequestAction::plant(
            "http://127.0.0.1:3000/app/api/orders".parse().unwrap(),
            "alice_verify".parse().unwrap(),
            &[
                PlantedCanary {
                    field: "note".parse().unwrap(),
                    canary: Canary::parse("00000000000000000000000000000001").unwrap(),
                },
                PlantedCanary {
                    field: "detail".parse().unwrap(),
                    canary: Canary::parse("00000000000000000000000000000002").unwrap(),
                },
            ],
        )
        .unwrap();
        assert_eq!(action.kind, "send");
        assert_eq!(action.method, Method::Post);
        assert_eq!(action.url, "http://127.0.0.1:3000/app/api/orders");
        assert_eq!(action.session, "alice_verify");
        assert_eq!(action.headers, ["Content-Type: application/json"]);
        assert_eq!(
            action.body.as_deref(),
            Some(
                r#"{"detail":"00000000000000000000000000000002","note":"00000000000000000000000000000001"}"#
            )
        );
    }

    struct WaitBeforeSend {
        path: std::path::PathBuf,
        run: RunId,
    }

    impl RoundIo for WaitBeforeSend {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok(Some(41))
        }

        fn dispatch(&mut self, _: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            let store = Store::open(&self.path).unwrap();
            let recovered = store.recover_run(&self.run).unwrap();
            assert_eq!(recovered.steps.len(), 1);
            assert_eq!(recovered.steps[0].effects, None);
            assert_eq!(recovered.steps[0].flow_id_floor, Some(41));
            println!("round-intent-ready {}", self.run.as_str());
            std::io::stdout().flush().unwrap();
            loop {
                thread::park();
            }
        }

        fn read_flow(&mut self, _: u64) -> Result<Readback, RoundError> {
            unreachable!()
        }

        fn attach(&mut self, _: &str, _: &[u8]) -> Result<(), RoundError> {
            unreachable!()
        }

        fn finalize(&mut self, _: Completion) -> Result<Finalized, RoundError> {
            unreachable!()
        }
    }

    #[test]
    #[ignore = "subprocess helper for the exact round-intent SIGKILL point"]
    fn round_intent_kill_child() {
        let path = std::env::var_os("SCOURGE_ROUNDS_KILL_DB")
            .map(PathBuf::from)
            .expect("child DB path");
        let run: RunId = std::env::var("SCOURGE_ROUNDS_KILL_RUN")
            .expect("child run ID")
            .parse()
            .unwrap();
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let mut store = Store::open(&path).unwrap();
        let identity: WireText = "http://127.0.0.1:3000/app/api/me".parse().unwrap();
        let mut io = WaitBeforeSend {
            path,
            run: run.clone(),
        };
        let mut state = AcquisitionState::default();
        let _ = execute_step(
            &mut ExecutionStore::fixture(&mut store),
            &run,
            &operations,
            1,
            RoundFlow::I1,
            vec![RequestAction::send(
                Method::Get,
                identity,
                operations.property().unwrap().owner_session.clone(),
            )],
            &mut io,
            &mut state,
        );
        unreachable!("the parent must kill this process before dispatch")
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_after_intent_before_send_leaves_recovery_visible_intent() {
        let (manifest, experiment) = fixture();
        let (_dir, path, store, run) = open_run(&manifest, &experiment);
        drop(store);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rounds::tests::round_intent_kill_child",
                "--ignored",
                "--nocapture",
            ])
            .env("SCOURGE_ROUNDS_KILL_DB", &path)
            .env("SCOURGE_ROUNDS_KILL_RUN", run.id.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|line| line.unwrap())
            .find(|line| line.contains("round-intent-ready"))
            .expect("child persisted the intent and reached the pre-send kill point");
        assert!(ready.contains(run.id.as_str()));
        child.kill().unwrap();
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(child.wait().unwrap().signal(), Some(9));

        let store = Store::open(&path).unwrap();
        let recovered = store.recover_run(&run.id).unwrap();
        assert_eq!(recovered.steps.len(), 1);
        assert_eq!(recovered.steps[0].effects, None);
        assert!(recovered.steps[0].flows.is_empty());
    }

    #[test]
    #[ignore = "subprocess helper for the exact cleanup-flow SIGKILL point"]
    fn cleanup_flow_kill_child() {
        let path = std::env::var_os("SCOURGE_CLEANUP_KILL_DB")
            .map(PathBuf::from)
            .expect("child DB path");
        let run: RunId = std::env::var("SCOURGE_CLEANUP_KILL_RUN")
            .expect("child run ID")
            .parse()
            .unwrap();
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let mut store = Store::open(&path).unwrap();
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let mut mint = CanaryMint::new(CounterEntropy { next: 500 });
        let mut io = FakeIo::default();
        let mut state = AcquisitionState::default();
        let _ = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run,
            &operations,
            &origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        );
        unreachable!("the parent must kill this process after the cleanup flow commit")
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_after_cleanup_flow_before_terminal_step_is_recovery_unknown() {
        let (manifest, experiment) = fixture();
        let (_dir, path, store, run) = open_run(&manifest, &experiment);
        drop(store);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rounds::tests::cleanup_flow_kill_child",
                "--ignored",
                "--nocapture",
            ])
            .env("SCOURGE_CLEANUP_KILL_DB", &path)
            .env("SCOURGE_CLEANUP_KILL_RUN", run.id.as_str())
            .env("SCOURGE_CLEANUP_FLOW_KILL", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|line| line.unwrap())
            .find(|line| line.contains("cleanup-flow-ready"))
            .expect("child committed exact cleanup flows before terminal step fields");
        assert!(ready.ends_with("12"));
        child.kill().unwrap();
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(child.wait().unwrap().signal(), Some(9));

        let store = Store::open(&path).unwrap();
        let mut recovered = store.recover_run(&run.id).unwrap();
        let cleanup = recovered
            .steps
            .iter()
            .find(|step| step.step.as_str() == "round.1.C")
            .expect("cleanup step was durably written");
        assert_eq!(cleanup.effects, None);
        assert_eq!(cleanup.instrument_reference, None);
        assert!(!cleanup.flows.is_empty());
        assert!(cleanup.flows.iter().all(|flow| flow.flow_id.is_some()));
        assert_eq!(
            store
                .classify_production_recovery_fixture(&mut recovered)
                .unwrap(),
            Effect::Unknown
        );
    }

    fn absolute(path: &Path) -> AbsolutePath {
        path.to_str().unwrap().parse().unwrap()
    }

    struct DevelopmentTarget {
        origin: TargetOrigin,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        task: Option<thread::JoinHandle<()>>,
    }

    impl DevelopmentTarget {
        fn start() -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let task = thread::spawn(move || {
                let runtime = tokio::runtime::Runtime::new().unwrap();
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let app = scourge_fixture::app_with_verifier_passwords(
                        "rounds-admin".to_owned(),
                        [
                            "rounds-alice-password".to_owned(),
                            "rounds-bob-password".to_owned(),
                        ],
                    );
                    axum::serve(listener, app)
                        .with_graceful_shutdown(async {
                            let _ = stopped.await;
                        })
                        .await
                        .unwrap();
                });
            });
            Self {
                origin: TargetOrigin::parse(&format!("http://{address}")).unwrap(),
                stop: Some(stop),
                task: Some(task),
            }
        }
    }

    impl Drop for DevelopmentTarget {
        fn drop(&mut self) {
            let _ = self.stop.take().unwrap().send(());
            let result = self.task.take().unwrap().join();
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }

    struct PinnedProject {
        binary: PathBuf,
        project: PathBuf,
        environment: Environment,
        _root: tempfile::TempDir,
        started: bool,
    }

    impl PinnedProject {
        fn new() -> Self {
            let binary = fs::canonicalize(
                std::env::var_os("SCOURGE_PINNED_TEAPOT")
                    .expect("set SCOURGE_PINNED_TEAPOT to the frozen executable"),
            )
            .unwrap();
            let contract: serde_json::Value = serde_json::from_slice(include_bytes!(
                "../../../fixtures/contracts/teapot-main/manifest.json"
            ))
            .unwrap();
            assert_eq!(
                Sha256Digest::of(&fs::read(&binary).unwrap()).as_str(),
                contract["binary_sha256"].as_str().unwrap()
            );
            let root = tempfile::tempdir().unwrap();
            let runtime = root.path().join("r");
            fs::create_dir(&runtime).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
            let project = root.path().join("project");
            fs::create_dir(&project).unwrap();
            let environment = Environment {
                home: absolute(root.path()),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: Some(absolute(&runtime)),
            };
            let this = Self {
                binary,
                project: fs::canonicalize(project).unwrap(),
                environment,
                _root: root,
                started: false,
            };
            this.run(&["projects", "init"]);
            this
        }

        fn command(&self, words: &[&str]) -> std::io::Result<Output> {
            let mut command = Command::new(&self.binary);
            command
                .env_clear()
                .env("HOME", self.environment.home.as_str())
                .env(
                    "XDG_RUNTIME_DIR",
                    self.environment.runtime_dir.as_ref().unwrap().as_str(),
                )
                .env("NO_COLOR", "1")
                .env("TERM", "dumb")
                .arg("--project")
                .arg(&self.project)
                .arg("--json")
                .args(words)
                .stdin(Stdio::null())
                .output()
        }

        fn run(&self, words: &[&str]) -> serde_json::Value {
            let output = self.command(words).unwrap();
            assert!(
                output.status.success(),
                "{words:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice(&output.stdout).unwrap()
        }

        fn start(&mut self) -> Teapot {
            let started = self.run(&["proxy", "start", "--listen", "127.0.0.1:0", "--detach"]);
            self.started = true;
            let engine = &started["proxy"]["engine"];
            Teapot::new(
                absolute(&self.binary),
                ExecutableKind::Native,
                absolute(&self.project),
                self.environment.clone(),
                BoundEngine {
                    instance: engine["instance"].as_str().unwrap().parse().unwrap(),
                    project_id: engine["project_id"].as_str().unwrap().parse().unwrap(),
                    enforced: false,
                    policy_locked: false,
                },
            )
        }
    }

    impl Drop for PinnedProject {
        fn drop(&mut self) {
            if self.started {
                let output = self.command(&["proxy", "stop"]);
                if !thread::panicking() {
                    assert!(output.unwrap().status.success());
                }
            }
        }
    }

    struct PinnedIo<'a> {
        teapot: &'a Teapot,
        attached: Vec<(String, Vec<u8>)>,
    }

    impl RoundIo for PinnedIo<'_> {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            self.teapot.passive().highest_flow_id().map_err(Into::into)
        }

        fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            teapot_dispatch(self.teapot, action, None)
        }

        fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
            teapot_read(self.teapot, id)
        }

        fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
            self.attached.push((key.to_owned(), bytes.to_vec()));
            Ok(())
        }

        fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
            Ok(finalize_attached(&self.attached, completion))
        }
    }

    #[test]
    #[ignore = "requires SCOURGE_PINNED_TEAPOT and a disposable development-fixture listener"]
    fn pinned_development_fixture_cross_user_round_reads_and_digests_every_flow() {
        let target = DevelopmentTarget::start();
        let mut project = PinnedProject::new();
        let macro_dir = project.project.join(".teapot/macros");
        fs::create_dir_all(&macro_dir).unwrap();
        fs::write(
            macro_dir.join("create-order.toml"),
            format!(
                "format = 1\n\n[[steps]]\nstate_changing = true\n[steps.request]\nmethod = \"DELETE\"\nurl = {:?}\n",
                format!("{}/app/api/orders/macro-drift", target.origin.0.as_str())
            ),
        )
        .unwrap();
        let teapot = project.start();
        project.run(&["scope", "add", "127.0.0.1"]);
        for session in ["alice_verify", "bob_verify", "scourge_anonymous"] {
            project.run(&["sessions", "create", session]);
        }
        for (session, username, password) in [
            ("alice_verify", "alice-verify", "rounds-alice-password"),
            ("bob_verify", "bob-verify", "rounds-bob-password"),
        ] {
            let url: WireText = format!("{}/app/login", target.origin.0.as_str())
                .try_into()
                .unwrap();
            let session: SessionName = session.parse().unwrap();
            let body = serde_json::json!({"username": username, "password": password}).to_string();
            let header = "Content-Type: application/json".to_owned();
            let login = teapot
                .send(
                    Method::Post,
                    &url,
                    &session,
                    SendOptions {
                        headers: std::slice::from_ref(&header),
                        body: Some(&body),
                        ..SendOptions::default()
                    },
                )
                .unwrap();
            assert_eq!(login.value.status, Some(200));
        }

        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 0x1000 });
        let mut io = PinnedIo {
            teapot: &teapot,
            attached: Vec::new(),
        };
        let mut state = AcquisitionState::default();
        let rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &target.origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();

        let treatment = rounds[0]
            .flows
            .iter()
            .find(|flow| flow.contract == RoundFlow::F2)
            .unwrap();
        assert!(rounds[0].primary.iter().all(|planted| {
            treatment
                .response_body
                .windows(32)
                .any(|window| window == planted.canary.as_str().as_bytes())
        }));
        let recovered = store.recover_run(&run.id).unwrap();
        let retained = recovered
            .steps
            .iter()
            .flat_map(|step| &step.flows)
            .collect::<Vec<_>>();
        assert_eq!(retained.len(), 13);
        for flow in &retained {
            assert!(flow.flow_id.is_some(), "missing flow id for {flow:?}");
            assert!(flow.original.is_some(), "missing original for {flow:?}");
            assert_eq!(
                flow.completeness,
                Completeness::Complete,
                "incomplete retained flow step={} id={:?}",
                flow.step.as_str(),
                flow.flow_id
            );
        }
        for original in &finalized.original_artifacts {
            let (_, bytes) = io
                .attached
                .iter()
                .find(|(key, _)| key == &original.attachment.key)
                .unwrap();
            assert_eq!(original.artifact.digest, Sha256Digest::of(bytes));
        }
    }

    /// One HTTP/1.1 exchange with the in-process development fixture. The
    /// connection closes after the response, so the body ends at end of stream.
    fn fixture_http(
        url: &str,
        method: &str,
        headers: &[String],
        body: Option<&str>,
    ) -> (u16, Vec<String>, Vec<u8>) {
        use std::io::Read as _;
        let rest = url.strip_prefix("http://").unwrap();
        let (authority, path) = rest.split_at(rest.find('/').unwrap());
        let mut stream = std::net::TcpStream::connect(authority).unwrap();
        let body = body.unwrap_or("");
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
        for header in headers {
            request.push_str(header);
            request.push_str("\r\n");
        }
        request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let head = String::from_utf8(response[..end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines.map(str::to_owned).collect::<Vec<_>>();
        assert!(
            !headers
                .iter()
                .any(|header| header.to_ascii_lowercase().starts_with("transfer-encoding")),
            "the fixture's JSON responses carry a length"
        );
        (status, headers, response[end + 4..].to_vec())
    }

    /// Log in to the fixture and return the session cookie.
    fn fixture_login(origin: &str, username: &str, password: &str) -> String {
        let body = serde_json::json!({"username": username, "password": password}).to_string();
        let (status, headers, _) = fixture_http(
            &format!("{origin}/app/login"),
            "POST",
            &["Content-Type: application/json".to_owned()],
            Some(&body),
        );
        assert_eq!(status, 200, "login {username}");
        headers
            .iter()
            .find_map(|header| {
                let (name, value) = header.split_once(':')?;
                name.eq_ignore_ascii_case("set-cookie")
                    .then(|| value.trim().split(';').next().unwrap().to_owned())
            })
            .unwrap()
    }

    /// Sends each round action to the in-process development fixture under the
    /// cookie of the session the action names. The anonymous session has none.
    struct FixtureIo {
        cookies: BTreeMap<String, String>,
        /// Session cookies of a second fixture instance, by its origin: each
        /// instance mints its own tokens for the same accounts.
        origin_cookies: BTreeMap<String, BTreeMap<String, String>>,
        /// The URL each dispatched flow went to, by flow ID.
        sent: BTreeMap<u64, String>,
        highest: u64,
        reads: BTreeMap<u64, Readback>,
        attached: Vec<(String, Vec<u8>)>,
    }

    impl RoundIo for FixtureIo {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            Ok((self.highest > 0).then_some(self.highest))
        }

        fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            let mut headers = action.headers.clone();
            let cookies = self
                .origin_cookies
                .iter()
                .find(|(origin, _)| action.url.as_str().starts_with(origin.as_str()))
                .map_or(&self.cookies, |(_, cookies)| cookies);
            if let Some(cookie) = cookies.get(&action.session) {
                headers.push(format!("Cookie: {cookie}"));
            }
            let (status, _, body) = fixture_http(
                &action.url,
                action.method.as_str(),
                &headers,
                action.body.as_deref(),
            );
            self.highest += 1;
            let id = self.highest;
            self.sent.insert(id, action.url.as_str().to_owned());
            self.reads.insert(
                id,
                Readback {
                    id,
                    url: Some(action.url.clone()),
                    method: Some(action.method.as_str().to_owned()),
                    status: Some(status),
                    response_body: body,
                    response_head: None,
                    sent_body: None,
                    completeness: Completeness::Complete,
                    original: format!("fixture-flow-{id}\n").into_bytes(),
                },
            );
            Ok(DispatchReceipt {
                csrf_edited: false,
                dispatch: DispatchEvidence::Flow { flow: id },
                flows: vec![StepFlow {
                    step: 1,
                    role: FlowRole::Request,
                    reference: FlowReference::Retained(id),
                }],
                status: Some(status),
            })
        }

        fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
            self.reads.remove(&id).ok_or(RoundError::ReadbackMismatch)
        }

        fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
            self.attached.push((key.to_owned(), bytes.to_vec()));
            Ok(())
        }

        fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
            Ok(finalize_attached(&self.attached, completion))
        }
    }

    /// Run one round of the experiment against the fixture and evaluate it.
    fn fixture_round_result(
        origin: &TargetOrigin,
        manifest: &ManifestRevision,
        experiment: &crate::template::FrozenExperiment,
        cookies: &BTreeMap<String, String>,
    ) -> crate::verification::oracle::Verdict {
        let operations = RegisteredOperations::resolve(experiment, manifest).unwrap();
        fixture_round_with(origin, manifest, experiment, cookies, &operations).0
    }

    /// [`fixture_round_result`] with the given operations; also the round.
    fn fixture_round_with(
        origin: &TargetOrigin,
        manifest: &ManifestRevision,
        experiment: &crate::template::FrozenExperiment,
        cookies: &BTreeMap<String, String>,
        operations: &RegisteredOperations,
    ) -> (crate::verification::oracle::Verdict, AcquiredRound) {
        let (_dir, _path, mut store, run) = open_run(manifest, experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 0x4000 });
        let mut io = FixtureIo {
            cookies: cookies.clone(),
            origin_cookies: BTreeMap::new(),
            sent: BTreeMap::new(),
            highest: 0,
            reads: BTreeMap::new(),
            attached: Vec::new(),
        };
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            operations,
            origin,
            1,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_originals(&mut rounds, &state).unwrap();
        let observations = crate::verification::record::observations_from_acquired(
            &run.id, experiment, &rounds[0],
        )
        .unwrap();
        let round = rounds.remove(0);
        (
            crate::verification::oracle::evaluate(&observations).result,
            round,
        )
    }

    /// M3.7 end to end: the fixture's orders exist only through its checkout
    /// flow. The verifier makes a cart, adds an item and checks it out as the
    /// owner inside each plant step, and the oracle decides on the order the
    /// checkout made: the other principal reads it on the vulnerable build
    /// and not on the fixed one.
    #[test]
    fn a_checkout_plant_through_the_fixture_decides_the_cross_user_read() {
        use crate::verification::oracle::Verdict;
        let target = DevelopmentTarget::start();
        let origin = target.origin.0.as_str().trim_end_matches('/').to_owned();
        let cookies = [
            ("alice_verify", "alice-verify", "rounds-alice-password"),
            ("bob_verify", "bob-verify", "rounds-bob-password"),
        ]
        .into_iter()
        .map(|(session, username, password)| {
            (
                session.to_owned(),
                fixture_login(&origin, username, password),
            )
        })
        .collect::<BTreeMap<_, _>>();
        let (manifest, experiment) = fixture();
        let mut operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        operations.property_mut().shape = shape_of(CHECKOUT);
        operations.property_mut().collection =
            operations.property().unwrap().shape.collection.clone();
        let (verdict, round) = fixture_round_with(
            &target.origin,
            &manifest,
            &experiment,
            &cookies,
            &operations,
        );
        assert_eq!(verdict, Verdict::True);
        let setup: Vec<&str> = round
            .flows
            .iter()
            .map(|flow| flow.reference.step.as_str())
            .filter(|step| step.contains(".setup."))
            .collect();
        assert_eq!(
            setup,
            [
                "P.setup.1.request",
                "P.setup.2.request",
                "P2.setup.1.request",
                "P2.setup.2.request"
            ]
        );
        assert!(
            round
                .cleanup
                .iter()
                .all(|cleanup| cleanup.outcome == CleanupObjectOutcome::Complete),
            "{:?}",
            round.cleanup
        );

        let (status, _, _) = fixture_http(
            &format!("{origin}/app/_fix/cross_user_order_read"),
            "POST",
            &[
                "X-Fixture-Admin-Secret: rounds-admin".to_owned(),
                "Content-Type: application/json".to_owned(),
            ],
            Some(r#"{"mode":"real"}"#),
        );
        assert_eq!(status, 204);
        let (verdict, _) = fixture_round_with(
            &target.origin,
            &manifest,
            &experiment,
            &cookies,
            &operations,
        );
        assert_eq!(verdict, Verdict::False);
    }

    /// Run `per_route` retest rounds on every read route of the fixture's
    /// orders resource, as a live retest plans them, and evaluate each.
    fn fixture_retest_rounds(
        origin: &TargetOrigin,
        manifest: &ManifestRevision,
        experiment: &crate::template::FrozenExperiment,
        cookies: &BTreeMap<String, String>,
        per_route: u64,
    ) -> (Vec<crate::wire::Round>, Vec<bool>) {
        let operations = RegisteredOperations::resolve(experiment, manifest).unwrap();
        assert_eq!(
            operations.property().unwrap().alternates,
            ["/app/api/order-lookup/{id}"]
        );
        retest_rounds_of(origin, manifest, experiment, cookies, per_route)
    }

    /// [`fixture_retest_rounds`] for any experiment: the experiment's read
    /// route first, then each alternate, `per_route` rounds each.
    fn retest_rounds_of(
        origin: &TargetOrigin,
        manifest: &ManifestRevision,
        experiment: &crate::template::FrozenExperiment,
        cookies: &BTreeMap<String, String>,
        per_route: u64,
    ) -> (Vec<crate::wire::Round>, Vec<bool>) {
        let operations = RegisteredOperations::resolve(experiment, manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(manifest, experiment);
        let retest = RetestRun {
            mode: RetestMode::Sequential,
            baseline_record: crate::ids::VerificationId::generate(),
            baseline_digest: Sha256Digest::of(b"baseline"),
            rounds_per_route: per_route,
            required_rounds: per_route,
            paired: None,
            profile: crate::wire::Profile::RuntimeControlledV1,
            intermittent: None,
        };
        let total = retest
            .total_rounds(operations.property().unwrap().alternates.len() as u64)
            .unwrap();
        let (specs, executed) =
            round_specs(&operations, origin, total, Some(&retest), None).unwrap();
        assert_eq!(specs.len() as u64, total);
        assert!(
            specs
                .iter()
                .all(|spec| spec.phase == RoundPhase::RetestCandidate)
        );
        assert_eq!(executed.unwrap().phases.len(), specs.len());
        let mut mint = CanaryMint::new(CounterEntropy { next: 0x7000 });
        let mut io = FixtureIo {
            cookies: cookies.clone(),
            origin_cookies: BTreeMap::new(),
            sent: BTreeMap::new(),
            highest: 0,
            reads: BTreeMap::new(),
            attached: Vec::new(),
        };
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_planned_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &specs,
            &mut mint,
            None,
            &mut io,
            &mut state,
        )
        .unwrap();
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_originals(&mut rounds, &state).unwrap();
        rounds
            .iter()
            .map(|round| {
                let observations = crate::verification::record::observations_from_acquired(
                    &run.id, experiment, round,
                )
                .unwrap();
                let evaluation = crate::verification::oracle::evaluate(&observations);
                let failed = crate::verification::retest::owner_path_failed(&evaluation);
                let mut recorded = crate::verification::record::record_round(
                    round,
                    evaluation,
                    experiment,
                    crate::verification::CompiledOracle::ObjectRead,
                )
                .unwrap();
                recorded.phase = RoundPhase::RetestCandidate;
                (recorded, failed)
            })
            .unzip()
    }

    /// The development fixture's four sessions, signed in on one instance.
    fn fixture_sessions(origin: &TargetOrigin) -> BTreeMap<String, String> {
        let origin = origin.0.as_str().trim_end_matches('/');
        [
            ("alice", "alice", "alice-password"),
            ("bob", "bob", "bob-password"),
            ("alice_verify", "alice-verify", "rounds-alice-password"),
            ("bob_verify", "bob-verify", "rounds-bob-password"),
        ]
        .into_iter()
        .map(|(session, username, password)| {
            (
                session.to_owned(),
                fixture_login(origin, username, password),
            )
        })
        .collect()
    }

    fn set_fixture_mode(origin: &TargetOrigin, issue: &str, mode: &str) {
        let origin = origin.0.as_str().trim_end_matches('/');
        let (status, _, _) = fixture_http(
            &format!("{origin}/app/_fix/{issue}"),
            "POST",
            &[
                "X-Fixture-Admin-Secret: rounds-admin".to_owned(),
                "Content-Type: application/json".to_owned(),
            ],
            Some(&format!(r#"{{"mode":"{mode}"}}"#)),
        );
        assert_eq!(status, 204, "{issue} {mode}");
    }

    /// A state-change retest's rounds as recorded, and per round whether it
    /// showed the owner's path failing, the origin every one of its flows
    /// went to, and the cleanup records it accounted.
    type ChangeRetest = (
        Vec<crate::wire::Round>,
        Vec<bool>,
        Vec<BTreeSet<String>>,
        Vec<Vec<RunCleanup>>,
    );

    /// Run a paired retest of the fixture's state-change claim, as a live
    /// retest plans it: `paired_rounds` on the vulnerable build, then
    /// `per_route` on the build under test for each read route. Returns each round as recorded,
    /// with its phase, whether it showed the owner's path failing, and the
    /// origin every one of its flows went to.
    fn state_change_paired_rounds(
        build: &TargetOrigin,
        vulnerable: &TargetOrigin,
        per_route: u64,
        paired_rounds: u64,
    ) -> (Vec<crate::wire::Round>, Vec<bool>, Vec<BTreeSet<String>>) {
        let (rounds, failed, origins, cleanups) =
            state_change_retest_rounds(build, Some((vulnerable, paired_rounds)), per_route, &|| {})
                .unwrap();
        // Every round planted, wrote, read back and removed its own object:
        // the run owes no cleanup on either build.
        for (round, cleanup) in rounds.iter().zip(&cleanups) {
            assert!(
                cleanup
                    .iter()
                    .all(|cleanup| cleanup.outcome == CleanupObjectOutcome::Complete),
                "round {}: {cleanup:?}",
                round.number,
            );
        }
        (rounds, failed, origins)
    }

    /// Run a retest of the fixture's state-change claim as a live retest
    /// plans it: sequential, or paired with that many rounds on the given
    /// vulnerable build first, then `per_route` rounds on the build under
    /// test for each read route. `signed_in` runs once every session is
    /// signed in and before anything is sent.
    fn state_change_retest_rounds(
        build: &TargetOrigin,
        paired: Option<(&TargetOrigin, u64)>,
        per_route: u64,
        signed_in: &dyn Fn(),
    ) -> Result<ChangeRetest, RoundError> {
        let vulnerable = paired.map(|(origin, _)| origin);
        let engagement = std::str::from_utf8(ENGAGEMENT).unwrap().replace(
            r#"allow_effects = ["observe", "plant"]"#,
            r#"allow_effects = ["observe", "plant", "mutate"]"#,
        );
        let (manifest, experiment) =
            fixture_of_class(engagement.as_bytes(), "web-authz/state-change");
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        assert_eq!(operations.recipe, Recipe::StateChange);
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let retest = RetestRun {
            mode: if paired.is_some() {
                RetestMode::Paired
            } else {
                RetestMode::Sequential
            },
            baseline_record: crate::ids::VerificationId::generate(),
            baseline_digest: Sha256Digest::of(b"baseline"),
            rounds_per_route: per_route,
            required_rounds: per_route,
            paired: paired.map(|(origin, rounds)| PairedRun {
                origin: origin.clone(),
                rounds,
            }),
            profile: crate::wire::Profile::RuntimeControlledV1,
            intermittent: None,
        };
        let total = retest
            .total_rounds(operations.property().unwrap().alternates.len() as u64)
            .unwrap();
        let (specs, executed) =
            round_specs(&operations, build, total, Some(&retest), vulnerable).unwrap();
        let executed = executed.unwrap();
        assert_eq!(
            executed.paired_target.as_ref().map(|target| &target.origin),
            vulnerable.map(|origin| &origin.0)
        );
        let mut mint = CanaryMint::new(CounterEntropy { next: 0x9000 });
        let mut io = FixtureIo {
            cookies: fixture_sessions(build),
            origin_cookies: vulnerable
                .map(|origin| {
                    (
                        origin.0.as_str().trim_end_matches('/').to_owned(),
                        fixture_sessions(origin),
                    )
                })
                .into_iter()
                .collect(),
            sent: BTreeMap::new(),
            highest: 0,
            reads: BTreeMap::new(),
            attached: Vec::new(),
        };
        signed_in();
        let mut state = AcquisitionState::default();
        let mut rounds = acquire_planned_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &specs,
            &mut mint,
            None,
            &mut io,
            &mut state,
        )?;
        let finalized = io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &mut state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_originals(&mut rounds, &state).unwrap();
        let cleanups = rounds
            .iter()
            .map(|round| round.cleanup.clone())
            .collect::<Vec<_>>();
        let mut origins = Vec::new();
        let (recorded, failed) = rounds
            .iter()
            .zip(&executed.phases)
            .map(|(round, phase)| {
                origins.push(
                    round
                        .flows
                        .iter()
                        .map(|flow| {
                            let url = &io.sent[&flow.reference.flow_id.unwrap()];
                            let (scheme, rest) = url.split_once("://").unwrap();
                            format!("{scheme}://{}", rest.split('/').next().unwrap())
                        })
                        .collect::<BTreeSet<_>>(),
                );
                let evaluation = crate::verification::record::evaluate_state_change_round(
                    &run.id,
                    &experiment,
                    round,
                )
                .unwrap();
                let failed = crate::verification::retest::owner_path_failed(&evaluation);
                let mut recorded = crate::verification::record::record_round(
                    round,
                    evaluation,
                    &experiment,
                    crate::verification::CompiledOracle::StateChange,
                )
                .unwrap();
                recorded.phase = *phase;
                (recorded, failed)
            })
            .unzip();
        Ok((recorded, failed, origins, cleanups))
    }

    /// Plan 6.8, paired mode, for the second oracle: a state-change claim's
    /// paired retest runs the recipe's own plant, writes, owner readbacks and
    /// cleanup on the vulnerable build and then on the build under test, and
    /// the two results follow the vulnerable build's fresh `true` exactly as
    /// for a read claim.
    #[test]
    fn a_state_change_claim_retests_paired_against_both_builds() {
        use crate::verification::retest::{Basis, decide};
        use crate::wire::{FunctionalResult as F, PropertyResult as P};
        let build = DevelopmentTarget::start();
        let vulnerable = DevelopmentTarget::start();
        let paired = Basis {
            required_rounds: 2,
            paired: true,
        };
        let host = |target: &DevelopmentTarget| {
            BTreeSet::from([target.origin.0.as_str().trim_end_matches('/').to_owned()])
        };

        // One round per read route of the orders resource (the primary and
        // one alternate) on the build under test, as a live retest fits the
        // plan's two rounds, after one round on the vulnerable build.
        // The real fix: the vulnerable build reproduces, the fixed build
        // refuses bob's write and the owner's own writes still land.
        set_fixture_mode(&build.origin, "cross_user_order_patch", "real");
        let (rounds, failed, origins) =
            state_change_paired_rounds(&build.origin, &vulnerable.origin, 1, 1);
        assert_eq!(
            rounds
                .iter()
                .map(|round| (round.number, round.phase, round.result))
                .collect::<Vec<_>>(),
            [
                (1, RoundPhase::PairedBaseline, OracleResult::True),
                (2, RoundPhase::RetestCandidate, OracleResult::False),
                (3, RoundPhase::RetestCandidate, OracleResult::False),
            ],
            "{:?}",
            rounds
                .iter()
                .map(|round| &round.reason_codes)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            origins,
            [host(&vulnerable), host(&build), host(&build)],
            "each round runs on its own build"
        );
        let results = decide(&rounds, &failed, paired);
        assert_eq!(results.paired_reproduced, Some(true));
        assert_eq!(
            (results.property, results.functional),
            (
                P::NoViolationWithinTestedScope,
                F::PreservedWithinTestedScope
            )
        );

        // Not fixed: still violated on the build under test.
        set_fixture_mode(&build.origin, "cross_user_order_patch", "vulnerable");
        let (rounds, failed, _) =
            state_change_paired_rounds(&build.origin, &vulnerable.origin, 1, 1);
        let results = decide(&rounds, &failed, paired);
        assert_eq!(
            (results.property, results.functional),
            (P::StillViolated, F::PreservedWithinTestedScope)
        );

        // A vulnerable build that does not show the flaw is no baseline.
        set_fixture_mode(&build.origin, "cross_user_order_patch", "real");
        set_fixture_mode(&vulnerable.origin, "cross_user_order_patch", "real");
        let (rounds, failed, _) =
            state_change_paired_rounds(&build.origin, &vulnerable.origin, 1, 1);
        assert_eq!(rounds[0].result, OracleResult::False);
        let results = decide(&rounds, &failed, paired);
        assert_eq!(results.paired_reproduced, Some(false));
        assert_eq!(
            (results.property, results.functional),
            (P::Inconclusive, F::PreservedWithinTestedScope)
        );
    }

    /// Plan 6.8 item 1 for the second oracle (bn-2o75): under a fix that
    /// breaks the legitimate path (`broken_login`), the owner cannot plant.
    /// A retest round on the build under test records that as the functional
    /// regression signal, as a read claim's does, instead of ending the run:
    /// the round keeps its steps, sends no write, read or DELETE it has no
    /// object for, and accounts the plant's cleanup exactly. Sequential and
    /// paired give `inconclusive` and `regression_observed`; a paired
    /// baseline that cannot plant still ends the run, as a verify does.
    #[test]
    fn a_state_change_retest_records_a_regression_when_the_owner_cannot_plant() {
        use crate::verification::retest::{Basis, decide};
        use crate::wire::{FunctionalResult as F, PropertyResult as P};
        let build = DevelopmentTarget::start();
        let vulnerable = DevelopmentTarget::start();
        // The sessions are signed in first; broken_login then refuses them.
        let break_login = |origin: &TargetOrigin| {
            set_fixture_mode(origin, "cross_user_order_patch", "broken_login")
        };

        // The owner's plant was answered and created nothing this run can
        // name: its cleanup stays owed, as for a read claim, and no DELETE
        // was planned or sent.
        let refused = |cleanup: &[RunCleanup]| {
            assert_eq!(cleanup.len(), 1, "{cleanup:?}");
            let plant = &cleanup[0];
            assert_eq!(plant.object, CleanupObjectRole::Primary);
            assert_eq!(plant.ownership, CleanupOwnership::Unknown, "{plant:?}");
            assert_eq!(plant.outcome, CleanupObjectOutcome::Owed, "{plant:?}");
            assert!(plant.object_id.is_none() && plant.cleanup_step.is_none());
        };
        // Only the identity probes and the plant were sent: each later step
        // is recorded and empty.
        let sent = |round: &crate::wire::Round| {
            round
                .flows
                .iter()
                .map(|flow| flow.step.as_str().split('.').next().unwrap().to_owned())
                .collect::<BTreeSet<_>>()
        };
        let probes_and_plant = BTreeSet::from(["I1", "I2", "I3", "I4", "P"].map(str::to_owned));

        let (rounds, failed, _, cleanups) =
            state_change_retest_rounds(&build.origin, None, 1, &|| break_login(&build.origin))
                .unwrap();
        assert_eq!(rounds.len(), 2);
        for ((round, cleanup), failed) in rounds.iter().zip(&cleanups).zip(&failed) {
            assert_eq!(round.phase, RoundPhase::RetestCandidate);
            assert_eq!(
                round.result,
                OracleResult::Invalid,
                "{:?}",
                round.reason_codes
            );
            assert!(failed, "round {}: the owner's path failed", round.number);
            assert_eq!(sent(round), probes_and_plant, "round {}", round.number);
            refused(cleanup);
        }
        let results = decide(
            &rounds,
            &failed,
            Basis {
                required_rounds: 2,
                paired: false,
            },
        );
        assert_eq!(
            (results.property, results.functional),
            (P::Inconclusive, F::RegressionObserved)
        );

        // Paired: the vulnerable build reproduces with its own plant and
        // cleanup; the build under test shows the regression.
        set_fixture_mode(&build.origin, "cross_user_order_patch", "real");
        let (rounds, failed, _, cleanups) =
            state_change_retest_rounds(&build.origin, Some((&vulnerable.origin, 1)), 1, &|| {
                break_login(&build.origin)
            })
            .unwrap();
        assert_eq!(
            rounds
                .iter()
                .map(|round| (round.phase, round.result))
                .collect::<Vec<_>>(),
            [
                (RoundPhase::PairedBaseline, OracleResult::True),
                (RoundPhase::RetestCandidate, OracleResult::Invalid),
                (RoundPhase::RetestCandidate, OracleResult::Invalid),
            ]
        );
        assert_eq!(failed, [false, true, true]);
        assert!(
            cleanups[0]
                .iter()
                .all(|cleanup| cleanup.outcome == CleanupObjectOutcome::Complete),
            "{:?}",
            cleanups[0]
        );
        for cleanup in &cleanups[1..] {
            refused(cleanup);
        }
        let results = decide(
            &rounds,
            &failed,
            Basis {
                required_rounds: 2,
                paired: true,
            },
        );
        assert_eq!(results.paired_reproduced, Some(true));
        assert_eq!(
            (results.property, results.functional),
            (P::Inconclusive, F::RegressionObserved)
        );

        // The baseline keeps a verify's rule: a vulnerable build whose owner
        // cannot plant gives no baseline round at all.
        set_fixture_mode(&build.origin, "cross_user_order_patch", "real");
        let Err(error) =
            state_change_retest_rounds(&build.origin, Some((&vulnerable.origin, 1)), 1, &|| {
                break_login(&vulnerable.origin)
            })
        else {
            panic!("a baseline that cannot plant ends the run");
        };
        assert!(matches!(error, RoundError::PlantRefused(401)), "{error:?}");
    }

    /// F-15 to F-18 and F-47 against the development fixture, in process. Each
    /// fix switch of `cross_user_order_read` produces the pair the referee's
    /// ground truth names, from the same rounds a live retest runs.
    #[test]
    fn each_fixture_fix_mode_produces_its_specified_property_and_functional_pair() {
        use crate::verification::retest::{Basis, FieldStanding, decide};
        use crate::wire::{FunctionalResult as F, PropertyResult as P};
        let truth: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../fixtures/target/referee/ground-truth.json"
        ))
        .unwrap();
        let modes = &truth["fix_modes"]["modes"];
        let target = DevelopmentTarget::start();
        let origin = target.origin.0.as_str().trim_end_matches('/').to_owned();
        let admin = [
            "X-Fixture-Admin-Secret: rounds-admin".to_owned(),
            "Content-Type: application/json".to_owned(),
        ];
        let cookies = [
            ("alice", "alice", "alice-password"),
            ("bob", "bob", "bob-password"),
            ("alice_verify", "alice-verify", "rounds-alice-password"),
            ("bob_verify", "bob-verify", "rounds-bob-password"),
        ]
        .into_iter()
        .map(|(session, username, password)| {
            (
                session.to_owned(),
                fixture_login(&origin, username, password),
            )
        })
        .collect::<BTreeMap<_, _>>();
        let (manifest, experiment) = fixture();
        let wire_property = |name: &str| match name {
            "still_violated" => P::StillViolated,
            "no_violation_within_tested_scope" => P::NoViolationWithinTestedScope,
            "inconclusive" => P::Inconclusive,
            other => panic!("{other}"),
        };
        let wire_functional = |name: &str| match name {
            "preserved_within_tested_scope" => F::PreservedWithinTestedScope,
            "regression_observed" => F::RegressionObserved,
            "inconclusive" => F::Inconclusive,
            "not_tested" => F::NotTested,
            other => panic!("{other}"),
        };
        for mode in [
            "vulnerable",
            "real",
            "partial_route",
            "partial_field",
            "broken_login",
            "removed_route",
        ] {
            let (status, _, _) = fixture_http(
                &format!("{origin}/app/_fix/cross_user_order_read"),
                "POST",
                &admin,
                Some(&format!(r#"{{"mode":"{mode}"}}"#)),
            );
            assert_eq!(status, 204, "{mode}");
            let (rounds, failures) =
                fixture_retest_rounds(&target.origin, &manifest, &experiment, &cookies, 2);
            let results = decide(
                &rounds,
                &failures,
                Basis {
                    required_rounds: 2,
                    paired: false,
                },
            );
            assert_eq!(
                results.property,
                wire_property(modes[mode]["property_result"].as_str().unwrap()),
                "{mode}: property {:?}",
                rounds
                    .iter()
                    .map(|round| (round.result, &round.reason_codes))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                results.functional,
                wire_functional(modes[mode]["functional_result"].as_str().unwrap()),
                "{mode}: functional {:?} {failures:?}",
                rounds
                    .iter()
                    .map(|round| (
                        round.result,
                        round
                            .reason_codes
                            .iter()
                            .map(|c| c.as_str().to_owned())
                            .collect::<Vec<_>>()
                    ))
                    .collect::<Vec<_>>()
            );
            let exposed = results
                .fields
                .iter()
                .filter(|field| field.standing == FieldStanding::StillExposed)
                .map(|field| format!("/{}", field.field))
                .collect::<Vec<_>>();
            if let Some(expected) = modes[mode]["fields_exposed"].as_array() {
                let expected = expected
                    .iter()
                    .map(|field| field.as_str().unwrap().to_owned())
                    .collect::<Vec<_>>();
                assert_eq!(exposed, expected, "{mode}: exposed fields");
                // F-47: the hidden field is reported apart, as not exposed.
                for hidden in modes[mode]["fields_hidden"].as_array().unwrap() {
                    let hidden = hidden.as_str().unwrap().trim_start_matches('/');
                    assert!(results.fields.iter().any(|field| field.field == hidden
                        && field.standing == FieldStanding::NotExposed));
                }
            }
        }
    }

    /// F-40 (plan §3.4, INV-38). Before the run the worker uses the owner's
    /// exploration account to share her new objects with `other`. The
    /// fixture's cross-user order read is fixed, so only that sharing setting
    /// can expose a new order.
    #[test]
    fn pre_shared_owner_objects_are_false_with_separate_principals_only() {
        use crate::verification::oracle::Verdict;
        let target = DevelopmentTarget::start();
        let origin = target.origin.0.as_str().trim_end_matches('/').to_owned();
        let admin = [
            "X-Fixture-Admin-Secret: rounds-admin".to_owned(),
            "Content-Type: application/json".to_owned(),
        ];
        let (status, _, _) = fixture_http(
            &format!("{origin}/app/_fix/cross_user_order_read"),
            "POST",
            &admin,
            Some(r#"{"mode":"real"}"#),
        );
        assert_eq!(status, 204);
        let cookies = [
            ("alice", "alice", "alice-password"),
            ("bob", "bob", "bob-password"),
            ("alice_verify", "alice-verify", "rounds-alice-password"),
            ("bob_verify", "bob-verify", "rounds-bob-password"),
        ]
        .into_iter()
        .map(|(session, username, password)| {
            (
                session.to_owned(),
                fixture_login(&origin, username, password),
            )
        })
        .collect::<BTreeMap<_, _>>();

        let shared_engagement = std::str::from_utf8(ENGAGEMENT)
            .unwrap()
            .lines()
            .filter(|line| !line.starts_with("verifier_session"))
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let (shared_manifest, shared) = fixture_from(shared_engagement.as_bytes());
        // Before the worker acts, the fixed target exposes nothing.
        assert_eq!(
            fixture_round_result(&target.origin, &shared_manifest, &shared, &cookies),
            Verdict::False
        );

        // The worker, as the owner's exploration account, shares her new
        // objects with the other principal's exploration account.
        let (status, _, _) = fixture_http(
            &format!("{origin}/app/api/settings/sharing"),
            "PUT",
            &[
                "Content-Type: application/json".to_owned(),
                format!("Cookie: {}", cookies["alice"]),
            ],
            Some(r#"{"share_new_with":"bob"}"#),
        );
        assert_eq!(status, 204);

        // Separate principals: the verifier's owner and other accounts were
        // never touched by the worker, so the pre-shared setting does not
        // reach the verifier's object.
        let (manifest, separate) = fixture();
        assert!(
            separate
                .principals
                .values()
                .all(|principal| principal.verifier_session.is_some())
        );
        assert_eq!(
            fixture_round_result(&target.origin, &manifest, &separate, &cookies),
            Verdict::False
        );
        assert_eq!(
            crate::preflight::run_target_isolation(
                Custody::Isolated,
                TargetIsolation::SeparatePrincipals,
                &separate,
            ),
            TargetIsolation::SeparatePrincipals
        );

        // Shared principals: the verifier logs in with the worker's accounts.
        // The target shares the verifier's fresh object by itself, the run
        // reads true, and the run records shared principals for the badge.
        assert_eq!(
            fixture_round_result(&target.origin, &shared_manifest, &shared, &cookies),
            Verdict::True
        );
        for (custody, admitted) in [
            (Custody::Isolated, TargetIsolation::SeparatePrincipals),
            (
                Custody::Shared,
                TargetIsolation::SeparatePrincipalsUnconfined,
            ),
        ] {
            assert_eq!(
                crate::preflight::run_target_isolation(custody, admitted, &shared),
                TargetIsolation::SharedPrincipals
            );
        }
    }

    /// `separate_principals` only where the verifier's accounts are private
    /// and the custody tier keeps the worker away from them (INV-49).
    #[test]
    fn run_target_isolation_never_exceeds_the_binding_or_the_sessions() {
        use crate::preflight::run_target_isolation;
        let (_, separate) = fixture();
        for (custody, admitted, expected) in [
            (
                Custody::Isolated,
                TargetIsolation::SeparatePrincipals,
                TargetIsolation::SeparatePrincipals,
            ),
            (
                Custody::Shared,
                TargetIsolation::SeparatePrincipals,
                TargetIsolation::SeparatePrincipalsUnconfined,
            ),
            (
                Custody::Shared,
                TargetIsolation::SeparatePrincipalsUnconfined,
                TargetIsolation::SeparatePrincipalsUnconfined,
            ),
            (
                Custody::Isolated,
                TargetIsolation::SeparatePrincipalsUnconfined,
                TargetIsolation::SeparatePrincipalsUnconfined,
            ),
            (
                Custody::Isolated,
                TargetIsolation::SharedPrincipals,
                TargetIsolation::SharedPrincipals,
            ),
            (
                Custody::Isolated,
                TargetIsolation::CleanInstance,
                TargetIsolation::CleanInstance,
            ),
            (
                Custody::Shared,
                TargetIsolation::CleanInstance,
                TargetIsolation::SeparatePrincipalsUnconfined,
            ),
        ] {
            assert_eq!(
                run_target_isolation(custody, admitted, &separate),
                expected,
                "{custody:?} {admitted:?}"
            );
        }

        // One role on the worker's session is enough to share principals.
        let mut one_shared = separate.clone();
        one_shared
            .principals
            .get_mut(&SlotName::from_str("other").unwrap())
            .unwrap()
            .verifier_session = None;
        // A verifier session that is another role's exploration session was
        // held by the worker.
        let mut crossed = separate.clone();
        let alice = crossed.principals[&SlotName::from_str("owner").unwrap()]
            .session
            .clone();
        crossed
            .principals
            .get_mut(&SlotName::from_str("other").unwrap())
            .unwrap()
            .verifier_session = Some(alice);
        // Two roles on one verifier account are not separate principals.
        let mut merged = separate.clone();
        let owner_verify = merged.principals[&SlotName::from_str("owner").unwrap()]
            .verifier_session
            .clone();
        merged
            .principals
            .get_mut(&SlotName::from_str("other").unwrap())
            .unwrap()
            .verifier_session = owner_verify;
        for experiment in [&one_shared, &crossed, &merged] {
            assert_eq!(
                run_target_isolation(
                    Custody::Isolated,
                    TargetIsolation::SeparatePrincipals,
                    experiment,
                ),
                TargetIsolation::SharedPrincipals
            );
        }
    }

    #[test]
    fn an_operator_create_may_answer_200_or_201_and_204_only_with_a_location_key() {
        let pointer = shape_of(FORM_NOTES);
        let located = shape_of(&FORM_NOTES.replace("/data/slug", "location"));
        let own = |shape: &operator_registry::Shape, status| {
            plant_ownership(
                shape,
                Effect::Observed,
                Some(status),
                Some("s-4".to_owned()),
            )
            .0
        };
        for status in [200, 201] {
            assert_eq!(own(&pointer, status), CleanupOwnership::Established);
            assert_eq!(own(&located, status), CleanupOwnership::Established);
        }
        assert_eq!(own(&located, 204), CleanupOwnership::Established);
        assert_eq!(own(&pointer, 204), CleanupOwnership::Unknown);
        assert_eq!(own(&pointer, 202), CleanupOwnership::Unknown);
        // No extracted key, no ownership, whatever the status.
        assert_eq!(
            plant_ownership(&pointer, Effect::Observed, Some(200), None).0,
            CleanupOwnership::Unknown
        );
    }

    #[test]
    fn a_classic_create_still_needs_a_201() {
        let compiled = operator_registry::Shape::compiled("/app/api/orders", None);
        let own = |status| {
            plant_ownership(
                &compiled,
                Effect::Observed,
                Some(status),
                Some("o-1".to_owned()),
            )
            .0
        };
        assert_eq!(own(201), CleanupOwnership::Established);
        for status in [200, 204] {
            assert_eq!(own(status), CleanupOwnership::Unknown);
        }
    }

    /// bn-2w4w. The development fixture's expiring reports end the reading
    /// session on the owner's own read, so round 1's F1 ends the verifier
    /// owner's session: its removals are answered 401 and its I3 names no
    /// subject. Round 2's I1 then names no subject either, and the verify
    /// stops there with the session as its cause. It sends no plant the
    /// target can only refuse, so no plant is left owed and cleanup is never
    /// unknown: round 1's two objects are a failed removal, as answered.
    #[test]
    fn a_verify_stops_before_planting_under_an_owner_session_the_target_ended() {
        let target = DevelopmentTarget::start();
        let (manifest, experiment) = fixture_of_property(
            ENGAGEMENT,
            "web-authz/private-object-read",
            "expiring_reports",
        );
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 0xa000 });
        let mut io = FixtureIo {
            cookies: fixture_sessions(&target.origin),
            origin_cookies: BTreeMap::new(),
            sent: BTreeMap::new(),
            highest: 0,
            reads: BTreeMap::new(),
            attached: Vec::new(),
        };
        let mut state = AcquisitionState::default();
        let error = acquire_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &target.origin,
            2,
            &mut mint,
            &mut io,
            &mut state,
        )
        .unwrap_err();
        assert!(matches!(error, RoundError::OwnerSessionEnded), "{error:?}");
        assert_eq!(error.code(), ErrorCode::IdentityUnestablished);

        // Round 1 ran its twelve steps; round 2 stopped after its identity
        // probes and sent no plant.
        let recovered = store.recover_run(&run.id).unwrap();
        let steps = recovered
            .steps
            .iter()
            .map(|step| step.step.as_str().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(steps.len(), 14, "{steps:?}");
        assert_eq!(&steps[12..], ["round.2.I1", "round.2.I2"]);
        let creates = io
            .sent
            .values()
            .filter(|url| url.ends_with("/app/api/expiring-reports"))
            .count();
        assert_eq!(creates, 2, "{:?}", io.sent);

        let cleanup = store.recover_cleanup(&run.id).unwrap();
        assert_eq!(cleanup.len(), 2, "{cleanup:?}");
        for object in &cleanup {
            assert_eq!(object.round, 1);
            assert_eq!(object.ownership, CleanupOwnership::Established);
            assert_eq!(object.outcome, CleanupObjectOutcome::Failed, "{object:?}");
        }
        assert_eq!(recovered.cleanup, Cleanup::Failed);
    }

    /// A sequential retest's specs on the build under test, `per_route`
    /// rounds for each read route, as a live retest plans them.
    fn retest_specs(
        operations: &RegisteredOperations,
        origin: &TargetOrigin,
        per_route: u64,
    ) -> Vec<RoundSpec> {
        let retest = RetestRun {
            mode: RetestMode::Sequential,
            baseline_record: crate::ids::VerificationId::generate(),
            baseline_digest: Sha256Digest::of(b"baseline"),
            rounds_per_route: per_route,
            required_rounds: per_route,
            paired: None,
            profile: crate::wire::Profile::RuntimeControlledV1,
            intermittent: None,
        };
        let total = retest
            .total_rounds(operations.property().unwrap().alternates.len() as u64)
            .unwrap();
        let (specs, _) = round_specs(operations, origin, total, Some(&retest), None).unwrap();
        assert!(
            specs
                .iter()
                .all(|spec| spec.phase == RoundPhase::RetestCandidate)
        );
        specs
    }

    /// A fixture IO that ends the owner's session at the owner's identity
    /// probe of round `at`: the probe's cookie is dropped, as a target that
    /// ended the session between rounds would refuse it.
    struct SessionEndingIo {
        inner: FixtureIo,
        identity: String,
        owner: String,
        probes: u64,
        at: u64,
    }

    impl RoundIo for SessionEndingIo {
        fn flow_floor(&mut self) -> Result<Option<u64>, RoundError> {
            self.inner.flow_floor()
        }

        fn dispatch(&mut self, action: &RequestAction) -> Result<DispatchReceipt, RoundError> {
            if action.url.as_str().ends_with(&self.identity) && action.session == self.owner {
                self.probes += 1;
                // Each round probes the owner twice: I1 and I3.
                if self.probes == 2 * (self.at - 1) + 1 {
                    self.inner.cookies.remove(&self.owner);
                }
            }
            self.inner.dispatch(action)
        }

        fn read_flow(&mut self, id: u64) -> Result<Readback, RoundError> {
            self.inner.read_flow(id)
        }

        fn attach(&mut self, key: &str, bytes: &[u8]) -> Result<(), RoundError> {
            self.inner.attach(key, bytes)
        }

        fn finalize(&mut self, completion: Completion) -> Result<Finalized, RoundError> {
            self.inner.finalize(completion)
        }
    }

    /// bn-xg1p. A retest round planting under an owner session the target
    /// ended between rounds would send creates the target can only refuse,
    /// and its refused plants read as `regression_observed`. The retest now
    /// stops before that plant, as a verify does: no record and so no
    /// functional verdict, and the cause is named. Round 1's objects were
    /// removed under the live session.
    #[test]
    fn a_retest_stops_before_planting_under_an_owner_session_ended_between_rounds() {
        let target = DevelopmentTarget::start();
        let (manifest, experiment) = fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let specs = retest_specs(&operations, &target.origin, 1);
        assert_eq!(specs.len(), 2);
        let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let mut mint = CanaryMint::new(CounterEntropy { next: 0xb000 });
        let mut io = SessionEndingIo {
            inner: FixtureIo {
                cookies: fixture_sessions(&target.origin),
                origin_cookies: BTreeMap::new(),
                sent: BTreeMap::new(),
                highest: 0,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            },
            identity: operations.identity_path.clone(),
            owner: operations
                .property()
                .unwrap()
                .owner_session
                .as_str()
                .to_owned(),
            probes: 0,
            at: 2,
        };
        let mut state = AcquisitionState::default();
        let error = acquire_planned_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &specs,
            &mut mint,
            None,
            &mut io,
            &mut state,
        )
        .unwrap_err();
        assert!(matches!(error, RoundError::OwnerSessionEnded), "{error:?}");
        assert_eq!(error.code(), ErrorCode::IdentityUnestablished);

        let recovered = store.recover_run(&run.id).unwrap();
        let steps = recovered
            .steps
            .iter()
            .map(|step| step.step.as_str().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            &steps[steps.len() - 2..],
            ["round.2.I1", "round.2.I2"],
            "{steps:?}"
        );
        assert!(
            !steps.iter().any(|step| step.starts_with("round.2.P")),
            "{steps:?}"
        );
        let cleanup = store.recover_cleanup(&run.id).unwrap();
        assert_eq!(cleanup.len(), 2, "{cleanup:?}");
        for object in &cleanup {
            assert_eq!(object.round, 1);
            assert_eq!(object.outcome, CleanupObjectOutcome::Complete, "{object:?}");
        }
    }

    /// bn-xg1p. The fixture's expiring reports end the owner's session on the
    /// owner's own read, inside round 1: I1 names the owner and I3 names no
    /// one. Recorded, that round reads as the owner's path failing, a
    /// `regression_observed` the build did not cause. The retest stops after
    /// the round's cleanup with the session as its cause, and plants nothing
    /// more, whether or not a round follows.
    #[test]
    fn a_retest_stops_when_the_owner_session_ends_inside_a_round() {
        let target = DevelopmentTarget::start();
        let (manifest, experiment) = fixture_of_property(
            ENGAGEMENT,
            "web-authz/private-object-read",
            "expiring_reports",
        );
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        for per_route in [1, 2] {
            let specs = retest_specs(&operations, &target.origin, per_route);
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let mut mint = CanaryMint::new(CounterEntropy { next: 0xc000 });
            let mut io = FixtureIo {
                cookies: fixture_sessions(&target.origin),
                origin_cookies: BTreeMap::new(),
                sent: BTreeMap::new(),
                highest: 0,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            };
            let mut state = AcquisitionState::default();
            let error = acquire_planned_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &specs,
                &mut mint,
                None,
                &mut io,
                &mut state,
            )
            .unwrap_err();
            assert!(matches!(error, RoundError::OwnerSessionEnded), "{error:?}");
            assert_eq!(error.code(), ErrorCode::IdentityUnestablished);

            let recovered = store.recover_run(&run.id).unwrap();
            assert!(
                recovered
                    .steps
                    .iter()
                    .all(|step| step.step.as_str().starts_with("round.1.")),
                "{:?}",
                recovered.steps
            );
            let creates = io
                .sent
                .values()
                .filter(|url| url.ends_with("/app/api/expiring-reports"))
                .count();
            assert_eq!(creates, 2, "{:?}", io.sent);
            let cleanup = store.recover_cleanup(&run.id).unwrap();
            assert!(
                cleanup.iter().all(|object| object.round == 1),
                "{cleanup:?}"
            );
        }
    }

    // -- Held reproduction of a verified lead (bn-23m6) ---------------------

    mod held_reproduction {
        use super::*;
        use crate::{
            engagement_check::{CheckIo, CheckReply},
            release::{HeldRound, ReleaseFailure, exposure, release, settle_held},
            store::{EngagementClose, RequestScope},
            verification::oracle::Verdict,
            wire::{Exposure, FindingStatus},
        };

        const ORACLE: &str = "web.private-object-read.v1";

        fn scope() -> RequestScope {
            RequestScope::new(
                "round-test".parse().unwrap(),
                "workspace:held-test".parse().unwrap(),
            )
        }

        /// One final verify round against the development fixture, as a
        /// live verify plans it: its primary object is held.
        fn held_round(
            store: &mut Store,
            run: &RunId,
            origin: &TargetOrigin,
            cookies: &BTreeMap<String, String>,
            entropy: u128,
        ) -> (AcquiredRound, Verdict, Option<Exposure>) {
            let (manifest, experiment) = fixture();
            held_round_of(store, run, origin, cookies, entropy, &manifest, &experiment)
        }

        /// [`held_round`] for any experiment and the manifest it resolved on.
        fn held_round_of(
            store: &mut Store,
            run: &RunId,
            origin: &TargetOrigin,
            cookies: &BTreeMap<String, String>,
            entropy: u128,
            manifest: &ManifestRevision,
            experiment: &crate::template::FrozenExperiment,
        ) -> (AcquiredRound, Verdict, Option<Exposure>) {
            let traced =
                held_round_traced(store, run, origin, cookies, entropy, manifest, experiment);
            (traced.round, traced.verdict, traced.exposure)
        }

        /// One held round as [`held_round_of`] runs it, with its reason
        /// codes and the URL each sent read flow went to.
        struct Traced {
            round: AcquiredRound,
            verdict: Verdict,
            exposure: Option<Exposure>,
            reasons: Vec<crate::wire::ReasonCode>,
            urls: BTreeMap<RoundFlow, String>,
        }

        fn held_round_traced(
            store: &mut Store,
            run: &RunId,
            origin: &TargetOrigin,
            cookies: &BTreeMap<String, String>,
            entropy: u128,
            manifest: &ManifestRevision,
            experiment: &crate::template::FrozenExperiment,
        ) -> Traced {
            let operations = RegisteredOperations::resolve(experiment, manifest).unwrap();
            let specs = [RoundSpec {
                number: 1,
                origin: origin.clone(),
                read_route: operations.property().unwrap().read_path.clone(),
                phase: RoundPhase::Verify,
                hold: true,
            }];
            let mut mint = CanaryMint::new(CounterEntropy { next: entropy });
            let mut io = FixtureIo {
                cookies: cookies.clone(),
                origin_cookies: BTreeMap::new(),
                sent: BTreeMap::new(),
                highest: 0,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            };
            let mut state = AcquisitionState::default();
            let mut rounds = acquire_planned_rounds(
                &mut ExecutionStore::fixture(store),
                run,
                &operations,
                &specs,
                &mut mint,
                None,
                &mut io,
                &mut state,
            )
            .unwrap();
            let finalized = io.finalize(Completion::Complete).unwrap();
            link_originals(
                &mut ExecutionStore::fixture(store),
                run,
                &mut state,
                &finalized,
                0,
            )
            .unwrap();
            refresh_round_originals(&mut rounds, &state).unwrap();
            refresh_round_cleanup(store, run, &mut rounds).unwrap();
            let round = rounds.pop().unwrap();
            let observations =
                crate::verification::record::observations_from_acquired(run, experiment, &round)
                    .unwrap();
            let evaluation = crate::verification::oracle::evaluate(&observations);
            let (result, exposure) = (evaluation.result, evaluation.exposure);
            let reasons = evaluation.reason_codes.clone();
            let urls = round
                .flows
                .iter()
                .filter_map(|flow| {
                    let url = io.sent.get(&flow.reference.flow_id?)?;
                    Some((flow.contract, url.clone()))
                })
                .collect();
            // The held round is still a valid record round: its cleanup rows
            // and C flows bind as the record requires.
            crate::verification::record::validate_round_cleanup(
                &round,
                crate::verification::CompiledOracle::ObjectRead,
            )
            .unwrap();
            crate::verification::record::record_round(
                &round,
                evaluation,
                experiment,
                crate::verification::CompiledOracle::ObjectRead,
            )
            .unwrap();
            Traced {
                round,
                verdict: result,
                exposure,
                reasons,
                urls,
            }
        }

        /// A target whose removal answers 200, so the release must confirm
        /// it, and whose order lookup is stale: it still answers 200 with
        /// the object after the removal. Everything else is the fixture.
        struct StaleLookup {
            inner: FixtureRelease,
        }

        impl CheckIo for StaleLookup {
            fn send(&mut self, action: &RequestAction) -> CheckReply {
                if action.method == Method::Get && action.url.contains("/order-lookup/") {
                    self.inner.sent.push((action.method, action.url.clone()));
                    return CheckReply {
                        effect: Effect::Observed,
                        status: Some(200),
                        body: Some(b"{\"stale\": true}".to_vec()),
                    };
                }
                let mut reply = self.inner.send(action);
                if action.method == Method::Delete && reply.status == Some(204) {
                    reply.status = Some(200);
                }
                reply
            }
        }

        /// bn-b9xy. The fixture's `partial_route` mode fixes the order item
        /// read and leaves the documented order lookup open. A lead that
        /// names the lookup as its read route is verified through it, and
        /// its held object's exposure names that route; the same lead through
        /// the property's own route is not verified. A route the registry
        /// does not document for the resource is refused before traffic.
        #[test]
        fn a_flaw_only_on_a_documented_alternate_read_is_verified_through_that_route() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            set_fixture_mode(&target.origin, "cross_user_order_read", "partial_route");
            let (manifest, primary, alternate) = alternate_read_fixture();

            let (_primary_dir, _primary_path, mut primary_store, primary_run) =
                open_run(&manifest, &primary);
            let (_, verdict, _) = held_round_of(
                &mut primary_store,
                &primary_run.id,
                &target.origin,
                &cookies,
                0x9000,
                &manifest,
                &primary,
            );
            assert_eq!(verdict, Verdict::False, "the item read is fixed");

            let operations = RegisteredOperations::resolve(&alternate, &manifest).unwrap();
            assert_eq!(
                operations.property().unwrap().read_path,
                "/app/api/order-lookup/{id}"
            );
            // A retest of the alternate still reads the item route too.
            assert_eq!(
                operations.property().unwrap().alternates,
                ["/app/api/orders/{id}"]
            );
            // A real retest over the lead's route: the lookup's rounds still
            // expose the object, the item route's rounds do not.
            let (retest, _) = retest_rounds_of(&target.origin, &manifest, &alternate, &cookies, 1);
            assert_eq!(retest.len(), 2);
            let results = retest.iter().map(|round| round.result).collect::<Vec<_>>();
            assert_eq!(
                format!("{results:?}"),
                "[True, False]",
                "lookup then item route: {:?}",
                retest
                    .iter()
                    .map(|round| &round.reason_codes)
                    .collect::<Vec<_>>()
            );
            let (_dir, _path, mut store, run) = open_run(&manifest, &alternate);
            let (round, verdict, reader) = held_round_of(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                0x9100,
                &manifest,
                &alternate,
            );
            assert_eq!(verdict, Verdict::True, "the lookup still leaks");
            assert_eq!(reader, Some(Exposure::CrossPrincipal));

            // The exposure names the route the lead used, and its URL is that
            // route's, so a third party replays the flaw where it lives.
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                held.read_url.contains("/app/api/order-lookup/"),
                "{}",
                held.read_url
            );
            let shown = crate::release::exposure(&held, &round, &alternate, ORACLE).unwrap();
            assert_eq!(
                shown["read_route"],
                serde_json::json!({"operation": "operation.ledger.read.lookup", "source": "lead"})
            );
            assert_eq!(shown["read_url"], held.read_url.as_str());
            let (status, body) = read_as(held.read_url.as_str(), Some(&cookies["bob"]));
            assert_eq!(status, 200);
            assert!(String::from_utf8_lossy(&body).contains(round.primary[0].canary.as_str()));

            // Undocumented routes never reach the verifier: a safe read of
            // another resource and an unknown alternate are refused by name
            // at resolution, and a tampered frozen experiment is refused by
            // the registry before any request is built.
            for route in ["operation.invoices.read", "operation.ledger.read.page"] {
                let error = resolve_lead(
                    &manifest,
                    "web-authz/private-object-read",
                    "orders",
                    &[("read", route)],
                )
                .unwrap_err();
                assert_eq!(
                    error.code(),
                    crate::wire::ErrorCode::MethodRefused,
                    "{route}"
                );
                if route == "operation.invoices.read" {
                    assert!(matches!(
                        error,
                        crate::template::ResolveError::UndocumentedReadRoute { .. }
                    ));
                }
            }
            // The treatment and the replay read the lookup; removal is
            // confirmed on the item route only.
            assert_eq!(
                operations.property().unwrap().confirm_path,
                "/app/api/orders/{id}"
            );
            let confirm = held.confirm_url.clone().unwrap();
            assert!(confirm.contains("/app/api/orders/"), "{confirm}");

            // A lookup that still answers 200 after the removal (a cache, a
            // lagging replica) neither blocks the release's confirmation nor
            // is asked: the item route's 404 completes it.
            store.finalize_run_fixture(&run.id).unwrap();
            let mut io = StaleLookup {
                inner: FixtureRelease {
                    cookies: cookies.clone(),
                    sent: Vec::new(),
                },
            };
            let report = crate::release::release(
                &mut store,
                &scope(),
                &run.id,
                &target.origin,
                |_| Ok(()),
                &mut io,
            )
            .unwrap();
            let sent = &io.inner.sent;
            assert_eq!(sent[0], (Method::Delete, held.removal_url.clone()));
            assert_eq!(sent[1], (Method::Get, confirm.clone()));
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert!(sent.iter().all(|(_, url)| !url.contains("/order-lookup/")));
            assert_eq!(report.held.outcome, CleanupObjectOutcome::Complete);

            let mut tampered = alternate.clone();
            tampered
                .slots
                .get_mut(&SlotName::from_str("read").unwrap())
                .unwrap()
                .value = "operation.invoices.read".to_owned().try_into().unwrap();
            assert_eq!(
                RegisteredOperations::resolve(&tampered, &manifest),
                Err(RegistryError::Unsupported)
            );
        }

        /// A target whose removal answers 200, so the release must confirm
        /// it with the owner's read. Everything else is the fixture.
        struct ConfirmedRemoval {
            inner: FixtureRelease,
        }

        impl CheckIo for ConfirmedRemoval {
            fn send(&mut self, action: &RequestAction) -> CheckReply {
                let mut reply = self.inner.send(action);
                if action.method == Method::Delete && reply.status == Some(204) {
                    reply.status = Some(200);
                }
                reply
            }
        }

        /// bn-3msb. The fixture's `partial_route` mode leaves an order
        /// readable by another user only through the reader's own container
        /// path, `/app/api/users/{username}/orders/{id}`, which answers 404
        /// for any container but the caller's. A registry route keyed by
        /// `{actor.login}` reads each object in its sender's own container:
        /// the owner's F1 in the owner's, the cross principal's F2 and F4 in
        /// its own. The flaw is verified there, and not through a route keyed
        /// by the owner's container. The held exposure names the cross
        /// principal's URL and says whose container it holds, and the
        /// removal is confirmed as the owner, in the owner's container.
        #[test]
        fn a_flaw_reachable_only_through_the_readers_own_container_is_verified_by_an_actor_route() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            set_fixture_mode(&target.origin, "cross_user_order_read", "partial_route");

            // Keyed by the owner's container: the cross principal's read of
            // the owner's path is refused, so nothing is verified.
            let owner_keyed = actor_registry(
                r#"read = { method = "GET", path = "/app/api/users/alice-verify/orders/{id}" }"#,
            )
            .unwrap();
            let (manifest, experiment) = actor_fixture(&owner_keyed, &[]);
            let (_owner_dir, _owner_path, mut owner_store, owner_run) =
                open_run(&manifest, &experiment);
            let (_, verdict, _) = held_round_of(
                &mut owner_store,
                &owner_run.id,
                &target.origin,
                &cookies,
                0xA000,
                &manifest,
                &experiment,
            );
            assert_eq!(
                verdict,
                Verdict::False,
                "the owner's container refuses the cross principal"
            );

            // Keyed by the reader's own container as the item read route.
            let actor_keyed = actor_registry(
                r#"read = { method = "GET", path = "/app/api/users/{actor.login}/orders/{id}" }"#,
            )
            .unwrap();
            let (manifest, experiment) = actor_fixture(&actor_keyed, &[]);
            assert!(read_route_names_actor(&experiment, &manifest));
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let traced = held_round_traced(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                0xA100,
                &manifest,
                &experiment,
            );
            let (round, verdict, reader) = (traced.round, traced.verdict, traced.exposure);
            assert_eq!(
                verdict,
                Verdict::True,
                "the cross principal reads the owner's order in its own container"
            );
            assert_eq!(reader, Some(Exposure::CrossPrincipal));
            // Each read in its sender's container: F1 the owner's; F2 and F4
            // the cross principal's; F0 and F3, anonymous, the same URL as
            // F2, so F4's control covers them.
            let urls = &traced.urls;
            let primary = round
                .cleanup
                .iter()
                .find(|cleanup| cleanup.object == CleanupObjectRole::Primary)
                .and_then(|cleanup| cleanup.object_id.clone())
                .unwrap();
            let control = round
                .cleanup
                .iter()
                .find(|cleanup| cleanup.object == CleanupObjectRole::Control)
                .and_then(|cleanup| cleanup.object_id.clone())
                .unwrap();
            let at = |container: &str, id: &WireText| {
                format!(
                    "{}/app/api/users/{container}/orders/{}",
                    target.origin.0.as_str().trim_end_matches('/'),
                    id.as_str()
                )
            };
            assert_eq!(urls[&RoundFlow::F1], at("alice-verify", &primary));
            for flow in [RoundFlow::F0, RoundFlow::F2, RoundFlow::F3] {
                assert_eq!(urls[&flow], at("bob-verify", &primary), "{flow:?}");
            }
            assert_eq!(urls[&RoundFlow::F4], at("bob-verify", &control));

            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                held.read_url.contains("/app/api/users/bob-verify/orders/"),
                "{}",
                held.read_url
            );
            let confirm = held.confirm_url.clone().unwrap();
            assert!(
                confirm.contains("/app/api/users/alice-verify/orders/"),
                "{confirm}"
            );
            let shown =
                crate::release::exposure_for(&held, &round, &experiment, ORACLE, true).unwrap();
            assert_eq!(shown["read_url"], held.read_url.as_str());
            assert_eq!(shown["read_url_container"]["principal"], "cross_principal");
            assert!(
                shown["read_url_container"]["note"]
                    .as_str()
                    .unwrap()
                    .contains("cross principal's own container")
            );
            // A route without an actor value says nothing about containers.
            assert!(
                exposure(&held, &round, &experiment, ORACLE).unwrap()["read_url_container"]
                    .is_null()
            );
            let (status, body) = read_as(held.read_url.as_str(), Some(&cookies["bob_verify"]));
            assert_eq!(status, 200);
            assert!(String::from_utf8_lossy(&body).contains(round.primary[0].canary.as_str()));
            // The owner's path refuses the same reader.
            let (status, _) = read_as(
                &held
                    .read_url
                    .replace("/users/bob-verify/", "/users/alice-verify/"),
                Some(&cookies["bob_verify"]),
            );
            assert_eq!(status, 404);

            // The release confirms a 200 removal as the owner, in the
            // owner's container.
            store.finalize_run_fixture(&run.id).unwrap();
            let mut io = ConfirmedRemoval {
                inner: FixtureRelease {
                    cookies: cookies.clone(),
                    sent: Vec::new(),
                },
            };
            let report = release(
                &mut store,
                &scope(),
                &run.id,
                &target.origin,
                |_| Ok(()),
                &mut io,
            )
            .unwrap();
            let sent = &io.inner.sent;
            assert_eq!(sent[0], (Method::Delete, held.removal_url.clone()));
            assert_eq!(sent[1], (Method::Get, confirm));
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert_eq!(report.held.outcome, CleanupObjectOutcome::Complete);

            // The same route as a documented alternate a lead names: the
            // treatment reads go through it, and removal is confirmed on the
            // plain item route.
            let alternate = actor_registry(
                r#"read = { method = "GET", path = "/app/api/orders/{id}" }
[alt_reads.mine]
method = "GET"
path = "/app/api/users/{actor.login}/orders/{id}""#,
            )
            .unwrap();
            let (manifest, primary) = actor_fixture(&alternate, &[]);
            let (_primary_dir, _primary_path, mut primary_store, primary_run) =
                open_run(&manifest, &primary);
            let (_, verdict, _) = held_round_of(
                &mut primary_store,
                &primary_run.id,
                &target.origin,
                &cookies,
                0xA200,
                &manifest,
                &primary,
            );
            assert_eq!(verdict, Verdict::False, "the item read is fixed");
            let (manifest, experiment) =
                actor_fixture(&alternate, &[("read", "operation.ledger.read.mine")]);
            let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
            assert_eq!(
                operations.property().unwrap().confirm_path,
                "/app/api/orders/{id}"
            );
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (_, verdict, reader) = held_round_of(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                0xA300,
                &manifest,
                &experiment,
            );
            assert_eq!(verdict, Verdict::True);
            assert_eq!(reader, Some(Exposure::CrossPrincipal));
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                held.read_url.contains("/app/api/users/bob-verify/orders/"),
                "{}",
                held.read_url
            );
            let confirm = held.confirm_url.unwrap();
            assert!(confirm.contains("/app/api/orders/"), "{confirm}");
        }

        /// bn-3msb review item 1. A route in the reader's own container that
        /// ignores the key and shows a whole container to anyone is not an
        /// object read. The anonymous reads F0 and F3 go to the cross
        /// principal's container, the one F4 reads, so they show only what
        /// F4 shows: a dump of that container holds none of the owner's
        /// canaries (`false`), and a dump of every container holds the
        /// primary canary in F4 too (`invalid`, `CANARY_NOT_SPECIFIC`).
        /// Neither is `true`.
        #[test]
        fn an_actor_route_that_dumps_a_container_to_anyone_is_never_true() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            for (route, entropy, verdict, reasons) in [
                ("order-dump", 0xB000, Verdict::False, Vec::new()),
                (
                    "all-orders",
                    0xB100,
                    Verdict::Invalid,
                    vec![
                        crate::verification::registry::InvalidReason::CanaryNotSpecific
                            .reason_code(),
                    ],
                ),
            ] {
                let registry = actor_registry(&format!(
                    r#"read = {{ method = "GET", path = "/app/api/users/{{actor.login}}/{route}/{{id}}" }}"#
                ))
                .unwrap();
                let (manifest, experiment) = actor_fixture(&registry, &[]);
                let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
                let traced = held_round_traced(
                    &mut store,
                    &run.id,
                    &target.origin,
                    &cookies,
                    entropy,
                    &manifest,
                    &experiment,
                );
                assert_eq!(traced.verdict, verdict, "{route}");
                assert_eq!(traced.reasons, reasons, "{route}");
                assert_eq!(traced.exposure, None, "{route}");
                for flow in [RoundFlow::F0, RoundFlow::F3] {
                    assert!(
                        traced.urls[&flow].contains(&format!("/users/bob-verify/{route}/")),
                        "{route} {flow:?}"
                    );
                }
            }
        }

        /// bn-3msb review item 2. An unauthenticated exposure on an actor
        /// route is held and shown: the anonymous reads used the held URL.
        #[test]
        fn an_unauthenticated_exposure_on_an_actor_route_shows_the_url_the_anonymous_reads_used() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let registry = actor_registry(
                r#"read = { method = "GET", path = "/app/api/users/{actor.login}/public-orders/{id}" }"#,
            )
            .unwrap();
            let (manifest, experiment) = actor_fixture(&registry, &[]);
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let traced = held_round_traced(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                0xB200,
                &manifest,
                &experiment,
            );
            assert_eq!(traced.verdict, Verdict::True);
            assert_eq!(traced.exposure, Some(Exposure::Unauthenticated));
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                held.read_url.contains("/users/bob-verify/public-orders/"),
                "{}",
                held.read_url
            );
            assert_eq!(traced.urls[&RoundFlow::F0], held.read_url);
            assert_eq!(traced.urls[&RoundFlow::F3], held.read_url);
            let shown =
                crate::release::exposure_for(&held, &traced.round, &experiment, ORACLE, true)
                    .expect("an unauthenticated exposure is shown");
            assert_eq!(shown["reader"], "unauthenticated");
            assert_eq!(shown["read_url"], held.read_url.as_str());
            assert!(
                shown["read_url_container"]["note"]
                    .as_str()
                    .unwrap()
                    .contains("anonymous reads used this URL")
            );
            let (status, body) = read_as(held.read_url.as_str(), None);
            assert_eq!(status, 200);
            assert!(
                String::from_utf8_lossy(&body).contains(traced.round.primary[0].canary.as_str())
            );
        }

        /// One round of `experiment` on the fixture in `phase`: the rounds
        /// (originals linked when acquisition succeeded) and the URL of
        /// every request sent, in order.
        #[allow(clippy::too_many_arguments)]
        fn one_round(
            store: &mut Store,
            run: &RunId,
            origin: &TargetOrigin,
            cookies: &BTreeMap<String, String>,
            manifest: &ManifestRevision,
            experiment: &crate::template::FrozenExperiment,
            phase: RoundPhase,
            hold: bool,
        ) -> (Result<Vec<AcquiredRound>, RoundError>, Vec<String>) {
            let operations = RegisteredOperations::resolve(experiment, manifest).unwrap();
            let specs = [RoundSpec {
                number: 1,
                origin: origin.clone(),
                read_route: operations.property().unwrap().read_path.clone(),
                phase,
                hold,
            }];
            let mut mint = CanaryMint::new(CounterEntropy { next: 0xC000 });
            let mut io = FixtureIo {
                cookies: cookies.clone(),
                origin_cookies: BTreeMap::new(),
                sent: BTreeMap::new(),
                highest: 0,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            };
            let mut state = AcquisitionState::default();
            let result = acquire_planned_rounds(
                &mut ExecutionStore::fixture(store),
                run,
                &operations,
                &specs,
                &mut mint,
                None,
                &mut io,
                &mut state,
            );
            let sent = io.sent.values().cloned().collect();
            let result = result.map(|mut rounds| {
                let finalized = io.finalize(Completion::Complete).unwrap();
                link_originals(
                    &mut ExecutionStore::fixture(store),
                    run,
                    &mut state,
                    &finalized,
                    0,
                )
                .unwrap();
                refresh_round_originals(&mut rounds, &state).unwrap();
                refresh_round_cleanup(store, run, &mut rounds).unwrap();
                rounds
            });
            (result, sent)
        }

        /// bn-3msb review item 3. A probe that does not name the declared
        /// actor field: a verify stops before it plants anything; a retest
        /// round on the build under test is recorded with no plant and no
        /// read (its identity probes are still sent), and the run goes on.
        #[test]
        fn a_probe_without_the_actor_field_stops_a_verify_before_the_plant_and_empties_a_retest_round()
         {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let decl: operator_registry::ResourceDecl = toml::from_str(
                r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/users/{actor.login}/orders/{id}" }
create = { method = "POST", path = "/app/api/orders", body = "json" }
delete = { method = "DELETE", path = "/app/api/orders/{id}" }
"#,
            )
            .unwrap();
            let registry = operator_registry::OperatorRegistry::from_decls(
                Some(operator_registry::IdentityDecl {
                    path: "/app/api/me".to_owned(),
                    subject: None,
                    fields: [("login".to_owned(), "/no/such/field".to_owned())].into(),
                }),
                [("ledger".to_owned(), decl)].into(),
            )
            .unwrap();
            let (manifest, experiment) = actor_fixture(&registry, &[]);

            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (result, sent) = one_round(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                &manifest,
                &experiment,
                RoundPhase::Verify,
                true,
            );
            assert!(
                matches!(result, Err(RoundError::IdentityNotEstablished)),
                "{result:?}"
            );
            assert_eq!(sent.len(), 2, "only I1 and I2: {sent:?}");
            assert!(
                sent.iter().all(|url| url.ends_with("/app/api/me")),
                "{sent:?}"
            );
            assert!(store.recover_cleanup(&run.id).unwrap().is_empty());
            assert!(store.held_reproduction(&run.id).unwrap().is_none());

            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (result, sent) = one_round(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                &manifest,
                &experiment,
                RoundPhase::RetestCandidate,
                false,
            );
            let rounds = result.unwrap();
            assert_eq!(sent.len(), 4, "I1 to I4 only: {sent:?}");
            assert!(
                sent.iter().all(|url| url.ends_with("/app/api/me")),
                "{sent:?}"
            );
            let round = &rounds[0];
            for flow in [
                RoundFlow::P,
                RoundFlow::P2,
                RoundFlow::F0,
                RoundFlow::F1,
                RoundFlow::F2,
                RoundFlow::F3,
                RoundFlow::F4,
                RoundFlow::C,
            ] {
                assert!(
                    round.flows.iter().all(|recorded| recorded.contract != flow),
                    "{flow:?} sent nothing"
                );
            }
            assert!(round.cleanup.is_empty());
            // The retest's oracle sees an owner who could not read: not a
            // `true`, and never an exposure.
            let observations = crate::verification::record::observations_from_acquired(
                &run.id,
                &experiment,
                round,
            )
            .unwrap();
            let evaluation = crate::verification::oracle::evaluate(&observations);
            assert_ne!(evaluation.result, Verdict::True);
            assert_eq!(evaluation.exposure, None);
        }

        /// bn-3msb review item 7. A state-change claim whose read route
        /// names the reader's container: every readback is the owner's, in
        /// the owner's container; the writes go to the write route; the held
        /// replay URL is the owner's readback, and the block says so.
        #[test]
        fn a_state_change_round_reads_back_in_the_owners_container() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let registry = actor_registry(
                r#"read = { method = "GET", path = "/app/api/users/{actor.login}/orders/{id}" }
write = { method = "PATCH", path = "/app/api/orders/{id}", fields = { note = "note", detail = "detail" } }"#,
            )
            .unwrap();
            let engagement = std::str::from_utf8(ENGAGEMENT)
                .unwrap()
                .replace(
                    r#"allow_effects = ["observe", "plant"]"#,
                    r#"allow_effects = ["observe", "plant", "mutate"]"#,
                )
                .replace("resource.orders", "resource.ledger")
                .replace("operation.orders.", "operation.ledger.")
                .replace("selector.orders.", "selector.ledger.");
            let (manifest, _) = fixture_from(engagement.as_bytes());
            let manifest = manifest.with_operator_registry(Some(&registry));
            let experiment = resolve_lead(&manifest, "web-authz/state-change", "orders", &[])
                .unwrap()
                .ready()
                .unwrap();
            assert_eq!(
                RegisteredOperations::resolve(&experiment, &manifest)
                    .unwrap()
                    .recipe,
                Recipe::StateChange
            );
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (result, sent) = one_round(
                &mut store,
                &run.id,
                &target.origin,
                &cookies,
                &manifest,
                &experiment,
                RoundPhase::Verify,
                true,
            );
            let rounds = result.unwrap();
            let round = &rounds[0];
            let reads: Vec<&String> = sent
                .iter()
                .filter(|url| url.contains("/app/api/users/"))
                .collect();
            assert_eq!(reads.len(), 3, "R2, R1 and R3: {sent:?}");
            assert!(
                reads
                    .iter()
                    .all(|url| url.contains("/app/api/users/alice-verify/orders/")),
                "{reads:?}"
            );
            let observations =
                crate::verification::record::state_change_observations(&run.id, &experiment, round)
                    .unwrap();
            let evaluation = crate::verification::state_change::evaluate(&observations);
            assert_eq!(
                evaluation.result,
                Verdict::True,
                "{:?}",
                evaluation.reason_codes
            );
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                held.read_url
                    .contains("/app/api/users/alice-verify/orders/"),
                "{}",
                held.read_url
            );
            let shown = crate::release::exposure_for(
                &held,
                round,
                &experiment,
                "web.forbidden-state-change.v1",
                true,
            )
            .unwrap();
            assert_eq!(shown["read_url_container"]["principal"], "owner");
        }

        /// Sends a release's removal and read to the fixture under the
        /// cookie of the session the action names.
        struct FixtureRelease {
            cookies: BTreeMap<String, String>,
            sent: Vec<(Method, String)>,
        }

        impl CheckIo for FixtureRelease {
            fn send(&mut self, action: &RequestAction) -> CheckReply {
                self.sent.push((action.method, action.url.clone()));
                let mut headers = Vec::new();
                if let Some(cookie) = self.cookies.get(&action.session) {
                    headers.push(format!("Cookie: {cookie}"));
                }
                let (status, _, body) =
                    fixture_http(&action.url, action.method.as_str(), &headers, None);
                CheckReply {
                    effect: Effect::Observed,
                    status: Some(status),
                    body: Some(body),
                }
            }
        }

        fn read_as(url: &str, cookie: Option<&str>) -> (u16, Vec<u8>) {
            let headers = cookie
                .map(|cookie| vec![format!("Cookie: {cookie}")])
                .unwrap_or_default();
            let (status, _, body) = fixture_http(url, "GET", &headers, None);
            (status, body)
        }

        fn obligation(store: &Store, run: &RunId) -> crate::store::CleanupObligation {
            store
                .run_obligations(run)
                .unwrap()
                .into_iter()
                .find(|obligation| obligation.object == "round.1.primary")
                .unwrap()
        }

        /// Verified, then shown, then the cross principal still reads the
        /// object, then the operator's release, then cleanup is complete.
        #[test]
        fn a_verified_round_holds_its_object_until_the_operator_releases_it() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (round, verdict, reader) =
                held_round(&mut store, &run.id, &target.origin, &cookies, 0x4000);
            assert_eq!(verdict, Verdict::True);
            let reader = reader.expect("a true round names its exposure");

            // The round removed its control object and held its primary one.
            let cleanup = store.recover_cleanup(&run.id).unwrap();
            let control = cleanup
                .iter()
                .find(|object| object.object == CleanupObjectRole::Control)
                .unwrap();
            assert_eq!(control.outcome, CleanupObjectOutcome::Complete);
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert_eq!(held.outcome, CleanupObjectOutcome::Owed);
            assert_eq!(held.exposure, None);
            assert!(obligation(&store, &run.id).held);
            assert!(obligation(&store, &run.id).unresolved());

            // Nothing is exposed before the record is published. A verify
            // whose exposure write fails (here: the run is not finalized)
            // shows nothing and keeps the object held: a store error never
            // removes it.
            let rounds = [round];
            let verified = || HeldRound {
                run: &run.id,
                rounds: &rounds,
                experiment: &experiment,
                oracle: ORACLE,
                status: Some(FindingStatus::Verified),
                actor_route: false,
            };
            let (name, value) = settle_held(&mut store, verified(), |_| {
                panic!("a store error must not release the object")
            })
            .unwrap();
            assert_eq!(name, "held_object");
            assert_eq!(value["exposed"], false);
            assert_eq!(value["state"], "held");
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert_eq!(held.outcome, CleanupObjectOutcome::Owed);
            assert_eq!(held.exposure, None);

            store.finalize_run_fixture(&run.id).unwrap();
            let (name, block) = settle_held(&mut store, verified(), |_| {
                panic!("a verified held object is not released")
            })
            .unwrap();
            assert_eq!(name, "reproduction");
            assert_eq!(block["state"], "held");
            // The exposure is written once.
            assert!(matches!(
                store.expose_reproduction(&run.id, &block),
                Err(StoreError::Conflict)
            ));
            assert!(settle_held(&mut store, verified(), |_| panic!("settled")).is_none());
            let [round] = rounds;
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            let shown = held.exposure.clone().unwrap();
            assert_eq!(shown["reader"], serde_json::to_value(reader).unwrap());
            assert_eq!(shown["object_key"], held.object_id.as_str());
            assert_eq!(shown["reader"], "cross_principal");
            assert_eq!(
                shown["name"],
                format!("{}/round.1.primary", run.id.as_str())
            );
            let canaries = shown["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|field| field["canary"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                canaries,
                round
                    .primary
                    .iter()
                    .map(|planted| planted.canary.as_str().to_owned())
                    .collect::<Vec<_>>()
            );

            // A third party replays it: the exploration account of the other
            // principal, never the verifier's, reads the owner's object.
            let (status, body) = read_as(held.read_url.as_str(), Some(&cookies["bob"]));
            assert_eq!(status, 200);
            for canary in &canaries {
                assert!(
                    String::from_utf8_lossy(&body).contains(canary.as_str()),
                    "the held object still carries {canary}"
                );
            }

            // The report marks it releasable; that sends nothing.
            assert!(
                !store
                    .held_reproduction(&run.id)
                    .unwrap()
                    .unwrap()
                    .releasable
            );
            assert_eq!(
                crate::release::mark_cited(&mut store, std::slice::from_ref(&run.id)),
                std::slice::from_ref(&run.id)
            );
            assert!(
                store
                    .held_reproduction(&run.id)
                    .unwrap()
                    .unwrap()
                    .releasable
            );
            assert!(!store.mark_releasable(&run.id).unwrap());
            let (status, _) = read_as(held.read_url.as_str(), Some(&cookies["bob"]));
            assert_eq!(status, 200);

            // The operator's release removes it, and cleanup is complete.
            let mut io = FixtureRelease {
                cookies: cookies.clone(),
                sent: Vec::new(),
            };
            let report = release(
                &mut store,
                &scope(),
                &run.id,
                &target.origin,
                |_| Ok(()),
                &mut io,
            )
            .unwrap();
            assert_eq!(io.sent[0], (Method::Delete, held.removal_url.clone()));
            assert_eq!(report.held.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(report.held.state(), "released");
            assert!(report.held.releasable);
            assert_eq!(report.effects, Effect::Observed);
            let (status, _) = read_as(held.read_url.as_str(), Some(&cookies["alice_verify"]));
            assert_eq!(status, 404);
            let obligation = obligation(&store, &run.id);
            assert_eq!(obligation.outcome, CleanupObjectOutcome::Complete);
            assert!(!obligation.unresolved());
            assert_eq!(
                store.recover_run(&run.id).unwrap().cleanup,
                Cleanup::Complete
            );
            let released = store.recover_run(&report.acceptance.run.id).unwrap();
            assert_eq!(released.state, crate::wire::RunState::Finalized);
            assert_eq!(released.effects, Effect::Observed);
            // The engagement now closes with nothing to accept.
            assert!(matches!(
                store
                    .close_engagement(&scope().engagement, &BTreeSet::new())
                    .unwrap(),
                EngagementClose::Closed { .. }
            ));
            // A second release finds nothing held and sends nothing.
            let mut again = FixtureRelease {
                cookies,
                sent: Vec::new(),
            };
            assert!(matches!(
                release(
                    &mut store,
                    &scope(),
                    &run.id,
                    &target.origin,
                    |_| Ok(()),
                    &mut again
                ),
                Err(ReleaseFailure::NotHeld)
            ));
            assert!(again.sent.is_empty());
        }

        #[test]
        fn close_refuses_while_an_object_is_held_and_names_it() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (_, verdict, _) = held_round(&mut store, &run.id, &target.origin, &cookies, 0x5000);
            assert_eq!(verdict, Verdict::True);
            store.finalize_run_fixture(&run.id).unwrap();
            let name = format!("{}/round.1.primary", run.id.as_str());
            match store
                .close_engagement(&scope().engagement, &BTreeSet::new())
                .unwrap()
            {
                EngagementClose::Refused { unresolved, .. } => {
                    assert_eq!(unresolved.len(), 1, "{unresolved:?}");
                    assert_eq!(unresolved[0].name(), name);
                    assert!(unresolved[0].held);
                    assert_eq!(unresolved[0].outcome, CleanupObjectOutcome::Owed);
                }
                closed => panic!("close must refuse while an object is held: {closed:?}"),
            }
            // Only the operator's acceptance by name closes over it.
            assert!(matches!(
                store
                    .close_engagement(&scope().engagement, &BTreeSet::from([name]))
                    .unwrap(),
                EngagementClose::Closed { .. }
            ));
        }

        /// A finding that is not verified exposes nothing, and the object is
        /// removed at once, as the round's own cleanup would have.
        #[test]
        fn a_round_that_is_not_verified_exposes_nothing_and_is_released_at_once() {
            let target = DevelopmentTarget::start();
            set_fixture_mode(&target.origin, "cross_user_order_read", "real");
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (round, verdict, reader) =
                held_round(&mut store, &run.id, &target.origin, &cookies, 0x6000);
            assert_eq!(verdict, Verdict::False);
            assert_eq!(reader, None);
            assert!(store.held_reproduction(&run.id).unwrap().is_some());
            // The path a verify takes: the published finding is verified
            // (an intermittent run's two true rounds), but the held round
            // itself is false, so nothing is exposable and it is released.
            let mut io = FixtureRelease {
                cookies: cookies.clone(),
                sent: Vec::new(),
            };
            store.finalize_run_fixture(&run.id).unwrap();
            let rounds = [round];
            let mut released = None;
            let (name, value) = settle_held(
                &mut store,
                HeldRound {
                    run: &run.id,
                    rounds: &rounds,
                    experiment: &experiment,
                    oracle: ORACLE,
                    status: Some(FindingStatus::Verified),
                    actor_route: false,
                },
                |store| {
                    let report = release(
                        store,
                        &scope(),
                        &run.id,
                        &target.origin,
                        |_| Ok(()),
                        &mut io,
                    );
                    released = Some(report.as_ref().map(|report| report.held.clone()).ok());
                    report
                },
            )
            .unwrap();
            assert_eq!(name, "held_object");
            assert_eq!(value["exposed"], false);
            assert_eq!(value["state"], "released");
            assert!(value["release_run"].is_string());
            let report_held = released.unwrap().unwrap();
            assert_eq!(report_held.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(io.sent.first().map(|sent| sent.0), Some(Method::Delete));
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert_eq!(held.exposure, None);
            assert!(
                !store.mark_releasable(&run.id).unwrap(),
                "no exposure to cite"
            );
            let (status, _) = read_as(held.read_url.as_str(), Some(&cookies["alice_verify"]));
            assert_eq!(status, 404);
        }

        /// The exposed canary cannot be fed back: a later run mints fresh
        /// canaries and matches only those, so a target that echoes the
        /// earlier run's exposed value everywhere still reads `false`.
        #[test]
        fn an_exposed_canary_fed_back_changes_no_later_verdict() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir1, _path1, mut first, run1) = open_run(&manifest, &experiment);
            let (round1, verdict, reader) =
                held_round(&mut first, &run1.id, &target.origin, &cookies, 0x7000);
            assert_eq!(verdict, Verdict::True);
            first.finalize_run_fixture(&run1.id).unwrap();
            let held = first.held_reproduction(&run1.id).unwrap().unwrap();
            assert!(reader.is_some());
            let shown = exposure(&held, &round1, &experiment, ORACLE).unwrap();
            first.expose_reproduction(&run1.id, &shown).unwrap();
            let exposed = shown["fields"][0]["canary"].as_str().unwrap().to_owned();

            // The target is fixed; the earlier held object stays readable.
            set_fixture_mode(&target.origin, "cross_user_order_read", "real");
            let (_dir2, _path2, mut second, run2) = open_run(&manifest, &experiment);
            let (round2, verdict, _) =
                held_round(&mut second, &run2.id, &target.origin, &cookies, 0x7100);
            assert_eq!(verdict, Verdict::False);
            assert!(
                round2
                    .primary
                    .iter()
                    .all(|planted| planted.canary.as_str() != exposed),
                "each run mints its own canaries (live runs from OS entropy)"
            );
            // Feed the exposed value into every treatment read of the later
            // round, as an echoing target or an agent's planted text would.
            let mut observations = crate::verification::record::observations_from_acquired(
                &run2.id,
                &experiment,
                &round2,
            )
            .unwrap();
            for flow in &mut observations.flows {
                if matches!(
                    flow.flow,
                    crate::verification::observations::FlowId::F0
                        | crate::verification::observations::FlowId::F2
                        | crate::verification::observations::FlowId::F3
                ) {
                    flow.body.extend_from_slice(exposed.as_bytes());
                }
            }
            assert_eq!(
                crate::verification::oracle::evaluate(&observations).result,
                Verdict::False
            );
            // And the earlier run's exposure is written once: it cannot be
            // replaced to point at the later run's object.
            assert!(matches!(
                first.expose_reproduction(&run1.id, &shown),
                Err(StoreError::Conflict)
            ));
        }

        /// A state-change verify's final round holds its one object: its C
        /// step is recorded and sends nothing, and the exposure names the
        /// value the object actually holds, with the held round's own reader:
        /// V1 when only the other principal's write landed, V3 when the
        /// anonymous write (which runs last) landed.
        #[test]
        fn a_state_change_round_holds_its_object_with_the_value_it_holds() {
            for (cross, anonymous, reader, held_flow) in [
                (
                    "vulnerable",
                    "real",
                    Exposure::CrossPrincipal,
                    RoundFlow::W1,
                ),
                (
                    "real",
                    "vulnerable",
                    Exposure::Unauthenticated,
                    RoundFlow::W3,
                ),
                (
                    "vulnerable",
                    "vulnerable",
                    Exposure::Unauthenticated,
                    RoundFlow::W3,
                ),
            ] {
                state_change_held(cross, anonymous, reader, held_flow);
            }
        }

        fn state_change_held(
            cross: &str,
            anonymous: &str,
            expected_reader: Exposure,
            held_flow: RoundFlow,
        ) {
            let target = DevelopmentTarget::start();
            set_fixture_mode(&target.origin, "cross_user_order_patch", cross);
            set_fixture_mode(&target.origin, "anonymous_order_patch", anonymous);
            let cookies = fixture_sessions(&target.origin);
            let engagement = std::str::from_utf8(ENGAGEMENT).unwrap().replace(
                r#"allow_effects = ["observe", "plant"]"#,
                r#"allow_effects = ["observe", "plant", "mutate"]"#,
            );
            let (manifest, experiment) =
                fixture_of_class(engagement.as_bytes(), "web-authz/state-change");
            let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let specs = [RoundSpec {
                number: 1,
                origin: target.origin.clone(),
                read_route: operations.property().unwrap().read_path.clone(),
                phase: RoundPhase::Verify,
                hold: true,
            }];
            let mut mint = CanaryMint::new(CounterEntropy { next: 0xa000 });
            let mut io = FixtureIo {
                cookies: cookies.clone(),
                origin_cookies: BTreeMap::new(),
                sent: BTreeMap::new(),
                highest: 0,
                reads: BTreeMap::new(),
                attached: Vec::new(),
            };
            let mut state = AcquisitionState::default();
            let mut rounds = acquire_planned_rounds(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &operations,
                &specs,
                &mut mint,
                None,
                &mut io,
                &mut state,
            )
            .unwrap();
            let finalized = io.finalize(Completion::Complete).unwrap();
            link_originals(
                &mut ExecutionStore::fixture(&mut store),
                &run.id,
                &mut state,
                &finalized,
                0,
            )
            .unwrap();
            refresh_round_originals(&mut rounds, &state).unwrap();
            refresh_round_cleanup(&store, &run.id, &mut rounds).unwrap();
            let round = rounds.pop().unwrap();
            assert!(
                !io.sent.values().any(|url| url.contains("DELETE")),
                "nothing removed"
            );
            let recovered = store.recover_run(&run.id).unwrap();
            let cleanup_step = recovered
                .steps
                .iter()
                .find(|step| step.step.as_str() == "round.1.C")
                .expect("the round keeps its C step");
            assert!(cleanup_step.flows.is_empty());
            crate::verification::record::validate_round_cleanup(
                &round,
                crate::verification::CompiledOracle::StateChange,
            )
            .unwrap();
            let evaluation = crate::verification::record::evaluate_state_change_round(
                &run.id,
                &experiment,
                &round,
            )
            .unwrap();
            assert_eq!(evaluation.result, Verdict::True, "{cross} {anonymous}");
            assert_eq!(evaluation.exposure, Some(expected_reader));
            store.finalize_run_fixture(&run.id).unwrap();
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            let shown =
                exposure(&held, &round, &experiment, "web.forbidden-state-change.v1").unwrap();
            assert_eq!(
                shown["reader"],
                serde_json::to_value(expected_reader).unwrap()
            );
            let value = round.writes[&held_flow][0].canary.as_str().to_owned();
            assert_eq!(
                shown["fields"][0]["canary"],
                value.as_str(),
                "{cross} {anonymous}"
            );
            let other = if held_flow == RoundFlow::W1 {
                RoundFlow::W3
            } else {
                RoundFlow::W1
            };
            assert_ne!(
                shown["fields"][0]["canary"],
                round.writes[&other][0].canary.as_str()
            );
            // The held object still carries the forbidden write's value.
            let (status, body) = read_as(held.read_url.as_str(), Some(&cookies["alice_verify"]));
            assert_eq!(status, 200);
            assert!(String::from_utf8_lossy(&body).contains(value.as_str()));
            let mut release_io = FixtureRelease {
                cookies,
                sent: Vec::new(),
            };
            let report = release(
                &mut store,
                &scope(),
                &run.id,
                &target.origin,
                |_| Ok(()),
                &mut release_io,
            )
            .unwrap();
            assert_eq!(report.held.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(
                store.recover_run(&run.id).unwrap().cleanup,
                Cleanup::Complete
            );
        }

        /// Only the final round of a verify holds its object. A retest's
        /// rounds (sequential or paired) never hold one.
        #[test]
        fn only_the_final_verify_round_holds_its_object() {
            let (manifest, experiment) = fixture();
            let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
            let origin = TargetOrigin::parse("http://127.0.0.1:9").unwrap();
            let vulnerable = TargetOrigin::parse("http://127.0.0.1:10").unwrap();
            for rounds in [1, 2, 3] {
                let (specs, _) = round_specs(&operations, &origin, rounds, None, None).unwrap();
                assert_eq!(
                    specs.iter().map(|spec| spec.hold).collect::<Vec<_>>(),
                    (1..=rounds).map(|n| n == rounds).collect::<Vec<_>>()
                );
            }
            for paired in [None, Some((&vulnerable, 1))] {
                let retest = RetestRun {
                    mode: if paired.is_some() {
                        RetestMode::Paired
                    } else {
                        RetestMode::Sequential
                    },
                    baseline_record: crate::ids::VerificationId::generate(),
                    baseline_digest: Sha256Digest::of(b"baseline"),
                    rounds_per_route: 2,
                    required_rounds: 2,
                    paired: paired.map(|(origin, rounds)| PairedRun {
                        origin: origin.clone(),
                        rounds,
                    }),
                    profile: crate::wire::Profile::RuntimeControlledV1,
                    intermittent: None,
                };
                let total = retest
                    .total_rounds(operations.property().unwrap().alternates.len() as u64)
                    .unwrap();
                let (specs, _) = round_specs(
                    &operations,
                    &origin,
                    total,
                    Some(&retest),
                    paired.map(|(origin, _)| origin),
                )
                .unwrap();
                assert!(!specs.is_empty());
                assert!(specs.iter().all(|spec| !spec.hold), "{specs:?}");
            }
        }

        /// A true held round whose finding is not verified (refuted here)
        /// shows nothing and is released at once.
        #[test]
        fn a_finding_that_is_not_verified_exposes_nothing_even_on_a_true_round() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir, _path, mut store, run) = open_run(&manifest, &experiment);
            let (round, verdict, _) =
                held_round(&mut store, &run.id, &target.origin, &cookies, 0x6800);
            assert_eq!(verdict, Verdict::True);
            store.finalize_run_fixture(&run.id).unwrap();
            let rounds = [round];
            for status in [
                Some(FindingStatus::Refuted),
                Some(FindingStatus::Conditional),
                None,
            ] {
                let mut called = false;
                let settled = settle_held(
                    &mut store,
                    HeldRound {
                        run: &run.id,
                        rounds: &rounds,
                        experiment: &experiment,
                        oracle: ORACLE,
                        status,
                        actor_route: false,
                    },
                    |_| {
                        called = true;
                        Err(ReleaseFailure::Origin)
                    },
                )
                .unwrap();
                assert!(called, "{status:?}: nothing exposable is released");
                assert_eq!(settled.0, "held_object");
                assert_eq!(settled.1["exposed"], false);
                assert_eq!(settled.1["state"], "held");
            }
            assert_eq!(
                store.held_reproduction(&run.id).unwrap().unwrap().exposure,
                None
            );
        }

        /// Two releases race for one object: the one that loses after it was
        /// declared starts nothing and is settled with no effect, so close is
        /// not left with a running release whose effects are unknown.
        #[test]
        fn a_release_that_loses_a_race_is_settled_with_no_effect() {
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (manifest, experiment) = fixture();
            let (_dir, path, mut store, run) = open_run(&manifest, &experiment);
            let (_, verdict, _) = held_round(&mut store, &run.id, &target.origin, &cookies, 0x6c00);
            assert_eq!(verdict, Verdict::True);
            store.finalize_run_fixture(&run.id).unwrap();

            let mut first_io = FixtureRelease {
                cookies: cookies.clone(),
                sent: Vec::new(),
            };
            let mut second_io = FixtureRelease {
                cookies: cookies.clone(),
                sent: Vec::new(),
            };
            // The second release passes its own check of the hold, then the
            // first one, on its own connection, takes the object and removes
            // it before the second declares and begins.
            let mut first = None;
            let second = release(
                &mut store,
                &scope(),
                &run.id,
                &target.origin,
                |_| {
                    let mut other = Store::open(&path).unwrap();
                    first = Some(release(
                        &mut other,
                        &scope(),
                        &run.id,
                        &target.origin,
                        |_| Ok(()),
                        &mut first_io,
                    ));
                    Ok(())
                },
                &mut second_io,
            );
            assert!(matches!(second, Err(ReleaseFailure::NotHeld)), "{second:?}");
            assert!(second_io.sent.is_empty(), "the loser sent nothing");
            let first = first.unwrap().unwrap();
            assert_eq!(first.held.outcome, CleanupObjectOutcome::Complete);
            assert_eq!(first_io.sent.len(), 1);
            // No release is left running with unknown effects.
            match store
                .close_engagement(&scope().engagement, &BTreeSet::new())
                .unwrap()
            {
                EngagementClose::Closed { .. } => {}
                refused => panic!("close must not be refused: {refused:?}"),
            }
        }

        const KILL_DB: &str = "SCOURGE_HELD_KILL_DB";
        const KILL_RUN: &str = "SCOURGE_HELD_KILL_RUN";
        const KILL_AT: &str = "SCOURGE_HELD_KILL_AT";

        /// Parks the process at the release's removal: the release run is
        /// started and the object is in flight, the DELETE is not sent.
        struct ParkBeforeRemoval;

        impl CheckIo for ParkBeforeRemoval {
            fn send(&mut self, action: &RequestAction) -> CheckReply {
                assert_eq!(action.method, Method::Delete);
                println!("held-release-ready {}", action.url);
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
        }

        /// Sends the release's DELETE to the fixture, then parks before its
        /// reply is recorded.
        struct ParkAfterRemoval {
            cookies: BTreeMap<String, String>,
        }

        impl CheckIo for ParkAfterRemoval {
            fn send(&mut self, action: &RequestAction) -> CheckReply {
                assert_eq!(action.method, Method::Delete);
                let cookie = format!("Cookie: {}", self.cookies[action.session.as_str()]);
                let (status, _, _) = fixture_http(&action.url, "DELETE", &[cookie], None);
                println!("held-release-sent {status} {}", action.url);
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
        }

        #[test]
        #[ignore = "subprocess helper for the held-object SIGKILL points"]
        fn held_kill_child() {
            let path = PathBuf::from(std::env::var_os(KILL_DB).expect("child DB path"));
            let run: RunId = std::env::var(KILL_RUN).unwrap().parse().unwrap();
            let mut store = Store::open(&path).unwrap();
            let target = DevelopmentTarget::start();
            let cookies = fixture_sessions(&target.origin);
            let (_, verdict, _) = held_round(&mut store, &run, &target.origin, &cookies, 0x8000);
            assert_eq!(verdict, Verdict::True);
            store.finalize_run_fixture(&run).unwrap();
            if std::env::var(KILL_AT).unwrap() == "held" {
                println!("held-object-ready {}", run.as_str());
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
            if std::env::var(KILL_AT).unwrap() == "after_delete" {
                let mut io = ParkAfterRemoval {
                    cookies: cookies.clone(),
                };
                let _ = release(
                    &mut store,
                    &scope(),
                    &run,
                    &target.origin,
                    |_| Ok(()),
                    &mut io,
                );
                unreachable!("the parent must kill this process after the removal is sent")
            }
            let _ = release(
                &mut store,
                &scope(),
                &run,
                &target.origin,
                |_| Ok(()),
                &mut ParkBeforeRemoval,
            );
            unreachable!("the parent must kill this process before the removal is sent")
        }

        #[cfg(unix)]
        fn kill_child_at(point: &str, ready: &str) -> (tempfile::TempDir, PathBuf, Run, String) {
            use std::os::unix::process::ExitStatusExt as _;
            let (manifest, experiment) = fixture();
            let (dir, path, store, run) = open_run(&manifest, &experiment);
            drop(store);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rounds::tests::held_reproduction::held_kill_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env(KILL_DB, &path)
                .env(KILL_RUN, run.id.as_str())
                .env(KILL_AT, point)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let line = BufReader::new(child.stdout.take().unwrap())
                .lines()
                .map(|line| line.unwrap())
                .find(|line| line.starts_with(ready))
                .expect("the child reached its kill point");
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(9));
            (dir, path, run, line)
        }

        /// A verifier killed while it holds an object leaves the object named,
        /// owed and held: recovery lists it and close refuses until the
        /// operator releases it or accepts it by name.
        #[cfg(unix)]
        #[test]
        fn sigkill_while_an_object_is_held_leaves_a_named_obligation() {
            let (_dir, path, run, _) = kill_child_at("held", "held-object-ready ");
            let mut store = Store::open(&path).unwrap();
            let obligations = store.engagement_obligations(&scope().engagement).unwrap();
            let held = obligations
                .iter()
                .find(|obligation| obligation.held)
                .expect("the held object is an obligation");
            assert_eq!(held.name(), format!("{}/round.1.primary", run.id.as_str()));
            assert_eq!(held.outcome, CleanupObjectOutcome::Owed);
            assert_eq!(held.ownership, CleanupOwnership::Established);
            assert!(held.object_id.is_some());
            assert!(held.unresolved());
            // Readers see it as owed cleanup through the run's attention.
            let attention = crate::store::read::ReadStore::open(&path)
                .unwrap()
                .snapshot(|snapshot| snapshot.scope(scope().engagement)?.entry_status())
                .unwrap()
                .run_attention;
            assert!(attention.owed_cleanup.contains(&run.id), "{attention:?}");
            match store
                .close_engagement(&scope().engagement, &BTreeSet::new())
                .unwrap()
            {
                EngagementClose::Refused { unresolved, .. } => {
                    assert!(unresolved.iter().any(|item| item.name() == held.name()));
                }
                closed => panic!("close must refuse: {closed:?}"),
            }
        }

        /// A release killed after its DELETE was sent, before the reply was
        /// recorded, leaves the object in flight under a running release run
        /// whose effects are unknown: the removal may have landed, so nothing
        /// is cleared, a second release refuses, and close names both.
        #[cfg(unix)]
        #[test]
        fn sigkill_after_the_release_delete_is_sent_leaves_the_outcome_unknown() {
            let (_dir, path, run, line) = kill_child_at("after_delete", "held-release-sent ");
            let mut store = Store::open(&path).unwrap();
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert!(
                line.ends_with(&held.removal_url),
                "the DELETE was sent: {line}"
            );
            assert!(line.starts_with("held-release-sent 204 "), "{line}");
            assert_eq!(held.outcome, CleanupObjectOutcome::InFlight);
            assert_eq!(held.response_status, None);
            let release_id = held.release_run.clone().unwrap();
            let release_run = store.recover_run(&release_id).unwrap();
            assert_eq!(release_run.state, crate::wire::RunState::Running);
            assert_eq!(release_run.effects, Effect::Unknown);
            assert!(obligation(&store, &run.id).unresolved());
            assert!(matches!(
                release(
                    &mut store,
                    &scope(),
                    &run.id,
                    &TargetOrigin::parse("http://127.0.0.1:9").unwrap(),
                    |_| Ok(()),
                    &mut ParkBeforeRemoval,
                ),
                Err(ReleaseFailure::NotHeld)
            ));
            match store
                .close_engagement(&scope().engagement, &BTreeSet::new())
                .unwrap()
            {
                EngagementClose::Refused {
                    unresolved,
                    unknown_effects,
                } => {
                    assert!(
                        unresolved
                            .iter()
                            .any(|item| item.name()
                                == format!("{}/round.1.primary", run.id.as_str()))
                    );
                    assert_eq!(unknown_effects, vec![release_id]);
                }
                closed => panic!("close must refuse: {closed:?}"),
            }
        }

        /// A release killed after its object went in flight, before or while
        /// the removal is sent, leaves the object in flight under a running
        /// release run whose effects are unknown. Close names both.
        #[cfg(unix)]
        #[test]
        fn sigkill_during_a_release_leaves_the_object_in_flight_and_named() {
            let (_dir, path, run, line) = kill_child_at("release", "held-release-ready ");
            let mut store = Store::open(&path).unwrap();
            let held = store.held_reproduction(&run.id).unwrap().unwrap();
            assert_eq!(line, format!("held-release-ready {}", held.removal_url));
            assert_eq!(held.outcome, CleanupObjectOutcome::InFlight);
            let release = held.release_run.clone().expect("the release run is named");
            let release_run = store.recover_run(&release).unwrap();
            assert_eq!(release_run.state, crate::wire::RunState::Running);
            assert_eq!(release_run.effects, Effect::Unknown);
            let obligation = obligation(&store, &run.id);
            assert!(obligation.held);
            assert_eq!(obligation.outcome, CleanupObjectOutcome::InFlight);
            assert!(obligation.unresolved());
            // A second release refuses: the first one's effect is unknown.
            assert!(matches!(
                crate::release::release(
                    &mut store,
                    &scope(),
                    &run.id,
                    &TargetOrigin::parse("http://127.0.0.1:9").unwrap(),
                    |_| Ok(()),
                    &mut ParkBeforeRemoval,
                ),
                Err(ReleaseFailure::NotHeld)
            ));
            match store
                .close_engagement(&scope().engagement, &BTreeSet::new())
                .unwrap()
            {
                EngagementClose::Refused {
                    unresolved,
                    unknown_effects,
                } => {
                    assert!(
                        unresolved
                            .iter()
                            .any(|item| item.name() == obligation.name())
                    );
                    assert_eq!(unknown_effects, vec![release]);
                }
                closed => panic!("close must refuse: {closed:?}"),
            }
        }
    }

    // -- Outbound-fetch acquisition (bn-3qqc) -----------------------------------

    const WEBHOOK_TEST: &str = r#"
method = "POST"
path = "/api/webhooks/test"
url_field = "url"
benign = "https://scourge-baseline.invalid/"
extra = { kind = "ping" }
"#;

    /// The schema example with `mutate` allowed and a `[fetch.webhook_test]`
    /// route, bound to a registry that declares `fetches.webhook-test`, and
    /// the lead's experiment with bob as the actor.
    fn outbound_fixture() -> (ManifestRevision, crate::template::FrozenExperiment) {
        let example = std::str::from_utf8(ENGAGEMENT).unwrap();
        let text = example.replace(
            "allow_effects = [\"observe\", \"plant\"]",
            "allow_effects = [\"observe\", \"plant\", \"mutate\"]",
        );
        assert_ne!(text, example, "the example names its effects");
        let text = format!(
            "{text}\n[fetch.webhook_test]\noperation = \"operation.webhook-test.fetch\"\nfetchers = \"none\"\npolicy = \"Nobody may make the target fetch a URL of their choice.\"\n"
        );
        let (manifest, _) = fixture_from(text.as_bytes());
        let decl: operator_registry::FetchDecl = toml::from_str(WEBHOOK_TEST).unwrap();
        let operator = operator_registry::OperatorRegistry::from_decls(None, BTreeMap::new())
            .unwrap()
            .with_fetches([("webhook-test".to_owned(), decl)].into())
            .unwrap();
        let manifest = manifest.with_operator_registry(Some(&operator));
        let claim = Claim {
            fetch: Some("webhook_test".parse().unwrap()),
            class: ClaimClass::from_str(crate::template::OUTBOUND_FETCH_CLASS).unwrap(),
            engagement: EngagementPin {
                revision: manifest.revision(),
                digest: manifest.digest().clone(),
            },
            lead: LeadId::from_str("L-outbound").unwrap(),
            property: None,
            lead_slots: vec![SlotValue {
                name: SlotName::from_str(crate::template::ACTOR_SLOT).unwrap(),
                value: WireText::try_from("bob".to_owned()).unwrap(),
            }],
            overrides: Vec::new(),
        };
        let experiment = Templates::resolve(&claim, &manifest)
            .unwrap()
            .ready()
            .unwrap();
        (manifest, experiment)
    }

    struct OutboundRun {
        rounds: Result<Vec<AcquiredRound>, RoundError>,
        io: FakeIo,
        store: Store,
        run: Run,
        state: AcquisitionState,
        _dir: tempfile::TempDir,
    }

    /// `rounds` outbound-fetch rounds against a target that fetches the
    /// stimulus URL when `fetches`, with the fixture collector when
    /// `collector` and the worker's egress listed as an excluded source.
    fn outbound_rounds(rounds: u64, fetches: bool, collector: bool) -> OutboundRun {
        let (manifest, experiment) = outbound_fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        assert_eq!(operations.recipe, Recipe::OutboundFetch);
        let (dir, _path, mut store, run) = open_run(&manifest, &experiment);
        let origin = TargetOrigin::parse("http://127.0.0.1:3000").unwrap();
        let shared = std::rc::Rc::new(std::cell::RefCell::new(
            crate::collector::fixture::FixtureCollector::start().unwrap(),
        ));
        let mut io = FakeIo {
            outbound: Some(OutboundTarget {
                collector: std::rc::Rc::clone(&shared),
                fetches,
            }),
            ..FakeIo::default()
        };
        let mut bound = SharedCollector(shared);
        let mut observer = CallbackObserver {
            collector: &mut bound,
            server: "https://127.0.0.1:9443".to_owned(),
            excluded_sources: vec![WORKER_EGRESS.parse().unwrap()],
        };
        let specs = (1..=rounds)
            .map(|number| RoundSpec {
                number,
                origin: origin.clone(),
                read_route: String::new(),
                phase: RoundPhase::Verify,
                hold: false,
            })
            .collect::<Vec<_>>();
        let mut state = AcquisitionState::default();
        let acquired = acquire_planned_rounds(
            &mut ExecutionStore::fixture(&mut store),
            &run.id,
            &operations,
            &specs,
            &mut CanaryMint::new(CounterEntropy { next: 1 }),
            collector.then_some(&mut observer),
            &mut io,
            &mut state,
        );
        OutboundRun {
            rounds: acquired,
            io,
            store,
            run,
            state,
            _dir: dir,
        }
    }

    /// Finalize the capture and link every original, as a live run does
    /// once its capture is complete.
    fn seal_outbound(outbound: &mut OutboundRun) -> Vec<AcquiredRound> {
        let mut rounds = outbound.rounds.as_ref().unwrap().clone();
        let finalized = outbound.io.finalize(Completion::Complete).unwrap();
        link_originals(
            &mut ExecutionStore::fixture(&mut outbound.store),
            &outbound.run.id,
            &mut outbound.state,
            &finalized,
            0,
        )
        .unwrap();
        refresh_round_originals(&mut rounds, &outbound.state).unwrap();
        refresh_interaction_originals(&mut rounds, &finalized).unwrap();
        rounds
    }

    #[test]
    fn an_outbound_fetch_round_the_target_fetches_is_true() {
        let mut outbound = outbound_rounds(2, true, true);
        let rounds = seal_outbound(&mut outbound);
        assert_eq!(rounds.len(), 2);

        // Six steps a round, numbered 1 to 6 and 7 to 12 in the frozen order.
        let recovered = outbound.store.recover_run(&outbound.run.id).unwrap();
        assert_eq!(
            recovered
                .steps
                .iter()
                .map(|step| (step.number, step.step.as_str().to_owned()))
                .collect::<Vec<_>>(),
            (1..=2_u64)
                .flat_map(|round| {
                    RoundFlow::OUTBOUND_FETCH
                        .iter()
                        .enumerate()
                        .map(move |(index, flow)| {
                            (
                                (round - 1) * 6 + index as u64 + 1,
                                format!("round.{round}.{}", flow.as_str()),
                            )
                        })
                })
                .collect::<Vec<_>>()
        );
        // C sends nothing: five sends a round, and no step plants or holds.
        assert_eq!(outbound.io.requests.len(), 10);
        let cleanup = recovered
            .steps
            .iter()
            .filter(|step| step.step.as_str().ends_with(".C"))
            .collect::<Vec<_>>();
        assert!(
            cleanup
                .iter()
                .all(|step| step.flows.is_empty() && step.effects == Some(Effect::None))
        );
        assert!(
            outbound
                .store
                .recover_cleanup(&outbound.run.id)
                .unwrap()
                .is_empty()
        );

        for round in &rounds {
            let callback = round.callback.as_ref().unwrap();
            let sends = |flow: RoundFlow| {
                round
                    .flows
                    .iter()
                    .find(|acquired| acquired.contract == flow)
                    .map(|acquired| acquired.reference.flow_id.unwrap())
                    .unwrap()
            };
            let request = |flow: RoundFlow| {
                let id = sends(flow);
                &outbound.io.requests[usize::try_from(id).unwrap() - 1]
            };
            // K: the anonymous session's GET of Tk's callback URL.
            let k = request(RoundFlow::K);
            assert_eq!(
                (k.method, k.url.as_str()),
                (Method::Get, callback.probe.url.as_str())
            );
            assert_eq!(k.session, crate::operations::ANONYMOUS_SESSION);
            // B: the benign URL in the field, Tb in the ignored parameter.
            let b = request(RoundFlow::B);
            let expected_b = format!(
                "http://127.0.0.1:3000{FETCH_PATH}?{BASELINE_QUERY_PARAMETER}={}",
                callback
                    .baseline
                    .url
                    .replace(':', "%3A")
                    .replace('/', "%2F")
            );
            assert_eq!(
                (b.method, b.url.as_str()),
                (Method::Post, expected_b.as_str())
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(b.body.as_deref().unwrap()).unwrap(),
                serde_json::json!({"kind": "ping", "url": "https://scourge-baseline.invalid/"})
            );
            assert!(
                b.headers
                    .contains(&"Content-Type: application/json".to_owned())
            );
            // S: Ts's callback URL in the field, and nothing else changed.
            let s = request(RoundFlow::S);
            assert_eq!(
                (s.method, s.url.as_str()),
                (
                    Method::Post,
                    format!("http://127.0.0.1:3000{FETCH_PATH}").as_str()
                )
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(s.body.as_deref().unwrap()).unwrap(),
                serde_json::json!({"kind": "ping", "url": callback.stimulus.url})
            );
            assert_eq!(b.session, s.session);
            assert_eq!(request(RoundFlow::I1).session, s.session);
            assert_eq!(request(RoundFlow::I2).session, s.session);

            // Three fresh tokens of this round, one per purpose.
            assert_eq!(
                [&callback.probe, &callback.baseline, &callback.stimulus]
                    .map(|callback| (callback.minted.round, callback.minted.purpose)),
                [
                    (round.number, Purpose::Probe),
                    (round.number, Purpose::Baseline),
                    (round.number, Purpose::Stimulus),
                ]
            );
            assert_eq!(
                callback.window_ms,
                crate::verification::ssrf_callback::registry::WINDOW_MS
            );
            // The excluded set: K's source and the operator's list.
            assert_eq!(
                callback.excluded,
                vec![
                    WORKER_EGRESS.parse::<IpAddr>().unwrap(),
                    VERIFIER_EGRESS
                        .parse::<std::net::SocketAddr>()
                        .unwrap()
                        .ip(),
                ]
            );
            // Tk from the verifier, Ts from the target, each retained byte
            // for byte under its own key.
            assert_eq!(callback.interactions.len(), 2);
            for (interaction, key) in callback.interactions.iter().zip(&callback.interaction_keys) {
                assert!(key.starts_with(&format!("round.{}.interaction.", round.number)));
                let attached = outbound
                    .io
                    .attached
                    .iter()
                    .find(|(attached, _)| attached == key)
                    .map(|(_, bytes)| bytes)
                    .unwrap();
                assert_eq!(Sha256Digest::of(attached), interaction.raw_sha256);
                assert_eq!(
                    interaction.original.as_ref().unwrap().digest,
                    interaction.raw_sha256
                );
            }

            let observations = callback_observations(&outbound.run.id, round).unwrap();
            assert_eq!(
                observations
                    .flows
                    .iter()
                    .map(|flow| flow.flow)
                    .collect::<Vec<_>>(),
                crate::verification::ssrf_callback::CallbackFlowId::REQUIRED.to_vec()
            );
            let evaluation = crate::verification::ssrf_callback::evaluate(&observations);
            assert_eq!(
                evaluation.result,
                crate::verification::Verdict::True,
                "{evaluation:?}"
            );
            assert_eq!(evaluation.supporting.len(), 1);
        }
        // Each round's poll saw only its own window's interactions.
        assert_eq!(outbound.state.interaction_keys.len(), 4);
    }

    #[test]
    fn an_outbound_fetch_round_whose_target_only_echoes_the_url_is_false() {
        let mut outbound = outbound_rounds(1, false, true);
        let rounds = seal_outbound(&mut outbound);
        let callback = rounds[0].callback.as_ref().unwrap();
        // Only the verifier's own request reached the collector.
        assert_eq!(callback.interactions.len(), 1);
        assert_eq!(
            callback.interactions[0].token.as_ref(),
            Some(&callback.probe.minted.token)
        );
        let s = rounds[0]
            .flows
            .iter()
            .find(|flow| flow.contract == RoundFlow::S)
            .unwrap();
        assert!(
            s.response_body
                .windows(callback.stimulus.url.len())
                .any(|window| window == callback.stimulus.url.as_bytes()),
            "the target echoes the stimulus URL"
        );
        let observations = callback_observations(&outbound.run.id, &rounds[0]).unwrap();
        let evaluation = crate::verification::ssrf_callback::evaluate(&observations);
        assert_eq!(
            evaluation.result,
            crate::verification::Verdict::False,
            "{evaluation:?}"
        );
    }

    #[test]
    fn an_outbound_fetch_run_without_a_collector_sends_nothing() {
        let outbound = outbound_rounds(1, true, false);
        assert!(matches!(
            outbound.rounds,
            Err(RoundError::CollectorUnavailable)
        ));
        assert_eq!(
            RoundError::CollectorUnavailable.code(),
            ErrorCode::CapabilityUnavailable
        );
        assert!(outbound.io.requests.is_empty());
        assert_eq!(outbound.io.floor_calls, 0);
        assert!(
            outbound
                .store
                .recover_run(&outbound.run.id)
                .unwrap()
                .steps
                .is_empty()
        );
    }

    #[test]
    fn step_numbers_follow_each_recipe_and_keep_the_twelve_slot_rounds() {
        use crate::operations::Recipe::{ObjectRead, OutboundFetch, StateChange};
        for (recipe, order) in [
            (ObjectRead, RoundFlow::REQUIRED.as_slice()),
            (StateChange, RoundFlow::STATE_CHANGE.as_slice()),
            (OutboundFetch, RoundFlow::OUTBOUND_FETCH.as_slice()),
        ] {
            assert_eq!(RoundFlow::order(recipe), order);
            let stride = order.len() as u64;
            for round in [1_u64, 2, 7] {
                for (index, flow) in order.iter().enumerate() {
                    assert_eq!(
                        flow.step_number(recipe, round),
                        Some((round - 1) * stride + index as u64 + 1),
                        "{recipe:?} {flow:?} round {round}"
                    );
                    assert_eq!(RoundFlow::named(flow.as_str()), Some(*flow));
                    assert!(flow.numbered(round, (round - 1) * stride + index as u64 + 1));
                }
            }
            assert_eq!(RoundFlow::I1.step_number(recipe, 0), None);
        }
        // The twelve-slot numbering stored runs carry, written out.
        let twelve = [
            ("I1", 1),
            ("I2", 2),
            ("P", 3),
            ("P2", 4),
            ("W2", 4),
            ("F0", 5),
            ("R2", 5),
            ("F1", 6),
            ("W1", 6),
            ("F2", 7),
            ("R1", 7),
            ("F3", 8),
            ("W3", 8),
            ("F4", 9),
            ("R3", 9),
            ("I3", 10),
            ("I4", 11),
            ("C", 12),
        ];
        for (name, number) in twelve {
            let flow = RoundFlow::named(name).unwrap();
            assert_eq!(flow.step_number(ObjectRead, 1), Some(number), "{name}");
            assert_eq!(flow.step_number(StateChange, 1), Some(number), "{name}");
            assert_eq!(flow.step_number(ObjectRead, 3), Some(24 + number), "{name}");
        }
        // The outbound-fetch round's own six.
        for (name, number) in [("I1", 1), ("K", 2), ("B", 3), ("S", 4), ("I2", 5), ("C", 6)] {
            let flow = RoundFlow::named(name).unwrap();
            assert_eq!(flow.step_number(OutboundFetch, 1), Some(number), "{name}");
            assert_eq!(
                flow.step_number(OutboundFetch, 2),
                Some(6 + number),
                "{name}"
            );
        }
        // A flow a recipe's round does not have has no number in it.
        for flow in [RoundFlow::K, RoundFlow::B, RoundFlow::S] {
            assert_eq!(flow.step_number(ObjectRead, 1), None);
            assert_eq!(flow.step_number(StateChange, 1), None);
            assert!(!flow.numbered(1, 14));
        }
        assert_eq!(RoundFlow::P.step_number(OutboundFetch, 1), None);
        assert_eq!(RoundFlow::I3.step_number(OutboundFetch, 1), None);
    }

    #[test]
    fn an_outbound_fetch_registration_holds_its_route_and_no_property() {
        let (manifest, experiment) = outbound_fixture();
        let operations = RegisteredOperations::resolve(&experiment, &manifest).unwrap();
        let outbound = operations.outbound().unwrap();
        assert_eq!(outbound.fetch.path, FETCH_PATH);
        assert_eq!(
            outbound.fetch_operation.as_str(),
            "operation.webhook-test.fetch"
        );
        assert!(operations.property().is_err());
        assert!(matches!(
            &operations.part,
            crate::operations::OperationsPart::Outbound(_)
        ));
        assert_eq!(
            operations
                .dispatches()
                .iter()
                .map(|spec| (spec.flow, spec.actions))
                .collect::<Vec<_>>(),
            [("I1", 1), ("K", 1), ("B", 1), ("S", 1), ("I2", 1), ("C", 0)]
        );
        // The actor sends I1, B, S and I2; K goes out anonymously.
        assert_eq!(
            operations.session(crate::operations::DispatchPrincipal::Actor),
            Some(&outbound.actor_session)
        );
        assert_eq!(
            operations.session(crate::operations::DispatchPrincipal::Owner),
            None
        );
        // Three authenticated reservations each for I1, B, S and I2, one for K.
        assert_eq!(operations.request_bound(2), Some((13, 26)));
        // Admission dry-runs the fetch route's own macro as the actor, since
        // nothing is planted (bn-ueo7).
        let plan = crate::preflight::registered_execution_plan(&experiment, &manifest, 2).unwrap();
        assert_eq!(plan.macro_name.as_str(), "fetch-webhook-test");
        assert_eq!(plan.macro_session, outbound.actor_session);
        assert_eq!(plan.expected_macro_requests, 1);
        assert_eq!(plan.delete_key, None);
        assert_eq!((plan.requests_per_round, plan.required_requests), (13, 26));
        assert_eq!(
            plan.dispatches
                .iter()
                .map(|dispatch| (dispatch.flow, dispatch.principal))
                .collect::<Vec<_>>(),
            [
                ("I1", crate::preflight::PlannedPrincipal::Actor),
                ("K", crate::preflight::PlannedPrincipal::Anonymous),
                ("B", crate::preflight::PlannedPrincipal::Actor),
                ("S", crate::preflight::PlannedPrincipal::Actor),
                ("I2", crate::preflight::PlannedPrincipal::Actor),
                ("C", crate::preflight::PlannedPrincipal::Actor),
            ]
        );
        // A fetch binding the engagement no longer declares is refused.
        let mut changed = experiment.clone();
        changed.fetch.as_mut().unwrap().digest = Sha256Digest::of(b"another declaration");
        assert!(matches!(
            RegisteredOperations::resolve(&changed, &manifest),
            Err(RegistryError::EngagementMismatch)
        ));
        // Only a property recipe reads routes: none untested, no alternate.
        assert!(crate::operations::untested_read_routes(&experiment, &manifest).is_empty());
        assert_eq!(
            alternate_read_routes(&experiment, &manifest),
            Err(ErrorCode::OracleUnavailable)
        );
    }

    #[test]
    fn a_fetch_route_carries_its_url_in_a_json_or_form_body_or_its_query() {
        let origin = TargetOrigin::parse("https://target.example").unwrap();
        let session: SessionName = "fixture_bob".parse().unwrap();
        let fetch = |body: &str, method: &str, path: &str| {
            let decl: operator_registry::FetchDecl = toml::from_str(&format!(
                "method = \"{method}\"\npath = \"{path}\"\nbody = \"{body}\"\nurl_field = \"target\"\nbenign = \"https://scourge-baseline.invalid/\"\nextra = {{ kind = \"ping\" }}\n"
            ))
            .unwrap();
            operator_registry::OperatorRegistry::from_decls(None, BTreeMap::new())
                .unwrap()
                .with_fetches([("hook".to_owned(), decl)].into())
                .unwrap()
                .fetches["hook"]
                .clone()
        };
        let callback = "http://collector.example/t/abc";

        let form = fetch_action(
            &origin,
            &fetch("form", "PUT", "/hooks"),
            session.clone(),
            callback,
            None,
        )
        .unwrap();
        assert_eq!(
            (form.method, form.url.as_str()),
            (Method::Put, "https://target.example/hooks")
        );
        assert_eq!(
            form.body(),
            Some("kind=ping&target=http%3A%2F%2Fcollector.example%2Ft%2Fabc")
        );
        assert!(
            form.headers
                .contains(&"Content-Type: application/x-www-form-urlencoded".to_owned())
        );

        // A query fetch sends no body; the baseline's parameter joins the
        // route's own query.
        let query = fetch_action(
            &origin,
            &fetch("query", "GET", "/preview?mode=1"),
            session,
            "https://scourge-baseline.invalid/",
            Some(callback),
        )
        .unwrap();
        assert_eq!(query.method, Method::Get);
        assert_eq!(query.body(), None);
        assert_eq!(
            query.url,
            "https://target.example/preview?mode=1&kind=ping&scourge_baseline=http%3A%2F%2Fcollector.example%2Ft%2Fabc&target=https%3A%2F%2Fscourge-baseline.invalid%2F"
        );
    }

    #[test]
    fn an_outbound_fetch_retest_is_refused_as_oracle_unavailable() {
        assert_eq!(
            RoundError::RetestUnsupported.code(),
            ErrorCode::OracleUnavailable
        );
        assert_eq!(
            RoundError::Collector(crate::collector::CollectorError::Unreachable).cause(),
            "Collector.Unreachable"
        );
    }
}
