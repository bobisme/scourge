//! `scourge.bundle-manifest.v2` (and the v1 it extends): the manifest a
//! reproduction bundle carries.
//!
//! [`docs/bundle-manifest.md`](../../../../docs/bundle-manifest.md) is the
//! normative description. Every struct rejects unknown fields so a recipient
//! reads the same shape the producer wrote. The fields v2 adds are absent
//! from a v1 manifest and required in a v2 one; `check::read_manifest`
//! enforces which.

use serde::{Deserialize, Serialize};

use crate::{
    canonical::Sha256Digest,
    domain::LeadEvent,
    engagement::{GroupRef, Label, SessionRef},
    ids::{LeadId, RunId, VerificationId, WireText},
    template::SlotName,
    wire::{
        AccountingV1, Applicability, Artifact, Checkpoint, Cleanup, Custody, Effect, Enforcement,
        EnvironmentKind, Exposure, Flow, Identity, Instrument, OracleResult, PolicyRule,
        PolicySource, Profile, Property, ReasonCode, RecordKind, Reproduction, RoundPhase, Slot,
        Target, TargetIsolation, Verifier, VersionedDigest, VersionedId, Window,
    },
};

/// The schema an export writes. A change to any field below is a new version.
pub const SCHEMA: &str = "scourge.bundle-manifest.v2";
/// The first schema, still read by `bundle check`.
pub const SCHEMA_V1: &str = "scourge.bundle-manifest.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Schema {
    #[serde(rename = "scourge.bundle-manifest.v1")]
    BundleManifestV1,
    #[serde(rename = "scourge.bundle-manifest.v2")]
    BundleManifestV2,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema: Schema,
    pub producer: Producer,
    pub investigation: InvestigationVersion,
    pub snapshot: Snapshot,
    pub audience: Audience,
    pub redaction: RedactionPolicy,
    /// Every file the bundle promises, one entry per exported artifact.
    pub files: Vec<FileEntry>,
    /// Every cited artifact that is not exported as its original bytes.
    pub omissions: Vec<Omission>,
    /// Sections 1 to 8 of plan §10.1 for each selected finding.
    pub findings: Vec<FindingSections>,
    /// Section 9 of plan §10.1.
    pub checking: Checking,
    /// v2: the report views under `report/`, so `bundle check` vouches for
    /// their bytes. Absent in v1, where nothing under `report/` is vouched for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub views: Option<Vec<ViewEntry>>,
}

/// v2: one report view beside the manifest, `report/<file name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewEntry {
    pub path: String,
    pub digest: Sha256Digest,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub name: String,
    pub version: String,
}

/// The evidence store the bundle was read from, and the interface used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigationVersion {
    pub version: String,
    pub source_commit: String,
    pub binary_sha256: Sha256Digest,
    /// The shipped read interface. Bundles never use an export operation.
    pub read_interface: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub coordination_revision: u64,
    pub chain: Checkpoint,
    /// Investigation's own checkpoint, copied as it reported it.
    pub evidence: serde_json::Value,
    pub registry_version: Sha256Digest,
    pub freshness: Freshness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Current,
    Historical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Internal,
    ThirdParty,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionPolicy {
    /// Transformation version recorded on every redacted derivative.
    pub version: String,
    /// v1: the one placeholder. v2: the placeholder pattern,
    /// `[REDACTED:<tag>]`.
    pub placeholder: String,
    /// Spellings of each declared secret that are replaced.
    pub forms: Vec<String>,
    /// v2: the substitution set. One tag per declared secret, never its
    /// value or length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub substitutions: Option<Vec<Substitution>>,
}

/// v2: one declared secret's tag and the placeholder that replaced each of
/// its spellings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Substitution {
    pub tag: String,
    pub placeholder: String,
}

/// v2: how often one tag's placeholder occurs in a file redacted in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replaced {
    pub tag: String,
    pub count: u64,
}

/// One promised file. `path` is `files/sha256/<digest>`, so the path, the
/// digest and the bytes check one another without reading anything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub digest: Sha256Digest,
    pub size_bytes: u64,
    /// The evidence-store artifact whose exact bytes this file holds.
    pub artifact: Artifact,
    pub form: Form,
    pub channels: Vec<Channel>,
    /// Present exactly when `form` is `redacted` or `redacted_in_place`.
    pub derived_from: Option<Derivation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    Original,
    /// A derivative that stands in for nothing: its original is declared
    /// omitted with reason `redacted`.
    Redacted,
    /// v2: the original with each declared secret replaced by its tagged
    /// placeholder and no other byte changed, cited in the original's place
    /// by `flow` and `identity_probe` only. The producer re-evaluated the
    /// record over it before export and it agreed.
    RedactedInPlace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Derivation {
    pub original: Artifact,
    pub transformation: String,
    pub version: String,
    /// v2, present exactly for `redacted_in_place`: each tag whose
    /// placeholder occurs in the file and how often.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub substitutions: Option<Vec<Replaced>>,
}

/// A class of evidence a record cites, named by where the record cites it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// The verification record itself.
    VerificationRecord,
    /// The frozen experiment the record names by digest.
    Experiment,
    /// `rounds[].flows[].original`.
    Flow,
    /// `rounds[].identities[].original`.
    IdentityProbe,
    /// `target.tls_identity`.
    TargetIdentity,
    /// `edit_surface_start[]` and `edit_surface_end[]`.
    EditSurface,
    /// Artifacts cited inside `accounting`.
    Accounting,
}

impl Channel {
    pub const ALL: [Self; 7] = [
        Self::VerificationRecord,
        Self::Experiment,
        Self::Flow,
        Self::IdentityProbe,
        Self::TargetIdentity,
        Self::EditSurface,
        Self::Accounting,
    ];

    /// The proof obligations (plan §5.4) a recipient cannot re-check from
    /// original bytes when this channel is omitted.
    pub fn obligations(self) -> &'static [Obligation] {
        use Obligation::*;
        match self {
            Self::VerificationRecord => &[
                Claim,
                Target,
                Capability,
                Policy,
                Setup,
                Observation,
                Causality,
                Oracle,
                Reproduction,
                Freshness,
                Disclosure,
            ],
            Self::Experiment => &[Claim, Setup, Causality, Oracle, Reproduction],
            Self::Flow => &[Observation, Causality, Oracle, Reproduction],
            Self::IdentityProbe => &[Capability, Oracle],
            Self::TargetIdentity => &[Target],
            Self::EditSurface | Self::Accounting => &[Disclosure],
        }
    }
}

/// Plan §5.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Obligation {
    Claim,
    Target,
    Capability,
    Policy,
    Setup,
    Observation,
    Causality,
    Oracle,
    Reproduction,
    Freshness,
    Disclosure,
}

/// A declared omission. It names the channel, the cited artifacts and the
/// obligations affected, never the omitted content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Omission {
    pub channel: Channel,
    pub reason: OmissionReason,
    pub artifacts: Vec<Artifact>,
    pub obligations: Vec<Obligation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OmissionReason {
    /// The exporter excluded the whole channel.
    Excluded,
    /// The original held a declared secret; only a redacted derivative ships.
    Redacted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSections {
    pub lead_id: LeadId,
    pub status: StatusAtSnapshot,
    /// The lead's records in chain order. Each appears in every section below.
    pub records: Vec<VerificationId>,
    pub claim: ClaimSection,
    pub versions: Vec<VersionsSection>,
    pub target: Vec<TargetSection>,
    pub principals: PrincipalsSection,
    pub experiment: Vec<ExperimentSection>,
    pub custody: Vec<CustodySection>,
    pub oracle: Vec<OracleSection>,
    pub challenges: ChallengesSection,
}

/// The status computed at the named snapshot for the bundle's audience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusAtSnapshot {
    pub status: Status,
    pub lead_state: Option<LeadState>,
    pub last_outcome: Option<LastOutcome>,
    pub applicability: Applicability,
    pub status_record: Option<VerificationId>,
    pub deciding_record: Option<VerificationId>,
    pub qualified: bool,
    pub policy_source: Option<PolicySource>,
    /// v2: the strongest caveat on the finding, as the report of the same
    /// snapshot states it (applicability included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caveat: Option<Caveat>,
}

/// v2: the one limit that most restricts what a reader may conclude.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caveat {
    pub code: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    IntegrityFailure,
    Lead,
    Refuted,
    NeedsReview,
    Disputed,
    Conditional,
    Verified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeadState {
    Open,
    Withdrawn,
    Duplicate,
    Deferred,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastOutcome {
    None,
    False,
    Invalid,
}

/// Section 1: the bounded claim, property, observed consequence and what was
/// not tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimSection {
    /// As the latest record states it; absent for a lead with no record.
    pub property: Option<Property>,
    pub template: Option<VersionedId>,
    pub observed: Vec<ObservedConsequence>,
    /// The oracle's published known misses, as each record states them.
    pub not_tested: Vec<WireText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedConsequence {
    pub record_id: VerificationId,
    pub kind: RecordKind,
    pub result: OracleResult,
    pub exposure: Option<Exposure>,
    pub fields_crossed: Vec<WireText>,
}

/// Section 2: profile, template, oracle and experiment versions and digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionsSection {
    pub record_id: VerificationId,
    pub profile: Profile,
    pub template: VersionedId,
    pub oracle: VersionedDigest,
    pub experiment_digest: Sha256Digest,
    pub verifier: Verifier,
    pub instrument: Instrument,
    /// The pinned operator registry digest, present only for a record
    /// verified through operator-declared entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_registry_digest: Option<Sha256Digest>,
}

/// Section 3: target identity and strength, environment kind, observation window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSection {
    pub record_id: VerificationId,
    pub target: Target,
    pub environment_kind: EnvironmentKind,
    pub window: Window,
}

/// Section 4: principals and roles, credential references (never values), the
/// policy rule and its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalsSection {
    pub principals: Vec<PrincipalRole>,
    pub policy_rules: Vec<RecordPolicy>,
    pub policy_source: Option<PolicySource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRole {
    pub record_id: VerificationId,
    pub role: SlotName,
    pub principal: Label,
    /// The instrument's session name: a credential reference, not a value.
    pub session: SessionRef,
    pub verifier_session: Option<SessionRef>,
    pub groups: Option<Vec<GroupRef>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordPolicy {
    pub record_id: VerificationId,
    pub policy_rule: Option<PolicyRule>,
}

/// Section 5: the experiment and its bindings, every flow with digest and
/// selector, per-flow completeness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentSection {
    pub record_id: VerificationId,
    pub run_id: RunId,
    pub experiment: Artifact,
    pub slots: Vec<Slot>,
    pub rounds: Vec<RoundFlows>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundFlows {
    pub number: u64,
    pub phase: RoundPhase,
    pub flows: Vec<Flow>,
    pub identities: Vec<Identity>,
}

/// Section 6: custody tier, target isolation, enforcement, accounting evidence,
/// with their stated limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodySection {
    pub record_id: VerificationId,
    /// The tier the record was acquired in. Export never changes it.
    pub custody: Custody,
    /// Whether this record may decide a result for the bundle's audience.
    pub qualifies_for_audience: bool,
    pub target_isolation: TargetIsolation,
    pub enforcement: Enforcement,
    pub destination_time_enforced: bool,
    pub request_ceiling_enforced: bool,
    pub accounting: AccountingV1,
    pub edit_surface_start: Vec<Artifact>,
    pub edit_surface_end: Vec<Artifact>,
    pub limits: Vec<String>,
}

/// Section 7: oracle result per round, reason codes, known misses that apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleSection {
    pub record_id: VerificationId,
    pub result: OracleResult,
    pub reproduction: Reproduction,
    pub rounds: Vec<RoundResult>,
    pub known_misses: Vec<WireText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundResult {
    pub number: u64,
    pub phase: RoundPhase,
    pub result: OracleResult,
    pub exposure: Option<Exposure>,
    pub after_owner_read: bool,
    pub reason_codes: Vec<ReasonCode>,
}

/// Section 8: objections, cleanup outcome, unknown effects, and what would
/// invalidate the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengesSection {
    /// Every attributed lead event at the snapshot, objections included.
    pub lead_events: Vec<LeadEvent>,
    pub effects: Vec<RecordEffects>,
    pub invalidated_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordEffects {
    pub record_id: VerificationId,
    pub effects: Effect,
    pub cleanup: Cleanup,
}

/// Section 9: the chain checkpoint, schemas and offline checking instructions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checking {
    pub checkpoint: Checkpoint,
    pub schemas: Vec<String>,
    pub layout: String,
    pub instructions: Vec<String>,
}
