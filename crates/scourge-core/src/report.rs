//! The review report: Markdown and strict JSON views of one named snapshot
//! (plan §10.3).
//!
//! Both views are rendered from one [`ReportV1`], which is built from one
//! [`CoherentSelection`]: every lead of the engagement read for one audience
//! at one named snapshot through the shared status function. The report
//! recomputes nothing of its own. Each linked record is re-evaluated from its
//! retained originals when the selection is read (INV-04), and a record that
//! fails that re-evaluation is shown as an integrity failure, never with its
//! stored verdict.
//!
//! A report carries no free text from a lead, an objection, an instrument or
//! evidence bytes: lead text, actors, reasons, slot values and instrument
//! confidence are withheld, and records and originals are named by ID and
//! digest (INV-23). An instrument's conclusion appears only as a lead with its
//! origin (INV-48).

use std::fmt::Write as _;

mod coverage;
mod kinds;

pub use coverage::{
    CoverageCell, CoverageGap, CoverageUnmapped, ReportCoverage, SURFACE_NOT_READ,
    coverage_findings, coverage_inputs, derive_coverage,
};

pub use kinds::{
    BRIEF_FINDINGS, BRIEF_RECORDS, BriefFailure, FailureBrief, REPRODUCTION_SCHEMA,
    REPRODUCTION_SCHEMA_V1, ReproductionFinding, ReproductionV1, SUMMARY_SCHEMA, SummaryRow,
    SummaryV1, View, attach_held_objects, failure_brief, reproduction, summary,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    bundle::{self, manifest},
    canonical::{self, JsonError, Sha256Digest},
    domain::LeadOrigin,
    ids::{EngagementId, LeadId, RunId, VerificationId, WireText},
    verification::{
        coherent_read::{CoherentSelection, Freshness, RecordStanding, SelectedRead},
        status::{self, Audience, LeadState, ObjectionState, Status},
    },
    wire::{
        self, Applicability, Artifact, Checkpoint, Cleanup, Custody, Effect, Enforcement, Exposure,
        FunctionalResult, OracleResult, PolicySource, Profile, Property, PropertyResult,
        RecordKind, Reproduction, RetestMode, TargetIsolation, Timestamp, VersionedDigest,
        VersionedId,
    },
};

/// Schema name of the review kind's strict JSON view. v2 adds the
/// `coverage` section (bn-242l); a v1 view still decodes.
pub const SCHEMA: &str = "scourge.report.v2";
/// The review view before `coverage`.
pub const SCHEMA_V1: &str = "scourge.report.v1";

/// The report kinds (§8.3). Every kind is a view of the same named snapshot:
/// `review` is the full report, `reproduction` the §10.1 reproduction view of
/// each finding with linked records, and `summary` a short status table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Review,
    Reproduction,
    Summary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selection {
    /// Every lead recorded in the engagement at the snapshot.
    AllLeads,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    Passed,
    Failed,
}

/// The snapshot a report names (§10.3). `id` is the SHA-256 of the canonical
/// JSON of every field except `id`, `kind` and `freshness`: the same stores,
/// registry, audience and selection always name the same snapshot, and every
/// kind of report read from them names it alike. `kind` says which view of
/// the snapshot this is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSnapshot {
    pub id: Sha256Digest,
    pub kind: Kind,
    pub engagement: EngagementId,
    pub engagement_revision: Option<u64>,
    pub selection: Selection,
    pub audience: manifest::Audience,
    pub coordination_revision: u64,
    pub chain: Checkpoint,
    /// Investigation's own checkpoint, copied as it reported it.
    pub evidence: Value,
    pub registry_version: Sha256Digest,
    pub freshness: manifest::Freshness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionName {
    /// Verified findings whose applicability is not a fix.
    VerifiedOpen,
    /// Verified findings that a retest found fixed within its tested scope.
    VerifiedFixedWithinTestedScope,
    /// Findings with a true record that are disputed or refuted.
    DisputedOrRefuted,
    Conditional,
    NeedsReview,
    /// A true record exists, and none qualifies for this audience.
    NotQualifiedForAudience,
    IntegrityFailure,
    /// Open and blocked leads, with their last outcome.
    Leads,
    /// Withdrawn, duplicate and deferred leads.
    ClosedLeads,
}

impl SectionName {
    const ORDER: [Self; 9] = [
        Self::VerifiedOpen,
        Self::VerifiedFixedWithinTestedScope,
        Self::DisputedOrRefuted,
        Self::Conditional,
        Self::NeedsReview,
        Self::NotQualifiedForAudience,
        Self::IntegrityFailure,
        Self::Leads,
        Self::ClosedLeads,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::VerifiedOpen => "Verified findings",
            Self::VerifiedFixedWithinTestedScope => "Verified findings fixed within tested scope",
            Self::DisputedOrRefuted => "Disputed or refuted findings",
            Self::Conditional => "Conditional findings",
            Self::NeedsReview => "Findings that need review",
            Self::NotQualifiedForAudience => "Findings not qualified for this audience",
            Self::IntegrityFailure => "Integrity failures",
            Self::Leads => "Leads",
            Self::ClosedLeads => "Withdrawn, duplicate and deferred leads",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    pub name: SectionName,
    pub count: usize,
    pub findings: Vec<ReportFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Caveat {
    pub code: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportObjection {
    pub number: usize,
    /// `unresolved`, `resolved` or `withdrawn`. Actor and reason are withheld.
    pub state: String,
    pub chain_sequence: u64,
    pub resolved_by: Option<VerificationId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordRole {
    StatusAndDeciding,
    Status,
    Deciding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reevaluation {
    Agrees,
    Stale,
    IntegrityFailure,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRetest {
    pub baseline_record: VerificationId,
    pub mode: RetestMode,
    pub property_result: PropertyResult,
    pub functional_result: FunctionalResult,
}

/// What a record observed. Present only when its originals re-evaluate to
/// it: a record that fails re-evaluation is never shown with its stored
/// verdict (F-23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    pub result: OracleResult,
    pub exposure: Option<Exposure>,
    pub reproduction: Reproduction,
    pub true_rounds: u64,
    pub rounds: u64,
    pub retest: Option<ReportRetest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportTarget {
    pub origin: WireText,
    pub deployment_marker: Option<WireText>,
}

/// Where the record and its originals are, by ID and digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReferences {
    pub record: Artifact,
    pub originals: Vec<Artifact>,
    /// A run published as linked records (record-round-limit.md): every
    /// part's record artifact in chain order, the last being `record`.
    /// Absent for a run of one record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Artifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRecord {
    pub record_id: VerificationId,
    pub sequence: u64,
    pub kind: RecordKind,
    pub run_id: RunId,
    pub role: Option<RecordRole>,
    pub reevaluation: Reevaluation,
    pub observed: Option<Observed>,
    pub profile: Profile,
    pub oracle: VersionedDigest,
    pub custody: Custody,
    pub qualifies_for_audience: bool,
    pub target_isolation: TargetIsolation,
    pub enforcement: Enforcement,
    pub target: ReportTarget,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub effects: Effect,
    pub cleanup: Cleanup,
    pub evidence: EvidenceReferences,
    /// The stated limits of this record's custody and target isolation.
    pub limits: Vec<String>,
    /// The oracle's known misses that apply: what was not tested.
    pub not_tested: Vec<WireText>,
}

/// What the finding claims: the property tested under its template, as the
/// latest record states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportClaim {
    pub property: Property,
    pub template: VersionedId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportFinding {
    pub lead_id: LeadId,
    pub origin: LeadOrigin,
    pub status: manifest::Status,
    pub lead_state: Option<manifest::LeadState>,
    pub last_outcome: Option<manifest::LastOutcome>,
    pub applicability: Applicability,
    pub qualified_for_audience: bool,
    pub status_record: Option<VerificationId>,
    pub deciding_record: Option<VerificationId>,
    pub policy_source: Option<PolicySource>,
    /// The bounded claim; absent for a lead with no record.
    pub claim: Option<ReportClaim>,
    pub caveat: Caveat,
    pub objections: Vec<ReportObjection>,
    pub records: Vec<ReportRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRuns {
    pub unknown_effects: Vec<RunId>,
    pub owed_cleanup: Vec<RunId>,
    /// The runs in `unknown_effects` the operator disposed of (plan §7.5).
    /// They stay listed there: a disposition changes no effect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disposed: Vec<RunId>,
}

/// The strict JSON view. The Markdown view is rendered from this value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportV1 {
    pub schema: String,
    pub snapshot: ReportSnapshot,
    pub integrity: Integrity,
    pub sections: Vec<Section>,
    pub runs: ReportRuns,
    pub limits: Vec<String>,
    /// What was examined: every coverage cell with its state, the unknown
    /// denominators and what was never inventoried (bn-242l). Present in
    /// every v2 view; absent from a v1 view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<ReportCoverage>,
}

const NOT_SECURE: &str = "No verified finding is not a statement that the target is secure. A \
    negative or inconclusive run is bound to the conditions it tested, and this report is no \
    certificate (F-35).";
const NONE_VERIFIED: &str = "No finding is verified for this audience within the tested scope.";
const SCOPE: &str = "Findings cover only what leads name. The coverage section lists the \
    declared cells, examined or not; classes, routes and principals that the engagement does \
    not declare are outside this report.";
const WITHHELD: &str = "Lead text, objection actors and reasons, slot values, instrument \
    confidence and evidence bytes are withheld. Records and originals are named by ID and \
    digest.";
const INTERNAL: &str = "Written for the internal audience: every record qualifies, and each \
    record shows its custody tier.";
const THIRD_PARTY: &str = "Written for a third party: only a record acquired in isolated custody \
    presents a finding as verified or fixed. A record that does not qualify is shown beside the \
    result with its tier, and a finding whose deciding record does not qualify reads \
    unestablished (INV-47, INV-50).";
const HISTORICAL: &str = "Historical: the stores or the oracle registry moved after this snapshot \
    was collected. This is the last complete named snapshot, not the current state.";
const SHARED_CHAIN: &str = "Some records were acquired in shared custody. Their chain detects \
    accidents and casual edits and does not stop a determined same-account forger.";
const INSTRUMENT: &str = "What an instrument concludes is a lead here. An imported instrument \
    finding is listed as a lead whatever its own confidence or fixed state (INV-48).";

/// Build the report from one coherent selection and the coverage derived
/// from that selection's inputs ([`coverage_findings`]). Coverage is its own
/// section: it changes no finding, section or limit.
pub fn build(
    kind: Kind,
    audience: Audience,
    selection: &CoherentSelection,
    coverage: &crate::coverage::Coverage,
) -> Result<ReportV1, JsonError> {
    let snapshot = snapshot(kind, audience, selection)?;
    let mut sections: Vec<Section> = SectionName::ORDER
        .iter()
        .map(|name| Section {
            name: *name,
            count: 0,
            findings: Vec::new(),
        })
        .collect();
    let mut integrity = Integrity::Passed;
    let mut shared = false;
    for selected in &selection.leads {
        let finding = finding(selected, audience, selection.freshness);
        if finding.status == manifest::Status::IntegrityFailure
            || finding
                .records
                .iter()
                .any(|record| record.reevaluation == Reevaluation::IntegrityFailure)
        {
            integrity = Integrity::Failed;
        }
        shared |= finding
            .records
            .iter()
            .any(|record| record.custody == Custody::Shared);
        let name = section(&selected.read.computed);
        let section = sections
            .iter_mut()
            .find(|section| section.name == name)
            .expect("every section is listed");
        section.count += 1;
        section.findings.push(finding);
    }
    let verified = sections
        .iter()
        .filter(|section| {
            matches!(
                section.name,
                SectionName::VerifiedOpen | SectionName::VerifiedFixedWithinTestedScope
            )
        })
        .map(|section| section.count)
        .sum::<usize>();
    let mut limits = vec![NOT_SECURE.to_owned()];
    if verified == 0 {
        limits.push(NONE_VERIFIED.to_owned());
    }
    limits.push(SCOPE.to_owned());
    limits.push(
        match audience {
            Audience::Internal => INTERNAL,
            Audience::ThirdParty => THIRD_PARTY,
        }
        .to_owned(),
    );
    if selection.freshness == Freshness::Historical {
        limits.push(HISTORICAL.to_owned());
    }
    if shared {
        limits.push(SHARED_CHAIN.to_owned());
    }
    if selection
        .leads
        .iter()
        .any(|selected| selected.origin == LeadOrigin::Teapot)
    {
        limits.push(INSTRUMENT.to_owned());
    }
    limits.push(WITHHELD.to_owned());
    Ok(ReportV1 {
        schema: SCHEMA.to_owned(),
        snapshot,
        integrity,
        sections,
        runs: ReportRuns {
            unknown_effects: selection.attention.unknown_effects.clone(),
            owed_cleanup: selection.attention.owed_cleanup.clone(),
            disposed: selection.attention.disposed.clone(),
        },
        limits,
        coverage: Some(ReportCoverage::of(coverage)),
    })
}

fn snapshot(
    kind: Kind,
    audience: Audience,
    selection: &CoherentSelection,
) -> Result<ReportSnapshot, JsonError> {
    let name = &selection.name;
    let audience = match audience {
        Audience::Internal => manifest::Audience::Internal,
        Audience::ThirdParty => manifest::Audience::ThirdParty,
    };
    let mut snapshot = ReportSnapshot {
        id: Sha256Digest::of(b""),
        kind,
        engagement: name.chain.engagement.clone(),
        engagement_revision: selection.engagement_revision,
        selection: Selection::AllLeads,
        audience,
        coordination_revision: name.coordination_revision,
        chain: name.chain.clone(),
        evidence: name.evidence.clone(),
        registry_version: name.registry_version.clone(),
        freshness: match selection.freshness {
            Freshness::Current => manifest::Freshness::Current,
            Freshness::Historical => manifest::Freshness::Historical,
        },
    };
    snapshot.id = snapshot.named_id()?;
    Ok(snapshot)
}

impl ReportSnapshot {
    /// The ID these fields name: the SHA-256 of the canonical JSON of every
    /// field except `id`, `kind` and `freshness`. A reader recomputes it from
    /// any kind of report.
    pub fn named_id(&self) -> Result<Sha256Digest, JsonError> {
        let named = serde_json::json!({
            "engagement": self.engagement,
            "engagement_revision": self.engagement_revision,
            "selection": self.selection,
            "audience": self.audience,
            "coordination_revision": self.coordination_revision,
            "chain": self.chain,
            "evidence": self.evidence,
            "registry_version": self.registry_version,
        });
        Ok(Sha256Digest::of(&canonical::encode(&named, None)?))
    }
}

/// The §10.3 section a computed finding belongs in.
fn section(computed: &status::Computed) -> SectionName {
    if computed.status == Status::IntegrityFailure {
        return SectionName::IntegrityFailure;
    }
    if !computed.qualified {
        return SectionName::NotQualifiedForAudience;
    }
    match computed.status {
        Status::IntegrityFailure => SectionName::IntegrityFailure,
        Status::Verified
            if computed.applicability == status::Applicability::FixedWithinTestedScope =>
        {
            SectionName::VerifiedFixedWithinTestedScope
        }
        Status::Verified => SectionName::VerifiedOpen,
        Status::Disputed | Status::Refuted => SectionName::DisputedOrRefuted,
        Status::Conditional => SectionName::Conditional,
        Status::NeedsReview => SectionName::NeedsReview,
        Status::Lead {
            state: LeadState::Open | LeadState::Blocked,
            ..
        } => SectionName::Leads,
        Status::Lead { .. } => SectionName::ClosedLeads,
    }
}

fn finding(selected: &SelectedRead, audience: Audience, freshness: Freshness) -> ReportFinding {
    let read = &selected.read;
    let computed = &read.computed;
    let (status, lead_state, last_outcome) = bundle::status_labels(computed.status);
    let internal = audience == Audience::Internal;
    let records: Vec<ReportRecord> = selected
        .records
        .iter()
        .map(|linked| {
            let record = &linked.record;
            let role = match (
                computed.status_record.as_ref() == Some(&record.record_id),
                computed.deciding_record.as_ref() == Some(&record.record_id),
            ) {
                (true, true) => Some(RecordRole::StatusAndDeciding),
                (true, false) => Some(RecordRole::Status),
                (false, true) => Some(RecordRole::Deciding),
                (false, false) => None,
            };
            let reevaluation = match linked.standing {
                RecordStanding::Agrees => Reevaluation::Agrees,
                RecordStanding::Stale => Reevaluation::Stale,
                RecordStanding::IntegrityFailure => Reevaluation::IntegrityFailure,
            };
            let custody = bundle::custody_section(record, internal);
            ReportRecord {
                record_id: record.record_id.clone(),
                sequence: record.sequence,
                kind: record.kind,
                run_id: record.run_id.clone(),
                role,
                reevaluation,
                observed: (reevaluation == Reevaluation::Agrees).then(|| observed(record)),
                profile: record.profile,
                oracle: record.oracle.clone(),
                custody: record.custody,
                qualifies_for_audience: custody.qualifies_for_audience,
                target_isolation: record.target_isolation,
                enforcement: record.enforcement,
                target: ReportTarget {
                    origin: record.target.origin.clone(),
                    deployment_marker: record.target.deployment_marker.clone(),
                },
                started_at: record.started_at.clone(),
                finished_at: record.finished_at.clone(),
                effects: record.effects,
                cleanup: record.cleanup,
                evidence: EvidenceReferences {
                    record: linked.artifact.clone(),
                    originals: originals(record),
                    parts: linked.parts.clone(),
                },
                limits: custody.limits,
                not_tested: record.limitations.clone(),
            }
        })
        .collect();
    let objections = read
        .objections
        .iter()
        .map(|standing| ReportObjection {
            number: standing.number,
            state: match standing.state {
                ObjectionState::Unresolved => "unresolved",
                ObjectionState::Resolved => "resolved",
                ObjectionState::Withdrawn => "withdrawn",
            }
            .to_owned(),
            chain_sequence: standing.chain_sequence,
            resolved_by: standing.resolved_by.clone(),
        })
        .collect();
    let status_record = computed.status_record.as_ref().and_then(|id| {
        selected
            .records
            .iter()
            .find(|linked| &linked.record.record_id == id)
    });
    let caveat = caveat(
        computed,
        selected.origin,
        status_record.map(|linked| linked.record.custody),
        read.after_owner_read,
        freshness,
    );
    ReportFinding {
        lead_id: selected.lead.clone(),
        origin: selected.origin,
        status,
        lead_state,
        last_outcome,
        applicability: bundle::applicability(computed.applicability),
        qualified_for_audience: computed.qualified,
        status_record: computed.status_record.clone(),
        deciding_record: computed.deciding_record.clone(),
        policy_source: read
            .finding
            .as_ref()
            .and_then(|finding| finding.policy_source),
        claim: selected.records.last().map(|linked| ReportClaim {
            property: linked.record.property.clone(),
            template: linked.record.template.clone(),
        }),
        caveat,
        objections,
        records,
    }
}

fn observed(record: &wire::VerificationV1) -> Observed {
    Observed {
        result: record.result,
        exposure: record.exposure,
        reproduction: record.reproduction,
        true_rounds: record
            .rounds
            .iter()
            .filter(|round| round.result == OracleResult::True)
            .count() as u64,
        rounds: record.rounds.len() as u64,
        retest: record.retest.as_ref().map(|retest| ReportRetest {
            baseline_record: retest.baseline_record.clone(),
            mode: retest.mode,
            property_result: retest.property_result,
            functional_result: retest.functional_result,
        }),
    }
}

/// Every retained original flow the record cites, in round order.
fn originals(record: &wire::VerificationV1) -> Vec<Artifact> {
    let mut found: Vec<Artifact> = Vec::new();
    for round in &record.rounds {
        for original in round.flows.iter().filter_map(|flow| flow.original.as_ref()) {
            if !found.contains(original) {
                found.push(original.clone());
            }
        }
    }
    found
}

/// The one caveat that most limits what a reader may conclude from a
/// finding, strongest first.
pub(crate) fn caveat(
    computed: &status::Computed,
    origin: LeadOrigin,
    status_custody: Option<Custody>,
    after_owner_read: Option<bool>,
    freshness: Freshness,
) -> Caveat {
    use status::Applicability as A;
    let (code, text) = match computed.status {
        Status::IntegrityFailure => (
            "integrity_failure",
            "A record or an original it cites failed an integrity check at this snapshot. \
             Nothing about this finding is established.",
        ),
        _ if !computed.qualified => (
            "not_qualified_for_audience",
            "No record acquired in isolated custody supports this finding. It is not verified \
             for this audience; its records are shown with their tiers.",
        ),
        Status::Disputed => (
            "disputed",
            "An unresolved objection disputes this finding. It stays here with its record.",
        ),
        Status::Refuted => (
            "refuted",
            "An admitted policy rule allows the access the record observed. The record stays \
             shown.",
        ),
        Status::NeedsReview => (
            "needs_review",
            "The record is stale or its bindings changed since the run. It does not establish \
             the finding now.",
        ),
        Status::Lead { .. } if origin == LeadOrigin::Teapot => (
            "instrument_conclusion",
            "An instrument's conclusion is a lead here. Scourge has not verified it, whatever \
             the instrument reported.",
        ),
        Status::Lead { .. } => ("lead_only", "A lead is not a finding. No run verified it."),
        Status::Conditional => (
            "conditional",
            "Conditional, not a verified violation. Either no admitted policy rule covers this \
             finding's property and access, or the owner came from the lead. This is an evidence \
             gap, not a policy question to defer: request an admitted rule (engagement, operator \
             or scoped document) for the property and access this finding names; the rule's \
             readers or writers decide it. If the owner came from the lead, a run that \
             establishes the owner decides it. The finding re-evaluates with no new run.",
        ),
        _ if freshness == Freshness::Historical => (
            "historical",
            "This is the finding at an earlier named snapshot, not its current state.",
        ),
        _ if computed.applicability == A::Unestablished => (
            "applicability_unestablished",
            "Whether the violation still applies is not established at this snapshot.",
        ),
        _ if computed.applicability == A::FixedWithinTestedScope => (
            "fixed_within_tested_scope",
            "Fixed only within the tested scope: the retest's flows and fields on the deployment \
             it observed.",
        ),
        _ if computed.applicability == A::StillViolated => (
            "still_violated",
            "A retest after the verification still observed the violation.",
        ),
        _ if status_custody == Some(Custody::Shared) => (
            "shared_custody",
            "Acquired in shared custody: the chain detects accidents and casual edits, not a \
             determined same-account forger.",
        ),
        _ if after_owner_read == Some(true) => (
            "after_owner_read",
            "The exposure was observed only after the owner had read the object, so a shared \
             cache may explain it.",
        ),
        _ => (
            "as_observed",
            "Observed on the recorded target deployment. It is not a statement about later \
             deployments.",
        ),
    };
    Caveat {
        code: code.to_owned(),
        text: text.to_owned(),
    }
}

/// The strict JSON view: canonical JSON of the report.
pub fn render_json(report: &ReportV1) -> Result<Vec<u8>, JsonError> {
    let value = serde_json::to_value(report).map_err(|_| JsonError::Serialize)?;
    canonical::encode(&value, None)
}

/// A typed value as its wire spelling.
fn label(value: &impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(text)) => text,
        Ok(Value::Null) => "none".to_owned(),
        Ok(other) => other.to_string(),
        Err(_) => "unrepresentable".to_owned(),
    }
}

/// Text in an inline code span, with nothing that could close it or a table.
fn code(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|ch| match ch {
            '`' | '|' => '\'',
            ch if ch.is_control() => ' ',
            ch => ch,
        })
        .collect();
    format!("`{clean}`")
}

fn artifact(artifact: &Artifact) -> String {
    code(&format!(
        "{} {}",
        artifact.artifact_id.as_str(),
        artifact.digest.as_str()
    ))
}

/// The Markdown view, rendered from the same value as the JSON view.
pub fn render_markdown(report: &ReportV1) -> String {
    let mut out = String::new();
    write_header(&mut out, &report.snapshot, &report.schema, report.integrity);
    write_limits(&mut out, &report.limits);

    for section in &report.sections {
        let _ = writeln!(out, "## {} ({})\n", section.name.title(), section.count);
        if section.findings.is_empty() {
            let _ = writeln!(out, "None.\n");
            continue;
        }
        for finding in &section.findings {
            write_finding(&mut out, finding);
        }
    }

    let _ = writeln!(
        out,
        "## Runs with unknown effects ({})\n",
        report.runs.unknown_effects.len()
    );
    write_unknown_runs(
        &mut out,
        &report.runs.unknown_effects,
        &report.runs.disposed,
    );
    let _ = writeln!(
        out,
        "## Runs with owed cleanup ({})\n",
        report.runs.owed_cleanup.len()
    );
    write_runs(&mut out, &report.runs.owed_cleanup);
    if let Some(coverage) = &report.coverage {
        coverage::write_coverage(&mut out, coverage);
    }
    out
}

/// The snapshot block every kind opens with.
fn write_header(out: &mut String, snapshot: &ReportSnapshot, schema: &str, integrity: Integrity) {
    let _ = writeln!(out, "# Scourge {} report\n", label(&snapshot.kind));
    let _ = writeln!(
        out,
        "Snapshot {} ({})\n",
        code(snapshot.id.as_str()),
        label(&snapshot.freshness)
    );
    let _ = writeln!(out, "- Schema: {}", code(schema));
    let _ = writeln!(
        out,
        "- Engagement: {}, revision {}",
        code(snapshot.engagement.as_str()),
        snapshot
            .engagement_revision
            .map_or_else(|| "none".to_owned(), |revision| revision.to_string())
    );
    let _ = writeln!(out, "- Audience: {}", label(&snapshot.audience));
    let _ = writeln!(out, "- Selection: {}", label(&snapshot.selection));
    let _ = writeln!(
        out,
        "- Coordination revision: {}",
        snapshot.coordination_revision
    );
    let _ = writeln!(
        out,
        "- Chain checkpoint: {} sequence {} head {}",
        code(snapshot.chain.engagement.as_str()),
        snapshot.chain.sequence,
        snapshot
            .chain
            .record_digest
            .as_ref()
            .map_or_else(|| "none".to_owned(), |digest| code(digest.as_str()))
    );
    let _ = writeln!(
        out,
        "- Evidence checkpoint: {}",
        code(&canonical::encode(&snapshot.evidence, None).map_or_else(
            |_| "unrepresentable".to_owned(),
            |bytes| String::from_utf8_lossy(&bytes).into_owned()
        ))
    );
    let _ = writeln!(
        out,
        "- Oracle registry: {}",
        code(snapshot.registry_version.as_str())
    );
    let _ = writeln!(out, "- Integrity: {}\n", label(&integrity));
}

fn write_limits(out: &mut String, limits: &[String]) {
    let _ = writeln!(out, "## Limits\n");
    for limit in limits {
        let _ = writeln!(out, "- {limit}");
    }
    out.push('\n');
}

/// Unknown-effects runs, each disposed one marked: its effects stay unknown.
fn write_unknown_runs(out: &mut String, runs: &[RunId], disposed: &[RunId]) {
    if runs.is_empty() {
        let _ = writeln!(out, "None.\n");
        return;
    }
    for run in runs {
        if disposed.contains(run) {
            let _ = writeln!(
                out,
                "- {} (disposed of by the operator; effects stay unknown)",
                code(run.as_str())
            );
        } else {
            let _ = writeln!(out, "- {}", code(run.as_str()));
        }
    }
    out.push('\n');
}

fn write_runs(out: &mut String, runs: &[RunId]) {
    if runs.is_empty() {
        let _ = writeln!(out, "None.\n");
        return;
    }
    for run in runs {
        let _ = writeln!(out, "- {}", code(run.as_str()));
    }
    out.push('\n');
}

fn write_finding(out: &mut String, finding: &ReportFinding) {
    let mut heading = label(&finding.status);
    if let Some(state) = &finding.lead_state {
        let _ = write!(heading, ", {}", label(state));
    }
    if let Some(last) = &finding.last_outcome {
        let _ = write!(heading, ", last outcome {}", label(last));
    }
    let _ = writeln!(out, "### {} ({heading})\n", code(finding.lead_id.as_str()));
    let _ = writeln!(out, "- Origin: {}", label(&finding.origin));
    let _ = writeln!(out, "- Applicability: {}", label(&finding.applicability));
    let _ = writeln!(
        out,
        "- Qualified for this audience: {}",
        if finding.qualified_for_audience {
            "yes"
        } else {
            "no"
        }
    );
    let record = |id: &Option<VerificationId>| {
        id.as_ref()
            .map_or_else(|| "none".to_owned(), |id| code(id.as_str()))
    };
    let _ = writeln!(out, "- Status record: {}", record(&finding.status_record));
    let _ = writeln!(
        out,
        "- Deciding record: {}",
        record(&finding.deciding_record)
    );
    if let Some(source) = &finding.policy_source {
        let _ = writeln!(out, "- Policy source: {}", label(source));
    }
    if let Some(claim) = &finding.claim {
        let _ = writeln!(
            out,
            "- Claim: property {} under template {} version {}, bounded by the records below and what each did not test",
            code(
                claim
                    .property
                    .id
                    .as_ref()
                    .map_or("unnamed", WireText::as_str)
            ),
            code(claim.template.id.as_str()),
            code(claim.template.version.as_str()),
        );
    }
    let _ = writeln!(
        out,
        "- Strongest caveat: {} {}",
        code(&finding.caveat.code),
        finding.caveat.text
    );
    for objection in &finding.objections {
        let _ = writeln!(
            out,
            "- Objection {}: {} (chain sequence {}{})",
            objection.number,
            objection.state,
            objection.chain_sequence,
            objection
                .resolved_by
                .as_ref()
                .map_or_else(String::new, |id| format!(
                    ", resolved by {}",
                    code(id.as_str())
                ))
        );
    }
    out.push('\n');
    if finding.records.is_empty() {
        let _ = writeln!(out, "No linked records.\n");
        return;
    }
    let _ = writeln!(
        out,
        "| Record | Role | Kind | Re-evaluation | Observed | Custody | Qualifies | Target isolation | Target | Effects | Cleanup |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|---|---|---|---|---|");
    for item in &finding.records {
        let observed = item.observed.as_ref().map_or_else(
            || "withheld".to_owned(),
            |observed| {
                let mut text = format!(
                    "{} {}/{} rounds",
                    label(&observed.result),
                    observed.true_rounds,
                    observed.rounds
                );
                if let Some(retest) = &observed.retest {
                    let _ = write!(
                        text,
                        "; retest of {}: {}, {}",
                        code(retest.baseline_record.as_str()),
                        label(&retest.property_result),
                        label(&retest.functional_result)
                    );
                }
                text
            },
        );
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            code(item.record_id.as_str()),
            item.role.as_ref().map_or_else(|| "-".to_owned(), label),
            label(&item.kind),
            label(&item.reevaluation),
            observed,
            label(&item.custody),
            if item.qualifies_for_audience {
                "yes"
            } else {
                "no"
            },
            label(&item.target_isolation),
            code(&format!(
                "{} {}",
                item.target.origin.as_str(),
                item.target
                    .deployment_marker
                    .as_ref()
                    .map_or("no deployment marker", WireText::as_str)
            )),
            label(&item.effects),
            label(&item.cleanup),
        );
    }
    out.push('\n');
    for item in &finding.records {
        let _ = writeln!(out, "Record {}:\n", code(item.record_id.as_str()));
        let _ = writeln!(
            out,
            "- Run {}, sequence {}, {} to {}",
            code(item.run_id.as_str()),
            item.sequence,
            code(item.started_at.as_str()),
            code(item.finished_at.as_str())
        );
        let _ = writeln!(
            out,
            "- Oracle {} version {} {}; profile {}; enforcement {}",
            code(item.oracle.id.as_str()),
            code(item.oracle.version.as_str()),
            code(item.oracle.digest.as_str()),
            label(&item.profile),
            label(&item.enforcement)
        );
        let _ = writeln!(
            out,
            "- Record artifact: {}",
            artifact(&item.evidence.record)
        );
        let _ = writeln!(
            out,
            "- Evidence files: in a bundle exported for this snapshot, each artifact digest below names `files/sha256/<digest>`; `scourge bundle check` lists each as shipped or omitted"
        );
        let of = item.evidence.parts.len();
        for (index, part) in item.evidence.parts.iter().enumerate() {
            let _ = writeln!(
                out,
                "- Record part {} of {of}: {}",
                index + 1,
                artifact(part)
            );
        }
        for original in &item.evidence.originals {
            let _ = writeln!(out, "- Original: {}", artifact(original));
        }
        for limit in &item.limits {
            let _ = writeln!(out, "- Limit: {limit}");
        }
        for miss in &item.not_tested {
            let _ = writeln!(out, "- Not tested: {}", code(miss.as_str()));
        }
        out.push('\n');
    }
}

#[cfg(test)]
mod conditional_caveat_tests {
    use super::*;
    use crate::verification::status::{Applicability, Computed};

    #[test]
    fn a_conditional_caveat_asks_for_an_admitted_rule_and_does_not_defer() {
        let computed = Computed {
            status: Status::Conditional,
            applicability: Applicability::AsObserved,
            status_record: None,
            deciding_record: None,
            qualified: true,
        };
        let caveat = caveat(&computed, LeadOrigin::Local, None, None, Freshness::Current);
        assert_eq!(caveat.code, "conditional");
        for needed in [
            "request an admitted rule",
            "engagement, operator or scoped document",
            "property and access",
            "not a policy question to defer",
            "no new run",
        ] {
            assert!(caveat.text.contains(needed), "{needed}: {}", caveat.text);
        }
        assert!(!caveat.text.contains("No admitted policy rule decides"));
        // Both views print this one string, so JSON and markdown agree.
        let json = serde_json::to_value(&caveat).unwrap();
        assert_eq!(json["text"], caveat.text.as_str());
    }
}
