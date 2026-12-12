//! The reproduction and summary kinds of report, and the bounded brief of a
//! report that failed integrity (plan §8.3, §10.1, §10.3; bn-2y81).
//!
//! Both kinds are views of a review [`ReportV1`] built from one
//! [`CoherentSelection`]: they name its snapshot, carry its integrity and
//! limits, and take each finding's status, caveat and record standing from it.
//! They compute nothing of their own. The reproduction view adds what the
//! selection's linked records say about how each finding was acquired, under
//! the same withholding rules (INV-23): slot values and who supplied them,
//! lead text, objection text and evidence bytes stay out; flows and originals
//! are named by ID and digest.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{
    Caveat, Integrity, Kind, Observed, Reevaluation, ReportClaim, ReportFinding, ReportSnapshot,
    ReportV1, SectionName, artifact, code, label, write_header, write_limits,
};
use crate::{
    bundle::manifest,
    canonical::{self, JsonError, Sha256Digest},
    ids::{LeadId, VerificationId, WireText},
    verification::coherent_read::CoherentSelection,
    wire::{
        Applicability, Artifact, Completeness, Custody, EnvironmentKind, PolicyRule, Profile,
        RoundPhase, SlotSource, Strength, TargetIsolation, VersionedDigest,
    },
};

/// Schema name of the reproduction kind's strict JSON view. v2 adds each
/// finding's `held_object` (bn-23m6); a v1 view still decodes.
pub const REPRODUCTION_SCHEMA: &str = "scourge.report.reproduction.v2";
/// The reproduction view before `held_object`.
pub const REPRODUCTION_SCHEMA_V1: &str = "scourge.report.reproduction.v1";
/// Schema name of the summary kind's strict JSON view.
pub const SUMMARY_SCHEMA: &str = "scourge.report.summary.v1";

const HISTORICAL_RUN: &str = "A record authorizes no new run. Preparing one reads the current \
    template, policy and credentials under a current pass; the plan sends nothing, and a live \
    run is a new acquisition (§10.2).";
const SLOTS_WITHHELD: &str = "Slot values and who supplied them are withheld. Each slot is \
    named with its source and the digest of the value the record used.";

/// A slot the record bound, without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionSlot {
    pub name: WireText,
    pub source: SlotSource,
    pub digest: Sha256Digest,
}

/// One flow of a round, by reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionFlow {
    pub step: WireText,
    pub flow_id: Option<u64>,
    pub completeness: Completeness,
    pub original: Option<Artifact>,
}

/// The principal a round's step acted as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionIdentity {
    pub step: WireText,
    pub principal: WireText,
}

/// One round's flows and identities. Its oracle result is in `observed`,
/// which is present only when the record re-evaluates (F-23).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionRound {
    pub number: u64,
    pub phase: RoundPhase,
    pub flows: Vec<ReproductionFlow>,
    pub identities: Vec<ReproductionIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionTarget {
    pub origin: WireText,
    pub deployment_marker: Option<WireText>,
    pub strength: Strength,
    pub environment_kind: EnvironmentKind,
}

/// The record a finding is reproduced from: its status record, or the
/// latest linked record when there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionRecord {
    pub record_id: VerificationId,
    pub reevaluation: Reevaluation,
    pub observed: Option<Observed>,
    pub profile: Profile,
    pub experiment_digest: Sha256Digest,
    pub oracle: VersionedDigest,
    pub policy_rule: Option<PolicyRule>,
    pub slots: Vec<ReproductionSlot>,
    pub target: ReproductionTarget,
    pub custody: Custody,
    pub qualifies_for_audience: bool,
    pub target_isolation: TargetIsolation,
    pub rounds: Vec<ReproductionRound>,
    pub record: Artifact,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Artifact>,
    pub limits: Vec<String>,
    pub not_tested: Vec<WireText>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionFinding {
    pub lead_id: LeadId,
    pub section: SectionName,
    pub status: manifest::Status,
    pub applicability: Applicability,
    pub qualified_for_audience: bool,
    pub claim: ReportClaim,
    pub caveat: Caveat,
    pub deciding_record: Option<VerificationId>,
    pub reproduced_from: ReproductionRecord,
    /// The read-only commands that prepare a new run. Each sends nothing.
    pub prepare: Vec<Vec<String>>,
    /// The object a verify run held for this finding, as the verify exposed
    /// it once the finding was verified (bn-23m6): its key, read route,
    /// reader role and the values Scourge planted there. A third party reads
    /// it as the reader to replay the finding. Absent when nothing is held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_object: Option<serde_json::Value>,
}

/// The reproduction view (§10.1): for each finding with linked records, the
/// claim, slots, flows by reference and how to prepare a new run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproductionV1 {
    pub schema: String,
    pub snapshot: ReportSnapshot,
    pub integrity: Integrity,
    pub findings: Vec<ReproductionFinding>,
    /// Leads with no linked record: nothing to reproduce.
    pub leads_without_records: usize,
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryCount {
    pub section: SectionName,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryRow {
    pub lead_id: LeadId,
    pub section: SectionName,
    pub status: manifest::Status,
    pub lead_state: Option<manifest::LeadState>,
    pub applicability: Applicability,
    pub qualified_for_audience: bool,
    pub status_record: Option<VerificationId>,
    pub caveat: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryRuns {
    pub unknown_effects: usize,
    pub owed_cleanup: usize,
    /// How many of `unknown_effects` the operator disposed of (plan §7.5).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub disposed: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// The summary view: one row per lead and the count of each section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummaryV1 {
    pub schema: String,
    pub snapshot: ReportSnapshot,
    pub integrity: Integrity,
    pub counts: Vec<SummaryCount>,
    pub findings: Vec<SummaryRow>,
    pub runs: SummaryRuns,
    pub limits: Vec<String>,
}

/// One report of any kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum View {
    Review(ReportV1),
    Reproduction(ReproductionV1),
    Summary(SummaryV1),
}

impl View {
    /// Build the report of `kind` from one review of the selection.
    pub fn of(kind: Kind, review: ReportV1, selection: &CoherentSelection) -> Self {
        match kind {
            Kind::Review => Self::Review(review),
            Kind::Reproduction => Self::Reproduction(reproduction(&review, selection)),
            Kind::Summary => Self::Summary(summary(&review)),
        }
    }

    pub fn snapshot(&self) -> &ReportSnapshot {
        match self {
            Self::Review(report) => &report.snapshot,
            Self::Reproduction(report) => &report.snapshot,
            Self::Summary(report) => &report.snapshot,
        }
    }

    pub fn integrity(&self) -> Integrity {
        match self {
            Self::Review(report) => report.integrity,
            Self::Reproduction(report) => report.integrity,
            Self::Summary(report) => report.integrity,
        }
    }

    /// Decode a view by its schema name.
    pub fn from_value(value: serde_json::Value) -> Option<Self> {
        match value.get("schema")?.as_str()? {
            super::SCHEMA | super::SCHEMA_V1 => {
                serde_json::from_value(value).ok().map(Self::Review)
            }
            REPRODUCTION_SCHEMA | REPRODUCTION_SCHEMA_V1 => {
                serde_json::from_value(value).ok().map(Self::Reproduction)
            }
            SUMMARY_SCHEMA => serde_json::from_value(value).ok().map(Self::Summary),
            _ => None,
        }
    }

    /// The strict JSON view: canonical JSON of the report.
    pub fn render_json(&self) -> Result<Vec<u8>, JsonError> {
        let value = serde_json::to_value(self).map_err(|_| JsonError::Serialize)?;
        canonical::encode(&value, None)
    }

    /// The Markdown view, rendered from the same value as the JSON view.
    pub fn render_markdown(&self) -> String {
        match self {
            Self::Review(report) => super::render_markdown(report),
            Self::Reproduction(report) => render_reproduction(report),
            Self::Summary(report) => render_summary(report),
        }
    }
}

fn snapshot_of(review: &ReportV1, kind: Kind) -> ReportSnapshot {
    ReportSnapshot {
        kind,
        ..review.snapshot.clone()
    }
}

/// The reproduction view of a review report, with record details from the
/// selection the review was built from.
pub fn reproduction(review: &ReportV1, selection: &CoherentSelection) -> ReproductionV1 {
    let mut findings = Vec::new();
    let mut leads_without_records = 0;
    for section in &review.sections {
        for finding in &section.findings {
            match reproduction_finding(section.name, finding, selection) {
                Some(found) => findings.push(found),
                None => leads_without_records += 1,
            }
        }
    }
    let mut limits = review.limits.clone();
    limits.push(SLOTS_WITHHELD.to_owned());
    limits.push(HISTORICAL_RUN.to_owned());
    ReproductionV1 {
        schema: REPRODUCTION_SCHEMA.to_owned(),
        snapshot: snapshot_of(review, Kind::Reproduction),
        integrity: review.integrity,
        findings,
        leads_without_records,
        limits,
    }
}

/// Attach each finding's held object (bn-23m6): the exposure written by the
/// verify run of one of its linked records. Only a finding whose current
/// status is `verified` cites one, and only an object that is still in place
/// (its hold owed, or its release refused by the target): a released object,
/// or a finding since retested fixed, refuted or disputed, cites nothing.
/// Returns the runs whose objects the view cites, which writing the report
/// marks releasable.
pub fn attach_held_objects(
    view: &mut ReproductionV1,
    selection: &CoherentSelection,
    held: &[crate::store::HeldReproduction],
) -> Vec<crate::ids::RunId> {
    let mut cited = Vec::new();
    for finding in &mut view.findings {
        if finding.status != manifest::Status::Verified {
            continue;
        }
        let Some(selected) = selection
            .leads
            .iter()
            .find(|selected| selected.lead == finding.lead_id)
        else {
            continue;
        };
        // The latest linked record whose run exposed a held object.
        let exposed = selected.records.iter().rev().find_map(|linked| {
            held.iter().find(|held| {
                held.run_id == linked.record.run_id
                    && held.exposure.is_some()
                    && matches!(
                        held.outcome,
                        crate::domain::CleanupObjectOutcome::Owed
                            | crate::domain::CleanupObjectOutcome::Failed
                    )
            })
        });
        if let Some(held) = exposed {
            finding.held_object = held.exposure.clone();
            if !cited.contains(&held.run_id) {
                cited.push(held.run_id.clone());
            }
        }
    }
    cited
}

fn reproduction_finding(
    section: SectionName,
    finding: &ReportFinding,
    selection: &CoherentSelection,
) -> Option<ReproductionFinding> {
    let claim = finding.claim.clone()?;
    let shown = match &finding.status_record {
        Some(id) => finding
            .records
            .iter()
            .find(|record| &record.record_id == id),
        None => finding.records.last(),
    }?;
    let linked = selection
        .leads
        .iter()
        .find(|selected| selected.lead == finding.lead_id)?
        .records
        .iter()
        .find(|linked| linked.record.record_id == shown.record_id)?;
    let record = &linked.record;
    let rounds = record
        .rounds
        .iter()
        .map(|round| ReproductionRound {
            number: round.number,
            phase: round.phase,
            flows: round
                .flows
                .iter()
                .map(|flow| ReproductionFlow {
                    step: flow.step.clone(),
                    flow_id: flow.flow_id,
                    completeness: flow.completeness,
                    original: flow.original.clone(),
                })
                .collect(),
            identities: round
                .identities
                .iter()
                .map(|identity| ReproductionIdentity {
                    step: identity.step.clone(),
                    principal: identity.principal.clone(),
                })
                .collect(),
        })
        .collect();
    let lead = finding.lead_id.as_str();
    let mut prepare = vec![argv(&["scourge", "verify", lead, "--plan"])];
    if finding.status == manifest::Status::Verified {
        let subject = format!("finding:{lead}");
        prepare.push(argv(&["scourge", "retest", &subject, "--plan"]));
    }
    Some(ReproductionFinding {
        lead_id: finding.lead_id.clone(),
        section,
        status: finding.status,
        applicability: finding.applicability,
        qualified_for_audience: finding.qualified_for_audience,
        claim,
        caveat: finding.caveat.clone(),
        deciding_record: finding.deciding_record.clone(),
        reproduced_from: ReproductionRecord {
            record_id: shown.record_id.clone(),
            reevaluation: shown.reevaluation,
            observed: shown.observed.clone(),
            profile: shown.profile,
            experiment_digest: record.experiment_digest.clone(),
            oracle: shown.oracle.clone(),
            policy_rule: record.policy_rule.clone(),
            slots: record
                .slots
                .iter()
                .map(|slot| ReproductionSlot {
                    name: slot.name.clone(),
                    source: slot.source,
                    digest: slot.digest.clone(),
                })
                .collect(),
            target: ReproductionTarget {
                origin: shown.target.origin.clone(),
                deployment_marker: shown.target.deployment_marker.clone(),
                strength: record.target.strength,
                environment_kind: record.environment_kind,
            },
            custody: shown.custody,
            qualifies_for_audience: shown.qualifies_for_audience,
            target_isolation: shown.target_isolation,
            rounds,
            record: shown.evidence.record.clone(),
            parts: shown.evidence.parts.clone(),
            limits: shown.limits.clone(),
            not_tested: shown.not_tested.clone(),
        },
        prepare,
        held_object: None,
    })
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// The summary view of a review report.
pub fn summary(review: &ReportV1) -> SummaryV1 {
    SummaryV1 {
        schema: SUMMARY_SCHEMA.to_owned(),
        snapshot: snapshot_of(review, Kind::Summary),
        integrity: review.integrity,
        counts: review
            .sections
            .iter()
            .map(|section| SummaryCount {
                section: section.name,
                count: section.count,
            })
            .collect(),
        findings: review
            .sections
            .iter()
            .flat_map(|section| {
                section.findings.iter().map(|finding| SummaryRow {
                    lead_id: finding.lead_id.clone(),
                    section: section.name,
                    status: finding.status,
                    lead_state: finding.lead_state,
                    applicability: finding.applicability,
                    qualified_for_audience: finding.qualified_for_audience,
                    status_record: finding.status_record.clone(),
                    caveat: finding.caveat.code.clone(),
                })
            })
            .collect(),
        runs: SummaryRuns {
            unknown_effects: review.runs.unknown_effects.len(),
            owed_cleanup: review.runs.owed_cleanup.len(),
            disposed: review.runs.disposed.len(),
        },
        limits: review.limits.clone(),
    }
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn render_summary(report: &SummaryV1) -> String {
    let mut out = String::new();
    write_header(&mut out, &report.snapshot, &report.schema, report.integrity);
    let _ = writeln!(out, "## Counts\n");
    let _ = writeln!(out, "| Section | Count |");
    let _ = writeln!(out, "|---|---|");
    for count in &report.counts {
        let _ = writeln!(out, "| {} | {} |", count.section.title(), count.count);
    }
    let _ = writeln!(
        out,
        "| Runs with unknown effects | {} |",
        report.runs.unknown_effects
    );
    if report.runs.disposed > 0 {
        let _ = writeln!(
            out,
            "| Of which disposed of by the operator (effects stay unknown) | {} |",
            report.runs.disposed
        );
    }
    let _ = writeln!(
        out,
        "| Runs with owed cleanup | {} |\n",
        report.runs.owed_cleanup
    );
    let _ = writeln!(out, "## Status ({})\n", report.findings.len());
    if report.findings.is_empty() {
        let _ = writeln!(out, "None.\n");
    } else {
        let _ = writeln!(
            out,
            "| Lead | Status | Applicability | Qualified | Status record | Caveat |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|");
        for row in &report.findings {
            let mut status = label(&row.status);
            if let Some(state) = &row.lead_state {
                let _ = write!(status, ", {}", label(state));
            }
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                code(row.lead_id.as_str()),
                status,
                label(&row.applicability),
                yes(row.qualified_for_audience),
                row.status_record
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |id| code(id.as_str())),
                code(&row.caveat),
            );
        }
        out.push('\n');
    }
    write_limits(&mut out, &report.limits);
    out
}

fn render_reproduction(report: &ReproductionV1) -> String {
    let mut out = String::new();
    write_header(&mut out, &report.snapshot, &report.schema, report.integrity);
    write_limits(&mut out, &report.limits);
    let _ = writeln!(out, "## Findings ({})\n", report.findings.len());
    if report.findings.is_empty() {
        let _ = writeln!(out, "None.\n");
    }
    for finding in &report.findings {
        write_reproduction(&mut out, finding);
    }
    let _ = writeln!(
        out,
        "Leads with no linked record: {}.",
        report.leads_without_records
    );
    out
}

fn write_reproduction(out: &mut String, finding: &ReproductionFinding) {
    let record = &finding.reproduced_from;
    let _ = writeln!(
        out,
        "### {} ({})\n",
        code(finding.lead_id.as_str()),
        label(&finding.status)
    );
    let _ = writeln!(out, "- Section: {}", finding.section.title());
    let _ = writeln!(
        out,
        "- Claim: property {} under template {} version {}",
        code(
            finding
                .claim
                .property
                .id
                .as_ref()
                .map_or("unnamed", WireText::as_str)
        ),
        code(finding.claim.template.id.as_str()),
        code(finding.claim.template.version.as_str()),
    );
    let _ = writeln!(out, "- Applicability: {}", label(&finding.applicability));
    let _ = writeln!(
        out,
        "- Qualified for this audience: {}",
        yes(finding.qualified_for_audience)
    );
    let _ = writeln!(
        out,
        "- Strongest caveat: {} {}",
        code(&finding.caveat.code),
        finding.caveat.text
    );
    if let Some(deciding) = &finding.deciding_record {
        let _ = writeln!(out, "- Deciding record: {}", code(deciding.as_str()));
    }
    if let Some(held) = &finding.held_object {
        let text = |key: &str| held.get(key).and_then(|value| value.as_str()).unwrap_or("");
        let _ = writeln!(
            out,
            "- Held object: key {} at {}, readable as {} (run {} round {})",
            code(text("object_key")),
            code(text("read_url")),
            code(text("reader")),
            code(text("run_id")),
            held.get("round")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        );
        // bn-b9xy: the registered read route the URL expands, and whether
        // the lead chose it. An exposure written before it has none.
        if let Some(route) = held
            .get("read_route")
            .and_then(|route| route.get("operation"))
            .and_then(serde_json::Value::as_str)
        {
            let chosen = held
                .get("read_route")
                .and_then(|route| route.get("source"))
                .and_then(serde_json::Value::as_str)
                == Some("lead");
            let _ = writeln!(
                out,
                "  - Read route {}{}",
                code(route),
                if chosen { ", named by the lead" } else { "" }
            );
        }
        // bn-3msb: a route keyed by the reader's own container.
        if let Some(principal) = held
            .get("read_url_container")
            .and_then(|container| container.get("principal"))
            .and_then(serde_json::Value::as_str)
        {
            let _ = writeln!(
                out,
                "  - {}",
                if principal == "owner" {
                    "The URL's path holds the owner's own container; replay it as the owner"
                } else if text("reader") == "unauthenticated" {
                    "The URL's path holds the cross principal's own container, not the owner's; replay it without credentials"
                } else {
                    "The URL's path holds the cross principal's own container, not the owner's; replay it as the cross principal"
                }
            );
        }
        for field in held
            .get("fields")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let _ = writeln!(
                out,
                "  - Field {} holds canary {}",
                code(
                    field
                        .get("field")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                ),
                code(
                    field
                        .get("canary")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                ),
            );
        }
    }
    let _ = writeln!(
        out,
        "- Reproduced from record {} ({})",
        code(record.record_id.as_str()),
        label(&record.reevaluation)
    );
    let observed = record.observed.as_ref().map_or_else(
        || "withheld: the record does not re-evaluate at this snapshot".to_owned(),
        |observed| {
            format!(
                "{} {}/{} rounds, reproduction {}",
                label(&observed.result),
                observed.true_rounds,
                observed.rounds,
                label(&observed.reproduction)
            )
        },
    );
    let _ = writeln!(out, "- Observed: {observed}");
    let _ = writeln!(
        out,
        "- Profile {}; experiment {}; oracle {} version {} {}",
        label(&record.profile),
        code(record.experiment_digest.as_str()),
        code(record.oracle.id.as_str()),
        code(record.oracle.version.as_str()),
        code(record.oracle.digest.as_str()),
    );
    if let Some(rule) = &record.policy_rule {
        let _ = writeln!(
            out,
            "- Policy rule {} revision {} {}",
            code(rule.id.as_str()),
            rule.revision,
            code(rule.digest.as_str())
        );
    }
    let _ = writeln!(
        out,
        "- Target {} ({}; {}; {})",
        code(&format!(
            "{} {}",
            record.target.origin.as_str(),
            record
                .target
                .deployment_marker
                .as_ref()
                .map_or("no deployment marker", WireText::as_str)
        )),
        label(&record.target.strength),
        label(&record.target.environment_kind),
        label(&record.target_isolation),
    );
    let _ = writeln!(
        out,
        "- Custody {}; qualifies for this audience: {}",
        label(&record.custody),
        yes(record.qualifies_for_audience)
    );
    let _ = writeln!(out, "- Record artifact: {}", artifact(&record.record));
    let of = record.parts.len();
    for (index, part) in record.parts.iter().enumerate() {
        let _ = writeln!(
            out,
            "- Record part {} of {of}: {}",
            index + 1,
            artifact(part)
        );
    }
    for limit in &record.limits {
        let _ = writeln!(out, "- Limit: {limit}");
    }
    for miss in &record.not_tested {
        let _ = writeln!(out, "- Not tested: {}", code(miss.as_str()));
    }
    out.push('\n');
    let _ = writeln!(out, "Slots (values withheld):\n");
    if record.slots.is_empty() {
        let _ = writeln!(out, "None.\n");
    } else {
        let _ = writeln!(out, "| Slot | Source | Value digest |");
        let _ = writeln!(out, "|---|---|---|");
        for slot in &record.slots {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                code(slot.name.as_str()),
                label(&slot.source),
                code(slot.digest.as_str())
            );
        }
        out.push('\n');
    }
    let _ = writeln!(out, "Flows by reference:\n");
    let _ = writeln!(
        out,
        "| Round | Phase | Step | Flow | Completeness | Original |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    for round in &record.rounds {
        for flow in &round.flows {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                round.number,
                label(&round.phase),
                code(flow.step.as_str()),
                flow.flow_id
                    .map_or_else(|| "none".to_owned(), |id| id.to_string()),
                label(&flow.completeness),
                flow.original
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), artifact),
            );
        }
    }
    out.push('\n');
    let mut principals: Vec<&ReproductionIdentity> = Vec::new();
    for identity in record.rounds.iter().flat_map(|round| &round.identities) {
        if !principals.contains(&identity) {
            principals.push(identity);
        }
    }
    if !principals.is_empty() {
        let _ = writeln!(out, "Principals:\n");
        for identity in principals {
            let _ = writeln!(
                out,
                "- {} as {}",
                code(identity.step.as_str()),
                code(identity.principal.as_str())
            );
        }
        out.push('\n');
    }
    let _ = writeln!(out, "Prepare a new run (each sends nothing):\n");
    for words in &finding.prepare {
        let _ = writeln!(out, "- {}", code(&words.join(" ")));
    }
    out.push('\n');
}

/// At most this many findings are named in a failed report's brief.
pub const BRIEF_FINDINGS: usize = 16;
/// At most this many failing records are named per finding.
pub const BRIEF_RECORDS: usize = 8;

/// One finding that failed integrity, and its records that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefFailure {
    pub lead_id: LeadId,
    pub section: SectionName,
    pub records: Vec<VerificationId>,
    pub records_omitted: usize,
}

/// What a response says about a report that failed integrity: the snapshot,
/// the section counts and the findings that failed, bounded by
/// [`BRIEF_FINDINGS`] and [`BRIEF_RECORDS`] whatever the engagement's size.
/// It carries no stored oracle result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureBrief {
    pub snapshot: ReportSnapshot,
    pub integrity: Integrity,
    pub counts: Vec<SummaryCount>,
    pub integrity_failures: Vec<BriefFailure>,
    pub integrity_failures_omitted: usize,
}

/// The bounded brief of a report of `kind` whose review failed integrity.
pub fn failure_brief(kind: Kind, review: &ReportV1) -> FailureBrief {
    let mut failures = Vec::new();
    let mut omitted = 0;
    for section in &review.sections {
        for finding in &section.findings {
            let failed: Vec<&VerificationId> = finding
                .records
                .iter()
                .filter(|record| record.reevaluation == Reevaluation::IntegrityFailure)
                .map(|record| &record.record_id)
                .collect();
            if section.name != SectionName::IntegrityFailure && failed.is_empty() {
                continue;
            }
            if failures.len() == BRIEF_FINDINGS {
                omitted += 1;
                continue;
            }
            failures.push(BriefFailure {
                lead_id: finding.lead_id.clone(),
                section: section.name,
                records: failed
                    .iter()
                    .take(BRIEF_RECORDS)
                    .map(|id| (*id).clone())
                    .collect(),
                records_omitted: failed.len().saturating_sub(BRIEF_RECORDS),
            });
        }
    }
    FailureBrief {
        snapshot: snapshot_of(review, kind),
        integrity: review.integrity,
        counts: review
            .sections
            .iter()
            .map(|section| SummaryCount {
                section: section.name,
                count: section.count,
            })
            .collect(),
        integrity_failures: failures,
        integrity_failures_omitted: omitted,
    }
}
