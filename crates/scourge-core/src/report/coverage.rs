//! The review report's coverage section (notes/plan.later.md §1.2,
//! docs/adr/coverage-cells.md, bn-242l).
//!
//! The section is a compact view of [`crate::coverage::derive`] over the
//! inputs the report's own selection read: the same leads, runs and records,
//! in the same coordination transaction, with each finding as the report
//! computes it for its audience. It derives nothing of its own and never
//! changes a finding. The report reads no Teapot record, so no cell is
//! `explored` here; `scourge map` shows exploration.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use serde::{Deserialize, Serialize};

use super::code;
use crate::{
    coverage::{self, CellState, Coverage, FindingRead, Inputs, Operation, Standing},
    ids::{LeadId, RunId, VerificationId},
    verification::{
        coherent_read::{CoherentSelection, Freshness, RecordStanding},
        status::Status,
    },
};

/// What the report knows of the surface: Teapot was not read.
pub const SURFACE_NOT_READ: &str = "not_read";

const SURFACE_NOTE: &str = "The report reads no Teapot record, so the surface is not read and \
    no cell is explored here. scourge map shows exploration.";

/// One coverage cell: its key, its state, and the IDs of what decided it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageCell {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    /// `None` is no login.
    pub actor: Option<String>,
    pub state: CellState,
    /// A declared property makes this a cell; otherwise only discovery added it.
    pub declared: bool,
    /// Why the cell has its state, as the derivation states it.
    pub reasons: Vec<String>,
    /// Limits on the state, such as a run that read through an alternate route.
    pub caveats: Vec<String>,
    /// The leads mapped to the cell.
    pub leads: Vec<LeadId>,
    /// The counted runs on the cell: complete, published verify runs whose
    /// records name its pair.
    pub runs: Vec<RunId>,
    /// The published records of those runs.
    pub records: Vec<VerificationId>,
}

/// A lead that names no cell, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageUnmapped {
    pub lead: LeadId,
    pub reason: String,
}

/// Something never inventoried: an unknown denominator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageGap {
    pub kind: String,
    pub detail: String,
}

/// The review report's coverage section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportCoverage {
    /// The derivation the section shows (`scourge.coverage.v1`).
    pub derivation: String,
    /// Coverage discloses what was examined. It is not a completeness claim.
    pub disclosure: String,
    /// `not_read`: the report reads no Teapot record.
    pub surface: String,
    /// The number of cells in each state, every state listed.
    pub counts: BTreeMap<CellState, usize>,
    pub cells: Vec<CoverageCell>,
    /// Pairs the declared audience allows: listed by `scourge coverage`,
    /// counted here.
    pub excluded_pairs: usize,
    pub unmapped_leads: Vec<CoverageUnmapped>,
    pub not_inventoried: Vec<CoverageGap>,
}

/// Each selected lead's finding as coverage maps it, through
/// [`coverage::finding_read`]: the finding the report computes for its
/// audience, at its snapshot. A historical snapshot claims no current
/// finding, so it maps as `scourge coverage` maps a read that is not current.
pub fn coverage_findings(selection: &CoherentSelection) -> BTreeMap<LeadId, FindingRead> {
    selection
        .leads
        .iter()
        .map(|selected| {
            let read = &selected.read;
            (
                selected.lead.clone(),
                coverage::finding_read(
                    read.freshness == Freshness::Current,
                    read.computed.status == Status::IntegrityFailure,
                    read.finding.as_ref().map(|finding| {
                        (
                            finding.status,
                            finding.exposure,
                            finding.status_record.clone(),
                        )
                    }),
                ),
            )
        })
        .collect()
}

/// The selection's coverage inputs, each published run carrying its
/// record's re-evaluation at the snapshot: the standing of the linked record
/// of the same run. A run whose record is on no selected chain stays
/// `unchecked`, and the derivation states that gap.
pub fn coverage_inputs(selection: &CoherentSelection) -> Inputs {
    let mut inputs = selection.coverage.clone();
    for lead in &mut inputs.leads {
        for run in &mut lead.runs {
            let linked = selection
                .leads
                .iter()
                .flat_map(|selected| &selected.records)
                .find(|linked| linked.record.run_id == run.id);
            run.standing = match linked.map(|linked| linked.standing) {
                Some(RecordStanding::Agrees) => Standing::Agrees,
                Some(RecordStanding::Stale) => Standing::Stale,
                Some(RecordStanding::IntegrityFailure) => Standing::IntegrityFailure,
                None => Standing::Unchecked,
            };
        }
    }
    inputs
}

/// The coverage of one selection: [`coverage::derive`] over its inputs,
/// each run with its record's re-evaluation ([`coverage_inputs`]) and each
/// finding as the selection computed it ([`coverage_findings`]).
pub fn derive_coverage(
    declared: &coverage::Declared<'_>,
    selection: &CoherentSelection,
) -> Coverage {
    let inputs = coverage_inputs(selection);
    coverage::derive(
        declared,
        &inputs.leads,
        &inputs.discovered,
        &coverage_findings(selection),
    )
}

impl ReportCoverage {
    /// The section as the review's Markdown view renders it.
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        write_coverage(&mut out, self);
        out
    }

    /// The compact view of one derivation.
    pub fn of(coverage: &Coverage) -> Self {
        let counts = CellState::ALL
            .iter()
            .map(|state| {
                (
                    *state,
                    coverage.counts.get(state.as_str()).copied().unwrap_or(0),
                )
            })
            .collect();
        let cells = coverage
            .cells
            .iter()
            .map(|cell| {
                let mut leads = BTreeSet::new();
                let mut runs = BTreeSet::new();
                let mut records = BTreeSet::new();
                for basis in &cell.basis {
                    leads.insert(basis.lead.clone());
                    for run in basis.runs.iter().filter(|run| run.counted) {
                        runs.insert(run.run.clone());
                        records.extend(run.record.clone());
                    }
                }
                CoverageCell {
                    resource: cell.resource.clone(),
                    operation: cell.operation,
                    owner: cell.owner.clone(),
                    actor: cell.actor.clone(),
                    state: cell.state,
                    declared: cell.declared,
                    reasons: cell.reasons.clone(),
                    caveats: cell.caveats.clone(),
                    leads: leads.into_iter().collect(),
                    runs: runs.into_iter().collect(),
                    records: records.into_iter().collect(),
                }
            })
            .collect();
        Self {
            derivation: coverage.schema.to_owned(),
            disclosure: coverage.disclosure.to_owned(),
            surface: SURFACE_NOT_READ.to_owned(),
            counts,
            cells,
            excluded_pairs: coverage.excluded_pairs.len(),
            unmapped_leads: coverage
                .unmapped_leads
                .iter()
                .map(|lead| CoverageUnmapped {
                    lead: lead.lead.clone(),
                    reason: lead.reason.to_owned(),
                })
                .collect(),
            not_inventoried: coverage
                .not_inventoried
                .iter()
                .map(|gap| CoverageGap {
                    kind: gap.kind.to_owned(),
                    detail: gap.detail.to_owned(),
                })
                .collect(),
        }
    }
}

fn joined<'a>(ids: impl IntoIterator<Item = &'a str>) -> String {
    let ids: Vec<String> = ids.into_iter().map(code).collect();
    if ids.is_empty() {
        "none".to_owned()
    } else {
        ids.join(", ")
    }
}

/// The Markdown section, rendered from the same value as the JSON view.
pub(crate) fn write_coverage(out: &mut String, coverage: &ReportCoverage) {
    let _ = writeln!(out, "## Coverage ({} cells)\n", coverage.cells.len());
    let _ = writeln!(out, "{}\n", coverage.disclosure);
    let _ = writeln!(out, "- Derivation: {}", code(&coverage.derivation));
    let _ = writeln!(
        out,
        "- Surface: {}. {SURFACE_NOTE}",
        code(&coverage.surface)
    );
    let counts = coverage
        .counts
        .iter()
        .map(|(state, count)| format!("{} {count}", state.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "- Counts: {counts}");
    let _ = writeln!(
        out,
        "- Pairs the declared audience allows (not cells): {}\n",
        coverage.excluded_pairs
    );
    if coverage.cells.is_empty() {
        let _ = writeln!(out, "No cells.\n");
    } else {
        let _ = writeln!(
            out,
            "| Resource | Operation | Owner | Actor | State | Leads | Runs | Records | Reasons |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---|---|---|---|");
        for cell in &coverage.cells {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                code(&cell.resource),
                cell.operation.as_str(),
                code(&cell.owner),
                cell.actor
                    .as_deref()
                    .map_or_else(|| "no login".to_owned(), code),
                cell.state.as_str(),
                joined(cell.leads.iter().map(LeadId::as_str)),
                joined(cell.runs.iter().map(RunId::as_str)),
                joined(cell.records.iter().map(VerificationId::as_str)),
                if cell.reasons.is_empty() {
                    "none".to_owned()
                } else {
                    code(&cell.reasons.join("; "))
                },
            );
        }
        out.push('\n');
        let caveats: Vec<_> = coverage
            .cells
            .iter()
            .flat_map(|cell| cell.caveats.iter().map(move |caveat| (cell, caveat)))
            .collect();
        if !caveats.is_empty() {
            let _ = writeln!(out, "Route caveats:\n");
            for (cell, caveat) in caveats {
                let _ = writeln!(
                    out,
                    "- {} {} {}>{}: {}",
                    code(&cell.resource),
                    cell.operation.as_str(),
                    code(&cell.owner),
                    cell.actor
                        .as_deref()
                        .map_or_else(|| "no login".to_owned(), code),
                    code(caveat)
                );
            }
            out.push('\n');
        }
    }
    if !coverage.unmapped_leads.is_empty() {
        let _ = writeln!(out, "Leads that name no cell:\n");
        for lead in &coverage.unmapped_leads {
            let _ = writeln!(out, "- {}: {}", code(lead.lead.as_str()), lead.reason);
        }
        out.push('\n');
    }
    let _ = writeln!(out, "Not inventoried:\n");
    for gap in &coverage.not_inventoried {
        let _ = writeln!(out, "- {}: {}", code(&gap.kind), gap.detail);
    }
    out.push('\n');
}
