//! `scourge coverage`: every coverage cell of the engagement with its state
//! and basis (notes/plan.later.md §1.2, docs/adr/coverage-cells.md).
//!
//! Read-only. It changes no state and sends nothing. It reads leads, runs
//! and records from the coordination store at one snapshot. For a lead with
//! a published `true` result it then makes the qualified finding read of
//! `show finding:LEAD --depth full`, which takes its own snapshot of both
//! stores: the finding can be newer than the coordination snapshot, never
//! older. The state of every cell is derived by
//! [`scourge_core::coverage::derive`]; none is stored.

use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use scourge_core::{
    coverage::{self, Coverage, Declared, Exploration, FindingRead},
    engagement::EngagementDraft,
    evidence::EvidenceError,
    ids::{EngagementId, LeadId, VerificationId, WireText},
    response::Context,
    store::read::ReadStore,
    verification::{
        coherent_read::{self, Freshness, ReadError},
        status::{Audience, Status},
    },
    wire::{
        Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, Exposure, FindingStatus, ResponseV1,
    },
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError, WorkspaceError},
};
use serde_json::Value;

use crate::{Format, entry};

pub(crate) const AFTER_HELP: &str = "Examples:\n  scourge coverage\n  scourge coverage --engagement demo --format json\n\nA cell is a resource class, an operation and a principal pair: each declared property's read, and its write when it declares one, for every pair (owner, then another principal or no login) its declared readers or writers forbid. A pair the audience allows is listed as excluded, not as a cell. Discovery may add a cell only with a recorded reason.\n\nStates: untested, explored, tested_no_violation, tested_invalid, violated, blocked, not_applicable. Each is derived on every read from leads and runs, never stored. Only a published verify run's result counts: a valid false is tested_no_violation, an invalid or error result is tested_invalid, a verified finding is violated on the pair its exposure names, a refuted lead or finding is not_applicable, and a blocked lead (for example model_refused) is blocked. A run counts on the pair its published record names, whatever the lead says later. A visited URL, a sent request, an unpublished or partly published run, a retest or an invalid result never marks a cell tested. Closing a lead tests nothing; its published runs still count. A run that read through an alternate route, or one that names the actor, adds a caveat: its false covers that route only. Cleanup is recorded beside a run and never changes its result. Coverage reads no exploration, so no cell is explored here; scourge map reads Teapot's records and marks a cell explored when nothing above untested decides it.\n\nCoverage discloses what was examined. It is not a completeness claim: the answer names what was never inventoried. Coverage sends nothing and changes nothing. A lead with a published true result needs the verifier evidence for its finding status; without it the cell is blocked with finding_status_unavailable, and a failed read is blocked with finding_read_failed.";

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    // The store opens before the declaration parses, so a workspace with no
    // store answers as it always has.
    let store = match open_store(&context, workspace) {
        Ok(store) => store,
        Err(refused) => return *refused,
    };
    let draft = match parse_draft(declaration) {
        Ok(draft) => draft,
        Err(()) => return crate::workspace_failure(&context, WorkspaceError::InvalidEngagement),
    };
    let declared = declared(workspace, &engagement, &draft);
    let mut response = context.success("covered");
    match derive(
        &context,
        workspace,
        &store,
        &engagement,
        &declared,
        &[],
        &mut response,
    ) {
        Ok(derived) => {
            response.extensions.insert(
                "coverage".into(),
                serde_json::to_value(&derived).expect("coverage serializes"),
            );
            response
        }
        Err(refused) => *refused,
    }
}

/// The selected engagement's declaration as a draft: JSON or TOML.
pub(crate) fn parse_draft(declaration: &[u8]) -> Result<EngagementDraft, ()> {
    let draft = if declaration
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        == Some(b'{')
    {
        EngagementDraft::parse_json(declaration)
    } else {
        EngagementDraft::parse_toml(declaration)
    };
    draft.map_err(|_| ())
}

/// The declared inputs of coverage: properties, principals, the operator's
/// bound slots and the bound operator registry.
pub(crate) fn declared<'a>(
    workspace: &'a BoundWorkspace,
    engagement: &EngagementId,
    draft: &'a EngagementDraft,
) -> Declared<'a> {
    let operator_slots = entry::operator_slots(Some(workspace), engagement.as_str())
        .into_iter()
        .map(|(slot, bound)| {
            (
                slot.as_str().to_owned(),
                bound.principal.as_str().to_owned(),
            )
        })
        .collect();
    let binding = workspace.resolve_verifier_runtime(engagement.as_str()).ok();
    Declared {
        properties: draft.properties(),
        principals: draft.principals(),
        operator_slots,
        registry: binding.and_then(|binding| binding.registry.as_ref()),
    }
}

/// The coordination store, or the refusal coverage has always given.
pub(crate) fn open_store(
    context: &Context,
    workspace: &BoundWorkspace,
) -> Result<ReadStore, Box<ResponseV1>> {
    match workspace.open_coordination() {
        Ok(store) => Ok(store),
        Err(WorkspaceError::CoordinationUnavailable) => {
            let mut response = context.blocked(vec![ErrorCode::CapabilityUnavailable]);
            response.advice.push(advice(
                "coordination-unavailable",
                "The bound workspace has no initialized coordination store.",
            ));
            Err(Box::new(response))
        }
        Err(error) => Err(Box::new(crate::workspace_failure(context, error))),
    }
}

/// Derive every cell at one coordination snapshot, with the finding read
/// of each lead that needs one and Teapot's `explored` evidence, if any.
/// Blockers and advice go on `response`; a refusal is returned whole.
pub(crate) fn derive(
    context: &Context,
    workspace: &BoundWorkspace,
    store: &ReadStore,
    engagement: &EngagementId,
    declared: &Declared<'_>,
    explored: &[Exploration],
    response: &mut ResponseV1,
) -> Result<Coverage, Box<ResponseV1>> {
    let inputs = store.snapshot(|snapshot| snapshot.scope(engagement.clone())?.coverage_inputs());
    let (leads, discovered) = match inputs {
        Ok(inputs) => inputs,
        Err(error) => {
            let code = error.error_code();
            return Err(Box::new(crate::name_store_file(
                context.failure(
                    code,
                    "Could not read local coordination metadata.",
                    CommitStatus::NotCommitted,
                    Effect::None,
                ),
                Some(&error),
            )));
        }
    };
    let mut findings = BTreeMap::new();
    for input in leads
        .iter()
        .filter(|input| coverage::needs_finding(declared, input))
    {
        let lead = &input.lead.lead_id;
        let outcome = finding_outcome(workspace, store, engagement, lead);
        findings.insert(lead.clone(), map_finding(outcome));
    }
    let derived = coverage::derive_explored(declared, &leads, &discovered, &findings, explored);
    if findings
        .values()
        .any(|finding| *finding == FindingRead::Unavailable)
    {
        response.blockers.push(ErrorCode::CapabilityUnavailable);
        response.advice.push(advice(
            "finding-status-unavailable",
            "A lead has a published true result, and its finding status needs the verifier evidence this workspace does not bind. Its cells are blocked with finding_status_unavailable.",
        ));
    }
    if findings
        .values()
        .any(|finding| *finding == FindingRead::ReadFailed)
    {
        response.advice.push(advice(
            "finding-read-failed",
            "The verifier evidence is bound, but a finding read failed for a cause other than integrity. Its cells are blocked with finding_read_failed; run coverage again.",
        ));
    }
    if findings
        .values()
        .any(|finding| *finding == FindingRead::IntegrityFailure)
    {
        response.advice.push(advice(
            "finding-integrity-failure",
            "A finding read failed an integrity check or was not current. Its cells are blocked with integrity_failure; show finding:LEAD --depth full names the cause.",
        ));
    }
    Ok(derived)
}

/// One qualified finding read, reduced to what coverage maps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FindingOutcome {
    /// The workspace binds no verifier runtime for the engagement.
    NotBound,
    /// The evidence could not be opened or read. `integrity` when the
    /// cause is an integrity failure.
    Failed { integrity: bool },
    Read {
        current: bool,
        integrity: bool,
        finding: Option<(FindingStatus, Option<Exposure>, Option<VerificationId>)>,
    },
}

fn finding_outcome(
    workspace: &BoundWorkspace,
    store: &ReadStore,
    engagement: &EngagementId,
    lead: &LeadId,
) -> FindingOutcome {
    let evidence = match workspace.open_verifier_evidence(engagement) {
        Ok(evidence) => evidence,
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Missing)) => {
            return FindingOutcome::NotBound;
        }
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Conflict)) => {
            return FindingOutcome::Failed { integrity: true };
        }
        Err(VerifierEvidenceError::Evidence(EvidenceError::ChangedSnapshot)) => {
            return FindingOutcome::Failed { integrity: false };
        }
        Err(VerifierEvidenceError::Evidence(error)) => {
            return FindingOutcome::Failed {
                integrity: ReadError::Evidence(error).code() == ErrorCode::IntegrityFailure,
            };
        }
    };
    match coherent_read::read_qualified(store, &evidence, lead, Audience::Internal, 3) {
        Ok(view) => FindingOutcome::Read {
            current: view.freshness == Freshness::Current,
            integrity: view.computed.status == Status::IntegrityFailure,
            finding: view
                .finding
                .map(|finding| (finding.status, finding.exposure, finding.status_record)),
        },
        Err(ReadError::NoCoherentRead) => FindingOutcome::Failed { integrity: false },
        Err(error) => FindingOutcome::Failed {
            integrity: error.code() == ErrorCode::IntegrityFailure,
        },
    }
}

/// Not bound is unavailable; a failed read is read_failed unless its cause
/// is integrity; a read that is not current (historical) or computes an
/// integrity failure is an integrity failure; a current read with no
/// finding established none.
pub(crate) fn map_finding(outcome: FindingOutcome) -> FindingRead {
    match outcome {
        FindingOutcome::NotBound => FindingRead::Unavailable,
        FindingOutcome::Failed { integrity: true } => FindingRead::IntegrityFailure,
        FindingOutcome::Failed { integrity: false } => FindingRead::ReadFailed,
        FindingOutcome::Read { current: false, .. }
        | FindingOutcome::Read {
            integrity: true, ..
        } => FindingRead::IntegrityFailure,
        FindingOutcome::Read {
            finding: Some((status, exposure, status_record)),
            ..
        } => FindingRead::Finding {
            status,
            exposure,
            status_record,
        },
        FindingOutcome::Read { finding: None, .. } => FindingRead::NotEstablished,
    }
}

pub(crate) fn advice(kind: &str, message: &str) -> Advice {
    Advice {
        level: AdviceLevel::Warn,
        r#type: kind.parse().expect("valid advice type"),
        message: message.parse().expect("valid advice text"),
    }
}

fn pair(owner: &Value, actor: &Value) -> String {
    format!(
        "{}>{}",
        owner.as_str().unwrap_or("-"),
        actor.as_str().unwrap_or("(unauthenticated)")
    )
}

/// One line per cell, then the excluded pairs, the leads that name no cell,
/// what was never inventoried, the counts and the disclosure.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
) -> io::Result<bool> {
    if response.command.as_ref().map(WireText::as_str) != Some("coverage") {
        return Ok(false);
    }
    let Some(coverage) = response.extensions.get("coverage") else {
        return Ok(false);
    };
    write_cells(coverage, separator(format), stdout)?;
    Ok(true)
}

pub(crate) fn separator(format: Format) -> &'static str {
    if format == Format::Pretty {
        "  │  "
    } else {
        "  "
    }
}

/// The text lines of one `coverage` extension.
pub(crate) fn write_cells(
    coverage: &Value,
    separator: &str,
    stdout: &mut impl Write,
) -> io::Result<()> {
    let empty = Vec::new();
    let list = |value: &Value| value.as_array().unwrap_or(&empty).clone();
    for cell in list(&coverage["cells"]) {
        let reasons = list(&cell["reasons"])
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        let basis = list(&cell["basis"])
            .iter()
            .map(|basis| {
                let runs = list(&basis["runs"])
                    .iter()
                    .map(|run| {
                        format!(
                            "{}={}{}",
                            run["run"].as_str().unwrap_or("-"),
                            run["oracle_result"].as_str().unwrap_or("none"),
                            if run["counted"] == Value::Bool(true) {
                                ""
                            } else {
                                "(not counted)"
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "{}:{}[{runs}]",
                    basis["lead"].as_str().unwrap_or("-"),
                    basis["contributes"].as_str().unwrap_or("-")
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let origin = if cell["declared"] == Value::Bool(true) {
            "declared"
        } else {
            "discovered"
        };
        let mut fields = vec![
            "cell".to_owned(),
            cell["resource"].as_str().unwrap_or("-").to_owned(),
            cell["operation"].as_str().unwrap_or("-").to_owned(),
            pair(&cell["owner"], &cell["actor"]),
            cell["state"].as_str().unwrap_or("-").to_owned(),
            origin.to_owned(),
        ];
        if !reasons.is_empty() {
            fields.push(format!("reasons={reasons}"));
        }
        let caveats = list(&cell["caveats"])
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("; ");
        if !caveats.is_empty() {
            fields.push(format!("caveats={caveats}"));
        }
        if !basis.is_empty() {
            fields.push(format!("basis={basis}"));
        }
        let explored = list(&cell["explored"]).len();
        if explored > 0 {
            fields.push(format!("explored_by={explored}"));
        }
        writeln!(stdout, "{}", fields.join(separator))?;
    }
    for excluded in list(&coverage["excluded_pairs"]) {
        writeln!(
            stdout,
            "{}",
            [
                "excluded".to_owned(),
                excluded["resource"].as_str().unwrap_or("-").to_owned(),
                excluded["operation"].as_str().unwrap_or("-").to_owned(),
                pair(&excluded["owner"], &excluded["actor"]),
                format!("audience={}", excluded["audience"].as_str().unwrap_or("-")),
                format!("property={}", excluded["property"].as_str().unwrap_or("-")),
            ]
            .join(separator)
        )?;
    }
    for lead in list(&coverage["unmapped_leads"]) {
        let mut fields = vec![
            "unmapped".to_owned(),
            lead["lead"].as_str().unwrap_or("-").to_owned(),
            lead["reason"].as_str().unwrap_or("-").to_owned(),
        ];
        if lead.get("owner").is_some() {
            fields.push(pair(&lead["owner"], &lead["actor"]));
        }
        writeln!(stdout, "{}", fields.join(separator))?;
    }
    for item in list(&coverage["not_inventoried"]) {
        writeln!(
            stdout,
            "not_inventoried{separator}{}{separator}{}",
            item["kind"].as_str().unwrap_or("-"),
            item["detail"].as_str().unwrap_or("-")
        )?;
    }
    if let Some(counts) = coverage["counts"].as_object() {
        let counts = counts
            .iter()
            .map(|(state, count)| format!("{state}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        writeln!(stdout, "counts{separator}{counts}")?;
    }
    writeln!(
        stdout,
        "disclosure{separator}{}",
        coverage["disclosure"]
            .as_str()
            .unwrap_or(coverage::DISCLOSURE)
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_reads_map_to_coverage_without_guessing() {
        assert_eq!(
            map_finding(FindingOutcome::NotBound),
            FindingRead::Unavailable
        );
        assert_eq!(
            map_finding(FindingOutcome::Failed { integrity: false }),
            FindingRead::ReadFailed
        );
        assert_eq!(
            map_finding(FindingOutcome::Failed { integrity: true }),
            FindingRead::IntegrityFailure
        );
        let verified = Some((
            FindingStatus::Verified,
            Some(Exposure::CrossPrincipal),
            Some("V-1".parse().unwrap()),
        ));
        // A historical read is never current evidence for coverage.
        assert_eq!(
            map_finding(FindingOutcome::Read {
                current: false,
                integrity: false,
                finding: verified.clone(),
            }),
            FindingRead::IntegrityFailure
        );
        assert_eq!(
            map_finding(FindingOutcome::Read {
                current: true,
                integrity: true,
                finding: None,
            }),
            FindingRead::IntegrityFailure
        );
        assert_eq!(
            map_finding(FindingOutcome::Read {
                current: true,
                integrity: false,
                finding: None,
            }),
            FindingRead::NotEstablished
        );
        assert_eq!(
            map_finding(FindingOutcome::Read {
                current: true,
                integrity: false,
                finding: verified,
            }),
            FindingRead::Finding {
                status: FindingStatus::Verified,
                exposure: Some(Exposure::CrossPrincipal),
                status_record: Some("V-1".parse().unwrap()),
            }
        );
    }
}
