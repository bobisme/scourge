//! `scourge next`: up to three read-only actions with reasons, in the fixed
//! order of plan §8.3, extended by notes/plan.later.md §1.3 (bn-bko): a
//! stalled lead, then untested coverage cells next to a `true` result and the
//! rest by consequence. It reads only local coordination metadata and the
//! engagement's declaration: no instrument, adapter, evidence store or
//! credential is opened, so it runs under the `read_process` guard.

use std::io::{self, Write};

use scourge_core::{
    coverage::{self as cells, Declared, FindingRead, Operation},
    engagement::EngagementDraft,
    ids::{EngagementId, LeadId, WireText},
    ranking::{self, CellSuggestion, Why},
    response::Context,
    store::{StoreError, entry::EntrySnapshot, read::Scope},
    verification::status::{LeadState, ObjectionState, lead_state, objections, refutation},
    wire::{
        Action, ActionEffect, Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, ResponseV1,
    },
    workspace::{BoundWorkspace, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{Format, entry, lead};

/// At most this many actions are suggested.
pub(crate) const LIMIT: usize = 3;

/// The fixed order of plan §8.3. A category earlier in this list is always
/// suggested before any later one.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Category {
    UnknownEffects,
    OwedCleanup,
    IntegrityProblem,
    LeadReady,
    LeadStalled,
    LeadMissingSlots,
    FindingAwaitingRetestOrReport,
    CellAdjacent,
    CellUntested,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Self::UnknownEffects => "unknown_effects",
            Self::OwedCleanup => "owed_cleanup",
            Self::IntegrityProblem => "integrity_problem",
            Self::LeadReady => "lead_ready",
            Self::LeadStalled => "lead_stalled",
            Self::LeadMissingSlots => "lead_missing_slots",
            Self::FindingAwaitingRetestOrReport => "finding_awaiting_retest_or_report",
            Self::CellAdjacent => "cell_adjacent",
            Self::CellUntested => "cell_untested",
        }
    }
}

const LEAD_READY: &str =
    "Every template slot is supplied. The plan shows the experiment and sends nothing.";
const LEAD_MISSING: &str =
    "Template slots are missing. The plan names each one; lead set supplies it.";
/// A finding's status needs its qualified evidence, which `next` does not
/// open, so `next` cannot tell a verified finding (retest) from one whose
/// last answer was false. The full-depth read computes it and hands a
/// current finding on: `retest FINDING --plan` for a verified one, then
/// `report`. Neither is suggested blind from here.
pub(crate) const FINDING: &str = "Verification records are linked. The full read computes the status and hands a finding to retest FINDING --plan or report.";
/// An objection that is not withdrawn: the finding reads disputed until a
/// run published after it decides the finding (§5.5).
pub(crate) const DISPUTED: &str = "An objection is recorded and not withdrawn. The full read shows whether a later run decided it; otherwise a new run or a withdrawal resolves it.";

/// bn-bko: a lead whose latest verify runs at its current revision ended with
/// no valid result. It is not suggested for verify again.
const STALLED: &str = "The latest verify runs of this lead revision ended with no valid result, so they changed nothing that is known. Read the latest run, then change the method: another channel (a documented read route or another principal pair), a narrower claim with lead set, or a stop with lead withdraw or lead defer.";
/// bn-bko: next to a cell where a published verify run read true. `next`
/// does not open the evidence a finding's status needs, so the anchor is the
/// run's result, not a verified finding.
const ADJACENT: &str = "Untested, and next to a cell where a published verify run read true: the same resource with the other operation, or another resource whose item read route has the same shape. map shows its routes; record names the lead that tests it.";
/// bn-bko: the fixed consequence order, with no probability.
const UNTESTED: &str = "Untested, in consequence order: a write before a read, no login before another principal. map shows its routes; record names the lead that tests it. Exploration Teapot recorded is not read here.";

pub(crate) struct Suggestion {
    pub(crate) category: Category,
    pub(crate) subject: String,
    pub(crate) reason: &'static str,
    missing: Option<Vec<String>>,
    disputed: bool,
    /// Category facts beyond the reason: a stall's blocker, a cell's
    /// identity and the lead that would test it.
    detail: Option<Value>,
    pub(crate) action: Action,
}

impl Suggestion {
    /// The resource class of a cell suggestion; `None` for any other.
    pub(crate) fn cell_resource(&self) -> Option<&str> {
        matches!(
            self.category,
            Category::CellAdjacent | Category::CellUntested
        )
        .then(|| self.detail.as_ref()?["cell"]["resource"].as_str())
        .flatten()
    }
}

/// What `next` ranks beyond the attention order: the declared cells and the
/// engagement's stall threshold.
pub(crate) struct Ranking<'a> {
    declared: Declared<'a>,
    stall_after: u64,
}

impl<'a> Ranking<'a> {
    pub(crate) fn new(
        workspace: &'a BoundWorkspace,
        engagement: &EngagementId,
        draft: &'a EngagementDraft,
    ) -> Self {
        Self {
            declared: crate::coverage::declared(
                workspace,
                engagement,
                draft,
                crate::coverage::declared_audience(draft),
            ),
            stall_after: draft
                .settings()
                .stall_after
                .unwrap_or(ranking::DEFAULT_STALL_AFTER),
        }
    }
}

/// Every suggestion in category order. The caller keeps the first [`LIMIT`].
pub(crate) fn suggestions(
    context: &Context,
    scope: &Scope<'_>,
    operator: &std::collections::BTreeMap<
        scourge_core::template::SlotName,
        scourge_core::workspace::TrustedPrincipalSlot,
    >,
    ranked: &Ranking<'_>,
) -> Result<(EntrySnapshot, Vec<Suggestion>), StoreError> {
    // Runs and the chain come from the same projection as status, so status's
    // Next line is the first of these whenever one is present.
    let snapshot = scope.entry_status()?;
    let mut found = Vec::new();
    // An undisposed run with unknown effects comes before a disposed one;
    // both stay in the category (plan §7.5: a disposition changes no effect).
    let attention = &snapshot.run_attention;
    let (disposed, undisposed): (Vec<_>, Vec<_>) = attention
        .unknown_effects
        .iter()
        .cloned()
        .partition(|run| attention.disposed.contains(run));
    for (category, runs, reason) in [
        (
            Category::UnknownEffects,
            &undisposed,
            entry::UNKNOWN_EFFECTS,
        ),
        (
            Category::UnknownEffects,
            &disposed,
            entry::DISPOSED_UNKNOWN_EFFECTS,
        ),
        (
            Category::OwedCleanup,
            &snapshot.run_attention.owed_cleanup,
            entry::PENDING_CLEANUP,
        ),
    ] {
        found.extend(runs.iter().map(|run| Suggestion {
            category,
            subject: run.as_str().to_owned(),
            reason,
            missing: None,
            disputed: false,
            detail: None,
            action: entry::attention_action(context, Some(run)),
        }));
    }
    if snapshot.broken_chain {
        found.push(Suggestion {
            category: Category::IntegrityProblem,
            subject: "chain".to_owned(),
            reason: entry::BROKEN_CHAIN,
            missing: None,
            disputed: false,
            detail: None,
            action: entry::attention_action(context, None),
        });
    }

    let mut ready = Vec::new();
    let mut stalled = Vec::new();
    let mut missing = Vec::new();
    let mut findings = Vec::new();
    for view in scope.leads(u32::MAX, 0)? {
        if view.has_records {
            // A lead with no true record that was refuted waits on nobody.
            if refutation(&scope.lead_detail(&view.id)?.events).is_some() {
                continue;
            }
            if let Some(found) = stall(context, scope, &view.id, view.revision, ranked)? {
                stalled.push(found);
                continue;
            }
            // Disputed findings come first within their category.
            let disputed = view.objections > 0
                && objections(&scope.lead_detail(&view.id)?.events, None)
                    .iter()
                    .any(|standing| standing.state == ObjectionState::Unresolved);
            findings.push(Suggestion {
                category: Category::FindingAwaitingRetestOrReport,
                subject: format!("finding:{}", view.id.as_str()),
                reason: if disputed { DISPUTED } else { FINDING },
                missing: None,
                disputed,
                detail: None,
                action: finding_action(context, &view.id),
            });
            continue;
        }
        let detail = scope.lead_detail(&view.id)?;
        // A withdrawn, duplicate, deferred or blocked lead waits on nobody.
        if lead_state(&detail.events) != LeadState::Open || refutation(&detail.events).is_some() {
            continue;
        }
        // A class with no compiled template has no action: it stays a lead.
        let Some(slots) = lead::missing_slots(&detail.lead, operator) else {
            continue;
        };
        if let Some(found) = stall(context, scope, &view.id, detail.lead.revision, ranked)? {
            stalled.push(found);
            continue;
        }
        let (list, category, reason, slots) = if slots.is_empty() {
            (&mut ready, Category::LeadReady, LEAD_READY, None)
        } else {
            (
                &mut missing,
                Category::LeadMissingSlots,
                LEAD_MISSING,
                Some(slots),
            )
        };
        list.push(Suggestion {
            category,
            subject: view.id.as_str().to_owned(),
            reason,
            missing: slots,
            disputed: false,
            detail: None,
            action: entry::action(context, &["verify", view.id.as_str(), "--plan"]),
        });
    }
    found.extend(ready);
    found.extend(stalled);
    found.extend(missing);
    findings.sort_by_key(|finding| !finding.disputed);
    found.extend(findings);
    found.extend(cell_suggestions(context, scope, operator, ranked)?);
    debug_assert!(found.is_sorted_by_key(|suggestion| suggestion.category));
    Ok((snapshot, found))
}

/// The lead's stall, when its latest verify runs at `revision` reach the
/// engagement's `stall_after` with no valid result.
fn stall(
    context: &Context,
    scope: &Scope<'_>,
    lead: &LeadId,
    revision: u64,
    ranked: &Ranking<'_>,
) -> Result<Option<Suggestion>, StoreError> {
    let attempts = scope.lead_attempts(lead)?;
    let Some(found) = ranking::stall(&attempts, revision, ranked.stall_after) else {
        return Ok(None);
    };
    let latest = found.runs.last().expect("a stall has runs");
    Ok(Some(Suggestion {
        category: Category::LeadStalled,
        subject: lead.as_str().to_owned(),
        reason: STALLED,
        missing: None,
        disputed: false,
        detail: Some(json!({
            "blocker": found.blocker,
            "repeated": found.repeated,
            "stall_after": ranked.stall_after,
            "runs": found.runs,
        })),
        action: entry::action(context, &["show", latest.as_str()]),
    }))
}

/// Untested cells to explore, as coverage derives them from coordination
/// metadata alone: a lead with a published `true` result is read as
/// unavailable, so its cells are blocked and serve as anchors.
fn cell_suggestions(
    context: &Context,
    scope: &Scope<'_>,
    operator: &std::collections::BTreeMap<
        scourge_core::template::SlotName,
        scourge_core::workspace::TrustedPrincipalSlot,
    >,
    ranked: &Ranking<'_>,
) -> Result<Vec<Suggestion>, StoreError> {
    let declared = &ranked.declared;
    let (leads, discovered) = scope.coverage_inputs()?;
    let findings = leads
        .iter()
        .filter(|input| cells::needs_finding(declared, input))
        .map(|input| (input.lead.lead_id.clone(), FindingRead::Unavailable))
        .collect();
    let coverage = cells::derive(declared, &leads, &discovered, &findings);
    let bound = |slot: &str| {
        operator
            .iter()
            .find(|(name, _)| name.as_str() == slot)
            .map(|(_, bound)| bound.principal.as_str().to_owned())
    };
    let (owner, other) = (bound("owner"), bound("other"));
    let found = ranking::cells(
        &coverage,
        declared.registry,
        owner.as_deref(),
        other.as_deref(),
    );
    Ok(found
        .into_iter()
        .filter_map(|cell| {
            cell_suggestion(context, declared, &cell, owner.is_some(), other.as_deref())
        })
        .collect())
}

fn cell_suggestion(
    context: &Context,
    declared: &Declared<'_>,
    cell: &CellSuggestion,
    owner_bound: bool,
    other_bound: Option<&str>,
) -> Option<Suggestion> {
    let key = &cell.key;
    // A lead treats its other principal and no login, so a no-login cell is
    // tested by a lead that names any other principal.
    let other = match &key.actor {
        Some(actor) => actor.clone(),
        None => match other_bound {
            Some(other) => other.to_owned(),
            None => declared
                .principals
                .keys()
                .map(|label| label.as_str())
                .find(|label| *label != key.owner)?
                .to_owned(),
        },
    };
    let actor = key.actor.as_deref().unwrap_or("anon");
    let (class, verb) = match key.operation {
        Operation::Read => ("web-authz/private-object-read", "read"),
        Operation::Write => ("web-authz/state-change", "change"),
    };
    let text = match &key.actor {
        Some(actor) => format!("{actor} may {verb} {}'s {}", key.owner, cell.property),
        None => format!(
            "anyone without a login may {verb} {}'s {}",
            key.owner, cell.property
        ),
    };
    let other_slot = format!("other={other}");
    let owner_slot = format!("owner={}", key.owner);
    let mut argv = vec![
        "lead",
        "add",
        text.as_str(),
        "--class",
        class,
        "--property",
        cell.property.as_str(),
    ];
    // An operator-bound slot is never supplied by a lead.
    if other_bound.is_none() {
        argv.extend(["--slot", other_slot.as_str()]);
    }
    if !owner_bound {
        argv.extend(["--slot", owner_slot.as_str()]);
    }
    let record = entry::action(context, &argv);
    let (category, reason, anchor) = match &cell.why {
        Why::Adjacent { anchor, relation } => (
            Category::CellAdjacent,
            ADJACENT,
            Some(json!({
                "resource": anchor.resource,
                "operation": anchor.operation,
                "owner": anchor.owner,
                "actor": anchor.actor,
                "relation": relation.as_str(),
            })),
        ),
        Why::Consequence => (Category::CellUntested, UNTESTED, None),
    };
    let mut detail = json!({
        "cell": {
            "resource": key.resource,
            "operation": key.operation,
            "owner": key.owner,
            "actor": key.actor,
            "property": cell.property,
        },
        "record": record.argv,
    });
    if let Some(anchor) = anchor {
        detail["anchor"] = anchor;
    }
    Some(Suggestion {
        category,
        subject: format!(
            "{}/{} {}>{actor}",
            key.resource.trim_start_matches("resource."),
            key.operation.as_str(),
            key.owner
        ),
        reason,
        missing: None,
        disputed: false,
        detail: Some(detail),
        action: entry::action(context, &["map"]),
    })
}

fn finding_action(context: &Context, lead: &LeadId) -> Action {
    let finding = format!("finding:{}", lead.as_str());
    entry::action(context, &["show", &finding, "--depth", "full"])
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let store = match workspace.open_coordination() {
        Ok(store) => store,
        Err(WorkspaceError::CoordinationUnavailable) => {
            let mut response = context.blocked(vec![ErrorCode::CapabilityUnavailable]);
            response.advice.push(Advice {
                level: AdviceLevel::Warn,
                r#type: "coordination-unavailable"
                    .parse()
                    .expect("valid advice type"),
                message: "The bound workspace has no initialized coordination store."
                    .parse()
                    .expect("valid advice text"),
            });
            return response;
        }
        Err(error) => return crate::workspace_failure(&context, error),
    };
    let Ok(draft) = crate::coverage::parse_draft(declaration) else {
        return crate::workspace_failure(&context, WorkspaceError::InvalidEngagement);
    };
    let ranked = Ranking::new(workspace, &engagement, &draft);
    let operator = entry::operator_slots(Some(workspace), engagement.as_str());
    let found = store.snapshot(|snapshot| {
        let scope = snapshot.scope(engagement.clone())?;
        suggestions(&context, &scope, &operator, &ranked).map(|(_, found)| found)
    });
    let found = match found {
        Ok(found) => found,
        Err(error) => {
            let code = error.error_code();
            return crate::name_store_file(
                context.failure(
                    code,
                    "Could not read local coordination metadata.",
                    CommitStatus::NotCommitted,
                    Effect::None,
                ),
                Some(&error),
            );
        }
    };
    project(&context, found)
}

fn project(context: &Context, found: Vec<Suggestion>) -> ResponseV1 {
    let omitted = found.len().saturating_sub(LIMIT);
    let mut response = context.success(if found.is_empty() { "none" } else { "next" });
    let mut suggestions = Vec::new();
    for suggestion in found.into_iter().take(LIMIT) {
        let mut item = json!({
            "category": suggestion.category.as_str(),
            "subject": suggestion.subject,
            "reason": suggestion.reason,
            "effects": suggestion.action.effects,
        });
        if let Some(missing) = suggestion.missing {
            item["missing"] = json!(missing);
        }
        if suggestion.disputed {
            item["disputed"] = json!(true);
        }
        if let Some(Value::Object(detail)) = suggestion.detail {
            for (name, value) in detail {
                item[name] = value;
            }
        }
        suggestions.push(item);
        debug_assert_eq!(suggestion.action.effects, ActionEffect::None);
        response.next.push(suggestion.action);
    }
    response
        .extensions
        .insert("suggestions".into(), Value::Array(suggestions));
    response
        .extensions
        .insert("suggestions_omitted".into(), json!(omitted));
    response
}

/// One line per suggestion, in order; `next` lines follow with the argv.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
) -> io::Result<bool> {
    if response.command.as_ref().map(WireText::as_str) != Some("next") {
        return Ok(false);
    }
    let Some(suggestions) = response
        .extensions
        .get("suggestions")
        .and_then(Value::as_array)
    else {
        return Ok(false);
    };
    let separator = if format == Format::Pretty {
        "  │  "
    } else {
        "  "
    };
    if suggestions.is_empty() {
        writeln!(
            stdout,
            "next{separator}none{separator}No run needs attention and no open lead or finding awaits an action."
        )?;
    }
    for (index, item) in suggestions.iter().enumerate() {
        let mut fields = vec![
            (index + 1).to_string(),
            item["category"].as_str().unwrap_or("-").to_owned(),
            item["subject"].as_str().unwrap_or("-").to_owned(),
            item["reason"].as_str().unwrap_or("-").to_owned(),
        ];
        if let Some(missing) = item["missing"].as_array() {
            let names = missing
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",");
            fields.push(format!("missing={names}"));
        }
        if let Some(blocker) = item["blocker"].as_str() {
            fields.push(format!(
                "blocker={}  runs={}",
                crate::escape_control(blocker),
                item["runs"].as_array().map_or(0, Vec::len)
            ));
        }
        writeln!(stdout, "{}", fields.join(separator))?;
        if let Some(record) = item["record"].as_array() {
            let argv: Vec<String> = record
                .iter()
                .filter_map(Value::as_str)
                .map(crate::shell_quote)
                .collect();
            writeln!(stdout, "record{separator}{}", argv.join(" "))?;
        }
    }
    if let Some(omitted) = response.extensions["suggestions_omitted"]
        .as_u64()
        .filter(|omitted| *omitted > 0)
    {
        writeln!(stdout, "omitted{separator}{omitted}")?;
    }
    Ok(true)
}
