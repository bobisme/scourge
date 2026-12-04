//! `scourge next`: up to three read-only actions with reasons, in the fixed
//! order of plan §8.3. It reads only local coordination metadata: no
//! instrument, adapter, evidence store or credential is opened, so it runs
//! under the `read_process` guard.

use std::io::{self, Write};

use scourge_core::{
    ids::{EngagementId, LeadId, WireText},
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
    LeadMissingSlots,
    FindingAwaitingRetestOrReport,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Self::UnknownEffects => "unknown_effects",
            Self::OwedCleanup => "owed_cleanup",
            Self::IntegrityProblem => "integrity_problem",
            Self::LeadReady => "lead_ready",
            Self::LeadMissingSlots => "lead_missing_slots",
            Self::FindingAwaitingRetestOrReport => "finding_awaiting_retest_or_report",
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

pub(crate) struct Suggestion {
    pub(crate) category: Category,
    pub(crate) subject: String,
    pub(crate) reason: &'static str,
    missing: Option<Vec<String>>,
    disputed: bool,
    pub(crate) action: Action,
}

/// Every suggestion in category order. The caller keeps the first [`LIMIT`].
pub(crate) fn suggestions(
    context: &Context,
    scope: &Scope<'_>,
    operator: &std::collections::BTreeMap<
        scourge_core::template::SlotName,
        scourge_core::workspace::TrustedPrincipalSlot,
    >,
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
            action: entry::attention_action(context, None),
        });
    }

    let mut ready = Vec::new();
    let mut missing = Vec::new();
    let mut findings = Vec::new();
    for view in scope.leads(u32::MAX, 0)? {
        if view.has_records {
            // A lead with no true record that was refuted waits on nobody.
            if refutation(&scope.lead_detail(&view.id)?.events).is_some() {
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
            action: entry::action(context, &["verify", view.id.as_str(), "--plan"]),
        });
    }
    found.extend(ready);
    found.extend(missing);
    findings.sort_by_key(|finding| !finding.disputed);
    found.extend(findings);
    debug_assert!(found.is_sorted_by_key(|suggestion| suggestion.category));
    Ok((snapshot, found))
}

fn finding_action(context: &Context, lead: &LeadId) -> Action {
    let finding = format!("finding:{}", lead.as_str());
    entry::action(context, &["show", &finding, "--depth", "full"])
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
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
    let operator = entry::operator_slots(Some(workspace), engagement.as_str());
    let found = store.snapshot(|snapshot| {
        let scope = snapshot.scope(engagement.clone())?;
        suggestions(&context, &scope, &operator).map(|(_, found)| found)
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
        writeln!(stdout, "{}", fields.join(separator))?;
    }
    if let Some(omitted) = response.extensions["suggestions_omitted"]
        .as_u64()
        .filter(|omitted| *omitted > 0)
    {
        writeln!(stdout, "omitted{separator}{omitted}")?;
    }
    Ok(true)
}
