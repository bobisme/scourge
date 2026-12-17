//! `scourge handoff`: bounded continuation context for a successor agent
//! (plan §8.3; evaluation §7, Handoff). It reads the same local coordination
//! snapshot `status` and `next` read, so it opens no instrument, adapter,
//! evidence store or credential and runs under the `read_process` guard.
//!
//! The successor must be able to name the target and claim, the strongest
//! caveat, the unknown effects and the next action from this output alone.
//! Those fields are never dropped. Lead and finding entries are dropped from
//! the end, with a count, until the encoded response fits the byte bound.

use std::io::{self, Write};

use clap::Args;
use scourge_core::{
    domain::LeadRevision,
    engagement::EngagementDraft,
    ids::{EngagementId, RunId},
    operator_registry::OperatorRegistry,
    response::Context,
    store::{
        StoreError,
        read::Scope,
        work_links::{WorkLink, WorkTarget},
    },
    template::{ClaimClass, SlotKind, Templates},
    verification::status::{LeadState, ObjectionState, lead_state, objections},
    wire::{
        self, Action, Advice, AdviceLevel, CommitStatus, Custody, Effect, ErrorCode, ResponseV1,
    },
    workspace::{BoundWorkspace, WorkspaceError},
};
use serde_json::{Map, Value, json};

use crate::{Format, boundary, entry, next, shell_quote};

/// The default bound on the encoded response.
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024;
/// The smallest bound. The fixed fields and one action must always fit.
pub const MIN_MAX_BYTES: usize = 4 * 1024;
/// The largest bound.
pub const MAX_MAX_BYTES: usize = 256 * 1024;
const LABEL_CHARS: usize = 96;

#[derive(Args, Clone, Debug, Eq, PartialEq)]
pub struct HandoffArgs {
    /// Largest encoded response in bytes. Entries beyond it are counted, not listed.
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = DEFAULT_MAX_BYTES,
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(MIN_MAX_BYTES as u64..=MAX_MAX_BYTES as u64),
    )]
    pub max_bytes: usize,
    /// Hand off one worker's slice of the surface: slice K of --of N, split
    /// by resource class. Read-only, like the rest of handoff.
    #[arg(
        long,
        value_name = "K",
        requires = "of",
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(1..),
    )]
    pub slice: Option<usize>,
    /// How many slices the surface is split into (with --slice).
    #[arg(
        long,
        value_name = "N",
        requires = "slice",
        value_parser = clap::builder::RangedU64ValueParser::<usize>::new()
            .range(1..=scourge_core::coverage::MAX_SLICES as u64),
    )]
    pub of: Option<usize>,
}

impl Default for HandoffArgs {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            slice: None,
            of: None,
        }
    }
}

const FINDING_UNREAD: &str = "Verification records are linked. This read does not compute the finding's status; show finding:LEAD --depth full does. Do not report it as verified until that read says so.";
const LEAD_ONLY: &str = "A lead is an observation, not a finding. Verification requires independent controls and retained evidence.";
const UNKNOWN_RULE: &str =
    "Do not repeat or retry these runs. Read each with show RUN and recover its evidence first.";
const NO_UNKNOWN: &str = "No run with unknown effects is recorded in local coordination state.";

/// Control characters become spaces, so a recorded claim cannot add a line,
/// an escape sequence or a label of its own. The text is cut at a character
/// count, never inside a character.
fn plain(text: &str, limit: usize) -> String {
    let mut clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(limit + 1)
        .collect();
    if clean.chars().count() > limit {
        clean = clean.chars().take(limit).collect();
        clean.push_str("...");
    }
    clean.trim().to_owned()
}

struct Gathered {
    snapshot: scourge_core::store::entry::EntrySnapshot,
    entries: Vec<Entry>,
    first_action: Option<(String, &'static str, Action)>,
    /// The worker's slice, with `--slice K --of N` (M3.6a).
    slice: Option<scourge_core::coverage::Slice>,
    /// The slice's work items, newest first and bounded, and their total
    /// (M3.6c).
    slice_items: (Vec<String>, usize),
}

/// The most work items named per slice or finding; `work list` lists all.
const WORK_ITEMS: usize = 4;

/// The work items linked to `target`, newest first, at most [`WORK_ITEMS`],
/// and how many there are. The item IDs are shown as given and never
/// resolved: a link changes no state (INV-29).
fn work_items(links: &[WorkLink], target: &WorkTarget) -> (Vec<String>, usize) {
    let all: Vec<_> = links.iter().filter(|link| &link.target == target).collect();
    let shown = all
        .iter()
        .take(WORK_ITEMS)
        .map(|link| plain(&link.item, LABEL_CHARS))
        .collect();
    (shown, all.len())
}

struct Entry {
    finding: bool,
    disputed: bool,
    /// The declared resource class of the lead's property, if any.
    resource: Option<String>,
    json: Value,
}

/// The parts of a lead's claim that are structural and declared. `reads` is
/// the operator registry of the engagement's runtime binding, `None` when no
/// binding resolves: a lead's read route is shown only when the bound
/// registry documents it for the declared property's resource (bn-b9xy).
fn claim_fields(
    lead: &LeadRevision,
    draft: &EngagementDraft,
    reads: Option<Option<&OperatorRegistry>>,
) -> Map<String, Value> {
    let mut fields = Map::new();
    let template = lead
        .class
        .as_ref()
        .and_then(|class| class.as_str().parse::<ClaimClass>().ok())
        .and_then(|class| Templates::template(&class).map(|template| (class, template)));
    let Some((class, template)) = template else {
        return fields;
    };
    fields.insert("class".into(), class.as_str().into());
    let resource = lead.property.as_ref().and_then(|property| {
        draft
            .properties()
            .iter()
            .find(|(name, _)| name.as_str() == property.as_str())
            .map(|(_, declared)| declared.resource.as_str().to_owned())
    });
    if let (Some(property), Some(_)) = (&lead.property, &resource) {
        fields.insert("property".into(), property.as_str().into());
    }
    let lead_value = |name: &str| {
        lead.slots
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .and_then(|(_, value)| value.as_str())
    };
    let mut slots: Map<String, Value> = template
        .template
        .slots
        .iter()
        .filter(|(_, declaration)| declaration.kind == SlotKind::Principal)
        .filter_map(|(name, _)| {
            let value = lead_value(name.as_str())?;
            draft
                .principals()
                .keys()
                .any(|principal| principal.as_str() == value)
                .then(|| (name.as_str().to_owned(), value.into()))
        })
        .collect();
    // A lead-named read route is a registered operation reference, never
    // target content: it is shown when the bound registry documents it.
    if template.template.slots.iter().any(|(name, declaration)| {
        name.as_str() == "read" && declaration.kind == SlotKind::Selector
    }) && let (Some(value), Some(resource), Some(registry)) =
        (lead_value("read"), &resource, reads)
        && scourge_core::documented_reads(registry, resource)
            .iter()
            .any(|route| route == value)
    {
        slots.insert("read".into(), value.into());
    }
    if !slots.is_empty() {
        fields.insert("slots".into(), Value::Object(slots));
    }
    fields
}

fn gather(
    context: &Context,
    draft: &EngagementDraft,
    scope: &Scope<'_>,
    operator: &std::collections::BTreeMap<
        scourge_core::template::SlotName,
        scourge_core::workspace::TrustedPrincipalSlot,
    >,
    reads: Option<Option<&OperatorRegistry>>,
    ranked: &next::Ranking<'_>,
    slicing: Option<(&scourge_core::coverage::Declared<'_>, usize, usize)>,
) -> Result<Gathered, StoreError> {
    let (snapshot, suggestions) = next::suggestions(context, scope, operator, ranked)?;
    let slice = match slicing {
        Some((declared, index, of)) => {
            let (_, discovered) = scope.coverage_inputs()?;
            scourge_core::coverage::slices(declared, &discovered, of)
                .into_iter()
                .nth(index - 1)
        }
        None => None,
    };
    let first_action = match &slice {
        // A slice's worker records leads on its own cells: the first cell
        // `next` suggests inside the slice, else the global order.
        Some(slice) => suggestions
            .iter()
            .position(|s| {
                s.cell_resource()
                    .is_some_and(|resource| slice.resources.iter().any(|own| own == resource))
            })
            .or_else(|| {
                suggestions.iter().position(|s| {
                    !matches!(
                        s.category,
                        next::Category::CellAdjacent | next::Category::CellUntested
                    )
                })
            }),
        // Untested cells are exploration, not recorded work a successor
        // continues: with nothing recorded the handoff still points at lead add.
        None => suggestions.iter().position(|s| {
            !matches!(
                s.category,
                next::Category::CellAdjacent | next::Category::CellUntested
            )
        }),
    }
    .map(|index| {
        let s = suggestions.into_iter().nth(index).expect("found above");
        (s.subject, s.reason, s.action)
    });
    let (links, _) = scope.work_links()?;
    let slice_items = slice.as_ref().map_or_else(Default::default, |slice| {
        work_items(
            &links,
            &WorkTarget::Slice {
                index: slice.index,
                of: slice.of,
            },
        )
    });
    let mut findings = Vec::new();
    let mut open = Vec::new();
    let mut closed = Vec::new();
    for view in scope.leads(u32::MAX, 0)? {
        let detail = scope.lead_detail(&view.id)?;
        let state = lead_state(&detail.events);
        let standing = objections(&detail.events, None);
        let unresolved = standing
            .iter()
            .filter(|s| s.state == ObjectionState::Unresolved)
            .count();
        let disputed = view.has_records && unresolved > 0;
        let mut item = Map::new();
        item.insert("id".into(), view.id.as_str().into());
        // Lead text, free-form class and property names, policy and slot
        // values can hold target content or secrets, so every read withholds
        // them. The claim is named by what the operator declared and the
        // verifier compiled: a registered class, a declared property and
        // declared principals in the template's slots.
        item.insert("text_withheld".into(), true.into());
        let claim = claim_fields(&detail.lead, draft, reads);
        let resource = detail.lead.property.as_ref().and_then(|property| {
            draft
                .properties()
                .iter()
                .find(|(name, _)| name.as_str() == property.as_str())
                .map(|(_, declared)| declared.resource.as_str().to_owned())
        });
        for (key, value) in claim {
            item.insert(key, value);
        }
        let (kind, caveat) = if view.has_records {
            item.insert(
                "finding".into(),
                format!("finding:{}", view.id.as_str()).into(),
            );
            item.insert(
                "objections".into(),
                json!({"total": standing.len(), "unresolved": unresolved}),
            );
            let (items, total) = work_items(
                &links,
                &WorkTarget::Finding {
                    lead: view.id.clone(),
                },
            );
            if total > 0 {
                item.insert("work_items".into(), json!({"items": items, "total": total}));
            }
            if disputed {
                ("disputed", "disputed")
            } else {
                ("linked_records", "status_unread")
            }
        } else {
            (
                match state {
                    LeadState::Open => "open",
                    LeadState::Withdrawn => "withdrawn",
                    LeadState::Duplicate => "duplicate",
                    LeadState::Deferred => "deferred",
                    LeadState::Blocked => "blocked",
                },
                "lead_only",
            )
        };
        item.insert("state".into(), kind.into());
        item.insert("caveat".into(), caveat.into());
        let entry = Entry {
            finding: view.has_records,
            disputed,
            resource,
            json: Value::Object(item),
        };
        if view.has_records {
            findings.push(entry);
        } else if state == LeadState::Open {
            open.push(entry);
        } else {
            closed.push(entry);
        }
    }
    // Disputed findings first, then the rest of the findings, open leads and
    // leads that wait on nobody.
    findings.sort_by_key(|entry| !entry.disputed);
    let entries = findings
        .into_iter()
        .chain(open)
        .chain(closed)
        // A slice lists only the leads on its own resource classes.
        .filter(|entry| {
            slice.as_ref().is_none_or(|slice| {
                entry
                    .resource
                    .as_ref()
                    .is_some_and(|resource| slice.resources.contains(resource))
            })
        })
        .collect();
    Ok(Gathered {
        snapshot,
        entries,
        first_action,
        slice,
        slice_items,
    })
}

/// Everything the bound shapes except the entry list and the run lists.
struct Frame {
    base: ResponseV1,
    fixed: Map<String, Value>,
    unknown: Vec<String>,
    owed: Vec<String>,
    entries: Vec<Value>,
    /// A slice's fixed fields, and its cells (M3.6a).
    slice: Option<(Map<String, Value>, Vec<Value>)>,
}

impl Frame {
    /// The response with at most `entries` entries, `cells` slice cells and
    /// `runs` run IDs per list.
    fn render(&self, entries: usize, cells: usize, runs: usize) -> ResponseV1 {
        let mut response = self.base.clone();
        let mut handoff = self.fixed.clone();
        if let Some((fields, all)) = &self.slice {
            let mut slice = fields.clone();
            let shown = cells.min(all.len());
            slice.insert("cells".into(), all[..shown].to_vec().into());
            slice.insert("cells_omitted".into(), (all.len() - shown).into());
            handoff.insert("slice".into(), Value::Object(slice));
        }
        for (key, ids, rule) in [
            ("unknown_effects", &self.unknown, Some(UNKNOWN_RULE)),
            ("owed_cleanup", &self.owed, None),
        ] {
            let mut section = Map::new();
            section.insert("count".into(), ids.len().into());
            section.insert(
                "runs".into(),
                ids.iter().take(runs).cloned().collect::<Vec<_>>().into(),
            );
            section.insert("omitted".into(), ids.len().saturating_sub(runs).into());
            section.insert(
                "note".into(),
                match (ids.is_empty(), rule) {
                    (true, Some(_)) => NO_UNKNOWN,
                    (true, None) => "No cleanup obligation is recorded as owed.",
                    (false, Some(rule)) => rule,
                    (false, None) => "Review each run before continuing.",
                }
                .into(),
            );
            handoff.insert(key.into(), Value::Object(section));
        }
        let shown = entries.min(self.entries.len());
        handoff.insert("entries".into(), self.entries[..shown].to_vec().into());
        handoff.insert(
            "entries_omitted".into(),
            (self.entries.len() - shown).into(),
        );
        response
            .extensions
            .insert("handoff".into(), Value::Object(handoff));
        response
    }

    fn encoded(response: &ResponseV1) -> usize {
        wire::to_vec(response).map_or(usize::MAX, |bytes| bytes.len() + 1)
    }

    /// The fullest response within `max` bytes. Entries go first, from the
    /// end, then a slice's cells, from the end; run IDs go only if the fixed
    /// fields alone are too large.
    fn fit(&self, max: usize) -> ResponseV1 {
        let all_runs = self.unknown.len().max(self.owed.len());
        let all_cells = self.slice.as_ref().map_or(0, |(_, cells)| cells.len());
        let full = self.render(self.entries.len(), all_cells, all_runs);
        if Self::encoded(&full) <= max {
            return full;
        }
        // The largest count in 0..=total whose render fits.
        let largest = |total: usize, render: &dyn Fn(usize) -> ResponseV1| {
            let (mut low, mut high) = (0, total);
            while low < high {
                let mid = low + (high - low).div_ceil(2);
                if Self::encoded(&render(mid)) <= max {
                    low = mid;
                } else {
                    high = mid - 1;
                }
            }
            low
        };
        let mut runs = all_runs;
        loop {
            let entries = largest(self.entries.len(), &|n| self.render(n, all_cells, runs));
            let cells = if entries == 0 {
                largest(all_cells, &|n| self.render(0, n, runs))
            } else {
                all_cells
            };
            let fitted = self.render(entries, cells, runs);
            if Self::encoded(&fitted) <= max || runs == 0 {
                return fitted;
            }
            runs /= 2;
        }
    }
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &HandoffArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    // `--slice K --of N`: K must name one of the N slices (M3.6a).
    let slicing = match (args.slice, args.of) {
        (Some(index), Some(of)) if (1..=of).contains(&index) => Some((index, of)),
        (Some(index), Some(of)) => {
            let mut response = context.failure(
                ErrorCode::UsageError,
                "--slice must name one of the --of slices, 1 to N.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
            response
                .extensions
                .insert("slice".into(), json!({"index": index, "of": of}));
            return response;
        }
        _ => None,
    };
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
    let Ok(draft) = draft else {
        return crate::workspace_failure(&context, WorkspaceError::InvalidEngagement);
    };
    let operator = entry::operator_slots(Some(workspace), engagement.as_str());
    let reads = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .ok()
        .map(|binding| binding.registry.as_ref());
    let ranked = next::Ranking::new(workspace, &engagement, &draft);
    let declared = crate::coverage::declared(
        workspace,
        &engagement,
        &draft,
        crate::coverage::declared_audience(&draft),
    );
    let gathered = store.snapshot(|snapshot| {
        let scope = snapshot.scope(engagement.clone())?;
        gather(
            &context,
            &draft,
            &scope,
            &operator,
            reads,
            &ranked,
            slicing.map(|(index, of)| (&declared, index, of)),
        )
    });
    let gathered = match gathered {
        Ok(gathered) => gathered,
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
    let isolated = draft.settings().required_custody == Custody::Isolated;
    let origin = workspace
        .authority
        .verifier_runtime
        .get(engagement.as_str())
        .map(|runtime| runtime.origin.as_str().to_owned());
    let bindings = json!({
        "runtime_bound": workspace
            .resolve_verifier_runtime(engagement.as_str())
            .is_ok(),
        "operator_slots": operator
            .iter()
            .map(|(slot, bound)| (slot.as_str().to_owned(), Value::from(bound.principal.as_str())))
            .collect::<Map<String, Value>>(),
    });
    project(
        &context,
        args,
        gathered,
        &engagement,
        origin,
        &draft,
        isolated,
        bindings,
    )
}

#[allow(clippy::too_many_arguments)]
fn project(
    context: &Context,
    args: &HandoffArgs,
    gathered: Gathered,
    engagement: &EngagementId,
    origin: Option<String>,
    draft: &EngagementDraft,
    isolated: bool,
    bindings: Value,
) -> ResponseV1 {
    let Gathered {
        snapshot,
        entries,
        first_action,
        slice,
        slice_items,
    } = gathered;
    let mut response = context.success("handoff");
    let ids = |runs: &[RunId]| {
        runs.iter()
            .map(|run| run.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    let unknown = ids(&snapshot.run_attention.unknown_effects);
    let owed = ids(&snapshot.run_attention.owed_cleanup);
    let any_disputed = entries.iter().any(|entry| entry.disputed);
    let any_finding = entries.iter().any(|entry| entry.finding);
    let any_lead = entries.iter().any(|entry| !entry.finding);

    // Caveats from strongest to weakest, in the order of plan §8.3 that
    // `next` and status use: unknown effects, owed cleanup, integrity. The
    // first one is the strongest.
    let mut caveats: Vec<(&str, &str)> = Vec::new();
    if !unknown.is_empty() {
        caveats.push(("unknown_effects", entry::UNKNOWN_EFFECTS));
        response.blockers.push(ErrorCode::EffectUnknown);
    }
    if !owed.is_empty() {
        caveats.push(("owed_cleanup", entry::PENDING_CLEANUP));
        response.blockers.push(ErrorCode::ConflictingRun);
    }
    if snapshot.broken_chain {
        caveats.push(("broken_chain", entry::BROKEN_CHAIN));
        response.blockers.push(ErrorCode::IntegrityFailure);
    }
    if any_disputed {
        caveats.push(("disputed", next::DISPUTED));
    }
    if any_finding {
        caveats.push(("status_unread", FINDING_UNREAD));
    }
    if any_lead {
        caveats.push(("lead_only", LEAD_ONLY));
    }
    caveats.push((
        "shared_state",
        if isolated {
            boundary::STATE_CAVEAT
        } else {
            entry::STATE_CAVEAT
        },
    ));
    let strongest = caveats[0];

    // The claim the next action concerns, else the first finding, else the
    // first lead.
    let subject = first_action.as_ref().map(|(subject, ..)| subject.as_str());
    let focus = entries
        .iter()
        .find(|entry| {
            let json = &entry.json;
            subject.is_some_and(|s| {
                json["id"].as_str() == Some(s) || json["finding"].as_str() == Some(s)
            })
        })
        .or_else(|| entries.first())
        .map(|entry| {
            let json = &entry.json;
            let mut claim = Map::new();
            for key in ["id", "class", "property", "slots", "state", "caveat"] {
                if let Some(value) = json.get(key) {
                    claim.insert(key.into(), value.clone());
                }
            }
            claim.insert("text_withheld".into(), true.into());
            Value::Object(claim)
        });

    let (next_action, next_reason) = match first_action {
        Some((_, reason, action)) => (action, reason.to_owned()),
        None if entries.is_empty() => (
            entry::action(&Context::default(), &["lead", "add", "--help"]),
            "No lead is recorded. Record one from what you observed.".to_owned(),
        ),
        None => (
            entry::action(context, &["list", "leads"]),
            "No run needs attention and no lead or finding awaits an action.".to_owned(),
        ),
    };

    let mut fixed = Map::new();
    fixed.insert("bound_bytes".into(), args.max_bytes.into());
    fixed.insert(
        "target".into(),
        json!({
            "engagement": plain(engagement.as_str(), LABEL_CHARS),
            "origin": origin,
            "required_custody": draft.settings().required_custody,
            "pass_ref": draft.settings().pass_ref,
        }),
    );
    fixed.insert("claim".into(), focus.unwrap_or(Value::Null));
    fixed.insert(
        "caveat".into(),
        json!({"code": strongest.0, "text": strongest.1}),
    );
    fixed.insert(
        "caveats".into(),
        caveats
            .iter()
            .map(|(code, text)| json!({"code": code, "text": text}))
            .collect::<Vec<_>>()
            .into(),
    );
    fixed.insert(
        "next_action".into(),
        json!({
            "argv": next_action.argv,
            "effects": next_action.effects,
            "reason": next_reason,
        }),
    );
    fixed.insert(
        "counts".into(),
        json!({
            "leads": snapshot.leads,
            "linked_records": snapshot.linked_records,
            "runs": snapshot.runs,
            "attention_runs": snapshot.attention_runs,
        }),
    );
    fixed.insert(
        "integrity".into(),
        json!({"chain": if snapshot.broken_chain { "broken" } else { "intact_structure_only" }}),
    );
    response.next.push(next_action);
    // A worker's slice: its resource classes and cells, and the authority
    // and bindings it works under. A role prompt grants nothing; this does
    // not either: it names what the engagement already allows.
    let slice = slice.map(|slice| {
        let mut fields = Map::new();
        fields.insert("index".into(), slice.index.into());
        fields.insert("of".into(), slice.of.into());
        fields.insert("resources".into(), json!(slice.resources));
        fields.insert("cells_total".into(), slice.cells.len().into());
        fields.insert(
            "authority".into(),
            json!({
                "pass_ref": draft.settings().pass_ref,
                "allow_effects": draft.settings().allow_effects,
                "required_custody": draft.settings().required_custody,
                "principals": draft
                    .principals()
                    .keys()
                    .map(|label| label.as_str())
                    .collect::<Vec<_>>(),
            }),
        );
        fields.insert("bindings".into(), bindings);
        if slice_items.1 > 0 {
            fields.insert(
                "work_items".into(),
                json!({"items": slice_items.0, "total": slice_items.1}),
            );
        }
        fields.insert(
            "note".into(),
            "Record leads on this slice's cells only. scourge coverage derives their states."
                .into(),
        );
        let cells = slice
            .cells
            .iter()
            .map(|cell| serde_json::to_value(cell).expect("a cell serializes"))
            .collect();
        (fields, cells)
    });
    let frame = Frame {
        base: response,
        fixed,
        unknown,
        owed,
        entries: entries.into_iter().map(|entry| entry.json).collect(),
        slice,
    };
    frame.fit(args.max_bytes)
}

/// `class C  property P  slots a=b`: only declared, structural parts. The
/// lead's text is never printed.
fn describe(item: &Value) -> String {
    let mut parts = Vec::new();
    for key in ["class", "property"] {
        if let Some(value) = item[key].as_str() {
            parts.push(format!("{key} {value}"));
        }
    }
    if let Some(slots) = item["slots"].as_object() {
        let slots: Vec<_> = slots
            .iter()
            .map(|(name, value)| format!("{name}={}", value.as_str().unwrap_or("-")))
            .collect();
        parts.push(format!("slots {}", slots.join(",")));
    }
    parts.push("text withheld".to_owned());
    parts.join("  ")
}

/// Fixed labels, then one line per entry. A recorded value never starts a
/// line, so it cannot pose as a label.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    out: &mut impl Write,
) -> io::Result<bool> {
    if response.command.as_ref().map(|word| word.as_str()) != Some("handoff") {
        return Ok(false);
    }
    let Some(handoff) = response.extensions.get("handoff") else {
        return Ok(false);
    };
    let text = |value: &Value| value.as_str().unwrap_or("-").to_owned();
    let target = &handoff["target"];
    let origin = target["origin"].as_str().unwrap_or("none bound");
    let separator = if format == Format::Pretty {
        "  │  "
    } else {
        "  "
    };
    writeln!(
        out,
        "Target{separator}engagement {}{separator}origin {origin}{separator}custody {}{separator}pass {}",
        text(&target["engagement"]),
        text(&target["required_custody"]),
        text(&target["pass_ref"]),
    )?;
    let slice = &handoff["slice"];
    if slice.is_object() {
        let resources: Vec<&str> = slice["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        writeln!(
            out,
            "Slice{separator}{} of {}{separator}{} cell(s){separator}{}",
            slice["index"],
            slice["of"],
            slice["cells_total"],
            if resources.is_empty() {
                "no resource class".to_owned()
            } else {
                resources.join(",")
            },
        )?;
        if let Some(items) = slice["work_items"]["items"].as_array() {
            writeln!(
                out,
                "Work items{separator}{} linked{separator}{}",
                slice["work_items"]["total"],
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(","),
            )?;
        }
    }
    let claim = &handoff["claim"];
    if claim.is_null() {
        writeln!(out, "Claim{separator}none recorded")?;
    } else {
        writeln!(
            out,
            "Claim{separator}{}{separator}{}{separator}{}",
            text(&claim["id"]),
            text(&claim["state"]),
            describe(claim),
        )?;
    }
    writeln!(
        out,
        "Caveat{separator}{}{separator}{}",
        text(&handoff["caveat"]["code"]),
        text(&handoff["caveat"]["text"]),
    )?;
    for (label, key) in [
        ("Unknown effects", "unknown_effects"),
        ("Cleanup owed", "owed_cleanup"),
    ] {
        let section = &handoff[key];
        let runs = section["runs"]
            .as_array()
            .map(|runs| {
                runs.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let count = section["count"].as_u64().unwrap_or(0);
        if count == 0 {
            writeln!(
                out,
                "{label}{separator}none{separator}{}",
                text(&section["note"])
            )?;
        } else {
            writeln!(
                out,
                "{label}{separator}{count} run(s){separator}{runs}{separator}{}",
                text(&section["note"]),
            )?;
        }
    }
    if let Some(argv) = handoff["next_action"]["argv"].as_array() {
        let command: Vec<_> = argv
            .iter()
            .filter_map(Value::as_str)
            .map(shell_quote)
            .collect();
        writeln!(
            out,
            "Next{separator}{}{separator}{}",
            command.join(" "),
            text(&handoff["next_action"]["reason"]),
        )?;
    }
    for item in handoff["entries"].as_array().into_iter().flatten() {
        let label = if item["finding"].is_null() {
            "Lead"
        } else {
            "Finding"
        };
        writeln!(
            out,
            "{label}{separator}{}{separator}{}{separator}{}{separator}{}",
            text(&item["id"]),
            text(&item["state"]),
            text(&item["caveat"]),
            describe(item),
        )?;
        if let Some(items) = item["work_items"]["items"].as_array() {
            writeln!(
                out,
                "Work items{separator}{} linked{separator}{}",
                item["work_items"]["total"],
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(","),
            )?;
        }
    }
    if let Some(omitted) = handoff["entries_omitted"].as_u64().filter(|n| *n > 0) {
        writeln!(
            out,
            "Omitted{separator}{omitted} entries via scourge list leads"
        )?;
    }
    Ok(true)
}
