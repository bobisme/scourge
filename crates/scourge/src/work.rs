//! `scourge work link` and `scourge work list`: coarse work items in an
//! external tracker such as Bones, linked to a surface slice or a finding
//! (M3.6c, notes/plan.later.md §1.6, INV-29).
//!
//! A link records the item's ID as given and who linked it. Scourge never
//! calls the tracker, keeps no copy of the item's state, and reads no link
//! when it derives a lead, run, finding or coverage cell: closing or deleting
//! the item changes nothing here. Both commands work with `bn` absent.

use std::{
    io::{self, Write},
    str::FromStr,
};

use clap::{Args, Subcommand};
use scourge_core::{
    coverage::MAX_SLICES,
    ids::{EngagementId, WireText},
    response::Context,
    store::{
        StoreError,
        work_links::{READ_LIMIT, WorkLink, WorkTarget},
    },
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{
    Format,
    lead::{actor, fail, store_failure},
};

pub(crate) const NOTE: &str = "A work link names an item in an external tracker by its ID. Scourge never calls the tracker, keeps none of the item's state, and no lead, run, finding or coverage state reads a link: closing or deleting the item changes nothing here.";

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum WorkCommand {
    /// Link an external work item to a surface slice or a finding.
    #[command(
        after_help = "Examples:\n  scourge work link slice:2/4 --item bn-3k85\n\nA finding is linked the same way: scourge work link finding:L-... --item ITEM. TARGET is slice:K/N (slice K of N, as handoff --slice K --of N names it) or finding:L-... (a lead with verification records). The item is the tracker's ID as given; Scourge never resolves or calls it, so a link works with bn absent. Links are append-only. Linking changes no lead, run, finding or coverage state, and neither does closing or deleting the item."
    )]
    Link(WorkLinkArgs),
    /// Start one short-lived worker per slice through Vessel. Operator only.
    #[command(after_help = START_HELP)]
    Start(WorkStartArgs),
    /// List the engagement's work links, newest first.
    #[command(
        after_help = "Examples:\n  scourge work list\n  scourge work list --format json\n\nReads only the local coordination store; it never calls bn. At most 256 links are listed and the rest are counted."
    )]
    List,
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct WorkLinkArgs {
    /// slice:K/N or finding:L-...
    #[arg(value_name = "TARGET")]
    pub target: Target,
    /// The external item's ID, for example a Bones ID.
    #[arg(long, value_name = "ITEM")]
    pub item: String,
    /// Attribution label. It grants no authority.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
}

pub(crate) const START_HELP: &str = "Examples:\n  scourge work start --slices 2 --plan -- worker-agent\n\nOperator command. Splits the surface into N slices (handoff --slice K --of N) and starts one worker per slice through Vessel: vessel spawn runs COMMAND in the workspace with the slice's handoff text as its last argument, its only instruction, and AGENT and SCOURGE_WORKER_SLICE set. Workers do not talk to each other; none is given another's handoff or output. Leads come only through the scourge commands a worker runs, and verification stays serialized by the run lock. work start waits for every worker to exit, at most --timeout seconds each, and reports each exit status and how many leads were recorded; vessel dump NAME shows a worker's transcript.\n\nWith Vessel absent, work start refuses with CAPABILITY_UNAVAILABLE (worker-runtime-unavailable); every other command works. --plan prints each worker's command and starts nothing. In isolated custody Scourge never runs the worker boundary: work start prints the plan, with each worker inside the printed boundary, for the operator to run.";

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct WorkStartArgs {
    /// How many slices, one worker each (1 to 64).
    #[arg(long, value_name = "N")]
    pub slices: usize,
    /// Stop a worker still running after this many seconds.
    #[arg(long, value_name = "SECS", default_value_t = 1800)]
    pub timeout: u64,
    /// Print each worker's command without starting any.
    #[arg(long)]
    pub plan: bool,
    /// The worker command. Its slice's handoff is appended as the last
    /// argument.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

/// A parsed `slice:K/N` or `finding:L-...` target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target(pub WorkTarget);

impl FromStr for Target {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(slice) = value.strip_prefix("slice:") {
            let parsed = slice
                .split_once('/')
                .and_then(|(index, of)| Some((index.parse().ok()?, of.parse().ok()?)));
            return match parsed {
                Some((index, of))
                    if (1..=MAX_SLICES).contains(&of) && (1..=of).contains(&index) =>
                {
                    Ok(Self(WorkTarget::Slice { index, of }))
                }
                _ => Err(format!(
                    "expected slice:K/N with 1 <= K <= N <= {MAX_SLICES}"
                )),
            };
        }
        if let Some(lead) = value.strip_prefix("finding:") {
            return lead
                .parse()
                .map(|lead| Self(WorkTarget::Finding { lead }))
                .map_err(|_| "expected finding:L-...".to_owned());
        }
        Err("expected slice:K/N or finding:L-...".to_owned())
    }
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    command: &WorkCommand,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    match command {
        WorkCommand::Link(args) => link(&context, workspace, &engagement, args),
        WorkCommand::List => list(&context, workspace, &engagement),
        WorkCommand::Start(args) => {
            crate::workers::start(&context, workspace, &engagement, declaration, args)
        }
    }
}

fn link(
    context: &Context,
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    args: &WorkLinkArgs,
) -> ResponseV1 {
    let item = args.item.trim();
    let item = match item.parse::<WireText>() {
        Ok(value)
            if !item.is_empty() && item.len() <= 512 && !item.chars().any(char::is_control) =>
        {
            value
        }
        _ => {
            return fail(
                context,
                ErrorCode::UsageError,
                "The item must be a non-empty single-line ID of at most 512 bytes.",
            );
        }
    };
    let linked_by = match actor(args.actor.as_deref()) {
        Ok(value) => value,
        Err(code) => return fail(context, code, "The attribution label is invalid."),
    };
    // A finding is a lead with verification records, as `show finding:` and
    // `finding object` read it. A slice needs nothing recorded.
    if let WorkTarget::Finding { lead } = &args.target.0 {
        let found = workspace
            .open_coordination()
            .map_err(coordination_error)
            .and_then(|store| {
                store.snapshot(|snapshot| {
                    Ok(snapshot.scope(engagement.clone())?.lead(lead)?.has_records)
                })
            });
        match found {
            Ok(true) => {}
            Ok(false) | Err(StoreError::SelectorNotFound) => {
                return fail(
                    context,
                    ErrorCode::ObjectNotFound,
                    "No finding with that ID: the lead does not exist or has no verification records.",
                );
            }
            Err(error) => return store_failure(context, error),
        }
    }
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    context,
                    error.code(),
                    "Could not open local coordination metadata.",
                ),
                error.store(),
            );
        }
    };
    let linked = match store.add_work_link(engagement, &args.target.0, &item, &linked_by) {
        Ok(linked) => linked,
        Err(error) => return store_failure(context, error),
    };
    let mut response = context.success("work-linked");
    response
        .extensions
        .insert("work_link".into(), link_json(&linked));
    response.extensions.insert("note".into(), NOTE.into());
    response
        .next
        .push(context.action(ActionEffect::None, [text("work"), text("list")]));
    response
}

fn list(context: &Context, workspace: &BoundWorkspace, engagement: &EngagementId) -> ResponseV1 {
    let read = workspace
        .open_coordination()
        .map_err(coordination_error)
        .and_then(|store| {
            store.snapshot(|snapshot| snapshot.scope(engagement.clone())?.work_links())
        });
    let (links, total) = match read {
        Ok(value) => value,
        Err(error) => {
            return crate::name_store_file(
                context.failure(
                    error.error_code(),
                    "Could not read local coordination metadata.",
                    CommitStatus::NotCommitted,
                    Effect::None,
                ),
                Some(&error),
            );
        }
    };
    let mut response = context.success("work-links");
    response
        .extensions
        .insert("work_links".into(), links_json(&links, total));
    response
}

/// The `work_links` block `work list`, `status` and `handoff` share: the
/// links (at most [`READ_LIMIT`]), the total and the note.
pub(crate) fn links_json(links: &[WorkLink], total: usize) -> Value {
    json!({
        "links": links.iter().map(link_json).collect::<Vec<_>>(),
        "total": total,
        "omitted": total.saturating_sub(links.len().min(READ_LIMIT)),
        "note": NOTE,
    })
}

pub(crate) fn link_json(link: &WorkLink) -> Value {
    json!({
        "target": link.target.label(),
        "item": link.item,
        "linked_by": link.linked_by,
        "recorded_at": link.recorded_at,
    })
}

fn coordination_error(error: WorkspaceError) -> StoreError {
    match error {
        WorkspaceError::Coordination(error) => error,
        _ => StoreError::ConnectionSettings,
    }
}

fn text(value: &str) -> WireText {
    value.parse().expect("static argv word")
}

/// One `link` line per work link, then the count of any not listed.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
) -> io::Result<bool> {
    let separator = crate::coverage::separator(format);
    let lines = match response.command.as_ref().map(WireText::as_str) {
        Some("work list") => response.extensions.get("work_links").cloned(),
        Some("work link") => response
            .extensions
            .get("work_link")
            .map(|link| json!({"links": [link], "omitted": 0})),
        _ => None,
    };
    let Some(block) = lines else {
        return Ok(false);
    };
    write_links(&block, separator, stdout)?;
    Ok(true)
}

/// The text lines of one `work_links` block.
pub(crate) fn write_links(
    block: &Value,
    separator: &str,
    stdout: &mut impl Write,
) -> io::Result<()> {
    for link in block["links"].as_array().into_iter().flatten() {
        writeln!(
            stdout,
            "{}",
            [
                "link",
                link["target"].as_str().unwrap_or("-"),
                link["item"].as_str().unwrap_or("-"),
                &format!("by={}", link["linked_by"].as_str().unwrap_or("-")),
                link["recorded_at"].as_str().unwrap_or("-"),
            ]
            .join(separator)
        )?;
    }
    if let Some(omitted) = block["omitted"].as_u64().filter(|omitted| *omitted > 0) {
        writeln!(stdout, "omitted{separator}{omitted} older link(s)")?;
    }
    Ok(())
}
