//! `finding object`: attributed objections to a finding and their withdrawal.
//!
//! An objection is an append-only lead event bound to the engagement chain
//! head it was recorded against. It changes the computed label to `disputed`
//! until a later run decides the finding or the objector withdraws it, and it
//! hides nothing (§5.5, INV-42). Status is never stored: reads compute it.

use std::str::FromStr;

use clap::{Args, Subcommand};
use scourge_core::{
    domain::LeadEventKind,
    ids::{EngagementId, LeadId, WireText},
    response::Context,
    store::StoreError,
    verification::status::{ObjectionState, objections},
    wire::{ActionEffect, ErrorCode, ResponseV1},
    workspace::BoundWorkspace,
};
use serde_json::json;

use crate::lead::{actor, event, fail, store_failure};

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum FindingCommand {
    /// Record a material objection to a finding, or withdraw your own.
    #[command(
        after_help = "The finding reads as disputed until a run published after the objection decides it, or the objector withdraws the objection with --withdraw. The objection and its withdrawal stay in the history and in every read. Neither changes or removes a record."
    )]
    Object(FindingObjectArgs),
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct FindingObjectArgs {
    /// A finding ID (finding:L-... or L-...).
    #[arg(value_name = "ID")]
    pub id: FindingId,
    /// Why the finding is objected to, or why the objection is withdrawn.
    #[arg(long, value_name = "TEXT")]
    pub reason: String,
    /// Withdraw this actor's standing objections to the finding.
    #[arg(long)]
    pub withdraw: bool,
    /// Attribution label. It grants no authority.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
}

/// A finding is named by its lead, with or without the `finding:` prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingId(pub LeadId);

impl FromStr for FindingId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .strip_prefix("finding:")
            .unwrap_or(value)
            .parse()
            .map(Self)
            .map_err(|_| "expected a finding ID")
    }
}

pub fn dispatch(
    context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    command: &FindingCommand,
) -> ResponseV1 {
    match command {
        FindingCommand::Object(args) => object(context, workspace, engagement, args),
    }
}

fn object(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    args: &FindingObjectArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let id = &args.id.0;
    let read = workspace
        .open_coordination()
        .map_err(|error| match error {
            scourge_core::workspace::WorkspaceError::Coordination(error) => error,
            _ => StoreError::ConnectionSettings,
        })
        .and_then(|store| {
            store.snapshot(|snapshot| {
                let scope = snapshot.scope(engagement.clone())?;
                // Like `show finding:`, a finding is a lead with linked records.
                if !scope.lead(id)?.has_records {
                    return Err(StoreError::SelectorNotFound);
                }
                let detail = scope.lead_detail(id)?;
                let (_, head) = snapshot.checkpoint(&engagement)?;
                Ok((detail, head))
            })
        });
    let (detail, head) = match read {
        Ok(value) => value,
        Err(error) => return store_failure(&context, error),
    };
    let actor = match actor(args.actor.as_deref()) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The attribution label is invalid."),
    };
    let recorded = objections(&detail.events, None);
    let (kind, objection) = if args.withdraw {
        let withdrawn: Vec<_> = recorded
            .iter()
            .filter(|standing| standing.withdrawal.is_none() && standing.objection.actor == actor)
            .map(|standing| standing.number)
            .collect();
        if withdrawn.is_empty() {
            return fail(
                &context,
                ErrorCode::ObjectNotFound,
                "This actor has no standing objection to this finding.",
            );
        }
        (
            LeadEventKind::ObjectionWithdrawn,
            json!({"lead_id": id, "withdrawn": withdrawn, "state": "withdrawn"}),
        )
    } else {
        (
            LeadEventKind::Objection {
                chain_sequence: head.sequence,
                chain_digest: head.record_digest.clone(),
            },
            json!({
                "lead_id": id,
                "number": recorded.len() + 1,
                "chain_sequence": head.sequence,
                "state": state(ObjectionState::Unresolved),
            }),
        )
    };
    let event = match event(id, detail.lead.revision, kind, actor, &args.reason) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The objection reason is invalid."),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.code(),
                    "Could not open local coordination metadata.",
                ),
                error.store(),
            );
        }
    };
    if let Err(error) = store.append_lead_event(&event) {
        return store_failure(&context, error);
    }
    let mut response = context.success(if args.withdraw {
        "finding-objection-withdrawn"
    } else {
        "finding-objected"
    });
    response.extensions.insert("objection".into(), objection);
    response.next.push(context.action(
        ActionEffect::None,
        [
            text("show"),
            text(&format!("finding:{}", id.as_str())),
            text("--depth"),
            text("full"),
        ],
    ));
    response
}

pub(crate) fn state(state: ObjectionState) -> &'static str {
    match state {
        ObjectionState::Unresolved => "unresolved",
        ObjectionState::Resolved => "resolved",
        ObjectionState::Withdrawn => "withdrawn",
    }
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid response text")
}
