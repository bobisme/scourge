//! `scourge engagement close` (plan §7.7): the engagement closes only once
//! every cleanup obligation and every run with unknown effects is resolved,
//! or the operator accepts it by name (INV-19, F-27).
//!
//! The close is one durable store transaction. A refusal changes nothing and
//! lists each unresolved item by the name `--accept` takes. Close sends no
//! target traffic and never removes an object: cleanup that is still owed
//! stays owed until a run settles it, so an object that existed before the
//! run is never touched here (INV-40).

use std::collections::BTreeSet;

use clap::Args;
use scourge_core::{
    ids::{EngagementId, RunId, WireText},
    response::Context,
    store::{CleanupObligation, EngagementClose, StoreError, effects_name},
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::BoundWorkspace,
};
use serde_json::{Value, json};

use crate::workspace_failure;

pub(crate) const AFTER_HELP: &str = "Operator command, not on the agent's path; the broker refuses it from the worker. The engagement closes only when no cleanup is owed and no run has unknown effects. Otherwise the refusal (EFFECT_UNKNOWN, nothing changed) lists each unresolved item by name: RUN/OBJECT for an owed object (held: true for a verified lead's held reproduction, which run release removes), RUN/effects for a run whose effects are unknown. Accept an item with --accept NAME, once per item; the close records every accepted name. A name that is not an unresolved item is refused as OBJECT_NOT_FOUND and nothing closes. This sends no target traffic and removes nothing.";

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct CloseArgs {
    /// Accept one unresolved item by the name the refusal printed. Repeat per item.
    #[arg(long = "accept", value_name = "NAME")]
    pub accept: Vec<String>,
}

pub(crate) fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    args: &CloseArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    if let Err(error) = workspace.select_engagement(Some(engagement.as_str())) {
        return workspace_failure(&context, error);
    }
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => return workspace_failure(&context, error),
    };
    let accepted: BTreeSet<String> = args.accept.iter().cloned().collect();
    match store.close_engagement(&engagement, &accepted) {
        Ok(EngagementClose::Closed {
            revision,
            accepted,
            accepted_effects,
        }) => {
            let mut response = context.success("engagement-closed");
            response.effects = Effect::None;
            response.extensions.insert(
                "close".into(),
                json!({
                    "revision": revision,
                    "closed": true,
                    "accepted": accepted
                        .iter()
                        .map(item)
                        .chain(accepted_effects.iter().map(effects_item))
                        .collect::<Vec<_>>(),
                    "target_requests": 0,
                }),
            );
            response
        }
        Ok(EngagementClose::Refused {
            unresolved,
            unknown_effects,
        }) => {
            let mut response = context.failure(
                ErrorCode::EffectUnknown,
                "The engagement is not closed: cleanup is owed or effects are unknown. Accept each listed item by name with --accept to close anyway.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
            response.extensions.insert(
                "close".into(),
                json!({
                    "closed": false,
                    "unresolved": unresolved
                        .iter()
                        .map(item)
                        .chain(unknown_effects.iter().map(effects_item))
                        .collect::<Vec<_>>(),
                    "target_requests": 0,
                }),
            );
            let runs: BTreeSet<&RunId> = unresolved
                .iter()
                .map(|obligation| &obligation.run_id)
                .chain(&unknown_effects)
                .collect();
            response.next.extend(runs.into_iter().map(|run| {
                context.action(
                    ActionEffect::None,
                    [text("run"), text("show"), text(run.as_str())],
                )
            }));
            response
        }
        Err(error) => {
            let message = match error {
                StoreError::SelectorNotFound => {
                    "A name given to --accept is not an unresolved item of this engagement; nothing was closed."
                }
                StoreError::Conflict => "The engagement is already closed; nothing changed.",
                _ => "The engagement close could not be recorded; nothing changed.",
            };
            let response = context.failure(
                error.error_code(),
                message,
                CommitStatus::NotCommitted,
                Effect::None,
            );
            crate::name_store_file(response, Some(&error))
        }
    }
}

fn item(obligation: &CleanupObligation) -> Value {
    let mut item = json!({
        "name": obligation.name(),
        "kind": "cleanup",
        "run_id": obligation.run_id,
        "object_id": obligation.object_id,
        "ownership": obligation.ownership,
        "outcome": obligation.outcome,
    });
    // The recorded value the delete route takes, when the resource declares
    // a delete key (bn-2pvh): what an operator removes the object by.
    if let Some(key) = &obligation.delete_key {
        item["delete_key"] = json!(key);
    }
    // A verified lead's held reproduction (bn-23m6): the operator releases
    // it with `run release`, or accepts it here by name.
    if obligation.held {
        item["held"] = json!(true);
    }
    item
}

fn effects_item(run: &RunId) -> Value {
    json!({
        "name": effects_name(run),
        "kind": "unknown_effects",
        "run_id": run,
    })
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid run action")
}
