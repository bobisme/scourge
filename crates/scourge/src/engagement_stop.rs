//! `scourge engagement stop` (plan §7.1): block new runs at once and request
//! cancellation of the active one.
//!
//! The stop is one durable store transaction: the stop on the current
//! manifest revision (it indexes no new revision), the admission
//! fence that refuses every new run with `AUTHORITY_REQUIRED`, and the
//! `cancel_requested` flag on every run that is not finalized. Each such run
//! is then cancelled through the `run cancel` path (M2.3.4), which observes
//! whether its work stopped and reconciles it. The response reports what was
//! observed, never an instant cessation.

use std::time::Duration;

use clap::Args;
use scourge_core::{
    ids::{EngagementId, WireText},
    response::Context,
    store::{JobTermination, RunCancellation},
    teapot::Teapot,
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::BoundWorkspace,
};
use serde_json::{Value, json};

use crate::workspace_failure;

pub(crate) const AFTER_HELP: &str = "Operator command, not on the agent's path; the broker refuses it from the worker. The stop is durable before anything else happens: from then on every new run of this engagement is refused with AUTHORITY_REQUIRED, and every run that is not finalized is flagged for cancellation and refused its next step. Each such run is then cancelled as `scourge run cancel` does, and the response reports the termination observed for it: stopped, running or unknown. A stop never promises instant cessation and sends no target traffic.";

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct StopArgs {
    /// Seconds to wait for each active run's verifier to stop, 0 to 600.
    #[arg(long, value_name = "SECS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(0..=600))]
    pub wait: u64,
}

pub(crate) fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    args: &StopArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let scope = match workspace.request_scope(&engagement) {
        Ok(scope) => scope,
        Err(error) => return workspace_failure(&context, error),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => return workspace_failure(&context, error),
    };
    let stop = match store.stop_engagement(&engagement) {
        Ok(stop) => stop,
        Err(error) => {
            let response = context.failure(
                error.error_code(),
                "The engagement stop could not be recorded; nothing changed.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
            return crate::name_store_file(response, Some(&error));
        }
    };

    // The same qualified authority `run cancel` uses to reconcile. Without
    // it, reconciliation stays local and conservative.
    let runtime = workspace.resolve_verifier_runtime(engagement.as_str()).ok();
    let qualified = runtime.and_then(|_| workspace.open_verifier_evidence(&engagement).ok());
    let teapot = runtime.and_then(|runtime| Teapot::from_runtime(runtime).ok());
    let wait = Duration::from_secs(args.wait);
    let cancelled: Vec<_> = stop
        .runs
        .iter()
        .map(|run| {
            let result = match (&qualified, &teapot) {
                (Some(qualified), Some(teapot)) => {
                    store.cancel_run_with_evidence(&scope, run, wait, qualified.evidence(), teapot)
                }
                _ => store.cancel_run(&scope, run, wait),
            };
            (run.clone(), result)
        })
        .collect();

    let mut unknown = false;
    let mut running = false;
    let mut failed: Option<ErrorCode> = None;
    let mut next = Vec::new();
    let runs: Vec<Value> = cancelled
        .iter()
        .map(|(run, result)| match result {
            Ok(cancellation) => {
                match cancellation.termination {
                    JobTermination::Stopped => {}
                    JobTermination::Running => {
                        running = true;
                        next.push(action(&context, "cancel", run.as_str()));
                    }
                    JobTermination::Unknown => {
                        unknown = true;
                        next.push(action(&context, "show", run.as_str()));
                    }
                }
                if cancellation.termination != JobTermination::Unknown
                    && cancellation
                        .reconciliation
                        .as_ref()
                        .is_some_and(|reconciled| reconciled.effects == Effect::Unknown)
                {
                    unknown = true;
                    next.push(action(&context, "show", run.as_str()));
                }
                run_entry(cancellation)
            }
            Err(error) => {
                failed.get_or_insert(error.error_code());
                next.push(action(&context, "show", run.as_str()));
                json!({
                    "run_id": run,
                    "termination": null,
                    "error": error.error_code(),
                })
            }
        })
        .collect();

    let mut response = if let Some(code) = failed {
        context.failure(
            code,
            "The engagement is stopped, but an active run's cancellation could not be observed.",
            CommitStatus::Committed,
            Effect::Unknown,
        )
    } else if unknown {
        context.failure(
            ErrorCode::EffectUnknown,
            "The engagement is stopped, but no durable outcome establishes an active run's target effects; it stays unresolved until reconciled.",
            CommitStatus::Committed,
            Effect::Unknown,
        )
    } else if running {
        context.failure(
            ErrorCode::ConflictingRun,
            "The engagement is stopped and cancellation is requested, but a live verifier still held a run when the wait ended; its work was not observed to stop.",
            CommitStatus::Committed,
            Effect::None,
        )
    } else {
        let mut response = context.success("engagement-stopped");
        response.effects = Effect::None;
        response
    };
    response.extensions.insert(
        "stop".into(),
        json!({
            "revision": stop.revision,
            "newly_stopped": stop.newly_stopped,
            "new_runs": "refused",
            "runs": runs,
            "target_requests": 0,
        }),
    );
    response.next.extend(next);
    response
}

fn run_entry(cancellation: &RunCancellation) -> Value {
    json!({
        "run_id": cancellation.run.id,
        "termination": cancellation.termination,
        "newly_requested": cancellation.newly_requested,
        "unobserved_steps": cancellation.unobserved_steps,
        "state": cancellation.run.state,
        "effects": cancellation
            .reconciliation
            .as_ref()
            .map(|reconciled| reconciled.effects),
    })
}

fn action(context: &Context, verb: &str, run: &str) -> scourge_core::wire::Action {
    context.action(ActionEffect::None, [text("run"), text(verb), text(run)])
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid run action")
}
