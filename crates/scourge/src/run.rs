//! Read-only run inspection and lost-response reconciliation from durable
//! local state plus qualified retained evidence, with a conservative fallback.

use std::{
    io::{self, Write},
    time::Duration,
};

use clap::{Args, Subcommand};
use scourge_core::{
    canonical::Sha256Digest,
    domain::Run,
    ids::{EngagementId, RequestKey, RunId, WireText},
    response::Context,
    store::{
        CaptureSeal, DisposalRefusal, JobTermination, RunCancellation, RunDisposal, RunDisposition,
        RunReconciliation, StoreError,
        read::{RecoverySelector, RunRecovery},
    },
    teapot::Teapot,
    verification::{PublishedVerification, reconcile_publication},
    wire::{
        ActionEffect, Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, PublicationIntentV1,
        PublicationState, ResponseV1, RunSummary,
    },
    workspace::{BoundWorkspace, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{Format, workspace_failure};

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum RunCommand {
    /// Show an accepted run by its service-issued run ID or request key.
    #[command(
        after_help = "Examples:\n  scourge run show \"$run_id\"\n  scourge run show --request-key \"$request_key\"\n\nUse the run ID or request key from the verification response."
    )]
    Show(RunShowArgs),
    /// Reconcile an existing run from durable local and retained evidence.
    #[command(
        after_help = "If the run's verifier died while publishing, this finishes only the publication the verifier declared for the run, from Investigation's receipt for that intent. A capture that only recovery could seal keeps its originals and answers EVIDENCE_INCOMPLETE. A capture whose finalize was killed after Investigation sealed it is finished by resending the verifier's identical finalize request, and the killed import's leftovers in Investigation's state/tmp are removed and counted (reconciliation.query.import_leftovers). This sends no target traffic and never creates or retries a run."
    )]
    Reconcile {
        /// The original service-issued run ID.
        #[arg(value_name = "RUN")]
        run: RunId,
    },
    /// Request cancellation of a run, observe whether its work stopped, then
    /// reconcile it.
    #[command(
        after_help = "The request stops the run before its next step. Stopped is reported only when no verifier holds the run and the instrument answered every step it started; otherwise the job state is reported unknown or running and the run stays blocked. Killing a verifier does not show that the instrument's work stopped. This sends no target traffic and never creates or retries a run."
    )]
    Cancel {
        /// The original service-issued run ID.
        #[arg(value_name = "RUN")]
        run: RunId,
        /// Seconds to wait for a live verifier to stop, 0 to 600.
        #[arg(long, value_name = "SECS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(0..=600))]
        wait: u64,
    },
    /// Remove the object a verify run holds for a verified lead's
    /// reproduction. Operator only.
    #[command(after_help = RELEASE_AFTER_HELP)]
    Release {
        /// The verify run that holds the object.
        #[arg(value_name = "RUN")]
        run: RunId,
    },
    /// Dispose of a reconciled run whose effects stay unknown, by name.
    /// Operator only.
    #[command(after_help = DISPOSE_AFTER_HELP)]
    Dispose {
        /// The original service-issued run ID.
        #[arg(value_name = "RUN")]
        run: RunId,
        /// Why the run is disposed of. Recorded with the actor and the time.
        #[arg(long, value_name = "TEXT")]
        reason: String,
        /// Who disposes of the run. Defaults to $AGENT, then "local".
        #[arg(long, value_name = "ACTOR")]
        actor: Option<String>,
    },
}

const RELEASE_AFTER_HELP: &str = "Example:\n  scourge run release \"$run_id\"\n\nOperator command, not on the agent's path; the broker refuses it from the worker. A verify run's final round holds its primary object so a third party can replay a verified finding (docs/adr/verified-reproduction.md). The object stays until this command removes it: it declares a release run, marks the object in flight, then sends the removal the round's C step would have sent, under the owner session, with one confirming owner read for a 2xx other than 204. A report --kind reproduction that cites the object marks it releasable, which this command shows but does not require. A release needs the verifier runtime, a running engagement and, with a bound Hallpass, a pass that still authorizes a new run. A run that holds no object, or whose release completed or is unknown, is refused with OBJECT_NOT_FOUND and nothing is sent. A held or half-released object stays listed by run show and engagement close as RUN/round.N.primary with held: true.";

const DISPOSE_AFTER_HELP: &str = "Example:\n  scourge run dispose \"$run_id\" --reason \"checked the target by hand\"\n\nOperator command, not on the agent's path; the broker refuses it from the worker. Plan §7.5: reconciliation may end with a run's effects still unknown, and the run then blocks every conflicting run (CONFLICTING_RUN). Disposing of it records who, when and why, and releases its conflict keys so a later verify or retest can run. The run's effects stay unknown and it stays listed everywhere: status, next, show, list, reports and engagement close, which still needs --accept RUN/effects. A run that is not finalized is refused with CONFLICTING_RUN (reconcile it first); a run whose effects are established is refused with OBJECT_NOT_FOUND. A repeat returns the recorded disposition and changes nothing. This sends no target traffic and never creates or retries a run.";

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct RunShowArgs {
    /// The original service-issued run ID.
    #[arg(
        value_name = "RUN",
        conflicts_with = "request_key",
        required_unless_present = "request_key"
    )]
    pub(crate) run: Option<RunId>,
    /// The original service-issued request key.
    #[arg(
        long,
        value_name = "KEY",
        conflicts_with = "run",
        required_unless_present = "run"
    )]
    pub(crate) request_key: Option<RequestKey>,
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    requested: Option<&EngagementId>,
    command: &RunCommand,
) -> ResponseV1 {
    let (name, _) = match workspace.select_engagement(requested.map(EngagementId::as_str)) {
        Ok(selected) => selected,
        Err(error) => return workspace_failure(&context, error),
    };
    let engagement: EngagementId = match name.parse() {
        Ok(engagement) => engagement,
        Err(_) => return workspace_failure(&context, WorkspaceError::InvalidEngagement),
    };
    context.engagement = Some(engagement.clone());
    let scope = match workspace.request_scope(&engagement) {
        Ok(scope) => scope,
        Err(error) => return workspace_failure(&context, error),
    };

    match command {
        RunCommand::Show(args) => {
            let store = match workspace.open_coordination() {
                Ok(store) => store,
                Err(error) => return workspace_failure(&context, error),
            };
            let selector = match (&args.run, &args.request_key) {
                (Some(run), None) => RecoverySelector::Run(run),
                (None, Some(key)) => RecoverySelector::RequestKey(key),
                _ => unreachable!("Clap requires exactly one run selector"),
            };
            match store.recover(&scope, selector) {
                Ok(recovery) => show_response(&context, &recovery),
                Err(error) => store_failure(&context, error, None),
            }
        }
        RunCommand::Cancel { run, wait } => {
            let prior = match workspace.open_coordination().and_then(|store| {
                store
                    .recover(&scope, RecoverySelector::Run(run))
                    .map_err(WorkspaceError::from)
            }) {
                Ok(recovery) => recovery,
                Err(error) => return workspace_failure(&context, error),
            };
            let mut store = match workspace.open_coordination_writer() {
                Ok(store) => store,
                Err(error) => return writer_open_failure(&context, error, &prior),
            };
            let wait = Duration::from_secs(*wait);
            let cancelled = workspace
                .resolve_verifier_runtime(engagement.as_str())
                .ok()
                .and_then(|runtime| {
                    let qualified = workspace.open_verifier_evidence(&engagement).ok()?;
                    let teapot = Teapot::from_runtime(runtime).ok()?;
                    Some(store.cancel_run_with_evidence(
                        &scope,
                        run,
                        wait,
                        qualified.evidence(),
                        &teapot,
                    ))
                })
                .unwrap_or_else(|| store.cancel_run(&scope, run, wait));
            match cancelled {
                Ok(cancelled) => cancel_response(&context, cancelled, &prior),
                Err(error) => store_failure(&context, error, Some(&prior)),
            }
        }
        RunCommand::Dispose { run, reason, actor } => {
            dispose(&context, workspace, &scope, run, reason, actor.as_deref())
        }
        RunCommand::Release { run } => release(&context, workspace, &engagement, &scope, run),
        RunCommand::Reconcile { run } => {
            // Preserve the accepted identity in all post-resolution failures.
            // Qualified Investigation reads may authenticate a retained
            // refusal, but reconciliation sends no target traffic. If that
            // authority is unavailable, the local projection stays unknown.
            let prior = match workspace.open_coordination().and_then(|store| {
                store
                    .recover(&scope, RecoverySelector::Run(run))
                    .map_err(WorkspaceError::from)
            }) {
                Ok(recovery) => recovery,
                Err(error) => return workspace_failure(&context, error),
            };
            let mut store = match workspace.open_coordination_writer() {
                Ok(store) => store,
                Err(error) => return writer_open_failure(&context, error, &prior),
            };
            let authority = workspace
                .resolve_verifier_runtime(engagement.as_str())
                .ok()
                .and_then(|runtime| {
                    let qualified = workspace.open_verifier_evidence(&engagement).ok()?;
                    let teapot = Teapot::from_runtime(runtime).ok()?;
                    Some((qualified, teapot))
                });
            let reconciled = match &authority {
                Some((qualified, teapot)) => {
                    store.reconcile_run_with_evidence(&scope, run, qualified.evidence(), teapot)
                }
                None => store.reconcile_run(&scope, run),
            };
            let reconciled = match reconciled {
                Ok(reconciled) => reconciled,
                Err(error) => return store_failure(&context, error, Some(&prior)),
            };
            // Plan §7.5 "record stored, chain head not advanced": finish only
            // the publication the verifier itself declared for this run, from
            // its persisted intent and Investigation's same-key receipt. A
            // record with no matching intent stays unlinked; nothing is sent.
            // A linked run has one intent per part; every pending part is
            // finished and linked together, or none is.
            let intents = match store.publication_for_reconciliation(run) {
                Ok(intents) => intents,
                Err(error) => return store_failure(&context, error, Some(&prior)),
            };
            let pending = intents
                .iter()
                .any(|intent| intent.state == PublicationState::Pending);
            let publication = match (&authority, pending) {
                _ if intents.is_empty() => None,
                (_, false) => Some(Ok(intents_json(&intents, false))),
                (None, true) => Some(Err((ErrorCode::CapabilityUnavailable, intents))),
                (Some((qualified, _)), true) => Some(
                    match reconcile_publication(qualified.evidence(), &mut store, run) {
                        Ok(published) => Ok(publication_json(&published, &intents)),
                        Err(error) => {
                            // A moved head supersedes the intents; report the
                            // state the store now holds for each part.
                            let live = store.publications(run).unwrap_or_default();
                            let parts = intents
                                .into_iter()
                                .map(|mut intent| {
                                    intent.state = live
                                        .iter()
                                        .find(|live| live.intent_id == intent.intent_id)
                                        .map_or(PublicationState::Superseded, |live| live.state);
                                    intent
                                })
                                .collect();
                            Err((error.code(), parts))
                        }
                    },
                ),
            };
            reconcile_response(&context, reconciled, publication, true)
        }
    }
}

/// `run release` (bn-23m6): the operator removes the object a verify run
/// held for a verified lead's reproduction.
fn release(
    context: &Context,
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    scope: &scourge_core::store::RequestScope,
    run: &RunId,
) -> ResponseV1 {
    if crate::broker::from_worker() {
        return crate::broker::WorkerRefusal::HeldRelease.refuse(context);
    }
    let refuse = |code: ErrorCode, message: &'static str| {
        context.failure(code, message, CommitStatus::NotCommitted, Effect::None)
    };
    let runtime = match workspace.resolve_verifier_runtime(engagement.as_str()) {
        Ok(runtime) => runtime,
        Err(error) => {
            return refuse(
                match error {
                    scourge_core::workspace::RuntimeAuthorityError::Missing => {
                        ErrorCode::CapabilityUnavailable
                    }
                    scourge_core::workspace::RuntimeAuthorityError::Conflict => {
                        ErrorCode::IntegrityFailure
                    }
                },
                "A release sends only through the operator's verifier runtime, which is unavailable or conflicts. Nothing was sent.",
            );
        }
    };
    let Ok(manifest) = scourge_core::engagement::ManifestRevision::from_canonical_bytes(
        &runtime.manifest.canonical_bytes,
        &runtime.manifest.digest,
    ) else {
        return refuse(
            ErrorCode::IntegrityFailure,
            "The admitted engagement manifest failed its integrity check.",
        );
    };
    // Cleanup traffic to the target needs a pass that still authorizes it
    // (plan §7.7). With a bound Hallpass, the pass is observed as a new run's.
    if let Some(observed) = scourge_core::hallpass::Hallpass::from_runtime(runtime)
        .map(|hallpass| hallpass.observe(&runtime.pass.path, manifest.pass_digest()))
    {
        let state = match observed {
            Ok(observation) => observation.state(manifest.pass_digest()),
            Err(error) => {
                return refuse(
                    error.code(),
                    "Hallpass could not observe the pinned pass; nothing was sent.",
                );
            }
        };
        if let Err(refusal) = manifest.check_new_run(&manifest.settings().pass_ref, state) {
            return refuse(
                scourge_core::preflight::PreflightError::Pass(refusal).code(),
                "The pinned pass no longer authorizes target traffic; the object stays held and nothing was sent.",
            );
        }
    }
    let teapot = match Teapot::from_runtime(runtime) {
        Ok(teapot) => teapot,
        Err(error) => return refuse(error.code(), "The admitted Teapot runtime is invalid."),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => return workspace_failure(context, error),
    };
    match scourge_core::release::release_live(
        &mut store,
        scope,
        run,
        &teapot,
        &runtime.origin,
        manifest.settings().required_enforcement,
    ) {
        Ok(report) => {
            let mut response = context.success(match report.held.state() {
                "released" => "released",
                _ => "release-unresolved",
            });
            response.effects = report.effects;
            response.request_key = Some(report.acceptance.run.request_key.clone());
            response.extensions.insert(
                "release".into(),
                json!({
                    "name": report.held.name(),
                    "release_run": report.acceptance.run.id,
                    "object_id": report.held.object_id,
                    "state": report.held.state(),
                    "outcome": report.held.outcome,
                    "releasable": report.held.releasable,
                    "removal_status": report.removal_status,
                    "confirm_status": report.confirm_status,
                }),
            );
            response
        }
        Err(failure) => {
            let code = failure.code();
            match failure {
                scourge_core::release::ReleaseFailure::NotHeld => refuse(
                    code,
                    "The run holds no object to release, or its release completed or is unknown. Nothing was sent.",
                ),
                scourge_core::release::ReleaseFailure::Origin => refuse(
                    code,
                    "The held removal does not go to the operator-bound target origin. Nothing was sent.",
                ),
                scourge_core::release::ReleaseFailure::Gate(_) => refuse(
                    code,
                    "The instrument gate refused the release before any send.",
                ),
                scourge_core::release::ReleaseFailure::Declare(_) => {
                    refuse(code, "The release could not be declared; nothing was sent.")
                }
                scourge_core::release::ReleaseFailure::Record {
                    acceptance,
                    effects,
                    ..
                } => {
                    let mut response = context.failure(
                        code,
                        "The release was declared but its outcome could not be recorded. The object stays listed as owed; see run show.",
                        CommitStatus::Committed,
                        effects,
                    );
                    response.request_key = Some(acceptance.run.request_key.clone());
                    response
                }
            }
        }
    }
}

/// `run dispose` (plan §7.5): the operator disposes of a reconciled run
/// whose effects stay unknown, releasing its conflict keys.
fn dispose(
    context: &Context,
    workspace: &BoundWorkspace,
    scope: &scourge_core::store::RequestScope,
    run: &RunId,
    reason: &str,
    actor: Option<&str>,
) -> ResponseV1 {
    // The broker refuses this command line from the worker before it starts
    // a handler; this repeats that refusal for any worker-side caller.
    if crate::broker::from_worker() {
        return crate::broker::WorkerRefusal::RunDisposition.refuse(context);
    }
    let (Ok(actor), Ok(reason)) = (crate::lead::actor(actor), reason.parse::<WireText>()) else {
        return context.failure(
            ErrorCode::UsageError,
            "Give a non-empty --reason and --actor of printable text.",
            CommitStatus::NotCommitted,
            Effect::None,
        );
    };
    let prior = match workspace.open_coordination().and_then(|store| {
        store
            .recover(scope, RecoverySelector::Run(run))
            .map_err(WorkspaceError::from)
    }) {
        Ok(recovery) => recovery,
        Err(error) => return workspace_failure(context, error),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => return writer_open_failure(context, error, &prior),
    };
    let disposal = match store.dispose_run(scope, run, &actor, &reason) {
        Ok(disposal) => disposal,
        Err(StoreError::Conflict) => {
            let mut response = context.failure(
                ErrorCode::ConflictingRun,
                "A live verifier still holds the run; nothing was disposed of.",
                CommitStatus::NotCommitted,
                prior.established_effects(),
            );
            response.request_key = Some(prior.acceptance.run.request_key.clone());
            response.run = Some(run_summary(&prior.acceptance.run));
            response.next.push(show_action(context, run));
            return response;
        }
        Err(error) => return store_failure(context, error, Some(&prior)),
    };
    match disposal {
        RunDisposal::Disposed {
            disposition,
            newly_disposed,
            released,
            run: current,
        } => {
            let mut response = context.success("run-disposed");
            response.effects = Effect::None;
            response.request_key = Some(current.request_key.clone());
            response.run = Some(run_summary(&current));
            response.extensions.insert(
                "disposition".into(),
                json!({
                    "run_id": disposition.run_id,
                    "newly_disposed": newly_disposed,
                    "actor": disposition.actor,
                    "reason": disposition.reason,
                    "disposed_at": disposition.disposed_at,
                    "revision": disposition.revision,
                    "conflict_keys_released": released,
                    "target_requests": 0,
                    "new_runs": 0,
                }),
            );
            // A disposition changes no effect: the run's stay unknown.
            response
                .extensions
                .insert("run_effects".into(), json!(Effect::Unknown));
            response.next.push(show_action(context, &current.id));
            response
        }
        RunDisposal::Refused { refusal, run } => {
            let (code, message, advice, next) = match refusal {
                DisposalRefusal::NotFinalized => (
                    ErrorCode::ConflictingRun,
                    "The run is not finalized; reconcile it first. Nothing was disposed of.",
                    "run-not-finalized",
                    context.action(
                        ActionEffect::None,
                        [text("run"), text("reconcile"), text(run.id.as_str())],
                    ),
                ),
                DisposalRefusal::EffectsEstablished => (
                    ErrorCode::ObjectNotFound,
                    "The run's effects are established, so there is nothing unknown to dispose of. Nothing changed.",
                    "run-effects-established",
                    show_action(context, &run.id),
                ),
            };
            let mut response = context.failure(
                code,
                message,
                CommitStatus::NotCommitted,
                prior.established_effects(),
            );
            response.advice.push(Advice {
                level: AdviceLevel::Error,
                r#type: advice.parse().expect("valid advice type"),
                message: text(message),
            });
            response.request_key = Some(run.request_key.clone());
            response.run = Some(run_summary(&run));
            response
                .extensions
                .insert("disposition".into(), json!({"refused": refusal}));
            response.next.push(next);
            response
        }
    }
}

fn writer_open_failure(
    context: &Context,
    error: WorkspaceError,
    prior: &RunRecovery,
) -> ResponseV1 {
    let run = &prior.acceptance.run;
    let effects = prior.established_effects();
    let mut response = context.failure(
        error.code(),
        "The accepted run is durable, but its local coordination writer could not be opened; no target action was attempted.",
        CommitStatus::Committed,
        effects,
    );
    response.request_key = Some(run.request_key.clone());
    response.run = Some(run_summary(run));
    attach_recovery(&mut response, prior, effects);
    response.extensions.insert(
        "writer".into(),
        json!({"opened": false, "target_requests": 0, "new_runs": 0}),
    );
    response.next.push(show_action(context, &run.id));
    crate::name_store_file(response, error.store())
}

pub(crate) fn show_response(context: &Context, recovery: &RunRecovery) -> ResponseV1 {
    let run = &recovery.acceptance.run;
    let mut response = context.success("shown");
    response.request_key = Some(run.request_key.clone());
    response.run = Some(run_summary(run));
    response.effects = Effect::None;
    attach_recovery(&mut response, recovery, recovery.established_effects());
    crate::read::attach_run_records(&mut response, recovery.records.clone());
    if recovery.unresolved() {
        response.blockers.push(ErrorCode::EffectUnknown);
    }
    response
}

/// The publication `run reconcile` found for a run: finished (every part
/// linked), or the code that kept it unfinished and each part's intent.
type PublicationOutcome = Result<Value, (ErrorCode, Vec<PublicationIntentV1>)>;

/// Complete only when every part is; pending while any part is.
fn overall_state(intents: &[PublicationIntentV1]) -> PublicationState {
    if intents
        .iter()
        .all(|intent| intent.state == PublicationState::Complete)
    {
        PublicationState::Complete
    } else if intents
        .iter()
        .any(|intent| intent.state == PublicationState::Pending)
    {
        PublicationState::Pending
    } else {
        PublicationState::Superseded
    }
}

fn intents_json(intents: &[PublicationIntentV1], finished: bool) -> Value {
    json!({
        "state": overall_state(intents),
        "finished": finished,
        "parts": intents
            .iter()
            .map(|intent| json!({
                "intent_id": intent.intent_id,
                "record_id": intent.record_id,
                "state": intent.state,
            }))
            .collect::<Vec<_>>(),
    })
}

fn publication_json(published: &PublishedVerification, intents: &[PublicationIntentV1]) -> Value {
    let receipt = &published.publication;
    json!({
        "state": PublicationState::Complete,
        "finished": true,
        "record_id": published.stored.record.record_id,
        "sequence": receipt.index.sequence,
        "revision": receipt.revision,
        "parts": intents
            .iter()
            .zip(&published.parts)
            .map(|(intent, part)| json!({
                "intent_id": intent.intent_id,
                "record_id": part.record.record_id,
                "state": PublicationState::Complete,
                "artifact": part.artifact,
            }))
            .collect::<Vec<_>>(),
    })
}

fn reconcile_response(
    context: &Context,
    reconciled: RunReconciliation,
    publication: Option<PublicationOutcome>,
    report_capture: bool,
) -> ResponseV1 {
    let run = &reconciled.acceptance.run;
    // Plan §7.5 "capture interrupted": the run's capture was sealed by
    // recovery, not by the verifier, so it holds partial originals and no
    // oracle result. They are kept.
    let interrupted_capture = report_capture
        && reconciled.query.as_ref().is_some_and(|query| {
            matches!(query.capture, CaptureSeal::Interrupted | CaptureSeal::Open)
        });
    // bn-1qtz: the verifier's finalize was killed after Investigation sealed
    // the handle, and resending the sealing request did not commit it.
    let sealed_capture = report_capture
        && reconciled
            .query
            .as_ref()
            .is_some_and(|query| query.capture == CaptureSeal::Sealed);
    let mut response = if reconciled.effects == Effect::Unknown {
        context.failure(
            ErrorCode::EffectUnknown,
            "No exact durable outcome establishes this run's target effects; nothing was repeated.",
            CommitStatus::Committed,
            Effect::Unknown,
        )
    } else if let Some(Err((code, _))) = &publication {
        context.failure(
            *code,
            "The run's own pending publication could not be finished; nothing was repeated. See publication.state.",
            CommitStatus::Committed,
            reconciled.effects,
        )
    } else if sealed_capture {
        context.failure(
            ErrorCode::EvidenceIncomplete,
            "The run's capture is sealed but Investigation never committed its finalization, and resending the sealing request failed: its staged originals stay in Investigation's staging, none is published, and it has no oracle result. A new verification is a new run.",
            CommitStatus::Committed,
            reconciled.effects,
        )
    } else if interrupted_capture {
        context.failure(
            ErrorCode::EvidenceIncomplete,
            "The run's capture was interrupted: its partial originals are kept and it has no oracle result. A new verification is a new run.",
            CommitStatus::Committed,
            reconciled.effects,
        )
    } else {
        let mut response = context.success("reconciled");
        response.effects = reconciled.effects;
        response
    };
    if let Some(publication) = publication {
        response.extensions.insert(
            "publication".into(),
            publication.unwrap_or_else(|(_, intents)| intents_json(&intents, false)),
        );
    }
    response.request_key = Some(run.request_key.clone());
    response.run = Some(run_summary(run));
    response.extensions.insert(
        "recovery".into(),
        json!({
            "run_id": run.id,
            "request_key": run.request_key,
            "capture_handle": reconciled.capture_handle,
        }),
    );
    response.extensions.insert(
        "reconciliation".into(),
        json!({
            "committed": reconciled.committed,
            "revision": reconciled.revision,
            "effects": reconciled.effects,
            "target_requests": 0,
            "new_runs": 0,
            // Plan §7.5: the instrument query and capture seal recorded
            // when this interrupted run was first reconciled, or null.
            "query": reconciled.query,
        }),
    );
    response.next.push(show_action(context, &run.id));
    response
}

fn cancel_response(
    context: &Context,
    cancelled: RunCancellation,
    prior: &RunRecovery,
) -> ResponseV1 {
    let detail = json!({
        "requested": true,
        "newly_requested": cancelled.newly_requested,
        "termination": cancelled.termination,
        "unobserved_steps": cancelled.unobserved_steps,
        // Teapot sends of a run are synchronous and the pinned Teapot offers
        // no per-send cancellation, so no instrument job is recorded for a
        // run and none is stopped by name (docs/teapot-contracts.md).
        "instrument_jobs": [],
        "target_requests": 0,
        "new_runs": 0,
    });
    let Some(reconciled) = cancelled.reconciliation else {
        // A live verifier still holds the run. The request is durable and
        // stops the run before its next step; nothing was observed to stop.
        let run = &cancelled.run;
        let mut response = context.failure(
            ErrorCode::ConflictingRun,
            "Cancellation is requested, but a live verifier still held the run when the wait ended; its work was not observed to stop.",
            CommitStatus::Committed,
            prior.established_effects(),
        );
        response.request_key = Some(run.request_key.clone());
        response.run = Some(run_summary(run));
        response.extensions.insert("cancellation".into(), detail);
        response.next.push(context.action(
            ActionEffect::None,
            [text("run"), text("cancel"), text(run.id.as_str())],
        ));
        response.next.push(show_action(context, &run.id));
        return response;
    };
    // Cancellation reports termination; its capture is reported by show.
    let mut response = reconcile_response(context, reconciled, None, false);
    if cancelled.termination == JobTermination::Unknown {
        if let Some(error) = response.error.as_mut() {
            error.message = text(
                "Cancellation is requested and no verifier holds the run, but a started step has no recorded instrument outcome: whether the instrument's work stopped is unknown. Effects stay unknown and the run stays blocked.",
            );
        }
    } else if response.ok {
        response.result = Some(text("cancelled"));
    }
    response.extensions.insert("cancellation".into(), detail);
    response
}

fn store_failure(context: &Context, error: StoreError, prior: Option<&RunRecovery>) -> ResponseV1 {
    let code = error.error_code();
    let mut response = context.failure(
        code,
        match code {
            ErrorCode::ObjectNotFound => "No accepted run matches that selector in this scope.",
            ErrorCode::ConflictingRun => {
                "The run's durable recovery evidence conflicts; no outcome was attributed."
            }
            ErrorCode::IntegrityFailure => {
                "The accepted request or recovery identity failed an integrity check."
            }
            _ => "The run could not be reconciled from local durable evidence.",
        },
        if prior.is_some() {
            CommitStatus::Committed
        } else {
            CommitStatus::NotCommitted
        },
        prior.map_or(Effect::None, RunRecovery::established_effects),
    );
    if let Some(prior) = prior {
        response.request_key = Some(prior.acceptance.run.request_key.clone());
        response.run = Some(run_summary(&prior.acceptance.run));
        response.extensions.insert(
            "recovery".into(),
            json!({
                "run_id": prior.acceptance.run.id,
                "request_key": prior.acceptance.run.request_key,
                "capture_handle": prior.capture_handle,
            }),
        );
        response
            .next
            .push(show_action(context, &prior.acceptance.run.id));
    }
    crate::name_store_file(response, Some(&error))
}

fn attach_recovery(response: &mut ResponseV1, recovery: &RunRecovery, effects: Effect) {
    let run = &recovery.acceptance.run;
    response
        .extensions
        .insert("run_effects".into(), json!(effects));
    response.extensions.insert(
        "recovery".into(),
        json!({
            "run_id": run.id,
            "request_key": run.request_key,
            "capture_handle": recovery.capture_handle,
        }),
    );
    response.extensions.insert(
        "accepted_request".into(),
        json!({
            "schema": "scourge.request-input.v1",
            "command": recovery.input.command(),
            "input_digest": recovery.input.digest().unwrap_or_else(|_| Sha256Digest::of(b"invalid")),
            "receipt": recovery.acceptance.receipt,
            "lead_id": recovery.acceptance.lead_id,
            "lead_revision": recovery.acceptance.lead_revision,
            "engagement_revision": recovery.acceptance.engagement_revision,
        }),
    );
    response.extensions.insert(
        "reconciliation".into(),
        json!({
            "unresolved": recovery.unresolved(),
            "trusted_evidence": recovery.trusted_evidence,
            "run_revision": recovery.run_revision,
            "store_revision": recovery.store_revision,
            "target_requests": 0,
            "new_runs": 0,
            "query": recovery.recovery_query,
        }),
    );
    // The operator's disposition (§7.5). Its actor and reason text stay
    // withheld in reads, as an objection's do; the effects stay unknown.
    response.extensions.insert(
        "disposition".into(),
        recovery
            .disposition
            .as_ref()
            .map_or(Value::Null, disposition_read),
    );
    // Why the run's acquisition failed, if a verifier recorded it (bn-1hxx):
    // the error's variant path and code, never a payload value.
    response.extensions.insert(
        "acquisition_failure".into(),
        recovery
            .acquisition_failure
            .as_ref()
            .map_or(Value::Null, |failure| {
                json!({
                    "cause": failure.cause,
                    "code": failure.code,
                    "recorded_at": failure.recorded_at,
                    "revision": failure.revision,
                })
            }),
    );
    // Every object the run may own, named as engagement close accepts it.
    response.extensions.insert(
        "cleanup".into(),
        Value::Array(
            recovery
                .cleanup
                .iter()
                .map(|obligation| {
                    let mut item = json!({
                        "name": obligation.name(),
                        "object": obligation.object,
                        "object_id": obligation.object_id,
                        "ownership": obligation.ownership,
                        "outcome": obligation.outcome,
                        "unresolved": obligation.unresolved(),
                    });
                    // The recorded value the delete route takes, when the
                    // resource declares a delete key (bn-2pvh).
                    if let Some(key) = &obligation.delete_key {
                        item["delete_key"] = json!(key);
                    }
                    if obligation.held {
                        item["held"] = json!(true);
                    }
                    item
                })
                .collect(),
        ),
    );
    response.extensions.insert(
        "steps".into(),
        Value::Array(
            run.steps
                .iter()
                .map(|step| {
                    json!({
                        "number": step.number,
                        "step": step.step,
                        "request_digest": step.request_digest,
                        "flow_id_floor": step.flow_id_floor,
                        "instrument_reference": step.instrument_reference,
                        "effects": step.effects,
                        "flow_ids": step.flows.iter().map(|flow| flow.flow_id).collect::<Vec<_>>(),
                        "originals": step
                            .flows
                            .iter()
                            .map(|flow| flow.original.as_ref().map(|original| &original.artifact_id))
                            .collect::<Vec<_>>(),
                    })
                })
                .collect(),
        ),
    );
}

/// A disposition as reads show it: when and at which revision, with the
/// actor and reason withheld.
pub(crate) fn disposition_read(disposition: &RunDisposition) -> Value {
    json!({
        "disposed": true,
        "disposed_at": disposition.disposed_at,
        "revision": disposition.revision,
        "conflict_keys_released": true,
        "text_withheld": true,
    })
}

fn show_action(context: &Context, run: &RunId) -> scourge_core::wire::Action {
    context.action(
        ActionEffect::None,
        [text("run"), text("show"), text(run.as_str())],
    )
}

fn run_summary(run: &Run) -> RunSummary {
    RunSummary {
        cleanup: run.cleanup,
        flags: run.flags.clone(),
        id: run.id.clone(),
        oracle_result: run.oracle_result,
        reproduction: run.reproduction,
        state: run.state,
    }
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid run action")
}

pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<bool> {
    if !matches!(
        response.command.as_ref().map(WireText::as_str),
        Some("run show" | "run reconcile" | "run cancel" | "run dispose")
    ) || response.error.is_some()
    {
        return Ok(false);
    }
    let Some(run) = &response.run else {
        return Ok(false);
    };
    let separator = if format == Format::Pretty {
        "  │  "
    } else {
        "  "
    };
    writeln!(
        stream,
        "{}{}run{}{}{}effects={}",
        run.id.as_str(),
        separator,
        separator,
        format!("{:?}", run.state).to_ascii_lowercase(),
        separator,
        format!("{:?}", response.effects).to_ascii_lowercase()
    )?;
    if let Some(termination) = response
        .extensions
        .get("cancellation")
        .and_then(|detail| detail.get("termination"))
        .and_then(Value::as_str)
    {
        writeln!(stream, "cancel requested  job={termination}")?;
    }
    if let Some(recovery) = response.extensions.get("recovery") {
        for (label, field) in [("request", "request_key"), ("capture", "capture_handle")] {
            if let Some(value) = recovery.get(field).and_then(Value::as_str) {
                writeln!(stream, "recovery {label}  {value}")?;
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scourge_core::{
        domain::RunStep,
        request::Invocation,
        store::{CaptureSeal, RecoveryQuery, RunAcceptance, read::RunAuditEvent},
        wire::{Cleanup, Reproduction, RunFlag, RunState, Timestamp},
    };

    fn recovery(effect: Effect) -> RunRecovery {
        let engagement: EngagementId = "local".parse().unwrap();
        let input = Invocation::new("verify", json!({"lead_id": "L-1"}))
            .normalize()
            .unwrap();
        let mut run = Run::declare(engagement, Sha256Digest::of(b"experiment"));
        run.id = "R-recovery".parse().unwrap();
        run.request_key = "rk_recovery".parse().unwrap();
        run.effects = effect;
        run.state = RunState::Finalized;
        run.flags = vec![RunFlag::ReconciliationRequired];
        run.reproduction = Reproduction::NotAttempted;
        run.cleanup = Cleanup::NotRequired;
        run.steps.push(RunStep {
            number: 1,
            step: "probe".parse().unwrap(),
            request_digest: Sha256Digest::of(b"request"),
            flow_id_floor: Some(7),
            instrument_reference: (effect == Effect::Unknown)
                .then(|| "sent:no-flow".parse().unwrap()),
            effects: Some(effect),
            flows: Vec::new(),
        });
        RunRecovery {
            acceptance: RunAcceptance {
                run,
                receipt: 3,
                lead_id: Some("L-1".parse().unwrap()),
                lead_revision: Some(1),
                engagement_revision: 2,
            },
            input,
            experiment_artifact_id: None,
            capture_handle: Some(
                "handle_12345678-1234-4234-8234-123456789abc"
                    .parse()
                    .unwrap(),
            ),
            trusted_evidence: true,
            refused_before_dispatch: false,
            run_revision: 8,
            store_revision: 9,
            recovery_query: None,
            records: Vec::new(),
            disposition: None,
            acquisition_failure: None,
            audit: vec![RunAuditEvent {
                revision: 3,
                operation: "request.accept".parse().unwrap(),
                recorded_at: Timestamp::now_utc(),
            }],
            cleanup: Vec::new(),
        }
    }

    #[test]
    fn run_show_projects_original_identity_and_read_only_unknown_effects() {
        let mut context = Context::for_command("run show");
        context.workspace = Some("/tmp/recovery-workspace".parse().unwrap());
        context.engagement = Some("local".parse().unwrap());
        let response = show_response(&context, &recovery(Effect::Unknown));
        assert!(response.ok);
        assert_eq!(response.effects, Effect::None, "show itself is read-only");
        assert_eq!(response.blockers, [ErrorCode::EffectUnknown]);
        assert_eq!(response.extensions["recovery"]["run_id"], "R-recovery");
        assert_eq!(
            response.extensions["recovery"]["capture_handle"],
            "handle_12345678-1234-4234-8234-123456789abc"
        );
        assert_eq!(response.extensions["reconciliation"]["target_requests"], 0);
        assert_eq!(response.extensions["reconciliation"]["new_runs"], 0);
        assert_eq!(response.extensions["acquisition_failure"], Value::Null);
        assert!(response.next.is_empty(), "show does not encourage a retry");
        // bn-1hxx: a recorded acquisition failure is shown by its cause.
        let mut failed = recovery(Effect::Unknown);
        failed.acquisition_failure = Some(scourge_core::store::RunAcquisitionFailure {
            run_id: "R-recovery".parse().unwrap(),
            cause: "Evidence.BackendTimeout".into(),
            code: ErrorCode::DependencyUnavailable,
            recorded_at: Timestamp::now_utc(),
            revision: 12,
        });
        let shown = show_response(&context, &failed);
        assert_eq!(
            shown.extensions["acquisition_failure"]["cause"],
            "Evidence.BackendTimeout"
        );
        assert_eq!(
            shown.extensions["acquisition_failure"]["code"],
            "DEPENDENCY_UNAVAILABLE"
        );
        let bytes = scourge_core::wire::to_vec(&response).unwrap();
        let decoded: ResponseV1 = scourge_core::wire::from_slice(&bytes).unwrap();
        assert_eq!(decoded.request_key.unwrap().as_str(), "rk_recovery");
    }

    #[test]
    fn run_show_lists_each_cleanup_obligation_by_the_name_close_accepts() {
        let mut recovery = recovery(Effect::Unknown);
        recovery
            .cleanup
            .push(scourge_core::store::CleanupObligation {
                run_id: recovery.acceptance.run.id.clone(),
                object: "property.orders".to_owned(),
                object_id: Some("o-1".to_owned()),
                delete_key: None,
                ownership: scourge_core::domain::CleanupOwnership::Established,
                outcome: scourge_core::domain::CleanupObjectOutcome::InFlight,
                held: false,
            });
        let response = show_response(&Context::for_command("run show"), &recovery);
        assert_eq!(
            response.extensions["cleanup"],
            json!([{
                "name": "R-recovery/property.orders",
                "object": "property.orders",
                "object_id": "o-1",
                "ownership": "established",
                "outcome": "in_flight",
                "unresolved": true,
            }])
        );

        // bn-2pvh: an object planted under a declared delete key shows the
        // recorded value an operator removes it by.
        recovery.cleanup[0].delete_key = Some("upload-1.txt".to_owned());
        let response = show_response(&Context::for_command("run show"), &recovery);
        assert_eq!(
            response.extensions["cleanup"][0]["delete_key"],
            "upload-1.txt"
        );
        assert_eq!(response.extensions["cleanup"][0]["object_id"], "o-1");
    }

    #[test]
    fn unresolved_reconcile_is_committed_effect_unknown_and_advises_only_show() {
        let prior = recovery(Effect::Unknown);
        let response = reconcile_response(
            &Context::for_command("run reconcile"),
            RunReconciliation {
                acceptance: prior.acceptance,
                capture_handle: prior.capture_handle,
                effects: Effect::Unknown,
                committed: true,
                revision: 10,
                query: Some(RecoveryQuery {
                    observed_at: "2026-12-02T12:00:00Z".parse().unwrap(),
                    units_left: Some(1997),
                    live_jobs: Some(Vec::new()),
                    capture: CaptureSeal::Interrupted,
                    originals_linked: 2,
                    import_leftovers: None,
                }),
            },
            None,
            true,
        );
        assert_eq!(
            response.error.as_ref().unwrap().code,
            ErrorCode::EffectUnknown
        );
        assert_eq!(
            response.error.as_ref().unwrap().commit_status,
            CommitStatus::Committed
        );
        assert_eq!(response.effects, Effect::Unknown);
        assert_eq!(response.next.len(), 1);
        let argv = response.next[0]
            .argv
            .iter()
            .map(WireText::as_str)
            .collect::<Vec<_>>();
        assert!(argv.ends_with(&["run", "show", "R-recovery"]));
        assert!(
            !argv
                .iter()
                .any(|arg| *arg == "verify" || *arg == "reconcile")
        );
        assert_eq!(response.extensions["reconciliation"]["target_requests"], 0);
        assert_eq!(
            response.extensions["reconciliation"]["query"],
            json!({
                "observed_at": "2026-12-02T12:00:00Z",
                "units_left": 1997,
                "live_jobs": [],
                "capture": "interrupted",
                "originals_linked": 2,
                "import_leftovers": null,
            })
        );
    }

    fn reconciled(effects: Effect, capture: CaptureSeal) -> RunReconciliation {
        let prior = recovery(effects);
        RunReconciliation {
            acceptance: prior.acceptance,
            capture_handle: prior.capture_handle,
            effects,
            committed: true,
            revision: 10,
            query: Some(RecoveryQuery {
                observed_at: "2026-12-02T12:00:00Z".parse().unwrap(),
                units_left: Some(1997),
                live_jobs: Some(Vec::new()),
                capture,
                originals_linked: 9,
                import_leftovers: None,
            }),
        }
    }

    /// Plan §7.5 "capture interrupted" and M0-ADD-02: a capture recovery had
    /// to seal keeps its originals and yields no oracle result, even when every
    /// step's effect is known.
    #[test]
    fn a_capture_sealed_by_recovery_reconciles_to_evidence_incomplete() {
        let context = Context::for_command("run reconcile");
        let response = reconcile_response(
            &context,
            reconciled(Effect::Observed, CaptureSeal::Interrupted),
            None,
            true,
        );
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::EvidenceIncomplete);
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert_eq!(response.effects, Effect::Observed);
        assert_eq!(
            response.extensions["reconciliation"]["query"]["capture"],
            "interrupted"
        );
        // The verifier's own seal is not an interrupted capture.
        let sealed = reconcile_response(
            &context,
            reconciled(Effect::Observed, CaptureSeal::Finalized),
            None,
            true,
        );
        assert!(sealed.ok);
        assert_eq!(sealed.result.as_ref().unwrap().as_str(), "reconciled");
        // bn-1qtz: reconciliation finished the verifier's own complete
        // finalize that a kill left sealed; it reconciles like the
        // verifier's own seal.
        let finished = reconcile_response(
            &context,
            reconciled(Effect::Observed, CaptureSeal::Finished),
            None,
            true,
        );
        assert!(finished.ok);
        assert_eq!(
            finished.extensions["reconciliation"]["query"]["capture"],
            "finished"
        );
        // A capture still sealed after a failed resend publishes nothing.
        let still_sealed = reconcile_response(
            &context,
            reconciled(Effect::Observed, CaptureSeal::Sealed),
            None,
            true,
        );
        let error = still_sealed.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::EvidenceIncomplete);
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert!(error.message.as_str().contains("sealed"));
    }

    /// Plan §7.5 "record stored, chain head not advanced": a pending
    /// publication reconcile could not finish stays pending and is named.
    #[test]
    fn a_pending_publication_reconcile_cannot_finish_is_named_and_fails() {
        let intent = PublicationIntentV1 {
            schema: scourge_core::wire::PublicationIntentV1Tag::PublicationIntentV1,
            intent_id: "P-pending".parse().unwrap(),
            engagement: "local".parse().unwrap(),
            run_id: "R-recovery".parse().unwrap(),
            record_id: "V-pending".parse().unwrap(),
            record_digest: Sha256Digest::of(b"record"),
            expected_head: scourge_core::wire::Checkpoint {
                engagement: "local".parse().unwrap(),
                sequence: 0,
                record_digest: None,
            },
            state: PublicationState::Pending,
            artifact_id: None,
        };
        let response = reconcile_response(
            &Context::for_command("run reconcile"),
            reconciled(Effect::Observed, CaptureSeal::Finalized),
            Some(Err((ErrorCode::CapabilityUnavailable, vec![intent]))),
            true,
        );
        assert_eq!(
            response.error.as_ref().unwrap().code,
            ErrorCode::CapabilityUnavailable
        );
        assert_eq!(
            response.extensions["publication"],
            json!({
                "state": "pending",
                "finished": false,
                "parts": [{
                    "intent_id": "P-pending",
                    "record_id": "V-pending",
                    "state": "pending",
                }],
            })
        );
    }

    fn intent(id: &str, sequence: u64, state: PublicationState) -> PublicationIntentV1 {
        PublicationIntentV1 {
            schema: scourge_core::wire::PublicationIntentV1Tag::PublicationIntentV1,
            intent_id: format!("P-{id}").parse().unwrap(),
            engagement: "local".parse().unwrap(),
            run_id: "R-recovery".parse().unwrap(),
            record_id: format!("V-{id}").parse().unwrap(),
            record_digest: Sha256Digest::of(id.as_bytes()),
            expected_head: scourge_core::wire::Checkpoint {
                engagement: "local".parse().unwrap(),
                sequence,
                record_digest: None,
            },
            state,
            artifact_id: None,
        }
    }

    /// A linked run has one intent per part. Reconcile reports every part
    /// in part order, and the run's publication is complete only when every
    /// part is: one linked part and one pending part is still pending.
    #[test]
    fn a_linked_run_reconcile_reports_every_part_and_no_partial_completion() {
        use PublicationState::{Complete, Pending, Superseded};
        let parts = vec![intent("part1", 0, Complete), intent("part2", 1, Pending)];
        assert_eq!(overall_state(&parts), Pending);
        assert_eq!(
            overall_state(&[intent("a", 0, Complete), intent("b", 1, Complete)]),
            Complete
        );
        assert_eq!(
            overall_state(&[intent("a", 0, Superseded), intent("b", 1, Superseded)]),
            Superseded
        );
        let response = reconcile_response(
            &Context::for_command("run reconcile"),
            reconciled(Effect::Observed, CaptureSeal::Finalized),
            Some(Err((ErrorCode::EvidenceIncomplete, parts))),
            true,
        );
        assert_eq!(
            response.error.as_ref().unwrap().code,
            ErrorCode::EvidenceIncomplete
        );
        assert_eq!(
            response.extensions["publication"],
            json!({
                "state": "pending",
                "finished": false,
                "parts": [
                    {"intent_id": "P-part1", "record_id": "V-part1", "state": "complete"},
                    {"intent_id": "P-part2", "record_id": "V-part2", "state": "pending"},
                ],
            })
        );
    }

    fn cancellation(
        termination: JobTermination,
        effects: Effect,
        reconciled: bool,
    ) -> (RunCancellation, RunRecovery) {
        let prior = recovery(effects);
        let reconciliation = reconciled.then(|| RunReconciliation {
            acceptance: prior.acceptance.clone(),
            capture_handle: prior.capture_handle.clone(),
            effects,
            committed: true,
            revision: 10,
            query: None,
        });
        let cancelled = RunCancellation {
            newly_requested: true,
            termination,
            unobserved_steps: if termination == JobTermination::Unknown {
                vec![1]
            } else {
                Vec::new()
            },
            reconciliation,
            run: prior.acceptance.run.clone(),
        };
        (cancelled, prior)
    }

    #[test]
    fn cancel_reports_stopped_only_from_an_observation() {
        let context = Context::for_command("run cancel");
        let (stopped, prior) = cancellation(JobTermination::Stopped, Effect::Observed, true);
        let response = cancel_response(&context, stopped, &prior);
        assert!(response.ok);
        assert_eq!(response.result.as_ref().unwrap().as_str(), "cancelled");
        assert_eq!(
            response.extensions["cancellation"]["termination"],
            "stopped"
        );
        assert_eq!(response.extensions["reconciliation"]["effects"], "observed");

        let (unknown, prior) = cancellation(JobTermination::Unknown, Effect::Unknown, true);
        let response = cancel_response(&context, unknown, &prior);
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::EffectUnknown);
        assert!(error.message.as_str().contains("unknown"));
        assert_eq!(
            response.extensions["cancellation"]["termination"],
            "unknown"
        );
        assert_eq!(
            response.extensions["cancellation"]["unobserved_steps"],
            json!([1])
        );
        assert_eq!(response.effects, Effect::Unknown);

        let (running, prior) = cancellation(JobTermination::Running, Effect::Unknown, false);
        let response = cancel_response(&context, running, &prior);
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::ConflictingRun);
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert_eq!(
            response.extensions["cancellation"]["termination"],
            "running"
        );
        assert!(response.extensions.get("reconciliation").is_none());
        let argv = response.next[0]
            .argv
            .iter()
            .map(WireText::as_str)
            .collect::<Vec<_>>();
        assert!(argv.ends_with(&["run", "cancel", "R-recovery"]));
    }

    #[test]
    fn human_run_output_keeps_service_selectors_stable() {
        let response = show_response(
            &Context::for_command("run show"),
            &recovery(Effect::Unknown),
        );
        let mut text = Vec::new();
        assert!(write_human(&response, Format::Text, &mut text).unwrap());
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("R-recovery  run  finalized"));
        assert!(text.contains("recovery request  rk_recovery"));
        assert!(text.contains("recovery capture  handle_12345678-1234-4234-8234-123456789abc"));
    }

    #[test]
    fn writer_open_failure_preserves_durable_recovery_and_safe_show_only() {
        let prior = recovery(Effect::Unknown);
        let response = writer_open_failure(
            &Context::for_command("run reconcile"),
            WorkspaceError::CoordinationInvalid,
            &prior,
        );
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert_eq!(response.effects, Effect::Unknown);
        assert_eq!(response.extensions["recovery"]["run_id"], "R-recovery");
        assert_eq!(
            response.extensions["recovery"]["request_key"],
            "rk_recovery"
        );
        assert_eq!(response.extensions["writer"]["target_requests"], 0);
        let argv = response.next[0]
            .argv
            .iter()
            .map(WireText::as_str)
            .collect::<Vec<_>>();
        assert!(argv.ends_with(&["run", "show", "R-recovery"]));
        assert!(
            !argv
                .iter()
                .any(|arg| *arg == "verify" || *arg == "reconcile")
        );
    }
}
