//! Trusted live verification orchestration.

use std::collections::BTreeSet;

use clap::Args;
use scourge_core::{
    domain::Run,
    engagement::PassState,
    evidence::CaptureHandle,
    hallpass::Hallpass,
    ids::{EngagementId, LeadId, RequestKey},
    planning::verification_claim,
    preflight::{
        LiveServices, PreflightDeclaration, PreflightError, PreflightPass, QualifiedBoundary,
        RunLocks, declare, prepare_declared,
    },
    request::{self, DEFAULT_VERIFY_ROUNDS},
    response::Context,
    rounds::{
        ExecutionFailure, RecordRoundLimit, RetestRun, alternate_read_routes, execute_live,
        execute_live_retest,
    },
    store::{RunAcceptance, Store, StoreError},
    teapot::Teapot,
    template::{SlotName, SlotValue, Templates},
    verification::{VerificationContext, VerificationRecordOptions, evaluate_and_publish},
    wire::{
        AbsolutePath, ActionEffect, CommitStatus, Custody, Effect, ErrorCode, Profile, ResponseV1,
        RunState, RunSummary,
    },
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError},
};
use serde_json::json;

use crate::lead;

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct VerifyArgs {
    #[arg(value_name = "LEAD")]
    pub lead: LeadId,
    /// Plan only. Sends no target traffic.
    #[arg(long)]
    pub plan: bool,
    /// Number of independently acquired true rounds.
    #[arg(long, default_value_t = DEFAULT_VERIFY_ROUNDS)]
    pub rounds: u64,
    /// Round rule: `controlled` needs every round true; `intermittent` runs
    /// exactly --rounds declared rounds, retains every one, and verifies at
    /// two or more true rounds (plan §5.3).
    #[arg(long, value_enum, default_value_t = ProfileArg::Controlled)]
    pub profile: ProfileArg,
    /// Preview a lead-supplied slot as NAME=VALUE.
    #[arg(long = "slot", value_name = "NAME=VALUE", requires = "plan")]
    pub slots: Vec<String>,
    /// Resubmit the accepted request with this key. A run that never
    /// persisted a step intent reopens and runs; a started run is returned
    /// as it stands and nothing is sent again.
    #[arg(long, value_name = "KEY", conflicts_with = "plan")]
    pub request_key: Option<RequestKey>,
}

/// The `--profile` choices.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum ProfileArg {
    Controlled,
    Intermittent,
}

impl ProfileArg {
    const fn of(profile: Profile) -> Self {
        match profile {
            Profile::RuntimeControlledV1 => Self::Controlled,
            Profile::RuntimeIntermittentV1 => Self::Intermittent,
        }
    }

    const fn wire(self) -> Profile {
        match self {
            Self::Controlled => Profile::RuntimeControlledV1,
            Self::Intermittent => Profile::RuntimeIntermittentV1,
        }
    }
}

/// An intermittent run declares at least two rounds: one true round can
/// never meet its rule, so the run would be declared unable to verify.
const MIN_INTERMITTENT_ROUNDS: u64 = 2;

pub fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &VerifyArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    if args.profile == ProfileArg::Intermittent && args.rounds < MIN_INTERMITTENT_ROUNDS {
        return fail(
            &context,
            ErrorCode::UsageError,
            CommitStatus::NotCommitted,
            Effect::None,
            "An intermittent run declares at least two rounds with --rounds.",
        );
    }
    if args.plan {
        let slots = match preview_slots(&args.slots) {
            Ok(value) => value,
            Err(code) => {
                return fail(
                    &context,
                    code,
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "A preview slot is invalid or supplied twice.",
                );
            }
        };
        let mut response = lead::plan(
            context,
            workspace,
            engagement,
            declaration,
            &args.lead,
            args.rounds,
            &slots,
        );
        if response.error.is_none() {
            plan_untested_reads(&mut response, workspace, &args.lead, &slots);
        }
        if args.profile == ProfileArg::Intermittent {
            if let Some(experiment) = response.extensions.get_mut("experiment") {
                experiment["profile"] = json!(Profile::RuntimeIntermittentV1);
                experiment["declared_rounds"] = json!(args.rounds);
                experiment["early_stop"] = json!(false);
            }
            for action in &mut response.next {
                if action
                    .argv
                    .get(1)
                    .is_some_and(|word| word.as_str() == "verify")
                {
                    action.argv.extend(
                        ["--profile", "intermittent"]
                            .map(|word| word.parse().expect("profile argv")),
                    );
                }
            }
        }
        return response;
    }
    live(
        context,
        workspace,
        engagement,
        &args.lead,
        args.rounds,
        args.request_key.as_ref(),
        Live::Verify(args.profile),
    )
}

/// bn-2ccs: a plan names the documented read routes its experiment does not
/// read through. It resolves the same claim the plan did and sends nothing.
fn plan_untested_reads(
    response: &mut ResponseV1,
    workspace: &BoundWorkspace,
    lead_id: &LeadId,
    slots: &[SlotValue],
) {
    let Some(engagement) = response.engagement.clone() else {
        return;
    };
    let Ok(current) = lead::detail(workspace, &engagement, lead_id) else {
        return;
    };
    let Ok((manifest, claim)) = verification_claim(workspace, &engagement, &current.lead, slots)
    else {
        return;
    };
    let Ok(resolution) = Templates::resolve(&claim, &manifest) else {
        return;
    };
    let Ok(experiment) = resolution.ready() else {
        return;
    };
    let untested = scourge_core::untested_read_routes(&experiment, &manifest);
    if let Some(advice) = untested_read_advice(&experiment, lead_id, &untested, false) {
        response.advice.push(advice);
        if let Some(plan) = response.extensions.get_mut("experiment") {
            plan["untested_read_routes"] = json!(untested);
        }
    }
}

/// What a live run is: a verification, or a retest of a finding (plan 6.8).
/// Both are the same trusted pipeline: one declared run, one capture, one
/// evaluated record. A retest only changes which rounds the run plans and
/// which kind of record the verifier writes.
pub(crate) enum Live<'a> {
    Verify(ProfileArg),
    Retest(&'a RetestRun),
}

/// Declare, execute, evaluate and publish one run. `rounds` is the total the
/// run plans; a retest replaces it with the total its own plan needs.
pub(crate) fn live(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    lead_id: &LeadId,
    rounds: u64,
    request_key: Option<&RequestKey>,
    kind: Live<'_>,
) -> ResponseV1 {
    let profile = match kind {
        Live::Verify(profile) => profile,
        // A retest runs under its baseline's profile (F-46).
        Live::Retest(retest) => ProfileArg::of(retest.profile),
    };
    context.engagement = Some(engagement.clone());
    if rounds == 0 && matches!(kind, Live::Verify(_)) {
        return fail(
            &context,
            ErrorCode::UsageError,
            CommitStatus::NotCommitted,
            Effect::None,
            "Verification requires at least one round.",
        );
    }

    // Resolve every selector and freeze the experiment before any adapter or
    // evidence handle is opened. Unsupported classes and slot conflicts leave
    // no admission receipt and cannot reach target traffic.
    let current = match lead::detail(workspace, &engagement, lead_id) {
        Ok(value) => value,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.error_code(),
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "The lead could not be resolved.",
                ),
                Some(&error),
            );
        }
    };
    if let Some(response) =
        lead::operator_bound_lead(&context, workspace, &engagement, &current.lead)
    {
        return response;
    }
    let (manifest, claim) = match verification_claim(workspace, &engagement, &current.lead, &[]) {
        Ok(value) => value,
        Err(code) => {
            let mut response = fail(
                &context,
                code,
                CommitStatus::NotCommitted,
                Effect::None,
                if code == ErrorCode::OracleUnavailable {
                    "No compiled template matches this class; the observation remains a lead."
                } else {
                    "The verification claim could not be resolved."
                },
            );
            if code == ErrorCode::OracleUnavailable {
                response
                    .extensions
                    .insert("lead_remains_lead".into(), json!(true));
                response.extensions.insert(
                    "supported_classes".into(),
                    json!(
                        Templates::registry()
                            .iter()
                            .map(|template| template.claim_class())
                            .collect::<Vec<_>>()
                    ),
                );
            }
            return response;
        }
    };
    let resolution = match Templates::resolve(&claim, &manifest) {
        Ok(value) => value,
        // Refused before any run is declared or any adapter is opened: the
        // template needs an effect, such as `mutate`, that the engagement
        // does not allow (plan §7.8).
        Err(scourge_core::template::ResolveError::EffectNotAllowed { effect }) => {
            let mut response = fail(
                &context,
                ErrorCode::ScopeRefused,
                CommitStatus::NotCommitted,
                Effect::None,
                "The engagement does not allow an effect this experiment needs; nothing was sent.",
            );
            response
                .extensions
                .insert("effect_not_allowed".into(), json!(effect));
            return response;
        }
        // bn-b9xy: the lead named a read route the registry does not
        // document for the property's resource. Nothing was sent.
        Err(error) if error.refused_read_route().is_some() => {
            let mut response = fail(
                &context,
                ErrorCode::MethodRefused,
                CommitStatus::NotCommitted,
                Effect::None,
                "The read route is not one the registry documents for the property's resource; nothing was sent.",
            );
            if let Some(refused) = error.refused_read_route() {
                response
                    .extensions
                    .insert("refused_read_route".into(), refused);
            }
            return response;
        }
        Err(error) => {
            return fail(
                &context,
                error.code(),
                CommitStatus::NotCommitted,
                Effect::None,
                "The verification claim is incomplete.",
            );
        }
    };
    let experiment = match resolution.ready() {
        Ok(value) => value,
        Err(_) => {
            return fail(
                &context,
                ErrorCode::SlotsIncomplete,
                CommitStatus::NotCommitted,
                Effect::None,
                "The verification claim is incomplete.",
            );
        }
    };
    let experiment_digest = match experiment.freeze() {
        Ok((_, digest)) => digest,
        Err(_) => {
            return fail(
                &context,
                ErrorCode::IntegrityFailure,
                CommitStatus::NotCommitted,
                Effect::None,
                "The frozen experiment could not be encoded.",
            );
        }
    };
    // Every round is retained in the run's records. One record cites at most
    // `limit.max_rounds` rounds; a longer run is published as linked records
    // of that size that share its run ID (record-round-limit.md). The run's
    // total is bounded by the pass's request ceiling, which preflight checks
    // before any send. A resource's setup steps add their sends to every
    // round, so they lower the limit (M3.7).
    // An out-of-band class needs the operator's bound collector, answering,
    // before any run is declared (docs/adr/out-of-band-observer.md §5).
    if let Some(response) = collector_unavailable(&context, workspace, &engagement, &claim) {
        return response;
    }
    // The outbound-fetch rounds are acquired (bn-3qqc) and their record is
    // written (bn-3cnc), but the record's status and the live plan come with
    // bn-ueo7. Until then a live run of this class is refused before any run
    // is declared, as before.
    if outbound_oracle(&experiment) {
        return fail(
            &context,
            ErrorCode::OracleUnavailable,
            CommitStatus::NotCommitted,
            Effect::None,
            "The out-of-band class has no live plan or status yet; no run was declared and nothing was sent.",
        );
    }
    let Some(limit) = RecordRoundLimit::for_experiment(&experiment, &manifest) else {
        return fail(
            &context,
            ErrorCode::OracleUnavailable,
            CommitStatus::NotCommitted,
            Effect::None,
            "No compiled recipe runs this experiment's oracle.",
        );
    };
    // A retest plans its own round total: the rounds on the build under test
    // through the primary route and each alternate, plus the paired baseline.
    let fitted;
    let (kind, rounds) = match kind {
        Live::Verify(profile) => (Live::Verify(profile), rounds),
        Live::Retest(retest) => {
            let Ok(alternates) = alternate_read_routes(&experiment, &manifest) else {
                return fail(
                    &context,
                    ErrorCode::CapabilityUnavailable,
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "The retest's read routes could not be resolved.",
                );
            };
            // A retest that fits one record is fitted to it, as before linked
            // records. A longer one keeps its planned rounds and is published
            // as linked records.
            let Some(run) = retest
                .fit(alternates, limit.max_rounds)
                .or_else(|| retest.fit(alternates, u64::MAX))
            else {
                return fail(
                    &context,
                    ErrorCode::CapabilityUnavailable,
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "The retest's round count cannot be planned.",
                );
            };
            fitted = run;
            let total = fitted.total_rounds(alternates).unwrap_or(0);
            (Live::Retest(&fitted), total)
        }
    };
    let mut run = Run::declare(engagement.clone(), experiment_digest);
    if let Some(key) = request_key {
        // A keyed resubmission only ever names an issued key (§7.5 "run
        // declared, no step intent persisted"); it never mints one.
        run.request_key = key.clone();
    }
    let mut body = json!({
        "lead_id": lead_id,
        "lead_revision": current.lead.revision,
        "engagement_revision": manifest.revision(),
        "rounds": rounds,
    });
    // The declared profile is part of the request. The controlled default is
    // left out so earlier request keys keep their bytes.
    if profile == ProfileArg::Intermittent {
        body["profile"] = json!(profile.wire());
    }
    let input = match request::Invocation::new("verify", body).normalize() {
        Ok(value) => value,
        Err(_) => {
            return fail(
                &context,
                ErrorCode::UsageError,
                CommitStatus::NotCommitted,
                Effect::None,
                "The verification request is invalid.",
            );
        }
    };
    let scope = match workspace.request_scope(&engagement) {
        Ok(value) => value,
        Err(error) => {
            return fail(
                &context,
                error.code(),
                CommitStatus::NotCommitted,
                Effect::None,
                "The request scope is unavailable.",
            );
        }
    };
    let runtime = match workspace.resolve_verifier_runtime(engagement.as_str()) {
        Ok(value) => value,
        Err(error) => {
            let mut response = fail(
                &context,
                match error {
                    RuntimeAuthorityError::Missing => ErrorCode::CapabilityUnavailable,
                    RuntimeAuthorityError::Conflict => ErrorCode::IntegrityFailure,
                },
                CommitStatus::NotCommitted,
                Effect::None,
                "Verifier runtime authority is unavailable or conflicts.",
            );
            if let Some(mismatch) = workspace.verifier_runtime_mismatch(engagement.as_str()) {
                response.extensions.insert(
                    "verifier_runtime".into(),
                    crate::entry::mismatch_json(&mismatch),
                );
            }
            return response;
        }
    };
    let pass_file = match runtime
        .pass
        .path
        .to_str()
        .and_then(|value| value.parse::<AbsolutePath>().ok())
    {
        Some(value) => value,
        None => {
            return fail(
                &context,
                ErrorCode::IntegrityFailure,
                CommitStatus::NotCommitted,
                Effect::None,
                "The admitted pass path is invalid.",
            );
        }
    };
    let locks = match RunLocks::open(&runtime.investigation.scratch_root) {
        Ok(value) => value,
        Err(error) => {
            return fail(
                &context,
                error.code(),
                CommitStatus::NotCommitted,
                Effect::None,
                "The verifier lock namespace is unavailable.",
            );
        }
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(value) => value,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.code(),
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "The coordination store is unavailable.",
                ),
                error.store(),
            );
        }
    };
    let declaration = PreflightDeclaration {
        scope: &scope,
        input: &input,
        run: &run,
        claim: &claim,
        lead_revision: current.lead.revision,
        engagement: &manifest,
        manifest_artifact: &runtime.manifest.artifact.reference,
    };
    if let Some(key) = request_key {
        match store.reopen_request(&scope, key, &input) {
            Ok(accepted) if has_started(&accepted.run) => {
                let run = store
                    .recover_run(&accepted.run.id)
                    .unwrap_or_else(|_| accepted.run.clone());
                return started_replay(&context, &run);
            }
            Ok(_) => {}
            Err(error) => {
                return crate::name_store_file(
                    fail(
                        &context,
                        error.error_code(),
                        CommitStatus::NotCommitted,
                        Effect::None,
                        "The request key names no accepted verification with this input here; nothing was created.",
                    ),
                    Some(&error),
                );
            }
        }
    }
    // INV-38: an engagement that requires isolated custody runs only for the
    // host's qualified worker boundary. The record is read here, by the
    // process the operator or the broker started outside the boundary, for
    // this executable and the boundary this workspace prints. A missing,
    // failed, stale or unreadable record refuses before the run row, so
    // nothing is declared, counted or sent.
    let boundary = match isolated_boundary(workspace, &manifest) {
        Ok(boundary) => boundary,
        Err(refusal) => return custody_unqualified(&context, &refusal),
    };
    // INV-45: the operator's pinned Hallpass observes the pass before the
    // run row, as the run cap and an engagement stop refuse: a changed,
    // expired, revoked or not yet valid pass leaves no run and no conflict,
    // so the lead can be verified again once the pass is right. The refusal
    // is recorded as a store audit event. Without a bound Hallpass, the
    // instrument's own view of the pass at its gate is the only check.
    // A stopped engagement refuses first, without asking Hallpass.
    if let Err(StoreError::EngagementStopped) = store.ensure_accepting(&engagement) {
        return engagement_stopped(&context);
    }
    let pass_state = match Hallpass::from_runtime(runtime)
        .map(|hallpass| hallpass.observe(&runtime.pass.path, manifest.pass_digest()))
    {
        None => PassState::Active(manifest.pass_digest()),
        Some(Ok(observation)) => {
            let state = observation.state(manifest.pass_digest());
            if let Err(refusal) = manifest.check_new_run(&manifest.settings().pass_ref, state) {
                let audit = store.record_pass_refusal(lead_id, refusal).ok();
                let mut response = fail(
                    &context,
                    PreflightError::Pass(refusal).code(),
                    CommitStatus::NotCommitted,
                    Effect::None,
                    "The pinned pass no longer authorizes a new run; no run was created and nothing was sent.",
                );
                response.extensions.insert(
                    "pass".into(),
                    json!({
                        "observed_by": "hallpass",
                        "state": refusal.state(),
                        "audit_revision": audit,
                    }),
                );
                return response;
            }
            state
        }
        Some(Err(error)) => {
            let mut response = fail(
                &context,
                error.code(),
                CommitStatus::NotCommitted,
                Effect::None,
                "Hallpass could not observe the pinned pass; no run was created and nothing was sent.",
            );
            response.extensions.insert(
                "pass".into(),
                json!({"observed_by": "hallpass", "state": null}),
            );
            return response;
        }
    };
    // §7.5 "before the run row": nothing durable names this request yet.
    #[cfg(feature = "fault-injection")]
    scourge_core::fault::reach(scourge_core::fault::BEFORE_RUN_ROW, "verify");
    let declared = match declare(&mut store, declaration) {
        Ok(value) => value,
        Err(PreflightError::Store(StoreError::VerifyBudgetRefused)) => {
            return verify_run_cap(&context, manifest.settings().max_verify_runs);
        }
        Err(PreflightError::Store(StoreError::EngagementStopped)) => {
            return engagement_stopped(&context);
        }
        Err(error) => {
            return fail(
                &context,
                error.code(),
                CommitStatus::NotCommitted,
                Effect::None,
                "The verification request was refused before execution.",
            );
        }
    };
    let acceptance = declared.acceptance().clone();
    context.request_key = Some(acceptance.run.request_key.clone());
    // §7.5 "run declared, no step intent persisted".
    #[cfg(feature = "fault-injection")]
    scourge_core::fault::reach(scourge_core::fault::RUN_DECLARED_NO_INTENT, "verify");

    // The same operator runtime, Teapot and qualified Evidence instances stay
    // bound through preparation, acquisition and publication.
    let qualified = match workspace.open_verifier_evidence(&engagement) {
        Ok(value) => value,
        Err(error) => {
            refuse_unstarted(&mut store, &acceptance);
            let (code, cause) = match &error {
                VerifierEvidenceError::Authority(RuntimeAuthorityError::Missing) => {
                    (ErrorCode::CapabilityUnavailable, None)
                }
                VerifierEvidenceError::Authority(RuntimeAuthorityError::Conflict) => {
                    (ErrorCode::IntegrityFailure, None)
                }
                VerifierEvidenceError::Evidence(error) => (
                    error.code(),
                    (error.code() == ErrorCode::DependencyUnavailable).then(|| error.to_string()),
                ),
            };
            let response = committed_failure(
                &context,
                &store,
                &acceptance,
                code,
                Effect::None,
                "The qualified Evidence workspace is unavailable.",
                None,
            );
            return match cause {
                Some(cause) => crate::name_cause(response, cause),
                None => response,
            };
        }
    };
    let teapot = match Teapot::from_runtime(runtime) {
        Ok(value) => value,
        Err(error) => {
            refuse_unstarted(&mut store, &acceptance);
            return committed_failure(
                &context,
                &store,
                &acceptance,
                error.code(),
                Effect::None,
                "The admitted Teapot runtime is invalid.",
                None,
            );
        }
    };
    let services = match LiveServices::new(&teapot, qualified.evidence(), runtime) {
        Ok(value) => match boundary {
            Some(boundary) => value.with_qualified_boundary(boundary),
            None => value,
        },
        Err(error) => {
            refuse_unstarted(&mut store, &acceptance);
            return committed_failure(
                &context,
                &store,
                &acceptance,
                error.code(),
                Effect::None,
                "The verifier adapters do not match admitted authority.",
                None,
            );
        }
    };
    let prepared = match prepare_declared(&mut store, &locks, declared, || {
        Ok((
            &services,
            PreflightPass {
                pass_reference: &manifest.settings().pass_ref,
                pass_state,
                pass_file: &pass_file,
            },
        ))
    }) {
        Ok(value) => value,
        Err(error) => {
            refuse_unstarted(&mut store, &acceptance);
            // The gate could not establish the bound engine: it stopped or
            // another engine now answers for the project. A refusal about
            // required enforcement names the missing enforcement instead.
            let reason = match &error {
                scourge_core::preflight::PreflightError::Gate(refusal) => Some(refusal.reason),
                _ => None,
            };
            let engine =
                reason == Some(scourge_core::teapot::GateRefusalReason::EngineUnestablished);
            let mut response = committed_failure(
                &context,
                &store,
                &acceptance,
                error.code(),
                Effect::None,
                if error.is_exact_accounting_unavailable() {
                    "The engagement requires exact per-run accounting and the instrument cannot attribute units to a run. No setting downgrades it."
                } else {
                    reason
                        .and_then(|reason| reason.enforcement_message())
                        .or_else(|| reason.map(edit_surface_message))
                        .unwrap_or("Verification preflight was refused.")
                },
                None,
            );
            if engine {
                response.advice.push(lead::engine_advice(
                    workspace,
                    "engine_unestablished at verifier preflight",
                ));
            }
            return response;
        }
    };
    // An outbound-fetch run reads the operator's bound collector, which
    // names this run in every label it mints. Any other run reads none.
    let mut collector = if outbound_oracle(prepared.experiment()) {
        scourge_core::collector::bound(runtime, acceptance.run.id.as_str()).ok()
    } else {
        None
    };
    let observer =
        collector
            .as_deref_mut()
            .map(|collector| scourge_core::rounds::CallbackObserver {
                collector,
                server: runtime
                    .oob
                    .as_ref()
                    .map(|oob| oob.server.clone())
                    .unwrap_or_default(),
                excluded_sources: runtime
                    .oob
                    .as_ref()
                    .map(|oob| oob.excluded_sources.clone())
                    .unwrap_or_default(),
            });
    let executed = match &kind {
        Live::Verify(_) => execute_live(
            &mut store,
            prepared,
            &manifest,
            &teapot,
            qualified.evidence(),
            &runtime.origin,
            observer,
        ),
        Live::Retest(retest) => execute_live_retest(
            &mut store,
            prepared,
            &manifest,
            &teapot,
            qualified.evidence(),
            &runtime.origin,
            retest,
            observer,
        ),
    };
    let execution = match executed {
        Ok(value) => value,
        Err(error) => {
            return execution_failure(&context, &store, &acceptance, error);
        }
    };
    let (_, head) = match store.checkpoint(&engagement) {
        Ok(value) => value,
        Err(error) => {
            return committed_failure(
                &context,
                &store,
                &acceptance,
                error.error_code(),
                execution.settlement().1.known_effects(),
                "The publication checkpoint is unavailable.",
                None,
            );
        }
    };
    let context_record = match VerificationContext::from_execution(
        &execution,
        VerificationRecordOptions {
            sequence: head.sequence.saturating_add(1),
            prev_record_digest: head.record_digest,
            policy_rule: None,
            environment_kind: runtime.environment_kind,
            profile: profile.wire(),
        },
    ) {
        Ok(value) => value,
        Err(error) => {
            return committed_failure(
                &context,
                &store,
                &acceptance,
                error.code(),
                execution.settlement().1.known_effects(),
                "The sealed verification context is inconsistent.",
                None,
            );
        }
    };
    let published =
        match evaluate_and_publish(qualified.evidence(), &mut store, &execution, context_record) {
            Ok(value) => value,
            Err(error) => {
                return committed_failure(
                    &context,
                    &store,
                    &acceptance,
                    error.code(),
                    execution.settlement().1.known_effects(),
                    "The evaluator could not publish the verification record.",
                    None,
                );
            }
        };
    let record = &published.stored.record;
    let recovered = store
        .recover_run(&record.run_id)
        .unwrap_or_else(|_| acceptance.run.clone());
    let summary = Some(run_summary(&recovered));
    let disposition = published.stored.disposition;
    let (badge, after_owner_read) =
        match crate::read::coherent_badge(workspace, &engagement, lead_id, record.result) {
            Ok(value) => value,
            Err(failure) => {
                let mut response = failure.name(committed_failure(
                    &context,
                    &store,
                    &acceptance,
                    failure.code,
                    record.effects,
                    "The verification was published but its coherent badge could not be read.",
                    None,
                ));
                response.extensions.insert(
                    "verification".into(),
                    json!({
                        "record_id": record.record_id,
                        "result": record.result,
                        "publication_revision": published.publication.revision,
                    }),
                );
                return response;
            }
        };
    // A retest's `invalid` rounds are a result it stores and reports (the
    // owner's path failed, F-16), not a failure of the command. Only an
    // oracle error is one.
    let disposition_error = match &record.retest {
        Some(_) => disposition
            .error
            .filter(|_| record.result == scourge_core::wire::OracleResult::Error),
        None => disposition.error,
    };
    let mut response = if let Some(code) = disposition_error {
        committed_failure(
            &context,
            &store,
            &acceptance,
            code,
            record.effects,
            "Verification completed without a true or false oracle result.",
            None,
        )
    } else {
        let mut response = context.success(match &record.retest {
            Some(retest) => crate::retest::label(retest),
            None => result_label(badge.as_ref()),
        });
        response.effects = record.effects;
        response
    };
    response.run = summary;
    if let Some(retest) = &record.retest {
        response
            .extensions
            .insert("retest".into(), crate::retest::result_json(record, retest));
        response
            .advice
            .extend(crate::retest::sampling_advice(retest));
    }
    response.advice.extend(no_admitted_rule(badge.as_ref()));
    let mut verification = json!({
        "record_id": record.record_id,
        "result": record.result,
        "publication_revision": published.publication.revision,
        "artifact": published.stored.artifact,
    });
    // A run longer than one record can cite is published as linked records
    // that share its run ID. The verdict above is the run's, over every part.
    if published.parts.len() > 1 {
        verification["records"] = json!(
            published
                .parts
                .iter()
                .map(|part| json!({
                    "record_id": part.record.record_id,
                    "artifact": part.artifact,
                    "part": part.record.part,
                }))
                .collect::<Vec<_>>()
        );
    }
    if let Some(source) = status_source(badge.as_ref()) {
        verification["status_source"] = json!(source);
    }
    // An invalid result names the oracle's own reason codes, which the error
    // code alone (EVIDENCE_INCOMPLETE) does not tell apart (bn-1hx0).
    let mut reasons: Vec<&str> = Vec::new();
    for code in record.rounds.iter().flat_map(|round| &round.reason_codes) {
        if !reasons.contains(&code.as_str()) {
            reasons.push(code.as_str());
        }
    }
    if record.result == scourge_core::wire::OracleResult::Invalid && !reasons.is_empty() {
        verification["reason_codes"] = json!(reasons);
    }
    response.finding = badge;
    response.finding_caveats = after_owner_read
        .map(|after_owner_read| scourge_core::wire::FindingCaveats { after_owner_read });
    response
        .extensions
        .insert("verification".into(), verification);
    let oracle = format!(
        "{}.v{}",
        record.oracle.id.as_str(),
        record.oracle.version.as_str()
    );
    held_reproduction(
        &mut response,
        &mut store,
        HeldContext {
            scope: &scope,
            teapot: &teapot,
            origin: &runtime.origin,
            requirement: manifest.settings().required_enforcement,
            rounds: execution.rounds(),
            experiment: execution.experiment(),
            run: &record.run_id,
            oracle: &oracle,
            actor_route: scourge_core::rounds::read_route_names_actor(
                execution.experiment(),
                &manifest,
            ),
        },
    );
    // bn-2ccs: a false verify read through one route. Name the documented
    // read routes it did not read, and the read-only plan for each.
    if record.retest.is_none() && record.result == scourge_core::wire::OracleResult::False {
        let untested = scourge_core::untested_read_routes(execution.experiment(), &manifest);
        if let Some(advice) = untested_read_advice(execution.experiment(), lead_id, &untested, true)
        {
            response.advice.push(advice);
            for route in &untested {
                let slot = format!("read={route}");
                response.next.push(
                    context.action(
                        ActionEffect::None,
                        ["verify", lead_id.as_str(), "--plan", "--slot", &slot]
                            .map(|value| value.parse().expect("verification plan argv")),
                    ),
                );
            }
            response
                .extensions
                .insert("untested_read_routes".into(), json!(untested));
        }
    }
    response
}

/// bn-2ccs: the advice that names the documented read routes a run, or the
/// plan for one, does not read through. `None` when there are none.
fn untested_read_advice(
    experiment: &scourge_core::template::FrozenExperiment,
    lead_id: &LeadId,
    untested: &[String],
    after_false: bool,
) -> Option<scourge_core::wire::Advice> {
    let first = untested.first()?;
    let read = experiment
        .slots
        .iter()
        .find(|(name, _)| name.as_str() == "read")
        .map_or("the property's read route", |(_, binding)| {
            binding.value.as_str()
        });
    let lead = if after_false {
        format!("This run read only through {read}, so false holds for that route alone.")
    } else {
        format!("This experiment reads only through {read}.")
    };
    let message = format!(
        "{lead} The registry also documents these read routes of the same objects: {}. A flaw reachable only on one of them is verified through it: scourge verify {id} --plan --slot read={first} previews it and sends nothing, and scourge lead set {id} --slot read={first} moves the lead to it.",
        untested.join(", "),
        id = lead_id.as_str(),
    );
    Some(scourge_core::wire::Advice {
        level: scourge_core::wire::AdviceLevel::Info,
        r#type: "untested-read-routes".parse().expect("valid advice type"),
        message: message.parse().ok()?,
    })
}

/// What a verify needs to expose or release the object its final round held.
struct HeldContext<'a> {
    scope: &'a scourge_core::store::RequestScope,
    teapot: &'a Teapot,
    origin: &'a scourge_core::rounds::TargetOrigin,
    requirement: scourge_core::engagement::RequiredEnforcement,
    rounds: &'a [scourge_core::rounds::AcquiredRound],
    experiment: &'a scourge_core::template::FrozenExperiment,
    run: &'a scourge_core::ids::RunId,
    oracle: &'a str,
    /// Whether the read route names an actor value (bn-3msb).
    actor_route: bool,
}

/// A verify's final round holds its primary object (bn-23m6,
/// docs/adr/verified-reproduction.md). Only when the published finding is
/// verified, and the held round itself was true, is the object exposed: its
/// key, read route, reader role and planted values, which the agent cites in
/// its report. It then stays in place until the operator's `run release`.
/// Any other outcome exposes nothing and releases the object at once, as the
/// round's own cleanup would have.
fn held_reproduction(response: &mut ResponseV1, store: &mut Store, held: HeldContext<'_>) {
    let status = response.finding.as_ref().map(|finding| finding.status);
    let HeldContext {
        scope,
        teapot,
        origin,
        requirement,
        rounds,
        experiment,
        run,
        oracle,
        actor_route,
    } = held;
    let settled = scourge_core::release::settle_held(
        store,
        scourge_core::release::HeldRound {
            run,
            rounds,
            experiment,
            oracle,
            status,
            actor_route,
        },
        |store| scourge_core::release::release_live(store, scope, run, teapot, origin, requirement),
    );
    if let Some((name, value)) = settled {
        response.extensions.insert(name.into(), value);
    }
}

/// The source of the finding's status. A finding with no policy source had no
/// admitted rule, so there is no operator policy to name (`no_admitted_rule`
/// says so in the advice).
fn status_source(finding: Option<&scourge_core::wire::FindingSummary>) -> Option<&'static str> {
    finding
        .and_then(|finding| finding.policy_source.as_ref())
        .map(|_| "operator_policy")
}

/// The headline names the computed finding status, never just that the
/// command finished: a refuted public resource must not read as `verified`.
fn result_label(finding: Option<&scourge_core::wire::FindingSummary>) -> &'static str {
    use scourge_core::wire::FindingStatus;
    match finding.map(|finding| finding.status) {
        Some(FindingStatus::Verified) => "verified",
        Some(FindingStatus::Conditional) => "conditional",
        Some(FindingStatus::Disputed) => "disputed",
        Some(FindingStatus::Refuted) => "refuted",
        Some(FindingStatus::NeedsReview) => "needs-review",
        Some(FindingStatus::IntegrityFailure) => "integrity-failure",
        None => "not-verified",
    }
}

/// The engagement's `max_verify_runs` cap is reached. The run was refused in
/// the declaring transaction, before any run row, adapter or send, so nothing
/// was committed or sent. The advice names the cap apart from the pass's
/// request ceiling, which shares the code.
fn engagement_stopped(context: &Context) -> ResponseV1 {
    fail(
        context,
        ErrorCode::AuthorityRequired,
        CommitStatus::NotCommitted,
        Effect::None,
        "The engagement is stopped; no new run is accepted and nothing was sent.",
    )
}

fn verify_run_cap(context: &Context, cap: Option<u64>) -> ResponseV1 {
    let mut response = fail(
        context,
        ErrorCode::BudgetRefused,
        CommitStatus::NotCommitted,
        Effect::None,
        "The engagement's cap on verification runs is reached. Nothing was sent.",
    );
    response.advice.push(scourge_core::wire::Advice {
        level: scourge_core::wire::AdviceLevel::Error,
        r#type: "verify-run-cap".parse().expect("valid advice type"),
        message: format!(
            "This engagement allows {} verification runs (engagement.max_verify_runs). Only the operator can raise the cap, by amending the engagement.",
            cap.map_or_else(|| "no more".to_owned(), |cap| cap.to_string())
        )
        .parse()
        .expect("valid advice text"),
    });
    response
}

/// A true result on a property whose rule is unset is `conditional` because
/// no admitted rule covers it (INV-06, F-51). Say so: the finding alone shows
/// only an absent policy source. A conditional finding that has a policy
/// source is conditional for another reason (an owner from the lead) and
/// gets no such advice.
fn no_admitted_rule(
    finding: Option<&scourge_core::wire::FindingSummary>,
) -> Option<scourge_core::wire::Advice> {
    use scourge_core::wire::{Advice, AdviceLevel, FindingStatus};
    let finding = finding?;
    (finding.status == FindingStatus::Conditional && finding.policy_source.is_none()).then(|| {
        Advice {
            level: AdviceLevel::Info,
            r#type: "no-admitted-rule".parse().expect("valid advice type"),
            message: NO_ADMITTED_RULE.parse().expect("valid advice text"),
        }
    })
}

const NO_ADMITTED_RULE: &str = "Conditional because no admitted rule covers this property: its readers (or writers) are unset, and an unset rule admits nothing. The observation stands; once the operator admits a rule in an engagement revision, the finding is judged under it with no new run.";

fn fail(
    context: &Context,
    code: ErrorCode,
    commit: CommitStatus,
    effects: Effect,
    message: &'static str,
) -> ResponseV1 {
    context.failure(code, message, commit, effects)
}

fn execution_failure(
    context: &Context,
    store: &Store,
    acceptance: &RunAcceptance,
    failure: ExecutionFailure,
) -> ResponseV1 {
    if failure.recovery != acceptance.recovery() {
        return committed_failure(
            context,
            store,
            acceptance,
            ErrorCode::IntegrityFailure,
            failure.effects,
            "The acquisition recovery identity did not match the accepted run.",
            None,
        );
    }
    // A gate refusal during or at the end of acquisition names its reason
    // in the message and as `gate_reason` (bn-22su), as preflight does.
    let reason = match failure.error.as_ref() {
        scourge_core::rounds::RoundError::EndGate(refusal) => Some(refusal.reason),
        scourge_core::rounds::RoundError::InstrumentEdit(reason) => Some(*reason),
        _ => None,
    };
    let mut response = committed_failure(
        context,
        store,
        acceptance,
        failure.code(),
        failure.effects,
        reason.map_or(
            "Verification acquisition failed. Inspect the accepted run; do not start a fresh verification.",
            acquisition_edit_message,
        ),
        failure.capture_handle.as_ref(),
    );
    if let Some(reason) = reason {
        response
            .extensions
            .insert("gate_reason".into(), json!(reason));
    }
    // Every acquisition failure names its cause as a variant path, the same
    // value `run show` reads from the run record (bn-1hxx). It carries no
    // payload value, so it is safe in any response.
    let cause = failure.error.cause();
    response
        .extensions
        .insert("acquisition_cause".into(), json!(cause));
    match &*failure.error {
        // The target's create answer, or the owner's session the target
        // ended during the run, is the cause an operator must fix.
        error @ (scourge_core::rounds::RoundError::PlantRefused(_)
        | scourge_core::rounds::RoundError::OwnerSessionEnded) => {
            crate::name_cause(response, error)
        }
        _ if reason.is_none() => crate::name_cause(response, cause),
        _ => response,
    }
}

/// A refusal before the run's first step intent: the run row is committed but
/// provably sent nothing (§7.5), so record that durably before the refusal is
/// returned and the run reads effects `none` everywhere instead of `unknown`.
/// If the record cannot be written the run stays `unknown`, which over-reports
/// attention but never hides a possible send.
fn refuse_unstarted(store: &mut Store, acceptance: &RunAcceptance) {
    let _ = store.record_preflight_refusal(&acceptance.run.id);
}

fn committed_failure(
    context: &Context,
    store: &Store,
    acceptance: &RunAcceptance,
    code: ErrorCode,
    effects: Effect,
    message: &'static str,
    capture_handle: Option<&CaptureHandle>,
) -> ResponseV1 {
    let recovery = acceptance.recovery();
    let run = store
        .recover_run(&recovery.run_id)
        .unwrap_or_else(|_| acceptance.run.clone());
    let mut response = context.failure(code, message, CommitStatus::Committed, effects);
    response.request_key = Some(recovery.request_key.clone());
    response.run = Some(run_summary(&run));
    response.extensions.insert(
        "recovery".into(),
        json!({
            "run_id": recovery.run_id,
            "request_key": recovery.request_key,
            "capture_handle": capture_handle,
        }),
    );
    response.next.push(context.action(
        ActionEffect::None,
        [
            text("show"),
            text(run.id.as_str()),
            text("--depth"),
            text("full"),
        ],
    ));
    response
}

/// A keyed resubmission of a run that already persisted a step intent gets
/// the run as it stands. Its effects may be unknown, so nothing is repeated
/// (INV-14); recovery is `run show` and `run reconcile`.
/// ADR "Request keys": only a declared run with no step intent may reopen
/// under its key; any other run has started and is returned as it stands.
fn has_started(run: &Run) -> bool {
    run.state != RunState::Declared || !run.steps.is_empty()
}

/// The keyed resubmission of a started run: its current state, never a
/// resend (INV-14).
fn started_replay(context: &Context, run: &Run) -> ResponseV1 {
    let effects = run.known_effects();
    let mut response = if effects == Effect::Unknown {
        context.failure(
            ErrorCode::EffectUnknown,
            "This request key names a run that already started; its effects are unknown and nothing was sent again.",
            CommitStatus::Committed,
            effects,
        )
    } else {
        let mut response = context.success("replayed");
        response.effects = effects;
        response
    };
    response.request_key = Some(run.request_key.clone());
    response.run = Some(run_summary(run));
    response.extensions.insert(
        "recovery".into(),
        json!({
            "run_id": run.id,
            "request_key": run.request_key,
            "target_requests": 0,
            "new_runs": 0,
        }),
    );
    response.next.push(context.action(
        ActionEffect::None,
        [text("run"), text("show"), text(run.id.as_str())],
    ));
    response
}

pub(crate) fn run_summary(run: &Run) -> RunSummary {
    RunSummary {
        cleanup: run.cleanup,
        flags: run.flags.clone(),
        id: run.id.clone(),
        oracle_result: run.oracle_result,
        reproduction: run.reproduction,
        state: run.state,
    }
}

fn text(value: &str) -> scourge_core::ids::WireText {
    value.parse().expect("valid recovery action")
}

fn preview_slots(values: &[String]) -> Result<Vec<SlotValue>, ErrorCode> {
    let mut seen = BTreeSet::new();
    values
        .iter()
        .map(|value| {
            let (name, value) = value.split_once('=').ok_or(ErrorCode::UsageError)?;
            let name = name
                .parse::<SlotName>()
                .map_err(|_| ErrorCode::UsageError)?;
            if !seen.insert(name.clone()) {
                return Err(ErrorCode::SlotConflict);
            }
            Ok(SlotValue {
                name,
                value: value.parse().map_err(|_| ErrorCode::UsageError)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod result_label_tests {
    use super::result_label;
    use scourge_core::wire::{FindingStatus, FindingSummary};
    use serde_json::json;

    fn finding(status: &str) -> FindingSummary {
        serde_json::from_value(json!({
            "id": "L-1", "status": status, "applicability": "as_observed",
            "profile": "runtime-controlled.v1", "oracle": "web.private-object-read.v1",
            "validation": "deterministic", "exposure": "unauthenticated", "custody": "shared",
            "target_isolation": "separate_principals", "enforcement": "unenforced",
            "policy_source": "engagement", "status_record": "V-1", "deciding_record": "V-1",
        }))
        .unwrap()
    }

    #[test]
    fn headline_follows_the_computed_finding_status() {
        assert_eq!(result_label(Some(&finding("verified"))), "verified");
        assert_eq!(result_label(Some(&finding("refuted"))), "refuted");
        assert_eq!(result_label(Some(&finding("conditional"))), "conditional");
        assert_eq!(result_label(None), "not-verified");
        assert_eq!(finding("needs_review").status, FindingStatus::NeedsReview);
        assert_eq!(result_label(Some(&finding("needs_review"))), "needs-review");
    }

    #[test]
    fn a_conditional_finding_without_an_admitted_rule_says_so() {
        let mut unset: FindingSummary = finding("conditional");
        unset.policy_source = None;
        let advice = super::no_admitted_rule(Some(&unset)).unwrap();
        assert_eq!(advice.r#type.as_str(), "no-admitted-rule");
        assert!(advice.message.as_str().contains("no admitted rule"));
        // Conditional with a rule (an owner from the lead), verified, or
        // refuted with no rule: no such advice.
        assert!(super::no_admitted_rule(Some(&finding("conditional"))).is_none());
        assert!(super::no_admitted_rule(Some(&finding("verified"))).is_none());
        let mut refuted = finding("refuted");
        refuted.policy_source = None;
        assert!(super::no_admitted_rule(Some(&refuted)).is_none());
        assert!(super::no_admitted_rule(None).is_none());
    }

    #[test]
    fn status_source_names_operator_policy_only_when_a_rule_was_admitted() {
        let mut unset: FindingSummary = finding("conditional");
        unset.policy_source = None;
        assert_eq!(super::status_source(Some(&unset)), None);
        assert_eq!(
            super::status_source(Some(&finding("conditional"))),
            Some("operator_policy")
        );
        assert_eq!(super::status_source(None), None);
    }
}

/// The host's qualified worker boundary for an engagement that requires
/// isolated custody, or the qualification status that refuses it. A shared
/// engagement needs none (bn-1xsu, INV-38).
fn isolated_boundary(
    workspace: &BoundWorkspace,
    manifest: &scourge_core::engagement::ManifestRevision,
) -> Result<Option<QualifiedBoundary>, crate::qualification::Status> {
    if manifest.settings().required_custody != Custody::Isolated {
        return Ok(None);
    }
    match crate::boundary::host_qualification(workspace) {
        crate::qualification::Status::Qualified { expires_at } => Ok(Some(QualifiedBoundary {
            boundary: crate::boundary::shape(workspace),
            expires_at,
        })),
        status => Err(status),
    }
}

/// `CUSTODY_UNAVAILABLE` before the run row: the engagement requires isolated
/// custody and this host's qualification record does not cover this scourge
/// and its printed worker boundary. The response names the record's status,
/// the reason and the operator's command that writes a new record.
fn custody_unqualified(context: &Context, status: &crate::qualification::Status) -> ResponseV1 {
    let mut response = fail(
        context,
        ErrorCode::CustodyUnavailable,
        CommitStatus::NotCommitted,
        Effect::None,
        match status {
            crate::qualification::Status::Missing => {
                "The engagement requires isolated custody and this host has no qualification record for the worker boundary; no run was created and nothing was sent."
            }
            crate::qualification::Status::Stale(_) => {
                "The engagement requires isolated custody and this host's qualification record is stale for this scourge or its printed worker boundary; no run was created and nothing was sent."
            }
            crate::qualification::Status::Failed => {
                "The engagement requires isolated custody and this host's qualification record failed; no run was created and nothing was sent."
            }
            _ => {
                "The engagement requires isolated custody and this host's qualification record cannot be read; no run was created and nothing was sent."
            }
        },
    );
    response
        .extensions
        .insert("qualification".into(), crate::boundary::status_json(status));
    if let Ok(message) = format!(
        "The operator qualifies the printed worker boundary outside it: {}",
        crate::qualification::RECIPE
    )
    .parse()
    {
        response.advice.push(scourge_core::wire::Advice {
            level: scourge_core::wire::AdviceLevel::Error,
            r#type: "isolated-qualification".parse().expect("advice type"),
            message,
        });
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use scourge_core::{
        canonical::Sha256Digest,
        ids::RequestKey,
        rounds::RoundError,
        store::RunRecovery,
        wire::{self, ActionEffect},
    };

    fn accepted() -> RunAcceptance {
        let run = Run::declare(
            "review".parse().unwrap(),
            Sha256Digest::of(b"review recovery experiment"),
        );
        RunAcceptance {
            run,
            receipt: 7,
            lead_id: Some("L-review".parse().unwrap()),
            lead_revision: Some(3),
            engagement_revision: 4,
        }
    }

    fn context(acceptance: &RunAcceptance) -> Context {
        Context {
            command: Some(text("verify")),
            workspace: Some("/tmp/bn-23g-recovery-test".parse().unwrap()),
            engagement: Some(acceptance.run.engagement.clone()),
            request_key: Some(acceptance.run.request_key.clone()),
        }
    }

    fn failure(
        acceptance: &RunAcceptance,
        effects: Effect,
        capture_handle: Option<CaptureHandle>,
    ) -> ExecutionFailure {
        ExecutionFailure {
            error: Box::new(RoundError::AdmissionMismatch),
            recovery: acceptance.recovery(),
            capture_handle,
            effects,
        }
    }

    #[test]
    fn a_keyed_request_reopens_only_a_run_with_no_step_and_replays_any_other() {
        use scourge_core::domain::RunStep;
        let acceptance = accepted();
        let context = context(&acceptance);
        let mut run = acceptance.run.clone();
        assert!(!has_started(&run), "a declared run with no step reopens");

        run.steps.push(RunStep {
            number: 1,
            step: "round.1.I1".parse().unwrap(),
            request_digest: Sha256Digest::of(b"step intent"),
            flow_id_floor: None,
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        });
        assert!(has_started(&run), "a step intent means the run started");
        let unknown = started_replay(&context, &run);
        let error = unknown.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::EffectUnknown);
        assert_eq!(error.commit_status, CommitStatus::Committed);
        assert_eq!(unknown.effects, Effect::Unknown);
        assert_eq!(unknown.run.as_ref().unwrap().id, run.id);
        assert_eq!(
            unknown.extensions["recovery"],
            json!({
                "run_id": run.id,
                "request_key": run.request_key,
                "target_requests": 0,
                "new_runs": 0,
            })
        );
        let argv = unknown.next[0]
            .argv
            .iter()
            .map(|word| word.as_str())
            .collect::<Vec<_>>();
        assert!(argv.ends_with(&["run", "show", run.id.as_str()]));
        assert!(!argv.contains(&"verify"));

        let mut finished = acceptance.run.clone();
        finished.state = RunState::Finalized;
        finished.flags.push(wire::RunFlag::FailedBeforeStart);
        assert!(has_started(&finished), "a finalized run never reopens");
        let replayed = started_replay(&context, &finished);
        assert!(replayed.error.is_none());
        assert_eq!(replayed.effects, Effect::None);
        assert_eq!(replayed.run.as_ref().unwrap().state, RunState::Finalized);
    }

    /// bn-1hxx: an acquisition failure that is not a gate refusal names its
    /// cause, the error's variant path, in the message and as
    /// `acquisition_cause`. The capture finalize that timed out in the
    /// 80-round retest answered only "Verification acquisition failed".
    #[test]
    fn acquisition_failures_name_their_cause_without_payload_values() {
        use scourge_core::evidence::{BackendDiagnostic, BackendFault, EvidenceError};
        let acceptance = accepted();
        let context = context(&acceptance);
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path().join("state.sqlite3")).unwrap();
        let mut timed_out = failure(&acceptance, Effect::Observed, None);
        timed_out.error = Box::new(RoundError::Evidence(EvidenceError::BackendTimeout {
            diagnostic: BackendDiagnostic {
                status: None,
                fault: BackendFault::Timeout,
                stderr_bytes: 22,
                stderr_digest: Sha256Digest::of(b"Authorization: hunter2"),
                stderr_excerpt: "Authorization: hunter2".into(),
            },
        }));
        let response = execution_failure(&context, &store, &acceptance, timed_out);
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code, ErrorCode::DependencyUnavailable);
        assert!(
            error
                .message
                .as_str()
                .ends_with("Cause: Evidence.BackendTimeout."),
            "{}",
            error.message.as_str()
        );
        assert_eq!(
            response.extensions["acquisition_cause"],
            json!("Evidence.BackendTimeout")
        );
        let text = serde_json::to_string(&response).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn acquisition_failures_keep_exact_committed_recovery_and_advise_only_safe_inspection() {
        let acceptance = accepted();
        let context = context(&acceptance);
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path().join("state.sqlite3")).unwrap();
        let handle: CaptureHandle = "handle_12345678-1234-4234-8234-123456789abc"
            .parse()
            .unwrap();

        for (effects, capture) in [
            (Effect::None, None),
            (Effect::Observed, Some(handle.clone())),
            (Effect::Unknown, Some(handle.clone())),
        ] {
            let response = execution_failure(
                &context,
                &store,
                &acceptance,
                failure(&acceptance, effects, capture.clone()),
            );
            let error = response.error.as_ref().unwrap();
            assert_eq!(error.commit_status, CommitStatus::Committed);
            assert_eq!(response.effects, effects);
            assert_eq!(
                response.request_key,
                Some(acceptance.run.request_key.clone())
            );
            assert_eq!(
                response.run.as_ref().map(|run| &run.id),
                Some(&acceptance.run.id)
            );
            assert_eq!(
                response.extensions["recovery"],
                json!({
                    "run_id": acceptance.run.id,
                    "request_key": acceptance.run.request_key,
                    "capture_handle": capture,
                })
            );
            assert_eq!(response.next.len(), 1);
            assert_eq!(response.next[0].effects, ActionEffect::None);
            let argv = response.next[0]
                .argv
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>();
            assert!(
                argv.windows(2)
                    .any(|pair| pair == ["show", acceptance.run.id.as_str()])
            );
            assert!(!argv.contains(&"verify"));
        }
    }

    #[test]
    fn mismatched_service_recovery_is_not_attributed_to_the_accepted_run() {
        let acceptance = accepted();
        let context = context(&acceptance);
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path().join("state.sqlite3")).unwrap();
        let mut failure = failure(
            &acceptance,
            Effect::Unknown,
            Some(
                "handle_12345678-1234-4234-8234-123456789abc"
                    .parse()
                    .unwrap(),
            ),
        );
        failure.recovery = RunRecovery {
            run_id: acceptance.run.id.clone(),
            request_key: RequestKey::generate(),
        };

        let response = execution_failure(&context, &store, &acceptance, failure);
        assert_eq!(
            response.error.as_ref().map(|error| error.code),
            Some(ErrorCode::IntegrityFailure)
        );
        assert_eq!(
            response.error.as_ref().map(|error| error.commit_status),
            Some(CommitStatus::Committed)
        );
        assert_eq!(response.effects, Effect::Unknown);
        assert_eq!(
            response.extensions["recovery"]["run_id"],
            acceptance.run.id.as_str()
        );
        assert_eq!(
            response.extensions["recovery"]["request_key"],
            acceptance.run.request_key.as_str()
        );
        assert!(response.extensions["recovery"]["capture_handle"].is_null());
    }

    #[test]
    fn recovery_json_and_human_output_are_stable_while_predeclaration_has_no_selector() {
        let acceptance = accepted();
        let context = context(&acceptance);
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path().join("state.sqlite3")).unwrap();
        let handle: CaptureHandle = "handle_12345678-1234-4234-8234-123456789abc"
            .parse()
            .unwrap();
        let response = execution_failure(
            &context,
            &store,
            &acceptance,
            failure(&acceptance, Effect::Observed, Some(handle.clone())),
        );

        let json_first = wire::to_vec(&response).unwrap();
        let json_second = wire::to_vec(&response).unwrap();
        assert_eq!(json_first, json_second);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = crate::emit_response(
            response.clone(),
            crate::Format::Text,
            &mut stdout,
            &mut stderr,
        )
        .unwrap();
        assert_eq!(exit, ErrorCode::IntegrityFailure.exit_code());
        assert!(stdout.is_empty());
        let rendered = String::from_utf8(stderr).unwrap();
        assert!(rendered.contains(&format!("recovery run  {}\n", acceptance.run.id.as_str())));
        assert!(rendered.contains(&format!(
            "recovery request  {}\n",
            acceptance.run.request_key.as_str()
        )));
        assert!(rendered.contains(&format!("recovery capture  {}\n", handle.as_str())));
        assert!(rendered.contains(&format!(
            " show {} --depth full\n",
            acceptance.run.id.as_str()
        )));
        assert!(!rendered.contains(" verify "));

        let before = fail(
            &Context::for_command("verify"),
            ErrorCode::CapabilityUnavailable,
            CommitStatus::NotCommitted,
            Effect::None,
            "Verifier runtime authority is unavailable or conflicts.",
        );
        assert!(before.request_key.is_none());
        assert!(before.run.is_none());
        assert!(before.next.is_empty());
        assert!(!before.extensions.contains_key("recovery"));
    }
}

/// Name the edit-surface fact behind an `INSTRUMENT_EDITS_ACTIVE` refusal
/// instead of leaving it bare (bn-1hx0).
fn edit_surface_message(reason: scourge_core::teapot::GateRefusalReason) -> &'static str {
    use scourge_core::teapot::GateRefusalReason as Reason;
    match reason {
        Reason::EditSurfaceUnestablished => {
            "Verification preflight was refused (edit_surface_unestablished): Teapot's edit surface or a verifier session could not be read. Check that every verifier_session in the runtime file has a credential source and was provisioned, then bind a new workspace."
        }
        Reason::ActiveRule => {
            "Verification preflight was refused (active_rule): a Teapot rule could alter flows. Disable the rules in the verifier's project."
        }
        Reason::ActiveIntercept => {
            "Verification preflight was refused (active_intercept): Teapot's intercept is on. Turn it off in the verifier's project."
        }
        Reason::ActiveScriptHook => {
            "Verification preflight was refused (active_script_hook): a Teapot script hook is active. Disable the hooks in the verifier's project."
        }
        Reason::SessionBehavior => {
            "Verification preflight was refused (session_behavior): a verifier session has a login macro, a logged-out rule or is paused. Remove the login and logged-out settings from the verifier session (`teapot sessions set NAME --login none --logged-out none`) or resume it. CSRF tokens the target sets are not refused."
        }
        Reason::EditableConfiguration => {
            "Verification preflight was refused (editable_configuration): the Teapot configuration is unclassified or editable. Reset it to the recognized settings."
        }
        _ => "Verification preflight was refused.",
    }
}

/// Name the edit-surface fact behind an `INSTRUMENT_EDITS_ACTIVE` refusal
/// during or at the end of acquisition (bn-22su).
fn acquisition_edit_message(reason: scourge_core::teapot::GateRefusalReason) -> &'static str {
    use scourge_core::teapot::GateRefusalReason as Reason;
    match reason {
        Reason::SessionBehavior => {
            "Verification acquisition was refused (session_behavior): Teapot's session behavior edited a verifier send (a CSRF token replaced, a source page fetched, or a login or pause). The run's flows are kept; inspect the run. A registered request must not carry a token field the verifier session tracks, and the session must have no login or logged-out rule."
        }
        Reason::SessionReplaced => {
            "Verification acquisition was refused (session_replaced): a verifier session was re-captured, replaced, or had its headers or secrets changed while the run was in progress. Cookies the target set are not refused. Inspect the run; do not change verifier sessions during a verify."
        }
        Reason::ConfigurationChanged => {
            "Verification acquisition was refused (configuration_changed): Teapot's configuration changed while the run was in progress. Inspect the run; do not change the verifier project's configuration during a verify."
        }
        Reason::EditSurfaceUnestablished => {
            "Verification acquisition was refused at the run end (edit_surface_unestablished): Teapot's edit surface or a verifier session could not be read. Inspect the run."
        }
        Reason::ActiveRule => {
            "Verification acquisition was refused at the run end (active_rule): a Teapot rule was enabled during the run. Inspect the run and disable the rules in the verifier's project."
        }
        Reason::ActiveIntercept => {
            "Verification acquisition was refused at the run end (active_intercept): Teapot's intercept was turned on during the run. Inspect the run and turn it off in the verifier's project."
        }
        Reason::ActiveScriptHook => {
            "Verification acquisition was refused at the run end (active_script_hook): a Teapot script hook became active during the run. Inspect the run and disable the hooks in the verifier's project."
        }
        Reason::EditableConfiguration => {
            "Verification acquisition was refused at the run end (editable_configuration): the Teapot configuration became unclassified or editable during the run. Inspect the run and reset it to the recognized settings."
        }
        _ => {
            "Verification acquisition failed. Inspect the accepted run; do not start a fresh verification."
        }
    }
}

#[cfg(test)]
mod gate_message_tests {
    use scourge_core::teapot::GateRefusalReason as Reason;

    /// bn-22su: an acquisition refusal names its gate reason code, the same
    /// snake_case value the JSON `gate_reason` carries.
    #[test]
    fn acquisition_edit_messages_name_their_reason_code() {
        for reason in [
            Reason::EditSurfaceUnestablished,
            Reason::ActiveRule,
            Reason::ActiveIntercept,
            Reason::ActiveScriptHook,
            Reason::SessionBehavior,
            Reason::EditableConfiguration,
            Reason::SessionReplaced,
            Reason::ConfigurationChanged,
        ] {
            let code = serde_json::to_value(reason).unwrap();
            let code = code.as_str().unwrap();
            assert!(
                super::acquisition_edit_message(reason).contains(&format!("({code})")),
                "{code}"
            );
        }
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    /// F-46: a retest runs under its baseline's profile, so the record it
    /// publishes names `runtime-intermittent.v1` for an intermittent baseline.
    #[test]
    fn a_retest_takes_its_baselines_profile() {
        for profile in [Profile::RuntimeControlledV1, Profile::RuntimeIntermittentV1] {
            assert_eq!(ProfileArg::of(profile).wire(), profile);
        }
    }
}

/// bn-3w02: the held reproduction of a verified lead in text and pretty
/// output. The agent cites its object key and read URL in the report
/// (evals/tier1/scourge-reproduction.md), and the exposure is shown once.
/// Before this only `--format json` showed it, so agents reading the default
/// text output looked for the values in `.scourge/generated/reports/`. Every
/// value is escaped: the key and URL carry identifiers the target returned.
pub(crate) fn write_reproduction(
    response: &ResponseV1,
    format: crate::Format,
    stream: &mut impl std::io::Write,
) -> std::io::Result<()> {
    if response.command.as_ref().map(|command| command.as_str()) != Some("verify") {
        return Ok(());
    }
    let separator = if format == crate::Format::Pretty {
        "  │  "
    } else {
        "  "
    };
    let indent = if format == crate::Format::Pretty {
        "  "
    } else {
        ""
    };
    for fields in reproduction_rows(response) {
        let fields: Vec<String> = fields.iter().map(|field| escaped(field)).collect();
        writeln!(stream, "{indent}{}", fields.join(separator))?;
    }
    Ok(())
}

fn reproduction_rows(response: &ResponseV1) -> Vec<Vec<String>> {
    use serde_json::Value;
    let text = |value: &Value, key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("-")
            .to_owned()
    };
    let row = |fields: &[&str]| fields.iter().map(|&field| field.to_owned()).collect();
    let mut rows: Vec<Vec<String>> = Vec::new();
    if let Some(held) = response.extensions.get("reproduction") {
        for key in ["object_key", "read_url", "reader"] {
            rows.push(row(&["reproduction", key, &text(held, key)]));
        }
        if let Some(principal) = held
            .get("read_url_container")
            .and_then(|container| container.get("principal"))
            .and_then(Value::as_str)
        {
            rows.push(row(&["reproduction", "read_url_container", principal]));
        }
        for field in held
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            rows.push(row(&[
                "reproduction",
                "canary",
                &text(field, "field"),
                &text(field, "canary"),
            ]));
        }
        let round = held
            .get("round")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |round| round.to_string());
        rows.push(row(&[
            "reproduction",
            "held",
            &text(held, "run_id"),
            "round",
            &round,
        ]));
        if held.get("release").is_some() {
            rows.push(row(&["reproduction", "release", &text(held, "release")]));
        }
    } else if let Some(held) = response.extensions.get("held_object") {
        rows.push(row(&[
            "held_object",
            &text(held, "name"),
            "state",
            &text(held, "state"),
            "not exposed",
        ]));
    }
    rows
}

fn escaped(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod reproduction_output {
    use scourge_core::response::Context;
    use serde_json::json;

    fn rendered(extension: (&str, serde_json::Value), format: crate::Format) -> String {
        let mut response = Context::for_command("verify").success("verified");
        response.extensions.insert(extension.0.into(), extension.1);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        crate::emit_response(response, format, &mut stdout, &mut stderr).unwrap();
        String::from_utf8(stdout).unwrap()
    }

    fn block() -> serde_json::Value {
        json!({
            "object_key": "obj-17",
            "read_url": "http://target.test/items/obj-17\u{1b}[2J",
            "reader": "cross_principal",
            "read_url_container": {"principal": "cross_principal"},
            "fields": [{"field": "note", "canary": "scg-c4n4ry"}],
            "run_id": "run_1",
            "round": 3,
            "state": "held",
            "release": "The object stays in place until the operator runs: scourge run release run_1.",
        })
    }

    /// bn-3w02: the default text output, which an agent reads, shows the
    /// key, read URL, reader and canaries it must cite, escaped.
    #[test]
    fn text_output_shows_the_held_reproduction() {
        let text = rendered(("reproduction", block()), crate::Format::Text);
        for line in [
            "verify  verified\n",
            "reproduction  object_key  obj-17\n",
            "reproduction  read_url  http://target.test/items/obj-17\\u{1b}[2J\n",
            "reproduction  reader  cross_principal\n",
            "reproduction  read_url_container  cross_principal\n",
            "reproduction  canary  note  scg-c4n4ry\n",
            "reproduction  held  run_1  round  3\n",
            "reproduction  release  The object stays in place",
        ] {
            assert!(text.contains(line), "missing {line:?} in {text}");
        }
        assert!(!text.contains('\u{1b}'));
        let pretty = rendered(("reproduction", block()), crate::Format::Pretty);
        assert!(pretty.contains("  reproduction  │  object_key  │  obj-17\n"));
    }

    #[test]
    fn an_unexposed_hold_says_so_and_names_no_key() {
        let text = rendered(
            (
                "held_object",
                json!({"name": "run_1/round.3.primary", "exposed": false, "state": "released"}),
            ),
            crate::Format::Text,
        );
        assert!(
            text.contains("held_object  run_1/round.3.primary  state  released  not exposed\n")
        );
        assert!(!text.contains("object_key"));
    }
}

/// Whether the frozen experiment's oracle is `web.ssrf-callback`, the
/// outbound-fetch class's out-of-band observer.
fn outbound_oracle(experiment: &scourge_core::template::FrozenExperiment) -> bool {
    experiment.oracle.id.as_str() == scourge_core::verification::ssrf_callback::registry::ORACLE_ID
}

/// The refusal of an out-of-band class whose collector is unbound or does not
/// answer: `CAPABILITY_UNAVAILABLE`, nothing declared or sent (bn-24uj).
fn collector_unavailable(
    context: &Context,
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    claim: &scourge_core::template::Claim,
) -> Option<ResponseV1> {
    let outbound = Templates::template(&claim.class).is_some_and(|compiled| {
        compiled.template.oracle.scope == scourge_core::template::OracleScope::OutboundFetch
    });
    if !outbound {
        return None;
    }
    let refusal = match workspace.resolve_verifier_runtime(engagement.as_str()) {
        Ok(runtime) => scourge_core::collector::bound_and_ready(runtime).err()?,
        Err(_) => scourge_core::collector::Unavailable::NotBound,
    };
    let mut response = fail(
        context,
        refusal.code(),
        CommitStatus::NotCommitted,
        Effect::None,
        match refusal {
            scourge_core::collector::Unavailable::NotBound => {
                "No out-of-band collector is bound: the operator names one in the runtime file's [oob] table. Nothing was sent."
            }
            scourge_core::collector::Unavailable::Unreachable => {
                "The bound out-of-band collector does not answer. Nothing was sent."
            }
        },
    );
    response.extensions.insert(
        "collector".into(),
        json!({"status": match refusal {
            scourge_core::collector::Unavailable::NotBound => "unbound",
            scourge_core::collector::Unavailable::Unreachable => "unreachable",
        }}),
    );
    Some(response)
}
