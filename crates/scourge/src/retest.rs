//! `retest FINDING`: compare a fixed build with the finding's status record
//! (plan §6.8). `--plan` sends nothing. Without it the retest runs: the same
//! trusted pipeline as `verify`, over the rounds the plan needs, and stores a
//! `retest` record carrying `property_result` and `functional_result` apart
//! (INV-11).

use std::str::FromStr;

use clap::{Args, ValueEnum};
use scourge_core::{
    domain::LeadRevision,
    ids::{EngagementId, LeadId, WireText},
    planning::retest::{
        Baseline, CurrentExperiment, LOWER_BOUND_METHOD, RoundPlan, SequentialRefusal,
        check_sequential, current_experiment, round_plan,
    },
    response::Context,
    rounds::{IntermittentBasis, PairedRun, RetestRun},
    verification::{
        coherent_read::Freshness,
        retest::{Basis, decide},
        status::Status,
    },
    wire::{
        ActionEffect, Advice, AdviceLevel, CommitStatus, Effect, ErrorCode, FunctionalResult,
        PropertyResult, ResponseV1, Retest, RetestMode, RoundPhase, VerificationV1,
    },
    workspace::BoundWorkspace,
};
use serde_json::{Value, json};

use crate::lead;

/// A finding named as `finding:L-...` or by its lead ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingRef(pub LeadId);

impl FromStr for FindingRef {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .strip_prefix("finding:")
            .unwrap_or(value)
            .parse()
            .map(Self)
            .map_err(|_| "expected a finding ID (finding:L-... or L-...)")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum Mode {
    /// The baseline record stands for the vulnerable build. Valid only while
    /// its oracle and experiment are unchanged.
    Sequential,
    /// A fresh true run on the vulnerable build stands for it.
    Paired,
}

impl Mode {
    fn wire(self) -> RetestMode {
        match self {
            Self::Sequential => RetestMode::Sequential,
            Self::Paired => RetestMode::Paired,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct RetestArgs {
    #[arg(value_name = "FINDING")]
    pub finding: FindingRef,
    /// Plan only. Sends no target traffic.
    #[arg(long)]
    pub plan: bool,
    /// What stands for the build before the fix.
    #[arg(long, value_enum, default_value_t = Mode::Sequential)]
    pub mode: Mode,
    /// Rounds on the fixed build. Defaults to the fewest the round rule needs.
    #[arg(long)]
    pub rounds: Option<u64>,
}

pub fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &RetestArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    if args.rounds == Some(0) {
        return fail(
            &context,
            ErrorCode::UsageError,
            "A retest requires at least one round.",
        );
    }
    let id = &args.finding.0;
    let current = match lead::detail(workspace, &engagement, id) {
        Ok(value) => value,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.error_code(),
                    "The finding could not be resolved.",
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
    let store = match workspace.open_coordination() {
        Ok(value) => value,
        Err(error) => {
            return fail(
                &context,
                error.code(),
                "The coordination store could not be read.",
            );
        }
    };
    let view = match crate::read::read_finding(workspace, &store, &engagement, id) {
        Ok(Some(view)) if view.freshness == Freshness::Current => view,
        Ok(_) => {
            return fail(
                &context,
                ErrorCode::CapabilityUnavailable,
                "No current read of the finding's records is available through the operator's verifier evidence, so there is no baseline to plan against.",
            );
        }
        Err(failure) => {
            return failure.name(fail(
                &context,
                failure.code,
                if failure.code == ErrorCode::IntegrityFailure {
                    "The finding's records failed an integrity check."
                } else {
                    "The finding's records could not be read."
                },
            ));
        }
    };
    let baseline = view
        .status_record
        .as_ref()
        .and_then(|(artifact, record)| Baseline::from_status_record(artifact, record));
    let Some(baseline) = baseline.filter(|_| !matches!(view.computed.status, Status::Lead { .. }))
    else {
        let mut response = fail(
            &context,
            ErrorCode::ObjectNotFound,
            "This lead has no true verify record, so there is no baseline to retest.",
        );
        response.next.push(context.action(
            ActionEffect::None,
            [text("verify"), text(id.as_str()), text("--plan")],
        ));
        return response;
    };
    // The reads end here: a live retest writes to the same store.
    drop(view);
    drop(store);
    if !args.plan {
        return run_against(
            context,
            workspace,
            engagement,
            declaration,
            &current.lead,
            &baseline,
            args,
        );
    }
    plan_against(
        context,
        workspace,
        engagement,
        declaration,
        &current.lead,
        &baseline,
        args,
    )
}

/// Run the retest. Everything refused here is refused before the run is
/// declared, so nothing is sent and no budget is spent.
fn run_against(
    context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    lead: &LeadRevision,
    baseline: &Baseline,
    args: &RetestArgs,
) -> ResponseV1 {
    let current = match current_experiment(workspace, &engagement, lead) {
        Ok(value) => value,
        Err(refusal) => return experiment_refused(&context, refusal),
    };
    if args.mode == Mode::Sequential && check_sequential(baseline, &current).is_err() {
        // F-19: the plan names why, and `--mode paired` as the way forward.
        let mut planned = args.clone();
        planned.plan = true;
        return plan_against(
            context,
            workspace,
            engagement,
            declaration,
            lead,
            baseline,
            &planned,
        );
    }
    let rounds = match round_plan(baseline, current.miss_threshold, args.rounds) {
        Ok(value) => value,
        Err(code) => {
            return fail(
                &context,
                code,
                "No finite round count bounds the miss probability for this baseline.",
            );
        }
    };
    let paired = match args.mode {
        Mode::Sequential => None,
        Mode::Paired => {
            let origin = workspace
                .resolve_verifier_runtime(engagement.as_str())
                .ok()
                .and_then(|runtime| runtime.paired_origin.clone());
            let Some(origin) = origin else {
                return fail(
                    &context,
                    ErrorCode::CapabilityUnavailable,
                    "A paired retest needs the vulnerable build's origin. The operator binds it as paired_baseline_origin in the runtime file.",
                );
            };
            Some(PairedRun {
                origin,
                rounds: baseline.rounds,
            })
        }
    };
    let retest = RetestRun {
        mode: args.mode.wire(),
        baseline_record: baseline.record_id.clone(),
        baseline_digest: baseline.record_digest.clone(),
        rounds_per_route: rounds.planned,
        required_rounds: rounds.required,
        paired,
        profile: baseline.profile,
        intermittent: rounds.intermittent.as_ref().map(|plan| IntermittentBasis {
            baseline_true: plan.baseline_true,
            baseline_rounds: plan.baseline_rounds,
            rate_lower_bound: plan.rate_lower_bound,
            miss_threshold: plan.miss_threshold,
            planned_rounds: rounds.planned,
        }),
    };
    crate::verify::live(
        context,
        workspace,
        engagement,
        &lead.lead_id,
        0,
        None,
        crate::verify::Live::Retest(&retest),
    )
}

/// The result headline of a stored retest, with its mode (plan §6.8). The two
/// results are read apart; only both passing is a fix.
pub(crate) fn label(retest: &Retest) -> &'static str {
    let paired = retest.mode == RetestMode::Paired;
    let property = retest.property_result;
    let functional = retest.functional_result;
    match (
        property == PropertyResult::NoViolationWithinTestedScope
            && functional == FunctionalResult::PreservedWithinTestedScope,
        property == PropertyResult::StillViolated,
        functional == FunctionalResult::RegressionObserved,
        paired,
    ) {
        (true, _, _, false) => "fixed-within-tested-scope (sequential; baseline historical)",
        (true, _, _, true) => "fixed-within-tested-scope (paired)",
        (_, true, _, false) => "still-violated (sequential; baseline historical)",
        (_, true, _, true) => "still-violated (paired)",
        (_, _, true, false) => "regression-observed (sequential; baseline historical)",
        (_, _, true, true) => "regression-observed (paired)",
        (_, _, _, false) => "inconclusive (sequential; baseline historical)",
        (_, _, _, true) => "inconclusive (paired)",
    }
}

/// The stored retest as the response states it: the two results apart, each
/// declared field apart, and the rounds behind them. Nothing here merges the
/// results; `passes` only says whether both are the passing value.
pub(crate) fn result_json(record: &VerificationV1, retest: &Retest) -> Value {
    let no_owner_flags = vec![false; record.rounds.len()];
    let figures = decide(
        &record.rounds,
        &no_owner_flags,
        Basis {
            required_rounds: 0,
            paired: retest.mode == RetestMode::Paired,
        },
    );
    json!({
        "mode": retest.mode,
        "baseline": {
            "record_id": retest.baseline_record,
            "record_digest": retest.baseline_digest,
        },
        "property_result": retest.property_result,
        "functional_result": retest.functional_result,
        "passes": retest.property_result == PropertyResult::NoViolationWithinTestedScope
            && retest.functional_result == FunctionalResult::PreservedWithinTestedScope,
        "fields": figures.fields.iter().map(|field| json!({
            "field": field.field,
            "standing": field.standing.as_str(),
        })).collect::<Vec<_>>(),
        "rounds": {
            "on_build_under_test": figures.candidate_rounds,
            "paired_baseline": record
                .rounds
                .iter()
                .filter(|round| round.phase == RoundPhase::PairedBaseline)
                .count(),
        },
        "paired_baseline_reproduced": figures.paired_reproduced,
        "paired_baseline_target": retest.paired_baseline_target.as_ref().map(|target| &target.origin),
        "profile": record.profile,
        "intermittent_sampling": retest.intermittent_sampling,
        "record_id": record.record_id,
    })
}

/// Everything after the baseline is read: mode validity, the round count and
/// the `verify --plan` envelope at that count. Opens no adapter that sends.
fn plan_against(
    context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    lead: &LeadRevision,
    baseline: &Baseline,
    args: &RetestArgs,
) -> ResponseV1 {
    let current = match current_experiment(workspace, &engagement, lead) {
        Ok(value) => value,
        Err(refusal) => return experiment_refused(&context, refusal),
    };
    let sequential = check_sequential(baseline, &current);
    let rounds = match round_plan(baseline, current.miss_threshold, args.rounds) {
        Ok(value) => value,
        Err(code) => {
            return fail(
                &context,
                code,
                "No finite round count bounds the miss probability for this baseline.",
            );
        }
    };
    let paired_baseline_rounds = (args.mode == Mode::Paired).then_some(baseline.rounds);
    let mut section = retest_json(
        &lead.lead_id,
        args.mode,
        baseline,
        &current,
        sequential.as_ref().err().map(|refusal| &**refusal),
        &rounds,
        paired_baseline_rounds,
    );
    if let (Mode::Sequential, Err(refusal)) = (args.mode, &sequential) {
        let mut response = fail(
            &context,
            ErrorCode::CapabilityUnavailable,
            "A sequential retest needs the baseline's oracle and experiment unchanged. Plan a paired retest, or verify again on a build that still has the flaw.",
        );
        response.advice.push(advice(
            AdviceLevel::Warn,
            "sequential-invalid",
            &match &**refusal {
                SequentialRefusal::OracleChanged { baseline, current } => format!(
                    "The baseline ran oracle {}.v{} and a retest now would run {}.v{}, so the baseline cannot stand for the build before the fix. Use --mode paired.",
                    baseline.id.as_str(),
                    baseline.version.as_str(),
                    current.id.as_str(),
                    current.version.as_str(),
                ),
                SequentialRefusal::ExperimentChanged { .. } => "The experiment a retest would run now has a different digest from the baseline's, so the baseline cannot stand for the build before the fix. Use --mode paired.".to_owned(),
            },
        ));
        let mut argv = vec![
            text("retest"),
            text(&format!("finding:{}", lead.lead_id.as_str())),
            text("--plan"),
            text("--mode"),
            text("paired"),
        ];
        if let Some(requested) = args.rounds {
            argv.extend([text("--rounds"), text(&requested.to_string())]);
        }
        response.next.push(context.action(ActionEffect::None, argv));
        response.extensions.insert("retest".into(), section);
        return response;
    }

    // The verify --plan envelope at the planned count: the same experiment,
    // recipe, request cost, budget and blockers. It sends nothing.
    let mut response = lead::plan(
        context,
        workspace,
        engagement,
        declaration,
        &lead.lead_id,
        rounds.planned,
        &[],
    );
    // Live retest is not offered yet, and a live verify is not a retest.
    response
        .next
        .retain(|action| action.effects == ActionEffect::None);
    let per_round = response
        .extensions
        .get("experiment")
        .and_then(|experiment| experiment["compiled_requests_per_round"].as_u64());
    let total = per_round.and_then(|per_round| {
        per_round.checked_mul(
            rounds
                .planned
                .checked_add(paired_baseline_rounds.unwrap_or(0))?,
        )
    });
    section["requests_per_round"] = json!(per_round);
    section["required_requests"] = json!(total);
    // The statistical count, with any paired baseline, is one run; past what
    // one record can cite it is published as linked records.
    if let Some(limit) = response
        .extensions
        .get("experiment")
        .and_then(|experiment| experiment["record_plan"]["max_rounds_per_record"].as_u64())
    {
        let run_rounds = rounds
            .planned
            .saturating_add(paired_baseline_rounds.unwrap_or(0));
        section["records"] = json!(scourge_core::verification::linked::record_count(
            run_rounds, limit
        ));
        section["max_rounds_per_record"] = json!(limit);
    }
    if response.ok {
        response
            .advice
            .push(rounds_advice(baseline, &rounds, total));
    }
    response.extensions.insert("retest".into(), section);
    response
}

fn retest_json(
    finding: &LeadId,
    mode: Mode,
    baseline: &Baseline,
    current: &CurrentExperiment,
    refusal: Option<&SequentialRefusal>,
    rounds: &RoundPlan,
    paired_baseline_rounds: Option<u64>,
) -> Value {
    json!({
        "finding_id": finding,
        "target_traffic": false,
        "mode": mode.wire(),
        "baseline": {
            "record_id": baseline.record_id,
            "record_digest": baseline.record_digest,
            "profile": baseline.profile,
            "oracle": baseline.oracle,
            "experiment_digest": baseline.experiment_digest,
            "true_rounds": baseline.true_rounds,
            "rounds": baseline.rounds,
        },
        "sequential": {
            "valid": refusal.is_none(),
            "reason": refusal.map(SequentialRefusal::reason),
            "oracle": current.oracle,
            "experiment_digest": current.experiment_digest,
        },
        "rounds": {
            "required": rounds.required,
            "planned": rounds.planned,
            "sufficient": rounds.sufficient(),
        },
        "paired_baseline_rounds": paired_baseline_rounds,
        "intermittent_sampling": rounds.intermittent.as_ref().map(|plan| json!({
            "baseline_true": plan.baseline_true,
            "baseline_rounds": plan.baseline_rounds,
            "planned_rounds": rounds.planned,
            "rate_lower_bound": probability(plan.rate_lower_bound),
            "miss_threshold": plan.miss_threshold.to_string(),
            "miss_probability": probability(plan.miss_probability),
            "method": LOWER_BOUND_METHOD,
        })),
        "requests_per_round": null,
        "required_requests": null,
    })
}

/// A computed probability as the registry's decimal text, to four places.
fn probability(value: f64) -> String {
    format!("{value:.4}")
}

fn rounds_advice(baseline: &Baseline, rounds: &RoundPlan, total: Option<u64>) -> Advice {
    let cost = total.map_or_else(
        || "an unknown number of requests".to_owned(),
        |total| format!("{total} requests"),
    );
    let planned = rounds.planned;
    match (&rounds.intermittent, rounds.sufficient()) {
        (Some(plan), true) => advice(
            AdviceLevel::Info,
            "retest-rounds",
            &format!(
                "Plans {planned} rounds, {cost}. The baseline was true in {} of {} rounds; at the one-sided 95% lower bound of that rate, {}, an unfixed target would show no violation in all {planned} rounds with probability {}, within the threshold {}.",
                plan.baseline_true,
                plan.baseline_rounds,
                probability(plan.rate_lower_bound),
                probability(plan.miss_probability),
                plan.miss_threshold,
            ),
        ),
        (Some(plan), false) => advice(
            AdviceLevel::Warn,
            "retest-rounds-short",
            &format!(
                "Plans {planned} rounds, {cost}, fewer than the {} this baseline needs. An unfixed target would show no violation in all {planned} rounds with probability {}, above the threshold {}, so the property result can be at most inconclusive.",
                rounds.required,
                probability(plan.miss_probability),
                plan.miss_threshold,
            ),
        ),
        (None, true) => advice(
            AdviceLevel::Info,
            "retest-rounds",
            &format!(
                "Plans {planned} rounds, {cost}: at least as many as the baseline's {}.",
                baseline.rounds
            ),
        ),
        (None, false) => advice(
            AdviceLevel::Warn,
            "retest-rounds-short",
            &format!(
                "Plans {planned} rounds, {cost}, fewer than the baseline's {}, so the property result can be at most inconclusive.",
                baseline.rounds
            ),
        ),
    }
}

/// What the run says of an intermittent baseline's sampling: the probability
/// that an unfixed target shows no true round in the rounds that ran (F-46).
pub(crate) fn sampling_advice(retest: &Retest) -> Option<Advice> {
    let sampling = retest.intermittent_sampling.as_ref()?;
    let percent = sampling.miss_probability.as_str().parse::<f64>().ok()? * 100.0;
    let enough = retest.property_result == PropertyResult::NoViolationWithinTestedScope;
    Some(advice(
        if enough {
            AdviceLevel::Info
        } else {
            AdviceLevel::Warn
        },
        "retest-miss-probability",
        &format!(
            "The baseline was true in {} of {} rounds. {} rounds ran on the build under test of the {} planned; an unfixed target would show no violation in all of them with probability {} ({percent:.0}%), against the threshold {}.",
            sampling.baseline_true,
            sampling.baseline_rounds,
            sampling.completed_rounds,
            sampling.planned_rounds,
            sampling.miss_probability.as_str(),
            sampling.miss_threshold.as_str(),
        ),
    ))
}

fn advice(level: AdviceLevel, kind: &str, message: &str) -> Advice {
    Advice {
        level,
        r#type: kind.parse().expect("valid advice type"),
        message: message.parse().expect("valid advice text"),
    }
}

/// The experiment a retest would run could not be resolved. An undocumented
/// read route names itself, as it does on `verify` (bn-b9xy).
fn experiment_refused(
    context: &Context,
    refusal: scourge_core::planning::retest::ExperimentRefusal,
) -> ResponseV1 {
    let mut response = fail(
        context,
        refusal.code,
        "The experiment a retest would run could not be resolved.",
    );
    if let Some(refused) = refusal.refused_read_route {
        response
            .extensions
            .insert("refused_read_route".into(), refused);
    }
    response
}

fn fail(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    context.failure(code, message, CommitStatus::NotCommitted, Effect::None)
}

fn text(value: &str) -> WireText {
    value.parse().expect("retest argv word")
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        fs,
        io::ErrorKind,
        net::TcpListener,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Command,
    };

    use scourge_core::{
        canonical::Sha256Digest,
        domain::LeadOrigin,
        engagement::{EngagementDraft, PassPin},
        rounds::TargetOrigin,
        teapot::BoundEngine,
        wire::{Artifact, Custody, EnvironmentKind, Profile, TargetIsolation},
        workspace::{
            self, Authority, InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin,
            ManifestAuthority, PassAuthority, TeapotProjectAuthority, VerifierRuntimeAuthority,
        },
    };

    use super::*;

    const DECLARATION: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

    /// The development engagement bound to a runtime whose target is a TCP
    /// sink. Its Teapot answers the passive plan-time reads with the engine's
    /// own refusal and forwards any other invocation to the sink, so anything
    /// that would send reaches the sink.
    struct World {
        _root: tempfile::TempDir,
        sink: TcpListener,
        teapot: PathBuf,
        log: PathBuf,
        workspace: BoundWorkspace,
        lead: LeadRevision,
    }

    impl World {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let base = root.path().canonicalize().unwrap();
            let sink = TcpListener::bind("127.0.0.1:0").unwrap();
            sink.set_nonblocking(true).unwrap();
            let port = sink.local_addr().unwrap().port();
            let teapot = base.join("teapot");
            let log = base.join("argv");
            fs::write(
                &teapot,
                format!(
                    r#"#!/bin/bash
[ "$1" = --project ] && [ "$3" = --json ] || exit 98
shift 3
printf '%s\n' "$*" >> '{log}'
if [[ "$*" == version || "$*" == "proxy status" || "$*" == "pass show" || ( "$*" == "macros run "* && "$*" == *" --dry-run" ) ]]; then
    printf '%s\n' '{{"error":{{"code":2,"reason":"engine-unreachable","message":"an engine holds this project, but its control socket does not exist","fix":"teapot proxy status"}},"advice":[]}}' >&2
    exit 2
fi
exec 3<>/dev/tcp/127.0.0.1/{port}
printf 'sent\n' >&3
exit 99
"#,
                    log = log.display(),
                ),
            )
            .unwrap();
            fs::set_permissions(&teapot, fs::Permissions::from_mode(0o700)).unwrap();

            let draft = EngagementDraft::parse_toml(DECLARATION).unwrap();
            let reference = draft.settings().pass_ref.clone();
            let digest = Sha256Digest::of(b"retest plan pass");
            let manifest = draft
                .accept(PassPin {
                    reference: &reference,
                    digest: &digest,
                })
                .unwrap();
            let never = |name: &str| base.join("never-opened").join(name);
            let runtime = VerifierRuntimeAuthority {
                oob: None,
                manifest: ManifestAuthority {
                    revision: manifest.revision(),
                    digest: manifest.digest().clone(),
                    canonical_bytes: manifest.canonical_bytes().to_vec(),
                    artifact: ManifestArtifactPin {
                        kind: ManifestArtifactKind::EngagementManifest,
                        reference: Artifact {
                            artifact_id: "art_12345678-1234-4234-8234-123456789abc"
                                .parse()
                                .unwrap(),
                            digest: manifest.digest().clone(),
                        },
                        revision: 1,
                        size_bytes: manifest.canonical_bytes().len(),
                        source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                    },
                },
                pass: PassAuthority {
                    path: base.join("pass"),
                    digest,
                },
                teapot: TeapotProjectAuthority {
                    executable: teapot.clone(),
                    project: base.join("project"),
                    home: base.clone(),
                    config_home: None,
                    data_home: None,
                    state_home: None,
                    cache_home: None,
                    runtime_dir: None,
                    wrapper: true,
                },
                engine: BoundEngine {
                    instance: "engine".parse().unwrap(),
                    project_id: "project".parse().unwrap(),
                    enforced: false,
                    policy_locked: false,
                },
                investigation: InvestigationAuthority {
                    executable: never("investigation"),
                    case_root: never("evidence"),
                    workspace_root: never("evidence/workspace"),
                    import_root: never("import"),
                    scratch_root: never("scratch"),
                },
                target: manifest.target_version().clone(),
                origin: TargetOrigin::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
                paired_origin: None,
                credential_sources: Vec::new(),
                environment_kind: EnvironmentKind::Simulated,
                custody: Custody::Shared,
                target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
                registry: None,
                principal_slots: Default::default(),
                hallpass: None,
                exploration: None,
            };
            let state = base.join("state");
            fs::create_dir(&state).unwrap();
            let workspace = workspace::init(
                &base.join("workspace"),
                &state,
                "demo",
                DECLARATION,
                Authority {
                    verifier_runtime: [("demo".to_owned(), runtime)].into(),
                    ..Authority::default()
                },
            )
            .unwrap();
            let lead = LeadRevision {
                fetch: None,
                lead_id: "L-retest".parse().unwrap(),
                revision: 1,
                text: "bob reads alice's order".parse().unwrap(),
                class: Some("web-authz/private-object-read".parse().unwrap()),
                property: Some("orders".parse().unwrap()),
                slots: [
                    ("owner".parse().unwrap(), json!("alice")),
                    ("other".parse().unwrap(), json!("bob")),
                ]
                .into(),
                proposed_policy: None,
                origin: LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            };
            workspace
                .open_coordination_writer()
                .unwrap()
                .append_lead_revision(&engagement(), &lead)
                .unwrap();
            Self {
                _root: root,
                sink,
                teapot,
                log,
                workspace,
                lead,
            }
        }

        /// An intermittent status record of `true_rounds` in `rounds` with the
        /// oracle and experiment a retest would run now: the fields
        /// `runtime-intermittent.v1` records carry.
        fn baseline(&self, true_rounds: u64, rounds: u64) -> Baseline {
            let current = current_experiment(&self.workspace, &engagement(), &self.lead).unwrap();
            Baseline {
                record_id: "V-baseline".parse().unwrap(),
                record_digest: Sha256Digest::of(b"baseline record"),
                profile: Profile::RuntimeIntermittentV1,
                oracle: current.oracle,
                experiment_digest: current.experiment_digest,
                true_rounds,
                rounds,
            }
        }

        fn plan(&self, baseline: &Baseline, mode: Mode, rounds: Option<u64>) -> Value {
            let response = plan_against(
                Context::for_command("retest"),
                &self.workspace,
                engagement(),
                DECLARATION,
                &self.lead,
                baseline,
                &RetestArgs {
                    finding: FindingRef(self.lead.lead_id.clone()),
                    plan: true,
                    mode,
                    rounds,
                },
            );
            assert!(
                response
                    .next
                    .iter()
                    .all(|action| action.effects == ActionEffect::None)
            );
            assert_eq!(response.effects, Effect::None);
            serde_json::to_value(&response).unwrap()
        }

        fn assert_sink_untouched(&self) {
            assert_eq!(
                self.sink.accept().unwrap_err().kind(),
                ErrorKind::WouldBlock,
                "retest --plan reached the target"
            );
            let log = fs::read_to_string(&self.log).unwrap_or_default();
            for line in log.lines() {
                assert!(
                    matches!(line, "version" | "proxy status" | "pass show")
                        || (line.starts_with("macros run ") && line.ends_with(" --dry-run")),
                    "retest --plan invoked Teapot beyond passive reads: {line}"
                );
            }
        }
    }

    fn engagement() -> EngagementId {
        "demo".parse().unwrap()
    }

    fn advice_of(plan: &Value, kind: &str) -> String {
        plan["advice"]
            .as_array()
            .unwrap()
            .iter()
            .find(|advice| advice["type"] == kind)
            .unwrap_or_else(|| panic!("no {kind} advice: {plan:#}"))["message"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn positive_control(teapot: &Path, sink: &TcpListener) {
        let status = Command::new(teapot)
            .args(["--project", "unused", "--json", "flows", "send", "1"])
            .env("HOME", "/nonexistent")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(99));
        sink.set_nonblocking(false).unwrap();
        assert!(sink.accept().is_ok(), "the harness sink is reachable");
    }

    /// F-46 through the verify --plan envelope: 2 of 10 plans 80 rounds and
    /// their request cost, 14 rounds state a 59% miss, and nothing reaches
    /// the target sink.
    #[test]
    fn plan_prints_rounds_and_cost_in_the_verify_plan_form_and_sends_nothing() {
        let world = World::new();
        let baseline = world.baseline(2, 10);

        let plan = world.plan(&baseline, Mode::Sequential, None);
        assert_eq!(plan["ok"], true, "{plan:#}");
        assert_eq!(plan["command"], "retest");
        assert_eq!(plan["result"], "planned");
        let experiment = &plan["experiment"];
        assert_eq!(experiment["target_traffic"], false);
        assert_eq!(experiment["rounds"], 80, "{plan:#}");
        let per_round = experiment["compiled_requests_per_round"].as_u64().unwrap();
        assert!(per_round > 0);
        assert_eq!(experiment["compiled_required_requests"], 80 * per_round);
        let retest = &plan["retest"];
        assert_eq!(retest["target_traffic"], false);
        assert_eq!(retest["mode"], "sequential");
        assert_eq!(retest["sequential"]["valid"], true);
        assert_eq!(retest["baseline"]["record_id"], "V-baseline");
        assert_eq!(retest["baseline"]["profile"], "runtime-intermittent.v1");
        assert_eq!(
            retest["rounds"],
            json!({"required": 80, "planned": 80, "sufficient": true})
        );
        assert_eq!(
            retest["intermittent_sampling"],
            json!({
                "baseline_true": 2, "baseline_rounds": 10, "planned_rounds": 80,
                "rate_lower_bound": "0.0368", "miss_threshold": "0.05",
                "miss_probability": "0.0499", "method": LOWER_BOUND_METHOD,
            })
        );
        assert_eq!(retest["requests_per_round"], per_round);
        assert_eq!(retest["required_requests"], 80 * per_round);
        // The statistical count is one run, published as linked records of
        // at most three rounds each (bn-2a1o).
        assert_eq!(retest["max_rounds_per_record"], 3);
        assert_eq!(retest["records"], 27);
        assert_eq!(experiment["record_plan"]["records"], 27);
        let message = advice_of(&plan, "retest-rounds");
        assert!(
            message.starts_with(&format!("Plans 80 rounds, {} requests.", 80 * per_round)),
            "{message}"
        );
        world.assert_sink_untouched();
        // The plan did consult the bound Teapot engine, passively.
        assert!(
            fs::read_to_string(&world.log)
                .unwrap()
                .lines()
                .any(|line| line == "version")
        );

        let short = world.plan(&baseline, Mode::Sequential, Some(14));
        assert_eq!(short["experiment"]["rounds"], 14);
        assert_eq!(
            short["retest"]["rounds"],
            json!({"required": 80, "planned": 14, "sufficient": false})
        );
        assert_eq!(
            short["retest"]["intermittent_sampling"]["miss_probability"],
            "0.5918"
        );
        assert!(advice_of(&short, "retest-rounds-short").contains("at most inconclusive"));
        assert_eq!(short["retest"]["required_requests"], 14 * per_round);
        assert_eq!(short["retest"]["records"], 5);

        // Paired adds the vulnerable build's baseline rounds to the cost.
        let paired = world.plan(&baseline, Mode::Paired, None);
        assert_eq!(paired["retest"]["mode"], "paired");
        assert_eq!(paired["retest"]["paired_baseline_rounds"], 10);
        assert_eq!(paired["retest"]["required_requests"], 90 * per_round);
        // The paired baseline's rounds are in the same run.
        assert_eq!(paired["retest"]["records"], 30);
        world.assert_sink_untouched();

        positive_control(&world.teapot, &world.sink);
    }

    #[test]
    fn sequential_with_a_changed_experiment_is_refused_and_suggests_paired() {
        let world = World::new();
        let mut baseline = world.baseline(2, 10);
        baseline.experiment_digest = Sha256Digest::of(b"the experiment before an edit");

        let refused = world.plan(&baseline, Mode::Sequential, Some(14));
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["error"]["code"], "CAPABILITY_UNAVAILABLE");
        assert_eq!(refused["retest"]["sequential"]["valid"], false);
        assert_eq!(
            refused["retest"]["sequential"]["reason"],
            "experiment_changed"
        );
        assert!(advice_of(&refused, "sequential-invalid").contains("--mode paired"));
        let argv = refused["next"][0]["argv"].as_array().unwrap();
        let words = argv
            .iter()
            .map(|word| word.as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            words.ends_with(&[
                "retest",
                "finding:L-retest",
                "--plan",
                "--mode",
                "paired",
                "--rounds",
                "14"
            ]),
            "{words:?}"
        );

        let mut oracle = world.baseline(2, 10);
        oracle.oracle.version = "0".parse().unwrap();
        let refused = world.plan(&oracle, Mode::Sequential, None);
        assert_eq!(refused["retest"]["sequential"]["reason"], "oracle_changed");
        assert!(advice_of(&refused, "sequential-invalid").contains(".v0 "));

        // Paired mode does not rest on the baseline as history.
        let paired = world.plan(&baseline, Mode::Paired, None);
        assert_eq!(paired["ok"], true, "{paired:#}");
        assert_eq!(paired["retest"]["sequential"]["valid"], false);
        assert_eq!(paired["retest"]["rounds"]["planned"], 80);
        world.assert_sink_untouched();
    }

    fn run(world: &World, baseline: &Baseline, mode: Mode) -> Value {
        let response = run_against(
            Context::for_command("retest"),
            &world.workspace,
            engagement(),
            DECLARATION,
            &world.lead,
            baseline,
            &RetestArgs {
                finding: FindingRef(world.lead.lead_id.clone()),
                plan: false,
                mode,
                rounds: None,
            },
        );
        assert_eq!(response.effects, Effect::None);
        serde_json::to_value(&response).unwrap()
    }

    /// F-19: a live sequential retest whose oracle or experiment changed
    /// since the baseline is refused before any run exists, and paired mode
    /// is offered. A paired retest with no bound vulnerable build is refused
    /// too. None of them sends anything.
    #[test]
    fn a_live_retest_that_cannot_be_compared_is_refused_before_any_traffic() {
        let world = World::new();
        let mut changed = world.baseline(1, 1);
        changed.profile = Profile::RuntimeControlledV1;
        changed.oracle.version = "0".parse().unwrap();
        let refused = run(&world, &changed, Mode::Sequential);
        assert_eq!(refused["ok"], false, "{refused:#}");
        assert_eq!(refused["error"]["code"], "CAPABILITY_UNAVAILABLE");
        assert_eq!(refused["retest"]["sequential"]["reason"], "oracle_changed");
        assert!(advice_of(&refused, "sequential-invalid").contains("--mode paired"));
        assert!(refused.get("run").is_none() || refused["run"].is_null());

        let mut controlled = world.baseline(1, 1);
        controlled.profile = Profile::RuntimeControlledV1;
        let refused = run(&world, &controlled, Mode::Paired);
        assert_eq!(refused["error"]["code"], "CAPABILITY_UNAVAILABLE");
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap()
                .contains("paired_baseline_origin")
        );
        world.assert_sink_untouched();
        positive_control(&world.teapot, &world.sink);
    }
}
