//! Inspection over a local coordination snapshot selected by the workspace
//! resolver. Full finding projections may also use operator-bound Evidence.

use std::{
    io::{self, Write},
    path::Path,
    str::FromStr,
    time::SystemTime,
};

use clap::{Args, ValueEnum};
use scourge_core::{
    evidence::EvidenceError,
    ids::{EngagementId, LeadId, RunId, VerificationId, WireText},
    response::Context,
    store::{
        RequestScope, Result as StoreResult, StoreError,
        read::{LeadView, ReadStore, RecoverySelector, Scope},
    },
    verification::{
        coherent_read::{self, CoherentRead, Freshness, ReadError},
        status::{Audience, LastOutcome, LeadState, ObjectionStanding, Status, refutation},
    },
    wire::{
        AbsolutePath, ActionEffect, Advice, AdviceLevel, CommitStatus, Custody, Effect, ErrorCode,
        FindingCaveats, FindingStatus, FindingSummary, OracleResult, ResponseV1, RunState,
        TargetIsolation,
    },
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{Command, Format, Invocation, doctor, run, unbound_status, workspace_failure};

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum Depth {
    Title,
    Summary,
    Full,
}

impl Depth {
    fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Summary => "summary",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ObjectId {
    Lead(LeadId),
    Finding(LeadId),
    Run(RunId),
    Record(VerificationId),
    TeapotFlow(u64),
}

impl FromStr for ObjectId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = "expected a lead, finding, run, record or Teapot flow ID";
        if let Some(id) = value.strip_prefix("finding:") {
            return id.parse().map(Self::Finding).map_err(|_| invalid);
        }
        if let Some(number) = value.strip_prefix("teapot:flow:") {
            if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid);
            }
            return number.parse().map(Self::TeapotFlow).map_err(|_| invalid);
        }
        match value.as_bytes().first() {
            Some(b'L') => value.parse().map(Self::Lead).map_err(|_| invalid),
            Some(b'R') => value.parse().map(Self::Run).map_err(|_| invalid),
            Some(b'V') => value.parse().map(Self::Record).map_err(|_| invalid),
            _ => Err(invalid),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
enum Noun {
    Leads,
    Findings,
    Runs,
}

impl Noun {
    fn as_str(self) -> &'static str {
        match self {
            Self::Leads => "leads",
            Self::Findings => "findings",
            Self::Runs => "runs",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Args)]
pub struct ListArgs {
    /// Which collection to list.
    #[arg(value_enum, default_value = "leads")]
    noun: Noun,
    /// Filter by a run state, lead disposition, or finding status.
    #[arg(long, value_name = "STATUS")]
    status: Option<String>,
    /// Maximum number of objects on a page (1–100).
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100))]
    limit: u32,
    /// Skip this many matching IDs in lexicographic order.
    #[arg(long, default_value_t = 0)]
    offset: u32,
}

impl ListArgs {
    pub(crate) fn valid_status(&self) -> bool {
        self.status.as_deref().is_none_or(|status| match self.noun {
            Noun::Leads => matches!(
                status,
                "open" | "withdrawn" | "duplicate" | "deferred" | "blocked"
            ),
            Noun::Findings => FindingStatus::try_from(status.to_owned()).is_ok(),
            Noun::Runs => RunState::try_from(status.to_owned()).is_ok(),
        })
    }
}

/// The workspace resolver supplies both paths after validating its operator
/// binding. The read handler never gets the executable, socket, or evidence
/// locators in that binding.
pub struct BoundReads {
    workspace: AbsolutePath,
    coordination: AbsolutePath,
    binding: Option<WireText>,
}

impl BoundReads {
    pub fn from_resolved_paths(workspace: AbsolutePath, coordination: AbsolutePath) -> Self {
        Self {
            workspace,
            coordination,
            binding: None,
        }
    }

    /// Bind standalone read dispatch to the service-issued workspace identity
    /// needed by request-key recovery. Ordinary object reads do not use it.
    pub fn from_resolved_paths_and_binding(
        workspace: AbsolutePath,
        coordination: AbsolutePath,
        binding: WireText,
    ) -> Self {
        Self {
            workspace,
            coordination,
            binding: Some(binding),
        }
    }
}

/// Run the shipped local read path after binding. An unresolved scope can only
/// return orientation or an error and never opens a coordination database.
pub fn dispatch_read(invocation: Invocation, bound: Option<&BoundReads>) -> ResponseV1 {
    dispatch_read_at(invocation, bound, SystemTime::now())
}

/// Use one clock value for all check ages in the command's snapshot.
pub fn dispatch_read_at(
    invocation: Invocation,
    bound: Option<&BoundReads>,
    now: SystemTime,
) -> ResponseV1 {
    if !matches!(
        invocation.command,
        Command::Show { .. }
            | Command::List(_)
            | Command::Doctor
            | Command::Run {
                action: Some(run::RunCommand::Show(_))
            }
    ) {
        return unbound_status(invocation);
    }
    let Some(bound) = bound else {
        return unbound_status(invocation);
    };

    let mut context = Context::for_command(invocation.command.as_str());
    context.workspace = Some(bound.workspace.clone());

    let store = match ReadStore::open(bound.coordination.as_str().as_ref()) {
        Ok(store) => store,
        Err(error) => return store_failure(&context, error),
    };
    inspect(
        invocation,
        context,
        &store,
        now,
        None,
        bound.binding.as_ref(),
    )
}

pub(crate) fn dispatch_workspace(
    mut invocation: Invocation,
    mut context: Context,
    selected: &BoundWorkspace,
) -> ResponseV1 {
    let engagement =
        match selected.select_engagement(invocation.engagement.as_ref().map(|id| id.as_str())) {
            Ok((engagement, _)) => engagement.parse().expect("validated engagement name"),
            Err(error @ WorkspaceError::EngagementRequired) => {
                let mut response = workspace_failure(&context, error);
                let mut names: Vec<_> = selected.engagements().take(21).collect();
                let more = names.len() > 20;
                names.truncate(20);
                response
                    .extensions
                    .insert("engagements".into(), json!(names));
                response
                    .extensions
                    .insert("more_engagements".into(), json!(more));
                return response;
            }
            Err(error) => return workspace_failure(&context, error),
        };
    invocation.engagement = Some(engagement);
    match selected.open_coordination() {
        Ok(store) => inspect(
            invocation,
            context,
            &store,
            SystemTime::now(),
            Some(selected),
            None,
        ),
        Err(WorkspaceError::CoordinationUnavailable) => {
            context.engagement = invocation.engagement;
            let mut response = context.blocked(Vec::new());
            unavailable(
                &mut response,
                "coordination-unavailable",
                "The bound workspace has no initialized coordination store.",
            );
            response
        }
        Err(error) => {
            context.engagement = invocation.engagement;
            workspace_failure(&context, error)
        }
    }
}

fn inspect(
    invocation: Invocation,
    mut context: Context,
    store: &ReadStore,
    now: SystemTime,
    selected: Option<&BoundWorkspace>,
    standalone_binding: Option<&WireText>,
) -> ResponseV1 {
    let (depth, rederive) = match &invocation.command {
        Command::Show {
            depth, rederive, ..
        } => (*depth, *rederive),
        _ => (Depth::Summary, false),
    };
    let shown = match &invocation.command {
        Command::Show {
            id: Some(ObjectId::Lead(id)),
            ..
        } => Some(id.as_str().to_owned()),
        Command::Show {
            id: Some(ObjectId::Finding(id)),
            ..
        } => Some(format!("finding:{}", id.as_str())),
        _ => None,
    };
    let read = || {
        store.snapshot(|snapshot| {
            let engagement = if let Some(engagement) = invocation.engagement {
                engagement
            } else {
                let mut engagements = snapshot.engagements(21)?;
                if engagements.len() != 1 {
                    let mut response = context.failure(
                        ErrorCode::EngagementRequired,
                        "Select an engagement with --engagement.",
                        CommitStatus::NotCommitted,
                        Effect::None,
                    );
                    let more = engagements.len() > 20;
                    engagements.truncate(20);
                    response
                        .extensions
                        .insert("engagements".into(), json!(engagements));
                    response
                        .extensions
                        .insert("more_engagements".into(), json!(more));
                    return Ok((response, None));
                }
                engagements.pop().expect("exactly one engagement")
            };
            let scope = snapshot.scope(engagement)?;
            context.engagement = Some(scope.engagement().clone());
            match invocation.command {
                Command::Show { id: Some(id), .. } => show(&context, &scope, id, depth),
                Command::List(args) => {
                    let operator =
                        crate::entry::operator_slots(selected, scope.engagement().as_str());
                    list(&context, &scope, args, &operator).map(|response| (response, None))
                }
                Command::Doctor => {
                    doctor::read(&context, &scope, now).map(|response| (response, None))
                }
                Command::Run {
                    action: Some(run::RunCommand::Show(args)),
                } => {
                    let binding = standalone_binding.ok_or(StoreError::SelectorNotFound)?;
                    let request_scope =
                        RequestScope::new(scope.engagement().clone(), binding.clone());
                    let selector = match (&args.run, &args.request_key) {
                        (Some(run), None) => RecoverySelector::Run(run),
                        (None, Some(key)) => RecoverySelector::RequestKey(key),
                        _ => unreachable!("Clap requires exactly one run selector"),
                    };
                    let recovery = snapshot.recover(&request_scope, selector)?;
                    Ok((run::show_response(&context, &recovery), None))
                }
                _ => unreachable!("only parsed read commands use the read store"),
            }
        })
    };

    let (mut response, finding_lead) = match read() {
        Ok(result) => result,
        Err(error) => return store_failure(&context, error),
    };
    if depth != Depth::Full
        && let (Some(_), Some(shown)) = (&finding_lead, shown.as_deref())
    {
        // Status comes only from the qualified full-depth read. A summary is
        // complete without it; point at the read that computes it.
        response.advice.push(Advice {
            level: AdviceLevel::Info,
            r#type: "finding-status-at-full-depth".parse().expect("valid advice type"),
            message: text("Verification records are linked. Show this ID with --depth full for its computed status."),
        });
        response.next.push(context.action(
            ActionEffect::None,
            [text("show"), text(shown), text("--depth"), text("full")],
        ));
    } else if let Some(lead) = finding_lead {
        // Coherent reads release their coordination snapshot before consulting
        // Evidence and check that the two named states overlapped.
        let finding = match (depth, selected, context.engagement.as_ref()) {
            (Depth::Full, Some(selected), Some(engagement)) => {
                read_finding(selected, store, engagement, &lead)
            }
            _ => Ok(None),
        };
        match finding {
            Ok(finding) => {
                let status = finding.as_ref().map(|view| view.computed.status);
                if !finding.is_some_and(|view| attach_finding(&mut response, view)) {
                    finding_unavailable(&mut response);
                } else if response.finding.is_some()
                    && let Some(status) = status
                {
                    hand_off(&context, &lead, status, &mut response);
                }
            }
            Err(failure) => return finding_failure(&context, &failure),
        }
    }
    if response.ok && rederive {
        unavailable(
            &mut response,
            "rederive-unavailable",
            "Fresh derivation from retained originals is unavailable.",
        );
    }
    response
}

/// Why a finding's records could not be read: the wire code, plus the
/// underlying cause when one exists (a deadline, a full disk, a busy store).
/// A cause only ever explains an unavailable dependency; an integrity failure
/// carries none, so a broken chain is never described as transient.
#[derive(Debug)]
pub(crate) struct ReadFailure {
    pub(crate) code: ErrorCode,
    pub(crate) cause: Option<String>,
}

impl From<ErrorCode> for ReadFailure {
    fn from(code: ErrorCode) -> Self {
        Self { code, cause: None }
    }
}

impl From<ReadError> for ReadFailure {
    fn from(error: ReadError) -> Self {
        let code = error.code();
        Self {
            code,
            cause: (code == ErrorCode::DependencyUnavailable).then(|| error.to_string()),
        }
    }
}

impl ReadFailure {
    /// Add the cause to a failure response when there is one.
    pub(crate) fn name(&self, response: ResponseV1) -> ResponseV1 {
        match &self.cause {
            Some(cause) => crate::name_cause(response, cause),
            None => response,
        }
    }
}

pub(crate) fn read_finding(
    selected: &BoundWorkspace,
    store: &ReadStore,
    engagement: &EngagementId,
    lead: &LeadId,
) -> Result<Option<CoherentRead>, ReadFailure> {
    let evidence = match selected.open_verifier_evidence(engagement) {
        Ok(evidence) => evidence,
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Missing)) => return Ok(None),
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Conflict)) => {
            return Err(ErrorCode::IntegrityFailure.into());
        }
        Err(VerifierEvidenceError::Evidence(EvidenceError::ChangedSnapshot)) => return Ok(None),
        Err(VerifierEvidenceError::Evidence(error)) => {
            return Err(ReadError::Evidence(error).into());
        }
    };
    match coherent_read::read_qualified(store, &evidence, lead, Audience::Internal, 3) {
        Ok(view) if view.computed.status == Status::IntegrityFailure => {
            Err(ErrorCode::IntegrityFailure.into())
        }
        Ok(view) => Ok(Some(view)),
        Err(ReadError::NoCoherentRead) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Reopen the evaluator-owned publication through the same qualified coherent
/// read used by `show finding --depth full`.
pub(crate) fn coherent_badge(
    selected: &BoundWorkspace,
    engagement: &EngagementId,
    lead: &LeadId,
    published: OracleResult,
) -> Result<(Option<scourge_core::wire::FindingSummary>, Option<bool>), ReadFailure> {
    let store = selected.open_coordination().map_err(|error| ReadFailure {
        code: error.code(),
        cause: Some(error.to_string()),
    })?;
    let coherent =
        read_finding(selected, &store, engagement, lead)?.ok_or(ErrorCode::IntegrityFailure)?;
    if coherent.freshness != Freshness::Current {
        return Err(ErrorCode::IntegrityFailure.into());
    }
    badge_projection(coherent.finding, &coherent.computed.status, published)
        .map(|finding| (finding, coherent.after_owner_read))
        .map_err(ReadFailure::from)
}

/// A current read with no finding is still a lead when the record just
/// published said false or invalid: that is an answer, not an integrity
/// failure. Any other read without a finding (the published record is
/// missing from the snapshot, or a true record did not qualify) is.
fn badge_projection(
    finding: Option<scourge_core::wire::FindingSummary>,
    status: &Status,
    published: OracleResult,
) -> Result<Option<scourge_core::wire::FindingSummary>, ErrorCode> {
    match (finding, status, published) {
        (Some(finding), _, _) => Ok(Some(finding)),
        (
            None,
            Status::Lead {
                last: LastOutcome::False,
                ..
            },
            OracleResult::False,
        )
        | (
            None,
            Status::Lead {
                last: LastOutcome::Invalid,
                ..
            },
            OracleResult::Invalid | OracleResult::Error,
        ) => Ok(None),
        (None, _, _) => Err(ErrorCode::IntegrityFailure),
    }
}

fn finding_failure(context: &Context, failure: &ReadFailure) -> ResponseV1 {
    let code = failure.code;
    let message = match code {
        ErrorCode::IntegrityFailure => {
            "Finding evidence or its trusted binding failed an integrity check."
        }
        ErrorCode::DependencyUnavailable => "Could not open the qualified finding evidence.",
        _ => "Could not assemble a coherent finding read.",
    };
    failure.name(context.failure(code, message, CommitStatus::NotCommitted, Effect::None))
}

fn store_failure(context: &Context, error: StoreError) -> ResponseV1 {
    let code = error.error_code();
    let message = match code {
        ErrorCode::ObjectNotFound => "No such object in this scope.",
        ErrorCode::ConflictingRun => "The local coordination store is busy. Retry this read.",
        _ => "Could not read local coordination metadata.",
    };
    crate::name_store_file(
        context.failure(code, message, CommitStatus::NotCommitted, Effect::None),
        Some(&error),
    )
}

fn show(
    context: &Context,
    scope: &Scope<'_>,
    id: ObjectId,
    depth: Depth,
) -> StoreResult<(ResponseV1, Option<LeadId>)> {
    let mut response = context.success("shown");
    let mut finding_lead = None;
    response
        .extensions
        .insert("depth".into(), json!(depth.as_str()));
    match id {
        ObjectId::Lead(id) => {
            let lead = scope.lead(&id)?;
            response.extensions.insert("lead".into(), lead_json(&lead));
            // The latest disposition event decides the lead's state. A block
            // reason is an event and never a record, so it never reads as
            // tested (INV-24).
            let block = block_code(&scope.lead_detail(&id)?.events);
            if let Some(code) = &block {
                response
                    .extensions
                    .insert("lead_block".into(), json!({ "code": code }));
            }
            if lead.has_records {
                finding_lead = Some(id);
            } else {
                if refutation(&scope.lead_detail(&id)?.events).is_some() {
                    response.extensions.insert(
                        "lead_status".into(),
                        json!({"status": "refuted", "state": "refuted", "verified": false}),
                    );
                } else if block.is_some() {
                    response.extensions.insert(
                        "lead_status".into(),
                        json!({
                            "status": "lead",
                            "state": "blocked",
                            "last_outcome": "none",
                            "verified": false,
                        }),
                    );
                } else {
                    response.next.push(plan_action(context, &id));
                }
            }
        }
        ObjectId::Finding(id) => {
            // The index is an existence hint, never the §5.1 status authority.
            if !scope.lead(&id)?.has_records {
                return Err(StoreError::SelectorNotFound);
            }
            response.extensions.insert("finding_id".into(), json!(id));
            finding_lead = Some(id);
        }
        ObjectId::Run(id) => {
            let details = scope.run(&id)?;
            response.request_key = Some(details.request_key);
            response.run = Some(details.view.run);
            response
                .extensions
                .insert("run_effects".into(), json!(details.view.effects));
            if let Some(disposition) = &details.view.disposition {
                response.extensions.insert(
                    "disposition".into(),
                    crate::run::disposition_read(disposition),
                );
            }
            if matches!(depth, Depth::Full) {
                response
                    .extensions
                    .insert("experiment_digest".into(), json!(details.experiment_digest));
            }
            attach_run_records(&mut response, scope.run_records(&id)?);
            // An invalid result names the oracle's own reasons (bn-1hx0).
            if response.run.as_ref().and_then(|run| run.oracle_result)
                == Some(OracleResult::Invalid)
                && let Some(codes) = scope.run_reason_codes(&id)?
                && !codes.is_empty()
            {
                response
                    .extensions
                    .insert("oracle_reasons".into(), json!(codes));
            }
        }
        ObjectId::Record(id) => {
            let record = scope.record(&id)?;
            let mut details = json!({
                "id": record.id,
                "sequence": record.sequence,
                "run_id": record.run,
                "lead_id": record.lead,
                "record_digest": record.digest,
            });
            let oracle = match (
                record.oracle_id.as_deref(),
                record.oracle_version.as_deref(),
                record.oracle_digest.as_ref(),
            ) {
                (Some(id), Some(version), Some(digest)) => {
                    scourge_core::verification::CompiledOracle::of(id, version, digest)
                }
                _ => None,
            };
            if depth == Depth::Full
                && let Some(oracle) = oracle
            {
                if let Some(limitations) = record.limitations {
                    details["known_misses"] = json!(limitations);
                }
                details["oracle_guide"] = json!(oracle.guide());
            }
            if let Some(codes) = record.reason_codes.filter(|codes| !codes.is_empty()) {
                details["reason_codes"] = json!(codes);
            }
            // A part of a linked run names its place and every record of its
            // run; the run, not the part, is what status judges.
            if let Some(part) = &record.part {
                details["part"] = json!(part);
                details["run_records"] = json!(record.run_records);
            }
            response.extensions.insert("record".into(), details);
        }
        ObjectId::TeapotFlow(id) => {
            let flow = scope.flow(id)?;
            response.extensions.insert(
                "flow".into(),
                json!({
                    "id": format!("teapot:flow:{id}"),
                    "flow_id": id,
                    "run_id": flow.run,
                    "step_number": flow.number,
                    "completeness": flow.completeness,
                }),
            );
        }
    }
    Ok((response, finding_lead))
}

/// The records a run longer than one record can cite was published as. They
/// share its run ID (record-round-limit.md). A run of one record shows none.
pub(crate) fn attach_run_records(
    response: &mut ResponseV1,
    records: Vec<scourge_core::store::read::RunRecord>,
) {
    if records.len() > 1 {
        response.extensions.insert("records".into(), json!(records));
    }
}

fn attach_finding(response: &mut ResponseV1, coherent: CoherentRead) -> bool {
    // Objections are append-only history: every read that captured them
    // shows them, whatever the status or freshness (INV-42).
    if !coherent.objections.is_empty() {
        response.extensions.insert(
            "objections".into(),
            coherent.objections.iter().map(objection_json).collect(),
        );
    }
    if coherent.freshness != Freshness::Current {
        return false;
    }
    let (Some(finding), Some(revision)) = (coherent.finding, coherent.lead_revision) else {
        // A completed verification without a qualifying finding is an
        // answer: the observation stays a lead with its last outcome.
        if coherent.computed.status == Status::Refuted {
            // A lead with no true record, refuted on admitted policy (§5.6).
            response.extensions.insert(
                "lead_status".into(),
                json!({"status": "refuted", "state": "refuted", "verified": false}),
            );
            return true;
        }
        let Status::Lead { state, last } = coherent.computed.status else {
            return false;
        };
        if let (Some(lead), Some(revision)) =
            (response.extensions.get_mut("lead"), coherent.lead_revision)
        {
            lead["revision"] = json!(revision);
        }
        response.extensions.insert(
            "lead_status".into(),
            json!({
                "status": "lead",
                "state": lead_state(state),
                "last_outcome": match last {
                    LastOutcome::None => "none",
                    LastOutcome::False => "false",
                    LastOutcome::Invalid => "invalid",
                },
                "verified": false,
            }),
        );
        return true;
    };
    if let Some(lead) = response.extensions.get_mut("lead") {
        // Replace the revision from the existence lookup with the one that
        // actually accompanied the badge.
        lead["revision"] = json!(revision);
    }
    response.finding_caveats = finding_caveats(Some(&finding), coherent.after_owner_read);
    response.finding = Some(finding);
    true
}

/// Structural objection metadata. The actor and reason are attributed free
/// text that can carry target content, so they stay withheld like lead text.
fn objection_json(standing: &ObjectionStanding) -> Value {
    json!({
        "number": standing.number,
        "state": crate::finding::state(standing.state),
        "chain_sequence": standing.chain_sequence,
        "lead_revision": standing.objection.lead_revision,
        "recorded_at": standing.objection.recorded_at,
        "resolved_by": standing.resolved_by,
        "withdrawn_at": standing.withdrawal.as_ref().map(|event| &event.recorded_at),
        "text_withheld": true,
    })
}

/// The block code when the latest state-changing event blocks the lead.
fn block_code(events: &[scourge_core::domain::LeadEvent]) -> Option<String> {
    use scourge_core::domain::LeadEventKind;
    events.iter().rev().find_map(|event| match &event.kind {
        LeadEventKind::Blocked { code } => Some(Some(code.as_str().to_owned())),
        LeadEventKind::Withdrawn
        | LeadEventKind::Duplicate { .. }
        | LeadEventKind::Deferred
        | LeadEventKind::Set { .. } => Some(None),
        _ => None,
    })?
}

fn lead_state(state: LeadState) -> &'static str {
    match state {
        LeadState::Open => "open",
        LeadState::Withdrawn => "withdrawn",
        LeadState::Duplicate => "duplicate",
        LeadState::Deferred => "deferred",
        LeadState::Blocked => "blocked",
    }
}

/// The read-only plan for a lead, scoped like the response that suggests it.
/// `next` cannot tell a finding from a lead whose last answer was false
/// (§8.3); this read can. A current finding is handed to `report`, and a
/// verified one first to `retest FINDING --plan`. Both send nothing.
fn hand_off(context: &Context, lead: &LeadId, status: Status, response: &mut ResponseV1) {
    if status == Status::Verified {
        let finding = format!("finding:{}", lead.as_str());
        response.next.push(context.action(
            ActionEffect::None,
            [text("retest"), text(&finding), text("--plan")],
        ));
    }
    response
        .next
        .push(context.action(ActionEffect::None, [text("report")]));
}

fn plan_action(context: &Context, lead: &LeadId) -> scourge_core::wire::Action {
    context.action(
        ActionEffect::None,
        [text("verify"), text(lead.as_str()), text("--plan")],
    )
}

/// Leads on one page that the next step can plan without a status read.
const PLAN_SUGGESTIONS: usize = 3;

fn lead_json(lead: &LeadView) -> Value {
    // Lead text, policy and slots can contain arbitrary evidence and secrets.
    // No unstructured content enters this projection at any depth.
    let mut value = json!({
        "id": lead.id,
        "revision": lead.revision,
        "has_records": lead.has_records,
        "text_withheld": true,
    });
    // An objection and its withdrawal stay visible in every lead read.
    if lead.objections > 0 {
        value["objections"] = json!({
            "recorded": lead.objections,
            "withdrawals": lead.objection_withdrawals,
        });
    }
    value
}

fn list(
    context: &Context,
    scope: &Scope<'_>,
    args: ListArgs,
    operator: &std::collections::BTreeMap<
        scourge_core::template::SlotName,
        scourge_core::workspace::TrustedPrincipalSlot,
    >,
) -> StoreResult<ResponseV1> {
    let mut response = context.success("listed");
    let limit = args.limit + 1;
    let noun = args.noun.as_str();
    let mut items = match args.noun {
        Noun::Leads if args.status.is_none() => {
            let leads = scope.leads(limit, args.offset)?;
            // Suggest the read-only plan for leads with no linked records.
            // Leads with records are inspected with show instead.
            response.next.extend(
                leads
                    .iter()
                    .take(args.limit as usize)
                    .filter(|lead| !lead.has_records)
                    .take(PLAN_SUGGESTIONS)
                    .map(|lead| plan_action(context, &lead.id)),
            );
            if leads.is_empty() && args.offset == 0 {
                response.extensions.insert(
                    "lead_template".into(),
                    crate::entry::lead_template(context, operator),
                );
                response.next.push(Context::default().action(
                    ActionEffect::None,
                    [text("lead"), text("add"), text("--help")],
                ));
            }
            leads.iter().map(lead_json).collect::<Vec<_>>()
        }
        Noun::Runs => {
            let state = args
                .status
                .clone()
                .map(RunState::try_from)
                .transpose()
                .expect("run status was validated during parsing");
            let runs = scope.runs(state, limit, args.offset)?;
            let effects: serde_json::Map<_, _> = runs
                .iter()
                .take(args.limit as usize)
                .map(|item| (item.run.id.as_str().to_owned(), json!(item.effects)))
                .collect();
            response
                .extensions
                .insert("run_effects".into(), effects.into());
            // Disposed runs keep their unknown effects above; this names them.
            let disposed: serde_json::Map<_, _> = runs
                .iter()
                .take(args.limit as usize)
                .filter_map(|item| {
                    item.disposition.as_ref().map(|disposition| {
                        (
                            item.run.id.as_str().to_owned(),
                            crate::run::disposition_read(disposition),
                        )
                    })
                })
                .collect();
            if !disposed.is_empty() {
                response
                    .extensions
                    .insert("run_dispositions".into(), disposed.into());
            }
            runs.into_iter().map(|item| json!(item.run)).collect()
        }
        Noun::Findings => {
            finding_unavailable(&mut response);
            return Ok(response);
        }
        Noun::Leads => {
            unavailable(
                &mut response,
                "lead-status-unavailable",
                "Lead dispositions are unavailable for filtering.",
            );
            return Ok(response);
        }
    };
    let more = items.len() > args.limit as usize;
    items.truncate(args.limit as usize);
    response.extensions.insert(noun.into(), json!(items));
    let next_offset = more.then(|| args.offset.checked_add(args.limit)).flatten();
    response.extensions.insert(
        "page".into(),
        json!({
            "limit": args.limit,
            "offset": args.offset,
            "next_offset": next_offset,
        }),
    );
    if let Some(next_offset) = next_offset {
        let mut argv = vec![
            text("list"),
            text(noun),
            text("--limit"),
            text(&args.limit.to_string()),
            text("--offset"),
            text(&next_offset.to_string()),
        ];
        if let Some(status) = args.status {
            argv.extend([text("--status"), text(&status)]);
        }
        response.next.push(context.action(ActionEffect::None, argv));
    }
    Ok(response)
}

fn finding_unavailable(response: &mut ResponseV1) {
    unavailable(
        response,
        "finding-status-unavailable",
        "Finding status and applicability are unavailable without the record and oracle status source.",
    );
}

fn unavailable(response: &mut ResponseV1, kind: &'static str, message: &'static str) {
    response.result = Some(text("blocked"));
    if !response
        .blockers
        .contains(&ErrorCode::CapabilityUnavailable)
    {
        response.blockers.push(ErrorCode::CapabilityUnavailable);
    }
    response.advice.push(Advice {
        level: AdviceLevel::Warn,
        r#type: kind.parse().expect("valid advice type"),
        message: text(message),
    });
}

fn text(string: &str) -> WireText {
    string.parse().expect("valid response text")
}

/// Render only the whitelisted metadata the read dispatcher publishes. All
/// opaque text fields remain withheld for both human output formats.
pub(crate) fn write_objects(
    response: &ResponseV1,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<bool> {
    if !matches!(
        response.command.as_ref().map(WireText::as_str),
        Some("show" | "list")
    ) {
        return Ok(false);
    }
    let title = response.extensions.get("depth").and_then(Value::as_str) == Some("title");
    let full = response.extensions.get("depth").and_then(Value::as_str) == Some("full");
    for noun in ["lead", "record", "flow"] {
        if let Some(item) = response.extensions.get(noun) {
            if title {
                write_fields(&[item["id"].as_str().unwrap_or("-"), noun], format, stream)?;
            } else {
                write_object(noun, item, None, format, stream)?;
            }
            if full && noun == "record" {
                write_detail(
                    item["id"].as_str(),
                    "record digest",
                    item.get("record_digest"),
                    format,
                    stream,
                )?;
            }
            if noun == "record" && !title {
                if let Some(guide) = item.get("oracle_guide").and_then(Value::as_str) {
                    write_fields(
                        &[item["id"].as_str().unwrap_or("-"), "oracle guide", guide],
                        format,
                        stream,
                    )?;
                }
                for code in item
                    .get("reason_codes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    write_fields(
                        &[item["id"].as_str().unwrap_or("-"), "oracle reason", code],
                        format,
                        stream,
                    )?;
                }
                if let Some(misses) = item.get("known_misses").and_then(Value::as_array) {
                    for miss in misses.iter().filter_map(Value::as_str) {
                        write_fields(
                            &[item["id"].as_str().unwrap_or("-"), "known miss", miss],
                            format,
                            stream,
                        )?;
                    }
                }
            }
            if noun == "lead" {
                write_lead_status(item["id"].as_str(), response, format, stream)?;
            }
            if full
                && noun == "lead"
                && let Some(finding) = &response.finding
            {
                write_finding(
                    finding,
                    response.finding_caveats.as_ref(),
                    host_qualified(finding.custody),
                    format,
                    stream,
                )?;
            }
            if noun == "lead" {
                write_objections(item["id"].as_str(), response, format, stream)?;
            }
            return Ok(true);
        }
    }
    if full && let Some(finding) = &response.finding {
        write_finding(
            finding,
            response.finding_caveats.as_ref(),
            host_qualified(finding.custody),
            format,
            stream,
        )?;
        write_objections(Some(finding.id.as_str()), response, format, stream)?;
        return Ok(true);
    }
    if let Some(id) = response
        .extensions
        .get("finding_id")
        .and_then(Value::as_str)
    {
        write_fields(&[id, "finding"], format, stream)?;
        write_lead_status(Some(id), response, format, stream)?;
        write_objections(Some(id), response, format, stream)?;
        return Ok(true);
    }
    if let Some(run) = &response.run {
        let id = run.id.as_str();
        let run = json!(run);
        write_object(
            "run",
            &run,
            response.extensions.get("run_effects"),
            format,
            stream,
        )?;
        for code in response
            .extensions
            .get("oracle_reasons")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            write_fields(&[id, "oracle reason", code], format, stream)?;
        }
        if full {
            write_detail(
                Some(id),
                "experiment digest",
                response.extensions.get("experiment_digest"),
                format,
                stream,
            )?;
        }
        return Ok(true);
    }

    for (plural, noun) in [("leads", "lead"), ("runs", "run")] {
        if let Some(items) = response.extensions.get(plural).and_then(Value::as_array) {
            if items.is_empty() {
                write_fields(&[plural, "0"], format, stream)?;
                if let Some(argv) = response
                    .extensions
                    .get("lead_template")
                    .and_then(|template| template["argv"].as_array())
                {
                    // Drop the scope selectors; the placeholders stay literal.
                    let words = argv
                        .iter()
                        .filter_map(Value::as_str)
                        .skip_while(|word| *word != "lead")
                        .map(crate::shell_quote)
                        .collect::<Vec<_>>();
                    let line = format!("scourge {}", words.join(" "));
                    write_fields(&["template", &line], format, stream)?;
                    write_fields(
                        &["catalog", "scourge status --details setup"],
                        format,
                        stream,
                    )?;
                }
            }
            for item in items {
                let effects = response
                    .extensions
                    .get("run_effects")
                    .and_then(|map| map.get(item["id"].as_str().unwrap_or("-")));
                write_object(noun, item, effects, format, stream)?;
            }
            return Ok(true);
        }
    }

    Ok(false)
}

fn write_lead_status(
    id: Option<&str>,
    response: &ResponseV1,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    let (Some(id), Some(status)) = (id, response.extensions.get("lead_status")) else {
        return Ok(());
    };
    let last = format!(
        "last outcome {}",
        status["last_outcome"].as_str().unwrap_or("-")
    );
    write_fields(
        &[
            id,
            "not verified",
            status["state"].as_str().unwrap_or("-"),
            &last,
        ],
        format,
        stream,
    )
}

fn write_objections(
    id: Option<&str>,
    response: &ResponseV1,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    let (Some(id), Some(objections)) = (
        id,
        response
            .extensions
            .get("objections")
            .and_then(Value::as_array),
    ) else {
        return Ok(());
    };
    for objection in objections {
        let number = format!("objection {}", objection["number"]);
        let after = format!("after seq {}", objection["chain_sequence"]);
        let mut fields = vec![
            id,
            number.as_str(),
            objection["state"].as_str().unwrap_or("-"),
            after.as_str(),
        ];
        if let Some(record) = objection["resolved_by"].as_str() {
            fields.extend(["resolved by", record]);
        }
        fields.push("text withheld");
        write_fields(&fields, format, stream)?;
    }
    Ok(())
}

/// Whether this host holds a valid isolated-tier qualification record for
/// this executable (bn-3pfw). Read only when a finding claims isolated custody.
fn host_qualified(custody: Custody) -> bool {
    let state = crate::state_root(false).ok();
    let executable = std::env::current_exe().unwrap_or_default();
    qualified_in(state.as_deref(), &executable, custody)
}

fn qualified_in(state: Option<&Path>, executable: &Path, custody: Custody) -> bool {
    custody == Custody::Isolated
        && crate::qualification::host_status(state, executable, None).is_qualified()
}

/// The custody badge (plan §3.4): the tier, and the target isolation unless
/// the verifier used private accounts behind the worker boundary. A verified
/// finding leads with how it was verified. An isolated claim on a host without
/// a valid qualification record reads "(unqualified)".
pub(crate) fn custody_badge(
    status: FindingStatus,
    custody: Custody,
    isolation: TargetIsolation,
    qualified: bool,
    rounds: Option<(u64, u64)>,
) -> String {
    let mut badge = match custody {
        Custody::Shared => "shared custody",
        Custody::Isolated if qualified => "isolated custody",
        // INV-38: the tier is claimed only on a host whose boundary passed
        // the qualification probes (bn-3pfw).
        Custody::Isolated => "isolated custody (unqualified)",
    }
    .to_owned();
    if status == FindingStatus::Verified {
        // The intermittent profile never claims reliable exploitation (§5.3).
        let lead = match rounds {
            Some((k, n)) => format!("Verified intermittent behavior, {k} of {n} rounds · "),
            None => "Verified by controlled execution · ".to_owned(),
        };
        badge.insert_str(0, &lead);
    }
    if let Some(isolation) = match isolation {
        TargetIsolation::SeparatePrincipals => None,
        TargetIsolation::CleanInstance => Some("clean instance"),
        TargetIsolation::SeparatePrincipalsUnconfined => Some("separate principals unconfined"),
        TargetIsolation::SharedPrincipals => Some("shared principals"),
    } {
        badge.push_str(" · ");
        badge.push_str(isolation);
    }
    badge
}

/// The caveats a finding's badge carries: whether a true round read the
/// object after its owner did, and for an out-of-band finding whether the
/// worker could read the callback token from the instrument (shared custody:
/// docs/adr/out-of-band-observer.md §5). `None` when neither applies.
pub(crate) fn finding_caveats(
    finding: Option<&FindingSummary>,
    after_owner_read: Option<bool>,
) -> Option<FindingCaveats> {
    let token_readable_by_worker = finding
        .filter(|finding| {
            finding.oracle.as_str().starts_with(&format!(
                "{}.",
                scourge_core::verification::ssrf_callback::registry::ORACLE_ID
            ))
        })
        .map(|finding| finding.custody == scourge_core::wire::Custody::Shared);
    (after_owner_read.is_some() || token_readable_by_worker.is_some()).then_some(FindingCaveats {
        after_owner_read,
        token_readable_by_worker,
    })
}

fn write_finding(
    summary: &FindingSummary,
    caveats: Option<&FindingCaveats>,
    qualified: bool,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    let rounds = summary.true_rounds.zip(summary.declared_rounds);
    let badge = custody_badge(
        summary.status,
        summary.custody,
        summary.target_isolation,
        qualified,
        rounds,
    );
    let finding = json!(summary);
    let field = |name| finding[name].as_str().unwrap_or("-");
    let id = field("id");
    // An unavailable archived oracle can carry arbitrary wire text.
    let oracle = field("oracle").escape_default().to_string();
    write_fields(
        &[id, "finding", field("status"), field("applicability")],
        format,
        stream,
    )?;
    write_fields(&[id, "badge", badge.as_str()], format, stream)?;
    for (label, value) in [
        ("profile", field("profile")),
        ("oracle", oracle.as_str()),
        ("validation", field("validation")),
        ("exposure", field("exposure")),
        ("custody", field("custody")),
        ("target isolation", field("target_isolation")),
        ("enforcement", field("enforcement")),
        ("policy source", field("policy_source")),
        ("status record", field("status_record")),
        ("deciding record", field("deciding_record")),
    ] {
        write_fields(&[id, label, value], format, stream)?;
    }
    for (label, value) in [
        (
            "after owner read",
            caveats.and_then(|caveats| caveats.after_owner_read),
        ),
        (
            "token readable by worker",
            caveats.and_then(|caveats| caveats.token_readable_by_worker),
        ),
    ] {
        if let Some(value) = value {
            write_fields(
                &[id, label, if value { "true" } else { "false" }],
                format,
                stream,
            )?;
        }
    }
    Ok(())
}

fn write_detail(
    id: Option<&str>,
    label: &str,
    detail: Option<&Value>,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    if let (Some(id), Some(detail)) = (id, detail.and_then(Value::as_str)) {
        write_fields(&[id, label, detail], format, stream)?;
    }
    Ok(())
}

fn write_object(
    noun: &str,
    item: &Value,
    effects: Option<&Value>,
    format: Format,
    stream: &mut impl Write,
) -> io::Result<()> {
    let field = |name| item[name].as_str().unwrap_or("-");
    let mut fields = vec![field("id"), noun];
    let number;
    let flags;
    let effect;
    match noun {
        "lead" => {
            number = format!("rev {}", item["revision"]);
            fields.extend([number.as_str(), "text withheld"]);
            if item["has_records"].as_bool() == Some(true) {
                fields.push("records linked");
            }
            if let Some(objections) = item.get("objections") {
                flags = format!(
                    "objections={} withdrawals={}",
                    objections["recorded"], objections["withdrawals"]
                );
                fields.push(&flags);
            }
        }
        "run" => {
            flags = item["flags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",");
            effect = format!("effects={}", effects.and_then(Value::as_str).unwrap_or("-"));
            fields.extend([
                field("state"),
                field("oracle_result"),
                field("reproduction"),
                field("cleanup"),
                if flags.is_empty() { "-" } else { &flags },
                &effect,
            ]);
        }
        "record" => {
            number = format!("seq {}", item["sequence"]);
            fields.extend([number.as_str(), field("run_id"), field("lead_id")]);
        }
        "flow" => {
            number = format!("step {}", item["step_number"]);
            fields.extend([field("run_id"), number.as_str(), field("completeness")]);
        }
        _ => unreachable!("only known read projections are rendered"),
    }
    write_fields(&fields, format, stream)
}

fn write_fields(fields: &[&str], format: Format, stream: &mut impl Write) -> io::Result<()> {
    if format == Format::Pretty {
        writeln!(stream, "{}  │  {}", fields[0], fields[1..].join("  │  "))
    } else {
        writeln!(stream, "{}", fields.join("  "))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use scourge_core::verification::{coherent_read::SnapshotName, status};
    use scourge_core::{canonical::Sha256Digest, wire};

    /// bn-7bam: an unavailable dependency names its cause in the message, so a
    /// full disk or an exceeded deadline is not reported as an anonymous read
    /// failure.
    #[test]
    fn an_unavailable_evidence_dependency_names_its_cause() {
        let full = std::io::Error::from_raw_os_error(122);
        let cases = [
            (EvidenceError::Io(full.kind()), "quota exceeded"),
            (
                EvidenceError::BackendReported {
                    reported: "DISK_FULL".into(),
                },
                "DISK_FULL",
            ),
            (EvidenceError::StagingBusy, "remained locked"),
        ];
        for (error, expected) in cases {
            let failure = ReadFailure::from(ReadError::Evidence(error));
            assert_eq!(failure.code, ErrorCode::DependencyUnavailable);
            let response = finding_failure(&Context::for_command("show"), &failure);
            let message = response.error.expect("failure").message;
            assert!(
                message.as_str().contains("Cause:") && message.as_str().contains(expected),
                "{} must name {expected}",
                message.as_str()
            );
        }
    }

    /// A broken chain is never described as a transient condition: integrity
    /// failures carry no cause and keep their code.
    #[test]
    fn an_integrity_failure_carries_no_transient_cause() {
        for error in [
            EvidenceError::Integrity,
            EvidenceError::LineageUnverified,
            EvidenceError::ChangedSnapshot,
        ] {
            let failure = ReadFailure::from(ReadError::Evidence(error));
            assert_eq!(failure.code, ErrorCode::IntegrityFailure);
            assert!(failure.cause.is_none());
            let response = finding_failure(&Context::for_command("show"), &failure);
            assert!(!response.error.unwrap().message.as_str().contains("Cause:"));
        }
        let failure = ReadFailure::from(ErrorCode::IntegrityFailure);
        assert!(failure.cause.is_none());
    }

    /// F-40 and plan §3.4: the badge carries the tier and every target
    /// isolation weaker than private verifier accounts behind the boundary.
    #[test]
    fn badge_shows_custody_tier_and_target_isolation() {
        use FindingStatus::{NeedsReview, Verified};
        for (status, custody, isolation, expected) in [
            (
                Verified,
                Custody::Isolated,
                TargetIsolation::SeparatePrincipals,
                "Verified by controlled execution · isolated custody",
            ),
            (
                Verified,
                Custody::Isolated,
                TargetIsolation::SharedPrincipals,
                "Verified by controlled execution · isolated custody · shared principals",
            ),
            (
                Verified,
                Custody::Shared,
                TargetIsolation::SharedPrincipals,
                "Verified by controlled execution · shared custody · shared principals",
            ),
            (
                Verified,
                Custody::Shared,
                TargetIsolation::SeparatePrincipalsUnconfined,
                "Verified by controlled execution · shared custody · separate principals unconfined",
            ),
            (
                Verified,
                Custody::Isolated,
                TargetIsolation::CleanInstance,
                "Verified by controlled execution · isolated custody · clean instance",
            ),
            (
                NeedsReview,
                Custody::Shared,
                TargetIsolation::SharedPrincipals,
                "shared custody · shared principals",
            ),
        ] {
            assert_eq!(
                custody_badge(status, custody, isolation, true, None),
                expected
            );
        }

        // Without a qualification record the tier is not claimed.
        assert_eq!(
            custody_badge(
                Verified,
                Custody::Isolated,
                TargetIsolation::SeparatePrincipals,
                false,
                None
            ),
            "Verified by controlled execution · isolated custody (unqualified)"
        );
        assert_eq!(
            custody_badge(
                Verified,
                Custody::Shared,
                TargetIsolation::SharedPrincipals,
                false,
                None
            ),
            "Verified by controlled execution · shared custody · shared principals"
        );

        let finding: FindingSummary = serde_json::from_value(json!({
            "id": "L-1",
            "status": "verified",
            "applicability": "as_observed",
            "profile": "runtime-controlled.v1",
            "oracle": "web.private-object-read.v1",
            "validation": "deterministic",
            "exposure": "cross_principal",
            "custody": "isolated",
            "target_isolation": "shared_principals",
            "enforcement": "unenforced",
            "policy_source": "engagement",
            "status_record": "V-1",
            "deciding_record": "V-1",
        }))
        .unwrap();
        let mut rendered = Vec::new();
        write_finding(&finding, None, true, Format::Text, &mut rendered).unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        assert!(rendered.contains(
            "L-1  badge  Verified by controlled execution · isolated custody · shared principals\n"
        ));
        assert!(rendered.contains("L-1  target isolation  shared_principals\n"));
    }

    /// bn-3pfw: the badge's qualification comes from the host's record for
    /// this executable, and from nothing else.
    #[test]
    fn badge_qualification_is_read_from_the_host_record() {
        use crate::qualification::{self as q, Check, Measured, Record};
        let state = tempfile::tempdir().unwrap();
        let executable = state.path().join("scourge");
        std::fs::write(&executable, b"one build").unwrap();
        let isolated = |path: &Path| qualified_in(Some(state.path()), path, Custody::Isolated);
        assert!(!isolated(&executable), "no record");
        let measured = |passed: bool| Measured {
            now: q::now(),
            scourge: q::digest_file(&executable).unwrap(),
            boundary: "b".repeat(64),
            probe: "c".repeat(64),
            podman: "6.2.1".to_owned(),
            image: "image".to_owned(),
            image_id: "d".repeat(64),
            principals: q::PRINCIPALS.to_owned(),
            trials: q::TRIALS
                .iter()
                .map(|(id, _)| {
                    let result = if passed {
                        q::TrialResult::Refused
                    } else {
                        q::TrialResult::Succeeded
                    };
                    q::Trial::measured(id, result, "x").unwrap()
                })
                .collect(),
            checks: q::REQUIRED_CHECKS
                .iter()
                .map(|name| Check {
                    name: (*name).to_owned(),
                    passed,
                })
                .collect(),
        };
        q::write(state.path(), &Record::new(measured(false))).unwrap();
        assert!(!isolated(&executable), "failed record");
        // Every probe passing but one tamper trial succeeded, or missing.
        for drop_it in [false, true] {
            let mut tampered = measured(true);
            if drop_it {
                tampered.trials.pop();
            } else {
                tampered.trials[4].result = q::TrialResult::Succeeded;
            }
            q::write(state.path(), &Record::new(tampered)).unwrap();
            assert!(!isolated(&executable), "trial record, drop {drop_it}");
        }
        q::write(state.path(), &Record::new(measured(true))).unwrap();
        assert!(isolated(&executable));
        // Shared custody never reads the record.
        assert!(!qualified_in(
            Some(state.path()),
            &executable,
            Custody::Shared
        ));
        // Another build of scourge is not covered by the record.
        std::fs::write(&executable, b"another build").unwrap();
        assert!(!isolated(&executable), "changed executable");
        assert!(!qualified_in(None, &executable, Custody::Isolated));
    }

    #[test]
    fn an_intermittent_verified_badge_says_k_of_n_and_never_claims_reliability() {
        use FindingStatus::*;
        assert_eq!(
            custody_badge(
                Verified,
                Custody::Shared,
                TargetIsolation::SeparatePrincipals,
                true,
                Some((2, 10))
            ),
            "Verified intermittent behavior, 2 of 10 rounds · shared custody"
        );
        // Not verified: no verified lead, whatever the tally.
        assert_eq!(
            custody_badge(
                NeedsReview,
                Custody::Shared,
                TargetIsolation::SeparatePrincipals,
                true,
                Some((2, 10))
            ),
            "shared custody"
        );
    }

    /// bn-kcp6: an out-of-band finding names whether the worker could read
    /// its callback token (shared custody); no other finding carries it, and
    /// a finding with neither caveat carries none.
    #[test]
    fn an_out_of_band_finding_says_whether_the_worker_could_read_its_token() {
        let finding = |oracle: &str, custody: &str| -> FindingSummary {
            serde_json::from_value(json!({
                "id": "L-1",
                "status": "verified",
                "applicability": "as_observed",
                "profile": "runtime-controlled.v1",
                "oracle": oracle,
                "validation": "deterministic",
                "exposure": null,
                "custody": custody,
                "target_isolation": "separate_principals",
                "enforcement": "unenforced",
                "policy_source": "engagement",
                "status_record": "V-1",
                "deciding_record": "V-1",
            }))
            .unwrap()
        };
        let ssrf = |custody| finding("web.ssrf-callback.v1", custody);
        let caveats = finding_caveats(Some(&ssrf("shared")), None).unwrap();
        assert_eq!(caveats.token_readable_by_worker, Some(true));
        assert_eq!(caveats.after_owner_read, None);
        assert_eq!(
            json!(caveats),
            json!({"token_readable_by_worker": true}),
            "an absent caveat is left out"
        );
        assert_eq!(
            finding_caveats(Some(&ssrf("isolated")), None)
                .unwrap()
                .token_readable_by_worker,
            Some(false)
        );
        let read = finding("web.private-object-read.v1", "shared");
        assert_eq!(finding_caveats(Some(&read), None), None);
        assert_eq!(
            json!(finding_caveats(Some(&read), Some(false)).unwrap()),
            json!({"after_owner_read": false}),
            "a property finding's caveats keep their bytes"
        );

        let mut rendered = Vec::new();
        write_finding(
            &ssrf("shared"),
            Some(&caveats),
            false,
            Format::Text,
            &mut rendered,
        )
        .unwrap();
        let text = String::from_utf8(rendered).unwrap();
        assert!(text.contains("token readable by worker"), "{text}");
        assert!(!text.contains("after owner read"), "{text}");
    }

    #[test]
    fn full_finding_uses_frozen_json_and_human_fields() {
        let expected = json!({
            "id": "L-1",
            "status": "verified",
            "applicability": "unestablished",
            "profile": "runtime-controlled.v1",
            "oracle": "web.private-object-read.v1",
            "validation": "deterministic",
            "exposure": "cross_principal",
            "custody": "shared",
            "target_isolation": "separate_principals",
            "enforcement": "unenforced",
            "policy_source": "engagement",
            "status_record": "V-1",
            "deciding_record": "V-2",
        });
        let finding: FindingSummary = serde_json::from_value(expected.clone()).unwrap();
        let view = |freshness| CoherentRead {
            name: SnapshotName {
                coordination_revision: 11,
                chain: wire::Checkpoint {
                    engagement: "test".parse().unwrap(),
                    sequence: 2,
                    record_digest: Some(Sha256Digest::of(b"second record")),
                },
                evidence: json!({"sequence": 3}),
                registry_version: coherent_read::registry_version(),
            },
            freshness,
            computed: status::Computed {
                status: status::Status::Verified,
                applicability: status::Applicability::Unestablished,
                status_record: finding.status_record.clone(),
                deciding_record: finding.deciding_record.clone(),
                qualified: true,
            },
            standing_true: Vec::new(),
            events: Vec::new(),
            objections: Vec::new(),
            lead_revision: Some(5),
            records: Vec::new(),
            finding: Some(finding.clone()),
            after_owner_read: Some(true),
            status_record: None,
        };
        let mut response = Context::for_command("show").success("shown");
        response.extensions.insert("depth".into(), json!("full"));
        response.extensions.insert(
            "lead".into(),
            json!({"id": "L-1", "revision": 4, "has_records": true, "text_withheld": true}),
        );
        assert!(!attach_finding(&mut response, view(Freshness::Historical)));
        assert!(response.finding.is_none());
        assert!(response.finding_caveats.is_none());
        assert_eq!(response.extensions["lead"]["revision"], 4);
        assert!(attach_finding(&mut response, view(Freshness::Current)));
        assert_eq!(response.extensions["lead"]["revision"], 5);
        let envelope: ResponseV1 = wire::from_slice(&wire::to_vec(&response).unwrap()).unwrap();
        assert_eq!(json!(envelope)["finding"], expected);
        assert_eq!(json!(envelope)["finding_caveats"]["after_owner_read"], true);
        assert_eq!(envelope.effects, Effect::None);
        assert!(envelope.blockers.is_empty());

        let mut rendered = Vec::new();
        assert!(write_objects(&envelope, Format::Text, &mut rendered).unwrap());
        let badge = concat!(
            "L-1  finding  verified  unestablished\n",
            "L-1  badge  Verified by controlled execution · shared custody\n",
            "L-1  profile  runtime-controlled.v1\n",
            "L-1  oracle  web.private-object-read.v1\n",
            "L-1  validation  deterministic\n",
            "L-1  exposure  cross_principal\n",
            "L-1  custody  shared\n",
            "L-1  target isolation  separate_principals\n",
            "L-1  enforcement  unenforced\n",
            "L-1  policy source  engagement\n",
            "L-1  status record  V-1\n",
            "L-1  deciding record  V-2\n",
            "L-1  after owner read  true\n",
        );
        assert_eq!(
            String::from_utf8(rendered).unwrap(),
            format!("L-1  lead  rev 5  text withheld  records linked\n{badge}")
        );
        let mut finding_view = envelope;
        finding_view.extensions.remove("lead");
        finding_view
            .extensions
            .insert("finding_id".into(), json!("L-1"));
        let mut rendered = Vec::new();
        assert!(write_objects(&finding_view, Format::Pretty, &mut rendered).unwrap());
        assert_eq!(
            String::from_utf8(rendered).unwrap(),
            badge.replace("  ", "  │  ")
        );

        let mut stale = view(Freshness::Current);
        stale.computed.status = Status::NeedsReview;
        let archived_oracle = "archived\u{1b}[2J\nname.v\u{009b}1\u{202e}";
        let stale_finding = stale.finding.as_mut().unwrap();
        stale_finding.status = FindingStatus::NeedsReview;
        stale_finding.oracle = archived_oracle.parse().unwrap();
        stale.after_owner_read = None;
        assert!(attach_finding(&mut finding_view, stale));
        let wire = json!(finding_view);
        assert_eq!(wire["finding"]["status"], "needs_review");
        assert_eq!(wire["finding"]["oracle"], archived_oracle);
        assert_eq!(wire["finding"]["status_record"], "V-1");
        assert_eq!(wire["finding"]["deciding_record"], "V-2");
        assert!(wire["finding_caveats"].is_null());
        let escaped_badge = badge
            .replace("L-1  after owner read  true\n", "")
            .replacen("verified", "needs_review", 1)
            .replace("Verified by controlled execution · ", "")
            .replace(
                "web.private-object-read.v1",
                r"archived\u{1b}[2J\nname.v\u{9b}1\u{202e}",
            );
        for (format, expected) in [
            (Format::Pretty, escaped_badge.replace("  ", "  │  ")),
            (Format::Text, escaped_badge),
        ] {
            let mut rendered = Vec::new();
            assert!(write_objects(&finding_view, format, &mut rendered).unwrap());
            assert_eq!(String::from_utf8(rendered).unwrap(), expected);
        }

        // A disputed finding keeps its badge and records, and every
        // objection stays beside it, withdrawn or not, without its free text.
        let event = |kind, recorded_at: &str| scourge_core::domain::LeadEvent {
            lead_id: "L-1".parse().unwrap(),
            lead_revision: 5,
            kind,
            actor: "withheld-actor-text".parse().unwrap(),
            reason: "withheld-reason-text".parse().unwrap(),
            evidence: Vec::new(),
            recorded_at: recorded_at.parse().unwrap(),
        };
        let objection = || scourge_core::domain::LeadEventKind::Objection {
            chain_sequence: 2,
            chain_digest: Some(Sha256Digest::of(b"second record")),
        };
        let mut objected = view(Freshness::Current);
        objected.computed.status = Status::Disputed;
        objected.finding.as_mut().unwrap().status = FindingStatus::Disputed;
        objected.events = vec![
            event(objection(), "2026-11-25T07:00:00Z"),
            event(
                scourge_core::domain::LeadEventKind::ObjectionWithdrawn,
                "2026-11-25T08:00:00Z",
            ),
            event(objection(), "2026-11-25T09:00:00Z"),
        ];
        objected.objections = status::objections(&objected.events, None);
        let mut disputed = Context::for_command("show").success("shown");
        disputed.extensions.insert("depth".into(), json!("full"));
        disputed
            .extensions
            .insert("finding_id".into(), json!("L-1"));
        assert!(attach_finding(&mut disputed, objected));
        assert!(disputed.advice.is_empty() && disputed.blockers.is_empty());
        let wire = json!(disputed);
        assert_eq!(wire["finding"]["status"], "disputed");
        assert_eq!(wire["finding"]["status_record"], "V-1");
        assert_eq!(
            wire["objections"],
            json!([
                {"number": 1, "state": "withdrawn", "chain_sequence": 2, "lead_revision": 5,
                 "recorded_at": "2026-11-25T07:00:00Z", "resolved_by": null,
                 "withdrawn_at": "2026-11-25T08:00:00Z", "text_withheld": true},
                {"number": 2, "state": "unresolved", "chain_sequence": 2, "lead_revision": 5,
                 "recorded_at": "2026-11-25T09:00:00Z", "resolved_by": null,
                 "withdrawn_at": null, "text_withheld": true},
            ])
        );
        assert!(!wire.to_string().contains("withheld-"), "{wire}");
        let mut rendered = Vec::new();
        assert!(write_objects(&disputed, Format::Text, &mut rendered).unwrap());
        let rendered = String::from_utf8(rendered).unwrap();
        assert!(rendered.starts_with("L-1  finding  disputed  unestablished\n"));
        assert!(rendered.ends_with(concat!(
            "L-1  objection 1  withdrawn  after seq 2  text withheld\n",
            "L-1  objection 2  unresolved  after seq 2  text withheld\n",
        )));
        // A historical read withholds the badge but still shows objections.
        let mut historical = view(Freshness::Historical);
        historical.events = vec![event(objection(), "2026-11-25T07:00:00Z")];
        historical.objections = status::objections(&historical.events, None);
        let mut shown = Context::for_command("show").success("shown");
        assert!(!attach_finding(&mut shown, historical));
        assert_eq!(shown.extensions["objections"][0]["state"], "unresolved");

        // A completed verification with no finding is a normal lead state.
        let answered = |freshness| {
            let mut answered = view(freshness);
            answered.computed.status = Status::Lead {
                state: status::LeadState::Open,
                last: LastOutcome::False,
            };
            answered.finding = None;
            answered.after_owner_read = None;
            answered
        };
        let mut lead = Context::for_command("show").success("shown");
        lead.extensions.insert("depth".into(), json!("full"));
        lead.extensions.insert(
            "lead".into(),
            json!({"id": "L-1", "revision": 4, "has_records": true, "text_withheld": true}),
        );
        assert!(attach_finding(&mut lead, answered(Freshness::Current)));
        assert!(lead.blockers.is_empty() && lead.advice.is_empty());
        assert_eq!(lead.result.as_ref().unwrap().as_str(), "shown");
        assert!(lead.finding.is_none());
        assert_eq!(lead.extensions["lead"]["revision"], 5);
        assert_eq!(
            lead.extensions["lead_status"],
            json!({"status": "lead", "state": "open", "last_outcome": "false", "verified": false})
        );
        let mut rendered = Vec::new();
        assert!(write_objects(&lead, Format::Text, &mut rendered).unwrap());
        assert_eq!(
            String::from_utf8(rendered).unwrap(),
            "L-1  lead  rev 5  text withheld  records linked\nL-1  not verified  open  last outcome false\n"
        );
        let mut stale = Context::for_command("show").success("shown");
        assert!(!attach_finding(&mut stale, answered(Freshness::Historical)));
        assert!(!stale.extensions.contains_key("lead_status"));
    }

    #[test]
    fn false_or_invalid_oracle_is_a_lead_not_an_integrity_failure() {
        use status::{LastOutcome, LeadState};
        let lead = |last| Status::Lead {
            state: LeadState::Open,
            last,
        };
        for (last, published) in [
            (LastOutcome::False, OracleResult::False),
            (LastOutcome::Invalid, OracleResult::Invalid),
            (LastOutcome::Invalid, OracleResult::Error),
        ] {
            assert_eq!(badge_projection(None, &lead(last), published), Ok(None));
        }
        // The published record is missing from the read, or disagrees with it.
        for (last, published) in [
            (LastOutcome::None, OracleResult::False),
            (LastOutcome::None, OracleResult::Invalid),
            (LastOutcome::Invalid, OracleResult::False),
            (LastOutcome::False, OracleResult::Invalid),
            // A true record that did not qualify as a finding.
            (LastOutcome::Invalid, OracleResult::True),
        ] {
            assert_eq!(
                badge_projection(None, &lead(last), published),
                Err(ErrorCode::IntegrityFailure),
                "{last:?} {published:?}"
            );
        }
        assert_eq!(
            badge_projection(None, &Status::IntegrityFailure, OracleResult::False),
            Err(ErrorCode::IntegrityFailure)
        );
        // A qualified status with no projected badge is still withheld.
        assert_eq!(
            badge_projection(None, &Status::Verified, OracleResult::True),
            Err(ErrorCode::IntegrityFailure)
        );
    }
}
