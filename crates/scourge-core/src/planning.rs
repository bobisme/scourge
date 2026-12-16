//! Read-only verification planning from operator-owned runtime authority.

pub mod retest;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    domain::LeadRevision,
    engagement::{AccessAudience, ManifestRevision, RequiredAccounting, RequiredEnforcement},
    hallpass::Hallpass,
    ids::{EngagementId, WireText},
    json_input::MAX_SAFE_INTEGER,
    policy::{Access, Policy, PolicyContext, PolicyDecision},
    preflight::{RegisteredExecutionPlan, registered_execution_plan},
    teapot::{
        EnforcementStatus, Environment, ExecutableKind, MacroDryRun, PreviewPass, SampleFailure,
        Teapot,
        accounting::{AccountingRefusal, ledger_capacity, registered_capacity},
    },
    template::{
        Claim, ClaimClass, CompiledTemplate, EngagementPin, FrozenExperiment, MissingSlot,
        Resolution, ResolveError, SlotBinding, SlotName, SlotValue, Templates,
    },
    wire::{
        AbsolutePath, ActionEffect, Custody, ErrorCode, Exposure, SlotSource, TargetIsolation,
        VersionedId,
    },
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierRuntimeAuthority},
};

#[derive(Debug)]
pub struct BoundVerificationPlan {
    pub template: VersionedId,
    pub slots: BTreeMap<SlotName, PlannedSlot>,
    pub missing: Vec<MissingSlot>,
    pub effects: Vec<ActionEffect>,
    pub required_custody: Custody,
    pub required_enforcement: RequiredEnforcement,
    pub execution: Option<ExecutionPreview>,
    pub blockers: Vec<ErrorCode>,
    /// A passive instrument sample that could not be taken.
    pub sampling: Option<SamplingFailure>,
}

/// Which plan-time instrument sample failed, and its typed cause.
#[derive(Debug, PartialEq, Eq)]
pub struct SamplingFailure {
    pub stage: SamplingStage,
    pub failure: SampleFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SamplingStage {
    /// Engine identity, proxy status and the pinned pass. Live verify reads
    /// the same state in its preflight, so it cannot run either.
    Pass,
    /// Only the macro dry run. Live verify does not use it, so only the
    /// native budget is unknown.
    Budget,
}

impl SamplingStage {
    pub fn blocks_verify(self) -> bool {
        self == Self::Pass
    }
}

#[derive(Debug, Serialize)]
pub struct PlannedSlot {
    pub value: WireText,
    pub source: PlannedSlotSource,
    pub supplied_by: WireText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedSlotSource {
    Engagement,
    Lead,
    Preview,
}

#[derive(Debug)]
pub struct ExecutionPreview {
    pub registered: RegisteredExecutionPlan,
    pub custody: Custody,
    pub configured_sessions: BTreeMap<SlotName, ConfiguredSession>,
    /// Target account isolation requires observations beyond this passive plan.
    pub target_isolation: Option<TargetIsolation>,
    pub native_pass: Option<PreviewPass>,
    pub declared_readers: Option<AccessAudience>,
    /// The two exposures' statuses for a property claim; `None` for an
    /// outbound-fetch claim, which has no exposure.
    pub policy_ceiling: Option<PolicyCeiling>,
    /// An outbound-fetch claim's declared `fetchers`.
    pub declared_fetchers: Option<crate::engagement::FetchAudience>,
    /// The status a `true` outbound-fetch result takes under the fetch rule
    /// (`Policy::allows_fetch` through `PositiveStatus::of`).
    pub fetch_status: Option<PositiveStatus>,
    pub native_budget: Option<NativeBudget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfiguredSession {
    Exploration,
    Verifier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct NativeBudget {
    pub macro_requests: u64,
    /// Remaining units reported by the engine for the macro.
    pub units_left: Option<u64>,
    pub macro_within_ceiling: Option<bool>,
    /// Registered admission predicate using the engine macro and pass-ledger samples.
    pub compiled_requests_fit: Option<bool>,
}

/// Possible status for a future oracle result of true under the bound policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PositiveStatus {
    Refuted,
    Conditional,
    Verified,
}

impl PositiveStatus {
    /// The status a `true` result takes under a policy decision whose owner
    /// is not in question: allowed is refuted, no rule is conditional, and
    /// denied is verified.
    pub fn of(decision: PolicyDecision) -> Self {
        match decision {
            PolicyDecision::Allowed => Self::Refuted,
            PolicyDecision::NoRule => Self::Conditional,
            PolicyDecision::Denied => Self::Verified,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyCeiling {
    pub unauthenticated: PositiveStatus,
    pub cross_principal: PositiveStatus,
}

impl PolicyCeiling {
    pub fn highest(self) -> PositiveStatus {
        self.unauthenticated.max(self.cross_principal)
    }
}

impl ExecutionPreview {
    /// The highest status a `true` result of this plan can take.
    pub fn highest_status(&self) -> Option<PositiveStatus> {
        self.policy_ceiling
            .map(PolicyCeiling::highest)
            .or(self.fetch_status)
    }
}

/// Resolve one plan against a selected engagement, then sample the bound
/// instrument using only local metadata and a macro dry run. No runs or request
/// keys are declared, no session is checked, and no evidence is published.
pub fn bound_verification_plan(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    lead: &LeadRevision,
    preview_slots: &[SlotValue],
    round_count: u64,
) -> Result<BoundVerificationPlan, ErrorCode> {
    let (manifest, claim) = verification_claim(workspace, engagement, lead, preview_slots)?;
    let template = Templates::template(&claim.class).ok_or(ErrorCode::OracleUnavailable)?;
    let binding = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .map_err(runtime_error)?;
    let settings = manifest.settings();

    let mut plan = BoundVerificationPlan {
        template: template.versioned_id(),
        slots: BTreeMap::new(),
        missing: Vec::new(),
        effects: template.effect_profile(),
        required_custody: settings.required_custody,
        required_enforcement: settings.required_enforcement,
        execution: None,
        blockers: Vec::new(),
        sampling: None,
    };
    // An out-of-band class needs the operator's bound collector, answering
    // (bn-24uj). `oob status` sends no target traffic.
    let outbound = template.template.oracle.scope == crate::template::OracleScope::OutboundFetch;
    if outbound && crate::collector::bound_and_ready(binding).is_err() {
        plan.blockers.push(ErrorCode::CapabilityUnavailable);
    }
    let resolution = match Templates::resolve(&claim, &manifest) {
        Ok(resolution) => resolution,
        // The plan still states every effect the template needs, so an
        // operator can see which one the engagement withholds (plan §7.8).
        // Live verify refuses the same claim before declaring a run.
        Err(ResolveError::EffectNotAllowed { .. }) => {
            plan.blockers.push(ErrorCode::ScopeRefused);
            return Ok(plan);
        }
        Err(error) => return Err(error.code()),
    };
    match resolution {
        Resolution::Incomplete(form) => {
            plan.slots = describe_slots(form.resolved, preview_slots, binding);
            plan.missing = form.missing;
            plan.blockers.push(ErrorCode::SlotsIncomplete);
        }
        Resolution::Ready(experiment) => {
            let registered = match registered_execution_plan(&experiment, &manifest, round_count) {
                Ok(registered) => registered,
                // An engagement fetch route the bound registry does not
                // declare is the binding's `CAPABILITY_UNAVAILABLE`
                // (bn-24uj): the plan shows the slots and names no execution.
                Err(_) if outbound => {
                    plan.slots = describe_slots(experiment.slots, preview_slots, binding);
                    plan.blockers.push(ErrorCode::CapabilityUnavailable);
                    return Ok(plan);
                }
                Err(error) => return Err(error.code()),
            };
            // A property claim's ceiling reads its two exposures; an
            // outbound-fetch claim's reads the fetch rule (bn-ueo7).
            let (declared_readers, policy_ceiling, declared_fetchers, fetch_status) = if outbound {
                let fetch = experiment
                    .fetch
                    .as_ref()
                    .ok_or(ErrorCode::IntegrityFailure)?;
                (
                    None,
                    None,
                    manifest
                        .fetches()
                        .get(&fetch.label)
                        .and_then(|declared| declared.fetchers),
                    Some(PositiveStatus::of(Policy::allows_fetch(
                        &manifest,
                        &fetch.label,
                        true,
                    ))),
                )
            } else {
                let (readers, ceiling) = policy_ceiling(&manifest, &experiment)?;
                (readers, Some(ceiling), None, None)
            };
            // Runtime custody and target isolation are operator authority;
            // neither is inferred from executable identity or slot labels.
            let custody = binding.custody;
            let configured_sessions = experiment
                .principals
                .iter()
                .map(|(role, principal)| {
                    let source = if principal.verifier_session.is_some() {
                        ConfiguredSession::Verifier
                    } else {
                        ConfiguredSession::Exploration
                    };
                    (role.clone(), source)
                })
                .collect();
            let mut execution = ExecutionPreview {
                registered,
                custody,
                configured_sessions,
                target_isolation: Some(crate::preflight::run_target_isolation(
                    custody,
                    binding.target_isolation,
                    &experiment,
                )),
                native_pass: None,
                declared_readers,
                policy_ceiling,
                declared_fetchers,
                fetch_status,
                native_budget: None,
            };
            if settings.required_custody != custody {
                plan.blockers.push(ErrorCode::CapabilityUnavailable);
            }
            // No pinned instrument attributes units to a run, so an engagement
            // that demands exact per-run accounting cannot verify (plan 7.4).
            if settings.required_accounting == Some(RequiredAccounting::ExactPerRun) {
                plan.blockers.push(ErrorCode::AccountingUnestablished);
            }
            plan.sampling =
                observe_instrument(binding, &manifest, &mut execution, &mut plan.blockers);
            plan.slots = describe_slots(experiment.slots, preview_slots, binding);
            plan.execution = Some(execution);
        }
    }
    Ok(plan)
}

/// Resolve the exact manifest and claim used by both passive planning and live
/// admission. This opens no adapter and sends no target traffic.
pub fn verification_claim(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    lead: &LeadRevision,
    preview_slots: &[SlotValue],
) -> Result<(ManifestRevision, Claim), ErrorCode> {
    let class = lead
        .class
        .as_ref()
        .ok_or(ErrorCode::SlotsIncomplete)?
        .as_str()
        .parse::<ClaimClass>()
        .map_err(|_| ErrorCode::SchemaInvalid)?;
    let template = Templates::template(&class).ok_or(ErrorCode::OracleUnavailable)?;
    let lead_slots = caller_slots(template, lead, preview_slots)?;
    let property = lead
        .property
        .as_ref()
        .map(|value| value.as_str().parse().map_err(|_| ErrorCode::SchemaInvalid))
        .transpose()?;
    let fetch = lead
        .fetch
        .as_ref()
        .map(|value| value.as_str().parse().map_err(|_| ErrorCode::SchemaInvalid))
        .transpose()?;
    let binding = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .map_err(runtime_error)?;
    let manifest = ManifestRevision::from_canonical_bytes(
        &binding.manifest.canonical_bytes,
        &binding.manifest.digest,
    )
    .map_err(|_| ErrorCode::IntegrityFailure)?
    .with_operator_registry(binding.registry.as_ref());
    let claim = Claim {
        fetch,
        class,
        engagement: EngagementPin {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
        },
        lead: lead.lead_id.clone(),
        property,
        lead_slots,
        overrides: binding
            .principal_slots
            .iter()
            // Only the slots this class's template declares: the operator's
            // `owner` means nothing to an outbound-fetch claim (bn-1p7v).
            .filter(|(name, _)| template.template.slots.contains_key(*name))
            .map(|(name, slot)| SlotValue {
                name: name.clone(),
                value: slot.principal.as_str().parse().expect("validated label"),
            })
            .collect(),
    };

    Ok((manifest, claim))
}

fn runtime_error(error: RuntimeAuthorityError) -> ErrorCode {
    match error {
        RuntimeAuthorityError::Missing => ErrorCode::CapabilityUnavailable,
        RuntimeAuthorityError::Conflict => ErrorCode::IntegrityFailure,
    }
}

fn caller_slots(
    template: &CompiledTemplate,
    lead: &LeadRevision,
    preview_slots: &[SlotValue],
) -> Result<Vec<SlotValue>, ErrorCode> {
    let names = lead
        .slots
        .keys()
        .map(|name| name.as_str().parse::<SlotName>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorCode::SlotConflict)?;
    for name in names
        .iter()
        .chain(preview_slots.iter().map(|slot| &slot.name))
    {
        Templates::check_lead_slot(template, name).map_err(|error| error.code())?;
    }
    let mut seen = BTreeSet::new();
    if names
        .iter()
        .chain(preview_slots.iter().map(|slot| &slot.name))
        .any(|name| !seen.insert(name))
    {
        return Err(ErrorCode::InputAmbiguous);
    }
    let mut slots = Vec::with_capacity(names.len() + preview_slots.len());
    for (name, value) in names.into_iter().zip(lead.slots.values()) {
        let value = value
            .as_str()
            .ok_or(ErrorCode::SlotConflict)?
            .parse()
            .map_err(|_| ErrorCode::SlotConflict)?;
        slots.push(SlotValue { name, value });
    }
    // Both caller channels use the resolver's untrusted supplier. Preview
    // provenance is retained only in the plan projection.
    slots.extend_from_slice(preview_slots);
    Ok(slots)
}

fn describe_slots(
    slots: BTreeMap<SlotName, SlotBinding>,
    preview_slots: &[SlotValue],
    binding: &VerifierRuntimeAuthority,
) -> BTreeMap<SlotName, PlannedSlot> {
    slots
        .into_iter()
        .map(|(name, slot)| {
            let (source, supplied_by) = match slot.source {
                SlotSource::Lead if preview_slots.iter().any(|preview| preview.name == name) => (
                    PlannedSlotSource::Preview,
                    "caller".parse().expect("static provenance"),
                ),
                SlotSource::Lead => (PlannedSlotSource::Lead, slot.supplied_by),
                _ => (
                    PlannedSlotSource::Engagement,
                    binding
                        .principal_slots
                        .get(&name)
                        .map_or(slot.supplied_by, |value| value.provenance.clone()),
                ),
            };
            (
                name,
                PlannedSlot {
                    value: slot.value,
                    source,
                    supplied_by,
                },
            )
        })
        .collect()
}

fn policy_ceiling(
    manifest: &ManifestRevision,
    experiment: &FrozenExperiment,
) -> Result<(Option<AccessAudience>, PolicyCeiling), ErrorCode> {
    let invalid = ErrorCode::IntegrityFailure;
    let access = Access::for_claim_class(experiment.template.id.as_str());
    let property = experiment.property.as_ref().ok_or(invalid)?;
    let owner = "owner".parse::<SlotName>().expect("registered role");
    let other = "other".parse::<SlotName>().expect("registered role");
    let owner_from_lead = experiment.slots.get(&owner).ok_or(invalid)?.source == SlotSource::Lead;
    let owner = &experiment.principals.get(&owner).ok_or(invalid)?.principal;
    let other = &experiment.principals.get(&other).ok_or(invalid)?.principal;
    let policy = |exposure, actor| match Policy::allows_engagement(
        exposure,
        PolicyContext {
            manifest,
            property: &property.label,
            resource: &property.resource,
            target_version: manifest.target_version(),
            access,
            owner,
            actor,
        },
    ) {
        PolicyDecision::Allowed => PositiveStatus::Refuted,
        PolicyDecision::NoRule => PositiveStatus::Conditional,
        PolicyDecision::Denied if owner_from_lead => PositiveStatus::Conditional,
        PolicyDecision::Denied => PositiveStatus::Verified,
    };
    Ok((
        manifest
            .properties()
            .get(&property.label)
            .and_then(|property| match access {
                Access::Read => property.readers,
                Access::Write => property.writers,
            }),
        PolicyCeiling {
            unauthenticated: policy(Exposure::Unauthenticated, None),
            cross_principal: policy(Exposure::CrossPrincipal, Some(other)),
        },
    ))
}

fn observe_instrument(
    binding: &VerifierRuntimeAuthority,
    manifest: &ManifestRevision,
    execution: &mut ExecutionPreview,
    blockers: &mut Vec<ErrorCode>,
) -> Option<SamplingFailure> {
    let egress = manifest.settings().required_enforcement == RequiredEnforcement::Egress;
    match sample_instrument(binding, manifest, &execution.registered) {
        Ok((pass, native)) => {
            if egress && pass.enforcement != EnforcementStatus::EgressEnforced {
                blockers.push(ErrorCode::EnforcementUnavailable);
            }
            let sampling = match native {
                Ok(native) => {
                    let (budget, blocker) = native_budget(&execution.registered, native, &pass);
                    execution.native_budget = Some(budget);
                    blockers.extend(blocker);
                    None
                }
                // The budget stays unknown. Live admission does not use the
                // dry run, so this alone does not block verification.
                Err(failure) => Some(SamplingFailure {
                    stage: SamplingStage::Budget,
                    failure,
                }),
            };
            // Admission's pass-wide check: Teapot's counters are one engine's
            // view, so the Hallpass ledger, which sees every spender of the
            // pass, decides whether the run fits (plan 7.4, F-44).
            if let Some(blocker) = ledger_blocker(binding, &execution.registered) {
                if blocker == ErrorCode::BudgetRefused
                    && let Some(budget) = execution.native_budget.as_mut()
                {
                    budget.compiled_requests_fit = Some(false);
                }
                if !blockers.contains(&blocker) {
                    blockers.push(blocker);
                }
            }
            execution.native_pass = Some(pass);
            sampling
        }
        Err(failure) => {
            blockers.push(failure.code);
            // Unsampled enforcement blocks only a plan that requires it.
            if egress {
                blockers.push(ErrorCode::EnforcementUnavailable);
            }
            Some(SamplingFailure {
                stage: SamplingStage::Pass,
                failure,
            })
        }
    }
}

/// The same ledger decision live admission makes: a run the pass-wide ledger
/// cannot cover is `BUDGET_REFUSED`, and an unreadable ledger leaves the
/// accounting unestablished. No Hallpass bound means no ledger to consult.
fn ledger_blocker(
    binding: &VerifierRuntimeAuthority,
    registered: &RegisteredExecutionPlan,
) -> Option<ErrorCode> {
    let hallpass = Hallpass::from_runtime(binding)?;
    let decision = hallpass
        .requests_remaining(&binding.pass.path)
        .map_err(|_| AccountingRefusal::PassUnavailable)
        .and_then(|remaining| ledger_capacity(registered.required_requests, remaining));
    decision.err().map(AccountingRefusal::code)
}

fn sample_instrument(
    binding: &VerifierRuntimeAuthority,
    manifest: &ManifestRevision,
    registered: &RegisteredExecutionPlan,
) -> Result<(PreviewPass, Result<MacroDryRun, SampleFailure>), SampleFailure> {
    use std::path::Path;
    let path = |value: &Path| -> Result<AbsolutePath, SampleFailure> {
        value
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or(SampleFailure {
                code: ErrorCode::IntegrityFailure,
                diagnostic: None,
            })
    };
    let project = &binding.teapot;
    let teapot = Teapot::new(
        path(&project.executable)?,
        if project.wrapper {
            ExecutableKind::Wrapper
        } else {
            ExecutableKind::Native
        },
        path(&project.project)?,
        Environment {
            home: path(&project.home)?,
            config_home: project.config_home.as_deref().map(path).transpose()?,
            data_home: project.data_home.as_deref().map(path).transpose()?,
            state_home: project.state_home.as_deref().map(path).transpose()?,
            cache_home: project.cache_home.as_deref().map(path).transpose()?,
            runtime_dir: project.runtime_dir.as_deref().map(path).transpose()?,
        },
        binding.engine.clone(),
    );
    let pass_file = path(&binding.pass.path)?;
    let sample = || teapot.preview_pass(&pass_file, manifest.pass_digest());
    let pass = sample()?;
    let budget = teapot
        .dry_run_macro_with_units(&registered.macro_name, &registered.macro_session)
        .map(|observation| observation.value)
        .map_err(SampleFailure::from);
    if budget.is_ok() {
        // Use the latest ledger sample if the same pinned pass and engine
        // surround the dry run. Another consumer can spend units meanwhile.
        let after = sample()?;
        if after.id != pass.id || after.enforcement != pass.enforcement {
            return Err(SampleFailure::accounting());
        }
        return Ok((after, budget));
    }
    Ok((pass, budget))
}

fn native_budget(
    plan: &RegisteredExecutionPlan,
    native: MacroDryRun,
    pass: &PreviewPass,
) -> (NativeBudget, Option<ErrorCode>) {
    let decision = if native
        .units_left
        .is_some_and(|units| units > MAX_SAFE_INTEGER)
    {
        Err(AccountingRefusal::CountOutOfRange)
    } else {
        registered_capacity(
            plan.required_requests,
            plan.expected_macro_requests,
            native.dry_run.request_count,
            native.dry_run.within_ceiling,
            pass.requests_spent,
            pass.requests_left,
        )
    };
    let compiled_requests_fit = match decision {
        Ok(()) => Some(true),
        Err(AccountingRefusal::CeilingExceeded) => Some(false),
        Err(_) => None,
    };
    (
        NativeBudget {
            macro_requests: native.dry_run.request_count,
            units_left: native.units_left,
            macro_within_ceiling: native.dry_run.within_ceiling,
            compiled_requests_fit,
        },
        decision.err().map(AccountingRefusal::code),
    )
}

#[cfg(test)]
mod tests;
