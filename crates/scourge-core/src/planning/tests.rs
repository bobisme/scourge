#[cfg(target_os = "linux")]
use std::{fs, path::Path};

#[cfg(target_os = "linux")]
use serde_json::Value;
use serde_json::json;

use crate::{
    domain::LeadOrigin,
    workspace::{
        TrustedPrincipalSlot,
        runtime_authority_tests::{DECLARATION, runtime_for, workspace_for},
    },
};

use super::*;

fn lead() -> LeadRevision {
    LeadRevision {
        fetch: None,
        lead_id: "L-planning".parse().unwrap(),
        revision: 1,
        text: "read policy preview".parse().unwrap(),
        class: Some("web-authz/private-object-read".parse().unwrap()),
        property: Some("orders".parse().unwrap()),
        slots: BTreeMap::new(),
        proposed_policy: Some(json!({"readers": "owner"})),
        origin: LeadOrigin::Local,
        source_ref: None,
        endpoint: None,
        flow_ids: Vec::new(),
        producer_confidence: None,
    }
}

fn slot(name: &str, value: &str) -> SlotValue {
    SlotValue {
        name: name.parse().unwrap(),
        value: value.parse().unwrap(),
    }
}

fn operator_owner(binding: &mut VerifierRuntimeAuthority) {
    binding.principal_slots.insert(
        "owner".parse().unwrap(),
        TrustedPrincipalSlot {
            principal: "alice".parse().unwrap(),
            provenance: "test operator".parse().unwrap(),
        },
    );
}

fn project(
    workspace: &BoundWorkspace,
    lead: &LeadRevision,
    preview: &[SlotValue],
) -> Result<BoundVerificationPlan, ErrorCode> {
    bound_verification_plan(workspace, &"one".parse().unwrap(), lead, preview, 2)
}

#[test]
fn unsupported_and_fixed_slots_are_refused_before_authority_lookup() {
    let mut workspace = workspace_for(runtime_for(DECLARATION), DECLARATION);
    workspace.authority.verifier_runtime.clear();
    let mut input = lead();
    // `read` is a lead-suppliable selector since template v2 (bn-b9xy);
    // `plant` stays a property slot the declared property fixes.
    let property_override = [slot("plant", "operation.other.create")];
    input.class = Some("web-authz/collection-disclosure".parse().unwrap());
    assert_eq!(
        project(&workspace, &input, &property_override).unwrap_err(),
        ErrorCode::OracleUnavailable
    );
    input.class = lead().class;
    assert_eq!(
        project(&workspace, &input, &property_override).unwrap_err(),
        ErrorCode::SlotConflict
    );
    input
        .slots
        .insert("plant".parse().unwrap(), json!("operation.orders.create"));
    assert_eq!(
        project(&workspace, &input, &[]).unwrap_err(),
        ErrorCode::SlotConflict
    );
}

#[test]
fn a_state_change_plan_names_mutate_and_binds_its_own_round() {
    let mut input = lead();
    input.class = Some("web-authz/state-change".parse().unwrap());
    input.slots.insert("owner".parse().unwrap(), json!("alice"));
    input.slots.insert("other".parse().unwrap(), json!("bob"));

    // Withheld: every effect is still shown, and SCOPE_REFUSED blocks it.
    let workspace = workspace_for(runtime_for(DECLARATION), DECLARATION);
    let refused = project(&workspace, &input, &[]).unwrap();
    assert_eq!(
        refused.effects,
        [
            ActionEffect::Plant,
            ActionEffect::Observe,
            ActionEffect::Mutate
        ]
    );
    assert_eq!(refused.blockers, [ErrorCode::ScopeRefused]);
    assert!(refused.execution.is_none());

    // Allowed: the plan binds the frozen state-change round, with the other
    // principal's write at W1 and the anonymous write at W3.
    let declaration = std::str::from_utf8(DECLARATION)
        .unwrap()
        .replace(
            r#"allow_effects = ["observe", "plant"]"#,
            r#"allow_effects = ["observe", "plant", "mutate"]"#,
        )
        .into_bytes();
    let workspace = workspace_for(runtime_for(&declaration), &declaration);
    let planned = project(&workspace, &input, &[]).unwrap();
    assert!(!planned.blockers.contains(&ErrorCode::ScopeRefused));
    let registered = planned.execution.unwrap().registered;
    let dispatches = registered
        .dispatches
        .iter()
        .map(|dispatch| (dispatch.flow, dispatch.principal))
        .collect::<Vec<_>>();
    use crate::preflight::PlannedPrincipal::{Anonymous, Other, Owner};
    assert_eq!(
        dispatches,
        [
            ("I1", Owner),
            ("I2", Other),
            ("P", Owner),
            ("W2", Owner),
            ("R2", Owner),
            ("W1", Other),
            ("R1", Owner),
            ("W3", Anonymous),
            ("R3", Owner),
            ("I3", Owner),
            ("I4", Other),
            ("C", Owner),
        ]
    );
    // The cleanup lists its one confirming read, sent only if the removal is
    // answered with a 2xx other than 204 (bn-3e9a).
    assert!(
        registered
            .dispatches
            .iter()
            .all(|dispatch| dispatch.confirm_reads == u64::from(dispatch.flow == "C"))
    );
    // Eleven authenticated dispatches and the confirming read at three
    // requests each (request, login, retry) and one anonymous write.
    assert_eq!(registered.requests_per_round, 37);
}

#[test]
fn operator_slots_survive_incomplete_forms_and_conflict_with_hypotheses() {
    let mut binding = runtime_for(DECLARATION);
    operator_owner(&mut binding);
    let workspace = workspace_for(binding, DECLARATION);
    let mut input = lead();
    let plan = project(&workspace, &input, &[]).unwrap();
    assert_eq!(plan.blockers, [ErrorCode::SlotsIncomplete]);
    assert!(plan.execution.is_none());
    assert_eq!(plan.missing.len(), 1);
    assert_eq!(plan.missing[0].name.as_str(), "other");
    let owner = &plan.slots[&"owner".parse().unwrap()];
    assert_eq!(owner.source, PlannedSlotSource::Engagement);
    assert_eq!(owner.supplied_by.as_str(), "test operator");
    assert_eq!(
        project(&workspace, &input, &[slot("owner", "alice")]).unwrap_err(),
        ErrorCode::InputAmbiguous
    );
    input.slots.insert("owner".parse().unwrap(), json!("bob"));
    assert_eq!(
        project(&workspace, &input, &[]).unwrap_err(),
        ErrorCode::InputAmbiguous
    );
    input.slots.clear();
    input.slots.insert("other".parse().unwrap(), json!("bob"));
    assert_eq!(
        project(&workspace, &input, &[slot("other", "bob")]).unwrap_err(),
        ErrorCode::InputAmbiguous
    );
    assert_eq!(
        project(&workspace, &lead(), &[slot("other", "alice")]).unwrap_err(),
        ErrorCode::InputAmbiguous
    );
}

#[test]
fn only_pinned_policy_and_owner_provenance_can_raise_the_ceiling() {
    let mut input = lead();
    input.slots.insert("owner".parse().unwrap(), json!("alice"));
    input.slots.insert("other".parse().unwrap(), json!("bob"));
    let workspace = workspace_for(runtime_for(DECLARATION), DECLARATION);
    let projected = project(&workspace, &input, &[]).unwrap();
    assert_eq!(
        projected.slots[&"owner".parse().unwrap()].source,
        PlannedSlotSource::Lead
    );
    let execution = projected.execution.unwrap();
    assert_eq!(
        execution.policy_ceiling.unwrap().highest(),
        PositiveStatus::Conditional
    );
    assert_eq!(execution.native_pass, None);
    // No instrument is installed. An unsampled pass is a dependency failure.
    assert_eq!(projected.blockers, [ErrorCode::DependencyUnavailable]);

    let declaration = std::str::from_utf8(DECLARATION).unwrap();
    input.slots.remove(&"owner".parse().unwrap());
    for (text, unauthenticated, cross_principal) in [
        ("", PositiveStatus::Conditional, PositiveStatus::Conditional),
        (
            "readers = \"public\"\n",
            PositiveStatus::Refuted,
            PositiveStatus::Refuted,
        ),
        (
            "readers = \"authenticated\"\n",
            PositiveStatus::Verified,
            PositiveStatus::Refuted,
        ),
        (
            "readers = \"owner\"\n",
            PositiveStatus::Verified,
            PositiveStatus::Verified,
        ),
    ] {
        let declaration = declaration.replacen("readers = \"owner\"\n", text, 1);
        let mut binding = runtime_for(declaration.as_bytes());
        operator_owner(&mut binding);
        let workspace = workspace_for(binding, declaration.as_bytes());
        let plan = project(&workspace, &input, &[]).unwrap();
        assert_eq!(
            plan.execution.unwrap().policy_ceiling,
            Some(PolicyCeiling {
                unauthenticated,
                cross_principal
            })
        );
    }

    input.slots.remove(&"other".parse().unwrap());
    let plan = project(
        &workspace,
        &input,
        &[slot("owner", "alice"), slot("other", "bob")],
    )
    .unwrap();
    assert_eq!(
        plan.slots[&"owner".parse().unwrap()].source,
        PlannedSlotSource::Preview
    );
    assert_eq!(
        plan.execution.unwrap().policy_ceiling.unwrap().highest(),
        PositiveStatus::Conditional
    );
}

#[test]
fn a_state_change_plan_takes_its_ceiling_from_writers_not_readers() {
    let mut input = lead();
    input.class = Some("web-authz/state-change".parse().unwrap());
    input.slots.insert("other".parse().unwrap(), json!("bob"));
    let base = std::str::from_utf8(DECLARATION).unwrap().replace(
        r#"allow_effects = ["observe", "plant"]"#,
        r#"allow_effects = ["observe", "plant", "mutate"]"#,
    );
    for (readers, writers, audience, cross_principal) in [
        (
            "authenticated",
            "owner",
            AccessAudience::Owner,
            PositiveStatus::Verified,
        ),
        (
            "owner",
            "authenticated",
            AccessAudience::Authenticated,
            PositiveStatus::Refuted,
        ),
    ] {
        let declaration = base.replacen(
            "readers = \"owner\"\nwriters = \"owner\"\n",
            &format!("readers = \"{readers}\"\nwriters = \"{writers}\"\n"),
            1,
        );
        let mut binding = runtime_for(declaration.as_bytes());
        operator_owner(&mut binding);
        let workspace = workspace_for(binding, declaration.as_bytes());
        let execution = project(&workspace, &input, &[]).unwrap().execution.unwrap();
        assert_eq!(
            execution.policy_ceiling.unwrap().cross_principal,
            cross_principal
        );
        // The declared audience shown is the one that governs the claim.
        assert_eq!(
            execution.declared_readers,
            Some(audience),
            "{readers}/{writers}"
        );
    }
}

/// The status read judges a recorded state-change run under the same access
/// as the plan: writers, not readers.
#[test]
fn status_policy_for_a_state_change_run_reads_writers_not_readers() {
    use crate::{
        template::{Resolution, Templates},
        verification::status::policy_allows,
        wire::Exposure,
    };
    let base = std::str::from_utf8(DECLARATION).unwrap().replace(
        r#"allow_effects = ["observe", "plant"]"#,
        r#"allow_effects = ["observe", "plant", "mutate"]"#,
    );
    for (class, readers, writers, allowed) in [
        (
            "web-authz/state-change",
            "authenticated",
            "owner",
            Some(false),
        ),
        (
            "web-authz/state-change",
            "owner",
            "authenticated",
            Some(true),
        ),
        (
            "web-authz/private-object-read",
            "authenticated",
            "owner",
            Some(true),
        ),
        (
            "web-authz/private-object-read",
            "owner",
            "authenticated",
            Some(false),
        ),
    ] {
        let declaration = base.replacen(
            "readers = \"owner\"\nwriters = \"owner\"\n",
            &format!("readers = \"{readers}\"\nwriters = \"{writers}\"\n"),
            1,
        );
        let mut binding = runtime_for(declaration.as_bytes());
        operator_owner(&mut binding);
        let workspace = workspace_for(binding, declaration.as_bytes());
        let mut input = lead();
        input.class = Some(class.parse().unwrap());
        input.slots.insert("other".parse().unwrap(), json!("bob"));
        let (manifest, claim) =
            verification_claim(&workspace, &"one".parse().unwrap(), &input, &[]).unwrap();
        let Ok(Resolution::Ready(experiment)) = Templates::resolve(&claim, &manifest) else {
            panic!("the claim resolves");
        };
        assert_eq!(
            policy_allows(&manifest, &experiment, Exposure::CrossPrincipal),
            allowed,
            "{class} {readers}/{writers}"
        );
    }
}

/// F-40: the plan shows the target isolation the run will record. Without a
/// verifier session the verifier logs in with the worker's accounts, and the
/// binding's `separate_principals_unconfined` does not carry over.
#[test]
fn plan_without_verifier_sessions_shows_shared_principals() {
    let mut input = lead();
    input.slots.insert("owner".parse().unwrap(), json!("alice"));
    input.slots.insert("other".parse().unwrap(), json!("bob"));
    let separate = workspace_for(runtime_for(DECLARATION), DECLARATION);
    let execution = project(&separate, &input, &[]).unwrap().execution.unwrap();
    assert_eq!(
        execution.target_isolation,
        Some(TargetIsolation::SeparatePrincipalsUnconfined)
    );

    let shared = std::str::from_utf8(DECLARATION)
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with("verifier_session"))
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    let workspace = workspace_for(runtime_for(shared.as_bytes()), shared.as_bytes());
    let execution = project(&workspace, &input, &[]).unwrap().execution.unwrap();
    assert!(
        execution
            .configured_sessions
            .values()
            .all(|source| *source == ConfiguredSession::Exploration)
    );
    assert_eq!(
        execution.target_isolation,
        Some(TargetIsolation::SharedPrincipals)
    );
}

/// An engagement that demands exact per-run accounting cannot verify while no
/// instrument attributes units to a run (plan 7.4, F-44): the plan names
/// ACCOUNTING_UNESTABLISHED, and an engagement that does not demand it does not.
#[test]
fn exact_per_run_accounting_blocks_the_plan_with_its_reason() {
    let mut input = lead();
    input.slots.insert("owner".parse().unwrap(), json!("alice"));
    input.slots.insert("other".parse().unwrap(), json!("bob"));
    let plain = workspace_for(runtime_for(DECLARATION), DECLARATION);
    assert!(
        !project(&plain, &input, &[])
            .unwrap()
            .blockers
            .contains(&ErrorCode::AccountingUnestablished)
    );

    let exact = std::str::from_utf8(DECLARATION).unwrap().replace(
        "required_enforcement = \"none\"",
        "required_enforcement = \"none\"\nrequired_accounting = \"exact_per_run\"",
    );
    assert!(exact.contains("exact_per_run"));
    let workspace = workspace_for(runtime_for(exact.as_bytes()), exact.as_bytes());
    assert!(
        project(&workspace, &input, &[])
            .unwrap()
            .blockers
            .contains(&ErrorCode::AccountingUnestablished)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn bound_plan_reports_native_and_compiled_budgets_from_passive_argv() {
    let root = tempfile::tempdir().unwrap();
    let declaration = std::str::from_utf8(DECLARATION)
        .unwrap()
        .replace(
            "required_custody = \"shared\"",
            "required_custody = \"isolated\"",
        )
        .replace(
            "required_enforcement = \"none\"",
            "required_enforcement = \"egress\"",
        );
    let declaration = declaration.as_bytes();
    let mut binding = runtime_for(declaration);
    operator_owner(&mut binding);
    install_passive_fixture(root.path(), &mut binding);
    let workspace = workspace_for(binding, declaration);
    let projected = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert_eq!(projected.required_custody, Custody::Isolated);
    assert_eq!(projected.required_enforcement, RequiredEnforcement::Egress);
    assert_eq!(
        projected.slots[&"other".parse().unwrap()].source,
        PlannedSlotSource::Preview
    );
    let execution = projected.execution.unwrap();
    assert_eq!(execution.custody, Custody::Shared);
    assert_eq!(
        execution.configured_sessions,
        [
            ("owner".parse().unwrap(), ConfiguredSession::Verifier),
            ("other".parse().unwrap(), ConfiguredSession::Verifier),
        ]
        .into()
    );
    let dispatches = &execution.registered.dispatches;
    assert!(
        dispatches
            .iter()
            .any(|item| item.session.as_str() == "alice_verify")
    );
    assert!(
        dispatches
            .iter()
            .any(|item| item.session.as_str() == "bob_verify")
    );
    assert_eq!(
        execution.target_isolation,
        Some(TargetIsolation::SeparatePrincipalsUnconfined)
    );
    assert_eq!(dispatches.len(), 12);
    assert_eq!(dispatches.iter().map(|item| item.actions).sum::<u64>(), 13);
    assert_eq!(
        dispatches
            .iter()
            .find(|item| item.flow == "C")
            .unwrap()
            .actions,
        2
    );
    let native_pass = execution.native_pass.unwrap();
    assert_eq!(native_pass.enforcement, EnforcementStatus::Unenforced);
    assert_eq!(native_pass.id.as_str(), "scourge-development-fixture");
    assert_eq!(native_pass.requests_spent, Some(1));
    assert_eq!(native_pass.requests_left, Some(7));
    assert_eq!(
        execution.policy_ceiling.unwrap().highest(),
        PositiveStatus::Verified
    );
    assert_eq!(execution.registered.round_count, 2);
    assert_eq!(
        execution.registered.required_requests,
        execution.registered.requests_per_round * 2
    );
    assert!(execution.registered.required_requests > 8);
    assert_eq!(
        execution.native_budget,
        Some(NativeBudget {
            macro_requests: 1,
            units_left: Some(8),
            macro_within_ceiling: Some(true),
            compiled_requests_fit: Some(false),
        })
    );
    assert_eq!(
        projected.blockers,
        [
            ErrorCode::CapabilityUnavailable,
            ErrorCode::EnforcementUnavailable,
            ErrorCode::BudgetRefused,
        ]
    );
    let log = fs::read_to_string(root.path().join("argv")).unwrap();
    assert_eq!(
        log.lines()
            .filter(|line| *line != "version")
            .collect::<Vec<_>>(),
        [
            "proxy status",
            "pass show",
            "macros run create-order --session alice_verify --dry-run",
            "proxy status",
            "pass show"
        ]
    );

    let pass_path = root.path().join("pass");
    let pass: Value = serde_json::from_slice(&fs::read(&pass_path).unwrap()).unwrap();
    let macro_path = root.path().join("macro");
    let dry_run: Value = serde_json::from_slice(&fs::read(&macro_path).unwrap()).unwrap();
    for (engine_left, pass_spent, pass_left, fit) in [
        (Some(200), Some(1), Some(8), Some(false)),
        (Some(8), Some(1), Some(200), Some(true)),
        (Some(0), Some(1), Some(200), Some(false)),
        (Some(200), None, Some(200), None),
        (Some(200), Some(1), None, None),
        (Some(200), None, None, None),
        (None, Some(1), Some(200), None),
    ] {
        let mut pass = pass.clone();
        pass["pass"]["ceilings"] = if pass_spent.is_none() && pass_left.is_none() {
            json!([])
        } else {
            json!([request_counter(pass_spent, pass_left)])
        };
        fs::write(&pass_path, serde_json::to_vec(&pass).unwrap()).unwrap();
        let mut dry_run = dry_run.clone();
        dry_run["run"]["units_left"] = json!(engine_left);
        fs::write(&macro_path, serde_json::to_vec(&dry_run).unwrap()).unwrap();

        let plan = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
        let execution = plan.execution.unwrap();
        let pass = execution.native_pass.unwrap();
        let budget = execution.native_budget.unwrap();
        assert_eq!(
            (pass.requests_spent, pass.requests_left),
            (pass_spent, pass_left)
        );
        assert_eq!(budget.units_left, engine_left);
        assert_eq!(
            budget.macro_within_ceiling,
            engine_left.map(|left| left >= 1)
        );
        assert_eq!(
            budget.compiled_requests_fit, fit,
            "{engine_left:?}/{pass_spent:?}/{pass_left:?}"
        );
        assert_eq!(
            plan.blockers.contains(&ErrorCode::BudgetRefused),
            fit == Some(false)
        );
        assert_eq!(
            plan.blockers.contains(&ErrorCode::AccountingUnestablished),
            fit.is_none()
        );
    }

    fs::write(root.path().join("argv"), "").unwrap();
    for (key, other, code) in [
        (
            "digest",
            "sha256:mismatch",
            ErrorCode::AccountingUnestablished,
        ),
        (
            "id",
            "pass.development-fixture",
            ErrorCode::DependencyUnavailable,
        ),
    ] {
        let mut changed = pass.clone();
        changed["pass"][key] = json!(other);
        fs::write(&pass_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        let blocked = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
        let execution = blocked.execution.unwrap();
        assert!(execution.native_pass.is_none());
        assert!(execution.native_budget.is_none());
        assert!(
            blocked.blockers.contains(&code),
            "{key}: {:?}",
            blocked.blockers
        );
        // Egress is required, so an unsampled pass also leaves it unmet.
        assert!(
            blocked
                .blockers
                .contains(&ErrorCode::EnforcementUnavailable)
        );
        let sampling = blocked.sampling.unwrap();
        assert_eq!(sampling.stage, SamplingStage::Pass);
        assert_eq!(sampling.failure.code, code);
        assert!(
            !fs::read_to_string(root.path().join("argv"))
                .unwrap()
                .contains("macros")
        );
    }
}

/// A sandboxed caller that cannot reach the engine control socket gets the
/// native `engine-unreachable` refusal on every read. With no egress
/// requirement, that is a dependency failure, never an enforcement blocker.
#[cfg(target_os = "linux")]
#[test]
fn unreachable_engine_is_a_dependency_failure_not_an_enforcement_blocker() {
    let root = tempfile::tempdir().unwrap();
    let mut binding = runtime_for(DECLARATION);
    operator_owner(&mut binding);
    install_passive_fixture(root.path(), &mut binding);
    // Leave room for the compiled rounds, so only sampling can block.
    for (file, pointer, value) in [
        (
            "pass",
            "/pass/ceilings",
            json!([request_counter(Some(1), Some(200))]),
        ),
        ("macro", "/run/units_left", json!(200)),
    ] {
        let path = root.path().join(file);
        let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        *stored.pointer_mut(pointer).unwrap() = value;
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    }
    let workspace = workspace_for(binding, DECLARATION);
    let ready = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert_eq!(ready.required_enforcement, RequiredEnforcement::None);
    assert!(ready.blockers.is_empty(), "{:?}", ready.blockers);
    assert!(ready.sampling.is_none());

    let refusal = json!({"error": {
        "code": 2, "reason": "engine-unreachable", "fix": "teapot proxy status",
        "message": "an engine holds this project, but its control socket does not exist",
    }, "advice": []});
    for file in ["version", "proxy", "pass"] {
        let fail = root.path().join(format!("{file}.fail"));
        fs::write(&fail, serde_json::to_vec(&refusal).unwrap()).unwrap();
        let plan = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
        assert_eq!(plan.blockers, [ErrorCode::DependencyUnavailable], "{file}");
        let execution = plan.execution.unwrap();
        assert!(execution.native_pass.is_none() && execution.native_budget.is_none());
        let sampling = plan.sampling.unwrap();
        assert_eq!(sampling.stage, SamplingStage::Pass);
        assert!(sampling.stage.blocks_verify());
        assert_eq!(sampling.failure.code, ErrorCode::DependencyUnavailable);
        assert!(sampling.failure.diagnostic.is_some(), "{file}");
        fs::remove_file(fail).unwrap();
    }

    // Only the macro dry run fails: the budget is unknown, but live admission
    // does not use it, so nothing blocks verification.
    fs::write(
        root.path().join("macro.fail"),
        serde_json::to_vec(&refusal).unwrap(),
    )
    .unwrap();
    let plan = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
    let execution = plan.execution.unwrap();
    assert!(execution.native_pass.is_some());
    assert!(execution.native_budget.is_none());
    let sampling = plan.sampling.unwrap();
    assert_eq!(sampling.stage, SamplingStage::Budget);
    assert!(!sampling.stage.blocks_verify());
    assert_eq!(sampling.failure.code, ErrorCode::DependencyUnavailable);
}

/// Admission refuses on the pass-wide Hallpass ledger, which sees spending the
/// engine's own counters do not. The plan reads the same ledger, so it blocks
/// exactly when admission would (bn-13a6).
#[cfg(target_os = "linux")]
#[test]
fn plan_blocks_on_the_pass_wide_ledger_that_admission_reads() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let mut binding = runtime_for(DECLARATION);
    operator_owner(&mut binding);
    install_passive_fixture(root.path(), &mut binding);
    for (file, pointer, value) in [
        (
            "pass",
            "/pass/ceilings",
            json!([request_counter(Some(1), Some(200))]),
        ),
        ("macro", "/run/units_left", json!(200)),
    ] {
        let path = root.path().join(file);
        let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        *stored.pointer_mut(pointer).unwrap() = value;
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    }
    let script = b"#!/bin/sh\nexec /bin/cat \"$HOME/ledger\"\n";
    let executable = root.path().join("hallpass");
    fs::write(&executable, script).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    binding.hallpass = Some(crate::workspace::HallpassAuthority {
        executable,
        sha256: crate::canonical::Sha256Digest::of(script),
    });
    let pass_file = binding.pass.path.clone();
    let workspace = workspace_for(binding, DECLARATION);
    let ledger = |remaining: Option<u64>| {
        let counters = remaining.map_or(
            json!([]),
            |left| json!([{"name": "requests", "remaining": left, "spent": 0, "total": left}]),
        );
        fs::write(
            root.path().join("ledger"),
            serde_json::to_vec(&json!({
                "command": "status", "file": pass_file, "counters": counters,
            }))
            .unwrap(),
        )
        .unwrap();
    };

    // The engine's counters leave room, and so does the ledger.
    ledger(Some(1000));
    let ready = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert!(ready.blockers.is_empty(), "{:?}", ready.blockers);
    let required = ready
        .execution
        .as_ref()
        .unwrap()
        .registered
        .required_requests;

    // An outside spender drained the ledger: the engine still says it fits.
    ledger(Some(required - 1));
    let drained = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert_eq!(drained.blockers, [ErrorCode::BudgetRefused]);
    let execution = drained.execution.unwrap();
    assert_eq!(execution.native_pass.unwrap().requests_left, Some(200));
    assert_eq!(
        execution.native_budget.unwrap().compiled_requests_fit,
        Some(false)
    );

    // Exactly enough fits; a pass with no request ceiling has no bound.
    ledger(Some(required));
    assert!(
        project(&workspace, &lead(), &[slot("other", "bob")])
            .unwrap()
            .blockers
            .is_empty()
    );
    ledger(None);
    assert!(
        project(&workspace, &lead(), &[slot("other", "bob")])
            .unwrap()
            .blockers
            .is_empty()
    );

    // An unreadable ledger leaves the accounting unestablished, as admission does.
    fs::write(root.path().join("ledger"), b"not json").unwrap();
    let unreadable = project(&workspace, &lead(), &[slot("other", "bob")]).unwrap();
    assert_eq!(unreadable.blockers, [ErrorCode::AccountingUnestablished]);
}

#[cfg(target_os = "linux")]
fn install_passive_fixture(root: &Path, binding: &mut VerifierRuntimeAuthority) {
    use std::os::unix::fs::symlink;

    let launcher =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test-script-launcher.sh");
    symlink(launcher, root.join("wrapper")).unwrap();
    fs::write(
        root.join(".scourge-test-script"),
        r#"
set -eu
[ "$1" = --project ] && [ "$2" = "$HOME/project" ] && [ "$3" = --json ]
shift 3
printf '%s\n' "$*" >> "$HOME/argv"
case "$*" in
    "version") file=version ;;
    "proxy status") file=proxy ;;
    "pass show") file=pass ;;
    "macros run create-order --session alice_verify --dry-run") file=macro ;;
    *) exit 99 ;;
esac
if [ -e "$HOME/$file.fail" ]; then
    /bin/cat "$HOME/$file.fail" >&2
    exit 2
fi
exec /bin/cat "$HOME/$file"
"#,
    )
    .unwrap();
    binding.teapot.executable = root.join("wrapper");
    binding.teapot.project = root.join("project");
    binding.teapot.home = root.to_owned();
    binding.teapot.wrapper = true;
    binding.pass.path = root.join("planned-pass");
    binding.engine.enforced = false;
    binding.engine.policy_locked = false;

    macro_rules! capture {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "../../../../fixtures/contracts/teapot-main/",
                $name,
                ".json"
            )))
            .unwrap()["output"]
                .take()
        };
    }
    let pass_id = "scourge-development-fixture";
    let pass_path = &binding.pass.path;
    let digest = format!("sha256:{}", binding.pass.digest.as_str());
    let mut version = capture!("describe");
    // A wrapper script, not the pinned build: it reports no commit.
    version["version"]["commit"] = Value::Null;
    let engine = &mut version["version"]["engine"];
    engine["project"] = json!(binding.teapot.project);
    engine["instance"] = json!(binding.engine.instance);
    engine["project_id"] = json!(binding.engine.project_id);
    engine["pass"] = json!(pass_path);
    let mut proxy = capture!("describe-status");
    proxy["proxy"]["engine"] = engine.clone();
    proxy["proxy"]["project"] = json!(binding.teapot.project);
    let health = &mut proxy["proxy"]["health"];
    health["policy_lock"]["pass_path"] = json!(pass_path);
    health["policy_lock"]["pass"] = json!({"id": pass_id, "digest": digest});
    health["gate"]["state"] = json!("bound");
    health["gate"]["pass"] = json!({
        "id": pass_id, "path": pass_path, "digest": digest, "current_digest": digest, "window": "valid",
    });
    let mut pass = capture!("units-left");
    pass["pass"]["pass_file"] = json!(pass_path);
    pass["pass"]["digest"] = json!(digest);
    pass["pass"]["state"] = json!("bound");
    pass["pass"]["id"] = json!(pass_id);
    pass["pass"]["window"] = json!("valid");
    pass["pass"]["enforcement"]["code"] = json!("not-enforced");
    pass["pass"]["ceilings"] = json!([request_counter(Some(1), Some(7))]);

    let mut dry_run = capture!("dry-run");
    dry_run["run"]["name"] = json!("create-order");
    dry_run["run"]["session"]["name"] = json!("alice_verify");
    dry_run["run"]["units"] = json!(1);
    dry_run["run"]["units_left"] = json!(8);
    dry_run["run"]["steps"].as_array_mut().unwrap().truncate(1);
    dry_run["run"]["state_changing"] = json!([]);
    for (name, value) in [
        ("version", version),
        ("proxy", proxy),
        ("pass", pass),
        ("macro", dry_run),
    ] {
        fs::write(root.join(name), serde_json::to_vec(&value).unwrap()).unwrap();
    }
}

#[cfg(target_os = "linux")]
fn request_counter(spent: Option<u64>, left: Option<u64>) -> Value {
    json!({"counter": "requests", "total": 256, "spent": spent, "left": left, "unused": 0})
}
