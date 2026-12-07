//! `scourge engagement check`: the operator's probe of every engagement
//! stanza before any lead exists (plan §4.6, F-51).

use std::io::{self, Write};

use clap::Args;
use scourge_core::{
    engagement::ManifestRevision,
    engagement_check::{CheckFailure, CheckPlan, CheckReport, execute_live, stanza_list},
    ids::EngagementId,
    response::Context,
    teapot::Teapot,
    template::SlotName,
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, RuntimeAuthorityError},
};
use serde_json::{Value, json};

use crate::Format;

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct CheckArgs {
    /// Print the effects and the stanzas named so far. Sends nothing.
    #[arg(long)]
    pub plan: bool,
}

pub fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &CheckArgs,
    format: Format,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let draft = match crate::lead::parse_engagement(declaration) {
        Ok(value) => value,
        Err(code) => {
            return context.failure(
                code,
                "The engagement declaration is invalid.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
        }
    };
    let runtime = workspace.resolve_verifier_runtime(engagement.as_str());
    let owner: SlotName = "owner".parse().expect("compiled slot name");
    if args.plan {
        let operator_owner = runtime
            .ok()
            .and_then(|runtime| runtime.principal_slots.get(&owner))
            .map(|slot| &slot.principal);
        let plan = CheckPlan::with_registry(
            runtime.ok().and_then(|runtime| runtime.registry.as_ref()),
            draft.settings(),
            draft.principals(),
            draft.properties(),
            operator_owner,
        );
        let mut response = context.success("planned");
        let mut blockers = plan
            .unusable
            .iter()
            .map(|finding| finding.code)
            .collect::<Vec<_>>();
        blockers.sort_by_key(|code| code.as_str());
        blockers.dedup();
        response.blockers = blockers;
        response
            .extensions
            .insert("check".into(), json!({ "plan": plan.to_json() }));
        if runtime.is_ok() && plan.sends() > 0 {
            response.next.push(context.action(
                ActionEffect::Plant,
                ["engagement", "check"].map(|word| word.parse().expect("check argv")),
            ));
        }
        return response;
    }

    let runtime = match runtime {
        Ok(value) => value,
        Err(error) => {
            let mut response = context.failure(
                match error {
                    RuntimeAuthorityError::Missing => ErrorCode::CapabilityUnavailable,
                    RuntimeAuthorityError::Conflict => ErrorCode::IntegrityFailure,
                },
                "Engagement check sends only through the operator's verifier runtime, which is unavailable or conflicts. engagement check --plan sends nothing.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
            if let Some(mismatch) = workspace.verifier_runtime_mismatch(engagement.as_str()) {
                response.extensions.insert(
                    "verifier_runtime".into(),
                    crate::entry::mismatch_json(&mismatch),
                );
            }
            response.next.push(context.action(
                ActionEffect::None,
                ["engagement", "check", "--plan"].map(|word| word.parse().expect("check argv")),
            ));
            return response;
        }
    };
    let manifest = match ManifestRevision::from_canonical_bytes(
        &runtime.manifest.canonical_bytes,
        &runtime.manifest.digest,
    ) {
        Ok(value) => value,
        Err(_) => {
            return context.failure(
                ErrorCode::IntegrityFailure,
                "The admitted engagement manifest failed its integrity check.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
        }
    };
    let plan = CheckPlan::with_registry(
        runtime.registry.as_ref(),
        manifest.settings(),
        manifest.principals(),
        manifest.properties(),
        runtime
            .principal_slots
            .get(&owner)
            .map(|slot| &slot.principal),
    );
    let teapot = match Teapot::from_runtime(runtime) {
        Ok(value) => value,
        Err(error) => {
            return context.failure(
                error.code(),
                "The admitted Teapot runtime is invalid.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
        }
    };
    let scope = match workspace.request_scope(&engagement) {
        Ok(value) => value,
        Err(error) => {
            return context.failure(
                error.code(),
                "The request scope is unavailable.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
        }
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(value) => value,
        Err(error) => {
            return crate::name_store_file(
                context.failure(
                    error.code(),
                    "The coordination store is unavailable.",
                    CommitStatus::NotCommitted,
                    Effect::None,
                ),
                error.store(),
            );
        }
    };
    let result = execute_live(
        &mut store,
        &scope,
        &manifest,
        &plan,
        &teapot,
        &runtime.origin,
        |plan| print_plan(plan, format, &mut io::stderr().lock()),
    );
    match result {
        Ok(report) => respond(&context, &plan, &report),
        Err(failure) => failed(&context, &store, &plan, failure),
    }
}

/// The plan reaches stderr before the gate, the run declaration or any send,
/// so the effects are on record even when the check never returns.
pub(crate) fn print_plan(plan: &CheckPlan, format: Format, stream: &mut impl Write) {
    let json = plan.to_json();
    // A closed stderr must not change the check's outcome.
    let _ = if format == Format::Json {
        scourge_core::wire::to_vec(&json!({
            "event": "engagement-check-plan",
            "plan": json,
        }))
        .map_err(io::Error::other)
        .and_then(|mut line| {
            line.push(b'\n');
            stream.write_all(&line)
        })
    } else {
        write_plan_text(&json, stream)
    };
}

fn write_plan_text(plan: &Value, stream: &mut impl Write) -> io::Result<()> {
    let words = |value: &Value| {
        value
            .as_array()
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    };
    writeln!(stream, "effects  {}", words(&plan["effects"]))?;
    writeln!(
        stream,
        "requests  {}",
        plan["compiled_required_requests"].as_u64().unwrap_or(0)
    )?;
    for dispatch in plan["dispatches"].as_array().into_iter().flatten() {
        let field = |name: &str| dispatch[name].as_str().unwrap_or("");
        let condition = match dispatch["only_if"].as_str() {
            Some("creation_established") => "  only if the plant's response establishes creation",
            Some("removal_unconfirmed") => {
                "  only if the removal answers a 2xx other than 204; 404 or 410 confirms it"
            }
            _ => "",
        };
        let delete_key = dispatch["delete_key"]
            .as_str()
            .map(|key| format!("  by delete key {key}"))
            .unwrap_or_default();
        writeln!(
            stream,
            "{}  {}  {}  {}  as {}{delete_key}{condition}",
            field("stanza"),
            field("flow"),
            field("operation"),
            field("effect"),
            field("principal"),
        )?;
    }
    for finding in plan["unusable"].as_array().into_iter().flatten() {
        writeln!(
            stream,
            "{}  {}  {}  not sent",
            finding["stanza"].as_str().unwrap_or(""),
            finding["reason"].as_str().unwrap_or(""),
            finding["code"].as_str().unwrap_or(""),
        )?;
    }
    Ok(())
}

fn respond(context: &Context, plan: &CheckPlan, report: &CheckReport) -> ResponseV1 {
    let mut context = context.clone();
    context.request_key = Some(report.acceptance.run.request_key.clone());
    let mut response = match report.error_code() {
        None => {
            let mut response = context.success("passed");
            response.effects = report.effects;
            response
        }
        Some(code) => {
            let mut response = context.failure(
                code,
                "Engagement stanzas cannot support an oracle, or a planted object is still owed.",
                CommitStatus::Committed,
                report.effects,
            );
            let message = stanza_list(&report.unusable).or_else(|| {
                "A removal outcome is unresolved, so a planted object may remain. Inspect the run."
                    .parse()
                    .ok()
            });
            if let (Some(error), Some(message)) = (response.error.as_mut(), message) {
                error.message = message;
            }
            response.next.push(
                context.action(
                    ActionEffect::None,
                    ["show", report.run.id.as_str(), "--depth", "full"]
                        .map(|word| word.parse().expect("show argv")),
                ),
            );
            response
        }
    };
    response.run = Some(crate::verify::run_summary(&report.run));
    let mut check = report.to_json();
    check["plan"] = plan.to_json();
    response.extensions.insert("check".into(), check);
    response
}

fn failed(
    context: &Context,
    store: &scourge_core::store::Store,
    plan: &CheckPlan,
    failure: CheckFailure,
) -> ResponseV1 {
    let code = failure.code();
    let mut response = match &failure {
        CheckFailure::Gate(_) => context.failure(
            code,
            "The instrument gate refused the check. Nothing was sent.",
            CommitStatus::NotCommitted,
            Effect::None,
        ),
        CheckFailure::Declare(_) => context.failure(
            code,
            "The check run could not be persisted. Nothing was sent.",
            CommitStatus::NotCommitted,
            Effect::None,
        ),
        CheckFailure::Record {
            acceptance,
            effects,
            ..
        } => {
            let mut context = context.clone();
            context.request_key = Some(acceptance.run.request_key.clone());
            let mut response = context.failure(
                code,
                "The check run was persisted but its outcome could not be recorded. Inspect the run.",
                CommitStatus::Committed,
                if *effects == Effect::None {
                    Effect::Unknown
                } else {
                    *effects
                },
            );
            let run = store
                .recover_run(&acceptance.run.id)
                .unwrap_or_else(|_| acceptance.run.clone());
            response.run = Some(crate::verify::run_summary(&run));
            response.next.push(
                context.action(
                    ActionEffect::None,
                    ["show", run.id.as_str(), "--depth", "full"]
                        .map(|word| word.parse().expect("show argv")),
                ),
            );
            response
        }
    };
    response
        .extensions
        .insert("check".into(), json!({ "plan": plan.to_json() }));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENGAGEMENT: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

    fn plan(declaration: &[u8]) -> CheckPlan {
        let draft = crate::lead::parse_engagement(declaration).unwrap();
        CheckPlan::new(
            draft.settings(),
            draft.principals(),
            draft.properties(),
            None,
        )
    }

    #[test]
    fn text_plan_lists_effects_then_every_dispatch_and_named_stanza() {
        let declaration = String::from_utf8(ENGAGEMENT.to_vec()).unwrap().replace(
            r#"remove = "operation.invoices.delete""#,
            r#"remove = "operation.invoices.archive""#,
        );
        let mut stream = Vec::new();
        print_plan(&plan(declaration.as_bytes()), Format::Text, &mut stream);
        let text = String::from_utf8(stream).unwrap();
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines[0], "effects  observe plant");
        assert_eq!(lines[1], format!("requests  {}", 3 * (2 + 3 * 11)));
        assert!(lines.contains(&"principal.alice  I  operation.identity.probe  observe  as alice"));
        assert!(lines.contains(&"property.orders  P  operation.orders.create  plant  as alice"));
        assert!(lines.contains(
            &"property.orders  C  operation.orders.delete  plant  as alice  only if the plant's response establishes creation"
        ));
        assert!(lines.contains(
            &"property.orders  C  operation.orders.read  observe  as alice  only if the removal answers a 2xx other than 204; 404 or 410 confirms it"
        ));
        assert_eq!(
            lines.last(),
            Some(&"property.invoices  no-remove-route  CAPABILITY_UNAVAILABLE  not sent")
        );
    }

    #[test]
    fn json_plan_is_one_stderr_line_carrying_the_verify_plan_effects() {
        let mut stream = Vec::new();
        print_plan(&plan(ENGAGEMENT), Format::Json, &mut stream);
        assert_eq!(stream.iter().filter(|&&byte| byte == b'\n').count(), 1);
        let value: Value = serde_json::from_slice(&stream).unwrap();
        assert_eq!(value["event"], "engagement-check-plan");
        assert_eq!(value["plan"]["effects"], json!(["observe", "plant"]));
        assert_eq!(value["plan"]["unusable"], json!([]));
    }

    #[test]
    fn text_plan_names_a_removal_by_delete_key() {
        let plan = json!({
            "effects": ["observe", "plant"],
            "compiled_required_requests": 6,
            "dispatches": [{
                "stanza": "property.files",
                "flow": "C",
                "operation": "operation.files.delete",
                "effect": "plant",
                "principal": "alice",
                "only_if": "creation_established",
                "delete_key": "/file/name",
            }],
            "unusable": [],
        });
        let mut stream = Vec::new();
        write_plan_text(&plan, &mut stream).unwrap();
        let text = String::from_utf8(stream).unwrap();
        assert!(
            text.contains(
                "property.files  C  operation.files.delete  plant  as alice  by delete key /file/name  only if the plant's response establishes creation"
            ),
            "{text}"
        );
    }
}
