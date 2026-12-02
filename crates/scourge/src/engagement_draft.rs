//! `scourge engagement draft --from-teapot [--openapi FILE]`.
//!
//! Operator plumbing, not on the agent's path. It reads the bound Teapot
//! project's site map and parameter inventory through the passive adapter,
//! and optionally a local OpenAPI file, and returns a draft engagement. It
//! sends no target traffic and never reads Teapot's authorization results,
//! findings or leads.

use std::{io::Read as _, path::PathBuf};

use clap::Args;
use scourge_core::{
    engagement_draft::{self, Inventory, OpenApiError},
    ids::{EngagementId, WireText},
    response::Context,
    teapot::passive::{PassiveError, PassiveTeapot},
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::BoundWorkspace,
};
use serde_json::json;

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct DraftArgs {
    /// Draft from the bound Teapot project's site map and parameter inventory.
    #[arg(long)]
    pub from_teapot: bool,
    /// Also draft from a local OpenAPI 3 JSON document.
    #[arg(long, value_name = "FILE")]
    pub openapi: Option<PathBuf>,
}

pub const AFTER_HELP: &str = "Example:\n  scourge engagement draft --from-teapot > draft.toml\n\nReads the Teapot project bound to the selected engagement: its site map and parameter inventory only, never its authorization results or findings. Sends no traffic. Writes one property per resource shape with readers and writers unset and no target_version, so the draft is partial: set them, then add it with scourge engagement add. The text form is the TOML itself; --format json also lists the missing stanzas.";

pub fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: Option<&EngagementId>,
    args: &DraftArgs,
) -> ResponseV1 {
    if !args.from_teapot {
        return fail(&context, ErrorCode::UsageError, "Provide --from-teapot.");
    }
    let (name, declaration) =
        match workspace.select_engagement(engagement.map(EngagementId::as_str)) {
            Ok(value) => value,
            Err(error) => {
                return fail(
                    &context,
                    error.code(),
                    "Select an engagement with --engagement.",
                );
            }
        };
    context.engagement = name.parse().ok();
    let base = match crate::lead::parse_engagement(declaration) {
        Ok(base) => base,
        Err(code) => return fail(&context, code, "The engagement declaration is invalid."),
    };
    // Read the operator file before any Teapot process starts.
    let openapi = match args.openapi.as_deref().map(read_openapi).transpose() {
        Ok(value) => value,
        Err((code, message)) => return fail(&context, code, message),
    };
    let reader = match crate::lead::passive_reader(workspace, &base) {
        Ok(reader) => reader,
        Err(code) => {
            return fail(
                &context,
                code,
                "No operator-bound Teapot project for this engagement's instrument.",
            );
        }
    };
    let mut inventory = match teapot_inventory(&reader) {
        Ok(inventory) => inventory,
        Err(error) => return passive_failure(&context, workspace, args, error),
    };
    if let Some(openapi) = openapi {
        inventory.merge(openapi);
    }
    let draft = engagement_draft::draft(&base, &inventory);
    let mut response = context.success("engagement-drafted");
    response.extensions.insert(
        "draft".into(),
        json!({
            "schema_version": engagement_draft::SCHEMA_VERSION,
            "status": if draft.well_formed { "partial" } else { "incomplete" },
            "validates": false,
            "well_formed": draft.well_formed,
            "properties": draft.properties,
            "missing": draft.missing,
            "unset_rules": draft.unset_rules,
            "sources": if args.openapi.is_some() {
                json!(["teapot:sitemap", "teapot:params", "openapi"])
            } else {
                json!(["teapot:sitemap", "teapot:params"])
            },
            "target_traffic": false,
            "toml": draft.toml,
        }),
    );
    response
}

/// Site-map nodes, then each top-level JSON body field mapped to the nodes
/// whose requests carried it, by a body-field filter on the same site map.
fn teapot_inventory(reader: &PassiveTeapot) -> Result<Inventory, PassiveError> {
    let mut inventory = Inventory::default();
    for node in reader.site_map(None)? {
        inventory.add(&node.method, &node.path, []);
    }
    let fields = reader.json_body_fields()?.names;
    inventory.rank(fields.iter().map(String::as_str));
    for field in fields {
        for node in reader.site_map(Some(&field))? {
            inventory.add(&node.method, &node.path, [field.as_str()]);
        }
    }
    Ok(inventory)
}

fn read_openapi(path: &std::path::Path) -> Result<Inventory, (ErrorCode, &'static str)> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take((16 << 20) + 1).read_to_end(&mut bytes))
        .map_err(|_| {
            (
                ErrorCode::DependencyUnavailable,
                "Cannot read the OpenAPI file.",
            )
        })?;
    engagement_draft::openapi_inventory(&bytes).map_err(|error| {
        (
            ErrorCode::SchemaInvalid,
            match error {
                OpenApiError::TooLarge => "The OpenAPI file is larger than 16 MiB.",
                OpenApiError::Malformed => {
                    "The OpenAPI file is not a JSON document with a paths object."
                }
            },
        )
    })
}

fn passive_failure(
    context: &Context,
    workspace: &BoundWorkspace,
    args: &DraftArgs,
    error: PassiveError,
) -> ResponseV1 {
    let message = match &error {
        PassiveError::EngineUnavailable(_) => {
            "The bound Teapot engine could not be used: it stopped, or another engine or process now holds its project lock."
        }
        PassiveError::PaginationLimit => {
            "Teapot's site map lags its capture or exceeds one bounded read. Retry the draft once capture has settled."
        }
        PassiveError::InvalidOutput => {
            "Teapot returned an invalid site map or parameter inventory."
        }
        PassiveError::InvalidArgument | PassiveError::NotFound | PassiveError::AmbiguousSession => {
            "The site map or parameter inventory could not be read."
        }
        PassiveError::Unavailable => "The passive Teapot read was unavailable.",
    };
    let mut response = fail(context, error.code(), message);
    if let PassiveError::EngineUnavailable(reason) = &error {
        response
            .advice
            .push(crate::lead::engine_advice(workspace, reason.as_str()));
    }
    if matches!(error, PassiveError::PaginationLimit) {
        response
            .next
            .push(context.action(ActionEffect::None, retry_argv(args)));
    }
    response
}

/// The same draft command, so the operator can run it again once capture has
/// settled.
fn retry_argv(args: &DraftArgs) -> Vec<WireText> {
    let mut words = vec![
        "engagement".to_owned(),
        "draft".to_owned(),
        "--from-teapot".to_owned(),
    ];
    if let Some(path) = args.openapi.as_deref().and_then(std::path::Path::to_str) {
        words.extend(["--openapi".to_owned(), path.to_owned()]);
    }
    words.iter().filter_map(|word| word.parse().ok()).collect()
}

fn fail(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    context.failure(code, message, CommitStatus::NotCommitted, Effect::None)
}
