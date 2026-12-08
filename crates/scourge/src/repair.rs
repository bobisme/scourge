//! `scourge repair index` (plan §9.4): rebuild the derived verification index
//! of one engagement from its chain.
//!
//! This is a local operator repair, not a diagnosis. `doctor`, `status` and
//! `next` only read, and report a broken chain as an integrity failure. The
//! repair rewrites the derived index rows and the engagement head in one
//! transaction, and only from completed publication intents whose originals
//! the evidence store still holds and whose digests and links check. It never
//! deletes or completes a record, settles an unknown effect, or touches a
//! pending publication, a run or cleanup. It sends no target traffic.
//!
//! It also drops the engagement revision row that an `engagement stop` before
//! bn-2vqc indexed as a copy of the head, and moves the stop fence back to the
//! revision it fenced. The response names the dropped revision.

use clap::Subcommand;
use scourge_core::{
    evidence::EvidenceError,
    ids::EngagementId,
    response::Context,
    store::{ChainFault, IndexRebuild, OriginalError, RebuildError},
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError},
};
use serde_json::{Value, json};

use crate::workspace_failure;

pub(crate) const AFTER_HELP: &str = "Operator command, not on the agent's path. Run it as: scourge repair index --engagement NAME.\n\nDiagnosis is read-only: doctor, status and next only report a broken chain as INTEGRITY_FAILURE. This repair is local and writes: it rebuilds the engagement's verification index and chain head from the completed publication intents and the record originals in the evidence store, checking each digest and each link, in one transaction. It also removes the engagement revision row that an engagement stop before bn-2vqc indexed as a copy of the head manifest row (it made every linked read fail with INTEGRITY_FAILURE), and moves the stop fence back to the revision it stopped; the response names it as dropped_stop_copy. A repeat run on an intact index writes nothing. If the chain is broken or an original is missing, nothing changes and the response names the first broken sequence. Runs, unknown effects, cleanup, pending publications and every stored original are never touched. Try it on a copy of the workspace first.";

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum RepairCommand {
    /// Rebuild the engagement's record index and chain head from its chain.
    #[command(after_help = AFTER_HELP)]
    Index,
}

pub(crate) fn dispatch(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: Option<&EngagementId>,
    action: &RepairCommand,
) -> ResponseV1 {
    let RepairCommand::Index = action;
    let engagement = match workspace.select_engagement(engagement.map(EngagementId::as_str)) {
        Ok((name, _)) => match name.parse::<EngagementId>() {
            Ok(engagement) => engagement,
            Err(_) => {
                return workspace_failure(
                    &context,
                    scourge_core::workspace::WorkspaceError::InvalidEngagement,
                );
            }
        },
        Err(error) => return workspace_failure(&context, error),
    };
    context.engagement = Some(engagement.clone());
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => return workspace_failure(&context, error),
    };
    let qualified = match workspace.open_verifier_evidence(&engagement) {
        Ok(value) => value,
        Err(error) => {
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
            let response = refused(
                &context,
                code,
                "The qualified Evidence workspace is unavailable, so the originals cannot be read; nothing was changed.",
            );
            return match cause {
                Some(cause) => crate::name_cause(response, cause),
                None => response,
            };
        }
    };
    let evidence = qualified.evidence();
    let rebuilt = store.rebuild_verification_index(&engagement, |id| {
        evidence
            .read_labeled(id)
            .map(|(read, _)| read.bytes)
            .map_err(|error| match error {
                EvidenceError::Missing | EvidenceError::Integrity | EvidenceError::InvalidInput => {
                    OriginalError::Missing
                }
                _ => OriginalError::Unavailable,
            })
    });
    match rebuilt {
        Ok(rebuilt) => success(&context, &rebuilt),
        Err(RebuildError::Chain(fault)) => chain_failure(&context, &fault),
        Err(RebuildError::OriginalsUnavailable) => refused(
            &context,
            ErrorCode::DependencyUnavailable,
            "The evidence store could not be read, so the chain was not checked; nothing was changed. Retry.",
        ),
        Err(RebuildError::Store(error)) => crate::name_store_file(
            refused(
                &context,
                error.error_code(),
                "The index could not be rebuilt; nothing was changed.",
            ),
            Some(&error),
        ),
    }
}

fn refused(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    let mut response = context.failure(code, message, CommitStatus::NotCommitted, Effect::None);
    response.extensions.insert(
        "repair".into(),
        json!({"action": "index", "changed": false, "target_requests": 0}),
    );
    response
}

fn chain_failure(context: &Context, fault: &ChainFault) -> ResponseV1 {
    let mut response = refused(
        context,
        ErrorCode::IntegrityFailure,
        "The chain is broken or an original is missing. The failure stays visible and nothing was changed.",
    );
    let mut detail = json!({
        "action": "index",
        "changed": false,
        "target_requests": 0,
        "broken_at_sequence": fault.sequence(),
        "reason": fault.reason(),
    });
    if let ChainFault::MissingOriginal { artifact_id, .. } = fault {
        detail["artifact_id"] = json!(artifact_id);
    }
    response.extensions.insert("repair".into(), detail);
    response
}

fn success(context: &Context, rebuilt: &IndexRebuild) -> ResponseV1 {
    let mut response = context.success(if rebuilt.revision.is_some() {
        "index-rebuilt"
    } else {
        "index-intact"
    });
    response.effects = Effect::None;
    let records: Vec<Value> = rebuilt
        .records
        .iter()
        .map(|record| {
            json!({
                "sequence": record.sequence,
                "record_id": record.record_id,
                "record_digest": record.record_digest,
            })
        })
        .collect();
    response.extensions.insert(
        "repair".into(),
        json!({
            "action": "index",
            "changed": rebuilt.revision.is_some(),
            "revision": rebuilt.revision,
            "rows_written": rebuilt.rows_written,
            "dropped_stop_copy": rebuilt.dropped_stop_copy.map(|copy| json!({
                "dropped_revision": copy.dropped_revision,
                "fenced_revision": copy.fenced_revision,
            })),
            "head": rebuilt.head,
            "records": records,
            "preserved": ["originals", "runs", "unknown_effects", "cleanup", "pending_publications", "history"],
            "target_requests": 0,
        }),
    );
    response.next.push(context.action(
        ActionEffect::None,
        ["doctor".parse().expect("valid action word")],
    ));
    response
}
