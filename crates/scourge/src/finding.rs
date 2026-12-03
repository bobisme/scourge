//! `finding object` and `finding refute`: attributed objections to a finding,
//! their withdrawal, and the refutation of a lead with no true record.
//!
//! An objection is an append-only lead event bound to the engagement chain
//! head it was recorded against. It changes the computed label to `disputed`
//! until a later run decides the finding or the objector withdraws it, and it
//! hides nothing (§5.5, INV-42). Status is never stored: reads compute it.

use std::str::FromStr;

use clap::{Args, Subcommand};
use scourge_core::{
    canonical::Sha256Digest,
    domain::LeadEventKind,
    engagement::{Label, ManifestRevision},
    ids::{EngagementId, LeadId, WireText},
    policy::Access,
    response::Context,
    store::{StoreError, read::ManifestIndex},
    verification::{
        coherent_read,
        refutation::{self, Basis},
        status::{Audience, ObjectionState, Status, objections},
    },
    wire::{ActionEffect, Advice, AdviceLevel, ErrorCode, Exposure, ResponseV1},
    workspace::BoundWorkspace,
};
use serde_json::{Value, json};

use crate::lead::{actor, event, fail, lead_writer, store_failure};

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum FindingCommand {
    /// Record a material objection to a finding, or withdraw your own.
    #[command(
        after_help = "The finding reads as disputed until a run published after the objection decides it, or the objector withdraws the objection with --withdraw. The objection and its withdrawal stay in the history and in every read. Neither changes or removes a record."
    )]
    Object(FindingObjectArgs),
    /// Refute a lead with no true record, or object to a verified finding.
    #[command(
        after_help = "A lead with no true record is refuted only when the admitted policy of the engagement revision the claim is about allows the access (the same revision, the contradicted premise and the same property). A policy that changed in a later revision limits where the claim applies and refutes nothing. A missing policy document or rule leaves the lead unresolved. On a lead with a true record, a refutation is recorded as an objection and says why it is not a refutation: only an admitted policy rule refutes a verified finding, and a target response or a note never does."
    )]
    Refute(FindingRefuteArgs),
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct FindingRefuteArgs {
    /// A finding or lead ID (finding:L-... or L-...).
    #[arg(value_name = "ID")]
    pub id: FindingId,
    /// The exact proposition being refuted.
    #[arg(long, value_name = "TEXT")]
    pub proposition: String,
    /// The premise the proposition needs and the evidence contradicts.
    #[arg(long, value_name = "TEXT")]
    pub premise: String,
    /// What supporting evidence was looked at before refuting.
    #[arg(long, value_name = "TEXT")]
    pub examined: String,
    /// The engagement revision the proposition is about.
    #[arg(long, value_name = "N")]
    pub revision: u64,
    /// The engagement revision whose admitted policy is the contrary
    /// evidence. Defaults to the proposition's revision.
    #[arg(long, value_name = "N")]
    pub policy_revision: Option<u64>,
    /// A reference to material the refutation relies on, recorded as cited.
    /// A target response cited here is never evidence for a refutation.
    #[arg(long, value_name = "REF")]
    pub cite: Vec<String>,
    /// Why the lead is refuted.
    #[arg(long, value_name = "TEXT")]
    pub reason: String,
    /// Attribution label. It grants no authority.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct FindingObjectArgs {
    /// A finding ID (finding:L-... or L-...).
    #[arg(value_name = "ID")]
    pub id: FindingId,
    /// Why the finding is objected to, or why the objection is withdrawn.
    #[arg(long, value_name = "TEXT")]
    pub reason: String,
    /// Withdraw this actor's standing objections to the finding.
    #[arg(long)]
    pub withdraw: bool,
    /// Attribution label. It grants no authority.
    #[arg(long, value_name = "ACTOR")]
    pub actor: Option<String>,
}

/// A finding is named by its lead, with or without the `finding:` prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingId(pub LeadId);

impl FromStr for FindingId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .strip_prefix("finding:")
            .unwrap_or(value)
            .parse()
            .map(Self)
            .map_err(|_| "expected a finding ID")
    }
}

pub fn dispatch(
    context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    command: &FindingCommand,
) -> ResponseV1 {
    match command {
        FindingCommand::Object(args) => object(context, workspace, engagement, args),
        FindingCommand::Refute(args) => refute(context, workspace, engagement, args),
    }
}

fn object(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    args: &FindingObjectArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let id = &args.id.0;
    let read = workspace
        .open_coordination()
        .map_err(|error| match error {
            scourge_core::workspace::WorkspaceError::Coordination(error) => error,
            _ => StoreError::ConnectionSettings,
        })
        .and_then(|store| {
            store.snapshot(|snapshot| {
                let scope = snapshot.scope(engagement.clone())?;
                // Like `show finding:`, a finding is a lead with linked records.
                if !scope.lead(id)?.has_records {
                    return Err(StoreError::SelectorNotFound);
                }
                let detail = scope.lead_detail(id)?;
                let (_, head) = snapshot.checkpoint(&engagement)?;
                Ok((detail, head))
            })
        });
    let (detail, head) = match read {
        Ok(value) => value,
        Err(error) => return store_failure(&context, error),
    };
    let actor = match actor(args.actor.as_deref()) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The attribution label is invalid."),
    };
    let recorded = objections(&detail.events, None);
    let (kind, objection) = if args.withdraw {
        let withdrawn: Vec<_> = recorded
            .iter()
            .filter(|standing| standing.withdrawal.is_none() && standing.objection.actor == actor)
            .map(|standing| standing.number)
            .collect();
        if withdrawn.is_empty() {
            return fail(
                &context,
                ErrorCode::ObjectNotFound,
                "This actor has no standing objection to this finding.",
            );
        }
        (
            LeadEventKind::ObjectionWithdrawn,
            json!({"lead_id": id, "withdrawn": withdrawn, "state": "withdrawn"}),
        )
    } else {
        (
            LeadEventKind::Objection {
                chain_sequence: head.sequence,
                chain_digest: head.record_digest.clone(),
            },
            json!({
                "lead_id": id,
                "number": recorded.len() + 1,
                "chain_sequence": head.sequence,
                "state": state(ObjectionState::Unresolved),
            }),
        )
    };
    let event = match event(id, detail.lead.revision, kind, actor, &args.reason) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The objection reason is invalid."),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.code(),
                    "Could not open local coordination metadata.",
                ),
                error.store(),
            );
        }
    };
    if let Err(error) = store.append_lead_event(&event) {
        return store_failure(&context, error);
    }
    let mut response = context.success(if args.withdraw {
        "finding-objection-withdrawn"
    } else {
        "finding-objected"
    });
    response.extensions.insert("objection".into(), objection);
    response.next.push(context.action(
        ActionEffect::None,
        [
            text("show"),
            text(&format!("finding:{}", id.as_str())),
            text("--depth"),
            text("full"),
        ],
    ));
    response
}

/// A refutation request on a finding or lead (§5.6). A lead with a true
/// record, or one whose records cannot be read, only ever gets an objection.
/// A lead with no true record is refuted only on admitted policy for the same
/// basis; every other outcome writes nothing.
fn refute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    args: &FindingRefuteArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let id = &args.id.0;
    let read = workspace
        .open_coordination()
        .map_err(|error| match error {
            scourge_core::workspace::WorkspaceError::Coordination(error) => error,
            _ => StoreError::ConnectionSettings,
        })
        .and_then(|store| {
            store.snapshot(|snapshot| {
                let scope = snapshot.scope(engagement.clone())?;
                let view = scope.lead(id)?;
                let detail = scope.lead_detail(id)?;
                let manifests = scope.linked_chain(id)?;
                let (_, head) = snapshot.checkpoint(&engagement)?;
                Ok((view.has_records, detail, head, manifests))
            })
        });
    let (has_records, detail, head, chain) = match read {
        Ok(value) => value,
        Err(error) => return store_failure(&context, error),
    };
    let actor = match actor(args.actor.as_deref()) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The attribution label is invalid."),
    };
    let Some(text) = RefutationText::new(args) else {
        return fail(
            &context,
            ErrorCode::UsageError,
            "The proposition, premise, examined evidence, citations and reason must be non-empty single-line text.",
        );
    };
    if has_records && !no_true_record(workspace, &engagement, id) {
        return objection_instead(context, workspace, id, &detail, head, actor, args, &text);
    }
    let policy_revision = args.policy_revision.unwrap_or(args.revision);
    let manifests = chain.manifests();
    if !manifests
        .iter()
        .any(|index| index.revision() == args.revision)
    {
        return fail(
            &context,
            ErrorCode::UsageError,
            "The proposition's engagement revision does not exist.",
        );
    }
    let Some(property) = detail
        .lead
        .property
        .as_ref()
        .and_then(|property| property.as_str().parse::<Label>().ok())
    else {
        return fail(
            &context,
            ErrorCode::SlotsIncomplete,
            "The lead names no declared property, so no policy is the same basis.",
        );
    };
    let policy = manifests
        .iter()
        .find(|index| index.revision() == policy_revision)
        .and_then(|index| policy_manifest(workspace, &engagement, index));
    let owner =
        slot_label(&detail.lead.slots, "owner").or_else(|| bound_owner(workspace, &engagement));
    let other = slot_label(&detail.lead.slots, "other");
    let Some(owner) = owner else {
        return fail(
            &context,
            ErrorCode::SlotsIncomplete,
            "The lead and the operator binding name no owner principal.",
        );
    };
    let exposure = if other.is_some() {
        Exposure::CrossPrincipal
    } else {
        Exposure::Unauthenticated
    };
    let outcome = refutation::judge(
        &Basis {
            property: &property,
            exposure,
            access: Access::for_claim_class(
                detail
                    .lead
                    .class
                    .as_ref()
                    .map_or("", |class| class.as_str()),
            ),
            owner: &owner,
            actor: other.as_ref(),
            claim_revision: args.revision,
            policy_revision,
        },
        policy.as_ref(),
    );
    let mut summary = json!({
        "lead_id": id,
        "outcome": outcome.name(),
        "reason": outcome.reason(),
        "claim_revision": args.revision,
        "policy_revision": policy_revision,
        "committed": outcome.refutes(),
    });
    if let Some(applicability) = outcome.applicability() {
        summary["applicability"] = json!(applicability);
    }
    if outcome.refutes() {
        let policy = policy.as_ref().expect("a refutation reads its policy");
        let kind = LeadEventKind::Refuted {
            proposition: text.proposition.clone(),
            premise: text.premise.clone(),
            examined: text.examined.clone(),
            property: wire_text(property.as_str()),
            owner: wire_text(owner.as_str()),
            actor: other.as_ref().map(|label| wire_text(label.as_str())),
            claim_revision: args.revision,
            policy_revision,
            policy_digest: policy.digest().clone(),
        };
        let event = match event(id, detail.lead.revision, kind, actor, &text.reason(args)) {
            Ok(value) => value,
            Err(code) => return fail(&context, code, "The refutation reason is invalid."),
        };
        let mut store = match lead_writer(workspace) {
            Ok(store) => store,
            Err(error) => {
                return crate::name_store_file(
                    fail(
                        &context,
                        error.code(),
                        "Could not open local coordination metadata.",
                    ),
                    error.store(),
                );
            }
        };
        if let Err(error) = store.append_lead_event(&event) {
            return store_failure(&context, error);
        }
    }
    let mut response = context.success(match outcome.name() {
        "refuted" => "finding-refuted",
        "unresolved" => "finding-refutation-unresolved",
        _ => "finding-not-refuted",
    });
    response.extensions.insert("refutation".into(), summary);
    response.next.push(context.action(
        ActionEffect::None,
        [
            text_word("show"),
            text_word(id.as_str()),
            text_word("--depth"),
            text_word("full"),
        ],
    ));
    response
}

/// The fields of a refutation, checked as wire text.
struct RefutationText {
    proposition: WireText,
    premise: WireText,
    examined: WireText,
}

impl RefutationText {
    fn new(args: &FindingRefuteArgs) -> Option<Self> {
        let one_line = |value: &str| {
            (!value.trim().is_empty() && !value.chars().any(char::is_control))
                .then(|| value.parse::<WireText>().ok())
                .flatten()
        };
        args.cite
            .iter()
            .all(|cite| one_line(cite).is_some())
            .then_some(())?;
        one_line(&args.reason)?;
        Some(Self {
            proposition: one_line(&args.proposition)?,
            premise: one_line(&args.premise)?,
            examined: one_line(&args.examined)?,
        })
    }

    /// The event reason, with what the actor cited. A citation is a reference
    /// the actor made, never evidence the refutation rests on.
    fn reason(&self, args: &FindingRefuteArgs) -> String {
        if args.cite.is_empty() {
            args.reason.clone()
        } else {
            format!("{} (cited: {})", args.reason, args.cite.join(", "))
        }
    }
}

/// A refutation of a lead with a true record is never one (INV-10, INV-42).
/// It is recorded as the objection it can be, and the answer says so.
#[allow(clippy::too_many_arguments)]
fn objection_instead(
    context: Context,
    workspace: &BoundWorkspace,
    id: &LeadId,
    detail: &scourge_core::store::read::LeadDetail,
    head: scourge_core::wire::Checkpoint,
    actor: WireText,
    args: &FindingRefuteArgs,
    text: &RefutationText,
) -> ResponseV1 {
    let recorded = objections(&detail.events, None);
    let reason = format!(
        "refutation requested: {} (premise: {}; examined: {})",
        text.reason(args),
        text.premise.as_str(),
        text.examined.as_str()
    );
    let event = match event(
        id,
        detail.lead.revision,
        LeadEventKind::Objection {
            chain_sequence: head.sequence,
            chain_digest: head.record_digest.clone(),
        },
        actor,
        &reason,
    ) {
        Ok(value) => value,
        Err(code) => return fail(&context, code, "The objection reason is invalid."),
    };
    let mut store = match workspace.open_coordination_writer() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_store_file(
                fail(
                    &context,
                    error.code(),
                    "Could not open local coordination metadata.",
                ),
                error.store(),
            );
        }
    };
    if let Err(error) = store.append_lead_event(&event) {
        return store_failure(&context, error);
    }
    let message = "This lead has a verification record, so this is not a refutation. Only an admitted policy rule that allows the observed access refutes a verified finding, and the status computes it. A target response or a note never does. Your challenge is recorded as an objection: the finding reads as disputed and stays in the report.";
    let mut response = context.success("finding-objected");
    response.extensions.insert(
        "objection".into(),
        json!({
            "lead_id": id,
            "number": recorded.len() + 1,
            "chain_sequence": head.sequence,
            "state": state(ObjectionState::Unresolved),
        }),
    );
    response.extensions.insert(
        "refutation".into(),
        json!({
            "lead_id": id,
            "outcome": "objection",
            "reason": "verified-finding-needs-admitted-policy",
            "committed": true,
        }),
    );
    response.advice.push(Advice {
        level: AdviceLevel::Warn,
        r#type: "refutation-recorded-as-objection"
            .parse()
            .expect("valid advice type"),
        message: text_word(message),
    });
    response.next.push(context.action(
        ActionEffect::None,
        [
            text_word("show"),
            text_word(&format!("finding:{}", id.as_str())),
            text_word("--depth"),
            text_word("full"),
        ],
    ));
    response
}

/// Whether the lead's records include no true one. Anything that cannot be
/// read counts as a true record, so a failure never opens the refutation route.
fn no_true_record(workspace: &BoundWorkspace, engagement: &EngagementId, id: &LeadId) -> bool {
    let Ok(store) = workspace.open_coordination() else {
        return false;
    };
    let Ok(evidence) = workspace.open_verifier_evidence(engagement) else {
        return false;
    };
    coherent_read::read_qualified(&store, &evidence, id, Audience::Internal, 3).is_ok_and(|read| {
        read.standing_true.is_empty()
            && read.computed.status_record.is_none()
            && matches!(read.computed.status, Status::Lead { .. } | Status::Refuted)
    })
}

/// The engagement revision's manifest, only when its bytes match the digest
/// the operator's index records. The operator-bound manifest is read without
/// the evidence store.
fn policy_manifest(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    index: &ManifestIndex,
) -> Option<ManifestRevision> {
    let digest: &Sha256Digest = &index.artifact().digest;
    let bound = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .ok()
        .filter(|binding| binding.manifest.revision == index.revision())
        .filter(|binding| &binding.manifest.digest == digest)
        .and_then(|binding| {
            ManifestRevision::from_canonical_bytes(&binding.manifest.canonical_bytes, digest).ok()
        });
    let manifest = bound.or_else(|| {
        let evidence = workspace.open_verifier_evidence(engagement).ok()?;
        let read = evidence
            .evidence()
            .read(&index.artifact().artifact_id)
            .ok()?;
        ManifestRevision::from_canonical_bytes(&read.bytes, digest).ok()
    })?;
    (manifest.revision() == index.revision()).then_some(manifest)
}

fn slot_label(slots: &std::collections::BTreeMap<WireText, Value>, name: &str) -> Option<Label> {
    slots
        .iter()
        .find(|(slot, _)| slot.as_str() == name)
        .and_then(|(_, value)| value.as_str())
        .and_then(|value| value.parse().ok())
}

/// The owner principal the operator bound, when the lead does not name one.
fn bound_owner(workspace: &BoundWorkspace, engagement: &EngagementId) -> Option<Label> {
    let runtime = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .ok()?;
    let slot = runtime
        .principal_slots
        .iter()
        .find(|(name, _)| name.as_str() == "owner")?
        .1;
    slot.principal.as_str().parse().ok()
}

fn wire_text(value: &str) -> WireText {
    value.parse().expect("valid wire text")
}

fn text_word(value: &str) -> WireText {
    wire_text(value)
}

pub(crate) fn state(state: ObjectionState) -> &'static str {
    match state {
        ObjectionState::Unresolved => "unresolved",
        ObjectionState::Resolved => "resolved",
        ObjectionState::Withdrawn => "withdrawn",
    }
}

fn text(value: &str) -> WireText {
    value.parse().expect("valid response text")
}
