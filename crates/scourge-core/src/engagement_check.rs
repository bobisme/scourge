//! `scourge engagement check`: find the stanzas that cannot support an oracle
//! before any lead exists (plan §4.6, F-51).
//!
//! The check is an operator command. It resolves every principal and property
//! against the compiled operation registry, prints its effects in the
//! `verify --plan` form, persists a run and request key (INV-12), and only
//! then sends: each principal's identity probe once, and each usable
//! property's plant and remove once. A removal is sent only for an object
//! whose creation the plant's own response established, by the same rule the
//! verifier's cleanup uses (INV-40). Each plant's cleanup obligation is
//! durable before the plant is sent, and names the object in flight before
//! its remove is sent, so a killed check leaves the objects it may own on
//! record for recovery and engagement close (INV-19). A removal answered with
//! a 2xx other than `204` is observed rather than trusted: one owner read of
//! the object's read route follows it, and only a `404` or `410` there
//! completes the removal (bn-3e9a). Request shapes, Teapot
//! dispatch, flow readback, canary minting and the creation and removal rules
//! are the verifier's own (`rounds`), never a second implementation.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    canonical::Sha256Digest,
    domain::{CleanupObjectOutcome, CleanupOwnership, Run},
    engagement::{EngagementSettings, Label, ManifestRevision, Principal, Property},
    ids::{SessionName, WireText},
    operations::{self, CheckResource, FieldSpec, IDENTITY_OPERATION, PropertyGap, Registry},
    operator_registry::{names_actor, put_actor},
    request::Invocation,
    rounds::{
        CanaryMint, OsEntropy, PlantCreate, RequestAction, RoundError, TargetOrigin,
        actor_item_url, actor_values_of, combine_effect, confirmed_removal_outcome, delete_url,
        identity_subject_at, item_url, plant_canaries, plant_delete_key, plant_key,
        plant_ownership, plant_response_id, removal_needs_confirmation, removal_outcome,
        teapot_dispatch, teapot_read,
    },
    store::{CheckCleanup, ENGAGEMENT_CHECK_COMMAND, RequestScope, RunAcceptance, Store},
    teapot::{FlowReference, FlowRole, GateRefusal, Teapot},
    template::Method,
    wire::{ActionEffect, Cleanup, Completeness, Effect, ErrorCode},
};

/// Why a stanza cannot support an oracle. The spelling is this command's
/// projection; every reason carries a frozen `scourge.response.v1` code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unusable {
    /// No declared plant field is a registered free-text field (F-51 first).
    NoCanaryField,
    /// `remove` names no registered removal for the resource (F-51 second).
    NoRemoveRoute,
    /// The plant's own response did not establish creation (F-51 third).
    CreationUnestablished,
    /// The resource is not in the compiled registry.
    UnregisteredResource,
    /// Some plant fields are not the registered free-text fields.
    UnregisteredField,
    /// `read`, `plant.operation`, `plant.id_from` or the identity probe is not
    /// the registered operation.
    UnregisteredOperation,
    /// The engagement does not allow the `plant` effect, so nothing is planted.
    PlantNotAllowed,
    /// The principal's session cannot be used by the instrument.
    SessionUnusable,
    /// The identity probe's response named no subject.
    IdentityUnestablished,
    /// Two principals' probes named the same subject.
    SameSubject,
}

impl Unusable {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoCanaryField => "no-canary-field",
            Self::NoRemoveRoute => "no-remove-route",
            Self::CreationUnestablished => "creation-unestablished",
            Self::UnregisteredResource => "unregistered-resource",
            Self::UnregisteredField => "unregistered-field",
            Self::UnregisteredOperation => "unregistered-operation",
            Self::PlantNotAllowed => "plant-not-allowed",
            Self::SessionUnusable => "session-unusable",
            Self::IdentityUnestablished => "identity-unestablished",
            Self::SameSubject => "same-subject",
        }
    }

    fn from_gap(gap: PropertyGap) -> Self {
        match gap {
            PropertyGap::UnregisteredResource => Self::UnregisteredResource,
            PropertyGap::NoCanaryField => Self::NoCanaryField,
            PropertyGap::UnregisteredField => Self::UnregisteredField,
            PropertyGap::NoRemoveRoute => Self::NoRemoveRoute,
            PropertyGap::UnregisteredOperation => Self::UnregisteredOperation,
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::NoCanaryField => {
                "No declared plant field is a registered free-text field, so a plant cannot carry a canary."
            }
            Self::NoRemoveRoute => {
                "remove names no registered removal for this resource, so a planted object could not be removed."
            }
            Self::CreationUnestablished => {
                "The plant's response did not establish that it created an object, so nothing was removed."
            }
            Self::UnregisteredResource => "The resource is not in the compiled operation registry.",
            Self::UnregisteredField => {
                "Some plant fields are not the registered free-text fields for this resource."
            }
            Self::UnregisteredOperation => {
                "An operation or selector is not the registered one for this stanza."
            }
            Self::PlantNotAllowed => {
                "allow_effects does not include plant, so nothing was planted."
            }
            Self::SessionUnusable => "The principal's session cannot be used by the instrument.",
            Self::IdentityUnestablished => "The identity probe's response named no subject.",
            Self::SameSubject => {
                "This principal's probe named the same subject as another principal."
            }
        }
    }
}

/// One stanza the check names, with a frozen code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StanzaFinding {
    /// `principal.LABEL` or `property.LABEL`.
    pub stanza: String,
    pub reason: Unusable,
    pub code: ErrorCode,
    pub detail: &'static str,
}

impl StanzaFinding {
    fn new(stanza: &str, reason: Unusable, code: ErrorCode) -> Self {
        Self {
            stanza: stanza.to_owned(),
            reason,
            code,
            detail: reason.detail(),
        }
    }

    fn static_gap(stanza: &str, reason: Unusable) -> Self {
        let code = match reason {
            Unusable::PlantNotAllowed => ErrorCode::ScopeRefused,
            _ => ErrorCode::CapabilityUnavailable,
        };
        Self::new(stanza, reason, code)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedProbe {
    pub stanza: String,
    pub principal: Label,
    session: SessionName,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedProperty {
    pub stanza: String,
    pub property: Label,
    pub owner: Label,
    pub plant: String,
    pub remove: String,
    /// The read operation that confirms a removal answered with a 2xx other
    /// than `204`.
    pub read: String,
    session: SessionName,
    collection: String,
    fields: Vec<FieldSpec>,
    shape: crate::operator_registry::Shape,
    read_path: String,
}

/// Everything the check will send, resolved before anything is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckPlan {
    pub probes: Vec<PlannedProbe>,
    pub properties: Vec<PlannedProperty>,
    /// Stanzas named before any traffic. They are not probed or planted.
    pub unusable: Vec<StanzaFinding>,
    required_enforcement: crate::engagement::RequiredEnforcement,
    identity_path: String,
    /// The JSON pointer of the identity subject in the probe response.
    identity_subject: String,
    /// Set only when operator entries extend the compiled registry.
    registry_digest: Option<Sha256Digest>,
}

/// An authenticated Teapot send reserves request, login and retry; the
/// verifier's compiled request bound counts each the same way.
const REQUESTS_PER_SEND: u64 = 3;

impl CheckPlan {
    /// Resolve a declaration against the compiled registry. `owner` is the
    /// principal that plants and removes, normally the operator-bound owner;
    /// the first principal by label otherwise.
    pub fn new(
        settings: &EngagementSettings,
        principals: &BTreeMap<Label, Principal>,
        properties: &BTreeMap<Label, Property>,
        owner: Option<&Label>,
    ) -> Self {
        Self::with_registry(None, settings, principals, properties, owner)
    }

    /// As [`CheckPlan::new`], against the compiled registry extended by the
    /// operator entries the verifier runtime binding pins.
    pub fn with_registry(
        operator: Option<&crate::operator_registry::OperatorRegistry>,
        settings: &EngagementSettings,
        principals: &BTreeMap<Label, Principal>,
        properties: &BTreeMap<Label, Property>,
        owner: Option<&Label>,
    ) -> Self {
        let registry = Registry::extended(operator);
        let mut unusable = Vec::new();
        let mut probes = Vec::new();
        let mut sessions = BTreeMap::new();
        for (label, principal) in principals {
            let stanza = format!("principal.{}", label.as_str());
            let session = verifier_session(principal);
            if let Some(session) = &session {
                sessions.insert(label.clone(), session.clone());
            }
            if !operations::registered_identity_probe(&principal.identity_probe) {
                unusable.push(StanzaFinding::static_gap(
                    &stanza,
                    Unusable::UnregisteredOperation,
                ));
                continue;
            }
            match session {
                Some(session) => probes.push(PlannedProbe {
                    stanza,
                    principal: label.clone(),
                    session,
                }),
                None => unusable.push(StanzaFinding::static_gap(
                    &stanza,
                    Unusable::SessionUnusable,
                )),
            }
        }
        let owner = owner
            .filter(|owner| principals.contains_key(*owner))
            .or_else(|| principals.keys().next())
            .cloned();
        let plant_allowed = settings.allow_effects.contains(&ActionEffect::Plant);
        let mut planned = Vec::new();
        for (label, property) in properties {
            let stanza = format!("property.{}", label.as_str());
            match registry.classify_property(property) {
                Err(gaps) => unusable.extend(
                    gaps.into_iter()
                        .map(|gap| StanzaFinding::static_gap(&stanza, Unusable::from_gap(gap))),
                ),
                Ok(_) if !plant_allowed => unusable.push(StanzaFinding::static_gap(
                    &stanza,
                    Unusable::PlantNotAllowed,
                )),
                Ok(CheckResource {
                    collection,
                    fields,
                    shape,
                    read_path,
                }) => {
                    let Some((owner, session)) = owner
                        .as_ref()
                        .and_then(|owner| Some((owner.clone(), sessions.get(owner)?.clone())))
                    else {
                        unusable.push(StanzaFinding::static_gap(
                            &stanza,
                            Unusable::SessionUnusable,
                        ));
                        continue;
                    };
                    planned.push(PlannedProperty {
                        stanza,
                        property: label.clone(),
                        owner,
                        plant: property.plant.operation.as_str().to_owned(),
                        remove: property.remove.as_str().to_owned(),
                        read: property.read.as_str().to_owned(),
                        session,
                        collection,
                        fields,
                        shape,
                        read_path,
                    });
                }
            }
        }
        Self {
            probes,
            properties: planned,
            unusable,
            required_enforcement: settings.required_enforcement,
            identity_path: registry.identity_path().to_owned(),
            identity_subject: registry.identity_subject().to_owned(),
            registry_digest: operator.map(|_| registry.digest()),
        }
    }

    /// The effect classes, in the form `verify --plan` prints them. A
    /// property's confirming read observes.
    pub fn effects(&self) -> Vec<ActionEffect> {
        let mut effects = Vec::new();
        if !self.probes.is_empty() || !self.properties.is_empty() {
            effects.push(ActionEffect::Observe);
        }
        if !self.properties.is_empty() {
            effects.push(ActionEffect::Plant);
        }
        effects
    }

    /// Sends, counting a removal that will be sent only if creation is
    /// established and the read that will be sent only if that removal is
    /// answered with a 2xx other than `204`.
    pub fn sends(&self) -> u64 {
        self.probes.len() as u64 + 3 * self.properties.len() as u64
    }

    /// The plan as printed before anything is sent: the `verify --plan`
    /// effect list and compiled request bound, then every dispatch.
    pub fn to_json(&self) -> Value {
        let mut dispatches = Vec::new();
        for probe in &self.probes {
            dispatches.push(json!({
                "flow": "I",
                "stanza": probe.stanza,
                "principal": probe.principal,
                "operation": IDENTITY_OPERATION,
                "effect": ActionEffect::Observe,
                "actions": 1,
            }));
        }
        for property in &self.properties {
            dispatches.push(json!({
                "flow": "P",
                "stanza": property.stanza,
                "principal": property.owner,
                "operation": property.plant,
                "effect": ActionEffect::Plant,
                "actions": 1,
            }));
            let mut remove = json!({
                "flow": "C",
                "stanza": property.stanza,
                "principal": property.owner,
                "operation": property.remove,
                "effect": ActionEffect::Plant,
                "actions": 1,
                "only_if": "creation_established",
            });
            // The delete route takes the delete key the create response
            // names, not the object key (bn-2pvh). The count is unchanged.
            if let Some(delete) = &property.shape.delete_key {
                remove["delete_key"] = json!(delete.key);
            }
            dispatches.push(remove);
            dispatches.push(json!({
                "flow": "C",
                "stanza": property.stanza,
                "principal": property.owner,
                "operation": property.read,
                "effect": ActionEffect::Observe,
                "actions": 1,
                "only_if": "removal_unconfirmed",
            }));
        }
        let summary = self
            .properties
            .iter()
            .map(|property| {
                format!(
                    "creates and removes one {} object as {owner}, and reads it once as {owner} if the removal answers a 2xx other than 204",
                    property.property.as_str(),
                    owner = property.owner.as_str()
                )
            })
            .chain(
                self.probes
                    .iter()
                    .map(|probe| format!("reads the identity of {}", probe.principal.as_str())),
            )
            .collect::<Vec<_>>();
        let mut plan = json!({
            "target_traffic": self.sends() > 0,
            "effects": self.effects(),
            "summary": summary,
            "dispatches": dispatches,
            "sends": self.sends(),
            "compiled_required_requests": self.sends() * REQUESTS_PER_SEND,
            "unusable": self.unusable,
        });
        if let (Some(digest), Some(object)) = (&self.registry_digest, plan.as_object_mut()) {
            object.insert("registry_digest".to_owned(), json!(digest));
        }
        plan
    }

    fn sessions(&self) -> Vec<SessionName> {
        self.probes
            .iter()
            .map(|probe| probe.session.clone())
            .chain(
                self.properties
                    .iter()
                    .map(|property| property.session.clone()),
            )
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn digest(&self) -> Sha256Digest {
        Sha256Digest::of(
            crate::wire::to_vec(&self.to_json())
                .unwrap_or_default()
                .as_slice(),
        )
    }
}

/// The session the verifier itself would use for this principal.
fn verifier_session(principal: &Principal) -> Option<SessionName> {
    operations::instrument_session(
        principal
            .verifier_session
            .as_ref()
            .unwrap_or(&principal.session)
            .as_str(),
    )
    .ok()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProbeOutcome {
    pub stanza: String,
    pub effect: Effect,
    pub status: Option<u16>,
    /// SHA-256 of the subject, never the subject itself.
    pub subject_digest: Option<Sha256Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RemoveOutcome {
    pub effect: Effect,
    pub status: Option<u16>,
    pub outcome: CleanupObjectOutcome,
    /// The owner read that followed a removal answered with a 2xx other than
    /// `204`. Absent when none was sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm: Option<ConfirmOutcome>,
}

/// What the confirming read of a removed object established.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfirmOutcome {
    pub effect: Effect,
    pub status: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PropertyOutcome {
    pub stanza: String,
    pub plant_effect: Effect,
    pub plant_status: Option<u16>,
    pub ownership: CleanupOwnership,
    /// Present only when the plant's response established creation. The
    /// registry admits only `[A-Za-z0-9_-]{1,256}`.
    pub object_id: Option<String>,
    /// The recorded value the removal's delete route took in place of the
    /// object key, when the resource declares a delete key (bn-2pvh).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete_key: Option<String>,
    /// Absent when no removal was sent.
    pub remove: Option<RemoveOutcome>,
}

#[derive(Clone, Debug)]
pub struct CheckReport {
    pub acceptance: RunAcceptance,
    pub probes: Vec<ProbeOutcome>,
    pub properties: Vec<PropertyOutcome>,
    /// Static findings first, then what the sends established.
    pub unusable: Vec<StanzaFinding>,
    pub effects: Effect,
    pub cleanup: Cleanup,
    /// Durable run state after settlement.
    pub run: Run,
}

impl CheckReport {
    /// The response code: none when every stanza is usable and nothing is
    /// owed; otherwise the most severe stanza code, with an unresolved
    /// removal as `EFFECT_UNKNOWN`.
    pub fn error_code(&self) -> Option<ErrorCode> {
        if !matches!(self.cleanup, Cleanup::Complete | Cleanup::NotRequired) {
            return Some(ErrorCode::EffectUnknown);
        }
        self.unusable
            .iter()
            .map(|finding| finding.code)
            .max_by_key(|code| code.exit_code())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "run_id": self.acceptance.run.id,
            "request_key": self.acceptance.run.request_key,
            "probes": self.probes,
            "properties": self.properties,
            "unusable": self.unusable,
            "effects": self.effects,
            "cleanup": self.cleanup,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CheckFailure {
    #[error("the instrument gate refused the check before any send")]
    Gate(Box<GateRefusal>),
    #[error("the check could not be persisted before any send")]
    Declare(crate::store::StoreError),
    /// After declaration. The run and its key are durable.
    #[error("the check run could not be recorded")]
    Record {
        acceptance: Box<RunAcceptance>,
        error: crate::store::StoreError,
        effects: Effect,
    },
}

impl CheckFailure {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Gate(refusal) => refusal.code(),
            Self::Declare(error) | Self::Record { error, .. } => error.error_code(),
        }
    }
}

/// One send's established outcome. `body` is the exact terminal response
/// body when that flow is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckReply {
    pub effect: Effect,
    pub status: Option<u16>,
    pub body: Option<Vec<u8>>,
}

impl CheckReply {
    pub(crate) fn unknown() -> Self {
        Self {
            effect: Effect::Unknown,
            status: None,
            body: None,
        }
    }
}

pub(crate) trait CheckIo {
    fn send(&mut self, action: &RequestAction) -> CheckReply;

    /// The rendered response head of the last send, when the target's
    /// answer is retained whole. Only a `Location` key needs it.
    fn head(&self) -> Option<&str> {
        None
    }
}

pub(crate) struct LiveCheckIo<'a> {
    teapot: &'a Teapot,
    head: Option<String>,
}

impl<'a> LiveCheckIo<'a> {
    pub(crate) fn new(teapot: &'a Teapot) -> Self {
        Self { teapot, head: None }
    }
}

impl CheckIo for LiveCheckIo<'_> {
    fn send(&mut self, action: &RequestAction) -> CheckReply {
        // A failed adapter call cannot prove nothing was sent.
        let Ok(receipt) = teapot_dispatch(self.teapot, action, None) else {
            return CheckReply::unknown();
        };
        let effect = combine_effect(Effect::None, receipt.dispatch);
        self.head = None;
        let mut head = None;
        let body = match receipt.flows.last() {
            Some(flow) if matches!(flow.role, FlowRole::Request | FlowRole::Retry) => {
                match flow.reference {
                    FlowReference::Retained(id) => teapot_read(self.teapot, id)
                        .ok()
                        .filter(|readback| {
                            readback.id == id
                                && readback.completeness == Completeness::Complete
                                && readback.status == receipt.status
                        })
                        .map(|readback| {
                            head = readback.response_head;
                            readback.response_body
                        }),
                    FlowReference::Missing => None,
                }
            }
            _ => None,
        };
        self.head = head;
        CheckReply {
            effect,
            status: receipt.status,
            body,
        }
    }

    fn head(&self) -> Option<&str> {
        self.head.as_deref()
    }
}

/// Run the check through the operator-bound Teapot. `emit` receives the plan
/// before the instrument gate, the run declaration or any send.
pub fn execute_live(
    store: &mut Store,
    scope: &RequestScope,
    manifest: &ManifestRevision,
    plan: &CheckPlan,
    teapot: &Teapot,
    origin: &TargetOrigin,
    emit: impl FnOnce(&CheckPlan),
) -> Result<CheckReport, CheckFailure> {
    let target = Target {
        manifest,
        origin,
        emit,
        gate: || {
            teapot
                .verifier_preflight(&plan.sessions(), plan.required_enforcement)
                .map(|_| ())
                .map_err(|refusal| CheckFailure::Gate(Box::new(refusal)))
        },
    };
    execute(
        store,
        scope,
        plan,
        target,
        &mut LiveCheckIo { teapot, head: None },
    )
}

/// What the check binds before it sends: the manifest revision, the
/// operator-bound origin, the plan printer and the instrument gate.
pub(crate) struct Target<'a, P, G> {
    pub manifest: &'a ManifestRevision,
    pub origin: &'a TargetOrigin,
    pub emit: P,
    pub gate: G,
}

pub(crate) fn execute<I, P, G>(
    store: &mut Store,
    scope: &RequestScope,
    plan: &CheckPlan,
    target: Target<'_, P, G>,
    io: &mut I,
) -> Result<CheckReport, CheckFailure>
where
    I: CheckIo,
    P: FnOnce(&CheckPlan),
    G: FnOnce() -> Result<(), CheckFailure>,
{
    let Target {
        manifest,
        origin,
        emit,
        gate,
    } = target;
    // The effects are printed before the gate, the declaration or any send.
    emit(plan);
    if plan.sends() > 0 {
        gate()?;
    }
    // INV-12: the run and its key are durable before any external effect.
    let input = Invocation::new(
        ENGAGEMENT_CHECK_COMMAND,
        json!({
            "engagement_revision": Value::Null,
            "manifest_digest": manifest.digest(),
            "plan_digest": plan.digest(),
        }),
    )
    .normalize()
    .map_err(|_| CheckFailure::Declare(crate::store::StoreError::Schema))?;
    let run = Run::declare(scope.engagement.clone(), plan.digest());
    let acceptance = store
        .declare_request(scope, &input, &run)
        .map_err(CheckFailure::Declare)?;
    let record_failure = |error, effects| CheckFailure::Record {
        acceptance: Box::new(acceptance.clone()),
        error,
        effects,
    };
    store
        .start_engagement_check(&acceptance.run.id)
        .map_err(|error| record_failure(error, Effect::None))?;

    let mut effects = Effect::None;
    let mut unusable = plan.unusable.clone();
    let mut probes = Vec::new();
    let mut subjects: BTreeMap<String, String> = BTreeMap::new();
    // Each principal's own probe response: a confirming read keyed by the
    // owner's container takes the owner's values from it (bn-3msb).
    let mut identities: BTreeMap<Label, Vec<u8>> = BTreeMap::new();
    let identity = origin.join(&plan.identity_path);
    for probe in &plan.probes {
        let reply = match &identity {
            Ok(url) => io.send(&RequestAction::send(
                Method::Get,
                url.clone(),
                probe.session.clone(),
            )),
            Err(_) => CheckReply {
                effect: Effect::None,
                status: None,
                body: None,
            },
        };
        effects = merge(effects, reply.effect);
        let subject = reply
            .body
            .as_deref()
            .and_then(|body| identity_subject_at(body, &plan.identity_subject));
        if let Some(body) = &reply.body {
            identities.insert(probe.principal.clone(), body.clone());
        }
        match &subject {
            None => unusable.push(StanzaFinding::new(
                &probe.stanza,
                Unusable::IdentityUnestablished,
                ErrorCode::IdentityUnestablished,
            )),
            Some(subject) => {
                if subjects.contains_key(subject) {
                    unusable.push(StanzaFinding::new(
                        &probe.stanza,
                        Unusable::SameSubject,
                        ErrorCode::IdentityUnestablished,
                    ));
                } else {
                    subjects.insert(subject.clone(), probe.stanza.clone());
                }
            }
        }
        probes.push(ProbeOutcome {
            stanza: probe.stanza.clone(),
            effect: reply.effect,
            status: reply.status,
            subject_digest: subject.map(|subject| Sha256Digest::of(subject.as_bytes())),
        });
    }

    let mut mint = CanaryMint::new(OsEntropy);
    let mut properties = Vec::new();
    for property in &plan.properties {
        // A read route keyed by the owner's own container needs the owner's
        // values from its probe; without them nothing is planted, so no
        // object is left that its confirming read could not reach.
        let owner_actor = actor_values_of(
            &property.shape,
            identities.get(&property.owner).map(Vec::as_slice),
        );
        if names_actor(&property.read_path)
            && put_actor(&property.read_path, &owner_actor).is_none()
        {
            unusable.push(StanzaFinding::new(
                &property.stanza,
                Unusable::IdentityUnestablished,
                ErrorCode::IdentityUnestablished,
            ));
            continue;
        }
        // A create that names `{nonce}` is sent, and its key read, with a
        // fresh nonce put in, as a verify's plant is.
        let plant = PlantCreate::of(&property.shape, &property.collection, origin, &mut mint);
        let actions = plant
            .as_ref()
            .map_err(|_| RoundError::Wire)
            .and_then(|plant| {
                let canaries = plant_canaries(&property.fields, &mut mint)?;
                plant.actions(property.session.clone(), &canaries)
            })
            .ok();
        let shape = plant.as_ref().map_or(&property.shape, |plant| &plant.shape);
        // INV-19: the plant's obligation is durable before the plant can
        // create anything, so a check killed during the send still lists it.
        let mut obligation = CheckCleanup::intent(property.property.clone());
        store
            .record_check_cleanup(&acceptance.run.id, &obligation)
            .map_err(|error| record_failure(error, effects))?;
        // A resource's setup steps (M3.7) are sent first, in order, each
        // with the values earlier steps bound; one that binds nothing stops
        // the plant before its create, which then created nothing. What the
        // setup steps made is not removed.
        let mut reply = CheckReply {
            effect: Effect::None,
            status: None,
            body: None,
        };
        let mut created = false;
        let mut bound = std::collections::BTreeMap::new();
        for planned in actions.iter().flatten() {
            let Some(action) = planned.sent_with(&bound) else {
                break;
            };
            reply = io.send(&action);
            effects = merge(effects, reply.effect);
            match planned.setup_answer(reply.effect, reply.status, reply.body.as_deref()) {
                Some(Some(values)) => bound.extend(values),
                Some(None) => break,
                None => created = true,
            }
        }
        // A declared delete key the response does not name leaves creation
        // unestablished: no removal could reach the object (bn-2pvh).
        let delete_key = plant_delete_key(shape, reply.body.as_deref(), io.head());
        let (ownership, id) = if !created {
            (CleanupOwnership::NotCreated, None)
        } else {
            plant_ownership(
                shape,
                reply.effect,
                reply.status,
                if shape.lenient {
                    plant_key(shape, reply.body.as_deref(), io.head())
                } else {
                    reply.body.as_deref().and_then(plant_response_id)
                }
                .filter(|_| delete_key.is_ok()),
            )
        };
        obligation.ownership = ownership;
        obligation.object_id = id.clone();
        // Recorded with the object key, in the same write: the removal below
        // and any recovery use this value and never derive it again.
        obligation.delete_key = delete_key.ok().flatten().filter(|_| id.is_some());
        if ownership == CleanupOwnership::NotCreated {
            obligation.outcome = CleanupObjectOutcome::NotRequired;
        }
        store
            .record_check_cleanup(&acceptance.run.id, &obligation)
            .map_err(|error| record_failure(error, effects))?;
        let mut outcome = PropertyOutcome {
            stanza: property.stanza.clone(),
            plant_effect: reply.effect,
            plant_status: reply.status,
            ownership,
            object_id: id.clone(),
            delete_key: obligation.delete_key.clone(),
            remove: None,
        };
        match (ownership, id) {
            (CleanupOwnership::Established, Some(id)) => {
                // The delete route takes the recorded delete key when the
                // resource declares one; the confirming read below always
                // takes the object key.
                let remove = match &obligation.delete_key {
                    Some(key) => delete_url(origin, &property.shape.delete, key),
                    None => item_url(origin, &property.shape.delete, &id),
                }
                .map(|url| RequestAction::send(Method::Delete, url, property.session.clone()))
                .map_err(|_: RoundError| ());
                // The named object is in flight before its remove is sent.
                obligation.outcome = CleanupObjectOutcome::InFlight;
                store
                    .record_check_cleanup(&acceptance.run.id, &obligation)
                    .map_err(|error| record_failure(error, effects))?;
                let reply = match &remove {
                    Ok(action) => io.send(action),
                    Err(()) => CheckReply {
                        effect: Effect::None,
                        status: None,
                        body: None,
                    },
                };
                effects = merge(effects, reply.effect);
                obligation.outcome =
                    removal_outcome(reply.effect, reply.status, reply.body.is_some());
                // The removal's own answer is kept on the obligation with the
                // outcome that settles it (bn-2pfw).
                obligation.response_status =
                    reply.status.filter(|_| reply.effect == Effect::Observed);
                // A 2xx other than 204 is observed, not trusted: exactly one
                // owner read of the object's read route, sent once and never
                // repeated. The object stays in flight until it answers.
                let mut confirm = None;
                if removal_needs_confirmation(reply.effect, reply.status, reply.body.is_some()) {
                    let read = actor_item_url(origin, &property.read_path, &id, &owner_actor)
                        .map(|url| RequestAction::send(Method::Get, url, property.session.clone()));
                    let answer = match &read {
                        Ok(action) => io.send(action),
                        Err(_) => CheckReply {
                            effect: Effect::None,
                            status: None,
                            body: None,
                        },
                    };
                    effects = merge(effects, answer.effect);
                    obligation.outcome = confirmed_removal_outcome(
                        answer.effect,
                        answer.status,
                        answer.body.is_some(),
                    );
                    // The read's own status is kept with the removal's, so the
                    // store can check a complete row was confirmed (bn-37lp).
                    obligation.confirm_status =
                        answer.status.filter(|_| answer.effect == Effect::Observed);
                    confirm = Some(ConfirmOutcome {
                        effect: answer.effect,
                        status: answer.status,
                    });
                }
                store
                    .record_check_cleanup(&acceptance.run.id, &obligation)
                    .map_err(|error| record_failure(error, effects))?;
                outcome.remove = Some(RemoveOutcome {
                    effect: reply.effect,
                    status: reply.status,
                    outcome: obligation.outcome,
                    confirm,
                });
            }
            (ownership, _) => unusable.push(StanzaFinding::new(
                &property.stanza,
                Unusable::CreationUnestablished,
                if ownership == CleanupOwnership::Unknown {
                    ErrorCode::EffectUnknown
                } else {
                    ErrorCode::CapabilityUnavailable
                },
            )),
        }
        properties.push(outcome);
    }

    store
        .settle_engagement_check(&acceptance.run.id, effects)
        .map_err(|error| record_failure(error, effects))?;
    let run = store
        .recover_run(&acceptance.run.id)
        .map_err(|error| record_failure(error, effects))?;
    Ok(CheckReport {
        acceptance,
        probes,
        properties,
        unusable,
        effects,
        cleanup: run.cleanup,
        run,
    })
}

fn merge(current: Effect, next: Effect) -> Effect {
    match (current, next) {
        (Effect::Unknown, _) | (_, Effect::Unknown) => Effect::Unknown,
        (Effect::Observed, _) | (_, Effect::Observed) => Effect::Observed,
        _ => Effect::None,
    }
}

/// Wire text helper for callers that render a stanza list.
pub fn stanza_list(findings: &[StanzaFinding]) -> Option<WireText> {
    if findings.is_empty() {
        return None;
    }
    let names = findings
        .iter()
        .map(|finding| format!("{} ({})", finding.stanza, finding.reason.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    format!("Stanzas that cannot support an oracle: {names}.")
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
