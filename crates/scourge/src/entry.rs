//! Bounded read-only orientation over a resolved operator binding.

use std::{
    collections::BTreeMap,
    io::{self, Write},
};

use clap::{Args, ValueEnum};
use scourge_core::{
    canonical::Sha256Digest,
    engagement::EngagementDraft,
    ids::{EngagementId, RunId, VerificationId},
    response::Context,
    store::{
        checks::Stage,
        entry::{AttentionReason, EntrySnapshot, TeapotObservation, teapot_route_digest},
    },
    teapot::native_session,
    template::{SlotKind, SlotName, SuppliedBy, Templates},
    wire::{
        Action, ActionEffect, Advice, AdviceLevel, Custody, Diagnostic, ErrorCode, ResponseV1,
        Transport, TransportKind,
    },
    workspace::{BoundWorkspace, TrustedPrincipalSlot, WorkspaceError},
};
use serde_json::{Value, json};

use crate::{Format, boundary, shell_quote, workspace_failure};

/// The static entry screen (plan §8.1). It lists only commands this build
/// ships; a test checks it against [`workflow`] with the generic lead line.
pub(crate) const ORIENTATION: &str =
    "scourge: verify security findings. You explore; scourge proves.
Explore  use teapot directly (teapot guide)
Record   scourge lead add \"what you saw\" --class CLASS --property PROPERTY --slot NAME=VALUE
Check    scourge verify LEAD --plan    shows the experiment; sends nothing
Verify   scourge verify LEAD           runs it with independent controls
Inspect  scourge show ID | scourge list | scourge next
New workspace: scourge init PATH --engagement FILE    Tutorial: scourge demo PATH";
const PURPOSE: &str = "scourge: verify security findings. You explore; scourge proves.";
const WORKFLOW: [&str; 4] = [
    "Explore  use teapot directly (teapot guide)",
    "Check    scourge verify LEAD --plan    shows the experiment; sends nothing",
    "Verify   scourge verify LEAD           runs it with independent controls",
    "Inspect  scourge show ID | scourge list | scourge next",
];
/// The Explore line when the engagement's Teapot project is bound. The
/// prefix holds three absolute paths, so it is printed by the setup page,
/// which has room for it, not by this 2 KiB screen.
const EXPLORE_BOUND: &str =
    "Explore  teapot via the bound engine only: scourge status --details setup prints the command";
/// What an explorer must not do to the engine Scourge verifies through.
pub(crate) const ENGINE_RULE: &str = "Scourge verifies through this running engine. Do not run proxy start, proxy stop, pass attach or projects init on its project, and never delete its .teapot/lock.";
#[cfg(test)]
const START: &str =
    "New workspace: scourge init PATH --engagement FILE    Tutorial: scourge demo PATH";
pub(crate) const CLOSING: &str =
    "A lead is free to record. Only scourge verify can make a finding verified.";
const AUTHORITY_ADVICE: &str = "No operator-bound verifier runtime or transport. Lead add and verify --plan work; live verify needs the operator to bind one.";
pub(crate) const LEAD_CAVEAT: &str =
    "A lead is an observation. Verification requires independent controls and retained evidence.";
pub(crate) const STATE_CAVEAT: &str = "Pass validity and current findings require separate evidence. Shared custody allows the same account to alter its local state.";
const TEAPOT_CAVEAT: &str =
    "A Teapot finding or Teapot lead is a discovery input. Verification requires Scourge evidence.";
pub(crate) const UNKNOWN_EFFECTS: &str = "Effects are unknown. Review the run before continuing.";
pub(crate) const DISPOSED_UNKNOWN_EFFECTS: &str = "Effects are unknown. The operator disposed of the run by name, so it no longer blocks other runs; its effects stay unknown.";
pub(crate) const PENDING_CLEANUP: &str = "Cleanup remains owed. Review the run before continuing.";
pub(crate) const BROKEN_CHAIN: &str =
    "The local record chain is broken. Resolve integrity before continuing.";
const UNREADABLE_STORE: &str =
    "Coordination state is unavailable. Counts and run state are withheld.";
const UNCHECKED_TRANSPORT: &str = "Transport reachability is unestablished.";
const UNREADABLE_OBSERVATIONS: &str = "Recorded transport observations are unavailable.";
const SIZE: usize = 2048;
const BRIEF_LABELS: usize = 3;
const BRIEF_LABEL_BYTES: usize = 110;
const DETAIL_LABELS: usize = 12;
const DETAIL_LABEL_BYTES: usize = 360;

#[derive(Args, Clone, Debug, Default, Eq, PartialEq)]
pub struct EntryArgs {
    /// Read a page of setup, engagement names, records or transport state.
    #[arg(long)]
    details: Option<Details>,
    /// Skip this many entries in the selected detail view.
    #[arg(long, requires = "details", default_value_t = 0)]
    offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Details {
    Setup,
    Engagements,
    Records,
    Transport,
}

pub(crate) fn unbound(context: &Context) -> ResponseV1 {
    let mut response = context.blocked(vec![ErrorCode::WorkspaceUnbound]);
    response
        .extensions
        .insert("orientation".into(), ORIENTATION.into());
    response
        .extensions
        .insert("caveats".into(), json!([LEAD_CAVEAT]));
    response.extensions.insert("closing".into(), CLOSING.into());
    response
        .next
        .push(action(&Context::default(), &["init", "--help"]));
    response
}

/// The principal slots the operator's verifier runtime binds for one
/// engagement. The resolver gives a slot one supplier: a lead that supplies
/// a slot the runtime binds is `INPUT_AMBIGUOUS`, even with an equal value
/// (plan §6.2, the record says who supplied each slot). The demo binds
/// `owner` this way.
pub(crate) fn operator_slots(
    workspace: Option<&BoundWorkspace>,
    engagement: &str,
) -> BTreeMap<SlotName, TrustedPrincipalSlot> {
    workspace
        .and_then(|workspace| workspace.authority.verifier_runtime.get(engagement))
        .map(|runtime| runtime.principal_slots.clone())
        .unwrap_or_default()
}

/// The words after `scourge lead add TEXT`, with the class and lead-supplied
/// slot names taken from the compiled template registry's read class. Values stay
/// placeholders: the declared properties and principals are listed by
/// `status --details setup`, and nothing here selects one. A slot the
/// operator's runtime binds is left out, because a lead cannot supply it too.
pub(crate) fn lead_template_words(
    operator: &BTreeMap<SlotName, TrustedPrincipalSlot>,
) -> Vec<String> {
    // The suggested lead is the one class whose treatments only read; a
    // state-change claim needs `mutate` and is chosen explicitly.
    let registry = Templates::registry()
        .iter()
        .filter(|template| {
            !template
                .effect_profile()
                .contains(&scourge_core::wire::ActionEffect::Mutate)
        })
        .collect::<Vec<_>>();
    let [template] = registry.as_slice() else {
        return [
            "--class",
            "CLASS",
            "--property",
            "PROPERTY",
            "--slot",
            "NAME=VALUE",
        ]
        .map(str::to_owned)
        .to_vec();
    };
    let mut words = vec![
        "--class".to_owned(),
        template.claim_class().as_str().to_owned(),
    ];
    let slots = &template.template.slots;
    if slots
        .values()
        .any(|declaration| declaration.kind == SlotKind::Property)
    {
        words.extend(["--property".to_owned(), "PROPERTY".to_owned()]);
    }
    for (name, declaration) in slots {
        // An optional read route (bn-b9xy) is not part of the minimal form.
        if !scourge_core::template::property_fills(name, declaration)
            && declaration.supplied_by.contains(&SuppliedBy::Lead)
            && !operator.contains_key(name)
        {
            let placeholder = if declaration.kind == SlotKind::Principal {
                "PRINCIPAL"
            } else {
                "VALUE"
            };
            words.extend([
                "--slot".to_owned(),
                format!("{}={placeholder}", name.as_str()),
            ]);
        }
    }
    words
}

/// The `lead add --help` footer. The slots it names come from the compiled
/// template's own declarations: only a non-property slot declared
/// `supplied_by` lead is listed, so a slot only the operator supplies never
/// appears. A lead-suppliable slot can still be bound by the operator's
/// verifier runtime; the text says so and says what to do (bn-1v4d).
pub(crate) fn lead_add_after_help() -> &'static str {
    static HELP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let words = lead_template_words(&BTreeMap::new());
        let mut supplied = Templates::registry()
            .iter()
            .flat_map(|template| template.template.slots.iter())
            .filter(|(_, declaration)| {
                declaration.kind != SlotKind::Property
                    && declaration.supplied_by.contains(&SuppliedBy::Lead)
            })
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        supplied.sort_unstable();
        supplied.dedup();
        // A selector the declared property fills when no one supplies it
        // (`read`, bn-b9xy) is optional for a lead: say what it chooses.
        let route = Templates::registry()
            .iter()
            .flat_map(|template| template.template.slots.iter())
            .any(|(name, declaration)| {
                declaration.kind == SlotKind::Selector
                    && declaration.supplied_by.contains(&SuppliedBy::Lead)
                    && scourge_core::template::property_fills(name, declaration)
            });
        let route = if route {
            " read is optional: without it the verifier reads through the property's own read route. A flaw reachable only on another read route of the same object (an export or page the operator registry documents as alt_reads) needs --slot read=operation.RESOURCE.read.NAME; a route the registry does not document for the property's resource is refused with METHOD_REFUSED, and refused_read_route lists the documented ones."
        } else {
            ""
        };
        format!(
            "Example:\n  scourge lead add \"what you saw\" {}\n\nA lead may supply only these slots: {}. The operator's verifier runtime can bind any of them (the demo binds owner); a slot it binds is runtime-bound, and a lead that supplies it too is refused with INPUT_AMBIGUOUS. scourge status prints the lead line for this workspace without the runtime-bound slots and lists them under operator_slots: leave those out. Every other slot is the operator's and is never passed with --slot.{route}\n\nscourge status --details setup lists the declared classes, properties and principals. Explore the target first (teapot guide), only by the route scourge status --details setup prints: the bound engine, or the relay in isolated custody. Then follow next: scourge verify LEAD --plan.",
            words.join(" "),
            supplied.join(", ")
        )
    });
    HELP.as_str()
}

/// The entry screen's purpose and workflow lines with a catalog-derived lead
/// line.
pub(crate) fn workflow(lead: &[String]) -> String {
    workflow_with(lead, WORKFLOW[0])
}

fn workflow_with(lead: &[String], explore: &str) -> String {
    let mut lines = vec![PURPOSE.to_owned(), explore.to_owned()];
    lines.push(format!(
        "Record   scourge lead add \"what you saw\" {}",
        lead.join(" ")
    ));
    lines.extend(WORKFLOW[1..].iter().map(|line| (*line).to_owned()));
    lines.join("\n")
}

/// A structured `lead add` template. It is not an action: its placeholders
/// must be replaced with the observation and declared catalog names.
pub(crate) fn lead_template(
    context: &Context,
    operator: &BTreeMap<SlotName, TrustedPrincipalSlot>,
) -> Value {
    lead_template_with(context, operator, "teapot guide")
}

fn lead_template_with(
    context: &Context,
    operator: &BTreeMap<SlotName, TrustedPrincipalSlot>,
    explore: &str,
) -> Value {
    let mut words = vec!["lead".to_owned(), "add".to_owned(), "TEXT".to_owned()];
    words.extend(lead_template_words(operator));
    let argv = context
        .action(
            ActionEffect::None,
            words
                .iter()
                .map(|word| word.parse().expect("valid template word")),
        )
        .argv;
    let mut template = json!({
        "argv": argv,
        "placeholders": {
            "TEXT": "a short description of what you observed",
            "PROPERTY": "a name from setup.properties (scourge status --details setup)",
            "PRINCIPAL": "a name from setup.principals (scourge status --details setup)",
        },
        "explore": explore,
        "then": "scourge verify LEAD --plan",
    });
    if !operator.is_empty() {
        // Say why a template slot is absent: the runtime already binds it.
        template["operator_slots"] = operator_slots_json(operator);
    }
    template
}

/// `{"owner": {"principal": "alice", "supplied_by": "scourge-demo"}}`.
pub(crate) fn operator_slots_json(operator: &BTreeMap<SlotName, TrustedPrincipalSlot>) -> Value {
    operator
        .iter()
        .map(|(name, slot)| {
            (
                name.as_str().to_owned(),
                json!({"principal": slot.principal.as_str(), "supplied_by": slot.provenance}),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// How to reach the engagement's bound Teapot project and engine, taken
/// only from operator authority and the declared principals.
pub(crate) struct Explore {
    /// `env NAME=VALUE ... TEAPOT --project PROJECT`; a Teapot command follows.
    argv: Vec<String>,
    /// Declared principal and its native exploration session name.
    sessions: Vec<(String, String)>,
    /// The bound target origin, when a verifier runtime declares one.
    target: Option<String>,
    recovery: String,
}

impl Explore {
    pub(crate) fn from_workspace(
        workspace: &BoundWorkspace,
        engagement: &str,
        draft: &EngagementDraft,
    ) -> Option<Self> {
        let binding = workspace
            .authority
            .teapot_projects
            .get(draft.settings().instrument.project.as_str())?;
        let argv = binding.exploration_argv()?;
        let sessions = draft
            .principals()
            .iter()
            .filter_map(|(label, principal)| {
                let session = native_session(principal.session.as_str())?;
                Some((label.as_str().to_owned(), session.as_str().to_owned()))
            })
            .collect();
        let target = workspace
            .authority
            .verifier_runtime
            .get(engagement)
            .map(|runtime| runtime.origin.as_str().to_owned());
        Some(Self {
            argv,
            sessions,
            target,
            recovery: engine_recovery(workspace),
        })
    }

    fn json(&self) -> Value {
        json!({
            "argv": self.argv,
            "then": "a teapot command, e.g. flows list or requests send GET URL --session SESSION",
            "sessions": self.sessions.iter().map(|(principal, session)| json!({
                "principal": principal, "session": session,
            })).collect::<Vec<_>>(),
            "target": self.target,
            "rule": ENGINE_RULE,
            "recovery": self.recovery,
        })
    }
}

/// The recovery step when the bound engine has been stopped or replaced.
/// Scourge cannot restart an operator's engine; it can name who can.
pub(crate) fn engine_recovery(workspace: &BoundWorkspace) -> String {
    match &workspace.authority.demo {
        Some(demo) if demo.ordinary_control().is_some() => format!(
            "Restart the demo: scourge demo --stop -- {} (it cannot confirm a stop once the engine has exited), then scourge demo NEW_PATH.",
            shell_quote(&workspace.root.to_string_lossy())
        ),
        Some(_) => {
            "The evaluator owns this demo engine; only it can restart it. Report the disturbance."
                .to_owned()
        }
        None => "Ask the operator to restart and rebind the engine; scourge doctor shows the recorded checks.".to_owned(),
    }
}

pub(crate) fn bound(
    mut context: Context,
    workspace: &BoundWorkspace,
    selector: Option<&EngagementId>,
    args: &EntryArgs,
) -> ResponseV1 {
    if context.workspace.is_none() {
        let mut response = context.blocked(vec![ErrorCode::CapabilityUnavailable]);
        response.extensions.insert(
            "caveats".into(),
            json!(["The workspace path cannot be represented in a command argument."]),
        );
        response
            .next
            .push(action(&Context::default(), &["status", "--help"]));
        return response;
    }
    let (name, declaration) = match workspace.select_engagement(selector.map(EngagementId::as_str))
    {
        Ok(selected) => selected,
        Err(WorkspaceError::EngagementRequired) => {
            return choose_engagement(context, workspace, args);
        }
        Err(error) => return workspace_failure(&context, error),
    };
    let engagement = name.parse().expect("validated engagement identity");
    context.engagement = Some(engagement);
    if args.details == Some(Details::Engagements) {
        return choose_engagement(context, workspace, args);
    }
    let draft = if declaration
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        == Some(b'{')
    {
        EngagementDraft::parse_json(declaration)
    } else {
        EngagementDraft::parse_toml(declaration)
    };
    let Ok(draft) = draft else {
        return workspace_failure(&context, WorkspaceError::InvalidEngagement);
    };
    let route = Route::from_workspace(workspace, draft.settings().instrument.project.as_str());
    let snapshot = load(workspace, &context, route.as_ref(), args);
    let verifier_bound = workspace.authority.verifier_runtime.contains_key(name);
    let operator = operator_slots(Some(workspace), name);
    // The engagement's required custody selects the tier. In the isolated
    // tier the worker explores only through the relay (bn-13w6), so the
    // bound engine's argv, which names its control socket, is never built.
    let tier = if draft.settings().required_custody == Custody::Isolated {
        let target = workspace
            .authority
            .verifier_runtime
            .get(name)
            .map(|runtime| runtime.origin.as_str().to_owned());
        Tier::Isolated(boundary::setup(
            workspace,
            target.as_deref(),
            args.details == Some(Details::Setup),
        ))
    } else {
        Tier::Shared(Explore::from_workspace(workspace, name, &draft))
    };
    let mut response = project(
        &context,
        args,
        &draft,
        route.as_ref(),
        verifier_bound,
        &operator,
        &tier,
        snapshot,
    );
    if matches!(args.details, None | Some(Details::Setup))
        && let Some(mismatch) = workspace.verifier_runtime_mismatch(name)
        // Without any runtime in the workspace, AUTHORITY_REQUIRED says it.
        && mismatch.runtime_of.is_some()
    {
        response.advice.push(mismatch_advice(&mismatch));
        response
            .extensions
            .insert("verifier_runtime".into(), mismatch_json(&mismatch));
    }
    response
}

/// The same mismatch as one advice line, for text output.
pub(crate) fn mismatch_advice(mismatch: &scourge_core::workspace::RuntimeMismatch) -> Advice {
    Advice {
        level: AdviceLevel::Warn,
        r#type: "verifier-runtime-unbound"
            .parse()
            .expect("valid advice type"),
        message: format!(
            "No verifier runtime for this engagement ({}). {}",
            mismatch.item, mismatch.repair
        )
        .parse()
        .expect("valid advice text"),
    }
}

/// Why the selected engagement has no verifier runtime, with the repair.
pub(crate) fn mismatch_json(mismatch: &scourge_core::workspace::RuntimeMismatch) -> Value {
    let mut value = serde_json::to_value(mismatch).expect("mismatch serializes");
    value["status"] = "unbound".into();
    value
}

fn choose_engagement(context: Context, workspace: &BoundWorkspace, args: &EntryArgs) -> ResponseV1 {
    let mut response = context.success("bound");
    let mut caveats = vec![LEAD_CAVEAT];
    if context.engagement.is_none() {
        response.blockers.push(ErrorCode::EngagementRequired);
        caveats.push("Select an engagement with its operator-assigned name.");
    }
    let page = page(workspace.engagements(), args, Details::Engagements);
    response
        .extensions
        .insert("engagements".into(), json!(page.names));
    response
        .extensions
        .insert("engagements_omitted".into(), json!(page.omitted));
    response
        .extensions
        .insert("engagements_offset".into(), json!(page.offset));
    let next = if args.details != Some(Details::Engagements) {
        action(&context, &["status", "--details", "engagements"])
    } else if let Some(offset) = page.next_offset {
        action(
            &context,
            &[
                "status",
                "--details",
                "engagements",
                "--offset",
                &offset.to_string(),
            ],
        )
    } else {
        action(&Context::default(), &["engagement", "show", "--help"])
    };
    response.next.push(next);
    response.extensions.insert("caveats".into(), json!(caveats));
    response
}

/// How the selected engagement's worker explores.
enum Tier {
    /// Through the bound engine, when its Teapot project is bound.
    Shared(Option<Explore>),
    /// Through the relay only; the printed worker boundary setup.
    Isolated(Value),
}

struct Route<'a> {
    kind: TransportKind,
    endpoint: &'a str,
    digest: Sha256Digest,
}

impl<'a> Route<'a> {
    fn from_workspace(workspace: &'a BoundWorkspace, project: &str) -> Option<Self> {
        let (kind, endpoint) = [
            (TransportKind::Broker, "broker"),
            (TransportKind::Proxy, "proxy"),
            (TransportKind::TeapotProject, "teapot"),
        ]
        .into_iter()
        .find_map(|(kind, key)| Some((kind, workspace.authority.sockets.get(key)?.to_str()?)))?;
        let digest = teapot_route_digest(kind, endpoint, project);
        Some(Self {
            kind,
            endpoint,
            digest,
        })
    }
}

#[derive(Default)]
struct CachedStatus {
    snapshot: EntrySnapshot,
    teapot: Option<TeapotObservation>,
    transport_checked: bool,
    diagnostic: Option<Diagnostic>,
    transport_blocker: Option<ErrorCode>,
    record_ids: Vec<VerificationId>,
    /// The newest work links and the total (M3.6c), default view only.
    work_links: (Vec<scourge_core::store::work_links::WorkLink>, usize),
}

/// The most work links status names; `scourge work list` lists the rest.
const STATUS_WORK_LINKS: usize = 8;

fn load(
    workspace: &BoundWorkspace,
    context: &Context,
    route: Option<&Route<'_>>,
    args: &EntryArgs,
) -> Result<CachedStatus, ErrorCode> {
    let engagement = context.engagement.clone().expect("selected engagement");
    let store = workspace
        .open_coordination()
        .map_err(|error| error.code())?;
    store
        .snapshot(|snapshot| {
            let scope = snapshot.scope(engagement)?;
            let mut status = CachedStatus {
                snapshot: scope.entry_status()?,
                ..CachedStatus::default()
            };
            if args.details.is_none() {
                let (mut links, total) = scope.work_links()?;
                links.truncate(STATUS_WORK_LINKS);
                status.work_links = (links, total);
            }
            if args.details == Some(Details::Records) {
                let offset = u32::try_from(args.offset).unwrap_or(u32::MAX);
                status.record_ids = scope.entry_record_ids(DETAIL_LABELS as u32, offset)?;
            }
            if let Some(route) = route {
                let observations = scope.teapot_entry_observation(&route.digest);
                let checks = scope.recorded_checks();
                status.transport_blocker = observations
                    .as_ref()
                    .err()
                    .or(checks.as_ref().err())
                    .map(|error| error.error_code());
                status.teapot = observations.ok().flatten();
                let describe = checks
                    .ok()
                    .flatten()
                    .into_iter()
                    .flatten()
                    .find(|view| view.check.stage == Stage::Describe);
                status.transport_checked = describe.is_some();
                status.diagnostic = describe.and_then(|view| view.check.diagnostic());
            }
            Ok(status)
        })
        .map_err(|error| error.error_code())
}

#[allow(clippy::too_many_arguments)]
fn project(
    context: &Context,
    args: &EntryArgs,
    draft: &EngagementDraft,
    route: Option<&Route<'_>>,
    verifier_bound: bool,
    operator: &BTreeMap<SlotName, TrustedPrincipalSlot>,
    tier: &Tier,
    cached: Result<CachedStatus, ErrorCode>,
) -> ResponseV1 {
    let mut response = context.success("bound");
    let isolated = matches!(tier, Tier::Isolated(_));
    let mut caveats = vec![
        LEAD_CAVEAT,
        if isolated {
            boundary::STATE_CAVEAT
        } else {
            STATE_CAVEAT
        },
    ];
    let mut next = action(context, &["status", "--details", "setup"]);
    let mut setup_complete = false;
    if args.details.is_none() {
        let words = lead_template_words(operator);
        let orientation = match tier {
            Tier::Isolated(_) => workflow_with(&words, boundary::EXPLORE),
            Tier::Shared(Some(_)) => workflow_with(&words, EXPLORE_BOUND),
            Tier::Shared(None) => workflow(&words),
        };
        response
            .extensions
            .insert("orientation".into(), orientation.into());
        response.extensions.insert("closing".into(), CLOSING.into());
    }
    if args.details == Some(Details::Setup) {
        match tier {
            Tier::Shared(Some(explore)) => {
                response.extensions.insert("explore".into(), explore.json());
            }
            Tier::Isolated(setup) => {
                response
                    .extensions
                    .insert("worker_boundary".into(), setup.clone());
            }
            Tier::Shared(None) => {}
        }
    }
    if let Some(route) = route {
        // An isolated worker reaches nothing but the broker, so no other
        // route, such as an instrument control socket, is named to it.
        if !isolated || route.kind == TransportKind::Broker {
            response.transport = Some(Transport {
                kind: route.kind,
                endpoint: route.endpoint.parse().expect("validated transport path"),
                action: Some(action(context, &["doctor"])),
            });
        }
    } else if !verifier_bound {
        // Neither a transport route nor a verifier runtime is bound, so live
        // verification cannot run here. Local lead and plan commands can.
        response.blockers.push(ErrorCode::AuthorityRequired);
        response.advice.push(Advice {
            level: AdviceLevel::Info,
            r#type: "authority-required".parse().expect("valid advice type"),
            message: AUTHORITY_ADVICE.parse().expect("valid advice text"),
        });
    }

    if matches!(args.details, None | Some(Details::Setup)) {
        let principals = page(
            draft.principals().keys().map(|name| name.as_str()),
            args,
            Details::Setup,
        );
        let properties = page(
            draft.properties().keys().map(|name| name.as_str()),
            args,
            Details::Setup,
        );
        let classes = page(
            Templates::registry()
                .iter()
                .map(|template| template.claim_class().as_str()),
            args,
            Details::Setup,
        );
        response.extensions.insert(
            "setup".into(),
            json!({
                "required_custody": draft.settings().required_custody,
                "pass_ref": draft.settings().pass_ref,
                "principals": principals.names,
                "principals_omitted": principals.omitted,
                "properties": properties.names,
                "properties_omitted": properties.omitted,
                "classes": classes.names,
                "classes_omitted": classes.omitted,
                "offset": properties.offset,
            }),
        );
        if args.details == Some(Details::Setup) {
            next = [
                principals.next_offset,
                properties.next_offset,
                classes.next_offset,
            ]
            .into_iter()
            .flatten()
            .min()
            .map_or_else(
                || {
                    setup_complete = true;
                    action(context, &["list", "leads"])
                },
                |offset| {
                    action(
                        context,
                        &[
                            "status",
                            "--details",
                            "setup",
                            "--offset",
                            &offset.to_string(),
                        ],
                    )
                },
            );
        }
    } else {
        next = action(context, &["doctor"]);
    }

    match cached {
        Ok(CachedStatus {
            snapshot,
            teapot,
            transport_checked,
            diagnostic,
            transport_blocker,
            record_ids,
            work_links,
        }) => {
            if let Some(diagnostic) = diagnostic {
                response.blockers.push(ErrorCode::DependencyUnavailable);
                response.diagnostics.push(diagnostic);
                next = action(context, &["doctor"]);
            } else if let Some(blocker) = transport_blocker {
                response.blockers.push(blocker);
                caveats.push(UNREADABLE_OBSERVATIONS);
                next = action(context, &["doctor"]);
            } else if route.is_some() && !transport_checked {
                caveats.push(UNCHECKED_TRANSPORT);
            }
            if snapshot.broken_chain {
                caveats.push(BROKEN_CHAIN);
                response.blockers.push(ErrorCode::IntegrityFailure);
            }
            if setup_complete && snapshot.leads == 0 && response.diagnostics.is_empty() {
                // With no lead to list, the next step is recording one.
                let explore = if isolated {
                    boundary::ROUTE
                } else {
                    "teapot guide"
                };
                response.extensions.insert(
                    "lead_template".into(),
                    lead_template_with(context, operator, explore),
                );
                next = action(&Context::default(), &["lead", "add", "--help"]);
            }
            if args.details.is_none() {
                response.extensions.insert(
                    "counts".into(),
                    json!({
                        "leads": snapshot.leads,
                        "leads_omitted": snapshot.leads,
                        "linked_records": snapshot.linked_records,
                        "linked_records_omitted": snapshot.linked_records,
                        "verified_findings": null,
                        "runs": snapshot.runs,
                        "runs_omitted": snapshot.runs,
                        "attention_runs": snapshot.attention_runs,
                    }),
                );
                // Named only when there are any; status never calls bn.
                if work_links.1 > 0 {
                    response.extensions.insert(
                        "work_links".into(),
                        crate::work::links_json(&work_links.0, work_links.1),
                    );
                }
                if snapshot.leads > 0
                    && response.diagnostics.is_empty()
                    && transport_blocker.is_none()
                {
                    next = action(context, &["list", "leads"]);
                }
            }
            if let Some(record) = teapot.filter(|_| response.diagnostics.is_empty()) {
                record_teapot(&mut response, &mut caveats, record, args);
            }
            if args.details == Some(Details::Records) {
                let ids = record_ids
                    .iter()
                    .map(VerificationId::as_str)
                    .filter(|id| safe_machine_label(id))
                    .collect::<Vec<_>>();
                response.extensions.insert(
                    "local_chain".into(),
                    json!({
                        "head_sequence": snapshot.head_sequence,
                        "linked_records": snapshot.linked_records,
                        "record_ids": ids,
                        "omitted": snapshot.linked_records.saturating_sub(ids.len() as u64),
                        "offset": args.offset,
                    }),
                );
                let page_end = args.offset.saturating_add(record_ids.len());
                if !record_ids.is_empty() && (page_end as u64) < snapshot.linked_records {
                    next = action(
                        context,
                        &[
                            "status",
                            "--details",
                            "records",
                            "--offset",
                            &page_end.to_string(),
                        ],
                    );
                } else if let Some(id) = ids.first() {
                    next = action(context, &["show", id]);
                }
            }
            if let Some(attention) = snapshot.attention {
                match attention.reason {
                    AttentionReason::UnknownEffects => {
                        caveats.push(if attention.disposed {
                            DISPOSED_UNKNOWN_EFFECTS
                        } else {
                            UNKNOWN_EFFECTS
                        });
                        response.blockers.push(ErrorCode::EffectUnknown);
                    }
                    AttentionReason::PendingCleanup => {
                        caveats.push(PENDING_CLEANUP);
                        response.blockers.push(ErrorCode::ConflictingRun);
                    }
                    AttentionReason::BrokenChain => {}
                }
                if attention.run.is_some() || args.details != Some(Details::Records) {
                    next = attention_action(context, attention.run.as_ref());
                }
            }
        }
        Err(code) => {
            caveats.push(UNREADABLE_STORE);
            response.blockers.push(code);
            next = action(context, &["list", "runs"]);
        }
    }
    response.extensions.insert("caveats".into(), json!(caveats));
    response.next.push(next);
    if args.details.is_none() {
        fit_brief(&mut response);
    }
    response
}

/// INV-30: the brief entry, as JSON with its newline, fits in [`SIZE`].
/// The workspace path is repeated in `workspace`, `next` and the transport
/// endpoint, so a long path is the other open-ended part. Shed, in order: a
/// transport action that repeats `next[0]`; setup names (the last shown
/// property, then principal, then class is counted as omitted); the setup
/// block, which `status --details setup` still serves.
fn fit_brief(response: &mut ResponseV1) {
    // The transport action repeats the workspace scope. When it is also the
    // first next action, the caller loses nothing by reading it from `next`.
    if brief_len(response) > SIZE
        && let Some(transport) = &mut response.transport
        && transport.action.as_ref() == response.next.first()
    {
        transport.action = None;
    }
    for (names, omitted) in [
        ("properties", "properties_omitted"),
        ("principals", "principals_omitted"),
        ("classes", "classes_omitted"),
    ] {
        while brief_len(response) > SIZE {
            let Some(setup) = response.extensions.get_mut("setup") else {
                return;
            };
            if setup[names].as_array_mut().and_then(Vec::pop).is_none() {
                break;
            }
            setup[omitted] = json!(setup[omitted].as_u64().unwrap_or(0) + 1);
        }
    }
    if brief_len(response) > SIZE {
        response.extensions.remove("setup");
    }
}

fn brief_len(response: &ResponseV1) -> usize {
    scourge_core::wire::to_vec(response).map_or(0, |bytes| bytes.len() + 1)
}

fn record_teapot(
    response: &mut ResponseV1,
    caveats: &mut Vec<&'static str>,
    record: TeapotObservation,
    args: &EntryArgs,
) {
    if args.details == Some(Details::Transport)
        || record.unrecorded_findings.unwrap_or(0) > 0
        || record.unrecorded_leads.unwrap_or(0) > 0
    {
        response.extensions.insert(
            "teapot".into(),
            json!({
                "source": "operator-bound-teapot",
                "observed_at": record.observed_at,
                "evidence_digest": record.evidence_digest,
                "unrecorded_findings": record.unrecorded_findings,
                "unrecorded_leads": record.unrecorded_leads,
            }),
        );
        caveats.push(TEAPOT_CAVEAT);
    }
}

/// The read that resolves an attention item: the run, or the record chain
/// when no run is named. Status's Next line and `next` both use it.
pub(crate) fn attention_action(context: &Context, run: Option<&RunId>) -> Action {
    match run {
        Some(run) if safe_machine_label(run.as_str()) => action(context, &["show", run.as_str()]),
        Some(_) => action(context, &["list", "runs"]),
        None => action(context, &["status", "--details", "records"]),
    }
}

pub(crate) fn action(context: &Context, args: &[&str]) -> Action {
    context.action(
        ActionEffect::None,
        args.iter().map(|arg| arg.parse().unwrap()),
    )
}

struct Page<'a> {
    names: Vec<&'a str>,
    omitted: usize,
    offset: usize,
    next_offset: Option<usize>,
}

fn safe_machine_label(value: &str) -> bool {
    value.len() <= 96
}

fn page<'a>(names: impl Iterator<Item = &'a str>, args: &EntryArgs, detail: Details) -> Page<'a> {
    let (offset, limit, budget) = if args.details == Some(detail) {
        (args.offset, DETAIL_LABELS, DETAIL_LABEL_BYTES)
    } else {
        (0, BRIEF_LABELS, BRIEF_LABEL_BYTES)
    };
    let mut page = Page {
        names: Vec::new(),
        omitted: 0,
        offset,
        next_offset: None,
    };
    let mut bytes = 0;
    for (index, name) in names.enumerate() {
        let width = visible(name).len();
        if index < offset || !safe_machine_label(name) || width > budget {
            page.omitted += 1;
        } else if page.names.len() < limit && bytes + width <= budget && page.next_offset.is_none()
        {
            page.names.push(name);
            bytes += width;
        } else {
            page.omitted += 1;
            page.next_offset.get_or_insert(index);
        }
    }
    page
}

fn visible(value: &str) -> String {
    value.chars().flat_map(char::escape_debug).collect()
}

pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    out: &mut impl Write,
) -> io::Result<bool> {
    if response.command.as_ref().map(|word| word.as_str()) != Some("status")
        || !response.extensions.contains_key("caveats")
    {
        return Ok(false);
    }
    let fields = &response.extensions;
    let mut required = Vec::new();
    let mut detail = Vec::new();
    if let Some(orientation) = fields.get("orientation").and_then(Value::as_str) {
        detail.push(orientation.into());
    }
    if let Some(explore) = fields.get("explore") {
        detail.extend(render_explore(explore));
    }
    if let Some(setup) = fields.get("worker_boundary") {
        detail.extend(boundary::render(setup, |words| match words.split_first() {
            Some((label, args)) => render_command(label, args),
            None => String::new(),
        }));
    }
    if let Some(engagement) = &response.engagement {
        let name = visible(engagement.as_str());
        let name = if name.len() <= 160 {
            &name
        } else {
            "name omitted. See scourge status --details engagements"
        };
        detail.push(format!("Engagement  {name}"));
    }
    if let Some(counts) = fields.get("counts") {
        detail.push(format!(
            "State  {} recorded leads, {} linked verification records, {} runs ({} need attention)\nOmitted  {} leads via scourge list leads, {} linked verification records via scourge status --details records, {} runs via scourge list runs",
            counts["leads"], counts["linked_records"], counts["runs"], counts["attention_runs"],
            counts["leads_omitted"], counts["linked_records_omitted"], counts["runs_omitted"],
        ));
    }
    if let Some(links) = fields.get("work_links") {
        let named = links["links"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|link| {
                format!(
                    "{} {}",
                    visible(link["target"].as_str().unwrap_or("-")),
                    visible(link["item"].as_str().unwrap_or("-"))
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        detail.push(format!(
            "Work links  {}: {named}{}",
            links["total"],
            match links["omitted"].as_u64() {
                Some(omitted) if omitted > 0 => format!(" ({omitted} more via scourge work list)"),
                _ => String::new(),
            }
        ));
    }
    if let Some(setup) = fields.get("setup") {
        detail.push(format!(
            "Required custody  {}\nPass  {} (validity unestablished)",
            setup["required_custody"].as_str().unwrap_or("unknown"),
            setup["pass_ref"].as_str().unwrap_or("unknown"),
        ));
        for (label, key) in [
            ("Principals", "principals"),
            ("Properties", "properties"),
            ("Classes", "classes"),
        ] {
            detail.push(render_page(
                label,
                &setup[key],
                &setup[format!("{key}_omitted")],
                "scourge status --details setup",
            ));
        }
    }
    if let Some(engagements) = fields.get("engagements") {
        detail.push(render_page(
            "Engagements",
            engagements,
            &fields["engagements_omitted"],
            "scourge status --details engagements",
        ));
    }
    if let Some(chain) = fields.get("local_chain") {
        detail.push(format!(
            "Local chain  head sequence {}, {} linked records",
            chain["head_sequence"], chain["linked_records"]
        ));
        detail.push(render_page(
            "Verification records",
            &chain["record_ids"],
            &chain["omitted"],
            "scourge status --details records --offset N",
        ));
    }
    if let Some(transport) = &response.transport {
        let endpoint = visible(transport.endpoint.as_str());
        let endpoint = if endpoint.len() <= 160 {
            &endpoint
        } else {
            "endpoint omitted. See scourge status --details transport"
        };
        let kind = json!(transport.kind);
        detail.push(format!(
            "Transport  {} {}\nRecorded checks  scourge doctor",
            kind.as_str().unwrap_or("unknown"),
            endpoint
        ));
    }
    if let Some(teapot) = fields.get("teapot") {
        let timestamp = teapot["observed_at"].as_str().unwrap_or("unavailable");
        if teapot.get("unrecorded_findings").is_some() {
            detail.push(format!("Recorded {timestamp}  Teapot finding count {}, Teapot lead count {} (without Scourge leads at capture). See scourge status --details transport",
                teapot["unrecorded_findings"].as_u64().map_or_else(|| "unavailable".into(), |n| n.to_string()),
                teapot["unrecorded_leads"].as_u64().map_or_else(|| "unavailable".into(), |n| n.to_string()),
            ));
        } else {
            detail.push(format!("Transport observation recorded {timestamp}"));
        }
    }

    for caveat in fields["caveats"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        required.push(format!("Caveat  {caveat}"));
    }
    for blocker in &response.blockers {
        let label = if format == Format::Pretty {
            "[BLOCKED]"
        } else {
            "Blocker"
        };
        // A blocker's explanation travels as advice of the same name.
        let kind = blocker.as_str().to_ascii_lowercase().replace('_', "-");
        match response
            .advice
            .iter()
            .find(|advice| advice.r#type.as_str() == kind)
        {
            Some(advice) => required.push(format!(
                "{label}  {}  {}",
                blocker.as_str(),
                advice.message.as_str()
            )),
            None => required.push(format!("{label}  {}", blocker.as_str())),
        }
    }
    if let Some(advice) = response
        .advice
        .iter()
        .find(|advice| advice.r#type.as_str() == "verifier-runtime-unbound")
    {
        required.push(format!("Runtime  {}", advice.message.as_str()));
    }
    for diagnostic in &response.diagnostics {
        let code = json!(diagnostic.code);
        required.push(format!("Transport  {}", code.as_str().unwrap_or("unknown")));
    }
    if let Some(action) = response.next.first() {
        let words: Vec<_> = action.argv.iter().map(|word| word.as_str()).collect();
        let label = words[0];
        let args = &words[3..];
        let mut command = render_command(label, args);
        if command.len() > 600 {
            let mut local = args;
            while let Some(flag) = local.first() {
                local = match *flag {
                    "--workspace" | "--engagement" => &local[2..],
                    flag if flag.starts_with("--engagement=") => &local[1..],
                    _ => break,
                };
            }
            command = format!(
                "{} (use the selected workspace and engagement)",
                render_command(label, local)
            );
        }
        required.push(format!("Next  {command}"));
    }
    if let Some(closing) = fields.get("closing").and_then(Value::as_str) {
        required.push(closing.to_owned());
    }
    let mut remaining = SIZE.saturating_sub(required.iter().map(|line| line.len() + 1).sum());
    let omissions =
        |count| format!("Omitted  {count} sections. Detail commands via scourge status --help");
    let sections_exceed_budget =
        detail.iter().map(|line| line.len() + 1).sum::<usize>() > remaining;
    if sections_exceed_budget {
        remaining = remaining.saturating_sub(omissions(detail.len()).len() + 1);
    }
    let mut omitted_sections = 0;
    for line in detail {
        if line.len() < remaining {
            writeln!(out, "{line}")?;
            remaining -= line.len() + 1;
        } else {
            omitted_sections += 1;
        }
    }
    if omitted_sections > 0 {
        writeln!(out, "{}", omissions(omitted_sections))?;
    }
    for line in required {
        writeln!(out, "{line}")?;
    }
    Ok(true)
}

/// The setup page's exploration lines: the prefix, each principal's session,
/// the target, the engine rule and the recovery step.
fn render_explore(explore: &Value) -> Vec<String> {
    let words: Vec<_> = explore["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let Some((label, args)) = words.split_first() else {
        return Vec::new();
    };
    let first = explore["sessions"][0]["session"]
        .as_str()
        .map_or_else(|| "SESSION".to_owned(), visible);
    let mut lines = vec![format!(
        "Teapot  {} COMMAND (e.g. flows list, requests send GET URL --session {first})",
        render_command(label, args),
    )];
    let mapping = explore["sessions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some(format!(
                "{} --session {}",
                visible(row["principal"].as_str()?),
                visible(row["session"].as_str()?)
            ))
        })
        .collect::<Vec<_>>()
        .join(", ");
    lines.push(format!("Sessions  {mapping}"));
    if let Some(target) = explore["target"].as_str() {
        lines.push(format!("Target  {}", visible(target)));
    }
    lines.push(format!(
        "Engine  {} If scourge reports it unreachable or replaced: {}",
        explore["rule"].as_str().unwrap_or_default(),
        explore["recovery"].as_str().unwrap_or_default(),
    ));
    lines
}

fn render_command(label: &str, args: &[&str]) -> String {
    std::iter::once(label)
        .chain(args.iter().copied())
        .map(|value| {
            if value
                .chars()
                .any(|ch| ch.is_control() || ch.escape_debug().count() > 1)
            {
                let escaped = value
                    .bytes()
                    .map(|byte| format!("\\x{byte:02x}"))
                    .collect::<String>();
                format!("$'{escaped}'")
            } else {
                shell_quote(value)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn render_page(label: &str, names: &Value, omitted: &Value, route: &str) -> String {
    let names = names
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(visible)
        .collect::<Vec<_>>()
        .join(", ");
    if omitted.as_u64().unwrap_or(0) > 0 {
        format!("{label}  {names} ({omitted} omitted via {route})")
    } else if names.is_empty() {
        format!("{label}  none")
    } else {
        format!("{label}  {names}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_screen_matches_the_bound_workflow_with_generic_lead_words() {
        let generic = [
            "--class",
            "CLASS",
            "--property",
            "PROPERTY",
            "--slot",
            "NAME=VALUE",
        ]
        .map(str::to_owned);
        assert_eq!(ORIENTATION, format!("{}\n{START}", workflow(&generic)));
    }

    #[test]
    fn authority_required_is_explained_and_absent_with_a_bound_verifier() {
        let draft = EngagementDraft::parse_toml(include_bytes!(
            "../../../fixtures/target/schema-examples/engagement.toml"
        ))
        .unwrap();
        let mut context = Context::for_command("status");
        context.engagement = Some("orders".parse().unwrap());
        let args = EntryArgs::default();
        let unbound = project(
            &context,
            &args,
            &draft,
            None,
            false,
            &BTreeMap::new(),
            &Tier::Shared(None),
            Ok(Default::default()),
        );
        assert_eq!(unbound.blockers, [ErrorCode::AuthorityRequired]);
        assert_eq!(unbound.advice[0].r#type.as_str(), "authority-required");
        assert_eq!(unbound.advice[0].message.as_str(), AUTHORITY_ADVICE);
        let bound = project(
            &context,
            &args,
            &draft,
            None,
            true,
            &BTreeMap::new(),
            &Tier::Shared(None),
            Ok(Default::default()),
        );
        assert!(bound.blockers.is_empty() && bound.advice.is_empty());
        assert_eq!(bound.next, unbound.next);
    }

    #[test]
    fn lead_template_names_registry_slots_and_no_values() {
        let unbound = BTreeMap::new();
        assert_eq!(
            lead_template_words(&unbound),
            [
                "--class",
                "web-authz/private-object-read",
                "--property",
                "PROPERTY",
                "--slot",
                "other=PRINCIPAL",
                "--slot",
                "owner=PRINCIPAL",
            ]
        );
        for line in ORIENTATION
            .lines()
            .chain(workflow(&lead_template_words(&unbound)).lines())
        {
            for future in ["retest", "report", "handoff", "import"] {
                assert!(!line.contains(future), "{line}");
            }
        }
    }

    // bn-2v9i: a slot the operator's runtime binds (the demo binds owner) is
    // never advertised, because a lead that supplies it too cannot plan.
    #[test]
    fn lead_template_omits_operator_bound_slots() {
        let operator = BTreeMap::from([(
            "owner".parse().unwrap(),
            TrustedPrincipalSlot {
                principal: "alice".parse().unwrap(),
                provenance: "scourge-demo".parse().unwrap(),
            },
        )]);
        assert_eq!(
            lead_template_words(&operator),
            [
                "--class",
                "web-authz/private-object-read",
                "--property",
                "PROPERTY",
                "--slot",
                "other=PRINCIPAL",
            ]
        );
        assert!(
            workflow(&lead_template_words(&operator)).contains(
                "Record   scourge lead add \"what you saw\" --class web-authz/private-object-read --property PROPERTY --slot other=PRINCIPAL\n"
            )
        );
        let template = lead_template(&Context::for_command("status"), &operator);
        assert!(
            template["argv"]
                .as_array()
                .unwrap()
                .iter()
                .all(|word| !word.as_str().unwrap().starts_with("owner="))
        );
        assert_eq!(
            template["operator_slots"],
            json!({"owner": {"principal": "alice", "supplied_by": "scourge-demo"}})
        );
        assert!(
            lead_template(&Context::for_command("status"), &BTreeMap::new())
                .get("operator_slots")
                .is_none()
        );
    }

    // bn-1v4d: the help names only slots the template lets a lead supply,
    // derived from its declarations, and marks them as runtime-bindable.
    #[test]
    fn lead_add_help_names_only_lead_suppliable_slots() {
        let help = lead_add_after_help();
        for lead in ["other=PRINCIPAL", "owner=PRINCIPAL"] {
            assert!(help.contains(&format!("--slot {lead}")), "{help}");
        }
        for operator_only in ["plant", "remove"] {
            assert!(
                !help.contains(&format!("--slot {operator_only}=")),
                "{help}"
            );
        }
        // Template v2 lets a lead name a documented read route (bn-b9xy).
        // It is optional, so the example line leaves it out, and the help
        // says what it chooses and how an undocumented one is refused.
        assert!(
            help.contains("only these slots: actor, other, owner, read."),
            "{help}"
        );
        let example = help.lines().nth(1).unwrap();
        assert!(!example.contains("read="), "{help}");
        assert!(
            help.contains("--slot read=operation.RESOURCE.read.NAME"),
            "{help}"
        );
        assert!(help.contains("METHOD_REFUSED"), "{help}");
        assert!(help.contains("runtime-bound"), "{help}");
        assert!(help.contains("INPUT_AMBIGUOUS"), "{help}");
        assert!(!help.contains("[--slot"), "{help}");
    }
}
