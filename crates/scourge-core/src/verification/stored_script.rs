//! The pure `web.stored-script.v1` predicate.
//!
//! [`evaluate`] consumes one round of saved browser observations and returns
//! `true`, `false`, `invalid` with reason codes, or `error`. It performs no
//! I/O, reads no credential or policy rule and never sees an HTTP status
//! (INV-08). The sentinel decides: a page that shows Ts as text without
//! running it is `false` (XSS-08).
//!
//! The contract is
//! [`browser-oracle.v1.json`](../../../../docs/contracts/browser-oracle.v1.json)
//! and the prose is `docs/adr/browser-observer.md` §4. Each round mints
//! fresh tokens: Tb (B, the inert marker), Ts (S, the stimulus) and one Tk per
//! visit (the verifier's own sentinel call).
//!
//! * Each visit's Tk call must arrive from the verifier's world during the
//!   visit (`OBSERVER_INVALID`, XSS-01).
//! * No call may carry Tb (`PRE_EXISTING_SCRIPT`, XSS-02).
//! * W must name I1's subject, I1 must differ from I2, and I3 and I4 must
//!   repeat I1 and I2 (`SESSION_DRIFT`, XSS-07).
//! * A call supports `true` only when it carries Ts (XSS-03), comes from the
//!   page's own world (XSS-04) with the target's origin and a frame at V2's
//!   page (XSS-05), and arrives after S was sent and before V2 ended (XSS-06).
//! * Each visit performed exactly its page's registered actions (XSS-09),
//!   and every flow, visit report and page flow is complete and retained
//!   (XSS-10).
//!
//! The result is `false` only when setup is valid and no call carries Ts. A
//! call that carries Ts but cannot support `true` makes the round `invalid`:
//! `CONTEXT_EXCLUDED` when every one comes from an excluded context,
//! `EVIDENCE_INCOMPLETE` otherwise.

use std::{
    collections::{BTreeMap, BTreeSet},
    panic::{AssertUnwindSafe, catch_unwind},
};

use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    collector::{Purpose, Token},
    wire::{Completeness, ReasonCode, Timestamp},
};

use crate::verification::oracle::{FaultCause, Verdict};

pub mod observations;
pub mod registry;

#[cfg(test)]
mod mutation;
#[cfg(test)]
mod tests;

#[cfg(test)]
use mutation::{Check, Mutation};

pub use observations::{
    PerformedAction, SavedPageFlow, SavedScriptFlow, SavedSentinelCall, SavedVisit, ScriptFlowId,
    ScriptObservations, VictimAction, World,
};
pub use registry::ScriptReason;

// Compile only the original expression into the library. The unit-test build
// can replace one listed check at a time while using the same evaluator.
macro_rules! with_check {
    ($mutation:ident, $check:ident, $original:expr, $replacement:expr) => {{
        #[cfg(test)]
        {
            if $mutation.is_some_and(|mutation| mutation.check == Check::$check) {
                $replacement
            } else {
                $original
            }
        }
        #[cfg(not(test))]
        {
            $original
        }
    }};
}

macro_rules! retain_check {
    ($mutation:ident, $check:ident, $condition:expr) => {
        with_check!($mutation, $check, $condition, false)
    };
}

/// The specific evidence fault behind `EVIDENCE_INCOMPLETE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptCause {
    /// A required flow or visit was not saved at all.
    MissingFlow(ScriptFlowId),
    /// A flow or visit was saved more than once.
    DuplicateFlow(ScriptFlowId),
    /// A visit was saved as a flow, or a flow as a visit.
    MisplacedFlow(ScriptFlowId),
    /// The flow or visit belongs to another run.
    NotBoundToRun { flow: ScriptFlowId },
    /// The flow or visit recorded an incomplete, missing or corrupt
    /// acquisition.
    FlowNotComplete {
        flow: ScriptFlowId,
        recorded: Completeness,
    },
    /// The flow carries the wrong observation shape for its step.
    FlowShapeMismatch { flow: ScriptFlowId },
    /// The flow's original exchange, or the visit's report, is not retained
    /// (INV-27).
    OriginalNotRetained { flow: ScriptFlowId },
    /// A request a visit made is incomplete or not retained.
    PageFlowNotRetained {
        visit: ScriptFlowId,
        page_flow: usize,
    },
    /// Flows and visits were not acquired in the contract's order.
    FlowOrder {
        flow: ScriptFlowId,
        after: ScriptFlowId,
    },
    /// A token was not minted for this round and its step.
    TokenNotBound { flow: ScriptFlowId },
    /// Two of the round's tokens are the same.
    TokensNotDistinct,
    /// A store's page is not on the target's origin.
    PageNotOnTarget { flow: ScriptFlowId },
    /// A visit's actions are not its page's navigation and registered
    /// actions, or one was not performed.
    ActionsNotRegistered { visit: ScriptFlowId },
    /// A recorded time could not be read.
    TimeUnreadable,
    /// A call carrying one of the round's tokens was cut short.
    CallTruncated { call: usize },
    /// A call carries Ts in a page context but arrived outside V2 after S.
    StimulusOutsideWindow { call: usize },
}

/// The oracle's answer for one round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEvaluation {
    /// `true`, `false`, `invalid` or `error`.
    pub result: Verdict,
    /// Reason codes in precedence order; empty for `true`, `false` and
    /// `error`.
    pub reason_codes: Vec<ReasonCode>,
    /// Evidence detail behind `EVIDENCE_INCOMPLETE`.
    pub evidence: Vec<ScriptCause>,
    /// The calls that support `true`, as indexes into
    /// [`ScriptObservations::calls`].
    pub supporting: Vec<usize>,
    /// Tokens on calls that this round did not mint, in token order. They
    /// never count.
    pub foreign: Vec<Token>,
    /// Present only for `error`.
    pub fault: Option<FaultCause>,
}

impl ScriptEvaluation {
    /// A pure `error` outcome. It is never `true` and never `false`.
    pub fn fault(cause: FaultCause) -> Self {
        Self {
            result: Verdict::Error,
            reason_codes: Vec::new(),
            evidence: Vec::new(),
            supporting: Vec::new(),
            foreign: Vec::new(),
            fault: Some(cause),
        }
    }

    /// Whether the round produced a verdict, as opposed to `invalid`/`error`.
    pub fn is_conclusive(&self) -> bool {
        matches!(self.result, Verdict::True | Verdict::False)
    }

    /// The first reason code in precedence order, if any.
    pub fn primary_reason(&self) -> Option<&ReasonCode> {
        self.reason_codes.first()
    }
}

/// Evaluate one round of saved browser observations.
///
/// Observations in, result out: no status argument and no policy argument
/// (INV-08). A panic inside the oracle is `error`, never a verdict.
pub fn evaluate(observations: &ScriptObservations) -> ScriptEvaluation {
    match catch_unwind(AssertUnwindSafe(|| {
        try_evaluate(
            observations,
            #[cfg(test)]
            None,
        )
    })) {
        Ok(evaluation) => evaluation,
        Err(_) => ScriptEvaluation::fault(FaultCause::OraclePanic),
    }
}

fn time(value: &Timestamp) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value.as_str(), &Rfc3339).ok()
}

/// A URL without its fragment: a page that moves to `#section` is the same
/// page.
fn without_fragment(url: &str) -> &str {
    url.split_once('#').map_or(url, |(page, _)| page)
}

/// Whether `url` is on `origin` (`scheme://host[:port]`).
fn on_origin(url: &str, origin: &str) -> bool {
    url.strip_prefix(origin)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// One flow or visit, as the order check sees it.
#[derive(Clone, Copy)]
enum Step<'a> {
    Flow(&'a SavedScriptFlow),
    Visit(&'a SavedVisit),
}

impl Step<'_> {
    fn sequence(self) -> u64 {
        match self {
            Self::Flow(flow) => flow.sequence,
            Self::Visit(visit) => visit.sequence,
        }
    }
}

#[allow(clippy::too_many_lines)]
fn try_evaluate(
    observations: &ScriptObservations,
    #[cfg(test)] mutation: Option<&Mutation>,
) -> ScriptEvaluation {
    if !registry::matches_observation_oracle(&observations.oracle) {
        return ScriptEvaluation::fault(FaultCause::UnregisteredOracleVersion);
    }
    if !registry::matches_observation_schema(observations.schema.as_str()) {
        return ScriptEvaluation::fault(FaultCause::UnregisteredObservationSchema);
    }
    let origin = observations.target_origin.as_str();

    let mut causes: Vec<ScriptCause> = Vec::new();

    // XSS-10: every required flow and visit is present once, in its own
    // list, complete, retained and bound to this run.
    let mut flows: BTreeMap<ScriptFlowId, &SavedScriptFlow> = BTreeMap::new();
    for flow in &observations.flows {
        if flow.flow.is_visit() && retain_check!(mutation, Completeness, true) {
            causes.push(ScriptCause::MisplacedFlow(flow.flow));
            continue;
        }
        if flows.insert(flow.flow, flow).is_some() && retain_check!(mutation, Completeness, true) {
            causes.push(ScriptCause::DuplicateFlow(flow.flow));
        }
    }
    let mut visits: BTreeMap<ScriptFlowId, &SavedVisit> = BTreeMap::new();
    for visit in &observations.visits {
        if !visit.visit.is_visit() && retain_check!(mutation, Completeness, true) {
            causes.push(ScriptCause::MisplacedFlow(visit.visit));
            continue;
        }
        if visits.insert(visit.visit, visit).is_some()
            && retain_check!(mutation, Completeness, true)
        {
            causes.push(ScriptCause::DuplicateFlow(visit.visit));
        }
    }
    for step in ScriptFlowId::REQUIRED {
        let present = if step.is_visit() {
            visits.contains_key(&step)
        } else {
            flows.contains_key(&step)
        };
        if retain_check!(mutation, Completeness, !present) {
            causes.push(ScriptCause::MissingFlow(step));
        }
    }

    // The flows and visits that can carry their part of the round.
    let mut usable: BTreeMap<ScriptFlowId, &SavedScriptFlow> = BTreeMap::new();
    for (&flow, &saved) in &flows {
        let cause = if saved.run != observations.run {
            Some(ScriptCause::NotBoundToRun { flow })
        } else if saved.completeness != Completeness::Complete {
            Some(ScriptCause::FlowNotComplete {
                flow,
                recorded: saved.completeness,
            })
        } else if !shape_matches(flow, saved) {
            Some(ScriptCause::FlowShapeMismatch { flow })
        } else if saved.original.is_none() {
            Some(ScriptCause::OriginalNotRetained { flow })
        } else {
            None
        };
        match cause {
            Some(cause) if retain_check!(mutation, Completeness, true) => causes.push(cause),
            _ => {
                usable.insert(flow, saved);
            }
        }
    }
    let mut seen: BTreeMap<ScriptFlowId, &SavedVisit> = BTreeMap::new();
    for (&step, &visit) in &visits {
        let cause = if visit.run != observations.run {
            Some(ScriptCause::NotBoundToRun { flow: step })
        } else if visit.completeness != Completeness::Complete {
            Some(ScriptCause::FlowNotComplete {
                flow: step,
                recorded: visit.completeness,
            })
        } else if visit.original.is_none() {
            Some(ScriptCause::OriginalNotRetained { flow: step })
        } else {
            None
        };
        match cause {
            Some(cause) if retain_check!(mutation, Completeness, true) => causes.push(cause),
            _ => {
                seen.insert(step, visit);
            }
        }
        for (index, page) in visit.page_flows.iter().enumerate() {
            let retained = page.completeness == Completeness::Complete && page.original.is_some();
            if retain_check!(mutation, Completeness, !retained) {
                causes.push(ScriptCause::PageFlowNotRetained {
                    visit: step,
                    page_flow: index,
                });
            }
        }
    }

    // The contract's order: I1, I2, B, V1, S, V2, W, I3, I4.
    let order: Vec<(ScriptFlowId, Step<'_>)> = ScriptFlowId::REQUIRED
        .into_iter()
        .filter_map(|step| {
            usable
                .get(&step)
                .map(|flow| (step, Step::Flow(flow)))
                .or_else(|| seen.get(&step).map(|visit| (step, Step::Visit(visit))))
        })
        .collect();
    for pair in order.windows(2) {
        if pair[1].1.sequence() <= pair[0].1.sequence()
            && retain_check!(mutation, Completeness, true)
        {
            causes.push(ScriptCause::FlowOrder {
                flow: pair[1].0,
                after: pair[0].0,
            });
        }
    }

    // XSS-03: each token was minted for this round and its own step, and
    // all of them are distinct.
    let bound = |minted: &crate::collector::Minted, purpose: Purpose| {
        minted.round == observations.round && minted.purpose == purpose
    };
    let mut tokens: Vec<(ScriptFlowId, &Token)> = Vec::new();
    for (flow, purpose) in [
        (ScriptFlowId::B, Purpose::Baseline),
        (ScriptFlowId::S, Purpose::Stimulus),
    ] {
        let Some(minted) = usable.get(&flow).and_then(|saved| saved.token.as_ref()) else {
            continue;
        };
        if retain_check!(mutation, RoundToken, !bound(minted, purpose)) {
            causes.push(ScriptCause::TokenNotBound { flow });
            continue;
        }
        tokens.push((flow, &minted.token));
    }
    for (&step, visit) in &seen {
        let Some(minted) = &visit.probe else {
            continue;
        };
        if retain_check!(mutation, RoundToken, !bound(minted, Purpose::Probe)) {
            causes.push(ScriptCause::TokenNotBound { flow: step });
            continue;
        }
        tokens.push((step, &minted.token));
    }
    let distinct: BTreeSet<&Token> = tokens.iter().map(|(_, token)| *token).collect();
    if retain_check!(mutation, RoundToken, distinct.len() != tokens.len()) {
        causes.push(ScriptCause::TokensNotDistinct);
        tokens.clear();
    }
    let token_of = |step: ScriptFlowId| {
        tokens
            .iter()
            .find(|(flow, _)| *flow == step)
            .map(|(_, token)| *token)
    };
    let tb = token_of(ScriptFlowId::B);
    let ts = token_of(ScriptFlowId::S);
    let round_tokens: BTreeSet<&Token> = tokens.iter().map(|(_, token)| *token).collect();

    // Each store's page is on the target, and XSS-09: each visit loaded its
    // store's page and then performed exactly the registered actions.
    for flow in [ScriptFlowId::B, ScriptFlowId::S] {
        if let Some(url) = usable.get(&flow).and_then(|saved| saved.page_url.as_ref())
            && retain_check!(mutation, Completeness, !on_origin(url.as_str(), origin))
        {
            causes.push(ScriptCause::PageNotOnTarget { flow });
        }
    }
    let page_of = |visit: ScriptFlowId| {
        let store = if visit == ScriptFlowId::V1 {
            ScriptFlowId::B
        } else {
            ScriptFlowId::S
        };
        usable.get(&store).and_then(|saved| saved.page_url.as_ref())
    };
    for (&step, visit) in &seen {
        let Some(page) = page_of(step) else {
            continue;
        };
        let mut expected = vec![VictimAction::Navigate(page.clone())];
        expected.extend(observations.registered_actions.iter().cloned());
        let performed: Vec<&VictimAction> = visit.actions.iter().map(|done| &done.action).collect();
        let registered = performed.len() == expected.len()
            && performed
                .iter()
                .zip(&expected)
                .all(|(done, want)| *done == want)
            && visit.actions.iter().all(|done| done.performed);
        if retain_check!(mutation, Vocabulary, !registered) {
            causes.push(ScriptCause::ActionsNotRegistered { visit: step });
        }
    }

    let mut unreadable = usable.values().any(|saved| time(&saved.sent_at).is_none());
    unreadable |= seen
        .values()
        .any(|visit| time(&visit.started_at).is_none() || time(&visit.ended_at).is_none());
    let called: Vec<Option<OffsetDateTime>> = observations
        .calls
        .iter()
        .map(|call| time(&call.at))
        .collect();
    unreadable |= called.iter().any(Option::is_none);
    if retain_check!(mutation, Completeness, unreadable) {
        causes.push(ScriptCause::TimeUnreadable);
    }

    // XSS-10: a call carrying one of the round's tokens is whole.
    let mut foreign: BTreeSet<Token> = BTreeSet::new();
    for (index, call) in observations.calls.iter().enumerate() {
        let Some(token) = &call.token else {
            continue;
        };
        if !round_tokens.contains(token) {
            foreign.insert(token.clone());
            continue;
        }
        if retain_check!(mutation, Completeness, call.truncated) {
            causes.push(ScriptCause::CallTruncated { call: index });
        }
    }

    let carries = |index: usize, token: Option<&Token>| -> bool {
        token.is_some_and(|token| observations.calls[index].token.as_ref() == Some(token))
    };
    let during = |index: usize, visit: &SavedVisit, from: Option<OffsetDateTime>| -> bool {
        match (from, time(&visit.ended_at), called[index]) {
            (Some(from), Some(end), Some(at)) => from <= at && at <= end,
            _ => false,
        }
    };
    let indexes = 0..observations.calls.len();

    let mut reasons: Vec<ScriptReason> = Vec::new();

    // XSS-01: each visit's Tk call arrived from the verifier's world while
    // the visit ran.
    for (&step, visit) in &seen {
        let Some(tk) = token_of(step) else {
            continue;
        };
        let arrived = indexes.clone().any(|index| {
            let call = &observations.calls[index];
            carries(index, Some(tk))
                && call.visit == step
                && call.world == World::Verifier
                && during(index, visit, time(&visit.started_at))
        });
        if retain_check!(mutation, ObserverControl, !arrived) {
            reasons.push(ScriptReason::ObserverInvalid);
        }
    }

    // XSS-02: no script in the page echoes the inert marker.
    if retain_check!(
        mutation,
        BaselineControl,
        indexes.clone().any(|index| carries(index, tb))
    ) {
        reasons.push(ScriptReason::PreExistingScript);
    }

    // XSS-07: the browser is the victim's, the victim is not the attacker,
    // and neither session changed.
    let subject = |flow: ScriptFlowId| usable.get(&flow).and_then(|saved| saved.subject.as_ref());
    let drift = |left: ScriptFlowId, right: ScriptFlowId, same: bool| -> bool {
        match (subject(left), subject(right)) {
            (Some(left), Some(right)) => (left == right) != same,
            _ => false,
        }
    };
    let drifted = drift(ScriptFlowId::W, ScriptFlowId::I1, true)
        || drift(ScriptFlowId::I1, ScriptFlowId::I2, false)
        || drift(ScriptFlowId::I3, ScriptFlowId::I1, true)
        || drift(ScriptFlowId::I4, ScriptFlowId::I2, true);
    if retain_check!(mutation, VictimIdentity, drifted) {
        reasons.push(ScriptReason::SessionDrift);
    }

    // XSS-03 to XSS-06: a call supports `true` only when it carries this
    // round's Ts, comes from the page's own world with the target's origin
    // and a frame at V2's page, and arrives in V2 after S was sent.
    let carrying: Vec<usize> = indexes
        .clone()
        .filter(|&index| {
            with_check!(
                mutation,
                RoundToken,
                carries(index, ts),
                observations.calls[index]
                    .token
                    .as_ref()
                    .is_some_and(|token| !round_tokens.contains(token))
            )
        })
        .collect();
    let v2_page = page_of(ScriptFlowId::V2);
    let excluded = |index: usize| -> bool {
        let call = &observations.calls[index];
        let world = with_check!(mutation, PageWorld, call.world != World::Page, false);
        let context = with_check!(
            mutation,
            TargetContext,
            call.origin.as_str() != origin
                || v2_page.is_none_or(|page| {
                    without_fragment(call.frame_url.as_str()) != without_fragment(page.as_str())
                }),
            false
        );
        world || context
    };
    let stimulus_sent = usable
        .get(&ScriptFlowId::S)
        .and_then(|saved| time(&saved.sent_at));
    let in_window = |index: usize| -> bool {
        with_check!(
            mutation,
            StimulusWindow,
            observations.calls[index].visit == ScriptFlowId::V2
                && seen.get(&ScriptFlowId::V2).is_some_and(|visit| {
                    let start = time(&visit.started_at).max(stimulus_sent);
                    during(index, visit, start)
                }),
            true
        )
    };
    let supporting: Vec<usize> = carrying
        .iter()
        .copied()
        .filter(|&index| in_window(index) && !excluded(index))
        .collect();

    // XSS-08: what the page showed is never evidence. The mutant counts a V2
    // page flow whose body shows Ts.
    #[cfg_attr(not(test), allow(unused_variables))]
    let shown = ts.is_some_and(|ts| {
        let ts = ts.as_str().as_bytes();
        seen.get(&ScriptFlowId::V2).is_some_and(|visit| {
            visit
                .page_flows
                .iter()
                .any(|page| page.body.windows(ts.len()).any(|window| window == ts))
        })
    });
    let shown_supports = with_check!(mutation, TextNotEvidence, false, shown);

    if supporting.is_empty() && !shown_supports && !carrying.is_empty() {
        if carrying.iter().all(|&index| excluded(index)) {
            reasons.push(ScriptReason::ContextExcluded);
        } else {
            for &index in &carrying {
                if !excluded(index) && !in_window(index) {
                    causes.push(ScriptCause::StimulusOutsideWindow { call: index });
                }
            }
        }
    }

    if !causes.is_empty() {
        reasons.push(ScriptReason::EvidenceIncomplete);
    }
    let foreign: Vec<Token> = foreign.into_iter().collect();

    if !reasons.is_empty() {
        reasons.sort_by_key(|reason| reason.precedence());
        reasons.dedup();
        return ScriptEvaluation {
            result: Verdict::Invalid,
            reason_codes: reasons.into_iter().map(ScriptReason::reason_code).collect(),
            evidence: causes,
            supporting: Vec::new(),
            foreign,
            fault: None,
        };
    }

    // Setup is valid. `false` needs both probes and Ts established: without
    // them the round could not have observed anything.
    let established = ts.is_some()
        && [ScriptFlowId::V1, ScriptFlowId::V2]
            .into_iter()
            .all(|visit| token_of(visit).is_some());
    let result = if !supporting.is_empty() || shown_supports {
        Verdict::True
    } else if established {
        Verdict::False
    } else {
        return ScriptEvaluation {
            result: Verdict::Invalid,
            reason_codes: vec![ScriptReason::EvidenceIncomplete.reason_code()],
            evidence: causes,
            supporting: Vec::new(),
            foreign,
            fault: None,
        };
    };
    ScriptEvaluation {
        result,
        reason_codes: Vec::new(),
        evidence: causes,
        supporting,
        foreign,
        fault: None,
    }
}

fn shape_matches(flow: ScriptFlowId, saved: &SavedScriptFlow) -> bool {
    let subject = saved.subject.is_some();
    let store = saved.token.is_some() && saved.page_url.is_some();
    if flow.names_subject() {
        subject && saved.token.is_none() && saved.page_url.is_none()
    } else {
        flow.is_store() && store && !subject
    }
}
