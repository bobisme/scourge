//! The pure `web.ssrf-callback.v1` predicate.
//!
//! [`evaluate`] consumes one round of saved out-of-band observations and
//! returns `true`, `false`, `invalid` with reason codes, or `error`. It
//! performs no I/O, reads no credential or policy rule and never sees an HTTP
//! status (INV-08). The collector decides: the response to S is never
//! evidence, so a target that echoes the URL without fetching it is `false`
//! (SSRF-07).
//!
//! The contract is
//! [`out-of-band-oracle.v1.json`](../../../../docs/contracts/out-of-band-oracle.v1.json)
//! and the prose is `docs/adr/out-of-band-observer.md` §4. Each round mints
//! three fresh tokens: Tk (K, the verifier's own request), Tb (B, the
//! baseline) and Ts (S, the stimulus).
//!
//! * The Tk interaction must arrive within the window after K
//!   (`OBSERVER_INVALID`, SSRF-01). Its source joins the excluded set.
//! * No interaction may carry Tb (`PATH_FETCH`, SSRF-02).
//! * I2 must equal I1 (`SESSION_DRIFT`, SSRF-06).
//! * An interaction supports `true` only when it carries Ts (SSRF-03),
//!   arrives after S was sent and within the window (SSRF-05), and comes from
//!   a source outside the excluded set (SSRF-04).
//! * Every flow, and every interaction carrying one of the round's tokens, is
//!   complete, untruncated and retained (SSRF-08).
//!
//! The result is `false` only when setup is valid and no interaction carries
//! Ts. An interaction that carries Ts but cannot support `true` makes the
//! round `invalid`: `SOURCE_EXCLUDED` when every one comes from an excluded
//! source, `EVIDENCE_INCOMPLETE` otherwise.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    panic::{AssertUnwindSafe, catch_unwind},
};

use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    collector::Token,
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

pub use observations::{CallbackFlowId, CallbackObservations, SavedCallbackFlow, SavedInteraction};
pub use registry::CallbackReason;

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
pub enum CallbackCause {
    /// A required flow was not saved at all.
    MissingFlow(CallbackFlowId),
    /// A flow was saved more than once.
    DuplicateFlow(CallbackFlowId),
    /// An identity flow was saved for an actor with no login.
    UnexpectedFlow(CallbackFlowId),
    /// The flow belongs to another run.
    NotBoundToRun { flow: CallbackFlowId },
    /// The flow recorded an incomplete, missing or corrupt acquisition.
    FlowNotComplete {
        flow: CallbackFlowId,
        recorded: Completeness,
    },
    /// The flow carries the wrong observation shape for its step.
    FlowShapeMismatch { flow: CallbackFlowId },
    /// The flow's original exchange is not retained (INV-27).
    OriginalNotRetained { flow: CallbackFlowId },
    /// Flows were not acquired in the contract's order.
    FlowOrder {
        flow: CallbackFlowId,
        after: CallbackFlowId,
    },
    /// A flow's token was not minted for this round and flow.
    TokenNotBound { flow: CallbackFlowId },
    /// Two of Tk, Tb and Ts are the same token.
    TokensNotDistinct,
    /// The callback URL a flow sent does not carry its token.
    CallbackUrlMismatch { flow: CallbackFlowId },
    /// The recorded window is zero or longer than the bound.
    WindowOutOfBounds { window_ms: u64 },
    /// A recorded time could not be read.
    TimeUnreadable,
    /// An interaction carrying one of the round's tokens was cut short.
    InteractionTruncated { interaction: usize },
    /// An interaction carrying one of the round's tokens has no retained
    /// original, or the original's digest is not the received bytes' digest.
    InteractionNotRetained { interaction: usize },
    /// An interaction carries Ts but arrived before S was sent or after the
    /// window.
    StimulusOutsideWindow { interaction: usize },
}

/// The oracle's answer for one round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackEvaluation {
    /// `true`, `false`, `invalid` or `error`.
    pub result: Verdict,
    /// Reason codes in precedence order; empty for `true`, `false` and
    /// `error`.
    pub reason_codes: Vec<ReasonCode>,
    /// Evidence detail behind `EVIDENCE_INCOMPLETE`.
    pub evidence: Vec<CallbackCause>,
    /// The interactions that support `true`, as indexes into
    /// [`CallbackObservations::interactions`].
    pub supporting: Vec<usize>,
    /// Tokens on interactions that this round did not mint, in token order.
    /// They never count.
    pub foreign: Vec<Token>,
    /// The round's excluded set: the Tk sources and the recorded exclusions.
    pub excluded: Vec<IpAddr>,
    /// Present only for `error`.
    pub fault: Option<FaultCause>,
}

impl CallbackEvaluation {
    /// A pure `error` outcome. It is never `true` and never `false`.
    pub fn fault(cause: FaultCause) -> Self {
        Self {
            result: Verdict::Error,
            reason_codes: Vec::new(),
            evidence: Vec::new(),
            supporting: Vec::new(),
            foreign: Vec::new(),
            excluded: Vec::new(),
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

/// Evaluate one round of saved out-of-band observations.
///
/// Observations in, result out: no status argument and no policy argument
/// (INV-08). A panic inside the oracle is `error`, never a verdict.
pub fn evaluate(observations: &CallbackObservations) -> CallbackEvaluation {
    match catch_unwind(AssertUnwindSafe(|| {
        try_evaluate(
            observations,
            #[cfg(test)]
            None,
        )
    })) {
        Ok(evaluation) => evaluation,
        Err(_) => CallbackEvaluation::fault(FaultCause::OraclePanic),
    }
}

fn time(value: &Timestamp) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value.as_str(), &Rfc3339).ok()
}

fn try_evaluate(
    observations: &CallbackObservations,
    #[cfg(test)] mutation: Option<&Mutation>,
) -> CallbackEvaluation {
    if !registry::matches_observation_oracle(&observations.oracle) {
        return CallbackEvaluation::fault(FaultCause::UnregisteredOracleVersion);
    }
    if !registry::matches_observation_schema(observations.schema.as_str()) {
        return CallbackEvaluation::fault(FaultCause::UnregisteredObservationSchema);
    }

    let mut causes: Vec<CallbackCause> = Vec::new();
    let mut present: BTreeMap<CallbackFlowId, &SavedCallbackFlow> = BTreeMap::new();

    // SSRF-08: every required flow is present once, complete, retained and
    // bound to this run. An actor with no login skips I1 and I2.
    for flow in &observations.flows {
        if observations.anonymous
            && flow.flow.is_identity()
            && retain_check!(mutation, Completeness, true)
        {
            causes.push(CallbackCause::UnexpectedFlow(flow.flow));
            continue;
        }
        if present.insert(flow.flow, flow).is_some() && retain_check!(mutation, Completeness, true)
        {
            causes.push(CallbackCause::DuplicateFlow(flow.flow));
        }
    }
    for flow in CallbackFlowId::REQUIRED {
        if observations.anonymous && flow.is_identity() {
            continue;
        }
        if retain_check!(mutation, Completeness, !present.contains_key(&flow)) {
            causes.push(CallbackCause::MissingFlow(flow));
        }
    }
    if retain_check!(
        mutation,
        Completeness,
        observations.window_ms == 0 || observations.window_ms > registry::MAX_WINDOW_MS
    ) {
        causes.push(CallbackCause::WindowOutOfBounds {
            window_ms: observations.window_ms,
        });
    }
    let window = Duration::milliseconds(
        i64::try_from(observations.window_ms.min(registry::MAX_WINDOW_MS))
            .expect("the window bound fits"),
    );

    // The flows that can carry their part of the round.
    let mut usable: BTreeMap<CallbackFlowId, &SavedCallbackFlow> = BTreeMap::new();
    for (&flow, &saved) in &present {
        let cause = if saved.run != observations.run {
            Some(CallbackCause::NotBoundToRun { flow })
        } else if saved.completeness != Completeness::Complete {
            Some(CallbackCause::FlowNotComplete {
                flow,
                recorded: saved.completeness,
            })
        } else if !shape_matches(flow, saved) {
            Some(CallbackCause::FlowShapeMismatch { flow })
        } else if saved.original.is_none() {
            Some(CallbackCause::OriginalNotRetained { flow })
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

    // The contract's order: I1, K, B, S, I2.
    let order: Vec<CallbackFlowId> = CallbackFlowId::REQUIRED
        .into_iter()
        .filter(|flow| usable.contains_key(flow))
        .collect();
    for pair in order.windows(2) {
        if usable[&pair[1]].sequence <= usable[&pair[0]].sequence
            && retain_check!(mutation, Completeness, true)
        {
            causes.push(CallbackCause::FlowOrder {
                flow: pair[1],
                after: pair[0],
            });
        }
    }

    // SSRF-03: each token was minted for this round and its own flow, the
    // three are distinct, and each callback URL carries its token.
    let mut tokens: BTreeMap<CallbackFlowId, &Token> = BTreeMap::new();
    for flow in [CallbackFlowId::K, CallbackFlowId::B, CallbackFlowId::S] {
        let Some(saved) = usable.get(&flow) else {
            continue;
        };
        let Some(minted) = &saved.token else {
            continue;
        };
        let bound = minted.round == observations.round && Some(minted.purpose) == flow.purpose();
        if retain_check!(mutation, RoundToken, !bound) {
            causes.push(CallbackCause::TokenNotBound { flow });
            continue;
        }
        let carried = saved
            .callback_url
            .as_ref()
            .is_some_and(|url| url.as_str().contains(minted.token.as_str()));
        if retain_check!(mutation, RoundToken, !carried) {
            causes.push(CallbackCause::CallbackUrlMismatch { flow });
            continue;
        }
        tokens.insert(flow, &minted.token);
    }
    let distinct: BTreeSet<&Token> = tokens.values().copied().collect();
    if retain_check!(mutation, RoundToken, distinct.len() != tokens.len()) {
        causes.push(CallbackCause::TokensNotDistinct);
        tokens.clear();
    }
    let tk = tokens.get(&CallbackFlowId::K).copied();
    let tb = tokens.get(&CallbackFlowId::B).copied();
    let ts = tokens.get(&CallbackFlowId::S).copied();
    let round_tokens: BTreeSet<&Token> = tokens.values().copied().collect();

    let sent = |flow: CallbackFlowId| -> Option<OffsetDateTime> {
        usable.get(&flow).and_then(|saved| time(&saved.sent_at))
    };
    let mut unreadable = false;
    for saved in usable.values() {
        unreadable |= time(&saved.sent_at).is_none();
    }
    let received: Vec<Option<OffsetDateTime>> = observations
        .interactions
        .iter()
        .map(|interaction| time(&interaction.received_at))
        .collect();
    unreadable |= received.iter().any(Option::is_none);
    if retain_check!(mutation, Completeness, unreadable) {
        causes.push(CallbackCause::TimeUnreadable);
    }

    // SSRF-08: an interaction carrying one of the round's tokens is whole and
    // retained byte for byte.
    let mut foreign: BTreeSet<Token> = BTreeSet::new();
    for (index, interaction) in observations.interactions.iter().enumerate() {
        let Some(token) = &interaction.token else {
            continue;
        };
        if !round_tokens.contains(token) {
            foreign.insert(token.clone());
            continue;
        }
        if retain_check!(mutation, Completeness, interaction.truncated) {
            causes.push(CallbackCause::InteractionTruncated { interaction: index });
        }
        let retained = interaction
            .original
            .as_ref()
            .is_some_and(|original| original.digest == interaction.raw_sha256);
        if retain_check!(mutation, Completeness, !retained) {
            causes.push(CallbackCause::InteractionNotRetained { interaction: index });
        }
    }

    let carries = |index: usize, token: Option<&Token>| -> bool {
        token.is_some_and(|token| observations.interactions[index].token.as_ref() == Some(token))
    };
    let within = |index: usize, start: Option<OffsetDateTime>| -> bool {
        match (start, received[index]) {
            (Some(start), Some(at)) => start <= at && at <= start + window,
            _ => false,
        }
    };
    let indexes = 0..observations.interactions.len();

    // SSRF-01: the Tk interaction arrived within the window after K.
    let probe: Vec<usize> = indexes
        .clone()
        .filter(|&index| carries(index, tk) && within(index, sent(CallbackFlowId::K)))
        .collect();
    let mut excluded: BTreeSet<IpAddr> = observations
        .excluded
        .iter()
        .map(IpAddr::to_canonical)
        .collect();
    excluded.extend(
        probe
            .iter()
            .map(|&index| observations.interactions[index].source.ip().to_canonical()),
    );

    let mut reasons: Vec<CallbackReason> = Vec::new();
    if tk.is_some() && retain_check!(mutation, ObserverControl, probe.is_empty()) {
        reasons.push(CallbackReason::ObserverInvalid);
    }

    // SSRF-02: nothing on the path fetched the baseline's ignored URL.
    if retain_check!(
        mutation,
        BaselineControl,
        indexes.clone().any(|index| carries(index, tb))
    ) {
        reasons.push(CallbackReason::PathFetch);
    }

    // SSRF-06: the actor's subject is unchanged.
    if let (Some(first), Some(last)) = (
        usable
            .get(&CallbackFlowId::I1)
            .and_then(|saved| saved.subject.as_ref()),
        usable
            .get(&CallbackFlowId::I2)
            .and_then(|saved| saved.subject.as_ref()),
    ) && retain_check!(mutation, StableSubject, first != last)
    {
        reasons.push(CallbackReason::SessionDrift);
    }

    // SSRF-03 to SSRF-05: an interaction supports `true` only when it carries
    // this round's Ts, arrives after S within the window, and comes from a
    // source outside the excluded set.
    let stimulus_sent = sent(CallbackFlowId::S);
    let carrying: Vec<usize> = indexes
        .clone()
        .filter(|&index| {
            with_check!(
                mutation,
                RoundToken,
                carries(index, ts),
                observations.interactions[index]
                    .token
                    .as_ref()
                    .is_some_and(|token| Some(token) != tk && Some(token) != tb)
            )
        })
        .collect();
    let is_excluded = |index: usize| -> bool {
        with_check!(
            mutation,
            ExcludedSource,
            excluded.contains(&observations.interactions[index].source.ip().to_canonical()),
            false
        )
    };
    let in_window = |index: usize| -> bool {
        with_check!(mutation, StimulusWindow, within(index, stimulus_sent), true)
    };
    let supporting: Vec<usize> = carrying
        .iter()
        .copied()
        .filter(|&index| in_window(index) && !is_excluded(index))
        .collect();

    // SSRF-07: the response to S is never evidence. The mutant counts a
    // response that echoes the callback URL.
    #[cfg_attr(not(test), allow(unused_variables))]
    let echoed = usable.get(&CallbackFlowId::S).is_some_and(|saved| {
        saved.callback_url.as_ref().is_some_and(|url| {
            let url = url.as_str().as_bytes();
            !url.is_empty() && saved.body.windows(url.len()).any(|window| window == url)
        })
    });
    let echo_supports = with_check!(mutation, ResponseNotEvidence, false, echoed);

    if supporting.is_empty() && !echo_supports && !carrying.is_empty() {
        if carrying.iter().all(|&index| is_excluded(index)) {
            reasons.push(CallbackReason::SourceExcluded);
        } else {
            for &index in &carrying {
                if !is_excluded(index) && !in_window(index) {
                    causes.push(CallbackCause::StimulusOutsideWindow { interaction: index });
                }
            }
        }
    }

    if !causes.is_empty() {
        reasons.push(CallbackReason::EvidenceIncomplete);
    }
    let excluded: Vec<IpAddr> = excluded.into_iter().collect();
    let foreign: Vec<Token> = foreign.into_iter().collect();

    if !reasons.is_empty() {
        reasons.sort_by_key(|reason| reason.precedence());
        reasons.dedup();
        return CallbackEvaluation {
            result: Verdict::Invalid,
            reason_codes: reasons
                .into_iter()
                .map(CallbackReason::reason_code)
                .collect(),
            evidence: causes,
            supporting: Vec::new(),
            foreign,
            excluded,
            fault: None,
        };
    }

    // Setup is valid. `false` needs Tk and Ts both established: without them
    // the round could not have observed anything.
    let established = tk.is_some() && ts.is_some();
    let result = if !supporting.is_empty() || echo_supports {
        Verdict::True
    } else if established {
        Verdict::False
    } else {
        return CallbackEvaluation {
            result: Verdict::Invalid,
            reason_codes: vec![CallbackReason::EvidenceIncomplete.reason_code()],
            evidence: causes,
            supporting: Vec::new(),
            foreign,
            excluded,
            fault: None,
        };
    };
    CallbackEvaluation {
        result,
        reason_codes: Vec::new(),
        evidence: causes,
        supporting,
        foreign,
        excluded,
        fault: None,
    }
}

fn shape_matches(flow: CallbackFlowId, saved: &SavedCallbackFlow) -> bool {
    let subject = saved.subject.is_some();
    let token = saved.token.is_some() && saved.callback_url.is_some();
    match flow {
        CallbackFlowId::I1 | CallbackFlowId::I2 => {
            subject && saved.token.is_none() && saved.callback_url.is_none()
        }
        CallbackFlowId::K | CallbackFlowId::B | CallbackFlowId::S => token && !subject,
    }
}
