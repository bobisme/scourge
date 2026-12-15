//! The listed checks of `web.ssrf-callback.v1` as mutation units.
//!
//! Each [`Check`] names exactly one SSRF row of the contract, and the
//! evaluator wraps every condition that implements that row in
//! `retain_check!`/`with_check!` with the same variant. The suite in
//! `super::tests` removes one listed check at a time through
//! [`super::try_evaluate`] and requires a fixture to fail.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Check {
    ObserverControl,
    BaselineControl,
    RoundToken,
    ExcludedSource,
    StimulusWindow,
    StableSubject,
    ResponseNotEvidence,
    Completeness,
}

/// Every listed check and the SSRF row it implements, in contract order.
pub(super) const MUTANTS: [(Check, &str); 8] = [
    (Check::ObserverControl, "SSRF-01"),
    (Check::BaselineControl, "SSRF-02"),
    (Check::RoundToken, "SSRF-03"),
    (Check::ExcludedSource, "SSRF-04"),
    (Check::StimulusWindow, "SSRF-05"),
    (Check::StableSubject, "SSRF-06"),
    (Check::ResponseNotEvidence, "SSRF-07"),
    (Check::Completeness, "SSRF-08"),
];

pub(super) struct Mutation {
    pub(super) check: Check,
}
