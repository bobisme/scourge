//! The listed checks of `web.stored-script.v1` as mutation units.
//!
//! Each [`Check`] names exactly one XSS row of the contract, and the
//! evaluator wraps every condition that implements that row in
//! `retain_check!`/`with_check!` with the same variant. The suite in
//! `super::tests` removes one listed check at a time through
//! [`super::try_evaluate`] and requires a fixture to fail.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Check {
    ObserverControl,
    BaselineControl,
    RoundToken,
    PageWorld,
    TargetContext,
    StimulusWindow,
    VictimIdentity,
    TextNotEvidence,
    Vocabulary,
    Completeness,
}

/// Every listed check and the XSS row it implements, in contract order.
pub(super) const MUTANTS: [(Check, &str); 10] = [
    (Check::ObserverControl, "XSS-01"),
    (Check::BaselineControl, "XSS-02"),
    (Check::RoundToken, "XSS-03"),
    (Check::PageWorld, "XSS-04"),
    (Check::TargetContext, "XSS-05"),
    (Check::StimulusWindow, "XSS-06"),
    (Check::VictimIdentity, "XSS-07"),
    (Check::TextNotEvidence, "XSS-08"),
    (Check::Vocabulary, "XSS-09"),
    (Check::Completeness, "XSS-10"),
];

pub(super) struct Mutation {
    pub(super) check: Check,
}
