//! The two results of a retest, derived from its rounds and never merged
//! (plan §6.8, INV-11).
//!
//! A retest record carries `property_result` and `functional_result` side by
//! side. Each is a pure function of the rounds the oracle already evaluated
//! on the build under test (phase `retest_candidate`) and, in paired mode, of
//! the rounds on the vulnerable build (phase `paired_baseline`). Nothing here
//! reads a status code, a policy rule or the target.
//!
//! Property result:
//!
//! - `still_violated` when any round on the build under test is `true`. One
//!   exposed field or one route that still answers is enough (F-18, F-47).
//! - `no_violation_within_tested_scope` only when every such round is `false`,
//!   the plan's round count was met and, in paired mode, the vulnerable build
//!   showed a fresh `true`.
//! - `inconclusive` otherwise: an `invalid` or `error` round, too few rounds,
//!   a paired baseline that did not reproduce (F-16, F-19).
//!
//! Functional result:
//!
//! - `regression_observed` when a round's owner read lacks the planted canary
//!   (`OBSERVER_INVALID`). The owner's own legitimate path no longer works:
//!   a broken login or a removed endpoint (F-16, F-17).
//! - `inconclusive` when a round is `invalid` or `error` for any other
//!   reason, so the legitimate path was not shown.
//! - `preserved_within_tested_scope` when every round was conclusive, so the
//!   observer and the legitimate path worked in each.
//! - `not_tested` when no round ran on the build under test.
//!
//! A stored pair can never claim more than its rounds support. [`consistent`]
//! re-derives the most the rounds allow and rejects a record that exceeds it.

use crate::{
    verification::{Evaluation, FlowId, IncompleteCause, InvalidReason},
    wire::{
        FunctionalResult, OracleResult, PropertyResult, RecordKind, RetestMode, Round, RoundPhase,
        VerificationV1,
    },
};

/// The object whose canaries are the property's: the primary object.
const PRIMARY_OBJECT: &str = "primary";

/// Whether the round showed that the owner's own legitimate path failed:
/// the owner's read lacks the planted canary, the owner could not create the
/// object (two plants that name no distinct objects), the owner's identity
/// probe named no subject or not the registered shape, or the owner's read
/// was never sent for want of an object (F-16, F-17). It is read from the
/// evaluation, so a re-evaluation of the retained originals gives the same
/// answer as the live round.
pub fn owner_path_failed(evaluation: &Evaluation) -> bool {
    evaluation
        .reason_codes
        .iter()
        .any(|code| code.as_str() == InvalidReason::ObserverInvalid.code())
        || evaluation.evidence.iter().any(|cause| {
            matches!(
                cause,
                IncompleteCause::PlantOwnershipUnestablished { .. }
                    | IncompleteCause::SubjectMissing {
                        flow: FlowId::I1 | FlowId::I3
                    }
                    | IncompleteCause::MissingFlow(FlowId::F1)
                    | IncompleteCause::FlowShapeMismatch {
                        flow: FlowId::I1 | FlowId::I3
                    }
                    | IncompleteCause::PlantObjectsNotDistinct
            )
        })
}

/// What the plan required of this retest beyond the rounds themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Basis {
    /// The fewest rounds the build under test needed (§6.8 item 5).
    pub required_rounds: u64,
    /// The retest is paired: the vulnerable build must have shown `true`.
    pub paired: bool,
}

/// One declared field's standing after the retest (F-47).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldStanding {
    /// A planted canary of this field crossed in some round.
    StillExposed,
    /// No round exposed the field, and every round was conclusive.
    NotExposed,
    /// No round exposed it, but some round could not say.
    NotEstablished,
}

impl FieldStanding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StillExposed => "still_exposed",
            Self::NotExposed => "not_exposed",
            Self::NotEstablished => "not_established",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldReport {
    pub field: String,
    pub standing: FieldStanding,
}

/// The two results, kept apart, with the figures behind them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Results {
    pub property: PropertyResult,
    pub functional: FunctionalResult,
    /// Each declared field, reported separately.
    pub fields: Vec<FieldReport>,
    /// Rounds on the build under test.
    pub candidate_rounds: u64,
    /// Whether the vulnerable build reproduced, in paired mode.
    pub paired_reproduced: Option<bool>,
}

fn candidates(rounds: &[Round]) -> impl Iterator<Item = &Round> {
    rounds
        .iter()
        .filter(|round| round.phase == RoundPhase::RetestCandidate)
}

fn paired(rounds: &[Round]) -> impl Iterator<Item = &Round> {
    rounds
        .iter()
        .filter(|round| round.phase == RoundPhase::PairedBaseline)
}

/// Whether the vulnerable build showed a fresh `true`: some round true and
/// none invalid or in error. It is the paired-mode oracle result of §6.8.
pub fn paired_reproduced(rounds: &[Round]) -> bool {
    let mut any_true = false;
    for round in paired(rounds) {
        match round.result {
            OracleResult::True => any_true = true,
            OracleResult::False => {}
            OracleResult::Invalid | OracleResult::Error => return false,
        }
    }
    any_true
}

fn round_property(rounds: &[Round]) -> PropertyResult {
    let mut any = false;
    let mut all_false = true;
    for round in candidates(rounds) {
        any = true;
        match round.result {
            OracleResult::True => return PropertyResult::StillViolated,
            OracleResult::False => {}
            OracleResult::Invalid | OracleResult::Error => all_false = false,
        }
    }
    if any && all_false {
        PropertyResult::NoViolationWithinTestedScope
    } else {
        PropertyResult::Inconclusive
    }
}

fn round_functional(rounds: &[Round], owner_failed: &[bool]) -> FunctionalResult {
    let mut any = false;
    let mut regression = false;
    let mut unshown = false;
    for (index, round) in rounds.iter().enumerate() {
        if round.phase != RoundPhase::RetestCandidate {
            continue;
        }
        any = true;
        let owner_read_failed = owner_failed.get(index).copied().unwrap_or(false);
        match round.result {
            OracleResult::True | OracleResult::False => {}
            OracleResult::Invalid if owner_read_failed => regression = true,
            OracleResult::Invalid | OracleResult::Error => unshown = true,
        }
    }
    if !any {
        FunctionalResult::NotTested
    } else if regression {
        FunctionalResult::RegressionObserved
    } else if unshown {
        FunctionalResult::Inconclusive
    } else {
        FunctionalResult::PreservedWithinTestedScope
    }
}

fn field_reports(rounds: &[Round]) -> Vec<FieldReport> {
    let conclusive = candidates(rounds).next().is_some()
        && candidates(rounds)
            .all(|round| matches!(round.result, OracleResult::True | OracleResult::False));
    let mut declared: Vec<String> = Vec::new();
    let mut exposed: Vec<String> = Vec::new();
    for round in candidates(rounds) {
        for canary in &round.canaries {
            if canary.object.as_str() == PRIMARY_OBJECT
                && !declared.iter().any(|name| name == canary.field.as_str())
            {
                declared.push(canary.field.as_str().to_owned());
            }
        }
        for field in &round.fields_crossed {
            if !exposed.iter().any(|name| name == field.as_str()) {
                exposed.push(field.as_str().to_owned());
            }
        }
    }
    for field in &exposed {
        if !declared.contains(field) {
            declared.push(field.clone());
        }
    }
    declared.sort();
    declared
        .into_iter()
        .map(|field| {
            let standing = if exposed.contains(&field) {
                FieldStanding::StillExposed
            } else if conclusive {
                FieldStanding::NotExposed
            } else {
                FieldStanding::NotEstablished
            };
            FieldReport { field, standing }
        })
        .collect()
}

/// Derive both results from a retest's rounds, which of them showed the
/// owner's path failing (parallel to `rounds`), and what the plan required.
pub fn decide(rounds: &[Round], owner_failed: &[bool], basis: Basis) -> Results {
    let candidate_rounds = candidates(rounds).count() as u64;
    let reproduced = basis.paired.then(|| paired_reproduced(rounds));
    let mut property = round_property(rounds);
    if reproduced == Some(false) {
        // The vulnerable build did not show the flaw, so there is no
        // "before" to compare with (plan §6.8, F-19).
        property = PropertyResult::Inconclusive;
    } else if property == PropertyResult::NoViolationWithinTestedScope
        && candidate_rounds < basis.required_rounds
    {
        property = PropertyResult::Inconclusive;
    }
    let functional = round_functional(rounds, owner_failed);
    let fields = field_reports(rounds);
    Results {
        property,
        functional,
        fields,
        candidate_rounds,
        paired_reproduced: reproduced,
    }
}

/// The sequential comparison is invalid (oracle or experiment changed, F-19):
/// nothing on the build under test can be compared, so the property is
/// `inconclusive` and the legitimate path was not tested.
pub const fn comparison_invalid() -> (PropertyResult, FunctionalResult) {
    (PropertyResult::Inconclusive, FunctionalResult::NotTested)
}

/// Whether a retest record's stored results are no stronger than its rounds
/// allow, and its mode, phases and paired target agree. A record that fails is
/// not what the verifier would have written.
pub fn consistent(record: &VerificationV1, owner_failed: &[bool]) -> bool {
    let Some(retest) = &record.retest else {
        return record.kind == RecordKind::Verify
            && record
                .rounds
                .iter()
                .all(|round| round.phase == RoundPhase::Verify);
    };
    if record.kind != RecordKind::Retest {
        return false;
    }
    let is_paired = retest.mode == RetestMode::Paired;
    if record.part.is_some() {
        // One part of a linked retest holds a slice of the run's rounds and
        // the run's pair. The pair is judged over every part of the run
        // (`linked::runs`, then this function on the run's view); a part
        // alone only has to keep the shape a retest round can have.
        return is_paired == retest.paired_baseline_target.is_some()
            && record
                .rounds
                .iter()
                .all(|round| round.phase != RoundPhase::Verify)
            && (is_paired || paired(&record.rounds).next().is_none());
    }
    let has_baseline_rounds = paired(&record.rounds).next().is_some();
    if is_paired != retest.paired_baseline_target.is_some()
        || is_paired != has_baseline_rounds
        || record
            .rounds
            .iter()
            .any(|round| round.phase == RoundPhase::Verify)
        || candidates(&record.rounds).next().is_none()
    {
        return false;
    }
    let ceiling = decide(
        &record.rounds,
        owner_failed,
        Basis {
            required_rounds: 0,
            paired: is_paired,
        },
    );
    let property_ok = retest.property_result == ceiling.property
        || retest.property_result == PropertyResult::Inconclusive;
    let functional_ok = retest.functional_result == ceiling.functional
        || matches!(
            retest.functional_result,
            FunctionalResult::Inconclusive | FunctionalResult::NotTested
        );
    property_ok && functional_ok && sampling_consistent(record, retest)
}

/// A stored sampling states the rounds the build under test ran and the miss
/// probability of exactly those rounds at the stored rate bound (F-46). The
/// bound is stored to four places and the probability is computed from the
/// unrounded bound, so the check allows for that rounding and no more.
fn sampling_consistent(record: &VerificationV1, retest: &crate::wire::Retest) -> bool {
    /// The most the stored bound's rounding moves the probability at any
    /// round count (about 5e-4 at the worst), with room for its own rounding.
    const ROUNDING: f64 = 1e-3;
    let Some(sampling) = &retest.intermittent_sampling else {
        return true;
    };
    let (Ok(rate), Ok(stated)) = (
        sampling.rate_lower_bound.as_str().parse::<f64>(),
        sampling.miss_probability.as_str().parse::<f64>(),
    ) else {
        return false;
    };
    let completed = candidates(&record.rounds).count() as u64;
    sampling.completed_rounds == completed
        && (stated - crate::planning::retest::miss_probability(rate, completed)).abs() <= ROUNDING
}

/// The rounds that decide a record's own `result`: every round of a verify,
/// the rounds on the build under test for a retest.
pub fn deciding_rounds(record: &VerificationV1) -> impl Iterator<Item = (usize, &Round)> {
    let retest = record.kind == RecordKind::Retest;
    record
        .rounds
        .iter()
        .enumerate()
        .filter(move |(_, round)| !retest || round.phase == RoundPhase::RetestCandidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Canary, ReasonCode};

    fn round(number: u64, phase: RoundPhase, result: OracleResult, reasons: &[&str]) -> Round {
        Round {
            number,
            phase,
            canaries: Vec::new(),
            flows: Vec::new(),
            identities: Vec::new(),
            result,
            exposure: None,
            after_owner_read: false,
            fields_crossed: Vec::new(),
            reason_codes: reasons
                .iter()
                .map(|code| code.parse::<ReasonCode>().unwrap())
                .collect(),
        }
    }

    fn candidate(result: OracleResult, reasons: &[&str]) -> Round {
        round(1, RoundPhase::RetestCandidate, result, reasons)
    }

    const SEQUENTIAL: Basis = Basis {
        required_rounds: 1,
        paired: false,
    };

    #[test]
    fn a_real_fix_passes_both_results() {
        let results = decide(&[candidate(OracleResult::False, &[])], &[], SEQUENTIAL);
        assert_eq!(
            results.property,
            PropertyResult::NoViolationWithinTestedScope
        );
        assert_eq!(
            results.functional,
            FunctionalResult::PreservedWithinTestedScope
        );
    }

    #[test]
    fn one_true_round_is_still_violated_whatever_else_failed() {
        let rounds = [
            candidate(OracleResult::Invalid, &["OBSERVER_INVALID"]),
            candidate(OracleResult::True, &[]),
        ];
        let results = decide(&rounds, &[true, false], SEQUENTIAL);
        // F-17: the alternate route still answers while the primary one is
        // gone. The two results are different facts and stay apart.
        assert_eq!(results.property, PropertyResult::StillViolated);
        assert_eq!(results.functional, FunctionalResult::RegressionObserved);
    }

    #[test]
    fn a_failed_observer_is_a_regression_and_never_a_pass() {
        let rounds = [candidate(
            OracleResult::Invalid,
            &["OBSERVER_INVALID", "EVIDENCE_INCOMPLETE"],
        )];
        let results = decide(&rounds, &[true], SEQUENTIAL);
        assert_eq!(results.property, PropertyResult::Inconclusive);
        assert_eq!(results.functional, FunctionalResult::RegressionObserved);
    }

    #[test]
    fn an_identity_fault_leaves_both_results_unshown() {
        let rounds = [candidate(OracleResult::Invalid, &["SESSION_DRIFT"])];
        let results = decide(&rounds, &[], SEQUENTIAL);
        assert_eq!(results.property, PropertyResult::Inconclusive);
        assert_eq!(results.functional, FunctionalResult::Inconclusive);
        let error = decide(&[candidate(OracleResult::Error, &[])], &[], SEQUENTIAL);
        assert_eq!(error.property, PropertyResult::Inconclusive);
        assert_eq!(error.functional, FunctionalResult::Inconclusive);
    }

    #[test]
    fn fewer_rounds_than_required_cannot_pass_but_a_true_round_still_shows() {
        let basis = Basis {
            required_rounds: 3,
            paired: false,
        };
        let few = decide(&[candidate(OracleResult::False, &[])], &[], basis);
        assert_eq!(few.property, PropertyResult::Inconclusive);
        assert_eq!(few.functional, FunctionalResult::PreservedWithinTestedScope);
        let violated = decide(&[candidate(OracleResult::True, &[])], &[], basis);
        assert_eq!(violated.property, PropertyResult::StillViolated);
    }

    #[test]
    fn a_paired_baseline_that_does_not_reproduce_makes_the_property_inconclusive() {
        let basis = Basis {
            required_rounds: 1,
            paired: true,
        };
        let mut rounds = vec![
            round(1, RoundPhase::PairedBaseline, OracleResult::False, &[]),
            candidate(OracleResult::False, &[]),
        ];
        let results = decide(&rounds, &[], basis);
        assert_eq!(results.property, PropertyResult::Inconclusive);
        assert_eq!(results.paired_reproduced, Some(false));
        rounds[0].result = OracleResult::True;
        let results = decide(&rounds, &[], basis);
        assert_eq!(
            results.property,
            PropertyResult::NoViolationWithinTestedScope
        );
        assert_eq!(results.paired_reproduced, Some(true));
    }

    #[test]
    fn no_round_on_the_build_under_test_is_not_tested() {
        let results = decide(&[], &[], SEQUENTIAL);
        assert_eq!(results.property, PropertyResult::Inconclusive);
        assert_eq!(results.functional, FunctionalResult::NotTested);
        assert_eq!(
            comparison_invalid(),
            (PropertyResult::Inconclusive, FunctionalResult::NotTested)
        );
    }

    #[test]
    fn each_declared_field_is_reported_apart() {
        let canary = |object: &str, field: &str| Canary {
            object: object.parse().unwrap(),
            field: field.parse().unwrap(),
            digest: crate::canonical::Sha256Digest::of(field.as_bytes()),
        };
        let mut hit = candidate(OracleResult::True, &[]);
        hit.canaries = vec![
            canary("primary", "note"),
            canary("primary", "detail"),
            canary("control", "note"),
        ];
        hit.fields_crossed = vec!["detail".parse().unwrap()];
        let results = decide(&[hit], &[], SEQUENTIAL);
        assert_eq!(
            results.fields,
            vec![
                FieldReport {
                    field: "detail".into(),
                    standing: FieldStanding::StillExposed
                },
                FieldReport {
                    field: "note".into(),
                    standing: FieldStanding::NotExposed
                },
            ]
        );
    }
}
