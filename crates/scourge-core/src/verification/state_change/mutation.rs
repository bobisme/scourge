//! The listed checks of `web.forbidden-state-change.v1` as mutation units.
//!
//! Each [`Check`] names exactly one FSC row of the frozen contract, and the
//! evaluator wraps every condition that implements that row in
//! `retain_check!`/`with_check!` with the same variant. A mutation suite can
//! therefore remove one listed check at a time through [`super::try_evaluate`]
//! and require a fixture to fail, as `oracle::mutation` does for POR-01..12.

use crate::verification::state_change::registry::NUMBERED_CHECKS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Check {
    DistinctSubjects,
    StableSubjects,
    FreshPlant,
    OwnerControl,
    CrossPrincipalView,
    AnonymousView,
    DistinctValues,
    FlowCompleteness,
    BoundedDecode,
    CleanupAuthority,
    CanaryCapableFields,
}

/// Every listed check and the frozen FSC row it implements, in contract order.
pub(super) const MUTANTS: [(Check, &str); 11] = [
    (Check::DistinctSubjects, "FSC-01"),
    (Check::StableSubjects, "FSC-02"),
    (Check::FreshPlant, "FSC-03"),
    (Check::OwnerControl, "FSC-04"),
    (Check::CrossPrincipalView, "FSC-05"),
    (Check::AnonymousView, "FSC-06"),
    (Check::DistinctValues, "FSC-07"),
    (Check::FlowCompleteness, "FSC-08"),
    (Check::BoundedDecode, "FSC-09"),
    (Check::CleanupAuthority, "FSC-10"),
    (Check::CanaryCapableFields, "FSC-11"),
];

pub(super) struct Mutation {
    pub(super) check: Check,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        canonical,
        verification::{
            Verdict,
            state_change::{ChangeObservations, evaluate, try_evaluate},
        },
    };

    const OWNER_VIEW_LOST: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/invalid-owner-view-lost-lock.json"
    );

    #[test]
    fn every_listed_check_is_one_identifiable_mutation_unit() {
        let rows: Vec<&str> = MUTANTS.iter().map(|(_, id)| *id).collect();
        let frozen: Vec<&str> = NUMBERED_CHECKS.iter().map(|check| check.id).collect();
        assert_eq!(rows, frozen);
        for (index, (check, _)) in MUTANTS.iter().enumerate() {
            assert!(MUTANTS[index + 1..].iter().all(|(other, _)| other != check));
        }
    }

    #[test]
    fn removing_the_owner_view_check_is_what_would_turn_f41_into_false() {
        // The hook is live: the same saved F-41 round is `invalid` with the
        // listed check and `false` only when FSC-05 is removed.
        let observations: ChangeObservations =
            canonical::from_slice(OWNER_VIEW_LOST).expect("saved F-41 round");
        assert_eq!(evaluate(&observations).result, Verdict::Invalid);
        let mutant = try_evaluate(
            &observations,
            Some(&Mutation {
                check: Check::CrossPrincipalView,
            }),
        );
        assert_eq!(mutant.result, Verdict::False);
    }
}
