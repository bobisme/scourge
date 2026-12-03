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

/// The offline mutation suite for the listed checks FSC-01..FSC-11.
///
/// Every fixture is a saved round derived from the committed rounds through
/// the same saved-input parser. A fixture states what the original oracle must
/// answer; a mutant is killed when at least one fixture's answer changes with
/// that one listed check removed. The suite prints each mutant with its
/// killers and fails on any survivor.
#[cfg(test)]
mod suite {
    use super::*;
    use crate::{
        canonical,
        verification::{
            Verdict,
            state_change::{
                ChangeCause, ChangeEvaluation, ChangeFlowId, ChangeObservations, evaluate,
                try_evaluate,
            },
        },
        wire::Exposure,
    };
    use serde_json::{Value, json};

    const CROSS: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/true-cross-principal.json"
    );
    const ANON: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/true-unauthenticated.json"
    );
    const FALSE: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/false-no-change.json"
    );
    const LOST: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/invalid-owner-view-lost-lock.json"
    );
    const OBSERVER: &[u8] = include_bytes!(
        "../../../../scourge-verify/tests/fixtures/state-change/invalid-observer.json"
    );

    struct Expected {
        result: Verdict,
        reasons: &'static [&'static str],
        exposure: Option<Exposure>,
        fields: &'static [&'static str],
        unauthorized: &'static [&'static str],
        cause: Option<fn(&ChangeCause) -> bool>,
    }

    impl Expected {
        const fn new(result: Verdict) -> Self {
            Self {
                result,
                reasons: &[],
                exposure: None,
                fields: &[],
                unauthorized: &[],
                cause: None,
            }
        }

        fn invalid(reasons: &'static [&'static str]) -> Self {
            Self {
                reasons,
                ..Self::new(Verdict::Invalid)
            }
        }

        fn matches(&self, answer: &ChangeEvaluation) -> bool {
            answer.result == self.result
                && answer
                    .reason_codes
                    .iter()
                    .map(|code| code.as_str())
                    .eq(self.reasons.iter().copied())
                && answer.exposure == self.exposure
                && answer
                    .fields_crossed
                    .iter()
                    .map(|field| field.as_str())
                    .eq(self.fields.iter().copied())
                && answer
                    .cleanup
                    .unauthorized
                    .iter()
                    .map(|object| object.as_str())
                    .eq(self.unauthorized.iter().copied())
                && self
                    .cause
                    .is_none_or(|is_cause| answer.evidence.iter().any(is_cause))
        }
    }

    struct Fixture {
        /// The frozen plan case (or development case) this round witnesses.
        plan_case: &'static str,
        witness: &'static str,
        observations: ChangeObservations,
        expected: Expected,
    }

    fn doc(bytes: &[u8]) -> Value {
        canonical::parse(bytes).expect("fixture is JSON")
    }

    fn slot(document: &Value, flow: ChangeFlowId) -> usize {
        document["flows"]
            .as_array()
            .expect("flows")
            .iter()
            .position(|saved| saved["flow"] == flow.as_str())
            .expect("flow present")
    }

    fn flow(document: &mut Value, id: ChangeFlowId) -> &mut Value {
        let at = slot(document, id);
        &mut document["flows"][at]
    }

    fn set_body(document: &mut Value, id: ChangeFlowId, body: &[u8]) {
        let hex: String = body.iter().map(|byte| format!("{byte:02x}")).collect();
        flow(document, id)["body"] = json!(hex);
    }

    fn canary_of(document: &mut Value, id: ChangeFlowId, key: &str, at: usize) -> Value {
        flow(document, id)[key]["canaries"][at]["canary"].clone()
    }

    fn fixture(
        plan_case: &'static str,
        witness: &'static str,
        document: Value,
        expected: Expected,
    ) -> Fixture {
        let observations =
            canonical::from_slice(&serde_json::to_vec(&document).expect("encode")).expect("round");
        Fixture {
            plan_case,
            witness,
            observations,
            expected,
        }
    }

    fn fixtures() -> Vec<Fixture> {
        use ChangeFlowId::*;
        let cross = || doc(CROSS);
        let falsy = || doc(FALSE);

        let mut same_subject = falsy();
        for id in [I2, I4] {
            flow(&mut same_subject, id)["subject"] = json!("subject-owner");
        }
        let mut drift = falsy();
        flow(&mut drift, I3)["subject"] = json!("subject-drifted");

        let mut no_object = cross();
        flow(&mut no_object, P)["plant"]["object"] = Value::Null;
        let mut no_v0 = cross();
        flow(&mut no_v0, P)["plant"]["canaries"] = json!([]);

        let mut treatment_first = cross();
        flow(&mut treatment_first, W1)["sequence"] = json!(4);
        flow(&mut treatment_first, W2)["sequence"] = json!(3);
        flow(&mut treatment_first, P)["sequence"] = json!(2);

        let mut v1_is_v2 = falsy();
        let control = flow(&mut v1_is_v2, W2)["write"].clone();
        flow(&mut v1_is_v2, W1)["write"] = control;
        let mut v0_is_v2 = falsy();
        let reused = canary_of(&mut v0_is_v2, W2, "write", 0);
        flow(&mut v0_is_v2, P)["plant"]["canaries"][0]["canary"] = reused;

        let mut no_r1 = cross();
        let at = slot(&no_r1, R1);
        no_r1["flows"].as_array_mut().expect("flows").remove(at);
        let mut foreign_run = cross();
        flow(&mut foreign_run, W3)["run"] = json!("R-2");

        let mut unretained = falsy();
        flow(&mut unretained, R1)["original"] = Value::Null;
        let mut unnamed = falsy();
        flow(&mut unnamed, R1)["decoding"]["content"] = json!("gzip");
        let mut over_limit = cross();
        over_limit["limits"]["max_decoded_bytes"] = json!(128);
        let mut padded = hex_decode(flow(&mut over_limit, R1)["body"].as_str().unwrap());
        padded.resize(256, b' ');
        set_body(&mut over_limit, R1, &padded);

        let mut foreign_removal = cross();
        flow(&mut foreign_removal, C)["cleanup"]["removed"] = json!(["object-foreign"]);

        let mut stray_field = cross();
        flow(&mut stray_field, W1)["write"]["canaries"][1]["field"] = json!("status");

        vec![
            fixture(
                "F-01",
                "same-stable-subject",
                same_subject,
                Expected::invalid(&["SAME_SUBJECT"]),
            ),
            fixture(
                "F-07",
                "owner-subject-drift",
                drift,
                Expected::invalid(&["SESSION_DRIFT"]),
            ),
            fixture(
                "F-27",
                "plant-without-run-ownership",
                no_object,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::PlantOwnershipUnestablished)),
                    unauthorized: &["object-primary"],
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-09",
                "plant-without-initial-values",
                no_v0,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::PlantCanaryMissing)),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-03",
                "owner-control-readback-lacks-v2",
                doc(OBSERVER),
                Expected::invalid(&["OBSERVER_INVALID"]),
            ),
            fixture(
                "F-03",
                "treatment-before-owner-control",
                treatment_first,
                Expected {
                    cause: Some(|c| {
                        matches!(
                            c,
                            ChangeCause::FlowOrder {
                                flow: W1,
                                after: R2
                            }
                        )
                    }),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-41",
                "owner-view-lost-after-lock",
                doc(LOST),
                Expected::invalid(&["OWNER_VIEW_LOST"]),
            ),
            fixture(
                "F-41",
                "anonymous-v3-in-r3",
                doc(ANON),
                Expected {
                    exposure: Some(Exposure::Unauthenticated),
                    fields: &["detail", "note"],
                    ..Expected::new(Verdict::True)
                },
            ),
            fixture(
                "F-06",
                "treatment-value-equals-control-value",
                v1_is_v2,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::CanaryNotDistinct)),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-09",
                "plant-value-reused-as-control-value",
                v0_is_v2,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::CanaryNotDistinct)),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-11",
                "missing-owner-read-after-treatment",
                no_r1,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::MissingFlow(R1))),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-09",
                "flow-bound-to-another-run",
                foreign_run,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::NotBoundToRun { flow: W3 })),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-42",
                "original-bytes-not-retained",
                unretained,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::OriginalNotRetained { flow: R1 })),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-42",
                "decoder-not-named",
                unnamed,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::DecoderNotNamed { flow: R1, .. })),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-42",
                "body-over-the-decode-limit",
                over_limit,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::Decode { flow: R1, .. })),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            fixture(
                "F-27",
                "removal-of-an-object-this-run-never-owned",
                foreign_removal,
                Expected {
                    exposure: Some(Exposure::CrossPrincipal),
                    fields: &["detail", "note"],
                    unauthorized: &["object-foreign"],
                    ..Expected::new(Verdict::True)
                },
            ),
            fixture(
                "F-51",
                "write-to-a-field-the-plant-did-not-declare",
                stray_field,
                Expected {
                    cause: Some(|c| matches!(c, ChangeCause::WriteFieldsMismatch { flow: W1 })),
                    ..Expected::invalid(&["EVIDENCE_INCOMPLETE"])
                },
            ),
            // Baselines: the verdicts the original oracle gives untouched rounds.
            fixture(
                "baseline",
                "cross-principal-change",
                doc(CROSS),
                Expected {
                    exposure: Some(Exposure::CrossPrincipal),
                    fields: &["detail", "note"],
                    ..Expected::new(Verdict::True)
                },
            ),
            fixture(
                "baseline",
                "no-change",
                doc(FALSE),
                Expected::new(Verdict::False),
            ),
        ]
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    fn passes(fixture: &Fixture, check: Option<Check>) -> bool {
        let answer = match check {
            Some(check) => try_evaluate(&fixture.observations, Some(&Mutation { check })),
            None => evaluate(&fixture.observations),
        };
        assert_ne!(answer.result, Verdict::Error, "{}", fixture.witness);
        fixture.expected.matches(&answer)
    }

    /// The fixtures whose answer changes when `check` alone is removed.
    fn killers(fixtures: &[Fixture], check: Check) -> Vec<&Fixture> {
        fixtures
            .iter()
            .filter(|fixture| !passes(fixture, Some(check)))
            .collect()
    }

    fn frozen_killers(row: usize) -> Vec<String> {
        let spec: Value = serde_json::from_str(crate::verification::registry::ORACLE_SPECIFICATION)
            .expect("frozen contract");
        spec["oracles"][super::super::registry::ORACLE_CONTRACT_KEY]["numbered_checks"][row]
            ["killed_by"]
            .as_array()
            .expect("killed_by")
            .iter()
            .map(|value| value.as_str().expect("case").to_owned())
            .collect()
    }

    #[test]
    fn every_fixture_passes_against_the_original_oracle() {
        for fixture in &fixtures() {
            assert!(
                passes(fixture, None),
                "{}/{} failed against the original oracle",
                fixture.plan_case,
                fixture.witness
            );
        }
    }

    #[test]
    fn frozen_state_change_mutation_suite() {
        let fixtures = fixtures();
        let mut survivors = Vec::new();
        let mut matrix = Vec::new();
        for (row, (check, id)) in MUTANTS.into_iter().enumerate() {
            let killed_by = killers(&fixtures, check);
            let registered = frozen_killers(row);
            let named = killed_by
                .iter()
                .any(|fixture| registered.iter().any(|case| case == fixture.plan_case));
            let line: Vec<String> = killed_by
                .iter()
                .map(|fixture| format!("{}/{}", fixture.plan_case, fixture.witness))
                .collect();
            println!("mutant {id} ({check:?}) killed by: {}", line.join(", "));
            if killed_by.is_empty() || !named {
                survivors.push(id);
            }
            matrix.push(json!({ "check": id, "killed_by": line, "frozen_witnesses": registered }));
        }
        println!(
            "{}",
            json!({
                "schema_version": "scourge.oracle-mutation.v1",
                "oracle": super::super::registry::ORACLE_CONTRACT_KEY,
                "fixture_count": fixtures.len(),
                "mutant_count": MUTANTS.len(),
                "survivors": survivors,
                "results": matrix,
            })
        );
        assert!(
            survivors.is_empty(),
            "mutants no registered fixture kills: {survivors:?}"
        );
    }

    #[test]
    fn a_mutant_survives_once_its_killers_are_removed() {
        // Take each mutant's killers out of the fixture set: the suite must
        // then see the mutant survive. This is what makes a missing fixture
        // visible instead of silently passing.
        let fixtures = fixtures();
        for (check, id) in MUTANTS {
            let killing: Vec<&str> = killers(&fixtures, check)
                .iter()
                .map(|fixture| fixture.witness)
                .collect();
            assert!(!killing.is_empty(), "{id} has a killer");
            let survives = fixtures
                .iter()
                .filter(|fixture| !killing.contains(&fixture.witness))
                .all(|fixture| passes(fixture, Some(check)));
            assert!(survives, "{id} survives without {killing:?}");
        }
        // The concrete case: FSC-06 has exactly one killer, so dropping that
        // one fixture from the suite leaves the anonymous-view mutant alive.
        let anonymous: Vec<_> = killers(&fixtures, Check::AnonymousView)
            .iter()
            .map(|fixture| fixture.witness)
            .collect();
        assert_eq!(anonymous, ["anonymous-v3-in-r3"]);
    }
}
