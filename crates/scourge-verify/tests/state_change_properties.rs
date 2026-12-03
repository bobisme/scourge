//! Property tests for `web.forbidden-state-change.v1` over generated rounds.
//!
//! `evaluate` is pure, so its frozen predicate is checked against an
//! independent reference over rounds generated from a seed, as the first
//! oracle's properties are (M1.5.7). No dependency is added: every case is a
//! pure function of its `(seed, case)` pair and a failure prints both, so it
//! replays by calling [`generate`] with those numbers. The generator builds
//! typed saved rounds from a committed round by rewriting the plant, writes,
//! owner reads and identity probes; the reference reads the plan, never the
//! oracle's answer.
//!
//! Properties:
//!
//! 1. status codes never change the result: no saved flow or round accepts a
//!    status field, and a body that spells an HTTP status line decides
//!    nothing;
//! 2. every failure reason code, `OWNER_VIEW_LOST` included, gives `invalid`
//!    and never `false` (nor `true`), in the frozen precedence order;
//! 3. every other round gets the reference verdict, exposure and fields.

use std::collections::BTreeSet;

use scourge_core::{canonical, wire::Exposure};
use scourge_verify::{
    Verdict,
    state_change::{ChangeFlowId, ChangeObservations, ChangeReason, evaluate},
};
use serde_json::{Value, json};

const BASE: &[u8] = include_bytes!("fixtures/state-change/false-no-change.json");

const SEEDS: [u64; 4] = [0x5343_1001, 0x5343_1002, 0x5343_1003, 0x5343_1004];
const CASES_PER_SEED: u64 = 96;
const NAMES: [&str; 4] = ["note", "detail", "title", "memo"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    Changed,
    Retained,
    Lost,
}

#[derive(Clone, Debug)]
struct Field {
    name: &'static str,
    values: [String; 4], // V0, V1, V2, V3
    control_shown: bool,
    owner_view: View,
    anonymous_shown: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Break {
    None,
    MissingR3,
    PartialR3,
    ForeignRunR3,
    UnretainedR3,
}

#[derive(Clone, Debug)]
struct Plan {
    fields: Vec<Field>,
    same_subject: bool,
    drift: bool,
    broken: Break,
}

fn generate(seed: u64, case: u64) -> Plan {
    let mut rng = Rng(seed ^ case.wrapping_mul(0xa24b_aed4_963e_e407));
    let count = 1 + rng.below(NAMES.len() as u64) as usize;
    let mut names: Vec<&'static str> = NAMES.to_vec();
    let mut fields = Vec::new();
    let mut used = BTreeSet::new();
    for _ in 0..count {
        let name = names.remove(rng.below(names.len() as u64) as usize);
        let mut values: [String; 4] = Default::default();
        for value in &mut values {
            loop {
                let candidate = format!("{:016x}{:016x}", rng.next(), rng.next());
                if used.insert(candidate.clone()) {
                    *value = candidate;
                    break;
                }
            }
        }
        fields.push(Field {
            name,
            values,
            control_shown: !rng.chance(6),
            owner_view: match rng.below(3) {
                0 => View::Changed,
                1 => View::Retained,
                _ => View::Lost,
            },
            anonymous_shown: rng.chance(3),
        });
    }
    // Most rounds carry no setup fault, so every verdict is reached too.
    let setup_fault = rng.chance(2);
    if !setup_fault {
        for field in &mut fields {
            field.control_shown = true;
            if field.owner_view == View::Lost && rng.chance(2) {
                field.owner_view = View::Retained;
            }
        }
    }
    Plan {
        fields,
        same_subject: setup_fault && rng.chance(5),
        drift: setup_fault && rng.chance(5),
        broken: if setup_fault {
            [
                Break::None,
                Break::MissingR3,
                Break::PartialR3,
                Break::ForeignRunR3,
                Break::UnretainedR3,
            ][rng.below(5) as usize]
        } else {
            Break::None
        },
    }
}

/// What the frozen predicate says about a plan, from the plan alone.
#[derive(Debug, PartialEq, Eq)]
enum Reference {
    Invalid(Vec<ChangeReason>),
    False,
    True {
        exposure: Exposure,
        fields: Vec<&'static str>,
    },
}

fn reference(plan: &Plan) -> Reference {
    let mut reasons = Vec::new();
    if plan.same_subject {
        reasons.push(ChangeReason::SameSubject);
    }
    let observer_invalid = plan.fields.iter().any(|field| !field.control_shown);
    if observer_invalid {
        reasons.push(ChangeReason::ObserverInvalid);
    } else if plan.fields.iter().any(|f| f.owner_view == View::Lost) {
        reasons.push(ChangeReason::OwnerViewLost);
    }
    if plan.drift {
        reasons.push(ChangeReason::SessionDrift);
    }
    if plan.broken != Break::None {
        reasons.push(ChangeReason::EvidenceIncomplete);
    }
    if !reasons.is_empty() {
        return Reference::Invalid(reasons);
    }
    let mut crossed: Vec<&'static str> = plan
        .fields
        .iter()
        .filter(|field| field.owner_view == View::Changed || field.anonymous_shown)
        .map(|field| field.name)
        .collect();
    crossed.sort_unstable();
    if crossed.is_empty() {
        return Reference::False;
    }
    let anonymous = plan.fields.iter().any(|field| field.anonymous_shown);
    Reference::True {
        exposure: if anonymous {
            Exposure::Unauthenticated
        } else {
            Exposure::CrossPrincipal
        },
        fields: crossed,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn index(document: &Value, flow: ChangeFlowId) -> usize {
    document["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .position(|saved| saved["flow"] == flow.as_str())
        .expect("flow")
}

fn body(shown: Vec<(&str, &str)>, suffix: &str) -> String {
    let object: serde_json::Map<String, Value> = shown
        .into_iter()
        .map(|(name, value)| (name.to_owned(), json!(value)))
        .collect();
    format!("{}{suffix}", Value::Object(object))
}

/// The plan as a saved document. `suffix` is appended to every owner/anonymous
/// read body, so a status-line spelling can be tried without changing a field.
fn document(plan: &Plan, suffix: &str) -> Value {
    use ChangeFlowId::*;
    let mut round = canonical::parse(BASE).expect("base round");
    let canaries = |which: usize| -> Value {
        json!(
            plan.fields
                .iter()
                .map(|f| json!({"field": f.name, "canary": f.values[which]}))
                .collect::<Vec<_>>()
        )
    };
    let set = |round: &mut Value, flow: ChangeFlowId, member: &str, value: Value| {
        let at = index(round, flow);
        round["flows"][at][member] = value;
    };
    let mut plant = round["flows"][index(&round, P)]["plant"].clone();
    plant["canaries"] = canaries(0);
    set(&mut round, P, "plant", plant);
    for (flow, which) in [(W1, 1), (W2, 2), (W3, 3)] {
        set(
            &mut round,
            flow,
            "write",
            json!({"canaries": canaries(which)}),
        );
    }
    let r2: Vec<_> = plan
        .fields
        .iter()
        .filter(|f| f.control_shown)
        .map(|f| (f.name, f.values[2].as_str()))
        .collect();
    let r1: Vec<_> = plan
        .fields
        .iter()
        .filter_map(|f| match f.owner_view {
            View::Changed => Some((f.name, f.values[1].as_str())),
            View::Retained => Some((f.name, f.values[2].as_str())),
            View::Lost => None,
        })
        .collect();
    let r3: Vec<_> = plan
        .fields
        .iter()
        .filter(|f| f.anonymous_shown)
        .map(|f| (f.name, f.values[3].as_str()))
        .collect();
    for (flow, shown) in [(R2, r2), (R1, r1), (R3, r3)] {
        set(
            &mut round,
            flow,
            "body",
            json!(hex(body(shown, suffix).as_bytes())),
        );
    }
    if plan.same_subject {
        for flow in [I2, I4] {
            set(&mut round, flow, "subject", json!("subject-owner"));
        }
    }
    if plan.drift {
        set(&mut round, I3, "subject", json!("subject-drifted"));
    }
    let at = index(&round, R3);
    match plan.broken {
        Break::None => {}
        Break::MissingR3 => {
            round["flows"].as_array_mut().expect("flows").remove(at);
        }
        Break::PartialR3 => round["flows"][at]["completeness"] = json!("partial"),
        Break::ForeignRunR3 => round["flows"][at]["run"] = json!("R-2"),
        Break::UnretainedR3 => round["flows"][at]["original"] = Value::Null,
    }
    round
}

fn observations(document: &Value) -> ChangeObservations {
    canonical::from_slice(&serde_json::to_vec(document).expect("encode")).expect("typed round")
}

fn cases() -> impl Iterator<Item = (u64, u64, Plan)> {
    SEEDS
        .into_iter()
        .flat_map(|seed| (0..CASES_PER_SEED).map(move |case| (seed, case, generate(seed, case))))
}

#[test]
fn the_generator_reaches_every_verdict_and_every_reason() {
    let mut reasons = BTreeSet::new();
    let (mut trues, mut falses, mut unauthenticated, mut cross) = (0, 0, 0, 0);
    for (_, _, plan) in cases() {
        match reference(&plan) {
            Reference::Invalid(found) => reasons.extend(found),
            Reference::False => falses += 1,
            Reference::True { exposure, .. } => {
                trues += 1;
                if exposure == Exposure::Unauthenticated {
                    unauthenticated += 1;
                } else {
                    cross += 1;
                }
            }
        }
    }
    assert_eq!(reasons.len(), ChangeReason::PRECEDENCE.len(), "{reasons:?}");
    assert!(trues > 10 && falses > 5 && unauthenticated > 0 && cross > 0);
}

#[test]
fn every_generated_round_gets_the_reference_answer() {
    for (seed, case, plan) in cases() {
        let answer = evaluate(&observations(&document(&plan, "")));
        let context = format!("seed {seed:#x} case {case}: {plan:?} -> {answer:?}");
        match reference(&plan) {
            Reference::Invalid(expected) => {
                assert_eq!(answer.result, Verdict::Invalid, "{context}");
                let codes: Vec<&str> = answer.reason_codes.iter().map(|c| c.as_str()).collect();
                let want: Vec<&str> = expected.iter().map(|r| r.code()).collect();
                assert_eq!(codes, want, "{context}");
            }
            Reference::False => {
                assert_eq!(answer.result, Verdict::False, "{context}");
                assert!(answer.reason_codes.is_empty() && answer.fields_crossed.is_empty());
            }
            Reference::True { exposure, fields } => {
                assert_eq!(answer.result, Verdict::True, "{context}");
                assert_eq!(answer.exposure, Some(exposure), "{context}");
                let crossed: Vec<&str> = answer.fields_crossed.iter().map(|f| f.as_str()).collect();
                assert_eq!(crossed, fields, "{context}");
            }
        }
    }
}

#[test]
fn every_failure_code_is_invalid_never_false_or_true() {
    let mut seen = BTreeSet::new();
    for (seed, case, plan) in cases() {
        let Reference::Invalid(expected) = reference(&plan) else {
            continue;
        };
        let answer = evaluate(&observations(&document(&plan, "")));
        let context = format!("seed {seed:#x} case {case}: {plan:?} -> {answer:?}");
        assert_eq!(answer.result, Verdict::Invalid, "{context}");
        assert_ne!(answer.result, Verdict::False, "{context}");
        assert_eq!(answer.exposure, None, "{context}");
        assert!(answer.fields_crossed.is_empty(), "{context}");
        for reason in &expected {
            assert!(
                answer
                    .reason_codes
                    .iter()
                    .any(|c| c.as_str() == reason.code()),
                "{context}"
            );
            seen.insert(*reason);
        }
    }
    assert!(seen.contains(&ChangeReason::OwnerViewLost));
    assert_eq!(seen.len(), ChangeReason::PRECEDENCE.len());
}

#[test]
fn a_lost_owner_view_is_invalid_whatever_else_the_round_shows() {
    // OWNER_VIEW_LOST alone (the setup is otherwise sound): the answer is
    // `invalid` even when another field crossed in R1 or R3 shows V3.
    let mut checked = 0;
    for (seed, case, mut plan) in cases() {
        plan.same_subject = false;
        plan.drift = false;
        plan.broken = Break::None;
        for field in &mut plan.fields {
            field.control_shown = true;
        }
        if !plan.fields.iter().any(|f| f.owner_view == View::Lost) {
            continue;
        }
        let answer = evaluate(&observations(&document(&plan, "")));
        let context = format!("seed {seed:#x} case {case}: {plan:?} -> {answer:?}");
        assert_eq!(answer.result, Verdict::Invalid, "{context}");
        let codes: Vec<&str> = answer.reason_codes.iter().map(|c| c.as_str()).collect();
        assert_eq!(codes, [ChangeReason::OwnerViewLost.code()], "{context}");
        checked += 1;
    }
    assert!(checked > 40, "{checked}");
}

#[test]
fn status_codes_never_change_the_result() {
    for (seed, case, plan) in cases() {
        let plain = evaluate(&observations(&document(&plan, "")));
        for status in [200, 204, 301, 403, 404, 500] {
            // A body that spells a status line is bytes like any other.
            let spelled = document(&plan, &format!("\nHTTP/1.1 {status}"));
            let answer = evaluate(&observations(&spelled));
            assert_eq!(answer, plain, "seed {seed:#x} case {case} status {status}");

            // And no saved flow, nor the round, can carry a status at all.
            let mut round = document(&plan, "");
            round["status"] = json!(status);
            assert!(serde_json::from_value::<ChangeObservations>(round).is_err());
            let mut flows = document(&plan, "");
            let at = index(&flows, ChangeFlowId::R1);
            flows["flows"][at]["status"] = json!(status);
            assert!(serde_json::from_value::<ChangeObservations>(flows).is_err());
        }
    }
}
