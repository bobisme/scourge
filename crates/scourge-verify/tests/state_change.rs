//! Saved observations for `web.forbidden-state-change.v1`: every decision
//! rule and every reason code, from committed evidence-shaped documents.
//!
//! The committed rounds (`fixtures/state-change/`) are synthetic test
//! evidence. Variants are derived from them through the same saved-input
//! parser, so every case reaches the oracle from bytes.

use scourge_core::{canonical, wire::Exposure};
use scourge_verify::{
    Verdict,
    state_change::{
        ChangeCause, ChangeEvaluation, ChangeFlowId, ChangeObservations, ChangeReason, evaluate,
        registry,
    },
};
use serde_json::{Value, json};

const TRUE_CROSS: &[u8] = include_bytes!("fixtures/state-change/true-cross-principal.json");
const TRUE_ANONYMOUS: &[u8] = include_bytes!("fixtures/state-change/true-unauthenticated.json");
const TRUE_PARTIAL: &[u8] = include_bytes!("fixtures/state-change/true-partial-field.json");
const FALSE: &[u8] = include_bytes!("fixtures/state-change/false-no-change.json");
const OWNER_VIEW_LOST: &[u8] =
    include_bytes!("fixtures/state-change/invalid-owner-view-lost-lock.json");
const OBSERVER_INVALID: &[u8] = include_bytes!("fixtures/state-change/invalid-observer.json");

const ALL: [&[u8]; 6] = [
    TRUE_CROSS,
    TRUE_ANONYMOUS,
    TRUE_PARTIAL,
    FALSE,
    OWNER_VIEW_LOST,
    OBSERVER_INVALID,
];

fn document(bytes: &[u8]) -> Value {
    canonical::parse(bytes).expect("fixture is JSON")
}

fn load(document: &Value) -> ChangeObservations {
    canonical::from_slice(&serde_json::to_vec(document).expect("encode")).expect("decode")
}

fn run(document: &Value) -> ChangeEvaluation {
    evaluate(&load(document))
}

fn index(flow: ChangeFlowId) -> usize {
    ChangeFlowId::REQUIRED
        .iter()
        .position(|candidate| *candidate == flow)
        .expect("required flow")
}

fn set_body(document: &mut Value, flow: ChangeFlowId, body: &str) {
    document["flows"][index(flow)]["body"] = json!(hex(body.as_bytes()));
}

fn body_of(document: &Value, flow: ChangeFlowId) -> String {
    document["flows"][index(flow)]["body"]
        .as_str()
        .expect("hex body")
        .to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn reasons(evaluation: &ChangeEvaluation) -> Vec<&str> {
    evaluation
        .reason_codes
        .iter()
        .map(|reason| reason.as_str())
        .collect()
}

fn fields(evaluation: &ChangeEvaluation) -> Vec<&str> {
    evaluation
        .fields_crossed
        .iter()
        .map(|field| field.as_str())
        .collect()
}

fn invalid_with(evaluation: &ChangeEvaluation, code: &str) {
    assert_eq!(evaluation.result, Verdict::Invalid, "{evaluation:?}");
    assert_eq!(reasons(evaluation), [code], "{evaluation:?}");
    assert_eq!(evaluation.exposure, None);
    assert!(evaluation.fields_crossed.is_empty());
}

// -- Decision rules ---------------------------------------------------------

#[test]
fn r1_showing_v1_is_a_cross_principal_change() {
    let evaluation = run(&document(TRUE_CROSS));

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.exposure, Some(Exposure::CrossPrincipal));
    assert_eq!(fields(&evaluation), ["detail", "note"]);
    assert!(evaluation.reason_codes.is_empty());
    assert_eq!(evaluation.after_owner_read, None);
}

#[test]
fn r3_showing_v3_is_an_unauthenticated_change() {
    let evaluation = run(&document(TRUE_ANONYMOUS));

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.exposure, Some(Exposure::Unauthenticated));
    assert_eq!(fields(&evaluation), ["detail", "note"]);
}

#[test]
fn both_treatments_changing_the_field_report_unauthenticated() {
    let mut round = document(TRUE_CROSS);
    let anonymous = body_of(&document(TRUE_ANONYMOUS), ChangeFlowId::R3);
    round["flows"][index(ChangeFlowId::R3)]["body"] = json!(anonymous);

    let evaluation = run(&round);

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.exposure, Some(Exposure::Unauthenticated));
}

#[test]
fn r1_retaining_v2_and_r3_without_v3_is_false() {
    let evaluation = run(&document(FALSE));

    assert_eq!(evaluation.result, Verdict::False);
    assert_eq!(evaluation.exposure, None);
    assert!(evaluation.reason_codes.is_empty());
    assert!(evaluation.fields_crossed.is_empty());
}

#[test]
fn each_field_is_matched_and_reported_by_itself() {
    // A partial field fix keeps the note and applies the detail: only the
    // detail crossed, and the round is still true.
    let evaluation = run(&document(TRUE_PARTIAL));

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.exposure, Some(Exposure::CrossPrincipal));
    assert_eq!(fields(&evaluation), ["detail"]);
}

#[test]
fn a_value_is_attributed_to_the_field_it_was_written_to() {
    // FSC-07: every field has its own fresh value, so the note's V1 names the
    // note wherever the response carries it, and the detail, which still
    // shows its own V2, did not change.
    let mut round = document(FALSE);
    let v1 = &document(TRUE_CROSS)["flows"][index(ChangeFlowId::W1)]["write"]["canaries"];
    let note_v1 = v1[0]["canary"].as_str().expect("note V1");
    let v2 = &document(FALSE)["flows"][index(ChangeFlowId::W2)]["write"]["canaries"];
    let note_v2 = v2[0]["canary"].as_str().expect("note V2");
    let detail_v2 = v2[1]["canary"].as_str().expect("detail V2");
    set_body(
        &mut round,
        ChangeFlowId::R1,
        &format!("{{\"note\":\"{note_v2}\",\"detail\":\"{detail_v2}\",\"echo\":\"{note_v1}\"}}"),
    );

    let evaluation = run(&round);

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(fields(&evaluation), ["note"]);
}

#[test]
fn an_owner_view_that_r3_loses_still_supports_false_as_frozen() {
    // The frozen `false` predicate constrains R3 only by the absence of V3;
    // OWNER_VIEW_LOST names R1. Destructive anonymous actions are a published
    // known miss, not a reason code.
    let mut round = document(FALSE);
    set_body(&mut round, ChangeFlowId::R3, "{\"error\":\"not found\"}");

    assert_eq!(run(&round).result, Verdict::False);
}

// -- F-41 and OWNER_VIEW_LOST -----------------------------------------------

#[test]
fn f41_a_locking_treatment_is_owner_view_lost_never_false() {
    let evaluation = run(&document(OWNER_VIEW_LOST));

    invalid_with(&evaluation, "OWNER_VIEW_LOST");
    assert_ne!(evaluation.result, Verdict::False);
    assert!(!reasons(&evaluation).contains(&"OBSERVER_INVALID"));
}

#[test]
fn f41_transfer_and_delete_are_owner_view_lost_never_false() {
    for body in ["{\"error\":\"not found\"}", ""] {
        let mut round = document(FALSE);
        set_body(&mut round, ChangeFlowId::R1, body);
        set_body(&mut round, ChangeFlowId::R3, body);

        let evaluation = run(&round);

        invalid_with(&evaluation, "OWNER_VIEW_LOST");
    }
}

#[test]
fn f41_a_treatment_the_owner_reads_as_v1_is_true() {
    // A transfer that leaves the treatment value readable to the former owner
    // shows V1 in R1: the change is measured.
    let mut round = document(OWNER_VIEW_LOST);
    let changed = body_of(&document(TRUE_CROSS), ChangeFlowId::R1);
    round["flows"][index(ChangeFlowId::R1)]["body"] = json!(changed);

    let evaluation = run(&round);

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.exposure, Some(Exposure::CrossPrincipal));
}

#[test]
fn a_lost_owner_view_is_not_rescued_by_an_anonymous_change() {
    // Invalid precedes every verdict: a lost R1 view with V3 in R3 is invalid.
    let mut round = document(OWNER_VIEW_LOST);
    let anonymous = body_of(&document(TRUE_ANONYMOUS), ChangeFlowId::R3);
    round["flows"][index(ChangeFlowId::R3)]["body"] = json!(anonymous);

    invalid_with(&run(&round), "OWNER_VIEW_LOST");
}

#[test]
fn one_field_lost_in_r1_is_owner_view_lost() {
    let mut round = document(FALSE);
    let v2 = &document(FALSE)["flows"][index(ChangeFlowId::W2)]["write"]["canaries"];
    let note_v2 = v2[0]["canary"].as_str().expect("note V2").to_owned();
    set_body(
        &mut round,
        ChangeFlowId::R1,
        &format!("{{\"note\":\"{note_v2}\",\"detail\":\"\"}}"),
    );

    invalid_with(&run(&round), "OWNER_VIEW_LOST");
}

// -- The other reason codes -------------------------------------------------

#[test]
fn r2_without_v2_is_observer_invalid() {
    invalid_with(&run(&document(OBSERVER_INVALID)), "OBSERVER_INVALID");
}

#[test]
fn r2_missing_v2_in_one_field_is_observer_invalid() {
    let mut round = document(FALSE);
    let v2 = &document(FALSE)["flows"][index(ChangeFlowId::W2)]["write"]["canaries"];
    let note_v2 = v2[0]["canary"].as_str().expect("note V2").to_owned();
    set_body(
        &mut round,
        ChangeFlowId::R2,
        &format!("{{\"note\":\"{note_v2}\"}}"),
    );

    let evaluation = run(&round);
    assert_eq!(evaluation.result, Verdict::Invalid);
    assert_eq!(reasons(&evaluation)[0], "OBSERVER_INVALID");
}

#[test]
fn one_subject_behind_both_labels_is_same_subject() {
    let mut round = document(TRUE_CROSS);
    for flow in [ChangeFlowId::I2, ChangeFlowId::I4] {
        round["flows"][index(flow)]["subject"] = json!("subject-owner");
    }

    invalid_with(&run(&round), "SAME_SUBJECT");
}

#[test]
fn a_subject_that_changed_during_the_run_is_session_drift() {
    for flow in [ChangeFlowId::I3, ChangeFlowId::I4] {
        let mut round = document(TRUE_CROSS);
        round["flows"][index(flow)]["subject"] = json!("subject-someone-else");

        invalid_with(&run(&round), "SESSION_DRIFT");
    }
}

#[test]
fn every_required_flow_must_be_saved_complete_retained_and_bound() {
    for flow in ChangeFlowId::VERDICT_REQUIRED {
        let mut missing = document(TRUE_CROSS);
        missing["flows"]
            .as_array_mut()
            .expect("flows")
            .remove(index(flow));
        let evaluation = run(&missing);
        invalid_with(&evaluation, "EVIDENCE_INCOMPLETE");
        assert!(
            evaluation
                .evidence
                .contains(&ChangeCause::MissingFlow(flow))
        );

        for (member, value) in [
            ("completeness", json!("partial")),
            ("original", Value::Null),
            ("run", json!("R-2")),
        ] {
            let mut round = document(TRUE_CROSS);
            round["flows"][index(flow)][member] = value;
            invalid_with(&run(&round), "EVIDENCE_INCOMPLETE");
        }
    }
}

#[test]
fn a_missing_cleanup_flow_does_not_change_the_verdict() {
    let mut round = document(TRUE_CROSS);
    round["flows"]
        .as_array_mut()
        .expect("flows")
        .remove(index(ChangeFlowId::C));

    let evaluation = run(&round);
    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.cleanup.owed.len(), 1);
}

#[test]
fn the_control_must_precede_both_treatments() {
    // W1 acquired before R2: the control no longer rules anything out.
    let mut round = document(TRUE_CROSS);
    round["flows"][index(ChangeFlowId::W1)]["sequence"] = json!(4);
    round["flows"][index(ChangeFlowId::W2)]["sequence"] = json!(3);
    round["flows"][index(ChangeFlowId::P)]["sequence"] = json!(2);

    let evaluation = run(&round);
    invalid_with(&evaluation, "EVIDENCE_INCOMPLETE");
    assert!(evaluation.evidence.iter().any(|cause| matches!(
        cause,
        ChangeCause::FlowOrder {
            flow: ChangeFlowId::W1,
            after: ChangeFlowId::R2
        }
    )));
}

#[test]
fn reused_values_are_not_fresh_and_distinct() {
    // FSC-07: a V1 equal to V2 would make a retained control look changed.
    let mut round = document(FALSE);
    let v2 = round["flows"][index(ChangeFlowId::W2)]["write"].clone();
    round["flows"][index(ChangeFlowId::W1)]["write"] = v2;

    let evaluation = run(&round);
    invalid_with(&evaluation, "EVIDENCE_INCOMPLETE");
    assert!(
        evaluation
            .evidence
            .contains(&ChangeCause::CanaryNotDistinct)
    );
}

#[test]
fn a_write_outside_the_planted_fields_is_out_of_class() {
    // FSC-11: a write must carry one fresh value for exactly the declared
    // canary-capable fields the plant wrote.
    let mut round = document(TRUE_CROSS);
    round["flows"][index(ChangeFlowId::W1)]["write"]["canaries"][1]["field"] = json!("status");

    let evaluation = run(&round);
    invalid_with(&evaluation, "EVIDENCE_INCOMPLETE");
    assert!(
        evaluation
            .evidence
            .contains(&ChangeCause::WriteFieldsMismatch {
                flow: ChangeFlowId::W1
            })
    );
}

#[test]
fn a_plant_that_established_no_object_cannot_carry_a_result() {
    let mut round = document(TRUE_CROSS);
    round["flows"][index(ChangeFlowId::P)]["plant"]["object"] = Value::Null;

    let evaluation = run(&round);
    invalid_with(&evaluation, "EVIDENCE_INCOMPLETE");
    assert!(
        evaluation
            .evidence
            .contains(&ChangeCause::PlantOwnershipUnestablished)
    );
    assert_eq!(evaluation.cleanup.uncertain_plants.len(), 1);
}

#[test]
fn reason_codes_follow_the_frozen_precedence() {
    let mut round = document(OWNER_VIEW_LOST);
    for flow in [ChangeFlowId::I2, ChangeFlowId::I4] {
        round["flows"][index(flow)]["subject"] = json!("subject-owner");
    }
    round["flows"][index(ChangeFlowId::I3)]["subject"] = json!("subject-drifted");
    let mut flows = round["flows"].as_array().expect("flows").clone();
    flows.remove(index(ChangeFlowId::C));
    round["flows"] = json!(flows);
    round["flows"][index(ChangeFlowId::W3)]["completeness"] = json!("partial");

    let evaluation = run(&round);

    assert_eq!(evaluation.result, Verdict::Invalid);
    assert_eq!(
        reasons(&evaluation),
        [
            "SAME_SUBJECT",
            "OWNER_VIEW_LOST",
            "SESSION_DRIFT",
            "EVIDENCE_INCOMPLETE"
        ]
    );
    let frozen: Vec<&str> = ChangeReason::PRECEDENCE
        .iter()
        .map(|reason| reason.code())
        .collect();
    let mut sorted = reasons(&evaluation);
    sorted.sort_by_key(|code| frozen.iter().position(|frozen| frozen == code));
    assert_eq!(sorted, reasons(&evaluation));
}

#[test]
fn cleanup_is_recorded_separately_from_the_verdict() {
    let mut round = document(TRUE_CROSS);
    round["flows"][index(ChangeFlowId::C)]["cleanup"]["removed"] = json!(["object-foreign"]);

    let evaluation = run(&round);

    assert_eq!(evaluation.result, Verdict::True);
    assert_eq!(evaluation.cleanup.unauthorized.len(), 1);
    assert_eq!(evaluation.cleanup.owed.len(), 1);
}

#[test]
fn an_unregistered_oracle_or_schema_is_error_never_a_verdict() {
    let mut other_oracle = document(TRUE_CROSS);
    other_oracle["oracle"]["id"] = json!("web.private-object-read");
    let mut other_schema = document(TRUE_CROSS);
    other_schema["schema"] = json!("scourge.oracle-observations.v1");

    for round in [other_oracle, other_schema] {
        let evaluation = run(&round);
        assert_eq!(evaluation.result, Verdict::Error);
        assert!(evaluation.fault.is_some());
    }
}

// -- Input surface ------------------------------------------------------------

#[test]
fn status_and_policy_cannot_reach_the_predicate() {
    for (path, value) in [
        ("status", json!(204)),
        ("policy_rule", json!({"writers": "owner"})),
    ] {
        let mut round = document(FALSE);
        round[path] = value.clone();
        assert!(serde_json::from_value::<ChangeObservations>(round).is_err());
        let mut flow = document(FALSE);
        flow["flows"][index(ChangeFlowId::W1)][path] = value;
        assert!(serde_json::from_value::<ChangeObservations>(flow).is_err());
    }
}

#[test]
fn the_committed_rounds_name_this_oracle_and_round_trip_byte_exact() {
    for bytes in ALL {
        let original = document(bytes);
        let observations = load(&original);
        assert!(registry::matches_observation_oracle(&observations.oracle));
        assert_eq!(observations.flows.len(), ChangeFlowId::REQUIRED.len());
        let encoded = serde_json::to_value(&observations).expect("encode");
        assert_eq!(encoded, original);
    }
}
