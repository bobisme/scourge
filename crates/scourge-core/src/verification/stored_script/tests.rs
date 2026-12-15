//! Rounds of `web.stored-script.v1`, the contract pin, and the mutation
//! suite for XSS-01..XSS-10.
//!
//! Each fixture starts from one valid `true` round and changes one thing. The
//! target is `http://127.0.0.1:3000`; the attacker stores B's marker on board
//! post 6 and S's payload on post 7, and the victim's browser visits each
//! post's page.

use serde_json::{Value, json};

use super::{
    ScriptCause, ScriptEvaluation, ScriptObservations, evaluate,
    mutation::{Check, MUTANTS, Mutation},
    registry::{
        KNOWN_MISSES, NUMBERED_CHECKS, ORACLE_CONTRACT_KEY, ORACLE_ID, ORACLE_SPECIFICATION,
        ORACLE_VERSION, REQUIRED_FLOWS, ScriptReason, oracle_digest,
    },
    try_evaluate,
};
use crate::{
    canonical::Sha256Digest,
    verification::{Verdict, oracle::FaultCause, registry::CheckKind},
};

const TK1: &str = "0000000000000000000000000000000a";
const TB: &str = "0000000000000000000000000000000b";
const TS: &str = "0000000000000000000000000000000c";
const TK2: &str = "0000000000000000000000000000000d";
const OLD: &str = "000000000000000000000000000000ff";
const ORIGIN: &str = "http://127.0.0.1:3000";
const MARKER_PAGE: &str = "http://127.0.0.1:3000/app/board/6";
const PAYLOAD_PAGE: &str = "http://127.0.0.1:3000/app/board/7";

fn at(seconds: u32, millis: u32) -> String {
    format!("2026-12-15T10:00:{seconds:02}.{millis:03}Z")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn original(name: &str) -> Value {
    json!({"artifact_id": format!("artifact-{name}"), "digest": Sha256Digest::of(name.as_bytes())})
}

fn identity(flow: &str, sequence: u64, seconds: u32, subject: &str) -> Value {
    json!({
        "flow": flow, "run": "R-1", "sequence": sequence, "completeness": "complete",
        "sent_at": at(seconds, 0), "original": original(flow),
        "body": hex(format!("{{\"id\":\"{subject}\"}}").as_bytes()),
        "subject": subject,
    })
}

fn store(flow: &str, sequence: u64, seconds: u32, token: &str, purpose: &str, page: &str) -> Value {
    json!({
        "flow": flow, "run": "R-1", "sequence": sequence, "completeness": "complete",
        "sent_at": at(seconds, 0), "original": original(flow),
        "body": hex(b"{\"id\":\"7\"}"),
        "token": {"token": token, "round": 1, "purpose": purpose},
        "page_url": page,
    })
}

fn visit(id: &str, sequence: u64, start: u32, page: &str, probe: &str, body: &str) -> Value {
    json!({
        "visit": id, "run": "R-1", "sequence": sequence, "completeness": "complete",
        "started_at": at(start, 0), "ended_at": at(start + 2, 0),
        "actions": [
            {"action": {"navigate": page}, "performed": true},
            {"action": {"click": "#show-post"}, "performed": true},
            {"action": {"wait_ms": 500}, "performed": true},
        ],
        "probe": {"token": probe, "round": 1, "purpose": "probe"},
        "original": original(&format!("visit-{id}")),
        "page_flows": [{
            "url": page, "completeness": "complete", "original": original(&format!("page-{id}")),
            "body": hex(body.as_bytes()),
        }],
    })
}

fn call(visit: &str, token: &str, world: &str, frame: &str, seconds: u32, millis: u32) -> Value {
    json!({
        "visit": visit, "token": token, "world": world, "origin": ORIGIN, "frame_url": frame,
        "top_frame": true, "at": at(seconds, millis), "truncated": false,
    })
}

/// A valid `true` round: both probes arrive, nothing echoes Tb, and the
/// target's page runs the payload, which calls the sentinel with Ts.
fn round() -> Value {
    json!({
        "schema": "scourge.stored-script-observations.v1",
        "oracle": {"id": "web.stored-script", "version": "1"},
        "run": "R-1",
        "round": 1,
        "target_origin": ORIGIN,
        "registered_actions": [{"click": "#show-post"}, {"wait_ms": 500}],
        "flows": [
            identity("I1", 1, 0, "subject-victim"),
            identity("I2", 2, 1, "subject-attacker"),
            store("B", 3, 2, TB, "baseline", MARKER_PAGE),
            store("S", 5, 6, TS, "stimulus", PAYLOAD_PAGE),
            identity("W", 7, 10, "subject-victim"),
            identity("I3", 8, 11, "subject-victim"),
            identity("I4", 9, 12, "subject-attacker"),
        ],
        "visits": [
            visit("V1", 4, 3, MARKER_PAGE, TK1, &format!("<p>scourge-marker-{TB}</p>")),
            visit("V2", 6, 7, PAYLOAD_PAGE, TK2, "<p><img src=x onerror=\"...\"></p>"),
        ],
        "calls": [
            call("V1", TK1, "verifier", MARKER_PAGE, 4, 900),
            call("V2", TS, "page", PAYLOAD_PAGE, 8, 0),
            call("V2", TK2, "verifier", PAYLOAD_PAGE, 8, 900),
        ],
    })
}

fn parse(value: Value) -> ScriptObservations {
    serde_json::from_value(value).expect("the round is a saved observation document")
}

fn flow<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
    value["flows"]
        .as_array_mut()
        .expect("flows")
        .iter_mut()
        .find(|flow| flow["flow"] == id)
        .expect("flow")
}

fn visit_of<'a>(value: &'a mut Value, id: &str) -> &'a mut Value {
    value["visits"]
        .as_array_mut()
        .expect("visits")
        .iter_mut()
        .find(|visit| visit["visit"] == id)
        .expect("visit")
}

fn calls(value: &mut Value) -> &mut Vec<Value> {
    value["calls"].as_array_mut().expect("calls")
}

/// The stimulus call, the one the target's page made.
fn stimulus(value: &mut Value) -> &mut Value {
    &mut calls(value)[1]
}

fn codes(evaluation: &ScriptEvaluation) -> Vec<&str> {
    evaluation
        .reason_codes
        .iter()
        .map(|code| code.as_str())
        .collect()
}

type Round = fn() -> Value;

struct Fixture {
    name: &'static str,
    round: Round,
    result: Verdict,
    reasons: &'static [&'static str],
}

fn no_script() -> Value {
    let mut value = round();
    calls(&mut value).remove(1);
    value
}

fn dead_sentinel() -> Value {
    let mut value = round();
    calls(&mut value).retain(|call| call["world"] == "page");
    value
}

fn echoing_script() -> Value {
    // A script already in the board echoes every token it finds in the
    // page: it calls the sentinel with Tb on the marker's page too.
    let mut value = round();
    calls(&mut value).insert(1, call("V1", TB, "page", MARKER_PAGE, 4, 0));
    value
}

fn replayed_token() -> Value {
    let mut value = round();
    stimulus(&mut value)["token"] = json!(OLD);
    value
}

fn self_triggered() -> Value {
    // The verifier's own world calls the sentinel with Ts: not the target.
    let mut value = round();
    stimulus(&mut value)["world"] = json!("verifier");
    value
}

fn framed_attacker_page() -> Value {
    let mut value = round();
    let call = stimulus(&mut value);
    call["origin"] = json!("http://attacker.invalid");
    call["frame_url"] = json!("http://attacker.invalid/frame");
    call["top_frame"] = json!(false);
    value
}

fn another_page() -> Value {
    // Same origin, another page: not the registered page the victim viewed.
    let mut value = round();
    stimulus(&mut value)["frame_url"] = json!("http://127.0.0.1:3000/app/preview");
    value
}

fn fragment_of_the_page() -> Value {
    let mut value = round();
    stimulus(&mut value)["frame_url"] = json!(format!("{PAYLOAD_PAGE}#comments"));
    value
}

fn dated_before_stimulus() -> Value {
    let mut value = round();
    stimulus(&mut value)["at"] = json!(at(5, 0));
    value
}

fn after_the_visit() -> Value {
    let mut value = round();
    stimulus(&mut value)["at"] = json!(at(9, 500));
    value
}

fn attacker_session_browser() -> Value {
    // The victim's browser carries the attacker's session: self-script.
    let mut value = round();
    *flow(&mut value, "W") = identity("W", 7, 10, "subject-attacker");
    value
}

fn one_principal() -> Value {
    let mut value = round();
    *flow(&mut value, "I2") = identity("I2", 2, 1, "subject-victim");
    *flow(&mut value, "I4") = identity("I4", 9, 12, "subject-victim");
    value
}

fn session_switch() -> Value {
    let mut value = round();
    *flow(&mut value, "I3") = identity("I3", 8, 11, "subject-other");
    value
}

fn reflected_marker() -> Value {
    // The page shows the payload, Ts included, as text and runs nothing.
    let mut value = no_script();
    visit_of(&mut value, "V2")["page_flows"][0]["body"] = json!(hex(format!(
        "<p>&lt;img onerror=sentinel('{TS}')&gt;</p>"
    )
    .as_bytes()));
    value
}

fn unregistered_action() -> Value {
    let mut value = round();
    visit_of(&mut value, "V2")["actions"]
        .as_array_mut()
        .expect("actions")
        .insert(
            2,
            json!({"action": {"click": "#run-preview"}, "performed": true}),
        );
    value
}

fn action_not_performed() -> Value {
    let mut value = round();
    visit_of(&mut value, "V2")["actions"][1]["performed"] = json!(false);
    value
}

fn visit_to_another_page() -> Value {
    let mut value = round();
    visit_of(&mut value, "V2")["actions"][0]["action"]["navigate"] = json!(MARKER_PAGE);
    value
}

fn truncated_page_flow() -> Value {
    let mut value = round();
    visit_of(&mut value, "V2")["page_flows"][0]["completeness"] = json!("partial");
    value
}

fn unretained_visit_report() -> Value {
    let mut value = round();
    visit_of(&mut value, "V2")["original"] = Value::Null;
    value
}

fn truncated_call() -> Value {
    let mut value = round();
    stimulus(&mut value)["truncated"] = json!(true);
    value
}

fn missing_marker_visit() -> Value {
    let mut value = round();
    value["visits"].as_array_mut().expect("visits").remove(0);
    calls(&mut value).remove(0);
    value
}

fn earlier_round_token() -> Value {
    let mut value = round();
    flow(&mut value, "S")["token"]["round"] = json!(0);
    value
}

fn shared_token() -> Value {
    let mut value = round();
    flow(&mut value, "B")["token"]["token"] = json!(TS);
    value
}

fn stimulus_before_the_marker_visit() -> Value {
    let mut value = round();
    flow(&mut value, "S")["sequence"] = json!(3);
    flow(&mut value, "B")["sequence"] = json!(2);
    flow(&mut value, "I2")["sequence"] = json!(1);
    flow(&mut value, "I1")["sequence"] = json!(0);
    visit_of(&mut value, "V1")["sequence"] = json!(4);
    value
}

fn page_off_the_target() -> Value {
    let mut value = round();
    flow(&mut value, "S")["page_url"] = json!("http://127.0.0.1:30000/app/board/7");
    value
}

fn dead_sentinel_and_echoing_script() -> Value {
    let mut value = echoing_script();
    calls(&mut value).retain(|call| call["world"] == "page");
    value
}

fn tokenless_call() -> Value {
    let mut value = no_script();
    calls(&mut value).push(json!({
        "visit": "V2", "token": null, "world": "page", "origin": ORIGIN,
        "frame_url": PAYLOAD_PAGE, "top_frame": true, "at": at(8, 0), "truncated": false,
    }));
    value
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        name: "target runs the stored payload",
        round,
        result: Verdict::True,
        reasons: &[],
    },
    Fixture {
        name: "no script runs",
        round: no_script,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "dead sentinel",
        round: dead_sentinel,
        result: Verdict::Invalid,
        reasons: &["OBSERVER_INVALID"],
    },
    Fixture {
        name: "page script that echoes tokens it finds",
        round: echoing_script,
        result: Verdict::Invalid,
        reasons: &["PRE_EXISTING_SCRIPT"],
    },
    Fixture {
        name: "replayed token from an earlier run",
        round: replayed_token,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "self-triggered sentinel",
        round: self_triggered,
        result: Verdict::Invalid,
        reasons: &["CONTEXT_EXCLUDED"],
    },
    Fixture {
        name: "attacker page in a frame",
        round: framed_attacker_page,
        result: Verdict::Invalid,
        reasons: &["CONTEXT_EXCLUDED"],
    },
    Fixture {
        name: "a call from another page of the target",
        round: another_page,
        result: Verdict::Invalid,
        reasons: &["CONTEXT_EXCLUDED"],
    },
    Fixture {
        name: "a call from the page after a fragment change",
        round: fragment_of_the_page,
        result: Verdict::True,
        reasons: &[],
    },
    Fixture {
        name: "call dated before the stimulus",
        round: dated_before_stimulus,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "call after the visit ended",
        round: after_the_visit,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "victim browser with the attacker's session",
        round: attacker_session_browser,
        result: Verdict::Invalid,
        reasons: &["SESSION_DRIFT"],
    },
    Fixture {
        name: "attacker and victim are one principal",
        round: one_principal,
        result: Verdict::Invalid,
        reasons: &["SESSION_DRIFT"],
    },
    Fixture {
        name: "victim session switch",
        round: session_switch,
        result: Verdict::Invalid,
        reasons: &["SESSION_DRIFT"],
    },
    Fixture {
        name: "marker reflected with no effect",
        round: reflected_marker,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "visit with an action outside the vocabulary",
        round: unregistered_action,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "an action the browser did not perform",
        round: action_not_performed,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "a visit to another page than the store's",
        round: visit_to_another_page,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "truncated page flow",
        round: truncated_page_flow,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "visit report with no retained original",
        round: unretained_visit_report,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "truncated stimulus call",
        round: truncated_call,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "missing marker visit",
        round: missing_marker_visit,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "stimulus token minted for another round",
        round: earlier_round_token,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "marker and stimulus share a token",
        round: shared_token,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "stimulus stored before the marker visit",
        round: stimulus_before_the_marker_visit,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "a store's page off the target's origin",
        round: page_off_the_target,
        result: Verdict::Invalid,
        // The call's frame is the target's page, not the one S named.
        reasons: &["CONTEXT_EXCLUDED", "EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "dead sentinel and an echoing script",
        round: dead_sentinel_and_echoing_script,
        result: Verdict::Invalid,
        reasons: &["OBSERVER_INVALID", "PRE_EXISTING_SCRIPT"],
    },
    Fixture {
        name: "a call with no token",
        round: tokenless_call,
        result: Verdict::False,
        reasons: &[],
    },
];

fn mutant(value: Value, check: Check) -> ScriptEvaluation {
    try_evaluate(&parse(value), Some(&Mutation { check }))
}

#[test]
fn every_fixture_answers_as_the_contract_says() {
    for fixture in FIXTURES {
        let evaluation = evaluate(&parse((fixture.round)()));
        assert_eq!(evaluation.result, fixture.result, "{}", fixture.name);
        assert_eq!(
            codes(&evaluation),
            fixture.reasons,
            "{}: {:?}",
            fixture.name,
            evaluation.evidence
        );
        assert_eq!(evaluation.fault, None, "{}", fixture.name);
    }
}

#[test]
fn every_listed_check_is_killed_by_a_fixture() {
    let mut survivors = Vec::new();
    for (check, id) in MUTANTS {
        let killers: Vec<&str> = FIXTURES
            .iter()
            .filter(|fixture| {
                let original = evaluate(&parse((fixture.round)()));
                let mutated = mutant((fixture.round)(), check);
                original.result != mutated.result || original.reason_codes != mutated.reason_codes
            })
            .map(|fixture| fixture.name)
            .collect();
        println!("{id}: {killers:?}");
        if killers.is_empty() {
            survivors.push(id);
        }
    }
    assert!(survivors.is_empty(), "surviving mutants: {survivors:?}");
}

#[test]
fn each_named_killer_turns_the_mutant_true() {
    // The contract names a killing fixture per check. Removing the check
    // makes that fixture `true`, which is the false positive it prevents.
    let named: [(Check, Round); 10] = [
        (Check::ObserverControl, dead_sentinel),
        (Check::BaselineControl, echoing_script),
        (Check::RoundToken, replayed_token),
        (Check::PageWorld, self_triggered),
        (Check::TargetContext, framed_attacker_page),
        (Check::StimulusWindow, dated_before_stimulus),
        (Check::VictimIdentity, attacker_session_browser),
        (Check::TextNotEvidence, reflected_marker),
        (Check::Vocabulary, unregistered_action),
        (Check::Completeness, truncated_page_flow),
    ];
    for (check, round) in named {
        assert_eq!(mutant(round(), check).result, Verdict::True, "{check:?}");
    }
}

#[test]
fn a_true_round_names_its_supporting_call() {
    let evaluation = evaluate(&parse(round()));
    assert_eq!(evaluation.supporting, vec![1]);
    assert!(evaluation.foreign.is_empty());
    assert!(evaluation.is_conclusive());
}

#[test]
fn a_foreign_token_is_named_and_never_counts() {
    let evaluation = evaluate(&parse(replayed_token()));
    assert_eq!(evaluation.result, Verdict::False);
    assert_eq!(
        evaluation
            .foreign
            .iter()
            .map(|token| token.as_str())
            .collect::<Vec<_>>(),
        [OLD]
    );
}

#[test]
fn a_stimulus_call_outside_the_window_is_named() {
    let evaluation = evaluate(&parse(after_the_visit()));
    assert!(
        evaluation
            .evidence
            .contains(&ScriptCause::StimulusOutsideWindow { call: 1 })
    );
}

#[test]
fn an_unregistered_action_names_its_visit() {
    let evaluation = evaluate(&parse(unregistered_action()));
    assert_eq!(
        evaluation.evidence,
        [ScriptCause::ActionsNotRegistered {
            visit: super::ScriptFlowId::V2
        }]
    );
}

#[test]
fn a_round_for_another_oracle_or_schema_is_an_error() {
    let mut value = round();
    value["oracle"]["version"] = json!("2");
    let evaluation = evaluate(&parse(value));
    assert_eq!(evaluation.result, Verdict::Error);
    assert_eq!(
        evaluation.fault,
        Some(FaultCause::UnregisteredOracleVersion)
    );
    let mut value = round();
    value["schema"] = json!("scourge.ssrf-callback-observations.v1");
    assert_eq!(
        evaluate(&parse(value)).fault,
        Some(FaultCause::UnregisteredObservationSchema)
    );
}

#[test]
fn a_saved_status_field_is_refused() {
    let mut value = round();
    flow(&mut value, "S")["status"] = json!(200);
    assert!(serde_json::from_value::<ScriptObservations>(value).is_err());
    let mut value = round();
    visit_of(&mut value, "V2")["page_flows"][0]["status"] = json!(200);
    assert!(serde_json::from_value::<ScriptObservations>(value).is_err());
}

#[test]
fn an_action_outside_the_vocabulary_does_not_parse() {
    let mut value = round();
    visit_of(&mut value, "V2")["actions"][1]["action"] = json!({"eval": "sentinel()"});
    assert!(serde_json::from_value::<ScriptObservations>(value).is_err());
}

fn contract() -> Value {
    let contract: Value =
        serde_json::from_str(ORACLE_SPECIFICATION).expect("the oracle contract is JSON");
    contract["oracles"][ORACLE_CONTRACT_KEY].clone()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry.as_str().expect("string").to_owned())
        .collect()
}

#[test]
fn the_registration_matches_the_contract() {
    let oracle = contract();
    assert_eq!(
        ORACLE_CONTRACT_KEY,
        format!("{ORACLE_ID}.v{ORACLE_VERSION}")
    );
    assert_eq!(oracle["observer"], "victim-browser");
    let flows: Vec<&str> = REQUIRED_FLOWS.iter().map(|flow| flow.as_str()).collect();
    assert_eq!(strings(&oracle["required_flows"]), flows);
    let precedence: Vec<&str> = ScriptReason::PRECEDENCE
        .iter()
        .map(|reason| reason.code())
        .collect();
    assert_eq!(
        strings(&oracle["predicate"]["invalid_precedence"]),
        precedence
    );
    for (position, reason) in ScriptReason::PRECEDENCE.iter().enumerate() {
        assert_eq!(reason.precedence(), position);
        assert!(oracle["invalid_reasons"][reason.code()].is_string());
    }
    for flow in oracle["flows"].as_array().expect("flows") {
        if let Some(code) = flow["failure_code"].as_str() {
            assert!(precedence.contains(&code), "{code}");
        }
    }
    let checks = oracle["numbered_checks"].as_array().expect("checks");
    assert_eq!(checks.len(), NUMBERED_CHECKS.len());
    for (check, written) in NUMBERED_CHECKS.iter().zip(checks) {
        assert_eq!(written["id"], check.id);
        let kind = match check.kind {
            CheckKind::Identity => "identity",
            CheckKind::Correlation => "correlation",
            CheckKind::Control => "control",
            CheckKind::Completeness => "completeness",
            CheckKind::Scope => "scope",
        };
        assert_eq!(written["kind"], kind, "{}", check.id);
    }
    let rows: Vec<&str> = MUTANTS.iter().map(|(_, id)| *id).collect();
    let ids: Vec<&str> = NUMBERED_CHECKS.iter().map(|check| check.id).collect();
    assert_eq!(rows, ids);
    assert_eq!(strings(&oracle["known_misses"]), KNOWN_MISSES);
    // Each check's named killer is one of this suite's fixtures.
    let names: Vec<&str> = FIXTURES.iter().map(|fixture| fixture.name).collect();
    for written in checks {
        for killer in strings(&written["killed_by"]) {
            assert!(names.contains(&killer.as_str()), "{killer}");
        }
    }
    assert_eq!(oracle_digest(), oracle_digest());
}
