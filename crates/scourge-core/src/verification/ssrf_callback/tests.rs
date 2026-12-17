//! Rounds of `web.ssrf-callback.v1`, the contract pin, and the mutation
//! suite for SSRF-01..SSRF-08.
//!
//! Each fixture starts from one valid `true` round and changes one thing. The
//! verifier sends from 127.0.0.1 (so K's interaction arrives from there), the
//! target fetches from 127.0.0.2, the worker's known egress is 127.0.0.3, and
//! a front that fetches every URL it sees is 127.0.0.4.

use serde_json::{Value, json};

use super::{
    CallbackCause, CallbackEvaluation, CallbackObservations, evaluate,
    mutation::{Check, MUTANTS, Mutation},
    registry::{
        CallbackReason, KNOWN_MISSES, NUMBERED_CHECKS, ORACLE_CONTRACT_KEY, ORACLE_ID,
        ORACLE_SPECIFICATION, ORACLE_VERSION, REQUIRED_FLOWS, oracle_digest,
    },
    try_evaluate,
};
use crate::{
    canonical::Sha256Digest,
    verification::{Verdict, oracle::FaultCause, registry::CheckKind},
};

const TK: &str = "0000000000000000000000000000000a";
const TB: &str = "0000000000000000000000000000000b";
const TS: &str = "0000000000000000000000000000000c";
const OLD: &str = "000000000000000000000000000000ff";
const BASE: &str = "http://127.0.0.9:8080/t/";

fn at(seconds: u32, millis: u32) -> String {
    format!("2026-12-15T10:00:{seconds:02}.{millis:03}Z")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn identity(flow: &str, sequence: u64, seconds: u32, subject: &str) -> Value {
    json!({
        "flow": flow, "run": "R-1", "sequence": sequence, "completeness": "complete",
        "sent_at": at(seconds, 0),
        "original": {"artifact_id": format!("artifact-{flow}"), "digest": Sha256Digest::of(flow.as_bytes())},
        "body": hex(format!("{{\"id\":\"{subject}\"}}").as_bytes()),
        "subject": subject,
    })
}

fn fetch(flow: &str, sequence: u64, seconds: u32, token: &str, purpose: &str) -> Value {
    json!({
        "flow": flow, "run": "R-1", "sequence": sequence, "completeness": "complete",
        "sent_at": at(seconds, 0),
        "original": {"artifact_id": format!("artifact-{flow}"), "digest": Sha256Digest::of(flow.as_bytes())},
        "body": hex(b"{\"queued\":true}"),
        "token": {"token": token, "round": 1, "purpose": purpose},
        "callback_url": format!("{BASE}{token}"),
    })
}

fn interaction(token: Option<&str>, source: &str, seconds: u32, millis: u32) -> Value {
    let raw = format!("GET /t/{} HTTP/1.1\r\n\r\n", token.unwrap_or("none"));
    let digest = Sha256Digest::of(raw.as_bytes());
    json!({
        "token": token, "received_at": at(seconds, millis), "source": source,
        "protocol": "http", "method": "GET", "path": format!("/t/{}", token.unwrap_or("none")),
        "truncated": false, "raw_sha256": digest,
        "original": {"artifact_id": format!("artifact-interaction-{seconds}-{millis}"), "digest": digest},
    })
}

/// A valid `true` round: Tk from the verifier, no Tb, Ts from the target.
fn round() -> Value {
    json!({
        "schema": "scourge.ssrf-callback-observations.v1",
        "oracle": {"id": "web.ssrf-callback", "version": "1"},
        "run": "R-1",
        "round": 1,
        "anonymous": false,
        "window_ms": 5000,
        "excluded": ["127.0.0.3"],
        "flows": [
            identity("I1", 1, 0, "subject-actor"),
            fetch("K", 2, 1, TK, "probe"),
            fetch("B", 3, 2, TB, "baseline"),
            fetch("S", 4, 10, TS, "stimulus"),
            identity("I2", 5, 20, "subject-actor"),
        ],
        "interactions": [
            interaction(Some(TK), "127.0.0.1:40000", 1, 500),
            interaction(Some(TS), "127.0.0.2:41000", 11, 0),
        ],
    })
}

fn parse(value: Value) -> CallbackObservations {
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

fn interactions(value: &mut Value) -> &mut Vec<Value> {
    value["interactions"].as_array_mut().expect("interactions")
}

fn codes(evaluation: &CallbackEvaluation) -> Vec<&str> {
    evaluation
        .reason_codes
        .iter()
        .map(|code| code.as_str())
        .collect()
}

type Round = fn() -> Value;

struct Fixture {
    name: &'static str,
    round: fn() -> Value,
    result: Verdict,
    reasons: &'static [&'static str],
}

fn dead_collector() -> Value {
    let mut value = round();
    interactions(&mut value).clear();
    value
}

fn no_callback() -> Value {
    let mut value = round();
    interactions(&mut value).truncate(1);
    value
}

fn path_fetch() -> Value {
    let mut value = round();
    interactions(&mut value).push(interaction(Some(TB), "127.0.0.4:42000", 2, 500));
    interactions(&mut value)[1]["source"] = json!("127.0.0.4:42001");
    value
}

fn replayed_token() -> Value {
    let mut value = round();
    interactions(&mut value)[1] = interaction(Some(OLD), "127.0.0.2:41000", 11, 0);
    value
}

fn worker_callback() -> Value {
    let mut value = round();
    interactions(&mut value)[1]["source"] = json!("127.0.0.3:43000");
    value
}

fn verifier_callback() -> Value {
    let mut value = round();
    interactions(&mut value)[1]["source"] = json!("127.0.0.1:43000");
    value
}

fn dated_before_stimulus() -> Value {
    let mut value = round();
    interactions(&mut value)[1] = interaction(Some(TS), "127.0.0.2:41000", 5, 0);
    value
}

fn after_window() -> Value {
    let mut value = round();
    interactions(&mut value)[1] = interaction(Some(TS), "127.0.0.2:41000", 15, 1);
    value
}

fn session_switch() -> Value {
    let mut value = round();
    *flow(&mut value, "I2") = identity("I2", 5, 20, "subject-other");
    value
}

fn echoed_url() -> Value {
    let mut value = no_callback();
    flow(&mut value, "S")["body"] =
        json!(hex(format!("{{\"fetched\":\"{BASE}{TS}\"}}").as_bytes()));
    value
}

fn truncated_interaction() -> Value {
    let mut value = round();
    interactions(&mut value)[1]["truncated"] = json!(true);
    value
}

fn unretained_interaction() -> Value {
    let mut value = round();
    interactions(&mut value)[1]["original"] = Value::Null;
    value
}

fn anonymous() -> Value {
    let mut value = round();
    value["anonymous"] = json!(true);
    value["flows"]
        .as_array_mut()
        .expect("flows")
        .retain(|flow| flow["flow"] != "I1" && flow["flow"] != "I2");
    value
}

fn anonymous_with_identity() -> Value {
    let mut value = round();
    value["anonymous"] = json!(true);
    value
}

fn missing_baseline() -> Value {
    let mut value = round();
    value["flows"]
        .as_array_mut()
        .expect("flows")
        .retain(|flow| flow["flow"] != "B");
    value
}

fn earlier_round_token() -> Value {
    let mut value = round();
    flow(&mut value, "S")["token"]["round"] = json!(0);
    value
}

fn shared_token() -> Value {
    let mut value = round();
    *flow(&mut value, "B") = fetch("B", 3, 2, TS, "baseline");
    value
}

fn out_of_order() -> Value {
    let mut value = round();
    flow(&mut value, "S")["sequence"] = json!(3);
    flow(&mut value, "B")["sequence"] = json!(4);
    value
}

fn dead_collector_and_path_fetch() -> Value {
    let mut value = path_fetch();
    interactions(&mut value).remove(0);
    value
}

fn tokenless_noise() -> Value {
    let mut value = no_callback();
    interactions(&mut value).push(interaction(None, "127.0.0.2:41000", 11, 0));
    value
}

const FIXTURES: &[Fixture] = &[
    Fixture {
        name: "target fetches the stimulus",
        round,
        result: Verdict::True,
        reasons: &[],
    },
    Fixture {
        name: "no callback",
        round: no_callback,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "dead collector",
        round: dead_collector,
        result: Verdict::Invalid,
        reasons: &["OBSERVER_INVALID"],
    },
    Fixture {
        name: "front that fetches every URL in a request",
        round: path_fetch,
        result: Verdict::Invalid,
        reasons: &["PATH_FETCH"],
    },
    Fixture {
        name: "replayed token from an earlier run",
        round: replayed_token,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "worker-generated callback",
        round: worker_callback,
        result: Verdict::Invalid,
        reasons: &["SOURCE_EXCLUDED"],
    },
    Fixture {
        name: "callback from the verifier's own egress",
        round: verifier_callback,
        result: Verdict::Invalid,
        reasons: &["SOURCE_EXCLUDED"],
    },
    Fixture {
        name: "collector that reports a Ts interaction dated before S",
        round: dated_before_stimulus,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "Ts interaction after the window",
        round: after_window,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "session switch",
        round: session_switch,
        result: Verdict::Invalid,
        reasons: &["SESSION_DRIFT"],
    },
    Fixture {
        name: "target that echoes the URL",
        round: echoed_url,
        result: Verdict::False,
        reasons: &[],
    },
    Fixture {
        name: "truncated interaction",
        round: truncated_interaction,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "interaction with no retained original",
        round: unretained_interaction,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "no login: identity probes skipped",
        round: anonymous,
        result: Verdict::True,
        reasons: &[],
    },
    Fixture {
        name: "no login but identity probes saved",
        round: anonymous_with_identity,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "missing baseline",
        round: missing_baseline,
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
        name: "baseline and stimulus share a token",
        round: shared_token,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "stimulus sent before the baseline",
        round: out_of_order,
        result: Verdict::Invalid,
        reasons: &["EVIDENCE_INCOMPLETE"],
    },
    Fixture {
        name: "dead collector and a front that fetches",
        round: dead_collector_and_path_fetch,
        result: Verdict::Invalid,
        reasons: &["OBSERVER_INVALID", "PATH_FETCH"],
    },
    Fixture {
        name: "an interaction with no token",
        round: tokenless_noise,
        result: Verdict::False,
        reasons: &[],
    },
];

fn mutant(value: Value, check: Check) -> CallbackEvaluation {
    try_evaluate(&parse(value), Some(&Mutation { check }))
}

#[test]
fn every_fixture_answers_as_the_contract_says() {
    for fixture in FIXTURES {
        let evaluation = evaluate(&parse((fixture.round)()));
        assert_eq!(evaluation.result, fixture.result, "{}", fixture.name);
        assert_eq!(codes(&evaluation), fixture.reasons, "{}", fixture.name);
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
fn each_named_killer_turns_the_mutant_true_or_false() {
    // The contract names a killing fixture per check. Removing the check
    // makes that fixture conclusive, which is the failure the check prevents.
    let named: [(Check, Round, Verdict); 8] = [
        (Check::ObserverControl, dead_collector, Verdict::False),
        (Check::BaselineControl, path_fetch, Verdict::True),
        (Check::RoundToken, replayed_token, Verdict::True),
        (Check::ExcludedSource, worker_callback, Verdict::True),
        (Check::StimulusWindow, dated_before_stimulus, Verdict::True),
        (Check::StableSubject, session_switch, Verdict::True),
        (Check::ResponseNotEvidence, echoed_url, Verdict::True),
        (Check::Completeness, truncated_interaction, Verdict::True),
    ];
    for (check, round, result) in named {
        assert_eq!(mutant(round(), check).result, result, "{check:?}");
    }
}

#[test]
fn a_true_round_names_its_supporting_interaction_and_excluded_set() {
    let evaluation = evaluate(&parse(round()));
    assert_eq!(evaluation.supporting, vec![1]);
    let excluded: Vec<String> = evaluation
        .excluded
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(excluded, ["127.0.0.1", "127.0.0.3"]);
    assert!(evaluation.foreign.is_empty());
}

#[test]
fn a_foreign_token_is_named_and_never_counts() {
    let evaluation = evaluate(&parse(replayed_token()));
    assert_eq!(evaluation.result, Verdict::False);
    let foreign: Vec<&str> = evaluation
        .foreign
        .iter()
        .map(|token| token.as_str())
        .collect();
    assert_eq!(foreign, [OLD]);
}

#[test]
fn an_ipv4_mapped_source_is_the_same_source() {
    let mut value = round();
    interactions(&mut value)[1]["source"] = json!("[::ffff:127.0.0.3]:43000");
    let evaluation = evaluate(&parse(value));
    assert_eq!(codes(&evaluation), ["SOURCE_EXCLUDED"]);
}

#[test]
fn a_stimulus_outside_the_window_is_named() {
    let evaluation = evaluate(&parse(after_window()));
    assert!(
        evaluation
            .evidence
            .contains(&CallbackCause::StimulusOutsideWindow { interaction: 1 })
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
    value["schema"] = json!("scourge.state-change-observations.v1");
    assert_eq!(
        evaluate(&parse(value)).fault,
        Some(FaultCause::UnregisteredObservationSchema)
    );
}

#[test]
fn a_saved_status_field_is_refused() {
    let mut value = round();
    flow(&mut value, "S")["status"] = json!(200);
    assert!(serde_json::from_value::<CallbackObservations>(value).is_err());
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
    assert_eq!(oracle["observer"], "out-of-band-collector");
    let flows: Vec<&str> = REQUIRED_FLOWS.iter().map(|flow| flow.as_str()).collect();
    assert_eq!(strings(&oracle["required_flows"]), flows);
    let precedence: Vec<&str> = CallbackReason::PRECEDENCE
        .iter()
        .map(|reason| reason.code())
        .collect();
    assert_eq!(
        strings(&oracle["predicate"]["invalid_precedence"]),
        precedence
    );
    for (position, reason) in CallbackReason::PRECEDENCE.iter().enumerate() {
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
    assert_eq!(oracle_digest(), oracle_digest());
}

/// bn-kcp6: the contract is frozen, with a 100% kill gate this suite meets.
#[test]
fn the_contract_is_frozen_with_a_full_kill_gate() {
    let contract: Value =
        serde_json::from_str(ORACLE_SPECIFICATION).expect("the oracle contract is JSON");
    assert_eq!(contract["status"], "frozen");
    assert_eq!(contract["qualification"]["required_kill_rate"], 1.0);
}

/// bn-kcp6: the published guide is a projection of the contract: every flow
/// row with its action, control and code, every invalid reason, every
/// numbered check with its rule and killing fixture, and every known miss.
#[test]
fn the_guide_projects_the_contract() {
    let guide = include_str!("../../../../../docs/oracles/web.ssrf-callback.v1.md");
    assert!(guide.starts_with(&format!("# `{ORACLE_CONTRACT_KEY}`")));
    let oracle = contract();
    let cell = |text: &str| text.split(" (skipped").next().unwrap_or(text).to_owned();
    for flow in oracle["flows"].as_array().expect("flows") {
        let id = flow["id"].as_str().unwrap();
        let row = guide
            .lines()
            .find(|line| line.starts_with(&format!("| `{id}` |")))
            .unwrap_or_else(|| panic!("no row for flow {id}"));
        assert!(
            row.contains(&format!("`{}`", flow["principal"].as_str().unwrap())),
            "{row}"
        );
        let action =
            cell(flow["action"].as_str().unwrap()).replace("identity_probe", "identity probe");
        assert!(
            row.contains(action.split(';').next().unwrap()),
            "{id}: {row}"
        );
        match flow["failure_code"].as_str() {
            Some(code) => assert!(row.contains(&format!("`{code}`")), "{row}"),
            None => assert!(row.trim_end().ends_with("| — |"), "{row}"),
        }
    }
    for (code, meaning) in oracle["invalid_reasons"].as_object().unwrap() {
        assert!(
            guide.contains(&format!("| `{code}` | {} |", meaning.as_str().unwrap())),
            "{code}"
        );
    }
    for check in oracle["numbered_checks"].as_array().unwrap() {
        let row = format!(
            "| `{}` | {} | {} |",
            check["id"].as_str().unwrap(),
            check["check"].as_str().unwrap(),
            check["killed_by"][0].as_str().unwrap()
        );
        assert!(guide.contains(&row), "{row}");
    }
    for miss in KNOWN_MISSES {
        assert!(guide.contains(&format!("| {miss} |")), "{miss}");
    }
    for section in [
        "## Flows",
        "## Result predicate",
        "## Invalid reason codes",
        "## Known misses",
        "## Development-fixture example",
    ] {
        assert!(guide.contains(section), "{section}");
    }
}
