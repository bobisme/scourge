//! The `web.forbidden-state-change.v1` registration must equal the frozen
//! contract, field by field.

use scourge_verify::{
    registry::{CheckKind, ORACLE_SPECIFICATION},
    state_change::{
        ChangeFlowId, ChangeReason,
        registry::{
            KNOWN_MISSES, NUMBERED_CHECKS, ORACLE_CONTRACT_KEY, ORACLE_ID, ORACLE_VERSION,
            REQUIRED_FLOWS, oracle_digest,
        },
    },
};

fn oracle() -> serde_json::Value {
    let contract: serde_json::Value =
        serde_json::from_str(ORACLE_SPECIFICATION).expect("the frozen contract is JSON");
    contract["oracles"][ORACLE_CONTRACT_KEY].clone()
}

fn strings(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry.as_str().expect("string").to_owned())
        .collect()
}

#[test]
fn the_contract_registers_this_oracle_identity() {
    assert_eq!(
        ORACLE_CONTRACT_KEY,
        format!("{ORACLE_ID}.v{ORACLE_VERSION}")
    );
    assert_eq!(oracle()["observer"], "cross-principal-canary");
}

#[test]
fn required_flows_match_the_frozen_order() {
    let implemented: Vec<&str> = REQUIRED_FLOWS.iter().map(|flow| flow.as_str()).collect();
    assert_eq!(strings(&oracle()["required_flows"]), implemented);
    let flows: Vec<String> = oracle()["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|flow| flow["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(flows, implemented);
    assert!(ChangeFlowId::REQUIRED.ends_with(&[ChangeFlowId::C]));
}

#[test]
fn every_frozen_failure_code_is_a_registered_reason_in_frozen_precedence() {
    let implemented: Vec<&str> = ChangeReason::PRECEDENCE
        .iter()
        .map(|reason| reason.code())
        .collect();
    assert_eq!(
        strings(&oracle()["predicate"]["invalid_precedence"]),
        implemented
    );
    let reasons: Vec<String> = oracle()["invalid_reasons"]
        .as_object()
        .expect("reasons")
        .keys()
        .cloned()
        .collect();
    for code in &implemented {
        assert!(reasons.iter().any(|reason| reason == code), "{code}");
    }
    for flow in oracle()["flows"].as_array().expect("flows") {
        if let Some(code) = flow["failure_code"].as_str() {
            assert!(implemented.contains(&code), "{code} is registered");
        }
    }
    for (position, reason) in ChangeReason::PRECEDENCE.iter().enumerate() {
        assert_eq!(reason.precedence(), position);
        assert_eq!(reason.reason_code().as_str(), reason.code());
    }
}

#[test]
fn numbered_checks_match_the_frozen_inventory() {
    let frozen = oracle()["numbered_checks"].clone();
    let frozen = frozen.as_array().expect("checks");
    assert_eq!(frozen.len(), NUMBERED_CHECKS.len());
    for (entry, registered) in frozen.iter().zip(NUMBERED_CHECKS) {
        assert_eq!(entry["id"], registered.id);
        let kind = match registered.kind {
            CheckKind::Identity => "identity",
            CheckKind::Correlation => "correlation",
            CheckKind::Control => "control",
            CheckKind::Completeness => "completeness",
            CheckKind::Scope => "scope",
        };
        assert_eq!(entry["kind"], kind, "{}", registered.id);
    }
}

#[test]
fn known_misses_match_the_frozen_list() {
    assert_eq!(strings(&oracle()["known_misses"]), KNOWN_MISSES);
}

#[test]
fn the_frozen_oracle_digest_is_pinned() {
    // A change to the frozen oracle entry changes this digest, which fails here
    // until the implementation is revisited deliberately.
    assert_eq!(oracle_digest().as_str(), FROZEN_ORACLE_DIGEST);
}

const FROZEN_ORACLE_DIGEST: &str =
    "016340237e2a7e7594685af2a5b25eb27ea3228d4f595050e8192c7354822029";
