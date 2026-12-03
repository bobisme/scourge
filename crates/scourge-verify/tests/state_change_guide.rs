//! The published guide for `web.forbidden-state-change.v1` must be an exact
//! projection of the frozen contract and the compiled registration, so a
//! changed check, flow or reason code fails the build until the guide is
//! revised (the guide check, as `contract.rs` is for the first oracle).

use scourge_verify::{
    registry::ORACLE_SPECIFICATION,
    state_change::ChangeReason,
    state_change::registry::{KNOWN_MISSES, NUMBERED_CHECKS, ORACLE_CONTRACT_KEY, REQUIRED_FLOWS},
};

const GUIDE: &str = include_str!("../../../docs/oracles/web.forbidden-state-change.v1.md");

fn oracle() -> serde_json::Value {
    let contract: serde_json::Value =
        serde_json::from_str(ORACLE_SPECIFICATION).expect("the frozen contract is JSON");
    contract["oracles"][ORACLE_CONTRACT_KEY].clone()
}

fn rows_to_end(heading: &str) -> Vec<Vec<String>> {
    section_rows(heading, None)
}

fn rows(heading: &str, next_heading: &str) -> Vec<Vec<String>> {
    section_rows(heading, Some(next_heading))
}

/// Table body rows of one guide section, backticks stripped, header skipped.
fn section_rows(heading: &str, next_heading: Option<&str>) -> Vec<Vec<String>> {
    let start = GUIDE
        .find(heading)
        .unwrap_or_else(|| panic!("guide contains {heading}"));
    let rest = &GUIDE[start + heading.len()..];
    let end = next_heading.map_or(rest.len(), |next| {
        rest.find(next)
            .unwrap_or_else(|| panic!("guide section {heading} ends at {next}"))
    });
    rest[..end]
        .lines()
        .filter_map(|line| {
            let row = line.trim().strip_prefix('|')?;
            let cells: Vec<String> = row
                .split('|')
                .map(|cell| cell.trim().trim_matches('`').to_owned())
                .filter(|cell| !cell.is_empty())
                .collect();
            let first = cells.first()?;
            (!first.starts_with("---")
                && !["Flow", "Result", "Code", "Check", "Known miss"].contains(&first.as_str()))
            .then_some(cells)
        })
        .collect()
}

fn text(value: &serde_json::Value) -> String {
    value.as_str().expect("string").to_owned()
}

#[test]
fn guide_flows_are_an_exact_projection_of_the_frozen_flows() {
    let exact: Vec<Vec<String>> = oracle()["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|flow| {
            vec![
                text(&flow["id"]),
                text(&flow["principal"]),
                text(&flow["action"]),
                text(&flow["control"]),
                flow["failure_code"].as_str().unwrap_or("—").to_owned(),
            ]
        })
        .collect();
    assert_eq!(rows("## Flows", "## Result predicate"), exact);
    let ids: Vec<String> = exact.iter().map(|row| row[0].clone()).collect();
    let registered: Vec<&str> = REQUIRED_FLOWS.iter().map(|flow| flow.as_str()).collect();
    assert_eq!(ids, registered, "guide flows follow the compiled order");
}

#[test]
fn guide_predicates_are_exact() {
    let oracle = oracle();
    let predicate = &oracle["predicate"];
    assert_eq!(
        rows("## Result predicate", "## Invalid reason codes"),
        vec![
            vec!["true".to_owned(), text(&predicate["true"])],
            vec!["false".to_owned(), text(&predicate["false"])],
            vec![
                "invalid".to_owned(),
                "the first applicable reason in the precedence table below; invalid is never converted to false".to_owned(),
            ],
            vec!["error".to_owned(), text(&predicate["error"])],
        ]
    );
}

#[test]
fn guide_reason_codes_are_the_registered_codes_in_precedence_order() {
    let oracle = oracle();
    let exact: Vec<Vec<String>> = ChangeReason::PRECEDENCE
        .iter()
        .map(|reason| {
            vec![
                reason.code().to_owned(),
                text(&oracle["invalid_reasons"][reason.code()]),
            ]
        })
        .collect();
    assert_eq!(rows("## Invalid reason codes", "## Numbered checks"), exact);
}

#[test]
fn guide_numbered_checks_are_exactly_the_registered_checks() {
    let oracle = oracle();
    let frozen = oracle["numbered_checks"].as_array().expect("checks");
    let exact: Vec<Vec<String>> = frozen
        .iter()
        .map(|check| {
            vec![
                text(&check["id"]),
                text(&check["check"]),
                check["killed_by"]
                    .as_array()
                    .expect("killed_by")
                    .iter()
                    .map(|value| value.as_str().expect("string"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ]
        })
        .collect();
    assert_eq!(rows("## Numbered checks", "## Policy and exposure"), exact);
    let ids: Vec<&str> = exact.iter().map(|row| row[0].as_str()).collect();
    let registered: Vec<&str> = NUMBERED_CHECKS.iter().map(|check| check.id).collect();
    assert_eq!(ids, registered, "guide checks follow the compiled registry");
}

#[test]
fn guide_known_misses_are_the_registered_set() {
    let documented: Vec<String> = rows_to_end("## Known misses")
        .into_iter()
        .map(|row| row[0].clone())
        .collect();
    assert_eq!(documented, KNOWN_MISSES);
}
