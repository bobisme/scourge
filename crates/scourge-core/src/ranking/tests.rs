use super::*;
use crate::coverage::{Basis, Publication, RunBasis, Standing};
use crate::wire::{Cleanup, Effect};

fn attempt(run: &str, revision: u64, state: RunState, result: Option<OracleResult>) -> Attempt {
    Attempt {
        run: run.parse().unwrap(),
        lead_revision: Some(revision),
        state,
        oracle_result: result,
        failure: None,
        reason_codes: Vec::new(),
    }
}

fn invalid(run: &str, revision: u64, code: &str) -> Attempt {
    Attempt {
        reason_codes: vec![code.to_owned()],
        ..attempt(
            run,
            revision,
            RunState::Finalized,
            Some(OracleResult::Invalid),
        )
    }
}

fn failed(run: &str, revision: u64, code: &str) -> Attempt {
    Attempt {
        failure: Some((code.to_owned(), "Evidence.BackendTimeout".to_owned())),
        ..attempt(run, revision, RunState::Running, None)
    }
}

#[test]
fn three_attempts_with_no_valid_result_stall_and_name_the_repeated_blocker() {
    let attempts = [
        attempt("R-1", 1, RunState::Finalized, Some(OracleResult::False)),
        invalid("R-2", 1, "owner_read_failed"),
        failed("R-3", 1, "EVIDENCE_INCOMPLETE"),
        invalid("R-4", 1, "owner_read_failed"),
    ];
    let found = stall(&attempts, 1, 3).unwrap();
    assert_eq!(found.blocker, "oracle invalid: owner_read_failed");
    assert_eq!(found.repeated, 2);
    let runs: Vec<_> = found.runs.iter().map(RunId::as_str).collect();
    assert_eq!(runs, ["R-2", "R-3", "R-4"]);
    // The default threshold is 3: two such attempts are not a stall.
    assert!(stall(&attempts[..3], 1, DEFAULT_STALL_AFTER).is_none());
}

#[test]
fn a_valid_result_or_a_new_lead_revision_ends_the_streak() {
    let progress = [
        invalid("R-1", 1, "a"),
        invalid("R-2", 1, "a"),
        attempt("R-3", 1, RunState::Finalized, Some(OracleResult::True)),
        invalid("R-4", 1, "a"),
    ];
    assert!(stall(&progress, 1, 2).is_none());
    // Attempts of an earlier revision never count toward the current one.
    let revised = [
        invalid("R-1", 1, "a"),
        invalid("R-2", 1, "a"),
        invalid("R-3", 2, "a"),
    ];
    assert!(stall(&revised, 2, 2).is_none());
    assert!(
        stall(&revised, 1, 2).is_none(),
        "the latest attempt is of revision 2"
    );
    // A run still in flight neither counts nor breaks a streak.
    let open = [
        invalid("R-1", 1, "a"),
        attempt("R-2", 1, RunState::Running, None),
        invalid("R-3", 1, "b"),
    ];
    let found = stall(&open, 1, 2).unwrap();
    assert_eq!(
        found.blocker, "oracle invalid: b",
        "a tie goes to the latest"
    );
    assert_eq!(found.runs.len(), 2);
    // A recorded acquisition failure names its code and cause.
    let failures = [
        failed("R-1", 1, "EVIDENCE_INCOMPLETE"),
        failed("R-2", 1, "EVIDENCE_INCOMPLETE"),
    ];
    assert_eq!(
        stall(&failures, 1, 2).unwrap().blocker,
        "EVIDENCE_INCOMPLETE (Evidence.BackendTimeout)"
    );
}

#[test]
fn route_patterns_match_on_one_literal_segment() {
    assert!(same_route_pattern(
        "/app/api/orders/{id}",
        "/app/api/invoices/{id}"
    ));
    assert!(!same_route_pattern(
        "/app/api/orders/{id}",
        "/app/api/orders/{id}"
    ));
    assert!(!same_route_pattern(
        "/app/api/orders/{id}",
        "/app/v2/invoices/{id}"
    ));
    assert!(!same_route_pattern(
        "/app/api/orders/{id}",
        "/app/api/orders/{key}"
    ));
    assert!(!same_route_pattern(
        "/app/api/orders/{id}",
        "/api/orders/{id}"
    ));
}

fn cell(resource: &str, operation: Operation, owner: &str, actor: Option<&str>) -> Cell {
    Cell {
        resource: resource.to_owned(),
        operation,
        owner: owner.to_owned(),
        actor: actor.map(str::to_owned),
        properties: vec![resource.trim_start_matches("resource.").to_owned()],
        declared: true,
        discoveries: Vec::new(),
        state: CellState::Untested,
        reasons: Vec::new(),
        caveats: Vec::new(),
        basis: Vec::new(),
        explored: Vec::new(),
    }
}

/// A cell whose lead's published, counted verify run read `true`; with no
/// evidence read its state is blocked, as `next` derives it.
fn anchored(mut cell: Cell) -> Cell {
    cell.state = CellState::Blocked;
    cell.basis.push(Basis {
        lead: "L-anchor".parse().unwrap(),
        contributes: CellState::Blocked,
        reason: "finding_status_unavailable".to_owned(),
        finding_status: None,
        runs: vec![RunBasis {
            run: "R-anchor".parse().unwrap(),
            record: None,
            publication: Publication::Complete,
            oracle_result: Some(OracleResult::True),
            cleanup: Cleanup::Complete,
            effects: Effect::Observed,
            read_route: None,
            standing: Standing::Unchecked,
            counted: true,
            note: None,
        }],
    });
    cell
}

fn coverage(cells: Vec<Cell>) -> Coverage {
    Coverage {
        schema: crate::coverage::SCHEMA,
        disclosure: crate::coverage::DISCLOSURE,
        counts: Default::default(),
        cells,
        excluded_pairs: Vec::new(),
        unmapped_leads: Vec::new(),
        not_inventoried: Vec::new(),
    }
}

fn cells_of(cells: Vec<Cell>, owner: Option<&str>, other: Option<&str>) -> Vec<CellSuggestion> {
    super::cells(&coverage(cells), None, owner, other)
}

type Row = (String, &'static str, String, Option<String>);

fn keys(found: &[CellSuggestion]) -> Vec<Row> {
    found
        .iter()
        .map(|suggestion| {
            (
                suggestion.key.resource.clone(),
                suggestion.key.operation.as_str(),
                suggestion.key.owner.clone(),
                suggestion.key.actor.clone(),
            )
        })
        .collect()
}

fn row(resource: &str, operation: &'static str, owner: &str, actor: Option<&str>) -> Row {
    (
        resource.to_owned(),
        operation,
        owner.to_owned(),
        actor.map(str::to_owned),
    )
}

#[test]
fn untested_cells_next_to_a_true_result_come_first() {
    let cells = vec![
        anchored(cell(
            "resource.orders",
            Operation::Read,
            "alice",
            Some("bob"),
        )),
        cell("resource.orders", Operation::Write, "alice", Some("bob")),
        cell("resource.invoices", Operation::Read, "alice", Some("bob")),
        // Another pair is not adjacent; it is ranked by consequence.
        cell("resource.invoices", Operation::Read, "alice", None),
        // A cell a lead already maps to is suggested as that lead.
        Cell {
            basis: vec![Basis {
                lead: "L-other".parse().unwrap(),
                contributes: CellState::Untested,
                reason: "lead_open".to_owned(),
                finding_status: None,
                runs: Vec::new(),
            }],
            ..cell("resource.orders", Operation::Write, "alice", None)
        },
    ];
    let found = cells_of(cells, None, None);
    assert_eq!(
        keys(&found),
        [
            row("resource.orders", "write", "alice", Some("bob")),
            row("resource.invoices", "read", "alice", Some("bob")),
            row("resource.invoices", "read", "alice", None),
        ]
    );
    let relation = |index: usize| match &found[index].why {
        Why::Adjacent { relation, anchor } => {
            assert_eq!(anchor.resource, "resource.orders");
            Some(*relation)
        }
        Why::Consequence => None,
    };
    assert_eq!(relation(0), Some(Relation::OtherOperation));
    assert_eq!(relation(1), Some(Relation::SameRoutePattern));
    assert_eq!(relation(2), None);
    assert_eq!(found[0].property, "orders");
}

#[test]
fn untested_cells_rank_writes_before_reads_and_no_login_before_a_principal() {
    let found = cells_of(
        vec![
            cell("resource.invoices", Operation::Read, "alice", Some("bob")),
            cell("resource.invoices", Operation::Read, "alice", None),
            cell("resource.orders", Operation::Write, "alice", Some("bob")),
            cell("resource.orders", Operation::Write, "alice", None),
        ],
        None,
        None,
    );
    assert_eq!(
        keys(&found),
        [
            row("resource.orders", "write", "alice", None),
            row("resource.orders", "write", "alice", Some("bob")),
            row("resource.invoices", "read", "alice", None),
            row("resource.invoices", "read", "alice", Some("bob")),
        ]
    );
    assert!(found.iter().all(|found| found.why == Why::Consequence));
}

#[test]
fn a_cell_an_operator_bound_slot_rules_out_is_never_suggested() {
    let found = cells_of(
        vec![
            cell("resource.orders", Operation::Read, "alice", Some("bob")),
            cell("resource.orders", Operation::Read, "bob", Some("alice")),
            cell("resource.orders", Operation::Read, "alice", Some("carol")),
            cell("resource.orders", Operation::Read, "alice", None),
        ],
        Some("alice"),
        Some("bob"),
    );
    assert_eq!(
        keys(&found),
        [
            row("resource.orders", "read", "alice", None),
            row("resource.orders", "read", "alice", Some("bob")),
        ]
    );
}
