//! What `scourge next` ranks beyond its fixed attention order
//! (notes/plan.later.md §1.3, bn-bko): stalled leads, untested cells adjacent
//! to a `true` result, and high-consequence untested cells. Every rule is a
//! pure function of coordination metadata and the engagement's declaration:
//! no model call, no instrument, no evidence store and no probability.

use std::collections::BTreeSet;

use crate::{
    coverage::{Cell, CellKey, CellState, Coverage, Operation},
    ids::RunId,
    operator_registry::OperatorRegistry,
    wire::{OracleResult, RunState},
};

/// How many verify attempts with no progress make a stall when the
/// engagement declares no `stall_after`.
pub const DEFAULT_STALL_AFTER: u64 = 3;

/// One verify run admitted for a lead, in admission order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub run: RunId,
    /// The lead revision the run was admitted for.
    pub lead_revision: Option<u64>,
    pub state: RunState,
    pub oracle_result: Option<OracleResult>,
    /// The error code and cause path recorded when the acquisition failed.
    pub failure: Option<(String, String)>,
    /// The oracle's reason codes from the run's published records.
    pub reason_codes: Vec<String>,
}

/// What an attempt established.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    /// A valid observation: a `true` or `false` result.
    Progress,
    /// Ended without a valid observation, for this blocker.
    NoProgress(String),
    /// Still in flight or interrupted with no recorded cause. The attention
    /// categories own such runs; they neither count nor break a streak.
    Open,
}

fn outcome(attempt: &Attempt) -> Outcome {
    if let Some((code, cause)) = &attempt.failure {
        return Outcome::NoProgress(format!("{code} ({cause})"));
    }
    if attempt.state != RunState::Finalized {
        return Outcome::Open;
    }
    match attempt.oracle_result {
        Some(OracleResult::True | OracleResult::False) => Outcome::Progress,
        result => {
            let result = match result {
                Some(OracleResult::Invalid) => "invalid",
                Some(OracleResult::Error) => "error",
                _ => "no result",
            };
            Outcome::NoProgress(if attempt.reason_codes.is_empty() {
                format!("oracle {result}")
            } else {
                format!("oracle {result}: {}", attempt.reason_codes.join(", "))
            })
        }
    }
}

/// A lead whose latest attempts changed nothing that is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stall {
    /// The blocker the streak repeats most; the latest one on a tie.
    pub blocker: String,
    /// How many attempts of the streak it stopped.
    pub repeated: usize,
    /// The streak's runs, oldest first.
    pub runs: Vec<RunId>,
}

/// A stall when the trailing attempts at the lead's current revision, since
/// its last valid observation, number at least `threshold` and none made
/// progress. Progress is a valid `true` or `false` result. A new lead
/// revision (a narrower claim, another read route, a resolved slot) starts a
/// new streak, so an attempt of an earlier revision never counts.
pub fn stall(attempts: &[Attempt], current_revision: u64, threshold: u64) -> Option<Stall> {
    let threshold = usize::try_from(threshold.max(1)).unwrap_or(usize::MAX);
    let mut streak: Vec<(&RunId, String)> = Vec::new();
    for attempt in attempts.iter().rev() {
        if attempt.lead_revision != Some(current_revision) {
            break;
        }
        match outcome(attempt) {
            Outcome::Progress => break,
            Outcome::Open => {}
            Outcome::NoProgress(blocker) => streak.push((&attempt.run, blocker)),
        }
    }
    if streak.len() < threshold {
        return None;
    }
    streak.reverse();
    // The most repeated blocker; a tie goes to the latest.
    let mut best: Option<(&str, usize, usize)> = None;
    for (index, (_, blocker)) in streak.iter().enumerate() {
        let count = streak.iter().filter(|(_, other)| other == blocker).count();
        if best.is_none_or(|(_, best_count, best_index)| {
            count > best_count || (count == best_count && index > best_index)
        }) {
            best = Some((blocker, count, index));
        }
    }
    let (blocker, repeated, _) = best?;
    Some(Stall {
        blocker: blocker.to_owned(),
        repeated,
        runs: streak.iter().map(|(run, _)| (*run).clone()).collect(),
    })
}

/// Why an untested cell is suggested.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// Next to a cell where a published verify run read `true`.
    Adjacent { anchor: CellKey, relation: Relation },
    /// Among the untested cells, in consequence order.
    Consequence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    /// The same resource and pair, the other operation.
    OtherOperation,
    /// The same operation and pair on another resource whose item read
    /// route has the same shape: the same segments but one literal.
    SameRoutePattern,
}

impl Relation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtherOperation => "other_operation",
            Self::SameRoutePattern => "same_route_pattern",
        }
    }
}

/// An untested cell worth a lead, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellSuggestion {
    pub key: CellKey,
    /// The declared property a lead names for the cell.
    pub property: String,
    pub why: Why,
}

fn key(cell: &Cell) -> CellKey {
    CellKey {
        resource: cell.resource.clone(),
        operation: cell.operation,
        owner: cell.owner.clone(),
        actor: cell.actor.clone(),
    }
}

/// A cell where a published, counted verify run read `true`. The finding's
/// status needs the evidence `next` does not open, so this is the run's
/// result, not a verified finding.
fn read_true(cell: &Cell) -> bool {
    cell.basis.iter().any(|basis| {
        basis
            .runs
            .iter()
            .any(|run| run.counted && run.oracle_result == Some(OracleResult::True))
    })
}

/// An untested cell with no lead mapped to it yet: a lead already there is
/// suggested on its own.
fn open(cell: &Cell) -> bool {
    cell.state == CellState::Untested && cell.basis.is_empty() && !cell.properties.is_empty()
}

/// Consequence order, fixed and stated: a write before a read, and no login
/// before another principal. The cell's identity breaks a tie.
fn consequence(key: &CellKey) -> (u8, &CellKey) {
    let rank = match (key.operation, key.actor.is_none()) {
        (Operation::Write, true) => 0,
        (Operation::Write, false) => 1,
        (Operation::Read, true) => 2,
        (Operation::Read, false) => 3,
    };
    (rank, key)
}

/// Whether two item read routes have the same shape: as many segments, and
/// every segment equal but exactly one literal.
pub fn same_route_pattern(left: &str, right: &str) -> bool {
    let left: Vec<&str> = left.trim_matches('/').split('/').collect();
    let right: Vec<&str> = right.trim_matches('/').split('/').collect();
    if left.len() != right.len() {
        return false;
    }
    let mut differing = left.iter().zip(&right).filter(|(a, b)| a != b);
    match (differing.next(), differing.next()) {
        (Some((a, b)), None) => !a.starts_with('{') && !b.starts_with('{'),
        _ => false,
    }
}

/// The untested cells to suggest, adjacent ones first (in anchor order),
/// then the rest in consequence order. A cell an operator-bound slot rules
/// out (`bound_owner`, `bound_other`) is never suggested: no lead can test it.
pub fn cells(
    coverage: &Coverage,
    registry: Option<&OperatorRegistry>,
    bound_owner: Option<&str>,
    bound_other: Option<&str>,
) -> Vec<CellSuggestion> {
    let item_read = |resource: &str| -> Option<String> {
        let read = crate::documented_reads(registry, resource)
            .into_iter()
            .next()?;
        crate::read_route_path(registry, resource, &read)
    };
    let testable = |cell: &Cell| {
        bound_owner.is_none_or(|owner| owner == cell.owner)
            && cell
                .actor
                .as_deref()
                .is_none_or(|actor| bound_other.is_none_or(|other| other == actor))
    };
    let candidates: Vec<&Cell> = coverage
        .cells
        .iter()
        .filter(|cell| open(cell) && testable(cell))
        .collect();
    let mut chosen = BTreeSet::new();
    let mut out = Vec::new();
    let mut anchors: Vec<&Cell> = coverage
        .cells
        .iter()
        .filter(|cell| read_true(cell))
        .collect();
    anchors.sort_by_key(|cell| key(cell));
    for anchor in anchors {
        let anchor_route = item_read(&anchor.resource);
        for candidate in &candidates {
            let same_pair = candidate.owner == anchor.owner && candidate.actor == anchor.actor;
            let relation = if !same_pair {
                None
            } else if candidate.resource == anchor.resource
                && candidate.operation != anchor.operation
            {
                Some(Relation::OtherOperation)
            } else if candidate.resource != anchor.resource
                && candidate.operation == anchor.operation
                && anchor_route.as_deref().is_some_and(|anchor_route| {
                    item_read(&candidate.resource)
                        .is_some_and(|route| same_route_pattern(anchor_route, &route))
                })
            {
                Some(Relation::SameRoutePattern)
            } else {
                None
            };
            if let Some(relation) = relation
                && chosen.insert(key(candidate))
            {
                out.push(CellSuggestion {
                    key: key(candidate),
                    property: candidate.properties[0].clone(),
                    why: Why::Adjacent {
                        anchor: key(anchor),
                        relation,
                    },
                });
            }
        }
    }
    let mut rest: Vec<&Cell> = candidates
        .into_iter()
        .filter(|cell| !chosen.contains(&key(cell)))
        .collect();
    rest.sort_by(|a, b| consequence(&key(a)).cmp(&consequence(&key(b))));
    out.extend(rest.into_iter().map(|cell| CellSuggestion {
        key: key(cell),
        property: cell.properties[0].clone(),
        why: Why::Consequence,
    }));
    out
}

#[cfg(test)]
mod tests;
