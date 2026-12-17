//! Coverage cells (notes/plan.later.md §1.2, docs/adr/coverage-cells.md).
//!
//! A cell is a resource class, an operation and a principal pair: the owner
//! of a fresh object, and the actor who reads or writes it (`None` is no
//! login). The cells come from the engagement's declared properties and
//! principals: each property's `read`, and its `write` when it declares one,
//! for every pair its declared audience (`readers`, `writers`) forbids. A
//! pair the audience allows is not a cell; it is listed as excluded. Discovery
//! may add a cell, only with a recorded reason (`coverage_cells`).
//!
//! A cell's state is derived here on every read, only from leads and runs. It
//! is never stored and never set by hand. A run counts on the pair it tested,
//! as its published record names it: the record's property, oracle and slot
//! digests, matched against the declared principals. The lead's current
//! revision and the operator's current bindings never move a run's result to
//! another pair. A visited URL, a sent payload, an unpublished or partly
//! published run, a retest, closing a lead or an invalid test never makes a
//! cell tested; a closed lead's published runs still count.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    canonical::Sha256Digest,
    domain::{LeadEvent, LeadEventKind, LeadRevision},
    engagement::{AccessAudience, Label, Principal, Property},
    ids::{LeadId, RunId, VerificationId},
    operator_registry::{OperatorRegistry, names_actor},
    verification::{
        scope::ClaimClass,
        status::{Audience, LeadState, lead_state, qualifies, refutation},
    },
    wire::{Cleanup, Custody, Effect, Exposure, FindingStatus, OracleResult, RecordKind, RunState},
};

/// The versioned schema of the `coverage` response extension.
pub const SCHEMA: &str = "scourge.coverage.v1";

/// Stated with every coverage answer.
pub const DISCLOSURE: &str =
    "Coverage discloses what was examined. It is not a completeness claim.";

/// The command path a verification run's request key binds. A run under any
/// other command (a retest, a check, a release) never decides a cell itself.
const VERIFY_COMMAND: &str = "verify";
const READ_ORACLE: &str = "web.private-object-read";
/// The basis note of a counted `true` run when the finding's status record
/// names none of the lead's counted runs.
const UNMATCHED_NOTE: &str =
    "the finding's status record names no counted run of this lead: the finding is not placed";
const WRITE_ORACLE: &str = "web.forbidden-state-change";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
}

impl Operation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            _ => None,
        }
    }
}

/// One cell's identity. `actor` is `None` for no login.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct CellKey {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    pub actor: Option<String>,
}

/// The states of plan §1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellState {
    Untested,
    /// Seen in exploration with no valid test: Teapot's authorization
    /// matrix records the cell's actor sent the owner's request on an item
    /// route of its resource and operation. Only `scourge map` reads it
    /// ([`derive_explored`]); it never outranks any state a lead or run
    /// decides.
    Explored,
    TestedNoViolation,
    TestedInvalid,
    Violated,
    Blocked,
    NotApplicable,
}

impl CellState {
    pub const ALL: [Self; 7] = [
        Self::Untested,
        Self::Explored,
        Self::TestedNoViolation,
        Self::TestedInvalid,
        Self::Violated,
        Self::Blocked,
        Self::NotApplicable,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untested => "untested",
            Self::Explored => "explored",
            Self::TestedNoViolation => "tested_no_violation",
            Self::TestedInvalid => "tested_invalid",
            Self::Violated => "violated",
            Self::Blocked => "blocked",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Teapot's record of a comparison on an item route of `resource` for
/// `operation`: `actor` (`None`: no login) was sent the request the
/// `owner`'s reference session sent, and an answer was recorded. Only a
/// matrix cell whose reference is a declared principal names an owner.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Exploration {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    pub actor: Option<String>,
    /// What Teapot recorded, for the cell's `explored` list.
    pub evidence: String,
}

/// A cell discovery added, as the store records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredCell {
    pub key: CellKey,
    pub reason: String,
    pub added_by: String,
    pub recorded_at: String,
}

/// Why a discovery-added cell is refused before anything is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryRefusal {
    #[error("a discovery-added coverage cell needs a reason and an author")]
    ReasonRequired,
    #[error("the cell names a principal the engagement does not declare")]
    UndeclaredPrincipal,
    #[error("the cell's owner and actor are the same principal")]
    SamePrincipal,
    #[error("the declared audience allows this pair, so it is not a cell")]
    AllowedByAudience,
}

/// Check one cell discovery would add against the declaration: both
/// principals declared, owner and actor distinct, and the pair not allowed
/// by every declared property of the resource and operation. A resource no
/// property declares has no audience to consult.
pub fn check_discovered(declared: &Declared<'_>, key: &CellKey) -> Result<(), DiscoveryRefusal> {
    let principal = |name: &str| {
        declared
            .principals
            .iter()
            .find(|(label, _)| label.as_str() == name)
    };
    let owner = principal(&key.owner).ok_or(DiscoveryRefusal::UndeclaredPrincipal)?;
    let actor = match &key.actor {
        Some(actor) => Some(principal(actor).ok_or(DiscoveryRefusal::UndeclaredPrincipal)?),
        None => None,
    };
    if key.actor.as_deref() == Some(key.owner.as_str()) {
        return Err(DiscoveryRefusal::SamePrincipal);
    }
    let audiences: Vec<Option<AccessAudience>> = declared
        .properties
        .values()
        .filter(|property| property.resource.as_str() == key.resource)
        .filter_map(|property| match key.operation {
            Operation::Read => Some(property.readers),
            Operation::Write => property.write.as_ref().map(|_| property.writers),
        })
        .collect();
    if !audiences.is_empty()
        && audiences
            .iter()
            .all(|audience| allowed(*audience, owner.1, actor).is_some())
    {
        return Err(DiscoveryRefusal::AllowedByAudience);
    }
    Ok(())
}

/// Whether a run's records are all published.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Publication {
    Unpublished,
    /// Every part 1..of is linked on the chain.
    Complete,
    /// Some parts are linked and others are not, or the parts are
    /// inconsistent: the run answers nothing yet.
    Incomplete,
}

/// The facts a published record states about the test it ran: what the run
/// tested, independent of the lead's later revisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFacts {
    pub kind: RecordKind,
    /// The custody the record was acquired in: under `third_party` only
    /// `isolated` qualifies, as the status function rules.
    pub custody: Custody,
    pub property: Option<String>,
    pub oracle: String,
    /// Slot name and the digest of its value.
    pub slots: Vec<(String, Sha256Digest)>,
}

/// One run linked to a lead: through its published record, or through the
/// request key that named the lead when it was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunInput {
    pub id: RunId,
    /// The canonical command its request key binds; `None` for a historical
    /// run with no key.
    pub command: Option<String>,
    pub state: RunState,
    pub oracle_result: Option<OracleResult>,
    pub cleanup: Cleanup,
    pub effects: Effect,
    pub publication: Publication,
    /// The run's published record (its last part), when complete.
    pub record: Option<VerificationId>,
    /// The record's own facts, when its bytes are retained locally.
    pub facts: Option<RecordFacts>,
    /// What a re-evaluation of the record from its retained originals said
    /// at the snapshot. The store alone cannot say: it reads `unchecked`
    /// until a coherent read sets it.
    pub standing: Standing,
}

/// A published record's re-evaluation from its retained originals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// Not re-evaluated: no coherent read of the verifier evidence.
    #[default]
    Unchecked,
    Agrees,
    /// Retracted evidence, or an oracle version this build cannot evaluate
    /// or has revoked.
    Stale,
    IntegrityFailure,
}

/// One lead at one coordination snapshot.
#[derive(Clone)]
pub struct LeadInput {
    pub lead: LeadRevision,
    pub events: Vec<LeadEvent>,
    pub runs: Vec<RunInput>,
}

/// Every lead and discovered cell of one engagement, read at one
/// coordination snapshot by `Scope::coverage_inputs`.
#[derive(Clone, Default)]
pub struct Inputs {
    pub leads: Vec<LeadInput>,
    pub discovered: Vec<DiscoveredCell>,
}

/// Counts only: a lead revision's text is never printed.
impl std::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inputs")
            .field("leads", &self.leads.len())
            .field("discovered", &self.discovered.len())
            .finish()
    }
}

/// What the qualified finding read said for a lead with a published `true`
/// result. Only a lead with such a run is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FindingRead {
    /// No verifier evidence is bound, so the finding status was not read.
    Unavailable,
    /// Verifier evidence is bound, but the read failed for a cause that is
    /// not an integrity failure (a busy store, a moved snapshot).
    ReadFailed,
    IntegrityFailure,
    /// The snapshot is historical: the stores moved after it was named,
    /// so it claims no current finding.
    Historical,
    /// A `true` result that establishes no finding (for example a profile
    /// whose true rounds do not qualify).
    NotEstablished,
    Finding {
        status: FindingStatus,
        exposure: Option<Exposure>,
        /// The record that decides the status: its run names the pair.
        status_record: Option<VerificationId>,
    },
}

/// One qualified finding read as coverage maps it: a read that computes an
/// integrity failure is an integrity failure; one that is not current is
/// historical;
/// a current read with no finding established none. `scourge coverage` and
/// the report's coverage section both map through this function.
pub fn finding_read(
    current: bool,
    integrity: bool,
    finding: Option<(FindingStatus, Option<Exposure>, Option<VerificationId>)>,
) -> FindingRead {
    match (current, integrity, finding) {
        (_, true, _) => FindingRead::IntegrityFailure,
        (false, false, _) => FindingRead::Historical,
        (true, false, Some((status, exposure, status_record))) => FindingRead::Finding {
            status,
            exposure,
            status_record,
        },
        (true, false, None) => FindingRead::NotEstablished,
    }
}

/// The declared inputs: the engagement's properties and principals, the
/// slots the operator's runtime binds (`owner`, `other`) for a lead that
/// names neither, and the bound operator registry for read routes.
pub struct Declared<'a> {
    pub properties: &'a BTreeMap<Label, Property>,
    pub principals: &'a BTreeMap<Label, Principal>,
    pub operator_slots: BTreeMap<String, String>,
    pub registry: Option<&'a OperatorRegistry>,
    /// Whose records count: under `ThirdParty` only a record acquired in
    /// isolated custody, as the status function rules.
    pub audience: Audience,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub schema: &'static str,
    pub disclosure: &'static str,
    pub counts: BTreeMap<&'static str, usize>,
    pub cells: Vec<Cell>,
    pub excluded_pairs: Vec<ExcludedPair>,
    pub unmapped_leads: Vec<UnmappedLead>,
    pub not_inventoried: Vec<NotInventoried>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    pub actor: Option<String>,
    /// The declared properties that make this a cell. Empty for a cell only
    /// discovery added.
    pub properties: Vec<String>,
    pub declared: bool,
    pub discoveries: Vec<Discovery>,
    pub state: CellState,
    /// Why the cell has its state: the reasons of the deciding contributions.
    pub reasons: Vec<String>,
    /// Limits on what the state says, such as a run that read through an
    /// alternate route.
    pub caveats: Vec<String>,
    /// Every lead mapped to this cell, with what it contributes.
    pub basis: Vec<Basis>,
    /// The authorization-matrix comparisons of the actor against the owner
    /// on an item route of its resource and operation. Listed whatever the
    /// state; it decides the state only as `explored`, when nothing else does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub explored: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Discovery {
    pub reason: String,
    pub added_by: String,
    pub recorded_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Basis {
    pub lead: LeadId,
    pub contributes: CellState,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_status: Option<FindingStatus>,
    pub runs: Vec<RunBasis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunBasis {
    pub run: RunId,
    pub record: Option<VerificationId>,
    pub publication: Publication,
    pub oracle_result: Option<OracleResult>,
    pub cleanup: Cleanup,
    pub effects: Effect,
    /// The read route the record names: the property's declared read, a
    /// documented alternate, or `unresolved` when no documented route has
    /// the record's digest. Absent for a write or an unread record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_route: Option<String>,
    /// The record's re-evaluation at the snapshot.
    pub standing: Standing,
    /// Whether this run's result decides anything: a complete, published
    /// verify run whose record names a declared pair, qualifies for the
    /// audience and is not stale or failed at the snapshot.
    pub counted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExcludedPair {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    pub actor: Option<String>,
    pub property: String,
    pub audience: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnmappedLead {
    pub lead: LeadId,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NotInventoried {
    pub kind: &'static str,
    pub detail: &'static str,
}

/// What was never inventoried. Every answer states it: an unknown
/// denominator is disclosed, never counted as zero.
const NOT_INVENTORIED: [NotInventoried; 5] = [
    NotInventoried {
        kind: "undeclared_resource_classes",
        detail: "Resource classes that no property declares were never inventoried. Their number is unknown.",
    },
    NotInventoried {
        kind: "undeclared_principals",
        detail: "Principals the engagement does not declare (other roles, tenants or accounts) were never inventoried.",
    },
    NotInventoried {
        kind: "other_operations",
        detail: "Only each property's read and declared write are cells. Plant and remove are setup, and collection disclosure and existence have no oracle in this build.",
    },
    NotInventoried {
        kind: "routes_and_parameters",
        detail: "Routes, alternate read routes and object-identifier parameters are not inventoried here. scourge map reads them from Teapot.",
    },
    NotInventoried {
        kind: "exploration",
        detail: "No cell is explored here: coverage reads no exploration. scourge map reads Teapot's records and marks a cell explored.",
    },
];

/// Stated when a counted run's record was not re-evaluated.
pub const REEVALUATION_UNCHECKED: NotInventoried = NotInventoried {
    kind: "record_reevaluation",
    detail: "Some counted runs' records were not re-evaluated from their retained originals (no verifier evidence is bound, or no coherent read of it completed): a record stale at this snapshot is not detected and still counts.",
};

/// What a surface map that read Teapot says in place of the last two
/// entries of [`NOT_INVENTORIED`].
pub const SURFACE_READ: [NotInventoried; 2] = [
    NotInventoried {
        kind: "routes_and_parameters",
        detail: "Routes and parameters are what Teapot captured. Routes no traffic reached, and parameters the registry does not name, are unknown.",
    },
    NotInventoried {
        kind: "exploration",
        detail: "Exploration is what Teapot's authorization matrix records, where a cell's reference names the owner. Site-map traffic names no owner and explores nothing; traffic in sessions no principal declares, or that the verifier shares, is unknown.",
    },
];

/// What a surface map says when Teapot was not read.
pub const SURFACE_UNKNOWN: [NotInventoried; 2] = [
    NotInventoried {
        kind: "routes_and_parameters",
        detail: "The surface is unknown: Teapot was not read, so only the registry's documented routes are listed.",
    },
    NotInventoried {
        kind: "exploration",
        detail: "The surface is unknown: Teapot was not read, so no cell is explored.",
    },
];

/// One lead's contribution to one cell. A higher rank decides the state:
/// violated 7, blocked finding 6, not_applicable 5, tested_no_violation 4,
/// tested_invalid 3, blocked lead 2, explored 1, untested 0. No lead
/// contributes `explored`: only Teapot's records do, after every lead.
#[derive(Clone, Debug)]
struct Contribution {
    state: CellState,
    rank: u8,
    reason: String,
}

impl Contribution {
    fn new(state: CellState, reason: impl Into<String>) -> Self {
        let rank = match state {
            CellState::Untested => 0,
            CellState::Explored => 1,
            CellState::TestedInvalid => 3,
            CellState::TestedNoViolation => 4,
            CellState::NotApplicable => 5,
            // A blocked finding outranks every test result; see `lead_blocked`.
            CellState::Blocked => 6,
            CellState::Violated => 7,
        };
        Self {
            state,
            rank,
            reason: reason.into(),
        }
    }

    /// A lead the runtime could not test. It never outranks a test result.
    fn lead_blocked(code: &str) -> Self {
        Self {
            state: CellState::Blocked,
            rank: 2,
            reason: code.to_owned(),
        }
    }
}

/// A resource, operation, owner and other principal: the two cells a test
/// of the pair treats. Every shipped oracle run treats the other principal
/// and no login (F2 and F0/F3; W1 and W3).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pairs {
    resource: String,
    operation: Operation,
    owner: String,
    other: String,
}

impl Pairs {
    fn both(&self) -> [CellKey; 2] {
        [self.key(Some(&self.other)), self.key(None)]
    }

    fn exposed(&self, exposure: Option<Exposure>) -> Vec<CellKey> {
        match exposure {
            Some(Exposure::CrossPrincipal) => vec![self.key(Some(&self.other))],
            Some(Exposure::Unauthenticated) => vec![self.key(None)],
            None => self.both().to_vec(),
        }
    }

    fn key(&self, actor: Option<&str>) -> CellKey {
        CellKey {
            resource: self.resource.clone(),
            operation: self.operation,
            owner: self.owner.clone(),
            actor: actor.map(str::to_owned),
        }
    }
}

/// One run with what derivation learned from its record.
struct Examined<'a> {
    input: &'a RunInput,
    pairs: Option<Pairs>,
    basis: RunBasis,
    caveat: Option<String>,
}

/// Whether a lead's state needs its qualified finding read: it has a
/// complete, published verify run whose result is `true`.
pub fn needs_finding(declared: &Declared<'_>, input: &LeadInput) -> bool {
    input.runs.iter().any(|run| {
        run.oracle_result == Some(OracleResult::True) && examine(declared, run).basis.counted
    })
}

fn note(run: &RunInput, pair_known: bool, audience: Audience) -> Option<&'static str> {
    let verify_command = run
        .command
        .as_deref()
        .is_none_or(|command| command == VERIFY_COMMAND);
    match run.publication {
        Publication::Unpublished => {
            return Some("not published: requests sent without a published result test nothing");
        }
        Publication::Incomplete => {
            return Some("not every part of the run is published: it answers nothing yet");
        }
        Publication::Complete => {}
    }
    let Some(facts) = &run.facts else {
        return Some("record not retained locally: the pair it tested is unknown");
    };
    if !verify_command || facts.kind != RecordKind::Verify {
        return Some("not a verify run; the finding status covers it");
    }
    if run.oracle_result.is_none() {
        return Some("published without an oracle result");
    }
    if !pair_known {
        return Some("the record names no declared property and principal pair");
    }
    if !qualifies(audience, facts.custody) {
        return Some("shared custody: does not qualify for this audience");
    }
    match run.standing {
        Standing::Stale => Some("record stale at this snapshot"),
        Standing::IntegrityFailure => Some("record failed re-evaluation at this snapshot"),
        Standing::Agrees | Standing::Unchecked => None,
    }
}

/// Derive every cell's state from the declared cells, the discovered cells,
/// the leads and their runs, and the finding read of each lead with a
/// published `true` result. No cell is `explored`: see [`derive_explored`].
pub fn derive(
    declared: &Declared<'_>,
    leads: &[LeadInput],
    discovered: &[DiscoveredCell],
    findings: &BTreeMap<LeadId, FindingRead>,
) -> Coverage {
    derive_explored(declared, leads, discovered, findings, &[])
}

/// [`derive`], then Teapot's exploration: a cell whose state nothing above
/// `untested` decides, and for whose owner and actor Teapot's matrix
/// recorded a comparison on an item route of its resource and operation, is
/// `explored`. It never replaces
/// a state a lead or run decides, a blocked lead's included.
pub fn derive_explored(
    declared: &Declared<'_>,
    leads: &[LeadInput],
    discovered: &[DiscoveredCell],
    findings: &BTreeMap<LeadId, FindingRead>,
    explored: &[Exploration],
) -> Coverage {
    let mut cells: BTreeMap<CellKey, Cell> = BTreeMap::new();
    let mut excluded = Vec::new();
    for (label, property) in declared.properties {
        let mut operations = vec![(Operation::Read, property.readers)];
        if property.write.is_some() {
            operations.push((Operation::Write, property.writers));
        }
        for (operation, audience) in operations {
            for (owner, owner_principal) in declared.principals {
                let actors = declared
                    .principals
                    .iter()
                    .filter(|(actor, _)| *actor != owner)
                    .map(Some)
                    .chain([None]);
                for actor in actors {
                    let key = CellKey {
                        resource: property.resource.as_str().to_owned(),
                        operation,
                        owner: owner.as_str().to_owned(),
                        actor: actor.map(|(label, _)| label.as_str().to_owned()),
                    };
                    if let Some(audience) = allowed(audience, owner_principal, actor) {
                        excluded.push(ExcludedPair {
                            resource: key.resource,
                            operation,
                            owner: key.owner,
                            actor: key.actor,
                            property: label.as_str().to_owned(),
                            audience,
                        });
                        continue;
                    }
                    let cell = cells.entry(key.clone()).or_insert_with(|| empty_cell(&key));
                    cell.declared = true;
                    cell.properties.push(label.as_str().to_owned());
                }
            }
        }
    }
    for found in discovered {
        let cell = cells
            .entry(found.key.clone())
            .or_insert_with(|| empty_cell(&found.key));
        cell.discoveries.push(Discovery {
            reason: found.reason.clone(),
            added_by: found.added_by.clone(),
            recorded_at: found.recorded_at.clone(),
        });
    }

    let mut contributions: BTreeMap<CellKey, Vec<(Basis, u8)>> = BTreeMap::new();
    let mut caveats: BTreeMap<CellKey, BTreeSet<String>> = BTreeMap::new();
    let mut unmapped = Vec::new();
    for input in leads {
        let lead_id = &input.lead.lead_id;
        let mapped = map_lead(declared, &input.lead);
        if let Err(reason) = &mapped {
            unmapped.push(UnmappedLead {
                lead: lead_id.clone(),
                reason,
                owner: None,
                actor: None,
            });
        }
        let mapped = mapped.ok();
        let mut runs: Vec<Examined<'_>> = input
            .runs
            .iter()
            .map(|run| examine(declared, run))
            .collect();
        let finding = needs_finding(declared, input).then(|| {
            findings
                .get(lead_id)
                .cloned()
                .unwrap_or(FindingRead::Unavailable)
        });
        let finding_status = match &finding {
            Some(FindingRead::Finding { status, .. }) => Some(*status),
            _ => None,
        };

        let mut per_cell: BTreeMap<CellKey, (Contribution, Vec<RunBasis>)> = BTreeMap::new();
        let mut contribute = |key: CellKey, contribution: Contribution| {
            let entry = per_cell.entry(key).or_insert_with(|| {
                (
                    Contribution::new(
                        CellState::Untested,
                        "no published verify run decides this pair",
                    ),
                    Vec::new(),
                )
            });
            if contribution.rank > entry.0.rank || entry.0.rank == 0 {
                entry.0 = contribution;
            }
        };
        // The lead's own current pairs: what it claims now. They carry the
        // lead's disposition and every run with no known pair.
        if let Some(pairs) = &mapped {
            for key in pairs.both() {
                contribute(
                    key,
                    Contribution::new(CellState::Untested, untested_reason(input)),
                );
            }
        }
        // A run whose record names a declared pair is listed there even when
        // it does not count (custody, a stale record, not a verify run): its
        // basis shows why, and it decides nothing.
        for run in runs.iter().filter(|run| !run.basis.counted) {
            if let Some(pairs) = &run.pairs {
                for key in pairs.both() {
                    contribute(
                        key,
                        Contribution::new(
                            CellState::Untested,
                            "no counted result decides this pair",
                        ),
                    );
                }
            }
        }
        // Each counted run decides the pairs its record names.
        for run in runs.iter().filter(|run| run.basis.counted) {
            let pairs = run.pairs.as_ref().expect("a counted run names its pairs");
            let id = run.input.id.as_str();
            let record = run
                .input
                .record
                .as_ref()
                .map_or("", |record| record.as_str());
            // Cleanup is recorded separately and never changes a result
            // (docs/adr/oracle-specifications.md): a run whose cleanup is
            // unknown maps by its result, and the basis carries the cleanup.
            let contribution = match run.input.oracle_result {
                Some(OracleResult::False) => Some(Contribution::new(
                    CellState::TestedNoViolation,
                    format!(
                        "valid false in run {id} (record {record}): the oracle's controls held and no treatment read showed the canary"
                    ),
                )),
                Some(OracleResult::Invalid) => Some(Contribution::new(
                    CellState::TestedInvalid,
                    format!("invalid result in run {id}: tests nothing"),
                )),
                Some(OracleResult::Error) => Some(Contribution::new(
                    CellState::TestedInvalid,
                    format!("error result in run {id}: tests nothing"),
                )),
                Some(OracleResult::True) | None => None,
            };
            for key in pairs.both() {
                contribute(
                    key.clone(),
                    Contribution::new(CellState::Untested, "no result decides this pair"),
                );
                if let Some(contribution) = &contribution {
                    contribute(key.clone(), contribution.clone());
                }
                if let Some(caveat) = &run.caveat {
                    caveats.entry(key).or_default().insert(caveat.clone());
                }
            }
        }
        // A finding decides only the pair of the run its status record
        // names. A failed read, or a finding whose status record names no
        // counted `true` run, blocks the pairs of every counted `true` run:
        // `violated` never lands on a run the finding does not name.
        if let Some(finding) = &finding {
            let counted_true: Vec<usize> = runs
                .iter()
                .enumerate()
                .filter(|(_, run)| {
                    run.basis.counted && run.input.oracle_result == Some(OracleResult::True)
                })
                .map(|(index, _)| index)
                .collect();
            let blocked = |reason: &str| Contribution::new(CellState::Blocked, reason);
            let (deciding, exposure, contribution): (Vec<usize>, _, _) = match finding {
                FindingRead::Unavailable => {
                    (counted_true, None, blocked("finding_status_unavailable"))
                }
                FindingRead::ReadFailed => (counted_true, None, blocked("finding_read_failed")),
                FindingRead::IntegrityFailure => (counted_true, None, blocked("integrity_failure")),
                FindingRead::Historical => (counted_true, None, blocked("historical_snapshot")),
                FindingRead::NotEstablished => {
                    (counted_true, None, blocked("finding_not_established"))
                }
                FindingRead::Finding {
                    status,
                    exposure,
                    status_record,
                } => {
                    let named = status_record.as_ref().and_then(|record| {
                        counted_true
                            .iter()
                            .copied()
                            .find(|index| runs[*index].input.record.as_ref() == Some(record))
                    });
                    match named {
                        Some(index) => {
                            let contribution = match status {
                                FindingStatus::Verified if exposure.is_some() => {
                                    Contribution::new(CellState::Violated, "verified finding")
                                }
                                FindingStatus::Verified => blocked("exposure_unrecorded"),
                                FindingStatus::Conditional => blocked("finding_conditional"),
                                FindingStatus::Disputed => blocked("finding_disputed"),
                                FindingStatus::NeedsReview => blocked("finding_needs_review"),
                                FindingStatus::IntegrityFailure => blocked("integrity_failure"),
                                FindingStatus::Refuted => {
                                    Contribution::new(CellState::NotApplicable, "finding_refuted")
                                }
                            };
                            let exposure = if *status == FindingStatus::IntegrityFailure {
                                None
                            } else {
                                *exposure
                            };
                            (vec![index], exposure, contribution)
                        }
                        None => {
                            for index in &counted_true {
                                runs[*index].basis.note = Some(UNMATCHED_NOTE);
                            }
                            (counted_true, None, blocked("finding_record_unmatched"))
                        }
                    }
                }
            };
            for index in deciding {
                if let Some(pairs) = &runs[index].pairs {
                    for key in pairs.exposed(exposure) {
                        contribute(key, contribution.clone());
                    }
                }
            }
        }
        if let Some(pairs) = &mapped {
            for (key, contribution) in lead_events(input, declared, pairs) {
                contribute(key, contribution);
            }
        }
        // Each run's basis goes on the cells of its pairs, or on the lead's
        // current pairs when its record names none.
        for run in &runs {
            let keys: Vec<CellKey> = match (&run.pairs, &mapped) {
                (Some(pairs), _) => pairs.both().to_vec(),
                (None, Some(pairs)) => pairs.both().to_vec(),
                (None, None) => Vec::new(),
            };
            for key in keys {
                if let Some(entry) = per_cell.get_mut(&key) {
                    entry.1.push(run.basis.clone());
                }
            }
        }
        for (key, (contribution, runs)) in per_cell {
            if !cells.contains_key(&key) {
                unmapped.push(UnmappedLead {
                    lead: lead_id.clone(),
                    reason: "pair_not_a_cell",
                    owner: Some(key.owner.clone()),
                    actor: Some(key.actor.clone()),
                });
                continue;
            }
            contributions.entry(key).or_default().push((
                Basis {
                    lead: lead_id.clone(),
                    contributes: contribution.state,
                    reason: contribution.reason,
                    finding_status,
                    runs,
                },
                contribution.rank,
            ));
        }
    }

    for (key, entries) in contributions {
        let cell = cells
            .get_mut(&key)
            .expect("only cells receive contributions");
        let top = entries.iter().map(|(_, rank)| *rank).max().unwrap_or(0);
        if top > 0 {
            let deciding: Vec<&Basis> = entries
                .iter()
                .filter(|(_, rank)| *rank == top)
                .map(|(basis, _)| basis)
                .collect();
            cell.state = deciding[0].contributes;
            let reasons: BTreeSet<&str> =
                deciding.iter().map(|basis| basis.reason.as_str()).collect();
            cell.reasons = reasons.into_iter().map(str::to_owned).collect();
        }
        cell.basis = entries.into_iter().map(|(basis, _)| basis).collect();
    }
    for (key, found) in caveats {
        if let Some(cell) = cells.get_mut(&key) {
            cell.caveats = found.into_iter().collect();
        }
    }
    for cell in cells.values_mut() {
        let evidence: BTreeSet<&str> = explored
            .iter()
            .filter(|seen| {
                seen.resource == cell.resource
                    && seen.operation == cell.operation
                    && seen.owner == cell.owner
                    && seen.actor == cell.actor
            })
            .map(|seen| seen.evidence.as_str())
            .collect();
        if evidence.is_empty() {
            continue;
        }
        cell.explored = evidence.into_iter().map(str::to_owned).collect();
        // Rank 1: only a cell no lead or run decides takes it.
        if cell.state == CellState::Untested {
            cell.state = CellState::Explored;
            cell.reasons = vec![format!(
                "Teapot's authorization matrix recorded {} sending {}'s {} request on this resource, with no valid test",
                cell.actor.as_deref().unwrap_or("no login"),
                cell.owner,
                cell.operation.as_str()
            )];
        }
    }
    let cells: Vec<Cell> = cells.into_values().collect();
    let mut not_inventoried = NOT_INVENTORIED.to_vec();
    // A counted run whose record no coherent read re-evaluated: a stale
    // record would still count. The gap is stated, never hidden.
    let unchecked = cells.iter().any(|cell| {
        cell.basis.iter().any(|basis| {
            basis
                .runs
                .iter()
                .any(|run| run.counted && run.standing == Standing::Unchecked)
        })
    });
    if unchecked {
        not_inventoried.push(REEVALUATION_UNCHECKED);
    }
    let mut counts: BTreeMap<&'static str, usize> = CellState::ALL
        .iter()
        .map(|state| (state.as_str(), 0))
        .collect();
    for cell in &cells {
        *counts.entry(cell.state.as_str()).or_default() += 1;
    }
    Coverage {
        schema: SCHEMA,
        disclosure: DISCLOSURE,
        counts,
        cells,
        excluded_pairs: excluded,
        unmapped_leads: unmapped,
        not_inventoried,
    }
}

fn empty_cell(key: &CellKey) -> Cell {
    Cell {
        resource: key.resource.clone(),
        operation: key.operation,
        owner: key.owner.clone(),
        actor: key.actor.clone(),
        properties: Vec::new(),
        declared: false,
        discoveries: Vec::new(),
        state: CellState::Untested,
        reasons: Vec::new(),
        caveats: Vec::new(),
        basis: Vec::new(),
        explored: Vec::new(),
    }
}

/// The declared audience that allows `actor` to reach `owner`'s object, if
/// it does. An undeclared audience allows nothing that can be told apart, so
/// every pair stays a cell.
fn allowed(
    audience: Option<AccessAudience>,
    owner: &Principal,
    actor: Option<(&Label, &Principal)>,
) -> Option<&'static str> {
    match (audience?, actor) {
        (AccessAudience::Public, _) => Some("public"),
        (AccessAudience::Authenticated, Some(_)) => Some("authenticated"),
        (AccessAudience::Group, Some((_, actor))) => {
            let groups = |principal: &Principal| -> BTreeSet<String> {
                principal
                    .groups
                    .iter()
                    .flatten()
                    .map(|group| group.as_str().to_owned())
                    .collect()
            };
            (!groups(owner).is_disjoint(&groups(actor))).then_some("group")
        }
        _ => None,
    }
}

fn declared_property<'a>(declared: &Declared<'a>, label: &str) -> Option<&'a Property> {
    declared
        .properties
        .iter()
        .find(|(name, _)| name.as_str() == label)
        .map(|(_, property)| property)
}

/// The pairs a lead claims now: its property and class, and its `owner` and
/// `other` slots, or the operator's bound values for the ones it omits.
fn map_lead(declared: &Declared<'_>, lead: &LeadRevision) -> Result<Pairs, &'static str> {
    let property = lead.property.as_ref().ok_or("no_property")?;
    let declared_property =
        declared_property(declared, property.as_str()).ok_or("undeclared_property")?;
    let class = lead.class.as_ref().ok_or("no_class")?;
    let operation = match ClaimClass::from_claim_class(class.as_str()) {
        Some(ClaimClass::PrivateObjectRead) => Operation::Read,
        Some(ClaimClass::StateChange) if declared_property.write.is_some() => Operation::Write,
        Some(ClaimClass::StateChange) => return Err("no_declared_write"),
        _ => return Err("class_without_oracle"),
    };
    let slot = |name: &str| {
        lead.slots
            .iter()
            .find(|(key, _)| key.as_str() == name)
            .and_then(|(_, value)| value.as_str())
            .map(str::to_owned)
            .or_else(|| declared.operator_slots.get(name).cloned())
    };
    let owner = slot("owner").ok_or("slots_incomplete")?;
    let other = slot("other").ok_or("slots_incomplete")?;
    let principal = |name: &str| {
        declared
            .principals
            .keys()
            .any(|label| label.as_str() == name)
    };
    if !principal(&owner) || !principal(&other) {
        return Err("undeclared_principal");
    }
    if owner == other {
        return Err("same_principal");
    }
    Ok(Pairs {
        resource: declared_property.resource.as_str().to_owned(),
        operation,
        owner,
        other,
    })
}

/// What a run's own record says it tested, and whether it counts.
fn examine<'a>(declared: &Declared<'_>, run: &'a RunInput) -> Examined<'a> {
    let tested = run.facts.as_ref().and_then(|facts| tested(declared, facts));
    let pairs = tested.as_ref().map(|(pairs, _, _)| pairs.clone());
    let note = note(run, pairs.is_some(), declared.audience);
    let read_route = tested.as_ref().and_then(|(_, route, _)| route.clone());
    let caveat = match &tested {
        Some((_, Some(route), true)) if note.is_none() => Some(format!(
            "run {} read through {route}, not the property's declared read: a false result covers that route only",
            run.id.as_str()
        )),
        _ => None,
    };
    Examined {
        input: run,
        pairs,
        basis: RunBasis {
            run: run.id.clone(),
            record: run.record.clone(),
            publication: run.publication,
            oracle_result: run.oracle_result,
            cleanup: run.cleanup,
            effects: run.effects,
            read_route,
            standing: run.standing,
            counted: note.is_none(),
            note,
        },
        caveat,
    }
}

/// The pairs a record names, its read route, and whether that route is not
/// the property's own read (an alternate, or one that names
/// `{actor.NAME}`). The record holds only slot digests: a principal is
/// recognized by the digest of its declared label.
fn tested(declared: &Declared<'_>, facts: &RecordFacts) -> Option<(Pairs, Option<String>, bool)> {
    let label = facts.property.as_deref()?;
    let property = declared_property(declared, label)?;
    let operation = match facts.oracle.as_str() {
        READ_ORACLE => Operation::Read,
        WRITE_ORACLE => Operation::Write,
        _ => return None,
    };
    let slot = |name: &str| {
        facts
            .slots
            .iter()
            .find(|(slot, _)| slot == name)
            .map(|(_, digest)| digest)
    };
    let principal = |name: &str| {
        let digest = slot(name)?;
        declared
            .principals
            .keys()
            .find(|label| Sha256Digest::of(label.as_str().as_bytes()) == *digest)
            .map(|label| label.as_str().to_owned())
    };
    let owner = principal("owner")?;
    let other = principal("other")?;
    if owner == other {
        return None;
    }
    let resource = property.resource.as_str();
    let (route, special) = if operation == Operation::Read {
        let declared_read = property.read.as_str().to_owned();
        let route = match slot("read") {
            None => declared_read.clone(),
            Some(digest) => std::iter::once(declared_read.clone())
                .chain(crate::documented_reads(declared.registry, resource))
                .find(|route| Sha256Digest::of(route.as_bytes()) == *digest)
                .unwrap_or_else(|| "an unresolved route".to_owned()),
        };
        let actor = crate::read_route_path(declared.registry, resource, &route)
            .is_some_and(|path| names_actor(&path));
        let special = route != declared_read || actor;
        (Some(route), special)
    } else {
        (None, false)
    };
    Some((
        Pairs {
            resource: resource.to_owned(),
            operation,
            owner,
            other,
        },
        route,
        special,
    ))
}

/// The refutation and the block that the lead's history records, on the
/// lead's current pairs (a refutation on the exact pair it names).
fn lead_events(
    input: &LeadInput,
    declared: &Declared<'_>,
    pairs: &Pairs,
) -> Vec<(CellKey, Contribution)> {
    let mut found = Vec::new();
    if let Some(event) = refutation(&input.events)
        && let LeadEventKind::Refuted {
            property,
            owner,
            actor,
            policy_revision,
            ..
        } = &event.kind
        && let Some(refuted) = declared_property(declared, property.as_str())
    {
        found.push((
            CellKey {
                resource: refuted.resource.as_str().to_owned(),
                operation: pairs.operation,
                owner: owner.as_str().to_owned(),
                actor: actor.as_ref().map(|actor| actor.as_str().to_owned()),
            },
            Contribution::new(
                CellState::NotApplicable,
                format!(
                    "refuted: the admitted policy of engagement revision {policy_revision} allows this access"
                ),
            ),
        ));
    }
    if lead_state(&input.events) == LeadState::Blocked
        && let Some(code) = input
            .events
            .iter()
            .rev()
            .find_map(|event| match &event.kind {
                LeadEventKind::Blocked { code } => Some(code.as_str()),
                _ => None,
            })
    {
        for key in pairs.both() {
            found.push((key, Contribution::lead_blocked(code)));
        }
    }
    found
}

/// Why a lead decides nothing for its pair. Closing a lead tests nothing;
/// its published runs still count where their records name.
fn untested_reason(input: &LeadInput) -> &'static str {
    match lead_state(&input.events) {
        LeadState::Withdrawn => "lead withdrawn: closing a lead tests nothing",
        LeadState::Duplicate => "lead marked duplicate: closing a lead tests nothing",
        LeadState::Deferred => "lead deferred: tests nothing",
        LeadState::Blocked | LeadState::Open if input.runs.is_empty() => "no run",
        LeadState::Blocked | LeadState::Open => "no published verify run decides this pair",
    }
}

/// The most slices a surface can be split into (M3.6a).
pub const MAX_SLICES: usize = 64;

/// One worker's share of the surface (notes/plan.later.md §1.6, M3.6a): the
/// resource classes it owns and every cell of them. A resource class is
/// never split, so every cell is in exactly one slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Slice {
    /// One-based.
    pub index: usize,
    pub of: usize,
    pub resources: Vec<String>,
    pub cells: Vec<SliceCell>,
}

/// A cell as a slice lists it: its identity, the declared properties that
/// make it a cell, and whether only discovery added it. Its state is not
/// here: `scourge coverage` derives it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SliceCell {
    pub resource: String,
    pub operation: Operation,
    pub owner: String,
    pub actor: Option<String>,
    pub properties: Vec<String>,
    pub declared: bool,
}

/// Split the engagement's cells into `of` disjoint slices by resource class
/// (M3.6a). The split is a function of the declared cells alone, so it is
/// the same for one engagement revision and `of` whatever has been recorded:
/// the declared resource classes, largest first (then by name), each go to
/// the slice with the fewest declared cells so far (then the lowest index).
/// A resource class only discovery added goes to the slice its name's digest
/// selects, so a later discovery never moves another resource. A slice may
/// be empty when there are fewer resource classes than slices. `of` is
/// clamped to 1..=[`MAX_SLICES`].
pub fn slices(declared: &Declared<'_>, discovered: &[DiscoveredCell], of: usize) -> Vec<Slice> {
    let of = of.clamp(1, MAX_SLICES);
    let cells = derive(declared, &[], discovered, &BTreeMap::new()).cells;
    let mut weights: BTreeMap<&str, usize> = BTreeMap::new();
    for cell in cells.iter().filter(|cell| cell.declared) {
        *weights.entry(cell.resource.as_str()).or_default() += 1;
    }
    let mut ordered: Vec<(&str, usize)> = weights.into_iter().collect();
    ordered.sort_by(|(a, wa), (b, wb)| wb.cmp(wa).then(a.cmp(b)));
    let mut load = vec![0_usize; of];
    let mut owner: BTreeMap<String, usize> = BTreeMap::new();
    for (resource, weight) in ordered {
        let slot = (0..of)
            .min_by_key(|slot| (load[*slot], *slot))
            .expect("at least one slice");
        load[slot] += weight;
        owner.insert(resource.to_owned(), slot);
    }
    let mut slices: Vec<Slice> = (0..of)
        .map(|slot| Slice {
            index: slot + 1,
            of,
            resources: Vec::new(),
            cells: Vec::new(),
        })
        .collect();
    for cell in cells {
        let slot = *owner.entry(cell.resource.clone()).or_insert_with(|| {
            let digest = Sha256Digest::of(cell.resource.as_bytes());
            let head = u64::from_str_radix(&digest.as_str()[..16], 16).expect("hex digest");
            usize::try_from(head % of as u64).expect("slot fits")
        });
        let slice = &mut slices[slot];
        if slice.resources.last() != Some(&cell.resource)
            && !slice.resources.contains(&cell.resource)
        {
            slice.resources.push(cell.resource.clone());
        }
        slice.cells.push(SliceCell {
            resource: cell.resource,
            operation: cell.operation,
            owner: cell.owner,
            actor: cell.actor,
            properties: cell.properties,
            declared: cell.declared,
        });
    }
    for slice in &mut slices {
        slice.resources.sort();
    }
    slices
}

#[cfg(test)]
mod tests;
