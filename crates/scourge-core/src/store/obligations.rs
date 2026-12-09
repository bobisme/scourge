//! Durable cleanup obligations across verify rounds and `engagement check`
//! plants, and the engagement close that waits for them (INV-19, INV-40).
//!
//! Verify records its objects in `run_cleanup`, bound to its frozen rounds
//! and steps. A check records each plant in `run_check_cleanup` with the same
//! ownership and outcome vocabulary. Recovery and close read both through
//! [`CleanupObligation`], so neither needs to know which command planted.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;

use super::{
    CHECK_CONFIRM_SCHEMA_VERSION, DELETE_KEY_SCHEMA_VERSION, ENGAGEMENT_CHECK_COMMAND, MIGRATIONS,
    Result, Store, StoreError, advance, cleanup_objects_at, exists, json, load_run, one, tag,
    tag_value,
};
use crate::{
    domain::{CleanupObjectOutcome, CleanupOwnership},
    engagement::Label,
    ids::{EngagementId, RunId},
    wire::{Cleanup, RunState},
};

/// `run_cleanup` (verify's objects) exists from this schema version.
const RUN_CLEANUP_SCHEMA_VERSION: usize = 11;
/// `run_check_cleanup` and `engagement_closures` exist from this version.
pub(super) const SCHEMA_VERSION: usize = 17;

/// One `engagement check` plant's cleanup obligation. It is recorded before
/// the plant is sent, names the object once the plant's own response
/// establishes creation, and is `in_flight` before the remove is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckCleanup {
    pub property: Label,
    /// Present only when the plant's response established creation.
    pub object_id: Option<String>,
    /// The value the delete route takes in place of the object key, when the
    /// resource declares a delete key (bn-2pvh). Recorded with `object_id`.
    pub delete_key: Option<String>,
    pub ownership: CleanupOwnership,
    pub outcome: CleanupObjectOutcome,
    /// The removal's own status, recorded with the outcome that settles it
    /// (bn-2pfw).
    pub response_status: Option<u16>,
    /// The status of the owner read that confirms a removal answered with a
    /// 2xx other than `204`. A complete such removal carries `404` or `410`;
    /// rows recorded before the read's status was kept have none.
    pub confirm_status: Option<u16>,
}

impl CheckCleanup {
    /// The pre-plant intent: the plant may create an object this run owns.
    pub fn intent(property: Label) -> Self {
        Self {
            property,
            object_id: None,
            delete_key: None,
            ownership: CleanupOwnership::Pending,
            outcome: CleanupObjectOutcome::Owed,
            response_status: None,
            confirm_status: None,
        }
    }

    fn coherent(&self) -> bool {
        use CleanupObjectOutcome as Outcome;
        use CleanupOwnership as Ownership;
        let object_id = match (&self.object_id, self.ownership) {
            (Some(id), Ownership::Established) => valid_object_id(id),
            (None, Ownership::Established) | (Some(_), _) => false,
            (None, _) => true,
        };
        let delete_key = match &self.delete_key {
            Some(key) => {
                self.object_id.is_some() && crate::operator_registry::valid_delete_key(key, true)
            }
            None => true,
        };
        let in_range = |status: Option<u16>| status.is_none_or(|s| (100..600).contains(&s));
        // A read's status is kept only on a removal answered with a 2xx other
        // than 204 that its read settled; a removal status only on a removal.
        let statuses = in_range(self.response_status)
            && in_range(self.confirm_status)
            && (self.response_status.is_none() || self.ownership == Ownership::Established)
            && self.confirm_status.is_none_or(|_| {
                matches!(self.outcome, Outcome::Complete | Outcome::Unknown)
                    && self
                        .response_status
                        .is_some_and(|s| (200..300).contains(&s) && s != 204)
            });
        object_id
            && delete_key
            && statuses
            && match self.ownership {
                Ownership::Pending | Ownership::Unknown => self.outcome == Outcome::Owed,
                Ownership::NotCreated => self.outcome == Outcome::NotRequired,
                Ownership::Established => self.outcome != Outcome::NotRequired,
            }
    }

    fn follows(&self, before: &Self) -> bool {
        use CleanupObjectOutcome as Outcome;
        use CleanupOwnership as Ownership;
        let object_id = before.object_id.is_none()
            || (before.object_id == self.object_id && before.delete_key == self.delete_key);
        let ownership = before.ownership == self.ownership
            || (before.ownership == Ownership::Pending
                && matches!(
                    self.ownership,
                    Ownership::Established | Ownership::NotCreated | Ownership::Unknown
                ));
        let outcome = before.outcome == self.outcome
            || matches!(
                (before.outcome, self.outcome),
                (Outcome::Owed, Outcome::InFlight | Outcome::NotRequired)
                    | (
                        Outcome::InFlight,
                        Outcome::Complete | Outcome::Failed | Outcome::Unknown
                    )
            );
        // Each status is written once with the outcome that settles the row
        // and never changes (the read is never repeated).
        let statuses = (before.response_status.is_none()
            || before.response_status == self.response_status)
            && (before.confirm_status.is_none() || before.confirm_status == self.confirm_status);
        object_id && ownership && outcome && statuses
    }

    /// A removal this write newly completes carries what shows it gone: an
    /// observed `204` with no read, or a 2xx other than `204` confirmed by a
    /// `404` or `410` read (bn-37lp). A row completed before the statuses
    /// were recorded may be written again unchanged.
    fn completes_confirmed(&self, before: &Self) -> bool {
        if self.outcome != CleanupObjectOutcome::Complete {
            return true;
        }
        if before.outcome == CleanupObjectOutcome::Complete {
            return self == before;
        }
        match (self.response_status, self.confirm_status) {
            (Some(204), None) => true,
            (Some(status), Some(404 | 410)) => (200..300).contains(&status) && status != 204,
            _ => false,
        }
    }
}

fn valid_object_id(id: &str) -> bool {
    crate::operator_registry::valid_key(id, true)
}

/// One object a run may own, from either command, as recovery and engagement
/// close name it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CleanupObligation {
    pub run_id: RunId,
    /// `property.LABEL` for an `engagement check` plant, or
    /// `round.N.primary` / `round.N.control` for a verify round.
    pub object: String,
    /// Present only when the plant's own response established creation.
    pub object_id: Option<String>,
    /// The recorded value the delete route takes in place of `object_id`,
    /// when the resource declares a delete key (bn-2pvh). An operator who
    /// removes the object by hand deletes by this value.
    pub delete_key: Option<String>,
    pub ownership: CleanupOwnership,
    pub outcome: CleanupObjectOutcome,
    /// The object is a verified lead's held reproduction (bn-23m6): its
    /// outcome is the operator's release, read from the hold.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
}

impl CleanupObligation {
    /// The name an operator accepts at engagement close: `RUN/OBJECT`.
    pub fn name(&self) -> String {
        format!("{}/{}", self.run_id.as_str(), self.object)
    }

    /// The object may remain, or whether it does is unknown: it was never
    /// removed, its removal failed, or the removal's effect is unknown.
    pub fn unresolved(&self) -> bool {
        matches!(
            self.outcome,
            CleanupObjectOutcome::Owed
                | CleanupObjectOutcome::InFlight
                | CleanupObjectOutcome::Failed
                | CleanupObjectOutcome::Unknown
        )
    }
}

/// The result of an engagement close attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngagementClose {
    /// Closed. `accepted` lists the unresolved obligations the operator
    /// accepted by name; every other obligation was resolved.
    Closed {
        revision: u64,
        accepted: Vec<CleanupObligation>,
        /// Runs whose unknown effects the operator accepted by
        /// [`effects_name`].
        accepted_effects: Vec<RunId>,
    },
    /// Not closed: these unresolved obligations and runs with unknown
    /// effects were not accepted by name.
    Refused {
        unresolved: Vec<CleanupObligation>,
        unknown_effects: Vec<RunId>,
    },
}

/// The name an operator accepts a run's unknown effects by: `RUN/effects`.
/// No cleanup object is named `effects`, so the two never collide.
pub fn effects_name(run: &RunId) -> String {
    format!("{}/effects", run.as_str())
}

impl Store {
    /// Record one `engagement check` plant's cleanup obligation, and the
    /// run's cleanup summary with it, before the send it precedes. Only a
    /// running check may record, and only monotonically.
    pub fn record_check_cleanup(&mut self, run: &RunId, cleanup: &CheckCleanup) -> Result<Cleanup> {
        if !cleanup.coherent() {
            return Err(StoreError::Conflict);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !exists(
            &tx,
            "SELECT 1 FROM request_keys WHERE run_id=?1 AND command=?2",
            params![run.as_str(), ENGAGEMENT_CHECK_COMMAND],
        )? || load_run(&tx, run)?.state != RunState::Running
        {
            return Err(StoreError::Conflict);
        }
        let stored = check_cleanup_object(&tx, run, &cleanup.property)?;
        let values = params![
            run.as_str(),
            cleanup.property.as_str(),
            cleanup.object_id.as_deref(),
            tag(cleanup.ownership)?,
            tag(cleanup.outcome)?,
            cleanup.delete_key.as_deref(),
            cleanup.response_status.map(|value| value.to_string()),
            cleanup.confirm_status.map(|value| value.to_string()),
        ];
        match stored {
            None if *cleanup == CheckCleanup::intent(cleanup.property.clone()) => {
                one(tx.execute(
                    "INSERT INTO run_check_cleanup
                         (run_id, property, object_id, ownership, outcome, delete_key)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        run.as_str(),
                        cleanup.property.as_str(),
                        cleanup.object_id.as_deref(),
                        tag(cleanup.ownership)?,
                        tag(cleanup.outcome)?,
                        cleanup.delete_key.as_deref(),
                    ],
                )?)?;
            }
            Some(stored) if cleanup.follows(&stored) && cleanup.completes_confirmed(&stored) => {
                one(tx.execute(
                    "UPDATE run_check_cleanup SET object_id=?3, ownership=?4, outcome=?5,
                         delete_key=?6, response_status=?7, confirm_status=?8
                     WHERE run_id=?1 AND property=?2",
                    values,
                )?)?;
            }
            _ => return Err(StoreError::Conflict),
        }
        let summary = check_cleanup_summary(&check_cleanup_objects(&tx, run)?);
        one(tx.execute(
            "UPDATE runs SET cleanup=?1 WHERE id=?2",
            params![tag(summary)?, run.as_str()],
        )?)?;
        advance(&tx, "run.cleanup.check", run.as_str())?;
        tx.commit()?;
        Ok(summary)
    }

    /// Every cleanup obligation a run recorded, verify's and the check's.
    pub fn run_obligations(&self, run: &RunId) -> Result<Vec<CleanupObligation>> {
        run_obligations(&self.db, run, MIGRATIONS.len())
    }

    /// Every cleanup obligation recorded by the engagement's runs.
    pub fn engagement_obligations(
        &self,
        engagement: &EngagementId,
    ) -> Result<Vec<CleanupObligation>> {
        engagement_obligations(&self.db, engagement)
    }

    /// Whether the engagement was closed.
    pub fn engagement_closed(&self, engagement: &EngagementId) -> Result<bool> {
        exists(
            &self.db,
            "SELECT 1 FROM engagement_closures WHERE engagement_id=?1",
            [engagement.as_str()],
        )
    }

    /// Close the engagement unless a cleanup obligation is unresolved and
    /// the operator did not accept it by its [`CleanupObligation::name`]
    /// (INV-19). A name that matches no unresolved obligation is refused as
    /// not found, so a stale or mistyped acceptance never closes anything.
    ///
    /// A run whose effects are unknown, derived as `list` and `show` derive
    /// them, blocks close the same way and is accepted as `RUN/effects`
    /// ([`effects_name`]) (F-27).
    pub fn close_engagement(
        &mut self,
        engagement: &EngagementId,
        accepted: &BTreeSet<String>,
    ) -> Result<EngagementClose> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !exists(
            &tx,
            "SELECT 1 FROM engagements WHERE id=?1",
            [engagement.as_str()],
        )? {
            return Err(StoreError::SelectorNotFound);
        }
        if exists(
            &tx,
            "SELECT 1 FROM engagement_closures WHERE engagement_id=?1",
            [engagement.as_str()],
        )? {
            return Err(StoreError::Conflict);
        }
        let unresolved = engagement_obligations(&tx, engagement)?
            .into_iter()
            .filter(CleanupObligation::unresolved)
            .collect::<Vec<_>>();
        let unknown = super::read::run_attention(&tx, engagement)?.unknown_effects;
        let names = unresolved
            .iter()
            .map(CleanupObligation::name)
            .chain(unknown.iter().map(effects_name))
            .collect::<BTreeSet<_>>();
        if !accepted.is_subset(&names) {
            return Err(StoreError::SelectorNotFound);
        }
        let requested = accepted;
        let (accepted, refused): (Vec<_>, Vec<_>) = unresolved
            .into_iter()
            .partition(|obligation| requested.contains(&obligation.name()));
        let (accepted_effects, refused_effects): (Vec<_>, Vec<_>) = unknown
            .into_iter()
            .partition(|run| requested.contains(&effects_name(run)));
        if !refused.is_empty() || !refused_effects.is_empty() {
            return Ok(EngagementClose::Refused {
                unresolved: refused,
                unknown_effects: refused_effects,
            });
        }
        let names = accepted
            .iter()
            .map(CleanupObligation::name)
            .chain(accepted_effects.iter().map(effects_name))
            .collect::<Vec<_>>();
        one(tx.execute(
            "INSERT INTO engagement_closures (engagement_id, accepted) VALUES (?1, ?2)",
            params![engagement.as_str(), json(&names)?],
        )?)?;
        let revision = advance(&tx, "engagement.close", engagement.as_str())?;
        tx.commit()?;
        Ok(EngagementClose::Closed {
            revision,
            accepted,
            accepted_effects,
        })
    }
}

/// The check's run cleanup summary over its durable obligations: an owed or
/// unresolved object is `unknown`; a failed removal is `failed`, or
/// `partial` beside a completed one.
fn check_cleanup_summary(objects: &[CheckCleanup]) -> Cleanup {
    let (mut complete, mut failed, mut unknown) = (0, 0, 0);
    for object in objects {
        match object.outcome {
            CleanupObjectOutcome::NotRequired => {}
            CleanupObjectOutcome::Complete => complete += 1,
            CleanupObjectOutcome::Failed => failed += 1,
            CleanupObjectOutcome::Owed
            | CleanupObjectOutcome::InFlight
            | CleanupObjectOutcome::Unknown => unknown += 1,
        }
    }
    match (complete, failed, unknown) {
        (_, _, 1..) => Cleanup::Unknown,
        (0, 0, 0) => Cleanup::NotRequired,
        (_, 0, 0) => Cleanup::Complete,
        (0, _, 0) => Cleanup::Failed,
        _ => Cleanup::Partial,
    }
}

/// The durable check summary a settling check must record.
pub(super) fn durable_check_summary(db: &Connection, run: &RunId) -> Result<Cleanup> {
    Ok(check_cleanup_summary(&check_cleanup_objects(db, run)?))
}

type CheckRow = (
    String,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn check_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CheckRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn decode_check(row: CheckRow) -> Result<CheckCleanup> {
    let decoded = CheckCleanup {
        property: row.0.parse().map_err(|_| StoreError::Decode)?,
        object_id: row.1,
        delete_key: row.4,
        ownership: tag_value(&row.2)?,
        outcome: tag_value(&row.3)?,
        response_status: status_value(row.5)?,
        confirm_status: status_value(row.6)?,
    };
    if !decoded.coherent() {
        return Err(StoreError::Decode);
    }
    Ok(decoded)
}

fn status_value(value: Option<String>) -> Result<Option<u16>> {
    value
        .map(|value| value.parse().map_err(|_| StoreError::Decode))
        .transpose()
}

fn check_cleanup_object(
    db: &Connection,
    run: &RunId,
    property: &Label,
) -> Result<Option<CheckCleanup>> {
    db.query_row(
        "SELECT property, object_id, ownership, outcome, delete_key, response_status,
                confirm_status
         FROM run_check_cleanup WHERE run_id=?1 AND property=?2",
        params![run.as_str(), property.as_str()],
        check_row,
    )
    .optional()?
    .map(decode_check)
    .transpose()
}

fn check_cleanup_objects(db: &Connection, run: &RunId) -> Result<Vec<CheckCleanup>> {
    check_cleanup_objects_at(db, run, MIGRATIONS.len())
}

/// A check's plants in a store at `schema_version`: a store from before the
/// delete key has none recorded.
fn check_cleanup_objects_at(
    db: &Connection,
    run: &RunId,
    schema_version: usize,
) -> Result<Vec<CheckCleanup>> {
    let delete_key = if schema_version >= DELETE_KEY_SCHEMA_VERSION {
        "delete_key"
    } else {
        "NULL"
    };
    let (response_status, confirm_status) = if schema_version >= CHECK_CONFIRM_SCHEMA_VERSION {
        ("response_status", "confirm_status")
    } else {
        ("NULL", "NULL")
    };
    let mut query = db.prepare(&format!(
        "SELECT property, object_id, ownership, outcome, {delete_key}, {response_status},
                {confirm_status}
         FROM run_check_cleanup WHERE run_id=?1 ORDER BY property"
    ))?;
    query
        .query_map([run.as_str()], check_row)?
        .map(|row| decode_check(row?))
        .collect()
}

/// A run's obligations in a store at `schema_version`: verify's rounds in
/// order, then the check's plants by property.
pub(super) fn run_obligations(
    db: &Connection,
    run: &RunId,
    schema_version: usize,
) -> Result<Vec<CleanupObligation>> {
    let mut obligations = Vec::new();
    if schema_version >= RUN_CLEANUP_SCHEMA_VERSION {
        let held = super::held::held_rows(db, Some(run), None, schema_version)?;
        for object in cleanup_objects_at(db, run, schema_version)? {
            let hold = held.iter().find(|held| {
                object.object == crate::domain::CleanupObjectRole::Primary
                    && held.round == object.round
            });
            obligations.push(CleanupObligation {
                run_id: run.clone(),
                object: format!("round.{}.{}", object.round, tag(object.object)?),
                object_id: object.object_id.map(|id| id.as_str().to_owned()),
                delete_key: object.delete_key.map(|key| key.as_str().to_owned()),
                ownership: object.ownership,
                outcome: hold.map_or(object.outcome, |hold| hold.outcome),
                held: hold.is_some(),
            });
        }
    }
    if schema_version >= SCHEMA_VERSION {
        for object in check_cleanup_objects_at(db, run, schema_version)? {
            obligations.push(CleanupObligation {
                run_id: run.clone(),
                object: format!("property.{}", object.property.as_str()),
                object_id: object.object_id,
                delete_key: object.delete_key,
                ownership: object.ownership,
                outcome: object.outcome,
                held: false,
            });
        }
    }
    Ok(obligations)
}

fn engagement_obligations(
    db: &Connection,
    engagement: &EngagementId,
) -> Result<Vec<CleanupObligation>> {
    let mut query = db.prepare("SELECT id FROM runs WHERE engagement_id=?1 ORDER BY id")?;
    let runs = query
        .query_map([engagement.as_str()], |row| row.get::<_, String>(0))?
        .map(|id| id?.parse::<RunId>().map_err(|_| StoreError::Decode))
        .collect::<Result<Vec<_>>>()?;
    let mut obligations = Vec::new();
    for run in &runs {
        obligations.extend(run_obligations(db, run, MIGRATIONS.len())?);
    }
    Ok(obligations)
}
