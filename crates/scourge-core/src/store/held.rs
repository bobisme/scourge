//! A verified lead's held reproduction (bn-23m6,
//! `docs/adr/verified-reproduction.md`).
//!
//! The final round of a verify run keeps its primary object instead of
//! removing it in step `C`. The object's `run_cleanup` row stays owed, as the
//! plant recorded it. `run_held_reproduction` carries the hold beside it: the
//! removal fixed when the object was held, the exposure written only after the
//! run's record is published and verified, the report's `releasable` mark, and
//! the operator's release with its outcome. Engagement close and recovery read
//! a held object's outcome from here, so a held or half-released object is
//! always a named obligation (INV-19).

use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::Value;

use super::{
    ExecutionStore, MIGRATIONS, Result, Store, StoreError, advance, cleanup_object,
    cleanup_objects_at, load_run, one, tag, tag_value,
};
use crate::{
    domain::{CleanupObjectOutcome, CleanupObjectRole, CleanupOwnership},
    ids::{EngagementId, RunId},
    wire::{Cleanup, RunState},
};

/// `run_held_reproduction` exists from this schema version.
pub(super) const HELD_SCHEMA_VERSION: usize = 28;

/// `run_held_reproduction.confirm_url` exists from this schema version.
const CONFIRM_URL_SCHEMA_VERSION: usize = 30;

/// The request command of an operator's release of a held object.
pub const RELEASE_COMMAND: &str = "run release";

/// One held object and what has happened to it since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldReproduction {
    /// The verify run that planted and holds the object.
    pub run_id: RunId,
    pub round: u64,
    /// The object key the plant's own response established.
    pub object_id: String,
    /// The owner session the removal is sent under.
    pub session: String,
    pub removal_url: String,
    /// Where a third party replays the finding: the route the run read.
    pub read_url: String,
    /// Where the release confirms its removal: the item route (bn-b9xy).
    /// `None` for a hold written before migration 30, whose `read_url` was
    /// the confirming read.
    pub confirm_url: Option<String>,
    /// Written only after the record is published and the finding verified.
    pub exposure: Option<Value>,
    /// A reproduction report citing the object was written.
    pub releasable: bool,
    pub release_run: Option<RunId>,
    /// `owed` while held; then the release's outcome.
    pub outcome: CleanupObjectOutcome,
    pub response_status: Option<u16>,
    pub confirm_status: Option<u16>,
}

impl HeldReproduction {
    /// The name engagement close and `run release` use: `RUN/round.N.primary`.
    pub fn name(&self) -> String {
        format!("{}/round.{}.primary", self.run_id.as_str(), self.round)
    }

    /// `held` until a release starts, then the release's outcome.
    pub fn state(&self) -> &'static str {
        match self.outcome {
            CleanupObjectOutcome::Owed => "held",
            CleanupObjectOutcome::InFlight => "in_flight",
            CleanupObjectOutcome::Complete => "released",
            CleanupObjectOutcome::Failed => "failed",
            CleanupObjectOutcome::Unknown | CleanupObjectOutcome::NotRequired => "unknown",
        }
    }
}

impl ExecutionStore<'_> {
    /// Hold the round's primary object before its round's `C` step. The row
    /// fixes the removal now, from the values recorded with the plant.
    pub(crate) fn hold_reproduction(
        &mut self,
        run: &RunId,
        round: u64,
        session: &str,
        removal_url: &str,
        read_url: &str,
        confirm_url: &str,
    ) -> Result<u64> {
        self.check_run(run)?;
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cleanup = cleanup_object(&tx, run, round, CleanupObjectRole::Primary)?
            .ok_or(StoreError::SelectorNotFound)?;
        if cleanup.ownership != CleanupOwnership::Established
            || cleanup.outcome != CleanupObjectOutcome::Owed
            || cleanup.cleanup_step.is_some()
        {
            return Err(StoreError::Conflict);
        }
        one(tx.execute(
            "INSERT INTO run_held_reproduction
                 (run_id, round, object, session, removal_url, read_url, confirm_url, outcome)
             VALUES (?1, ?2, 'primary', ?3, ?4, ?5, ?6, 'owed')",
            params![
                run.as_str(),
                round.to_string(),
                session,
                removal_url,
                read_url,
                confirm_url
            ],
        )?)?;
        let revision = advance(&tx, "run.held.hold", run.as_str())?;
        tx.commit()?;
        Ok(revision)
    }
}

impl Store {
    /// Mark a seeded run finalized, as publication would.
    #[cfg(test)]
    pub(crate) fn finalize_run_fixture(&mut self, run: &RunId) -> Result<()> {
        one(self.db.execute(
            "UPDATE runs SET state='finalized' WHERE id=?1",
            [run.as_str()],
        )?)
    }

    /// The object a run holds, if any.
    pub fn held_reproduction(&self, run: &RunId) -> Result<Option<HeldReproduction>> {
        Ok(held_rows(&self.db, Some(run), None, MIGRATIONS.len())?
            .into_iter()
            .next())
    }

    /// Every object the engagement's runs hold or held.
    pub fn held_reproductions(&self, engagement: &EngagementId) -> Result<Vec<HeldReproduction>> {
        held_rows(&self.db, None, Some(engagement), MIGRATIONS.len())
    }

    /// Write the exposure of a held object, once, after its run's record is
    /// published. The caller decides whether the finding is verified; the
    /// store only refuses a run that is not finalized, an object that is no
    /// longer held, or a second exposure.
    pub fn expose_reproduction(&mut self, run: &RunId, exposure: &Value) -> Result<u64> {
        if !exposure.is_object() {
            return Err(StoreError::Schema);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if load_run(&tx, run)?.state != RunState::Finalized {
            return Err(StoreError::Conflict);
        }
        let held = held_rows(&tx, Some(run), None, MIGRATIONS.len())?
            .into_iter()
            .next()
            .ok_or(StoreError::SelectorNotFound)?;
        if held.exposure.is_some() || held.outcome != CleanupObjectOutcome::Owed {
            return Err(StoreError::Conflict);
        }
        one(tx.execute(
            "UPDATE run_held_reproduction SET exposure=?3 WHERE run_id=?1 AND round=?2",
            params![run.as_str(), held.round.to_string(), super::json(exposure)?],
        )?)?;
        let revision = advance(&tx, "run.held.expose", run.as_str())?;
        tx.commit()?;
        Ok(revision)
    }

    /// Mark an exposed object releasable: a reproduction report that cites it
    /// was written. Sends nothing; only the operator's release removes it.
    /// Returns whether the mark is new.
    pub fn mark_releasable(&mut self, run: &RunId) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE run_held_reproduction SET releasable=1
             WHERE run_id=?1 AND releasable=0 AND exposure IS NOT NULL",
            [run.as_str()],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        advance(&tx, "run.held.releasable", run.as_str())?;
        tx.commit()?;
        Ok(true)
    }

    /// Settle a release run that never started: another release took the
    /// object first, so it sent nothing.
    pub fn abandon_release(&mut self, release: &RunId) -> Result<u64> {
        self.transition_run_without_steps(
            release,
            RELEASE_COMMAND,
            RunState::Declared,
            RunState::Finalized,
            crate::wire::Effect::None,
            Some(Cleanup::NotRequired),
            "run.release.abandon",
        )
    }

    /// Finalize a started release run with the effect its sends established.
    pub fn settle_release(&mut self, release: &RunId, effects: crate::wire::Effect) -> Result<u64> {
        self.transition_run_without_steps(
            release,
            RELEASE_COMMAND,
            RunState::Running,
            RunState::Finalized,
            effects,
            Some(Cleanup::NotRequired),
            "run.release.settle",
        )
    }

    /// Start the declared release run and put the held object in flight
    /// under it, in one transaction, before its removal is sent: a release
    /// killed after this point leaves the object named and unresolved.
    pub fn begin_release(&mut self, held: &RunId, release: &RunId) -> Result<u64> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = held_rows(&tx, Some(held), None, MIGRATIONS.len())?
            .into_iter()
            .next()
            .ok_or(StoreError::SelectorNotFound)?;
        if !matches!(
            row.outcome,
            CleanupObjectOutcome::Owed | CleanupObjectOutcome::Failed
        ) {
            return Err(StoreError::Conflict);
        }
        // The release run starts, its effects unknown, in the same
        // transaction that puts the object in flight: a release that cannot
        // take the object never starts, so it is never left running.
        super::transition_run_without_steps_in(
            &tx,
            release,
            RELEASE_COMMAND,
            RunState::Declared,
            RunState::Running,
            crate::wire::Effect::Unknown,
            Some(Cleanup::NotRequired),
        )?;
        advance(&tx, "run.release.start", release.as_str())?;
        one(tx.execute(
            "UPDATE run_held_reproduction
             SET outcome='in_flight', release_run=?3, response_status=NULL, confirm_status=NULL
             WHERE run_id=?1 AND round=?2",
            params![held.as_str(), row.round.to_string(), release.as_str()],
        )?)?;
        refresh_held_summary(&tx, held)?;
        let revision = advance(&tx, "run.held.release", held.as_str())?;
        tx.commit()?;
        Ok(revision)
    }

    /// Record the release's outcome and the holding run's cleanup summary
    /// with it.
    pub fn finish_release(
        &mut self,
        held: &RunId,
        release: &RunId,
        outcome: CleanupObjectOutcome,
        response_status: Option<u16>,
        confirm_status: Option<u16>,
    ) -> Result<Cleanup> {
        if !matches!(
            outcome,
            CleanupObjectOutcome::Complete
                | CleanupObjectOutcome::Failed
                | CleanupObjectOutcome::Unknown
        ) {
            return Err(StoreError::Conflict);
        }
        // A removal is complete only as an observed 204 with no read, or a
        // 2xx other than 204 whose read answered 404 or 410 (bn-37lp).
        let confirmed = match (response_status, confirm_status) {
            (Some(204), None) => true,
            (Some(status), Some(404 | 410)) => (200..300).contains(&status),
            _ => false,
        };
        if (outcome == CleanupObjectOutcome::Complete && !confirmed)
            || (confirm_status.is_some()
                && !response_status.is_some_and(|s| (200..300).contains(&s) && s != 204))
        {
            return Err(StoreError::Conflict);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = held_rows(&tx, Some(held), None, MIGRATIONS.len())?
            .into_iter()
            .next()
            .ok_or(StoreError::SelectorNotFound)?;
        if row.outcome != CleanupObjectOutcome::InFlight
            || row.release_run.as_ref() != Some(release)
        {
            return Err(StoreError::Conflict);
        }
        one(tx.execute(
            "UPDATE run_held_reproduction SET outcome=?3, response_status=?4, confirm_status=?5
             WHERE run_id=?1 AND round=?2",
            params![
                held.as_str(),
                row.round.to_string(),
                tag(outcome)?,
                response_status,
                confirm_status
            ],
        )?)?;
        let summary = refresh_held_summary(&tx, held)?;
        advance(&tx, "run.held.released", held.as_str())?;
        tx.commit()?;
        Ok(summary)
    }
}

/// The holding run's cleanup summary with the held object's outcome read
/// from its hold, recorded on the run so status, `next` and `run show` see a
/// released object as removed.
fn refresh_held_summary(db: &Connection, run: &RunId) -> Result<Cleanup> {
    let summary = held_cleanup_summary(db, run, MIGRATIONS.len())?;
    one(db.execute(
        "UPDATE runs SET cleanup=?1 WHERE id=?2",
        params![tag(summary)?, run.as_str()],
    )?)?;
    Ok(summary)
}

/// A run's cleanup outcomes per object, with each held object's outcome read
/// from its hold.
pub(super) fn held_cleanup_summary(
    db: &Connection,
    run: &RunId,
    schema_version: usize,
) -> Result<Cleanup> {
    let outcomes = overlaid_outcomes(db, run, schema_version)?;
    Ok(super::summarize_cleanup(&outcomes))
}

fn overlaid_outcomes(
    db: &Connection,
    run: &RunId,
    schema_version: usize,
) -> Result<Vec<CleanupObjectOutcome>> {
    let held = held_rows(db, Some(run), None, schema_version)?;
    Ok(cleanup_objects_at(db, run, schema_version)?
        .into_iter()
        .map(|object| {
            held.iter()
                .find(|held| {
                    object.object == CleanupObjectRole::Primary && held.round == object.round
                })
                .map_or(object.outcome, |held| held.outcome)
        })
        .collect())
}

type HeldRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    Option<String>,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

pub(super) fn held_rows(
    db: &Connection,
    run: Option<&RunId>,
    engagement: Option<&EngagementId>,
    schema_version: usize,
) -> Result<Vec<HeldReproduction>> {
    if schema_version < HELD_SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let confirm = if schema_version >= CONFIRM_URL_SCHEMA_VERSION {
        "h.confirm_url"
    } else {
        "NULL"
    };
    let mut query = db.prepare(&format!(
        "SELECT h.run_id, h.round, h.session, h.removal_url, h.read_url, h.exposure,
                h.releasable, h.release_run, h.outcome, h.response_status, h.confirm_status,
                c.object_id, {confirm}
         FROM run_held_reproduction h
         JOIN run_cleanup c ON c.run_id = h.run_id AND c.round = h.round AND c.object = h.object
         JOIN runs r ON r.id = h.run_id
         WHERE (?1 IS NULL OR h.run_id = ?1) AND (?2 IS NULL OR r.engagement_id = ?2)
         ORDER BY h.run_id, CAST(h.round AS INTEGER)"
    ))?;
    let rows = query
        .query_map(
            params![run.map(RunId::as_str), engagement.map(EngagementId::as_str)],
            |row| -> rusqlite::Result<HeldRow> {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                    row.get(9)?,
                    row.get(10)?,
                    row.get(11)?,
                    row.get(12)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(decode).collect()
}

fn decode(row: HeldRow) -> Result<HeldReproduction> {
    let status = |value: Option<i64>| {
        value
            .map(|value| u16::try_from(value).map_err(|_| StoreError::Decode))
            .transpose()
    };
    Ok(HeldReproduction {
        run_id: row.0.parse().map_err(|_| StoreError::Decode)?,
        round: row.1.parse().map_err(|_| StoreError::Decode)?,
        session: row.2,
        removal_url: row.3,
        read_url: row.4,
        exposure: row
            .5
            .map(|text| serde_json::from_str(&text).map_err(|_| StoreError::Decode))
            .transpose()?,
        releasable: row.6 == 1,
        release_run: row
            .7
            .map(|id| id.parse().map_err(|_| StoreError::Decode))
            .transpose()?,
        outcome: tag_value(&row.8)?,
        response_status: status(row.9)?,
        confirm_status: status(row.10)?,
        object_id: row.11.ok_or(StoreError::Decode)?,
        confirm_url: row.12,
    })
}
