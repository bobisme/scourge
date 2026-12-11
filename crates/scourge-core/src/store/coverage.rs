//! Discovery-added coverage cells (migration 031) and the coordination rows a
//! coverage read derives cell states from. The store keeps no cell state:
//! [`crate::coverage::derive`] recomputes it on every read.

use rusqlite::{Connection, params};

use super::{Result, Store, StoreError};
use crate::{
    coverage::{CellKey, Declared, DiscoveredCell, DiscoveryRefusal, Operation, check_discovered},
    ids::{EngagementId, LeadId, RunId, WireText},
    wire::Timestamp,
};

/// The schema that holds `coverage_cells`.
pub(super) const SCHEMA_VERSION: usize = 31;

/// A cell discovery adds beyond the declared ones. The reason is required:
/// a cell nobody can explain is never added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCoverageCell {
    pub engagement: EngagementId,
    pub resource: WireText,
    pub operation: Operation,
    pub owner: WireText,
    /// `None` is no login.
    pub actor: Option<WireText>,
    pub reason: WireText,
    pub added_by: WireText,
}

impl Store {
    /// Record one discovery-added cell with its reason, checked against the
    /// declaration first ([`check_discovered`]). Reason and author are
    /// trimmed of all whitespace and must not be empty. Each refusal is
    /// [`StoreError::CoverageCellRefused`] with its own cause, and nothing
    /// is written. Rows are never changed or removed.
    pub fn add_coverage_cell(
        &mut self,
        cell: &NewCoverageCell,
        declared: &Declared<'_>,
    ) -> Result<u64> {
        let reason = cell.reason.as_str().trim();
        let added_by = cell.added_by.as_str().trim();
        if reason.is_empty() || added_by.is_empty() {
            return Err(StoreError::CoverageCellRefused(
                DiscoveryRefusal::ReasonRequired,
            ));
        }
        let key = CellKey {
            resource: cell.resource.as_str().to_owned(),
            operation: cell.operation,
            owner: cell.owner.as_str().to_owned(),
            actor: cell.actor.as_ref().map(|actor| actor.as_str().to_owned()),
        };
        check_discovered(declared, &key).map_err(StoreError::CoverageCellRefused)?;
        let recorded_at = Timestamp::now_utc();
        self.write("coverage.cell", cell.resource.as_str(), |tx| {
            tx.execute(
                "INSERT INTO coverage_cells
                     (engagement_id, resource, operation, owner, actor, reason, added_by, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    cell.engagement.as_str(),
                    cell.resource.as_str(),
                    cell.operation.as_str(),
                    cell.owner.as_str(),
                    cell.actor.as_ref().map(WireText::as_str),
                    reason,
                    added_by,
                    recorded_at.as_str(),
                ],
            )?;
            Ok(())
        })
    }
}

/// Every discovery-added cell of the engagement, in the order recorded. A
/// store from before the table has none.
pub(super) fn discovered(
    db: &Connection,
    engagement: &EngagementId,
    version: usize,
) -> Result<Vec<DiscoveredCell>> {
    if version < SCHEMA_VERSION {
        return Ok(Vec::new());
    }
    let mut query = db.prepare(
        "SELECT resource, operation, owner, actor, reason, added_by, recorded_at
         FROM coverage_cells WHERE engagement_id=? ORDER BY id",
    )?;
    query
        .query_map([engagement.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?
        .map(|row| {
            let (resource, operation, owner, actor, reason, added_by, recorded_at) = row?;
            Ok(DiscoveredCell {
                key: CellKey {
                    resource,
                    operation: Operation::parse(&operation).ok_or(StoreError::Decode)?,
                    owner,
                    actor,
                },
                reason,
                added_by,
                recorded_at,
            })
        })
        .collect()
}

/// One run linked to a lead, before its effects are derived.
pub(super) struct LinkedRun {
    pub id: RunId,
    pub command: Option<String>,
}

/// The runs linked to `lead`: each run whose published record names the
/// lead, and each unpublished run whose request key named the lead when it
/// was accepted. In run ID order.
pub(super) fn linked_runs(
    db: &Connection,
    engagement: &EngagementId,
    lead: &LeadId,
    request_keys: bool,
) -> Result<Vec<LinkedRun>> {
    let keyed = if request_keys {
        "UNION SELECT q.run_id FROM request_keys q
         WHERE q.engagement_id=?1 AND q.lead_id=?2
           AND NOT EXISTS (SELECT 1 FROM verifications v WHERE v.run_id=q.run_id)"
    } else {
        ""
    };
    let command = if request_keys {
        "(SELECT q.command FROM request_keys q WHERE q.run_id=r.id)"
    } else {
        "NULL"
    };
    let sql = format!(
        "SELECT r.id, {command}
         FROM runs r
         WHERE r.engagement_id=?1 AND r.id IN (
             SELECT v.run_id FROM verifications v WHERE v.engagement_id=?1 AND v.lead_id=?2
             {keyed}
         )
         ORDER BY r.id"
    );
    let mut query = db.prepare(&sql)?;
    query
        .query_map(params![engagement.as_str(), lead.as_str()], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?
        .map(|row| {
            let (id, command) = row?;
            Ok(LinkedRun {
                id: id.parse().map_err(|_| StoreError::Decode)?,
                command,
            })
        })
        .collect()
}
