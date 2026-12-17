//! Work links (migration 034, M3.6c): a coarse item in an external tracker
//! such as Bones, linked to a surface slice or a finding.
//!
//! A link is operational metadata only (INV-29). The store keeps the item's
//! ID as given and who linked it, never the item's state, and no lead, run,
//! finding or coverage read consults this table: closing or deleting the
//! external item changes nothing in Scourge. Rows are never changed or
//! removed.

use rusqlite::{Connection, params};
use serde::Serialize;

use super::{Result, Store, StoreError};
use crate::{
    ids::{EngagementId, LeadId, WireText},
    wire::Timestamp,
};

/// The schema that holds `work_links`.
pub(super) const SCHEMA_VERSION: usize = 34;

/// The most links one read returns; older links beyond it are counted.
pub const READ_LIMIT: usize = 256;

/// What a work link names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkTarget {
    /// Slice `index` of `of` (`handoff --slice K --of N`).
    Slice { index: usize, of: usize },
    /// The finding of a lead.
    Finding { lead: LeadId },
}

impl WorkTarget {
    fn kind(&self) -> &'static str {
        match self {
            Self::Slice { .. } => "slice",
            Self::Finding { .. } => "finding",
        }
    }

    fn stored(&self) -> String {
        match self {
            Self::Slice { index, of } => format!("{index}/{of}"),
            Self::Finding { lead } => lead.as_str().to_owned(),
        }
    }

    fn decode(kind: &str, target: &str) -> Option<Self> {
        match kind {
            "slice" => {
                let (index, of) = target.split_once('/')?;
                Some(Self::Slice {
                    index: index.parse().ok()?,
                    of: of.parse().ok()?,
                })
            }
            "finding" => Some(Self::Finding {
                lead: target.parse().ok()?,
            }),
            _ => None,
        }
    }

    /// The target as the CLI names it: `slice:K/N` or `finding:L-...`.
    pub fn label(&self) -> String {
        format!("{}:{}", self.kind(), self.stored())
    }
}

/// One recorded work link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkLink {
    pub target: WorkTarget,
    pub item: String,
    pub linked_by: String,
    pub recorded_at: String,
}

impl Store {
    /// Record one work link. The item and the author are trimmed and must
    /// not be empty; the caller checks that the target exists.
    pub fn add_work_link(
        &mut self,
        engagement: &EngagementId,
        target: &WorkTarget,
        item: &WireText,
        linked_by: &WireText,
    ) -> Result<WorkLink> {
        let item = item.as_str().trim();
        let linked_by = linked_by.as_str().trim();
        if item.is_empty() || item.len() > 512 || linked_by.is_empty() {
            return Err(StoreError::Decode);
        }
        let recorded_at = Timestamp::now_utc();
        let stored = target.stored();
        self.write("work.link", &stored, |tx| {
            tx.execute(
                "INSERT INTO work_links
                     (engagement_id, target_kind, target, item, linked_by, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    engagement.as_str(),
                    target.kind(),
                    stored,
                    item,
                    linked_by,
                    recorded_at.as_str(),
                ],
            )?;
            Ok(())
        })?;
        Ok(WorkLink {
            target: target.clone(),
            item: item.to_owned(),
            linked_by: linked_by.to_owned(),
            recorded_at: recorded_at.as_str().to_owned(),
        })
    }
}

/// The engagement's work links, newest first, at most [`READ_LIMIT`], and
/// the total count. A store from before the table has none.
pub(super) fn links(
    db: &Connection,
    engagement: &EngagementId,
    version: usize,
) -> Result<(Vec<WorkLink>, usize)> {
    if version < SCHEMA_VERSION {
        return Ok((Vec::new(), 0));
    }
    let total: i64 = db.query_row(
        "SELECT count(*) FROM work_links WHERE engagement_id=?",
        [engagement.as_str()],
        |row| row.get(0),
    )?;
    let mut query = db.prepare(
        "SELECT target_kind, target, item, linked_by, recorded_at
         FROM work_links WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
    )?;
    let links = query
        .query_map(params![engagement.as_str(), READ_LIMIT as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .map(|row| {
            let (kind, target, item, linked_by, recorded_at) = row?;
            Ok(WorkLink {
                target: WorkTarget::decode(&kind, &target).ok_or(StoreError::Decode)?,
                item,
                linked_by,
                recorded_at,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((
        links,
        usize::try_from(total).map_err(|_| StoreError::Decode)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canonical::Sha256Digest, store::read::ReadStore, wire::Artifact};

    #[test]
    fn links_round_trip_newest_first_and_are_immutable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite3");
        let mut store = Store::open(&path).unwrap();
        let engagement: EngagementId = "orders".parse().unwrap();
        let asset = Artifact {
            artifact_id: "a1".parse().unwrap(),
            digest: Sha256Digest::of(b"manifest"),
        };
        store
            .append_manifest(&engagement, &asset, &asset.digest)
            .unwrap();
        let text = |value: &str| -> WireText { value.parse().unwrap() };
        let finding = WorkTarget::Finding {
            lead: "L-1".parse().unwrap(),
        };
        let slice = WorkTarget::Slice { index: 2, of: 4 };
        store
            .add_work_link(&engagement, &slice, &text(" bn-1 "), &text("w1"))
            .unwrap();
        store
            .add_work_link(&engagement, &finding, &text("bn-2"), &text("w2"))
            .unwrap();
        assert!(matches!(
            store.add_work_link(&engagement, &slice, &text(" "), &text("w1")),
            Err(StoreError::Decode)
        ));

        let reader = ReadStore::open(&path).unwrap();
        let (links, total) = reader
            .snapshot(|snapshot| snapshot.scope(engagement.clone())?.work_links())
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(links[0].target, finding);
        assert_eq!(links[0].target.label(), "finding:L-1");
        assert_eq!(links[1].target.label(), "slice:2/4");
        assert_eq!(links[1].item, "bn-1");

        let db = Connection::open(&path).unwrap();
        for sql in ["UPDATE work_links SET item='x'", "DELETE FROM work_links"] {
            let error = db.execute(sql, []).unwrap_err().to_string();
            assert!(error.contains("a work link is immutable"), "{error}");
        }
    }
}
