//! Local repair of the derived verification index (plan §9.4).
//!
//! The chain is the write-ahead publication ledger plus the record originals
//! in the evidence store. The `verifications` rows and each engagement's head
//! are derived from it. When they are damaged, [`Store::rebuild_verification_index`]
//! reads every completed intent of one engagement in order, reads each record
//! original through the caller's reader, checks its digest, its position and
//! its link to the one before it, and only then rewrites the derived rows in
//! one transaction.
//!
//! Nothing else is touched: runs, unknown effects, cleanup obligations,
//! pending and superseded intents, staged candidates, leads and the existing
//! audit history stay byte for byte as they were. A broken chain or an
//! original that cannot be read changes nothing and is reported as an
//! integrity failure; the repair never invents, deletes or completes a record.
//!
//! The one other row a repair may remove is the engagement revision that an
//! `engagement stop` before bn-2vqc indexed by copying the head row (see
//! [`stop_copy`]). That row named a manifest whose own canonical revision is
//! the one before it, so every linked read of the engagement failed as an
//! integrity failure. The repair drops it and moves the stop fence back to the
//! revision the stop actually fenced, in the same transaction.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::{Result, Store, StoreError, advance, chain_intact, integer, one, unsigned};
use crate::{
    canonical::{self, Sha256Digest},
    ids::{ArtifactId, EngagementId, LeadId, RunId, VerificationId},
    wire::{Checkpoint, VerificationV1},
};

/// The index's immutability triggers, as version 20 defines them. A rebuild
/// lifts them inside its transaction and installs these exact definitions
/// again, so a repair also restores a trigger that damage removed. A test
/// compares them with a freshly migrated store.
pub(super) const INDEX_TRIGGERS: [(&str, &str); 3] = [
    (
        "verification_insert",
        r#"CREATE TRIGGER verification_insert
BEFORE INSERT ON verifications
WHEN NOT EXISTS (
    SELECT 1
    FROM publication_intents i
    JOIN engagements e ON e.id = i.engagement_id
    WHERE i.id = NEW.intent_id
      AND i.state = 'pending'
      AND i.artifact_id IS NULL
      AND i.engagement_id = NEW.engagement_id
      AND i.run_id = NEW.run_id
      AND i.record_id = NEW.record_id
      AND i.record_digest = NEW.record_digest
      AND i.part_index = NEW.part_index
      AND i.part_of = NEW.part_of
      AND i.expected_sequence + 1 = NEW.sequence
      AND e.head_sequence = i.expected_sequence
      AND e.head_digest IS i.expected_digest
)
  OR (NEW.part_index > 1 AND NOT EXISTS (
      SELECT 1 FROM verifications previous
      WHERE previous.engagement_id = NEW.engagement_id
        AND previous.run_id = NEW.run_id
        AND previous.part_index = NEW.part_index - 1
        AND previous.part_of = NEW.part_of
        AND previous.sequence + 1 = NEW.sequence
  ))
BEGIN
    SELECT RAISE(ABORT, 'invalid verification publication');
END"#,
    ),
    (
        "verification_no_update",
        r#"CREATE TRIGGER verification_no_update
BEFORE UPDATE ON verifications
BEGIN
    SELECT RAISE(ABORT, 'verification index is immutable');
END"#,
    ),
    (
        "verification_no_delete",
        r#"CREATE TRIGGER verification_no_delete
BEFORE DELETE ON verifications
BEGIN
    SELECT RAISE(ABORT, 'verification index is immutable');
END"#,
    ),
];

const INDEX_REBUILD: &str = "repair.index";

/// Why an original could not be supplied to the rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginalError {
    /// The evidence store does not hold the artifact, or it fails its own
    /// integrity check. The chain is broken at that record.
    Missing,
    /// The evidence store could not answer. Nothing is known about the
    /// record; the repair is retryable.
    Unavailable,
}

/// The first place the chain stops being a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainFault {
    /// No completed publication intent holds this sequence.
    Gap { sequence: u64 },
    /// The intent's predecessor is not the record before it.
    BrokenLink { sequence: u64 },
    /// The original the intent names is absent from the evidence store.
    MissingOriginal {
        sequence: u64,
        artifact_id: ArtifactId,
    },
    /// The original's bytes do not hash to the intent's digest, or do not
    /// describe the record, run, lead, engagement and position it names.
    RecordMismatch { sequence: u64 },
}

impl ChainFault {
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Gap { sequence }
            | Self::BrokenLink { sequence }
            | Self::MissingOriginal { sequence, .. }
            | Self::RecordMismatch { sequence } => *sequence,
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::Gap { .. } => "gap",
            Self::BrokenLink { .. } => "broken-link",
            Self::MissingOriginal { .. } => "missing-original",
            Self::RecordMismatch { .. } => "record-mismatch",
        }
    }
}

#[derive(Debug)]
pub enum RebuildError {
    /// The chain or an original is not intact. Nothing was changed.
    Chain(ChainFault),
    /// The evidence store could not be read. Nothing was changed.
    OriginalsUnavailable,
    Store(StoreError),
}

impl From<StoreError> for RebuildError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for RebuildError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

/// One record of the rebuilt index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRecord {
    pub sequence: u64,
    pub record_id: VerificationId,
    pub record_digest: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRebuild {
    pub engagement: EngagementId,
    pub head: Checkpoint,
    pub records: Vec<IndexedRecord>,
    /// The store revision that carries the repair; `None` when the index
    /// already matched its chain and nothing was written.
    pub revision: Option<u64>,
    /// How many index rows the repair wrote.
    pub rows_written: usize,
    /// The copied engagement revision row a pre-bn-2vqc stop left behind,
    /// if this repair removed one.
    pub dropped_stop_copy: Option<StopCopy>,
}

/// An engagement revision row that `engagement stop` before bn-2vqc indexed
/// as a copy of the head row, and that a repair removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopCopy {
    /// The removed engagement revision.
    pub dropped_revision: u64,
    /// The revision the stop fence now names: the one the copy duplicated.
    pub fenced_revision: u64,
}

struct LinkedIntent {
    intent_id: String,
    run_id: RunId,
    record_id: VerificationId,
    record_digest: Sha256Digest,
    expected_sequence: u64,
    expected_digest: Option<Sha256Digest>,
    artifact_id: ArtifactId,
    part_index: u64,
    part_of: u64,
}

struct Derived {
    row: LinkedIntent,
    lead_id: LeadId,
}

impl Store {
    /// Rebuild one engagement's verification index and head from its chain.
    ///
    /// `original` returns the exact stored bytes of a record artifact. A
    /// repeat call on an intact index writes nothing. A call that fails at
    /// any point, including a process kill, leaves the index exactly as it
    /// was, so the same call can be retried.
    pub fn rebuild_verification_index(
        &mut self,
        engagement: &EngagementId,
        original: impl FnMut(&ArtifactId) -> std::result::Result<Vec<u8>, OriginalError>,
    ) -> std::result::Result<IndexRebuild, RebuildError> {
        self.rebuild_verification_index_with(engagement, original, |_| Ok(()))
    }

    /// As [`Self::rebuild_verification_index`], calling `step` after each
    /// write statement inside the transaction. A failure there rolls the
    /// whole repair back.
    pub(crate) fn rebuild_verification_index_with(
        &mut self,
        engagement: &EngagementId,
        mut original: impl FnMut(&ArtifactId) -> std::result::Result<Vec<u8>, OriginalError>,
        mut step: impl FnMut(usize) -> Result<()>,
    ) -> std::result::Result<IndexRebuild, RebuildError> {
        // Read the originals outside any write transaction: the evidence
        // store can be slow and must not hold the coordination writer.
        let intents = linked_intents(&self.db, engagement)?;
        let derived = check_chain(engagement, intents, &mut original)?;

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A publication may have completed while the originals were read.
        let again = linked_intents(&tx, engagement)?;
        if again.len() != derived.len()
            || again
                .iter()
                .zip(&derived)
                .any(|(a, b)| a.intent_id != b.row.intent_id)
        {
            return Err(StoreError::Conflict.into());
        }
        let records = derived
            .iter()
            .map(|d| IndexedRecord {
                sequence: d.row.expected_sequence + 1,
                record_id: d.row.record_id.clone(),
                record_digest: d.row.record_digest.clone(),
            })
            .collect::<Vec<_>>();
        let head = Checkpoint {
            engagement: engagement.clone(),
            sequence: u64::try_from(records.len()).map_err(|_| StoreError::CounterRange)?,
            record_digest: records.last().map(|r| r.record_digest.clone()),
        };
        let copy = stop_copy(&tx, engagement)?;
        let index_intact = index_matches(&tx, engagement, &derived, &head)?;
        if index_intact && copy.is_none() {
            return Ok(IndexRebuild {
                engagement: engagement.clone(),
                head,
                records,
                revision: None,
                rows_written: 0,
                dropped_stop_copy: None,
            });
        }

        let mut steps = 0;
        let mut tick = |steps: &mut usize| -> Result<()> {
            *steps += 1;
            step(*steps)
        };
        tx.execute_batch("PRAGMA defer_foreign_keys=ON")?;
        if !index_intact {
            // The index is immutable by trigger. A rebuild is the one writer
            // that may replace it, so it lifts exactly those triggers inside
            // this transaction and restores their stored definitions before
            // commit. SQLite DDL rolls back with the transaction.
            for (name, _) in INDEX_TRIGGERS {
                tx.execute_batch(&format!("DROP TRIGGER IF EXISTS {name}"))?;
            }
            tx.execute(
                "UPDATE engagements SET head_sequence=0, head_digest=NULL WHERE id=?",
                [engagement.as_str()],
            )?;
            tick(&mut steps)?;
            tx.execute(
                "DELETE FROM verifications WHERE engagement_id=?",
                [engagement.as_str()],
            )?;
            tick(&mut steps)?;
            for d in &derived {
                tx.execute(
                    "INSERT INTO verifications (record_id, engagement_id, sequence, run_id, lead_id,
                         artifact_id, record_digest, intent_id, part_index, part_of)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    params![
                        d.row.record_id.as_str(),
                        engagement.as_str(),
                        integer(d.row.expected_sequence + 1)?,
                        d.row.run_id.as_str(),
                        d.lead_id.as_str(),
                        d.row.artifact_id.as_str(),
                        d.row.record_digest.as_str(),
                        d.row.intent_id,
                        integer(d.row.part_index)?,
                        integer(d.row.part_of)?,
                    ],
                )?;
                tick(&mut steps)?;
            }
            tx.execute(
                "UPDATE engagements SET head_sequence=?, head_digest=? WHERE id=?",
                params![
                    integer(head.sequence)?,
                    head.record_digest.as_ref().map(|d| d.as_str()),
                    engagement.as_str()
                ],
            )?;
            tick(&mut steps)?;
            for (_, sql) in INDEX_TRIGGERS {
                tx.execute_batch(sql)?;
            }
        }
        if let Some(copy) = copy {
            // Move the fence back to the revision the stop fenced, then drop
            // the copy that named it a second time.
            one(tx.execute(
                "UPDATE engagement_stops SET stopped_revision=?2
                 WHERE engagement_id=?1 AND stopped_revision=?3",
                params![
                    engagement.as_str(),
                    integer(copy.fenced_revision)?,
                    integer(copy.dropped_revision)?
                ],
            )?)?;
            tick(&mut steps)?;
            one(tx.execute(
                "DELETE FROM engagement_revisions WHERE engagement_id=? AND revision=?",
                params![engagement.as_str(), integer(copy.dropped_revision)?],
            )?)?;
            tick(&mut steps)?;
            if stop_copy(&tx, engagement)?.is_some() {
                return Err(StoreError::Integrity.into());
            }
        }
        if index_triggers(&tx)?.len() != INDEX_TRIGGERS.len() || !chain_intact(&tx, engagement)? {
            return Err(StoreError::Integrity.into());
        }
        let revision = advance(&tx, INDEX_REBUILD, engagement.as_str())?;
        tx.commit()?;
        Ok(IndexRebuild {
            engagement: engagement.clone(),
            head,
            rows_written: if index_intact { 0 } else { records.len() },
            records,
            revision: Some(revision),
            dropped_stop_copy: copy,
        })
    }
}

pub(super) fn index_triggers(db: &Connection) -> Result<Vec<(String, String)>> {
    let mut query = db.prepare(
        "SELECT name, sql FROM sqlite_schema
         WHERE type='trigger' AND tbl_name='verifications' ORDER BY name",
    )?;
    Ok(query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn linked_intents(db: &Connection, engagement: &EngagementId) -> Result<Vec<LinkedIntent>> {
    // The engagement must exist; an unknown one is not an empty chain.
    db.query_row(
        "SELECT 1 FROM engagements WHERE id=?",
        [engagement.as_str()],
        |_| Ok(()),
    )
    .map_err(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => StoreError::SelectorNotFound,
        other => other.into(),
    })?;
    let mut query = db.prepare(
        "SELECT id, run_id, record_id, record_digest, expected_sequence, expected_digest, artifact_id,
                part_index, part_of
         FROM publication_intents
         WHERE engagement_id=? AND state='complete'
         ORDER BY expected_sequence, id",
    )?;
    let rows = query
        .query_map([engagement.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                (row.get::<_, i64>(7)?, row.get::<_, i64>(8)?),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(
            |(intent_id, run, record, digest, sequence, expected, artifact, (index, of))| {
                Ok(LinkedIntent {
                    intent_id,
                    run_id: run.parse().map_err(|_| StoreError::Integrity)?,
                    record_id: record.parse().map_err(|_| StoreError::Integrity)?,
                    record_digest: digest.parse().map_err(|_| StoreError::Integrity)?,
                    expected_sequence: unsigned(sequence)?,
                    expected_digest: expected
                        .map(Sha256Digest::try_from)
                        .transpose()
                        .map_err(|_| StoreError::Integrity)?,
                    artifact_id: artifact
                        .ok_or(StoreError::Integrity)?
                        .parse()
                        .map_err(|_| StoreError::Integrity)?,
                    part_index: unsigned(index)?,
                    part_of: unsigned(of)?,
                })
            },
        )
        .collect()
}

/// Walk the chain from sequence 1, reading and checking each original.
fn check_chain(
    engagement: &EngagementId,
    intents: Vec<LinkedIntent>,
    original: &mut impl FnMut(&ArtifactId) -> std::result::Result<Vec<u8>, OriginalError>,
) -> std::result::Result<Vec<Derived>, RebuildError> {
    let mut derived: Vec<Derived> = Vec::with_capacity(intents.len());
    let mut previous: Option<Sha256Digest> = None;
    for (position, row) in intents.into_iter().enumerate() {
        let sequence = position as u64 + 1;
        if row.expected_sequence + 1 != sequence {
            return Err(RebuildError::Chain(ChainFault::Gap { sequence }));
        }
        if row.expected_digest != previous {
            return Err(RebuildError::Chain(ChainFault::BrokenLink { sequence }));
        }
        let bytes = match original(&row.artifact_id) {
            Ok(bytes) => bytes,
            Err(OriginalError::Missing) => {
                return Err(RebuildError::Chain(ChainFault::MissingOriginal {
                    sequence,
                    artifact_id: row.artifact_id,
                }));
            }
            Err(OriginalError::Unavailable) => return Err(RebuildError::OriginalsUnavailable),
        };
        let mismatch = || RebuildError::Chain(ChainFault::RecordMismatch { sequence });
        if Sha256Digest::of(&bytes) != row.record_digest {
            return Err(mismatch());
        }
        let record: VerificationV1 =
            canonical::from_canonical_slice(&bytes).map_err(|_| mismatch())?;
        if record.engagement != *engagement
            || record.sequence != sequence
            || record.record_id != row.record_id
            || record.run_id != row.run_id
            || record.prev_record_digest != previous
            || record
                .part
                .as_ref()
                .map_or((1, 1), |part| (part.index, part.of))
                != (row.part_index, row.part_of)
        {
            return Err(mismatch());
        }
        previous = Some(row.record_digest.clone());
        derived.push(Derived {
            lead_id: record.lead_id,
            row,
        });
    }
    Ok(derived)
}

fn index_matches(
    tx: &Transaction<'_>,
    engagement: &EngagementId,
    derived: &[Derived],
    head: &Checkpoint,
) -> Result<bool> {
    let (sequence, digest): (i64, Option<String>) = tx.query_row(
        "SELECT head_sequence, head_digest FROM engagements WHERE id=?",
        [engagement.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if unsigned(sequence)? != head.sequence
        || digest.as_deref() != head.record_digest.as_ref().map(Sha256Digest::as_str)
    {
        return Ok(false);
    }
    let mut query = tx.prepare(
        "SELECT record_id, sequence, run_id, lead_id, artifact_id, record_digest, intent_id,
                part_index, part_of
         FROM verifications WHERE engagement_id=? ORDER BY sequence",
    )?;
    let stored = query
        .query_map([engagement.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let wanted = derived
        .iter()
        .map(|d| {
            Ok((
                d.row.record_id.as_str().to_owned(),
                integer(d.row.expected_sequence + 1)?,
                d.row.run_id.as_str().to_owned(),
                d.lead_id.as_str().to_owned(),
                d.row.artifact_id.as_str().to_owned(),
                d.row.record_digest.as_str().to_owned(),
                d.row.intent_id.clone(),
                integer(d.row.part_index)?,
                integer(d.row.part_of)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(stored == wanted && chain_intact(tx, engagement)?)
}

/// The engagement revision row that `engagement stop` before bn-2vqc indexed
/// as a copy of the head, if this engagement still carries one.
///
/// That stop inserted row `r = head + 1` with the head row's manifest
/// artifact, manifest digest and pass digest, and fenced `r`. A row is taken
/// to be that copy only when all of these hold:
///
/// - the stop fence names it, and it is the engagement's latest revision;
/// - the row before it names the same manifest artifact, manifest digest and
///   pass digest. A manifest's canonical bytes carry its own revision, so no
///   operator amendment can index one manifest at two revisions: the row
///   carries nothing its predecessor does not, and can never be read;
/// - an `engagement.stop` is in the audit history of this engagement;
/// - no request key was admitted against it (a stop admits nothing).
///
/// Anything else, such as a copy that a later amendment or resume buried
/// under a newer revision, is left alone and stays visible as an integrity
/// failure.
fn stop_copy(db: &Connection, engagement: &EngagementId) -> Result<Option<StopCopy>> {
    let revision: Option<i64> = db
        .query_row(
            "SELECT s.stopped_revision
             FROM engagement_stops s
             JOIN engagement_revisions c
               ON c.engagement_id = s.engagement_id AND c.revision = s.stopped_revision
             JOIN engagement_revisions p
               ON p.engagement_id = s.engagement_id AND p.revision = s.stopped_revision - 1
             WHERE s.engagement_id = ?1
               AND c.manifest_artifact_id = p.manifest_artifact_id
               AND c.manifest_digest = p.manifest_digest
               AND c.pass_digest = p.pass_digest
               AND c.revision = (SELECT MAX(revision) FROM engagement_revisions
                                 WHERE engagement_id = ?1)
               AND EXISTS (SELECT 1 FROM audit_events
                           WHERE operation = 'engagement.stop' AND subject = ?1)
               AND NOT EXISTS (SELECT 1 FROM request_keys k
                               WHERE k.engagement_id = ?1
                                 AND k.engagement_revision = c.revision)",
            [engagement.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    revision
        .map(|revision| {
            let dropped_revision = unsigned(revision)?;
            Ok(StopCopy {
                dropped_revision,
                fenced_revision: dropped_revision - 1,
            })
        })
        .transpose()
}
