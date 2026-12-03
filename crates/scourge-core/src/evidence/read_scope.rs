//! Reuse current record metadata within one read operation at one case head.

use std::{cell::RefCell, collections::HashMap, time::Instant};

use serde_json::Value;

use super::{
    ARTIFACT_SNAPSHOT_TIMEOUT, Artifact, Evidence, EvidenceError, Read, Result, Withdrawal,
    snapshot,
};
use crate::ids::ArtifactId;

const MAX_CACHED_RECORDS: usize = 256;
const MAX_CACHED_BYTES: usize = 8 * 1024 * 1024;

/// The caller must finish the scope before using its result. Investigation
/// answers every miss at the current case head. The final uncached read ties
/// cached metadata to the current head even if all late lookups were hits.
/// Every original byte read still goes through Investigation's selector.
pub(crate) struct ReadScope<'a> {
    evidence: &'a Evidence,
    metadata: RefCell<SnapshotMetadata>,
}

impl<'a> ReadScope<'a> {
    pub(crate) fn new(evidence: &'a Evidence) -> Self {
        Self {
            evidence,
            metadata: RefCell::new(SnapshotMetadata::default()),
        }
    }

    pub(crate) fn read(&self, id: &ArtifactId) -> Result<Read> {
        self.evidence.read_with(id, |id| {
            self.artifact_snapshot_until(id, Instant::now() + ARTIFACT_SNAPSHOT_TIMEOUT)
        })
    }

    pub(crate) fn read_labeled(&self, id: &ArtifactId) -> Result<(Read, Option<Withdrawal>)> {
        self.evidence.read_labeled_with(id, |id| {
            self.evidence.artifact_snapshot_labeled(
                id,
                Instant::now() + ARTIFACT_SNAPSHOT_TIMEOUT,
                |id, until| {
                    self.metadata
                        .borrow_mut()
                        .show(id, || self.evidence.show_until(id, until))
                },
            )
        })
    }

    pub(super) fn artifact_snapshot_until(
        &self,
        id: &ArtifactId,
        deadline: Instant,
    ) -> Result<(Artifact, Value)> {
        self.evidence
            .artifact_snapshot_with(id, deadline, |id, until| {
                self.metadata
                    .borrow_mut()
                    .show(id, || self.evidence.show_until(id, until))
            })
    }

    pub(crate) fn finish(self) -> Result<()> {
        let deadline = self.evidence.backend.deadline();
        self.finish_until(deadline)
    }

    pub(super) fn finish_until(self, deadline: Instant) -> Result<()> {
        self.metadata.into_inner().finish(|id| {
            self.evidence
                .show_until(id, deadline.min(self.evidence.backend.deadline()))
        })
    }
}

#[derive(Default)]
struct SnapshotMetadata {
    anchor: Option<(String, Value)>,
    records: HashMap<String, Value>,
    bytes: usize,
}

impl SnapshotMetadata {
    fn show(&mut self, id: &str, fetch: impl FnOnce() -> Result<Value>) -> Result<Value> {
        if let Some(record) = self.records.get(id) {
            return Ok(record.clone());
        }
        let record = fetch()?;
        let head = snapshot(&record)?;
        if let Some((_, expected)) = &self.anchor {
            if &head != expected {
                return Err(EvidenceError::ChangedSnapshot);
            }
        } else {
            self.anchor = Some((id.to_owned(), head));
        }
        if self.records.len() < MAX_CACHED_RECORDS && self.bytes < MAX_CACHED_BYTES {
            let size = serde_json::to_vec(&record)
                .map_err(|_| EvidenceError::Protocol)?
                .len();
            if size <= MAX_CACHED_BYTES - self.bytes {
                self.bytes += size;
                self.records.insert(id.to_owned(), record.clone());
            }
        }
        Ok(record)
    }

    fn finish(self, fetch: impl FnOnce(&str) -> Result<Value>) -> Result<()> {
        if let Some((id, head)) = self.anchor
            && snapshot(&fetch(&id)?)? != head
        {
            return Err(EvidenceError::ChangedSnapshot);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::canonical::Sha256Digest;

    #[test]
    fn full_cache_still_fetches_and_checks_uncached_records() {
        let head = format!("sha256:{}", Sha256Digest::of(b"head").as_str());
        let reply = json!({"snapshot": {"head_hash": head, "sequence": 1}});
        let mut cache = SnapshotMetadata::default();
        for index in 0..MAX_CACHED_RECORDS {
            cache
                .show(&index.to_string(), || Ok(reply.clone()))
                .unwrap();
        }
        for _ in 0..2 {
            cache.show("extra", || Ok(reply.clone())).unwrap();
        }
        let mut changed = reply.clone();
        changed["snapshot"]["sequence"] = json!(2);
        assert!(matches!(
            cache.show("extra", || Ok(changed)),
            Err(EvidenceError::ChangedSnapshot)
        ));

        let mut cache = SnapshotMetadata::default();
        let mut large = reply.clone();
        large["body"] = json!("x".repeat(MAX_CACHED_BYTES));
        cache.show("large", || Ok(large)).unwrap();
        assert!(matches!(
            cache.show("large", || Err(EvidenceError::Missing)),
            Err(EvidenceError::Missing)
        ));
    }
}
