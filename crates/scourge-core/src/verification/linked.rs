//! A run whose rounds are published as linked records
//! ([record-round-limit.md](../../../../docs/adr/record-round-limit.md)).
//!
//! One record is one Investigation derivation, and the pinned Investigation
//! takes at most 64 inputs, so one record cites at most a few rounds
//! ([`crate::rounds::RecordRoundLimit`]). A longer run is written as several
//! records that share its `run_id`. Each carries `part {index, of,
//! first_round, last_round}` and one contiguous slice of the run's rounds,
//! keeps the rounds' run-wide numbers and is re-evaluable on its own. The
//! parts of a run take consecutive chain sequences.
//!
//! Every reader judges the run, never the part (plan §5.1, §5.3). This module
//! is the one place that groups a chain's records into runs and refuses a
//! run with a missing, duplicated or out-of-order part. Such a run is broken:
//! it is never read as a shorter run. A run of one record has no `part` and
//! reads exactly as it always did.

use crate::wire::{
    Artifact, Exposure, OracleResult, RecordKind, Reproduction, Round, RoundPhase, VerificationV1,
};

/// Why a chain's records do not form whole runs. Every reader maps this to
/// `INTEGRITY_FAILURE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// A run's parts stop before its last part, or a part is absent.
    #[error("a part of a linked run is missing")]
    MissingPart,
    /// A part repeats, or two runs share one run ID.
    #[error("a part of a linked run is duplicated")]
    DuplicatePart,
    /// A part is not the chain successor of the one before it, or its rounds
    /// do not continue the run's.
    #[error("the parts of a linked run are out of order")]
    OutOfOrder,
    /// The parts disagree on something that belongs to the whole run.
    #[error("the parts of a linked run disagree")]
    Mismatch,
}

/// One run as every reader sees it: its records in chain order and the view
/// that judges them together.
#[derive(Clone, Debug)]
pub struct LinkedRun<'a> {
    parts: Vec<&'a (Artifact, VerificationV1)>,
    record: VerificationV1,
}

impl<'a> LinkedRun<'a> {
    /// The run's last record. The status record S and the deciding record D
    /// name it, and a retest names it as its baseline.
    pub fn artifact(&self) -> &'a Artifact {
        &self.parts.last().expect("a run has a record").0
    }

    /// The run judged as one record: every part's rounds in order, with the
    /// result, exposure and reproduction they give together, under the last
    /// part's record ID and sequence. For a run of one record it is that
    /// record.
    pub fn record(&self) -> &VerificationV1 {
        &self.record
    }

    /// The run's records in chain order.
    pub fn parts(&self) -> &[&'a (Artifact, VerificationV1)] {
        &self.parts
    }

    /// Whether the run was published as more than one record.
    pub fn is_linked(&self) -> bool {
        self.parts.len() > 1
    }
}

/// Group a chain's records, given in sequence order, into runs. A record
/// without `part` is a run by itself. The parts of a linked run must be
/// consecutive on the chain, start at part 1 and round 1, continue each
/// other's rounds and end at their declared last part.
pub fn runs(records: &[(Artifact, VerificationV1)]) -> Result<Vec<LinkedRun<'_>>, LinkError> {
    let mut runs = Vec::new();
    let mut open: Vec<&(Artifact, VerificationV1)> = Vec::new();
    // Run IDs of linked runs, and of runs of one record. The store keeps run
    // IDs of single records unique itself (`UNIQUE (run_id, part_index)`);
    // here a run ID may not be shared by a linked run and any other record.
    let mut linked = std::collections::BTreeSet::new();
    let mut single = std::collections::BTreeSet::new();
    for entry in records {
        let record = &entry.1;
        if let Some(part) = &record.part
            && (part.first_round > part.last_round
                || part.index == 0
                || part.index > part.of
                || part.of < 2
                || !rounds_numbered(record, part.first_round, part.last_round))
        {
            return Err(LinkError::Mismatch);
        }
        match (open.last(), &record.part) {
            (None, None) => {
                if linked.contains(&record.run_id) {
                    return Err(LinkError::DuplicatePart);
                }
                single.insert(record.run_id.clone());
                runs.push(LinkedRun {
                    parts: vec![entry],
                    record: record.clone(),
                });
            }
            (None, Some(part)) => {
                if part.index != 1 {
                    return Err(if linked.contains(&record.run_id) {
                        LinkError::DuplicatePart
                    } else {
                        LinkError::MissingPart
                    });
                }
                if part.first_round != 1 {
                    return Err(LinkError::OutOfOrder);
                }
                if single.contains(&record.run_id) || !linked.insert(record.run_id.clone()) {
                    return Err(LinkError::DuplicatePart);
                }
                open.push(entry);
            }
            (Some(_), None) => return Err(LinkError::MissingPart),
            (Some((previous_artifact, previous)), Some(part)) => {
                let before = previous.part.as_ref().expect("an open run has parts");
                if record.run_id != previous.run_id {
                    return Err(LinkError::MissingPart);
                }
                if part.index == before.index {
                    return Err(LinkError::DuplicatePart);
                }
                if part.of != before.of {
                    return Err(LinkError::Mismatch);
                }
                if part.index != before.index + 1
                    || part.first_round != before.last_round + 1
                    || record.sequence != previous.sequence + 1
                    || record.prev_record_digest.as_ref() != Some(&previous_artifact.digest)
                {
                    return Err(LinkError::OutOfOrder);
                }
                open.push(entry);
            }
        }
        if open
            .last()
            .and_then(|entry| entry.1.part.as_ref())
            .is_some_and(|part| part.index == part.of)
        {
            let parts = std::mem::take(&mut open);
            let record = merge(&parts)?;
            runs.push(LinkedRun { parts, record });
        }
    }
    if !open.is_empty() {
        return Err(LinkError::MissingPart);
    }
    Ok(runs)
}

fn rounds_numbered(record: &VerificationV1, first: u64, last: u64) -> bool {
    u64::try_from(record.rounds.len()).ok() == last.checked_sub(first).map(|span| span + 1)
        && record
            .rounds
            .iter()
            .zip(first..)
            .all(|(round, number)| round.number == number)
}

/// The run's view over its parts, which [`runs`] has already ordered. Every
/// part must agree on everything that belongs to the run; only the record
/// identity, chain position, nonce, rounds, the summary of those rounds and
/// the part itself differ.
fn merge(parts: &[&(Artifact, VerificationV1)]) -> Result<VerificationV1, LinkError> {
    let first = &parts.first().ok_or(LinkError::MissingPart)?.1;
    let last = &parts.last().ok_or(LinkError::MissingPart)?.1;
    let shared = |record: &VerificationV1| {
        let mut shared = record.clone();
        shared.record_id = first.record_id.clone();
        shared.sequence = 0;
        shared.prev_record_digest = None;
        shared.run_nonce = first.run_nonce.clone();
        shared.rounds = Vec::new();
        shared.result = OracleResult::Error;
        shared.exposure = None;
        shared.reproduction = Reproduction::NotAttempted;
        shared.part = None;
        shared
    };
    let expected = shared(first);
    if parts.iter().any(|(_, record)| shared(record) != expected) {
        return Err(LinkError::Mismatch);
    }
    let mut merged = last.clone();
    merged.rounds = parts
        .iter()
        .flat_map(|(_, record)| record.rounds.iter().cloned())
        .collect();
    merged.part = None;
    let summary = summarize_rounds(&merged);
    merged.result = summary.0;
    merged.exposure = summary.1;
    merged.reproduction = summary.2;
    Ok(merged)
}

/// The result, exposure and reproduction a record's deciding rounds give:
/// every round of a verify, the rounds on the build under test for a retest.
/// The verifier writes each record's summary with the same rule.
pub fn summarize_rounds(record: &VerificationV1) -> (OracleResult, Option<Exposure>, Reproduction) {
    let retest = record.kind == RecordKind::Retest;
    summarize(
        record
            .rounds
            .iter()
            .filter(|round| !retest || round.phase == RoundPhase::RetestCandidate)
            .map(|round: &Round| (round.result, round.exposure)),
    )
}

/// The summary rule over per-round results: an error wins, then an invalid
/// round, then any true round; all false is false. A true run is
/// `reproduced` when every round is true and `intermittent` otherwise.
pub(crate) fn summarize(
    rounds: impl Iterator<Item = (OracleResult, Option<Exposure>)>,
) -> (OracleResult, Option<Exposure>, Reproduction) {
    let rounds = rounds.collect::<Vec<_>>();
    let true_count = rounds
        .iter()
        .filter(|(result, _)| *result == OracleResult::True)
        .count();
    let result = if rounds
        .iter()
        .any(|(result, _)| *result == OracleResult::Error)
    {
        OracleResult::Error
    } else if rounds.is_empty()
        || rounds
            .iter()
            .any(|(result, _)| *result == OracleResult::Invalid)
    {
        OracleResult::Invalid
    } else if true_count > 0 {
        OracleResult::True
    } else {
        OracleResult::False
    };
    let exposure = if result == OracleResult::True
        && rounds
            .iter()
            .any(|(_, exposure)| *exposure == Some(Exposure::Unauthenticated))
    {
        Some(Exposure::Unauthenticated)
    } else if result == OracleResult::True {
        Some(Exposure::CrossPrincipal)
    } else {
        None
    };
    let reproduction = match result {
        OracleResult::True if true_count == rounds.len() => Reproduction::Reproduced,
        OracleResult::True => Reproduction::Intermittent,
        OracleResult::False => Reproduction::NotReproduced,
        OracleResult::Invalid | OracleResult::Error => Reproduction::NotAttempted,
    };
    (result, exposure, reproduction)
}

/// How a run of `rounds` rounds is split into records of at most
/// `part_rounds` rounds each: the zero-based round ranges, in order. A run
/// that fits one record is one range and its record has no `part`.
pub fn part_ranges(rounds: usize, part_rounds: usize) -> Vec<std::ops::Range<usize>> {
    let size = part_rounds.max(1);
    (0..rounds)
        .step_by(size)
        .map(|start| start..(start + size).min(rounds))
        .collect()
}

/// How many records a run of `rounds` rounds is published as, at most
/// `part_rounds` rounds each.
pub fn record_count(rounds: u64, part_rounds: u64) -> u64 {
    rounds.div_ceil(part_rounds.max(1)).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canonical::Sha256Digest, wire::RecordPart};

    /// The contract example record, as part `index` of `of` holding rounds
    /// `first..=last`, at chain position `sequence` after `prev`.
    fn part(
        run: &str,
        sequence: u64,
        prev: Option<&Artifact>,
        declared: Option<(u64, u64, u64, u64)>,
    ) -> (Artifact, VerificationV1) {
        let mut record: VerificationV1 = crate::wire::from_slice(include_bytes!(
            "../../../../fixtures/contracts/scourge-v1/verification-record.json"
        ))
        .unwrap();
        record.run_id = run.parse().unwrap();
        record.record_id = format!("V-{run}-{sequence}").parse().unwrap();
        record.sequence = sequence;
        record.prev_record_digest = prev.map(|artifact| artifact.digest.clone());
        let template = record.rounds[0].clone();
        record.part = declared.map(|(index, of, first_round, last_round)| RecordPart {
            index,
            of,
            first_round,
            last_round,
        });
        let (first, last) = declared.map_or((1, 1), |(_, _, first, last)| (first, last));
        record.rounds = (first..=last)
            .map(|number| {
                let mut round = template.clone();
                round.number = number;
                round
            })
            .collect();
        let bytes = crate::wire::to_vec(&record).unwrap();
        let artifact = Artifact {
            artifact_id: format!("art_{run}_{sequence}").parse().unwrap(),
            digest: Sha256Digest::of(&bytes),
        };
        (artifact, record)
    }

    /// A single record, then a run of three parts (3, 3 and 1 rounds), then
    /// another single record, chained.
    fn chain() -> Vec<(Artifact, VerificationV1)> {
        let mut records = vec![part("R-one", 1, None, None)];
        for (index, span) in [(1, (1, 3)), (2, (4, 6)), (3, (7, 7))] {
            let prev = records.last().map(|entry| entry.0.clone());
            records.push(part(
                "R-linked",
                records.len() as u64 + 1,
                prev.as_ref(),
                Some((index, 3, span.0, span.1)),
            ));
        }
        let prev = records.last().map(|entry| entry.0.clone());
        records.push(part("R-two", 5, prev.as_ref(), None));
        records
    }

    #[test]
    fn whole_runs_group_into_one_view_each() {
        let records = chain();
        let runs = runs(&records).unwrap();
        assert_eq!(runs.len(), 3);
        assert!(!runs[0].is_linked());
        assert_eq!(runs[0].record(), &records[0].1);
        let linked = &runs[1];
        assert!(linked.is_linked());
        assert_eq!(linked.parts().len(), 3);
        assert_eq!(linked.artifact(), &records[3].0);
        assert_eq!(linked.record().record_id, records[3].1.record_id);
        assert_eq!(linked.record().part, None);
        assert_eq!(
            linked
                .record()
                .rounds
                .iter()
                .map(|round| round.number)
                .collect::<Vec<_>>(),
            (1..=7).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_missing_duplicated_or_reordered_part_is_never_a_shorter_run() {
        let records = chain();
        let without = |skip: usize| {
            records
                .iter()
                .enumerate()
                .filter(|(position, _)| *position != skip)
                .map(|(_, entry)| entry.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(runs(&without(1)).unwrap_err(), LinkError::MissingPart);
        assert_eq!(runs(&without(2)).unwrap_err(), LinkError::OutOfOrder);
        assert_eq!(runs(&without(3)).unwrap_err(), LinkError::MissingPart);
        assert_eq!(runs(&records[..3]).unwrap_err(), LinkError::MissingPart);

        let mut duplicated = records.clone();
        duplicated.insert(3, records[2].clone());
        assert_eq!(runs(&duplicated).unwrap_err(), LinkError::DuplicatePart);

        let mut reordered = records.clone();
        reordered.swap(2, 3);
        assert!(runs(&reordered).is_err());
        let mut reordered = records.clone();
        reordered.swap(1, 2);
        assert!(runs(&reordered).is_err());

        // A single record reusing a linked run's ID.
        let mut reused = records.clone();
        reused[4].1.run_id = records[1].1.run_id.clone();
        assert_eq!(runs(&reused).unwrap_err(), LinkError::DuplicatePart);
    }

    #[test]
    fn parts_must_agree_on_the_run_and_number_their_rounds() {
        let records = chain();
        let mut disagree = records.clone();
        disagree[2].1.lead_revision += 1;
        assert_eq!(runs(&disagree).unwrap_err(), LinkError::Mismatch);
        let mut renumbered = records.clone();
        renumbered[2].1.rounds[0].number = 9;
        assert_eq!(runs(&renumbered).unwrap_err(), LinkError::Mismatch);
        let mut other_of = records.clone();
        other_of[2].1.part.as_mut().unwrap().of = 4;
        assert_eq!(runs(&other_of).unwrap_err(), LinkError::Mismatch);
        let mut one_of_one = records.clone();
        one_of_one[0].1.part = Some(RecordPart {
            index: 1,
            of: 1,
            first_round: 1,
            last_round: 1,
        });
        assert_eq!(runs(&one_of_one).unwrap_err(), LinkError::Mismatch);
    }

    #[test]
    fn a_run_is_split_into_records_of_at_most_the_cap() {
        assert_eq!(part_ranges(10, 3), [0..3, 3..6, 6..9, 9..10]);
        assert_eq!(part_ranges(3, 3).len(), 1);
        assert_eq!(part_ranges(3, 3)[0], 0..3);
        assert_eq!(record_count(10, 3), 4);
        assert_eq!(record_count(3, 3), 1);
        assert_eq!(record_count(0, 3), 1);
    }
}
