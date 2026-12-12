//! Named, coherent coordination and evidence reads.
use crate::verification::{
    record::{EvidenceSnapshot, LinkedEvidenceSnapshot, RecordError, evidence_code},
    status::{
        self, Audience, Computed, ObjectionStanding, RegistrySnapshot, Status, StatusComputer,
        standing_true_records,
    },
};
use crate::{
    canonical::Sha256Digest,
    domain::{LeadEvent, LeadOrigin},
    evidence::{Evidence, EvidenceError},
    ids::{ArtifactId, EngagementId, LeadId, VerificationId},
    store::{
        StoreError,
        entry::RunAttention,
        read::{LinkedChain, ReadStore},
    },
    wire::{
        Applicability, Artifact, Checkpoint, Custody, ErrorCode, FindingStatus, FindingSummary,
        OracleResult, VerificationV1,
    },
    workspace::VerifierEvidence,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotName {
    pub coordination_revision: u64,
    pub chain: Checkpoint,
    pub evidence: serde_json::Value,
    pub registry_version: Sha256Digest,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Current,
    Historical,
}
#[derive(Debug)]
pub struct StandingRecord {
    pub record_id: VerificationId,
    pub custody: Custody,
}
#[derive(Debug)]
pub struct CoherentRead {
    pub name: SnapshotName,
    pub freshness: Freshness,
    pub computed: Computed,
    pub standing_true: Vec<StandingRecord>,
    pub events: Vec<LeadEvent>,
    /// Every objection in the captured history, with its withdrawal and the
    /// record that resolved it. Present in current and historical reads alike.
    pub objections: Vec<ObjectionStanding>,
    pub lead_revision: Option<u64>,
    /// The lead's own records on the chain at this snapshot, in sequence
    /// order. An export reads each one again by ID (plan §10.1).
    pub records: Vec<Artifact>,
    /// A fully qualified projection, present only for a current coherent read.
    pub finding: Option<FindingSummary>,
    /// The typed caveat for the projected finding's exact status record.
    pub after_owner_read: Option<bool>,
    /// The status record S itself and its artifact, present only for a
    /// current read that has one. A retest compares against it (§6.8).
    pub status_record: Option<(Artifact, VerificationV1)>,
}

struct Projection {
    computed: Computed,
    standing_true: Vec<StandingRecord>,
    events: Vec<LeadEvent>,
    objections: Vec<ObjectionStanding>,
    lead_revision: Option<u64>,
    records: Vec<Artifact>,
    finding: Option<FindingSummary>,
    after_owner_read: Option<bool>,
    status_record: Option<(Artifact, VerificationV1)>,
}
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Record(#[from] RecordError),
    #[error("no coherent read could be assembled")]
    NoCoherentRead,
}

impl ReadError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Store(error) => error.error_code(),
            Self::Evidence(error) => evidence_code(error),
            Self::Record(error) => error.code(),
            Self::NoCoherentRead => ErrorCode::CapabilityUnavailable,
        }
    }
}

pub fn registry_version() -> Sha256Digest {
    let bytes = serde_json::to_vec(&(
        env!("CARGO_PKG_VERSION"),
        crate::verification::registry::ORACLE_SPECIFICATION,
        crate::verification::registry::REVOKED_ORACLES,
        include_str!("registry.rs"),
    ))
    .expect("compiled registry serializes");
    Sha256Digest::of(&bytes)
}
/// Copy coordination rows before opening Evidence. An attempt is complete
/// only if Evidence remained at the same checkpoint throughout collection.
pub fn read(
    store: &ReadStore,
    evidence: &Evidence,
    engagement: &EngagementId,
    lead: &LeadId,
    audience: Audience,
    attempts: usize,
) -> Result<CoherentRead, ReadError> {
    read_with(
        store,
        engagement,
        lead,
        audience,
        attempts,
        |anchor| anchor.map(|id| evidence.checkpoint_for(id)).transpose(),
        |chain, lead| EvidenceSnapshot::capture_linked(evidence, chain, lead),
    )
}

/// Read a finding only when its current indexed manifest and pass are the
/// ones bound by the operator. Recheck retention within the evidence snapshot.
pub fn read_qualified(
    store: &ReadStore,
    qualified: &VerifierEvidence<'_>,
    lead: &LeadId,
    audience: Audience,
    attempts: usize,
) -> Result<CoherentRead, ReadError> {
    let evidence = qualified.evidence();
    let pin = qualified.manifest();
    read_with(
        store,
        qualified.engagement(),
        lead,
        audience,
        attempts,
        |_| {
            evidence
                .checkpoint_for(&pin.artifact.reference.artifact_id)
                .map(Some)
        },
        |chain, lead| {
            if !chain.manifests().last().is_some_and(|index| {
                index.revision() == pin.revision
                    && index.artifact() == &pin.artifact.reference
                    && index.pass_digest() == qualified.pass_digest()
            }) {
                return Err(RecordError::InvalidRecord);
            }
            qualified.check_manifest()?;
            EvidenceSnapshot::capture_linked(evidence, chain, lead)
        },
    )
}

pub(crate) fn read_with(
    store: &ReadStore,
    engagement: &EngagementId,
    lead: &LeadId,
    audience: Audience,
    attempts: usize,
    checkpoint: impl Fn(Option<&ArtifactId>) -> Result<Option<serde_json::Value>, EvidenceError>,
    capture: impl Fn(&LinkedChain, &LeadId) -> Result<LinkedEvidenceSnapshot, RecordError>,
) -> Result<CoherentRead, ReadError> {
    let mut selection = collect(
        store,
        engagement,
        Leads::One(lead),
        audience,
        attempts,
        checkpoint,
        capture,
    )?;
    let selected = selection.leads.pop().ok_or(ReadError::NoCoherentRead)?;
    Ok(selected.read)
}

/// One lead read at a selection's named snapshot, with each of its linked
/// records and that record's own re-evaluation from retained originals.
#[derive(Debug)]
pub struct SelectedRead {
    pub lead: LeadId,
    pub origin: LeadOrigin,
    pub read: CoherentRead,
    pub records: Vec<LinkedRecord>,
}

/// One linked record and what a re-evaluation of its originals said at the
/// named snapshot (INV-04).
#[derive(Debug, Clone)]
pub struct LinkedRecord {
    pub artifact: Artifact,
    pub record: VerificationV1,
    pub standing: RecordStanding,
    /// For a run published as linked records (record-round-limit.md), every
    /// part's record artifact in chain order; `artifact` is the last part and
    /// `record` the run's view over all parts. Empty for a run of one record.
    pub parts: Vec<Artifact>,
}

/// The outcome of re-evaluating one record from its retained originals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordStanding {
    /// The originals re-evaluate to the stored record.
    Agrees,
    /// The record is stale: retracted evidence, or an oracle version this
    /// build cannot evaluate or has revoked. Nothing is missing or altered.
    Stale,
    /// An original is missing or the re-evaluation disagrees with the record.
    IntegrityFailure,
}

/// Every lead of one engagement read for one audience at one named snapshot
/// of the coordination store, the evidence store and the oracle registry,
/// with the runs that need attention at that same coordination snapshot.
#[derive(Debug)]
pub struct CoherentSelection {
    pub name: SnapshotName,
    pub freshness: Freshness,
    /// The engagement's latest indexed revision at the snapshot.
    pub engagement_revision: Option<u64>,
    pub leads: Vec<SelectedRead>,
    pub attention: RunAttention,
    /// Every lead's coverage inputs (its runs and their records' facts) and
    /// the discovered cells, read in the same coordination transaction as
    /// the leads, so a report's coverage names the report's snapshot.
    pub coverage: crate::coverage::Inputs,
}

/// Read every lead of the engagement at one named snapshot through the
/// operator-bound evidence, as [`read_qualified`] reads one.
pub fn read_selection_qualified(
    store: &ReadStore,
    qualified: &VerifierEvidence<'_>,
    audience: Audience,
    attempts: usize,
) -> Result<CoherentSelection, ReadError> {
    let evidence = qualified.evidence();
    let pin = qualified.manifest();
    collect(
        store,
        qualified.engagement(),
        Leads::All,
        audience,
        attempts,
        |_| {
            evidence
                .checkpoint_for(&pin.artifact.reference.artifact_id)
                .map(Some)
        },
        |chain, lead| {
            if !chain.manifests().last().is_some_and(|index| {
                index.revision() == pin.revision
                    && index.artifact() == &pin.artifact.reference
                    && index.pass_digest() == qualified.pass_digest()
            }) {
                return Err(RecordError::InvalidRecord);
            }
            qualified.check_manifest()?;
            EvidenceSnapshot::capture_linked(evidence, chain, lead)
        },
    )
}

pub(crate) enum Leads<'a> {
    One(&'a LeadId),
    All,
}

struct Collected {
    anchor: Option<ArtifactId>,
    engagement_revision: Option<u64>,
    projections: Vec<(LeadId, LeadOrigin, Projection, Option<Vec<LinkedRecord>>)>,
    attention: RunAttention,
    coverage: crate::coverage::Inputs,
}

/// Copy coordination rows before opening Evidence. An attempt is complete
/// only if Evidence remained at the same checkpoint throughout collection.
/// Every lead in one attempt is read from the same coordination transaction
/// and the same evidence checkpoint, so they share one name.
pub(crate) fn collect(
    store: &ReadStore,
    engagement: &EngagementId,
    leads: Leads<'_>,
    audience: Audience,
    attempts: usize,
    checkpoint: impl Fn(Option<&ArtifactId>) -> Result<Option<serde_json::Value>, EvidenceError>,
    capture: impl Fn(&LinkedChain, &LeadId) -> Result<LinkedEvidenceSnapshot, RecordError>,
) -> Result<CoherentSelection, ReadError> {
    let all = matches!(leads, Leads::All);
    let result = assemble(
        attempts.min(3),
        || {
            let (
                revision,
                chain_checkpoint,
                anchor,
                engagement_revision,
                chains,
                attention,
                coverage,
            ) = store.snapshot(|snapshot| {
                let (revision, checkpoint) = snapshot.checkpoint(engagement)?;
                let scope = snapshot.scope(engagement.clone())?;
                let ids = match &leads {
                    Leads::One(lead) => vec![(*lead).clone()],
                    Leads::All => scope
                        .leads(u32::MAX, 0)?
                        .into_iter()
                        .map(|view| view.id)
                        .collect(),
                };
                let chains = ids
                    .iter()
                    .map(|id| scope.linked_chain(id))
                    .collect::<Result<Vec<_>, _>>()?;
                let (attention, coverage) = if all {
                    let (leads, discovered) = scope.coverage_inputs()?;
                    (
                        scope.run_attention()?,
                        crate::coverage::Inputs { leads, discovered },
                    )
                } else {
                    (RunAttention::default(), crate::coverage::Inputs::default())
                };
                let anchor = scope
                    .manifest_anchor()?
                    .map(|artifact| artifact.artifact_id);
                let engagement_revision = scope.latest_manifest_revision()?;
                Ok((
                    revision,
                    checkpoint,
                    anchor,
                    engagement_revision,
                    chains,
                    attention,
                    coverage,
                ))
            })?;
            let Some(before) = checkpoint(anchor.as_ref())? else {
                return Ok(None);
            };
            // Establish that the two named states actually overlapped.
            // If coordination moved before the first evidence checkpoint,
            // their combination is not a historical snapshot.
            let overlap = store.snapshot(|snapshot| snapshot.checkpoint(engagement))?;
            if overlap != (revision, chain_checkpoint.clone()) {
                return Ok(None);
            }
            let registry = RegistrySnapshot::compiled();
            let version = registry_version();
            let captured: Vec<_> = chains
                .iter()
                .map(|chain| capture(chain, chain.lead()))
                .collect();
            let after = checkpoint(anchor.as_ref())?;
            if after.as_ref() != Some(&before) {
                return Ok(None);
            }
            let mut projections = Vec::with_capacity(chains.len());
            for (chain, captured) in chains.iter().zip(captured) {
                let captured = match captured {
                    Ok(value) => value,
                    Err(RecordError::Evidence(EvidenceError::ChangedSnapshot)) => {
                        return Ok(None);
                    }
                    Err(error) => return Err(ReadError::from(error)),
                };
                let records = all.then(|| linked_records(chain.lead(), &captured, &registry));
                projections.push((
                    chain.lead().clone(),
                    chain.origin(),
                    project(chain.lead(), &captured, audience, &registry),
                    records,
                ));
            }
            let name = SnapshotName {
                coordination_revision: revision,
                chain: chain_checkpoint,
                evidence: before,
                registry_version: version,
            };
            Ok(Some((
                name,
                Collected {
                    anchor,
                    engagement_revision,
                    projections,
                    attention,
                    coverage,
                },
            )))
        },
        |name, collected| {
            let (revision, chain) = store.snapshot(|snapshot| snapshot.checkpoint(engagement))?;
            let evidence_head = checkpoint(collected.anchor.as_ref())?;
            Ok(revision == name.coordination_revision
                && chain == name.chain
                && evidence_head.as_ref() == Some(&name.evidence)
                && registry_version() == name.registry_version)
        },
    )?;
    let Some((name, collected, freshness)) = result else {
        return Err(ReadError::NoCoherentRead);
    };
    let leads = collected
        .projections
        .into_iter()
        .map(|(lead, origin, projection, records)| SelectedRead {
            lead,
            origin,
            read: named_read(name.clone(), freshness, projection),
            records: records.unwrap_or_default(),
        })
        .collect();
    Ok(CoherentSelection {
        name,
        freshness,
        engagement_revision: collected.engagement_revision,
        leads,
        attention: collected.attention,
        coverage: collected.coverage,
    })
}

/// Present a projection at its name. A historical read keeps the computed
/// status and every record, and drops the projections that claim the present.
fn named_read(name: SnapshotName, freshness: Freshness, projection: Projection) -> CoherentRead {
    let current = freshness == Freshness::Current;
    CoherentRead {
        name,
        freshness,
        computed: projection.computed,
        standing_true: projection.standing_true,
        events: projection.events,
        objections: projection.objections,
        lead_revision: projection.lead_revision,
        records: projection.records,
        finding: projection.finding.filter(|_| current),
        after_owner_read: projection.after_owner_read.filter(|_| current),
        status_record: projection.status_record.filter(|_| current),
    }
}

/// Re-evaluate each of the lead's linked records from the captured originals
/// with the same evidence gate the status function applies to S and D.
///
/// A run published as linked records is one entry: the run's view under its
/// last part, re-evaluated over every part, with every part's artifact. When
/// the chain's records do not form whole runs, every record is listed as it
/// is and reads as an integrity failure; no run is shown shorter than it is.
fn linked_records(
    lead: &LeadId,
    captured: &LinkedEvidenceSnapshot,
    registry: &RegistrySnapshot,
) -> Vec<LinkedRecord> {
    let standing =
        |artifact, record| match status::evidence_standing(captured, artifact, record, registry) {
            Some(true) => RecordStanding::Agrees,
            Some(false) => RecordStanding::Stale,
            None => RecordStanding::IntegrityFailure,
        };
    let Ok(runs) = captured.runs() else {
        return captured
            .records()
            .iter()
            .filter(|(_, record)| &record.lead_id == lead)
            .map(|(artifact, record)| LinkedRecord {
                artifact: artifact.clone(),
                record: record.clone(),
                standing: RecordStanding::IntegrityFailure,
                parts: Vec::new(),
            })
            .collect();
    };
    runs.iter()
        .filter(|run| &run.record().lead_id == lead)
        .map(|run| LinkedRecord {
            artifact: run.artifact().clone(),
            record: run.record().clone(),
            standing: standing(run.artifact(), run.record()),
            parts: if run.is_linked() {
                run.parts()
                    .iter()
                    .map(|(artifact, _)| artifact.clone())
                    .collect()
            } else {
                Vec::new()
            },
        })
        .collect()
}

fn project(
    lead: &LeadId,
    captured: &LinkedEvidenceSnapshot,
    audience: Audience,
    registry: &RegistrySnapshot,
) -> Projection {
    let (computed, policy_source) =
        StatusComputer::compute_linked(lead, captured, audience, registry);
    let standing_true: Vec<_> = standing_true_records(captured, registry)
        .into_iter()
        .map(|(record_id, custody)| StandingRecord { record_id, custody })
        .collect();
    let deciding = computed.deciding_record.as_ref().and_then(|id| {
        captured
            .records()
            .iter()
            .find(|(_, record)| &record.record_id == id)
            .map(|(_, record)| (record.sequence, id))
    });
    let objections = status::objections(captured.events(), deciding);
    let projected = (|| {
        let status = match computed.status {
            Status::Verified => FindingStatus::Verified,
            Status::Conditional => FindingStatus::Conditional,
            Status::Disputed => FindingStatus::Disputed,
            Status::Refuted => FindingStatus::Refuted,
            Status::NeedsReview => FindingStatus::NeedsReview,
            Status::Lead { .. } | Status::IntegrityFailure => return None,
        };
        let status_record = computed.status_record.as_ref()?;
        if !computed.qualified
            || (status != FindingStatus::NeedsReview
                && !standing_true
                    .iter()
                    .any(|record| &record.record_id == status_record))
        {
            return None;
        }
        // S names a run; its k of n counts every part's rounds.
        let runs = captured.runs().ok()?;
        let record = runs
            .iter()
            .map(|run| run.record())
            .find(|record| &record.record_id == status_record)?;
        let applicability = match computed.applicability {
            status::Applicability::AsObserved => Applicability::AsObserved,
            status::Applicability::StillViolated => Applicability::StillViolated,
            status::Applicability::FixedWithinTestedScope => Applicability::FixedWithinTestedScope,
            status::Applicability::Unestablished => Applicability::Unestablished,
        };
        let after_owner_read = finding_after_owner_read(status, record);
        // k of n for the intermittent profile only (plan §5.3).
        let tally = (record.profile == crate::wire::Profile::RuntimeIntermittentV1).then(|| {
            let true_rounds = record
                .rounds
                .iter()
                .filter(|round| round.result == crate::wire::OracleResult::True)
                .count() as u64;
            (true_rounds, record.rounds.len() as u64)
        });
        Some((
            FindingSummary {
                id: lead.clone(),
                status,
                applicability,
                profile: record.profile,
                oracle: format!(
                    "{}.v{}",
                    record.oracle.id.as_str(),
                    record.oracle.version.as_str()
                )
                .parse()
                .expect("qualified oracle ID and version"),
                validation: record.validation,
                exposure: record.exposure,
                custody: record.custody,
                target_isolation: record.target_isolation,
                enforcement: record.enforcement,
                policy_source,
                status_record: computed.status_record.clone(),
                deciding_record: computed.deciding_record.clone(),
                true_rounds: tally.map(|(k, _)| k),
                declared_rounds: tally.map(|(_, n)| n),
            },
            after_owner_read,
        ))
    })();
    let (finding, after_owner_read) = projected
        .map(|(finding, caveat)| (Some(finding), caveat))
        .unwrap_or((None, None));
    let status_record = computed.status_record.as_ref().and_then(|id| {
        captured.runs().ok()?.iter().find_map(|run| {
            (&run.record().record_id == id).then(|| (run.artifact().clone(), run.record().clone()))
        })
    });
    Projection {
        computed,
        status_record,
        standing_true,
        events: captured.events().to_vec(),
        objections,
        lead_revision: captured.bindings().last().map(|binding| binding.revision),
        records: captured
            .records()
            .iter()
            .filter(|(_, record)| &record.lead_id == lead)
            .map(|(artifact, _)| artifact.clone())
            .collect(),
        finding,
        after_owner_read,
    }
}

/// Project the one typed oracle caveat that M1 exposes publicly. The value is
/// meaningful only for a current, qualified positive finding from the exact
/// compiled private-object-read oracle. `false` distinguishes an ordinary
/// positive exposure from the owner-primed cache condition; non-positive and
/// non-current statuses disclose no round note.
fn finding_after_owner_read(
    status: FindingStatus,
    record: &crate::wire::VerificationV1,
) -> Option<bool> {
    if !matches!(status, FindingStatus::Verified | FindingStatus::Conditional)
        || record.result != OracleResult::True
        || record.oracle.id.as_str() != crate::verification::registry::ORACLE_ID
        || record.oracle.version.as_str() != crate::verification::registry::ORACLE_VERSION
        || record.oracle.digest != crate::verification::registry::oracle_digest()
    {
        return None;
    }
    let mut positive = record
        .rounds
        .iter()
        .filter(|round| round.result == OracleResult::True)
        .peekable();
    positive
        .peek()
        .is_some()
        .then(|| positive.any(|round| round.after_owner_read))
}

/// Keep only complete captures; never invent history from a mixed collection.
pub(crate) fn assemble<N, T, E>(
    attempts: usize,
    mut capture: impl FnMut() -> Result<Option<(N, T)>, E>,
    mut current: impl FnMut(&N, &T) -> Result<bool, E>,
) -> Result<Option<(N, T, Freshness)>, E> {
    let mut historical = None;
    for _ in 0..attempts {
        let Some((name, value)) = capture()? else {
            continue;
        };
        if current(&name, &value)? {
            return Ok(Some((name, value, Freshness::Current)));
        }
        historical = Some((name, value, Freshness::Historical));
    }
    Ok(historical)
}

#[cfg(test)]
mod tests {
    use super::{Freshness, assemble};
    use std::cell::RefCell;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Name {
        revision: u64,
        chain: u64,
        evidence: u64,
        registry: u64,
    }
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Rows {
        objection: bool,
    }

    #[test]
    fn objection_committed_during_collection_is_in_newer_result() {
        let state = RefCell::new((
            Name {
                revision: 1,
                chain: 1,
                evidence: 1,
                registry: 1,
            },
            Rows { objection: false },
        ));
        let once = RefCell::new(true);
        let result = assemble(
            2,
            || -> Result<_, ()> {
                let captured = state.borrow().clone();
                if std::mem::take(&mut *once.borrow_mut()) {
                    let mut live = state.borrow_mut();
                    live.0.revision += 1;
                    live.1.objection = true;
                }
                Ok(Some(captured))
            },
            |name, _| Ok(*name == state.borrow().0),
        )
        .unwrap()
        .unwrap();
        assert_eq!(result.0.revision, 2);
        assert!(result.1.objection);
        assert_eq!(result.2, Freshness::Current);
    }

    #[test]
    fn independent_movement_never_labels_old_rows_current() {
        for component in 0..4 {
            let name = Name {
                revision: 1,
                chain: 1,
                evidence: 1,
                registry: 1,
            };
            let mut newer = name.clone();
            match component {
                0 => newer.revision += 1,
                1 => newer.chain += 1,
                2 => newer.evidence += 1,
                _ => newer.registry += 1,
            }
            let result = assemble(
                1,
                || -> Result<_, ()> { Ok(Some((name.clone(), Rows { objection: false }))) },
                |captured, _| Ok(*captured == newer),
            )
            .unwrap()
            .unwrap();
            assert_eq!(result.0, name);
            assert_eq!(result.2, Freshness::Historical);
        }
    }

    #[test]
    fn mixed_attempt_is_not_historical_and_cannot_replace_complete_one() {
        let mut step = 0;
        let result = assemble(
            2,
            || -> Result<_, ()> {
                step += 1;
                Ok(if step == 1 {
                    Some((1, "complete"))
                } else {
                    None
                })
            },
            |_, _| Ok(false),
        )
        .unwrap()
        .unwrap();
        assert_eq!(result, (1, "complete", Freshness::Historical));
        assert!(
            assemble::<u8, u8, ()>(2, || Ok(None), |_, _| Ok(false))
                .unwrap()
                .is_none()
        );
    }
}
