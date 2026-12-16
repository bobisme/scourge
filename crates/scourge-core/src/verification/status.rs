//! Pure status and applicability decisions over a captured, linked snapshot.

use crate::{
    domain::{LeadEvent, LeadEventKind},
    engagement::ManifestRevision,
    evidence::Evidence,
    ids::{LeadId, VerificationId},
    policy::{Access, Policy, PolicyContext, PolicyDecision},
    store::{StoreError, read::LinkedChain},
    template::FrozenExperiment,
    wire::ErrorCode,
    wire::{
        Custody, Exposure, FunctionalResult, OracleResult, PolicySource, PropertyResult,
        RecordKind, SlotSource, VersionedDigest,
    },
};

use crate::verification::record::{LinkedEvidenceSnapshot, RecordError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    Internal,
    ThirdParty,
}

/// Whether a record acquired in `custody` counts for `audience`: every
/// record for `Internal`, only an isolated one for `ThirdParty`.
pub fn qualifies(audience: Audience, custody: Custody) -> bool {
    audience == Audience::Internal || custody == Custody::Isolated
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeadState {
    Open,
    Withdrawn,
    Duplicate,
    Deferred,
    Blocked,
}
/// A lead's disposition from its attributed events: the latest disposition
/// wins, and a later revision reopens it. Status and `next` share this.
pub fn lead_state(events: &[crate::domain::LeadEvent]) -> LeadState {
    events
        .iter()
        .rev()
        .find_map(|event| match event.kind {
            LeadEventKind::Withdrawn => Some(LeadState::Withdrawn),
            LeadEventKind::Duplicate { .. } => Some(LeadState::Duplicate),
            LeadEventKind::Deferred => Some(LeadState::Deferred),
            LeadEventKind::Blocked { .. } => Some(LeadState::Blocked),
            LeadEventKind::Set { .. } => Some(LeadState::Open),
            _ => None,
        })
        .unwrap_or(LeadState::Open)
}

/// The refutation that currently ends a lead with no true record: the latest
/// event that sets, disposes of or refutes it is a refutation (§5.6). A later
/// revision of the lead, or any later disposition, replaces it.
pub fn refutation(events: &[crate::domain::LeadEvent]) -> Option<&crate::domain::LeadEvent> {
    events
        .iter()
        .rev()
        .find(|event| {
            matches!(
                event.kind,
                LeadEventKind::Withdrawn
                    | LeadEventKind::Duplicate { .. }
                    | LeadEventKind::Deferred
                    | LeadEventKind::Blocked { .. }
                    | LeadEventKind::Set { .. }
                    | LeadEventKind::Refuted { .. }
            )
        })
        .filter(|event| matches!(event.kind, LeadEventKind::Refuted { .. }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastOutcome {
    None,
    False,
    Invalid,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    IntegrityFailure,
    Lead { state: LeadState, last: LastOutcome },
    Refuted,
    NeedsReview,
    Disputed,
    Conditional,
    Verified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applicability {
    AsObserved,
    StillViolated,
    FixedWithinTestedScope,
    Unestablished,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Computed {
    pub status: Status,
    pub applicability: Applicability,
    pub status_record: Option<VerificationId>,
    pub deciding_record: Option<VerificationId>,
    pub qualified: bool,
}

/// Registry revocations captured for this read; no cached result enters this list.
#[derive(Debug)]
pub struct RegistrySnapshot {
    revoked: Vec<VersionedDigest>,
}
impl RegistrySnapshot {
    pub fn compiled() -> Self {
        Self {
            revoked: crate::verification::registry::REVOKED_ORACLES
                .iter()
                .map(|(id, version, digest)| VersionedDigest {
                    id: (*id).parse().expect("compiled oracle id"),
                    version: (*version).parse().expect("compiled oracle version"),
                    digest: (*digest).parse().expect("compiled oracle digest"),
                })
                .collect(),
        }
    }
    #[cfg(test)]
    pub(crate) fn revoked(oracle: VersionedDigest) -> Self {
        Self {
            revoked: vec![oracle],
        }
    }
}

/// Where one objection stands at a read. An objection changes a label and
/// hides nothing: every state keeps the objection and any withdrawal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectionState {
    /// The finding's answer still rests only on records at or before it.
    Unresolved,
    /// A run published after the objection now decides the finding (§5.5).
    Resolved,
    /// The objector withdrew it with a reason.
    Withdrawn,
}

/// One recorded objection with its withdrawal and resolution, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectionStanding {
    /// One-based position among this lead's objections, in history order.
    pub number: usize,
    pub objection: LeadEvent,
    /// The engagement chain head the objection was recorded against.
    pub chain_sequence: u64,
    pub withdrawal: Option<LeadEvent>,
    /// The record published after the objection that now decides the finding.
    pub resolved_by: Option<VerificationId>,
    pub state: ObjectionState,
}

/// Read every objection in a lead's append-only history.
///
/// `deciding` is the deciding record D of this read (§5.1), when there is one.
/// An objection is resolved by a new run: a record later on the chain than the
/// objection that the status function selected as S or D. D is never older
/// than S, and an invalid or errored run never becomes D (INV-07), so such a
/// run resolves nothing. A withdrawal by the same actor withdraws each of that
/// actor's earlier objections not already withdrawn.
pub fn objections(
    events: &[LeadEvent],
    deciding: Option<(u64, &VerificationId)>,
) -> Vec<ObjectionStanding> {
    let mut found: Vec<ObjectionStanding> = Vec::new();
    for event in events {
        match &event.kind {
            LeadEventKind::Objection { chain_sequence, .. } => {
                let resolved_by = deciding
                    .filter(|(sequence, _)| sequence > chain_sequence)
                    .map(|(_, record)| record.clone());
                found.push(ObjectionStanding {
                    number: found.len() + 1,
                    objection: event.clone(),
                    chain_sequence: *chain_sequence,
                    withdrawal: None,
                    state: if resolved_by.is_some() {
                        ObjectionState::Resolved
                    } else {
                        ObjectionState::Unresolved
                    },
                    resolved_by,
                });
            }
            LeadEventKind::ObjectionWithdrawn => {
                for standing in found.iter_mut().filter(|standing| {
                    standing.withdrawal.is_none() && standing.objection.actor == event.actor
                }) {
                    standing.withdrawal = Some(event.clone());
                    standing.state = ObjectionState::Withdrawn;
                }
            }
            _ => {}
        }
    }
    found
}

#[derive(Default, Clone, Copy)]
struct ValidatedFacts {
    refutation: bool,
    objection: bool,
}

/// Failure to capture coordination or retained evidence for a status read.
#[derive(Debug, thiserror::Error)]
pub enum StatusCaptureError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Record(#[from] RecordError),
}

/// Opaque outcome of capturing the stores for one status read.
pub struct StatusSnapshot(Option<LinkedEvidenceSnapshot>);
impl StatusSnapshot {
    /// Classify capture errors once, preserving non-integrity failures for the caller.
    pub fn from_capture(
        result: Result<LinkedEvidenceSnapshot, StatusCaptureError>,
    ) -> Result<Self, StatusCaptureError> {
        match result {
            Ok(snapshot) => Ok(Self(Some(snapshot))),
            Err(error)
                if match &error {
                    StatusCaptureError::Store(error) => {
                        error.error_code() == ErrorCode::IntegrityFailure
                    }
                    StatusCaptureError::Record(error) => {
                        error.code() == ErrorCode::IntegrityFailure
                    }
                } =>
            {
                Ok(Self(None))
            }
            Err(error) => Err(error),
        }
    }

    /// Perform store/evidence capture before the pure calculation.
    pub fn capture(
        evidence: &Evidence,
        chain: Result<LinkedChain, StoreError>,
        lead: &LeadId,
    ) -> Result<Self, StatusCaptureError> {
        Self::from_capture(chain.map_err(StatusCaptureError::Store).and_then(|chain| {
            crate::verification::record::EvidenceSnapshot::capture_linked(evidence, &chain, lead)
                .map_err(StatusCaptureError::Record)
        }))
    }
}

pub struct StatusComputer;
impl StatusComputer {
    pub fn compute(
        lead: &LeadId,
        snapshot: &StatusSnapshot,
        audience: Audience,
        registry: &RegistrySnapshot,
    ) -> Computed {
        let Some(snapshot) = &snapshot.0 else {
            return Computed {
                status: Status::IntegrityFailure,
                applicability: Applicability::Unestablished,
                status_record: None,
                deciding_record: None,
                qualified: true,
            };
        };
        Self::compute_linked(lead, snapshot, audience, registry).0
    }

    /// Return the policy provenance used by this exact status decision.
    pub(crate) fn compute_linked(
        lead: &LeadId,
        snapshot: &LinkedEvidenceSnapshot,
        audience: Audience,
        registry: &RegistrySnapshot,
    ) -> (Computed, Option<PolicySource>) {
        Self::compute_with(
            lead,
            snapshot,
            audience,
            ValidatedFacts::default(),
            &|artifact, record| evidence_standing(snapshot, artifact, record, registry),
        )
    }

    #[cfg(test)]
    pub(crate) fn compute_for_test(
        lead: &LeadId,
        snapshot: &LinkedEvidenceSnapshot,
        audience: Audience,
        _registry: &RegistrySnapshot,
        refutation: bool,
        objection: bool,
        standing: impl Fn(&crate::wire::Artifact, &crate::wire::VerificationV1) -> Option<bool>,
    ) -> Computed {
        Self::compute_with(
            lead,
            snapshot,
            audience,
            ValidatedFacts {
                refutation,
                objection,
            },
            &standing,
        )
        .0
    }

    fn compute_with(
        lead: &LeadId,
        snapshot: &LinkedEvidenceSnapshot,
        audience: Audience,
        facts: ValidatedFacts,
        standing: &dyn Fn(&crate::wire::Artifact, &crate::wire::VerificationV1) -> Option<bool>,
    ) -> (Computed, Option<PolicySource>) {
        let without_record = |status| {
            (
                Computed {
                    status,
                    applicability: Applicability::Unestablished,
                    status_record: None,
                    deciding_record: None,
                    qualified: true,
                },
                None,
            )
        };
        let integrity = || without_record(Status::IntegrityFailure);
        if lead != snapshot.lead() {
            return integrity();
        }
        // The run is judged, not the part (plan §5.1, §5.3): each run on the
        // chain is one record here, under its last part's artifact and
        // record ID, with every part's rounds. A run with a missing,
        // duplicated or out-of-order part breaks the chain.
        let Ok(runs) = snapshot.runs() else {
            return integrity();
        };
        let runs: Vec<(crate::wire::Artifact, crate::wire::VerificationV1)> = runs
            .iter()
            .map(|run| (run.artifact().clone(), run.record().clone()))
            .collect();
        let records: Vec<_> = runs
            .iter()
            .filter(|(_, record)| &record.lead_id == lead)
            .collect();
        // An internally inconsistent true summary is broken, even if its
        // claimed rounds would otherwise make it ineligible as S.
        if records.iter().any(|(_, r)| {
            r.kind == RecordKind::Verify
                && r.result == OracleResult::True
                && !true_summary_consistent(r)
        }) {
            return integrity();
        }
        // A retest names the record it retested and that record's digest. If
        // the store no longer holds that exact record, the retest's originals
        // are gone and it cannot read as a fix (INV-04, F-52).
        if records.iter().any(|(_, r)| {
            r.retest.as_ref().is_some_and(|retest| {
                !records.iter().any(|(artifact, earlier)| {
                    earlier.record_id == retest.baseline_record
                        && earlier.sequence < r.sequence
                        && artifact.digest == retest.baseline_digest
                })
            })
        }) {
            return integrity();
        }
        let qualifies = |custody| qualifies(audience, custody);
        let s = records
            .iter()
            .rev()
            .find(|(_, r)| {
                r.kind == RecordKind::Verify
                    && r.result == OracleResult::True
                    && profile_true(r)
                    && qualifies(r.custody)
            })
            .copied();
        let Some((s_artifact, s_record)) = s else {
            let any_true = records.iter().any(|(_, r)| {
                r.kind == RecordKind::Verify && r.result == OracleResult::True && profile_true(r)
            });
            if any_true {
                let (mut own, policy_source) =
                    Self::compute_with(lead, snapshot, Audience::Internal, facts, standing);
                own.qualified = false;
                own.applicability = Applicability::Unestablished;
                return (own, policy_source);
            }
            if facts.refutation || refutation(snapshot.events()).is_some() {
                return without_record(Status::Refuted);
            }
            let state = lead_state(snapshot.events());
            let last = records
                .iter()
                .rev()
                .find(|(_, r)| r.kind == RecordKind::Verify)
                .map_or(LastOutcome::None, |(_, r)| match r.result {
                    OracleResult::False => LastOutcome::False,
                    OracleResult::Invalid | OracleResult::Error => LastOutcome::Invalid,
                    OracleResult::True => LastOutcome::Invalid,
                });
            return without_record(Status::Lead { state, last });
        };
        let s_experiment = match snapshot.experiment(s_artifact, s_record) {
            Ok(value) => value,
            // Retracted evidence leaves the record stale. The frozen
            // experiment cannot be compared, so nothing else is established.
            Err(error) if is_retracted(&error) => {
                return (
                    Computed {
                        status: Status::NeedsReview,
                        applicability: Applicability::Unestablished,
                        status_record: Some(s_record.record_id.clone()),
                        deciding_record: Some(s_record.record_id.clone()),
                        qualified: true,
                    },
                    None,
                );
            }
            Err(_) => return integrity(),
        };
        let Some(s_manifest) = snapshot
            .manifests()
            .iter()
            .find(|m| m.revision() == s_record.engagement_revision)
        else {
            return integrity();
        };
        if !experiment_matches_manifest(&s_experiment, s_manifest) {
            return integrity();
        }
        let mut d = (s_artifact, s_record);
        for (artifact, record) in &records {
            if record.sequence <= s_record.sequence {
                continue;
            }
            if record.kind == RecordKind::Retest
                && record.retest.as_ref().is_some_and(|r| {
                    r.baseline_record == s_record.record_id
                        && r.baseline_digest == s_artifact.digest
                })
            {
                d = (artifact, record);
            }
            if record.kind == RecordKind::Verify
                && record.result == OracleResult::False
                && record.property.id == s_record.property.id
                && same_record_slots(&record.slots, &s_record.slots)
                && same_lead_bindings(snapshot, record.lead_revision, s_record.lead_revision)
            {
                match snapshot.experiment(artifact, record) {
                    Ok(experiment) if same_bindings(&s_experiment, &experiment) => {
                        let Some(manifest) = snapshot
                            .manifests()
                            .iter()
                            .find(|m| m.revision() == record.engagement_revision)
                        else {
                            return integrity();
                        };
                        if !experiment_matches_manifest(&experiment, manifest) {
                            return integrity();
                        }
                        if manifest_bindings_same(s_manifest, manifest, &s_experiment) {
                            d = (artifact, record);
                        }
                    }
                    // A retracted later failure cannot be compared with S. It
                    // decides, so its own staleness leaves applicability open.
                    Err(error) if is_retracted(&error) => d = (artifact, record),
                    Err(_) => return integrity(),
                    _ => {}
                }
            }
        }
        let ids = (
            Some(s_record.record_id.clone()),
            Some(d.1.record_id.clone()),
        );
        let finish = |status, applicability, policy_source| {
            (
                Computed {
                    status,
                    applicability,
                    status_record: ids.0.clone(),
                    deciding_record: ids.1.clone(),
                    qualified: true,
                },
                policy_source,
            )
        };
        let Some(s_stands) = standing(s_artifact, s_record) else {
            return finish(Status::IntegrityFailure, Applicability::Unestablished, None);
        };
        let Some(d_stands) = standing(d.0, d.1) else {
            return finish(Status::IntegrityFailure, Applicability::Unestablished, None);
        };
        let run_manifest = s_manifest;
        let Some(bindings_stand) =
            current_bindings_stand(snapshot, s_record, &s_experiment, run_manifest)
        else {
            return finish(Status::IntegrityFailure, Applicability::Unestablished, None);
        };
        if !s_stands || !bindings_stand {
            return finish(Status::NeedsReview, Applicability::Unestablished, None);
        }
        // A property record's policy reads its exposure; an outbound-fetch
        // record has none, and its fetch route's `fetchers` decides
        // (docs/adr/out-of-band-observer.md, the 2026-12-16 plan).
        let reading = match (s_experiment.fetch.as_ref(), s_record.exposure) {
            (Some(fetch), None) => PolicyReading::Fetch(&fetch.label),
            (None, Some(exposure)) => PolicyReading::Exposure(exposure),
            _ => return finish(Status::IntegrityFailure, Applicability::Unestablished, None),
        };
        let policy = applicable_policy(snapshot.manifests(), run_manifest, &s_experiment, reading);
        let mut applicability = if !d_stands || !qualifies(d.1.custody) {
            Applicability::Unestablished
        } else {
            applicability(d.1, s_record.sequence)
        };
        if snapshot.records().iter().any(|(_, r)| {
            r.sequence > d.1.sequence
                && r.target.origin == d.1.target.origin
                && r.target.deployment_marker != d.1.target.deployment_marker
        }) {
            applicability = Applicability::Unestablished;
        }
        if audience == Audience::ThirdParty
            && records.iter().any(|(_, r)| {
                r.sequence > s_record.sequence
                    && r.kind == RecordKind::Verify
                    && r.result == OracleResult::True
                    && !qualifies(r.custody)
            })
        {
            applicability = Applicability::Unestablished;
        }
        if policy == Some(false)
            && later_allowing(snapshot.manifests(), run_manifest, &s_experiment, reading)
        {
            applicability = Applicability::Unestablished;
        }
        let owner_from_lead = s_record
            .slots
            .iter()
            .any(|slot| slot.name.as_str() == "owner" && slot.source == SlotSource::Lead);
        let disputed = facts.objection
            || objections(snapshot.events(), Some((d.1.sequence, &d.1.record_id)))
                .iter()
                .any(|standing| standing.state == ObjectionState::Unresolved);
        let status = if policy == Some(true) {
            Status::Refuted
        } else if disputed {
            Status::Disputed
        } else if policy.is_none() || owner_from_lead {
            Status::Conditional
        } else {
            Status::Verified
        };
        finish(
            status,
            applicability,
            policy.map(|_| PolicySource::Engagement),
        )
    }
}

/// The same evidence and current-binding gates used by status computation.
/// The list is audience-independent so each standing custody tier remains visible.
pub(crate) fn standing_true_records(
    snapshot: &LinkedEvidenceSnapshot,
    registry: &RegistrySnapshot,
) -> Vec<(VerificationId, Custody)> {
    let Ok(runs) = snapshot.runs() else {
        return Vec::new();
    };
    runs.iter()
        .map(|run| (run.artifact(), run.record()))
        .filter_map(|(artifact, record)| {
            if &record.lead_id != snapshot.lead()
                || record.kind != RecordKind::Verify
                || record.result != OracleResult::True
                || !true_summary_consistent(record)
                || !profile_true(record)
                || evidence_standing(snapshot, artifact, record, registry) != Some(true)
            {
                return None;
            }
            let experiment = snapshot.experiment(artifact, record).ok()?;
            let manifest = snapshot
                .manifests()
                .iter()
                .find(|m| m.revision() == record.engagement_revision)?;
            if !experiment_matches_manifest(&experiment, manifest)
                || current_bindings_stand(snapshot, record, &experiment, manifest) != Some(true)
            {
                return None;
            }
            Some((record.record_id.clone(), record.custody))
        })
        .collect()
}

pub(crate) fn evidence_standing(
    snapshot: &LinkedEvidenceSnapshot,
    artifact: &crate::wire::Artifact,
    record: &crate::wire::VerificationV1,
    registry: &RegistrySnapshot,
) -> Option<bool> {
    match snapshot.reevaluate(artifact) {
        Ok(_) if !registry.revoked.contains(&record.oracle) => Some(true),
        Ok(_) | Err(RecordError::OracleUnavailable) => Some(false),
        // The record, or evidence it cites, was retracted: it is stale, not
        // broken. Investigation still holds the bytes, so nothing is missing.
        Err(error) if is_retracted(&error) => Some(false),
        Err(_) => None,
    }
}

/// A read refused only because the evidence was withdrawn (plan section 5.1).
fn is_retracted(error: &RecordError) -> bool {
    matches!(
        error,
        RecordError::Evidence(crate::evidence::EvidenceError::Withdrawn { .. })
    )
}

fn current_bindings_stand(
    snapshot: &LinkedEvidenceSnapshot,
    record: &crate::wire::VerificationV1,
    experiment: &FrozenExperiment,
    run_manifest: &ManifestRevision,
) -> Option<bool> {
    let current_manifest = snapshot.manifests().last()?;
    let current_binding = snapshot.bindings().last();
    Some(
        current_binding.is_some_and(|binding| {
            same_lead_bindings(snapshot, record.lead_revision, binding.revision)
        }) && manifest_bindings_same(run_manifest, current_manifest, experiment),
    )
}

fn true_summary_consistent(record: &crate::wire::VerificationV1) -> bool {
    let yes = record
        .rounds
        .iter()
        .filter(|round| round.result == OracleResult::True)
        .count();
    yes > 0
        && record
            .rounds
            .iter()
            .all(|round| matches!(round.result, OracleResult::True | OracleResult::False))
        && record.reproduction
            == if yes == record.rounds.len() {
                crate::wire::Reproduction::Reproduced
            } else {
                crate::wire::Reproduction::Intermittent
            }
}
fn profile_true(record: &crate::wire::VerificationV1) -> bool {
    if record.rounds.is_empty()
        || record
            .rounds
            .iter()
            .any(|round| !matches!(round.result, OracleResult::True | OracleResult::False))
    {
        return false;
    }
    let true_count = record
        .rounds
        .iter()
        .filter(|round| round.result == OracleResult::True)
        .count();
    match record.profile {
        crate::wire::Profile::RuntimeControlledV1 => true_count == record.rounds.len(),
        crate::wire::Profile::RuntimeIntermittentV1 => true_count >= 2,
    }
}
fn same_record_slots(a: &[crate::wire::Slot], b: &[crate::wire::Slot]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.name == y.name && x.digest == y.digest)
}
fn same_lead_bindings(snapshot: &LinkedEvidenceSnapshot, a: u64, b: u64) -> bool {
    snapshot
        .bindings()
        .iter()
        .find(|value| value.revision == a)
        .zip(snapshot.bindings().iter().find(|value| value.revision == b))
        .is_some_and(|(x, y)| x.class == y.class && x.property == y.property && x.slots == y.slots)
}
fn same_bindings(a: &FrozenExperiment, b: &FrozenExperiment) -> bool {
    let same_target = match (&a.property, &b.property, &a.fetch, &b.fetch) {
        (Some(x), Some(y), None, None) => x.label == y.label && x.resource == y.resource,
        (None, None, Some(x), Some(y)) => x.label == y.label && x.operation == y.operation,
        _ => false,
    };
    same_target
        && a.slots.len() == b.slots.len()
        && a.slots.iter().all(|(name, slot)| {
            b.slots
                .get(name)
                .is_some_and(|other| slot.value == other.value)
        })
        && a.principals == b.principals
}
fn experiment_matches_manifest(experiment: &FrozenExperiment, manifest: &ManifestRevision) -> bool {
    if experiment.engagement.revision != manifest.revision()
        || &experiment.engagement.digest != manifest.digest()
    {
        return false;
    }
    let declared = match (&experiment.property, &experiment.fetch) {
        (Some(property), None) => {
            let Some(declared) = manifest.properties().get(&property.label) else {
                return false;
            };
            declared.resource == property.resource
                && crate::canonical::to_vec(declared)
                    .ok()
                    .is_some_and(|bytes| {
                        crate::canonical::Sha256Digest::of(&bytes) == property.digest
                    })
        }
        // An outbound-fetch experiment binds the engagement's fetch route,
        // byte for byte.
        (None, Some(fetch)) => manifest
            .fetches()
            .get(&fetch.label)
            .is_some_and(|declared| {
                declared.operation == fetch.operation
                    && crate::canonical::to_vec(declared)
                        .ok()
                        .is_some_and(|bytes| {
                            crate::canonical::Sha256Digest::of(&bytes) == fetch.digest
                        })
            }),
        _ => false,
    };
    declared
        && experiment.principals.values().all(|bound| {
            manifest
                .principals()
                .get(&bound.principal)
                .is_some_and(|principal| {
                    principal.session == bound.session
                        && principal.verifier_session == bound.verifier_session
                        && principal.groups == bound.groups
                        && principal.identity_probe == bound.identity_probe
                })
        })
}
fn manifest_bindings_same(
    a: &ManifestRevision,
    b: &ManifestRevision,
    experiment: &FrozenExperiment,
) -> bool {
    let same_property = match (&experiment.property, &experiment.fetch) {
        (Some(property), None) => a
            .properties()
            .get(&property.label)
            .zip(b.properties().get(&property.label))
            .is_some_and(|(x, y)| {
                x.resource == y.resource
                    && x.read == y.read
                    && x.write == y.write
                    && x.plant == y.plant
                    && x.remove == y.remove
            }),
        // The same fetch route; who may use it is policy, compared apart.
        (None, Some(fetch)) => a
            .fetches()
            .get(&fetch.label)
            .zip(b.fetches().get(&fetch.label))
            .is_some_and(|(x, y)| x.operation == y.operation),
        _ => false,
    };
    same_property
        && experiment.principals.values().all(|bound| {
            a.principals().get(&bound.principal) == b.principals().get(&bound.principal)
        })
}
/// Whether the manifest's rule for the claim's access (readers for a read
/// oracle, writers for a state-change oracle) admits the exposure.
pub fn policy_allows(
    manifest: &ManifestRevision,
    experiment: &FrozenExperiment,
    exposure: Exposure,
) -> Option<bool> {
    let property = experiment.property.as_ref()?;
    let owner = &experiment
        .principals
        .iter()
        .find(|(slot, _)| slot.as_str() == "owner")?
        .1
        .principal;
    let actor = match exposure {
        Exposure::Unauthenticated => None,
        Exposure::CrossPrincipal => Some(
            &experiment
                .principals
                .iter()
                .find(|(slot, _)| slot.as_str() == "other")?
                .1
                .principal,
        ),
    };
    match Policy::allows_engagement(
        exposure,
        PolicyContext {
            manifest,
            property: &property.label,
            resource: &property.resource,
            target_version: manifest.target_version(),
            access: Access::for_claim_class(experiment.template.id.as_str()),
            owner,
            actor,
        },
    ) {
        PolicyDecision::Allowed => Some(true),
        PolicyDecision::Denied => Some(false),
        PolicyDecision::NoRule => None,
    }
}
/// What a `true` record's policy reads: a property record's exposure, or an
/// outbound-fetch record's fetch route.
#[derive(Clone, Copy)]
enum PolicyReading<'a> {
    Exposure(Exposure),
    Fetch(&'a crate::engagement::Label),
}

/// Whether the manifest's fetch rule admits the actor making the target fetch
/// a URL of their choice through `fetch` (`Policy::allows_fetch`). Every live
/// run of this class has a login: a run without one waits for a later bone.
pub fn fetch_policy_allows(
    manifest: &ManifestRevision,
    fetch: &crate::engagement::Label,
) -> Option<bool> {
    match Policy::allows_fetch(manifest, fetch, true) {
        PolicyDecision::Allowed => Some(true),
        PolicyDecision::Denied => Some(false),
        PolicyDecision::NoRule => None,
    }
}
fn policy_reading(
    manifest: &ManifestRevision,
    experiment: &FrozenExperiment,
    reading: PolicyReading<'_>,
) -> Option<bool> {
    match reading {
        PolicyReading::Exposure(exposure) => policy_allows(manifest, experiment, exposure),
        PolicyReading::Fetch(fetch) => fetch_policy_allows(manifest, fetch),
    }
}
fn applicable_policy(
    manifests: &[ManifestRevision],
    at_run: &ManifestRevision,
    experiment: &FrozenExperiment,
    reading: PolicyReading<'_>,
) -> Option<bool> {
    policy_reading(at_run, experiment, reading).or_else(|| {
        manifests
            .iter()
            .filter(|m| {
                m.revision() > at_run.revision() && m.target_version() == at_run.target_version()
            })
            .find_map(|m| policy_reading(m, experiment, reading))
    })
}
fn later_allowing(
    manifests: &[ManifestRevision],
    at_run: &ManifestRevision,
    experiment: &FrozenExperiment,
    reading: PolicyReading<'_>,
) -> bool {
    manifests
        .iter()
        .filter(|m| m.revision() > at_run.revision())
        .any(|m| policy_reading(m, experiment, reading) == Some(true))
}
fn applicability(record: &crate::wire::VerificationV1, s_sequence: u64) -> Applicability {
    if record.sequence == s_sequence {
        return Applicability::AsObserved;
    }
    let Some(retest) = &record.retest else {
        return Applicability::Unestablished;
    };
    match (retest.property_result, retest.functional_result) {
        (
            PropertyResult::StillViolated,
            FunctionalResult::PreservedWithinTestedScope | FunctionalResult::NotTested,
        ) => Applicability::StillViolated,
        (
            PropertyResult::NoViolationWithinTestedScope,
            FunctionalResult::PreservedWithinTestedScope,
        ) => Applicability::FixedWithinTestedScope,
        _ => Applicability::Unestablished,
    }
}
