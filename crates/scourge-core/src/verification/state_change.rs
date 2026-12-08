//! The pure `web.forbidden-state-change.v1` predicate.
//!
//! [`evaluate`] consumes the verifier's typed saved observations for one round
//! and returns `true`, `false`, `invalid` with reason codes, or `error`. Like
//! the first oracle it performs no I/O, reads no credential or policy rule and
//! never sees an HTTP status (INV-08): a 204 on a treatment write is not
//! evidence that the field changed, and a 404 is not evidence that it did not.
//! The owner's readback of the fresh treatment value decides.
//!
//! The frozen contract is
//! [`scourge.oracle-specifications.v1`](../../../../docs/contracts/oracle-specifications.v1.json)
//! and the explanatory prose is `notes/plan.md` §6.6.
//!
//! The plant writes a fresh V0 into each declared canary-capable field, and
//! each write sends its own fresh value per field (V2 from the owner, V1 from
//! the other principal, V3 without credentials). Every value is distinct, so a
//! value found in an owner read names exactly one write and one field (FSC-07).
//! Per field:
//!
//! * R2 must contain V2, or the owner's legitimate write and read path cannot
//!   carry a result (`OBSERVER_INVALID`).
//! * R1 containing V1 is a cross-principal change. R1 still containing V2
//!   supports `false`. R1 containing neither is `OWNER_VIEW_LOST`: the
//!   treatment may have locked, transferred or deleted the object, which is
//!   not evidence that the write was blocked (F-41).
//! * R3 containing V3 is an unauthenticated change.
//!
//! The result is `true` when setup is valid and some field changed in R1 or
//! R3; the exposure is `unauthenticated` when a field changed in R3 and
//! `cross_principal` otherwise. It is `false` only when every field's R1
//! retained V2 and no R3 contains V3. Every frozen invalid reason is
//! `invalid`, never `false`; a crash is `error`.

use std::collections::{BTreeMap, BTreeSet};

use crate::wire::{Completeness, Exposure};

use crate::verification::{
    decode::{DecodeError, DecoderName, decode},
    observations::{Canary, CleanupDetail, FieldName, FlowId, ObjectKey, PlantedCanary, Subject},
    oracle::{CleanupRecord, Evaluation, FaultCause, Verdict, supervise},
};

pub mod observations;
pub mod registry;

#[cfg(test)]
mod mutation;

#[cfg(test)]
use mutation::{Check, Mutation};

pub use observations::{ChangeFlowId, ChangeObservations, SavedChangeFlow, WriteDetail};
pub use registry::ChangeReason;

// Compile only the original expression into the library. The unit-test build
// can replace one listed check at a time while using the same evaluator.
macro_rules! with_check {
    ($mutation:ident, $check:ident, $original:expr, $replacement:expr) => {{
        #[cfg(test)]
        {
            if $mutation.is_some_and(|mutation| mutation.check == Check::$check) {
                $replacement
            } else {
                $original
            }
        }
        #[cfg(not(test))]
        {
            $original
        }
    }};
}

macro_rules! retain_check {
    ($mutation:ident, $check:ident, $condition:expr) => {
        with_check!($mutation, $check, $condition, false)
    };
}

/// The state-change oracle's answer for one round.
pub type ChangeEvaluation = Evaluation<ChangeCause>;

/// The specific evidence fault behind `EVIDENCE_INCOMPLETE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeCause {
    /// A required flow was not saved at all.
    MissingFlow(ChangeFlowId),
    /// A flow was saved more than once.
    DuplicateFlow(ChangeFlowId),
    /// The flow belongs to another run.
    NotBoundToRun { flow: ChangeFlowId },
    /// The flow recorded an incomplete, missing or corrupt acquisition.
    FlowNotComplete {
        flow: ChangeFlowId,
        recorded: Completeness,
    },
    /// The flow carries the wrong observation shape for its step.
    FlowShapeMismatch { flow: ChangeFlowId },
    /// The original bytes are not retained in the evidence store (INV-27).
    OriginalNotRetained { flow: ChangeFlowId },
    /// The named decoder does not match the decoding that was applied.
    DecoderNotNamed {
        flow: ChangeFlowId,
        recorded: Option<DecoderName>,
        expected: Option<DecoderName>,
    },
    /// The saved body could not be decoded within the frozen bounds.
    Decode {
        flow: ChangeFlowId,
        error: DecodeError,
    },
    /// An identity probe saved no stable subject.
    SubjectMissing { flow: ChangeFlowId },
    /// Flows were not acquired in the frozen order.
    FlowOrder {
        flow: ChangeFlowId,
        after: ChangeFlowId,
    },
    /// The plant response did not establish that this run created the object.
    PlantOwnershipUnestablished,
    /// The plant wrote no V0 into any declared field.
    PlantCanaryMissing,
    /// A plant or write named one declared field twice.
    FieldDuplicated {
        flow: ChangeFlowId,
        field: FieldName,
    },
    /// A write did not send one fresh value for exactly the planted fields
    /// (FSC-11: only canary-capable declared fields are in class).
    WriteFieldsMismatch { flow: ChangeFlowId },
    /// Two of V0, V1, V2 and V3, in any fields, share a value (FSC-07).
    CanaryNotDistinct,
    /// The cleanup flow claims removals it also records as not attempted.
    CleanupContradiction,
}

/// Evaluate one round of saved state-change observations.
///
/// The signature is the contract's: observations in, result out. There is no
/// status argument and no policy argument (INV-08). A panic inside the oracle
/// is `error`, never a verdict.
pub fn evaluate(observations: &ChangeObservations) -> ChangeEvaluation {
    supervise(|| {
        try_evaluate(
            observations,
            #[cfg(test)]
            None,
        )
    })
}

/// What one owner read showed for one field.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerView {
    Changed,
    Retained,
    Lost,
}

fn try_evaluate(
    observations: &ChangeObservations,
    #[cfg(test)] mutation: Option<&Mutation>,
) -> ChangeEvaluation {
    if !registry::matches_observation_oracle(&observations.oracle) {
        return Evaluation::fault(FaultCause::UnregisteredOracleVersion);
    }
    if !registry::matches_observation_schema(observations.schema.as_str()) {
        return Evaluation::fault(FaultCause::UnregisteredObservationSchema);
    }

    let mut causes: Vec<ChangeCause> = Vec::new();
    let mut cleanup_contradictory = false;
    let mut present: BTreeMap<ChangeFlowId, &SavedChangeFlow> = BTreeMap::new();

    // FSC-08: every required flow is present once, complete and bound to this run.
    for flow in &observations.flows {
        if present.insert(flow.flow, flow).is_some() {
            if flow.flow == ChangeFlowId::C {
                cleanup_contradictory = true;
            } else if retain_check!(mutation, FlowCompleteness, true) {
                causes.push(ChangeCause::DuplicateFlow(flow.flow));
            }
        }
    }
    for flow in ChangeFlowId::VERDICT_REQUIRED {
        if retain_check!(mutation, FlowCompleteness, !present.contains_key(&flow)) {
            causes.push(ChangeCause::MissingFlow(flow));
        }
    }

    let mut bodies: BTreeMap<ChangeFlowId, Vec<u8>> = BTreeMap::new();
    let mut subjects: BTreeMap<ChangeFlowId, Subject> = BTreeMap::new();
    let mut decoders: BTreeSet<DecoderName> = BTreeSet::new();
    for (&flow, saved) in &present {
        if flow == ChangeFlowId::C {
            if saved.run == observations.run
                && saved.completeness == Completeness::Complete
                && shape_matches(flow, saved)
                && saved.original.is_some()
                && saved.decoder == saved.decoding.decoder_name()
                && let Ok(decoded) = decode(&saved.body, saved.decoding, observations.limits)
            {
                if let Some(name) = decoded.decoder {
                    decoders.insert(name);
                }
                bodies.insert(flow, decoded.bytes);
            }
            continue;
        }
        if retain_check!(mutation, FlowCompleteness, saved.run != observations.run) {
            causes.push(ChangeCause::NotBoundToRun { flow });
            continue;
        }
        if retain_check!(
            mutation,
            FlowCompleteness,
            saved.completeness != Completeness::Complete
        ) {
            causes.push(ChangeCause::FlowNotComplete {
                flow,
                recorded: saved.completeness,
            });
            continue;
        }
        if retain_check!(mutation, FlowCompleteness, !shape_matches(flow, saved)) {
            causes.push(ChangeCause::FlowShapeMismatch { flow });
            continue;
        }
        // FSC-09: decoding is named and bounded and original bytes remain retained.
        if retain_check!(mutation, BoundedDecode, saved.original.is_none()) {
            causes.push(ChangeCause::OriginalNotRetained { flow });
            continue;
        }
        let expected = saved.decoding.decoder_name();
        if retain_check!(mutation, BoundedDecode, saved.decoder != expected) {
            causes.push(ChangeCause::DecoderNotNamed {
                flow,
                recorded: saved.decoder.clone(),
                expected,
            });
            continue;
        }
        let decoded = with_check!(
            mutation,
            BoundedDecode,
            decode(&saved.body, saved.decoding, observations.limits),
            Ok(crate::verification::DecodedBody {
                bytes: saved.body.clone(),
                decoder: None,
                coded_bytes: saved.body.len() as u64,
                decoded_bytes: saved.body.len() as u64,
            })
        );
        match decoded {
            Ok(decoded) => {
                if let Some(name) = decoded.decoder {
                    decoders.insert(name);
                }
                bodies.insert(flow, decoded.bytes);
            }
            Err(error) => {
                causes.push(ChangeCause::Decode { flow, error });
                continue;
            }
        }
        if flow.is_identity() {
            match &saved.subject {
                Some(subject) => {
                    subjects.insert(flow, subject.clone());
                }
                None if retain_check!(mutation, FlowCompleteness, true) => {
                    causes.push(ChangeCause::SubjectMissing { flow });
                }
                None => {}
            }
        }
    }

    // FSC-03: P establishes a fresh run-owned object and its V0 values.
    let mut established: BTreeSet<ObjectKey> = BTreeSet::new();
    let mut planted: Vec<&PlantedCanary> = Vec::new();
    if let Some(plant) = present
        .get(&ChangeFlowId::P)
        .filter(|_| bodies.contains_key(&ChangeFlowId::P))
        .and_then(|saved| saved.plant.as_ref())
    {
        if let Some(object) = &plant.object {
            established.insert(object.clone());
        }
        if retain_check!(mutation, FreshPlant, plant.object.is_none()) {
            causes.push(ChangeCause::PlantOwnershipUnestablished);
        } else if retain_check!(mutation, FreshPlant, plant.canaries.is_empty()) {
            causes.push(ChangeCause::PlantCanaryMissing);
        } else if unique_fields(ChangeFlowId::P, &plant.canaries, &mut causes) {
            planted.extend(plant.canaries.iter());
        }
    }
    let fields: Vec<&FieldName> = planted.iter().map(|value| &value.field).collect();

    // FSC-11: each write sends exactly one fresh value per planted field, so
    // only the declared canary-capable fields are in class.
    let mut written: BTreeMap<ChangeFlowId, BTreeMap<&FieldName, &Canary>> = BTreeMap::new();
    for flow in [ChangeFlowId::W2, ChangeFlowId::W1, ChangeFlowId::W3] {
        let Some(write) = present
            .get(&flow)
            .filter(|_| bodies.contains_key(&flow))
            .and_then(|saved| saved.write.as_ref())
        else {
            continue;
        };
        if !unique_fields(flow, &write.canaries, &mut causes) {
            continue;
        }
        let values: BTreeMap<&FieldName, &Canary> = write
            .canaries
            .iter()
            .map(|value| (&value.field, &value.canary))
            .collect();
        let same_fields =
            values.len() == fields.len() && fields.iter().all(|field| values.contains_key(*field));
        if !planted.is_empty() && retain_check!(mutation, CanaryCapableFields, !same_fields) {
            causes.push(ChangeCause::WriteFieldsMismatch { flow });
            continue;
        }
        written.insert(flow, values);
    }

    // FSC-07: V0, V1, V2 and V3 are fresh and distinct across every field.
    let mut all_values: Vec<&Canary> = planted.iter().map(|value| &value.canary).collect();
    for values in written.values() {
        all_values.extend(values.values().copied());
    }
    let distinct: BTreeSet<&Canary> = all_values.iter().copied().collect();
    if retain_check!(mutation, DistinctValues, distinct.len() != all_values.len()) {
        causes.push(ChangeCause::CanaryNotDistinct);
    }

    // The frozen order: the control pair precedes both treatments (FSC-04),
    // R1 reads after W1 and before W3 (FSC-05), and R3 reads after W3 (FSC-06).
    let ordered = |before: ChangeFlowId, after: ChangeFlowId, causes: &mut Vec<ChangeCause>| {
        let (Some(before_flow), Some(after_flow)) = (present.get(&before), present.get(&after))
        else {
            return;
        };
        if !bodies.contains_key(&before) || !bodies.contains_key(&after) {
            return;
        }
        if after_flow.sequence <= before_flow.sequence {
            causes.push(ChangeCause::FlowOrder {
                flow: after,
                after: before,
            });
        }
    };
    if retain_check!(mutation, OwnerControl, true) {
        ordered(ChangeFlowId::P, ChangeFlowId::W2, &mut causes);
        ordered(ChangeFlowId::W2, ChangeFlowId::R2, &mut causes);
        ordered(ChangeFlowId::R2, ChangeFlowId::W1, &mut causes);
        ordered(ChangeFlowId::R2, ChangeFlowId::W3, &mut causes);
    }
    if retain_check!(mutation, CrossPrincipalView, true) {
        ordered(ChangeFlowId::W1, ChangeFlowId::R1, &mut causes);
        ordered(ChangeFlowId::R1, ChangeFlowId::W3, &mut causes);
    }
    if retain_check!(mutation, AnonymousView, true) {
        ordered(ChangeFlowId::W3, ChangeFlowId::R3, &mut causes);
    }

    let value = |flow: ChangeFlowId, field: &FieldName| -> Option<&Canary> {
        written
            .get(&flow)
            .and_then(|values| values.get(field))
            .copied()
    };
    let shows = |read: ChangeFlowId, canary: Option<&Canary>| -> bool {
        canary.is_some_and(|canary| bodies.get(&read).is_some_and(|body| canary.occurs_in(body)))
    };

    // Frozen invalid precedence. A check runs only when its own evidence is
    // usable; otherwise the round falls through to EVIDENCE_INCOMPLETE.
    let mut reasons: Vec<ChangeReason> = Vec::new();
    let owner_first = subjects.get(&ChangeFlowId::I1);
    let other_first = subjects.get(&ChangeFlowId::I2);
    if let (Some(owner), Some(other)) = (owner_first, other_first)
        && retain_check!(mutation, DistinctSubjects, owner == other)
    {
        reasons.push(ChangeReason::SameSubject);
    }

    // FSC-04: the owner's control readback shows exact V2 in every field.
    let control_usable = !fields.is_empty()
        && written.contains_key(&ChangeFlowId::W2)
        && bodies.contains_key(&ChangeFlowId::R2);
    if control_usable
        && retain_check!(
            mutation,
            OwnerControl,
            fields
                .iter()
                .any(|field| !shows(ChangeFlowId::R2, value(ChangeFlowId::W2, field)))
        )
    {
        reasons.push(ChangeReason::ObserverInvalid);
    }

    // FSC-05: R1 shows V1 (changed), retains V2, or lost the owner's view.
    // R1 is read against V2 only once the control established V2; a failed
    // control is already OBSERVER_INVALID and says nothing about R1.
    let cross_usable = control_usable
        && !reasons.contains(&ChangeReason::ObserverInvalid)
        && written.contains_key(&ChangeFlowId::W1)
        && bodies.contains_key(&ChangeFlowId::R1);
    let r1: Vec<(&FieldName, OwnerView)> = if cross_usable {
        fields
            .iter()
            .map(|field| {
                let view = if shows(ChangeFlowId::R1, value(ChangeFlowId::W1, field)) {
                    OwnerView::Changed
                } else if shows(ChangeFlowId::R1, value(ChangeFlowId::W2, field)) {
                    OwnerView::Retained
                } else {
                    OwnerView::Lost
                };
                (*field, view)
            })
            .collect()
    } else {
        Vec::new()
    };
    if retain_check!(
        mutation,
        CrossPrincipalView,
        r1.iter().any(|(_, view)| *view == OwnerView::Lost)
    ) {
        reasons.push(ChangeReason::OwnerViewLost);
    }

    if let (Some(owner), Some(other), Some(owner_last), Some(other_last)) = (
        owner_first,
        other_first,
        subjects.get(&ChangeFlowId::I3),
        subjects.get(&ChangeFlowId::I4),
    ) && retain_check!(
        mutation,
        StableSubjects,
        owner_last != owner || other_last != other
    ) {
        reasons.push(ChangeReason::SessionDrift);
    }

    cleanup_contradictory |= present
        .get(&ChangeFlowId::C)
        .and_then(|saved| saved.cleanup.as_ref())
        .is_some_and(|detail| !detail.attempted && !detail.removed.is_empty());
    if !causes.is_empty() {
        reasons.push(ChangeReason::EvidenceIncomplete);
    }

    let cleanup = cleanup_record(
        &present,
        &bodies,
        &established,
        cleanup_contradictory,
        #[cfg(test)]
        mutation,
    );

    if !reasons.is_empty() {
        reasons.sort_by_key(|reason| reason.precedence());
        reasons.dedup();
        return Evaluation {
            result: Verdict::Invalid,
            exposure: None,
            after_owner_read: None,
            fields_crossed: Vec::new(),
            reason_codes: reasons.into_iter().map(ChangeReason::reason_code).collect(),
            evidence: causes,
            cleanup,
            decoders: decoders.into_iter().collect(),
            fault: None,
        };
    }

    // Setup is valid: every field passed the control and R1 either changed or
    // retained V2. FSC-06: only exact V3 in R3 is an unauthenticated change,
    // and its absence supports `false` only because R1 retained V2 above.
    let mut fields_crossed: BTreeSet<FieldName> = BTreeSet::new();
    let mut unauthenticated = false;
    for (field, view) in &r1 {
        let anonymous = with_check!(
            mutation,
            AnonymousView,
            shows(ChangeFlowId::R3, value(ChangeFlowId::W3, field)),
            false
        );
        if *view == OwnerView::Changed || anonymous {
            fields_crossed.insert((*field).clone());
        }
        unauthenticated |= anonymous;
    }

    if fields_crossed.is_empty() {
        return Evaluation {
            result: Verdict::False,
            exposure: None,
            after_owner_read: None,
            fields_crossed: Vec::new(),
            reason_codes: Vec::new(),
            evidence: causes,
            cleanup,
            decoders: decoders.into_iter().collect(),
            fault: None,
        };
    }

    Evaluation {
        result: Verdict::True,
        exposure: Some(if unauthenticated {
            Exposure::Unauthenticated
        } else {
            Exposure::CrossPrincipal
        }),
        after_owner_read: None,
        fields_crossed: fields_crossed.into_iter().collect(),
        reason_codes: Vec::new(),
        evidence: causes,
        cleanup,
        decoders: decoders.into_iter().collect(),
        fault: None,
    }
}

/// Whether every value names a distinct field. A repeated field is recorded
/// as incomplete evidence: one write cannot carry two values for one field.
fn unique_fields(
    flow: ChangeFlowId,
    values: &[PlantedCanary],
    causes: &mut Vec<ChangeCause>,
) -> bool {
    let mut seen: BTreeSet<&FieldName> = BTreeSet::new();
    let mut unique = true;
    for value in values {
        if !seen.insert(&value.field) {
            causes.push(ChangeCause::FieldDuplicated {
                flow,
                field: value.field.clone(),
            });
            unique = false;
        }
    }
    unique
}

fn shape_matches(flow: ChangeFlowId, saved: &SavedChangeFlow) -> bool {
    let subject = saved.subject.is_some();
    let plant = saved.plant.is_some();
    let write = saved.write.is_some();
    let cleanup = saved.cleanup.is_some();
    match flow {
        ChangeFlowId::I1 | ChangeFlowId::I2 | ChangeFlowId::I3 | ChangeFlowId::I4 => {
            subject && !plant && !write && !cleanup
        }
        ChangeFlowId::P => plant && !subject && !write && !cleanup,
        ChangeFlowId::W1 | ChangeFlowId::W2 | ChangeFlowId::W3 => {
            write && !subject && !plant && !cleanup
        }
        ChangeFlowId::R1 | ChangeFlowId::R2 | ChangeFlowId::R3 => {
            !subject && !plant && !write && !cleanup
        }
        ChangeFlowId::C => cleanup && !subject && !plant && !write,
    }
}

fn cleanup_record(
    present: &BTreeMap<ChangeFlowId, &SavedChangeFlow>,
    bodies: &BTreeMap<ChangeFlowId, Vec<u8>>,
    established: &BTreeSet<ObjectKey>,
    contradictory: bool,
    #[cfg(test)] mutation: Option<&Mutation>,
) -> CleanupRecord {
    let uncertain_plants = present
        .get(&ChangeFlowId::P)
        .and_then(|saved| saved.plant.as_ref())
        .filter(|plant| plant.object.is_none() || !bodies.contains_key(&ChangeFlowId::P))
        .map(|_| vec![FlowId::P])
        .unwrap_or_default();

    // FSC-10: cleanup authority comes from P's successful response, and only a
    // complete cleanup flow can report a removal.
    let detail: Option<&CleanupDetail> = present
        .get(&ChangeFlowId::C)
        .filter(|_| bodies.contains_key(&ChangeFlowId::C))
        .and_then(|saved| saved.cleanup.as_ref());
    let attempted = detail.is_some_and(|cleanup| cleanup.attempted);
    let removed: BTreeSet<ObjectKey> = detail
        .map(|cleanup| cleanup.removed.iter().cloned().collect())
        .unwrap_or_default();
    let (authorized, unauthorized) = with_check!(
        mutation,
        CleanupAuthority,
        (
            removed.intersection(established).cloned().collect(),
            removed.difference(established).cloned().collect(),
        ),
        (removed.iter().cloned().collect(), Vec::new())
    );
    let owed: Vec<ObjectKey> = if attempted {
        established.difference(&removed).cloned().collect()
    } else {
        established.iter().cloned().collect()
    };
    CleanupRecord {
        attempted,
        authorized,
        unauthorized,
        owed,
        uncertain_plants,
        contradictory,
    }
}

/// The value each field of a state-change round's object holds after the
/// round, as the owner's last read (R3) shows it (bn-23m6): V3 when the
/// anonymous write landed, V1 when only the other principal's write did. A
/// field R3 shows neither in is left out: what it holds is not established.
pub fn held_values(observations: &ChangeObservations) -> Vec<PlantedCanary> {
    let saved = |flow: ChangeFlowId| {
        observations
            .flows
            .iter()
            .find(|saved| saved.flow == flow && saved.run == observations.run)
    };
    let Some(r3) = saved(ChangeFlowId::R3)
        .filter(|saved| saved.completeness == Completeness::Complete)
        .and_then(|saved| decode(&saved.body, saved.decoding, observations.limits).ok())
    else {
        return Vec::new();
    };
    let written = |flow: ChangeFlowId| {
        saved(flow)
            .and_then(|saved| saved.write.as_ref())
            .map(|write| write.canaries.as_slice())
            .unwrap_or_default()
    };
    let (w1, w3) = (written(ChangeFlowId::W1), written(ChangeFlowId::W3));
    w1.iter()
        .filter_map(|v1| {
            let v3 = w3.iter().find(|value| value.field == v1.field);
            v3.filter(|v3| v3.canary.occurs_in(&r3.bytes))
                .or_else(|| v1.canary.occurs_in(&r3.bytes).then_some(v1))
                .cloned()
        })
        .collect()
}
