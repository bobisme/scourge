//! Record glue for `web.forbidden-state-change.v1`.
//!
//! The same record path as the first oracle: the verifier builds typed
//! observations from its own acquisition, evaluates them, writes the record,
//! then rebuilds the observations from the record's retained originals alone
//! and requires the same evaluation. Only the round shape differs: one
//! planted object, three writes and three owner reads.
//!
//! The record names each fresh value by the object it was written into and
//! the flow that wrote it: `primary` for the plant's V0 and `primary.W2`,
//! `primary.W1` and `primary.W3` for the control and treatment values. Only
//! their digests are recorded; re-evaluation recovers each value from the
//! retained request body of the flow that sent it and checks the digest.

use std::collections::BTreeMap;

use crate::{
    ids::RunId,
    rounds::{AcquiredRound, RoundFlow},
    template::FrozenExperiment,
    wire::{Canary as RecordCanary, Round, VerificationV1},
};

use crate::canonical::Sha256Digest;
use crate::teapot::decode_retained_flow;
use crate::verification::{
    CleanupDetail, DecodeLimits, FlowId, IncompleteCause, OracleRef,
    PlantedCanary as ObservationCanary,
    state_change::{
        ChangeCause, ChangeEvaluation, ChangeFlowId, ChangeObservations, SavedChangeFlow,
        WriteDetail, registry,
    },
};

use super::{
    PRIMARY_OBJECT, RecordError, RecordEvidence, cleanup_detail, decoding_for, plant_detail,
    plant_from_record, selected_acquired, subject_from_body, wire_text,
};

/// The acquisition flow for one frozen state-change flow.
pub(super) fn round_flow(flow: ChangeFlowId) -> RoundFlow {
    match flow {
        ChangeFlowId::I1 => RoundFlow::I1,
        ChangeFlowId::I2 => RoundFlow::I2,
        ChangeFlowId::P => RoundFlow::P,
        ChangeFlowId::W2 => RoundFlow::W2,
        ChangeFlowId::R2 => RoundFlow::R2,
        ChangeFlowId::W1 => RoundFlow::W1,
        ChangeFlowId::R1 => RoundFlow::R1,
        ChangeFlowId::W3 => RoundFlow::W3,
        ChangeFlowId::R3 => RoundFlow::R3,
        ChangeFlowId::I3 => RoundFlow::I3,
        ChangeFlowId::I4 => RoundFlow::I4,
        ChangeFlowId::C => RoundFlow::C,
    }
}

/// The record's object label for the values a flow sent.
pub(super) fn canary_object(flow: RoundFlow) -> Option<&'static str> {
    match flow {
        RoundFlow::P => Some(PRIMARY_OBJECT),
        RoundFlow::W2 => Some("primary.W2"),
        RoundFlow::W1 => Some("primary.W1"),
        RoundFlow::W3 => Some("primary.W3"),
        _ => None,
    }
}

/// Every fresh value of the round, as digests labelled by object.
pub(super) fn record_canaries(acquired: &AcquiredRound) -> Result<Vec<RecordCanary>, RecordError> {
    let mut canaries = Vec::new();
    let mut sent = vec![(RoundFlow::P, &acquired.primary)];
    for flow in [RoundFlow::W2, RoundFlow::W1, RoundFlow::W3] {
        sent.push((
            flow,
            acquired
                .writes
                .get(&flow)
                .ok_or(RecordError::InvalidRecord)?,
        ));
    }
    for (flow, values) in sent {
        let object = canary_object(flow).ok_or(RecordError::InvalidRecord)?;
        for value in values {
            canaries.push(RecordCanary {
                object: wire_text(object)?,
                field: wire_text(value.field.as_str())?,
                digest: Sha256Digest::of(value.canary.as_str().as_bytes()),
            });
        }
    }
    Ok(canaries)
}

fn observation_canaries(
    planted: &[crate::rounds::PlantedCanary],
) -> Result<Vec<ObservationCanary>, RecordError> {
    planted
        .iter()
        .map(|planted| {
            Ok(ObservationCanary {
                field: crate::verification::FieldName::from(wire_text(planted.field.as_str())?),
                canary: planted.canary.clone(),
            })
        })
        .collect()
}

fn missing(run: &RunId, flow: ChangeFlowId, sequence: u64) -> SavedChangeFlow {
    SavedChangeFlow {
        flow,
        run: run.clone(),
        sequence,
        completeness: crate::wire::Completeness::Missing,
        decoding: Default::default(),
        decoder: None,
        original: None,
        body: Vec::new(),
        subject: None,
        plant: None,
        write: None,
        cleanup: None,
    }
}

fn observations(
    run: &RunId,
    round: u64,
    limits: DecodeLimits,
    flows: Vec<SavedChangeFlow>,
) -> Result<ChangeObservations, RecordError> {
    Ok(ChangeObservations {
        schema: wire_text(registry::OBSERVATION_SCHEMA)?,
        oracle: OracleRef {
            id: wire_text(registry::ORACLE_ID)?,
            version: wire_text(registry::ORACLE_VERSION)?,
        },
        run: run.clone(),
        round,
        limits,
        flows,
    })
}

/// The verifier's typed observations of one acquired state-change round.
pub(super) fn observations_from_acquired(
    run: &RunId,
    experiment: &FrozenExperiment,
    round: &AcquiredRound,
) -> Result<ChangeObservations, RecordError> {
    let limits = DecodeLimits::new(
        experiment.decoder.limits.max_decoded_bytes,
        experiment.decoder.limits.max_expansion_ratio,
    );
    let selected = selected_acquired(&round.flows);
    let acquired_cleanup = cleanup_detail(round)?;
    let mut identities = BTreeMap::new();
    for identity in &round.identities {
        if identities
            .insert(identity.contract, identity.subject_digest.as_ref())
            .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut flows = Vec::with_capacity(ChangeFlowId::REQUIRED.len());
    for required in ChangeFlowId::REQUIRED {
        let contract = round_flow(required);
        let Some((position, flow)) = selected.get(&contract).copied() else {
            if required != ChangeFlowId::C {
                flows.push(missing(run, required, flows.len() as u64 + 1));
            }
            continue;
        };
        let plant = (contract == RoundFlow::P)
            .then(|| {
                plant_detail(
                    &flow.response_body,
                    flow.response_head.as_deref(),
                    &round.primary,
                )
            })
            .transpose()?;
        let write = round
            .writes
            .get(&contract)
            .map(|values| {
                Ok::<_, RecordError>(WriteDetail {
                    canaries: observation_canaries(values)?,
                })
            })
            .transpose()?;
        let subject = identities
            .get(&contract)
            .and_then(|digest| *digest)
            .map(|digest| wire_text(digest.as_str()))
            .transpose()?
            .map(crate::verification::Subject::from);
        let cleanup = (contract == RoundFlow::C).then(|| acquired_cleanup.clone());
        let decoding = decoding_for(flow.response_head.as_deref(), &flow.response_body, limits)?;
        flows.push(SavedChangeFlow {
            flow: required,
            run: run.clone(),
            sequence: position as u64 + 1,
            completeness: flow.reference.completeness,
            decoding,
            decoder: decoding.decoder_name(),
            original: flow.reference.original.clone(),
            body: flow.response_body.clone(),
            subject,
            plant,
            write,
            cleanup,
        });
    }
    observations(run, round.number, limits, flows)
}

fn selected_record(flows: &[crate::wire::Flow]) -> BTreeMap<&str, (usize, &crate::wire::Flow)> {
    let mut selected = BTreeMap::new();
    for (position, flow) in flows.iter().enumerate() {
        let Some(contract) = flow.step.as_str().split('.').next() else {
            continue;
        };
        if !ChangeFlowId::REQUIRED
            .iter()
            .any(|required| required.as_str() == contract)
        {
            continue;
        }
        let role = flow.step.as_str().rsplit('.').next();
        if matches!(role, Some("request" | "retry")) {
            selected.insert(contract, (position, flow));
        }
    }
    selected
}

/// Rebuild one round's observations from the record and its retained
/// originals alone.
pub(super) fn observations_from_record(
    evidence: &impl RecordEvidence,
    record: &VerificationV1,
    round: &Round,
    limits: DecodeLimits,
) -> Result<ChangeObservations, RecordError> {
    let selected = selected_record(&round.flows);
    let mut identities = BTreeMap::new();
    for identity in &round.identities {
        if identities
            .insert(identity.step.as_str(), identity)
            .is_some()
        {
            return Err(RecordError::InvalidRecord);
        }
    }
    let mut flows = Vec::with_capacity(ChangeFlowId::REQUIRED.len());
    for required in ChangeFlowId::REQUIRED {
        let Some((position, flow)) = selected.get(required.as_str()).copied() else {
            if required != ChangeFlowId::C {
                flows.push(missing(&record.run_id, required, flows.len() as u64 + 1));
            }
            continue;
        };
        let Some(reference) = &flow.original else {
            if required != ChangeFlowId::C {
                flows.push(missing(&record.run_id, required, position as u64 + 1));
            }
            continue;
        };
        let read = evidence.read(reference)?;
        if !read.holds(reference) {
            return Err(RecordError::DigestMismatch);
        }
        let id = flow.flow_id.ok_or(RecordError::MissingOriginal)?;
        let retained =
            decode_retained_flow(&read.bytes, id).map_err(|_| RecordError::MalformedOriginal)?;
        let response = retained.retained_response();
        if response.completeness != flow.completeness {
            return Err(RecordError::DigestMismatch);
        }
        let contract = round_flow(required);
        let subject = if required.is_identity() {
            subject_from_body(
                &response.body,
                contract,
                reference,
                identities.get(required.as_str()).copied(),
            )?
        } else {
            None
        };
        let sent = canary_object(contract)
            .map(|object| plant_from_record(&retained, &response.body, round, object))
            .transpose()?;
        let (plant, write) = match (required, sent) {
            (ChangeFlowId::P, sent) => (sent, None),
            (_, Some(sent)) => (
                None,
                Some(WriteDetail {
                    canaries: sent.canaries,
                }),
            ),
            (_, None) => (None, None),
        };
        let cleanup = (required == ChangeFlowId::C).then(|| CleanupDetail {
            attempted: true,
            removed: Vec::new(),
        });
        let decoding = decoding_for(
            retained.response.rendered_head.as_deref(),
            &response.body,
            limits,
        )?;
        flows.push(SavedChangeFlow {
            flow: required,
            run: record.run_id.clone(),
            sequence: position as u64 + 1,
            completeness: flow.completeness,
            decoding,
            decoder: decoding.decoder_name(),
            original: Some(reference.clone()),
            body: response.body,
            subject,
            plant,
            write,
            cleanup,
        });
    }
    observations(&record.run_id, round.number, limits, flows)
}

/// The owner-path faults of a state-change round, in the first oracle's
/// terms, so `retest::owner_path_failed` reads both oracles alike (plan 6.8
/// item 1): the owner could not create the object, or the owner's identity
/// probe named no subject or not the registered shape. Any other fault leaves
/// the legitimate path unshown and is not carried.
fn owner_path_causes(causes: &[ChangeCause]) -> Vec<IncompleteCause> {
    let owner_probe = |flow: ChangeFlowId| match flow {
        ChangeFlowId::I1 => Some(FlowId::I1),
        ChangeFlowId::I3 => Some(FlowId::I3),
        _ => None,
    };
    causes
        .iter()
        .filter_map(|cause| match cause {
            ChangeCause::PlantOwnershipUnestablished => {
                Some(IncompleteCause::PlantOwnershipUnestablished { flow: FlowId::P })
            }
            ChangeCause::SubjectMissing { flow } => {
                owner_probe(*flow).map(|flow| IncompleteCause::SubjectMissing { flow })
            }
            ChangeCause::FlowShapeMismatch { flow } => {
                owner_probe(*flow).map(|flow| IncompleteCause::FlowShapeMismatch { flow })
            }
            _ => None,
        })
        .collect()
}

/// The record keeps the verdict, never the evidence detail behind it; only
/// whether the owner's own path failed survives, which a retest's functional
/// result reads the same way from the live round and from its originals.
pub(super) fn without_detail(evaluation: ChangeEvaluation) -> super::Evaluation {
    super::Evaluation {
        result: evaluation.result,
        exposure: evaluation.exposure,
        after_owner_read: evaluation.after_owner_read,
        fields_crossed: evaluation.fields_crossed,
        reason_codes: evaluation.reason_codes,
        evidence: owner_path_causes(&evaluation.evidence),
        cleanup: evaluation.cleanup,
        decoders: evaluation.decoders,
        fault: evaluation.fault,
    }
}
