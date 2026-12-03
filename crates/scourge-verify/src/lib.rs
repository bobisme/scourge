//! The trusted verifier's pure oracle library.
//!
//! This crate holds the frozen `web.private-object-read.v1` oracle and the
//! frozen `web.forbidden-state-change.v1` oracle ([`state_change`]). The first is a pure,
//! offline function over the verifier's own typed saved observations
//! ([`oracle::evaluate`]), the bounded decoder that feeds it ([`decode`]), the
//! compiled registration that pins it to
//! [`scourge.oracle-specifications.v1`](../../../docs/contracts/oracle-specifications.v1.json)
//! ([`registry`]) and the read-only out-of-class gate ([`scope`]).
//!
//! Deliberately absent: network access, credentials, target interaction, an
//! instrument adapter, active dispatch and any policy input. The oracle
//! measures exposure; policy decides what the measurement means.

#![forbid(unsafe_code)]

pub use scourge_core::verification::{
    coherent_read, decode, observations, oracle, record, registry, scope, state_change, status,
};

pub use decode::{
    ContentCoding, DecodeError, DecodeLimits, DecodedBody, DecoderName, Decoding, TransferCoding,
};
pub use observations::{
    Canary, CleanupDetail, FieldName, FlowId, OBSERVATION_SCHEMA, ObjectKey, OracleRef,
    PlantDetail, PlantedCanary, SavedFlow, SavedObservations, Subject,
};
pub use oracle::{
    CleanupRecord, Evaluation, FaultCause, IncompleteCause, Verdict, evaluate, supervise,
};
pub use record::{
    Disposition, PublicationError, PublishedVerification, RecordError, StoredVerification,
    VerificationContext, VerificationRecordOptions, disposition, evaluate_and_publish,
    evaluate_and_store, evaluate_instrument, reconcile_publication,
};
pub use registry::{InvalidReason, ORACLE_CONTRACT_KEY, ORACLE_ID, ORACLE_VERSION};
pub use scope::{ClaimClass, Dispatch, dispatch};
