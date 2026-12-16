//! The trusted verifier's pure oracle library.
//!
//! This crate holds the frozen `web.private-object-read.v1` oracle (and the
//! second, `web.forbidden-state-change.v1`, in [`state_change`]): a pure,
//! offline function over the verifier's own typed saved observations
//! ([`oracle::evaluate`]), the bounded decoder that feeds it ([`decode`]), the
//! compiled registration that pins it to
//! [`scourge.oracle-specifications.v1`](../../../../docs/contracts/oracle-specifications.v1.json)
//! ([`registry`]) and the read-only out-of-class gate ([`scope`]).
//!
//! Deliberately absent: network access, credentials, target interaction, an
//! instrument adapter, active dispatch and any policy input. The oracle
//! measures exposure; policy decides what the measurement means.

#![forbid(unsafe_code)]

pub mod coherent_read;
pub mod decode;
pub mod linked;
pub mod observations;
pub mod oracle;
pub mod record;
pub mod refutation;
pub mod registry;
pub mod retest;
pub mod scope;
pub mod ssrf_callback;
pub mod state_change;
pub mod status;
pub mod stored_script;

pub use decode::{
    ContentCoding, DecodeError, DecodeLimits, DecodedBody, DecoderName, Decoding, TransferCoding,
    decode,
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

/// A frozen oracle this build evaluates, named by the exact identity,
/// version and contract digest a frozen experiment or verification record
/// carries. Anything else is not a compiled oracle and cannot be evaluated or
/// read as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompiledOracle {
    /// `web.private-object-read.v1`.
    ObjectRead,
    /// `web.forbidden-state-change.v1`.
    StateChange,
    /// `web.ssrf-callback.v1`, the out-of-band observer (bn-3cnc). Not in
    /// [`Self::ALL`] until its guide is published (bn-kcp6).
    SsrfCallback,
}

impl CompiledOracle {
    /// Every oracle this build compiles and publishes a guide for.
    pub const ALL: [Self; 2] = [Self::ObjectRead, Self::StateChange];

    /// The compiled oracle with exactly this identity, version and digest.
    pub fn of(id: &str, version: &str, digest: &crate::canonical::Sha256Digest) -> Option<Self> {
        if id == registry::ORACLE_ID
            && version == registry::ORACLE_VERSION
            && *digest == registry::oracle_digest()
        {
            Some(Self::ObjectRead)
        } else if id == state_change::registry::ORACLE_ID
            && version == state_change::registry::ORACLE_VERSION
            && *digest == state_change::registry::oracle_digest()
        {
            Some(Self::StateChange)
        } else if id == ssrf_callback::registry::ORACLE_ID
            && version == ssrf_callback::registry::ORACLE_VERSION
            && *digest == ssrf_callback::registry::oracle_digest()
        {
            Some(Self::SsrfCallback)
        } else {
            None
        }
    }

    /// The published known misses every record of this oracle carries.
    pub fn known_misses(self) -> &'static [&'static str] {
        match self {
            Self::ObjectRead => &registry::KNOWN_MISSES,
            Self::StateChange => &state_change::registry::KNOWN_MISSES,
            Self::SsrfCallback => &ssrf_callback::registry::KNOWN_MISSES,
        }
    }

    /// The repository-relative guide published for this oracle version
    /// (plan §6.7): its flows, what each rules out, the predicate, the invalid
    /// reasons and the known misses.
    pub fn guide(self) -> &'static str {
        match self {
            Self::ObjectRead => registry::ORACLE_GUIDE_PATH,
            Self::StateChange => state_change::registry::ORACLE_GUIDE_PATH,
            Self::SsrfCallback => ssrf_callback::registry::ORACLE_GUIDE_PATH,
        }
    }

    /// The oracle's contract key, which is also its guide's file stem.
    pub fn contract_key(self) -> &'static str {
        match self {
            Self::ObjectRead => registry::ORACLE_CONTRACT_KEY,
            Self::StateChange => state_change::registry::ORACLE_CONTRACT_KEY,
            Self::SsrfCallback => ssrf_callback::registry::ORACLE_CONTRACT_KEY,
        }
    }
}
pub use scope::{ClaimClass, Dispatch, dispatch};
