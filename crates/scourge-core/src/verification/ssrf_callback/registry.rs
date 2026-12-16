//! The compiled registration of `web.ssrf-callback.v1`.
//!
//! The code copy of the parts of
//! [`out-of-band-oracle.v1.json`](../../../../../docs/contracts/out-of-band-oracle.v1.json)
//! the out-of-band oracle depends on: identity, flows, invalid precedence,
//! numbered checks and known misses. That contract is `proposed`, not frozen:
//! it is frozen when its mutation suite qualifies it (bn-kcp6). Tests compare
//! these constants with the file, so the code cannot drift from it without a
//! failing test.

use std::str::FromStr;

use crate::{
    canonical::{self, Sha256Digest},
    wire::ReasonCode,
};

use crate::verification::{
    observations::OracleRef,
    registry::{CheckKind, NumberedCheck},
    ssrf_callback::observations::CallbackFlowId,
};

/// The oracle identity as written in a verification record (`oracle.id`).
pub const ORACLE_ID: &str = "web.ssrf-callback";

/// The oracle version as written in a verification record (`oracle.version`).
pub const ORACLE_VERSION: &str = "1";

/// The key of this oracle in its contract file.
pub const ORACLE_CONTRACT_KEY: &str = "web.ssrf-callback.v1";

/// Repository-relative operator guide for this exact oracle version.
pub const ORACLE_GUIDE_PATH: &str = "docs/oracles/web.ssrf-callback.v1.md";

/// The saved-observation document this oracle reads.
pub const OBSERVATION_SCHEMA: &str = "scourge.ssrf-callback-observations.v1";

/// The contract this build implements.
pub const ORACLE_SPECIFICATION: &str =
    include_str!("../../../../../docs/contracts/out-of-band-oracle.v1.json");

/// The longest wait window a round may record, in milliseconds.
pub const MAX_WINDOW_MS: u64 = 600_000;

/// The window a live round waits after S before it polls the collector, in
/// milliseconds (the 2026-12-16 plan in docs/adr/out-of-band-observer.md).
pub const WINDOW_MS: u64 = 5_000;

/// One of the five `invalid` reason codes, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallbackReason {
    /// The Tk interaction did not arrive within the window.
    ObserverInvalid,
    /// An interaction carrying Tb arrived.
    PathFetch,
    /// I2 differs from I1.
    SessionDrift,
    /// Every interaction carrying Ts comes from a source in the excluded set.
    SourceExcluded,
    /// A required flow or interaction is missing, truncated or lacks
    /// retained original bytes.
    EvidenceIncomplete,
}

impl CallbackReason {
    /// The `invalid_precedence` order.
    pub const PRECEDENCE: [Self; 5] = [
        Self::ObserverInvalid,
        Self::PathFetch,
        Self::SessionDrift,
        Self::SourceExcluded,
        Self::EvidenceIncomplete,
    ];

    /// The wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ObserverInvalid => "OBSERVER_INVALID",
            Self::PathFetch => "PATH_FETCH",
            Self::SessionDrift => "SESSION_DRIFT",
            Self::SourceExcluded => "SOURCE_EXCLUDED",
            Self::EvidenceIncomplete => "EVIDENCE_INCOMPLETE",
        }
    }

    /// The wire reason code carried by a verification record.
    pub fn reason_code(self) -> ReasonCode {
        ReasonCode::from_str(self.code()).expect("reason codes use the registered form")
    }

    /// The position of this code in the precedence order.
    pub fn precedence(self) -> usize {
        Self::PRECEDENCE
            .iter()
            .position(|candidate| *candidate == self)
            .expect("every code is in the precedence list")
    }
}

/// The numbered checks (SSRF-01..SSRF-08) in contract order.
pub const NUMBERED_CHECKS: [NumberedCheck; 8] = [
    NumberedCheck {
        id: "SSRF-01",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "SSRF-02",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "SSRF-03",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "SSRF-04",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "SSRF-05",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "SSRF-06",
        kind: CheckKind::Identity,
    },
    NumberedCheck {
        id: "SSRF-07",
        kind: CheckKind::Scope,
    },
    NumberedCheck {
        id: "SSRF-08",
        kind: CheckKind::Completeness,
    },
];

/// The published known misses, verbatim from the contract.
pub const KNOWN_MISSES: [&str; 4] = [
    "targets that cannot route to the collector's address",
    "fetches that start after the window",
    "DNS-only interactions (HTTP collector only in v1)",
    "the class of destination reached: internal and external destinations are not distinguished",
];

/// Whether a saved observation file names this oracle.
pub fn matches_observation_oracle(oracle: &OracleRef) -> bool {
    oracle.id.as_str() == ORACLE_ID && oracle.version.as_str() == ORACLE_VERSION
}

/// Whether a saved document declares the observation schema this oracle reads.
pub fn matches_observation_schema(schema: &str) -> bool {
    schema == OBSERVATION_SCHEMA
}

/// The digest of the contract entry this build implements.
pub fn oracle_digest() -> Sha256Digest {
    let mut contract =
        canonical::parse(ORACLE_SPECIFICATION.as_bytes()).expect("the oracle contract is JSON");
    let entry = contract
        .get_mut("oracles")
        .and_then(|oracles| oracles.get_mut(ORACLE_CONTRACT_KEY))
        .map(serde_json::Value::take)
        .expect("the contract registers this oracle");
    Sha256Digest::of(&canonical::to_vec(&entry).expect("the oracle entry is canonical"))
}

/// The flows this oracle requires, in contract order. I1 and I2 are skipped
/// when the actor has no login.
pub const REQUIRED_FLOWS: [CallbackFlowId; 5] = CallbackFlowId::REQUIRED;
