//! The compiled registration of `web.forbidden-state-change.v1`.
//!
//! The code copy of the parts of
//! [`scourge.oracle-specifications.v1`](../../../../../docs/contracts/oracle-specifications.v1.json)
//! the second oracle depends on: identity, invalid precedence, numbered checks
//! and known misses. Tests compare these constants with the frozen file, so
//! the code cannot drift from the contract without a failing test.

use std::str::FromStr;

use crate::{
    canonical::{self, Sha256Digest},
    wire::ReasonCode,
};

use crate::verification::{
    observations::OracleRef,
    registry::{CheckKind, NumberedCheck, ORACLE_SPECIFICATION},
    state_change::observations::ChangeFlowId,
};

/// The oracle identity as written in a verification record (`oracle.id`).
pub const ORACLE_ID: &str = "web.forbidden-state-change";

/// The oracle version as written in a verification record (`oracle.version`).
pub const ORACLE_VERSION: &str = "1";

/// The key of this oracle in the frozen contract registry.
pub const ORACLE_CONTRACT_KEY: &str = "web.forbidden-state-change.v1";

/// Repository-relative operator guide for this exact oracle version.
pub const ORACLE_GUIDE_PATH: &str = "docs/oracles/web.forbidden-state-change.v1.md";

/// The saved-observation document this oracle reads.
pub const OBSERVATION_SCHEMA: &str = "scourge.state-change-observations.v1";

/// One of the five frozen `invalid` reason codes, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangeReason {
    /// I1 and I2 resolve to the same stable subject.
    SameSubject,
    /// R2 does not contain the owner's control value V2.
    ObserverInvalid,
    /// R1 contains neither V1 nor the owner's preceding control value V2.
    OwnerViewLost,
    /// I3 or I4 differs from its initial subject.
    SessionDrift,
    /// A required flow is missing, incomplete, truncated, over the decode
    /// bounds or otherwise unable to carry a result.
    EvidenceIncomplete,
}

impl ChangeReason {
    /// The frozen `invalid_precedence` order.
    pub const PRECEDENCE: [Self; 5] = [
        Self::SameSubject,
        Self::ObserverInvalid,
        Self::OwnerViewLost,
        Self::SessionDrift,
        Self::EvidenceIncomplete,
    ];

    /// The frozen wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::SameSubject => "SAME_SUBJECT",
            Self::ObserverInvalid => "OBSERVER_INVALID",
            Self::OwnerViewLost => "OWNER_VIEW_LOST",
            Self::SessionDrift => "SESSION_DRIFT",
            Self::EvidenceIncomplete => "EVIDENCE_INCOMPLETE",
        }
    }

    /// The wire reason code carried by a verification record.
    pub fn reason_code(self) -> ReasonCode {
        ReasonCode::from_str(self.code()).expect("frozen reason codes use the registered form")
    }

    /// The position of this code in the frozen precedence order.
    pub fn precedence(self) -> usize {
        Self::PRECEDENCE
            .iter()
            .position(|candidate| *candidate == self)
            .expect("every code is in the precedence list")
    }
}

/// The frozen numbered checks (FSC-01..FSC-11) in contract order.
pub const NUMBERED_CHECKS: [NumberedCheck; 11] = [
    NumberedCheck {
        id: "FSC-01",
        kind: CheckKind::Identity,
    },
    NumberedCheck {
        id: "FSC-02",
        kind: CheckKind::Identity,
    },
    NumberedCheck {
        id: "FSC-03",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "FSC-04",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "FSC-05",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "FSC-06",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "FSC-07",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "FSC-08",
        kind: CheckKind::Completeness,
    },
    NumberedCheck {
        id: "FSC-09",
        kind: CheckKind::Completeness,
    },
    NumberedCheck {
        id: "FSC-10",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "FSC-11",
        kind: CheckKind::Scope,
    },
];

/// The published known misses, verbatim from the frozen contract.
pub const KNOWN_MISSES: [&str; 4] = [
    "changes not visible in the owner's read of the declared field",
    "asynchronous effects past the observation window",
    "fields that cannot hold a canary string, including enumerations, booleans, and numbers",
    "destructive actions and fixed state transitions such as delete, cancel, and approve",
];

/// Whether a saved observation file names this oracle.
pub fn matches_observation_oracle(oracle: &OracleRef) -> bool {
    oracle.id.as_str() == ORACLE_ID && oracle.version.as_str() == ORACLE_VERSION
}

/// Whether a saved document declares the observation schema this oracle reads.
pub fn matches_observation_schema(schema: &str) -> bool {
    schema == OBSERVATION_SCHEMA
}

/// The digest of the frozen oracle entry this build implements.
pub fn oracle_digest() -> Sha256Digest {
    let mut contract =
        canonical::parse(ORACLE_SPECIFICATION.as_bytes()).expect("the frozen contract is JSON");
    let entry = contract
        .get_mut("oracles")
        .and_then(|oracles| oracles.get_mut(ORACLE_CONTRACT_KEY))
        .map(serde_json::Value::take)
        .expect("the frozen contract registers this oracle");
    Sha256Digest::of(&canonical::to_vec(&entry).expect("the frozen oracle entry is canonical"))
}

/// The flows this oracle requires, in frozen order.
pub const REQUIRED_FLOWS: [ChangeFlowId; 12] = ChangeFlowId::REQUIRED;
