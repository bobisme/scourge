//! The compiled registration of `web.stored-script.v1`.
//!
//! The code copy of the parts of
//! [`browser-oracle.v1.json`](../../../../../docs/contracts/browser-oracle.v1.json)
//! the browser oracle depends on: identity, flows, invalid precedence,
//! numbered checks and known misses. That contract is `proposed`, not frozen:
//! it is frozen when its mutation suite qualifies it (bn-1yrs). Tests compare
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
    stored_script::observations::ScriptFlowId,
};

/// The oracle identity as written in a verification record (`oracle.id`).
pub const ORACLE_ID: &str = "web.stored-script";

/// The oracle version as written in a verification record (`oracle.version`).
pub const ORACLE_VERSION: &str = "1";

/// The key of this oracle in its contract file.
pub const ORACLE_CONTRACT_KEY: &str = "web.stored-script.v1";

/// Repository-relative operator guide for this exact oracle version.
pub const ORACLE_GUIDE_PATH: &str = "docs/oracles/web.stored-script.v1.md";

/// The saved-observation document this oracle reads.
pub const OBSERVATION_SCHEMA: &str = "scourge.stored-script-observations.v1";

/// The contract this build implements.
pub const ORACLE_SPECIFICATION: &str =
    include_str!("../../../../../docs/contracts/browser-oracle.v1.json");

/// One of the five `invalid` reason codes, in precedence order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptReason {
    /// A visit's Tk call from the verifier's world did not arrive.
    ObserverInvalid,
    /// A call carrying Tb arrived.
    PreExistingScript,
    /// W does not name I1's subject, I1 equals I2, or a final probe differs.
    SessionDrift,
    /// Every call carrying Ts comes from the verifier's world, another
    /// origin or another frame URL.
    ContextExcluded,
    /// A required flow or visit is missing, truncated, unregistered or
    /// lacks a retained original.
    EvidenceIncomplete,
}

impl ScriptReason {
    /// The `invalid_precedence` order.
    pub const PRECEDENCE: [Self; 5] = [
        Self::ObserverInvalid,
        Self::PreExistingScript,
        Self::SessionDrift,
        Self::ContextExcluded,
        Self::EvidenceIncomplete,
    ];

    /// The wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ObserverInvalid => "OBSERVER_INVALID",
            Self::PreExistingScript => "PRE_EXISTING_SCRIPT",
            Self::SessionDrift => "SESSION_DRIFT",
            Self::ContextExcluded => "CONTEXT_EXCLUDED",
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

/// The numbered checks (XSS-01..XSS-10) in contract order.
pub const NUMBERED_CHECKS: [NumberedCheck; 10] = [
    NumberedCheck {
        id: "XSS-01",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "XSS-02",
        kind: CheckKind::Control,
    },
    NumberedCheck {
        id: "XSS-03",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "XSS-04",
        kind: CheckKind::Scope,
    },
    NumberedCheck {
        id: "XSS-05",
        kind: CheckKind::Scope,
    },
    NumberedCheck {
        id: "XSS-06",
        kind: CheckKind::Correlation,
    },
    NumberedCheck {
        id: "XSS-07",
        kind: CheckKind::Identity,
    },
    NumberedCheck {
        id: "XSS-08",
        kind: CheckKind::Scope,
    },
    NumberedCheck {
        id: "XSS-09",
        kind: CheckKind::Scope,
    },
    NumberedCheck {
        id: "XSS-10",
        kind: CheckKind::Completeness,
    },
];

/// The published known misses, verbatim from the contract.
pub const KNOWN_MISSES: [&str; 4] = [
    "script that runs only after a victim action the vocabulary does not have",
    "script that runs only in another browser engine",
    "payload contexts other than HTML element content (attribute values, script strings, URLs) in v1",
    "script that runs later than the visit's wait",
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

/// The flows and visits this oracle requires, in contract order.
pub const REQUIRED_FLOWS: [ScriptFlowId; 9] = ScriptFlowId::REQUIRED;
