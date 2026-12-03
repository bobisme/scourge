//! Typed, saved observations for `web.forbidden-state-change.v1`.
//!
//! The same canary observer as the first oracle, with the flows this oracle
//! freezes: one plant, the owner's control write and read, the two treatment
//! writes each followed by an owner read, the identity probes and cleanup.
//! Like the first oracle's observations there is no HTTP status field and no
//! policy field anywhere (INV-08), so a saved file that carries one fails at
//! deserialization instead of reaching the predicate.

use serde::{Deserialize, Serialize};

use crate::{
    ids::RunId,
    wire::{Artifact, Completeness},
};

use crate::verification::{
    decode::{DecodeLimits, DecoderName, Decoding},
    observations::{CleanupDetail, OracleRef, PlantDetail, PlantedCanary, Subject, hex_bytes},
};

/// One flow of the frozen state-change template, in canonical acquisition
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChangeFlowId {
    /// Initial owner identity probe.
    #[serde(rename = "I1")]
    I1,
    /// Initial other-principal identity probe.
    #[serde(rename = "I2")]
    I2,
    /// Plant of the fresh object, carrying V0 in each declared field.
    #[serde(rename = "P")]
    P,
    /// The owner's control write of V2, before either treatment.
    #[serde(rename = "W2")]
    W2,
    /// The owner's read after the control write.
    #[serde(rename = "R2")]
    R2,
    /// The other principal's treatment write of V1.
    #[serde(rename = "W1")]
    W1,
    /// The owner's read after the cross-principal treatment.
    #[serde(rename = "R1")]
    R1,
    /// The anonymous treatment write of V3.
    #[serde(rename = "W3")]
    W3,
    /// The owner's read after the anonymous treatment.
    #[serde(rename = "R3")]
    R3,
    /// Final owner identity probe.
    #[serde(rename = "I3")]
    I3,
    /// Final other-principal identity probe.
    #[serde(rename = "I4")]
    I4,
    /// Cleanup of the run-owned object.
    #[serde(rename = "C")]
    C,
}

impl ChangeFlowId {
    /// The frozen `required_flows` order from `scourge.oracle-specifications.v1`.
    pub const REQUIRED: [Self; 12] = [
        Self::I1,
        Self::I2,
        Self::P,
        Self::W2,
        Self::R2,
        Self::W1,
        Self::R1,
        Self::W3,
        Self::R3,
        Self::I3,
        Self::I4,
        Self::C,
    ];

    /// Flows whose integrity can change the verdict. `C` stays a required
    /// acquisition step, but cleanup is recorded separately (FSC-10).
    pub const VERDICT_REQUIRED: [Self; 11] = [
        Self::I1,
        Self::I2,
        Self::P,
        Self::W2,
        Self::R2,
        Self::W1,
        Self::R1,
        Self::W3,
        Self::R3,
        Self::I3,
        Self::I4,
    ];

    /// The frozen flow identifier as written in the contract.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I1 => "I1",
            Self::I2 => "I2",
            Self::P => "P",
            Self::W2 => "W2",
            Self::R2 => "R2",
            Self::W1 => "W1",
            Self::R1 => "R1",
            Self::W3 => "W3",
            Self::R3 => "R3",
            Self::I3 => "I3",
            Self::I4 => "I4",
            Self::C => "C",
        }
    }

    /// Whether the flow is an identity probe.
    pub const fn is_identity(self) -> bool {
        matches!(self, Self::I1 | Self::I2 | Self::I3 | Self::I4)
    }

    /// Whether the flow writes a fresh value into the planted object.
    pub const fn is_write(self) -> bool {
        matches!(self, Self::W1 | Self::W2 | Self::W3)
    }

    /// Whether the flow is an owner read of the planted object.
    pub const fn is_read(self) -> bool {
        matches!(self, Self::R1 | Self::R2 | Self::R3)
    }
}

/// The fresh values one write sent, one per declared field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteDetail {
    pub canaries: Vec<PlantedCanary>,
}

/// One saved flow of a state-change round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedChangeFlow {
    pub flow: ChangeFlowId,
    /// The run this observation belongs to (FSC-08 run binding).
    pub run: RunId,
    /// Acquisition order inside the round (FSC-04 to FSC-06).
    pub sequence: u64,
    pub completeness: Completeness,
    pub decoding: Decoding,
    /// The decoder the verifier named for this body (FSC-09).
    pub decoder: Option<DecoderName>,
    /// The retained original artifact, when the evidence store has it.
    pub original: Option<Artifact>,
    /// The saved response body, hex in JSON and byte-exact in memory.
    #[serde(with = "hex_bytes")]
    pub body: Vec<u8>,
    /// The subject an identity probe resolved.
    #[serde(default)]
    pub subject: Option<Subject>,
    /// The object and V0 values the plant established.
    #[serde(default)]
    pub plant: Option<PlantDetail>,
    /// The fresh values a write sent.
    #[serde(default)]
    pub write: Option<WriteDetail>,
    /// The removals the cleanup flow attempted.
    #[serde(default)]
    pub cleanup: Option<CleanupDetail>,
}

/// Every observation one round contributes to `web.forbidden-state-change.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeObservations {
    pub schema: crate::ids::WireText,
    pub oracle: OracleRef,
    /// The run every flow must belong to.
    pub run: RunId,
    pub round: u64,
    /// The frozen decode bounds the run recorded.
    #[serde(default)]
    pub limits: DecodeLimits,
    pub flows: Vec<SavedChangeFlow>,
}
