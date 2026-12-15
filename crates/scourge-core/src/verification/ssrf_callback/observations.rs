//! Typed, saved observations for `web.ssrf-callback.v1`.
//!
//! The out-of-band observer: the verifier's flows to the target and the
//! collector's interactions in the round's window. A flow saves the response
//! body only so the record can show it. The oracle never reads it (SSRF-07):
//! a target that echoes the URL without fetching it is `false`. As in the
//! other oracles, there is no HTTP status field and no policy field (INV-08).

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::{
    canonical::Sha256Digest,
    collector::{Minted, Protocol, Token},
    ids::{RunId, WireText},
    wire::{Artifact, Completeness, Timestamp},
};

use crate::verification::observations::{OracleRef, Subject, hex_bytes};

/// One flow of the out-of-band template, in acquisition order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CallbackFlowId {
    /// The actor's initial identity probe (skipped for no login).
    #[serde(rename = "I1")]
    I1,
    /// The verifier's own request to the callback URL of Tk.
    #[serde(rename = "K")]
    K,
    /// The baseline: the benign value in the URL field, Tb where the route
    /// ignores it.
    #[serde(rename = "B")]
    B,
    /// The stimulus: the callback URL of Ts in the URL field.
    #[serde(rename = "S")]
    S,
    /// The actor's final identity probe (skipped for no login).
    #[serde(rename = "I2")]
    I2,
}

impl CallbackFlowId {
    /// The contract's `required_flows` order.
    pub const REQUIRED: [Self; 5] = [Self::I1, Self::K, Self::B, Self::S, Self::I2];

    /// The contract's flow identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I1 => "I1",
            Self::K => "K",
            Self::B => "B",
            Self::S => "S",
            Self::I2 => "I2",
        }
    }

    /// Whether the flow is an identity probe.
    pub const fn is_identity(self) -> bool {
        matches!(self, Self::I1 | Self::I2)
    }

    /// The token purpose a flow carries, for K, B and S.
    pub const fn purpose(self) -> Option<crate::collector::Purpose> {
        use crate::collector::Purpose;
        match self {
            Self::K => Some(Purpose::Probe),
            Self::B => Some(Purpose::Baseline),
            Self::S => Some(Purpose::Stimulus),
            Self::I1 | Self::I2 => None,
        }
    }
}

/// One saved flow of an out-of-band round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedCallbackFlow {
    pub flow: CallbackFlowId,
    /// The run this observation belongs to.
    pub run: RunId,
    /// Acquisition order inside the round.
    pub sequence: u64,
    pub completeness: Completeness,
    /// When the verifier sent the request.
    pub sent_at: Timestamp,
    /// The retained original exchange, when the evidence store has it.
    pub original: Option<Artifact>,
    /// The saved response body, hex in JSON. Never evidence (SSRF-07).
    #[serde(with = "hex_bytes")]
    pub body: Vec<u8>,
    /// The subject an identity probe resolved.
    #[serde(default)]
    pub subject: Option<Subject>,
    /// The token K, B or S carried.
    #[serde(default)]
    pub token: Option<Minted>,
    /// The callback URL K, B or S sent.
    #[serde(default)]
    pub callback_url: Option<WireText>,
}

/// One request the collector received in the round's poll window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedInteraction {
    /// The token the request carried, if it carried one of the documented
    /// shape.
    pub token: Option<Token>,
    pub received_at: Timestamp,
    pub source: SocketAddr,
    pub protocol: Protocol,
    pub method: WireText,
    pub path: WireText,
    /// Whether the collector cut the request short.
    pub truncated: bool,
    /// The digest of the bytes as received.
    pub raw_sha256: Sha256Digest,
    /// The retained original bytes, when the evidence store has them.
    pub original: Option<Artifact>,
}

/// Every observation one round contributes to `web.ssrf-callback.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackObservations {
    pub schema: WireText,
    pub oracle: OracleRef,
    /// The run every flow must belong to.
    pub run: RunId,
    pub round: u64,
    /// The actor has no login, so I1 and I2 are skipped.
    pub anonymous: bool,
    /// How long after K and S an interaction still counts.
    pub window_ms: u64,
    /// The worker's known egress and every operator-listed excluded source.
    /// The oracle adds the source of each Tk interaction.
    pub excluded: Vec<IpAddr>,
    pub flows: Vec<SavedCallbackFlow>,
    /// Every interaction the collector reported for the round, for any token
    /// or none.
    pub interactions: Vec<SavedInteraction>,
}
