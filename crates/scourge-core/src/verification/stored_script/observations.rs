//! Typed, saved observations for `web.stored-script.v1`.
//!
//! The browser observer: the verifier's HTTP flows to the target, the
//! victim browser's two visits and the sentinel calls the browser reported.
//! A flow or page flow saves its body only so the record can show it. The
//! oracle never reads it as evidence (XSS-08): a page that shows Ts as text
//! without running it is `false`. As in the other oracles, there is no HTTP
//! status field and no policy field (INV-08).

use serde::{Deserialize, Serialize};

use crate::{
    collector::{Minted, Token},
    ids::{RunId, WireText},
    wire::{Artifact, Completeness, Timestamp},
};

use crate::verification::observations::{OracleRef, Subject, hex_bytes};

/// One flow or visit of the stored-script template, in acquisition order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScriptFlowId {
    /// The owner's (victim's) initial identity probe.
    #[serde(rename = "I1")]
    I1,
    /// The other principal's (attacker's) initial identity probe.
    #[serde(rename = "I2")]
    I2,
    /// The attacker stores the inert marker with Tb.
    #[serde(rename = "B")]
    B,
    /// The victim browser visits B's page.
    #[serde(rename = "V1")]
    V1,
    /// The attacker stores the payload with Ts.
    #[serde(rename = "S")]
    S,
    /// The victim browser visits S's page.
    #[serde(rename = "V2")]
    V2,
    /// The victim browser loads the identity probe path.
    #[serde(rename = "W")]
    W,
    /// The owner's final identity probe.
    #[serde(rename = "I3")]
    I3,
    /// The other principal's final identity probe.
    #[serde(rename = "I4")]
    I4,
}

impl ScriptFlowId {
    /// The contract's `required_flows` order.
    pub const REQUIRED: [Self; 9] = [
        Self::I1,
        Self::I2,
        Self::B,
        Self::V1,
        Self::S,
        Self::V2,
        Self::W,
        Self::I3,
        Self::I4,
    ];

    /// The contract's flow identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I1 => "I1",
            Self::I2 => "I2",
            Self::B => "B",
            Self::V1 => "V1",
            Self::S => "S",
            Self::V2 => "V2",
            Self::W => "W",
            Self::I3 => "I3",
            Self::I4 => "I4",
        }
    }

    /// Whether the step is a victim browser visit, saved in
    /// [`ScriptObservations::visits`]; every other step is a flow.
    pub const fn is_visit(self) -> bool {
        matches!(self, Self::V1 | Self::V2)
    }

    /// Whether the step names a subject: the identity probes and W.
    pub const fn names_subject(self) -> bool {
        matches!(self, Self::I1 | Self::I2 | Self::W | Self::I3 | Self::I4)
    }

    /// Whether the step stores content in the target: B and S.
    pub const fn is_store(self) -> bool {
        matches!(self, Self::B | Self::S)
    }
}

/// One saved HTTP flow of a stored-script round: an identity probe, a store
/// (B or S), or W, the victim browser's identity load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedScriptFlow {
    pub flow: ScriptFlowId,
    /// The run this observation belongs to.
    pub run: RunId,
    /// Acquisition order inside the round, shared with the visits.
    pub sequence: u64,
    pub completeness: Completeness,
    /// When the verifier sent the request.
    pub sent_at: Timestamp,
    /// The retained original exchange, when the evidence store has it.
    pub original: Option<Artifact>,
    /// The saved response body, hex in JSON. Never evidence (XSS-08).
    #[serde(with = "hex_bytes")]
    pub body: Vec<u8>,
    /// The subject an identity probe, or W, resolved.
    #[serde(default)]
    pub subject: Option<Subject>,
    /// The token B or S stored.
    #[serde(default)]
    pub token: Option<Minted>,
    /// The URL of the page that shows what B or S stored.
    #[serde(default)]
    pub page_url: Option<WireText>,
}

/// One action of the fixed victim vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VictimAction {
    /// Load a URL: always the visit's page, always first.
    Navigate(WireText),
    /// Click the element a registered CSS selector names.
    Click(WireText),
    /// Wait this many milliseconds.
    WaitMs(u64),
}

/// An action as the browser performed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformedAction {
    pub action: VictimAction,
    /// Whether the browser reports the action done.
    pub performed: bool,
}

/// One request the victim browser made during a visit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPageFlow {
    pub url: WireText,
    pub completeness: Completeness,
    /// The retained original exchange, when the evidence store has it.
    pub original: Option<Artifact>,
    /// The saved response body, hex in JSON. Never evidence (XSS-08).
    #[serde(with = "hex_bytes")]
    pub body: Vec<u8>,
}

/// One victim browser visit, V1 or V2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedVisit {
    pub visit: ScriptFlowId,
    /// The run this observation belongs to.
    pub run: RunId,
    /// Acquisition order inside the round, shared with the flows.
    pub sequence: u64,
    /// `complete` only when the browser reported the whole visit and no cap
    /// was reached.
    pub completeness: Completeness,
    pub started_at: Timestamp,
    pub ended_at: Timestamp,
    /// The actions, in the order the browser performed them.
    pub actions: Vec<PerformedAction>,
    /// The Tk the verifier's world called the sentinel with at the end.
    pub probe: Option<Minted>,
    /// The browser's retained report of the visit, which holds its calls.
    pub original: Option<Artifact>,
    /// Every request the visit made.
    pub page_flows: Vec<SavedPageFlow>,
}

/// The execution context that called the sentinel, as the browser reports
/// it. The calling script cannot set these fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum World {
    /// The page's own main world: the target's script, or script it runs.
    Page,
    /// The verifier's isolated world.
    Verifier,
}

/// One sentinel call the victim browser reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSentinelCall {
    /// The visit the call was made in.
    pub visit: ScriptFlowId,
    /// The argument, when it is a token of the documented shape.
    pub token: Option<Token>,
    pub world: World,
    /// The calling context's origin.
    pub origin: WireText,
    /// The URL of the calling context's frame.
    pub frame_url: WireText,
    pub top_frame: bool,
    pub at: Timestamp,
    /// Whether the browser cut the argument short.
    pub truncated: bool,
}

/// Every observation one round contributes to `web.stored-script.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptObservations {
    pub schema: WireText,
    pub oracle: OracleRef,
    /// The run every flow and visit must belong to.
    pub run: RunId,
    pub round: u64,
    /// The target's origin, as `scheme://host[:port]`.
    pub target_origin: WireText,
    /// The page's registered actions after its navigation.
    pub registered_actions: Vec<VictimAction>,
    pub flows: Vec<SavedScriptFlow>,
    pub visits: Vec<SavedVisit>,
    /// Every sentinel call the browser reported in the round's visits, for
    /// any argument.
    pub calls: Vec<SavedSentinelCall>,
}
