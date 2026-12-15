//! The out-of-band observer's collector (docs/adr/out-of-band-observer.md).
//!
//! A collector receives the requests a target sends to a callback URL. The
//! verifier mints a fresh token for each flow that needs one, places the
//! token's callback URL in the stimulus, and reads back what arrived. Only the
//! interface lives here, with the token mint and the refusal for a missing or
//! unreachable collector. The production collector is Teapot's `oob serve`
//! (bn-3pt6). The HTTP collector in [`fixture`] exists only in test builds.
//!
//! This module does no I/O of its own. The verifier's oracle never sees a
//! collector. It sees the interactions the verifier saved.

use std::{collections::HashSet, fmt, net::SocketAddr};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{canonical::Sha256Digest, wire::ErrorCode};

#[cfg(any(test, feature = "fixture-collector"))]
pub mod fixture;

#[cfg(test)]
mod tests;

/// Bytes of a token: 128 bits from the operating system.
pub const TOKEN_BYTES: usize = 16;

/// A callback token: 32 lowercase hex characters. A token names one flow of
/// one round of one run, and no mint issues it twice.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Token(String);

impl Token {
    /// The token in `text`, or `None` unless it is exactly 32 lowercase hex
    /// characters.
    pub fn parse(text: &str) -> Option<Self> {
        (text.len() == TOKEN_BYTES * 2
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(text.to_owned()))
    }

    fn from_bytes(bytes: &[u8; TOKEN_BYTES]) -> Self {
        use std::fmt::Write as _;
        let mut text = String::with_capacity(TOKEN_BYTES * 2);
        for byte in bytes {
            write!(&mut text, "{byte:02x}").expect("writing to a String cannot fail");
        }
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Token({})", self.0)
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Token {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or("a token is 32 lowercase hex characters")
    }
}

impl From<Token> for String {
    fn from(token: Token) -> Self {
        token.0
    }
}

/// What a token is for, in the oracle's flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// Flow K: the verifier's own request, which proves the collector works.
    Probe,
    /// Flow B: placed where the route ignores it, to find a path that fetches
    /// every URL it sees.
    Baseline,
    /// Flow S: the stimulus.
    Stimulus,
}

/// A token and what it was minted for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Minted {
    pub token: Token,
    pub round: u64,
    pub purpose: Purpose,
}

/// A source of token bytes.
pub trait Entropy {
    fn fill(&mut self, bytes: &mut [u8; TOKEN_BYTES]) -> Result<(), CollectorError>;
}

/// The operating system's random bytes.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8; TOKEN_BYTES]) -> Result<(), CollectorError> {
        rustix::rand::getrandom(bytes.as_mut_slice(), rustix::rand::GetRandomFlags::empty())
            .map(|_| ())
            .map_err(|_| CollectorError::Entropy)
    }
}

/// Mints the tokens of one run. A token is never issued twice by one mint.
/// Across runs, freshness rests on 128 random bits, and the oracle rejects a
/// token it did not mint for the round.
pub struct TokenMint<E> {
    entropy: E,
    issued: HashSet<Token>,
}

impl<E: Entropy> TokenMint<E> {
    pub fn new(entropy: E) -> Self {
        Self {
            entropy,
            issued: HashSet::new(),
        }
    }

    pub fn mint(&mut self, round: u64, purpose: Purpose) -> Result<Minted, CollectorError> {
        loop {
            let mut bytes = [0_u8; TOKEN_BYTES];
            self.entropy.fill(&mut bytes)?;
            let token = Token::from_bytes(&bytes);
            if self.issued.insert(token.clone()) {
                return Ok(Minted {
                    token,
                    round,
                    purpose,
                });
            }
        }
    }
}

/// The protocol an interaction arrived on. DNS is planned and not yet read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http,
}

/// One request that arrived at the collector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interaction {
    /// The token the request carried, if it carried one of the documented
    /// shape.
    pub token: Option<Token>,
    pub received_at: OffsetDateTime,
    pub source: SocketAddr,
    pub protocol: Protocol,
    pub method: String,
    pub path: String,
    /// The request head as received, through the blank line.
    pub head: Vec<u8>,
    /// The body, up to the collector's bound.
    pub body: Vec<u8>,
    /// Whether the body was longer than the bound, or the request ended early.
    pub truncated: bool,
    /// The original bytes as received, and their digest.
    pub raw: Vec<u8>,
    pub raw_sha256: Sha256Digest,
}

/// The time window a poll covers, inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub from: OffsetDateTime,
    pub until: OffsetDateTime,
}

impl Window {
    pub fn contains(&self, at: OffsetDateTime) -> bool {
        self.from <= at && at <= self.until
    }
}

/// What a collector's health probe found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reachability {
    /// The address the listener is bound to.
    pub listener: SocketAddr,
    /// The base the callback URLs start with, ending in `/`.
    pub callback_base: String,
}

/// A collector the verifier reads.
pub trait Collector {
    /// The URL that carries `token`.
    fn callback_url(&self, token: &Token) -> String;

    /// Every interaction that arrived in `window`, for any token or none. The
    /// oracle needs all of them: a foreign token or an unexpected request is
    /// evidence too.
    fn interactions(&self, window: Window) -> Result<Vec<Interaction>, CollectorError>;

    /// Whether the listener is bound, and where.
    fn probe(&self) -> Result<Reachability, CollectorError>;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CollectorError {
    #[error("the operating system's random source failed")]
    Entropy,
    #[error("the collector is not answering")]
    Unreachable,
    #[error("the collector's answer could not be read")]
    Malformed,
}

/// Why no out-of-band verification can start. Each is refused before any
/// target traffic, and none is a negative result.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Unavailable {
    #[error("no collector is bound")]
    NotBound,
    #[error("the bound collector is not reachable")]
    Unreachable,
}

impl Unavailable {
    pub fn code(&self) -> ErrorCode {
        ErrorCode::CapabilityUnavailable
    }
}

/// The collector the operator bound for a verifier runtime. No runtime binds
/// one yet: the production collector is Teapot's `oob serve`, which has not
/// shipped (bn-3pt6). The fixture collector cannot be named in a runtime file.
pub fn bound(
    runtime: &crate::workspace::VerifierRuntimeAuthority,
) -> Result<Box<dyn Collector>, Unavailable> {
    let _ = runtime;
    Err(Unavailable::NotBound)
}

/// The collector's reachability, checked before a run. A collector that does
/// not answer is [`Unavailable::Unreachable`].
pub fn ready(collector: &dyn Collector) -> Result<Reachability, Unavailable> {
    collector.probe().map_err(|_| Unavailable::Unreachable)
}
