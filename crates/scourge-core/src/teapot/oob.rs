//! Teapot's out-of-band interaction server, read through the verifier's
//! project (bn-3pt6, docs/adr/out-of-band-observer.md section 6).
//!
//! The project names one `teapot oob serve` in its `[oob]` config, and its
//! engine is that server's only client: `oob status`, `mint` and `poll` run
//! in the engine, `export` reads what `poll` copied into the project. A
//! project reads only the interactions of the labels it minted, so the
//! worker's exploration project, with a client of its own, cannot read the
//! verifier's (isolation by project). The client dials the server's pinned
//! API under the engine's pass: the pass must list the API's address and
//! port as a destination, or Teapot refuses the call (port-not-listed).

use std::net::SocketAddr;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{
    DiagnosticCode, InvocationError, OOB_EXPORT, OOB_MINT, OOB_POLL, OOB_STATUS, Observation,
    Teapot,
};
use crate::canonical::Sha256Digest;

/// What `oob status` found: every check passed, and where callbacks go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobStatus {
    /// The interaction listener's bound address.
    pub listener: SocketAddr,
    /// The base of the callback URLs, `http://HOST[:PORT]`.
    pub public_http: String,
    /// The server's API, as the project names it.
    pub server: String,
    /// The API certificate's pin.
    pub pin: String,
}

/// A label the project minted, and its plain-HTTP callback URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobLabel {
    pub label: String,
    pub callback_http: String,
    /// The server that minted it, as the project names it.
    pub server: String,
}

/// One interaction `oob poll` lists, as the server recorded it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OobInteraction {
    /// The server's id, for `oob export`.
    pub id: String,
    pub label: String,
    pub received_at: OffsetDateTime,
    /// `http`, `https` or `dns`.
    pub protocol: String,
    pub source: SocketAddr,
    pub method: Option<String>,
    pub target: Option<String>,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub raw_len: u64,
    pub raw_sha256: Sha256Digest,
}

impl Teapot {
    /// `oob status`: the project's server, reached and answering, with its
    /// interaction listener bound. A failed check is a native failure.
    pub fn oob_status(&self) -> Result<Observation<OobStatus>, InvocationError> {
        let evidence = self.invoke_live(&OOB_STATUS, &["oob", "status"])?;
        let status = evidence.result();
        let passed = status["checks"].as_array().is_some_and(|checks| {
            !checks.is_empty()
                && checks
                    .iter()
                    .all(|check| matches!(check["state"].as_str(), Some("ok" | "not-applicable")))
        });
        let listener = status["listeners"].as_array().and_then(|listeners| {
            listeners
                .iter()
                .find(|listener| listener["role"] == "http" && listener["bound"] == true)
                .and_then(|listener| listener["addr"].as_str()?.parse().ok())
        });
        let text = |key: &str| status[key].as_str().map(str::to_owned);
        let (Some(listener), Some(public_http), Some(server), Some(pin), true) = (
            listener,
            text("public_http"),
            text("server"),
            text("pin"),
            passed,
        ) else {
            return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
        };
        Ok(Observation {
            value: OobStatus {
                listener,
                public_http,
                server,
                pin,
            },
            evidence,
        })
    }

    /// `oob mint --purpose PURPOSE`: a fresh label of this project.
    pub fn oob_mint(&self, purpose: &str) -> Result<Observation<OobLabel>, InvocationError> {
        let evidence = self.invoke_live(&OOB_MINT, &["oob", "mint", "--purpose", purpose])?;
        let label = evidence.result();
        let text = |key: &str| label[key].as_str().map(str::to_owned);
        let (Some(label_text), Some(callback_http), Some(server)) =
            (text("label"), text("callback_http"), text("server"))
        else {
            return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
        };
        if label["purpose"].as_str() != Some(purpose) || !callback_http.contains(&label_text) {
            return Err(evidence.fail(DiagnosticCode::InvalidNativeOutput));
        }
        Ok(Observation {
            value: OobLabel {
                label: label_text,
                callback_http,
                server,
            },
            evidence,
        })
    }

    /// `oob poll --since SINCE`: copies the project's new interactions into
    /// the project and lists those it holds received at or after `since`.
    /// A time bound keeps the poll from judging Teapot's own blind checks.
    pub fn oob_poll(
        &self,
        since: OffsetDateTime,
    ) -> Result<Observation<Vec<OobInteraction>>, InvocationError> {
        let since = since
            .format(&Rfc3339)
            .map_err(|_| InvocationError::InvalidArgument)?;
        let evidence = self.invoke_live(&OOB_POLL, &["oob", "poll", "--since", &since])?;
        let polled = evidence.result();
        // Changed evidence ends the poll with exit 3, so a reply here names
        // none; a foreign interaction is another project's and is not listed.
        let interactions = polled["interactions"]
            .as_array()
            .filter(|_| polled["changed"] == 0)
            .and_then(|rows| rows.iter().map(interaction).collect::<Option<Vec<_>>>())
            .ok_or_else(|| evidence.fail(DiagnosticCode::InvalidNativeOutput))?;
        Ok(Observation {
            value: interactions,
            evidence,
        })
    }

    /// `oob export ID`: the interaction's exact bytes, checked against the
    /// digest and length the poll listed.
    pub fn oob_export(
        &self,
        listed: &OobInteraction,
    ) -> Result<Observation<Vec<u8>>, InvocationError> {
        let evidence = self.invoke_live(&OOB_EXPORT, &["oob", "export", &listed.id])?;
        let exported = evidence.result();
        let raw = exported["raw"]
            .as_str()
            .and_then(|raw| STANDARD.decode(raw).ok())
            .filter(|raw| {
                exported["id"] == listed.id.as_str()
                    && u64::try_from(raw.len()).ok() == Some(listed.raw_len)
                    && exported["bytes"].as_u64() == Some(listed.raw_len)
                    && Sha256Digest::of(raw) == listed.raw_sha256
                    && exported["sha256"].as_str() == Some(listed.raw_sha256.as_str())
            })
            .ok_or_else(|| evidence.fail(DiagnosticCode::InvalidNativeOutput))?;
        Ok(Observation {
            value: raw,
            evidence,
        })
    }
}

fn interaction(row: &Value) -> Option<OobInteraction> {
    let text = |key: &str| row[key].as_str().map(str::to_owned);
    let bytes = |key: &str| match &row[key] {
        Value::Null => Some(Vec::new()),
        value => STANDARD.decode(value.as_str()?).ok(),
    };
    Some(OobInteraction {
        id: text("id")?,
        label: text("label")?,
        received_at: OffsetDateTime::parse(row["received_at"].as_str()?, &Rfc3339).ok()?,
        protocol: text("protocol")?,
        source: row["source"].as_str()?.parse().ok()?,
        method: text("method"),
        target: text("target"),
        head: bytes("head")?,
        body: bytes("body")?,
        truncated: row["head_truncated"] == true || row["body_truncated"] == true,
        raw_len: row["raw_len"].as_u64()?,
        raw_sha256: row["raw_sha256"].as_str()?.parse().ok()?,
    })
}
