//! The production collector: Teapot's `oob serve`, read through the
//! verifier's project (bn-3pt6).
//!
//! Teapot mints each label, so [`Collector::mint`] asks the project for one
//! and spells it as a [`Token`]. A poll lists only the labels this project
//! minted on its server: the worker's exploration project, with a client of
//! its own, never sees the verifier's interactions, and a request that
//! carries no label is not one of them. Each interaction's original bytes
//! come from `oob export`, checked against the digest the poll listed.
//!
//! The verifier gate admits any `oob.server` the project names, so the
//! collector checks it, and the pin, against the operator's binding before
//! it mints or reads: a project repointed at another server is refused.

use std::collections::HashSet;

use super::{
    Callback, Collector, CollectorError, Interaction, Minted, Protocol, Purpose, Reachability,
    Token, Window,
};
use crate::{
    teapot::{
        InvocationError, Teapot,
        oob::{OobInteraction, OobStatus},
    },
    wire::DiagnosticCode,
    workspace::OobAuthority,
};

/// A collector over the verifier project's `[oob]` server.
pub struct TeapotCollector {
    teapot: Teapot,
    /// The server and pin the operator bound.
    binding: OobAuthority,
    /// What every label's purpose starts with: the run it is for.
    run: String,
    issued: HashSet<Token>,
}

impl TeapotCollector {
    /// The collector of one run. Each label's purpose names the run, the
    /// round and the flow, so the project's own record says what it was for.
    pub fn new(teapot: Teapot, binding: OobAuthority, run: &str) -> Self {
        Self {
            teapot,
            binding,
            run: run.to_owned(),
            issued: HashSet::new(),
        }
    }
}

impl Collector for TeapotCollector {
    fn mint(&mut self, round: u64, purpose: Purpose) -> Result<Callback, CollectorError> {
        let flow = match purpose {
            Purpose::Probe => "probe",
            Purpose::Baseline => "baseline",
            Purpose::Stimulus => "stimulus",
        };
        self.status()?;
        let text = format!("scourge:{}:{round}:{flow}", self.run);
        let label = self.teapot.oob_mint(&text).map_err(collector_error)?.value;
        if label.server != self.binding.server {
            return Err(another_server());
        }
        let token = Token::from_label(&label.label).ok_or(CollectorError::Malformed)?;
        if !self.issued.insert(token.clone()) {
            return Err(CollectorError::Malformed);
        }
        Ok(Callback {
            minted: Minted {
                token,
                round,
                purpose,
            },
            url: label.callback_http,
        })
    }

    fn interactions(&self, window: Window) -> Result<Vec<Interaction>, CollectorError> {
        self.status()?;
        let listed = self
            .teapot
            .oob_poll(window.from)
            .map_err(collector_error)?
            .value;
        listed
            .into_iter()
            .filter(|listed| window.contains(listed.received_at))
            .map(|listed| self.interaction(listed))
            .collect()
    }

    fn probe(&self) -> Result<Reachability, CollectorError> {
        let status = self.status()?;
        Ok(Reachability {
            listener: status.listener,
            callback_base: format!("{}/", status.public_http.trim_end_matches('/')),
        })
    }
}

impl TeapotCollector {
    /// `oob status`, refused unless the project still names the bound server
    /// and pin.
    fn status(&self) -> Result<OobStatus, CollectorError> {
        let status = self.teapot.oob_status().map_err(collector_error)?.value;
        if status.server != self.binding.server || status.pin != self.binding.pin {
            return Err(another_server());
        }
        Ok(status)
    }

    fn interaction(&self, listed: OobInteraction) -> Result<Interaction, CollectorError> {
        // Only the plain-HTTP callback URL is placed. An HTTPS or DNS
        // interaction would need fields this interface does not have yet, so
        // it fails closed rather than being dropped.
        if listed.protocol != "http" {
            return Err(CollectorError::Refused(format!(
                "a {} interaction, which this collector does not read yet",
                listed.protocol
            )));
        }
        let raw = self
            .teapot
            .oob_export(&listed)
            .map_err(collector_error)?
            .value;
        Ok(Interaction {
            token: Token::from_label(&listed.label),
            received_at: listed.received_at,
            source: listed.source,
            protocol: Protocol::Http,
            method: listed.method.ok_or(CollectorError::Malformed)?,
            path: listed.target.ok_or(CollectorError::Malformed)?,
            head: listed.head,
            body: listed.body,
            truncated: listed.truncated,
            raw,
            raw_sha256: listed.raw_sha256,
        })
    }
}

fn another_server() -> CollectorError {
    CollectorError::Refused(
        "the verifier's project names another oob server or pin than the operator bound".into(),
    )
}

fn collector_error(error: InvocationError) -> CollectorError {
    match error.diagnostic().map(|diagnostic| diagnostic.code) {
        Some(DiagnosticCode::InvalidNativeOutput) | None => CollectorError::Malformed,
        Some(_) => CollectorError::Unreachable,
    }
}
