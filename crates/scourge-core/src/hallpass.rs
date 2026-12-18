//! The Hallpass pass observation that gates every new run (plan §7.1, INV-45).
//!
//! The pass is the operator's authority for HTTP work. Scourge pins its
//! digest when the engagement is accepted and, before each run, asks the
//! operator's pinned Hallpass executable for the pass's current state with
//! `hallpass --format json status FILE`. Hallpass reports the digest of the
//! bytes it evaluated and the approval window it read from them, so one reply
//! answers both questions: is this still the pinned pass, and is its window
//! open now. A changed, expired or revoked pass stops new runs. Revocation is
//! written into the pass, so a revoked pass is also a changed one; Hallpass
//! reports it as `pass-changed` when the digest is pinned, and both mean stop.
//! Scourge names it `revoked` when the current bytes say so.
//!
//! Structured invocation only: the admitted executable after its digest is
//! checked, an argv array, a cleaned environment, and JSON out. An absent,
//! unreadable or inconsistent reply is a dependency failure, never a pass.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

use crate::{
    canonical::Sha256Digest,
    engagement::PassState,
    teapot::process::{self, Limits},
    wire::ErrorCode,
    workspace::VerifierRuntimeAuthority,
};

/// The Hallpass build every Scourge harness enforces. It is the reproducible
/// build of the pinned source commit; `scripts/build-hallpass-pin.py` makes
/// it. This constant is the pin's one home: the Python harnesses read it here.
pub const PINNED_SHA256: &str = "ac84e8d44a53bc5732c5f0e0dca47b7487c574b32b34a0c6f0d534331991fb7b";

const LIMITS: Limits = Limits {
    stdout: 1 << 20,
    stderr: 1 << 20,
    deadline: std::time::Duration::from_secs(30),
};

/// What Hallpass observed about the pinned pass just now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PassObservation {
    /// The pinned bytes, inside their approval window.
    Active,
    /// Different bytes, or a file that is no longer a valid pass.
    Changed,
    /// The pinned bytes, after the window closed.
    Expired,
    /// The pass now records the owner's revocation.
    Revoked,
    /// The pinned bytes, before the window opens.
    NotYetValid,
}

impl PassObservation {
    /// The verdict the engagement gate consumes. Only `Active` carries the
    /// digest Hallpass reported, which the classifier already matched to the
    /// pin.
    pub fn state(self, pinned: &Sha256Digest) -> PassState<'_> {
        match self {
            Self::Active => PassState::Active(pinned),
            Self::Changed => PassState::Changed,
            Self::Expired => PassState::Expired,
            Self::Revoked => PassState::Revoked,
            Self::NotYetValid => PassState::NotYetValid,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HallpassError {
    #[error("the Hallpass executable does not match its admitted digest")]
    Executable,
    #[error("Hallpass could not be run to completion")]
    Invocation,
    #[error("Hallpass could not read the pass file")]
    Unavailable,
    #[error("Hallpass gave a reply Scourge cannot rely on")]
    Protocol,
}

impl HallpassError {
    pub fn code(self) -> ErrorCode {
        match self {
            Self::Executable => ErrorCode::IntegrityFailure,
            Self::Invocation | Self::Unavailable | Self::Protocol => {
                ErrorCode::DependencyUnavailable
            }
        }
    }
}

/// The operator's pinned Hallpass, run in the same directory environment
/// as the bound Teapot so both read the same pass ledger and witness.
#[derive(Clone, Debug)]
pub struct Hallpass {
    executable: PathBuf,
    sha256: Sha256Digest,
    environment: Vec<(&'static str, PathBuf)>,
}

impl Hallpass {
    /// The runtime's Hallpass, if the operator bound one.
    pub fn from_runtime(runtime: &VerifierRuntimeAuthority) -> Option<Self> {
        let authority = runtime.hallpass.as_ref()?;
        let teapot = &runtime.teapot;
        let mut environment = vec![("HOME", teapot.home.clone())];
        for (name, path) in [
            ("XDG_CONFIG_HOME", &teapot.config_home),
            ("XDG_DATA_HOME", &teapot.data_home),
            ("XDG_STATE_HOME", &teapot.state_home),
            ("XDG_CACHE_HOME", &teapot.cache_home),
            ("XDG_RUNTIME_DIR", &teapot.runtime_dir),
        ] {
            if let Some(path) = path {
                environment.push((name, path.clone()));
            }
        }
        Some(Self {
            executable: authority.executable.clone(),
            sha256: authority.sha256.clone(),
            environment,
        })
    }

    /// Ask Hallpass for the pass's current state and compare it with the
    /// pinned digest. Reads only; records nothing in the pass ledger.
    pub fn observe(
        &self,
        pass_file: &Path,
        pinned: &Sha256Digest,
    ) -> Result<PassObservation, HallpassError> {
        let output = self.status(pass_file)?;
        classify(output.status.code(), &output.stdout, pass_file, pinned)
    }

    /// The pass-wide request units Hallpass's ledger still allows, from the
    /// same read-only `status` reply (plan 7.4). The ledger is the spender
    /// shared by every Teapot engine on the pass, so it sees spending an
    /// engine's own counters do not. `None` when the pass declares no request
    /// ceiling.
    pub fn requests_remaining(&self, pass_file: &Path) -> Result<Option<u64>, HallpassError> {
        let output = self.status(pass_file)?;
        remaining_requests(&output.stdout, pass_file)
    }

    fn status(&self, pass_file: &Path) -> Result<std::process::Output, HallpassError> {
        if executable_digest(&self.executable)? != self.sha256 {
            return Err(HallpassError::Executable);
        }
        let mut command = Command::new(&self.executable);
        command.env_clear();
        for (name, path) in &self.environment {
            command.env(name, path);
        }
        command
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .args(["--format", "json", "status"])
            .arg(pass_file);
        process::run(&mut command, LIMITS).map_err(|_| HallpassError::Invocation)
    }
}

/// The `requests` counter's remaining units in one `status` reply. A reply
/// for another file, or a counter that is not a whole number, is not relied on.
pub(crate) fn remaining_requests(
    stdout: &[u8],
    pass_file: &Path,
) -> Result<Option<u64>, HallpassError> {
    let reply: Value = serde_json::from_slice(stdout).map_err(|_| HallpassError::Protocol)?;
    if reply["command"] != "status" || reply["file"].as_str() != pass_file.to_str() {
        return Err(HallpassError::Protocol);
    }
    let counters = reply["counters"]
        .as_array()
        .ok_or(HallpassError::Protocol)?;
    counters
        .iter()
        .find(|counter| counter["name"] == "requests")
        .map(|counter| counter["remaining"].as_u64().ok_or(HallpassError::Protocol))
        .transpose()
}

fn executable_digest(path: &Path) -> Result<Sha256Digest, HallpassError> {
    std::fs::File::open(path)
        .and_then(Sha256Digest::of_reader)
        .map_err(|_| HallpassError::Executable)
}

/// Read one `hallpass --format json status` reply. Exit 0 is `ok`, exit 2 a
/// policy refusal and exit 1 an error, and the reply must agree.
pub(crate) fn classify(
    exit: Option<i32>,
    stdout: &[u8],
    pass_file: &Path,
    pinned: &Sha256Digest,
) -> Result<PassObservation, HallpassError> {
    let reply: Value = serde_json::from_slice(stdout).map_err(|_| HallpassError::Protocol)?;
    if reply["command"] != "status" || reply["file"].as_str() != pass_file.to_str() {
        return Err(HallpassError::Protocol);
    }
    match (reply["result"].as_str(), exit) {
        (Some("error"), Some(1)) => {
            // The pinned digest named a valid pass. A file that no longer
            // parses as one has changed; anything else is unavailable.
            return match reply["error"]["code"].as_str() {
                Some("invalid-pass") => Ok(PassObservation::Changed),
                Some(_) => Err(HallpassError::Unavailable),
                None => Err(HallpassError::Protocol),
            };
        }
        (Some("ok"), Some(0)) | (Some("refused"), Some(2)) => {}
        _ => return Err(HallpassError::Protocol),
    }
    // A test clock is a rehearsal, not the time the run starts at.
    if reply["test_clock"] != false {
        return Err(HallpassError::Protocol);
    }
    let digest: Sha256Digest = reply["digest"]
        .as_str()
        .and_then(|value| value.strip_prefix("sha256:"))
        .and_then(|value| value.parse().ok())
        .ok_or(HallpassError::Protocol)?;
    let window = reply["window"]["state"]
        .as_str()
        .ok_or(HallpassError::Protocol)?;
    if &digest != pinned {
        return Ok(if window == "revoked" {
            PassObservation::Revoked
        } else {
            PassObservation::Changed
        });
    }
    match (
        window,
        reply["result"].as_str(),
        reply["refusal"]["code"].as_str(),
    ) {
        ("valid", Some("ok"), None) => Ok(PassObservation::Active),
        ("expired", Some("refused"), Some("expired")) => Ok(PassObservation::Expired),
        ("revoked", Some("refused"), Some("revoked")) => Ok(PassObservation::Revoked),
        ("not-yet-valid", Some("refused"), Some("not-yet-valid")) => {
            Ok(PassObservation::NotYetValid)
        }
        // A valid window that Hallpass still refuses is a pass state this
        // gate does not know; it is not a grant.
        _ => Err(HallpassError::Unavailable),
    }
}

#[cfg(test)]
mod tests;
