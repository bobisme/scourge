//! `bundle check PATH`: the recipient's offline check of a reproduction bundle
//! (plan §10.2). It needs no workspace, runs nothing from the bundle and sends
//! no traffic.

use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::{Args, Subcommand};
use scourge_core::{
    bundle::check::{self, CheckError, CheckReport, LocalOracles, ManifestError},
    response::Context,
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
};
use serde::Serialize;

use crate::Format;

pub(crate) const AFTER_HELP: &str = "Reads PATH/manifest.json and the files it promises, and reports three separate results: integrity (are the files what the manifest says, and does a local re-evaluation agree with each record), provenance (unestablished for every v1 bundle: none is signed, and nothing in a bundle can vouch for its producer), and, per record and obligation, whether this recipient can re-check it. A declared omission or an oracle version this build cannot evaluate makes an obligation uncheckable; it is not an integrity failure. Each status is shown as the bundle states it at its named snapshot.\n\nRuns nothing from the bundle, follows no symlink and reads nothing outside PATH. Needs no workspace. Exits 0 when integrity passes, 6 (INTEGRITY_FAILURE) when it fails, and 2 when PATH is not a readable bundle.";

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum BundleCommand {
    /// Check a reproduction bundle offline: integrity, provenance and what you can re-check.
    #[command(after_help = AFTER_HELP)]
    Check(BundleCheckArgs),
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct BundleCheckArgs {
    /// The bundle directory (the one holding manifest.json).
    #[arg(value_name = "PATH")]
    pub(crate) path: Option<PathBuf>,
}

pub(crate) fn check(context: Context, args: &BundleCheckArgs) -> ResponseV1 {
    let Some(path) = &args.path else {
        return usage(&context, "Provide the bundle directory as PATH.");
    };
    match check::check(path, &LocalOracles::installed()) {
        Ok(report) => respond(&context, &report),
        Err(error) => usage(
            &context,
            match error {
                CheckError::Root => "PATH is not a readable directory.",
                CheckError::ManifestUnreadable => {
                    "PATH has no readable regular manifest.json; symlinks are not followed."
                }
                CheckError::Manifest(ManifestError::TooLarge) => {
                    "The bundle manifest is larger than the 8 MiB a recipient reads."
                }
                CheckError::Manifest(ManifestError::Malformed(_)) => {
                    "The bundle manifest is not canonical scourge.bundle-manifest.v1 JSON."
                }
                CheckError::Manifest(ManifestError::UnsafePath) => {
                    "A manifest file path is not files/sha256/<digest>; nothing was read."
                }
                CheckError::Manifest(ManifestError::Derivation) => {
                    "A manifest file entry's form and derivation disagree."
                }
            },
        ),
    }
}

fn respond(context: &Context, report: &CheckReport) -> ResponseV1 {
    let mut response = if report.integrity_passed() {
        context.success("checked")
    } else {
        context.failure(
            ErrorCode::IntegrityFailure,
            "The bundle failed integrity. See bundle_check.integrity.failures.",
            CommitStatus::NotCommitted,
            Effect::None,
        )
    };
    response
        .extensions
        .insert("bundle_check".into(), to_value(report));
    response
}

fn to_value(report: &impl Serialize) -> serde_json::Value {
    serde_json::to_value(report).expect("the check report serializes")
}

fn usage(context: &Context, message: &'static str) -> ResponseV1 {
    let mut response = context.failure(
        ErrorCode::UsageError,
        message,
        CommitStatus::NotCommitted,
        Effect::None,
    );
    response.next.push(context.action(
        ActionEffect::None,
        ["bundle", "check", "--help"].map(|word| word.parse().expect("argv word")),
    ));
    response
}

/// Human output of a check report, when the response carries one. The report
/// goes to stdout; an integrity failure's error line goes to stderr.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<bool> {
    let Some(value) = response.extensions.get("bundle_check") else {
        return Ok(false);
    };
    let Ok(report) = serde_json::from_value::<Report>(value.clone()) else {
        return Ok(false);
    };
    let indent = if format == Format::Pretty { "  " } else { "" };
    let integrity = if report.integrity.status == "passed" {
        "passed"
    } else {
        "failed"
    };
    writeln!(stdout, "integrity  {integrity}")?;
    for failure in &report.integrity.failures {
        writeln!(
            stdout,
            "{indent}failure  {}  {}",
            failure.kind, failure.subject
        )?;
    }
    writeln!(
        stdout,
        "provenance  {}  {}",
        report.provenance.status, report.provenance.reason
    )?;
    let snapshot = &report.snapshot;
    writeln!(
        stdout,
        "snapshot  {}  coordination {}  chain {}#{}  registry {}",
        snapshot.freshness,
        snapshot.coordination_revision,
        snapshot.chain.engagement,
        snapshot.chain.sequence,
        snapshot.registry_version,
    )?;
    for finding in &report.findings {
        writeln!(
            stdout,
            "finding  {}  {}  as stated at the snapshot",
            finding.lead_id, finding.stated_at_snapshot.status
        )?;
        for record in &finding.records {
            writeln!(
                stdout,
                "{indent}record  {}  reevaluation {}",
                record.record_id,
                record.reevaluation.replace('_', " ")
            )?;
            if let Some(digest) = &record.operator_registry_digest {
                writeln!(stdout, "{indent}{indent}operator registry  {digest}")?;
            }
            for obligation in &record.obligations {
                if obligation.inspectability == "checkable" {
                    writeln!(
                        stdout,
                        "{indent}{indent}obligation  {}  checkable",
                        obligation.obligation
                    )?;
                } else {
                    let reasons: Vec<String> = obligation.reasons.iter().map(reason).collect();
                    writeln!(
                        stdout,
                        "{indent}{indent}obligation  {}  uncheckable  {}",
                        obligation.obligation,
                        reasons.join(", ")
                    )?;
                }
            }
        }
    }
    if let Some(error) = &response.error {
        writeln!(
            stderr,
            "{}  {}",
            error.code.as_str(),
            error.message.as_str()
        )?;
    }
    Ok(true)
}

fn reason(value: &Reason) -> String {
    match (value.reason.as_str(), &value.channel, &value.cause) {
        ("omitted", Some(channel), Some(cause)) => format!("{channel} omitted ({cause})"),
        ("integrity_failure", Some(channel), _) => format!("{channel} failed integrity"),
        ("oracle_unavailable", _, _) => "recorded oracle version not installed".into(),
        ("reevaluation_disagrees", _, _) => "re-evaluation disagrees".into(),
        (other, _, _) => other.to_owned(),
    }
}

// A read-side mirror of the serialized report: the human renderer reads the
// same JSON the machine form prints, so the two cannot drift.
#[derive(serde::Deserialize)]
struct Report {
    integrity: Integrity,
    provenance: Provenance,
    snapshot: Snapshot,
    findings: Vec<Finding>,
}

#[derive(serde::Deserialize)]
struct Integrity {
    status: String,
    failures: Vec<Failure>,
}

#[derive(serde::Deserialize)]
struct Failure {
    kind: String,
    subject: String,
}

#[derive(serde::Deserialize)]
struct Provenance {
    status: String,
    reason: String,
}

#[derive(serde::Deserialize)]
struct Snapshot {
    freshness: String,
    coordination_revision: u64,
    chain: Chain,
    registry_version: String,
}

#[derive(serde::Deserialize)]
struct Chain {
    engagement: String,
    sequence: u64,
}

#[derive(serde::Deserialize)]
struct Finding {
    lead_id: String,
    stated_at_snapshot: Stated,
    records: Vec<Record>,
}

#[derive(serde::Deserialize)]
struct Stated {
    status: String,
}

#[derive(serde::Deserialize)]
struct Record {
    record_id: String,
    reevaluation: String,
    #[serde(default)]
    operator_registry_digest: Option<String>,
    obligations: Vec<Obligation>,
}

#[derive(serde::Deserialize)]
struct Obligation {
    obligation: String,
    inspectability: String,
    reasons: Vec<Reason>,
}

#[derive(serde::Deserialize)]
struct Reason {
    reason: String,
    channel: Option<String>,
    cause: Option<String>,
}
