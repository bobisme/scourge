//! `bundle check PATH`: the recipient's offline check of a reproduction bundle
//! (plan §10.2). It needs no workspace, runs nothing from the bundle and sends
//! no traffic.

use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::{Args, Subcommand};
use scourge_core::{
    bundle::{
        ExportOptions, Secret, Selection,
        check::{self, CheckError, CheckReport, LocalOracles, ManifestError},
    },
    ids::EngagementId,
    report,
    response::Context,
    verification::coherent_read,
    wire::{ActionEffect, CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError},
};
use serde::Serialize;

use crate::Format;

pub(crate) const AFTER_HELP: &str = "Reads PATH/manifest.json and the files it promises, and reports three separate results: integrity (are the files what the manifest says, and does a local re-evaluation agree with each record), provenance (unestablished for every v1 and v2 bundle: none is signed, and nothing in a bundle can vouch for its producer), and, per record and obligation, whether this recipient can re-check it. A declared omission or an oracle version this build cannot evaluate makes an obligation uncheckable; it is not an integrity failure. A v2 flow or identity probe redacted in place is re-evaluated over where the record reads its original; the original's own digest stays the producer's statement. A v2 bundle lists its report views, which are then vouched for. Each status is shown as the bundle states it at its named snapshot.\n\nRuns nothing from the bundle, follows no symlink and reads nothing outside PATH. Needs no workspace. --without-oracle checks as a recipient with no oracle of the recorded version, to show what that recipient could not re-check. Exits 0 when integrity passes, 6 (INTEGRITY_FAILURE) when it fails, and 2 when PATH is not a readable bundle.";

#[derive(Clone, Debug, Eq, PartialEq, Subcommand)]
pub enum BundleCommand {
    /// Check a reproduction bundle offline: integrity, provenance and what you can re-check.
    #[command(after_help = AFTER_HELP)]
    Check(BundleCheckArgs),
    /// Export the engagement at one named snapshot as a bundle directory.
    #[command(after_help = EXPORT_AFTER_HELP)]
    Export(BundleExportArgs),
}

pub(crate) const EXPORT_AFTER_HELP: &str = "Examples:\n  scourge bundle export --audience third_party\n  scourge bundle export --omit flow --secret-file ~/creds/alice\n\nReads every lead of the engagement at one named snapshot, as report does, and writes a reproduction bundle (scourge.bundle-manifest.v2) to .scourge/generated/bundles/<snapshot id>/ (or --output PATH), where the snapshot id is the one the report for the same audience names. Every cited artifact is read again by ID from the evidence store and shipped byte for byte, or declared omitted. The Markdown and JSON report of the same snapshot are written to report/ inside the bundle. Sends no traffic. A recipient runs `scourge bundle check` on the directory with no workspace.\n\nEvery credential the operator bound with init --runtime is redacted, read back from its recorded source file; --secret-file PATH adds a value (at least 8 bytes) to redact. Each credential's every spelling becomes its tagged placeholder [REDACTED:c1], [REDACTED:c2], ... (scourge.bundle-manifest.v2). A flow or identity probe that holds one ships redacted in place, so the recipient re-evaluates the record over it, when the producer's own re-evaluation over those exact bytes agrees; otherwise, and for any other channel, the original is declared omitted (cause redacted). --omit CHANNEL leaves a whole channel out and declares it with the obligations it affects (verification_record, experiment, flow, identity_probe, target_identity, edit_surface, accounting). Refused when a bound credential source cannot be read, when the snapshot fails integrity, or when a secret remains (exit 6, nothing written). The broker refuses it from a worker.";

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct BundleExportArgs {
    /// The audience the bundle is written for. Defaults to the engagement's.
    #[arg(long, value_enum)]
    pub(crate) audience: Option<crate::report::ReportAudienceArg>,
    /// An evidence channel to leave out and declare omitted. Repeatable.
    #[arg(long, value_name = "CHANNEL", value_parser = parse_channel)]
    pub(crate) omit: Vec<scourge_core::bundle::Channel>,
    /// A file holding a secret that must appear nowhere in the bundle. Repeatable.
    #[arg(long = "secret-file", value_name = "PATH")]
    pub(crate) secret_files: Vec<PathBuf>,
    /// Write the bundle here instead of under .scourge/generated/bundles. The
    /// path must not exist and its parent must.
    #[arg(long, value_name = "PATH")]
    pub(crate) output: Option<PathBuf>,
}

fn parse_channel(text: &str) -> Result<scourge_core::bundle::Channel, String> {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).map_err(|_| {
        "expected one of verification_record, experiment, flow, identity_probe, target_identity, edit_surface, accounting".to_owned()
    })
}

const BUNDLES_DIR: &str = ".scourge/generated/bundles";

pub(crate) fn execute_export(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &BundleExportArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let fail = |code, message: &'static str| {
        context.failure(code, message, CommitStatus::NotCommitted, Effect::None)
    };
    let audience = match crate::report::audience(args.audience, declaration) {
        Ok(audience) => audience,
        Err(()) => {
            return fail(
                ErrorCode::SchemaInvalid,
                "The engagement declaration is invalid.",
            );
        }
    };
    if crate::broker::from_worker() {
        return crate::broker::WorkerRefusal::VerifierExport.refuse(&context);
    }
    // Every credential the operator bound is redacted, whatever the caller
    // declares; --secret-file only adds. A bound credential that cannot be
    // read back, or is too short to redact, refuses the export (INV-23).
    let mut secrets = Vec::new();
    let bound = match bound_credentials(workspace, &engagement) {
        Ok(bound) => bound,
        Err(message) => return fail(ErrorCode::CapabilityUnavailable, message),
    };
    for value in bound {
        match Secret::new(value) {
            Ok(secret) => secrets.push(secret),
            Err(_) => {
                return fail(
                    ErrorCode::CapabilityUnavailable,
                    "A bound credential is shorter than the 8 bytes an export can redact. Nothing was exported.",
                );
            }
        }
    }
    for path in &args.secret_files {
        let value = match std::fs::read(path) {
            Ok(value) => value,
            Err(_) => {
                return fail(ErrorCode::UsageError, "A --secret-file cannot be read.");
            }
        };
        match Secret::new(value.trim_ascii().to_vec()) {
            Ok(secret) => secrets.push(secret),
            Err(_) => {
                return fail(
                    ErrorCode::UsageError,
                    "A --secret-file must hold a secret of at least 8 bytes.",
                );
            }
        }
    }
    let store = match workspace.open_coordination() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_cause(
                fail(error.code(), "Could not open the coordination store."),
                error,
            );
        }
    };
    let evidence = match workspace.open_verifier_evidence(&engagement) {
        Ok(evidence) => evidence,
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Missing)) => {
            return fail(
                ErrorCode::CapabilityUnavailable,
                "This engagement has no verifier runtime. An export reads retained originals and needs the operator-bound evidence store.",
            );
        }
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Conflict)) => {
            return fail(
                ErrorCode::IntegrityFailure,
                "The verifier runtime binding conflicts with this engagement.",
            );
        }
        Err(VerifierEvidenceError::Evidence(error)) => {
            return crate::report::read_failure(&context, error.into());
        }
    };
    let selection = match coherent_read::read_selection_qualified(&store, &evidence, audience, 3) {
        Ok(selection) => selection,
        Err(error) => return crate::report::read_failure(&context, error),
    };
    // The report of the same snapshot, coverage included, as report writes it.
    let Ok(coverage) =
        crate::report::coverage(workspace, &engagement, declaration, audience, &selection)
    else {
        return fail(
            ErrorCode::SchemaInvalid,
            "The engagement declaration is invalid.",
        );
    };
    let review = match report::build(report::Kind::Review, audience, &selection, &coverage) {
        Ok(review) => review,
        Err(_) => {
            return fail(
                ErrorCode::IntegrityFailure,
                "The snapshot could not be named.",
            );
        }
    };
    if review.integrity == report::Integrity::Failed {
        return fail(
            ErrorCode::IntegrityFailure,
            "A record or an original it cites failed re-evaluation at this snapshot. Nothing was exported; run report to see which.",
        );
    }
    let snapshot_id = review.snapshot.id.as_str().to_owned();
    let mut chosen = Selection::new(audience);
    for read in selection.leads {
        if let Err(error) = chosen.push(read.lead, read.origin, read.read) {
            return export_failure(&context, &error);
        }
    }
    let destination = match &args.output {
        Some(path) => path.clone(),
        None => match prepare_destination(&workspace.root, &snapshot_id) {
            Ok(path) => path,
            Err(_) => {
                return fail(
                    ErrorCode::DependencyUnavailable,
                    "Could not create .scourge/generated/bundles.",
                );
            }
        },
    };
    // The report views of this very snapshot, written into the bundle: the
    // pair always agrees, whatever an export records afterwards.
    let mut views = std::collections::BTreeMap::new();
    match report::render_json(&review) {
        Ok(bytes) => {
            views.insert(format!("{snapshot_id}.json"), bytes);
        }
        Err(_) => {
            return fail(
                ErrorCode::IntegrityFailure,
                "The report could not be encoded.",
            );
        }
    }
    views.insert(
        format!("{snapshot_id}.md"),
        report::render_markdown(&review).into_bytes(),
    );
    let options = ExportOptions {
        secrets,
        omit: args.omit.iter().copied().collect(),
        views,
    };
    match scourge_core::bundle::export(evidence.evidence(), &chosen, &options, &destination) {
        Ok(exported) => {
            let mut response = context.success("exported");
            response.extensions.insert(
                "bundle_export".into(),
                serde_json::json!({
                    "path": exported.path.to_string_lossy(),
                    "manifest_digest": exported.manifest_digest.as_str(),
                    "report_snapshot_id": snapshot_id,
                    "audience": review.snapshot.audience,
                    "files": exported.manifest.files.len(),
                    "omissions": exported.manifest.omissions.iter().map(|o| o.channel).collect::<Vec<_>>(),
                    // Which spelling of which declared credential each
                    // redacted original held: tags and labels, never values.
                    "redacted_spellings": exported.spellings.iter().map(|(artifact, found)| serde_json::json!({
                        "artifact_id": artifact.artifact_id.as_str(),
                        "spellings": found.iter().map(|s| serde_json::json!({"tag": s.tag, "spelling": s.spelling})).collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                }),
            );
            response
        }
        Err(error) => export_failure(&context, &error),
    }
}

/// The value of every credential the operator bound, read from the sources
/// the binding recorded. Any unreadable source, and a binding that recorded
/// none, refuses the export: it could not prove a credential stays out.
fn bound_credentials(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let runtime = workspace
        .resolve_verifier_runtime(engagement.as_str())
        .map_err(|_| "This engagement has no verifier runtime. An export reads retained originals and needs the operator-bound evidence store.")?;
    if runtime.credential_sources.is_empty() {
        return Err(
            "This binding records no operator credential sources, so an export cannot redact the credentials it bound. Bind the runtime with scourge init --runtime. Nothing was exported.",
        );
    }
    runtime
        .credential_sources
        .iter()
        .map(|path| {
            let mut bytes = std::fs::read(path).map_err(|_| {
                "A bound credential source cannot be read, so its value cannot be redacted. Nothing was exported."
            })?;
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            Ok(bytes)
        })
        .collect()
}

fn export_failure(context: &Context, error: &scourge_core::bundle::ExportError) -> ResponseV1 {
    let message: &'static str = match error {
        scourge_core::bundle::ExportError::EmptySelection => {
            "The engagement has no leads to export."
        }
        scourge_core::bundle::ExportError::Destination => {
            "A bundle for this snapshot and audience already exists under .scourge/generated/bundles. Check or remove it."
        }
        scourge_core::bundle::ExportError::SecretRemains => {
            "A declared secret remained after redaction. Nothing was exported."
        }
        _ => "The bundle could not be exported. Nothing was written.",
    };
    context.failure(
        error.code(),
        message,
        CommitStatus::NotCommitted,
        Effect::None,
    )
}

/// `.scourge/generated/bundles/<snapshot id>`, with its parents created
/// owner-only. A symlink on the way is refused, never followed.
fn prepare_destination(root: &std::path::Path, snapshot_id: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut directory = root.to_path_buf();
    for part in BUNDLES_DIR.split('/') {
        directory.push(part);
        match std::fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err(io::Error::other("a bundle directory is not a directory")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(directory.join(snapshot_id))
}

/// Human output of an export: where it was written and what it holds.
pub(crate) fn write_export_human(
    response: &ResponseV1,
    stdout: &mut impl Write,
) -> io::Result<bool> {
    let Some(value) = response.extensions.get("bundle_export") else {
        return Ok(false);
    };
    let text = |key: &str| value[key].as_str().unwrap_or("?").to_owned();
    writeln!(stdout, "exported  {}", text("path"))?;
    writeln!(
        stdout,
        "snapshot  {}  audience {}",
        text("report_snapshot_id"),
        text("audience")
    )?;
    writeln!(stdout, "manifest  {}", text("manifest_digest"))?;
    writeln!(
        stdout,
        "files  {}  omissions  {}",
        value["files"],
        value["omissions"].as_array().map_or(0, Vec::len)
    )?;
    Ok(true)
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct BundleCheckArgs {
    /// The bundle directory (the one holding manifest.json).
    #[arg(value_name = "PATH")]
    pub(crate) path: Option<PathBuf>,
    /// Check as a recipient whose verifier has no oracle of the recorded
    /// version: every oracle-decided obligation is reported uncheckable.
    #[arg(long)]
    pub(crate) without_oracle: bool,
}

pub(crate) fn check(context: Context, args: &BundleCheckArgs) -> ResponseV1 {
    let Some(path) = &args.path else {
        return usage(&context, "Provide the bundle directory as PATH.");
    };
    let oracles = if args.without_oracle {
        LocalOracles::none()
    } else {
        LocalOracles::installed()
    };
    match check::check(path, &oracles) {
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
                    "The bundle manifest is not canonical scourge.bundle-manifest.v1 or v2 JSON."
                }
                CheckError::Manifest(ManifestError::Version) => {
                    "The bundle manifest's fields do not match its schema version."
                }
                CheckError::Manifest(ManifestError::UnsafeView) => {
                    "A manifest view path is not report/<file name>; nothing was read."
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
        "snapshot  {}  coordination {}  chain {}#{} head {}  evidence {}  registry {}",
        snapshot.freshness,
        snapshot.coordination_revision,
        snapshot.chain.engagement,
        snapshot.chain.sequence,
        snapshot.chain.record_digest.as_deref().unwrap_or("none"),
        snapshot.evidence,
        snapshot.registry_version,
    )?;
    for finding in &report.findings {
        writeln!(
            stdout,
            "finding  {}  {}  as stated at the snapshot",
            finding.lead_id, finding.stated_at_snapshot.status
        )?;
        writeln!(
            stdout,
            "{indent}applicability  {}",
            finding.stated_at_snapshot.applicability
        )?;
        if let Some(caveat) = &finding.stated_at_snapshot.caveat {
            writeln!(stdout, "{indent}caveat  {}  {}", caveat.code, caveat.text)?;
        }
        if let (Some(property), Some(template)) = (&finding.claim.property, &finding.claim.template)
        {
            writeln!(
                stdout,
                "{indent}claim  property {}  template {} v{}  not tested {}",
                property.id.as_deref().unwrap_or("unnamed"),
                template.id,
                template.version,
                finding.claim.not_tested.len()
            )?;
        }
        for record in &finding.records {
            writeln!(
                stdout,
                "{indent}record  {}  reevaluation {}{}",
                record.record_id,
                record.reevaluation.replace('_', " "),
                if record.over_redacted_originals {
                    "  over redacted originals"
                } else {
                    ""
                }
            )?;
            if let Some(digest) = &record.operator_registry_digest {
                writeln!(stdout, "{indent}{indent}operator registry  {digest}")?;
            }
            if let Some(custody) = &record.custody {
                writeln!(
                    stdout,
                    "{indent}{indent}custody  {}  qualifies for audience {}  target isolation {}",
                    custody.custody,
                    if custody.qualifies_for_audience {
                        "yes"
                    } else {
                        "no"
                    },
                    custody.target_isolation
                )?;
            }
            if let Some(effects) = &record.effects {
                writeln!(
                    stdout,
                    "{indent}{indent}effects  {}  cleanup  {}",
                    effects.effects, effects.cleanup
                )?;
            }
            // One line per channel and state; the JSON form lists each artifact.
            let mut grouped: std::collections::BTreeMap<(String, String), usize> =
                std::collections::BTreeMap::new();
            for link in &record.evidence {
                let state = match &link.availability.cause {
                    Some(cause) => format!("{} ({cause})", link.availability.state),
                    None => link.availability.state.replace('_', " "),
                };
                *grouped.entry((link.channel.clone(), state)).or_default() += 1;
            }
            for ((channel, state), count) in grouped {
                writeln!(
                    stdout,
                    "{indent}{indent}evidence  {channel}  {state}  {count}"
                )?;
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
    for view in &report.views {
        writeln!(stdout, "view  {view}  vouched")?;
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
    #[serde(default)]
    views: Vec<String>,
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
    // Investigation's own checkpoint, as it reported it.
    evidence: serde_json::Value,
    registry_version: String,
}

#[derive(serde::Deserialize)]
struct Chain {
    engagement: String,
    sequence: u64,
    record_digest: Option<String>,
}

#[derive(serde::Deserialize)]
struct Finding {
    lead_id: String,
    stated_at_snapshot: Stated,
    claim: Claim,
    records: Vec<Record>,
}

#[derive(serde::Deserialize)]
struct Stated {
    status: String,
    applicability: String,
    #[serde(default)]
    caveat: Option<Caveat>,
}

#[derive(serde::Deserialize)]
struct Caveat {
    code: String,
    text: String,
}

#[derive(serde::Deserialize)]
struct Claim {
    property: Option<ClaimProperty>,
    template: Option<ClaimTemplate>,
    not_tested: Vec<String>,
}

#[derive(serde::Deserialize)]
struct ClaimProperty {
    id: Option<String>,
}

#[derive(serde::Deserialize)]
struct ClaimTemplate {
    id: String,
    version: String,
}

#[derive(serde::Deserialize)]
struct CustodyLabel {
    custody: String,
    qualifies_for_audience: bool,
    target_isolation: String,
}

#[derive(serde::Deserialize)]
struct EffectsLabel {
    effects: String,
    cleanup: String,
}

#[derive(serde::Deserialize)]
struct Link {
    channel: String,
    availability: Availability,
}

#[derive(serde::Deserialize)]
struct Availability {
    state: String,
    cause: Option<String>,
}

#[derive(serde::Deserialize)]
struct Record {
    record_id: String,
    reevaluation: String,
    #[serde(default)]
    over_redacted_originals: bool,
    #[serde(default)]
    operator_registry_digest: Option<String>,
    custody: Option<CustodyLabel>,
    effects: Option<EffectsLabel>,
    evidence: Vec<Link>,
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
