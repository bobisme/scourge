//! `report [--kind review|reproduction|summary] [--audience
//! internal|third_party]`: a report at one named snapshot, as Markdown and
//! strict JSON (plan §8.3, §10.1, §10.3). Every kind is built from the same
//! review of the same coherent selection, so every kind names the same
//! snapshot and withholds the same text (INV-23).
//!
//! The report reads every lead of the engagement for one audience through the
//! shared coherent read and status function, re-evaluating each linked record
//! from its retained originals (INV-04). It opens no instrument and sends no
//! traffic. It writes both views under the workspace's `.scourge/generated/`
//! and returns the JSON view in the response.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use clap::{Args, ValueEnum};
use scourge_core::{
    engagement::ReportAudience,
    evidence::EvidenceError,
    ids::EngagementId,
    report::{self, Integrity, Kind, View},
    response::Context,
    verification::{
        coherent_read::{self, CoherentSelection, ReadError},
        status::Audience,
    },
    wire::{CommitStatus, Effect, ErrorCode, ResponseV1},
    workspace::{BoundWorkspace, RuntimeAuthorityError, VerifierEvidenceError},
};
use serde_json::json;

use crate::Format;

pub(crate) const AFTER_HELP: &str = "Examples:\n  scourge report\n  scourge report --kind summary\n  scourge report --kind reproduction --audience third_party --format json\n\nReads every lead of the engagement at one named snapshot of the coordination store, the evidence store and the oracle registry, computes each finding's status for the audience with the same function status and show use, and re-evaluates every linked record from its retained originals. Opens no instrument and sends no traffic. Writes the Markdown and strict JSON views to .scourge/generated/reports/ and returns the JSON view; text output prints the Markdown.\n\nThe audience defaults to the engagement's declared audience. For third_party only records acquired in isolated custody make a finding verified or fixed; others are shown beside it with their tier. A record whose re-evaluation fails or whose original is missing is an integrity failure (exit 6), shown without its stored oracle result. If the stores move while the report collects, it presents the last complete named snapshot as historical, or says no coherent report could be assembled.\n\nreview lists findings by section with their records, caveats and limits, then the coverage section: every coverage cell with its state and the leads, counted runs and records that decided it, the count of each state, route caveats, the leads that name no cell and what was never inventoried. It is derived as scourge coverage derives it, from the leads and runs of the same snapshot for the report's audience: a run counts only when its record qualifies for the audience and re-evaluates at the snapshot, and each finding is as this report computes it; it changes no finding. Coverage discloses what was examined and is not a completeness claim. The report reads no Teapot record, so its surface is not read and no cell is explored; scourge map shows exploration. reproduction shows, for each finding with linked records, the claim, the slots by name and value digest, the flows by reference and the read-only plans that prepare a new run. summary is one status row per lead and the count of each section. Every kind names the same snapshot for the same stores, registry and audience, withholds lead text, objection actors and reasons, slot values and evidence bytes, and writes <snapshot>.md and .json (review) or <snapshot>.<kind>.md and .json. A report that fails integrity writes nothing and returns a bounded brief: the snapshot, the section counts and the failed findings.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ReportKind {
    /// Findings by section with their records, caveats and limits.
    Review,
    /// Each finding's claim, slots, flows by reference and how to prepare a new run.
    Reproduction,
    /// One status row per lead and the count of each section.
    Summary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ReportAudienceArg {
    /// Every record qualifies.
    Internal,
    /// Only records acquired in isolated custody qualify.
    #[value(name = "third_party")]
    ThirdParty,
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct ReportArgs {
    /// The report kind.
    #[arg(long, value_enum, default_value_t = ReportKind::Review)]
    pub(crate) kind: ReportKind,
    /// The audience the report is written for. Defaults to the engagement's.
    #[arg(long, value_enum)]
    pub(crate) audience: Option<ReportAudienceArg>,
}

/// The audience asked for, or the engagement's declared one.
pub(crate) fn audience(
    asked: Option<ReportAudienceArg>,
    declaration: &[u8],
) -> Result<Audience, ()> {
    match asked {
        Some(ReportAudienceArg::Internal) => Ok(Audience::Internal),
        Some(ReportAudienceArg::ThirdParty) => Ok(Audience::ThirdParty),
        // The declaration as the engagement stores it: JSON or TOML (bn-fam1).
        None => match crate::lead::parse_engagement(declaration) {
            Ok(draft) => Ok(match draft.settings().audience {
                ReportAudience::Internal => Audience::Internal,
                ReportAudience::ThirdParty => Audience::ThirdParty,
            }),
            Err(_) => Err(()),
        },
    }
}

/// Where the views are written, relative to the workspace root.
const REPORTS_DIR: &str = ".scourge/generated/reports";

pub(crate) fn execute(
    mut context: Context,
    workspace: &BoundWorkspace,
    engagement: EngagementId,
    declaration: &[u8],
    args: &ReportArgs,
) -> ResponseV1 {
    context.engagement = Some(engagement.clone());
    let kind = match args.kind {
        ReportKind::Review => Kind::Review,
        ReportKind::Reproduction => Kind::Reproduction,
        ReportKind::Summary => Kind::Summary,
    };
    let audience = match audience(args.audience, declaration) {
        Ok(audience) => audience,
        Err(()) => {
            return fail(
                &context,
                ErrorCode::SchemaInvalid,
                "The engagement declaration is invalid.",
            );
        }
    };
    let store = match workspace.open_coordination() {
        Ok(store) => store,
        Err(error) => {
            return crate::name_cause(
                fail(
                    &context,
                    error.code(),
                    "Could not open the coordination store.",
                ),
                error,
            );
        }
    };
    let evidence = match workspace.open_verifier_evidence(&engagement) {
        Ok(evidence) => evidence,
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Missing)) => {
            return fail(
                &context,
                ErrorCode::CapabilityUnavailable,
                "This engagement has no verifier runtime. A report re-evaluates retained originals and needs the operator-bound evidence store.",
            );
        }
        Err(VerifierEvidenceError::Authority(RuntimeAuthorityError::Conflict)) => {
            return fail(
                &context,
                ErrorCode::IntegrityFailure,
                "The verifier runtime binding conflicts with this engagement.",
            );
        }
        Err(VerifierEvidenceError::Evidence(error)) => return read_failure(&context, error.into()),
    };
    let selection = match coherent_read::read_selection_qualified(&store, &evidence, audience, 3) {
        Ok(selection) => selection,
        Err(error) => return read_failure(&context, error),
    };
    drop(evidence);
    let Ok(coverage) = coverage(workspace, &engagement, declaration, audience, &selection) else {
        return fail(
            &context,
            ErrorCode::SchemaInvalid,
            "The engagement declaration is invalid.",
        );
    };
    // Every kind is a view of the review: same snapshot, same withholding.
    let review = match report::build(Kind::Review, audience, &selection, &coverage) {
        Ok(review) => review,
        Err(_) => {
            return fail(
                &context,
                ErrorCode::IntegrityFailure,
                "The report could not be encoded.",
            );
        }
    };
    if review.integrity == Integrity::Failed {
        // Nothing is exported. The response names the snapshot, the section
        // counts and the findings and records that failed, bounded whatever
        // the engagement's size, without their stored oracle results.
        let brief = report::failure_brief(kind, &review);
        let mut response = context.failure(
            ErrorCode::IntegrityFailure,
            "A record or an original it cites failed re-evaluation at this snapshot. See report_failure.integrity_failures.",
            CommitStatus::NotCommitted,
            Effect::None,
        );
        response.extensions.insert(
            "report_failure".into(),
            serde_json::to_value(&brief).expect("the brief serializes"),
        );
        return response;
    }
    let mut report = View::of(kind, review, &selection);
    // A reproduction cites each verified finding's held object (bn-23m6).
    let cited = match &mut report {
        View::Reproduction(view) => {
            match store.snapshot(|snapshot| snapshot.held_reproductions(&engagement)) {
                Ok(held) => report::attach_held_objects(view, &selection, &held),
                Err(_) => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    drop(selection);
    drop(store);
    let value = serde_json::to_value(&report).expect("the report serializes");
    let files = match write_views(&workspace.root, &report) {
        Ok(files) => files,
        Err(error) => {
            let mut response = context.failure(
                ErrorCode::DependencyUnavailable,
                "Could not write the report under .scourge/generated/reports.",
                CommitStatus::NotCommitted,
                Effect::None,
            );
            response = crate::name_cause(response, error.kind());
            return response;
        }
    };
    let mut response = context.success("reported");
    // Writing the reproduction marks each object it cites releasable. It
    // sends nothing; the operator's run release removes the object after the
    // replay (docs/adr/verified-reproduction.md).
    if !cited.is_empty() {
        let marked = workspace
            .open_coordination_writer()
            .ok()
            .map(|mut store| scourge_core::release::mark_cited(&mut store, &cited));
        response.extensions.insert(
            "held_objects".into(),
            json!({
                "cited": cited,
                "marked_releasable": marked.unwrap_or_default(),
            }),
        );
    }
    response.extensions.insert("report".into(), value);
    response.extensions.insert(
        "report_files".into(),
        json!({
            "markdown": files.0.to_string_lossy(),
            "json": files.1.to_string_lossy(),
        }),
    );
    response
}

/// The coverage of the selection's own inputs, derived by
/// [`scourge_core::coverage::derive`] as `scourge coverage` derives it, with
/// each finding as this report computes it for `audience`, and each run
/// counted only when its record qualifies for `audience` and re-evaluates
/// at the snapshot. The report reads no Teapot
/// record, so no cell is explored: a report is producible without Teapot.
pub(crate) fn coverage(
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    declaration: &[u8],
    audience: Audience,
    selection: &CoherentSelection,
) -> Result<scourge_core::coverage::Coverage, ()> {
    let draft = crate::coverage::parse_draft(declaration)?;
    let declared = crate::coverage::declared(workspace, engagement, &draft, audience);
    Ok(report::derive_coverage(&declared, selection))
}

pub(crate) fn read_failure(context: &Context, error: ReadError) -> ResponseV1 {
    let code = error.code();
    let message = match (&error, code) {
        (ReadError::NoCoherentRead, _) => {
            "No coherent report could be assembled: the stores kept moving while it collected. Retry."
        }
        (_, ErrorCode::IntegrityFailure) => {
            "The chain, a linked record or the bound manifest failed an integrity check."
        }
        (ReadError::Evidence(EvidenceError::ChangedSnapshot), _) => {
            "The evidence store changed while the report collected. Retry."
        }
        _ => "Could not read the engagement for a report.",
    };
    crate::read::ReadFailure::from(error).name(fail(context, code, message))
}

/// Write both views beside each other in directories this process creates
/// owner-only. A symlink on the path is refused, never followed.
///
/// Both views are written and synced to staging files before either is
/// renamed into place, so a render that fails or dies before publishing
/// (plan §7.5 "report render failed") leaves no file at a report path. Every
/// writer holds the directory's lock while it stages and renames, so a staging
/// file found under the lock belongs to a render that died; it is removed and
/// rendering again leaves exactly the two views. The stores are only read.
fn write_views(root: &Path, report: &View) -> io::Result<(PathBuf, PathBuf)> {
    let json = report.render_json().map_err(io::Error::other)?;
    let markdown = report.render_markdown();
    let snapshot = report.snapshot();
    // The review keeps the bare snapshot name; other kinds of the same
    // snapshot sit beside it under their kind.
    let stem = match snapshot.kind {
        Kind::Review => snapshot.id.as_str().to_owned(),
        Kind::Reproduction => format!("{}.reproduction", snapshot.id.as_str()),
        Kind::Summary => format!("{}.summary", snapshot.id.as_str()),
    };
    publish_views(root, &stem, markdown.as_bytes(), &json)
}

fn publish_views(
    root: &Path,
    stem: &str,
    markdown: &[u8],
    json: &[u8],
) -> io::Result<(PathBuf, PathBuf)> {
    let mut directory = root.to_path_buf();
    for part in REPORTS_DIR.split('/') {
        directory.push(part);
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Err(io::Error::other("a report directory is not a directory")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&directory)?;
            }
            Err(error) => return Err(error),
        }
    }
    let markdown_path = directory.join(format!("{stem}.md"));
    let json_path = directory.join(format!("{stem}.json"));

    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(LOCK))?;
    lock.lock()?;
    remove_dead_staging(&directory)?;
    let markdown_staged = stage(&directory, markdown)?;
    let json_staged = stage(&directory, json).inspect_err(|_| {
        let _ = fs::remove_file(&markdown_staged);
    })?;
    // §7.5 "report render failed": both views are rendered and staged, and
    // neither is at its report path.
    #[cfg(feature = "fault-injection")]
    scourge_core::fault::reach(scourge_core::fault::REPORT_RENDER_FAILED, "report");
    let renamed = fs::rename(&markdown_staged, &markdown_path)
        .and_then(|()| fs::rename(&json_staged, &json_path));
    if renamed.is_err() {
        let _ = fs::remove_file(&markdown_staged);
        let _ = fs::remove_file(&json_staged);
    }
    renamed?;
    fs::File::open(&directory)?.sync_all()?;
    drop(lock);
    Ok((markdown_path, json_path))
}

const LOCK: &str = ".lock";
const STAGING_PREFIX: &str = ".partial-";

/// Remove the staging files of renders that died. The caller holds the lock,
/// so no live render owns one.
fn remove_dead_staging(directory: &Path) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(STAGING_PREFIX))
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn stage(directory: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let staging = directory.join(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    match result {
        Ok(()) => Ok(staging),
        Err(error) => {
            let _ = fs::remove_file(&staging);
            Err(error)
        }
    }
}

fn fail(context: &Context, code: ErrorCode, message: &'static str) -> ResponseV1 {
    context.failure(code, message, CommitStatus::NotCommitted, Effect::None)
}

/// Human output: the Markdown view, rendered from the response's JSON view.
/// An integrity failure's error line goes to stderr.
pub(crate) fn write_human(
    response: &ResponseV1,
    format: Format,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> io::Result<bool> {
    let Some(value) = response.extensions.get("report") else {
        return Ok(false);
    };
    let Some(report) = View::from_value(value.clone()) else {
        return Ok(false);
    };
    stdout.write_all(report.render_markdown().as_bytes())?;
    if let Some(files) = response.extensions.get("report_files") {
        for key in ["markdown", "json"] {
            if let Some(path) = files[key].as_str() {
                writeln!(stdout, "written  {path}")?;
            }
        }
    }
    if let Some(error) = &response.error {
        if format == Format::Pretty {
            writeln!(stderr, "[ERROR] {}", error.code.as_str())?;
            writeln!(stderr, "        {}", error.message.as_str())?;
        } else {
            writeln!(
                stderr,
                "{}  {}",
                error.code.as_str(),
                error.message.as_str()
            )?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scourge_core::engagement::EngagementDraft;

    const DECLARATION: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

    /// bn-fam1: with no `--audience`, a JSON declaration names the report's
    /// audience as its TOML form does.
    #[test]
    fn a_json_declaration_names_the_audience() {
        use scourge_core::engagement::PassPin;
        let manifest = EngagementDraft::parse_toml(DECLARATION)
            .unwrap()
            .accept(PassPin {
                reference: &"pass.development-fixture".parse().unwrap(),
                digest: &scourge_core::canonical::Sha256Digest::of(b"fixture pass"),
            })
            .unwrap();
        let mut canonical: serde_json::Value =
            serde_json::from_slice(manifest.canonical_bytes()).unwrap();
        let json = serde_json::to_vec(&canonical["declaration"].take()).unwrap();
        assert!(EngagementDraft::parse_json(&json).is_ok());
        let toml = audience(None, DECLARATION).unwrap();
        assert_eq!(audience(None, &json).unwrap(), toml);
        assert!(audience(None, b"{").is_err());
    }

    /// A selection with no finding read and one lead on orders alice>bob
    /// whose published, shared-custody `false` the record names.
    fn selection(engagement: &EngagementId) -> CoherentSelection {
        use scourge_core::{
            canonical::Sha256Digest,
            coverage::{Inputs, LeadInput, Publication, RecordFacts, RunInput, Standing},
            domain::{LeadOrigin, LeadRevision},
            ids::{LeadId, RunId, VerificationId},
            store::entry::RunAttention,
            verification::coherent_read::{Freshness, SnapshotName},
            wire::{Checkpoint, Cleanup, Custody, OracleResult, RecordKind, RunState},
        };
        let digest = |label: &str| Sha256Digest::of(label.as_bytes());
        let lead = LeadRevision {
            fetch: None,
            lead_id: LeadId::generate(),
            revision: 1,
            text: "bob reads alice's order".parse().unwrap(),
            class: Some("web-authz/private-object-read".parse().unwrap()),
            property: Some("orders".parse().unwrap()),
            slots: [
                ("owner".parse().unwrap(), json!("alice")),
                ("other".parse().unwrap(), json!("bob")),
            ]
            .into(),
            proposed_policy: None,
            origin: LeadOrigin::Local,
            source_ref: None,
            endpoint: None,
            flow_ids: Vec::new(),
            producer_confidence: None,
        };
        let run = RunInput {
            id: RunId::generate(),
            command: Some("verify".to_owned()),
            state: RunState::Finalized,
            oracle_result: Some(OracleResult::False),
            cleanup: Cleanup::Complete,
            effects: Effect::None,
            publication: Publication::Complete,
            record: Some(VerificationId::generate()),
            facts: Some(RecordFacts {
                kind: RecordKind::Verify,
                custody: Custody::Shared,
                property: Some("orders".to_owned()),
                oracle: "web.private-object-read".to_owned(),
                slots: vec![
                    ("owner".to_owned(), digest("alice")),
                    ("other".to_owned(), digest("bob")),
                ],
            }),
            standing: Standing::Agrees,
        };
        CoherentSelection {
            name: SnapshotName {
                coordination_revision: 0,
                chain: Checkpoint {
                    engagement: engagement.clone(),
                    sequence: 0,
                    record_digest: None,
                },
                evidence: json!(null),
                registry_version: coherent_read::registry_version(),
            },
            freshness: Freshness::Current,
            engagement_revision: None,
            leads: Vec::new(),
            attention: RunAttention::default(),
            coverage: Inputs {
                leads: vec![LeadInput {
                    lead,
                    events: Vec::new(),
                    runs: vec![run],
                }],
                discovered: Vec::new(),
            },
        }
    }

    /// The report's coverage on a bound workspace: the engagement's declared
    /// cells, the selection's run on its pair, and the audience the report
    /// is written for. The run's record is on no selected chain, so it was
    /// not re-evaluated: it counts internally and the gap is stated.
    #[test]
    fn report_coverage_derives_the_declared_cells_for_the_reports_audience() {
        use scourge_core::coverage::{CellState, Operation, REEVALUATION_UNCHECKED};

        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        let workspace = scourge_core::workspace::init(
            &root.path().join("workspace"),
            &state,
            "demo",
            DECLARATION,
            scourge_core::workspace::Authority::default(),
        )
        .unwrap();
        let engagement: EngagementId = "demo".parse().unwrap();
        let selection = selection(&engagement);
        let orders = |coverage: &scourge_core::coverage::Coverage| {
            coverage
                .cells
                .iter()
                .find(|cell| {
                    cell.resource == "resource.orders"
                        && cell.operation == Operation::Read
                        && cell.owner == "alice"
                        && cell.actor.as_deref() == Some("bob")
                })
                .cloned()
                .unwrap()
        };

        let internal = coverage(
            &workspace,
            &engagement,
            DECLARATION,
            Audience::Internal,
            &selection,
        )
        .unwrap();
        assert!(internal.cells.len() > 1, "the declared cells are listed");
        assert_eq!(orders(&internal).state, CellState::TestedNoViolation);
        assert!(internal.not_inventoried.contains(&REEVALUATION_UNCHECKED));
        let section = report::ReportCoverage::of(&internal);
        assert_eq!(section.counts[&CellState::TestedNoViolation], 2);
        assert_eq!(section.cells.len(), internal.cells.len());

        let third = coverage(
            &workspace,
            &engagement,
            DECLARATION,
            Audience::ThirdParty,
            &selection,
        )
        .unwrap();
        assert_eq!(third.cells.len(), internal.cells.len());
        let cell = orders(&third);
        assert_eq!(cell.state, CellState::Untested);
        assert!(!cell.basis[0].runs[0].counted);

        assert!(
            coverage(
                &workspace,
                &engagement,
                b"not a declaration",
                Audience::Internal,
                &selection
            )
            .is_err()
        );
    }

    fn names(directory: &Path) -> Vec<String> {
        let mut names = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    /// Plan §7.5 "report render failed": a render that died after staging
    /// left files no reader names; rendering again removes them and leaves
    /// exactly the two views, with the bytes of this render.
    #[test]
    fn rendering_again_removes_a_dead_render_and_leaves_exactly_both_views() {
        let root = tempfile::tempdir().unwrap();
        let reports = root.path().join(REPORTS_DIR);
        fs::create_dir_all(&reports).unwrap();
        let dead = reports.join(format!("{STAGING_PREFIX}dead"));
        fs::write(&dead, b"{\"half").unwrap();
        fs::create_dir(reports.join(format!("{STAGING_PREFIX}not-a-file"))).unwrap();

        let (markdown, json) = publish_views(root.path(), "snap_1", b"# Report\n", b"{}").unwrap();
        assert_eq!(fs::read(&markdown).unwrap(), b"# Report\n");
        assert_eq!(fs::read(&json).unwrap(), b"{}");
        assert_eq!(
            names(&reports),
            [".lock", ".partial-not-a-file", "snap_1.json", "snap_1.md"]
        );

        // The same snapshot again replaces both views and stages nothing new.
        publish_views(root.path(), "snap_1", b"# Report\n", b"{}").unwrap();
        assert_eq!(
            names(&reports),
            [".lock", ".partial-not-a-file", "snap_1.json", "snap_1.md"]
        );
    }

    #[test]
    fn a_symlinked_lock_is_refused_and_nothing_is_published() {
        let root = tempfile::tempdir().unwrap();
        let reports = root.path().join(REPORTS_DIR);
        fs::create_dir_all(&reports).unwrap();
        let elsewhere = root.path().join("elsewhere");
        fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, reports.join(LOCK)).unwrap();
        assert!(publish_views(root.path(), "snap_1", b"#", b"{}").is_err());
        assert_eq!(names(&reports), [".lock"]);
    }
}
