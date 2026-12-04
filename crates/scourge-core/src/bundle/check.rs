//! `bundle check`: the recipient's offline check of a reproduction bundle
//! (plan §10.2).
//!
//! A bundle comes from someone else, so everything in it is hostile input. The
//! check runs no code from the bundle, opens no socket and starts no process.
//! It reads only `manifest.json` and the promised `files/sha256/<digest>`
//! paths, each opened relative to the bundle root's directory descriptor one
//! component at a time with `O_NOFOLLOW`, so a symlink, a `..` or an absolute
//! path cannot make it read anything outside the root.
//!
//! It returns three separate results:
//!
//! - **Integrity**: are the included files what the manifest says? A promised
//!   file that is absent, a wrong digest, an undeclared gap, a manifest section
//!   that contradicts its record, or a re-evaluation that disagrees with the
//!   record is an integrity failure (INV-04).
//! - **Provenance**: is the producer authenticated under the recipient's own
//!   trust policy? `scourge.bundle-manifest.v1` carries no signature, and a key
//!   or manifest supplied only by the bundle cannot authenticate it, so
//!   provenance is always `unestablished` in v1. Integrity of an unsigned
//!   bundle shows only that it is self-consistent: a copy with a replaced file
//!   and a matching edited digest passes integrity and is still unestablished.
//! - **Inspectability**, per record and obligation (plan §5.4): can this
//!   recipient re-check it? That needs the original bytes, and for the
//!   obligations the oracle decides, a locally installed oracle of the
//!   recorded ID, version and digest. A declared omission or an unavailable
//!   oracle leaves the obligation `uncheckable` without being an integrity
//!   failure (F-45). A redacted derivative, a stored verdict or code shipped in
//!   the bundle never satisfies an obligation, with one declared exception: a
//!   v2 flow or identity-probe file `redacted_in_place` (below).
//!
//! **Across a redaction step** (v2) the record cites the original O by ID and
//! digest D_o; the manifest promises the derivative R with digest D_r and
//! states `derived_from: O` and how often each tagged placeholder occurs in R.
//! The check vouches that R hashes to D_r, that R holds exactly the declared
//! placeholders, that the record cites exactly O, that O is neither also
//! shipped nor declared omitted, and that the recorded oracle re-evaluated
//! over R, read where the record reads O, agrees with the record. It cannot
//! vouch that R came from bytes hashing to D_o: that needs the secret. That
//! link is the producer's statement, as unauthenticated as every other
//! statement of an unsigned bundle (provenance).
//!
//! The status of each finding is reported as the bundle states it at its named
//! snapshot. It is history: the check does not recompute it from live state.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read as _,
    os::fd::OwnedFd,
    path::Path,
};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags},
    io::Errno,
};
use serde::Serialize;

use super::{
    FILES_DIR, IN_PLACE_CHANNELS, MANIFEST_PATH, PLACEHOLDER_PREFIX, VIEWS_DIR, custody_section,
    experiment_section, occurrences, oracle_section, placeholder, record_citations, record_effects,
    record_policy, target_section, versions_section,
};
use crate::{
    bundle::manifest::{
        Audience, BundleManifest, Channel, FindingSections, Form, Obligation, OmissionReason,
        Schema, Snapshot, StatusAtSnapshot,
    },
    canonical::{self, JsonError, Sha256Digest},
    ids::{ArtifactId, LeadId, VerificationId},
    verification::{
        record::{OfflineArtifact, RecordError, reevaluate_offline},
        registry,
    },
    wire::{self, Artifact, ErrorCode, VerificationV1, VersionedDigest},
};

/// Schema of the check report the CLI returns under `bundle_check`.
pub const CHECK_SCHEMA: &str = "scourge.bundle-check.v1";
/// The largest manifest a recipient reads. A larger one is refused unread.
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
/// The largest promised file a recipient hashes. A larger one fails integrity.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The obligations the oracle decides. Re-checking them needs every original
/// the record cites and a locally installed oracle of the recorded version.
pub const EVALUATED_OBLIGATIONS: [Obligation; 5] = [
    Obligation::Capability,
    Obligation::Observation,
    Obligation::Causality,
    Obligation::Oracle,
    Obligation::Reproduction,
];

const ALL_OBLIGATIONS: [Obligation; 11] = [
    Obligation::Claim,
    Obligation::Target,
    Obligation::Capability,
    Obligation::Policy,
    Obligation::Setup,
    Obligation::Observation,
    Obligation::Causality,
    Obligation::Oracle,
    Obligation::Reproduction,
    Obligation::Freshness,
    Obligation::Disclosure,
];

/// The manifest is not a readable `scourge.bundle-manifest.v1` document. Every
/// variant is a usage error: the input is not a bundle this check can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("the manifest is larger than {MAX_MANIFEST_BYTES} bytes")]
    TooLarge,
    #[error("the manifest is not canonical scourge.bundle-manifest.v1 JSON: {0}")]
    Malformed(JsonError),
    #[error("a manifest file path is not files/sha256/<lowercase hex digest>")]
    UnsafePath,
    #[error("a file's form and its derivation disagree")]
    Derivation,
    #[error("the manifest's fields do not match its schema version")]
    Version,
    #[error("a manifest view path is not report/<safe file name>, or is listed twice")]
    UnsafeView,
}

/// The bundle could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("the bundle path is not a readable directory")]
    Root,
    #[error("the bundle has no readable regular manifest.json")]
    ManifestUnreadable,
    #[error(transparent)]
    Manifest(#[from] ManifestError),
}

impl CheckError {
    pub fn code(&self) -> ErrorCode {
        ErrorCode::UsageError
    }
}

/// Parse and validate manifest bytes without touching the filesystem. This is
/// the fuzzed reader: any input is a manifest or a typed [`ManifestError`].
pub fn read_manifest(bytes: &[u8]) -> Result<BundleManifest, ManifestError> {
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_MANIFEST_BYTES) {
        return Err(ManifestError::TooLarge);
    }
    let manifest: BundleManifest =
        canonical::from_canonical_slice(bytes).map_err(ManifestError::Malformed)?;
    let v2 = manifest.schema == Schema::BundleManifestV2;
    for file in &manifest.files {
        path_digest(&file.path).ok_or(ManifestError::UnsafePath)?;
        if (file.form == Form::Original) != file.derived_from.is_none() {
            return Err(ManifestError::Derivation);
        }
        let counted = file
            .derived_from
            .as_ref()
            .is_some_and(|derivation| derivation.substitutions.is_some());
        if (file.form == Form::RedactedInPlace) != counted {
            return Err(ManifestError::Derivation);
        }
        if file.form == Form::RedactedInPlace && !v2 {
            return Err(ManifestError::Version);
        }
    }
    // v2 adds the substitution set, the views and each finding's caveat; a v1
    // manifest carries none of them.
    let added = [
        manifest.redaction.substitutions.is_some(),
        manifest.views.is_some(),
    ]
    .into_iter()
    .chain(
        manifest
            .findings
            .iter()
            .map(|finding| finding.status.caveat.is_some()),
    );
    if !added.into_iter().all(|present| present == v2) {
        return Err(ManifestError::Version);
    }
    if let Some(substitutions) = &manifest.redaction.substitutions {
        let mut tags = BTreeSet::new();
        for substitution in substitutions {
            if !tag_is_valid(&substitution.tag)
                || substitution.placeholder != placeholder(&substitution.tag)
                || !tags.insert(substitution.tag.as_str())
            {
                return Err(ManifestError::Version);
            }
        }
    }
    let mut views = BTreeSet::new();
    for view in manifest.views.iter().flatten() {
        let safe = view
            .path
            .strip_prefix(VIEWS_DIR)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(view_name_is_safe);
        if !safe || !views.insert(view.path.as_str()) {
            return Err(ManifestError::UnsafeView);
        }
    }
    Ok(manifest)
}

/// A substitution tag: `c` and a decimal number, as the exporter assigns.
fn tag_is_valid(tag: &str) -> bool {
    tag.strip_prefix('c').is_some_and(|number| {
        !number.is_empty() && number.len() <= 6 && number.bytes().all(|b| b.is_ascii_digit())
    })
}

/// A report view's file name: one plain component of at most 128 bytes from
/// `[A-Za-z0-9._-]` that does not start with a dot.
pub fn view_name_is_safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// The digest a promised path names, when the path is exactly
/// `files/sha256/<64 lowercase hex>`. Anything else (absolute, `..`, `.`,
/// extra components, other spellings) is refused.
fn path_digest(path: &str) -> Option<Sha256Digest> {
    let hex = path.strip_prefix(FILES_DIR)?.strip_prefix('/')?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    hex.parse().ok()
}

/// Oracle versions this recipient's verifier can evaluate. Recipient-owned:
/// nothing in the bundle adds to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalOracles(Vec<VersionedDigest>);

impl LocalOracles {
    /// The oracles compiled into this build.
    pub fn installed() -> Self {
        Self(vec![VersionedDigest {
            id: registry::ORACLE_ID
                .to_owned()
                .try_into()
                .expect("oracle id"),
            version: registry::ORACLE_VERSION
                .to_owned()
                .try_into()
                .expect("oracle version"),
            digest: registry::oracle_digest(),
        }])
    }

    /// No oracle at all, as on a recipient without the recorded version.
    pub fn none() -> Self {
        Self(Vec::new())
    }

    pub fn evaluates(&self, oracle: &VersionedDigest) -> bool {
        self.0.contains(oracle)
    }
}

// -- The report ---------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CheckReport {
    pub schema: &'static str,
    /// SHA-256 of the exact manifest bytes checked.
    pub manifest_digest: Sha256Digest,
    /// The snapshot the bundle names; every status below is stated at it.
    pub snapshot: Snapshot,
    pub audience: Audience,
    pub integrity: Integrity,
    pub provenance: Provenance,
    pub findings: Vec<FindingCheck>,
    /// The report views under `report/` the manifest lists and whose bytes
    /// match. A file there that is not listed is not vouched for; a v1 bundle
    /// lists none.
    pub views: Vec<String>,
}

impl CheckReport {
    pub fn integrity_passed(&self) -> bool {
        self.integrity.status == IntegrityStatus::Passed
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    Passed,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Integrity {
    pub status: IntegrityStatus,
    pub failures: Vec<IntegrityFailure>,
}

/// One integrity failure. `subject` is a validated promised path, artifact ID
/// or record ID; it never carries file content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IntegrityFailure {
    pub kind: FailureKind,
    pub subject: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// A promised file is absent.
    MissingFile,
    /// A promised path is a symlink, a directory or another non-regular file,
    /// or one of its parent components is.
    UnsafeFile,
    /// A promised file is larger than [`MAX_FILE_BYTES`].
    FileTooLarge,
    /// A promised file exists and could not be read.
    UnreadableFile,
    /// The file's length differs from `size_bytes`.
    SizeMismatch,
    /// The file's SHA-256 differs from `digest`.
    DigestMismatch,
    /// `path`, `digest` and `artifact.digest` do not name the same bytes.
    EntryMismatch,
    /// One artifact ID is promised with two different digests.
    DuplicateArtifact,
    /// An artifact is both promised as an original and declared omitted.
    OmittedAndShipped,
    /// An omission lists obligations other than its channel affects.
    OmissionObligations,
    /// A redacted file's original is not declared omitted.
    UndeclaredRedaction,
    /// A record file is not a canonical `scourge.verification.v1` record.
    RecordInvalid,
    /// A record names another lead or engagement than its finding.
    RecordMismatch,
    /// Two record files carry one record ID.
    DuplicateRecord,
    /// A manifest section disagrees with the record it was derived from.
    SectionMismatch,
    /// A cited artifact is neither promised nor declared omitted.
    UndeclaredOmission,
    /// A finding lists a record that is neither promised nor declared omitted.
    RecordMissing,
    /// A file redacted in place does not hold exactly the placeholders its
    /// derivation counts, names an undeclared tag, or stands for an original
    /// that is also shipped or declared omitted.
    RedactionMismatch,
    /// A file redacted in place is cited by a channel other than `flow` or
    /// `identity_probe`.
    RedactionOutOfChannel,
    /// Re-evaluating the retained originals disagrees with the record.
    ReevaluationDisagrees,
    /// Re-evaluation refused the originals (malformed or inconsistent).
    ReevaluationFailed,
    /// A run published as linked records has a part missing, repeated or out
    /// of order among its finding's records, or its parts disagree. The run
    /// is never read as a shorter run.
    LinkedRunBroken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceStatus {
    Established,
    Unestablished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceReason {
    /// The manifest carries no signature; v1 defines no signing scheme.
    Unsigned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Provenance {
    pub status: ProvenanceStatus,
    pub reason: ProvenanceReason,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FindingCheck {
    pub lead_id: LeadId,
    /// The status as the bundle states it at the named snapshot. Not
    /// recomputed: a historical receipt authorizes nothing.
    pub stated_at_snapshot: StatusAtSnapshot,
    /// The bounded claim as the bundle states it: property, template, what
    /// each record observed and what was not tested.
    pub claim: super::manifest::ClaimSection,
    pub records: Vec<RecordCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecordCheck {
    pub record_id: VerificationId,
    /// The recorded oracle, when the record itself is available.
    pub oracle: Option<VersionedDigest>,
    /// The operator registry digest the record pins, when it was verified
    /// through operator-declared entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_registry_digest: Option<Sha256Digest>,
    pub reevaluation: Reevaluation,
    /// The re-evaluation read at least one file redacted in place where the
    /// record reads its original.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub over_redacted_originals: bool,
    /// The custody tier as acquired, as the bundle states it. Export never
    /// changes it.
    pub custody: Option<CustodyLabel>,
    /// The record's effects and cleanup, as the bundle states them.
    pub effects: Option<EffectsLabel>,
    /// Every artifact the record cites, and whether this bundle ships it or
    /// declares it omitted.
    pub evidence: Vec<EvidenceLink>,
    pub obligations: Vec<ObligationCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CustodyLabel {
    pub custody: crate::wire::Custody,
    pub qualifies_for_audience: bool,
    pub target_isolation: crate::wire::TargetIsolation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectsLabel {
    pub effects: crate::wire::Effect,
    pub cleanup: crate::wire::Cleanup,
}

/// One cited artifact and where this recipient finds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EvidenceLink {
    pub channel: Channel,
    pub artifact_id: String,
    pub digest: Sha256Digest,
    pub availability: Availability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Availability {
    /// Shipped as the original; the file is `files/sha256/<digest>`.
    Shipped,
    /// v2: shipped redacted in place; the file named by the derivative's
    /// digest stands for this original and was re-evaluated over.
    RedactedInPlace,
    /// Declared omitted by the producer.
    Omitted { cause: OmissionReason },
    /// Shipped but damaged, or cited without being declared.
    IntegrityFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reevaluation {
    /// The local oracle re-evaluated the originals and agreed with the record.
    Agreed,
    /// It disagreed: an integrity failure.
    Disagreed,
    /// It did not run; the obligations it decides say why.
    NotRun,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObligationCheck {
    pub obligation: Obligation,
    pub inspectability: Inspectability,
    /// Empty exactly when `checkable`.
    pub reasons: Vec<Uncheckable>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Inspectability {
    Checkable,
    Uncheckable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Uncheckable {
    /// The channel's originals are declared omitted (excluded or redacted).
    Omitted {
        channel: Channel,
        cause: OmissionReason,
    },
    /// The channel's originals failed integrity, so nothing can be re-checked
    /// from them.
    IntegrityFailure { channel: Channel },
    /// This recipient has no oracle of the recorded ID, version and digest.
    OracleUnavailable,
    /// The originals were re-evaluated and disagree with the record.
    ReevaluationDisagrees,
}

// -- Reading the bundle --------------------------------------------------------

/// The bundle root, held open as a directory descriptor. Every read is
/// relative to it and refuses symlinks at every component.
struct BundleRoot {
    dir: OwnedFd,
}

#[derive(Debug)]
enum ReadFailure {
    Missing,
    Unsafe,
    TooLarge,
    Unreadable,
}

impl BundleRoot {
    fn open(path: &Path) -> Result<Self, CheckError> {
        let dir = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| CheckError::Root)?;
        Ok(Self { dir })
    }

    /// Read a regular file at `components` beneath the root, at most `limit`
    /// bytes. Every directory component is opened with `O_NOFOLLOW`, and the
    /// last one must be a regular file before it is opened, so a FIFO, device
    /// or symlink is never opened.
    fn read(&self, components: &[&str], limit: u64) -> Result<Vec<u8>, ReadFailure> {
        let (name, parents) = components.split_last().ok_or(ReadFailure::Unsafe)?;
        let mut owned: Option<OwnedFd> = None;
        for parent in parents {
            let base = owned.as_ref().unwrap_or(&self.dir);
            let next = rustix::fs::openat(
                base,
                *parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(classify)?;
            owned = Some(next);
        }
        let base = owned.as_ref().unwrap_or(&self.dir);
        let before =
            rustix::fs::statat(base, *name, AtFlags::SYMLINK_NOFOLLOW).map_err(classify)?;
        if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
            return Err(ReadFailure::Unsafe);
        }
        let size = u64::try_from(before.st_size).map_err(|_| ReadFailure::Unreadable)?;
        if size > limit {
            return Err(ReadFailure::TooLarge);
        }
        let fd = rustix::fs::openat(
            base,
            *name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(classify)?;
        // The path cannot have been swapped for something else in between.
        let opened = rustix::fs::fstat(&fd).map_err(|_| ReadFailure::Unreadable)?;
        if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
            || opened.st_dev != before.st_dev
            || opened.st_ino != before.st_ino
        {
            return Err(ReadFailure::Unsafe);
        }
        let mut bytes = Vec::new();
        File::from(fd)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| ReadFailure::Unreadable)?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > limit) {
            return Err(ReadFailure::TooLarge);
        }
        Ok(bytes)
    }
}

fn classify(errno: Errno) -> ReadFailure {
    match errno {
        Errno::NOENT => ReadFailure::Missing,
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK => ReadFailure::Unsafe,
        _ => ReadFailure::Unreadable,
    }
}

// -- The check -----------------------------------------------------------------

/// Check the bundle at `root` with this recipient's oracles. Runs nothing from
/// the bundle and contacts nothing.
pub fn check(root: &Path, oracles: &LocalOracles) -> Result<CheckReport, CheckError> {
    let root = BundleRoot::open(root)?;
    let manifest_bytes = root
        .read(&[MANIFEST_PATH], MAX_MANIFEST_BYTES)
        .map_err(|failure| match failure {
            ReadFailure::TooLarge => CheckError::Manifest(ManifestError::TooLarge),
            _ => CheckError::ManifestUnreadable,
        })?;
    let manifest = read_manifest(&manifest_bytes)?;
    Ok(Checker::new(&manifest, oracles).run(&root, Sha256Digest::of(&manifest_bytes)))
}

struct Checker<'a> {
    manifest: &'a BundleManifest,
    oracles: &'a LocalOracles,
    failures: BTreeSet<(FailureKind, String)>,
    /// Originals whose bytes matched their entry, by artifact ID.
    originals: BTreeMap<ArtifactId, (Artifact, Vec<u8>)>,
    /// Files redacted in place that matched their entry and their declared
    /// placeholders, by the original's ID: the original, the derivative's
    /// digest and its bytes.
    redacted: BTreeMap<ArtifactId, (Artifact, Sha256Digest, Vec<u8>)>,
    /// Report views whose bytes matched.
    views: Vec<String>,
    /// Artifacts promised as files that failed integrity, by ID.
    damaged: BTreeSet<ArtifactId>,
    /// Channels of promised files that failed integrity.
    damaged_channels: BTreeSet<Channel>,
    /// Declared omissions: artifact ID to every (channel, reason) declared.
    omitted: BTreeMap<ArtifactId, Vec<(Artifact, Channel, OmissionReason)>>,
}

impl<'a> Checker<'a> {
    fn new(manifest: &'a BundleManifest, oracles: &'a LocalOracles) -> Self {
        Self {
            manifest,
            oracles,
            failures: BTreeSet::new(),
            originals: BTreeMap::new(),
            redacted: BTreeMap::new(),
            views: Vec::new(),
            damaged: BTreeSet::new(),
            damaged_channels: BTreeSet::new(),
            omitted: BTreeMap::new(),
        }
    }

    fn fail(&mut self, kind: FailureKind, subject: impl Into<String>) {
        self.failures.insert((kind, subject.into()));
    }

    fn run(mut self, root: &BundleRoot, manifest_digest: Sha256Digest) -> CheckReport {
        self.check_files(root);
        self.check_views(root);
        self.check_omissions();
        let records = self.records();
        let findings = self
            .manifest
            .findings
            .iter()
            .map(|finding| self.check_finding(finding, &records))
            .collect();
        let failures: Vec<_> = self
            .failures
            .into_iter()
            .map(|(kind, subject)| IntegrityFailure { kind, subject })
            .collect();
        CheckReport {
            schema: CHECK_SCHEMA,
            manifest_digest,
            snapshot: self.manifest.snapshot.clone(),
            audience: self.manifest.audience,
            integrity: Integrity {
                status: if failures.is_empty() {
                    IntegrityStatus::Passed
                } else {
                    IntegrityStatus::Failed
                },
                failures,
            },
            // v1 has no signing scheme and the recipient trusts nothing the
            // bundle supplies about its own origin.
            provenance: Provenance {
                status: ProvenanceStatus::Unestablished,
                reason: ProvenanceReason::Unsigned,
            },
            findings,
            views: self.views,
        }
    }

    /// Hash every listed report view.
    fn check_views(&mut self, root: &BundleRoot) {
        let manifest = self.manifest;
        for view in manifest.views.iter().flatten() {
            let name = &view.path[VIEWS_DIR.len() + 1..];
            let kind = match root.read(&[VIEWS_DIR, name], view.size_bytes.min(MAX_FILE_BYTES)) {
                Ok(bytes) if bytes.len() as u64 != view.size_bytes => {
                    Some(FailureKind::SizeMismatch)
                }
                Ok(bytes) if Sha256Digest::of(&bytes) != view.digest => {
                    Some(FailureKind::DigestMismatch)
                }
                Ok(_) => None,
                Err(ReadFailure::Missing) => Some(FailureKind::MissingFile),
                Err(ReadFailure::Unsafe) => Some(FailureKind::UnsafeFile),
                Err(ReadFailure::TooLarge) if view.size_bytes > MAX_FILE_BYTES => {
                    Some(FailureKind::FileTooLarge)
                }
                Err(ReadFailure::TooLarge) => Some(FailureKind::SizeMismatch),
                Err(ReadFailure::Unreadable) => Some(FailureKind::UnreadableFile),
            };
            match kind {
                Some(kind) => self.fail(kind, view.path.clone()),
                None => self.views.push(view.path.clone()),
            }
        }
    }

    /// A file redacted in place: cited only where the oracle reads a
    /// retained response, and holding exactly the declared placeholders.
    fn check_in_place(&mut self, entry: &super::manifest::FileEntry, bytes: &[u8]) -> bool {
        let Some(derivation) = &entry.derived_from else {
            return false;
        };
        if entry.channels.is_empty()
            || !entry
                .channels
                .iter()
                .all(|channel| IN_PLACE_CHANNELS.contains(channel))
        {
            self.fail(FailureKind::RedactionOutOfChannel, entry.path.clone());
            return false;
        }
        let declared: BTreeSet<&str> = self
            .manifest
            .redaction
            .substitutions
            .iter()
            .flatten()
            .map(|substitution| substitution.tag.as_str())
            .collect();
        let counted = derivation.substitutions.as_deref().unwrap_or_default();
        let mut seen = BTreeSet::new();
        let counts_agree = !counted.is_empty()
            && counted.iter().all(|replaced| {
                declared.contains(replaced.tag.as_str())
                    && seen.insert(replaced.tag.as_str())
                    && replaced.count > 0
                    && occurrences(bytes, placeholder(&replaced.tag).as_bytes()) as u64
                        == replaced.count
            })
            // Every placeholder-shaped byte string is one of those counted.
            && occurrences(bytes, PLACEHOLDER_PREFIX.as_bytes()) as u64
                == counted.iter().map(|replaced| replaced.count).sum::<u64>();
        let original = &derivation.original;
        let stands_alone = !self.redacted.contains_key(&original.artifact_id)
            && !self.manifest.files.iter().any(|file| {
                file.form == Form::Original && file.artifact.artifact_id == original.artifact_id
            })
            && !self.manifest.omissions.iter().any(|omission| {
                omission
                    .artifacts
                    .iter()
                    .any(|artifact| artifact.artifact_id == original.artifact_id)
            });
        if !counts_agree || !stands_alone {
            self.fail(FailureKind::RedactionMismatch, entry.path.clone());
            return false;
        }
        true
    }

    /// Hash every promised file. Read once per distinct path.
    fn check_files(&mut self, root: &BundleRoot) {
        let manifest = self.manifest;
        let mut read: BTreeMap<&str, Result<Vec<u8>, FailureKind>> = BTreeMap::new();
        for entry in &manifest.files {
            let named = path_digest(&entry.path).expect("validated by read_manifest");
            if named != entry.digest || entry.artifact.digest != entry.digest {
                self.fail(FailureKind::EntryMismatch, entry.path.clone());
                self.mark_damaged(&entry.artifact, &entry.channels);
                continue;
            }
            let result = read.entry(entry.path.as_str()).or_insert_with(|| {
                let hex = &entry.path[FILES_DIR.len() + 1..];
                let limit = entry.size_bytes.min(MAX_FILE_BYTES);
                match root.read(&["files", "sha256", hex], limit) {
                    Ok(bytes) => Ok(bytes),
                    Err(ReadFailure::Missing) => Err(FailureKind::MissingFile),
                    Err(ReadFailure::Unsafe) => Err(FailureKind::UnsafeFile),
                    Err(ReadFailure::TooLarge) if entry.size_bytes > MAX_FILE_BYTES => {
                        Err(FailureKind::FileTooLarge)
                    }
                    // Longer than its stated size.
                    Err(ReadFailure::TooLarge) => Err(FailureKind::SizeMismatch),
                    Err(ReadFailure::Unreadable) => Err(FailureKind::UnreadableFile),
                }
            });
            let bytes = match result {
                Ok(bytes) if bytes.len() as u64 != entry.size_bytes => {
                    Err(FailureKind::SizeMismatch)
                }
                Ok(bytes) if Sha256Digest::of(bytes) != entry.digest => {
                    Err(FailureKind::DigestMismatch)
                }
                Ok(bytes) => Ok(bytes.clone()),
                Err(kind) => Err(*kind),
            };
            match bytes {
                Err(kind) => {
                    self.fail(kind, entry.path.clone());
                    self.mark_damaged(&entry.artifact, &entry.channels);
                    if let (Form::RedactedInPlace, Some(derivation)) =
                        (entry.form, &entry.derived_from)
                    {
                        self.damaged.insert(derivation.original.artifact_id.clone());
                    }
                }
                Ok(bytes) if entry.form == Form::RedactedInPlace => {
                    let original = entry
                        .derived_from
                        .as_ref()
                        .map(|derivation| derivation.original.clone());
                    if let Some(original) = original {
                        if self.check_in_place(entry, &bytes) {
                            self.redacted.insert(
                                original.artifact_id.clone(),
                                (original, entry.digest.clone(), bytes),
                            );
                        } else {
                            self.mark_damaged(&entry.artifact, &entry.channels);
                            self.damaged.insert(original.artifact_id);
                        }
                    }
                }
                Ok(bytes) => {
                    if entry.form == Form::Original {
                        let id = entry.artifact.artifact_id.clone();
                        match self.originals.get(&id) {
                            Some((known, _)) if *known != entry.artifact => {
                                self.fail(FailureKind::DuplicateArtifact, id.as_str());
                            }
                            _ => {
                                self.originals.insert(id, (entry.artifact.clone(), bytes));
                            }
                        }
                    }
                }
            }
        }
    }

    fn mark_damaged(&mut self, artifact: &Artifact, channels: &[Channel]) {
        self.damaged.insert(artifact.artifact_id.clone());
        self.damaged_channels.extend(channels.iter().copied());
    }

    fn check_omissions(&mut self) {
        let manifest = self.manifest;
        for omission in &manifest.omissions {
            if omission.obligations != omission.channel.obligations() {
                self.fail(
                    FailureKind::OmissionObligations,
                    channel_name(omission.channel),
                );
            }
            for artifact in &omission.artifacts {
                self.omitted
                    .entry(artifact.artifact_id.clone())
                    .or_default()
                    .push((artifact.clone(), omission.channel, omission.reason));
                let shipped = manifest.files.iter().any(|file| {
                    file.form == Form::Original && file.artifact.artifact_id == artifact.artifact_id
                });
                if shipped {
                    self.fail(
                        FailureKind::OmittedAndShipped,
                        artifact.artifact_id.as_str(),
                    );
                }
            }
        }
        for file in manifest
            .files
            .iter()
            .filter(|file| file.form == Form::Redacted)
        {
            if let Some(derivation) = &file.derived_from {
                let declared = self
                    .omitted
                    .get(&derivation.original.artifact_id)
                    .is_some_and(|declared| {
                        declared.iter().any(|(artifact, _, reason)| {
                            *artifact == derivation.original && *reason == OmissionReason::Redacted
                        })
                    });
                if !declared {
                    self.fail(FailureKind::UndeclaredRedaction, file.path.clone());
                }
            }
        }
    }

    /// Every shipped original that claims to be a verification record.
    fn records(&mut self) -> BTreeMap<VerificationId, (Artifact, VerificationV1)> {
        let mut records = BTreeMap::new();
        let candidates: Vec<_> = self
            .manifest
            .files
            .iter()
            .filter(|file| {
                file.form == Form::Original && file.channels.contains(&Channel::VerificationRecord)
            })
            .filter_map(|file| self.originals.get(&file.artifact.artifact_id).cloned())
            .collect();
        let mut seen = BTreeSet::new();
        for (artifact, bytes) in candidates {
            if !seen.insert(artifact.artifact_id.clone()) {
                continue;
            }
            let parsed = wire::from_slice::<VerificationV1>(&bytes)
                .ok()
                .filter(|record| wire::to_vec(record).is_ok_and(|encoded| encoded == bytes));
            let Some(record) = parsed else {
                self.fail(FailureKind::RecordInvalid, artifact.artifact_id.as_str());
                self.damaged.insert(artifact.artifact_id.clone());
                self.damaged_channels.insert(Channel::VerificationRecord);
                continue;
            };
            if records.contains_key(&record.record_id) {
                self.fail(FailureKind::DuplicateRecord, record.record_id.as_str());
                continue;
            }
            records.insert(record.record_id.clone(), (artifact, record));
        }
        records
    }

    fn check_finding(
        &mut self,
        finding: &FindingSections,
        records: &BTreeMap<VerificationId, (Artifact, VerificationV1)>,
    ) -> FindingCheck {
        let checked: Vec<RecordCheck> = finding
            .records
            .iter()
            .map(|record_id| match records.get(record_id) {
                Some((artifact, record)) => self.check_record(finding, artifact, record),
                None => self.unavailable_record(record_id),
            })
            .collect();
        let checked: Vec<RecordCheck> = checked
            .into_iter()
            .map(|mut record: RecordCheck| {
                record.custody = finding
                    .custody
                    .iter()
                    .find(|section| section.record_id == record.record_id)
                    .map(|section| CustodyLabel {
                        custody: section.custody,
                        qualifies_for_audience: section.qualifies_for_audience,
                        target_isolation: section.target_isolation,
                    });
                record.effects = finding
                    .challenges
                    .effects
                    .iter()
                    .find(|section| section.record_id == record.record_id)
                    .map(|section| EffectsLabel {
                        effects: section.effects,
                        cleanup: section.cleanup,
                    });
                record
            })
            .collect();
        self.check_linked_runs(finding, records);
        let records = checked;
        FindingCheck {
            lead_id: finding.lead_id.clone(),
            stated_at_snapshot: finding.status.clone(),
            claim: finding.claim.clone(),
            records,
        }
    }

    /// The finding's records, in the order it lists them, must form whole
    /// runs: each part of a linked run present once, in part order, on
    /// consecutive sequences and chained by digest (plan §5.1;
    /// record-round-limit.md). A run with a part missing, repeated or out of
    /// order is broken, never a shorter run.
    fn check_linked_runs(
        &mut self,
        finding: &FindingSections,
        records: &BTreeMap<VerificationId, (Artifact, VerificationV1)>,
    ) {
        let listed = finding
            .records
            .iter()
            .filter_map(|record_id| records.get(record_id).cloned())
            .collect::<Vec<_>>();
        // The subject is the first part listed: a record ID, never content.
        let Some((_, first_part)) = listed.iter().find(|(_, record)| record.part.is_some()) else {
            return;
        };
        if crate::verification::linked::runs(&listed).is_err() {
            self.fail(FailureKind::LinkedRunBroken, first_part.record_id.as_str());
        }
    }

    /// A record the finding lists that is not shipped as a valid original.
    fn unavailable_record(&mut self, record_id: &VerificationId) -> RecordCheck {
        let reason = if self.damaged_channels.contains(&Channel::VerificationRecord) {
            Uncheckable::IntegrityFailure {
                channel: Channel::VerificationRecord,
            }
        } else if let Some(cause) =
            self.omitted
                .values()
                .flatten()
                .find_map(|(_, channel, cause)| {
                    (*channel == Channel::VerificationRecord).then_some(*cause)
                })
        {
            Uncheckable::Omitted {
                channel: Channel::VerificationRecord,
                cause,
            }
        } else {
            self.fail(FailureKind::RecordMissing, record_id.as_str());
            Uncheckable::IntegrityFailure {
                channel: Channel::VerificationRecord,
            }
        };
        RecordCheck {
            record_id: record_id.clone(),
            oracle: None,
            operator_registry_digest: None,
            reevaluation: Reevaluation::NotRun,
            over_redacted_originals: false,
            custody: None,
            effects: None,
            evidence: Vec::new(),
            obligations: ALL_OBLIGATIONS
                .iter()
                .map(|obligation| uncheckable(*obligation, vec![reason]))
                .collect(),
        }
    }

    fn check_record(
        &mut self,
        finding: &FindingSections,
        artifact: &Artifact,
        record: &VerificationV1,
    ) -> RecordCheck {
        let id = record.record_id.as_str().to_owned();
        if record.lead_id != finding.lead_id
            || record.engagement != self.manifest.snapshot.chain.engagement
        {
            self.fail(FailureKind::RecordMismatch, id.clone());
        }
        let experiment = self.check_sections(finding, record);

        // Every artifact the record cites, by the channel that cites it.
        let mut citations: Vec<(Artifact, Channel)> = match record_citations(record) {
            Ok(citations) => citations,
            Err(_) => {
                self.fail(FailureKind::RecordInvalid, id.clone());
                Vec::new()
            }
        };
        if let Some(experiment) = &experiment {
            citations.push((experiment.clone(), Channel::Experiment));
        }
        let mut unavailable: BTreeSet<Uncheckable> = BTreeSet::new();
        let mut evidence = Vec::new();
        for (cited, channel) in &citations {
            let reason = self.availability(cited, *channel);
            let in_place = reason.is_none() && self.redacted.contains_key(&cited.artifact_id);
            evidence.push(EvidenceLink {
                channel: *channel,
                artifact_id: cited.artifact_id.as_str().to_owned(),
                digest: cited.digest.clone(),
                availability: match reason {
                    None if in_place => Availability::RedactedInPlace,
                    None => Availability::Shipped,
                    Some(Uncheckable::Omitted { cause, .. }) => Availability::Omitted { cause },
                    Some(_) => Availability::IntegrityFailure,
                },
            });
            if let Some(reason) = reason {
                unavailable.insert(reason);
            }
        }

        let outcome = self.reevaluate(artifact, record, experiment.as_ref(), &unavailable);
        let mut evaluator_reasons = unavailable.clone();
        let reevaluation = match outcome {
            Outcome::Agreed => Reevaluation::Agreed,
            Outcome::Disagreed => {
                evaluator_reasons.insert(Uncheckable::ReevaluationDisagrees);
                Reevaluation::Disagreed
            }
            // The unavailable inputs already name their channels.
            Outcome::InputsUnavailable => Reevaluation::NotRun,
            Outcome::OracleUnavailable => {
                evaluator_reasons.insert(Uncheckable::OracleUnavailable);
                Reevaluation::NotRun
            }
            Outcome::Failed => {
                evaluator_reasons.insert(Uncheckable::IntegrityFailure {
                    channel: Channel::VerificationRecord,
                });
                Reevaluation::NotRun
            }
        };

        let obligations = ALL_OBLIGATIONS
            .iter()
            .map(|obligation| {
                let mut reasons: BTreeSet<Uncheckable> = unavailable
                    .iter()
                    .filter(|reason| affects(reason, *obligation))
                    .copied()
                    .collect();
                if EVALUATED_OBLIGATIONS.contains(obligation) {
                    reasons.extend(evaluator_reasons.iter().copied());
                }
                uncheckable(*obligation, reasons.into_iter().collect())
            })
            .collect();
        RecordCheck {
            record_id: record.record_id.clone(),
            oracle: Some(record.oracle.clone()),
            operator_registry_digest: record.operator_registry_digest.clone(),
            over_redacted_originals: reevaluation == Reevaluation::Agreed
                && evidence
                    .iter()
                    .any(|link| link.availability == Availability::RedactedInPlace),
            reevaluation,
            custody: None,
            effects: None,
            evidence,
            obligations,
        }
    }

    /// Compare each per-record manifest section with the one derived from the
    /// record. Returns the experiment artifact the manifest names for it.
    fn check_sections(
        &mut self,
        finding: &FindingSections,
        record: &VerificationV1,
    ) -> Option<Artifact> {
        let id = &record.record_id;
        let internal = self.manifest.audience == Audience::Internal;
        let experiment = one(&finding.experiment, |section| &section.record_id == id)
            .map(|section| section.experiment.clone())
            .filter(|experiment| experiment.digest == record.experiment_digest);
        let agrees = experiment.as_ref().is_some_and(|experiment| {
            one(&finding.experiment, |section| &section.record_id == id)
                == Some(&experiment_section(record, experiment))
        }) && one(&finding.versions, |section| &section.record_id == id)
            == Some(&versions_section(record))
            && one(&finding.target, |section| &section.record_id == id)
                == Some(&target_section(record))
            && one(&finding.custody, |section| &section.record_id == id)
                == Some(&custody_section(record, internal))
            && one(&finding.oracle, |section| &section.record_id == id)
                == Some(&oracle_section(record))
            && one(&finding.challenges.effects, |section| {
                &section.record_id == id
            }) == Some(&record_effects(record))
            && one(&finding.principals.policy_rules, |section| {
                &section.record_id == id
            }) == Some(&record_policy(record));
        if !agrees {
            self.fail(FailureKind::SectionMismatch, id.as_str());
        }
        experiment
    }

    /// `None` when the cited original is shipped intact; otherwise why not.
    fn availability(&mut self, cited: &Artifact, channel: Channel) -> Option<Uncheckable> {
        if let Some((artifact, _)) = self.originals.get(&cited.artifact_id) {
            if artifact == cited {
                return None;
            }
            self.fail(FailureKind::UndeclaredOmission, cited.artifact_id.as_str());
            return Some(Uncheckable::IntegrityFailure { channel });
        }
        if let Some((original, _, _)) = self.redacted.get(&cited.artifact_id) {
            // The derivation must name exactly the original the record cites,
            // digest included, and only where a record reads a response.
            if original == cited && IN_PLACE_CHANNELS.contains(&channel) {
                return None;
            }
            self.fail(FailureKind::RedactionMismatch, cited.artifact_id.as_str());
            return Some(Uncheckable::IntegrityFailure { channel });
        }
        if self.damaged.contains(&cited.artifact_id) {
            return Some(Uncheckable::IntegrityFailure { channel });
        }
        let declared = self.omitted.get(&cited.artifact_id).and_then(|declared| {
            declared
                .iter()
                .find(|(artifact, _, _)| artifact == cited)
                .map(|(_, _, cause)| *cause)
        });
        match declared {
            Some(cause) => Some(Uncheckable::Omitted { channel, cause }),
            None => {
                self.fail(FailureKind::UndeclaredOmission, cited.artifact_id.as_str());
                Some(Uncheckable::IntegrityFailure { channel })
            }
        }
    }

    /// Re-evaluate the record from its shipped originals with a local oracle.
    /// A disagreement or a refusal is recorded as an integrity failure.
    fn reevaluate(
        &mut self,
        artifact: &Artifact,
        record: &VerificationV1,
        experiment: Option<&Artifact>,
        unavailable: &BTreeSet<Uncheckable>,
    ) -> Outcome {
        let id = record.record_id.as_str().to_owned();
        if !unavailable.is_empty() {
            return Outcome::InputsUnavailable;
        }
        // Checked before any original is evaluated: a recipient without the
        // recorded oracle version never runs a substitute.
        if !self.oracles.evaluates(&record.oracle) {
            return Outcome::OracleUnavailable;
        }
        // The section check already failed integrity when this is absent.
        let Some(experiment) = experiment else {
            return Outcome::Failed;
        };
        let Ok(inputs) = record.lineage_inputs(experiment) else {
            self.fail(FailureKind::RecordInvalid, id);
            return Outcome::Failed;
        };
        let mut artifacts = Vec::with_capacity(inputs.len() + 1);
        for input in &inputs {
            let (known, bytes, redacted) = match (
                self.originals.get(&input.artifact_id),
                self.redacted.get(&input.artifact_id),
            ) {
                (Some((known, bytes)), _) => (known, bytes, None),
                // Read where the record reads the original it stands for.
                (None, Some((known, digest, bytes))) => (known, bytes, Some(digest.clone())),
                (None, None) => return Outcome::InputsUnavailable,
            };
            artifacts.push(OfflineArtifact {
                artifact: known.clone(),
                bytes: bytes.clone(),
                inputs: Vec::new(),
                record_lineage: false,
                // A bundle declares no withdrawal (see `OfflineArtifact`).
                retracted: None,
                redacted,
            });
        }
        let Some((_, bytes)) = self.originals.get(&artifact.artifact_id) else {
            return Outcome::InputsUnavailable;
        };
        artifacts.push(OfflineArtifact {
            artifact: artifact.clone(),
            bytes: bytes.clone(),
            inputs,
            record_lineage: true,
            retracted: None,
            redacted: None,
        });
        match reevaluate_offline(artifacts, artifact) {
            Ok(_) => Outcome::Agreed,
            Err(RecordError::ReevaluationMismatch) => {
                self.fail(FailureKind::ReevaluationDisagrees, id);
                Outcome::Disagreed
            }
            // This build cannot evaluate the record, for example a retest
            // record under an oracle with no retest evaluation yet.
            Err(RecordError::OracleUnavailable) => Outcome::OracleUnavailable,
            Err(_) => {
                self.fail(FailureKind::ReevaluationFailed, id);
                Outcome::Failed
            }
        }
    }
}

enum Outcome {
    Agreed,
    Disagreed,
    InputsUnavailable,
    OracleUnavailable,
    Failed,
}

fn one<T>(items: &[T], matches: impl Fn(&T) -> bool) -> Option<&T> {
    let mut found = items.iter().filter(|item| matches(item));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn affects(reason: &Uncheckable, obligation: Obligation) -> bool {
    match reason {
        Uncheckable::Omitted { channel, .. } | Uncheckable::IntegrityFailure { channel } => {
            channel.obligations().contains(&obligation)
        }
        Uncheckable::OracleUnavailable | Uncheckable::ReevaluationDisagrees => {
            EVALUATED_OBLIGATIONS.contains(&obligation)
        }
    }
}

fn uncheckable(obligation: Obligation, reasons: Vec<Uncheckable>) -> ObligationCheck {
    ObligationCheck {
        obligation,
        inspectability: if reasons.is_empty() {
            Inspectability::Checkable
        } else {
            Inspectability::Uncheckable
        },
        reasons,
    }
}

fn channel_name(channel: Channel) -> String {
    serde_json::to_value(channel)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}
