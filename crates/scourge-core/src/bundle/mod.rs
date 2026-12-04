//! Reproduction bundle export (plan §10.1).
//!
//! A bundle is Scourge's own manifest over artifacts read by ID from the
//! evidence store at a named snapshot. It uses Investigation's shipped read
//! and record interface and never its export operation (§9.2).
//!
//! Layout, from the bundle root:
//!
//! ```text
//! manifest.json            scourge.bundle-manifest.v2, canonical JSON
//! files/sha256/<digest>    one file per distinct exported byte string
//! report/<name>            the report views of the same snapshot, listed
//!                          in the manifest with their digests
//! ```
//!
//! Every exported path is derived from a digest, so no path carries record
//! content. An original that holds a declared secret is never exported: the
//! evidence store records a redacted derivative with its own digest and
//! lineage (INV-23, INV-27), and that derivative ships. Each secret's every
//! spelling is replaced by its tagged placeholder `[REDACTED:<tag>]`.
//!
//! A flow or identity-probe original redacted this way ships `redacted in
//! place`: the record keeps citing the original, the manifest chains the
//! original's digest to the derivative's by the declared substitution set,
//! and a recipient re-evaluates the record over the derivative. The exporter
//! first re-evaluates every such record itself over exactly the bytes it
//! ships; when that does not agree, or a derivative is cited by any other
//! channel, the original is declared omitted (cause `redacted`) instead.
//!
//! Teapot keeps bodies base64-encoded, so a credential a body echoes occurs
//! only as base64 characters. Every base64 spelling (both alphabets, each of
//! the three byte alignments) is replaced too, but a placeholder there breaks
//! the encoding, so an original holding one is always declared omitted
//! (cause `redacted`), never shipped in place. [`Exported::spellings`] names
//! which spelling each redacted original held.

pub mod check;
pub mod manifest;
mod redact;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

use serde_json::Value;

pub use manifest::{BundleManifest, Channel, Obligation, OmissionReason};
pub use redact::{
    BASE64_STANDARD, BASE64_URL_SAFE, MIN_SECRET_BYTES, PLACEHOLDER, PLACEHOLDER_PREFIX, Redactor,
    Secret, Spelling, occurrences, placeholder,
};

use crate::{
    canonical::{self, JsonError, Sha256Digest},
    domain::{LeadEvent, LeadOrigin},
    evidence::{self, Evidence, EvidenceError, InvestigationIdentity, RecordKind, RecordRequest},
    ids::{ArtifactId, LeadId},
    template::FrozenExperiment,
    verification::{
        coherent_read::{CoherentRead, Freshness, SnapshotName},
        status::{self, Audience, Computed},
    },
    wire::{
        self, Artifact, Custody, ErrorCode, PolicySource, TargetIsolation, VerificationV1, Window,
    },
};

use manifest::{
    ChallengesSection, Checking, ClaimSection, CustodySection, Derivation, ExperimentSection,
    FileEntry, FindingSections, Form, InvestigationVersion, ObservedConsequence, Omission,
    OracleSection, PrincipalRole, PrincipalsSection, Producer, RecordEffects, RecordPolicy,
    RedactionPolicy, Replaced, RoundFlows, RoundResult, Snapshot, StatusAtSnapshot, Substitution,
    TargetSection, VersionsSection, ViewEntry,
};

/// Directory of the report views, relative to the bundle root.
pub const VIEWS_DIR: &str = "report";
/// File name of the manifest at the bundle root.
pub const MANIFEST_PATH: &str = "manifest.json";
/// Directory of content-addressed files, relative to the bundle root.
pub const FILES_DIR: &str = "files/sha256";
/// Lineage transformation recorded on each redacted derivative.
pub const REDACTION_TRANSFORMATION: &str = "scourge bundle redaction";
/// Lineage version recorded on each redacted derivative.
pub const REDACTION_VERSION: &str = "scourge.bundle-redaction.v2";
/// How each export reads evidence: by full artifact ID through `inv.selector.v1`.
pub const READ_INTERFACE: &str = "inv.selector.v1 evidence read by artifact ID";

const SHARED_LIMIT: &str = "shared custody: the agent and the verifier shared a Unix account; \
    the chain detects accidents and casual edits and does not stop a determined same-account \
    forger (plan §3.4, §9.3)";
const ISOLATED_LIMIT: &str = "isolated custody: the stores, instrument project and verifier \
    were outside the agent's boundary for this run (plan §3.4)";
const SHARED_PRINCIPALS_LIMIT: &str = "shared principals: the verifier used accounts the agent \
    also held, so account-level target state changed before the run, such as a sharing setting, \
    is not prevented (plan §3.4, F-40)";
const UNCONFINED_PRINCIPALS_LIMIT: &str = "separate principals unconfined: the verifier used its own \
    accounts, and the agent could have used their sessions or read their flows (plan §3.4)";
const CLEAN_INSTANCE_LIMIT: &str = "clean instance: the target was reset before the run by a route \
    outside the agent's boundary (plan §3.4)";
const SEPARATE_PRINCIPALS_LIMIT: &str = "separate principals: target state that reaches across \
    accounts, such as a tenant-wide sharing default, remains outside the boundary (plan §3.4)";
const INVALIDATED_BY: [&str; 4] = [
    "an admitted policy rule that allows the access the record observed",
    "a re-evaluation of the retained originals that disagrees with the record",
    "a promised original that is missing or does not match its digest",
    "a record that is not on the engagement's chain at the named checkpoint",
];
const INSTRUCTIONS: [&str; 7] = [
    "Run nothing from this bundle and contact nothing while checking it.",
    "For each entry in files, hash the bytes at path with SHA-256; the result must equal digest and the last path component.",
    "A file with form original is the exact evidence-store artifact it names; a redacted file is a derivative that never satisfies an obligation.",
    "A file with form redacted_in_place stands for derived_from.original: it holds exactly the placeholders derived_from.substitutions counts, and a record is re-evaluated over it. Its original's digest is the producer's statement; no recipient can recompute it without the secret.",
    "An obligation listed under omissions cannot be re-checked from this bundle; that is not an integrity failure.",
    "Re-evaluate a record only with a locally installed oracle of the recorded id, version and digest.",
    "Each entry in views is a report file under report/ with its digest; a file there that views does not list is not vouched for.",
];

/// Channels whose originals may ship redacted in place: the oracle reads
/// their retained response, never a credential.
const IN_PLACE_CHANNELS: [Channel; 2] = [Channel::Flow, Channel::IdentityProbe];

/// The stated limit of a record's target isolation (plan §3.4).
fn isolation_limit(isolation: TargetIsolation) -> &'static str {
    match isolation {
        TargetIsolation::SeparatePrincipals => SEPARATE_PRINCIPALS_LIMIT,
        TargetIsolation::CleanInstance => CLEAN_INSTANCE_LIMIT,
        TargetIsolation::SeparatePrincipalsUnconfined => UNCONFINED_PRINCIPALS_LIMIT,
        TargetIsolation::SharedPrincipals => SHARED_PRINCIPALS_LIMIT,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("the export selection is empty")]
    EmptySelection,
    #[error("the export selection names a lead twice")]
    DuplicateLead,
    #[error("the export selection mixes reads from different snapshots")]
    MixedSnapshot,
    #[error("a declared secret is shorter than {MIN_SECRET_BYTES} bytes or spells the placeholder")]
    InvalidSecret,
    #[error("a declared secret remained after redaction")]
    SecretRemains,
    #[error("an exported record does not match its snapshot reference")]
    RecordMismatch,
    #[error("a record cites an artifact outside the known evidence channels")]
    UnclassifiedArtifact,
    #[error("the bundle destination already exists or its parent is missing")]
    Destination,
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error("structured export data did not encode: {0}")]
    Json(#[from] JsonError),
    #[error("bundle I/O failed ({0})")]
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for ExportError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl ExportError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::EmptySelection
            | Self::DuplicateLead
            | Self::InvalidSecret
            | Self::Destination => ErrorCode::UsageError,
            Self::MixedSnapshot => ErrorCode::CapabilityUnavailable,
            Self::SecretRemains | Self::RecordMismatch | Self::UnclassifiedArtifact => {
                ErrorCode::IntegrityFailure
            }
            Self::Evidence(error) => error.code(),
            Self::Json(_) => ErrorCode::IntegrityFailure,
            Self::Io(_) => ErrorCode::DependencyUnavailable,
        }
    }
}

/// What to leave out and what must never appear.
#[derive(Clone, Debug, Default)]
pub struct ExportOptions {
    /// Values that appear in no exported byte, path or manifest field.
    pub secrets: Vec<Secret>,
    /// Channels left out entirely; each is declared with its obligations.
    pub omit: BTreeSet<Channel>,
    /// Report views of the same snapshot, written beside the manifest under
    /// `report/` by file name and listed in the manifest with their digests.
    /// They are checked for declared secrets like every other byte.
    pub views: BTreeMap<String, Vec<u8>>,
}

/// One lead read at the bundle's named snapshot.
#[derive(Debug)]
struct SelectedFinding {
    lead: LeadId,
    origin: LeadOrigin,
    after_owner_read: Option<bool>,
    computed: Computed,
    policy_source: Option<PolicySource>,
    records: Vec<Artifact>,
    events: Vec<LeadEvent>,
}

/// The leads a bundle exports, all read at one named snapshot for one audience.
#[derive(Debug)]
pub struct Selection {
    audience: Audience,
    name: Option<SnapshotName>,
    freshness: Freshness,
    findings: Vec<SelectedFinding>,
}

impl Selection {
    pub fn new(audience: Audience) -> Self {
        Self {
            audience,
            name: None,
            freshness: Freshness::Current,
            findings: Vec::new(),
        }
    }

    /// Add a lead from a coherent read made for this selection's audience.
    /// Every read must name the same snapshot; a mixed set is refused.
    pub fn push(
        &mut self,
        lead: LeadId,
        origin: LeadOrigin,
        read: CoherentRead,
    ) -> Result<(), ExportError> {
        if self.findings.iter().any(|finding| finding.lead == lead) {
            return Err(ExportError::DuplicateLead);
        }
        match &self.name {
            Some(name) if *name != read.name => return Err(ExportError::MixedSnapshot),
            Some(_) => {}
            None => self.name = Some(read.name.clone()),
        }
        if read.freshness == Freshness::Historical {
            self.freshness = Freshness::Historical;
        }
        self.findings.push(SelectedFinding {
            lead,
            origin,
            after_owner_read: read.after_owner_read,
            computed: read.computed,
            policy_source: read.finding.and_then(|finding| finding.policy_source),
            records: read.records,
            events: read.events,
        });
        Ok(())
    }
}

/// The written bundle.
#[derive(Debug)]
pub struct Exported {
    pub path: PathBuf,
    pub manifest: BundleManifest,
    pub manifest_digest: Sha256Digest,
    /// Each original that held a declared secret, with the spellings found
    /// in it (tags and labels only, never a value).
    pub spellings: Vec<(Artifact, Vec<Spelling>)>,
}

/// The evidence operations an export uses: read by ID, and record a redacted
/// derivative with lineage. Implemented by the qualified Investigation bridge.
pub(crate) trait Source {
    fn identity(&self) -> &InvestigationIdentity;
    fn read(&self, id: &ArtifactId) -> Result<evidence::Read, EvidenceError>;
    fn record_redaction(
        &self,
        original: &Artifact,
        bytes: &[u8],
    ) -> Result<evidence::Artifact, EvidenceError>;
}

impl Source for Evidence {
    fn identity(&self) -> &InvestigationIdentity {
        self.investigation()
    }

    fn read(&self, id: &ArtifactId) -> Result<evidence::Read, EvidenceError> {
        Evidence::read(self, id)
    }

    fn record_redaction(
        &self,
        original: &Artifact,
        bytes: &[u8],
    ) -> Result<evidence::Artifact, EvidenceError> {
        // The key binds the original and the exact derivative bytes, so a
        // repeated export returns the same derivative and a different one
        // cannot reuse it.
        let key = format!(
            "bundle-redaction/{}/{}",
            original.artifact_id.as_str(),
            Sha256Digest::of(bytes).as_str()
        );
        self.record(RecordRequest {
            key: &key,
            kind: RecordKind::Redaction,
            bytes,
            inputs: std::slice::from_ref(original),
            transformation: REDACTION_TRANSFORMATION,
            version: REDACTION_VERSION,
        })
    }
}

/// Assemble and write a bundle at `destination`, which must not exist.
pub fn export(
    evidence: &Evidence,
    selection: &Selection,
    options: &ExportOptions,
    destination: &Path,
) -> Result<Exported, ExportError> {
    export_with(evidence, selection, options, destination)
}

pub(crate) fn export_with(
    source: &impl Source,
    selection: &Selection,
    options: &ExportOptions,
    destination: &Path,
) -> Result<Exported, ExportError> {
    // Refuse an unusable destination before reading or recording anything.
    destination_parent(destination)?;
    let assembled = assemble(source, selection, options)?;
    write_bundle(
        destination,
        &assembled.manifest_bytes,
        &assembled.files,
        &options.views,
    )?;
    Ok(Exported {
        path: destination.to_path_buf(),
        manifest_digest: Sha256Digest::of(&assembled.manifest_bytes),
        manifest: assembled.manifest,
        spellings: assembled.spellings,
    })
}

struct Assembled {
    manifest: BundleManifest,
    manifest_bytes: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
    spellings: Vec<(Artifact, Vec<Spelling>)>,
}

/// A record read again by ID, with the artifacts it cites.
struct ExportedRecord {
    reference: Artifact,
    record: VerificationV1,
    experiment: Artifact,
    principals: Vec<PrincipalRole>,
}

fn assemble(
    source: &impl Source,
    selection: &Selection,
    options: &ExportOptions,
) -> Result<Assembled, ExportError> {
    let name = selection.name.as_ref().ok_or(ExportError::EmptySelection)?;
    let redactor = Redactor::new(options.secrets.clone());
    // Every cited artifact, the channels that cite it, and bytes already read.
    let mut cited: BTreeMap<ArtifactId, (Artifact, BTreeSet<Channel>)> = BTreeMap::new();
    let mut retained: BTreeMap<ArtifactId, Vec<u8>> = BTreeMap::new();
    let mut cite = |artifact: &Artifact, channel: Channel| -> Result<(), ExportError> {
        let entry = cited
            .entry(artifact.artifact_id.clone())
            .or_insert_with(|| (artifact.clone(), BTreeSet::new()));
        if entry.0 != *artifact {
            return Err(ExportError::RecordMismatch);
        }
        entry.1.insert(channel);
        Ok(())
    };

    let mut findings = Vec::with_capacity(selection.findings.len());
    let mut exported_records = Vec::new();
    for finding in &selection.findings {
        let mut records = Vec::with_capacity(finding.records.len());
        for reference in &finding.records {
            let read = read_exact(source, reference)?;
            let record: VerificationV1 =
                wire::from_slice(&read.bytes).map_err(|_| ExportError::RecordMismatch)?;
            if record.lead_id != finding.lead || record.engagement != name.chain.engagement {
                return Err(ExportError::RecordMismatch);
            }
            cite(reference, Channel::VerificationRecord)?;
            for (artifact, channel) in record_citations(&record)? {
                cite(&artifact, channel)?;
            }
            let mut experiments = read
                .artifact
                .lineage
                .iter()
                .filter(|link| link.input.digest == record.experiment_digest);
            let experiment = experiments
                .next()
                .ok_or(ExportError::RecordMismatch)?
                .input
                .clone();
            if experiments.next().is_some() {
                return Err(ExportError::RecordMismatch);
            }
            cite(&experiment, Channel::Experiment)?;
            let experiment_read = read_exact(source, &experiment)?;
            let frozen =
                FrozenExperiment::from_canonical_bytes(&experiment_read.bytes, &experiment.digest)?;
            let principals = frozen
                .principals
                .into_iter()
                .map(|(role, bound)| PrincipalRole {
                    record_id: record.record_id.clone(),
                    role,
                    principal: bound.principal,
                    session: bound.session,
                    verifier_session: bound.verifier_session,
                    groups: bound.groups,
                })
                .collect();
            retained.insert(reference.artifact_id.clone(), read.bytes);
            retained.insert(experiment.artifact_id.clone(), experiment_read.bytes);
            records.push(ExportedRecord {
                reference: reference.clone(),
                record,
                experiment,
                principals,
            });
        }
        findings.push(finding_sections(
            finding,
            &records,
            selection.audience,
            selection.freshness,
        ));
        exported_records.extend(records);
    }

    // Read and redact every cited artifact that is not excluded.
    let mut omitted: BTreeMap<(Channel, OmissionReason), Vec<Artifact>> = BTreeMap::new();
    let mut prepared: BTreeMap<ArtifactId, Prepared> = BTreeMap::new();
    let mut spellings = Vec::new();
    for (id, (artifact, channels)) in &cited {
        if channels
            .iter()
            .any(|channel| options.omit.contains(channel))
        {
            for channel in channels {
                omitted
                    .entry((*channel, OmissionReason::Excluded))
                    .or_default()
                    .push(artifact.clone());
            }
            continue;
        }
        let bytes = match retained.remove(id) {
            Some(bytes) => bytes,
            None => read_exact(source, artifact)?.bytes,
        };
        let channels: Vec<Channel> = channels.iter().copied().collect();
        let (bytes, redacted) = match redactor.redact(&bytes)? {
            None => (bytes, None),
            Some(redacted) => {
                let derivative = source.record_redaction(artifact, &redacted)?;
                if derivative.reference.digest != Sha256Digest::of(&redacted)
                    || derivative.lineage.len() != 1
                    || derivative.lineage[0].input != *artifact
                {
                    return Err(EvidenceError::Integrity.into());
                }
                // In place only where the oracle reads a retained response,
                // never when the original already spells a placeholder (the
                // recipient could not tell it from a substitution), and never
                // when a secret sat inside a base64 body: the placeholder
                // broke that encoding, so the file cannot stand for its
                // original. The producer's re-evaluation below would refuse
                // a body Teapot decodes too; this refuses it without relying
                // on the oracle reading that body.
                let in_place = (channels
                    .iter()
                    .all(|channel| IN_PLACE_CHANNELS.contains(channel))
                    && occurrences(&bytes, PLACEHOLDER_PREFIX.as_bytes()) == 0
                    && !redactor.encoded_in_body(&bytes))
                .then(|| replaced(&redactor, &redacted));
                spellings.push((artifact.clone(), redactor.spellings_in(&bytes)));
                (
                    redacted,
                    Some(Redaction {
                        derivative,
                        in_place,
                    }),
                )
            }
        };
        prepared.insert(
            id.clone(),
            Prepared {
                artifact: artifact.clone(),
                channels,
                bytes,
                redacted,
            },
        );
    }

    // The producer re-evaluates every record that would be read over a file
    // redacted in place, over exactly the bytes it ships. Unless that agrees,
    // those originals are declared omitted instead (cause redacted).
    for exported in &exported_records {
        let Ok(inputs) = exported.record.lineage_inputs(&exported.experiment) else {
            continue;
        };
        let in_place: Vec<ArtifactId> = inputs
            .iter()
            .filter(|input| {
                prepared
                    .get(&input.artifact_id)
                    .is_some_and(|item| item.in_place())
            })
            .map(|input| input.artifact_id.clone())
            .collect();
        if in_place.is_empty() || reevaluates(&prepared, exported, &inputs) {
            continue;
        }
        for id in in_place {
            if let Some(Redaction { in_place, .. }) = prepared
                .get_mut(&id)
                .and_then(|item| item.redacted.as_mut())
            {
                *in_place = None;
            }
        }
    }

    let mut files = BTreeMap::new();
    let mut entries = Vec::new();
    for item in prepared.into_values() {
        let Prepared {
            artifact,
            channels,
            bytes,
            redacted,
        } = item;
        let (entry, bytes) = match redacted {
            None => file_entry(artifact, Form::Original, &channels, None, bytes),
            Some(Redaction {
                derivative,
                in_place,
            }) => {
                if in_place.is_none() {
                    for channel in &channels {
                        omitted
                            .entry((*channel, OmissionReason::Redacted))
                            .or_default()
                            .push(artifact.clone());
                    }
                }
                let derivation = Derivation {
                    original: artifact,
                    transformation: derivative.lineage[0].transformation.clone(),
                    version: derivative.lineage[0].version.clone(),
                    substitutions: in_place.clone(),
                };
                file_entry(
                    derivative.reference,
                    if in_place.is_some() {
                        Form::RedactedInPlace
                    } else {
                        Form::Redacted
                    },
                    &channels,
                    Some(derivation),
                    bytes,
                )
            }
        };
        files.insert(entry.path.clone(), bytes);
        entries.push(entry);
    }
    let mut views = Vec::with_capacity(options.views.len());
    for (name, bytes) in &options.views {
        if !check::view_name_is_safe(name) {
            return Err(ExportError::Destination);
        }
        views.push(ViewEntry {
            path: format!("{VIEWS_DIR}/{name}"),
            digest: Sha256Digest::of(bytes),
            size_bytes: bytes.len() as u64,
        });
    }

    let identity = source.identity();
    let manifest = BundleManifest {
        schema: manifest::Schema::BundleManifestV2,
        producer: Producer {
            name: "scourge".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        investigation: InvestigationVersion {
            version: identity.version.clone(),
            source_commit: identity.source_commit.clone(),
            binary_sha256: identity.binary_sha256.clone(),
            read_interface: READ_INTERFACE.into(),
        },
        snapshot: Snapshot {
            coordination_revision: name.coordination_revision,
            chain: name.chain.clone(),
            evidence: name.evidence.clone(),
            registry_version: name.registry_version.clone(),
            freshness: match selection.freshness {
                Freshness::Current => manifest::Freshness::Current,
                Freshness::Historical => manifest::Freshness::Historical,
            },
        },
        audience: match selection.audience {
            Audience::Internal => manifest::Audience::Internal,
            Audience::ThirdParty => manifest::Audience::ThirdParty,
        },
        redaction: RedactionPolicy {
            version: REDACTION_VERSION.into(),
            placeholder: format!("{PLACEHOLDER_PREFIX}<tag>]"),
            forms: redact::FORMS.iter().map(|form| (*form).into()).collect(),
            substitutions: Some(
                redactor
                    .tags()
                    .into_iter()
                    .map(|tag| Substitution {
                        placeholder: placeholder(&tag),
                        tag,
                    })
                    .collect(),
            ),
        },
        files: entries,
        omissions: omitted
            .into_iter()
            .map(|((channel, reason), artifacts)| Omission {
                channel,
                reason,
                artifacts,
                obligations: channel.obligations().to_vec(),
            })
            .collect(),
        findings,
        checking: Checking {
            checkpoint: name.chain.clone(),
            schemas: vec![
                manifest::SCHEMA.into(),
                "scourge.verification.v1".into(),
                "scourge.accounting.v1".into(),
            ],
            layout: format!("{FILES_DIR}/<sha256 of the file's bytes>"),
            instructions: INSTRUCTIONS.iter().map(|line| (*line).into()).collect(),
        },
        views: Some(views),
    };

    // Free text in the manifest (event reasons, target strings, record text)
    // goes through the same redactor as the files.
    let mut value = serde_json::to_value(&manifest).map_err(|_| JsonError::Serialize)?;
    redact_strings(&mut value, &redactor)?;
    let manifest: BundleManifest = canonical::decode(value.clone())?;
    let manifest_bytes = canonical::encode(&value, None)?;

    // Fail closed: nothing that carries a declared secret leaves this function.
    if redactor.found_in(&manifest_bytes)
        || files
            .iter()
            .any(|(path, bytes)| redactor.found_in(path.as_bytes()) || redactor.found_in(bytes))
        || options
            .views
            .iter()
            .any(|(name, bytes)| redactor.found_in(name.as_bytes()) || redactor.found_in(bytes))
    {
        return Err(ExportError::SecretRemains);
    }
    Ok(Assembled {
        manifest,
        manifest_bytes,
        files,
        spellings,
    })
}

/// One cited artifact ready to ship.
struct Prepared {
    artifact: Artifact,
    channels: Vec<Channel>,
    /// The bytes that ship: the original's, or the redacted derivative's.
    bytes: Vec<u8>,
    redacted: Option<Redaction>,
}

impl Prepared {
    fn in_place(&self) -> bool {
        self.redacted
            .as_ref()
            .is_some_and(|redaction| redaction.in_place.is_some())
    }
}

struct Redaction {
    derivative: evidence::Artifact,
    /// The placeholders the derivative holds, while it ships in place.
    in_place: Option<Vec<Replaced>>,
}

/// Each tag whose placeholder occurs in `bytes`, and how often.
fn replaced(redactor: &Redactor, bytes: &[u8]) -> Vec<Replaced> {
    redactor
        .tags()
        .into_iter()
        .filter_map(|tag| {
            let count = occurrences(bytes, placeholder(&tag).as_bytes()) as u64;
            (count > 0).then_some(Replaced { tag, count })
        })
        .collect()
}

/// Whether the compiled oracle re-evaluates `exported` over the bytes that
/// ship, reading each in-place file for the original it stands for, and
/// agrees. Anything else (an input left out, a record that is itself
/// redacted, no compiled oracle, a disagreement) is `false`.
fn reevaluates(
    prepared: &BTreeMap<ArtifactId, Prepared>,
    exported: &ExportedRecord,
    inputs: &[Artifact],
) -> bool {
    use crate::verification::record::{OfflineArtifact, reevaluate_offline};
    let offline = |artifact: &Artifact, inputs: Vec<Artifact>, record: bool| {
        let item = prepared.get(&artifact.artifact_id)?;
        let redacted = match &item.redacted {
            None => None,
            Some(redaction) if redaction.in_place.is_some() && !record => {
                Some(redaction.derivative.reference.digest.clone())
            }
            Some(_) => return None,
        };
        Some(OfflineArtifact {
            artifact: artifact.clone(),
            bytes: item.bytes.clone(),
            inputs,
            record_lineage: record,
            retracted: None,
            redacted,
        })
    };
    let mut artifacts = Vec::with_capacity(inputs.len() + 1);
    for input in inputs {
        let Some(artifact) = offline(input, Vec::new(), false) else {
            return false;
        };
        artifacts.push(artifact);
    }
    let Some(record) = offline(&exported.reference, inputs.to_vec(), true) else {
        return false;
    };
    artifacts.push(record);
    reevaluate_offline(artifacts, &exported.reference).is_ok()
}

fn read_exact(source: &impl Source, reference: &Artifact) -> Result<evidence::Read, ExportError> {
    let read = source.read(&reference.artifact_id)?;
    if read.artifact.reference != *reference || Sha256Digest::of(&read.bytes) != reference.digest {
        return Err(EvidenceError::Integrity.into());
    }
    Ok(read)
}

fn file_entry(
    artifact: Artifact,
    form: Form,
    channels: &[Channel],
    derived_from: Option<Derivation>,
    bytes: Vec<u8>,
) -> (FileEntry, Vec<u8>) {
    let digest = artifact.digest.clone();
    (
        FileEntry {
            path: format!("{FILES_DIR}/{}", digest.as_str()),
            digest,
            size_bytes: bytes.len() as u64,
            artifact,
            form,
            channels: channels.to_vec(),
            derived_from,
        },
        bytes,
    )
}

/// Classify every artifact a record cites by the field that cites it.
fn record_citations(record: &VerificationV1) -> Result<Vec<(Artifact, Channel)>, ExportError> {
    let value = serde_json::to_value(record).map_err(|_| JsonError::Serialize)?;
    let Value::Object(fields) = value else {
        return Err(ExportError::RecordMismatch);
    };
    let mut citations = Vec::new();
    for (field, value) in &fields {
        let mut found = Vec::new();
        collect(value, &[], &mut found)?;
        for (path, artifact) in found {
            let channel = match (field.as_str(), path.as_slice()) {
                ("rounds", ["flows", ..]) => Channel::Flow,
                ("rounds", ["identities", ..]) => Channel::IdentityProbe,
                ("target" | "retest", _) => Channel::TargetIdentity,
                ("edit_surface_start" | "edit_surface_end", _) => Channel::EditSurface,
                ("accounting", _) => Channel::Accounting,
                _ => return Err(ExportError::UnclassifiedArtifact),
            };
            citations.push((artifact, channel));
        }
    }
    Ok(citations)
}

fn collect<'a>(
    value: &'a Value,
    path: &[&'a str],
    found: &mut Vec<(Vec<&'a str>, Artifact)>,
) -> Result<(), ExportError> {
    match value {
        Value::Object(object) if object.contains_key("artifact_id") => {
            found.push((path.to_vec(), canonical::decode(value.clone())?));
        }
        Value::Object(object) => {
            for (key, value) in object {
                let mut nested = path.to_vec();
                nested.push(key);
                collect(value, &nested, found)?;
            }
        }
        Value::Array(values) => {
            for value in values {
                collect(value, path, found)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn redact_strings(value: &mut Value, redactor: &Redactor) -> Result<(), ExportError> {
    match value {
        Value::String(text) => {
            if let Some(redacted) = redactor.redact_text(text)? {
                *text = redacted;
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_strings(value, redactor)?;
            }
        }
        Value::Object(object) => {
            for value in object.values_mut() {
                redact_strings(value, redactor)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn finding_sections(
    finding: &SelectedFinding,
    records: &[ExportedRecord],
    audience: Audience,
    freshness: Freshness,
) -> FindingSections {
    // The caveat the report of this snapshot shows for the finding.
    let status_custody = finding.computed.status_record.as_ref().and_then(|id| {
        records
            .iter()
            .find(|exported| &exported.record.record_id == id)
            .map(|exported| exported.record.custody)
    });
    let caveat = crate::report::caveat(
        &finding.computed,
        finding.origin,
        status_custody,
        finding.after_owner_read,
        freshness,
    );
    let (status, lead_state, last_outcome) = status_labels(finding.computed.status);
    let last = records.last().map(|exported| &exported.record);
    let mut not_tested = Vec::new();
    for exported in records {
        for miss in &exported.record.limitations {
            if !not_tested.contains(miss) {
                not_tested.push(miss.clone());
            }
        }
    }
    FindingSections {
        lead_id: finding.lead.clone(),
        status: StatusAtSnapshot {
            status,
            lead_state,
            last_outcome,
            applicability: applicability(finding.computed.applicability),
            status_record: finding.computed.status_record.clone(),
            deciding_record: finding.computed.deciding_record.clone(),
            qualified: finding.computed.qualified,
            policy_source: finding.policy_source,
            caveat: Some(manifest::Caveat {
                code: caveat.code,
                text: caveat.text,
            }),
        },
        records: records
            .iter()
            .map(|exported| exported.record.record_id.clone())
            .collect(),
        claim: ClaimSection {
            property: last.map(|record| record.property.clone()),
            template: last.map(|record| record.template.clone()),
            observed: records
                .iter()
                .map(|ExportedRecord { record, .. }| ObservedConsequence {
                    record_id: record.record_id.clone(),
                    kind: record.kind,
                    result: record.result,
                    exposure: record.exposure,
                    fields_crossed: record
                        .rounds
                        .iter()
                        .flat_map(|round| round.fields_crossed.iter().cloned())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                })
                .collect(),
            not_tested,
        },
        versions: records
            .iter()
            .map(|exported| versions_section(&exported.record))
            .collect(),
        target: records
            .iter()
            .map(|exported| target_section(&exported.record))
            .collect(),
        principals: PrincipalsSection {
            principals: records
                .iter()
                .flat_map(|exported| exported.principals.iter().cloned())
                .collect(),
            policy_rules: records
                .iter()
                .map(|exported| record_policy(&exported.record))
                .collect(),
            policy_source: finding.policy_source,
        },
        experiment: records
            .iter()
            .map(|exported| experiment_section(&exported.record, &exported.experiment))
            .collect(),
        custody: records
            .iter()
            .map(|exported| custody_section(&exported.record, audience == Audience::Internal))
            .collect(),
        oracle: records
            .iter()
            .map(|exported| oracle_section(&exported.record))
            .collect(),
        challenges: ChallengesSection {
            lead_events: finding.events.clone(),
            effects: records
                .iter()
                .map(|exported| record_effects(&exported.record))
                .collect(),
            invalidated_by: INVALIDATED_BY.iter().map(|line| (*line).into()).collect(),
        },
    }
}

// Per-record sections are pure functions of the record, so a recipient can
// derive them again from the shipped record and compare (`check`).

pub(crate) fn versions_section(record: &VerificationV1) -> VersionsSection {
    VersionsSection {
        record_id: record.record_id.clone(),
        profile: record.profile,
        template: record.template.clone(),
        oracle: record.oracle.clone(),
        experiment_digest: record.experiment_digest.clone(),
        verifier: record.verifier.clone(),
        instrument: record.instrument.clone(),
        operator_registry_digest: record.operator_registry_digest.clone(),
    }
}

pub(crate) fn target_section(record: &VerificationV1) -> TargetSection {
    TargetSection {
        record_id: record.record_id.clone(),
        target: record.target.clone(),
        environment_kind: record.environment_kind,
        window: Window {
            start: record.started_at.clone(),
            end: record.finished_at.clone(),
        },
    }
}

pub(crate) fn record_policy(record: &VerificationV1) -> RecordPolicy {
    RecordPolicy {
        record_id: record.record_id.clone(),
        policy_rule: record.policy_rule.clone(),
    }
}

pub(crate) fn experiment_section(
    record: &VerificationV1,
    experiment: &Artifact,
) -> ExperimentSection {
    ExperimentSection {
        record_id: record.record_id.clone(),
        run_id: record.run_id.clone(),
        experiment: experiment.clone(),
        slots: record.slots.clone(),
        rounds: record
            .rounds
            .iter()
            .map(|round| RoundFlows {
                number: round.number,
                phase: round.phase,
                flows: round.flows.clone(),
                identities: round.identities.clone(),
            })
            .collect(),
    }
}

/// `internal` is whether the bundle's audience is internal: any tier then
/// qualifies; for a third party only isolated custody does (INV-47).
pub(crate) fn custody_section(record: &VerificationV1, internal: bool) -> CustodySection {
    CustodySection {
        record_id: record.record_id.clone(),
        custody: record.custody,
        qualifies_for_audience: internal || record.custody == Custody::Isolated,
        target_isolation: record.target_isolation,
        enforcement: record.enforcement,
        destination_time_enforced: record.destination_time_enforced,
        request_ceiling_enforced: record.request_ceiling_enforced,
        accounting: record.accounting.clone(),
        edit_surface_start: record.edit_surface_start.clone(),
        edit_surface_end: record.edit_surface_end.clone(),
        limits: vec![
            match record.custody {
                Custody::Shared => SHARED_LIMIT,
                Custody::Isolated => ISOLATED_LIMIT,
            }
            .into(),
            isolation_limit(record.target_isolation).into(),
        ],
    }
}

pub(crate) fn oracle_section(record: &VerificationV1) -> OracleSection {
    OracleSection {
        record_id: record.record_id.clone(),
        result: record.result,
        reproduction: record.reproduction,
        rounds: record
            .rounds
            .iter()
            .map(|round| RoundResult {
                number: round.number,
                phase: round.phase,
                result: round.result,
                exposure: round.exposure,
                after_owner_read: round.after_owner_read,
                reason_codes: round.reason_codes.clone(),
            })
            .collect(),
        known_misses: record.limitations.clone(),
    }
}

pub(crate) fn record_effects(record: &VerificationV1) -> RecordEffects {
    RecordEffects {
        record_id: record.record_id.clone(),
        effects: record.effects,
        cleanup: record.cleanup,
    }
}

pub(crate) fn status_labels(
    status: status::Status,
) -> (
    manifest::Status,
    Option<manifest::LeadState>,
    Option<manifest::LastOutcome>,
) {
    use manifest::Status as Label;
    match status {
        status::Status::IntegrityFailure => (Label::IntegrityFailure, None, None),
        status::Status::Refuted => (Label::Refuted, None, None),
        status::Status::NeedsReview => (Label::NeedsReview, None, None),
        status::Status::Disputed => (Label::Disputed, None, None),
        status::Status::Conditional => (Label::Conditional, None, None),
        status::Status::Verified => (Label::Verified, None, None),
        status::Status::Lead { state, last } => (
            Label::Lead,
            Some(match state {
                status::LeadState::Open => manifest::LeadState::Open,
                status::LeadState::Withdrawn => manifest::LeadState::Withdrawn,
                status::LeadState::Duplicate => manifest::LeadState::Duplicate,
                status::LeadState::Deferred => manifest::LeadState::Deferred,
                status::LeadState::Blocked => manifest::LeadState::Blocked,
            }),
            Some(match last {
                status::LastOutcome::None => manifest::LastOutcome::None,
                status::LastOutcome::False => manifest::LastOutcome::False,
                status::LastOutcome::Invalid => manifest::LastOutcome::Invalid,
            }),
        ),
    }
}

pub(crate) fn applicability(value: status::Applicability) -> wire::Applicability {
    match value {
        status::Applicability::AsObserved => wire::Applicability::AsObserved,
        status::Applicability::StillViolated => wire::Applicability::StillViolated,
        status::Applicability::FixedWithinTestedScope => {
            wire::Applicability::FixedWithinTestedScope
        }
        status::Applicability::Unestablished => wire::Applicability::Unestablished,
    }
}

fn destination_parent(destination: &Path) -> Result<(&Path, &std::ffi::OsStr), ExportError> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = destination.file_name().ok_or(ExportError::Destination)?;
    if !parent.is_dir() || fs::symlink_metadata(destination).is_ok() {
        return Err(ExportError::Destination);
    }
    Ok((parent, name))
}

/// Write every file into a private staging directory beside the destination,
/// flush it, then rename it into place without replacing anything (§9.1).
fn write_bundle(
    destination: &Path,
    manifest: &[u8],
    files: &BTreeMap<String, Vec<u8>>,
    views: &BTreeMap<String, Vec<u8>>,
) -> Result<(), ExportError> {
    let (parent, name) = destination_parent(destination)?;
    let staging = parent.join(format!(
        ".{}.partial-{}",
        name.to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let result = (|| -> Result<(), ExportError> {
        let files_dir = staging.join(FILES_DIR);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&files_dir)?;
        for (path, bytes) in files {
            write_new(&staging.join(path), bytes)?;
        }
        write_new(&staging.join(MANIFEST_PATH), manifest)?;
        if !views.is_empty() {
            let report_dir = staging.join(VIEWS_DIR);
            fs::DirBuilder::new().mode(0o700).create(&report_dir)?;
            for (name, bytes) in views {
                // A bare file name: never a path.
                if !check::view_name_is_safe(name) {
                    return Err(ExportError::Destination);
                }
                write_new(&report_dir.join(name), bytes)?;
            }
            File::open(&report_dir)?.sync_all()?;
        }
        for directory in [files_dir.as_path(), &staging.join("files"), &staging] {
            File::open(directory)?.sync_all()?;
        }
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            &staging,
            rustix::fs::CWD,
            destination,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| match error {
            rustix::io::Errno::EXIST => ExportError::Destination,
            error => std::io::Error::from(error).into(),
        })?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod tests;
