//! Workspace discovery is selection only. Authority is read solely from the
//! operator-owned state directory, never from a selected tree.
use crate::{
    canonical::Sha256Digest,
    engagement::EngagementDraft,
    evidence::{Artifact as RetainedArtifact, Evidence, EvidenceError},
    ids::EngagementId,
    wire::ErrorCode,
};
use rustix::fs::{self as rfs, Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

mod coordination;
mod demo;
pub mod managed_guide;
pub mod operator;
pub use demo::{
    DemoAnchor, DemoAuthority, DemoControl, DemoPublishError, DemoWorkspace, check_demo_root,
    create_demo_root, demo_fallback_control, demo_pending, demo_root_is_current,
    demo_supervisor_lease, normalize_demo_path,
};

const LIMIT: u64 = 1_048_576;
const CONFIG: &str = "scourge.toml";

#[derive(Debug, thiserror::Error)]
pub enum WorkspaceError {
    #[error("workspace is missing or not bound; run scourge init")]
    Unbound,
    #[error("choose an engagement explicitly")]
    EngagementRequired,
    #[error("engagement not found")]
    EngagementNotFound,
    #[error("invalid engagement declaration")]
    InvalidEngagement,
    /// A declaration or operator runtime file was refused; the refusal names
    /// the offending field so the operator can repair it.
    #[error("invalid {}: {}: {}", .0.source, .0.field, .0.problem)]
    InvalidDeclaration(FieldRefusal),
    #[error("the bound coordination store is not provisioned")]
    CoordinationUnavailable,
    #[error("the bound coordination path is invalid")]
    CoordinationInvalid,
    #[error("the bound coordination database could not be opened")]
    Coordination(#[from] crate::store::StoreError),
    /// Another live holder kept the root-derived setup claim past the bounded
    /// wait. Nothing was published; the operator can retry after it finishes.
    #[error("another Scourge process holds this workspace's setup claim")]
    Busy,
    #[error("workspace setup failed")]
    Io(#[from] std::io::Error),
}
impl WorkspaceError {
    /// The coordination store failure behind this error, if there is one.
    pub fn store(&self) -> Option<&crate::store::StoreError> {
        match self {
            Self::Coordination(error) => Some(error),
            _ => None,
        }
    }

    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Unbound => ErrorCode::WorkspaceUnbound,
            Self::EngagementRequired => ErrorCode::EngagementRequired,
            Self::EngagementNotFound => ErrorCode::ObjectNotFound,
            Self::InvalidEngagement | Self::InvalidDeclaration(_) => ErrorCode::SchemaInvalid,
            Self::CoordinationUnavailable => ErrorCode::CapabilityUnavailable,
            Self::CoordinationInvalid => ErrorCode::IntegrityFailure,
            Self::Coordination(error) => error.error_code(),
            Self::Busy => ErrorCode::ConflictingRun,
            Self::Io(_) => ErrorCode::DependencyUnavailable,
        }
    }
}

/// The field a refused declaration or operator file names, and why. The
/// field is a stanza path whose operator-chosen labels are masked (`*`), and
/// the issue is fixed text: neither carries a value from the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldRefusal {
    /// Which input: `engagement` or `runtime`.
    pub source: &'static str,
    pub field: String,
    pub problem: String,
}

impl FieldRefusal {
    pub fn engagement(error: &crate::DeclarationError) -> Self {
        Self {
            source: "engagement",
            field: error.stanza().to_owned(),
            problem: error.issue().to_string(),
        }
    }
}

/// Check an engagement name and declaration, naming the field that fails.
pub fn check_declaration(name: &str, declaration: &[u8]) -> Result<(), WorkspaceError> {
    if !valid_name(name) {
        return Err(WorkspaceError::InvalidDeclaration(FieldRefusal {
            source: "engagement",
            field: "name".to_owned(),
            problem: "not a valid engagement name".to_owned(),
        }));
    }
    parse_declaration(declaration)
        .and_then(|draft| draft.validate())
        .map_err(|error| WorkspaceError::InvalidDeclaration(FieldRefusal::engagement(&error)))
}

/// Explicit operator-provided locators. Empty means no authority configured.
/// These values are never derived from workspace configuration or engagement files.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub executables: BTreeMap<String, PathBuf>,
    pub evidence_root: Option<PathBuf>,
    pub credential_sources: BTreeMap<String, String>,
    pub sockets: BTreeMap<String, PathBuf>,
    /// Passive project-store bindings keyed by the engagement's declared
    /// instrument project reference. These paths are operator authority; they
    /// are never inferred from a selected workspace tree.
    #[serde(default)]
    pub teapot_projects: BTreeMap<String, TeapotProjectAuthority>,
    /// Complete operator-owned verifier bindings keyed by engagement name.
    #[serde(default)]
    pub verifier_runtime: BTreeMap<String, VerifierRuntimeAuthority>,
    /// Private runtime ownership receipt for the built-in tutorial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demo: Option<DemoAuthority>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TeapotProjectAuthority {
    pub executable: PathBuf,
    pub project: PathBuf,
    pub home: PathBuf,
    pub config_home: Option<PathBuf>,
    pub data_home: Option<PathBuf>,
    pub state_home: Option<PathBuf>,
    pub cache_home: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
    #[serde(default)]
    pub wrapper: bool,
}

impl TeapotProjectAuthority {
    /// The argv prefix that reaches this project and its running engine the
    /// way Scourge's own invocations do: the same executable, project and
    /// directory variables. Teapot finds the engine's control socket from
    /// those variables, so a plain `teapot` with the caller's environment
    /// reports the engine unreachable. `None` when a path is not UTF-8.
    pub fn exploration_argv(&self) -> Option<Vec<String>> {
        let mut argv = vec!["env".to_owned(), format!("HOME={}", self.home.to_str()?)];
        for (name, path) in [
            ("XDG_CONFIG_HOME", &self.config_home),
            ("XDG_DATA_HOME", &self.data_home),
            ("XDG_STATE_HOME", &self.state_home),
            ("XDG_CACHE_HOME", &self.cache_home),
            ("XDG_RUNTIME_DIR", &self.runtime_dir),
        ] {
            if let Some(path) = path {
                argv.push(format!("{name}={}", path.to_str()?));
            }
        }
        argv.extend([
            self.executable.to_str()?.to_owned(),
            "--project".to_owned(),
            self.project.to_str()?.to_owned(),
        ]);
        Some(argv)
    }
}

/// Complete inert verifier configuration. Validation never opens these paths.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifierRuntimeAuthority {
    pub manifest: ManifestAuthority,
    pub pass: PassAuthority,
    pub teapot: TeapotProjectAuthority,
    pub engine: crate::teapot::BoundEngine,
    pub investigation: InvestigationAuthority,
    pub target: crate::engagement::VersionRef,
    pub origin: crate::rounds::TargetOrigin,
    /// Where the vulnerable build answers, for a paired retest (plan 6.8).
    /// Only the operator's runtime file sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_origin: Option<crate::rounds::TargetOrigin>,
    /// The operator's credential source files, by path. Never the values: an
    /// export reads them to redact each bound credential (INV-23).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_sources: Vec<PathBuf>,
    /// Operator-admitted environment classification for verification records.
    pub environment_kind: crate::wire::EnvironmentKind,
    /// The custody tier the operator bound: the engagement's
    /// `required_custody`. An isolated binding is recorded as isolated only
    /// for a run whose preflight found the host's qualified worker boundary.
    pub custody: crate::wire::Custody,
    /// Target-account isolation established independently of runtime identity.
    pub target_isolation: crate::wire::TargetIsolation,
    pub principal_slots: BTreeMap<crate::template::SlotName, TrustedPrincipalSlot>,
    /// The operator's pinned Hallpass, which observes the pass before each
    /// run (plan §7.1, INV-45). Absent in a runtime bound without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hallpass: Option<HallpassAuthority>,
    /// Operator-declared operation registry entries pinned with their
    /// digest. They extend the compiled registry; they come only from the
    /// operator runtime file, never from the inspected tree (INV-21).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<crate::operator_registry::OperatorRegistry>,
    /// The agent's exploration project for an isolated engagement: another
    /// Teapot project, never the verifier's. `lead add --flow` and `--from`
    /// read their hints from it passively, on the trusted side (INV-48,
    /// INV-49). Shared custody explores in the bound project, so it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exploration: Option<TeapotProjectAuthority>,
    /// The operator's `teapot oob serve`, which the verifier's project is a
    /// client of: the production collector of web.ssrf-callback.v1
    /// (bn-3pt6). The client's secret is in Teapot, never here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oob: Option<OobAuthority>,
}

/// The out-of-band server the verifier's project names in its `[oob]`
/// config.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OobAuthority {
    /// The server's API origin, `https://HOST:PORT`.
    pub server: String,
    /// The API certificate's pin, `sha256:HEX`.
    pub pin: String,
    /// The operator's `excluded_sources`: addresses whose callback requests
    /// never support a `true` round, such as the worker's egress. Each round
    /// adds the source of its own probe (K). Absent from an authority that
    /// lists none, so earlier stored bindings keep their bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_sources: Vec<std::net::IpAddr>,
}

/// An operator-admitted Hallpass executable and the digest it must keep.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HallpassAuthority {
    pub executable: PathBuf,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestAuthority {
    pub revision: u64,
    pub digest: Sha256Digest,
    pub canonical_bytes: Vec<u8>,
    /// Independent retained Evidence artifact identity and metadata.
    pub artifact: ManifestArtifactPin,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestArtifactPin {
    pub kind: ManifestArtifactKind,
    pub reference: crate::wire::Artifact,
    pub revision: u64,
    pub size_bytes: usize,
    pub source_id: crate::ids::WireText,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManifestArtifactKind {
    EngagementManifest,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PassAuthority {
    pub path: PathBuf,
    pub digest: Sha256Digest,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InvestigationAuthority {
    pub executable: PathBuf,
    /// Operator-owned directory containing the canonical Investigation workspace.
    pub case_root: PathBuf,
    pub workspace_root: PathBuf,
    pub import_root: PathBuf,
    /// Operator-owned mode-0700 parent for private bridge staging.
    pub scratch_root: PathBuf,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustedPrincipalSlot {
    pub principal: crate::engagement::Label,
    /// Operator identity or local source responsible for this override.
    pub provenance: crate::ids::WireText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuntimeAuthorityError {
    #[error("verifier runtime authority is missing")]
    Missing,
    #[error("verifier runtime authority conflicts with the selected engagement")]
    Conflict,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifierEvidenceError {
    #[error(transparent)]
    Authority(#[from] RuntimeAuthorityError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

/// The qualified case and the exact manifest/pass pin admitted by the operator.
pub struct VerifierEvidence<'a> {
    evidence: Evidence,
    engagement: EngagementId,
    runtime: &'a VerifierRuntimeAuthority,
}

impl VerifierEvidence<'_> {
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    pub fn engagement(&self) -> &EngagementId {
        &self.engagement
    }

    pub fn manifest(&self) -> &ManifestAuthority {
        &self.runtime.manifest
    }

    pub fn pass_digest(&self) -> &Sha256Digest {
        &self.runtime.pass.digest
    }

    /// Recheck retention and metadata inside a named evidence snapshot.
    pub fn check_manifest(&self) -> Result<(), EvidenceError> {
        let manifest = self.manifest();
        let pin = &manifest.artifact;
        let read = self
            .evidence
            .read_checked(&pin.reference.artifact_id, |artifact| pin.check(artifact))?;
        // Runtime resolution verified the canonical byte sequence and bound
        // its manifest revision and pass digest to the operator's pins.
        if read.bytes != manifest.canonical_bytes {
            return Err(EvidenceError::Integrity);
        }
        Ok(())
    }
}

impl ManifestArtifactPin {
    fn check(&self, retained: &RetainedArtifact) -> Result<(), EvidenceError> {
        if retained.reference != self.reference
            || retained.revision != self.revision
            || retained.size_bytes != self.size_bytes
            || retained.source_id != self.source_id.as_str()
        {
            return Err(EvidenceError::Integrity);
        }
        Ok(())
    }
}

fn retry_manifest_check(
    mut check: impl FnMut() -> Result<(), EvidenceError>,
) -> Result<(), EvidenceError> {
    for _ in 1..3 {
        match check() {
            Err(EvidenceError::ChangedSnapshot) => continue,
            result => return result,
        }
    }
    check()
}

fn valid_runtime(binding: &VerifierRuntimeAuthority) -> bool {
    let artifact = &binding.manifest.artifact;
    if binding
        .registry
        .as_ref()
        .is_some_and(|registry| !registry.intact())
    {
        return false;
    }
    let paths = [
        &binding.pass.path,
        &binding.investigation.executable,
        &binding.investigation.case_root,
        &binding.investigation.workspace_root,
        &binding.investigation.import_root,
        &binding.investigation.scratch_root,
        &binding.teapot.executable,
        &binding.teapot.project,
        &binding.teapot.home,
    ];
    paths
        .into_iter()
        .chain(binding.teapot.config_home.iter())
        .chain(binding.teapot.data_home.iter())
        .chain(binding.teapot.state_home.iter())
        .chain(binding.teapot.cache_home.iter())
        .chain(binding.teapot.runtime_dir.iter())
        .chain(binding.hallpass.iter().map(|hallpass| &hallpass.executable))
        .chain(binding.exploration.iter().flat_map(project_paths))
        .all(|path| {
            path.is_absolute()
                && !path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        })
        && artifact.kind == ManifestArtifactKind::EngagementManifest
        && crate::evidence::full_id(artifact.reference.artifact_id.as_str(), "art_")
        && crate::evidence::full_id(artifact.source_id.as_str(), "src_")
        && artifact.revision > 0
        && artifact.size_bytes == binding.manifest.canonical_bytes.len()
        && artifact.reference.digest == binding.manifest.digest
        && crate::engagement::ManifestRevision::from_canonical_bytes(
            &binding.manifest.canonical_bytes,
            &binding.manifest.digest,
        )
        .is_ok_and(|m| {
            m.revision() == binding.manifest.revision
                && m.pass_digest() == &binding.pass.digest
                && m.target_version() == &binding.target
        })
        // The operator binds the engagement's required tier: shared custody
        // admits at most unconfined separate principals, isolated custody
        // separate principals behind the qualified boundary (plan §3.4).
        && matches!(
            (binding.custody, binding.target_isolation),
            (
                crate::wire::Custody::Shared,
                crate::wire::TargetIsolation::SeparatePrincipalsUnconfined
            ) | (
                crate::wire::Custody::Isolated,
                crate::wire::TargetIsolation::SeparatePrincipals
            )
        )
        // Only an isolated binding names an exploration project, and it is
        // another project than the verifier's (custody ADR, bn-2wdm).
        && binding.exploration.as_ref().is_none_or(|exploration| {
            binding.custody == crate::wire::Custody::Isolated
                && !exploration.project.starts_with(&binding.teapot.project)
                && !binding.teapot.project.starts_with(&exploration.project)
        })
        && binding.principal_slots.iter().all(|(slot, value)| {
            matches!(slot.as_str(), "owner" | "other") && !value.provenance.as_str().is_empty()
        })
        && {
            let mut principals = std::collections::HashSet::new();
            binding
                .principal_slots
                .values()
                .all(|v| principals.insert(&v.principal))
        }
}
/// Every path of a Teapot project binding.
fn project_paths(binding: &TeapotProjectAuthority) -> impl Iterator<Item = &PathBuf> {
    [&binding.executable, &binding.project, &binding.home]
        .into_iter()
        .chain(binding.config_home.iter())
        .chain(binding.data_home.iter())
        .chain(binding.state_home.iter())
        .chain(binding.cache_home.iter())
        .chain(binding.runtime_dir.iter())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Clone)]
struct Config {
    version: u8,
    workspace_id: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Clone, Eq, PartialEq)]
struct Binding {
    version: u8,
    workspace_id: String,
    root: PathBuf,
    config_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    demo_directory: Option<demo::DirectoryIdentity>,
    authority: Authority,
    engagements: BTreeMap<String, Vec<u8>>,
}
impl Binding {
    /// Whether this binding is `base` with only engagements, and verifier
    /// runtimes for those engagements, added. `engagement add` publishes
    /// exactly such a binding; it never changes what `base` already holds.
    fn extends(&self, base: &Binding) -> bool {
        let (a, b) = (&self.authority, &base.authority);
        self.version == base.version
            && self.workspace_id == base.workspace_id
            && self.root == base.root
            && self.config_digest == base.config_digest
            && self.demo_directory == base.demo_directory
            && a.executables == b.executables
            && a.evidence_root == b.evidence_root
            && a.credential_sources == b.credential_sources
            && a.sockets == b.sockets
            && a.teapot_projects == b.teapot_projects
            && a.demo == b.demo
            && b.verifier_runtime
                .iter()
                .all(|(name, runtime)| a.verifier_runtime.get(name) == Some(runtime))
            && a.verifier_runtime
                .keys()
                .all(|name| self.engagements.contains_key(name))
            && base
                .engagements
                .iter()
                .all(|(name, declaration)| self.engagements.get(name) == Some(declaration))
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    config: Vec<u8>,
    binding: Binding,
}

fn valid_authority(a: &Authority) -> bool {
    let ordinary = a
        .executables
        .values()
        .chain(a.evidence_root.iter())
        .chain(a.sockets.values())
        .all(|path| {
            path.is_absolute()
                && !path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        });
    let teapot = a.teapot_projects.values().all(|binding| {
        std::iter::once(&binding.executable)
            .chain(std::iter::once(&binding.project))
            .chain(std::iter::once(&binding.home))
            .chain(binding.config_home.iter())
            .chain(binding.data_home.iter())
            .chain(binding.state_home.iter())
            .chain(binding.cache_home.iter())
            .chain(binding.runtime_dir.iter())
            .all(|path| {
                path.is_absolute()
                    && !path.components().any(|component| {
                        matches!(component, Component::ParentDir | Component::CurDir)
                    })
            })
    });
    ordinary
        && a.demo.as_ref().is_none_or(|authority| {
            authority.ordinary_control().is_some_and(|control| {
                control.socket.is_absolute()
                    && !control
                        .socket
                        .components()
                        .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
            }) || matches!(
                authority,
                DemoAuthority::Evaluator(value) if value.evaluator_owned
            )
        })
        && teapot
        && a.verifier_runtime
            .iter()
            .all(|(name, binding)| valid_name(name) && valid_runtime(binding))
}

/// A validated binding. Merely discovering a configuration never returns one.
pub struct BoundWorkspace {
    pub root: PathBuf,
    pub authority: Authority,
    workspace_id: String,
    engagements: BTreeMap<String, Vec<u8>>,
}
impl BoundWorkspace {
    /// Resolve trusted runtime configuration without opening adapters, files or sockets.
    pub fn resolve_verifier_runtime(
        &self,
        engagement: &str,
    ) -> Result<&VerifierRuntimeAuthority, RuntimeAuthorityError> {
        let declaration = self
            .engagements
            .get(engagement)
            .ok_or(RuntimeAuthorityError::Conflict)?;
        let binding = self
            .authority
            .verifier_runtime
            .get(engagement)
            .ok_or(RuntimeAuthorityError::Missing)?;
        if !valid_runtime(binding) {
            return Err(RuntimeAuthorityError::Conflict);
        }
        let manifest = crate::engagement::ManifestRevision::from_canonical_bytes(
            &binding.manifest.canonical_bytes,
            &binding.manifest.digest,
        )
        .map_err(|_| RuntimeAuthorityError::Conflict)?;
        if manifest.source_digest() != &Sha256Digest::of(declaration)
            || self
                .authority
                .teapot_projects
                .get(manifest.settings().instrument.project.as_str())
                .is_some_and(|passive| passive != &binding.teapot)
            || binding
                .principal_slots
                .values()
                .any(|slot| !manifest.principals().contains_key(&slot.principal))
        {
            return Err(RuntimeAuthorityError::Conflict);
        }
        let mut sessions = std::collections::HashSet::new();
        if binding
            .principal_slots
            .values()
            .any(|slot| !sessions.insert(&manifest.principals()[&slot.principal].session))
        {
            return Err(RuntimeAuthorityError::Conflict);
        }
        Ok(binding)
    }

    /// Reopen the qualified case and validate the retained manifest against the
    /// accepted operator binding. Archived reads do not consult the pass file.
    pub fn open_verifier_evidence(
        &self,
        engagement: &EngagementId,
    ) -> Result<VerifierEvidence<'_>, VerifierEvidenceError> {
        let runtime = self.resolve_verifier_runtime(engagement.as_str())?;
        let evidence = Evidence::open_qualified(&runtime.investigation)?;
        let qualified = VerifierEvidence {
            evidence,
            engagement: engagement.clone(),
            runtime,
        };
        retry_manifest_check(|| qualified.check_manifest())?;
        Ok(qualified)
    }

    /// Open only this workspace's existing local coordination database.
    /// This never initializes, migrates, or reads authority from the tree.
    pub fn open_coordination(&self) -> Result<crate::store::read::ReadStore, WorkspaceError> {
        coordination::open(&self.root, &self.workspace_id)
    }

    /// Open this workspace's already-provisioned coordination database for an
    /// authorized local mutation. The pathname and workspace identity are
    /// rechecked before and after opening just like the read path.
    pub fn open_coordination_writer(&self) -> Result<crate::store::Store, WorkspaceError> {
        coordination::open_write(&self.root, &self.workspace_id)
    }

    /// Scope request keys to this binding's private workspace identity and a
    /// registered engagement, independently of how the workspace was selected.
    pub fn request_scope(
        &self,
        engagement: &crate::ids::EngagementId,
    ) -> Result<crate::store::RequestScope, WorkspaceError> {
        self.select_engagement(Some(engagement.as_str()))?;
        let binding = format!("workspace:{}", self.workspace_id)
            .parse()
            .map_err(|_| WorkspaceError::CoordinationInvalid)?;
        Ok(crate::store::RequestScope::new(engagement.clone(), binding))
    }

    pub fn engagements(&self) -> impl Iterator<Item = &str> {
        self.engagements.keys().map(String::as_str)
    }
    pub fn select_engagement(&self, name: Option<&str>) -> Result<(&str, &[u8]), WorkspaceError> {
        let (key, value) = match name {
            Some(name) => self
                .engagements
                .get_key_value(name)
                .ok_or(WorkspaceError::EngagementNotFound)?,
            None if self.engagements.len() == 1 => self
                .engagements
                .iter()
                .next()
                .ok_or(WorkspaceError::EngagementRequired)?,
            None => return Err(WorkspaceError::EngagementRequired),
        };
        Ok((key, value))
    }

    /// Why `engagement` has no verifier runtime of its own, judged against
    /// the runtimes this workspace already holds. `None` when it resolves one,
    /// or when its own binding conflicts (that is an integrity failure, not a
    /// setup step). Reads only the operator binding; opens nothing.
    pub fn verifier_runtime_mismatch(&self, engagement: &str) -> Option<RuntimeMismatch> {
        match self.resolve_verifier_runtime(engagement) {
            Err(RuntimeAuthorityError::Missing) => (),
            _ => return None,
        }
        let declaration = self.engagements.get(engagement)?;
        Some(match self.shareable_runtime(engagement, declaration) {
            Err(mismatch) => mismatch,
            Ok(candidate) => RuntimeMismatch {
                item: "verifier_runtime".to_owned(),
                runtime_of: Some(candidate.source.to_owned()),
                expected: None,
                found: None,
                repair: format!(
                    "The verifier runtime bound to {} can serve this engagement. Run engagement add again with the same file and --name {engagement} to bind it.",
                    candidate.source
                ),
            },
        })
    }

    /// The first runtime this workspace holds that may serve `declaration`
    /// unchanged, or the first reason none can. Each candidate must itself
    /// resolve, so a conflicting binding is never copied.
    fn shareable_runtime(
        &self,
        engagement: &str,
        declaration: &[u8],
    ) -> Result<SharedRuntime<'_>, RuntimeMismatch> {
        let mut first = None;
        for source in self.authority.verifier_runtime.keys() {
            if source == engagement {
                continue;
            }
            let Ok(runtime) = self.resolve_verifier_runtime(source) else {
                continue;
            };
            match share_runtime(source, runtime, declaration) {
                Ok(manifest) => {
                    return Ok(SharedRuntime {
                        source,
                        runtime,
                        manifest,
                    });
                }
                Err(mismatch) => {
                    first.get_or_insert(mismatch);
                }
            }
        }
        Err(first.unwrap_or_else(|| RuntimeMismatch {
            item: "verifier_runtime".to_owned(),
            runtime_of: None,
            expected: None,
            found: None,
            repair: "This workspace holds no operator-bound verifier runtime. Lead add and verify --plan work; live check and verify need the operator to bind one (scourge demo binds one for its own fixture).".to_owned(),
        }))
    }
}

/// The item that keeps an added engagement from sharing the workspace's
/// verifier runtime, and what the operator does about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuntimeMismatch {
    /// The declaration or setup item that differs, e.g. `engagement.pass`.
    pub item: String,
    /// The engagement whose operator-bound runtime was compared, if any.
    pub runtime_of: Option<String>,
    /// What that runtime holds.
    pub expected: Option<String>,
    /// What the added engagement declares.
    pub found: Option<String>,
    pub repair: String,
}

/// What `engagement add` did about the verifier runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeBinding {
    /// The engagement now shares the runtime bound to the named engagement.
    Bound { source: String },
    /// The engagement already had a runtime; nothing changed.
    AlreadyBound,
    /// The engagement was added (or kept) without a runtime.
    Unbound(RuntimeMismatch),
}

/// An added engagement and what happened to its verifier runtime.
pub struct AddedEngagement {
    pub workspace: BoundWorkspace,
    pub runtime: RuntimeBinding,
}

struct SharedRuntime<'a> {
    source: &'a str,
    runtime: &'a VerifierRuntimeAuthority,
    manifest: crate::engagement::ManifestRevision,
}

fn parse_declaration(bytes: &[u8]) -> Result<EngagementDraft, crate::DeclarationError> {
    if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
        EngagementDraft::parse_json(bytes)
    } else {
        EngagementDraft::parse_toml(bytes)
    }
}

/// Accept `declaration` against an existing runtime's pass pin when it names
/// the same instrument project, pass and target version, and every principal
/// it declares uses a verifier session the runtime's admitted manifest holds,
/// with each operator-bound slot's principal unchanged. Sockets, executables
/// and credential sources all stay the runtime's: the declaration adds none.
fn share_runtime(
    source: &str,
    runtime: &VerifierRuntimeAuthority,
    declaration: &[u8],
) -> Result<crate::engagement::ManifestRevision, RuntimeMismatch> {
    let differs =
        |item: String, expected: Option<String>, found: Option<String>, repair: String| {
            RuntimeMismatch {
                item,
                runtime_of: Some(source.to_owned()),
                expected,
                found,
                repair,
            }
        };
    let held = crate::engagement::ManifestRevision::from_canonical_bytes(
        &runtime.manifest.canonical_bytes,
        &runtime.manifest.digest,
    )
    .map_err(|_| {
        differs(
            "verifier_runtime".to_owned(),
            None,
            None,
            format!("The verifier runtime bound to {source} failed its integrity check. Ask the operator to rebind it."),
        )
    })?;
    let draft = parse_declaration(declaration).map_err(|error| {
        differs(
            error.stanza().to_owned(),
            None,
            None,
            format!("The declaration does not parse: {}.", error.issue()),
        )
    })?;
    let rebind = format!(
        "Change it and add the engagement under a new name, or ask the operator to bind a verifier runtime for it (the runtime bound to {source} cannot serve it)."
    );
    let (ours, theirs) = (draft.settings(), held.settings());
    if ours.instrument != theirs.instrument {
        return Err(differs(
            "engagement.instrument.project".to_owned(),
            Some(theirs.instrument.project.as_str().to_owned()),
            Some(ours.instrument.project.as_str().to_owned()),
            rebind,
        ));
    }
    if ours.pass_ref != theirs.pass_ref {
        return Err(differs(
            "engagement.pass".to_owned(),
            Some(theirs.pass_ref.as_str().to_owned()),
            Some(ours.pass_ref.as_str().to_owned()),
            rebind,
        ));
    }
    if ours.target_version.as_ref() != Some(&runtime.target) {
        return Err(differs(
            "engagement.target_version".to_owned(),
            Some(runtime.target.as_str().to_owned()),
            ours.target_version.as_ref().map(|v| v.as_str().to_owned()),
            rebind,
        ));
    }
    let sessions = held
        .principals()
        .values()
        .filter_map(|principal| principal.verifier_session.as_ref())
        .collect::<std::collections::BTreeSet<_>>();
    for (label, principal) in draft.principals() {
        if let Some(session) = &principal.verifier_session
            && !sessions.contains(session)
        {
            return Err(differs(
                format!("principal.{}.verifier_session", label.as_str()),
                Some(
                    sessions
                        .iter()
                        .map(|session| session.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                Some(session.as_str().to_owned()),
                format!(
                    "Use a verifier session the runtime bound to {source} holds and add the engagement under a new name, or ask the operator to provision this session and bind a runtime for it."
                ),
            ));
        }
    }
    for (slot, bound) in &runtime.principal_slots {
        let expected = &held.principals()[&bound.principal];
        let found = draft.principals().get(&bound.principal);
        if found.is_none_or(|found| {
            found.session != expected.session || found.verifier_session != expected.verifier_session
        }) {
            return Err(differs(
                format!("principal.{}", bound.principal.as_str()),
                Some(format!(
                    "{} (the operator's {} slot) with verifier session {}",
                    bound.principal.as_str(),
                    slot.as_str(),
                    expected
                        .verifier_session
                        .as_ref()
                        .map_or("none", |session| session.as_str())
                )),
                found.map(|found| {
                    found
                        .verifier_session
                        .as_ref()
                        .map_or("no verifier session", |session| session.as_str())
                        .to_owned()
                }),
                format!(
                    "Declare principal {} with the sessions the operator bound to the {} slot and add the engagement under a new name, or ask the operator to rebind that slot.",
                    bound.principal.as_str(),
                    slot.as_str()
                ),
            ));
        }
    }
    let pass_ref = ours.pass_ref.clone();
    let manifest = draft
        .accept(crate::engagement::PassPin {
            reference: &pass_ref,
            digest: &runtime.pass.digest,
        })
        .map_err(|error| {
            differs(
                error.stanza().to_owned(),
                None,
                None,
                format!(
                    "The declaration does not validate against the runtime's pass pin: {}.",
                    error.issue()
                ),
            )
        })?;
    Ok(manifest)
}

/// Retain an accepted manifest in the runtime's qualified evidence case, or
/// reread the one an interrupted add already retained, and return its pin.
fn retain_runtime_manifest(
    runtime: &VerifierRuntimeAuthority,
    manifest: &crate::engagement::ManifestRevision,
    retained: Option<&crate::ids::ArtifactId>,
) -> Result<ManifestArtifactPin, EvidenceError> {
    let evidence = Evidence::open_qualified(&runtime.investigation)?;
    let id = match retained {
        Some(id) => id.clone(),
        None => {
            let capture = evidence.capture(&crate::ids::RunId::generate())?;
            evidence.attach(&capture, 1, "engagement", manifest.canonical_bytes())?;
            let completed = evidence.finalize(
                &capture,
                Some(1),
                crate::evidence::Completion::Complete,
                &["engagement"],
            )?;
            let [original] = completed.original_artifacts.as_slice() else {
                return Err(EvidenceError::Integrity);
            };
            original.artifact.artifact_id.clone()
        }
    };
    let read = evidence.read_json(&id)?;
    if read.artifact.reference.digest != *manifest.digest()
        || read.bytes != manifest.canonical_bytes()
    {
        return Err(EvidenceError::Integrity);
    }
    Ok(ManifestArtifactPin {
        kind: ManifestArtifactKind::EngagementManifest,
        reference: read.artifact.reference,
        revision: read.artifact.revision,
        size_bytes: read.artifact.size_bytes,
        source_id: read
            .artifact
            .source_id
            .parse()
            .map_err(|_| EvidenceError::Integrity)?,
    })
}

type RetainManifest<'a> = dyn FnMut(
        &VerifierRuntimeAuthority,
        &crate::engagement::ManifestRevision,
        Option<&crate::ids::ArtifactId>,
    ) -> Result<ManifestArtifactPin, EvidenceError>
    + 'a;

fn valid_engagement(bytes: &[u8]) -> bool {
    parse_declaration(bytes).and_then(|d| d.validate()).is_ok()
}
fn valid_name(name: &str) -> bool {
    name.parse::<crate::ids::EngagementId>().is_ok()
}
fn read_limited(mut f: File) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut f).take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(std::io::Error::other("file too large"));
    }
    Ok(bytes)
}
fn nofollow_file(dir: &File, name: &str) -> std::io::Result<File> {
    Ok(File::from(rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?))
}
fn open_dir(path: &Path) -> std::io::Result<File> {
    if !path.is_absolute() {
        return Err(std::io::Error::other("absolute path required"));
    }
    let mut dir = File::open("/")?;
    for part in path.components() {
        match part {
            Component::RootDir => (),
            Component::Normal(name) => {
                dir = File::from(rfs::openat(
                    &dir,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?)
            }
            _ => return Err(std::io::Error::other("invalid path component")),
        }
    }
    Ok(dir)
}
fn state_dir_with<F>(state: &Path, create: bool, hook: &mut F) -> std::io::Result<File>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    let parent = open_dir(state)?;
    if create {
        match rfs::mkdirat(&parent, "scourge", Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {
                hook("state_parent_flush")?;
                rfs::fsync(&parent)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let dir = File::from(rfs::openat(
        &parent,
        "scourge",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let stat = rfs::fstat(&dir)?;
    if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o077 != 0 {
        return Err(std::io::Error::other(
            "unsafe state directory ownership or permissions",
        ));
    }
    Ok(dir)
}
#[cfg(test)]
fn state_dir(state: &Path, create: bool) -> std::io::Result<File> {
    state_dir_with(state, create, &mut |_| Ok(()))
}
fn key(root: &Path, config: &[u8]) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut material = root.as_os_str().as_bytes().to_vec();
    material.push(0);
    material.extend_from_slice(config);
    Sha256Digest::of(&material).as_str().to_owned()
}
fn atomic_write_with<F>(
    dir: &File,
    name: &str,
    bytes: &[u8],
    exclusive: bool,
    stage: &str,
    hook: &mut F,
) -> std::io::Result<()>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    let temp = format!(".{}.tmp", Uuid::new_v4());
    let fd = rfs::openat(
        dir,
        temp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let mut file = File::from(fd);
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        if exclusive {
            rfs::renameat_with(dir, temp.as_str(), dir, name, rfs::RenameFlags::NOREPLACE)?;
        } else {
            rfs::renameat(dir, temp.as_str(), dir, name)?;
        }
        hook(stage)?;
        rfs::fsync(dir)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = rfs::unlinkat(dir, temp.as_str(), rfs::AtFlags::empty());
    }
    result
}
#[cfg(test)]
fn atomic_write(dir: &File, name: &str, bytes: &[u8], exclusive: bool) -> std::io::Result<()> {
    atomic_write_with(dir, name, bytes, exclusive, "flush", &mut |_| Ok(()))
}
// A pending record is operator-owned and survives a crash. It fixes the identity
// and exact input before either public config or final binding is published.
fn pending_key(root: &Path) -> String {
    format!("pending-{}", key(root, b"init-v1"))
}
fn read_private(dir: &File, name: &str) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let file = nofollow_file(dir, name)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(std::io::Error::other("unsafe private file"));
    }
    read_limited(file)
}
fn contains_dir(ancestor: &File, descendant: &File) -> std::io::Result<bool> {
    let target = rfs::fstat(ancestor)?;
    let mut current = descendant.try_clone()?;
    loop {
        let stat = rfs::fstat(&current)?;
        if stat.st_dev == target.st_dev && stat.st_ino == target.st_ino {
            return Ok(true);
        }
        let parent = File::from(rfs::openat(
            &current,
            "..",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let upper = rfs::fstat(&parent)?;
        if stat.st_dev == upper.st_dev && stat.st_ino == upper.st_ino {
            return Ok(false);
        }
        current = parent;
    }
}
// Compare opened identities, and retain those exact handles for all accesses.
fn independent_state(root: &File, state: &File) -> Result<(), WorkspaceError> {
    if contains_dir(root, state)? || contains_dir(state, root)? {
        return Err(WorkspaceError::Unbound);
    }
    Ok(())
}
fn config_bytes(config: &Config) -> std::io::Result<Vec<u8>> {
    Ok(toml::to_string(config)
        .map_err(|_| std::io::Error::other("config serialization"))?
        .into_bytes())
}
fn publish_same<F>(
    dir: &File,
    name: &str,
    bytes: &[u8],
    private: bool,
    stage: &str,
    hook: &mut F,
) -> Result<(), WorkspaceError>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    match atomic_write_with(dir, name, bytes, true, stage, hook) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = if private {
                read_private(dir, name).map_err(|_| WorkspaceError::Unbound)?
            } else {
                let file = nofollow_file(dir, name).map_err(|_| WorkspaceError::Unbound)?;
                if !file
                    .metadata()
                    .map_err(|_| WorkspaceError::Unbound)?
                    .is_file()
                {
                    return Err(WorkspaceError::Unbound);
                }
                read_limited(file).map_err(|_| WorkspaceError::Unbound)?
            };
            if existing != bytes {
                return Err(WorkspaceError::Unbound);
            }
            hook(stage)?;
            rfs::fsync(dir).map_err(std::io::Error::from)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}
/// Create a workspace and binding. An identical retry completes an interrupted
/// init using a private durable intent. Existing unrelated files are not replaced.
pub fn init(
    root: &Path,
    state: &Path,
    name: &str,
    declaration: &[u8],
    authority: Authority,
) -> Result<BoundWorkspace, WorkspaceError> {
    init_with_hook(root, state, name, declaration, authority, |_| Ok(())).map(|(bound, _)| bound)
}

/// Create a workspace whose binding already holds an operator-provisioned
/// verifier runtime for `name` (`scourge init --runtime`). The runtime must
/// resolve against the declaration, and its retained manifest becomes the
/// engagement's first coordination revision, as the demo's does. With
/// `guide`, the optional managed block is installed after the binding.
pub fn init_bound(
    root: &Path,
    state: &Path,
    name: &str,
    declaration: &[u8],
    authority: Authority,
    guide: bool,
) -> Result<
    (
        BoundWorkspace,
        Option<Result<managed_guide::Receipt, managed_guide::Error>>,
    ),
    WorkspaceError,
> {
    check_declaration(name, declaration)?;
    let runtime = authority
        .verifier_runtime
        .get(name)
        .ok_or(WorkspaceError::Unbound)?;
    let manifest = crate::engagement::ManifestRevision::from_canonical_bytes(
        &runtime.manifest.canonical_bytes,
        &runtime.manifest.digest,
    )
    .map_err(|_| WorkspaceError::Unbound)?;
    if manifest.source_digest() != &Sha256Digest::of(declaration) || !valid_runtime(runtime) {
        return Err(WorkspaceError::Unbound);
    }
    let initial = (
        name.parse()
            .map_err(|_| WorkspaceError::InvalidEngagement)?,
        runtime.manifest.artifact.reference.clone(),
        runtime.pass.digest.clone(),
    );
    let (bound, dir) = init_with_manifest(
        root,
        state,
        name,
        declaration,
        authority,
        Some(&initial),
        &mut |_| Ok(()),
    )?;
    bound
        .resolve_verifier_runtime(name)
        .map_err(|_| WorkspaceError::Unbound)?;
    let receipt = guide.then(|| managed_guide::install(&dir));
    Ok((bound, receipt))
}

fn init_with_hook<F>(
    root: &Path,
    state: &Path,
    name: &str,
    declaration: &[u8],
    authority: Authority,
    mut hook: F,
) -> Result<(BoundWorkspace, File), WorkspaceError>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    init_with_manifest(root, state, name, declaration, authority, None, &mut hook)
}

type InitialManifest = (EngagementId, crate::wire::Artifact, Sha256Digest);

fn init_with_manifest(
    root: &Path,
    state: &Path,
    name: &str,
    declaration: &[u8],
    authority: Authority,
    manifest: Option<&InitialManifest>,
    hook: &mut impl FnMut(&str) -> std::io::Result<()>,
) -> Result<(BoundWorkspace, File), WorkspaceError> {
    check_declaration(name, declaration)?;
    if !valid_authority(&authority) {
        return Err(WorkspaceError::Unbound);
    }
    fs::create_dir_all(root)?;
    let root = fs::canonicalize(root)?;
    let root_dir = open_dir(&root)?;
    let sd = state_dir_with(state, true, hook)?;
    independent_state(&root_dir, &sd)?;
    hook("directories_checked")?;
    independent_state(&root_dir, &sd)?;
    let pending_name = pending_key(&root);
    // Ordinary initialization and demo setup publish their claims while
    // holding the same root-derived reservation lock.
    let _claim = demo::reserve_ordinary(&root, &sd)?;
    hook("claim")?;
    let mut engagements = BTreeMap::new();
    engagements.insert(name.to_owned(), declaration.to_vec());
    let config = Config {
        version: 1,
        workspace_id: Uuid::new_v4().to_string(),
    };
    let bytes = config_bytes(&config)?;
    let binding = Binding {
        version: 1,
        workspace_id: config.workspace_id,
        root: root.clone(),
        config_digest: Sha256Digest::of(&bytes).as_str().to_owned(),
        demo_directory: None,
        authority: authority.clone(),
        engagements: engagements.clone(),
    };
    let proposed = Pending {
        config: bytes,
        binding,
    };
    let encoded = serde_json::to_vec(&proposed).map_err(std::io::Error::other)?;
    let final_encoded = serde_json::to_vec(&proposed.binding).map_err(std::io::Error::other)?;
    if encoded.len() as u64 > LIMIT || final_encoded.len() as u64 > LIMIT {
        return Err(WorkspaceError::InvalidEngagement);
    }
    // An existing config is never adopted without an already published intent.
    match nofollow_file(&root_dir, CONFIG) {
        Ok(_) => {
            read_private(&sd, &pending_name).map_err(|_| WorkspaceError::Unbound)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(WorkspaceError::Unbound),
    }
    match atomic_write_with(&sd, &pending_name, &encoded, true, "intent_flush", hook) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            hook("intent_flush")?;
            rfs::fsync(&sd).map_err(std::io::Error::from)?;
        }
        Err(e) => return Err(e.into()),
    }
    hook("intent")?;
    let pending: Pending = crate::wire::from_slice(
        &read_private(&sd, &pending_name).map_err(|_| WorkspaceError::Unbound)?,
    )
    .map_err(|_| WorkspaceError::Unbound)?;
    let cfg: Config =
        toml::from_str(std::str::from_utf8(&pending.config).map_err(|_| WorkspaceError::Unbound)?)
            .map_err(|_| WorkspaceError::Unbound)?;
    let b = &pending.binding;
    if cfg.version != 1
        || Uuid::parse_str(&cfg.workspace_id).is_err()
        || cfg.workspace_id != b.workspace_id
        || b.version != 1
        || b.root != root
        || b.config_digest != Sha256Digest::of(&pending.config).as_str()
        || b.authority != authority
        || b.engagements != engagements
    {
        return Err(WorkspaceError::Unbound);
    }
    let serialized = serde_json::to_vec(b).map_err(std::io::Error::other)?;
    if serialized.len() as u64 > LIMIT {
        return Err(WorkspaceError::InvalidEngagement);
    }
    coordination::provision(
        &root,
        &root_dir,
        &b.workspace_id,
        b.engagements.keys(),
        manifest,
        hook,
    )?;
    publish_same(
        &sd,
        &key(&root, &pending.config),
        &serialized,
        true,
        "binding_flush",
        hook,
    )?;
    hook("binding")?;
    publish_same(
        &root_dir,
        CONFIG,
        &pending.config,
        false,
        "config_flush",
        hook,
    )?;
    hook("config")?;
    Ok((
        BoundWorkspace {
            root,
            authority,
            workspace_id: b.workspace_id.clone(),
            engagements,
        },
        root_dir,
    ))
}
fn discover_with<F>(start: &Path, mut lookup: F) -> Result<PathBuf, WorkspaceError>
where
    F: FnMut(&Path) -> std::io::Result<()>,
{
    for path in start.ancestors() {
        match lookup(path) {
            Ok(()) => return Ok(path.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(WorkspaceError::Unbound),
        }
    }
    Err(WorkspaceError::Unbound)
}
/// Resolve explicit root or nearest configuration, then validate the independent
/// operator binding. No adapter, credential, socket or evidence access occurs.
pub fn select(
    start: &Path,
    explicit: Option<&Path>,
    state: &Path,
) -> Result<BoundWorkspace, WorkspaceError> {
    select_with_hook(start, explicit, state, || Ok(()))
}
fn select_with_hook<F>(
    start: &Path,
    explicit: Option<&Path>,
    state: &Path,
    mut hook: F,
) -> Result<BoundWorkspace, WorkspaceError>
where
    F: FnMut() -> std::io::Result<()>,
{
    let root = if let Some(root) = explicit {
        fs::canonicalize(root).map_err(|_| WorkspaceError::Unbound)?
    } else {
        let start = fs::canonicalize(start).map_err(|_| WorkspaceError::Unbound)?;
        discover_with(&start, |path| {
            path.join(CONFIG).symlink_metadata().map(|_| ())
        })?
    };
    let dir = open_dir(&root).map_err(|_| WorkspaceError::Unbound)?;
    let sd = state_dir_with(state, false, &mut |_| Ok(())).map_err(|_| WorkspaceError::Unbound)?;
    independent_state(&dir, &sd).map_err(|_| WorkspaceError::Unbound)?;
    hook().map_err(|_| WorkspaceError::Unbound)?;
    independent_state(&dir, &sd).map_err(|_| WorkspaceError::Unbound)?;
    let (binding, _) = read_binding(&root, &dir, &sd)?;
    Ok(BoundWorkspace {
        root,
        authority: binding.authority,
        workspace_id: binding.workspace_id,
        engagements: binding.engagements,
    })
}
fn read_binding(root: &Path, dir: &File, sd: &File) -> Result<(Binding, String), WorkspaceError> {
    let config_file = nofollow_file(dir, CONFIG).map_err(|_| WorkspaceError::Unbound)?;
    if !config_file
        .metadata()
        .map_err(|_| WorkspaceError::Unbound)?
        .is_file()
    {
        return Err(WorkspaceError::Unbound);
    }
    let bytes = read_limited(config_file).map_err(|_| WorkspaceError::Unbound)?;
    let config: Config =
        toml::from_str(std::str::from_utf8(&bytes).map_err(|_| WorkspaceError::Unbound)?)
            .map_err(|_| WorkspaceError::Unbound)?;
    if config.version != 1 || Uuid::parse_str(&config.workspace_id).is_err() {
        return Err(WorkspaceError::Unbound);
    }
    let binding_key = key(root, &bytes);
    let file = nofollow_file(sd, &binding_key).map_err(|_| WorkspaceError::Unbound)?;
    let metadata = file.metadata().map_err(|_| WorkspaceError::Unbound)?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(WorkspaceError::Unbound);
    }
    let binding: Binding =
        crate::wire::from_slice(&read_limited(file).map_err(|_| WorkspaceError::Unbound)?)
            .map_err(|_| WorkspaceError::Unbound)?;
    if binding.version != 1
        || binding.workspace_id != config.workspace_id
        || binding.root != root
        || binding.config_digest != Sha256Digest::of(&bytes).as_str()
        || binding.demo_directory.is_some() != binding.authority.demo.is_some()
        || binding.demo_directory.is_some_and(|identity| {
            demo::DirectoryIdentity::read(dir).map_or(true, |actual| actual != identity)
        })
        || !valid_authority(&binding.authority)
        || binding.engagements.is_empty()
        || binding
            .engagements
            .iter()
            .any(|(name, value)| !valid_name(name) || !valid_engagement(value))
    {
        return Err(WorkspaceError::Unbound);
    }
    Ok((binding, binding_key))
}

/// Add an explicitly named, validated engagement. When the workspace
/// already holds an operator-bound verifier runtime that can serve the new
/// declaration unchanged (same instrument project, pass and target version,
/// held verifier sessions and operator slots), the engagement shares it: its
/// manifest is retained in that runtime's evidence case, recorded as the
/// engagement's first coordination revision, and published in the same
/// atomic binding write as the engagement itself. Otherwise the engagement
/// is added without a runtime and the result names the item that differs.
/// Concurrent additions serialize on the operator-state lock.
pub fn add_engagement(
    start: &Path,
    explicit: Option<&Path>,
    state: &Path,
    name: &str,
    declaration: &[u8],
) -> Result<AddedEngagement, WorkspaceError> {
    add_engagement_with(
        start,
        explicit,
        state,
        name,
        declaration,
        &mut retain_runtime_manifest,
        |_| Ok(()),
    )
}
#[cfg(test)]
fn add_engagement_with_hook<F>(
    start: &Path,
    explicit: Option<&Path>,
    state: &Path,
    name: &str,
    declaration: &[u8],
    hook: F,
) -> Result<AddedEngagement, WorkspaceError>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    add_engagement_with(
        start,
        explicit,
        state,
        name,
        declaration,
        &mut retain_runtime_manifest,
        hook,
    )
}
fn add_engagement_with<F>(
    start: &Path,
    explicit: Option<&Path>,
    state: &Path,
    name: &str,
    declaration: &[u8],
    retain: &mut RetainManifest<'_>,
    mut hook: F,
) -> Result<AddedEngagement, WorkspaceError>
where
    F: FnMut(&str) -> std::io::Result<()>,
{
    check_declaration(name, declaration)?;
    let selected = select(start, explicit, state)?;
    let root = selected.root;
    let dir = open_dir(&root).map_err(|_| WorkspaceError::Unbound)?;
    let sd = state_dir_with(state, false, &mut |_| Ok(())).map_err(|_| WorkspaceError::Unbound)?;
    independent_state(&dir, &sd)?;
    let lock = File::from(
        rfs::openat(
            &sd,
            "engagement.lock",
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(std::io::Error::from)?,
    );
    use std::os::unix::fs::MetadataExt;
    let meta = lock.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(WorkspaceError::Unbound);
    }
    let _lock = crate::flock::Flock::acquire(lock, rfs::FlockOperation::LockExclusive)
        .map_err(std::io::Error::from)?;
    independent_state(&dir, &sd)?;
    let (mut binding, binding_key) = read_binding(&root, &dir, &sd)?;
    let existing = binding.engagements.get(name);
    if existing.is_some_and(|old| old != declaration) {
        return Err(WorkspaceError::Unbound);
    }
    let published = existing.is_some();
    binding
        .engagements
        .insert(name.to_owned(), declaration.to_vec());
    // The new row is unavailable to readers until the binding publishes its
    // name. An interrupted publish can be retried without replacing existing
    // coordination state.
    coordination::provision(
        &root,
        &dir,
        &binding.workspace_id,
        binding.engagements.keys(),
        None,
        &mut hook,
    )?;
    let runtime = if binding.authority.verifier_runtime.contains_key(name) {
        RuntimeBinding::AlreadyBound
    } else {
        let view = BoundWorkspace {
            root: root.clone(),
            authority: binding.authority.clone(),
            workspace_id: binding.workspace_id.clone(),
            engagements: binding.engagements.clone(),
        };
        match bind_shared_runtime(&view, name, declaration, retain)? {
            Ok((source, runtime)) => {
                binding
                    .authority
                    .verifier_runtime
                    .insert(name.to_owned(), runtime);
                RuntimeBinding::Bound { source }
            }
            Err(mismatch) => RuntimeBinding::Unbound(mismatch),
        }
    };
    if published && !matches!(runtime, RuntimeBinding::Bound { .. }) {
        hook("binding_flush")?;
        rfs::fsync(&sd).map_err(std::io::Error::from)?;
    } else {
        if !valid_authority(&binding.authority) {
            return Err(WorkspaceError::Unbound);
        }
        let encoded = serde_json::to_vec(&binding).map_err(std::io::Error::other)?;
        if encoded.len() as u64 > LIMIT {
            return Err(WorkspaceError::InvalidEngagement);
        }
        // One rename publishes the engagement and its runtime together.
        atomic_write_with(
            &sd,
            &binding_key,
            &encoded,
            false,
            "binding_flush",
            &mut hook,
        )?;
    }
    Ok(AddedEngagement {
        workspace: BoundWorkspace {
            root,
            authority: binding.authority,
            workspace_id: binding.workspace_id,
            engagements: binding.engagements,
        },
        runtime,
    })
}

/// Build the runtime `name` would share, recording its manifest as the
/// engagement's first coordination revision. An earlier interrupted attempt
/// that recorded the same manifest is resumed; a different recorded
/// manifest leaves the engagement unbound.
#[allow(clippy::type_complexity)]
fn bind_shared_runtime(
    view: &BoundWorkspace,
    name: &str,
    declaration: &[u8],
    retain: &mut RetainManifest<'_>,
) -> Result<Result<(String, VerifierRuntimeAuthority), RuntimeMismatch>, WorkspaceError> {
    let shared = match view.shareable_runtime(name, declaration) {
        Ok(value) => value,
        Err(mismatch) => return Ok(Err(mismatch)),
    };
    let engagement: EngagementId = name
        .parse()
        .map_err(|_| WorkspaceError::InvalidEngagement)?;
    let mut store = view.open_coordination_writer()?;
    let recorded = store.engagement_manifest_rows(&engagement)?;
    let manifest = &shared.manifest;
    let unbound = |item: &str, repair: String| {
        Ok(Err(RuntimeMismatch {
            item: item.to_owned(),
            runtime_of: Some(shared.source.to_owned()),
            expected: None,
            found: None,
            repair,
        }))
    };
    let resumed = match recorded.as_slice() {
        [] => None,
        [(1, artifact, pass)]
            if artifact.digest == *manifest.digest() && pass == &shared.runtime.pass.digest =>
        {
            Some(artifact.artifact_id.clone())
        }
        _ => {
            return unbound(
                "coordination.manifest",
                format!(
                    "The coordination store already records a different manifest for {name}. Add the engagement under a new name."
                ),
            );
        }
    };
    let pin = match retain(shared.runtime, manifest, resumed.as_ref()) {
        Ok(pin) => pin,
        Err(_) => {
            return unbound(
                "evidence",
                format!(
                    "Could not retain the manifest in the evidence case of the runtime bound to {}. Run engagement add again with the same file and --name {name}.",
                    shared.source
                ),
            );
        }
    };
    if resumed.is_none() {
        store.append_manifest(&engagement, &pin.reference, &shared.runtime.pass.digest)?;
    }
    let mut runtime = shared.runtime.clone();
    runtime.manifest = ManifestAuthority {
        revision: manifest.revision(),
        digest: manifest.digest().clone(),
        canonical_bytes: manifest.canonical_bytes().to_vec(),
        artifact: pin,
    };
    runtime.target = manifest.target_version().clone();
    if !valid_runtime(&runtime) {
        return Err(WorkspaceError::Unbound);
    }
    Ok(Ok((shared.source.to_owned(), runtime)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    const ENGAGEMENT: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("workspace");
        let state = tmp.path().join("state");
        fs::create_dir(&state).unwrap();
        (tmp, root, state)
    }
    fn binding_file(root: &Path, state: &Path) -> PathBuf {
        let config = fs::read(root.join(CONFIG)).unwrap();
        state.join("scourge").join(key(root, &config))
    }
    #[test]
    fn init_select_and_invalid_binding() {
        let (_tmp, root, state) = setup();
        init(&root, &state, "first", ENGAGEMENT, Authority::default()).unwrap();
        let nested = root.join("nested");
        fs::create_dir(&nested).unwrap();
        let bound = select(&nested, None, &state).unwrap();
        assert_eq!(bound.root, root);
        assert_eq!(bound.select_engagement(None).unwrap().0, "first");
        assert_eq!(
            bound
                .select_engagement(Some("missing"))
                .err()
                .unwrap()
                .code(),
            ErrorCode::ObjectNotFound
        );
        let binding = binding_file(&root, &state);
        fs::write(&binding, b"{}").unwrap();
        assert_eq!(
            select(&nested, None, &state).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
    }
    #[test]
    fn two_engagements_require_explicit_selection() {
        let (_tmp, root, state) = setup();
        init(&root, &state, "first", ENGAGEMENT, Authority::default()).unwrap();
        let path = binding_file(&root, &state);
        let mut binding: Binding = crate::wire::from_slice(&fs::read(&path).unwrap()).unwrap();
        binding
            .engagements
            .insert("second".into(), ENGAGEMENT.to_vec());
        atomic_write(
            &state_dir(&state, false).unwrap(),
            path.file_name().unwrap().to_str().unwrap(),
            &serde_json::to_vec(&binding).unwrap(),
            false,
        )
        .unwrap();
        let bound = select(&root, Some(&root), &state).unwrap();
        assert_eq!(
            bound.engagements().collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert_eq!(
            bound.select_engagement(None).err().unwrap().code(),
            ErrorCode::EngagementRequired
        );
        assert_eq!(bound.select_engagement(Some("second")).unwrap().0, "second");
    }
    #[test]
    fn hostile_nested_config_cannot_grant_authority_or_follow_symlinks() {
        let (tmp, root, state) = setup();
        init(&root, &state, "first", ENGAGEMENT, Authority::default()).unwrap();
        let nested = root.join("hostile");
        fs::create_dir(&nested).unwrap();
        let sentinel = tmp.path().join("sentinel");
        let foreign = tmp.path().join("foreign");
        fs::write(&foreign, b"foreign secret").unwrap();
        symlink(&foreign, nested.join("evidence")).unwrap();
        fs::write(
            nested.join(CONFIG),
            format!(
                "version = 1\nworkspace_id = \"{}\"\nadapter = \"{}\"\nevidence_root = \"{}\"\n",
                Uuid::new_v4(),
                sentinel.display(),
                nested.join("evidence").display()
            ),
        )
        .unwrap();
        assert_eq!(
            select(&nested, None, &state).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
        assert!(!sentinel.exists());
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign secret");
        assert!(
            select(&nested, Some(&root), &state)
                .unwrap()
                .authority
                .evidence_root
                .is_none()
        );
        fs::remove_file(nested.join(CONFIG)).unwrap();
        symlink(root.join(CONFIG), nested.join(CONFIG)).unwrap();
        assert_eq!(
            select(&nested, None, &state).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
        let binding = binding_file(&root, &state);
        fs::remove_file(&binding).unwrap();
        symlink(&foreign, &binding).unwrap();
        assert_eq!(
            select(&root, None, &state).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
    }
    #[test]
    fn rejects_bad_engagement_and_unsafe_state() {
        let (tmp, root, state) = setup();
        assert_eq!(
            init(&root, &state, "bad", b"{}", Authority::default())
                .err()
                .unwrap()
                .code(),
            ErrorCode::SchemaInvalid
        );
        assert!(!root.exists());
        init(&root, &state, "ok", ENGAGEMENT, Authority::default()).unwrap();
        fs::set_permissions(state.join("scourge"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            select(&root, None, &state).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
        let alias = tmp.path().join("alias");
        symlink(&state, &alias).unwrap();
        assert_eq!(
            select(&root, None, &alias).err().unwrap().code(),
            ErrorCode::WorkspaceUnbound
        );
    }
}

#[cfg(test)]
mod regression_repro {
    use super::*;
    const E: &[u8] = include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let r = t.path().join("root");
        let s = t.path().join("state");
        fs::create_dir(&s).unwrap();
        (t, r, s)
    }
    #[test]
    fn repro_overlap() {
        let (_t, _r, state) = setup();
        let root = state.join("scourge");
        fs::create_dir(&root).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(init(&root, &state, "e", E, Authority::default()).is_err());
    }
    #[test]
    fn repro_relative_authority() {
        let (_t, root, state) = setup();
        let mut a = Authority::default();
        a.executables.insert("adapter".into(), "./evil".into());
        assert!(init(&root, &state, "e", E, a).is_err());
    }
    #[test]
    fn repro_retry_after_config() {
        let (_t, root, state) = setup();
        init(&root, &state, "e", E, Authority::default()).unwrap();
        let cfg = fs::read(root.join(CONFIG)).unwrap();
        fs::remove_file(state.join("scourge").join(key(&root, &cfg))).unwrap();
        assert!(init(&root, &state, "e", E, Authority::default()).is_ok());
    }
    #[test]
    fn repro_oversized_binding() {
        let (_t, root, state) = setup();
        let mut input = E.to_vec();
        input.extend_from_slice(b"\n#");
        input.extend(std::iter::repeat_n(120, 300_000));
        input.push(10);
        let result = init(&root, &state, "e", &input, Authority::default());
        assert!(result.is_err() || select(&root, None, &state).is_ok());
    }
    #[test]
    fn repro_discovery_error_is_not_absence() {
        let mut calls = 0;
        let result = discover_with(Path::new("/near/child"), |_| {
            calls += 1;
            if calls == 1 {
                Err(std::io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        });
        assert!(matches!(result, Err(WorkspaceError::Unbound)));
        assert_eq!(calls, 1);
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    const E: &[u8] = include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("work");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        (temp, root, state)
    }
    #[test]
    fn retries_after_each_durable_publication_and_preserves_foreign_config() {
        for stage in ["intent", "binding", "config"] {
            let (_temp, root, state) = setup();
            let error = init_with_hook(&root, &state, "one", E, Authority::default(), |point| {
                if stage == point {
                    Err(std::io::Error::other("injected interruption"))
                } else {
                    Ok(())
                }
            });
            assert!(error.is_err());
            init(&root, &state, "one", E, Authority::default()).unwrap();
            assert!(select(&root, None, &state).is_ok());
            assert!(init(&root, &state, "different", E, Authority::default()).is_err());
        }
        let (_temp, root, state) = setup();
        fs::create_dir(&root).unwrap();
        fs::write(root.join(CONFIG), b"foreign config").unwrap();
        assert!(init(&root, &state, "one", E, Authority::default()).is_err());
        assert_eq!(fs::read(root.join(CONFIG)).unwrap(), b"foreign config");
    }
    #[test]
    fn overlap_rejected_in_both_directions() {
        let (_temp, root, state) = setup();
        let store = state.join("scourge");
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
        for path in [&state, &store, &store.join("child")] {
            assert!(init(path, &state, "one", E, Authority::default()).is_err());
        }
        init(&root, &state, "one", E, Authority::default()).unwrap();
        assert!(select(&root, Some(&store), &state).is_err());
    }
    #[test]
    fn each_relative_locator_is_rejected_on_init_and_binding_readback() {
        for field in 0..3 {
            let (_temp, root, state) = setup();
            let mut authority = Authority::default();
            match field {
                0 => {
                    authority
                        .executables
                        .insert("tool".into(), "relative/tool".into());
                }
                1 => authority.evidence_root = Some("../evidence".into()),
                _ => {
                    authority
                        .sockets
                        .insert("broker".into(), "broker.sock".into());
                }
            }
            assert!(init(&root, &state, "one", E, authority.clone()).is_err());
            init(&root, &state, "one", E, Authority::default()).unwrap();
            let config = fs::read(root.join(CONFIG)).unwrap();
            let path = state.join("scourge").join(key(&root, &config));
            let mut binding: Binding = crate::wire::from_slice(&fs::read(&path).unwrap()).unwrap();
            binding.authority = authority;
            fs::write(path, serde_json::to_vec(&binding).unwrap()).unwrap();
            assert!(select(&root, None, &state).is_err());
        }
    }
    #[test]
    fn bounded_encoding_rejects_before_publishing_and_smaller_input_survives_restart() {
        let (_temp, root, state) = setup();
        let mut oversized = E.to_vec();
        oversized.extend_from_slice(b"\n#");
        oversized.extend(std::iter::repeat_n(120, 300_000));
        oversized.push(10);
        assert!(init(&root, &state, "one", &oversized, Authority::default()).is_err());
        assert!(!root.join(CONFIG).exists());
        let mut smaller = E.to_vec();
        smaller.extend_from_slice(b"\n#");
        smaller.extend(std::iter::repeat_n(120, 100_000));
        smaller.push(10);
        init(&root, &state, "one", &smaller, Authority::default()).unwrap();
        assert!(select(&root, None, &state).is_ok());
    }
    #[test]
    fn fifo_config_is_never_read() {
        let (_temp, root, state) = setup();
        fs::create_dir(&root).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(root.join(CONFIG))
            .status()
            .unwrap();
        assert!(status.success());
        let dir = open_dir(&root).unwrap();
        let fd = rfs::openat(
            &dir,
            CONFIG,
            OFlags::RDWR | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        let mut fifo = File::from(fd);
        fifo.write_all(b"foreign bytes").unwrap();
        assert!(select(&root, None, &state).is_err());
        let mut remaining = [0; 13];
        fifo.read_exact(&mut remaining).unwrap();
        assert_eq!(&remaining, b"foreign bytes");
    }
}

#[cfg(test)]
mod remaining_repro {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    const E: &[u8] = include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
    #[test]
    fn engagement_names_follow_frozen_identity_contract() {
        for value in [
            "",
            "my.engagement",
            "space name",
            "a/b",
            "\0",
            "Ω",
            &"x".repeat(100),
        ] {
            assert_eq!(
                valid_name(value),
                value.parse::<crate::ids::EngagementId>().is_ok()
            );
        }
    }
    #[test]
    fn add_retry_flushes_after_visible_rename() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        init(&root, &state, "one", E, Authority::default()).unwrap();
        let fail = |stage: &str| {
            if stage == "binding_flush" {
                Err(std::io::Error::other("injected fsync failure"))
            } else {
                Ok(())
            }
        };
        assert!(add_engagement_with_hook(&root, None, &state, "two", E, fail).is_err());
        assert!(add_engagement_with_hook(&root, None, &state, "two", E, fail).is_err());
        add_engagement(&root, None, &state, "two", E).unwrap();
        assert!(
            select(&root, None, &state)
                .unwrap()
                .select_engagement(Some("two"))
                .is_ok()
        );
    }
    #[test]
    fn checked_state_handle_cannot_be_redirected_by_rename() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&state).unwrap();
        fs::create_dir(root.join("foreign")).unwrap();
        fs::set_permissions(root.join("foreign"), fs::Permissions::from_mode(0o700)).unwrap();
        let original = temp.path().join("original");
        init_with_hook(&root, &state, "one", E, Authority::default(), |stage| {
            if stage == "directories_checked" {
                fs::rename(state.join("scourge"), &original)?;
                fs::rename(root.join("foreign"), state.join("scourge"))?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read_dir(state.join("scourge")).unwrap().count(), 0);
        assert!(fs::read_dir(&original).unwrap().count() >= 2);
        fs::rename(state.join("scourge"), root.join("foreign")).unwrap();
        fs::rename(&original, state.join("scourge")).unwrap();
        assert!(select(&root, None, &state).is_ok());
        let selected = select_with_hook(&root, None, &state, || {
            fs::rename(state.join("scourge"), &original)?;
            fs::rename(root.join("foreign"), state.join("scourge"))?;
            Ok(())
        });
        assert!(selected.is_ok());
        assert_eq!(fs::read_dir(state.join("scourge")).unwrap().count(), 0);
        fs::rename(state.join("scourge"), root.join("foreign")).unwrap();
        fs::rename(original, state.join("scourge")).unwrap();
    }
    #[test]
    fn retry_flush_failure_is_never_success_and_preserves_unrelated_state() {
        for stage in [
            "state_parent_flush",
            "intent_flush",
            "coordination_parent_flush",
            "coordination_flush",
            "binding_flush",
            "config_flush",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let state = temp.path().join("state");
            fs::create_dir(&state).unwrap();
            fs::write(state.join("unrelated"), b"keep").unwrap();
            let fail = |point: &str| {
                if point == stage {
                    Err(std::io::Error::other("injected flush failure"))
                } else {
                    Ok(())
                }
            };
            assert!(init_with_hook(&root, &state, "one", E, Authority::default(), fail).is_err());
            assert!(init_with_hook(&root, &state, "one", E, Authority::default(), fail).is_err());
            assert_eq!(fs::read(state.join("unrelated")).unwrap(), b"keep");
            init(&root, &state, "one", E, Authority::default()).unwrap();
            assert!(select(&root, None, &state).is_ok());
        }
    }

    #[test]
    fn add_recovery_keeps_the_coordination_inode_and_withholds_unpublished_names() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        init(&root, &state, "one", E, Authority::default()).unwrap();
        let path = root.join(".scourge/state.sqlite3");
        let inode = fs::metadata(&path).unwrap().ino();
        let failure = add_engagement_with_hook(&root, None, &state, "two", E, |stage| {
            if stage == "coordination_flush" {
                Err(std::io::Error::other(
                    "injected coordination publish failure",
                ))
            } else {
                Ok(())
            }
        });
        assert!(failure.is_err());
        let old = select(&root, None, &state).unwrap();
        assert!(old.select_engagement(Some("two")).is_err());
        assert!(old.open_coordination().is_ok());
        let writer = crate::store::Store::open(&path).unwrap();
        let revision = writer.revision().unwrap();
        drop(writer);
        add_engagement(&root, None, &state, "two", E).unwrap();
        add_engagement(&root, None, &state, "two", E).unwrap();
        let workspace = select(&root, None, &state).unwrap();
        assert!(workspace.select_engagement(Some("two")).is_ok());
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(
            crate::store::Store::open(&path)
                .unwrap()
                .revision()
                .unwrap(),
            revision
        );
    }

    #[test]
    fn bound_coordination_refuses_symlinks_and_other_store_identities() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let foreign = temp.path().join("foreign");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::create_dir(&root).unwrap();
        init(&foreign, &state, "one", E, Authority::default()).unwrap();
        let foreign_path = foreign.join(".scourge/state.sqlite3");
        let original = fs::read(&foreign_path).unwrap();
        symlink(foreign.join(".scourge"), root.join(".scourge")).unwrap();
        assert!(matches!(
            init(&root, &state, "one", E, Authority::default()),
            Err(WorkspaceError::CoordinationInvalid)
        ));
        assert!(!root.join("scourge.toml").exists());
        assert_eq!(fs::read(&foreign_path).unwrap(), original);

        fs::remove_file(root.join(".scourge")).unwrap();
        let workspace = init(&root, &state, "one", E, Authority::default()).unwrap();
        assert_eq!(
            fs::metadata(root.join(".scourge")).unwrap().mode() & 0o777,
            0o700
        );
        let local = root.join(".scourge/state.sqlite3");
        let backup = root.join(".scourge/original");
        assert_eq!(fs::metadata(&local).unwrap().mode() & 0o777, 0o600);
        fs::rename(&local, &backup).unwrap();
        symlink(&foreign_path, &local).unwrap();
        assert!(matches!(
            workspace.open_coordination(),
            Err(WorkspaceError::CoordinationInvalid)
        ));
        assert!(matches!(
            add_engagement(&root, None, &state, "two", E),
            Err(WorkspaceError::CoordinationInvalid)
        ));
        assert_eq!(fs::read(&foreign_path).unwrap(), original);

        fs::remove_file(&local).unwrap();
        fs::create_dir(&local).unwrap();
        assert!(matches!(
            workspace.open_coordination(),
            Err(WorkspaceError::CoordinationInvalid)
        ));
        fs::remove_dir(&local).unwrap();
        fs::copy(&foreign_path, &local).unwrap();
        assert!(matches!(
            workspace.open_coordination(),
            Err(WorkspaceError::Coordination(
                crate::store::StoreError::Integrity
            ))
        ));
        assert!(add_engagement(&root, None, &state, "two", E).is_err());
        assert_eq!(fs::read(&local).unwrap(), original);
        fs::rename(backup, local).unwrap();
        assert!(workspace.open_coordination().is_ok());
    }
    #[test]
    fn state_directory_moved_into_workspace_is_rejected_before_binding_access() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&state).unwrap();
        let result = init_with_hook(&root, &state, "one", E, Authority::default(), |stage| {
            if stage == "directories_checked" {
                fs::rename(state.join("scourge"), root.join("moved-state"))?;
            }
            Ok(())
        });
        assert!(matches!(result, Err(WorkspaceError::Unbound)));
        assert_eq!(fs::read_dir(root.join("moved-state")).unwrap().count(), 0);
        assert!(!root.join(CONFIG).exists());
    }
}

#[cfg(test)]
pub(crate) mod runtime_authority_tests {
    use super::*;
    use crate::engagement::{EngagementDraft, PassPin};

    pub(crate) const DECLARATION: &[u8] =
        include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

    fn runtime() -> VerifierRuntimeAuthority {
        runtime_for(DECLARATION)
    }

    pub(crate) fn runtime_for(declaration: &[u8]) -> VerifierRuntimeAuthority {
        let draft = EngagementDraft::parse_toml(declaration).unwrap();
        let reference = draft.settings().pass_ref.clone();
        let digest = Sha256Digest::of(b"pass");
        let manifest = draft
            .accept(PassPin {
                reference: &reference,
                digest: &digest,
            })
            .unwrap();
        VerifierRuntimeAuthority {
            oob: None,
            manifest: ManifestAuthority {
                revision: manifest.revision(),
                digest: manifest.digest().clone(),
                canonical_bytes: manifest.canonical_bytes().to_vec(),
                artifact: ManifestArtifactPin {
                    kind: ManifestArtifactKind::EngagementManifest,
                    reference: crate::wire::Artifact {
                        artifact_id: "art_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                        digest: manifest.digest().clone(),
                    },
                    revision: 1,
                    size_bytes: manifest.canonical_bytes().len(),
                    source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                },
            },
            pass: PassAuthority {
                path: "/never-open/pass".into(),
                digest,
            },
            teapot: TeapotProjectAuthority {
                executable: "/never-open/teapot".into(),
                project: "/never-open/project".into(),
                home: "/never-open/home".into(),
                config_home: None,
                data_home: None,
                state_home: None,
                cache_home: None,
                runtime_dir: None,
                wrapper: false,
            },
            engine: crate::teapot::BoundEngine {
                instance: "engine".parse().unwrap(),
                project_id: "project".parse().unwrap(),
                enforced: true,
                policy_locked: true,
            },
            investigation: InvestigationAuthority {
                executable: "/never-open/investigation".into(),
                case_root: "/never-open/cases".into(),
                workspace_root: "/never-open/cases/workspace".into(),
                import_root: "/never-open/import".into(),
                scratch_root: "/never-open/scratch".into(),
            },
            target: manifest.target_version().clone(),
            origin: crate::rounds::TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
            paired_origin: None,
            credential_sources: Vec::new(),
            environment_kind: crate::wire::EnvironmentKind::Simulated,
            custody: crate::wire::Custody::Shared,
            target_isolation: crate::wire::TargetIsolation::SeparatePrincipalsUnconfined,
            registry: None,
            principal_slots: BTreeMap::new(),
            hallpass: None,
            exploration: None,
        }
    }

    fn workspace(binding: VerifierRuntimeAuthority) -> BoundWorkspace {
        workspace_for(binding, DECLARATION)
    }

    pub(crate) fn workspace_for(
        binding: VerifierRuntimeAuthority,
        declaration: &[u8],
    ) -> BoundWorkspace {
        BoundWorkspace {
            root: "/never-open".into(),
            workspace_id: "unused".into(),
            authority: Authority {
                verifier_runtime: [("one".into(), binding)].into(),
                ..Authority::default()
            },
            engagements: [("one".into(), declaration.to_vec())].into(),
        }
    }

    #[test]
    fn request_scope_uses_private_identity_and_registered_engagement() {
        let mut bound = workspace(runtime());
        bound.workspace_id = Uuid::new_v4().to_string();
        let engagement = "one".parse().unwrap();
        let original = bound.request_scope(&engagement).unwrap();
        bound.root = "/some/other/path".into();
        assert_eq!(bound.request_scope(&engagement).unwrap(), original);

        bound.workspace_id = Uuid::new_v4().to_string();
        assert_ne!(bound.request_scope(&engagement).unwrap(), original);
        assert!(matches!(
            bound.request_scope(&"unregistered".parse().unwrap()),
            Err(WorkspaceError::EngagementNotFound)
        ));
    }

    #[test]
    fn old_bindings_and_complete_roundtrip() {
        let old = r#"{"executables":{},"evidence_root":null,"credential_sources":{},"sockets":{}}"#;
        let authority: Authority = serde_json::from_str(old).unwrap();
        assert_eq!(authority, Authority::default());
        let binding = runtime();
        assert_eq!(
            serde_json::from_slice::<VerifierRuntimeAuthority>(
                &serde_json::to_vec(&binding).unwrap()
            )
            .unwrap(),
            binding
        );
        let mut partial = serde_json::to_value(&binding).unwrap();
        partial.as_object_mut().unwrap().remove("engine");
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(partial).is_err());
        let mut extra = serde_json::to_value(&binding).unwrap();
        extra["unexpected"] = true.into();
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(extra).is_err());
        for key in ["kind", "reference", "revision", "size_bytes", "source_id"] {
            let mut partial = serde_json::to_value(&binding).unwrap();
            partial["manifest"]["artifact"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(serde_json::from_value::<VerifierRuntimeAuthority>(partial).is_err());
        }
        let mut missing = serde_json::to_value(&binding).unwrap();
        missing["manifest"]
            .as_object_mut()
            .unwrap()
            .remove("artifact");
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(missing).is_err());
        let mut extra = serde_json::to_value(&binding).unwrap();
        extra["manifest"]["artifact"]["extra"] = true.into();
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(extra).is_err());
        let mut wrong_kind = serde_json::to_value(&binding).unwrap();
        wrong_kind["manifest"]["artifact"]["kind"] = "experiment".into();
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(wrong_kind).is_err());
        let mut bad_digest = serde_json::to_value(&binding).unwrap();
        bad_digest["manifest"]["artifact"]["reference"]["digest"] = "not-a-digest".into();
        assert!(serde_json::from_value::<VerifierRuntimeAuthority>(bad_digest).is_err());
    }

    #[test]
    fn validation_rejects_paths_pins_and_conflicting_slots() {
        let binding = runtime();
        assert!(valid_runtime(&binding));
        let mut bad = binding.clone();
        bad.pass.path = "/a/../pass".into();
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.investigation.executable = "relative".into();
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.digest = Sha256Digest::of(b"wrong");
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.pass.digest = Sha256Digest::of(b"wrong");
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.artifact.reference.digest = Sha256Digest::of(b"wrong");
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.artifact.size_bytes += 1;
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.artifact.revision = 0;
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.artifact.reference.artifact_id = "art_bad".parse().unwrap();
        assert!(!valid_runtime(&bad));
        let mut bad = binding.clone();
        bad.manifest.artifact.source_id = "src_bad".parse().unwrap();
        assert!(!valid_runtime(&bad));
        let mut bad = binding;
        let slot = TrustedPrincipalSlot {
            principal: "alice".parse().unwrap(),
            provenance: "operator".parse().unwrap(),
        };
        bad.principal_slots
            .insert("owner".parse().unwrap(), slot.clone());
        bad.principal_slots.insert("other".parse().unwrap(), slot);
        assert!(!valid_runtime(&bad));
    }

    #[test]
    fn only_an_isolated_binding_names_an_exploration_project_other_than_the_verifiers() {
        let shared = runtime();
        let mut isolated = shared.clone();
        isolated.custody = crate::wire::Custody::Isolated;
        isolated.target_isolation = crate::wire::TargetIsolation::SeparatePrincipals;
        assert!(
            valid_runtime(&isolated),
            "an isolated binding may name none"
        );
        let exploration = TeapotProjectAuthority {
            project: "/operator/exploration/project".into(),
            home: "/operator/exploration".into(),
            runtime_dir: Some("/operator/exploration/run".into()),
            ..shared.teapot.clone()
        };
        let mut bound = isolated.clone();
        bound.exploration = Some(exploration.clone());
        assert!(valid_runtime(&bound));
        // Shared custody explores in the bound project.
        let mut bad = shared.clone();
        bad.exploration = Some(exploration.clone());
        assert!(!valid_runtime(&bad));
        // Never the verifier's project, or one nested in or around it.
        for project in [
            shared.teapot.project.clone(),
            shared.teapot.project.join("nested"),
            shared.teapot.project.parent().unwrap().to_owned(),
        ] {
            let mut bad = isolated.clone();
            bad.exploration = Some(TeapotProjectAuthority {
                project,
                ..exploration.clone()
            });
            assert!(!valid_runtime(&bad));
        }
        let mut bad = isolated;
        bad.exploration = Some(TeapotProjectAuthority {
            runtime_dir: Some("relative/run".into()),
            ..exploration
        });
        assert!(!valid_runtime(&bad));
        // The binding round-trips, and an older binding without the field
        // reads as one with no exploration project.
        let json = serde_json::to_value(&bound).unwrap();
        assert_eq!(
            serde_json::from_value::<VerifierRuntimeAuthority>(json).unwrap(),
            bound
        );
        let json = serde_json::to_value(&shared).unwrap();
        assert!(json.get("exploration").is_none());
    }

    #[test]
    fn retained_manifest_pin_checks_each_artifact_field() {
        let pin = runtime().manifest.artifact;
        let retained = RetainedArtifact {
            reference: pin.reference.clone(),
            revision: pin.revision,
            size_bytes: pin.size_bytes,
            source_id: pin.source_id.as_str().to_owned(),
            lineage: Vec::new(),
        };
        pin.check(&retained).unwrap();
        let mut wrong = retained.clone();
        wrong.reference.artifact_id = "art_10000000-0000-4000-8000-000000000009".parse().unwrap();
        assert!(matches!(pin.check(&wrong), Err(EvidenceError::Integrity)));
        let mut wrong = retained.clone();
        wrong.reference.digest = Sha256Digest::of(b"wrong");
        assert!(matches!(pin.check(&wrong), Err(EvidenceError::Integrity)));
        let mut wrong = retained.clone();
        wrong.revision += 1;
        assert!(matches!(pin.check(&wrong), Err(EvidenceError::Integrity)));
        let mut wrong = retained.clone();
        wrong.size_bytes += 1;
        assert!(matches!(pin.check(&wrong), Err(EvidenceError::Integrity)));
        let mut wrong = retained;
        wrong.source_id = "src_10000000-0000-4000-8000-000000000009".to_owned();
        assert!(matches!(pin.check(&wrong), Err(EvidenceError::Integrity)));
    }

    #[test]
    fn manifest_open_retries_snapshot_movement_and_preserves_integrity_failures() {
        let mut checks = 0;
        retry_manifest_check(|| {
            checks += 1;
            if checks == 1 {
                Err(EvidenceError::ChangedSnapshot)
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(checks, 2);

        let mut checks = 0;
        assert!(matches!(
            retry_manifest_check(|| {
                checks += 1;
                Err(EvidenceError::ChangedSnapshot)
            }),
            Err(EvidenceError::ChangedSnapshot)
        ));
        assert_eq!(checks, 3);

        let mut checks = 0;
        assert!(matches!(
            retry_manifest_check(|| {
                checks += 1;
                Err(EvidenceError::Integrity)
            }),
            Err(EvidenceError::Integrity)
        ));
        assert_eq!(checks, 1);
    }

    #[test]
    fn resolution_is_inert_and_checks_selected_engagement() {
        // None of these paths exist and the origin has no listener. Success
        // demonstrates that resolution needs neither adapters nor a socket.
        let mut bound = workspace(runtime());
        assert!(bound.resolve_verifier_runtime("one").is_ok());
        assert!(matches!(
            bound.resolve_verifier_runtime("absent"),
            Err(RuntimeAuthorityError::Conflict)
        ));
        bound.authority.verifier_runtime.clear();
        assert!(matches!(
            bound.resolve_verifier_runtime("one"),
            Err(RuntimeAuthorityError::Missing)
        ));
        bound
            .authority
            .verifier_runtime
            .insert("one".into(), runtime());
        bound
            .engagements
            .insert("one".into(), b"different".to_vec());
        assert!(matches!(
            bound.resolve_verifier_runtime("one"),
            Err(RuntimeAuthorityError::Conflict)
        ));
    }

    #[test]
    fn a_pinned_operator_registry_that_no_longer_matches_its_digest_is_a_conflict() {
        use crate::operator_registry::{OperatorRegistry, Resource, Route};
        let route = |method: &str, path: &str| Route {
            method: method.to_owned(),
            path: path.to_owned(),
        };
        let entries = OperatorRegistry::build(
            None,
            [(
                "purchases".to_owned(),
                Resource {
                    fields: [("note".to_owned(), "memo".to_owned())].into(),
                    read: route("GET", "/edge/purchases/{id}"),
                    create: route("POST", "/edge/purchases"),
                    delete: route("DELETE", "/edge/purchases/{id}"),
                },
            )]
            .into(),
        )
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let (root, state) = (temp.path().join("root"), temp.path().join("state"));
        fs::create_dir(&state).unwrap();
        let mut bound_runtime = runtime();
        bound_runtime.registry = Some(entries.clone());
        let authority = Authority {
            verifier_runtime: [("one".into(), bound_runtime.clone())].into(),
            ..Authority::default()
        };
        let mut bound = init(&root, &state, "one", DECLARATION, authority).unwrap();
        assert_eq!(
            bound.resolve_verifier_runtime("one").unwrap().registry,
            Some(entries)
        );
        // Entries edited after the digest was pinned, or no longer valid.
        for edit in [
            (|registry: &mut OperatorRegistry| {
                registry.resources.get_mut("purchases").unwrap().create.path = "/edge/other".into();
            }) as fn(&mut OperatorRegistry),
            |registry| {
                registry.resources.get_mut("purchases").unwrap().read.method = "POST".into();
            },
        ] {
            let mut tampered = bound_runtime.clone();
            edit(tampered.registry.as_mut().unwrap());
            bound
                .authority
                .verifier_runtime
                .insert("one".into(), tampered);
            assert!(matches!(
                bound.resolve_verifier_runtime("one"),
                Err(RuntimeAuthorityError::Conflict)
            ));
        }
    }

    #[test]
    fn selection_rejects_missing_or_inconsistent_artifact_pin() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        let authority = Authority {
            verifier_runtime: [("one".into(), runtime())].into(),
            ..Authority::default()
        };
        init(&root, &state, "one", DECLARATION, authority).unwrap();
        assert!(
            select(&root, None, &state)
                .unwrap()
                .resolve_verifier_runtime("one")
                .is_ok()
        );
        let config = fs::read(root.join(CONFIG)).unwrap();
        let path = state.join("scourge").join(key(&root, &config));
        let bytes = fs::read(&path).unwrap();
        let mut stored: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        stored["authority"]["verifier_runtime"]["one"]["manifest"]
            .as_object_mut()
            .unwrap()
            .remove("artifact");
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(matches!(
            select(&root, None, &state),
            Err(WorkspaceError::Unbound)
        ));
        let mut stored: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        stored["authority"]["verifier_runtime"]["one"]["manifest"]["artifact"]["size_bytes"] =
            0.into();
        fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(matches!(
            select(&root, None, &state),
            Err(WorkspaceError::Unbound)
        ));
    }
}

#[cfg(test)]
mod shared_runtime_tests {
    use super::runtime_authority_tests::{DECLARATION, runtime_for};
    use super::*;
    use crate::ids::ArtifactId;
    use std::cell::RefCell;

    const RETAINED: &str = "art_22222222-2222-4222-8222-222222222222";

    fn owned_runtime() -> VerifierRuntimeAuthority {
        let mut runtime = runtime_for(DECLARATION);
        runtime.principal_slots.insert(
            "owner".parse().unwrap(),
            TrustedPrincipalSlot {
                principal: "alice".parse().unwrap(),
                provenance: "operator".parse().unwrap(),
            },
        );
        runtime
    }

    fn setup(authority: Authority) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        fs::create_dir(&state).unwrap();
        init(&root, &state, "one", DECLARATION, authority).unwrap();
        (temp, root, state)
    }

    fn bound_setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        setup(Authority {
            verifier_runtime: [("one".into(), owned_runtime())].into(),
            ..Authority::default()
        })
    }

    /// Records each retention request and answers with a fixed pin.
    #[derive(Default)]
    struct Retention {
        calls: RefCell<Vec<Option<ArtifactId>>>,
        fail: bool,
    }

    impl Retention {
        fn retain(
            &self,
        ) -> impl FnMut(
            &VerifierRuntimeAuthority,
            &crate::engagement::ManifestRevision,
            Option<&ArtifactId>,
        ) -> Result<ManifestArtifactPin, EvidenceError>
        + '_ {
            |_, manifest, resumed| {
                self.calls.borrow_mut().push(resumed.cloned());
                if self.fail {
                    return Err(EvidenceError::Integrity);
                }
                Ok(ManifestArtifactPin {
                    kind: ManifestArtifactKind::EngagementManifest,
                    reference: crate::wire::Artifact {
                        artifact_id: RETAINED.parse().unwrap(),
                        digest: manifest.digest().clone(),
                    },
                    revision: 1,
                    size_bytes: manifest.canonical_bytes().len(),
                    source_id: "src_22222222-2222-4222-8222-222222222222".parse().unwrap(),
                })
            }
        }
    }

    fn add(
        root: &Path,
        state: &Path,
        name: &str,
        declaration: &[u8],
        retention: &Retention,
        hook: impl FnMut(&str) -> std::io::Result<()>,
    ) -> Result<AddedEngagement, WorkspaceError> {
        add_engagement_with(
            root,
            None,
            state,
            name,
            declaration,
            &mut retention.retain(),
            hook,
        )
    }

    fn rows(
        root: &Path,
        state: &Path,
        name: &str,
    ) -> Vec<(u64, crate::wire::Artifact, Sha256Digest)> {
        select(root, None, state)
            .unwrap()
            .open_coordination_writer()
            .unwrap()
            .engagement_manifest_rows(&name.parse().unwrap())
            .unwrap()
    }

    fn edited(from: &str, to: &str) -> Vec<u8> {
        let text = std::str::from_utf8(DECLARATION).unwrap();
        assert!(text.contains(from), "{from}");
        text.replacen(from, to, 1).into_bytes()
    }

    #[test]
    fn a_matching_engagement_shares_the_runtime_in_one_binding_write() {
        let (_temp, root, state) = bound_setup();
        let retention = Retention::default();
        let added = add(&root, &state, "two", DECLARATION, &retention, |_| Ok(())).unwrap();
        assert_eq!(
            added.runtime,
            RuntimeBinding::Bound {
                source: "one".into()
            }
        );
        assert_eq!(*retention.calls.borrow(), vec![None]);

        let workspace = select(&root, None, &state).unwrap();
        let one = workspace.resolve_verifier_runtime("one").unwrap();
        let two = workspace.resolve_verifier_runtime("two").unwrap();
        // Everything that reaches a socket, executable or credential is the
        // operator's existing runtime; only the manifest pin is new.
        assert_eq!(
            VerifierRuntimeAuthority {
                manifest: one.manifest.clone(),
                ..two.clone()
            },
            *one
        );
        assert_eq!(
            two.manifest.artifact.reference.artifact_id.as_str(),
            RETAINED
        );
        assert!(workspace.verifier_runtime_mismatch("two").is_none());
        assert_eq!(
            rows(&root, &state, "two"),
            vec![(
                1,
                two.manifest.artifact.reference.clone(),
                two.pass.digest.clone()
            )]
        );

        // Adding it again changes nothing and retains nothing.
        let again = add(&root, &state, "two", DECLARATION, &retention, |_| Ok(())).unwrap();
        assert_eq!(again.runtime, RuntimeBinding::AlreadyBound);
        assert_eq!(retention.calls.borrow().len(), 1);
        assert_eq!(rows(&root, &state, "two").len(), 1);
    }

    #[test]
    fn each_differing_item_adds_the_engagement_unbound_and_names_it() {
        let cases: [(&str, Vec<u8>, &str); 6] = [
            (
                "engagement.pass",
                edited(
                    "pass = \"pass.development-fixture\"",
                    "pass = \"pass.other-fixture\"",
                ),
                "pass.other-fixture",
            ),
            (
                "engagement.instrument.project",
                edited(
                    "project = \"project.teapot.development\"",
                    "project = \"project.teapot.other\"",
                ),
                "project.teapot.other",
            ),
            (
                "engagement.target_version",
                edited(
                    "target_version = \"version.fixture.v1\"",
                    "target_version = \"version.fixture.v2\"",
                ),
                "version.fixture.v2",
            ),
            (
                "principal.bob.verifier_session",
                edited(
                    "verifier_session = \"session.bob.verify\"",
                    "verifier_session = \"session.carol.verify\"",
                ),
                "session.carol.verify",
            ),
            (
                // Both sessions are held, but the operator's owner slot
                // binds alice to her own verifier session.
                "principal.alice",
                {
                    let swapped = edited(
                        "verifier_session = \"session.alice.verify\"",
                        "verifier_session = \"session.swap.verify\"",
                    );
                    String::from_utf8(swapped)
                        .unwrap()
                        .replacen(
                            "verifier_session = \"session.bob.verify\"",
                            "verifier_session = \"session.alice.verify\"",
                            1,
                        )
                        .replacen(
                            "verifier_session = \"session.swap.verify\"",
                            "verifier_session = \"session.bob.verify\"",
                            1,
                        )
                        .into_bytes()
                },
                "session.bob.verify",
            ),
            (
                "principal.alice",
                {
                    // Without alice at all, the owner slot has no principal.
                    let text = std::str::from_utf8(DECLARATION).unwrap();
                    let start = text.find("[principal.alice]").unwrap();
                    let end = text.find("[principal.bob]").unwrap();
                    format!("{}{}", &text[..start], &text[end..]).into_bytes()
                },
                "",
            ),
        ];
        for (item, declaration, found) in cases {
            let (_temp, root, state) = bound_setup();
            let before = select(&root, None, &state).unwrap().authority;
            let retention = Retention::default();
            let added = add(&root, &state, "two", &declaration, &retention, |_| Ok(())).unwrap();
            let RuntimeBinding::Unbound(mismatch) = added.runtime else {
                panic!("{item}: {:?}", added.runtime);
            };
            assert_eq!(mismatch.item, item);
            assert_eq!(mismatch.runtime_of.as_deref(), Some("one"), "{item}");
            if !found.is_empty() {
                assert_eq!(mismatch.found.as_deref(), Some(found), "{item}");
            }
            assert!(mismatch.repair.contains("new name"), "{item}");
            assert!(retention.calls.borrow().is_empty(), "{item}");
            let workspace = select(&root, None, &state).unwrap();
            assert_eq!(workspace.authority, before, "{item}");
            assert!(workspace.select_engagement(Some("two")).is_ok(), "{item}");
            assert!(matches!(
                workspace.resolve_verifier_runtime("two"),
                Err(RuntimeAuthorityError::Missing)
            ));
            assert_eq!(workspace.verifier_runtime_mismatch("two"), Some(mismatch));
            assert!(rows(&root, &state, "two").is_empty(), "{item}");
        }
    }

    #[test]
    fn no_runtime_and_unreadable_evidence_add_unbound_with_their_repairs() {
        let (_temp, root, state) = setup(Authority::default());
        let retention = Retention::default();
        let added = add(&root, &state, "two", DECLARATION, &retention, |_| Ok(())).unwrap();
        let RuntimeBinding::Unbound(mismatch) = added.runtime else {
            panic!("bound without a runtime");
        };
        assert_eq!(mismatch.item, "verifier_runtime");
        assert_eq!(mismatch.runtime_of, None);
        assert!(retention.calls.borrow().is_empty());

        let (_temp, root, state) = bound_setup();
        let failing = Retention {
            fail: true,
            ..Retention::default()
        };
        let added = add(&root, &state, "two", DECLARATION, &failing, |_| Ok(())).unwrap();
        let RuntimeBinding::Unbound(mismatch) = added.runtime else {
            panic!("bound without evidence");
        };
        assert_eq!(mismatch.item, "evidence");
        assert!(rows(&root, &state, "two").is_empty());
        // The engagement is published; status says the runtime can now
        // serve it, and adding it again binds it.
        let workspace = select(&root, None, &state).unwrap();
        let pending = workspace.verifier_runtime_mismatch("two").unwrap();
        assert_eq!(pending.item, "verifier_runtime");
        assert!(pending.repair.contains("--name two"));
        let retention = Retention::default();
        let added = add(&root, &state, "two", DECLARATION, &retention, |_| Ok(())).unwrap();
        assert_eq!(
            added.runtime,
            RuntimeBinding::Bound {
                source: "one".into()
            }
        );
    }

    #[test]
    fn an_interrupted_bind_resumes_its_recorded_manifest() {
        let (_temp, root, state) = bound_setup();
        let retention = Retention::default();
        let failed = add(&root, &state, "two", DECLARATION, &retention, |stage| {
            if stage == "binding_flush" {
                Err(std::io::Error::other("injected binding flush failure"))
            } else {
                Ok(())
            }
        });
        assert!(failed.is_err());
        let recorded = rows(&root, &state, "two");
        assert_eq!(recorded.len(), 1);
        let added = add(&root, &state, "two", DECLARATION, &retention, |_| Ok(())).unwrap();
        assert!(matches!(
            added.runtime,
            RuntimeBinding::Bound { .. } | RuntimeBinding::AlreadyBound
        ));
        let workspace = select(&root, None, &state).unwrap();
        assert!(workspace.resolve_verifier_runtime("two").is_ok());
        assert_eq!(rows(&root, &state, "two"), recorded);

        // A name whose recorded manifest differs (an earlier attempt under
        // another declaration) is never rebound.
        let (_temp, root, state) = bound_setup();
        let stale = crate::wire::Artifact {
            artifact_id: RETAINED.parse().unwrap(),
            digest: Sha256Digest::of(b"another manifest"),
        };
        select(&root, None, &state)
            .unwrap()
            .open_coordination_writer()
            .unwrap()
            .append_manifest(
                &"three".parse().unwrap(),
                &stale,
                &Sha256Digest::of(b"pass"),
            )
            .unwrap();
        let retention = Retention::default();
        let added = add(&root, &state, "three", DECLARATION, &retention, |_| Ok(())).unwrap();
        let RuntimeBinding::Unbound(mismatch) = added.runtime else {
            panic!("rebound over a different recorded manifest");
        };
        assert!(retention.calls.borrow().is_empty());
        assert_eq!(mismatch.item, "coordination.manifest");
    }

    #[test]
    fn an_added_engagement_extends_but_never_changes_the_published_binding() {
        let (_temp, root, state) = bound_setup();
        let config = fs::read(root.join(CONFIG)).unwrap();
        let path = state.join("scourge").join(key(&root, &config));
        let base: Binding = crate::wire::from_slice(&fs::read(&path).unwrap()).unwrap();
        add(
            &root,
            &state,
            "two",
            DECLARATION,
            &Retention::default(),
            |_| Ok(()),
        )
        .unwrap();
        let added: Binding = crate::wire::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(added != base && added.extends(&base) && base.extends(&base));
        assert!(!base.extends(&added));
        let mut changed = added.clone();
        changed
            .authority
            .verifier_runtime
            .get_mut("one")
            .unwrap()
            .pass
            .path = "/elsewhere/pass".into();
        assert!(!changed.extends(&base));
        let mut changed = added.clone();
        changed.engagements.insert("one".into(), b"other".to_vec());
        assert!(!changed.extends(&base));
        let mut changed = added;
        changed
            .authority
            .sockets
            .insert("broker".into(), "/run/broker.sock".into());
        assert!(!changed.extends(&base));
    }
}
