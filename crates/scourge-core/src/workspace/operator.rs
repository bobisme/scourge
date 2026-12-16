//! The operator runtime file that `scourge init PATH --engagement FILE
//! --runtime FILE` binds for an external target (plan §3.3, INV-21, INV-23).
//!
//! The file names the instrument executables, the Hallpass pass, the target
//! origin, a private home for the verifier's Teapot project and evidence
//! root, and one credential source per Teapot session. Every path must sit
//! outside the inspected tree. A credential source is read here, checked and
//! held only in memory; it is never printed, logged or put in an argv.
//! Validation reports the offending field and never the field's value.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::{self, File},
    io::Read,
    net::IpAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use rustix::fs::{Mode, OFlags};
use serde::Deserialize;
use serde_path_to_error::Segment;

use super::FieldRefusal;
use crate::{
    engagement::{EngagementDraft, Label},
    ids::SessionName,
    operator_registry::{self as registry, OperatorRegistry},
    rounds::TargetOrigin,
    wire::{Custody, EnvironmentKind, ErrorCode},
};

pub const RUNTIME_SCHEMA: &str = "scourge.operator-runtime.v1";
const RUNTIME_LIMIT: u64 = 64 * 1024;
const SECRET_LIMIT: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuntime {
    schema_version: String,
    origin: String,
    #[serde(default)]
    paired_baseline_origin: Option<String>,
    environment: EnvironmentKind,
    home: PathBuf,
    pass: PathBuf,
    #[serde(default)]
    owner: Option<String>,
    executables: RawExecutables,
    #[serde(default)]
    credentials: BTreeMap<String, RawCredential>,
    #[serde(default)]
    registry: Option<RawRegistry>,
    #[serde(default)]
    exploration: Option<RawExploration>,
    #[serde(default)]
    oob: Option<RawOob>,
}

/// The operator's `teapot oob serve` (bn-3pt6): the verifier's project
/// becomes one of its clients and mints and polls the out-of-band labels
/// of web.ssrf-callback.v1. The worker's exploration project, if it uses
/// one, has a client of its own.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOob {
    /// The server's API, `https://HOST:PORT`, as `oob serve` printed it.
    server: String,
    /// The API certificate's pin, `sha256:` and 64 lowercase hex digits.
    pin: String,
    /// The file holding the secret `oob client add` printed for the
    /// verifier's client. Read into memory only; Teapot keeps it as a
    /// session secret.
    client: PathBuf,
    /// Addresses whose callback requests never support a `true` round: the
    /// worker's known egress and any other party that can see a stimulus.
    #[serde(default)]
    excluded_sources: Vec<String>,
}

/// The agent's exploration project for an isolated engagement: a Teapot
/// project the operator runs for the worker's relay, never the verifier's
/// (custody ADR). Scourge reads hints from it passively and starts nothing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExploration {
    /// The exploration project directory (it holds `.teapot`).
    project: PathBuf,
    /// The `HOME` its engine runs with.
    home: PathBuf,
    /// The `XDG_RUNTIME_DIR` its engine runs with, where Teapot keeps the
    /// engine's control socket. Absent: Teapot's own default.
    #[serde(default)]
    runtime_dir: Option<PathBuf>,
}

/// Operator entries that extend the compiled operation registry (plan 6.2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegistry {
    /// An absolute path, outside the inspected tree, of a file holding the
    /// `identity`, `resources`, `fetches` and `pages` tables instead of this table
    /// holding them.
    #[serde(default)]
    file: Option<PathBuf>,
    #[serde(default)]
    identity: Option<registry::IdentityDecl>,
    #[serde(default)]
    resources: BTreeMap<String, registry::ResourceDecl>,
    #[serde(default)]
    fetches: BTreeMap<String, registry::FetchDecl>,
    #[serde(default)]
    pages: BTreeMap<String, registry::PageDecl>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExecutables {
    teapot: PathBuf,
    investigation: PathBuf,
    /// The pinned Hallpass that observes the pass before each run and reads
    /// its pass-wide ledger (plan 7.1, 7.4). Optional.
    #[serde(default)]
    hallpass: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    /// A cookie session: the cookie's name.
    #[serde(default)]
    cookie: Option<String>,
    /// A header session: the request header's name.
    #[serde(default)]
    header: Option<String>,
    /// How a header's value starts: `Bearer`, `Token` or `Basic`. Absent
    /// means the source's text is the whole value.
    #[serde(default)]
    scheme: Option<String>,
    source: PathBuf,
    /// Further credentials of the same session (a cookie and a header
    /// together, or several headers).
    #[serde(default)]
    also: Vec<RawExtraCredential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExtraCredential {
    #[serde(default)]
    cookie: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    scheme: Option<String>,
    source: PathBuf,
}

/// How a session authenticates to the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    /// The secret is the value of this cookie.
    Cookie(String),
    /// The secret is (after the scheme, when there is one) the value of this
    /// request header.
    Header {
        name: String,
        scheme: Option<String>,
    },
}

/// A credential value read from an operator source. Its `Debug` form is
/// redacted; only [`Secret::expose`] yields the bytes, for a native stdin.
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(<redacted>)")
    }
}

/// One Teapot session the operator supplied a credential source for.
#[derive(Debug)]
pub struct SessionCredential {
    pub session: SessionName,
    pub kind: CredentialKind,
    pub secret: Secret,
    /// The operator's file the value was read from. Recorded in the binding
    /// as a path, so an export can redact the value without keeping it.
    pub source: PathBuf,
}

impl SessionCredential {
    /// What Teapot stores under the credential's name: the cookie value, or
    /// the header value with its scheme in front.
    pub fn value(&self) -> String {
        match &self.kind {
            CredentialKind::Cookie(_) => self.secret.expose().to_owned(),
            CredentialKind::Header {
                scheme: Some(scheme),
                ..
            } => format!("{scheme} {}", self.secret.expose()),
            CredentialKind::Header { scheme: None, .. } => self.secret.expose().to_owned(),
        }
    }
}

/// Headers a credential cannot be: the ones the verifier or the transport
/// owns, and the hop-by-hop headers a proxy strips.
const UNSAFE_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "content-encoding",
    "cookie",
    "set-cookie",
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
];

fn valid_header_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
}

/// A checked operator runtime: every path is absolute, canonical where it
/// exists, and outside the inspected tree.
#[derive(Debug)]
pub struct OperatorRuntime {
    pub origin: TargetOrigin,
    /// The vulnerable build's origin for a paired retest. It must share the
    /// target's host, so Teapot's scope and cookie domain cover both.
    pub paired_origin: Option<TargetOrigin>,
    /// The origin's host, for Teapot's scope and cookie domain.
    pub host: String,
    pub environment: EnvironmentKind,
    /// Private directory Scourge provisions: absent or empty.
    pub home: PathBuf,
    pub pass: PathBuf,
    pub pass_bytes: Vec<u8>,
    pub owner: Option<Label>,
    pub teapot: PathBuf,
    pub investigation: PathBuf,
    /// The operator's Hallpass executable, when the runtime names one.
    pub hallpass: Option<PathBuf>,
    pub credentials: Vec<SessionCredential>,
    /// Every Teapot session the verifier may use: each principal's
    /// verifier session and the anonymous session.
    pub verifier_sessions: Vec<SessionName>,
    /// Validated operator registry entries, pinned with their digest.
    pub registry: Option<OperatorRegistry>,
    /// The exploration project of an isolated engagement, when bound.
    pub exploration: Option<ExplorationProject>,
    /// The operator's out-of-band server, when bound.
    pub oob: Option<OobBinding>,
}

/// A checked `[oob]` table: the server, its pin and the verifier client's
/// secret.
#[derive(Debug)]
pub struct OobBinding {
    pub server: String,
    pub pin: String,
    pub secret: Secret,
    /// The operator's file the secret was read from, so an export can
    /// redact it without keeping it.
    pub source: PathBuf,
    /// The operator's excluded sources, each a parsed IP address.
    pub excluded_sources: Vec<IpAddr>,
}

/// A checked exploration project: canonical paths outside the inspected tree
/// and outside the verifier's runtime home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorationProject {
    pub project: PathBuf,
    pub home: PathBuf,
    pub runtime_dir: Option<PathBuf>,
}

/// A refused runtime binding: the error code and the field that caused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeRefusal {
    pub code: ErrorCode,
    pub refusal: FieldRefusal,
}

fn refuse(code: ErrorCode, field: impl Into<String>, problem: &str) -> RuntimeRefusal {
    RuntimeRefusal {
        code,
        refusal: FieldRefusal {
            source: "runtime",
            field: field.into(),
            problem: problem.to_owned(),
        },
    }
}

const FIELDS: &[&str] = &[
    "schema_version",
    "origin",
    "paired_baseline_origin",
    "environment",
    "home",
    "pass",
    "owner",
    "executables",
    "teapot",
    "investigation",
    "hallpass",
    "credentials",
    "cookie",
    "header",
    "scheme",
    "source",
    "also",
    "registry",
    "exploration",
    "oob",
    "server",
    "pin",
    "client",
    "excluded_sources",
    "project",
    "runtime_dir",
    "file",
    "identity",
    "path",
    "resources",
    "fields",
    "read",
    "create",
    "delete",
    "write",
    "alt_reads",
    "canary_prefix",
    "fetches",
    "url_field",
    "benign",
    "pages",
    "actions",
    "click",
    "wait_ms",
    "setup",
    "bind",
    "subject",
    "method",
    "body",
    "extra",
    "key",
];

fn field_path(path: &serde_path_to_error::Path) -> String {
    let mut parts = Vec::new();
    let mut entry = false;
    for segment in path.iter() {
        match segment {
            Segment::Map { key } => {
                if entry {
                    parts.push(if valid_session_label(key) {
                        key.clone()
                    } else {
                        "*".to_owned()
                    });
                    entry = false;
                } else if FIELDS.contains(&key.as_str()) {
                    entry = matches!(
                        key.as_str(),
                        "credentials"
                            | "resources"
                            | "fields"
                            | "alt_reads"
                            | "extra"
                            | "fetches"
                            | "pages"
                            | "bind"
                    );
                    parts.push(key.clone());
                } else {
                    parts.push("*".to_owned());
                }
            }
            Segment::Seq { index } => parts.push(format!("[{index}]")),
            Segment::Enum { .. } | Segment::Unknown => break,
        }
    }
    if parts.is_empty() {
        "runtime".to_owned()
    } else {
        parts.join(".")
    }
}

fn valid_session_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A cookie name as RFC 6265 section 4.1.1 allows it: an RFC 7230 token
/// (`tchar`: letters, digits and ``!#$%&'*+-.^_`|~``), so `app.access_token`
/// and `__Host-id` are names. No separator, space, `=`, `;`, quote or control
/// byte, so the name stays one `NAME=VALUE` word on Teapot's command line.
/// The name is never a file name or a label key: the session name is.
fn valid_cookie_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// What one credential entry authenticates with: exactly one of a cookie or
/// a header, a scheme only with a header, an unsafe header refused.
fn credential_kind(
    field: &str,
    cookie: &Option<String>,
    header: &Option<String>,
    scheme: &Option<String>,
) -> Result<CredentialKind, RuntimeRefusal> {
    match (cookie, header) {
        (Some(cookie), None) => {
            if scheme.is_some() {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("{field}.scheme"),
                    "applies to a header credential only",
                ));
            }
            if !valid_cookie_name(cookie) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("{field}.cookie"),
                    "must be a cookie name: an RFC 6265 token of 1 to 128 letters, digits and !#$%&'*+-.^_`|~",
                ));
            }
            Ok(CredentialKind::Cookie(cookie.clone()))
        }
        (None, Some(header)) => {
            if !valid_header_name(header) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("{field}.header"),
                    "must be a header name of letters, digits and '-'",
                ));
            }
            if UNSAFE_HEADERS
                .iter()
                .any(|unsafe_name| header.eq_ignore_ascii_case(unsafe_name))
            {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("{field}.header"),
                    "is a header the verifier or the transport owns (Host, Content-Length, Content-Type, Cookie, hop-by-hop); a credential cannot be it",
                ));
            }
            if let Some(scheme) = scheme
                && !valid_scheme(scheme)
            {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("{field}.scheme"),
                    "must be a scheme of at most 32 letters, digits and '._~+-'",
                ));
            }
            Ok(CredentialKind::Header {
                name: header.clone(),
                scheme: scheme.clone(),
            })
        }
        _ => Err(refuse(
            ErrorCode::SchemaInvalid,
            field,
            "must name exactly one of cookie or header",
        )),
    }
}

/// The directory an inspected tree path names, canonical as far as it
/// exists. `init` may create the tree, so its missing tail is kept as given.
pub fn inspected_root(root: &Path) -> Result<PathBuf, RuntimeRefusal> {
    let unusable = || {
        refuse(
            ErrorCode::UsageError,
            "PATH",
            "the workspace path is unusable",
        )
    };
    let root = if root.is_absolute() {
        root.to_owned()
    } else {
        std::env::current_dir().map_err(|_| unusable())?.join(root)
    };
    let mut tail = Vec::new();
    let mut current = root.as_path();
    loop {
        match fs::canonicalize(current) {
            Ok(base) => {
                let mut resolved = base;
                for part in tail.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(_) => {
                let Some(name) = current.file_name() else {
                    return Err(unusable());
                };
                if matches!(
                    Path::new(name).components().next(),
                    Some(Component::ParentDir | Component::CurDir)
                ) {
                    return Err(unusable());
                }
                tail.push(name.to_owned());
                current = current.parent().ok_or_else(unusable)?;
            }
        }
    }
}

fn inside(path: &Path, root: &Path) -> bool {
    path.starts_with(root) || root.starts_with(path)
}

/// An existing operator path: absolute, canonical, outside the tree.
fn existing(
    path: &Path,
    root: &Path,
    field: &str,
    missing: ErrorCode,
) -> Result<PathBuf, RuntimeRefusal> {
    if !path.is_absolute() {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            field,
            "must be an absolute path",
        ));
    }
    if inside(path, root) {
        return Err(refuse(
            ErrorCode::AuthorityRequired,
            field,
            "is inside the inspected tree; operator authority must come from outside it",
        ));
    }
    let canonical = fs::canonicalize(path).map_err(|_| refuse(missing, field, "is missing"))?;
    if inside(&canonical, root) {
        return Err(refuse(
            ErrorCode::AuthorityRequired,
            field,
            "resolves inside the inspected tree; operator authority must come from outside it",
        ));
    }
    Ok(canonical)
}

fn read_bounded(path: &Path, limit: u64) -> std::io::Result<(File, Vec<u8>)> {
    let file = File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other("file too large"));
    }
    Ok((file, bytes))
}

fn cookie_value(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte) && !matches!(byte, b'"' | b',' | b';' | b'\\')
}

/// A header value: visible ASCII with no space, so the scheme and the
/// secret stay one token each.
fn header_value(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte)
}

/// A whole header value (no scheme): visible ASCII and inner spaces.
fn raw_header_value(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// An authentication scheme: free text token, case kept as written.
fn valid_scheme(scheme: &str) -> bool {
    (1..=32).contains(&scheme.len())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'-'))
}

fn read_secret(
    path: &Path,
    field: &str,
    allowed: fn(u8) -> bool,
    shape: &str,
) -> Result<Secret, RuntimeRefusal> {
    let unsafe_source = || {
        refuse(
            ErrorCode::AuthorityRequired,
            field,
            "must be a regular file owned by the operator with no group or other access",
        )
    };
    let (file, mut bytes) = read_bounded(path, SECRET_LIMIT).map_err(|_| unsafe_source())?;
    let metadata = file.metadata().map_err(|_| unsafe_source())?;
    if metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(unsafe_source());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.is_empty() || !bytes.iter().copied().all(allowed) {
        return Err(refuse(ErrorCode::SchemaInvalid, field, shape));
    }
    String::from_utf8(bytes)
        .map(Secret)
        .map_err(|_| refuse(ErrorCode::SchemaInvalid, field, "is not text"))
}

fn origin_host(origin: &TargetOrigin) -> Option<String> {
    let authority = origin
        .as_str()
        .split_once("://")
        .map(|(_, authority)| authority)?;
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
    };
    (!host.is_empty()).then(|| host.to_owned())
}

/// Read and check an operator runtime file against the declaration it will
/// serve and the inspected tree `root` (see [`inspected_root`]). Nothing is
/// created or started; credential sources are read into memory only.
pub fn load_runtime(
    file: &Path,
    root: &Path,
    draft: &EngagementDraft,
) -> Result<OperatorRuntime, RuntimeRefusal> {
    let file = if file.is_absolute() {
        file.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| refuse(ErrorCode::UsageError, "--runtime", "is unusable"))?
            .join(file)
    };
    let file = existing(&file, root, "--runtime", ErrorCode::DependencyUnavailable)?;
    let (_, bytes) = read_bounded(&file, RUNTIME_LIMIT).map_err(|_| {
        refuse(
            ErrorCode::DependencyUnavailable,
            "--runtime",
            "cannot be read as a regular file of at most 64 KiB",
        )
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| refuse(ErrorCode::SchemaInvalid, "runtime", "malformed document"))?;
    let document = toml::de::Deserializer::parse(text)
        .map_err(|_| refuse(ErrorCode::SchemaInvalid, "runtime", "malformed document"))?;
    let raw: RawRuntime = serde_path_to_error::deserialize(document).map_err(|error| {
        refuse(
            ErrorCode::SchemaInvalid,
            field_path(error.path()),
            "invalid, missing or unknown field",
        )
    })?;
    if raw.schema_version != RUNTIME_SCHEMA {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            "schema_version",
            "must be scourge.operator-runtime.v1",
        ));
    }
    let origin = TargetOrigin::parse(&raw.origin).map_err(|_| {
        refuse(
            ErrorCode::SchemaInvalid,
            "origin",
            "must be an http:// or https:// origin with no path",
        )
    })?;
    let host = origin_host(&origin)
        .ok_or_else(|| refuse(ErrorCode::SchemaInvalid, "origin", "names no host"))?;
    let paired_origin = match &raw.paired_baseline_origin {
        None => None,
        Some(value) => {
            let paired = TargetOrigin::parse(value).map_err(|_| {
                refuse(
                    ErrorCode::SchemaInvalid,
                    "paired_baseline_origin",
                    "must be an http:// or https:// origin with no path",
                )
            })?;
            if origin_host(&paired).as_deref() != Some(host.as_str()) || paired == origin {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "paired_baseline_origin",
                    "must name a different build on the same host as origin",
                ));
            }
            Some(paired)
        }
    };

    let registry = match raw.registry {
        None => None,
        Some(declared) => Some(load_registry(declared, root)?),
    };
    check_declared_operations(draft, registry.as_ref())?;

    let teapot = existing(
        &raw.executables.teapot,
        root,
        "executables.teapot",
        ErrorCode::DependencyUnavailable,
    )?;
    let investigation = existing(
        &raw.executables.investigation,
        root,
        "executables.investigation",
        ErrorCode::DependencyUnavailable,
    )?;
    let hallpass = raw
        .executables
        .hallpass
        .as_ref()
        .map(|path| {
            existing(
                path,
                root,
                "executables.hallpass",
                ErrorCode::DependencyUnavailable,
            )
        })
        .transpose()?;
    let pass = existing(&raw.pass, root, "pass", ErrorCode::DependencyUnavailable)?;
    let (_, pass_bytes) = read_bounded(&pass, RUNTIME_LIMIT).map_err(|_| {
        refuse(
            ErrorCode::DependencyUnavailable,
            "pass",
            "cannot be read as a regular file of at most 64 KiB",
        )
    })?;
    let home = check_home(&raw.home, root)?;
    let exploration = raw
        .exploration
        .as_ref()
        .map(|exploration| check_exploration(exploration, root, &home, draft))
        .transpose()?;
    let oob = raw
        .oob
        .as_ref()
        .map(|oob| check_oob(oob, root))
        .transpose()?;

    let owner = match raw.owner {
        None => None,
        Some(owner) => {
            let label: Label = owner.parse().map_err(|_| {
                refuse(
                    ErrorCode::SchemaInvalid,
                    "owner",
                    "is not a principal label",
                )
            })?;
            if !draft.principals().contains_key(&label) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "owner",
                    "names no principal the engagement declares",
                ));
            }
            Some(label)
        }
    };

    // Shared custody here records separate_principals_unconfined and
    // isolated custody separate_principals, so every principal needs a
    // verifier session of its own (plan §3.4). An isolated binding is the
    // operator's side of the printed worker boundary: each run still needs
    // the host's qualification record (INV-38).
    let mut declared = BTreeSet::new();
    let mut required = BTreeSet::new();
    for principal in draft.principals().values() {
        let Some(verifier) = &principal.verifier_session else {
            return Err(RuntimeRefusal {
                code: ErrorCode::CapabilityUnavailable,
                refusal: FieldRefusal {
                    source: "engagement",
                    field: "principal.*.verifier_session".to_owned(),
                    problem: "every principal needs a verifier session for an operator runtime"
                        .to_owned(),
                },
            });
        };
        for (reference, verifier_side) in [(&principal.session, false), (verifier, true)] {
            let native = crate::teapot::native_session(reference.as_str()).ok_or_else(|| {
                RuntimeRefusal {
                    code: ErrorCode::SchemaInvalid,
                    refusal: FieldRefusal {
                        source: "engagement",
                        field: "principal.*.session".to_owned(),
                        problem: "is not a registered session reference".to_owned(),
                    },
                }
            })?;
            declared.insert(native.as_str().to_owned());
            if verifier_side {
                required.insert(native);
            }
        }
    }
    let mut credentials = Vec::new();
    for (session, credential) in &raw.credentials {
        let field = if valid_session_label(session) {
            format!("credentials.{session}")
        } else {
            "credentials.*".to_owned()
        };
        if !declared.contains(session) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field,
                "is not a session the engagement declares",
            ));
        }
        let parts = std::iter::once((
            field.clone(),
            &credential.cookie,
            &credential.header,
            &credential.scheme,
            &credential.source,
        ))
        .chain(credential.also.iter().enumerate().map(|(index, extra)| {
            (
                format!("{field}.also.[{index}]"),
                &extra.cookie,
                &extra.header,
                &extra.scheme,
                &extra.source,
            )
        }));
        let mut names = BTreeSet::new();
        for (field, cookie, header, scheme, source) in parts {
            let kind = credential_kind(&field, cookie, header, scheme)?;
            let name = match &kind {
                CredentialKind::Cookie(name) => format!("cookie:{name}"),
                CredentialKind::Header { name, .. } => format!("header:{}", name.to_lowercase()),
            };
            if !names.insert(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "repeats a cookie or header name the session already sends",
                ));
            }
            let source_field = format!("{field}.source");
            let source = existing(
                source,
                root,
                &source_field,
                ErrorCode::DependencyUnavailable,
            )?;
            let secret = match &kind {
                CredentialKind::Cookie(_) => read_secret(
                    &source,
                    &source_field,
                    cookie_value,
                    "must hold one cookie value on one line",
                )?,
                CredentialKind::Header { scheme: None, .. } => read_secret(
                    &source,
                    &source_field,
                    raw_header_value,
                    "must hold one header value of visible characters on one line, with no space at either end",
                )?,
                CredentialKind::Header { .. } => read_secret(
                    &source,
                    &source_field,
                    header_value,
                    "must hold one header value of visible characters with no space on one line",
                )?,
            };
            if matches!(kind, CredentialKind::Header { scheme: None, .. })
                && (secret.expose().starts_with(' ') || secret.expose().ends_with(' '))
            {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    source_field,
                    "must hold one header value of visible characters on one line, with no space at either end",
                ));
            }
            credentials.push(SessionCredential {
                session: session.parse().map_err(|_| {
                    refuse(ErrorCode::SchemaInvalid, field.clone(), "invalid session")
                })?,
                kind,
                secret,
                source: source.clone(),
            });
        }
    }
    for session in &required {
        if !raw.credentials.contains_key(session.as_str()) {
            return Err(refuse(
                ErrorCode::InputRequired,
                format!("credentials.{}", session.as_str()),
                "a verifier session needs an operator credential source",
            ));
        }
    }
    let mut verifier_sessions: Vec<SessionName> = required.into_iter().collect();
    verifier_sessions.push(
        crate::operations::ANONYMOUS_SESSION
            .parse()
            .expect("anonymous session name"),
    );
    Ok(OperatorRuntime {
        origin,
        paired_origin,
        host,
        environment: raw.environment,
        home,
        pass,
        pass_bytes,
        owner,
        teapot,
        investigation,
        hallpass,
        credentials,
        verifier_sessions,
        registry,
        exploration,
        oob,
    })
}

/// `oob.server` is `https://HOST:PORT` with no path or credentials;
/// `oob.pin` is `sha256:` and 64 lowercase hex digits; the client secret
/// is printable ASCII with no space; each `oob.excluded_sources` entry is an
/// IP address.
fn check_oob(raw: &RawOob, root: &Path) -> Result<OobBinding, RuntimeRefusal> {
    let authority = raw.server.strip_prefix("https://").unwrap_or_default();
    let port = authority
        .rsplit_once(':')
        .and_then(|(host, port)| (!host.is_empty()).then_some(port))
        .and_then(|port| port.parse::<u16>().ok());
    if authority.is_empty()
        || !matches!(port, Some(1..))
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'@' | b'?' | b'#') || !b.is_ascii_graphic())
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            "oob.server",
            "must be the server's API origin, https://HOST:PORT",
        ));
    }
    let digits = raw.pin.strip_prefix("sha256:").unwrap_or_default();
    if digits.len() != 64
        || !digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            "oob.pin",
            "must be sha256: and 64 lowercase hex digits",
        ));
    }
    let source = existing(&raw.client, root, "oob.client", ErrorCode::InputRequired)?;
    let secret = read_secret(
        &source,
        "oob.client",
        |b| b.is_ascii_graphic(),
        "must be the client secret oob client add printed",
    )?;
    let mut excluded_sources = Vec::with_capacity(raw.excluded_sources.len());
    for source in &raw.excluded_sources {
        let Ok(address) = source.parse::<IpAddr>() else {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "oob.excluded_sources",
                "must list IP addresses, such as 203.0.113.7 or 2001:db8::7",
            ));
        };
        if !excluded_sources.contains(&address) {
            excluded_sources.push(address);
        }
    }
    Ok(OobBinding {
        server: raw.server.clone(),
        pin: raw.pin.clone(),
        secret,
        source,
        excluded_sources,
    })
}

/// The exploration table binds an isolated engagement's exploration project:
/// an initialized Teapot project outside the inspected tree and outside the
/// verifier's home, where Scourge provisions the verifier's own project.
/// Shared custody explores in the bound project, so the table is refused.
fn check_exploration(
    raw: &RawExploration,
    root: &Path,
    verifier_home: &Path,
    draft: &EngagementDraft,
) -> Result<ExplorationProject, RuntimeRefusal> {
    if draft.settings().required_custody != Custody::Isolated {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            "exploration",
            "binds the exploration project of an isolated engagement only; shared custody explores in the bound project",
        ));
    }
    let checked = |path: &Path, field: &str| -> Result<PathBuf, RuntimeRefusal> {
        let path = existing(path, root, field, ErrorCode::DependencyUnavailable)?;
        if inside(&path, verifier_home) {
            return Err(refuse(
                ErrorCode::AuthorityRequired,
                field,
                "is inside or contains the verifier's runtime home; the exploration project is another Teapot project",
            ));
        }
        Ok(path)
    };
    let project = checked(&raw.project, "exploration.project")?;
    if !project.join(".teapot").is_dir() {
        return Err(refuse(
            ErrorCode::DependencyUnavailable,
            "exploration.project",
            "is not an initialized Teapot project",
        ));
    }
    let home = checked(&raw.home, "exploration.home")?;
    let runtime_dir = raw
        .runtime_dir
        .as_deref()
        .map(|path| checked(path, "exploration.runtime_dir"))
        .transpose()?;
    Ok(ExplorationProject {
        project,
        home,
        runtime_dir,
    })
}

/// The operator's registry entries, inline or from the file the table names
/// (outside the inspected tree), validated and pinned with their digest.
fn load_registry(declared: RawRegistry, root: &Path) -> Result<OperatorRegistry, RuntimeRefusal> {
    let (identity, resources, fetches, pages) = match declared.file {
        None => (
            declared.identity,
            declared.resources,
            declared.fetches,
            declared.pages,
        ),
        Some(path) => {
            if declared.identity.is_some()
                || !declared.resources.is_empty()
                || !declared.fetches.is_empty()
                || !declared.pages.is_empty()
            {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "registry.file",
                    "cannot be combined with inline registry entries",
                ));
            }
            let file = existing(
                &path,
                root,
                "registry.file",
                ErrorCode::DependencyUnavailable,
            )?;
            let (_, bytes) = read_bounded(&file, RUNTIME_LIMIT).map_err(|_| {
                refuse(
                    ErrorCode::DependencyUnavailable,
                    "registry.file",
                    "cannot be read as a regular file of at most 64 KiB",
                )
            })?;
            let malformed = || {
                refuse(
                    ErrorCode::SchemaInvalid,
                    "registry.file",
                    "malformed document",
                )
            };
            let text = std::str::from_utf8(&bytes).map_err(|_| malformed())?;
            let document = toml::de::Deserializer::parse(text).map_err(|_| malformed())?;
            let body: RawRegistryFile =
                serde_path_to_error::deserialize(document).map_err(|error| {
                    refuse(
                        ErrorCode::SchemaInvalid,
                        format!("registry.{}", field_path(error.path())),
                        "invalid, missing or unknown field",
                    )
                })?;
            (body.identity, body.resources, body.fetches, body.pages)
        }
    };
    OperatorRegistry::from_decls(identity, resources)
        .and_then(|registry| registry.with_fetches(fetches))
        .and_then(|registry| registry.with_pages(pages))
        .map_err(|entry| {
            refuse(
                entry.code,
                format!("registry.{}", entry.field),
                entry.problem,
            )
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRegistryFile {
    #[serde(default)]
    identity: Option<registry::IdentityDecl>,
    #[serde(default)]
    resources: BTreeMap<String, registry::ResourceDecl>,
    #[serde(default)]
    fetches: BTreeMap<String, registry::FetchDecl>,
    #[serde(default)]
    pages: BTreeMap<String, registry::PageDecl>,
}

/// Every operation, resource and selector reference the engagement names must
/// resolve in the registry this binding will pin: refused here, before any
/// traffic, naming the stanza (plan 6.2, INV-36).
fn check_declared_operations(
    draft: &EngagementDraft,
    operator: Option<&OperatorRegistry>,
) -> Result<(), RuntimeRefusal> {
    use crate::operations::{PropertyGap, Registry, registered_identity_probe};
    let registry = Registry::extended(operator);
    let unregistered = |field: String, problem: &str| RuntimeRefusal {
        code: ErrorCode::CapabilityUnavailable,
        refusal: FieldRefusal {
            source: "engagement",
            field,
            problem: problem.to_owned(),
        },
    };
    for (label, principal) in draft.principals() {
        if !registered_identity_probe(&principal.identity_probe) {
            return Err(unregistered(
                format!("engagement.principal.{}.identity_probe", label.as_str()),
                "names an identity operation or selector the registry does not register",
            ));
        }
    }
    for (label, property) in draft.properties() {
        let Err(gaps) = registry.classify_property(property) else {
            continue;
        };
        let (suffix, problem) = match gaps.first() {
            Some(PropertyGap::UnregisteredResource) => (
                "resource",
                "names a resource the registry does not register",
            ),
            Some(PropertyGap::NoCanaryField | PropertyGap::UnregisteredField) => (
                "plant.fields",
                "names plant fields other than the registered canary fields",
            ),
            Some(PropertyGap::NoRemoveRoute) => (
                "remove",
                "is not the registered removal operation of the resource",
            ),
            _ => (
                "read",
                "names a read or plant operation or selector the registry does not register for the resource",
            ),
        };
        return Err(unregistered(
            format!("engagement.property.{}.{suffix}", label.as_str()),
            problem,
        ));
    }
    for (label, fetch) in draft.fetches() {
        let registered = crate::engagement::fetch_name(&fetch.operation).is_some_and(|name| {
            operator.is_some_and(|registry| registry.fetches.contains_key(name))
        });
        if !registered {
            return Err(unregistered(
                format!("engagement.fetch.{}.operation", label.as_str()),
                "names a fetch route the registry does not register",
            ));
        }
    }
    for (label, script) in draft.scripts() {
        if let Some((key, problem)) = registry.script_gap(script, operator) {
            return Err(unregistered(
                format!("engagement.script.{}.{key}", label.as_str()),
                problem,
            ));
        }
    }
    Ok(())
}

/// The home must be absolute, outside the tree, and absent or an empty
/// directory owned by the operator; its parent must exist.
fn check_home(home: &Path, root: &Path) -> Result<PathBuf, RuntimeRefusal> {
    if !home.is_absolute()
        || home
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            "home",
            "must be an absolute path",
        ));
    }
    let name = home
        .file_name()
        .ok_or_else(|| refuse(ErrorCode::SchemaInvalid, "home", "names no directory"))?;
    let parent = home
        .parent()
        .and_then(|parent| fs::canonicalize(parent).ok())
        .ok_or_else(|| {
            refuse(
                ErrorCode::DependencyUnavailable,
                "home",
                "has no existing parent directory",
            )
        })?;
    let home = parent.join(name);
    if inside(&home, root) {
        return Err(refuse(
            ErrorCode::AuthorityRequired,
            "home",
            "is inside the inspected tree; operator authority must come from outside it",
        ));
    }
    match fs::symlink_metadata(&home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(home),
        Ok(metadata)
            if metadata.is_dir()
                && metadata.uid() == rustix::process::geteuid().as_raw()
                && fs::read_dir(&home).is_ok_and(|mut entries| entries.next().is_none()) =>
        {
            Ok(home)
        }
        _ => Err(refuse(
            ErrorCode::UsageError,
            "home",
            "must be a new or empty directory the operator owns",
        )),
    }
}

#[cfg(test)]
mod tests;
