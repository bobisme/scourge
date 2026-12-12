//! Metadata-only Teapot reads used to turn discovery objects into Scourge
//! leads. These commands are read-only local project-store operations. The
//! returned types deliberately have no field capable of carrying a response
//! body, finding detail, reproduction note, remediation, or producer verdict.

use std::{
    collections::{BTreeMap, BTreeSet},
    process::{Command, Stdio},
};
#[cfg(target_os = "linux")]
use std::{
    os::unix::process::CommandExt as _,
    sync::{Arc, OnceLock},
};

use serde_json::Value;

use super::{Environment, ExecutableKind, process};
use crate::{
    ids::WireText,
    json_input,
    wire::{AbsolutePath, ErrorCode},
};

/// A passive lookup may inspect at most this many 1000-row pages across all
/// declared sessions. Exceeding the bound is explicit; it is never reported as
/// an absent flow.
const MAX_FLOW_PAGES: usize = 1024;

/// Native refusal reasons that name the project's engine rather than the
/// request: Teapot selects the engine from the project lock at each call.
const ENGINE_REASONS: [&str; 6] = [
    "engine-not-running",
    "engine-unreachable",
    "engine-busy",
    "engine-stopping",
    "wrong-project",
    "wrong-engine",
];

#[derive(Clone, Debug)]
pub struct PassiveTeapot {
    executable: AbsolutePath,
    executable_kind: ExecutableKind,
    project: AbsolutePath,
    environment: Environment,
    #[cfg(target_os = "linux")]
    bound_executable: Arc<OnceLock<Arc<super::BoundExecutable>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProducerObject {
    Finding,
    Lead,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportHint {
    pub object: ProducerObject,
    pub title: WireText,
    pub endpoint: WireText,
    pub flow_ids: Vec<u64>,
    pub class: Option<WireText>,
    pub producer_confidence: Option<WireText>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowHint {
    pub id: u64,
    pub endpoint: WireText,
    pub session: WireText,
}

/// Teapot's `sitemap show` allows at most this many rows in one reply.
const MAX_SITE_MAP_ROWS: usize = 10_000;
/// Teapot's `params list` allows at most this many rows in one reply.
const MAX_PARAMETER_ROWS: usize = 500;
const MAX_PARAMETER_PAGES: usize = 20;
/// Teapot's `authz matrix` allows at most this many rows in one reply.
const MAX_MATRIX_ROWS: usize = 1000;
const MAX_MATRIX_PAGES: usize = 64;
/// Teapot's `leads list` allows at most this many rows in one reply.
const MAX_LEAD_ROWS: usize = 1000;
const MAX_LEAD_PAGES: usize = 64;

/// One endpoint shape of Teapot's site map. Host and path are target text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SiteMapNode {
    pub host: String,
    pub method: String,
    pub path: String,
}

/// One site-map node and the session names Teapot saw on it (its own
/// traffic). An empty list: seen with no session only. `None`: the reply
/// did not say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedNode {
    pub node: SiteMapNode,
    pub sessions: Option<Vec<String>>,
}

/// One row of Teapot's parameter inventory, without its sample values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedParameter {
    pub location: String,
    /// The name as the inventory groups it (`$.order_id`, `{id}@3`).
    pub name: String,
    /// Endpoints that carry it.
    pub nodes: u64,
    /// The endpoint where it is seen most: `METHOD scheme://host/template`.
    pub example: Option<String>,
}

/// One cell of Teapot's authorization matrix: a session and the state of
/// its latest stored comparison (`same`, `denied`, `untested`, ...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMatrixCell {
    pub session: String,
    pub state: String,
    /// The reference session this cell's own result was compared against;
    /// `None` when Teapot no longer knows it, or for `reference`/`untested`.
    pub reference: Option<String>,
}

/// One endpoint shape of the matrix. Method, host and path are null when
/// the site map has no node for the shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMatrixRow {
    pub method: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    /// The reference session of the shape's newest result, when known.
    pub reference: Option<String>,
    pub cells: Vec<ObservedMatrixCell>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedMatrix {
    pub rows: Vec<ObservedMatrixRow>,
    /// Sessions with results that are not columns (Teapot shows at most 8).
    pub sessions_not_shown: u64,
}

/// One Teapot lead without its title or follow-up command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedTeapotLead {
    pub id: u64,
    pub rule: String,
    pub state: String,
    pub tested: bool,
    pub method: String,
    pub host: String,
    pub path: String,
    pub point: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JsonBodyFields {
    /// Unique names in the inventory's order: most carried first.
    pub names: Vec<String>,
    /// Inventory rows whose name is nested or outside the draftable spelling.
    pub skipped: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum PassiveError {
    #[error("invalid passive Teapot selector")]
    InvalidArgument,
    #[error("the producer object was not found")]
    NotFound,
    #[error("the passive Teapot read was unavailable")]
    Unavailable,
    #[error("Teapot returned invalid passive metadata")]
    InvalidOutput,
    #[error("the flow did not identify exactly one declared session")]
    AmbiguousSession,
    #[error("the passive flow lookup exceeded its page bound")]
    PaginationLimit,
    /// Teapot found an engine recorded for the bound project but could not
    /// use it: the engine stopped, or another engine or process now holds
    /// the project's lock. The native reason is kept for the operator.
    #[error("the bound Teapot engine could not be used ({})", .0.as_str())]
    EngineUnavailable(WireText),
}

impl PassiveError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidArgument => ErrorCode::UsageError,
            Self::NotFound => ErrorCode::ObjectNotFound,
            Self::Unavailable => ErrorCode::DependencyUnavailable,
            Self::InvalidOutput => ErrorCode::IntegrityFailure,
            Self::AmbiguousSession => ErrorCode::InputAmbiguous,
            Self::PaginationLimit => ErrorCode::DependencyUnavailable,
            Self::EngineUnavailable(_) => ErrorCode::DependencyUnavailable,
        }
    }
}

impl PassiveTeapot {
    pub fn new(
        executable: AbsolutePath,
        executable_kind: ExecutableKind,
        project: AbsolutePath,
        environment: Environment,
    ) -> Self {
        Self {
            executable,
            executable_kind,
            project,
            environment,
            #[cfg(target_os = "linux")]
            bound_executable: Arc::new(OnceLock::new()),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn with_bound_executable(
        mut self,
        executable: Arc<OnceLock<Arc<super::BoundExecutable>>>,
    ) -> Self {
        self.bound_executable = executable;
        self
    }

    #[cfg(target_os = "linux")]
    pub(super) fn command(&self) -> Command {
        if let Some(bound) = self.bound_executable.get() {
            let mut command = Command::new(bound.program());
            command.arg0(self.executable.as_str());
            command
        } else {
            Command::new(self.executable.as_str())
        }
    }

    /// Highest retained flow ID at this instant, or `None` when the project
    /// has no retained flows. This is the verifier's pre-send recovery floor;
    /// it is metadata-only and never reaches the target.
    pub fn highest_flow_id(&self) -> Result<Option<u64>, PassiveError> {
        let envelope = self.read(&["flows", "list", "--limit", "1", "--order", "newest"])?;
        let rows = envelope
            .get("flows")
            .and_then(Value::as_array)
            .ok_or(PassiveError::InvalidOutput)?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] => row
                .as_object()
                .ok_or(PassiveError::InvalidOutput)
                .and_then(|row| integer(row, "id"))
                .and_then(|id| {
                    (id > 0)
                        .then_some(Some(id))
                        .ok_or(PassiveError::InvalidOutput)
                }),
            _ => Err(PassiveError::InvalidOutput),
        }
    }

    pub fn finding(&self, id: u64) -> Result<ImportHint, PassiveError> {
        let id = id.to_string();
        let envelope = self.read(&["findings", "show", &id])?;
        let finding = object_at(&envelope, "finding")?;
        let title = string(finding, "title")?;
        let check = string(finding, "check")?;
        let confidence = string(finding, "confidence")?;
        let endpoint = finding
            .get("endpoint")
            .and_then(Value::as_object)
            .ok_or(PassiveError::InvalidOutput)?;
        let endpoint = endpoint_label(
            string(endpoint, "method")?,
            Some(string(endpoint, "scheme")?),
            string(endpoint, "host")?,
            integer(endpoint, "port")?,
            string(endpoint, "path")?,
        )?;
        let evidence = finding
            .get("evidence")
            .and_then(Value::as_array)
            .ok_or(PassiveError::InvalidOutput)?;
        let mut flow_ids = BTreeSet::new();
        for row in evidence {
            let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
            match row.get("flow") {
                Some(Value::Null) => {}
                Some(value) => {
                    flow_ids.insert(value.as_u64().ok_or(PassiveError::InvalidOutput)?);
                }
                None => return Err(PassiveError::InvalidOutput),
            }
        }
        if let Some(flow) = finding
            .get("reproduction")
            .and_then(Value::as_object)
            .and_then(|value| value.get("flow"))
            .filter(|value| !value.is_null())
        {
            flow_ids.insert(flow.as_u64().ok_or(PassiveError::InvalidOutput)?);
        }
        Ok(ImportHint {
            object: ProducerObject::Finding,
            title: wire(title)?,
            endpoint,
            flow_ids: flow_ids.into_iter().collect(),
            class: check_mapping(check).as_deref().map(wire).transpose()?,
            producer_confidence: Some(wire(confidence)?),
        })
    }

    pub fn lead(&self, id: u64) -> Result<ImportHint, PassiveError> {
        let id = id.to_string();
        let envelope = self.read(&["leads", "show", &id])?;
        let lead = object_at(&envelope, "lead")?;
        let title = string(lead, "title")?;
        // The rule is read only to validate the pinned response shape. No
        // current Teapot lead rule has a declared Scourge class mapping.
        let _rule = string(lead, "rule")?;
        let endpoint = lead
            .get("endpoint")
            .and_then(Value::as_object)
            .ok_or(PassiveError::InvalidOutput)?;
        let endpoint = endpoint_label(
            string(endpoint, "method")?,
            None,
            string(endpoint, "host")?,
            integer(endpoint, "port")?,
            string(endpoint, "path")?,
        )?;
        let flows = lead
            .get("flows")
            .and_then(Value::as_array)
            .ok_or(PassiveError::InvalidOutput)?;
        let mut flow_ids = BTreeSet::new();
        for flow in flows {
            flow_ids.insert(flow.as_u64().ok_or(PassiveError::InvalidOutput)?);
        }
        Ok(ImportHint {
            object: ProducerObject::Lead,
            title: wire(title)?,
            endpoint,
            flow_ids: flow_ids.into_iter().collect(),
            class: None,
            producer_confidence: None,
        })
    }

    /// Identify a flow's route and session without reading its message or body.
    /// Teapot's list row omits the session, so the exact flow is looked up under
    /// each operator-declared session filter. No target operation is invoked.
    pub fn flow(
        &self,
        id: u64,
        declared_sessions: impl IntoIterator<Item = WireText>,
    ) -> Result<FlowHint, PassiveError> {
        let mut matches = Vec::new();
        let mut pages_read = 0;
        for session in declared_sessions {
            let filter = format!("session:{}", session.as_str());
            let mut after: Option<WireText> = None;
            let mut seen_cursors = BTreeSet::new();
            loop {
                if pages_read == MAX_FLOW_PAGES {
                    return Err(PassiveError::PaginationLimit);
                }
                pages_read += 1;
                let mut words = vec![
                    "flows", "list", &filter, "--limit", "1000", "--order", "oldest",
                ];
                if let Some(cursor) = &after {
                    words.extend(["--after", cursor.as_str()]);
                }
                let envelope = self.read(&words)?;
                let rows = envelope
                    .get("flows")
                    .and_then(Value::as_array)
                    .ok_or(PassiveError::InvalidOutput)?;
                let mut found = false;
                for row in rows {
                    let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
                    if integer(row, "id")? != id {
                        continue;
                    }
                    let method =
                        optional_string(row, "method")?.ok_or(PassiveError::InvalidOutput)?;
                    let host = optional_string(row, "host")?.ok_or(PassiveError::InvalidOutput)?;
                    let path = optional_string(row, "path")?.ok_or(PassiveError::InvalidOutput)?;
                    let scheme =
                        optional_string(row, "scheme")?.ok_or(PassiveError::InvalidOutput)?;
                    let port = optional_integer(row, "port")?.ok_or(PassiveError::InvalidOutput)?;
                    matches.push(FlowHint {
                        id,
                        endpoint: endpoint_label(method, Some(scheme), host, port, path)?,
                        session: session.clone(),
                    });
                    found = true;
                }
                if found {
                    break;
                }
                let Some(cursor) = next_flow_cursor(&envelope)? else {
                    break;
                };
                if !seen_cursors.insert(cursor.clone()) {
                    return Err(PassiveError::InvalidOutput);
                }
                after = Some(cursor);
            }
        }
        match matches.as_slice() {
            [one] => Ok(one.clone()),
            [] => Err(PassiveError::NotFound),
            _ => Err(PassiveError::AmbiguousSession),
        }
    }

    /// Read the endpoint shapes of Teapot's site map: host, method and path
    /// template of every node. With `body_field`, only the nodes that have a
    /// flow whose JSON request body carries that top-level field. This reads
    /// the local project store; Teapot answers it without an engine. Counts,
    /// statuses, sessions and every other per-node observation are dropped.
    pub fn site_map(&self, body_field: Option<&str>) -> Result<Vec<SiteMapNode>, PassiveError> {
        let nodes: BTreeSet<SiteMapNode> = self
            .site_map_rows(body_field)?
            .into_iter()
            .map(|node| node.node)
            .collect();
        Ok(nodes.into_iter().collect())
    }

    /// The same read of the whole site map, keeping the session names Teapot
    /// saw on each node (`scourge map`). Every other per-node observation is
    /// dropped. An empty list is a node seen with no session only.
    pub fn site_map_sessions(&self) -> Result<Vec<ObservedNode>, PassiveError> {
        self.site_map_rows(None)
    }

    fn site_map_rows(&self, body_field: Option<&str>) -> Result<Vec<ObservedNode>, PassiveError> {
        let limit = MAX_SITE_MAP_ROWS.to_string();
        let mut words = vec!["sitemap", "show", "--all", "--limit", limit.as_str()];
        let filter;
        if let Some(field) = body_field {
            if !draft_field_name(field) {
                return Err(PassiveError::InvalidArgument);
            }
            // Anchored on the object syntax, so the name escaped inside a
            // JSON string value does not match.
            filter = format!(r#"req.body~/[{{,]\s*"{field}"\s*:/"#);
            words.extend(["--filter", filter.as_str()]);
        }
        let envelope = self.read(&words)?;
        let map = object_at(&envelope, "sitemap")?;
        // A lagging, cut or truncated view is not the capture: refuse it
        // rather than draft from part of it.
        if integer(map, "backlog")? != 0
            || integer(map, "more")? != 0
            || integer(map, "folded")? != 0
            || map.get("filter_cut").and_then(Value::as_bool) != Some(false)
        {
            return Err(PassiveError::PaginationLimit);
        }
        let rows = map
            .get("rows")
            .and_then(Value::as_array)
            .ok_or(PassiveError::InvalidOutput)?;
        let mut nodes = Vec::new();
        for row in rows {
            let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
            if string(row, "kind")? != "node" {
                continue;
            }
            let method = optional_string(row, "method")?.ok_or(PassiveError::InvalidOutput)?;
            let host = string(row, "host")?;
            let path = string(row, "path")?;
            if method.is_empty()
                || method.len() > 16
                || !method.bytes().all(|byte| byte.is_ascii_uppercase())
                || !path.starts_with('/')
                || path.len() > 2048
                || host.len() > 512
            {
                return Err(PassiveError::InvalidOutput);
            }
            // Absent: the reply does not say which sessions were seen.
            let sessions = match row.get("sessions") {
                None | Some(Value::Null) => None,
                Some(value) => Some(
                    value
                        .as_array()
                        .ok_or(PassiveError::InvalidOutput)?
                        .iter()
                        .map(|session| {
                            session
                                .as_str()
                                .filter(|name| !name.is_empty() && name.len() <= 256)
                                .map(str::to_owned)
                                .ok_or(PassiveError::InvalidOutput)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            };
            nodes.push(ObservedNode {
                node: SiteMapNode {
                    host: host.to_owned(),
                    method: method.to_owned(),
                    path: path.to_owned(),
                },
                sessions,
            });
        }
        Ok(merge_nodes(nodes))
    }

    /// Names of the top-level JSON request-body fields in Teapot's parameter
    /// inventory. Sample values are never requested (`--values` is not
    /// passed) and never returned; a name outside the draftable spelling is
    /// counted, not kept.
    pub fn json_body_fields(&self) -> Result<JsonBodyFields, PassiveError> {
        let mut names = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skipped = 0_u64;
        for row in self.parameters("json")? {
            match row.name.strip_prefix("$.") {
                Some(name) if draft_field_name(name) => {
                    if seen.insert(name.to_owned()) {
                        names.push(name.to_owned());
                    }
                }
                _ => skipped += 1,
            }
        }
        Ok(JsonBodyFields { names, skipped })
    }

    /// Every row of Teapot's parameter inventory at one location, most
    /// carried first: its name, how many endpoints carry it, and its example
    /// endpoint. Sample values are never requested (`--values` is not
    /// passed) and never returned.
    pub fn parameters(&self, location: &str) -> Result<Vec<ObservedParameter>, PassiveError> {
        if !matches!(location, "json" | "query" | "path" | "form") {
            return Err(PassiveError::InvalidArgument);
        }
        let limit = MAX_PARAMETER_ROWS.to_string();
        let mut found = Vec::new();
        let mut offset = 0_usize;
        for _ in 0..MAX_PARAMETER_PAGES {
            let start = offset.to_string();
            let envelope = self.read(&[
                "params",
                "list",
                "--location",
                location,
                "--limit",
                limit.as_str(),
                "--offset",
                start.as_str(),
            ])?;
            let rows = envelope
                .get("params")
                .and_then(Value::as_array)
                .ok_or(PassiveError::InvalidOutput)?;
            for row in rows {
                let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
                if string(row, "location")? != location {
                    return Err(PassiveError::InvalidOutput);
                }
                let name = string(row, "name")?;
                if name.is_empty() || name.len() > 512 {
                    return Err(PassiveError::InvalidOutput);
                }
                found.push(ObservedParameter {
                    location: location.to_owned(),
                    name: name.to_owned(),
                    nodes: row.get("nodes").and_then(Value::as_u64).unwrap_or(0),
                    example: row
                        .get("example")
                        .and_then(Value::as_str)
                        .filter(|example| example.len() <= 4096)
                        .map(str::to_owned),
                });
            }
            if !has_advice(&envelope, "more")? {
                return Ok(found);
            }
            if rows.is_empty() {
                return Err(PassiveError::InvalidOutput);
            }
            offset += rows.len();
        }
        Err(PassiveError::PaginationLimit)
    }

    /// Teapot's authorization matrix: for every endpoint shape, each default
    /// session column's latest stored `authz compare` state. Read-only;
    /// Teapot answers it from its project store with or without an engine.
    /// Statuses, lengths, similarities, flows and diffs are dropped.
    pub fn authz_matrix(&self) -> Result<ObservedMatrix, PassiveError> {
        let limit = MAX_MATRIX_ROWS.to_string();
        let mut matrix = ObservedMatrix::default();
        let mut after: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..MAX_MATRIX_PAGES {
            let mut words = vec!["authz", "matrix", "--limit", limit.as_str()];
            if let Some(cursor) = &after {
                words.extend(["--after", cursor.as_str()]);
            }
            let envelope = self.read(&words)?;
            let page = object_at(&envelope, "matrix")?;
            matrix.sessions_not_shown = matrix
                .sessions_not_shown
                .max(integer(page, "sessions_not_shown")?);
            let rows = page
                .get("rows")
                .and_then(Value::as_array)
                .ok_or(PassiveError::InvalidOutput)?;
            for row in rows {
                let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
                let cells = row
                    .get("cells")
                    .and_then(Value::as_array)
                    .ok_or(PassiveError::InvalidOutput)?
                    .iter()
                    .map(|cell| {
                        let cell = cell.as_object().ok_or(PassiveError::InvalidOutput)?;
                        Ok(ObservedMatrixCell {
                            session: bounded(string(cell, "session")?, 256)?,
                            state: bounded(string(cell, "state")?, 32)?,
                            reference: match cell.get("reference") {
                                None | Some(Value::Null) => None,
                                Some(value) => Some(bounded(
                                    value.as_str().ok_or(PassiveError::InvalidOutput)?,
                                    256,
                                )?),
                            },
                        })
                    })
                    .collect::<Result<Vec<_>, PassiveError>>()?;
                let text = |key: &str, max: usize| -> Result<Option<String>, PassiveError> {
                    optional_string(row, key)?
                        .map(|value| bounded(value, max))
                        .transpose()
                };
                matrix.rows.push(ObservedMatrixRow {
                    method: text("method", 16)?,
                    host: text("host", 512)?,
                    path: text("path", 2048)?,
                    reference: match row.get("reference") {
                        None => None,
                        Some(_) => text("reference", 256)?,
                    },
                    cells,
                });
            }
            if page.get("more").and_then(Value::as_bool) != Some(true) {
                return Ok(matrix);
            }
            let cursor = page
                .get("next_cursor")
                .and_then(Value::as_str)
                .filter(|cursor| !cursor.is_empty() && cursor.len() <= 256)
                .ok_or(PassiveError::InvalidOutput)?
                .to_owned();
            if !seen_cursors.insert(cursor.clone()) {
                return Err(PassiveError::InvalidOutput);
            }
            after = Some(cursor);
        }
        Err(PassiveError::PaginationLimit)
    }

    /// Every Teapot lead of the project in every state: its id, rule, state,
    /// whether its endpoint was tested, the endpoint and the point's name.
    /// Titles and follow-up commands are dropped.
    pub fn teapot_leads(&self) -> Result<Vec<ObservedTeapotLead>, PassiveError> {
        let limit = MAX_LEAD_ROWS.to_string();
        let mut leads = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_LEAD_PAGES {
            let mut words = vec!["leads", "list", "--state", "all", "--limit", limit.as_str()];
            if let Some(cursor) = &after {
                words.extend(["--after", cursor.as_str()]);
            }
            let envelope = self.read(&words)?;
            let page = object_at(&envelope, "leads")?;
            let rows = page
                .get("rows")
                .and_then(Value::as_array)
                .ok_or(PassiveError::InvalidOutput)?;
            let mut last = None;
            for row in rows {
                let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
                let id = integer(row, "id")?;
                last = Some(id);
                leads.push(ObservedTeapotLead {
                    id,
                    rule: bounded(string(row, "rule")?, 256)?,
                    state: bounded(string(row, "state")?, 32)?,
                    tested: row
                        .get("tested")
                        .and_then(Value::as_bool)
                        .ok_or(PassiveError::InvalidOutput)?,
                    method: bounded(string(row, "method")?, 16)?,
                    host: bounded(string(row, "host")?, 512)?,
                    path: bounded(string(row, "path")?, 2048)?,
                    point: optional_string(row, "point")?
                        .map(|point| bounded(point, 256))
                        .transpose()?,
                });
            }
            if page.get("more").and_then(Value::as_bool) != Some(true) {
                return Ok(leads);
            }
            let next = last.ok_or(PassiveError::InvalidOutput)?.to_string();
            if after.as_deref() == Some(next.as_str()) {
                return Err(PassiveError::InvalidOutput);
            }
            after = Some(next);
        }
        Err(PassiveError::PaginationLimit)
    }

    fn read(&self, words: &[&str]) -> Result<Value, PassiveError> {
        let argv = [
            self.executable.as_str(),
            "--project",
            self.project.as_str(),
            "--json",
        ]
        .into_iter()
        .chain(words.iter().copied())
        .collect::<Vec<_>>();
        #[cfg(target_os = "linux")]
        let mut command = self.command();
        #[cfg(not(target_os = "linux"))]
        let mut command = Command::new(argv[0]);
        command
            .args(&argv[1..])
            .current_dir("/")
            .stdin(Stdio::null());
        self.environment.apply(&mut command);
        let output =
            process::run(&mut command, process::LIMITS).map_err(|_| PassiveError::Unavailable)?;
        let stdout = json_input::parse(&output.stdout, None).ok();
        let stderr = json_input::parse(&output.stderr, None).ok();
        if !output.status.success() {
            let reason = [stderr.as_ref(), stdout.as_ref()]
                .into_iter()
                .flatten()
                .filter_map(|value| value.get("error"))
                .filter_map(|value| value.get("reason"))
                .filter_map(Value::as_str)
                .next();
            return Err(match reason {
                Some(reason) if reason.starts_with("no-such-") => PassiveError::NotFound,
                Some(reason) if reason.starts_with("bad-") => PassiveError::InvalidArgument,
                Some(reason) if ENGINE_REASONS.contains(&reason) => {
                    PassiveError::EngineUnavailable(wire(reason)?)
                }
                _ => PassiveError::Unavailable,
            });
        }
        if !output.stderr.is_empty() || stdout.as_ref().and_then(Value::as_object).is_none() {
            return Err(PassiveError::InvalidOutput);
        }
        let _ = self.executable_kind;
        Ok(stdout.expect("object checked"))
    }
}

/// A top-level JSON field name the draft can carry as a selector segment.
/// It also contains no filter-language or regular-expression syntax.
pub fn draft_field_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn has_advice(value: &Value, kind: &str) -> Result<bool, PassiveError> {
    let Some(advice) = value.get("advice") else {
        return Ok(false);
    };
    let advice = advice.as_array().ok_or(PassiveError::InvalidOutput)?;
    for row in advice {
        let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
        if string(row, "type")? == kind {
            return Ok(true);
        }
    }
    Ok(false)
}

fn next_flow_cursor(value: &Value) -> Result<Option<WireText>, PassiveError> {
    let Some(advice) = value.get("advice") else {
        return Ok(None);
    };
    let advice = advice.as_array().ok_or(PassiveError::InvalidOutput)?;
    let mut next = None;
    for row in advice {
        let row = row.as_object().ok_or(PassiveError::InvalidOutput)?;
        let kind = string(row, "type")?;
        if kind != "next-page" {
            continue;
        }
        let cursor = string(row, "message")?
            .strip_prefix("after ")
            .ok_or(PassiveError::InvalidOutput)?;
        if cursor.is_empty()
            || cursor.len() > 48
            || !cursor.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(PassiveError::InvalidOutput);
        }
        let cursor = wire(cursor)?;
        if next.replace(cursor).is_some() {
            return Err(PassiveError::InvalidOutput);
        }
    }
    Ok(next)
}

/// One entry per method, host and path. A GraphQL endpoint has one node per
/// operation: its sessions are the union, unless one row does not say which
/// sessions it saw, which makes the whole shape unknown.
fn merge_nodes(rows: Vec<ObservedNode>) -> Vec<ObservedNode> {
    let mut merged: BTreeMap<SiteMapNode, Option<BTreeSet<String>>> = BTreeMap::new();
    for row in rows {
        let entry = merged
            .entry(row.node)
            .or_insert_with(|| Some(BTreeSet::new()));
        match (entry.as_mut(), row.sessions) {
            (Some(known), Some(more)) => known.extend(more),
            _ => *entry = None,
        }
    }
    merged
        .into_iter()
        .map(|(node, sessions)| ObservedNode {
            node,
            sessions: sessions.map(|set| set.into_iter().collect()),
        })
        .collect()
}

fn bounded(value: &str, max: usize) -> Result<String, PassiveError> {
    (value.len() <= max)
        .then(|| value.to_owned())
        .ok_or(PassiveError::InvalidOutput)
}

fn object_at<'a>(
    value: &'a Value,
    key: &str,
) -> Result<&'a serde_json::Map<String, Value>, PassiveError> {
    value
        .get(key)
        .and_then(Value::as_object)
        .ok_or(PassiveError::InvalidOutput)
}

fn string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, PassiveError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(PassiveError::InvalidOutput)
}

fn optional_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, PassiveError> {
    match object.get(key) {
        Some(Value::Null) => Ok(None),
        Some(value) => value.as_str().map(Some).ok_or(PassiveError::InvalidOutput),
        None => Err(PassiveError::InvalidOutput),
    }
}

fn integer(object: &serde_json::Map<String, Value>, key: &str) -> Result<u64, PassiveError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(PassiveError::InvalidOutput)
}

fn optional_integer(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<u64>, PassiveError> {
    match object.get(key) {
        Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(PassiveError::InvalidOutput),
        None => Err(PassiveError::InvalidOutput),
    }
}

fn endpoint_label(
    method: &str,
    scheme: Option<&str>,
    host: &str,
    port: u64,
    path: &str,
) -> Result<WireText, PassiveError> {
    let value = match scheme {
        Some(scheme) => format!("{method} {scheme}://{host}:{port}{path}"),
        None => format!("{method} {host}:{port}{path}"),
    };
    wire(&value)
}

fn wire(value: &str) -> Result<WireText, PassiveError> {
    value.parse().map_err(|_| PassiveError::InvalidOutput)
}

fn check_mapping(check: &str) -> Option<String> {
    // The pack is the mapping authority. The source pin checker guards the
    // surrounding producer surface; this reader recognizes only its one
    // currently declared non-null mapping.
    const PACK: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packs/teapot-surface.json"
    ));
    let pack: Value = serde_json::from_str(PACK).expect("valid frozen Teapot surface pack");
    pack.get("checks")?.as_array()?.iter().find_map(|row| {
        (row.get("id").and_then(Value::as_str) == Some(check))
            .then(|| row.get("class").and_then(Value::as_str).map(str::to_owned))
            .flatten()
    })
}

#[cfg(test)]
mod surface_tests {
    use super::*;

    fn row(path: &str, sessions: Option<&[&str]>) -> ObservedNode {
        ObservedNode {
            node: SiteMapNode {
                host: "http://h".to_owned(),
                method: "POST".to_owned(),
                path: path.to_owned(),
            },
            sessions: sessions.map(|list| list.iter().map(|s| (*s).to_owned()).collect()),
        }
    }

    /// Rows of one shape merge: sessions are the sorted union, and one row
    /// that does not say makes the shape unknown, in either order.
    #[test]
    fn node_rows_of_one_shape_merge_their_sessions() {
        let merged = merge_nodes(vec![
            row("/graphql", Some(&["bob", "alice"])),
            row("/b", Some(&[])),
            row("/graphql", Some(&["carol", "alice"])),
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].node.path, "/b");
        assert_eq!(merged[0].sessions, Some(Vec::new()));
        assert_eq!(
            merged[1].sessions.as_deref(),
            Some(&["alice".to_owned(), "bob".to_owned(), "carol".to_owned()][..])
        );
        for rows in [
            vec![row("/g", Some(&["a"])), row("/g", None)],
            vec![row("/g", None), row("/g", Some(&["a"]))],
        ] {
            assert_eq!(merge_nodes(rows)[0].sessions, None);
        }
    }
}
