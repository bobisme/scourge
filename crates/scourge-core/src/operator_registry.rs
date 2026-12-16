//! Operator-declared extensions of the trusted operation registry (plan 6.2,
//! INV-21, INV-36, INV-37).
//!
//! The compiled registry in `operations` knows the development fixture's
//! routes. An operator binding an external target adds entries for that
//! target's own routes in the `[registry]` table of the operator runtime file
//! (`scourge init --runtime`), which sits outside the inspected tree. Entries
//! are validated here, strictly and before any traffic, and pinned into the
//! binding together with a digest. Engagement declarations keep naming entries
//! by registered reference: an entry `gadgets` registers `resource.gadgets`,
//! `operation.gadgets.read|create|delete`, `selector.gadgets.response.id` and
//! `selector.gadgets.<field>`. Nothing here can come from the inspected tree,
//! a lead, or a worker's forwarded command: the only constructor is the
//! operator runtime loader, and the binding is read from operator state.
//!
//! An entry never overrides a compiled resource, and a read that resolves to a
//! method other than a safe one is `METHOD_REFUSED` (INV-37).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{canonical::Sha256Digest, template::Method, wire::ErrorCode};

pub const REGISTRY_SCHEMA: &str = "scourge.operator-registry.v1";
const MAX_RESOURCES: usize = 32;
const MAX_FIELDS: usize = 4;
const MAX_PATH: usize = 128;
const ID_SUFFIX: &str = "/{id}";
/// The key placeholder of an item path template.
pub const KEY: &str = "{id}";
/// The key placeholder that puts the key in percent-encoded.
pub const KEY_ENCODED: &str = "{id%}";
/// The slot of a key pattern where the captured key goes.
pub const PATTERN_SLOT: &str = "{key}";
/// The per-plant nonce of a create: a fresh value the verifier mints for each
/// plant and puts in wherever the create path, a `create.extra` value or the
/// `create.key` pointer names it, so a target that upserts by a client-chosen
/// name gets a distinct object for every plant.
pub const NONCE: &str = "{nonce}";
const MAX_TEMPLATE: usize = 256;
const MAX_EXTRA: usize = 8;
const MAX_ALT_READS: usize = 4;
const MAX_ALT_WRITES: usize = 4;
const MAX_FETCHES: usize = 8;
const MAX_BENIGN: usize = 256;
const MAX_PAGES: usize = 8;
const MAX_PAGE_ACTIONS: usize = 8;
const MAX_SELECTOR: usize = 256;
const MAX_WAIT_MS: u64 = 5000;
const MAX_KEY: usize = 256;
const MAX_POINTER_SEGMENTS: usize = 8;
/// The compiled key and subject location: a top-level `id` member.
pub const DEFAULT_POINTER: &str = "/id";
/// The key rule that reads the `Location` response header.
pub const KEY_LOCATION: &str = "location";
/// The prefix of a key rule that names a `create.extra` member: the key is
/// the value the plant itself sent there, with its fresh `{nonce}` put in,
/// for a target whose create response names no key at all (VAmPI's
/// `POST /books/v1` answers only a status message; bn-di4p).
pub const KEY_SENT: &str = "sent:";
/// How a read route names a value of the principal that sends the request:
/// `{actor.NAME}`, where `NAME` is `subject` (the identity subject) or a
/// field the `identity` table declares in `fields` (bn-3msb). Each request
/// puts in its own sender's value, read from that sender's identity probe in
/// the same round, so a route can be keyed by the reader's own container
/// (`/users/{actor.login}/orders/{id}`). Nothing else supplies the value.
pub const ACTOR_PREFIX: &str = "{actor.";
/// The actor name of the identity subject.
pub const ACTOR_SUBJECT: &str = "subject";
const MAX_ACTOR_FIELDS: usize = 4;
const MAX_ACTOR_VALUE: usize = 256;
/// What an `{actor.NAME}` stands as while a template is checked.
const ACTOR_STAND_IN: &str = "actor";
/// How a request names a value an earlier setup step's response bound:
/// `{setup.NAME}` (M3.7). A resource whose create needs earlier requests (a
/// cart, then an item, then the checkout that makes the object) declares
/// them as its `setup` steps; each step may bind values from its response,
/// and later steps and the create put them in.
pub const SETUP_PREFIX: &str = "{setup.";
const MAX_SETUP: usize = 4;
const MAX_STEP_BINDS: usize = 4;
const MAX_BINDS: usize = 8;
/// What a `{setup.NAME}` stands as while a template is checked.
const SETUP_STAND_IN: &str = "setup";

/// One operator-declared route: the HTTP method and the path template. The
/// only placeholder is a final `{id}` segment.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub method: String,
    pub path: String,
}

/// One operator-declared resource. `fields` maps each registered selector
/// name to the JSON body field that carries its canary on a plant.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub fields: BTreeMap<String, String>,
    pub read: Route,
    pub create: Route,
    pub delete: Route,
}

/// The validated operator entries and their digest. The digest is part of the
/// binding, so a changed entry is a changed binding, and part of every
/// verification record's registry digest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatorRegistry {
    /// Replaces the identity probe route (always `GET`).
    pub identity_path: Option<String>,
    pub resources: BTreeMap<String, Resource>,
    /// The identity subject: a JSON pointer into the identity response.
    /// Absent means the compiled top-level `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_subject: Option<String>,
    /// Further identity values a read route may name as `{actor.NAME}`:
    /// name to JSON pointer into the identity response (bn-3msb).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identity_fields: BTreeMap<String, String>,
    /// Vocabulary beyond the classic route shape, by resource name. A
    /// resource with no entry here has exactly the classic shape.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extended: BTreeMap<String, Extended>,
    /// Routes that make the target fetch a URL the caller names, by name
    /// (docs/adr/out-of-band-observer.md). Absent from a registry with none,
    /// so its digest is the one it always had.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fetches: BTreeMap<String, Fetch>,
    /// Pages a victim's browser visits, by name
    /// (docs/adr/browser-observer.md). Absent from a registry with none, so
    /// its digest is the one it always had.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pages: BTreeMap<String, Page>,
    pub digest: Sha256Digest,
}

/// Where a fetch route carries the URL: a JSON body, a form body, or the
/// query string of a route that sends no body.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FetchCarrier {
    #[default]
    Json,
    Form,
    Query,
}

/// A validated fetch route: its method and fixed path, where the URL goes,
/// the harmless URL the baseline flow sends in its place, and constant
/// fields the request always carries.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fetch {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: FetchCarrier,
    pub url_field: String,
    pub benign: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// One fetch route as the operator wrote it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchDecl {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<String>,
    pub url_field: String,
    pub benign: String,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

/// One step of the fixed victim vocabulary after the page's navigation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PageAction {
    /// Click the first element a CSS selector matches.
    Click(String),
    /// Wait this many milliseconds.
    WaitMs(u64),
}

/// A validated page: a `GET` of an HTML document at a path with at most one
/// `{id}`, the key of the object the stimulus stored, and the actions the
/// victim's browser performs there after it navigates, in order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<PageAction>,
}

/// One page as the operator wrote it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageDecl {
    pub path: String,
    #[serde(default)]
    pub actions: Vec<PageActionDecl>,
}

/// One victim action as the operator wrote it: exactly one of its members.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageActionDecl {
    #[serde(default)]
    pub click: Option<String>,
    #[serde(default)]
    pub wait_ms: Option<u64>,
}

/// How a request body is encoded.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Body {
    #[default]
    Json,
    Form,
}

impl Body {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Form => "application/x-www-form-urlencoded",
        }
    }
}

/// The registered field write of an operator resource: its own method, item
/// path template and body, and the body location of each canary field.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Write {
    pub method: String,
    /// The treatment route: where the other and anonymous principals write.
    pub path: String,
    /// The route of the owner's control write, when it differs from `path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_path: Option<String>,
    #[serde(default)]
    pub body: Body,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// Selector name to body location, for every registered selector.
    pub fields: BTreeMap<String, String>,
}

/// One request the owner sends before a resource's create (M3.7): its
/// method, path and body, and the values its response binds by name for the
/// later steps and the create.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupStep {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Body,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// Name to JSON pointer into this step's response (`""` is a bare JSON
    /// string body).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bind: BTreeMap<String, String>,
}

/// One setup step as the operator wrote it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupDecl {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    #[serde(default)]
    pub bind: BTreeMap<String, String>,
}

/// Request-grammar vocabulary beyond the classic route shape.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Extended {
    #[serde(default)]
    pub body: Body,
    /// Constant extra body fields the create always sends.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// Text the application requires before the canary in each field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_prefix: Option<String>,
    /// Where the create response names the new object's key: a JSON pointer
    /// (`""` is a bare JSON string body) or `location`. Absent is `/id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<Write>,
    /// Alternate safe read routes of the same object, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alt_reads: BTreeMap<String, Route>,
    /// Text around the key inside the value the key rule found, with
    /// `{key}` standing where the key is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pattern: Option<String>,
    /// Whether the key may be several `/`-separated segments.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_slashes: bool,
    /// Further writes of the same object, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alt_writes: BTreeMap<String, Write>,
    /// Where the create response names the value the delete route takes in
    /// place of the object key, for a target that reads an object by one
    /// value (a server ID) and deletes it only by another (a name or path).
    /// Absent: the delete takes the object key, as every other route does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_key: Option<DeleteKey>,
    /// Requests the owner sends, in order, before each create (M3.7).
    /// Absent from an entry with none, so its digest is the one it had.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<SetupStep>,
}

/// The delete key rule of an operator resource: a second selector into the
/// create response, with the object key's grammar (a JSON pointer, `""` for a
/// bare JSON string, or `location`; `{nonce}`; a key pattern; slashes). The
/// value it names at a plant is recorded with the planted object and fills
/// the delete route; every read, including the removal's confirming read,
/// still takes the object key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeleteKey {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_slashes: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One declared route as the operator wrote it. Fields beyond `method` and
/// `path` are checked per role: a read, delete or alternate read sends no
/// body, and only a create names a key, except that a delete may name its
/// own delete key (`key`, `key_pattern`, `key_slashes`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDecl {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub key_pattern: Option<String>,
    #[serde(default)]
    pub key_slashes: Option<bool>,
    #[serde(default)]
    pub owner_path: Option<String>,
}

/// One resource as the operator wrote it in the runtime or registry file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceDecl {
    pub fields: BTreeMap<String, String>,
    pub read: RouteDecl,
    pub create: RouteDecl,
    pub delete: RouteDecl,
    #[serde(default)]
    pub write: Option<RouteDecl>,
    #[serde(default)]
    pub alt_reads: BTreeMap<String, RouteDecl>,
    #[serde(default)]
    pub alt_writes: BTreeMap<String, RouteDecl>,
    #[serde(default)]
    pub canary_prefix: Option<String>,
    #[serde(default)]
    pub setup: Vec<SetupDecl>,
}

/// The identity table as the operator wrote it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDecl {
    pub path: String,
    #[serde(default)]
    pub subject: Option<String>,
    /// Values a read route may name as `{actor.NAME}`: name to JSON pointer
    /// into the identity response.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// The Teapot dry-run macro installed for an operator resource.
pub fn operator_macro(name: &str) -> String {
    format!("create-{name}")
}

/// The Teapot macro `init` installs for the registry fetch route `name`:
/// one send of the route, dry-run only, which sizes an outbound-fetch run
/// against the pass (bn-ueo7). It is never sent.
pub fn fetch_macro(name: &str) -> String {
    format!("fetch-{name}")
}

/// A refused entry: the error code and the field that caused it, relative to
/// the `[registry]` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryRefusal {
    pub code: ErrorCode,
    pub field: String,
    pub problem: &'static str,
}

fn refuse(code: ErrorCode, field: impl Into<String>, problem: &'static str) -> EntryRefusal {
    EntryRefusal {
        code,
        field: field.into(),
        problem,
    }
}

impl OperatorRegistry {
    /// Validate declared entries and pin them. `identity_path` and the
    /// resources are as the operator wrote them.
    pub fn build(
        identity_path: Option<String>,
        resources: BTreeMap<String, Resource>,
    ) -> Result<Self, EntryRefusal> {
        Self::build_extended(identity_path, None, resources, BTreeMap::new())
    }

    /// As [`OperatorRegistry::build`], with the identity subject location and
    /// the per-resource vocabulary beyond the classic route shape.
    pub fn build_extended(
        identity_path: Option<String>,
        identity_subject: Option<String>,
        resources: BTreeMap<String, Resource>,
        extended: BTreeMap<String, Extended>,
    ) -> Result<Self, EntryRefusal> {
        Self::build_with_actor(
            identity_path,
            identity_subject,
            BTreeMap::new(),
            resources,
            extended,
        )
    }

    /// As [`OperatorRegistry::build_extended`], with the identity fields a
    /// read route may name as `{actor.NAME}`.
    pub fn build_with_actor(
        identity_path: Option<String>,
        identity_subject: Option<String>,
        identity_fields: BTreeMap<String, String>,
        resources: BTreeMap<String, Resource>,
        extended: BTreeMap<String, Extended>,
    ) -> Result<Self, EntryRefusal> {
        let mut registry = Self {
            identity_path,
            resources,
            identity_subject,
            identity_fields,
            extended,
            fetches: BTreeMap::new(),
            pages: BTreeMap::new(),
            digest: Sha256Digest::of(b""),
        };
        registry.check()?;
        registry.digest = registry.compute_digest();
        Ok(registry)
    }

    /// Validate the entries as the operator wrote them: split each resource
    /// declaration into its classic routes and its extended vocabulary,
    /// refusing a field on a route that cannot carry it, naming the field.
    pub fn from_decls(
        identity: Option<IdentityDecl>,
        decls: BTreeMap<String, ResourceDecl>,
    ) -> Result<Self, EntryRefusal> {
        let mut resources = BTreeMap::new();
        let mut extended = BTreeMap::new();
        for (name, decl) in decls {
            let at = |tail: &str| format!("resources.{}.{tail}", shown(&name));
            let (resource, ext) = split_decl(decl, &at)?;
            if let Some(ext) = ext {
                extended.insert(name.clone(), ext);
            }
            resources.insert(name, resource);
        }
        let (path, subject, fields) = match identity {
            Some(identity) => (Some(identity.path), identity.subject, identity.fields),
            None => (None, None, BTreeMap::new()),
        };
        Self::build_with_actor(path, subject, fields, resources, extended)
    }

    /// Add the fetch routes as the operator wrote them, validate them and pin
    /// the registry again.
    pub fn with_fetches(
        mut self,
        decls: BTreeMap<String, FetchDecl>,
    ) -> Result<Self, EntryRefusal> {
        let mut fetches = BTreeMap::new();
        for (name, decl) in decls {
            let body = match decl.body.as_deref() {
                None | Some("json") => FetchCarrier::Json,
                Some("form") => FetchCarrier::Form,
                Some("query") => FetchCarrier::Query,
                Some(_) => {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        format!("fetches.{}.body", shown(&name)),
                        "must be json, form or query",
                    ));
                }
            };
            fetches.insert(
                name,
                Fetch {
                    method: decl.method,
                    path: decl.path,
                    body,
                    url_field: decl.url_field,
                    benign: decl.benign,
                    extra: decl.extra,
                },
            );
        }
        self.fetches = fetches;
        self.check()?;
        self.digest = self.compute_digest();
        Ok(self)
    }

    /// Add the pages as the operator wrote them, validate them and pin the
    /// registry again.
    pub fn with_pages(mut self, decls: BTreeMap<String, PageDecl>) -> Result<Self, EntryRefusal> {
        let mut pages = BTreeMap::new();
        for (name, decl) in decls {
            let mut actions = Vec::with_capacity(decl.actions.len());
            for (index, action) in decl.actions.into_iter().enumerate() {
                actions.push(match (action.click, action.wait_ms) {
                    (Some(selector), None) => PageAction::Click(selector),
                    (None, Some(wait)) => PageAction::WaitMs(wait),
                    _ => {
                        return Err(refuse(
                            ErrorCode::SchemaInvalid,
                            format!("pages.{}.actions.[{index}]", shown(&name)),
                            "must be exactly one of click or wait_ms",
                        ));
                    }
                });
            }
            pages.insert(
                name,
                Page {
                    path: decl.path,
                    actions,
                },
            );
        }
        self.pages = pages;
        self.check()?;
        self.digest = self.compute_digest();
        Ok(self)
    }

    /// The executable request grammar of one operator resource.
    pub fn shape(&self, name: &str) -> Option<Shape> {
        let resource = self.resources.get(name)?;
        let ext = self.extended.get(name);
        Some(Shape {
            create_method: if resource.create.method == "PUT" {
                Method::Put
            } else {
                Method::Post
            },
            collection: resource.create.path.clone(),
            item: resource.read.path.clone(),
            delete: resource.delete.path.clone(),
            body: ext.map_or(Body::Json, |ext| ext.body),
            extra: ext
                .map(|ext| ext.extra.clone().into_iter().collect())
                .unwrap_or_default(),
            prefix: ext
                .and_then(|ext| ext.canary_prefix.clone())
                .unwrap_or_default(),
            key: ext
                .and_then(|ext| ext.key.clone())
                .unwrap_or_else(|| DEFAULT_POINTER.to_owned()),
            subject: self
                .identity_subject
                .clone()
                .unwrap_or_else(|| DEFAULT_POINTER.to_owned()),
            key_pattern: ext.and_then(|ext| ext.key_pattern.clone()),
            key_slashes: ext.is_some_and(|ext| ext.key_slashes),
            write: ext.and_then(|ext| ext.write.as_ref().map(WriteShape::of)),
            alt_writes: ext
                .map(|ext| {
                    ext.alt_writes
                        .iter()
                        .map(|(alt, write)| (alt.clone(), WriteShape::of(write)))
                        .collect()
                })
                .unwrap_or_default(),
            alt_reads: ext
                .map(|ext| {
                    ext.alt_reads
                        .iter()
                        .map(|(alt, route)| (alt.clone(), route.path.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            delete_key: ext.and_then(|ext| ext.delete_key.clone()),
            actor_fields: self.identity_fields.clone(),
            lenient: true,
            setup: ext
                .map(|ext| ext.setup.iter().map(SetupShape::of).collect())
                .unwrap_or_default(),
        })
    }

    /// Whether a binding's stored entries still validate and match their
    /// pinned digest. A binding that fails this is a conflict.
    pub fn intact(&self) -> bool {
        self.check().is_ok() && self.digest == self.compute_digest()
    }

    fn compute_digest(&self) -> Sha256Digest {
        let mut text = format!(
            "{REGISTRY_SCHEMA}\nidentity={}",
            self.identity_path.as_deref().unwrap_or("-")
        );
        for (name, resource) in &self.resources {
            let fields = resource
                .fields
                .iter()
                .map(|(selector, json)| format!("{selector}={json}"))
                .collect::<Vec<_>>()
                .join(",");
            text.push_str(&format!(
                "\n{name}|{} {}|{} {}|{} {}|{fields}",
                resource.read.method,
                resource.read.path,
                resource.create.method,
                resource.create.path,
                resource.delete.method,
                resource.delete.path,
            ));
        }
        if let Some(subject) = &self.identity_subject {
            text.push_str(&format!("\nsubject={subject}"));
        }
        // Absent for a registry with no actor fields, so its digest is the
        // one it always had.
        if !self.identity_fields.is_empty() {
            let fields = self
                .identity_fields
                .iter()
                .map(|(name, pointer)| format!("{name}={pointer}"))
                .collect::<Vec<_>>()
                .join(",");
            text.push_str(&format!("\nactor={fields}"));
        }
        for (name, ext) in &self.extended {
            // Struct fields serialize in declaration order and the maps are
            // sorted, so this text is the same for the same entry.
            let json = serde_json::to_string(ext).unwrap_or_default();
            text.push_str(&format!("\nextended|{name}|{json}"));
        }
        for (name, fetch) in &self.fetches {
            let json = serde_json::to_string(fetch).unwrap_or_default();
            text.push_str(&format!("\nfetch|{name}|{json}"));
        }
        for (name, page) in &self.pages {
            let json = serde_json::to_string(page).unwrap_or_default();
            text.push_str(&format!("\npage|{name}|{json}"));
        }
        Sha256Digest::of(text.as_bytes())
    }

    fn check(&self) -> Result<(), EntryRefusal> {
        if let Some(path) = &self.identity_path
            && !valid_template(path, 0, 0)
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "identity.path",
                "must be an absolute path of letters, digits and '_.~:-' segments (a trailing slash and a fixed query are allowed), with no {id}",
            ));
        }
        if let Some(subject) = &self.identity_subject
            && !valid_pointer(subject, false)
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "identity.subject",
                "must be a JSON pointer such as /user/name",
            ));
        }
        if self.identity_fields.len() > MAX_ACTOR_FIELDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "identity.fields",
                "declares too many identity fields",
            ));
        }
        for (name, pointer) in &self.identity_fields {
            if !valid_actor_name(name) || name == ACTOR_SUBJECT {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "identity.fields.*",
                    "is not an identity field name of lowercase letters, digits and '_' (subject is the identity subject and is always declared)",
                ));
            }
            if !valid_pointer(pointer, false) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    format!("identity.fields.{name}"),
                    "must be a JSON pointer into the identity response such as /user/login",
                ));
            }
        }
        if let Some(name) = self
            .extended
            .keys()
            .find(|name| !self.resources.contains_key(*name))
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                format!("resources.{}", shown(name)),
                "has extended vocabulary but no routes",
            ));
        }
        if self.resources.len() > MAX_RESOURCES {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "resources",
                "declares too many resources",
            ));
        }
        let mut collections: BTreeMap<&str, Vec<(&str, Option<CreateSignature>)>> = BTreeMap::new();
        for (name, resource) in &self.resources {
            let at = |tail: &str| {
                if tail.is_empty() {
                    format!("resources.{}", shown(name))
                } else {
                    format!("resources.{}.{tail}", shown(name))
                }
            };
            if !valid_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "resources.*",
                    "is not a resource name of lowercase letters, digits and '-'",
                ));
            }
            if crate::operations::compiled_resource(name) {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    at(""),
                    "is already registered by the compiled registry; an operator entry cannot replace it",
                ));
            }
            match self.extended.get(name) {
                Some(ext) => self.check_extended(resource, ext, &at)?,
                None => self.check_resource(resource, &at)?,
            }
            // A collection that serves several kinds is shared by entries of
            // the extended grammar whose create requests differ. A classic
            // entry, or a create the same as another's, is a conflict.
            let signature = self.extended.get(name).map(|ext| CreateSignature {
                method: &resource.create.method,
                body: ext.body,
                extra: &ext.extra,
                prefix: ext.canary_prefix.as_deref(),
                fields: &resource.fields,
            });
            let sharing = collections
                .entry(resource.create.path.as_str())
                .or_default();
            if sharing.iter().any(|(_, other)| match (other, &signature) {
                (Some(other), Some(this)) => other == this,
                _ => true,
            }) {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    at("create.path"),
                    "is the collection of another operator resource whose create request is not different",
                ));
            }
            sharing.push((name, signature));
        }
        self.check_fetches()?;
        self.check_pages()
    }

    fn check_pages(&self) -> Result<(), EntryRefusal> {
        if self.pages.len() > MAX_PAGES {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "pages",
                "declares too many pages",
            ));
        }
        for (name, page) in &self.pages {
            let at = |tail: &str| format!("pages.{}.{tail}", shown(name));
            if !valid_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "pages.*",
                    "is not a page name of lowercase letters, digits and '-'",
                ));
            }
            if !valid_template(&page.path, 0, 1) || page.path.contains(ACTOR_PREFIX) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("path"),
                    "must be an absolute path of letters, digits and '_.~:-' segments with at most one {id} and no {actor.NAME}",
                ));
            }
            if page.actions.len() > MAX_PAGE_ACTIONS {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("actions"),
                    "declares more than eight actions",
                ));
            }
            for (index, action) in page.actions.iter().enumerate() {
                let valid = match action {
                    PageAction::Click(selector) => valid_selector(selector),
                    PageAction::WaitMs(wait) => (1..=MAX_WAIT_MS).contains(wait),
                };
                if !valid {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at(&format!("actions.[{index}]")),
                        "must click a selector of 1 to 256 printable characters, or wait 1 to 5000 ms",
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_fetches(&self) -> Result<(), EntryRefusal> {
        if self.fetches.len() > MAX_FETCHES {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                "fetches",
                "declares too many fetch routes",
            ));
        }
        for (name, fetch) in &self.fetches {
            let at = |tail: &str| format!("fetches.{}.{tail}", shown(name));
            if !valid_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    "fetches.*",
                    "is not a fetch name of lowercase letters, digits and '-'",
                ));
            }
            let methods: &[&str] = match fetch.body {
                FetchCarrier::Query => &["GET", "POST"],
                FetchCarrier::Json | FetchCarrier::Form => &["POST", "PUT", "PATCH"],
            };
            if !methods.contains(&fetch.method.as_str()) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("method"),
                    "must be POST, PUT or PATCH for a json or form body, and GET or POST for a query",
                ));
            }
            if !valid_template(&fetch.path, 0, 0) || fetch.path.contains(ACTOR_PREFIX) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("path"),
                    "must be an absolute path of letters, digits and '_.~:-' segments (a trailing slash and a fixed query are allowed), with no {id}",
                ));
            }
            if !valid_benign(&fetch.benign) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("benign"),
                    "must be an http or https URL of at most 256 printable characters with no spaces",
                ));
            }
            let body = match fetch.body {
                FetchCarrier::Json => Body::Json,
                FetchCarrier::Form | FetchCarrier::Query => Body::Form,
            };
            let constants: Vec<(&str, String)> = fetch
                .extra
                .keys()
                .map(|key| (key.as_str(), at(&format!("extra.{}", shown_field(key)))))
                .collect();
            check_body_fields(
                body,
                &[(fetch.url_field.as_str(), at("url_field"))],
                &constants,
                &fetch.extra,
                &at("extra"),
            )?;
        }
        Ok(())
    }

    fn check_extended(
        &self,
        resource: &Resource,
        ext: &Extended,
        at: &dyn Fn(&str) -> String,
    ) -> Result<(), EntryRefusal> {
        check_safe_read(&resource.read, &at("read.method"))?;
        // Only a read route names an actor value: a create, delete or write
        // is always sent by one fixed principal (bn-3msb).
        let mut senders = vec![
            (&resource.create.path, at("create.path")),
            (&resource.delete.path, at("delete.path")),
        ];
        for (role, write) in ext
            .write
            .iter()
            .map(|write| ("write".to_owned(), write))
            .chain(
                ext.alt_writes
                    .iter()
                    .map(|(alt, write)| (format!("alt_writes.{}", shown(alt)), write)),
            )
        {
            senders.push((&write.path, at(&format!("{role}.path"))));
            if let Some(owner) = &write.owner_path {
                senders.push((owner, at(&format!("{role}.owner_path"))));
            }
        }
        for (path, field) in senders {
            if path.contains(ACTOR_PREFIX) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "names an actor value; only a read route (read or alt_reads) may name {actor.NAME}",
                ));
            }
        }
        let read_path = self.actor_template(&resource.read.path, &at("read.path"))?;
        if !matches!(resource.create.method.as_str(), "POST" | "PUT") {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.method"),
                "must be POST or PUT",
            ));
        }
        if resource.delete.method != "DELETE" {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("delete.method"),
                "must be DELETE",
            ));
        }
        let bound = check_setup(&ext.setup, at)?;
        let create_path = setup_template(&bound, &resource.create.path, &at("create.path"))?;
        check_placeholders(&create_path, &at("create.path"))?;
        template(
            &create_path.replace(NONCE, NONCE_STAND_IN),
            0,
            0,
            &at("create.path"),
        )?;
        template(&read_path, 1, 1, &at("read.path"))?;
        template(&resource.delete.path, 1, 1, &at("delete.path"))?;
        if resource.fields.is_empty() || resource.fields.len() > MAX_FIELDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("fields"),
                "must register between one and four canary fields",
            ));
        }
        for selector in resource.fields.keys() {
            if !valid_name(selector) || selector == "response" {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("fields.*"),
                    "is not a selector name of lowercase letters, digits and '-'",
                ));
            }
        }
        let canaries: Vec<(&str, String)> = resource
            .fields
            .iter()
            .map(|(selector, target)| (target.as_str(), at(&format!("fields.{selector}"))))
            .collect();
        let constants: Vec<(&str, String)> = ext
            .extra
            .keys()
            .map(|name| {
                (
                    name.as_str(),
                    at(&format!("create.extra.{}", shown_field(name))),
                )
            })
            .collect();
        check_body_fields(
            ext.body,
            &canaries,
            &constants,
            &ext.extra,
            &at("create.extra"),
        )?;
        for (name, value) in &ext.extra {
            let field = at(&format!("create.extra.{}", shown_field(name)));
            check_placeholders(&setup_template(&bound, value, &field)?, &field)?;
        }
        if let Some(prefix) = &ext.canary_prefix
            && !valid_prefix(prefix)
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("canary_prefix"),
                "must be at most 64 letters, digits, '_', '.', '-', '/' or ':'",
            ));
        }
        if let Some(key) = &ext.key
            && let Some(member) = key.strip_prefix(KEY_SENT)
        {
            // The key is a value the plant sent. Only a fresh nonce in it
            // makes it name this plant's object and no earlier one.
            match ext.extra.get(member) {
                Some(value) if value.contains(NONCE) => {}
                Some(_) => {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at("create.key"),
                        "names a sent create.extra value without {nonce}; a sent key must be fresh for each plant",
                    ));
                }
                None => {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at("create.key"),
                        "names sent:NAME, but create.extra has no member NAME",
                    ));
                }
            }
        } else if let Some(key) = &ext.key {
            check_placeholders(key, &at("create.key"))?;
            if key == KEY_LOCATION && resource.read.path.contains(ACTOR_PREFIX) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("create.key"),
                    "is location, which is matched against the read template, and the read template names an actor value",
                ));
            }
            if key != KEY_LOCATION && !valid_pointer(&key.replace(NONCE, NONCE_STAND_IN), true) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("create.key"),
                    "must be a JSON pointer such as /data/slug (empty for a bare JSON string), location, or sent:NAME",
                ));
            }
            // The key can name the plant's own nonce only if the plant sent it.
            if key.contains(NONCE)
                && !resource.create.path.contains(NONCE)
                && !ext.extra.values().any(|value| value.contains(NONCE))
            {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("create.key"),
                    "names {nonce}, but neither create.path nor a create.extra value sends it",
                ));
            }
        }
        if let Some(pattern) = &ext.key_pattern
            && !valid_key_pattern(pattern)
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.key_pattern"),
                "must hold {key} once, between at most 64 characters of letters, digits and '_.~:/-'",
            ));
        }
        if let Some(delete) = &ext.delete_key {
            check_delete_key(delete, resource, ext, at)?;
        }
        if ext.alt_reads.len() > MAX_ALT_READS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("alt_reads"),
                "declares too many alternate reads",
            ));
        }
        for (alt, route) in &ext.alt_reads {
            if !valid_name(alt) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("alt_reads.*"),
                    "is not an alternate read name of lowercase letters, digits and '-'",
                ));
            }
            check_safe_read(route, &at(&format!("alt_reads.{alt}.method")))?;
            let field = at(&format!("alt_reads.{alt}.path"));
            template(&self.actor_template(&route.path, &field)?, 0, 1, &field)?;
        }
        if let Some(write) = &ext.write {
            check_write(write, resource, "write", at)?;
        }
        if ext.alt_writes.len() > MAX_ALT_WRITES {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("alt_writes"),
                "declares too many alternate writes",
            ));
        }
        for (alt, write) in &ext.alt_writes {
            if !valid_name(alt) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("alt_writes.*"),
                    "is not an alternate write name of lowercase letters, digits and '-'",
                ));
            }
            check_write(write, resource, &format!("alt_writes.{alt}"), at)?;
            if ext.write.as_ref() == Some(write)
                || ext
                    .alt_writes
                    .iter()
                    .any(|(other, route)| other < alt && route == write)
            {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    at(&format!("alt_writes.{alt}.path")),
                    "is a write the resource already registers",
                ));
            }
        }
        Ok(())
    }

    /// A read template with every `{actor.NAME}` checked against the
    /// identity values this registry declares and replaced by a stand-in, for
    /// the template grammar check. An actor name the identity table does not
    /// declare is refused here, at load, naming the route.
    fn actor_template(&self, path: &str, field: &str) -> Result<String, EntryRefusal> {
        let mut checked = String::new();
        let mut rest = path;
        while let Some(start) = rest.find(ACTOR_PREFIX) {
            checked.push_str(&rest[..start]);
            let after = &rest[start + ACTOR_PREFIX.len()..];
            let Some(end) = after.find('}') else {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "names a malformed actor value; write {actor.NAME}",
                ));
            };
            let name = &after[..end];
            if !valid_actor_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "names a malformed actor value; write {actor.NAME}",
                ));
            }
            if name != ACTOR_SUBJECT && !self.identity_fields.contains_key(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "names an actor value the identity table does not declare; declare it in identity.fields or use {actor.subject}",
                ));
            }
            checked.push_str(ACTOR_STAND_IN);
            rest = &after[end + 1..];
        }
        checked.push_str(rest);
        Ok(checked)
    }

    fn check_resource(
        &self,
        resource: &Resource,
        at: &dyn Fn(&str) -> String,
    ) -> Result<(), EntryRefusal> {
        // INV-37: a read selector resolves to a safe method, and only the
        // methods the executor sends are accepted at all.
        match Method::try_from(resource.read.method.clone()).ok() {
            Some(method) if method.is_safe_read() => {
                if method != Method::Get {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at("read.method"),
                        "the verifier sends reads as GET",
                    ));
                }
            }
            _ => {
                return Err(refuse(
                    ErrorCode::MethodRefused,
                    at("read.method"),
                    "resolves to a method that is not GET or HEAD; a read selector must be safe",
                ));
            }
        }
        if resource.create.method != "POST" {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.method"),
                "must be POST",
            ));
        }
        if resource.delete.method != "DELETE" {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("delete.method"),
                "must be DELETE",
            ));
        }
        if !valid_path(&resource.create.path) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.path"),
                "must be an absolute collection path of letters, digits and '_.~-' segments",
            ));
        }
        let item = format!("{}{ID_SUFFIX}", resource.create.path);
        if resource.read.path != item {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("read.path"),
                "must be the create path followed by /{id}",
            ));
        }
        if resource.delete.path != item {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("delete.path"),
                "must be the create path followed by /{id}",
            ));
        }
        if resource.fields.is_empty() || resource.fields.len() > MAX_FIELDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("fields"),
                "must register between one and four canary fields",
            ));
        }
        for (selector, json) in &resource.fields {
            if !valid_name(selector) || selector == "response" {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at("fields.*"),
                    "is not a selector name of lowercase letters, digits and '-'",
                ));
            }
            if !valid_json_name(json) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("fields.{selector}")),
                    "must be a JSON body field name of letters, digits and '_'",
                ));
            }
        }
        let mut bodies: Vec<_> = resource.fields.values().collect();
        bodies.sort();
        bodies.dedup();
        if bodies.len() != resource.fields.len() {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("fields"),
                "places two selectors in one body field",
            ));
        }
        Ok(())
    }
}

/// What makes two creates the same request: operator entries may share a
/// collection only when these differ.
#[derive(PartialEq, Eq)]
struct CreateSignature<'a> {
    method: &'a str,
    body: Body,
    extra: &'a BTreeMap<String, String>,
    prefix: Option<&'a str>,
    fields: &'a BTreeMap<String, String>,
}

/// The delete key rule, under the object key's rules: a JSON pointer (or
/// `location`) that may name `{nonce}` only when the create sends it, and a
/// valid key pattern.
fn check_delete_key(
    delete: &DeleteKey,
    resource: &Resource,
    ext: &Extended,
    at: &dyn Fn(&str) -> String,
) -> Result<(), EntryRefusal> {
    check_placeholders(&delete.key, &at("delete.key"))?;
    if delete.key != KEY_LOCATION
        && !valid_pointer(&delete.key.replace(NONCE, NONCE_STAND_IN), true)
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("delete.key"),
            "must be a JSON pointer into the create response such as /item/name (empty for a bare JSON string) or location",
        ));
    }
    if delete.key.contains(NONCE)
        && !resource.create.path.contains(NONCE)
        && !ext.extra.values().any(|value| value.contains(NONCE))
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("delete.key"),
            "names {nonce}, but neither create.path nor a create.extra value sends it",
        ));
    }
    if let Some(pattern) = &delete.key_pattern
        && !valid_key_pattern(pattern)
    {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("delete.key_pattern"),
            "must hold {key} once, between at most 64 characters of letters, digits and '_.~:/-'",
        ));
    }
    Ok(())
}

/// One registered write (the main one or an alternate): its method, its
/// routes, and its body locations, checked against the resource's selectors.
fn check_write(
    write: &Write,
    resource: &Resource,
    role: &str,
    at: &dyn Fn(&str) -> String,
) -> Result<(), EntryRefusal> {
    let field = |tail: &str| at(&format!("{role}.{tail}"));
    if !matches!(write.method.as_str(), "PUT" | "PATCH" | "POST") {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            field("method"),
            "must be PUT, PATCH or POST",
        ));
    }
    template(&write.path, 1, 1, &field("path"))?;
    if let Some(owner) = &write.owner_path {
        template(owner, 1, 1, &field("owner_path"))?;
    }
    if write.fields.is_empty() || write.fields.keys().ne(resource.fields.keys()) {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            field("fields"),
            "must name a canary body field for every registered selector",
        ));
    }
    let targets: Vec<(&str, String)> = write
        .fields
        .iter()
        .map(|(selector, target)| (target.as_str(), field(&format!("fields.{selector}"))))
        .collect();
    let constants: Vec<(&str, String)> = write
        .extra
        .keys()
        .map(|name| {
            (
                name.as_str(),
                field(&format!("extra.{}", shown_field(name))),
            )
        })
        .collect();
    check_body_fields(
        write.body,
        &targets,
        &constants,
        &write.extra,
        &field("extra"),
    )?;
    for (name, value) in &write.extra {
        if placeholder_names(value).next().is_some() {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field(&format!("extra.{}", shown_field(name))),
                "names a placeholder; a write sends its constants as written, and {nonce} is put in only by a create",
            ));
        }
    }
    Ok(())
}

/// What `{nonce}` stands as while a template or pointer is checked: plain
/// text of the same grammar as the 32 hexadecimal digits put in at a plant.
const NONCE_STAND_IN: &str = "nonce";

/// The placeholders `text` names: each `{name}` of lowercase letters, `_` or
/// `%`. Braces around anything else are not a placeholder.
fn placeholder_names(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices('{').filter_map(move |(start, _)| {
        let rest = &text[start + 1..];
        let end = rest.find('}')?;
        let name = &rest[..end];
        (!name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b'%')))
        .then_some(&text[start..start + end + 2])
    })
}

/// A create's path, `extra` value or key pointer may name `{nonce}` and no
/// other placeholder.
fn check_placeholders(text: &str, field: &str) -> Result<(), EntryRefusal> {
    if placeholder_names(text).any(|name| name != NONCE) {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            field,
            "names an unknown placeholder; a create puts in only {nonce}",
        ));
    }
    Ok(())
}

/// `text` with every `{setup.NAME}` checked against the names `bound` holds
/// and replaced by a stand-in, for the grammar checks. A name no earlier
/// setup step binds is refused here, at load, naming the field.
fn setup_template(
    bound: &BTreeSet<String>,
    text: &str,
    field: &str,
) -> Result<String, EntryRefusal> {
    let mut checked = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(SETUP_PREFIX) {
        checked.push_str(&rest[..start]);
        let after = &rest[start + SETUP_PREFIX.len()..];
        let name = after.find('}').map(|end| &after[..end]);
        let Some(name) = name.filter(|name| valid_bind_name(name)) else {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field,
                "names a malformed setup value; write {setup.NAME}",
            ));
        };
        if !bound.contains(name) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field,
                "names a setup value no earlier setup step binds",
            ));
        }
        checked.push_str(SETUP_STAND_IN);
        rest = &after[name.len() + 1..];
    }
    checked.push_str(rest);
    Ok(checked)
}

/// A bound setup value's name: a lowercase letter, then lowercase letters,
/// digits and `_`, at most 32 bytes.
fn valid_bind_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// The setup steps of one resource, in order: each a GET, POST, PUT or PATCH
/// of a fixed path that may name `{nonce}` and the values earlier steps
/// bound, with constant body fields that may name them too, binding values
/// by JSON pointer into its own response. Returns every bound name, for the
/// create's own check.
fn check_setup(
    steps: &[SetupStep],
    at: &dyn Fn(&str) -> String,
) -> Result<BTreeSet<String>, EntryRefusal> {
    if steps.len() > MAX_SETUP {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("setup"),
            "declares too many setup steps; at most four",
        ));
    }
    let mut bound = BTreeSet::new();
    for (index, step) in steps.iter().enumerate() {
        let role = |tail: &str| at(&format!("setup.[{index}].{tail}"));
        if !matches!(step.method.as_str(), "GET" | "POST" | "PUT" | "PATCH") {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                role("method"),
                "must be GET, POST, PUT or PATCH",
            ));
        }
        if step.method == "GET" && !step.extra.is_empty() {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                role("extra"),
                "is not accepted on a GET setup step, which sends no request body",
            ));
        }
        let path = setup_template(&bound, &step.path, &role("path"))?;
        check_placeholders(&path, &role("path"))?;
        if path.contains(ACTOR_PREFIX) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                role("path"),
                "names an actor value; only a read route (read or alt_reads) may name {actor.NAME}",
            ));
        }
        template(&path.replace(NONCE, NONCE_STAND_IN), 0, 0, &role("path"))?;
        let constants: Vec<(&str, String)> = step
            .extra
            .keys()
            .map(|name| (name.as_str(), role(&format!("extra.{}", shown_field(name)))))
            .collect();
        check_body_fields(step.body, &[], &constants, &step.extra, &role("extra"))?;
        for (name, value) in &step.extra {
            let field = role(&format!("extra.{}", shown_field(name)));
            check_placeholders(&setup_template(&bound, value, &field)?, &field)?;
        }
        if step.bind.len() > MAX_STEP_BINDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                role("bind"),
                "binds too many values; at most four a step",
            ));
        }
        for (name, pointer) in &step.bind {
            if !valid_bind_name(name) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    role("bind.*"),
                    "is not a setup value name of lowercase letters, digits and '_'",
                ));
            }
            if !valid_pointer(pointer, true) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    role(&format!("bind.{name}")),
                    "must be a JSON pointer into the step's response such as /id (empty for a bare JSON string)",
                ));
            }
        }
        for name in step.bind.keys() {
            if !bound.insert(name.clone()) {
                return Err(refuse(
                    ErrorCode::SlotConflict,
                    role(&format!("bind.{name}")),
                    "is a setup value an earlier step already binds",
                ));
            }
        }
        if bound.len() > MAX_BINDS {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                role("bind"),
                "binds too many setup values; at most eight in all",
            ));
        }
    }
    Ok(bound)
}

/// `text` with every `{setup.NAME}` replaced by its bound value, or `None`
/// when a value it names is not bound.
pub fn put_setup(text: &str, values: &BTreeMap<String, String>) -> Option<String> {
    let mut put = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(SETUP_PREFIX) {
        put.push_str(&rest[..start]);
        let after = &rest[start + SETUP_PREFIX.len()..];
        let end = after.find('}')?;
        put.push_str(values.get(&after[..end])?);
        rest = &after[end + 1..];
    }
    put.push_str(rest);
    Some(put)
}

/// `text` with every `{setup.NAME}` replaced by `setup-NAME`: a stand-in for
/// a request that is never sent, such as the passive dry-run macro.
pub fn blank_setup(text: &str) -> String {
    let mut put = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(SETUP_PREFIX) {
        put.push_str(&rest[..start]);
        let after = &rest[start + SETUP_PREFIX.len()..];
        let Some(end) = after.find('}') else {
            break;
        };
        put.push_str(&format!("setup-{}", &after[..end]));
        rest = &after[end + 1..];
    }
    put.push_str(rest);
    put
}

/// The value a setup step's response binds at `pointer`: a string or whole
/// number, held to the object key's grammar (letters, digits, `-` and `_`),
/// so a bound value put into a path cannot change its shape.
pub fn extract_setup_value(pointer: &str, document: &serde_json::Value) -> Option<String> {
    let value = key_text(document.pointer(pointer)?)?;
    (value.len() <= MAX_KEY && valid_key(&value, false)).then_some(value)
}

/// `text` with every `{nonce}` replaced by `nonce`.
pub fn put_nonce(text: &str, nonce: &str) -> String {
    text.replace(NONCE, nonce)
}

/// An actor name: a lowercase letter, then lowercase letters, digits and
/// `_`, at most 40 bytes.
fn valid_actor_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Whether a route template names an actor value.
pub fn names_actor(template: &str) -> bool {
    template.contains(ACTOR_PREFIX)
}

/// `text` with every `{actor.NAME}` replaced by `with`, for matching a
/// captured path against a template.
pub fn blank_actors(text: &str, with: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(ACTOR_PREFIX) {
        out.push_str(&rest[..start]);
        let after = &rest[start + ACTOR_PREFIX.len()..];
        match after.find('}') {
            Some(end) => {
                out.push_str(with);
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// The actor values one identity probe response names: `subject` exactly as
/// the identity check reads it ([`extract_subject`]: a string only), and
/// each declared field at its pointer (a string, or a whole number as its
/// digits). A value the response does not name is left out, so a route that
/// needs it cannot be formed.
pub fn actor_values(
    subject: &str,
    fields: &BTreeMap<String, String>,
    document: &serde_json::Value,
) -> BTreeMap<String, String> {
    let mut values: BTreeMap<String, String> = fields
        .iter()
        .filter_map(|(name, pointer)| Some((name.clone(), key_text(document.pointer(pointer)?)?)))
        .collect();
    if let Some(value) = extract_subject(subject, document) {
        values.insert(ACTOR_SUBJECT.to_owned(), value);
    }
    values
}

/// A read template with each `{actor.NAME}` replaced by the sender's value,
/// percent-encoded, so no value can add a segment, a query or a fragment.
/// `None` when a named value is missing, empty, too long, or `.` or `..`.
pub fn put_actor(template: &str, values: &BTreeMap<String, String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find(ACTOR_PREFIX) {
        out.push_str(&rest[..start]);
        let after = &rest[start + ACTOR_PREFIX.len()..];
        let end = after.find('}')?;
        let value = values.get(&after[..end])?;
        if value.is_empty() || value.len() > MAX_ACTOR_VALUE || value == "." || value == ".." {
            return None;
        }
        out.push_str(&percent(value));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// A key pattern: literal text, `{key}` once.
fn valid_key_pattern(pattern: &str) -> bool {
    pattern.matches(PATTERN_SLOT).count() == 1
        && pattern.len() <= 64 + PATTERN_SLOT.len()
        && pattern.replace(PATTERN_SLOT, "").bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'~' | b':' | b'/' | b'-')
        })
}

/// A safe read route: `GET` only; `HEAD` is safe but never sent, and any
/// other method is not a read.
fn check_safe_read(route: &Route, field: &str) -> Result<(), EntryRefusal> {
    match Method::try_from(route.method.clone()).ok() {
        Some(method) if method.is_safe_read() => {
            if method == Method::Get {
                Ok(())
            } else {
                Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field,
                    "the verifier sends reads as GET",
                ))
            }
        }
        _ => Err(refuse(
            ErrorCode::MethodRefused,
            field,
            "resolves to a method that is not GET or HEAD; a read selector must be safe",
        )),
    }
}

fn template(path: &str, min: usize, max: usize, field: &str) -> Result<(), EntryRefusal> {
    if valid_template(path, min, max) {
        return Ok(());
    }
    Err(refuse(
        ErrorCode::SchemaInvalid,
        field,
        match (min, max) {
            (0, 0) => {
                "must be an absolute path of letters, digits and '_.~:-' segments with no {id}, and an optional fixed query"
            }
            _ => {
                "must be an absolute path template of letters, digits and '_.~:-' segments with the key placeholder {id} where the key goes (once, in a segment or the query), and an optional fixed query"
            }
        },
    ))
}

/// A body field location of a canary or a constant, for the body encoding:
/// a bare name, or a JSON pointer for a JSON body.
fn valid_target(body: Body, target: &str) -> bool {
    valid_json_name(target) || (body == Body::Json && valid_pointer(target, false))
}

/// The body locations of a request: every one valid, no two the same or
/// nested in one another, and constants short printable text.
fn check_body_fields(
    body: Body,
    canaries: &[(&str, String)],
    constants: &[(&str, String)],
    values: &BTreeMap<String, String>,
    values_field: &str,
) -> Result<(), EntryRefusal> {
    if values.len() > MAX_EXTRA {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            values_field,
            "declares too many constant fields",
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    for (target, field) in canaries.iter().chain(constants) {
        if !valid_target(body, target) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field.clone(),
                if body == Body::Form {
                    "must be a form field name of letters, digits and '_'"
                } else {
                    "must be a JSON body field name of letters, digits and '_', or a JSON pointer such as /data/attributes/memo"
                },
            ));
        }
        let pointer = if target.starts_with('/') {
            (*target).to_owned()
        } else {
            format!("/{target}")
        };
        if seen
            .iter()
            .any(|other| other == &pointer || nested(other, &pointer) || nested(&pointer, other))
        {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                field.clone(),
                "places two values in one body field",
            ));
        }
        seen.push(pointer);
    }
    if body == Body::Json {
        // The body the verifier will build must exist: a list grows from
        // index 0 with no gap (`/items/1/name` alone is refused).
        let mut ordered: Vec<&(&str, String)> = canaries.iter().chain(constants).collect();
        ordered.sort_by_cached_key(|(target, _)| pointer_order(target));
        let mut root = serde_json::Value::Object(serde_json::Map::new());
        for (target, field) in ordered {
            if let Err(error) = set_pointer(&mut root, target, serde_json::Value::Bool(true)) {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    field.clone(),
                    match error {
                        PointerError::Gap => {
                            "indexes a list past its end; list indexes start at 0 and grow by one"
                        }
                        PointerError::NotAnIndex => {
                            "names a member of a list; use a numeric index such as /items/0/name"
                        }
                        PointerError::Occupied => "places two values in one body field",
                    },
                ));
            }
        }
    }
    for value in values.values() {
        if value.len() > 64 || !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                values_field,
                "constant values must be at most 64 printable ASCII characters",
            ));
        }
    }
    Ok(())
}

fn nested(outer: &str, inner: &str) -> bool {
    inner
        .strip_prefix(outer)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn shown_field(name: &str) -> &str {
    if valid_json_name(name) { name } else { "*" }
}

/// A canary prefix is put before the 32-character canary in a body value
/// only. The oracle matches the bare canary inside responses, never the
/// prefix, and a form body percent-encodes it, so URL characters are safe:
/// `/` and `:` let a target that requires a URL-shaped value (`https://c/`)
/// be planted. The bound keeps the value under the 128 characters a target's
/// text field commonly accepts.
const MAX_PREFIX: usize = 64;

fn valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= MAX_PREFIX
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/' | b':'))
}

/// A JSON pointer (RFC 6901) of plain segments, at most eight deep. The
/// empty pointer names the whole document and is allowed only where
/// `allow_empty` says so.
pub fn valid_pointer(pointer: &str, allow_empty: bool) -> bool {
    if pointer.is_empty() {
        return allow_empty;
    }
    if pointer.len() > MAX_PATH || !pointer.starts_with('/') {
        return false;
    }
    let segments: Vec<&str> = pointer[1..].split('/').collect();
    segments.len() <= MAX_POINTER_SEGMENTS
        && segments.iter().all(|segment| {
            !segment.is_empty() && {
                let bytes = segment.as_bytes();
                bytes.iter().enumerate().all(|(index, byte)| match byte {
                    b'~' => matches!(bytes.get(index + 1), Some(b'0' | b'1')),
                    b'0' | b'1' if index > 0 && bytes[index - 1] == b'~' => true,
                    byte => byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'),
                })
            }
        })
}

/// An absolute path template: segments of letters, digits and `_.~:-`, the
/// key placeholder `{id}` between `min` and `max` times anywhere (inside a
/// segment, as a suffix such as `.json`, or in the query), an optional
/// trailing slash, and an optional fixed query string.
pub fn valid_template(path: &str, min: usize, max: usize) -> bool {
    if path.len() > MAX_TEMPLATE || !path.starts_with('/') {
        return false;
    }
    let count = path.matches(KEY).count() + path.matches(KEY_ENCODED).count();
    if count < min || count > max {
        return false;
    }
    let plain = path.replace(KEY_ENCODED, "x").replace(KEY, "x");
    if plain.contains(['{', '}']) {
        return false;
    }
    let (route, query) = match plain.split_once('?') {
        Some((route, query)) => (route, Some(query)),
        None => (plain.as_str(), None),
    };
    if query.is_some_and(|query| {
        query.is_empty()
            || !query.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'.' | b'~' | b'-' | b'=' | b'&' | b'%' | b':')
            })
    }) {
        return false;
    }
    let trimmed = route.strip_suffix('/').unwrap_or(route);
    trimmed.len() > 1
        && trimmed[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'~' | b'-' | b':')
                })
        })
}

/// A route template with the key put in: `{id}` takes the key as it is,
/// `{id%}` percent-encoded. The key is plain text the verifier already
/// checked (letters, digits, `-`, `_` and `/` between segments), so nothing
/// here can change the path's shape beyond adding segments.
pub fn expand(template: &str, key: &str) -> String {
    template
        .replace(KEY_ENCODED, &percent(key))
        .replace(KEY, key)
}

/// Whether `key` is a usable object key: letters, digits, `-` and `_`, and
/// with `slashes` several such segments between single `/`. Nothing else
/// passes, so `.`, `..`, an empty segment and encoded text are all refused.
pub fn valid_key(key: &str, slashes: bool) -> bool {
    let segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    (1..=MAX_KEY).contains(&key.len())
        && if slashes {
            key.split('/').all(segment)
        } else {
            segment(key)
        }
}

/// Whether `key` is a usable delete key: as [`valid_key`], and a segment may
/// also hold `.` and `~` (a name such as `report.txt`), but never be `.` or
/// `..`, so the value cannot climb out of the delete route.
pub fn valid_delete_key(key: &str, slashes: bool) -> bool {
    let segment = |segment: &str| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
            })
    };
    (1..=MAX_KEY).contains(&key.len())
        && if slashes {
            key.split('/').all(segment)
        } else {
            segment(key)
        }
}

/// The key `value` holds under `pattern`: the text between the pattern's
/// literal head and tail.
pub fn key_from_pattern(pattern: &str, value: &str) -> Option<String> {
    let (head, tail) = pattern.split_once(PATTERN_SLOT)?;
    let middle = value.strip_prefix(head)?.strip_suffix(tail)?;
    (!middle.is_empty()).then(|| middle.to_owned())
}

/// The key a `Location` value names: the part of its path that stands where
/// `{id}` (or `{id%}`, decoded) stands in the item template. A key with `/`
/// is named only when `slashes` allows it.
pub fn key_from_location(location: &str, item: &str, slashes: bool) -> Option<String> {
    let path = location.split_once("://").map_or(location, |(_, rest)| {
        rest.find('/').map_or("/", |index| &rest[index..])
    });
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let template = item.split('?').next().unwrap_or(item);
    let encoded = template.contains(KEY_ENCODED);
    let (prefix, suffix) = template.split_once(if encoded { KEY_ENCODED } else { KEY })?;
    let middle = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    let middle = if encoded {
        percent_decode(middle)?
    } else {
        middle.to_owned()
    };
    (!middle.is_empty() && (slashes || !middle.contains('/'))).then_some(middle)
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = text.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The `Location` value of a rendered response head, whatever the header's
/// case.
pub fn location_of(head: &str) -> Option<&str> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("location")
            .then_some(value.trim())
    })
}

fn key_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) if number.is_u64() => Some(number.to_string()),
        _ => None,
    }
}

/// The object key a create response names under `rule`: a JSON pointer into
/// the (already strictly parsed) body, naming a string or a whole number, with
/// the empty pointer naming a bare JSON string body; or the `Location` header
/// matched against the item template.
pub fn extract_key(
    rule: &str,
    item: &str,
    document: Option<&serde_json::Value>,
    head: Option<&str>,
) -> Option<String> {
    extract_key_by(rule, item, false, None, document, head)
}

/// [`extract_key`] under an entry's whole key rule: where the key is, whether
/// it may hold `/`, and the pattern that captures it from the value found.
/// A `sent:NAME` rule reads no response: the key is the `create.extra` value
/// this plant sent, so `shape` must be the plant's own (nonce put in).
pub fn extract_key_of(
    shape: &Shape,
    document: Option<&serde_json::Value>,
    head: Option<&str>,
) -> Option<String> {
    if let Some(member) = shape.key.strip_prefix(KEY_SENT) {
        let (_, sent) = shape.extra.iter().find(|(name, _)| name == member)?;
        if sent.contains(NONCE) {
            return None;
        }
        let found = sent.clone();
        let key = match shape.key_pattern.as_deref() {
            Some(pattern) => key_from_pattern(pattern, &found)?,
            None => found,
        };
        return valid_key(&key, shape.key_slashes).then_some(key);
    }
    extract_key_by(
        &shape.key,
        &shape.item,
        shape.key_slashes,
        shape.key_pattern.as_deref(),
        document,
        head,
    )
}

/// A declared delete key the create response does not name, or names with a
/// value that cannot stand in the delete route (bn-2pvh).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeleteKeyMissing;

/// The delete key a create response names under an entry's delete key rule:
/// `Ok(None)` when the entry declares none (the delete takes the object key),
/// `Ok(Some(value))` when the response names a valid delete key, and `Err`
/// when the entry declares one and the response names none, or one that
/// cannot stand in a route.
pub fn extract_delete_key_of(
    shape: &Shape,
    document: Option<&serde_json::Value>,
    head: Option<&str>,
) -> Result<Option<String>, DeleteKeyMissing> {
    let Some(rule) = &shape.delete_key else {
        return Ok(None);
    };
    extract_key_by(
        &rule.key,
        &shape.delete,
        rule.key_slashes,
        rule.key_pattern.as_deref(),
        document,
        head,
    )
    .filter(|value| valid_delete_key(value, rule.key_slashes))
    .map(Some)
    .ok_or(DeleteKeyMissing)
}

fn extract_key_by(
    rule: &str,
    item: &str,
    slashes: bool,
    pattern: Option<&str>,
    document: Option<&serde_json::Value>,
    head: Option<&str>,
) -> Option<String> {
    let found = if rule == KEY_LOCATION {
        key_from_location(location_of(head?)?, item, slashes)?
    } else {
        key_text(document?.pointer(rule)?)?
    };
    match pattern {
        Some(pattern) => key_from_pattern(pattern, &found),
        None => Some(found),
    }
}

/// The identity subject a probe response names at `pointer`.
pub fn extract_subject(pointer: &str, document: &serde_json::Value) -> Option<String> {
    match document.pointer(pointer)? {
        serde_json::Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

/// The request body for `pairs` of body location and value, then the
/// constants, encoded as `body`. A location without a leading `/` is a
/// top-level member.
pub fn encode_body(body: Body, pairs: &[(String, String)]) -> Option<String> {
    match body {
        Body::Form => {
            let mut parts: Vec<(String, String)> = pairs.to_vec();
            parts.sort();
            Some(
                parts
                    .iter()
                    .map(|(name, value)| format!("{}={}", percent(name), percent(value)))
                    .collect::<Vec<_>>()
                    .join("&"),
            )
        }
        Body::Json => {
            let mut ordered: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(location, value)| (location.as_str(), value.as_str()))
                .collect();
            ordered.sort_by_cached_key(|(location, _)| pointer_order(location));
            let mut root = serde_json::Value::Object(serde_json::Map::new());
            for (location, value) in ordered {
                set_pointer(
                    &mut root,
                    location,
                    serde_json::Value::String(value.to_owned()),
                )
                .ok()?;
            }
            serde_json::to_string(&root).ok()
        }
    }
}

/// Why a pointer cannot be set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerError {
    /// A non-numeric token met a list.
    NotAnIndex,
    /// A numeric token past the end of its list: lists grow one element at a
    /// time, so `/items/1/name` needs `/items/0/...` first.
    Gap,
    /// The location is already set, or a scalar sits where a container is
    /// needed.
    Occupied,
}

fn pointer_tokens(pointer: &str) -> Vec<String> {
    pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
        .collect()
}

fn index_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit())
}

/// The order pointers are applied in, so that a list fills from index 0 up:
/// numeric tokens compare by value, others as text, a number before a name.
fn pointer_order(pointer: &str) -> Vec<(u8, u128, String)> {
    pointer_tokens(pointer)
        .into_iter()
        .map(|token| {
            if index_token(&token) {
                (0, token.parse().unwrap_or(u128::MAX), token)
            } else {
                (1, 0, token)
            }
        })
        .collect()
}

/// Set `value` at JSON pointer `pointer` (a location without a leading `/` is
/// a top-level member), creating what is missing. This is the one request body
/// grammar of the operator registry, and the fixture package format follows it
/// (`fixtures/packages/pointer_cases.json` holds the cases both read):
///
/// - a numeric token indexes a list; on a missing container it makes a list,
///   and an index equal to the length appends;
/// - an index past the length is `Gap`, which registry load refuses;
/// - any other token is an object member; a numeric token on an object is a
///   member name; the root is always an object.
pub fn set_pointer(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
) -> Result<(), PointerError> {
    fn go(
        node: &mut serde_json::Value,
        tokens: &[String],
        value: serde_json::Value,
    ) -> Result<(), PointerError> {
        let Some((token, rest)) = tokens.split_first() else {
            return Err(PointerError::Occupied);
        };
        let slot = match node {
            serde_json::Value::Array(list) => {
                if !index_token(token) {
                    return Err(PointerError::NotAnIndex);
                }
                let index: usize = token.parse().map_err(|_| PointerError::Gap)?;
                if index > list.len() {
                    return Err(PointerError::Gap);
                }
                if index == list.len() {
                    list.push(serde_json::Value::Null);
                }
                &mut list[index]
            }
            serde_json::Value::Object(map) => {
                map.entry(token.clone()).or_insert(serde_json::Value::Null)
            }
            _ => return Err(PointerError::Occupied),
        };
        match rest.first() {
            None if slot.is_null() => {
                *slot = value;
                Ok(())
            }
            None => Err(PointerError::Occupied),
            Some(next) => {
                if slot.is_null() {
                    *slot = if index_token(next) {
                        serde_json::Value::Array(Vec::new())
                    } else {
                        serde_json::Value::Object(serde_json::Map::new())
                    };
                }
                go(slot, rest, value)
            }
        }
    }
    go(root, &pointer_tokens(pointer), value)
}

fn percent(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The executable request grammar of one resource, derived from a classic or
/// extended entry (or the compiled table) and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub create_method: Method,
    pub collection: String,
    /// The item read template; `{id}` stands where the key goes.
    pub item: String,
    pub delete: String,
    pub body: Body,
    pub extra: Vec<(String, String)>,
    pub prefix: String,
    pub key: String,
    pub subject: String,
    pub write: Option<WriteShape>,
    pub alt_reads: Vec<(String, String)>,
    /// Text around the key in the value the key rule found.
    pub key_pattern: Option<String>,
    /// Whether the key may have several `/`-separated segments.
    pub key_slashes: bool,
    /// Further writes of the same object, by name.
    pub alt_writes: Vec<(String, WriteShape)>,
    /// The delete key rule: where the create response names the value the
    /// delete route takes in place of the object key. `None` deletes by the
    /// object key.
    pub delete_key: Option<DeleteKey>,
    /// The identity fields a read route may name as `{actor.NAME}`, besides
    /// `subject` (at `subject`): name to JSON pointer (bn-3msb).
    pub actor_fields: BTreeMap<String, String>,
    /// Set for an operator entry: the create response may carry members
    /// besides the key. The compiled fixture's response is exactly `{"id"}`.
    pub lenient: bool,
    /// The owner's requests before each create, in order (M3.7). The create
    /// path and `extra` may name the values they bind as `{setup.NAME}`.
    pub setup: Vec<SetupShape>,
}

/// One setup step of a shape: what the owner sends, and what its response
/// binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupShape {
    pub method: Method,
    pub path: String,
    pub body: Body,
    pub extra: Vec<(String, String)>,
    /// Name to JSON pointer into the step's response.
    pub bind: Vec<(String, String)>,
}

impl SetupShape {
    fn of(step: &SetupStep) -> Self {
        Self {
            method: Method::try_from(step.method.clone()).unwrap_or(Method::Post),
            path: step.path.clone(),
            body: step.body,
            extra: step.extra.clone().into_iter().collect(),
            bind: step.bind.clone().into_iter().collect(),
        }
    }

    /// This step's path and body constants with the values earlier steps
    /// bound put in, or `None` when one it names is not bound.
    pub fn with_values(&self, values: &BTreeMap<String, String>) -> Option<Self> {
        let mut step = self.clone();
        step.path = put_setup(&step.path, values)?;
        for (_, value) in &mut step.extra {
            *value = put_setup(value, values)?;
        }
        Some(step)
    }

    /// The values this step's response binds, or `None` when the response
    /// does not name one of them in the object key's grammar.
    pub fn bound(&self, document: &serde_json::Value) -> Option<BTreeMap<String, String>> {
        self.bind
            .iter()
            .map(|(name, pointer)| {
                extract_setup_value(pointer, document).map(|value| (name.clone(), value))
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteShape {
    pub method: Method,
    /// The treatment route.
    pub path: String,
    /// The owner's control route, when it differs.
    pub owner_path: Option<String>,
    pub body: Body,
    pub extra: Vec<(String, String)>,
    /// Selector name to body location.
    pub fields: BTreeMap<String, String>,
}

impl WriteShape {
    fn of(write: &Write) -> Self {
        Self {
            method: match write.method.as_str() {
                "PUT" => Method::Put,
                "POST" => Method::Post,
                _ => Method::Patch,
            },
            path: write.path.clone(),
            owner_path: write.owner_path.clone(),
            body: write.body,
            extra: write.extra.clone().into_iter().collect(),
            fields: write.fields.clone(),
        }
    }

    /// The route of a write sent by `owner` (the owner's control write) or
    /// by any other principal (a treatment).
    pub fn route(&self, owner: bool) -> &str {
        match (&self.owner_path, owner) {
            (Some(path), true) => path,
            _ => &self.path,
        }
    }
}

impl Shape {
    /// The compiled development fixture's grammar for `collection`.
    pub fn compiled(collection: &str, write_fields: Option<BTreeMap<String, String>>) -> Self {
        Self {
            create_method: Method::Post,
            collection: collection.to_owned(),
            item: format!("{collection}{ID_SUFFIX}"),
            delete: format!("{collection}{ID_SUFFIX}"),
            body: Body::Json,
            extra: Vec::new(),
            prefix: String::new(),
            key: DEFAULT_POINTER.to_owned(),
            subject: DEFAULT_POINTER.to_owned(),
            key_pattern: None,
            key_slashes: false,
            alt_writes: Vec::new(),
            write: write_fields.map(|fields| WriteShape {
                method: Method::Patch,
                path: format!("{collection}{ID_SUFFIX}"),
                owner_path: None,
                body: Body::Json,
                extra: Vec::new(),
                fields,
            }),
            alt_reads: Vec::new(),
            delete_key: None,
            actor_fields: BTreeMap::new(),
            lenient: false,
            setup: Vec::new(),
        }
    }

    /// Whether the create names a per-plant nonce: in its path, an `extra`
    /// value or its key pointer.
    pub fn uses_nonce(&self) -> bool {
        self.collection.contains(NONCE)
            || self.key.contains(NONCE)
            || self
                .delete_key
                .as_ref()
                .is_some_and(|delete| delete.key.contains(NONCE))
            || self.extra.iter().any(|(_, value)| value.contains(NONCE))
            || self.setup.iter().any(|step| {
                step.path.contains(NONCE)
                    || step.extra.iter().any(|(_, value)| value.contains(NONCE))
            })
    }

    /// The create of one plant: this shape with `nonce` put in wherever the
    /// create path, an `extra` value, the key pointer or the delete key
    /// pointer names `{nonce}`, the
    /// same value in each. The nonce is plain key text (hexadecimal digits),
    /// so it changes no path's or pointer's shape.
    pub fn with_nonce(&self, nonce: &str) -> Self {
        let mut shape = self.clone();
        shape.collection = put_nonce(&shape.collection, nonce);
        shape.key = put_nonce(&shape.key, nonce);
        if let Some(delete) = &mut shape.delete_key {
            delete.key = put_nonce(&delete.key, nonce);
        }
        for (_, value) in &mut shape.extra {
            *value = put_nonce(value, nonce);
        }
        for step in &mut shape.setup {
            step.path = put_nonce(&step.path, nonce);
            for (_, value) in &mut step.extra {
                *value = put_nonce(value, nonce);
            }
        }
        shape
    }

    /// The create of one plant after its setup: this shape with each
    /// `{setup.NAME}` in the create path and `extra` replaced by the value
    /// the plant's setup steps bound, or `None` when one is not bound.
    pub fn with_setup(&self, values: &BTreeMap<String, String>) -> Option<Self> {
        let mut shape = self.clone();
        shape.collection = put_setup(&shape.collection, values)?;
        for (_, value) in &mut shape.extra {
            *value = put_setup(value, values)?;
        }
        Some(shape)
    }

    /// Whether the replay of a retained request needs nothing the compiled
    /// grammar does not already say.
    pub fn is_classic(&self) -> bool {
        self.create_method == Method::Post
            && self.body == Body::Json
            && self.extra.is_empty()
            && self.prefix.is_empty()
            && self.key == DEFAULT_POINTER
            && self.subject == DEFAULT_POINTER
            && self.setup.is_empty()
    }
}

fn split_decl(
    decl: ResourceDecl,
    at: &dyn Fn(&str) -> String,
) -> Result<(Resource, Option<Extended>), EntryRefusal> {
    // A read, delete or alternate read sends no body and names no key.
    let bodyless = |route: &RouteDecl, role: &str| -> Result<(), EntryRefusal> {
        for (present, field) in [
            (route.body.is_some(), "body"),
            (!route.extra.is_empty(), "extra"),
            (route.key.is_some(), "key"),
            (!route.fields.is_empty(), "fields"),
            (route.key_pattern.is_some(), "key_pattern"),
            (route.key_slashes.is_some(), "key_slashes"),
            (route.owner_path.is_some(), "owner_path"),
        ] {
            if present {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("{role}.{field}")),
                    "is not accepted on a route that sends no request body",
                ));
            }
        }
        Ok(())
    };
    bodyless(&decl.read, "read")?;
    // A delete sends no body, but it may name its own key rule: where the
    // create response names the value its route takes (bn-2pvh).
    let delete_key = match &decl.delete.key {
        Some(key) => Some(DeleteKey {
            key: key.clone(),
            key_pattern: decl.delete.key_pattern.clone(),
            key_slashes: decl.delete.key_slashes.unwrap_or(false),
        }),
        None => {
            for (present, field) in [
                (decl.delete.key_pattern.is_some(), "key_pattern"),
                (decl.delete.key_slashes.is_some(), "key_slashes"),
            ] {
                if present {
                    return Err(refuse(
                        ErrorCode::SchemaInvalid,
                        at(&format!("delete.{field}")),
                        "is accepted on a delete only with its delete key, delete.key",
                    ));
                }
            }
            None
        }
    };
    bodyless(
        &RouteDecl {
            key: None,
            key_pattern: None,
            key_slashes: None,
            ..decl.delete.clone()
        },
        "delete",
    )?;
    for (alt, route) in &decl.alt_reads {
        bodyless(route, &format!("alt_reads.{}", shown(alt)))?;
    }
    if !decl.create.fields.is_empty() {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("create.fields"),
            "is not accepted here; the resource's fields table names the canary fields",
        ));
    }
    let body = match decl.create.body.as_deref() {
        None | Some("json") => Body::Json,
        Some("form") => Body::Form,
        Some(_) => {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at("create.body"),
                "must be json or form",
            ));
        }
    };
    // A write names its own routes and body, never a key rule.
    let convert_write = |write: RouteDecl, role: &str| -> Result<Write, EntryRefusal> {
        for (present, field) in [
            (write.key.is_some(), "key"),
            (write.key_pattern.is_some(), "key_pattern"),
            (write.key_slashes.is_some(), "key_slashes"),
        ] {
            if present {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("{role}.{field}")),
                    "is not accepted on a write; only a create names a key",
                ));
            }
        }
        let body = match write.body.as_deref() {
            None | Some("json") => Body::Json,
            Some("form") => Body::Form,
            Some(_) => {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("{role}.body")),
                    "must be json or form",
                ));
            }
        };
        Ok(Write {
            method: write.method,
            path: write.path,
            owner_path: write.owner_path,
            body,
            extra: write.extra,
            fields: write.fields,
        })
    };
    if decl.create.owner_path.is_some() {
        return Err(refuse(
            ErrorCode::SchemaInvalid,
            at("create.owner_path"),
            "is not accepted on a create; only a write has an owner route",
        ));
    }
    let write = decl
        .write
        .map(|write| convert_write(write, "write"))
        .transpose()?;
    let mut alt_writes = BTreeMap::new();
    for (name, route) in decl.alt_writes {
        let role = format!("alt_writes.{}", shown(&name));
        alt_writes.insert(name, convert_write(route, &role)?);
    }
    let alt_reads: BTreeMap<String, Route> = decl
        .alt_reads
        .into_iter()
        .map(|(name, route)| {
            (
                name,
                Route {
                    method: route.method,
                    path: route.path,
                },
            )
        })
        .collect();
    let mut setup = Vec::new();
    for (index, step) in decl.setup.into_iter().enumerate() {
        let role = format!("setup.[{index}]");
        let body = match step.body.as_deref() {
            None | Some("json") => Body::Json,
            Some("form") => Body::Form,
            Some(_) => {
                return Err(refuse(
                    ErrorCode::SchemaInvalid,
                    at(&format!("{role}.body")),
                    "must be json or form",
                ));
            }
        };
        if step.method == "GET" && (step.body.is_some() || !step.extra.is_empty()) {
            return Err(refuse(
                ErrorCode::SchemaInvalid,
                at(&format!("{role}.extra")),
                "is not accepted on a GET setup step, which sends no request body",
            ));
        }
        setup.push(SetupStep {
            method: step.method,
            path: step.path,
            body,
            extra: step.extra,
            bind: step.bind,
        });
    }
    // Naming any of body, extra, key, canary_prefix, write or alt_reads (or a
    // JSON pointer for a canary field, or an actor value in the read route)
    // moves the entry to the extended grammar. An entry that names none keeps the classic rules exactly.
    let explicit = decl.create.body.is_some()
        || !decl.create.extra.is_empty()
        || decl.create.key.is_some()
        || decl.canary_prefix.is_some()
        || write.is_some()
        || !alt_reads.is_empty()
        || !alt_writes.is_empty()
        || decl.create.key_pattern.is_some()
        || decl.create.key_slashes.is_some()
        || decl.create.path.contains(NONCE)
        || delete_key.is_some()
        || decl.read.path.contains(ACTOR_PREFIX)
        || decl.create.path.contains(SETUP_PREFIX)
        || !setup.is_empty()
        || decl.fields.values().any(|field| field.starts_with('/'));
    let ext = Extended {
        body,
        extra: decl.create.extra,
        canary_prefix: decl.canary_prefix,
        key: decl.create.key,
        write,
        alt_reads,
        key_pattern: decl.create.key_pattern,
        key_slashes: decl.create.key_slashes.unwrap_or(false),
        alt_writes,
        delete_key,
        setup,
    };
    let resource = Resource {
        fields: decl.fields,
        read: Route {
            method: decl.read.method,
            path: decl.read.path,
        },
        create: Route {
            method: decl.create.method,
            path: decl.create.path,
        },
        delete: Route {
            method: decl.delete.method,
            path: decl.delete.path,
        },
    };
    Ok((resource, explicit.then_some(ext)))
}

/// A resource name for a field path: the name when it is valid, otherwise `*`,
/// so a refusal never echoes arbitrary operator text.
fn shown(name: &str) -> &str {
    if valid_name(name) { name } else { "*" }
}

/// A CSS selector the registry declares: printable ASCII, spaces allowed,
/// at most 256 bytes, not blank.
fn valid_selector(selector: &str) -> bool {
    selector.len() <= MAX_SELECTOR
        && !selector.trim().is_empty()
        && selector.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

fn valid_benign(url: &str) -> bool {
    url.len() <= MAX_BENIGN
        && (url.starts_with("http://") || url.starts_with("https://"))
        && url.bytes().all(|b| b.is_ascii_graphic())
        && url
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.is_empty() && !rest.starts_with('/'))
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !name.ends_with('-')
}

fn valid_json_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && !bytes[0].is_ascii_digit()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn valid_path(path: &str) -> bool {
    if path.len() > MAX_PATH || !path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path[1..].split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'~' | b'-'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(method: &str, path: &str) -> Route {
        Route {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    fn gadgets() -> Resource {
        Resource {
            fields: [("note".to_owned(), "memo".to_owned())].into(),
            read: route("GET", "/edge/gadgets/{id}"),
            create: route("POST", "/edge/gadgets"),
            delete: route("DELETE", "/edge/gadgets/{id}"),
        }
    }

    fn build(resource: Resource) -> Result<OperatorRegistry, EntryRefusal> {
        OperatorRegistry::build(None, [("gadgets".to_owned(), resource)].into())
    }

    #[test]
    fn a_valid_entry_is_pinned_and_a_changed_entry_changes_the_digest() {
        let first = build(gadgets()).unwrap();
        assert!(first.intact());
        let mut other = gadgets();
        other.fields.insert("note".into(), "remarks".into());
        let second = build(other).unwrap();
        assert_ne!(first.digest, second.digest);
        let mut tampered = first.clone();
        tampered.resources.get_mut("gadgets").unwrap().create.path = "/edge/other".into();
        assert!(!tampered.intact());
    }

    #[test]
    fn malformed_entries_name_their_field() {
        type Case = (&'static str, fn(&mut Resource), ErrorCode);
        let cases: [Case; 7] = [
            (
                "resources.gadgets.read.method",
                |r| r.read.method = "POST".into(),
                ErrorCode::MethodRefused,
            ),
            (
                "resources.gadgets.read.method",
                |r| r.read.method = "HEAD".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.create.method",
                |r| r.create.method = "PUT".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.delete.path",
                |r| r.delete.path = "/x/{id}".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.create.path",
                |r| r.create.path = "/a/../b".into(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.fields",
                |r| r.fields.clear(),
                ErrorCode::SchemaInvalid,
            ),
            (
                "resources.gadgets.fields.note",
                |r| {
                    r.fields.insert("note".into(), "bad name".into());
                },
                ErrorCode::SchemaInvalid,
            ),
        ];
        for (field, edit, code) in cases {
            let mut resource = gadgets();
            edit(&mut resource);
            let refusal = build(resource).unwrap_err();
            assert_eq!(
                (refusal.field.as_str(), refusal.code),
                (field, code),
                "{field}"
            );
        }
    }

    #[test]
    fn an_entry_cannot_replace_a_compiled_resource_or_share_a_collection() {
        let refusal =
            OperatorRegistry::build(None, [("orders".to_owned(), gadgets())].into()).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::SlotConflict);
        let refusal = OperatorRegistry::build(
            None,
            [("a".to_owned(), gadgets()), ("b".to_owned(), gadgets())].into(),
        )
        .unwrap_err();
        assert_eq!(refusal.field, "resources.b.create.path");
    }

    // -- Extended vocabulary (bn-x7ep) ---------------------------------------

    fn decl(text: &str) -> ResourceDecl {
        toml::from_str(text).expect("a resource declaration")
    }

    const NOTES: &str = r#"
fields = { note = "/data/attributes/memo", detail = "/data/attributes/more" }
canary_prefix = "scg-"
read = { method = "GET", path = "/api/projects/{id}/notes/" }
create = { method = "PUT", path = "/api/projects", body = "json", key = "/data/slug", extra = { kind = "note" } }
delete = { method = "DELETE", path = "/api/projects/{id}/notes/" }
write = { method = "PATCH", path = "/api/projects/{id}/edit", fields = { note = "/memo", detail = "/more" } }

[alt_reads.export]
method = "GET"
path = "/api/projects/{id}/notes.json?full=1"
"#;

    fn extended(text: &str) -> Result<OperatorRegistry, EntryRefusal> {
        OperatorRegistry::from_decls(None, [("notes".to_owned(), decl(text))].into())
    }

    #[test]
    fn the_extended_vocabulary_builds_a_shape_from_the_entry_alone() {
        let registry = extended(NOTES).unwrap();
        assert!(registry.intact());
        let shape = registry.shape("notes").unwrap();
        assert_eq!(shape.create_method, Method::Put);
        assert_eq!(shape.collection, "/api/projects");
        assert_eq!(shape.item, "/api/projects/{id}/notes/");
        assert_eq!(shape.key, "/data/slug");
        assert_eq!(shape.prefix, "scg-");
        assert_eq!(shape.extra, [("kind".to_owned(), "note".to_owned())]);
        assert_eq!(
            shape.alt_reads,
            [(
                "export".to_owned(),
                "/api/projects/{id}/notes.json?full=1".to_owned()
            )]
        );
        let write = shape.write.unwrap();
        assert_eq!(write.method, Method::Patch);
        assert_eq!(write.fields["note"], "/memo");
        // An entry that names no extended key is classic, whatever else is true.
        let classic = OperatorRegistry::from_decls(
            None,
            [(
                "notes".to_owned(),
                decl(
                    r#"
fields = { note = "memo" }
read = { method = "GET", path = "/a/notes/{id}" }
create = { method = "POST", path = "/a/notes" }
delete = { method = "DELETE", path = "/a/notes/{id}" }
"#,
                ),
            )]
            .into(),
        )
        .unwrap();
        assert!(classic.extended.is_empty());
        assert_eq!(classic.identity_subject, None);
        assert!(classic.shape("notes").unwrap().is_classic());
    }

    #[test]
    fn every_new_field_changes_the_registry_digest() {
        let base = extended(NOTES).unwrap().digest;
        let edits: [(&str, &str, &str); 13] = [
            (
                "prefix",
                "canary_prefix = \"scg-\"",
                "canary_prefix = \"xyz-\"",
            ),
            ("create method", "method = \"PUT\"", "method = \"POST\""),
            (
                "create path",
                "path = \"/api/projects\"",
                "path = \"/api/other\"",
            ),
            ("create body", "body = \"json\"", "body = \"json\"\n#"),
            ("key", "key = \"/data/slug\"", "key = \"location\""),
            (
                "extra",
                "extra = { kind = \"note\" }",
                "extra = { kind = \"memo\" }",
            ),
            (
                "read path",
                "path = \"/api/projects/{id}/notes/\" }\ncreate",
                "path = \"/api/projects/{id}/notes\" }\ncreate",
            ),
            ("write method", "method = \"PATCH\"", "method = \"PUT\""),
            (
                "write path",
                "/api/projects/{id}/edit",
                "/api/projects/{id}/change",
            ),
            ("write field", "note = \"/memo\"", "note = \"/memo2\""),
            ("alt path", "notes.json?full=1", "notes.json?full=2"),
            ("alt name", "alt_reads.export", "alt_reads.page"),
            (
                "field pointer",
                "/data/attributes/memo",
                "/data/attributes/memo2",
            ),
        ];
        for (name, old, new) in edits {
            if name == "create body" {
                // Switching a JSON body to a form needs plain field names.
                continue;
            }
            let text = NOTES.replacen(old, new, 1);
            assert_ne!(text, NOTES, "{name}");
            let digest = extended(&text)
                .unwrap_or_else(|e| panic!("{name}: {e:?}"))
                .digest;
            assert_ne!(digest, base, "{name}");
        }
        // The identity subject and a form body are part of the digest too.
        let with_subject = OperatorRegistry::from_decls(
            Some(IdentityDecl {
                path: "/me".into(),
                subject: Some("/data/login".into()),
                fields: BTreeMap::new(),
            }),
            [("notes".to_owned(), decl(NOTES))].into(),
        )
        .unwrap();
        let other_subject = OperatorRegistry::from_decls(
            Some(IdentityDecl {
                path: "/me".into(),
                subject: Some("/data/name".into()),
                fields: BTreeMap::new(),
            }),
            [("notes".to_owned(), decl(NOTES))].into(),
        )
        .unwrap();
        assert_ne!(with_subject.digest, other_subject.digest);
        assert_ne!(with_subject.digest, base);
        let form = extended(
            r#"
fields = { note = "memo" }
read = { method = "GET", path = "/a/notes/{id}" }
create = { method = "POST", path = "/a/notes", body = "form" }
delete = { method = "DELETE", path = "/a/notes/{id}" }
"#,
        )
        .unwrap();
        let json = extended(
            r#"
fields = { note = "memo" }
read = { method = "GET", path = "/a/notes/{id}" }
create = { method = "POST", path = "/a/notes", body = "json" }
delete = { method = "DELETE", path = "/a/notes/{id}" }
"#,
        )
        .unwrap();
        assert_ne!(form.digest, json.digest);
        let mut tampered = extended(NOTES).unwrap();
        tampered.extended.get_mut("notes").unwrap().canary_prefix = Some("evil-".into());
        assert!(!tampered.intact());
    }

    #[test]
    fn extended_refusals_name_their_field() {
        let cases: [(&str, String, ErrorCode, &str); 12] = [
            (
                "pointer",
                NOTES.replace("/data/slug", "data/slug"),
                ErrorCode::SchemaInvalid,
                "resources.notes.create.key",
            ),
            (
                "pointer depth",
                NOTES.replace("/data/slug", "/a/b/c/d/e/f/g/h/i"),
                ErrorCode::SchemaInvalid,
                "resources.notes.create.key",
            ),
            (
                "alt method",
                NOTES.replace(
                    "method = \"GET\"\npath = \"/api/projects/{id}/notes.json",
                    "method = \"POST\"\npath = \"/api/projects/{id}/notes.json",
                ),
                ErrorCode::MethodRefused,
                "resources.notes.alt_reads.export.method",
            ),
            (
                "write fields",
                NOTES.replace(
                    ", fields = { note = \"/memo\", detail = \"/more\" } }",
                    " }",
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.write.fields",
            ),
            (
                "write selector",
                NOTES.replace(
                    "fields = { note = \"/memo\", detail = \"/more\" }",
                    "fields = { note = \"/memo\" }",
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.write.fields",
            ),
            (
                "write method",
                NOTES.replace("method = \"PATCH\"", "method = \"DELETE\""),
                ErrorCode::SchemaInvalid,
                "resources.notes.write.method",
            ),
            (
                "read body",
                NOTES.replace(
                    "path = \"/api/projects/{id}/notes/\" }\ncreate",
                    "path = \"/api/projects/{id}/notes/\", body = \"form\" }\ncreate",
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.read.body",
            ),
            (
                "delete extra",
                NOTES.replacen(
                    "delete = { method = \"DELETE\",",
                    "delete = { extra = { a = \"b\" }, method = \"DELETE\",",
                    1,
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.delete.extra",
            ),
            (
                "two key placeholders",
                NOTES.replace("/api/projects/{id}/edit", "/api/{id}/{id}"),
                ErrorCode::SchemaInvalid,
                "resources.notes.write.path",
            ),
            (
                "traversal",
                NOTES.replace("/api/projects\"", "/api/../projects\""),
                ErrorCode::SchemaInvalid,
                "resources.notes.create.path",
            ),
            (
                "same body field",
                NOTES.replace("/data/attributes/more", "/data/attributes/memo"),
                ErrorCode::SchemaInvalid,
                "resources.notes.fields.note",
            ),
            (
                "nested fields",
                NOTES.replace("/data/attributes/more", "/data/attributes/memo/more"),
                ErrorCode::SchemaInvalid,
                "resources.notes.fields.note",
            ),
        ];
        for (name, text, code, field) in cases {
            let refusal = extended(&text).unwrap_err();
            assert_eq!(
                (refusal.field.as_str(), refusal.code),
                (field, code),
                "{name}"
            );
        }
    }

    #[test]
    fn templates_put_the_key_anywhere_and_refuse_what_is_not_a_route() {
        for good in [
            "/a/{id}",
            "/a/{id}/",
            "/a/{id}.json",
            "/a/{id}/export",
            "/a/x:{id}:y",
            "/a/{id}?format=full&page=2",
            "/a?id={id}",
        ] {
            assert!(valid_template(good, 1, 1), "{good}");
        }
        for bad in [
            "a/{id}",
            "/a/{id}/{id}",
            "/a/../{id}",
            "/a//{id}",
            "/a/{id}?",
            "/a/{id}#frag",
            "/a/{ id}",
            "/a/{id}?x={y}",
            "/a/{id} x",
            "/",
        ] {
            assert!(!valid_template(bad, 1, 1), "{bad}");
        }
        assert!(valid_template("/a/list", 0, 1));
        assert!(!valid_template("/a/list", 1, 1));
        assert_eq!(expand("/a/{id}.json", "k-1"), "/a/k-1.json");
    }

    #[test]
    fn keys_come_from_a_pointer_a_bare_string_or_the_location_header() {
        let item = "/api/projects/{id}/notes/";
        let doc = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        assert_eq!(
            extract_key(
                "/data/slug",
                item,
                Some(&doc(r#"{"data":{"slug":"my-note","id":9}}"#)),
                None
            ),
            Some("my-note".into())
        );
        assert_eq!(
            extract_key("/data/n", item, Some(&doc(r#"{"data":{"n":42}}"#)), None),
            Some("42".into())
        );
        assert_eq!(
            extract_key("/data/n", item, Some(&doc(r#"{"data":{"n":-1}}"#)), None),
            None
        );
        assert_eq!(
            extract_key("/data/n", item, Some(&doc(r#"{"data":{"n":null}}"#)), None),
            None
        );
        assert_eq!(
            extract_key("", item, Some(&doc(r#""abc123""#)), None),
            Some("abc123".into())
        );
        assert_eq!(extract_key("", item, Some(&doc(r#"{"a":1}"#)), None), None);
        let head = "HTTP/1.1 201 Created\r\nlocation: /api/projects/slug-7/notes/\r\n";
        assert_eq!(
            extract_key(KEY_LOCATION, item, None, Some(head)),
            Some("slug-7".into())
        );
        let absolute =
            "HTTP/1.1 201 Created\nLocation: http://127.0.0.1:1/api/projects/s9/notes/?x=1\n";
        assert_eq!(
            extract_key(KEY_LOCATION, item, None, Some(absolute)),
            Some("s9".into())
        );
        // A Location that is not the item route names no key.
        let other = "HTTP/1.1 201\nLocation: /elsewhere/s9\n";
        assert_eq!(extract_key(KEY_LOCATION, item, None, Some(other)), None);
        assert_eq!(extract_key(KEY_LOCATION, item, None, None), None);
        assert_eq!(
            extract_subject("/data/login", &doc(r#"{"data":{"login":"alice"}}"#)),
            Some("alice".into())
        );
        assert_eq!(extract_subject("/id", &doc(r#"{"id":7}"#)), None);
    }

    #[test]
    fn bodies_encode_nested_json_and_forms() {
        let pairs = [
            ("/data/attributes/memo".to_owned(), "scg-aa".to_owned()),
            ("kind".to_owned(), "note".to_owned()),
        ];
        assert_eq!(
            encode_body(Body::Json, &pairs).unwrap(),
            r#"{"data":{"attributes":{"memo":"scg-aa"}},"kind":"note"}"#
        );
        let form = [
            ("memo".to_owned(), "scg-a b&c".to_owned()),
            ("kind".to_owned(), "note".to_owned()),
        ];
        assert_eq!(
            encode_body(Body::Form, &form).unwrap(),
            "kind=note&memo=scg-a%20b%26c"
        );
        // Two values for one location are no body.
        let clash = [
            ("a".to_owned(), "1".to_owned()),
            ("/a".to_owned(), "2".to_owned()),
        ];
        assert_eq!(encode_body(Body::Json, &clash), None);
    }

    // -- List pointers and canary prefixes (bn-pf8x) -------------------------

    #[test]
    fn set_pointer_agrees_with_the_shared_pointer_cases() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../fixtures/packages/pointer_cases.json"
        ))
        .unwrap();
        let cases = cases["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for case in cases {
            let mut root = serde_json::json!({});
            let mut outcome = Ok(());
            for pair in case["set"].as_array().unwrap() {
                let (pointer, value) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
                outcome = outcome.and(set_pointer(&mut root, pointer, value.into()));
            }
            let name = case["name"].as_str().unwrap();
            if case["expect"].is_null() {
                assert!(outcome.is_err(), "{name}: refused");
            } else {
                assert_eq!(outcome, Ok(()), "{name}");
                assert_eq!(root, case["expect"], "{name}");
            }
        }
    }

    #[test]
    fn a_list_pointer_builds_a_list_whatever_order_the_pairs_come_in() {
        let pairs: Vec<(String, String)> = [
            ("/items/10/name", "k"),
            ("/items/2/name", "c"),
            ("/items/0/name", "a"),
            ("/items/1/name", "b"),
            ("/items/3/name", "d"),
            ("/items/4/name", "e"),
            ("/items/5/name", "f"),
            ("/items/6/name", "g"),
            ("/items/7/name", "h"),
            ("/items/8/name", "i"),
            ("/items/9/name", "j"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .into();
        let body: serde_json::Value =
            serde_json::from_str(&encode_body(Body::Json, &pairs).unwrap()).unwrap();
        let names: Vec<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"]
        );
        let gap = [("/items/1/name".to_owned(), "x".to_owned())];
        assert_eq!(encode_body(Body::Json, &gap), None);
    }

    #[test]
    fn a_registry_create_body_with_a_list_pointer_loads_and_a_gap_is_refused() {
        let listed = NOTES.replace(
            "fields = { note = \"/data/attributes/memo\", detail = \"/data/attributes/more\" }",
            "fields = { note = \"/items/0/name\", detail = \"/items/1/name\" }",
        );
        assert!(extended(&listed).is_ok(), "{:?}", extended(&listed).err());
        let gapped = NOTES.replace(
            "fields = { note = \"/data/attributes/memo\", detail = \"/data/attributes/more\" }",
            "fields = { note = \"/items/0/name\", detail = \"/items/2/name\" }",
        );
        let refusal = extended(&gapped).unwrap_err();
        assert_eq!(refusal.code, ErrorCode::SchemaInvalid);
        assert_eq!(refusal.field, "resources.notes.fields.detail");
        assert!(
            refusal.problem.contains("past its end"),
            "{}",
            refusal.problem
        );
    }

    #[test]
    fn a_canary_prefix_may_be_url_shaped_up_to_64_characters() {
        let with = |prefix: &str| {
            extended(&NOTES.replace(
                "canary_prefix = \"scg-\"",
                &format!("canary_prefix = \"{prefix}\""),
            ))
        };
        assert!(with("https://c.example/").is_ok());
        assert!(with(&"a".repeat(64)).is_ok());
        for bad in [&"a".repeat(65)[..], "a b", "a?b", "a\\b", ""] {
            let refusal = with(bad).unwrap_err();
            assert_eq!(refusal.field, "resources.notes.canary_prefix", "{bad:?}");
        }
    }

    // -- A key the plant sent (bn-di4p) ---------------------------------------

    /// VAmPI's `POST /books/v1`: the response names no key, and the book is
    /// read by the title the client sent.
    const TITLED: &str = r#"
fields = { secret = "secret" }
read = { method = "GET", path = "/books/v1/{id}" }
create = { method = "POST", path = "/books/v1", key = "sent:book_title", extra = { book_title = "scg-{nonce}" } }
delete = { method = "DELETE", path = "/books/v1/{id}" }
"#;

    #[test]
    fn a_sent_key_is_the_title_the_plant_sent_with_its_own_nonce() {
        let registry = extended(TITLED).unwrap();
        let shape = registry.shape("notes").unwrap();
        assert!(shape.uses_nonce());
        let reply = serde_json::json!({"status": "success", "message": "Book has been added."});
        let planted = shape.with_nonce("0123abcd");
        assert_eq!(
            extract_key_of(&planted, Some(&reply), None).as_deref(),
            Some("scg-0123abcd")
        );
        // The key needs no response at all, and another plant's nonce gives
        // another key.
        assert_eq!(
            extract_key_of(&shape.with_nonce("ffff"), None, None).as_deref(),
            Some("scg-ffff")
        );
        // The unplanted shape still holds the placeholder: no key.
        assert_eq!(extract_key_of(&shape, Some(&reply), None), None);
        // A key pattern captures part of the sent value.
        let patterned = extended(&TITLED.replace(
            "key = \"sent:book_title\"",
            "key = \"sent:book_title\", key_pattern = \"scg-{key}\"",
        ))
        .unwrap();
        assert_eq!(
            extract_key_of(
                &patterned.shape("notes").unwrap().with_nonce("ab12"),
                None,
                None
            )
            .as_deref(),
            Some("ab12")
        );
    }

    #[test]
    fn a_sent_key_without_a_fresh_nonce_is_refused_at_load() {
        for (entry, problem) in [
            (
                TITLED.replace("scg-{nonce}", "scg-fixed"),
                "without {nonce}",
            ),
            (
                TITLED.replace("sent:book_title", "sent:title"),
                "has no member NAME",
            ),
        ] {
            let refusal = extended(&entry).unwrap_err();
            assert_eq!(refusal.field, "resources.notes.create.key", "{entry}");
            assert!(refusal.problem.contains(problem), "{}", refusal.problem);
        }
    }

    // -- Per-plant nonce (bn-ce96) -------------------------------------------

    const CHECKOUT: &str = r#"
fields = { note = "note", detail = "detail" }
read = { method = "GET", path = "/app/api/orders/{id}" }
create = { method = "POST", path = "/app/api/carts/{setup.cart}/checkout" }
delete = { method = "DELETE", path = "/app/api/orders/{id}" }

[[setup]]
method = "POST"
path = "/app/api/carts"
bind = { cart = "/id" }

[[setup]]
method = "POST"
path = "/app/api/carts/{setup.cart}/items"
extra = { sku = "fixture-sku" }
"#;

    /// M3.7: setup steps before a create, with a value the first binds and
    /// the second step and the create put in.
    #[test]
    fn setup_steps_bind_values_for_later_steps_and_the_create() {
        let registry = extended(CHECKOUT).unwrap();
        assert!(registry.intact());
        let shape = registry.shape("notes").unwrap();
        assert!(!shape.is_classic());
        assert_eq!(shape.setup.len(), 2);
        assert_eq!(shape.setup[0].method, Method::Post);
        assert_eq!(shape.setup[0].bind, [("cart".to_owned(), "/id".to_owned())]);
        let values: BTreeMap<String, String> = [("cart".to_owned(), "c-1".to_owned())].into();
        let second = shape.setup[1].with_values(&values).unwrap();
        assert_eq!(second.path, "/app/api/carts/c-1/items");
        assert_eq!(second.extra, [("sku".to_owned(), "fixture-sku".to_owned())]);
        let create = shape.with_setup(&values).unwrap();
        assert_eq!(create.collection, "/app/api/carts/c-1/checkout");
        assert!(shape.with_setup(&BTreeMap::new()).is_none());
        assert_eq!(
            shape.setup[0].bound(&serde_json::json!({"id": "c-1"})),
            Some(values.clone())
        );
        assert_eq!(
            shape.setup[0].bound(&serde_json::json!({"id": 7})).unwrap()["cart"],
            "7"
        );
        for unusable in [
            serde_json::json!({}),
            serde_json::json!({"id": "../x"}),
            serde_json::json!({"id": "a/b"}),
            serde_json::json!({"id": true}),
        ] {
            assert_eq!(shape.setup[0].bound(&unusable), None, "{unusable}");
        }
        assert_eq!(
            blank_setup("/app/api/carts/{setup.cart}/checkout"),
            "/app/api/carts/setup-cart/checkout"
        );
        // Setup is part of the digest; an entry with none keeps its digest.
        let other = extended(&CHECKOUT.replace("fixture-sku", "other-sku")).unwrap();
        assert_ne!(other.digest, registry.digest);
        let plain = extended(NOTES).unwrap();
        assert!(
            !serde_json::to_string(&plain.extended["notes"])
                .unwrap()
                .contains("setup")
        );
    }

    #[test]
    fn setup_refusals_name_their_field() {
        let cases: [(&str, String, ErrorCode, &str); 9] = [
            (
                "unbound in the create",
                CHECKOUT.replace("{setup.cart}/checkout", "{setup.basket}/checkout"),
                ErrorCode::SchemaInvalid,
                "resources.notes.create.path",
            ),
            (
                "bound only later",
                CHECKOUT.replace(
                    "path = \"/app/api/carts\"\nbind = { cart = \"/id\" }",
                    "path = \"/app/api/carts/{setup.cart}\"\nbind = { cart = \"/id\" }",
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[0].path",
            ),
            (
                "malformed reference",
                CHECKOUT.replace("{setup.cart}/items", "{setup.Cart}/items"),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[1].path",
            ),
            (
                "delete method",
                CHECKOUT.replacen(
                    "method = \"POST\"\npath = \"/app/api/carts\"",
                    "method = \"DELETE\"\npath = \"/app/api/carts\"",
                    1,
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[0].method",
            ),
            (
                "get with a body",
                CHECKOUT.replace(
                    "method = \"POST\"\npath = \"/app/api/carts/{setup.cart}/items\"",
                    "method = \"GET\"\npath = \"/app/api/carts/{setup.cart}/items\"",
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[1].extra",
            ),
            (
                "bad pointer",
                CHECKOUT.replace("cart = \"/id\"", "cart = \"id\""),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[0].bind.cart",
            ),
            (
                "bound twice",
                CHECKOUT.replace(
                    "extra = { sku = \"fixture-sku\" }",
                    "extra = { sku = \"fixture-sku\" }\nbind = { cart = \"/id\" }",
                ),
                ErrorCode::SlotConflict,
                "resources.notes.setup.[1].bind.cart",
            ),
            (
                "an id placeholder",
                CHECKOUT.replace("{setup.cart}/items", "{id}/items"),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup.[1].path",
            ),
            (
                "too many steps",
                format!(
                    "{CHECKOUT}{}",
                    "\n[[setup]]\nmethod = \"GET\"\npath = \"/app/api/me\"\n".repeat(3)
                ),
                ErrorCode::SchemaInvalid,
                "resources.notes.setup",
            ),
        ];
        for (name, text, code, field) in cases {
            let refusal = extended(&text).expect_err(name);
            assert_eq!(
                (refusal.field.as_str(), refusal.code),
                (field, code),
                "{name}"
            );
        }
    }

    const UPSERT: &str = r#"
fields = { note = "/memo" }
read = { method = "GET", path = "/api/items/{id}" }
create = { method = "POST", path = "/api/items", key = "/items/n-{nonce}/item/id", extra = { name = "n-{nonce}", kind = "{nonce}-{nonce}" } }
delete = { method = "DELETE", path = "/api/items/{id}" }
"#;

    #[test]
    fn a_create_nonce_is_put_in_the_body_path_and_key_as_one_value() {
        let registry = extended(UPSERT).unwrap();
        assert!(registry.intact());
        let shape = registry.shape("notes").unwrap();
        assert!(shape.uses_nonce());
        let planted = shape.with_nonce("0123abcd");
        assert!(!planted.uses_nonce());
        assert_eq!(planted.key, "/items/n-0123abcd/item/id");
        assert_eq!(
            planted.extra,
            [
                ("kind".to_owned(), "0123abcd-0123abcd".to_owned()),
                ("name".to_owned(), "n-0123abcd".to_owned())
            ]
        );
        // The key is read under the plant's own nonce, and not another's.
        let reply = doc(r#"{"items":{"n-0123abcd":{"item":{"id":"o-1"}}}}"#);
        assert_eq!(
            extract_key_of(&planted, Some(&reply), None),
            Some("o-1".to_owned())
        );
        assert_eq!(
            extract_key_of(&shape.with_nonce("ffff"), Some(&reply), None),
            None
        );
        // In the create path: the entry is extended for the path alone, and
        // the key may name the nonce the path sends.
        let pathed = extended(
            &UPSERT
                .replace("path = \"/api/items\"", "path = \"/api/items/{nonce}\"")
                .replace(
                    ", extra = { name = \"n-{nonce}\", kind = \"{nonce}-{nonce}\" }",
                    "",
                ),
        )
        .unwrap();
        let shape = pathed.shape("notes").unwrap();
        assert!(pathed.extended.contains_key("notes"));
        assert_eq!(shape.with_nonce("ab12").collection, "/api/items/ab12");
        assert_eq!(shape.with_nonce("ab12").key, "/items/n-ab12/item/id");
        // The nonce is part of the pinned entry.
        assert_ne!(
            registry.digest,
            extended(&UPSERT.replace("name = \"n-{nonce}\"", "name = \"n-fixed\""))
                .unwrap()
                .digest
        );
        // An entry that names no nonce uses none.
        assert!(
            !extended(NOTES)
                .unwrap()
                .shape("notes")
                .unwrap()
                .uses_nonce()
        );
    }

    #[test]
    fn a_misused_or_unknown_placeholder_is_refused_at_load_naming_its_field() {
        let cases: [(&str, String, &str, &str); 7] = [
            (
                "key nonce the plant never sends",
                UPSERT.replace(
                    "extra = { name = \"n-{nonce}\", kind = \"{nonce}-{nonce}\" }",
                    "extra = { name = \"n-fixed\" }",
                ),
                "resources.notes.create.key",
                "neither create.path nor a create.extra value sends it",
            ),
            (
                "unknown placeholder in a body value",
                UPSERT.replace("name = \"n-{nonce}\"", "name = \"n-{uuid}\""),
                "resources.notes.create.extra.name",
                "unknown placeholder",
            ),
            (
                "unknown placeholder in the create path",
                UPSERT.replace("path = \"/api/items\"", "path = \"/api/items/{name}\""),
                "resources.notes.create.path",
                "unknown placeholder",
            ),
            (
                "the key placeholder in the create path",
                UPSERT.replace("path = \"/api/items\"", "path = \"/api/items/{id}\""),
                "resources.notes.create.path",
                "unknown placeholder",
            ),
            (
                "unknown placeholder in the key",
                UPSERT.replace("/items/n-{nonce}/item/id", "/items/{name}/item/id"),
                "resources.notes.create.key",
                "unknown placeholder",
            ),
            (
                "a nonce that breaks the pointer grammar",
                UPSERT.replace("/items/n-{nonce}/item/id", "items/n-{nonce}"),
                "resources.notes.create.key",
                "must be a JSON pointer",
            ),
            (
                "a nonce in a write, which is never put in",
                UPSERT.replace(
                    "delete = {",
                    "write = { method = \"PATCH\", path = \"/api/items/{id}\", fields = { note = \"/memo\" }, extra = { name = \"n-{nonce}\" } }\ndelete = {",
                ),
                "resources.notes.write.extra.name",
                "only by a create",
            ),
        ];
        for (name, text, field, problem) in cases {
            let refusal = extended(&text).unwrap_err();
            assert_eq!(
                (refusal.code, refusal.field.as_str()),
                (ErrorCode::SchemaInvalid, field),
                "{name}"
            );
            assert!(
                refusal.problem.contains(problem),
                "{name}: {}",
                refusal.problem
            );
        }
        // Braces that do not name a placeholder stay a constant.
        assert!(extended(&UPSERT.replace("kind = \"{nonce}-{nonce}\"", "kind = \"{}\"")).is_ok());
    }

    // -- Round 2 (bn-1oe2) ---------------------------------------------------

    fn doc(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    const ROUND_TWO: &str = r#"
fields = { note = "/body/text" }
read   = { method = "GET", path = "/api/{id%}/doc" }
create = { method = "POST", path = "/api/docs", key = "/name", key_pattern = "docs/{key}", key_slashes = true, extra = { kind = "doc" } }
delete = { method = "DELETE", path = "/api/{id%}/doc" }
write  = { method = "PUT", path = "/api/c/attacker/{id}", owner_path = "/api/c/owner/{id}", fields = { note = "/text" } }

[alt_writes.audit]
method = "PATCH"
path = "/api/audit/{id}"
fields = { note = "/text" }
"#;

    fn registry_of(entries: &[(&str, &str)]) -> Result<OperatorRegistry, EntryRefusal> {
        OperatorRegistry::from_decls(
            None,
            entries
                .iter()
                .map(|(name, text)| ((*name).to_owned(), decl(text)))
                .collect(),
        )
    }

    #[test]
    fn identity_paths_use_the_item_template_grammar() {
        let with = |path: &str| {
            OperatorRegistry::from_decls(
                Some(IdentityDecl {
                    path: path.to_owned(),
                    subject: None,
                    fields: BTreeMap::new(),
                }),
                BTreeMap::new(),
            )
        };
        for ok in [
            "/api/me/",
            "/api/v1:me",
            "/me?expand=roles",
            "/a/b.json?x=1&y=2",
        ] {
            assert!(with(ok).is_ok(), "{ok}");
        }
        for bad in [
            "me",
            "/api/../me",
            "/api//me",
            "/api/{id}/me",
            "/me?",
            "/a b",
        ] {
            let refused = with(bad).unwrap_err();
            assert_eq!(refused.field, "identity.path", "{bad}");
        }
        // A classic path and its digest are unchanged by the wider grammar.
        assert!(with("/app/api/me").is_ok());
    }

    #[test]
    fn keys_may_hold_slashes_only_by_segment_and_never_climb() {
        for key in ["a", "a-b_C9", "p/uid", "a/b/c"] {
            assert!(valid_key(key, true), "{key}");
        }
        assert!(valid_key("plain", false));
        for key in [
            "", "/", "a/", "/a", "a//b", "a/./b", "..", "a/../b", "a%2Fb", "a b", "a.b",
        ] {
            assert!(!valid_key(key, true), "{key}");
        }
        assert!(!valid_key("p/uid", false));
        assert!(!valid_key(&"a".repeat(257), true));
    }

    #[test]
    fn a_key_is_captured_by_pointer_pattern_and_location() {
        let registry = registry_of(&[("docs", ROUND_TWO)]).unwrap();
        let shape = registry.shape("docs").unwrap();
        assert!(shape.key_slashes);
        let key = |body: &str| extract_key_of(&shape, Some(&doc(body)), None);
        assert_eq!(
            key(r#"{"name":"docs/p1/uid-9"}"#).as_deref(),
            Some("p1/uid-9")
        );
        // A value outside the pattern names no key.
        assert_eq!(key(r#"{"name":"other/p1"}"#), None);
        assert_eq!(key(r#"{"name":"docs/"}"#), None);
        assert_eq!(
            key_from_pattern("{key}/meta", "a/b/meta").as_deref(),
            Some("a/b")
        );
        // Location, with and without an encoded placeholder.
        assert_eq!(
            key_from_location("/api/p%2Fu/doc", "/api/{id%}/doc", true).as_deref(),
            Some("p/u")
        );
        assert_eq!(
            key_from_location("/api/p/u/doc", "/api/{id}/doc", true).as_deref(),
            Some("p/u")
        );
        assert_eq!(
            key_from_location("/api/p/u/doc", "/api/{id}/doc", false),
            None
        );
    }

    #[test]
    fn a_placeholder_puts_the_key_in_raw_or_percent_encoded_as_the_template_says() {
        assert_eq!(expand("/a/{id}/doc", "p/u"), "/a/p/u/doc");
        assert_eq!(expand("/a/{id%}/doc", "p/u"), "/a/p%2Fu/doc");
        assert_eq!(expand("/a/{id}?k={id%}", "x/y"), "/a/x/y?k=x%2Fy");
        assert!(valid_template("/a/{id%}", 1, 1));
        assert!(!valid_template("/a/{id%}/{id}", 1, 1));
        assert!(!valid_template("/a/{id%", 0, 1));
    }

    #[test]
    fn round_two_fields_are_in_the_digest_and_name_their_field_when_refused() {
        let base = registry_of(&[("docs", ROUND_TWO)]).unwrap();
        assert!(base.intact());
        for changed in [
            ROUND_TWO.replace(
                "owner_path = \"/api/c/owner/{id}\"",
                "owner_path = \"/api/c/o2/{id}\"",
            ),
            ROUND_TWO.replace("docs/{key}", "doc/{key}"),
            ROUND_TWO.replace("key_slashes = true, ", ""),
            ROUND_TWO.replace("/api/audit/{id}", "/api/audit2/{id}"),
        ] {
            let other = registry_of(&[("docs", &changed)]).unwrap();
            assert_ne!(other.digest, base.digest, "{changed}");
        }
        let refusals = [
            (
                ROUND_TWO.replace("docs/{key}", "docs"),
                "resources.docs.create.key_pattern",
            ),
            (
                ROUND_TWO.replace("/api/c/owner/{id}", "/api/c/owner"),
                "resources.docs.write.owner_path",
            ),
            (
                ROUND_TWO.replace("method = \"PATCH\"", "method = \"GET\""),
                "resources.docs.alt_writes.audit.method",
            ),
        ];
        for (text, field) in refusals {
            assert_eq!(registry_of(&[("docs", &text)]).unwrap_err().field, field);
        }
        // An entry with none of the additions keeps its pre-round-2 digest:
        // the new fields are skipped when absent.
        let json = serde_json::to_string(&Extended::default()).unwrap();
        assert_eq!(json, r#"{"body":"json"}"#);
    }

    #[test]
    fn a_collection_is_shared_only_by_operator_entries_whose_creates_differ() {
        let widget = ROUND_TWO
            .replace("kind = \"doc\"", "kind = \"widget\"")
            .replace("/api/{id%}/doc", "/api/w/{id}");
        assert!(registry_of(&[("docs", ROUND_TWO), ("widgets", &widget)]).is_ok());
        // The same create is the same request: a conflict.
        let same = ROUND_TWO.replace("/api/{id%}/doc", "/api/w/{id}");
        let refused = registry_of(&[("docs", ROUND_TWO), ("widgets", &same)]).unwrap_err();
        assert_eq!(refused.code, ErrorCode::SlotConflict);
        assert_eq!(refused.field, "resources.widgets.create.path");
        // Classic entries never share a collection.
        let classic = |item: &str| {
            format!(
                "fields = {{ note = \"memo\" }}\nread = {{ method = \"GET\", path = \"/c/{item}/{{id}}\" }}\ncreate = {{ method = \"POST\", path = \"/c/{item}\" }}\ndelete = {{ method = \"DELETE\", path = \"/c/{item}/{{id}}\" }}\n"
            )
        };
        assert!(registry_of(&[("a", &classic("a")), ("b", &classic("b"))]).is_ok());
        let clash = classic("a");
        let refused = registry_of(&[("a", &clash), ("b", &clash)]).unwrap_err();
        assert_eq!(refused.code, ErrorCode::SlotConflict);
        // A classic entry and an extended one on one collection conflict.
        let extended_on_a = ROUND_TWO.replace("/api/docs", "/c/a");
        let refused = registry_of(&[("a", &clash), ("b", &extended_on_a)]).unwrap_err();
        assert_eq!(refused.code, ErrorCode::SlotConflict);
        // One resource's writes must differ.
        let twin = ROUND_TWO.replace(
            "method = \"PATCH\"\npath = \"/api/audit/{id}\"",
            "method = \"PUT\"\npath = \"/api/c/attacker/{id}\"\nowner_path = \"/api/c/owner/{id}\"",
        );
        let refused = registry_of(&[("docs", &twin)]).unwrap_err();
        assert_eq!(refused.code, ErrorCode::SlotConflict);
        assert_eq!(refused.field, "resources.docs.alt_writes.audit.path");
    }

    #[test]
    fn the_owner_writes_to_its_own_route_and_a_treatment_to_the_other() {
        let shape = registry_of(&[("docs", ROUND_TWO)])
            .unwrap()
            .shape("docs")
            .unwrap();
        let write = shape.write.as_ref().unwrap();
        assert_eq!(write.route(true), "/api/c/owner/{id}");
        assert_eq!(write.route(false), "/api/c/attacker/{id}");
        let (alt, audit) = &shape.alt_writes[0];
        assert_eq!(alt, "audit");
        assert_eq!(audit.route(true), "/api/audit/{id}");
        assert_eq!(audit.route(false), "/api/audit/{id}");
    }

    // -- Delete key (bn-2pvh) ------------------------------------------------

    /// A target that reads an item by server ID and deletes it only by name.
    const BY_NAME: &str = r#"
fields = { note = "/memo" }
read = { method = "GET", path = "/items/{id}/content" }
create = { method = "POST", path = "/api/items", key = "/items/upload-{nonce}.txt/item/id", extra = { name = "upload-{nonce}.txt" } }
delete = { method = "DELETE", path = "/api/items/root:/{id}:", key = "/items/upload-{nonce}.txt/item/name" }
"#;

    #[test]
    fn a_delete_key_is_a_second_create_response_selector_for_the_delete_route() {
        let registry = extended(BY_NAME).unwrap();
        assert!(registry.intact());
        let shape = registry.shape("notes").unwrap();
        let rule = shape.delete_key.as_ref().unwrap();
        assert_eq!(rule.key, "/items/upload-{nonce}.txt/item/name");
        assert!(shape.uses_nonce());
        // Every route but the delete keeps the object key.
        assert_eq!(shape.item, "/items/{id}/content");
        assert_eq!(shape.delete, "/api/items/root:/{id}:");
        let planted = shape.with_nonce("ab12");
        assert_eq!(
            planted.delete_key.as_ref().unwrap().key,
            "/items/upload-ab12.txt/item/name"
        );
        let reply =
            doc(r#"{"items":{"upload-ab12.txt":{"item":{"id":"o-7","name":"upload-ab12.txt"}}}}"#);
        assert_eq!(
            extract_key_of(&planted, Some(&reply), None),
            Some("o-7".to_owned())
        );
        assert_eq!(
            extract_delete_key_of(&planted, Some(&reply), None),
            Ok(Some("upload-ab12.txt".to_owned()))
        );
        assert_eq!(
            expand(&planted.delete, "upload-ab12.txt"),
            "/api/items/root:/upload-ab12.txt:"
        );
        // Declared but not named, or not a usable route value: refused, never
        // replaced by the object key.
        assert_eq!(
            extract_delete_key_of(&shape.with_nonce("ffff"), Some(&reply), None),
            Err(DeleteKeyMissing)
        );
        let climbing = doc(r#"{"items":{"upload-ab12.txt":{"item":{"id":"o-7","name":".."}}}}"#);
        assert_eq!(
            extract_delete_key_of(&planted, Some(&climbing), None),
            Err(DeleteKeyMissing)
        );
        // No delete key: the delete takes the object key, as before.
        let plain = extended(UPSERT).unwrap().shape("notes").unwrap();
        assert!(plain.delete_key.is_none());
        assert_eq!(extract_delete_key_of(&plain, Some(&reply), None), Ok(None));
        // A key pattern captures the delete key as it captures the object key.
        let patterned = extended(&BY_NAME.replace(
            "key = \"/items/upload-{nonce}.txt/item/name\"",
            "key = \"/items/upload-{nonce}.txt/item/path\", key_pattern = \"/drive/root:/{key}\"",
        ))
        .unwrap()
        .shape("notes")
        .unwrap()
        .with_nonce("ab12");
        let reply = doc(
            r#"{"items":{"upload-ab12.txt":{"item":{"id":"o-7","path":"/drive/root:/upload-ab12.txt"}}}}"#,
        );
        assert_eq!(
            extract_delete_key_of(&patterned, Some(&reply), None),
            Ok(Some("upload-ab12.txt".to_owned()))
        );
    }

    #[test]
    fn a_delete_key_is_part_of_the_pinned_entry_and_absent_one_changes_no_digest() {
        let keyed = extended(BY_NAME).unwrap();
        let plain =
            extended(&BY_NAME.replace(", key = \"/items/upload-{nonce}.txt/item/name\" }", " }"))
                .unwrap();
        assert_ne!(keyed.digest, plain.digest);
        assert_ne!(
            keyed.digest,
            extended(&BY_NAME.replace("/item/name\" }", "/item/path\" }"))
                .unwrap()
                .digest
        );
        // An entry with no delete key serializes, and so pins, as before.
        assert!(
            !serde_json::to_string(&plain.extended["notes"])
                .unwrap()
                .contains("delete_key")
        );
    }

    #[test]
    fn a_delete_key_is_refused_at_load_naming_its_field() {
        let cases: [(String, &str); 6] = [
            (
                BY_NAME.replace(
                    "key = \"/items/upload-{nonce}.txt/item/name\"",
                    "key = \"item/name\"",
                ),
                "resources.notes.delete.key",
            ),
            (
                BY_NAME.replace("/item/name\" }", "/item//name\" }"),
                "resources.notes.delete.key",
            ),
            (
                BY_NAME.replace("/item/name\" }", "/item/{id}\" }"),
                "resources.notes.delete.key",
            ),
            (
                UPSERT
                    .replace(
                        "\"DELETE\", path = \"/api/items/{id}\" }",
                        "\"DELETE\", path = \"/api/items/{id}\", key = \"/x-{nonce}\" }",
                    )
                    .replace(
                        ", extra = { name = \"n-{nonce}\", kind = \"{nonce}-{nonce}\" }",
                        "",
                    )
                    .replace("key = \"/items/n-{nonce}/item/id\"", "key = \"/item/id\""),
                "resources.notes.delete.key",
            ),
            (
                BY_NAME.replace(
                    "/item/name\" }",
                    "/item/name\", key_pattern = \"no-slot\" }",
                ),
                "resources.notes.delete.key_pattern",
            ),
            (
                UPSERT.replace(
                    "\"DELETE\", path = \"/api/items/{id}\" }",
                    "\"DELETE\", path = \"/api/items/{id}\", key_pattern = \"x-{key}\" }",
                ),
                "resources.notes.delete.key_pattern",
            ),
        ];
        for (text, field) in cases {
            let refused = extended(&text).unwrap_err();
            assert_eq!(refused.code, ErrorCode::SchemaInvalid, "{text}");
            assert_eq!(refused.field, field, "{text}");
        }
        // A delete still sends no body.
        let refused =
            extended(&BY_NAME.replace("/item/name\" }", "/item/name\", body = \"json\" }"))
                .unwrap_err();
        assert_eq!(refused.field, "resources.notes.delete.body");
        // A resource always has a create: one that declares a delete key and
        // no create is refused before any route is read.
        let no_create = BY_NAME
            .lines()
            .filter(|line| !line.starts_with("create"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(toml::from_str::<ResourceDecl>(&no_create).is_err());
    }

    // -- Actor values (bn-3msb) -----------------------------------------------

    const ACTOR: &str = r#"
fields = { note = "note" }
read = { method = "GET", path = "/api/users/{actor.login}/notes/{id}" }
create = { method = "POST", path = "/api/notes" }
delete = { method = "DELETE", path = "/api/notes/{id}" }

[alt_reads.mine]
method = "GET"
path = "/api/u-{actor.subject}/notes/{id}"
"#;

    fn with_identity(
        text: &str,
        fields: &[(&str, &str)],
    ) -> Result<OperatorRegistry, EntryRefusal> {
        OperatorRegistry::from_decls(
            Some(IdentityDecl {
                path: "/api/me".to_owned(),
                subject: Some("/data/id".to_owned()),
                fields: fields
                    .iter()
                    .map(|(name, pointer)| ((*name).to_owned(), (*pointer).to_owned()))
                    .collect(),
            }),
            [("notes".to_owned(), decl(text))].into(),
        )
    }

    #[test]
    fn a_read_route_names_a_declared_actor_value_and_the_digest_covers_it() {
        let registry = with_identity(ACTOR, &[("login", "/data/login")]).unwrap();
        let shape = registry.shape("notes").unwrap();
        assert_eq!(shape.item, "/api/users/{actor.login}/notes/{id}");
        assert_eq!(shape.actor_fields["login"], "/data/login");
        let other = with_identity(ACTOR, &[("login", "/data/name")]).unwrap();
        assert_ne!(registry.digest, other.digest);
        // A registry that declares no field keeps the digest it always had.
        let plain = extended(NOTES).unwrap();
        let mut stored = plain.clone();
        stored.identity_fields.clear();
        assert_eq!(plain.digest, stored.compute_digest());
        assert!(registry.intact());
    }

    /// A registry that declares no identity fields keeps the exact digest
    /// it had before bn-3msb: this hex is the SHA-256 of the digest text the
    /// previous build wrote for it (computed independently of this code).
    #[test]
    fn a_registry_without_identity_fields_keeps_its_stored_digest() {
        let registry = OperatorRegistry::from_decls(
            Some(IdentityDecl {
                path: "/api/me".to_owned(),
                subject: Some("/data/id".to_owned()),
                fields: BTreeMap::new(),
            }),
            [(
                "gadgets".to_owned(),
                decl(
                    r#"
fields = { note = "memo" }
read = { method = "GET", path = "/api/gadgets/{id}" }
create = { method = "POST", path = "/api/gadgets" }
delete = { method = "DELETE", path = "/api/gadgets/{id}" }
"#,
                ),
            )]
            .into(),
        )
        .unwrap();
        assert_eq!(
            registry.digest.as_str().trim_start_matches("sha256:"),
            "14aaef5e1691296aa8985e0504be24d447d2adc20261a3fb3189e44129c23b82"
        );
        // A stored binding from before has no identity_fields member and
        // still reads back intact.
        let stored = serde_json::to_value(&registry).unwrap();
        assert!(stored.get("identity_fields").is_none());
        let read: OperatorRegistry = serde_json::from_value(stored).unwrap();
        assert!(read.intact());
    }

    #[test]
    fn an_actor_value_the_identity_probe_does_not_declare_is_refused_at_load() {
        let refused = with_identity(ACTOR, &[]).unwrap_err();
        assert_eq!(refused.code, ErrorCode::SchemaInvalid);
        assert_eq!(refused.field, "resources.notes.read.path");
        assert!(
            refused.problem.contains("does not declare"),
            "{}",
            refused.problem
        );
        let alt = ACTOR.replace("{actor.subject}", "{actor.email}");
        let refused = with_identity(&alt, &[("login", "/data/login")]).unwrap_err();
        assert_eq!(refused.field, "resources.notes.alt_reads.mine.path");
        // Without any identity table only {actor.subject} is declared.
        let refused = extended(ACTOR).unwrap_err();
        assert_eq!(refused.field, "resources.notes.read.path");
        let subject_only = ACTOR.replace("{actor.login}", "{actor.subject}");
        assert!(extended(&subject_only).is_ok());
        for (bad, field) in [
            ("{actor.Login}", "resources.notes.read.path"),
            ("{actor.login", "resources.notes.read.path"),
        ] {
            let text = ACTOR.replace("{actor.login}", bad);
            let refused = with_identity(&text, &[("login", "/data/login")]).unwrap_err();
            assert_eq!(refused.field, field, "{bad}");
        }
        for (name, pointer, field) in [
            ("subject", "/data/x", "identity.fields.*"),
            ("Login", "/data/x", "identity.fields.*"),
            ("login", "data", "identity.fields.login"),
        ] {
            let refused = with_identity(ACTOR, &[(name, pointer)]).unwrap_err();
            assert_eq!(refused.field, field, "{name}");
        }
    }

    #[test]
    fn only_a_read_route_names_an_actor_value() {
        let fields = [("login", "/data/login")];
        for (from, to, field) in [
            (
                r#"delete = { method = "DELETE", path = "/api/notes/{id}" }"#,
                r#"delete = { method = "DELETE", path = "/api/users/{actor.login}/notes/{id}" }"#,
                "resources.notes.delete.path",
            ),
            (
                r#"create = { method = "POST", path = "/api/notes" }"#,
                r#"create = { method = "POST", path = "/api/users/{actor.login}/notes" }"#,
                "resources.notes.create.path",
            ),
            (
                r#"create = { method = "POST", path = "/api/notes" }"#,
                r#"create = { method = "POST", path = "/api/notes", key = "location" }"#,
                "resources.notes.create.key",
            ),
            (
                r#"create = { method = "POST", path = "/api/notes" }"#,
                r#"create = { method = "POST", path = "/api/notes" }
write = { method = "PUT", path = "/api/users/{actor.login}/notes/{id}", fields = { note = "note" } }"#,
                "resources.notes.write.path",
            ),
        ] {
            let text = ACTOR.replace(from, to);
            let refused = with_identity(&text, &fields).unwrap_err();
            assert_eq!(refused.code, ErrorCode::SchemaInvalid, "{field}");
            assert_eq!(refused.field, field);
        }
    }

    #[test]
    fn an_actor_value_is_put_in_percent_encoded_and_never_changes_the_route_shape() {
        let document: serde_json::Value =
            serde_json::from_str(r#"{"data":{"id":7,"uid":"u-7","num":42,"login":"a/b?c"}}"#)
                .unwrap();
        let fields = [
            ("login".to_owned(), "/data/login".to_owned()),
            ("num".to_owned(), "/data/num".to_owned()),
        ]
        .into();
        // `{actor.subject}` takes the types the identity check takes: a
        // numeric subject names no subject there, and no actor value here.
        let values = actor_values("/data/id", &fields, &document);
        assert_eq!(extract_subject("/data/id", &document), None);
        assert!(!values.contains_key("subject"));
        assert_eq!(values["num"], "42");
        let values = actor_values("/data/uid", &fields, &document);
        assert_eq!(
            values.get("subject").cloned(),
            extract_subject("/data/uid", &document)
        );
        assert_eq!(
            put_actor("/u/{actor.login}/n/{id}", &values).unwrap(),
            "/u/a%2Fb%3Fc/n/{id}"
        );
        assert_eq!(put_actor("/u/{actor.email}/{id}", &values), None);
        for bad in ["", ".", ".."] {
            let values = [("login".to_owned(), bad.to_owned())].into();
            assert_eq!(put_actor("/u/{actor.login}/{id}", &values), None, "{bad:?}");
        }
        assert_eq!(blank_actors("/u/{actor.login}/{id}", "{}"), "/u/{}/{id}");
    }

    // -- Fetch routes (docs/adr/out-of-band-observer.md) --------------------

    fn fetch_decl(text: &str) -> FetchDecl {
        toml::from_str(text).expect("a fetch declaration")
    }

    const WEBHOOK: &str = r#"
method = "POST"
path = "/api/webhooks/test"
url_field = "target"
benign = "https://scourge-baseline.invalid/"
extra = { kind = "ping" }
"#;

    fn with_fetch(text: &str) -> Result<OperatorRegistry, EntryRefusal> {
        let base = OperatorRegistry::build(None, [("gadgets".to_owned(), gadgets())].into())
            .expect("base registry");
        base.with_fetches([("webhook-test".to_owned(), fetch_decl(text))].into())
    }

    #[test]
    fn a_fetch_route_is_pinned_and_absent_from_the_digest_of_a_registry_without_one() {
        let base = OperatorRegistry::build(None, [("gadgets".to_owned(), gadgets())].into())
            .expect("base registry");
        let unchanged = base
            .clone()
            .with_fetches(BTreeMap::new())
            .expect("no fetches");
        assert_eq!(unchanged.digest, base.digest);
        assert!(
            !serde_json::to_string(&unchanged)
                .unwrap()
                .contains("fetches")
        );

        let registry = with_fetch(WEBHOOK).expect("fetch");
        assert_ne!(registry.digest, base.digest);
        assert!(registry.intact());
        let fetch = &registry.fetches["webhook-test"];
        assert_eq!(fetch.body, FetchCarrier::Json);
        assert_eq!(fetch.url_field, "target");
        let stored: OperatorRegistry =
            serde_json::from_str(&serde_json::to_string(&registry).unwrap()).unwrap();
        assert!(stored.intact());
        let mut tampered = stored.clone();
        tampered.fetches.get_mut("webhook-test").unwrap().benign = "https://other.invalid/".into();
        assert!(!tampered.intact());

        let query = with_fetch(
            "method = \"GET\"\npath = \"/api/preview\"\nbody = \"query\"\nurl_field = \"url\"\nbenign = \"http://scourge-baseline.invalid/x\"\n",
        )
        .expect("query fetch");
        assert_eq!(query.fetches["webhook-test"].body, FetchCarrier::Query);
    }

    #[test]
    fn a_fetch_route_is_refused_naming_the_field_that_is_wrong() {
        let cases = [
            (
                "method = \"POST\"",
                "method = \"GET\"",
                "fetches.webhook-test.method",
            ),
            (
                "path = \"/api/webhooks/test\"",
                "path = \"/api/webhooks/{id}\"",
                "fetches.webhook-test.path",
            ),
            (
                "path = \"/api/webhooks/test\"",
                "path = \"/u/{actor.login}\"",
                "fetches.webhook-test.path",
            ),
            (
                "url_field = \"target\"",
                "url_field = \"bad field\"",
                "fetches.webhook-test.url_field",
            ),
            (
                "url_field = \"target\"",
                "url_field = \"kind\"",
                "fetches.webhook-test.extra.kind",
            ),
            (
                "benign = \"https://scourge-baseline.invalid/\"",
                "benign = \"file:///etc/passwd\"",
                "fetches.webhook-test.benign",
            ),
            (
                "benign = \"https://scourge-baseline.invalid/\"",
                "benign = \"https://two words.invalid/\"",
                "fetches.webhook-test.benign",
            ),
            (
                "method = \"POST\"",
                "method = \"POST\"\nbody = \"xml\"",
                "fetches.webhook-test.body",
            ),
        ];
        for (from, to, field) in cases {
            let text = WEBHOOK.replace(from, to);
            assert_ne!(text, WEBHOOK, "{to}");
            let refusal = with_fetch(&text).unwrap_err();
            assert_eq!(refusal.field, field, "{to}");
            assert_eq!(refusal.code, ErrorCode::SchemaInvalid, "{to}");
        }
        let base = OperatorRegistry::build(None, BTreeMap::new()).expect("empty");
        let refusal = base
            .with_fetches([("Bad".to_owned(), fetch_decl(WEBHOOK))].into())
            .unwrap_err();
        assert_eq!(refusal.field, "fetches.*");
    }

    // -- Pages (docs/adr/browser-observer.md) -------------------------------

    #[derive(Deserialize)]
    struct Pages {
        pages: BTreeMap<String, PageDecl>,
    }

    const BOARD: &str = r##"
[pages.board]
path = "/app/board/{id}"
actions = [{ click = "#show-post" }, { wait_ms = 500 }]
"##;

    fn with_pages(text: &str) -> Result<OperatorRegistry, EntryRefusal> {
        let base = OperatorRegistry::build(None, [("gadgets".to_owned(), gadgets())].into())
            .expect("base registry");
        let decls: Pages = toml::from_str(text).expect("a page declaration");
        base.with_pages(decls.pages)
    }

    #[test]
    fn a_page_is_pinned_and_absent_from_the_digest_of_a_registry_without_one() {
        let base = OperatorRegistry::build(None, [("gadgets".to_owned(), gadgets())].into())
            .expect("base registry");
        let unchanged = base.clone().with_pages(BTreeMap::new()).expect("no pages");
        assert_eq!(unchanged.digest, base.digest);
        assert!(!serde_json::to_string(&unchanged).unwrap().contains("pages"));

        let registry = with_pages(BOARD).expect("page");
        assert_ne!(registry.digest, base.digest);
        assert!(registry.intact());
        let page = &registry.pages["board"];
        assert_eq!(page.path, "/app/board/{id}");
        assert_eq!(
            page.actions,
            [
                PageAction::Click("#show-post".into()),
                PageAction::WaitMs(500)
            ]
        );
        let stored: OperatorRegistry =
            serde_json::from_str(&serde_json::to_string(&registry).unwrap()).unwrap();
        assert!(stored.intact());
        assert_eq!(stored.pages, registry.pages);
        let mut tampered = stored.clone();
        tampered.pages.get_mut("board").unwrap().actions.pop();
        assert!(!tampered.intact());

        let fixed = with_pages("[pages.home]\npath = \"/app/home\"\n").expect("fixed page");
        assert!(fixed.pages["home"].actions.is_empty());
    }

    #[test]
    fn a_page_is_refused_naming_the_field_that_is_wrong() {
        let long = format!("{{ click = \"#{}\" }}", "a".repeat(256));
        let nine = ["{ wait_ms = 1 }"; 9].join(", ");
        let cases = [
            (
                "/app/board/{id}",
                "/app/board/{id}/{id}",
                "pages.board.path",
            ),
            ("/app/board/{id}", "app/board", "pages.board.path"),
            ("/app/board/{id}", "/u/{actor.login}", "pages.board.path"),
            (
                "{ wait_ms = 500 }",
                "{ wait_ms = 5001 }",
                "pages.board.actions.[1]",
            ),
            (
                "{ wait_ms = 500 }",
                "{ wait_ms = 0 }",
                "pages.board.actions.[1]",
            ),
            (
                "{ click = \"#show-post\" }",
                "{ click = \" \" }",
                "pages.board.actions.[0]",
            ),
            (
                "{ click = \"#show-post\" }",
                "{ click = \"#a\\n\" }",
                "pages.board.actions.[0]",
            ),
            (
                "{ click = \"#show-post\" }",
                long.as_str(),
                "pages.board.actions.[0]",
            ),
            (
                "{ click = \"#show-post\" }",
                "{ click = \"#a\", wait_ms = 1 }",
                "pages.board.actions.[0]",
            ),
            (
                "{ click = \"#show-post\" }",
                "{}",
                "pages.board.actions.[0]",
            ),
            (
                "[{ click = \"#show-post\" }, { wait_ms = 500 }]",
                &format!("[{nine}]"),
                "pages.board.actions",
            ),
        ];
        for (from, to, field) in cases {
            let text = BOARD.replace(from, to);
            assert_ne!(text, BOARD, "{to}");
            let refusal = with_pages(&text).unwrap_err();
            assert_eq!(refusal.field, field, "{to}");
            assert_eq!(refusal.code, ErrorCode::SchemaInvalid, "{to}");
        }
        let refusal = with_pages(&BOARD.replace("pages.board", "pages.Board")).unwrap_err();
        assert_eq!(refusal.field, "pages.*");
        let many: String = (0..9)
            .map(|index| format!("[pages.p{index}]\npath = \"/p\"\n"))
            .collect();
        assert_eq!(with_pages(&many).unwrap_err().field, "pages");
    }
}
