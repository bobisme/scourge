//! The surface map (notes/plan.later.md §1.1): Teapot's site map, parameter
//! inventory, authorization matrix and Teapot leads, laid over the
//! engagement's resource classes through the registry's documented routes.
//!
//! This module is pure: it takes what Teapot's passive reads returned and
//! the declaration, and says which captured routes reach which resource
//! class, which parameters carry object identifiers, and which principals
//! Teapot saw on each. Whatever does not map is listed with a reason.
//!
//! It also yields the [`Exploration`]s that let [`crate::coverage`] mark a
//! cell `explored`. Only the authorization matrix names an owner: a cell
//! whose comparison reference is a declared principal `O`, sent as another
//! principal `X` (or `anon`) on an item route whose key position is a
//! Teapot placeholder, explores `O`'s cell for `X`. Site-map sessions name
//! no owner, so they only say who was seen. A visited route never makes a
//! cell tested.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    coverage::{Declared, Exploration, Operation},
    engagement_draft::{normalize, route_matches},
    operations::{RegistryRoute, RouteRole, registered_resources, resource_routes},
    teapot::{
        native_session,
        passive::{
            ObservedMatrix, ObservedMatrixCell, ObservedMatrixRow, ObservedNode, ObservedParameter,
            ObservedTeapotLead,
        },
    },
};

/// The versioned schema of the `map` response extension.
pub const SCHEMA: &str = "scourge.surface-map.v1";

/// Stated with every map.
pub const DISCLOSURE: &str = "The surface map shows what Teapot captured and the registry documents. It is not a completeness claim, and a visited route tests nothing.";

/// Teapot's session name for no credentials (the matrix's `anon` column).
const ANONYMOUS_SESSION: &str = "anon";
/// Matrix states that record an answer to the candidate session's request,
/// compared against the reference session's.
const COMPARED_STATES: [&str; 4] = ["same", "different", "denied", "own-data"];
/// The reference column: the session was sent the request, as the owner.
const REFERENCE_STATE: &str = "reference";

/// Limits of every read of Teapot.
const SESSION_SET_LIMIT: &str = "Teapot's site map keeps at most 16 session names per route, the smallest in byte order, and cuts each name at 128 bytes: a principal past the 16th, or one whose session name is longer, may be missing from principals_seen.";
const LEAD_PAGES_LIMIT: &str = "Teapot lead pages are read in rank order: a rank that moves between pages can skip or repeat a Teapot lead.";
const NO_SESSION_LIMIT: &str =
    "Teapot's site map shows traffic with no session: attribution unknown, so it is not no login.";
const SHARED_LIMIT: &str = "A principal declares no verifier_session, so its session is shared with the verifier: its traffic is not counted as exploration or as seen.";

/// What Teapot's passive reads returned.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    pub nodes: Vec<ObservedNode>,
    pub parameters: Vec<ObservedParameter>,
    pub matrix: ObservedMatrix,
    pub leads: Vec<ObservedTeapotLead>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SurfaceMap {
    pub schema: &'static str,
    pub disclosure: &'static str,
    /// `read` when Teapot answered, `unknown` when it was not read.
    pub surface: &'static str,
    pub resources: Vec<ResourceClass>,
    pub unmapped_routes: Vec<UnmappedRoute>,
    pub unmapped_sessions: Vec<UnmappedSession>,
    pub identifier_parameters: Vec<IdentifierParameter>,
    /// What this read could not see.
    pub limits: Vec<String>,
    #[serde(skip)]
    pub explorations: Vec<Exploration>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResourceClass {
    pub resource: String,
    pub properties: Vec<String>,
    pub operations: Vec<Operation>,
    /// Whether the registry documents the resource's routes.
    pub registered: bool,
    /// Every route the registry documents, and whether Teapot's site map or
    /// authorization matrix shows it (`null` when Teapot was not read).
    pub documented_routes: Vec<DocumentedRoute>,
    /// Captured routes that reach the resource.
    pub routes: Vec<MappedRoute>,
    /// Declared principals Teapot saw on any of its routes.
    pub principals_seen: Vec<String>,
    pub no_login_seen: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DocumentedRoute {
    pub role: RouteRole,
    pub method: &'static str,
    pub path: String,
    pub captured: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MappedRoute {
    pub method: String,
    pub host: Option<String>,
    /// The path template as Teapot recorded it.
    pub path: String,
    pub roles: Vec<RouteRole>,
    /// The parameter that carries the object identifier: the Teapot path
    /// placeholder where the registry's `{id}` falls, or the registry's
    /// query key.
    pub identifier: Option<IdentifierParameter>,
    /// Where Teapot showed the route: `site_map`, `authz_matrix`,
    /// `teapot_lead`.
    pub sources: Vec<&'static str>,
    pub principals_seen: Vec<String>,
    pub no_login_seen: bool,
    /// The matrix's latest comparison state for each column.
    pub authz: Vec<AuthzState>,
    /// The ids of Teapot leads on the route.
    pub teapot_leads: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct AuthzState {
    pub session: String,
    /// The declared principal of the session; `null` for no login or a
    /// session no principal declares.
    pub principal: Option<String>,
    pub state: String,
    /// The reference session the cell was compared against, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct IdentifierParameter {
    /// `path`, `query`, `json` or `form`.
    pub location: String,
    pub name: String,
    /// `registry`: where the registry's `{id}` falls. `name`: the name reads
    /// as an identifier; nothing confirms it.
    pub basis: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Teapot's example endpoint for an inventory row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UnmappedRoute {
    /// `site_map`, `authz_matrix` or `teapot_lead`.
    pub source: &'static str,
    pub method: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub reason: &'static str,
    /// Every registered resource the route reaches that no property
    /// declares.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teapot_lead: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UnmappedSession {
    pub session: String,
    /// `verifier_session`: the verifier's own traffic, which counts only
    /// through its published runs. `shared_with_verifier`: a principal's
    /// session that it also verifies with. `undeclared`: no principal
    /// names it.
    pub reason: &'static str,
}

/// Who a Teapot session is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Actor {
    Principal(String),
    NoLogin,
    Verifier,
    Shared,
    Undeclared,
}

impl Actor {
    fn unmapped(&self) -> Option<&'static str> {
        match self {
            Self::Verifier => Some("verifier_session"),
            Self::Shared => Some("shared_with_verifier"),
            Self::Undeclared => Some("undeclared"),
            Self::Principal(_) | Self::NoLogin => None,
        }
    }
}

struct Sessions {
    exploring: BTreeMap<String, String>,
    shared: BTreeSet<String>,
    verifier: BTreeSet<String>,
}

impl Sessions {
    fn of(declared: &Declared<'_>) -> Self {
        let mut exploring = BTreeMap::new();
        let mut shared = BTreeSet::new();
        let mut verifier: BTreeSet<String> =
            [crate::operations::ANONYMOUS_SESSION.to_owned()].into();
        for (label, principal) in declared.principals {
            let Some(session) = native_session(principal.session.as_str()) else {
                continue;
            };
            let session = session.as_str().to_owned();
            let verify = principal
                .verifier_session
                .as_ref()
                .and_then(|reference| native_session(reference.as_str()))
                .map(|native| native.as_str().to_owned());
            match verify {
                Some(verify) if verify != session => {
                    verifier.insert(verify);
                    exploring.insert(session, label.as_str().to_owned());
                }
                _ => {
                    shared.insert(session);
                }
            }
        }
        Self {
            exploring,
            shared,
            verifier,
        }
    }

    fn actor(&self, session: &str) -> Actor {
        if let Some(label) = self.exploring.get(session) {
            Actor::Principal(label.clone())
        } else if self.shared.contains(session) {
            Actor::Shared
        } else if session == ANONYMOUS_SESSION {
            Actor::NoLogin
        } else if self.verifier.contains(session) {
            Actor::Verifier
        } else {
            Actor::Undeclared
        }
    }
}

/// Where a captured route carries the registry's object key.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Key {
    /// The Teapot placeholder (`{uuid}`) at the key's path position.
    Path(String),
    /// The query parameter the registry keys the route by.
    Query(String),
}

/// One declared resource a route reaches.
struct Reached {
    resource: String,
    roles: Vec<RouteRole>,
    key: Option<Key>,
}

/// The resources a route reaches, by registry route matching.
enum Reach {
    Declared(Vec<Reached>),
    Undeclared(Vec<String>),
    None,
    Unparsed,
}

struct Routes {
    /// Declared resource, its documented routes.
    declared: BTreeMap<String, Vec<RegistryRoute>>,
    /// Registered resources no property declares.
    other: BTreeMap<String, Vec<RegistryRoute>>,
}

impl Routes {
    fn reach(&self, method: &str, path: &str) -> Reach {
        let Some(normalized) = normalize(path) else {
            return Reach::Unparsed;
        };
        let matching = |routes: &[RegistryRoute]| -> Vec<RegistryRoute> {
            routes
                .iter()
                .filter(|route| {
                    route.method.eq_ignore_ascii_case(method)
                        && route_matches(&route.path, &normalized, route.slashes)
                })
                .cloned()
                .collect()
        };
        let mut found = Vec::new();
        for (resource, routes) in &self.declared {
            let matched = matching(routes);
            if matched.is_empty() {
                continue;
            }
            let mut roles: Vec<RouteRole> = matched.iter().map(|route| route.role).collect();
            roles.sort();
            roles.dedup();
            let key = matched
                .iter()
                .find_map(|route| key_of(&route.path, path, route.slashes));
            found.push(Reached {
                resource: resource.clone(),
                roles,
                key,
            });
        }
        if !found.is_empty() {
            return Reach::Declared(found);
        }
        let undeclared: Vec<String> = self
            .other
            .iter()
            .filter(|(_, routes)| !matching(routes).is_empty())
            .map(|(resource, _)| resource.clone())
            .collect();
        if undeclared.is_empty() {
            Reach::None
        } else {
            Reach::Undeclared(undeclared)
        }
    }
}

/// Where `captured` carries the key of the registry `template`: the
/// captured segment at the template's `{id}` position when it is a Teapot
/// placeholder, or the template's query key. A literal there (`/orders/new`)
/// carries no key. Segments before the key align one for one even under
/// `key_slashes`.
fn key_of(template: &str, captured: &str, slashes: bool) -> Option<Key> {
    let is_key = |text: &str| {
        text.contains(crate::operator_registry::KEY)
            || text.contains(crate::operator_registry::KEY_ENCODED)
    };
    let (route, query) = template.split_once('?').unwrap_or((template, ""));
    let split = |path: &str| -> Vec<String> {
        let path = path.split('?').next().unwrap_or(path);
        let path = path.strip_prefix('/').unwrap_or(path);
        let path = path.strip_suffix('/').unwrap_or(path);
        path.split('/').map(str::to_owned).collect()
    };
    let template = split(route);
    let captured = split(captured);
    if let Some(index) = template.iter().position(|segment| is_key(segment)) {
        if !slashes && template.len() != captured.len() {
            return None;
        }
        let segment = captured.get(index)?;
        return (segment.contains('{') && segment.contains('}'))
            .then(|| Key::Path(segment.clone()));
    }
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (is_key(value) && !name.is_empty()).then(|| Key::Query(name.to_owned()))
    })
}

/// Whether a parameter's name reads as an object identifier.
fn identifier_like(name: &str) -> bool {
    let base = name
        .split('@')
        .next()
        .unwrap_or(name)
        .rsplit(['.', '/'])
        .next()
        .unwrap_or(name)
        .trim_matches(|c: char| matches!(c, '{' | '}' | '[' | ']' | '$'));
    let lower = base.to_ascii_lowercase();
    lower == "id"
        || lower.ends_with("_id")
        || lower.ends_with("-id")
        || base.ends_with("Id")
        || base.ends_with("ID")
        || lower.ends_with("uuid")
        || lower.ends_with("guid")
}

/// `METHOD scheme://host/template` as method, host and path.
fn split_example(example: &str) -> Option<(&str, &str, &str)> {
    let (method, url) = example.split_once(' ')?;
    let start = url.find("://")? + 3;
    let slash = url[start..].find('/').map_or(url.len(), |at| start + at);
    let path = if slash == url.len() {
        "/"
    } else {
        &url[slash..]
    };
    Some((method, &url[..slash], path))
}

#[derive(Default)]
struct Building {
    roles: BTreeSet<RouteRole>,
    key: Option<Key>,
    sources: BTreeSet<&'static str>,
    principals: BTreeSet<String>,
    no_login: bool,
    authz: BTreeSet<AuthzState>,
    teapot_leads: BTreeSet<u64>,
}

type RouteKey = (String, String, Option<String>, String);

struct Placed {
    resource: String,
    roles: Vec<RouteRole>,
    key: Option<Key>,
    route: RouteKey,
}

/// Place one route Teapot showed: on every declared resource whose
/// documented routes match it, or in `unmapped` with the reason.
fn place(
    routes: &Routes,
    building: &mut BTreeMap<RouteKey, Building>,
    unmapped: &mut BTreeSet<UnmappedRoute>,
    source: &'static str,
    (method, host, path): (Option<&str>, Option<&str>, Option<&str>),
    teapot_lead: Option<u64>,
) -> Vec<Placed> {
    let unplaced = |reason, resources| UnmappedRoute {
        source,
        method: method.map(str::to_owned),
        host: host.map(str::to_owned),
        path: path.map(str::to_owned),
        reason,
        resources,
        teapot_lead,
    };
    let (Some(method), Some(path)) = (method, path) else {
        unmapped.insert(unplaced("no_site_map_node", Vec::new()));
        return Vec::new();
    };
    match routes.reach(method, path) {
        Reach::Declared(found) => found
            .into_iter()
            .map(|reached| {
                let route = (
                    reached.resource.clone(),
                    method.to_owned(),
                    host.map(str::to_owned),
                    path.to_owned(),
                );
                let entry = building.entry(route.clone()).or_default();
                entry.sources.insert(source);
                entry.roles.extend(reached.roles.iter().copied());
                if entry.key.is_none() {
                    entry.key.clone_from(&reached.key);
                }
                if let Some(id) = teapot_lead {
                    entry.teapot_leads.insert(id);
                }
                Placed {
                    resource: reached.resource,
                    roles: reached.roles,
                    key: reached.key,
                    route,
                }
            })
            .collect(),
        Reach::Undeclared(resources) => {
            unmapped.insert(unplaced("resource_not_declared", resources));
            Vec::new()
        }
        Reach::None => {
            unmapped.insert(unplaced("no_registry_route", Vec::new()));
            Vec::new()
        }
        Reach::Unparsed => {
            unmapped.insert(unplaced("unparsed_path", Vec::new()));
            Vec::new()
        }
    }
}

/// Whether Teapot's parameter inventory shows the query parameter `name`
/// on the route: an inventory row with that name whose example endpoint is
/// the route.
fn query_shown(parameters: &[ObservedParameter], name: &str, route: &RouteKey) -> bool {
    parameters.iter().any(|parameter| {
        parameter.location == "query"
            && parameter.name == name
            && parameter
                .example
                .as_deref()
                .and_then(split_example)
                .is_some_and(|(method, host, path)| {
                    method == route.1 && Some(host) == route.2.as_deref() && path == route.3
                })
    })
}

/// The explorations of one matrix cell on the routes its row placed.
fn explore_cell(
    sessions: &Sessions,
    row: &ObservedMatrixRow,
    cell: &ObservedMatrixCell,
    placed: &[Placed],
    parameters: &[ObservedParameter],
    explorations: &mut BTreeSet<Exploration>,
    limits: &mut BTreeSet<String>,
) {
    if !COMPARED_STATES.contains(&cell.state.as_str()) {
        return;
    }
    let Some(reference) = cell.reference.as_deref().or(row.reference.as_deref()) else {
        return;
    };
    let Actor::Principal(owner) = sessions.actor(reference) else {
        return;
    };
    let actor = match sessions.actor(&cell.session) {
        Actor::Principal(label) if label != owner => Some(label),
        Actor::NoLogin => None,
        _ => return,
    };
    for placed in placed {
        let keyed = match &placed.key {
            Some(Key::Path(_)) => true,
            Some(Key::Query(name)) => {
                let shown = query_shown(parameters, name, &placed.route);
                if !shown {
                    limits.insert(format!(
                        "{} {} reaches {} through the query key {name}, which Teapot's parameter inventory does not show on that route: its comparisons explore nothing.",
                        placed.route.1, placed.route.3, placed.resource
                    ));
                }
                shown
            }
            None => false,
        };
        if !keyed {
            continue;
        }
        let operations = [
            (Operation::Read, [RouteRole::Read, RouteRole::AltRead]),
            (Operation::Write, [RouteRole::Write, RouteRole::AltWrite]),
        ];
        for (operation, roles) in operations {
            if placed.roles.iter().any(|role| roles.contains(role)) {
                explorations.insert(Exploration {
                    resource: placed.resource.clone(),
                    operation,
                    owner: owner.clone(),
                    actor: actor.clone(),
                    evidence: format!(
                        "Teapot authorization matrix: {} {} as {} against reference {reference} ({})",
                        placed.route.1, placed.route.3, cell.session, cell.state
                    ),
                });
            }
        }
    }
}

/// Lay Teapot's view over the declared resource classes. `observed` is
/// `None` when Teapot was not read: every resource is still listed with its
/// documented routes, and no route, parameter or principal is claimed.
pub fn map(declared: &Declared<'_>, observed: Option<&Observed>) -> SurfaceMap {
    let mut classes: BTreeMap<String, (BTreeSet<String>, BTreeSet<Operation>)> = BTreeMap::new();
    for (label, property) in declared.properties {
        let entry = classes
            .entry(property.resource.as_str().to_owned())
            .or_default();
        entry.0.insert(label.as_str().to_owned());
        entry.1.insert(Operation::Read);
        if property.write.is_some() {
            entry.1.insert(Operation::Write);
        }
    }
    let routes = Routes {
        declared: classes
            .keys()
            .filter_map(|resource| {
                resource_routes(declared.registry, resource)
                    .map(|routes| (resource.clone(), routes))
            })
            .collect(),
        other: registered_resources(declared.registry)
            .into_iter()
            .filter(|resource| !classes.contains_key(resource))
            .filter_map(|resource| {
                resource_routes(declared.registry, &resource).map(|routes| (resource, routes))
            })
            .collect(),
    };
    let sessions = Sessions::of(declared);
    let mut building: BTreeMap<RouteKey, Building> = BTreeMap::new();
    let mut unmapped = BTreeSet::new();
    let mut unmapped_sessions = BTreeSet::new();
    let mut explorations = BTreeSet::new();
    let mut identifiers = BTreeSet::new();
    let mut limits: BTreeSet<String> = BTreeSet::new();

    if let Some(observed) = observed {
        limits.insert(SESSION_SET_LIMIT.to_owned());
        limits.insert(LEAD_PAGES_LIMIT.to_owned());
        if !sessions.shared.is_empty() {
            limits.insert(SHARED_LIMIT.to_owned());
        }
        let mut seen_as =
            |building: &mut BTreeMap<RouteKey, Building>, placed: &[Placed], session: &str| {
                let actor = sessions.actor(session);
                if let Some(reason) = actor.unmapped() {
                    unmapped_sessions.insert((session.to_owned(), reason));
                }
                for placed in placed {
                    let entry = building.entry(placed.route.clone()).or_default();
                    match &actor {
                        Actor::Principal(label) => {
                            entry.principals.insert(label.clone());
                        }
                        Actor::NoLogin => entry.no_login = true,
                        _ => {}
                    }
                }
            };
        for node in &observed.nodes {
            let placed = place(
                &routes,
                &mut building,
                &mut unmapped,
                "site_map",
                (
                    Some(&node.node.method),
                    Some(&node.node.host),
                    Some(&node.node.path),
                ),
                None,
            );
            match &node.sessions {
                None => {
                    limits.insert(
                        "Teapot's site map did not say which sessions it saw on some routes."
                            .to_owned(),
                    );
                }
                Some(list) if list.is_empty() => {
                    limits.insert(NO_SESSION_LIMIT.to_owned());
                }
                Some(list) => {
                    for session in list {
                        seen_as(&mut building, &placed, session);
                    }
                }
            }
        }
        for row in &observed.matrix.rows {
            let placed = place(
                &routes,
                &mut building,
                &mut unmapped,
                "authz_matrix",
                (
                    row.method.as_deref(),
                    row.host.as_deref(),
                    row.path.as_deref(),
                ),
                None,
            );
            for cell in &row.cells {
                let actor = sessions.actor(&cell.session);
                for placed in &placed {
                    if let Some(entry) = building.get_mut(&placed.route) {
                        entry.authz.insert(AuthzState {
                            session: cell.session.clone(),
                            principal: match &actor {
                                Actor::Principal(label) => Some(label.clone()),
                                _ => None,
                            },
                            state: cell.state.clone(),
                            reference: cell.reference.clone().or_else(|| row.reference.clone()),
                        });
                    }
                }
                if COMPARED_STATES.contains(&cell.state.as_str()) || cell.state == REFERENCE_STATE {
                    seen_as(&mut building, &placed, &cell.session);
                }
                explore_cell(
                    &sessions,
                    row,
                    cell,
                    &placed,
                    &observed.parameters,
                    &mut explorations,
                    &mut limits,
                );
            }
        }
        for lead in &observed.leads {
            place(
                &routes,
                &mut building,
                &mut unmapped,
                "teapot_lead",
                (Some(&lead.method), Some(&lead.host), Some(&lead.path)),
                Some(lead.id),
            );
        }
        for parameter in &observed.parameters {
            let example = parameter.example.as_deref().and_then(split_example);
            let registry_resource = example.and_then(|(method, host, path)| {
                let name = parameter.name.split('@').next().unwrap_or(&parameter.name);
                building.iter().find_map(|((resource, m, h, p), entry)| {
                    let keyed = match (&entry.key, parameter.location.as_str()) {
                        (Some(Key::Path(placeholder)), "path") => placeholder == name,
                        (Some(Key::Query(query)), "query") => query == name,
                        _ => false,
                    };
                    (keyed && m == method && h.as_deref() == Some(host) && p == path)
                        .then(|| resource.clone())
                })
            });
            let basis = if registry_resource.is_some() {
                "registry"
            } else if identifier_like(&parameter.name) {
                "name"
            } else {
                continue;
            };
            identifiers.insert(IdentifierParameter {
                location: parameter.location.clone(),
                name: parameter.name.clone(),
                basis,
                resource: registry_resource,
                example: parameter.example.clone(),
            });
        }
        if observed.matrix.sessions_not_shown > 0 {
            limits.insert(format!(
                "Teapot's authorization matrix shows at most 8 session columns: {} sessions with results were not read.",
                observed.matrix.sessions_not_shown
            ));
        }
    } else {
        limits.insert(
            "Teapot was not read: the surface is unknown. Resources and their documented routes come from the declaration and the registry."
                .to_owned(),
        );
    }

    let resources = classes
        .into_iter()
        .map(|(resource, (properties, operations))| {
            let documented = routes.declared.get(&resource);
            let mapped: Vec<MappedRoute> = building
                .iter()
                .filter(|((name, ..), _)| *name == resource)
                .map(|((_, method, host, path), entry)| MappedRoute {
                    method: method.clone(),
                    host: host.clone(),
                    path: path.clone(),
                    roles: entry.roles.iter().copied().collect(),
                    identifier: entry.key.as_ref().map(|key| {
                        let (location, name) = match key {
                            Key::Path(name) => ("path", name),
                            Key::Query(name) => ("query", name),
                        };
                        IdentifierParameter {
                            location: location.to_owned(),
                            name: name.clone(),
                            basis: "registry",
                            resource: Some(resource.clone()),
                            example: None,
                        }
                    }),
                    sources: entry.sources.iter().copied().collect(),
                    principals_seen: entry.principals.iter().cloned().collect(),
                    no_login_seen: entry.no_login,
                    authz: entry.authz.iter().cloned().collect(),
                    teapot_leads: entry.teapot_leads.iter().copied().collect(),
                })
                .collect();
            let documented_routes = documented
                .into_iter()
                .flatten()
                .map(|route| DocumentedRoute {
                    role: route.role,
                    method: route.method,
                    path: route.path.clone(),
                    captured: observed.map(|_| {
                        mapped.iter().any(|mapped| {
                            (mapped.sources.contains(&"site_map")
                                || mapped.sources.contains(&"authz_matrix"))
                                && mapped.method.eq_ignore_ascii_case(route.method)
                                && normalize(&mapped.path).is_some_and(|normalized| {
                                    route_matches(&route.path, &normalized, route.slashes)
                                })
                        })
                    }),
                })
                .collect();
            let principals_seen: BTreeSet<String> = mapped
                .iter()
                .flat_map(|route| route.principals_seen.iter().cloned())
                .collect();
            ResourceClass {
                no_login_seen: mapped.iter().any(|route| route.no_login_seen),
                principals_seen: principals_seen.into_iter().collect(),
                resource,
                properties: properties.into_iter().collect(),
                operations: operations.into_iter().collect(),
                registered: documented.is_some(),
                documented_routes,
                routes: mapped,
            }
        })
        .collect();
    SurfaceMap {
        schema: SCHEMA,
        disclosure: DISCLOSURE,
        surface: if observed.is_some() {
            "read"
        } else {
            "unknown"
        },
        resources,
        unmapped_routes: unmapped.into_iter().collect(),
        unmapped_sessions: unmapped_sessions
            .into_iter()
            .map(|(session, reason)| UnmappedSession { session, reason })
            .collect(),
        identifier_parameters: identifiers.into_iter().collect(),
        limits: limits.into_iter().collect(),
        explorations: explorations.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests;
