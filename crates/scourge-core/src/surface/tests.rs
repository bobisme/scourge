//! The surface map from stand-in passive reads: mapping through the
//! registry's routes, unmapped routes and sessions with their reasons,
//! identifier parameters, and the explorations Teapot's matrix supports.

use std::collections::BTreeMap;

use super::*;
use crate::{
    engagement::EngagementDraft,
    operator_registry::{OperatorRegistry, ResourceDecl},
    teapot::passive::SiteMapNode,
};

const DECLARATION: &str =
    include_str!("../../../../fixtures/target/schema-examples/engagement.toml");
/// `memos` has an alternate read; `tickets` is keyed by a query parameter;
/// `gadgets` and `widgets` are registered, share a route, and no property
/// declares them. Carol declares no verifier session: hers is shared.
const EXTRA: &str = r#"
[principal.carol]
session = "session.carol"
groups = ["group.tenant-c"]
identity_probe = { operation = "operation.identity.probe", subject = "selector.identity.subject" }

[property.memos]
resource = "resource.memos"
read = "operation.memos.read"
plant = { operation = "operation.memos.create", id_from = "selector.memos.response.id", fields = ["selector.memos.note"] }
remove = "operation.memos.delete"
readers = "owner"
policy = "Memo owners may read their memos."

[property.tickets]
resource = "resource.tickets"
read = "operation.tickets.read"
plant = { operation = "operation.tickets.create", id_from = "selector.tickets.response.id", fields = ["selector.tickets.note"] }
remove = "operation.tickets.delete"
readers = "owner"
policy = "Ticket owners may read their tickets."
"#;
const HOST: &str = "http://127.0.0.1:9";

fn registry() -> OperatorRegistry {
    let decl = |text: &str| -> ResourceDecl { toml::from_str(text).unwrap() };
    // Two resources with one alternate read route between them.
    let simple = |name: &str| {
        decl(&format!(
            r#"
fields = {{ note = "note" }}
read = {{ method = "GET", path = "/{name}/{{id}}" }}
create = {{ method = "POST", path = "/{name}" }}
delete = {{ method = "DELETE", path = "/{name}/{{id}}" }}

[alt_reads.shared]
method = "GET"
path = "/things/{{id}}"
"#
        ))
    };
    OperatorRegistry::from_decls(
        None,
        [
            (
                "memos".to_owned(),
                decl(
                    r#"
fields = { note = "note" }
read = { method = "GET", path = "/memos/{id}" }
create = { method = "POST", path = "/memos" }
delete = { method = "DELETE", path = "/memos/{id}" }

[alt_reads.mirror]
method = "GET"
path = "/mirror/memos/{id}"
"#,
                ),
            ),
            (
                "tickets".to_owned(),
                decl(
                    r#"
fields = { note = "note" }
read = { method = "GET", path = "/tickets/view?id={id}" }
create = { method = "POST", path = "/tickets" }
delete = { method = "DELETE", path = "/tickets/{id}" }

[alt_reads.peek]
method = "GET"
path = "/tickets/peek?id={id}"
"#,
                ),
            ),
            ("gadgets".to_owned(), simple("gadgets")),
            ("widgets".to_owned(), simple("widgets")),
        ]
        .into(),
    )
    .unwrap()
}

struct Fixture {
    draft: EngagementDraft,
    registry: OperatorRegistry,
}

impl Fixture {
    fn new() -> Self {
        Self {
            draft: EngagementDraft::parse_toml(format!("{DECLARATION}{EXTRA}").as_bytes()).unwrap(),
            registry: registry(),
        }
    }

    fn declared(&self) -> Declared<'_> {
        Declared {
            properties: self.draft.properties(),
            principals: self.draft.principals(),
            operator_slots: BTreeMap::new(),
            registry: Some(&self.registry),
            audience: crate::verification::status::Audience::Internal,
        }
    }

    fn map(&self) -> SurfaceMap {
        map(&self.declared(), Some(&observed()))
    }
}

fn node(method: &str, path: &str, sessions: Option<&[&str]>) -> ObservedNode {
    ObservedNode {
        node: SiteMapNode {
            host: HOST.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
        },
        sessions: sessions.map(|list| list.iter().map(|name| (*name).to_owned()).collect()),
    }
}

/// `(session, state, the cell's own reference)`.
fn matrix_row(
    method: &str,
    path: &str,
    reference: Option<&str>,
    cells: &[(&str, &str, Option<&str>)],
) -> ObservedMatrixRow {
    ObservedMatrixRow {
        method: Some(method.to_owned()),
        host: Some(HOST.to_owned()),
        path: Some(path.to_owned()),
        reference: reference.map(str::to_owned),
        cells: cells
            .iter()
            .map(|(session, state, reference)| ObservedMatrixCell {
                session: (*session).to_owned(),
                state: (*state).to_owned(),
                reference: reference.map(str::to_owned),
            })
            .collect(),
    }
}

fn parameter(location: &str, name: &str, example: &str) -> ObservedParameter {
    ObservedParameter {
        location: location.to_owned(),
        name: name.to_owned(),
        nodes: 1,
        example: Some(example.replace("HOST", HOST)),
    }
}

fn lead(id: u64, method: &str, path: &str) -> ObservedTeapotLead {
    ObservedTeapotLead {
        id,
        rule: "lead.reflection".to_owned(),
        state: "open".to_owned(),
        tested: false,
        method: method.to_owned(),
        host: HOST.to_owned(),
        path: path.to_owned(),
        point: None,
    }
}

fn observed() -> Observed {
    Observed {
        nodes: vec![
            // Alice's own traffic, the verifier's, and carol's shared one.
            node(
                "GET",
                "/app/api/orders/{uuid}",
                Some(&["alice", "alice_verify", "carol"]),
            ),
            node("GET", "/app/api/order-lookup/{id}", Some(&["bob"])),
            // No session: attribution unknown, never no login.
            node("PATCH", "/app/api/orders/{uuid}", Some(&[])),
            node("POST", "/app/api/orders", Some(&["alice"])),
            // A literal where the key goes, seen with the explicit anon.
            node("GET", "/app/api/orders/new", Some(&["anon"])),
            node("GET", "/mirror/memos/{id}", Some(&["mallory"])),
            node("GET", "/things/{id}", Some(&["alice"])),
            node("GET", "/app/api/me", Some(&["alice"])),
            node("GET", "/app/api/invoices/{uuid}", None),
            node("GET", "/tickets/view", Some(&["bob"])),
        ],
        parameters: vec![
            parameter("path", "{uuid}@4", "GET HOST/app/api/orders/{uuid}"),
            parameter("query", "order_id", "GET HOST/app/api/search"),
            parameter("query", "q", "GET HOST/app/api/search"),
            parameter("json", "$.memoId", "POST HOST/memos"),
            parameter("query", "id", "GET HOST/tickets/view"),
        ],
        matrix: ObservedMatrix {
            rows: vec![
                matrix_row(
                    "GET",
                    "/app/api/invoices/{uuid}",
                    Some("alice"),
                    &[
                        // The reference column explores nothing.
                        ("alice", "reference", None),
                        ("bob", "denied", None),
                        ("anon", "same", None),
                        // Shared with the verifier, and undeclared.
                        ("carol", "different", None),
                        ("mallory", "same", None),
                        // Not a comparison answer.
                        ("bob", "blocked", Some("bob_other")),
                    ],
                ),
                // The cell's own reference names the owner; the row's is
                // unknown. A cell whose reference is unknown explores nothing.
                matrix_row(
                    "GET",
                    "/app/api/orders/{uuid}",
                    None,
                    &[("bob", "own-data", Some("alice")), ("alice", "same", None)],
                ),
                // A write, compared against bob; alice is the actor.
                matrix_row(
                    "PATCH",
                    "/app/api/orders/{uuid}",
                    Some("bob"),
                    &[("alice", "different", None), ("bob", "same", None)],
                ),
                // A literal at the key position is no item read.
                matrix_row(
                    "GET",
                    "/app/api/orders/new",
                    Some("alice"),
                    &[("bob", "same", None)],
                ),
                // A query key the inventory shows on the route explores.
                matrix_row(
                    "GET",
                    "/tickets/view",
                    Some("alice"),
                    &[("bob", "same", None)],
                ),
                // One it does not show on the route explores nothing.
                matrix_row(
                    "GET",
                    "/tickets/peek",
                    Some("alice"),
                    &[("bob", "same", None)],
                ),
                ObservedMatrixRow {
                    method: None,
                    host: None,
                    path: None,
                    reference: None,
                    cells: Vec::new(),
                },
            ],
            sessions_not_shown: 2,
        },
        leads: vec![
            lead(7, "GET", "/app/api/orders/{uuid}"),
            lead(8, "GET", "/search"),
            // A Teapot lead alone never makes a documented route captured.
            lead(9, "DELETE", "/app/api/invoices/{uuid}"),
        ],
    }
}

fn resource<'a>(map: &'a SurfaceMap, name: &str) -> &'a ResourceClass {
    map.resources
        .iter()
        .find(|resource| resource.resource == name)
        .unwrap_or_else(|| panic!("no resource {name}"))
}

fn route<'a>(resource: &'a ResourceClass, method: &str, path: &str) -> &'a MappedRoute {
    resource
        .routes
        .iter()
        .find(|route| route.method == method && route.path == path)
        .unwrap_or_else(|| panic!("no route {method} {path}"))
}

fn captured(resource: &ResourceClass, role: RouteRole) -> Option<bool> {
    resource
        .documented_routes
        .iter()
        .find(|route| route.role == role)
        .unwrap()
        .captured
}

#[test]
fn captured_routes_map_to_declared_resources_through_registry_routes() {
    let fixture = Fixture::new();
    let map = fixture.map();
    assert_eq!(map.schema, SCHEMA);
    assert_eq!(map.surface, "read");
    let orders = resource(&map, "resource.orders");
    assert!(orders.registered);
    assert_eq!(orders.properties, ["orders"]);
    assert_eq!(orders.operations, [Operation::Read, Operation::Write]);
    let read = route(orders, "GET", "/app/api/orders/{uuid}");
    assert_eq!(read.roles, [RouteRole::Read]);
    assert_eq!(read.sources, ["authz_matrix", "site_map", "teapot_lead"]);
    assert_eq!(read.teapot_leads, [7]);
    // Neither the verifier's session nor carol's shared one is a principal
    // seen; bob is, from the matrix's own-data answer.
    assert_eq!(read.principals_seen, ["alice", "bob"]);
    assert!(!read.no_login_seen);
    assert_eq!(
        route(orders, "GET", "/app/api/order-lookup/{id}").roles,
        [RouteRole::AltRead]
    );
    // An empty session list is not no login.
    let write = route(orders, "PATCH", "/app/api/orders/{uuid}");
    assert!(write.roles.contains(&RouteRole::Write));
    assert!(!write.no_login_seen);
    assert_eq!(write.principals_seen, ["alice", "bob"]);
    // The explicit anon session is.
    assert!(route(orders, "GET", "/app/api/orders/new").no_login_seen);
    assert_eq!(
        route(orders, "POST", "/app/api/orders").roles,
        [RouteRole::Create]
    );
    assert_eq!(captured(orders, RouteRole::Read), Some(true));
    assert_eq!(captured(orders, RouteRole::Delete), Some(false));
    // A route only the Teapot lead list shows is not captured; one only the
    // matrix shows is.
    let invoices = resource(&map, "resource.invoices");
    assert_eq!(captured(invoices, RouteRole::Read), Some(true));
    assert_eq!(captured(invoices, RouteRole::Delete), Some(false));
    assert_eq!(
        route(invoices, "DELETE", "/app/api/invoices/{uuid}").sources,
        ["teapot_lead"]
    );
    let tickets = resource(&map, "resource.tickets");
    assert_eq!(captured(tickets, RouteRole::AltRead), Some(true));
    assert_eq!(
        route(tickets, "GET", "/tickets/peek").sources,
        ["authz_matrix"]
    );
    // An operator alternate read maps; mallory is no principal.
    let memos = resource(&map, "resource.memos");
    let mirror = route(memos, "GET", "/mirror/memos/{id}");
    assert_eq!(mirror.roles, [RouteRole::AltRead]);
    assert!(mirror.principals_seen.is_empty());
    let read = route(invoices, "GET", "/app/api/invoices/{uuid}");
    assert_eq!(read.principals_seen, ["alice", "bob"]);
    assert!(read.no_login_seen);
    let states: Vec<_> = read
        .authz
        .iter()
        .map(|cell| {
            (
                cell.session.as_str(),
                cell.principal.as_deref(),
                cell.state.as_str(),
                cell.reference.as_deref(),
            )
        })
        .collect();
    assert!(states.contains(&("bob", Some("bob"), "denied", Some("alice"))));
    assert!(states.contains(&("anon", None, "same", Some("alice"))));
    assert!(states.contains(&("carol", None, "different", Some("alice"))));
}

#[test]
fn routes_and_sessions_that_do_not_map_are_listed_with_a_reason() {
    let fixture = Fixture::new();
    let map = fixture.map();
    let reasons: Vec<(&str, Option<&str>, &str, Vec<&str>)> = map
        .unmapped_routes
        .iter()
        .map(|route| {
            (
                route.source,
                route.path.as_deref(),
                route.reason,
                route.resources.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert!(reasons.contains(&("site_map", Some("/app/api/me"), "no_registry_route", vec![])));
    // Every undeclared resource the route reaches is named.
    assert!(reasons.contains(&(
        "site_map",
        Some("/things/{id}"),
        "resource_not_declared",
        vec!["resource.gadgets", "resource.widgets"]
    )));
    assert!(reasons.contains(&("authz_matrix", None, "no_site_map_node", vec![])));
    assert!(reasons.contains(&("teapot_lead", Some("/search"), "no_registry_route", vec![])));
    assert_eq!(
        map.unmapped_routes
            .iter()
            .find(|route| route.source == "teapot_lead")
            .unwrap()
            .teapot_lead,
        Some(8)
    );
    let sessions: Vec<(&str, &str)> = map
        .unmapped_sessions
        .iter()
        .map(|session| (session.session.as_str(), session.reason))
        .collect();
    assert_eq!(
        sessions,
        [
            ("alice_verify", "verifier_session"),
            ("carol", "shared_with_verifier"),
            ("mallory", "undeclared"),
        ]
    );
    for limit in [
        SESSION_SET_LIMIT,
        LEAD_PAGES_LIMIT,
        NO_SESSION_LIMIT,
        SHARED_LIMIT,
    ] {
        assert!(map.limits.iter().any(|seen| seen == limit), "{limit}");
    }
    assert!(map.limits.iter().any(|limit| limit.contains("2 sessions")));
    assert!(
        map.limits
            .iter()
            .any(|limit| limit.contains("/tickets/peek") && limit.contains("query key id"))
    );
}

#[test]
fn identifier_parameters_come_from_the_registry_or_read_as_identifiers() {
    let fixture = Fixture::new();
    let map = fixture.map();
    let orders = resource(&map, "resource.orders");
    let identifier = route(orders, "GET", "/app/api/orders/{uuid}")
        .identifier
        .as_ref()
        .unwrap();
    assert_eq!(
        (identifier.location.as_str(), identifier.name.as_str()),
        ("path", "{uuid}")
    );
    assert_eq!(identifier.basis, "registry");
    // A create route and a literal at the key position carry no key.
    assert!(
        route(orders, "POST", "/app/api/orders")
            .identifier
            .is_none()
    );
    assert!(
        route(orders, "GET", "/app/api/orders/new")
            .identifier
            .is_none()
    );
    // The registry's query key.
    let tickets = resource(&map, "resource.tickets");
    let key = route(tickets, "GET", "/tickets/view")
        .identifier
        .as_ref()
        .unwrap();
    assert_eq!((key.location.as_str(), key.name.as_str()), ("query", "id"));
    let listed: Vec<(&str, &str, &str, Option<&str>)> = map
        .identifier_parameters
        .iter()
        .map(|parameter| {
            (
                parameter.location.as_str(),
                parameter.name.as_str(),
                parameter.basis,
                parameter.resource.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("json", "$.memoId", "name", None),
            ("path", "{uuid}@4", "registry", Some("resource.orders")),
            ("query", "id", "registry", Some("resource.tickets")),
            ("query", "order_id", "name", None),
        ]
    );
}

#[test]
fn identifier_names_need_an_identifier_suffix() {
    for name in [
        "id",
        "$.id",
        "order_id",
        "order-id",
        "orderId",
        "orderID",
        "{id}@3",
        "uuid",
        "user_guid",
        "$.items[].itemId",
    ] {
        assert!(identifier_like(name), "{name}");
    }
    for name in [
        "valid", "paid", "grid", "idx", "Idle", "q", "identity", "android",
    ] {
        assert!(!identifier_like(name), "{name}");
    }
}

#[test]
fn a_key_is_a_teapot_placeholder_or_the_registrys_query_key() {
    let path = |name: &str| Some(Key::Path(name.to_owned()));
    assert_eq!(key_of("/o/{id}", "/o/{uuid}", false), path("{uuid}"));
    assert_eq!(key_of("/o/{id%}", "/o/{n}", false), path("{n}"));
    assert_eq!(
        key_of("/o/{id}.json", "/o/{n}.json", false),
        path("{n}.json")
    );
    assert_eq!(key_of("/o/{id}", "/o/new", false), None);
    assert_eq!(key_of("/o/{id}", "/o/{a}/b", false), None);
    // Under key_slashes the key may span segments: its first one counts.
    assert_eq!(key_of("/f/{id}", "/f/{a}/{b}", true), path("{a}"));
    assert_eq!(key_of("/f/{id}", "/f/readme", true), None);
    assert_eq!(
        key_of("/t/view?x=1&id={id}", "/t/view", false),
        Some(Key::Query("id".to_owned()))
    );
    assert_eq!(key_of("/t", "/t", false), None);
}

#[test]
fn exploration_names_the_owner_from_the_matrix_reference_and_never_the_site_map() {
    let fixture = Fixture::new();
    let map = fixture.map();
    let explored: Vec<(&str, Operation, &str, Option<&str>)> = map
        .explorations
        .iter()
        .map(|seen| {
            (
                seen.resource.as_str(),
                seen.operation,
                seen.owner.as_str(),
                seen.actor.as_deref(),
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(
        explored,
        [
            // denied and same against alice; alice's reference column, carol
            // (shared), mallory (undeclared) and a blocked cell explore
            // nothing.
            ("resource.invoices", Operation::Read, "alice", None),
            ("resource.invoices", Operation::Read, "alice", Some("bob")),
            // own-data, from the cell's own reference; alice's same with no
            // reference explores nothing.
            ("resource.orders", Operation::Read, "alice", Some("bob")),
            // different, on the write route compared against bob; bob's own
            // column is the owner and explores nothing.
            ("resource.orders", Operation::Write, "bob", Some("alice")),
            // The query key the inventory shows on the route.
            ("resource.tickets", Operation::Read, "alice", Some("bob")),
        ]
    );
    let evidence = &map
        .explorations
        .iter()
        .find(|seen| seen.resource == "resource.orders" && seen.operation == Operation::Write)
        .unwrap()
        .evidence;
    assert_eq!(
        evidence,
        "Teapot authorization matrix: PATCH /app/api/orders/{uuid} as alice against reference bob (different)"
    );
}

#[test]
fn without_teapot_the_surface_is_unknown_and_nothing_is_explored() {
    let fixture = Fixture::new();
    let map = map(&fixture.declared(), None);
    assert_eq!(map.surface, "unknown");
    assert!(map.explorations.is_empty());
    assert!(map.unmapped_routes.is_empty() && map.identifier_parameters.is_empty());
    let orders = resource(&map, "resource.orders");
    assert!(orders.routes.is_empty());
    assert!(!orders.documented_routes.is_empty());
    assert!(
        orders
            .documented_routes
            .iter()
            .all(|route| route.captured.is_none())
    );
    assert_eq!(map.limits.len(), 1);
}
