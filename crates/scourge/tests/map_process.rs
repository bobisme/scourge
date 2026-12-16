//! `scourge map` as a process, against a Teapot stand-in: what it reads,
//! that it sends nothing and changes nothing, how Teapot's view maps to the
//! declared resources, and that coverage marks a cell `explored` only from
//! Teapot's authorization matrix, for the owner its reference names. Without a readable Teapot the map
//! still answers, with a blocker and the surface unknown.

use std::{
    fs,
    io::ErrorKind,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

use scourge_core::{
    domain::{LeadEvent, LeadEventKind, LeadOrigin, LeadRevision},
    store::Store,
    wire::Timestamp,
    workspace::{self, Authority, TeapotProjectAuthority},
};
use serde_json::{Value, json};
use tempfile::TempDir;

const ENGAGEMENT: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const HOSTILE: &str = "HOSTILE_TEAPOT_TITLE_DO_NOT_COPY_8c2f";

fn matrix_page(rows: Vec<Value>, next: Option<&str>) -> Value {
    json!({
        "matrix": {
            "empty": false, "sessions": ["alice", "bob", "anon"], "abbreviations": [],
            "sessions_not_shown": 0, "filter": [], "surprising_only": false,
            "order": "", "shown": rows.len(), "surprising": 0, "more": next.is_some(),
            "next_cursor": next, "legend": [], "text": HOSTILE, "rows": rows,
        },
        "advice": [],
    })
}

fn leads_page(rows: Vec<Value>, more: bool) -> Value {
    json!({"leads": {"count": rows.len(), "more": more, "rows": rows}, "advice": []})
}

struct World {
    temporary: TempDir,
    workspace: PathBuf,
    state: PathBuf,
    log: PathBuf,
    sink: TcpListener,
}

impl World {
    fn new(bind_teapot: bool) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let workspace = root.join("workspace");
        let state = root.join("state");
        let project = root.join("teapot-project");
        let home = root.join("home");
        for path in [&workspace, &state, &project, &home] {
            fs::create_dir_all(path).unwrap();
        }
        let log = root.join("teapot.log");
        // Teapot's view names this listener as the target, so a map that
        // reached the target would reach it.
        let sink = TcpListener::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let host = format!("http://{}", sink.local_addr().unwrap());
        let node = |method: &str, path: &str, sessions: &[&str]| {
            json!({
                "kind": "node", "depth": 2, "tree": path, "host": host, "path": path,
                "method": method, "content_types": [], "origins": ["proxy"],
                "sessions": sessions, "statuses": {"200": 3}, "shape_key": "s1-x",
            })
        };
        let sitemap = json!({
            "sitemap": {
                "view": "all", "hosts": 1, "hidden_hosts": 0, "hidden_nodes": 0,
                "nodes": 5, "shown": 6, "more": 0, "folded": 0, "filter_cut": false,
                "map": "current", "backlog": 0,
                "rows": [
                    {"kind": "host", "depth": 0, "tree": host, "host": host, "path": "/",
                     "content_types": [], "origins": [], "sessions": []},
                    // Bob's own traffic on the orders read names no owner.
                    node("GET", "/app/api/orders/{uuid}", &["bob", "bob_verify"]),
                    // No session: attribution unknown, not no login.
                    node("PATCH", "/app/api/orders/{uuid}", &[]),
                    node("POST", "/app/api/orders", &["alice", "anon"]),
                    node("GET", "/app/api/invoices/{uuid}", &["bob"]),
                    node("GET", "/app/api/me", &["alice", "mallory"]),
                ],
            },
            "advice": [],
        });
        let param = |location: &str, name: &str, example: &str| {
            json!({
                "location": location, "name": name, "nodes": 1, "count": 4,
                "example": example, "example_node": 1, "first_flow": 1,
                "samples": [HOSTILE], "samples_shown": [HOSTILE], "masked": false,
                "sensitive": false,
            })
        };
        let params = |rows: Vec<Value>| json!({"params": rows, "advice": []});
        let row = |path: &str, reference: &str, cells: Value| {
            json!({
                "shape_key": "s1-y", "method": "GET", "host": host, "path": path,
                "operation": null, "seen_in": [], "reference": reference,
                "surprising": false, "reasons": [], "flows_command": "teapot flows list",
                "cells": cells,
            })
        };
        let lead = |id: u64, state: &str, path: &str| {
            json!({"id": id, "rank": 8.0, "weight": 8, "rule": "lead.reflection",
                   "source": "lua", "state": state, "title": HOSTILE, "host": host,
                   "method": "GET", "path": path, "point": "q", "seen": 1,
                   "tested": false, "follow_up": HOSTILE, "finding": null,
                   "last_seen": "2026-12-11T00:00:00Z"})
        };
        let pages = [
            ("sitemap", sitemap),
            (
                "params-path",
                params(vec![param(
                    "path",
                    "{uuid}@4",
                    &format!("GET {host}/app/api/orders/{{uuid}}"),
                )]),
            ),
            (
                "params-query",
                params(vec![param(
                    "query",
                    "order_id",
                    &format!("GET {host}/app/api/search"),
                )]),
            ),
            (
                "params-json",
                params(vec![param(
                    "json",
                    "$.note",
                    &format!("POST {host}/app/api/orders"),
                )]),
            ),
            // Two matrix pages. The first: bob denied and no login answered
            // on alice's orders read.
            (
                "matrix-first",
                matrix_page(
                    vec![row(
                        "/app/api/orders/{uuid}",
                        "alice",
                        json!([
                            {"session": "alice", "state": "reference", "reference": null},
                            {"session": "bob", "state": "denied", "reference": "alice"},
                            {"session": "anon", "state": "same", "reference": "alice",
                             "reason": HOSTILE},
                        ]),
                    )],
                    Some("c2"),
                ),
            ),
            // The second: alice's reference column explores nothing, and bob
            // was not compared.
            (
                "matrix-c2",
                matrix_page(
                    vec![row(
                        "/app/api/catalog/{uuid}",
                        "alice",
                        json!([
                            {"session": "alice", "state": "reference", "reference": null},
                            {"session": "bob", "state": "untested", "reference": null},
                            {"session": "anon", "state": "denied", "reference": "alice"},
                        ]),
                    )],
                    None,
                ),
            ),
            (
                "leads-first",
                leads_page(vec![lead(4, "open", "/app/api/orders/{uuid}")], true),
            ),
            (
                "leads-4",
                leads_page(vec![lead(5, "dismissed", "/app/api/search")], false),
            ),
        ];
        for (name, page) in pages {
            fs::write(root.join(format!("{name}.json")), page.to_string()).unwrap();
        }
        let wrapper = root.join("teapot-wrapper");
        // Each read answers the page `<read>-<after>.json` in the world's
        // root (`first` with no --after), so a test can rewrite the pages.
        let source = format!(
            r#"#!/bin/bash
set -eu
printf '%s\n' "$*" >> '{log}'
if [[ "$*" == *--values* ]]; then exit 78; fi
after=first
if [[ "$*" =~ --after\ ([^ ]+) ]]; then after="${{BASH_REMATCH[1]}}"; fi
case "${{4:-}} ${{5:-}}" in
  "sitemap show") page=sitemap ;;
  "params list")
    case "$*" in
      *"--location path"*) page=params-path ;;
      *"--location query"*) page=params-query ;;
      *"--location json"*) page=params-json ;;
      *) exit 77 ;;
    esac ;;
  "authz matrix")
    if [[ -e '{root}/matrix-fails' ]]; then
      printf '%s\n' '{{"error":{{"reason":"store-busy"}}}}' >&2
      exit 1
    fi
    page="matrix-$after" ;;
  "leads list") page="leads-$after" ;;
  *) exit 77 ;;
esac
[[ -e '{root}/'"$page.json" ]] || exit 77
IFS= read -r -d '' body < '{root}/'"$page.json" || true
printf '%s\n' "$body"
"#,
            log = log.display(),
            root = root.display(),
        );
        fs::write(&wrapper, source).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let authority = if bind_teapot {
            Authority {
                teapot_projects: [(
                    "project.teapot.development".to_owned(),
                    TeapotProjectAuthority {
                        executable: wrapper,
                        project,
                        home,
                        config_home: None,
                        data_home: None,
                        state_home: None,
                        cache_home: None,
                        runtime_dir: None,
                        wrapper: true,
                    },
                )]
                .into(),
                ..Authority::default()
            }
        } else {
            Authority::default()
        };
        workspace::init(&workspace, &state, "demo", ENGAGEMENT, authority).unwrap();
        let world = Self {
            temporary,
            workspace,
            state,
            log,
            sink,
        };
        world.seed_leads();
        world
    }

    /// An open orders lead and a blocked invoices lead, both alice>bob.
    fn seed_leads(&self) {
        let mut store = Store::open(self.workspace.join(".scourge/state.sqlite3")).unwrap();
        let engagement = "demo".parse().unwrap();
        for (id, property) in [("L-orders", "orders"), ("L-invoices", "invoices")] {
            let lead = LeadRevision {
                fetch: None,
                lead_id: id.parse().unwrap(),
                revision: 1,
                text: "map witness".parse().unwrap(),
                class: Some("web-authz/private-object-read".parse().unwrap()),
                property: Some(property.parse().unwrap()),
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
            store.append_lead_revision(&engagement, &lead).unwrap();
            if property == "invoices" {
                store
                    .append_lead_event(&LeadEvent {
                        lead_id: lead.lead_id.clone(),
                        lead_revision: 1,
                        kind: LeadEventKind::Blocked {
                            code: "model_refused".parse().unwrap(),
                        },
                        actor: "tester".parse().unwrap(),
                        reason: "map witness".parse().unwrap(),
                        evidence: Vec::new(),
                        recorded_at: Timestamp::now_utc(),
                    })
                    .unwrap();
            }
        }
    }

    fn run(&self, format: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scourge"))
            .current_dir(self.temporary.path())
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .args(["--format", format, "--workspace"])
            .arg(&self.workspace)
            .args(args)
            .output()
            .unwrap()
    }

    fn json(&self) -> Value {
        let output = self.run("json", &["map"]);
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn store_bytes(&self) -> Vec<u8> {
        fs::read(self.workspace.join(".scourge/state.sqlite3")).unwrap()
    }

    fn reads(&self) -> Vec<String> {
        fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .map(|line| {
                // Drop `--project P --json`.
                line.split(' ').skip(3).collect::<Vec<_>>().join(" ")
            })
            .collect()
    }

    fn assert_sink_untouched(&self) {
        match self.sink.accept() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            other => panic!("the map reached the target: {other:?}"),
        }
    }
}

fn cell<'a>(coverage: &'a Value, resource: &str, owner: &str, actor: Option<&str>) -> &'a Value {
    coverage["cells"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cell| {
            cell["resource"] == resource
                && cell["operation"] == "read"
                && cell["owner"] == owner
                && cell["actor"].as_str() == actor
        })
        .unwrap_or_else(|| panic!("no cell {resource} {owner}>{actor:?}"))
}

fn route<'a>(map: &'a Value, resource: &str, method: &str, path: &str) -> &'a Value {
    map["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["resource"] == resource)
        .unwrap()["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|route| route["method"] == method && route["path"] == path)
        .unwrap_or_else(|| panic!("no route {method} {path} on {resource}"))
}

#[test]
fn map_reads_only_passive_teapot_metadata_and_changes_nothing() {
    let world = World::new(true);
    let before = world.store_bytes();
    let value = world.json();
    assert_eq!(value["command"], "map");
    assert_eq!(value["result"], "mapped");
    assert_eq!(value["effects"], "none");
    assert_eq!(value["blockers"], json!([]), "{value:#}");
    assert_eq!(world.store_bytes(), before);
    world.assert_sink_untouched();
    // Both matrix pages, by cursor, and both Teapot lead pages, after the
    // last id.
    assert_eq!(
        world.reads(),
        [
            "sitemap show --all --limit 10000",
            "params list --location path --limit 500 --offset 0",
            "params list --location query --limit 500 --offset 0",
            "params list --location json --limit 500 --offset 0",
            "authz matrix --limit 1000",
            "authz matrix --limit 1000 --after c2",
            "leads list --state all --limit 1000",
            "leads list --state all --limit 1000 --after 4",
        ]
    );
    // Titles, follow-ups, samples and reasons never leave Teapot.
    assert!(!value.to_string().contains(HOSTILE));
    let text = world.run("text", &["map"]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(!text.contains(HOSTILE));
    assert!(text.starts_with("surface  read  "), "{text}");
    assert!(text.contains("\ncell  resource.orders  read  alice>bob  explored  declared"));
    world.assert_sink_untouched();
}

#[test]
fn map_places_routes_identifiers_and_principals_and_lists_what_does_not_map() {
    let world = World::new(true);
    let value = world.json();
    let map = &value["map"];
    assert_eq!(map["schema"], "scourge.surface-map.v1");
    assert_eq!(map["surface"], "read");
    assert_eq!(map["target_traffic"], false);
    let read = route(map, "resource.orders", "GET", "/app/api/orders/{uuid}");
    assert_eq!(read["roles"], json!(["read"]));
    assert_eq!(read["principals_seen"], json!(["alice", "bob"]));
    assert_eq!(read["no_login_seen"], true);
    assert_eq!(read["teapot_leads"], json!([4]));
    assert_eq!(
        read["identifier"],
        json!({"location": "path", "name": "{uuid}", "basis": "registry", "resource": "resource.orders"})
    );
    // An empty session list is not no login; the explicit anon session is.
    let write = route(map, "resource.orders", "PATCH", "/app/api/orders/{uuid}");
    assert_eq!(write["no_login_seen"], false);
    let create = route(map, "resource.orders", "POST", "/app/api/orders");
    assert_eq!(create["no_login_seen"], true);
    assert_eq!(create["principals_seen"], json!(["alice"]));
    // The second matrix page was read.
    let catalog = route(map, "resource.catalog", "GET", "/app/api/catalog/{uuid}");
    assert_eq!(catalog["sources"], json!(["authz_matrix"]));
    assert_eq!(catalog["principals_seen"], json!(["alice"]));
    assert_eq!(catalog["no_login_seen"], true);
    let unmapped: Vec<(&str, &str, &str)> = map["unmapped_routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|route| {
            (
                route["source"].as_str().unwrap(),
                route["path"].as_str().unwrap(),
                route["reason"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        unmapped,
        [
            ("site_map", "/app/api/me", "no_registry_route"),
            ("teapot_lead", "/app/api/search", "no_registry_route"),
        ]
    );
    assert_eq!(
        map["unmapped_sessions"],
        json!([
            {"session": "bob_verify", "reason": "verifier_session"},
            {"session": "mallory", "reason": "undeclared"},
        ])
    );
    let identifiers: Vec<(&str, &str)> = map["identifier_parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["name"].as_str().unwrap(),
                row["basis"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        identifiers,
        [("{uuid}@4", "registry"), ("order_id", "name")]
    );
    let limits = map["limits"].to_string();
    for limit in [
        "attribution unknown",
        "at most 16 session names",
        "128 bytes",
        "rank that moves between pages",
    ] {
        assert!(limits.contains(limit), "{limit}: {limits}");
    }

    // Coverage: bob's denied answer against alice's reference explores
    // alice>bob, where the open lead decides nothing; no login's answer
    // explores alice>no login. Anyone may read the catalog: it has no cell.
    let coverage = &value["coverage"];
    let orders = cell(coverage, "resource.orders", "alice", Some("bob"));
    assert_eq!(orders["state"], "explored");
    assert_eq!(orders["basis"][0]["lead"], "L-orders");
    assert_eq!(
        orders["explored"],
        json!([
            "Teapot authorization matrix: GET /app/api/orders/{uuid} as bob against reference alice (denied)"
        ])
    );
    assert_eq!(
        cell(coverage, "resource.orders", "alice", None)["state"],
        "explored"
    );
    // Bob's site-map traffic on the invoices read names no owner, and the
    // blocked lead keeps the cell.
    let invoices = cell(coverage, "resource.invoices", "alice", Some("bob"));
    assert_eq!(invoices["state"], "blocked");
    assert_eq!(invoices["reasons"], json!(["model_refused"]));
    assert!(invoices.get("explored").is_none());
    // The owner comes from the reference: bob's own cells and alice as the
    // actor stay untested.
    for (resource, owner, actor) in [
        ("resource.orders", "bob", Some("alice")),
        ("resource.orders", "bob", None),
    ] {
        assert_eq!(
            cell(coverage, resource, owner, actor)["state"],
            "untested",
            "{resource} {owner}>{actor:?}"
        );
    }
    assert_eq!(coverage["counts"]["explored"], 2);
    let not_inventoried = coverage["not_inventoried"].to_string();
    assert!(not_inventoried.contains("what Teapot captured"));
}

#[test]
fn a_repeated_cursor_or_lead_id_leaves_the_surface_unknown() {
    for (page, body) in [
        // The second matrix page names the cursor it was read with.
        (
            "matrix-c2.json",
            matrix_page(Vec::new(), Some("c2")).to_string(),
        ),
        // The second Teapot lead page ends on the id it was read after.
        (
            "leads-4.json",
            json!({"leads": {"count": 1, "more": true, "rows": [
                {"id": 4, "rule": "lead.reflection", "state": "open", "tested": false,
                 "method": "GET", "host": "http://127.0.0.1:9", "path": "/x", "point": null}
            ]}, "advice": []})
            .to_string(),
        ),
    ] {
        let world = World::new(true);
        fs::write(world.temporary.path().join(page), body).unwrap();
        let value = world.json();
        assert_eq!(value["ok"], true);
        assert_eq!(
            value["blockers"],
            json!(["INTEGRITY_FAILURE"]),
            "{page}: {value:#}"
        );
        assert_eq!(value["map"]["surface"], "unknown");
        assert_eq!(value["coverage"]["counts"]["explored"], 0);
        let reads = world.reads();
        let repeated = reads.iter().filter(|read| read.contains("--after")).count();
        assert_eq!(
            repeated,
            if page.starts_with("matrix") { 1 } else { 2 },
            "{reads:?}"
        );
        world.assert_sink_untouched();
    }
}

/// Bound `map` under the seccomp guard: the CLI and the Teapot stand-in it
/// starts may exec, but a socket, connect or send kills the whole tree.
#[cfg(target_os = "linux")]
#[test]
fn a_bound_map_runs_with_no_network_syscall_in_the_cli_or_the_stand_in() {
    let world = World::new(true);
    let guard = world.temporary.path().join("read guard");
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&guard)
        .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/read_guard.c"))
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{compiled:?}");
    // The guard is live in a child: a stand-in that connects is killed.
    let port = world.sink.local_addr().unwrap().port();
    let control = Command::new(&guard)
        .args(["--allow-children", "--", "/bin/bash", "-c"])
        .arg(format!("exec 3<>/dev/tcp/127.0.0.1/{port}"))
        .output()
        .unwrap();
    assert_eq!(control.status.code(), Some(125), "{control:?}");
    let output = Command::new(&guard)
        .args(["--allow-children", "--"])
        .arg(env!("CARGO_BIN_EXE_scourge"))
        .args(["--format", "json", "--workspace"])
        .arg(&world.workspace)
        .arg("map")
        .current_dir(world.temporary.path())
        .env_clear()
        .env("XDG_STATE_HOME", &world.state)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["blockers"], json!([]), "{value:#}");
    assert_eq!(value["map"]["surface"], "read");
    assert_eq!(value["coverage"]["counts"]["explored"], 2);
    assert_eq!(world.reads().len(), 8);
    world.assert_sink_untouched();
}

#[test]
fn without_a_readable_teapot_map_answers_from_scourges_records_with_a_blocker() {
    for world in [World::new(false), {
        let world = World::new(true);
        fs::write(world.temporary.path().join("matrix-fails"), b"").unwrap();
        world
    }] {
        let bound = world.log.parent().unwrap().join("matrix-fails").exists();
        let before = world.store_bytes();
        let value = world.json();
        assert_eq!(value["ok"], true);
        assert_eq!(value["result"], "mapped");
        assert_eq!(value["effects"], "none");
        let blocker = if bound {
            "DEPENDENCY_UNAVAILABLE"
        } else {
            "AUTHORITY_REQUIRED"
        };
        assert_eq!(value["blockers"], json!([blocker]), "{value:#}");
        assert!(
            value["advice"]
                .as_array()
                .unwrap()
                .iter()
                .any(|advice| advice["type"] == "surface-unknown"),
            "{value:#}"
        );
        let map = &value["map"];
        assert_eq!(map["surface"], "unknown");
        assert_eq!(map["sources"], json!(["registry"]));
        let orders = map["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["resource"] == "resource.orders")
            .unwrap();
        assert_eq!(orders["routes"], json!([]));
        assert!(
            orders["documented_routes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|route| route["captured"].is_null())
        );
        // Coverage still derives from the leads; nothing is explored.
        let coverage = &value["coverage"];
        assert_eq!(coverage["counts"]["explored"], 0);
        assert_eq!(
            cell(coverage, "resource.invoices", "alice", Some("bob"))["state"],
            "blocked"
        );
        assert!(
            coverage["not_inventoried"]
                .to_string()
                .contains("The surface is unknown")
        );
        assert_eq!(world.store_bytes(), before);
        world.assert_sink_untouched();
        if !bound {
            assert!(world.reads().is_empty());
        }
    }
}

#[test]
fn coverage_keeps_working_without_teapot_and_never_reads_it() {
    let world = World::new(true);
    let output = world.run("json", &["coverage"]);
    assert!(output.status.success(), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["coverage"]["counts"]["explored"], 0);
    assert!(world.reads().is_empty());
}

/// Both commands open the coordination store before anything else, so a
/// workspace with no store answers as coverage always has, and map reads
/// no Teapot for it.
#[test]
fn without_a_coordination_store_coverage_and_map_answer_as_coverage_always_has() {
    let world = World::new(true);
    fs::remove_file(world.workspace.join(".scourge/state.sqlite3")).unwrap();
    for command in ["coverage", "map"] {
        let output = world.run("json", &[command]);
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            value["blockers"],
            json!(["CAPABILITY_UNAVAILABLE"]),
            "{value:#}"
        );
        assert_eq!(value["advice"][0]["type"], "coordination-unavailable");
        assert!(value.get("map").is_none() && value.get("coverage").is_none());
    }
    assert!(world.reads().is_empty());
    world.assert_sink_untouched();
}
