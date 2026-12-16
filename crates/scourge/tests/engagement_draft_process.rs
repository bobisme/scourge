//! `scourge engagement draft --from-teapot` as a process: what it reads,
//! what it never reads, that it sends nothing, and that its output is a
//! deterministic `scourge.engagement.v1` draft.

use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};

use scourge_core::{
    canonical::Sha256Digest,
    engagement::{EngagementDraft, PassPin},
    operator_registry::{OperatorRegistry, ResourceDecl},
    rounds::TargetOrigin,
    teapot::BoundEngine,
    wire::{Artifact, Custody, EnvironmentKind, TargetIsolation},
    workspace::{
        self, Authority, InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin,
        ManifestAuthority, PassAuthority, TeapotProjectAuthority, TrustedPrincipalSlot,
        VerifierRuntimeAuthority,
    },
};
use serde_json::Value;
use tempfile::TempDir;

const ENGAGEMENT: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const HOSTILE: &str = "HOSTILE_AUTHZ_OR_FINDING_DO_NOT_COPY_5d1e";

struct World {
    temporary: TempDir,
    workspace: PathBuf,
    state: PathBuf,
    log: PathBuf,
    wrapper: PathBuf,
    sink: TcpListener,
}

impl World {
    fn new() -> Self {
        Self::with_registry(None)
    }

    /// The same capture, with an operator registry pinned in a verifier
    /// runtime bound to the engagement when `registry` is given.
    fn with_registry(registry: Option<OperatorRegistry>) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let workspace = temporary.path().join("workspace");
        let state = temporary.path().join("state");
        let project = temporary.path().join("teapot-project");
        let home = temporary.path().join("home");
        for path in [&workspace, &state, &project, &home] {
            fs::create_dir_all(path).unwrap();
        }
        let log = temporary.path().join("teapot.log");
        // The site map names this listener as the target, so a draft that
        // reached the target would reach it.
        let sink = TcpListener::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let host = format!("http://{}", sink.local_addr().unwrap());
        let port = sink.local_addr().unwrap().port();
        let node = |method: &str, path: &str| {
            format!(
                r#"{{"kind":"node","depth":2,"tree":"{path}","host":"{host}","path":"{path}","method":"{method}","content_types":[],"origins":["proxy"],"sessions":["alice"],"statuses":{{"200":3}},"shape_key":"s1-x"}}"#
            )
        };
        let map = |nodes: &[(&str, &str)]| {
            let mut rows = vec![format!(
                r#"{{"kind":"host","depth":0,"tree":"{host}","host":"{host}","path":"/","content_types":[],"origins":[],"sessions":[]}}"#
            )];
            rows.extend(nodes.iter().map(|(method, path)| node(method, path)));
            format!(
                r#"{{"sitemap":{{"view":"all","hosts":1,"hidden_hosts":0,"hidden_nodes":0,"nodes":{n},"shown":{n},"more":0,"folded":0,"filter_cut":false,"map":"current","backlog":BACKLOG,"rows":[{rows}]}},"advice":[]}}"#,
                n = nodes.len(),
                rows = rows.join(",")
            )
        };
        let all = map(&[
            ("GET", "/app/api/me"),
            ("POST", "/app/api/orders"),
            ("GET", "/app/api/orders/{uuid}"),
            ("PATCH", "/app/api/orders/{uuid}"),
            ("DELETE", "/app/api/orders/{uuid}"),
            ("POST", "/app/api/invoices"),
            ("GET", "/app/api/invoices/{uuid}"),
            ("DELETE", "/app/api/invoices/{uuid}"),
        ]);
        let note = map(&[
            ("POST", "/app/api/orders"),
            ("PATCH", "/app/api/orders/{uuid}"),
            ("POST", "/app/api/invoices"),
        ]);
        let detail = map(&[
            ("POST", "/app/api/orders"),
            ("PATCH", "/app/api/orders/{uuid}"),
        ]);
        let params = r#"{"params":[{"location":"json","name":"$.note","nodes":3,"count":9,"example":"POST x","example_node":1,"first_flow":1,"samples":["n"],"samples_shown":["n"],"masked":false,"sensitive":false},{"location":"json","name":"$.detail","nodes":2,"count":4,"example":"POST x","example_node":1,"first_flow":1,"samples":["d"],"samples_shown":["d"],"masked":false,"sensitive":false},{"location":"json","name":"$.items[].qty","nodes":1,"count":1,"example":"POST x","example_node":1,"first_flow":1,"samples":["1"],"samples_shown":["1"],"masked":false,"sensitive":false}],"advice":[]}"#;
        let findings = format!(
            r#"{{"findings":{{"rows":[{{"id":1,"check":"authz.idor","title":"{HOSTILE}","path":"/app/api/orders/{{uuid}}"}}]}},"advice":[]}}"#
        );
        let matrix = format!(r#"{{"matrix":{{"rows":[{{"note":"{HOSTILE}"}}]}},"advice":[]}}"#);
        let root = temporary.path();
        let wrapper = root.join("teapot-wrapper");
        let source = format!(
            r#"#!/bin/bash
set -eu
printf '%s\n' "$*" >> '{log}'
backlog=0
if [[ -e '{root}/lagging' ]]; then backlog=3; fi
if [[ "${{1:-}}" == "positive-control" ]]; then
  exec 3<>/dev/tcp/127.0.0.1/{port}
  exit 0
fi
if [[ "${{4:-}} ${{5:-}}" == "sitemap show" ]]; then
  case "$*" in
    *'"note"'*) out='{note}' ;;
    *'"detail"'*) out='{detail}' ;;
    *--filter*) exit 77 ;;
    *) out='{all}' ;;
  esac
  printf '%s\n' "${{out//BACKLOG/$backlog}}"
  exit 0
fi
if [[ "${{4:-}} ${{5:-}}" == "params list" && "$*" != *--values* ]]; then
  printf '%s\n' '{params}'
  exit 0
fi
if [[ -e '{root}/findings-present' ]]; then
  case "${{4:-}} ${{5:-}}" in
    "findings "*|"leads "*) printf '%s\n' '{findings}'; exit 0 ;;
    "authz "*) printf '%s\n' '{matrix}'; exit 0 ;;
  esac
fi
exit 77
"#,
            log = log.display(),
            root = root.display(),
        );
        fs::write(&wrapper, source).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let teapot = TeapotProjectAuthority {
            executable: wrapper.clone(),
            project,
            home,
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
            wrapper: true,
        };
        let verifier_runtime = registry
            .map(|registry| {
                let runtime = runtime(root, teapot.clone(), registry);
                [("demo".to_owned(), runtime)].into()
            })
            .unwrap_or_default();
        let authority = Authority {
            teapot_projects: [("project.teapot.development".to_owned(), teapot)].into(),
            verifier_runtime,
            ..Authority::default()
        };
        workspace::init(&workspace, &state, "demo", ENGAGEMENT, authority).unwrap();
        Self {
            temporary,
            workspace,
            state,
            log,
            wrapper,
            sink,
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

    fn json(&self, args: &[&str]) -> (Output, Value) {
        let output = self.run("json", args);
        let value = serde_json::from_slice(&output.stdout).unwrap();
        (output, value)
    }

    fn assert_sink_untouched(&self) {
        match self.sink.accept() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            other => panic!("the draft reached the target: {other:?}"),
        }
    }
}

#[test]
fn draft_reads_only_the_site_map_and_inventory_sends_nothing_and_is_deterministic() {
    let world = World::new();
    let draft = ["engagement", "draft", "--from-teapot"];
    let (first, value) = world.json(&draft);
    assert!(first.status.success(), "{value:#}");
    assert!(first.stderr.is_empty());
    assert_eq!(value["command"], "engagement draft");
    assert_eq!(value["engagement"], "demo");
    assert_eq!(value["effects"], "none");
    assert_eq!(value["next"], serde_json::json!([]));
    let draft_value = &value["draft"];
    assert_eq!(draft_value["status"], "partial");
    assert_eq!(draft_value["validates"], false);
    assert_eq!(draft_value["target_traffic"], false);
    assert_eq!(
        draft_value["properties"],
        serde_json::json!(["invoices", "orders"])
    );
    assert_eq!(
        draft_value["missing"],
        serde_json::json!(["engagement.target_version"])
    );
    assert_eq!(
        draft_value["unset_rules"],
        serde_json::json!([
            "property.invoices.readers",
            "property.orders.readers",
            "property.orders.writers"
        ])
    );
    let toml = draft_value["toml"].as_str().unwrap();
    let parsed = EngagementDraft::parse_toml(toml.as_bytes()).unwrap();
    assert!(parsed.validate().is_err(), "no target_version: partial");
    for property in parsed.properties().values() {
        assert!(property.readers.is_none() && property.writers.is_none());
    }
    let orders = &parsed.properties()[&"orders".parse().unwrap()];
    let fields = |list: &[scourge_core::engagement::SelectorRef]| {
        list.iter()
            .map(|f| f.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        fields(&orders.plant.fields),
        ["selector.orders.note", "selector.orders.detail"]
    );
    assert_eq!(
        fields(&orders.write.as_ref().unwrap().fields),
        ["selector.orders.note", "selector.orders.detail"]
    );
    let sink = world.sink.local_addr().unwrap().to_string();
    for absent in [sink.as_str(), "/app", "uuid", "items", HOSTILE] {
        assert!(!toml.contains(absent), "{absent}");
    }

    // The text form is the TOML itself.
    let text = world.run("text", &draft);
    assert!(text.status.success());
    assert_eq!(String::from_utf8(text.stdout.clone()).unwrap(), toml);

    // The same capture with findings and an authorization matrix present
    // gives the same bytes: neither is read.
    fs::write(world.temporary.path().join("findings-present"), b"").unwrap();
    let (again, _) = world.json(&draft);
    assert_eq!(again.stdout, first.stdout);
    assert_eq!(world.run("text", &draft).stdout, text.stdout);

    // Every Teapot invocation was a site-map or inventory read, never with
    // sample values, never findings, leads or authorization results.
    let log = fs::read_to_string(&world.log).unwrap();
    assert_eq!(log.lines().count(), 4 * 4, "{log}");
    for line in log.lines() {
        let words = line.split(' ').collect::<Vec<_>>();
        assert!(
            matches!(&words[3..5], ["sitemap", "show"] | ["params", "list"]),
            "{line}"
        );
        assert!(!line.contains("--values"), "{line}");
    }
    world.assert_sink_untouched();

    // Harness positive control: the same executable can reach the sink.
    let status = Command::new(&world.wrapper)
        .arg("positive-control")
        .status()
        .unwrap();
    assert!(status.success());
    world.sink.set_nonblocking(false).unwrap();
    assert!(world.sink.accept().is_ok());
}

/// A verifier runtime for the fixture engagement whose Teapot is the
/// draft's wrapper and which pins `registry`. Nothing it names is started.
fn runtime(
    root: &std::path::Path,
    teapot: TeapotProjectAuthority,
    registry: OperatorRegistry,
) -> VerifierRuntimeAuthority {
    let draft = EngagementDraft::parse_toml(ENGAGEMENT).unwrap();
    let reference = draft.settings().pass_ref.clone();
    let manifest = draft
        .accept(PassPin {
            reference: &reference,
            digest: &Sha256Digest::of(b"pass"),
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
                reference: Artifact {
                    artifact_id: "art_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
                    digest: manifest.digest().clone(),
                },
                revision: manifest.revision(),
                size_bytes: manifest.canonical_bytes().len(),
                source_id: "src_12345678-1234-4234-8234-123456789abc".parse().unwrap(),
            },
        },
        pass: PassAuthority {
            path: root.join("pass"),
            digest: manifest.pass_digest().clone(),
        },
        teapot,
        engine: BoundEngine {
            instance: "engine".parse().unwrap(),
            project_id: "project".parse().unwrap(),
            enforced: true,
            policy_locked: true,
        },
        investigation: InvestigationAuthority {
            executable: root.join("no investigation"),
            case_root: root.join("no evidence"),
            workspace_root: root.join("no evidence/workspace"),
            import_root: root.join("no import"),
            scratch_root: root.join("scratch"),
        },
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://127.0.0.1:1").unwrap(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: EnvironmentKind::Simulated,
        custody: Custody::Shared,
        target_isolation: TargetIsolation::SeparatePrincipalsUnconfined,
        registry: Some(registry),
        principal_slots: [(
            "owner".parse().unwrap(),
            TrustedPrincipalSlot {
                principal: "alice".parse().unwrap(),
                provenance: "operator".parse().unwrap(),
            },
        )]
        .into(),
        hallpass: None,
        exploration: None,
    }
}

// bn-2m7h: with an operator registry bound, the draft names the registry's
// resources whose routes the capture shows, not the heuristic's shapes, and
// what it writes is an engagement `engagement add` accepts once the operator
// sets the version and the rules.
#[test]
fn a_bound_registry_drafts_its_captured_resources_and_add_accepts_them() {
    let decls: BTreeMap<String, ResourceDecl> = serde_json::from_value(serde_json::json!({
        "purchases": {
            "fields": {"memo": "note", "remarks": "detail"},
            "read": {"method": "GET", "path": "/app/api/orders/{id}"},
            "create": {"method": "POST", "path": "/app/api/orders", "body": "json"},
            "delete": {"method": "DELETE", "path": "/app/api/orders/{id}"},
            "write": {"method": "PATCH", "path": "/app/api/orders/{id}",
                      "fields": {"memo": "note", "remarks": "detail"}}
        },
        "ghosts": {
            "fields": {"memo": "note"},
            "read": {"method": "GET", "path": "/app/api/ghosts/{id}"},
            "create": {"method": "POST", "path": "/app/api/ghosts"},
            "delete": {"method": "DELETE", "path": "/app/api/ghosts/{id}"}
        }
    }))
    .unwrap();
    let registry = OperatorRegistry::from_decls(None, decls).unwrap();
    let world = World::with_registry(Some(registry));
    let (output, value) = world.json(&["engagement", "draft", "--from-teapot"]);
    assert!(output.status.success(), "{value:#}");
    let draft = &value["draft"];
    assert_eq!(draft["from_registry"], true);
    assert_eq!(draft["properties"], serde_json::json!(["purchases"]));
    assert_eq!(
        draft["unused_resources"],
        serde_json::json!(["resource.ghosts"])
    );
    assert_eq!(draft["uncaptured"], serde_json::json!([]));
    // `GET /app/api/me` and the three invoice endpoints.
    assert_eq!(draft["unused_endpoints"], 4);
    assert_eq!(
        draft["sources"],
        serde_json::json!(["teapot:sitemap", "teapot:params", "operator-registry"])
    );
    assert_eq!(
        draft["missing"],
        serde_json::json!(["engagement.target_version"])
    );
    let toml = draft["toml"].as_str().unwrap();
    assert!(toml.contains(
        r#"plant = { operation = "operation.purchases.create", id_from = "selector.purchases.response.id", fields = ["selector.purchases.memo", "selector.purchases.remarks"] }"#
    ), "{toml}");
    assert!(toml.contains(r#"write = { operation = "operation.purchases.write""#));

    let edited = toml
        .replace(
            "audience = \"internal\"",
            "audience = \"internal\"\ntarget_version = \"version.fixture.v1\"",
        )
        .replace(
            "policy = ",
            "readers = \"owner\"\nwriters = \"owner\"\npolicy = ",
        );
    let file = world.temporary.path().join("drafted.toml");
    fs::write(&file, edited).unwrap();
    let (output, value) = world.json(&[
        "engagement",
        "add",
        file.to_str().unwrap(),
        "--name",
        "drafted",
    ]);
    assert!(output.status.success(), "{value:#}");
    assert_eq!(value["result"], "bound", "{value:#}");
    assert!(
        value["engagements"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("drafted"))
    );
    world.assert_sink_untouched();
}

#[test]
fn engagement_help_describes_every_property_key_with_an_example() {
    for words in [
        &["help", "engagement"][..],
        &["engagement", "draft", "--help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .env_clear()
            .args(words)
            .output()
            .unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        for key in [
            "\n  resource ",
            "\n  read ",
            "\n  plant ",
            "id_from",
            "\n  write ",
            "\n  remove ",
            "\n  readers ",
            "\n  writers ",
            "\n  policy ",
            "\"owner\", \"group\"",
            "[property.notes]",
        ] {
            assert!(help.contains(key), "{words:?} lacks {key:?}:\n{help}");
        }
        // The example in the help is itself a valid property stanza.
        let example = help
            .rsplit("Example:\n")
            .next()
            .and_then(|tail| tail.split("\nscourge engagement check").next())
            .unwrap()
            .lines()
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        let base = std::str::from_utf8(ENGAGEMENT).unwrap();
        let start = base.find("[property.orders]").unwrap();
        let declaration = format!("{}{example}\n", &base[..start]);
        EngagementDraft::parse_toml(declaration.as_bytes())
            .unwrap()
            .validate()
            .unwrap();
    }
}

#[test]
fn draft_merges_an_openapi_schema_and_refuses_partial_inputs() {
    let world = World::new();
    let openapi = world.temporary.path().join("openapi.json");
    fs::write(
        &openapi,
        br#"{"openapi":"3.0.3","servers":[{"url":"/app/api"}],"paths":{
            "/bulletins":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"note":{}}}}}}}},
            "/bulletins/{bulletinId}":{"get":{},"delete":{}},
            "/orders/{orderId}":{"put":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"title":{}}}}}}}}
        }}"#,
    )
    .unwrap();
    let path = openapi.to_str().unwrap();
    let (output, value) = world.json(&["engagement", "draft", "--from-teapot", "--openapi", path]);
    assert!(output.status.success(), "{value:#}");
    assert_eq!(
        value["draft"]["properties"],
        serde_json::json!(["bulletins", "invoices", "orders"])
    );
    assert_eq!(
        value["draft"]["sources"],
        serde_json::json!(["teapot:sitemap", "teapot:params", "openapi"])
    );
    let toml = value["draft"]["toml"].as_str().unwrap();
    assert!(toml.contains(
        r#"write = { operation = "operation.orders.write", fields = ["selector.orders.note", "selector.orders.detail", "selector.orders.title"] }"#
    ));
    EngagementDraft::parse_toml(toml.as_bytes()).unwrap();

    fs::write(&openapi, b"[]").unwrap();
    let (output, value) = world.json(&["engagement", "draft", "--from-teapot", "--openapi", path]);
    assert!(!output.status.success());
    assert_eq!(value["error"]["code"], "SCHEMA_INVALID");

    let (output, value) = world.json(&["engagement", "draft"]);
    assert!(!output.status.success());
    assert_eq!(value["error"]["code"], "USAGE_ERROR");

    // A map that lags its capture is not drafted from.
    fs::write(world.temporary.path().join("lagging"), b"").unwrap();
    let (output, value) = world.json(&["engagement", "draft", "--from-teapot"]);
    assert!(!output.status.success());
    assert_eq!(value["error"]["code"], "DEPENDENCY_UNAVAILABLE");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Retry the draft"),
        "{value:#}"
    );
    let retry = value["next"][0]["argv"].as_array().unwrap();
    let retry = retry
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        retry[retry.len() - 3..],
        ["engagement", "draft", "--from-teapot"]
    );
    assert!(value["draft"].is_null());
    world.assert_sink_untouched();
}

// Native: drafts from Teapot's own capture of the development fixture. Run
// with `SCOURGE_TEAPOT_BIN=... SCOURGE_INVESTIGATION_BIN=... cargo test -p
// scourge --test engagement_draft_process -- --ignored --nocapture`.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn qualified_draft_from_the_fixture_capture_is_partial_traffic_free_and_blind_to_findings() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let demo = Demo::new();
    let workspace = demo.workspace.to_str().unwrap().to_owned();
    let start = demo.scourge(&[
        "--format",
        "json",
        "demo",
        &workspace,
        "--teapot",
        teapot.to_str().unwrap(),
        "--investigation",
        investigation.to_str().unwrap(),
    ]);
    assert_eq!(start["result"], "demo-ready", "{start:#}");
    let mut running = Running {
        demo: &demo,
        active: true,
    };
    let setup = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "status",
        "--details",
        "setup",
    ]);
    let explore = setup["explore"]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let target = setup["explore"]["target"].as_str().unwrap().to_owned();
    let tool = Explore { argv: explore };

    let kept = capture_fixture(&tool, &target).to_string();
    let spent = tool.spent();
    let newest = tool.newest_flow();

    let draft = [
        "--workspace",
        workspace.as_str(),
        "engagement",
        "draft",
        "--from-teapot",
    ];
    let first = demo.output(&[&["--format", "json"][..], &draft].concat());
    let first_text = demo.output(&[&["--format", "text"][..], &draft].concat());
    assert_eq!(tool.spent(), spent, "the draft spent pass units");
    assert_eq!(tool.newest_flow(), newest, "the draft sent a request");

    let value: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(value["result"], "engagement-drafted", "{value:#}");
    let toml = value["draft"]["toml"].as_str().unwrap().to_owned();
    assert_eq!(String::from_utf8(first_text.clone()).unwrap(), toml);
    assert_eq!(
        value["draft"]["missing"],
        serde_json::json!(["engagement.target_version"])
    );
    assert_eq!(value["draft"]["status"], "partial");
    let example = EngagementDraft::parse_toml(ENGAGEMENT).unwrap();
    let drafted = EngagementDraft::parse_toml(toml.as_bytes()).unwrap();
    assert!(drafted.validate().is_err());
    assert_eq!(
        drafted.properties().keys().collect::<Vec<_>>(),
        example.properties().keys().collect::<Vec<_>>(),
        "one property per fixture resource shape"
    );
    // The references are the fixture's registered ones; only the rules and
    // the policy prose are the operator's to write.
    for (label, property) in drafted.properties() {
        let expected = &example.properties()[label];
        assert_eq!(property.resource, expected.resource, "{}", label.as_str());
        assert_eq!(property.read, expected.read, "{}", label.as_str());
        assert_eq!(property.plant, expected.plant, "{}", label.as_str());
        assert_eq!(property.remove, expected.remove, "{}", label.as_str());
        assert_eq!(property.write, expected.write, "{}", label.as_str());
        assert!(property.readers.is_none() && property.writers.is_none());
    }
    assert_eq!(drafted.principals(), example.principals());

    // Findings and an authorization matrix now exist for this capture,
    // including a real cross-principal finding on orders.
    let compared = tool.run(&[
        "--yes",
        "authz",
        "compare",
        "--sessions",
        "bob,scourge_anonymous",
        "--wait",
    ]);
    assert!(compared["comparison"]["job"].is_u64(), "{compared}");
    let scanned = tool.run(&[
        "--yes",
        "scan",
        "start",
        &kept,
        "--checks",
        "authz.idor",
        "--sessions",
        "alice,bob,scourge_anonymous",
        "--session",
        "alice",
        "--max-requests",
        "400",
        "--wait",
    ]);
    assert_eq!(scanned["scan"]["state"], "completed", "{scanned}");
    let findings = tool.run(&["findings", "list"]);
    assert!(
        findings["findings"]["total"].as_u64().unwrap() >= 1,
        "{findings}"
    );
    let matrix = tool.run(&["authz", "matrix"]);
    assert_eq!(matrix["matrix"]["empty"], false, "{matrix}");

    let second = demo.output(&[&["--format", "json"][..], &draft].concat());
    let second_text = demo.output(&[&["--format", "text"][..], &draft].concat());
    assert_eq!(second, first, "findings or the matrix changed the draft");
    assert_eq!(second_text, first_text);

    // The operator sets the version and the rules; the result is a valid
    // engagement the workspace accepts.
    let mut edited = toml.replace(
        "audience = \"internal\"",
        "audience = \"internal\"\ntarget_version = \"version.fixture.v1\"",
    );
    let rules = example
        .properties()
        .iter()
        .map(|(label, property)| (label.as_str().to_owned(), property))
        .collect::<BTreeMap<_, _>>();
    for (label, property) in &rules {
        let stanza = format!("[property.{label}]\n");
        let mut lines = String::new();
        if let Some(readers) = property.readers {
            lines.push_str(&format!(
                "readers = {}\n",
                serde_json::to_string(&readers).unwrap()
            ));
        }
        if let Some(writers) = property.writers {
            lines.push_str(&format!(
                "writers = {}\n",
                serde_json::to_string(&writers).unwrap()
            ));
        }
        edited = edited.replacen(&stanza, &format!("{stanza}{lines}"), 1);
    }
    let complete = EngagementDraft::parse_toml(edited.as_bytes()).unwrap();
    complete.validate().unwrap();
    let file = demo.root.path().join("drafted.toml");
    fs::write(&file, &edited).unwrap();
    println!("--- drafted from the fixture capture ---\n{toml}--- end ---");

    // Added to the running demo, the edited draft shares the demo's
    // verifier runtime: it names the same project, pass, target version and
    // sessions. Live check passes and a lead on it plans (bn-23pb).
    let added = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "engagement",
        "add",
        file.to_str().unwrap(),
        "--name",
        "drafted",
    ]);
    assert_eq!(
        added["verifier_runtime"],
        serde_json::json!({"status": "bound", "shared_with": "demo"}),
        "{added:#}"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
        .env_clear()
        .env("XDG_STATE_HOME", &demo.state)
        .current_dir(demo.root.path())
        .args([
            "--json",
            "--workspace",
            &workspace,
            "--engagement",
            "drafted",
        ])
        .args(["engagement", "check"])
        .output()
        .unwrap();
    let checked: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(out.status.success(), "{checked:#}");
    assert_eq!(checked["result"], "passed", "{checked:#}");
    assert_eq!(checked["check"]["unusable"], serde_json::json!([]));
    assert_eq!(checked["check"]["cleanup"], "complete");
    let lead = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "--engagement",
        "drafted",
        "lead",
        "add",
        "bob reads alice's order",
        "--class",
        "web-authz/private-object-read",
        "--property",
        "orders",
        "--slot",
        "other=bob",
    ]);
    let lead_id = lead["lead"]["id"].as_str().unwrap();
    let plan = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "--engagement",
        "drafted",
        "verify",
        lead_id,
        "--plan",
    ]);
    assert_eq!(plan["engagement"], "drafted", "{plan:#}");
    assert_eq!(plan["experiment"]["target_traffic"], false, "{plan:#}");
    assert_eq!(plan["experiment"]["highest_status"], "verified", "{plan:#}");
    println!(
        "drafted: check={} plan={} highest={}",
        checked["result"], plan["result"], plan["experiment"]["highest_status"]
    );
    running.stop(&start["demo"]["stop_argv"]);

    // A new workspace also accepts the edited draft as its engagement.
    let fresh = demo.root.path().join("drafted workspace");
    let initialized = demo.scourge(&[
        "--json",
        "--engagement",
        file.to_str().unwrap(),
        "init",
        fresh.to_str().unwrap(),
    ]);
    assert_eq!(initialized["ok"], true, "{initialized:#}");
    assert_eq!(
        initialized["engagements"],
        serde_json::json!(["drafted"]),
        "{initialized:#}"
    );
}

// Native F-51, fourth case: a draft added with only its target version set
// leaves every rule unset. A live true result on it is `conditional`, and
// the response says no admitted rule covers the property. Run as above.
#[test]
#[ignore = "requires the exact qualified native executables and disposable loopback sockets"]
fn qualified_true_result_on_a_drafted_property_with_unset_rules_is_conditional() {
    let teapot = qualified_path("SCOURGE_TEAPOT_BIN");
    let investigation = qualified_path("SCOURGE_INVESTIGATION_BIN");
    let demo = Demo::new();
    let workspace = demo.workspace.to_str().unwrap().to_owned();
    let start = demo.scourge(&[
        "--format",
        "json",
        "demo",
        &workspace,
        "--teapot",
        teapot.to_str().unwrap(),
        "--investigation",
        investigation.to_str().unwrap(),
    ]);
    assert_eq!(start["result"], "demo-ready", "{start:#}");
    let mut running = Running {
        demo: &demo,
        active: true,
    };
    let setup = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "status",
        "--details",
        "setup",
    ]);
    let tool = Explore {
        argv: setup["explore"]["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|word| word.as_str().unwrap().to_owned())
            .collect(),
    };
    capture_fixture(&tool, setup["explore"]["target"].as_str().unwrap());

    // The site map settles shortly after capture; the refusal says retry.
    let drafted = settled_draft(&demo, &workspace);
    assert_eq!(drafted["result"], "engagement-drafted", "{drafted:#}");
    let toml = drafted["draft"]["toml"].as_str().unwrap();
    // Only the version: every rule stays unset.
    let edited = toml.replace(
        "audience = \"internal\"",
        "audience = \"internal\"\ntarget_version = \"version.fixture.v1\"",
    );
    let complete = EngagementDraft::parse_toml(edited.as_bytes()).unwrap();
    complete.validate().unwrap();
    let orders = &complete.properties()[&"orders".parse().unwrap()];
    assert!(orders.readers.is_none() && orders.writers.is_none());
    let file = demo.root.path().join("unset-rules.toml");
    fs::write(&file, &edited).unwrap();
    let added = demo.scourge(&[
        "--json",
        "--workspace",
        &workspace,
        "engagement",
        "add",
        file.to_str().unwrap(),
        "--name",
        "unset",
    ]);
    assert_eq!(
        added["verifier_runtime"],
        serde_json::json!({"status": "bound", "shared_with": "demo"}),
        "{added:#}"
    );

    let scoped = |args: &[&str]| {
        demo.scourge(
            &[
                &[
                    "--json",
                    "--workspace",
                    workspace.as_str(),
                    "--engagement",
                    "unset",
                ][..],
                args,
            ]
            .concat(),
        )
    };
    let lead = scoped(&[
        "lead",
        "add",
        "bob reads alice's order",
        "--class",
        "web-authz/private-object-read",
        "--property",
        "orders",
        "--slot",
        "other=bob",
    ]);
    let lead_id = lead["lead"]["id"].as_str().unwrap().to_owned();
    let plan = scoped(&["verify", &lead_id, "--plan"]);
    assert_eq!(plan["result"], "planned", "{plan:#}");
    assert_eq!(plan["blockers"], serde_json::json!([]), "{plan:#}");
    assert_eq!(
        plan["experiment"]["highest_status"], "conditional",
        "{plan:#}"
    );
    assert!(plan["experiment"]["declared_readers"].is_null(), "{plan:#}");

    let verified = scoped(&["verify", &lead_id]);
    println!("--- verify on unset rules ---\n{verified:#}\n--- end ---");
    assert_eq!(verified["ok"], true, "{verified:#}");
    assert_eq!(verified["verification"]["result"], "true", "{verified:#}");
    assert!(
        verified["verification"]["status_source"].is_null(),
        "{verified:#}"
    );
    assert_eq!(verified["result"], "conditional", "{verified:#}");
    assert_eq!(verified["finding"]["status"], "conditional", "{verified:#}");
    assert_eq!(
        verified["finding"]["exposure"], "cross_principal",
        "{verified:#}"
    );
    assert!(
        verified["finding"]["policy_source"].is_null(),
        "{verified:#}"
    );
    let advice = verified["advice"]
        .as_array()
        .unwrap()
        .iter()
        .find(|advice| advice["type"] == "no-admitted-rule")
        .unwrap_or_else(|| panic!("{verified:#}"));
    assert!(
        advice["message"]
            .as_str()
            .unwrap()
            .contains("no admitted rule covers this property"),
        "{advice}"
    );
    let shown = scoped(&["show", &lead_id, "--depth", "full"]);
    assert_eq!(shown["finding"]["status"], "conditional", "{shown:#}");
    running.stop(&start["demo"]["stop_argv"]);
}

/// Browse the fixture through the bound engine as an operator would: every
/// resource is created, read and removed, and orders and stale reports, the
/// two the fixture lets an owner change, are changed. The
/// expiring decoy ends its session, so it runs under a spare one. A last order
/// stays and is read last, so the authorization checks afterwards compare a
/// live object.
fn capture_fixture(tool: &Explore, target: &str) -> u64 {
    tool.send("GET", &format!("{target}/app/api/me"), "alice", None);
    for (route, body) in [
        ("orders", r#"{"note":"n","detail":"d"}"#),
        ("invoices", r#"{"note":"n"}"#),
        ("tenant-notes", r#"{"note":"n"}"#),
        ("bulletins", r#"{"note":"n"}"#),
        ("catalog", r#"{"note":"n"}"#),
        ("private-reports", r#"{"note":"n","detail":"d"}"#),
        ("cached-reports", r#"{"note":"n","detail":"d"}"#),
        ("login-reports", r#"{"note":"n"}"#),
        ("stale-reports", r#"{"note":"n"}"#),
        ("forbidden-reports", r#"{"note":"n"}"#),
        ("echo-reports", r#"{"note":"n"}"#),
        ("expiring-reports", r#"{"note":"n"}"#),
    ] {
        let session = if route == "expiring-reports" {
            "alice_verify_same"
        } else {
            "alice"
        };
        let (status, id) = tool.create(target, route, session, body);
        assert_eq!(status, 201, "{route}");
        let item = format!("{target}/app/api/{route}/{id}");
        tool.send("GET", &item, session, None);
        let change = match route {
            "orders" => Some(r#"{"note":"m","detail":"e"}"#),
            "stale-reports" => Some(r#"{"note":"m"}"#),
            _ => None,
        };
        if let Some(body) = change {
            tool.send("PATCH", &item, session, Some(body));
        }
        tool.send("DELETE", &item, session, None);
    }
    let (_, kept) = tool.create(
        target,
        "orders",
        "alice",
        r#"{"note":"kept","detail":"kept"}"#,
    );
    tool.send(
        "GET",
        &format!("{target}/app/api/orders/{kept}"),
        "alice",
        None,
    )["flow"]
        .as_u64()
        .unwrap()
}

fn settled_draft(demo: &Demo, workspace: &str) -> Value {
    for _ in 0..30 {
        let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .env_clear()
            .env("XDG_STATE_HOME", &demo.state)
            .current_dir(demo.root.path())
            .args(["--format", "json", "--workspace", workspace])
            .args(["engagement", "draft", "--from-teapot"])
            .output()
            .unwrap();
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        if value["error"]["code"] != "DEPENDENCY_UNAVAILABLE" {
            return value;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("the site map never settled");
}

struct Explore {
    argv: Vec<String>,
}

impl Explore {
    fn run(&self, args: &[&str]) -> Value {
        let output = Command::new(&self.argv[0])
            .args(&self.argv[1..])
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?} {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn send(&self, method: &str, url: &str, session: &str, body: Option<&str>) -> Value {
        let mut args = vec!["requests", "send", method, url, "--session", session];
        if let Some(body) = body {
            args.extend(["--header", "Content-Type: application/json", "--body", body]);
        }
        self.run(&args)["sent"].clone()
    }

    fn create(&self, target: &str, route: &str, session: &str, body: &str) -> (u64, String) {
        let sent = self.send(
            "POST",
            &format!("{target}/app/api/{route}"),
            session,
            Some(body),
        );
        let flow = sent["flow"].as_u64().unwrap().to_string();
        let shown = self.run(&["flows", "show", &flow, "--part", "response"]);
        let body: Value =
            serde_json::from_str(shown["flow"]["response_body"].as_str().unwrap()).unwrap();
        (
            sent["status"].as_u64().unwrap(),
            body["id"].as_str().unwrap().to_owned(),
        )
    }

    fn spent(&self) -> u64 {
        let shown = self.run(&["pass", "show"]);
        shown["pass"]["ceilings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["counter"] == "requests")
            .unwrap()["spent"]
            .as_u64()
            .unwrap()
    }

    fn newest_flow(&self) -> u64 {
        self.run(&["flows", "list", "--limit", "1", "--order", "newest"])["flows"][0]["id"]
            .as_u64()
            .unwrap()
    }
}

struct Demo {
    root: TempDir,
    state: PathBuf,
    workspace: PathBuf,
}

impl Demo {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        Self {
            state: root.path().join("state"),
            workspace: root.path().join("draft demo"),
            root,
        }
    }

    fn output(&self, args: &[&str]) -> Vec<u8> {
        let out = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .env_clear()
            .env("XDG_STATE_HOME", &self.state)
            .current_dir(self.root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?} {out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        out.stdout
    }

    fn scourge(&self, args: &[&str]) -> Value {
        serde_json::from_slice(&self.output(args)).unwrap()
    }
}

struct Running<'a> {
    demo: &'a Demo,
    active: bool,
}

impl Running<'_> {
    fn stop(&mut self, argv: &Value) {
        let words = argv.as_array().unwrap()[1..]
            .iter()
            .map(|word| word.as_str().unwrap())
            .collect::<Vec<_>>();
        let reply = self.demo.scourge(&words);
        self.active = false;
        assert_eq!(reply["result"], "demo-stopped");
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new(env!("CARGO_BIN_EXE_scourge"))
                .env_clear()
                .env("XDG_STATE_HOME", &self.demo.state)
                .args(["--format", "json", "demo", "--stop", "--"])
                .arg(&self.demo.workspace)
                .output();
        }
    }
}

fn qualified_path(key: &str) -> PathBuf {
    fs::canonicalize(std::env::var_os(key).unwrap_or_else(|| panic!("set {key}"))).unwrap()
}
