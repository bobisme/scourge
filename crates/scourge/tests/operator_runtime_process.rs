//! `scourge init PATH --engagement FILE [--runtime FILE]` as a process: the
//! development fixture's example engagement validates, every declaration
//! refusal names its field, and an operator runtime that would take
//! authority from the inspected tree or bind an unpinned or missing
//! executable is refused before anything is created or started (INV-21,
//! INV-23). No native instrument runs here: each refusal happens before
//! Scourge stages or invokes an executable. The native bind-to-verdict run
//! is `just operator-runtime-check`.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

const EXAMPLE: &[u8] = include_bytes!("../../../fixtures/target/example/engagement.toml");
const REFEREE_MAP: &[u8] = include_bytes!("../../../fixtures/target/referee/operations.toml");
const SECRET_MARK: &str = "operator-secret-cookie-value";

fn scourge(cwd: &Path, state: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scourge"))
        .current_dir(cwd)
        .env("XDG_STATE_HOME", state)
        .env("HOME", cwd)
        .env_remove("FORMAT")
        .env_remove("SCOURGE_BROKER_SOCKET")
        .args(args)
        .output()
        .unwrap()
}

fn response(out: &Output, code: i32) -> Value {
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

/// An operator layout outside the workspace: pass, credential sources for
/// every declared session, stand-in executables and a runtime file.
struct Operator {
    _temp: tempfile::TempDir,
    base: PathBuf,
    state: PathBuf,
    workspace: PathBuf,
    declaration: PathBuf,
    operator: PathBuf,
    runtime: PathBuf,
}

impl Operator {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let state = base.join("state");
        let workspace = base.join("workspace");
        let operator = base.join("operator");
        fs::create_dir_all(operator.join("creds")).unwrap();
        fs::create_dir(&state).unwrap();
        let declaration = base.join("orders.toml");
        fs::write(&declaration, EXAMPLE).unwrap();
        for name in ["teapot", "investigation"] {
            let path = operator.join(name);
            fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(operator.join("pass.toml"), "format = 1\n").unwrap();
        for session in ["alice", "bob", "alice_verify", "bob_verify"] {
            let path = operator.join("creds").join(session);
            fs::write(&path, format!("{SECRET_MARK}-{session}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let runtime = operator.join("runtime.toml");
        let this = Self {
            _temp: temp,
            base,
            state,
            workspace,
            declaration,
            operator,
            runtime,
        };
        this.write_runtime(&this.runtime_text());
        this
    }

    fn runtime_text(&self) -> String {
        let op = self.operator.display();
        let mut text = format!(
            "schema_version = \"scourge.operator-runtime.v1\"\norigin = \"http://127.0.0.1:3000\"\nenvironment = \"simulated\"\nhome = \"{op}/home\"\npass = \"{op}/pass.toml\"\nowner = \"alice\"\n\n[executables]\nteapot = \"{op}/teapot\"\ninvestigation = \"{op}/investigation\"\n"
        );
        for session in ["alice", "bob", "alice_verify", "bob_verify"] {
            text.push_str(&format!(
                "\n[credentials.{session}]\ncookie = \"scourge_session\"\nsource = \"{op}/creds/{session}\"\n"
            ));
        }
        text
    }

    fn write_runtime(&self, text: &str) {
        fs::write(&self.runtime, text).unwrap();
    }

    fn init(&self, runtime: &Path) -> Output {
        scourge(
            &self.base,
            &self.state,
            &[
                "--format",
                "json",
                "init",
                self.workspace.to_str().unwrap(),
                "--engagement",
                self.declaration.to_str().unwrap(),
                "--runtime",
                runtime.to_str().unwrap(),
            ],
        )
    }

    /// Run a refused init and check the refusal: code, exit, the named
    /// field, and that nothing was created and no credential was printed.
    fn refused(&self, runtime: &Path, exit: i32, code: &str, field: &str) -> Value {
        let out = self.init(runtime);
        for stream in [&out.stdout, &out.stderr] {
            assert!(
                !String::from_utf8_lossy(stream).contains(SECRET_MARK),
                "a credential value was printed: {out:?}"
            );
        }
        let value = response(&out, exit);
        assert_eq!(value["ok"], false, "{value}");
        assert_eq!(value["error"]["code"], code, "{value}");
        assert_eq!(value["error"]["commit_status"], "not_committed");
        assert_eq!(value["field_errors"][0]["source"], "runtime", "{value}");
        assert_eq!(value["field_errors"][0]["field"], field, "{value}");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.contains(field), "{message}");
        assert!(!self.workspace.join("scourge.toml").exists());
        assert!(!self.operator.join("home").exists());
        value
    }
}

#[test]
fn example_engagement_validates_and_binds_without_a_runtime() {
    let op = Operator::new();
    let out = scourge(
        &op.base,
        &op.state,
        &[
            "--format",
            "json",
            "init",
            op.workspace.to_str().unwrap(),
            "--engagement",
            op.declaration.to_str().unwrap(),
        ],
    );
    let value = response(&out, 0);
    assert_eq!(value["ok"], true, "{value}");
    assert_eq!(value["engagements"], serde_json::json!(["orders"]));
}

#[test]
fn declaration_refusals_name_the_field() {
    let op = Operator::new();
    // The referee's request map is not a declaration: init names the first
    // field it cannot accept instead of an empty SCHEMA_INVALID.
    fs::write(&op.declaration, REFEREE_MAP).unwrap();
    let init = |op: &Operator| {
        scourge(
            &op.base,
            &op.state,
            &[
                "--format",
                "json",
                "init",
                op.workspace.to_str().unwrap(),
                "--engagement",
                op.declaration.to_str().unwrap(),
            ],
        )
    };
    let value = response(&init(&op), 2);
    assert_eq!(value["error"]["code"], "SCHEMA_INVALID");
    assert_eq!(
        value["field_errors"],
        serde_json::json!([{
            "source": "engagement",
            "field": "engagement.instrument.project",
            "problem": "invalid or missing field",
        }])
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("engagement.instrument.project")
    );

    // A missing target_version, and the same refusal through --runtime.
    let text = String::from_utf8(EXAMPLE.to_vec()).unwrap();
    let without = text.replace("target_version = \"version.fixture.v1\"\n", "");
    assert_ne!(without, text);
    fs::write(&op.declaration, &without).unwrap();
    let value = response(&init(&op), 2);
    assert_eq!(
        value["field_errors"][0]["field"],
        "engagement.target_version"
    );
    let value = response(&op.init(&op.runtime), 2);
    assert_eq!(value["field_errors"][0]["source"], "engagement");
    assert_eq!(
        value["field_errors"][0]["field"],
        "engagement.target_version"
    );
    assert!(!op.operator.join("home").exists());

    // An operator label never appears in the field path.
    let labelled = text.replace("[property.orders]", "[property.orders]\nunknown_key = 1");
    fs::write(&op.declaration, &labelled).unwrap();
    let value = response(&init(&op), 2);
    let field = value["field_errors"][0]["field"].as_str().unwrap();
    assert!(field.starts_with("property.*"), "{field}");

    // engagement add refuses an invalid declaration with the field as well.
    fs::write(&op.declaration, EXAMPLE).unwrap();
    assert_eq!(response(&init(&op), 0)["ok"], true);
    let broken = op.base.join("broken.toml");
    fs::write(&broken, &without).unwrap();
    let value = response(
        &scourge(
            &op.base,
            &op.state,
            &[
                "--format",
                "json",
                "--workspace",
                op.workspace.to_str().unwrap(),
                "engagement",
                "add",
                broken.to_str().unwrap(),
                "--name",
                "second",
            ],
        ),
        2,
    );
    assert_eq!(
        value["field_errors"][0]["field"],
        "engagement.target_version"
    );
}

#[test]
fn missing_executable_is_refused_by_field() {
    let op = Operator::new();
    fs::remove_file(op.operator.join("teapot")).unwrap();
    let value = op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
    assert_eq!(value["field_errors"][0]["problem"], "is missing");
    let op = Operator::new();
    fs::remove_file(op.operator.join("investigation")).unwrap();
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.investigation",
    );
}

#[test]
fn a_named_hallpass_that_is_missing_is_refused_by_field() {
    let op = Operator::new();
    let text = op.runtime_text().replace(
        "investigation = ",
        &format!(
            "hallpass = \"{}/hallpass\"\ninvestigation = ",
            op.operator.display()
        ),
    );
    op.write_runtime(&text);
    let value = op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.hallpass",
    );
    assert_eq!(value["field_errors"][0]["problem"], "is missing");
}

#[test]
fn unpinned_executable_is_refused_before_it_runs() {
    let op = Operator::new();
    // The stand-in would leave a marker if anything executed it.
    let marker = op.base.join("ran");
    let teapot = op.operator.join("teapot");
    fs::write(
        &teapot,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    let value = op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
    assert!(
        value["field_errors"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("pinned build")
    );
    assert!(!marker.exists(), "an unpinned executable was run");
}

#[test]
fn authority_inside_the_inspected_tree_is_refused() {
    // A credential source inside the workspace tree.
    let op = Operator::new();
    fs::create_dir_all(&op.workspace).unwrap();
    let planted = op.workspace.join("alice_verify.cookie");
    fs::write(&planted, format!("{SECRET_MARK}-planted\n")).unwrap();
    fs::set_permissions(&planted, fs::Permissions::from_mode(0o600)).unwrap();
    let source = op.operator.join("creds/alice_verify");
    op.write_runtime(
        &op.runtime_text()
            .replace(source.to_str().unwrap(), planted.to_str().unwrap()),
    );
    let value = op.refused(
        &op.runtime,
        8,
        "AUTHORITY_REQUIRED",
        "credentials.alice_verify.source",
    );
    assert!(
        value["field_errors"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("inspected tree")
    );

    // A link outside the tree that resolves into it.
    let op = Operator::new();
    fs::create_dir_all(&op.workspace).unwrap();
    let planted = op.workspace.join("cookie");
    fs::write(&planted, format!("{SECRET_MARK}-linked\n")).unwrap();
    fs::set_permissions(&planted, fs::Permissions::from_mode(0o600)).unwrap();
    let source = op.operator.join("creds/bob_verify");
    fs::remove_file(&source).unwrap();
    symlink(&planted, &source).unwrap();
    op.refused(
        &op.runtime,
        8,
        "AUTHORITY_REQUIRED",
        "credentials.bob_verify.source",
    );

    // An executable, the pass, the runtime home and the runtime file itself.
    let op = Operator::new();
    fs::create_dir_all(op.workspace.join("bin")).unwrap();
    let inside = op.workspace.join("bin/teapot");
    fs::copy(op.operator.join("teapot"), &inside).unwrap();
    op.write_runtime(&op.runtime_text().replace(
        op.operator.join("teapot").to_str().unwrap(),
        inside.to_str().unwrap(),
    ));
    op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "executables.teapot");

    let op = Operator::new();
    op.write_runtime(&op.runtime_text().replace(
        &format!("home = \"{}/home\"", op.operator.display()),
        &format!("home = \"{}/home\"", op.workspace.display()),
    ));
    fs::create_dir_all(&op.workspace).unwrap();
    op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "home");

    let op = Operator::new();
    fs::create_dir_all(&op.workspace).unwrap();
    let inside = op.workspace.join("runtime.toml");
    fs::write(&inside, op.runtime_text()).unwrap();
    op.refused(&inside, 8, "AUTHORITY_REQUIRED", "--runtime");
}

#[test]
fn unsafe_or_missing_credential_sources_are_refused() {
    let op = Operator::new();
    fs::set_permissions(
        op.operator.join("creds/alice_verify"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    op.refused(
        &op.runtime,
        8,
        "AUTHORITY_REQUIRED",
        "credentials.alice_verify.source",
    );

    // Every verifier session needs a source; exploration sessions may omit one.
    let op = Operator::new();
    let text = op.runtime_text();
    let start = text.find("\n[credentials.bob_verify]").unwrap();
    let mut without = text[..start].to_owned();
    without.push('\n');
    op.write_runtime(&without);
    op.refused(&op.runtime, 3, "INPUT_REQUIRED", "credentials.bob_verify");

    let op = Operator::new();
    op.write_runtime(&format!(
        "{}\n[credentials.mallory]\ncookie = \"scourge_session\"\nsource = \"{}\"\n",
        op.runtime_text(),
        op.operator.join("creds/alice").display()
    ));
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "credentials.mallory");
}

#[test]
fn runtime_file_shape_is_refused_by_field() {
    let op = Operator::new();
    op.write_runtime(&op.runtime_text().replace(
        "[executables]\n",
        "[executables]\nplaypen = \"/usr/bin/true\"\n",
    ));
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "executables.*");

    let op = Operator::new();
    op.write_runtime(
        &op.runtime_text()
            .replace("owner = \"alice\"", "owner = \"carol\""),
    );
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "owner");

    let op = Operator::new();
    op.write_runtime(&op.runtime_text().replace(
        "origin = \"http://127.0.0.1:3000\"",
        "origin = \"http://127.0.0.1:3000/app\"",
    ));
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "origin");

    let op = Operator::new();
    fs::create_dir_all(op.operator.join("home")).unwrap();
    fs::write(op.operator.join("home/leftover"), "").unwrap();
    let out = op.init(&op.runtime);
    let value = response(&out, 2);
    assert_eq!(value["error"]["code"], "USAGE_ERROR");
    assert_eq!(value["field_errors"][0]["field"], "home");
    assert!(!op.workspace.join("scourge.toml").exists());
}

// -- Operator-declared registry entries (bn-cdn2) ----------------------------

const GADGETS: &str = r#"
[registry.resources.gadgets]
fields = { note = "memo" }
read = { method = "GET", path = "/edge/gadgets/{id}" }
create = { method = "POST", path = "/edge/gadgets" }
delete = { method = "DELETE", path = "/edge/gadgets/{id}" }
"#;

/// The example engagement with one more property that names the operator's
/// `gadgets` entry by registered reference.
fn gadgets_declaration() -> String {
    format!(
        "{}\n{}",
        String::from_utf8(EXAMPLE.to_vec()).unwrap(),
        r#"[property.gadgets]
resource = "resource.gadgets"
read = "operation.gadgets.read"
plant = { operation = "operation.gadgets.create", id_from = "selector.gadgets.response.id", fields = ["selector.gadgets.note"] }
remove = "operation.gadgets.delete"
readers = "owner"
policy = "Gadget owners may read their gadgets."
"#
    )
}

impl Operator {
    /// Run init and check a refusal whose first field error has the given
    /// source, code, exit and field; nothing may have been created.
    fn refused_at(&self, source: &str, exit: i32, code: &str, field: &str) -> Value {
        let out = self.init(&self.runtime);
        let value = response(&out, exit);
        assert_eq!(value["ok"], false, "{value}");
        assert_eq!(value["error"]["code"], code, "{value}");
        assert_eq!(value["error"]["commit_status"], "not_committed");
        assert_eq!(value["field_errors"][0]["source"], source, "{value}");
        assert_eq!(value["field_errors"][0]["field"], field, "{value}");
        assert!(!self.workspace.join("scourge.toml").exists());
        assert!(!self.operator.join("home").exists());
        value
    }
}

#[test]
fn valid_registry_entries_are_accepted_before_any_executable_is_touched() {
    // The stand-in executables are unpinned, so a run that gets past the
    // registry and the engagement's references stops at the pin check. That
    // is the first step that would stage or run anything.
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    op.write_runtime(&format!("{}{GADGETS}", op.runtime_text()));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );

    // The same entries from a file the runtime names, outside the tree.
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    let file = op.operator.join("registry.toml");
    fs::write(&file, GADGETS.replace("[registry.", "[")).unwrap();
    op.write_runtime(&format!(
        "{}\n[registry]\nfile = \"{}\"\n",
        op.runtime_text(),
        file.display()
    ));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
}

const WEBHOOK_FETCH: &str = r#"
[registry.fetches.webhook-test]
method = "POST"
path = "/edge/webhooks/test"
url_field = "url"
benign = "https://scourge-baseline.invalid/"
"#;

/// The gadgets engagement with a fetch route (docs/adr/out-of-band-observer.md).
fn fetch_declaration(operation: &str) -> String {
    format!(
        "{}\n[fetch.webhook_test]\noperation = \"{operation}\"\nfetchers = \"none\"\npolicy = \"Only the server's own webhooks may call out.\"\n",
        gadgets_declaration()
    )
}

#[test]
fn a_fetch_route_binds_from_the_registry_and_an_engagement_fetch_must_name_one() {
    // Accepted: the run stops at the first step that would run anything.
    let op = Operator::new();
    fs::write(
        &op.declaration,
        fetch_declaration("operation.webhook-test.fetch"),
    )
    .unwrap();
    op.write_runtime(&format!("{}{GADGETS}{WEBHOOK_FETCH}", op.runtime_text()));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );

    // A malformed fetch route is refused by field, before any traffic.
    let op = Operator::new();
    fs::write(
        &op.declaration,
        fetch_declaration("operation.webhook-test.fetch"),
    )
    .unwrap();
    op.write_runtime(&format!(
        "{}{GADGETS}{}",
        op.runtime_text(),
        WEBHOOK_FETCH.replace("https://scourge-baseline.invalid/", "ftp://x")
    ));
    op.refused(
        &op.runtime,
        2,
        "SCHEMA_INVALID",
        "registry.fetches.webhook-test.benign",
    );

    // An engagement fetch the registry does not register.
    let op = Operator::new();
    fs::write(
        &op.declaration,
        fetch_declaration("operation.webhook-other.fetch"),
    )
    .unwrap();
    op.write_runtime(&format!("{}{GADGETS}{WEBHOOK_FETCH}", op.runtime_text()));
    op.refused_at(
        "engagement",
        5,
        "CAPABILITY_UNAVAILABLE",
        "engagement.fetch.webhook_test.operation",
    );
}

const GADGET_PAGE: &str = r##"
[registry.pages.gadget-view]
path = "/edge/gadgets/{id}/view"
actions = [{ click = "#show" }, { wait_ms = 250 }]
"##;

/// The gadgets engagement with a stored-script surface
/// (docs/adr/browser-observer.md), with the named keys replaced.
fn script_declaration(replaced: &[(&str, &str)]) -> String {
    let mut script = [
        ("store", "operation.gadgets.create"),
        ("field", "selector.gadgets.note"),
        ("page", "operation.gadget-view.page"),
        ("remove", "operation.gadgets.delete"),
    ]
    .map(|(name, reference)| {
        let reference = replaced
            .iter()
            .find(|(key, _)| *key == name)
            .map_or(reference, |(_, value)| value);
        format!("{name} = \"{reference}\"\n")
    })
    .concat();
    script.push_str("payload = \"svg-onload\"\nscripters = \"none\"\npolicy = \"No gadget note may run script for another user.\"\n");
    format!("{}\n[script.gadget_note]\n{script}", gadgets_declaration())
}

#[test]
fn a_page_binds_from_the_registry_and_an_engagement_script_must_name_registered_keys() {
    // Accepted: the run stops at the first step that would run anything.
    let op = Operator::new();
    fs::write(&op.declaration, script_declaration(&[])).unwrap();
    op.write_runtime(&format!("{}{GADGETS}{GADGET_PAGE}", op.runtime_text()));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );

    // A malformed page is refused by field, before any traffic.
    let op = Operator::new();
    fs::write(&op.declaration, script_declaration(&[])).unwrap();
    op.write_runtime(&format!(
        "{}{GADGETS}{}",
        op.runtime_text(),
        GADGET_PAGE.replace("wait_ms = 250", "wait_ms = 9000")
    ));
    op.refused(
        &op.runtime,
        2,
        "SCHEMA_INVALID",
        "registry.pages.gadget-view.actions.[1]",
    );

    // Each key the registry does not register, named by the key.
    let widgets = [
        ("store", "operation.widgets.create"),
        ("field", "selector.widgets.note"),
        ("remove", "operation.widgets.delete"),
    ];
    for (key, replaced) in [
        ("store", &widgets[..]),
        ("field", &[("field", "selector.gadgets.title")][..]),
        ("page", &[("page", "operation.other-view.page")][..]),
    ] {
        let op = Operator::new();
        fs::write(&op.declaration, script_declaration(replaced)).unwrap();
        op.write_runtime(&format!("{}{GADGETS}{GADGET_PAGE}", op.runtime_text()));
        op.refused_at(
            "engagement",
            5,
            "CAPABILITY_UNAVAILABLE",
            &format!("engagement.script.gadget_note.{key}"),
        );
    }
}

#[test]
fn registry_entries_inside_the_inspected_tree_are_refused() {
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    fs::create_dir_all(&op.workspace).unwrap();
    let planted = op.workspace.join("registry.toml");
    fs::write(&planted, GADGETS.replace("[registry.", "[")).unwrap();
    op.write_runtime(&format!(
        "{}\n[registry]\nfile = \"{}\"\n",
        op.runtime_text(),
        planted.display()
    ));
    let value = op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "registry.file");
    assert!(
        value["field_errors"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("inspected tree")
    );

    // A link outside the tree that resolves into it.
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    fs::create_dir_all(&op.workspace).unwrap();
    let planted = op.workspace.join("registry.toml");
    fs::write(&planted, GADGETS.replace("[registry.", "[")).unwrap();
    let link = op.operator.join("registry.toml");
    symlink(&planted, &link).unwrap();
    op.write_runtime(&format!(
        "{}\n[registry]\nfile = \"{}\"\n",
        op.runtime_text(),
        link.display()
    ));
    op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "registry.file");

    // The engagement declaration is not a channel for entries either.
    let op = Operator::new();
    fs::write(
        &op.declaration,
        format!("{}{GADGETS}", gadgets_declaration()),
    )
    .unwrap();
    let out = op.init(&op.runtime);
    let value = response(&out, 2);
    assert_eq!(value["error"]["code"], "SCHEMA_INVALID");
    assert_eq!(value["field_errors"][0]["source"], "engagement");
    // An unknown table is masked, never echoed or registered.
    assert_eq!(value["field_errors"][0]["field"], "*", "{value}");
    assert!(!op.operator.join("home").exists());
}

#[test]
fn malformed_registry_entries_are_refused_by_field_before_any_traffic() {
    let cases: [(&str, String, i32, &str, &str); 9] = [
        (
            "unknown key",
            GADGETS.replace("fields = ", "playpen = 1\nfields = "),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.*",
        ),
        (
            "method type",
            GADGETS.replace("method = \"GET\"", "method = 3"),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.method",
        ),
        (
            "missing route",
            GADGETS.replace(
                "delete = { method = \"DELETE\", path = \"/edge/gadgets/{id}\" }\n",
                "",
            ),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets",
        ),
        (
            "item path",
            GADGETS.replace(
                "read = { method = \"GET\", path = \"/edge/gadgets/{id}\" }",
                "read = { method = \"GET\", path = \"/edge/other/{id}\" }",
            ),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.path",
        ),
        (
            "create method",
            GADGETS.replace("method = \"POST\"", "method = \"PUT\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.method",
        ),
        (
            "body field",
            GADGETS.replace("note = \"memo\"", "note = \"two words\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.fields.note",
        ),
        (
            "traversal",
            GADGETS.replace("path = \"/edge/gadgets\"", "path = \"/edge/../gadgets\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.path",
        ),
        (
            "compiled name",
            GADGETS.replace("gadgets", "orders"),
            2,
            "SLOT_CONFLICT",
            "registry.resources.orders",
        ),
        (
            "identity path",
            format!("{GADGETS}\n[registry.identity]\npath = \"whoami\"\n"),
            2,
            "SCHEMA_INVALID",
            "registry.identity.path",
        ),
    ];
    for (name, entries, exit, code, field) in cases {
        let op = Operator::new();
        fs::write(&op.declaration, gadgets_declaration()).unwrap();
        op.write_runtime(&format!("{}{entries}", op.runtime_text()));
        let value = op.refused(&op.runtime, exit, code, field);
        let _ = (name, value);
    }
}

#[test]
fn a_read_that_resolves_to_a_non_safe_method_is_method_refused_before_traffic() {
    for method in ["POST", "DELETE", "PUT"] {
        let op = Operator::new();
        fs::write(&op.declaration, gadgets_declaration()).unwrap();
        op.write_runtime(&format!(
            "{}{}",
            op.runtime_text(),
            GADGETS.replacen("method = \"GET\"", &format!("method = \"{method}\""), 1)
        ));
        let value = op.refused(
            &op.runtime,
            8,
            "METHOD_REFUSED",
            "registry.resources.gadgets.read.method",
        );
        assert!(
            value["field_errors"][0]["problem"]
                .as_str()
                .unwrap()
                .contains("safe"),
            "{value}"
        );
    }
}

#[test]
fn an_engagement_naming_an_unregistered_operation_is_refused_with_its_field() {
    // `gadgets` is named but no entry registers it.
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    let value = op.refused_at(
        "engagement",
        5,
        "CAPABILITY_UNAVAILABLE",
        "engagement.property.gadgets.resource",
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("engagement.property.gadgets.resource")
    );

    // The entry registers the resource but the engagement names another
    // operation and another selector.
    for (from, to, field) in [
        (
            "read = \"operation.gadgets.read\"",
            "read = \"operation.gadgets.list\"",
            "engagement.property.gadgets.read",
        ),
        (
            "remove = \"operation.gadgets.delete\"",
            "remove = \"operation.gadgets.archive\"",
            "engagement.property.gadgets.remove",
        ),
        (
            "fields = [\"selector.gadgets.note\"]",
            "fields = [\"selector.gadgets.title\"]",
            "engagement.property.gadgets.plant.fields",
        ),
    ] {
        let op = Operator::new();
        let declaration = gadgets_declaration().replace(from, to);
        assert_ne!(declaration, gadgets_declaration());
        fs::write(&op.declaration, declaration).unwrap();
        op.write_runtime(&format!("{}{GADGETS}", op.runtime_text()));
        op.refused_at("engagement", 5, "CAPABILITY_UNAVAILABLE", field);
    }

    // An identity probe the registry does not register.
    let op = Operator::new();
    fs::write(
        &op.declaration,
        String::from_utf8(EXAMPLE.to_vec()).unwrap().replacen(
            "operation.identity.probe",
            "operation.identity.whoami",
            1,
        ),
    )
    .unwrap();
    op.refused_at(
        "engagement",
        5,
        "CAPABILITY_UNAVAILABLE",
        "engagement.principal.alice.identity_probe",
    );
}

// -- Header credentials and the extended registry vocabulary (bn-x7ep) --------

/// An entry that uses the extended grammar: nested pointers, a prefix,
/// a different create collection, a write route and an alternate read.
const EXTENDED: &str = r#"
[registry.resources.gadgets]
fields = { note = "/data/memo" }
canary_prefix = "scg-"
read = { method = "GET", path = "/edge/gadgets/{id}/view/" }
create = { method = "PUT", path = "/edge/inbox", body = "json", key = "/data/slug", extra = { kind = "memo" } }
delete = { method = "DELETE", path = "/edge/gadgets/{id}/view/" }
write = { method = "PATCH", path = "/edge/gadgets/{id}/edit", fields = { note = "/data/memo" } }

[registry.resources.gadgets.alt_reads.export]
method = "GET"
path = "/edge/gadgets/{id}.json?full=1"
"#;

fn header_runtime(op: &Operator, header: &str, scheme: Option<&str>) -> String {
    let text = op.runtime_text();
    let mut block = format!("[credentials.alice_verify]\nheader = \"{header}\"\n");
    if let Some(scheme) = scheme {
        block.push_str(&format!("scheme = \"{scheme}\"\n"));
    }
    text.replace(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
        &block,
    )
}

#[test]
fn header_credentials_reach_the_pin_check_and_never_print_their_value() {
    for (header, scheme) in [
        ("Authorization", Some("Bearer")),
        ("Authorization", Some("Token")),
        ("Authorization", Some("Basic")),
        ("X-Api-Key", None),
    ] {
        let op = Operator::new();
        op.write_runtime(&header_runtime(&op, header, scheme));
        // The stand-in executables are unpinned, so a runtime that parses
        // stops at the pin check; `refused` also greps stdout and stderr
        // for every credential value.
        op.refused(
            &op.runtime,
            7,
            "DEPENDENCY_UNAVAILABLE",
            "executables.teapot",
        );
    }
}

/// The runtime with `alice_verify`'s cookie name replaced by `name`, written
/// as a TOML basic string.
fn cookie_runtime(op: &Operator, name: &str) -> String {
    let quoted = name.replace('\\', "\\\\").replace('"', "\\\"");
    op.runtime_text().replace(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
        &format!("[credentials.alice_verify]\ncookie = \"{quoted}\"\n"),
    )
}

#[test]
fn cookie_names_are_rfc_6265_tokens() {
    // bn-18wy: a login may set `app.access_token`; every token character
    // passes the schema and the runtime stops at the pin check.
    for name in [
        "app.access_token",
        "__Host-id",
        "-lead",
        "a!#$%&'*+-.^_`|~9",
    ] {
        let op = Operator::new();
        op.write_runtime(&cookie_runtime(&op, name));
        op.refused(
            &op.runtime,
            7,
            "DEPENDENCY_UNAVAILABLE",
            "executables.teapot",
        );
    }
    for name in ["", "two words", "a=b", "a;b", "a,b", "a\"b", "a:b", "(a)"] {
        let op = Operator::new();
        op.write_runtime(&cookie_runtime(&op, name));
        op.refused(
            &op.runtime,
            2,
            "SCHEMA_INVALID",
            "credentials.alice_verify.cookie",
        );
    }
}

#[test]
fn unsafe_or_malformed_credential_headers_are_refused_by_field() {
    for (header, scheme, field) in [
        ("Host", None, "credentials.alice_verify.header"),
        ("Content-Length", None, "credentials.alice_verify.header"),
        ("cookie", None, "credentials.alice_verify.header"),
        ("Transfer-Encoding", None, "credentials.alice_verify.header"),
        ("Connection", None, "credentials.alice_verify.header"),
        ("Bad Name", None, "credentials.alice_verify.header"),
        (
            "Authorization",
            Some("Bad Scheme"),
            "credentials.alice_verify.scheme",
        ),
        (
            "Authorization",
            Some("a;b"),
            "credentials.alice_verify.scheme",
        ),
    ] {
        let op = Operator::new();
        op.write_runtime(&header_runtime(&op, header, scheme));
        op.refused(&op.runtime, 2, "SCHEMA_INVALID", field);
    }
    // Exactly one of cookie and header; a scheme belongs to a header.
    let op = Operator::new();
    op.write_runtime(&op.runtime_text().replace(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\nheader = \"Authorization\"\n",
    ));
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "credentials.alice_verify");
    let op = Operator::new();
    op.write_runtime(&op.runtime_text().replace(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\nscheme = \"Bearer\"\n",
    ));
    op.refused(
        &op.runtime,
        2,
        "SCHEMA_INVALID",
        "credentials.alice_verify.scheme",
    );
    // A header value with a space is not one token.
    let op = Operator::new();
    fs::write(op.operator.join("creds/alice_verify"), "two words\n").unwrap();
    op.write_runtime(&header_runtime(&op, "Authorization", Some("Bearer")));
    op.refused(
        &op.runtime,
        2,
        "SCHEMA_INVALID",
        "credentials.alice_verify.source",
    );
}

#[test]
fn the_extended_registry_vocabulary_is_accepted_and_each_refusal_names_its_field() {
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    op.write_runtime(&format!("{}{EXTENDED}", op.runtime_text()));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );

    let cases: [(&str, String, i32, &str, &str); 9] = [
        (
            "bad pointer",
            EXTENDED.replace("key = \"/data/slug\"", "key = \"data/slug\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.key",
        ),
        (
            "bad field pointer",
            EXTENDED.replacen(
                "fields = { note = \"/data/memo\" }",
                "fields = { note = \"/data//memo\" }",
                1,
            ),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.fields.note",
        ),
        (
            "unsafe alt-read method",
            EXTENDED.replace(
                "method = \"GET\"\npath = \"/edge/gadgets/{id}.json",
                "method = \"POST\"\npath = \"/edge/gadgets/{id}.json",
            ),
            8,
            "METHOD_REFUSED",
            "registry.resources.gadgets.alt_reads.export.method",
        ),
        (
            "write without a canary field",
            EXTENDED.replace(", fields = { note = \"/data/memo\" } }\n\n", " }\n\n"),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.write.fields",
        ),
        (
            "form body on a read",
            EXTENDED.replace(
                "read = { method = \"GET\", path = \"/edge/gadgets/{id}/view/\" }",
                "read = { method = \"GET\", path = \"/edge/gadgets/{id}/view/\", body = \"form\" }",
            ),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.body",
        ),
        (
            "item path without a key",
            EXTENDED.replace(
                "/edge/gadgets/{id}/view/\" }\ncreate",
                "/edge/gadgets/view/\" }\ncreate",
            ),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.path",
        ),
        (
            "create path with a key",
            EXTENDED.replace("path = \"/edge/inbox\"", "path = \"/edge/{id}/inbox\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.path",
        ),
        (
            "prefix",
            EXTENDED.replace("canary_prefix = \"scg-\"", "canary_prefix = \"a b\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.canary_prefix",
        ),
        (
            "form body with a nested field",
            EXTENDED.replace("body = \"json\"", "body = \"form\""),
            2,
            "SCHEMA_INVALID",
            "registry.resources.gadgets.fields.note",
        ),
    ];
    for (name, entries, exit, code, field) in cases {
        let op = Operator::new();
        fs::write(&op.declaration, gadgets_declaration()).unwrap();
        op.write_runtime(&format!("{}{entries}", op.runtime_text()));
        let value = op.refused(&op.runtime, exit, code, field);
        let _ = (name, value);
    }
}

// -- Operator vocabulary round 2 (bn-1oe2) ------------------------------------

/// An entry with every round-2 addition: slash keys with a pattern and an
/// encoded placeholder, owner and treatment write routes, an alternate write.
const ROUND_TWO: &str = r#"
[registry.identity]
path = "/api/me/"
subject = "/data/login"

[registry.resources.gadgets]
fields = { note = "/body/text" }
read = { method = "GET", path = "/api/{id%}/doc" }
create = { method = "POST", path = "/api/docs", key = "/name", key_pattern = "docs/{key}", key_slashes = true, extra = { kind = "doc" } }
delete = { method = "DELETE", path = "/api/{id%}/doc" }
write = { method = "PUT", path = "/api/containers/attacker/{id}", owner_path = "/api/containers/owner/{id}", fields = { note = "/text" } }

[registry.resources.gadgets.alt_writes.audit]
method = "PATCH"
path = "/api/audit/{id}"
fields = { note = "/text" }
"#;

fn bound_to_pin_check(entries: &str) {
    let op = Operator::new();
    fs::write(&op.declaration, gadgets_declaration()).unwrap();
    op.write_runtime(&format!("{}{entries}", op.runtime_text()));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
}

#[test]
fn round_two_credentials_accept_free_schemes_raw_values_and_several_credentials() {
    // Case-sensitive and lowercase schemes, and a scheme that is not a
    // known one, reach the pin check.
    for scheme in ["bearer", "JWT", "ApiKey", "Digest"] {
        let op = Operator::new();
        op.write_runtime(&header_runtime(&op, "Authorization", Some(scheme)));
        op.refused(
            &op.runtime,
            7,
            "DEPENDENCY_UNAVAILABLE",
            "executables.teapot",
        );
    }
    // A whole value with a space inside is accepted without a scheme, and
    // refused with one, or with a space at either end.
    let op = Operator::new();
    fs::write(op.operator.join("creds/alice_verify"), "Bearer two words\n").unwrap();
    op.write_runtime(&header_runtime(&op, "Authorization", None));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
    for (text, scheme) in [
        ("two words\n", Some("Bearer")),
        (" lead\n", None),
        ("trail \n", None),
    ] {
        let op = Operator::new();
        fs::write(op.operator.join("creds/alice_verify"), text).unwrap();
        op.write_runtime(&header_runtime(&op, "Authorization", scheme));
        op.refused(
            &op.runtime,
            2,
            "SCHEMA_INVALID",
            "credentials.alice_verify.source",
        );
    }
    // A session may hold a cookie and a header together.
    let op = Operator::new();
    let creds = op.operator.join("creds");
    let also = format!(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\nalso = [{{ header = \"X-Csrf\", source = \"{}\" }}]\n",
        creds.join("bob_verify").display()
    );
    let text = op.runtime_text().replace(
        "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
        &also,
    );
    let text = text.replace(
        &format!("source = \"{}/alice_verify\"\n", creds.display()),
        "",
    );
    // The source line of the table follows the inline array.
    let text = text.replace(
        "also = [",
        &format!("source = \"{}/alice_verify\"\nalso = [", creds.display()),
    );
    op.write_runtime(&text);
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
}

#[test]
fn round_two_credential_refusals_name_the_additional_entry() {
    for (extra, field) in [
        (
            "{ header = \"Host\", source = \"SRC\" }",
            "credentials.alice_verify.also.[0].header",
        ),
        (
            "{ cookie = \"scourge_session\", source = \"SRC\" }",
            "credentials.alice_verify.also.[0]",
        ),
        (
            "{ header = \"X-A\", cookie = \"c\", source = \"SRC\" }",
            "credentials.alice_verify.also.[0]",
        ),
        (
            "{ header = \"X-A\", scheme = \"no way\", source = \"SRC\" }",
            "credentials.alice_verify.also.[0].scheme",
        ),
        (
            "{ header = \"X-A\", source = \"/nowhere/x\" }",
            "credentials.alice_verify.also.[0].source",
        ),
    ] {
        let op = Operator::new();
        let creds = op.operator.join("creds");
        let extra = extra.replace("SRC", &creds.join("bob_verify").display().to_string());
        let text = op.runtime_text().replace(
            "[credentials.alice_verify]\ncookie = \"scourge_session\"\n",
            &format!(
                "[credentials.alice_verify]\ncookie = \"scourge_session\"\nsource = \"{}/alice_verify\"\nalso = [{extra}]\n#",
                creds.display()
            ),
        );
        op.write_runtime(&text);
        let code = if field.ends_with("source") {
            "DEPENDENCY_UNAVAILABLE"
        } else {
            "SCHEMA_INVALID"
        };
        let exit = if field.ends_with("source") { 7 } else { 2 };
        op.refused(&op.runtime, exit, code, field);
    }
}

#[test]
fn round_two_registry_vocabulary_is_accepted_and_each_refusal_names_its_field() {
    bound_to_pin_check(ROUND_TWO);
    // Two entries share a create collection when their creates differ.
    let shared = format!(
        "{ROUND_TWO}\n[registry.resources.widgets]\nfields = {{ note = \"/body/text\" }}\nread = {{ method = \"GET\", path = \"/api/w/{{id}}\" }}\ncreate = {{ method = \"POST\", path = \"/api/docs\", key = \"/name\", key_slashes = true, extra = {{ kind = \"widget\" }} }}\ndelete = {{ method = \"DELETE\", path = \"/api/w/{{id}}\" }}\n"
    );
    bound_to_pin_check(&shared);

    let same_create = shared.replace("kind = \"widget\"", "kind = \"doc\"");
    let cases: Vec<(&str, String, &str, &str)> = vec![
        (
            "identical shared create",
            same_create,
            "SLOT_CONFLICT",
            "registry.resources.widgets.create.path",
        ),
        (
            "key pattern without a slot",
            ROUND_TWO.replace("docs/{key}", "docs/"),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.key_pattern",
        ),
        (
            "key pattern with two slots",
            ROUND_TWO.replace("docs/{key}", "{key}/{key}"),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.key_pattern",
        ),
        (
            "key slashes on a read",
            ROUND_TWO.replace(
                "read = { method = \"GET\", path = \"/api/{id%}/doc\" }",
                "read = { method = \"GET\", path = \"/api/{id%}/doc\", key_slashes = true }",
            ),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.key_slashes",
        ),
        (
            "owner path on a create",
            ROUND_TWO.replace(
                "key_slashes = true, extra",
                "key_slashes = true, owner_path = \"/api/x/{id}\", extra",
            ),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.create.owner_path",
        ),
        (
            "owner path without a key",
            ROUND_TWO.replace("/api/containers/owner/{id}", "/api/containers/owner"),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.write.owner_path",
        ),
        (
            "owner path traversal",
            ROUND_TWO.replace("/api/containers/owner/{id}", "/api/../owner/{id}"),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.write.owner_path",
        ),
        (
            "alt write method",
            ROUND_TWO.replace("method = \"PATCH\"", "method = \"DELETE\""),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.alt_writes.audit.method",
        ),
        (
            "alt write without canary field",
            ROUND_TWO.replace(
                "path = \"/api/audit/{id}\"\nfields = { note = \"/text\" }",
                "path = \"/api/audit/{id}\"\nfields = {}",
            ),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.alt_writes.audit.fields",
        ),
        (
            "alt write that repeats the write",
            ROUND_TWO
                .replace("method = \"PATCH\"", "method = \"PUT\"")
                .replace("/api/audit/{id}", "/api/containers/attacker/{id}")
                .replace(
                    "path = \"/api/containers/attacker/{id}\"\nfields",
                    "path = \"/api/containers/attacker/{id}\"\nowner_path = \"/api/containers/owner/{id}\"\nfields",
                ),
            "SLOT_CONFLICT",
            "registry.resources.gadgets.alt_writes.audit.path",
        ),
        (
            "two placeholders",
            ROUND_TWO.replace("/api/{id%}/doc\" }\ncreate", "/api/{id%}/{id}\" }\ncreate"),
            "SCHEMA_INVALID",
            "registry.resources.gadgets.read.path",
        ),
        (
            "identity path with a key",
            ROUND_TWO.replace("path = \"/api/me/\"", "path = \"/api/{id}/me\""),
            "SCHEMA_INVALID",
            "registry.identity.path",
        ),
        (
            "identity path traversal",
            ROUND_TWO.replace("path = \"/api/me/\"", "path = \"/api/../me\""),
            "SCHEMA_INVALID",
            "registry.identity.path",
        ),
    ];
    for (name, entries, code, field) in cases {
        let op = Operator::new();
        fs::write(&op.declaration, gadgets_declaration()).unwrap();
        op.write_runtime(&format!("{}{entries}", op.runtime_text()));
        let value = op.refused(&op.runtime, 2, code, field);
        let _ = (name, value);
    }
}

// -- The exploration project of an isolated engagement (bn-2wdm) -------------

/// The example engagement requiring isolated custody, with an `[exploration]`
/// table naming an initialized Teapot project and its home under `explore/`.
fn isolated_with_exploration(op: &Operator, table: &str) {
    let isolated = String::from_utf8(EXAMPLE.to_vec()).unwrap().replace(
        "required_custody = \"shared\"",
        "required_custody = \"isolated\"",
    );
    fs::write(&op.declaration, isolated).unwrap();
    let explore = op.base.join("explore");
    fs::create_dir_all(explore.join("project/.teapot")).unwrap();
    fs::create_dir_all(explore.join("run")).unwrap();
    op.write_runtime(&format!("{}{table}", op.runtime_text()));
}

fn exploration_table(project: &Path, home: &Path) -> String {
    format!(
        "\n[exploration]\nproject = \"{}\"\nhome = \"{}\"\n",
        project.display(),
        home.display()
    )
}

#[test]
fn an_isolated_exploration_project_is_accepted_before_any_executable_is_touched() {
    let op = Operator::new();
    let explore = op.base.join("explore");
    let table = format!(
        "{}runtime_dir = \"{}\"\n",
        exploration_table(&explore.join("project"), &explore),
        explore.join("run").display()
    );
    isolated_with_exploration(&op, &table);
    // Accepted: the next refusal is the stand-in Teapot's pin check.
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "executables.teapot",
    );
}

#[test]
fn exploration_project_refusals_name_the_field() {
    // Shared custody explores in the bound project: no exploration table.
    let op = Operator::new();
    let explore = op.base.join("explore");
    fs::create_dir_all(explore.join("project/.teapot")).unwrap();
    op.write_runtime(&format!(
        "{}{}",
        op.runtime_text(),
        exploration_table(&explore.join("project"), &explore)
    ));
    let value = op.refused(&op.runtime, 2, "SCHEMA_INVALID", "exploration");
    assert!(
        value["field_errors"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("isolated engagement only")
    );

    // Missing, and not an initialized Teapot project.
    let op = Operator::new();
    let explore = op.base.join("explore");
    isolated_with_exploration(&op, &exploration_table(&explore.join("absent"), &explore));
    op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "exploration.project",
    );
    let op = Operator::new();
    let explore = op.base.join("explore");
    isolated_with_exploration(&op, &exploration_table(&explore.join("run"), &explore));
    let value = op.refused(
        &op.runtime,
        7,
        "DEPENDENCY_UNAVAILABLE",
        "exploration.project",
    );
    assert_eq!(
        value["field_errors"][0]["problem"],
        "is not an initialized Teapot project"
    );

    // Around the verifier's runtime home, where Scourge provisions the
    // verifier's own project.
    let op = Operator::new();
    let explore = op.base.join("explore");
    isolated_with_exploration(
        &op,
        &exploration_table(&explore.join("project"), &op.operator),
    );
    op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "exploration.home");

    // Inside the inspected tree.
    let op = Operator::new();
    let planted = op.workspace.join("explore");
    fs::create_dir_all(planted.join(".teapot")).unwrap();
    isolated_with_exploration(&op, &exploration_table(&planted, &op.base.join("explore")));
    op.refused(&op.runtime, 8, "AUTHORITY_REQUIRED", "exploration.project");

    // Relative, and an unknown key in the table.
    let op = Operator::new();
    isolated_with_exploration(
        &op,
        "\n[exploration]\nproject = \"explore/project\"\nhome = \"explore\"\n",
    );
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "exploration.project");
    let op = Operator::new();
    let explore = op.base.join("explore");
    isolated_with_exploration(
        &op,
        &format!(
            "{}control_socket = \"/x\"\n",
            exploration_table(&explore.join("project"), &explore)
        ),
    );
    op.refused(&op.runtime, 2, "SCHEMA_INVALID", "exploration.*");
}
