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
