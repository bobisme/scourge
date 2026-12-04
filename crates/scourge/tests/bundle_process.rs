//! `scourge bundle check` as a recipient runs it: the stock binary, no
//! workspace, no operator binding, an empty environment. The bundle is the
//! checked-in `fixtures/contracts/bundle/complete`, exported from a genuine
//! record (see `crates/scourge-core/src/bundle/check_tests.rs`).

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use scourge_core::canonical::Sha256Digest;
use serde_json::{Value, json};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/contracts/bundle/complete"
);

/// A private copy of the complete bundle.
fn copy_bundle(into: &Path) -> PathBuf {
    let root = into.join("bundle");
    let files = root.join("files/sha256");
    fs::create_dir_all(&files).unwrap();
    fs::copy(
        Path::new(FIXTURE).join("manifest.json"),
        root.join("manifest.json"),
    )
    .unwrap();
    for entry in fs::read_dir(Path::new(FIXTURE).join("files/sha256")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), files.join(entry.file_name())).unwrap();
    }
    root
}

fn scourge(cwd: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_scourge"));
    command
        .env_clear()
        .env("XDG_STATE_HOME", cwd.join("state never created"))
        .current_dir(cwd)
        .args(args);
    command
}

fn json(output: &Output, exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// The manifest entry of the first file cited only as a flow.
fn flow_path(root: &Path) -> String {
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
    manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["channels"] == serde_json::json!(["flow"]))
        .unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_recipient_checks_the_complete_bundle_without_a_workspace() {
    let directory = tempfile::tempdir().unwrap();
    let root = copy_bundle(directory.path());
    let path = root.to_str().unwrap();
    let response = json(
        &scourge(
            directory.path(),
            &["--format", "json", "bundle", "check", path],
        )
        .output()
        .unwrap(),
        0,
    );
    assert_eq!(response["ok"], true);
    assert_eq!(response["command"], "bundle check");
    assert_eq!(response["result"], "checked");
    assert_eq!(response["effects"], "none");
    assert_eq!(response["workspace"], Value::Null);
    let check = &response["bundle_check"];
    assert_eq!(check["schema"], "scourge.bundle-check.v1");
    assert_eq!(check["integrity"]["status"], "passed");
    assert_eq!(check["provenance"]["status"], "unestablished");
    assert_eq!(check["provenance"]["reason"], "unsigned");
    let record = &check["findings"][0]["records"][0];
    assert_eq!(record["reevaluation"], "agreed");
    let pinned = Sha256Digest::of(b"genuine operator registry");
    assert_eq!(record["operator_registry_digest"], json!(pinned));
    assert!(
        record["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|obligation| obligation["inspectability"] == "checkable")
    );
    // Nothing was created where a workspace or binding would live.
    assert!(!directory.path().join("state never created").exists());

    // The text form names the three results and the historical status.
    let text = scourge(directory.path(), &["bundle", "check", path])
        .output()
        .unwrap();
    assert!(text.status.success(), "{text:?}");
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.contains(&format!("operator registry  {}\n", pinned.as_str())),
        "{text}"
    );
    for line in [
        "integrity  passed\n",
        "provenance  unestablished  unsigned\n",
        "snapshot  current  coordination 11  chain record-test#1 head ",
        " registry ",
        "finding  L-record-test  verified  as stated at the snapshot\n",
        "record  V-5c0f1e2d3c4b5a69788796a5b4c3d2e1  reevaluation agreed\n",
        "obligation  observation  checkable\n",
        "evidence  flow  shipped  13\n",
        "custody  ",
        "effects  ",
        "claim  property ",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
    // The recipient's `--without-oracle` says what it could not re-evaluate
    // and exits 0: integrity is intact (F-45, bn-1td).
    let bare = scourge(
        directory.path(),
        &["bundle", "check", path, "--without-oracle"],
    )
    .output()
    .unwrap();
    assert!(bare.status.success(), "{bare:?}");
    let bare = String::from_utf8(bare.stdout).unwrap();
    for line in [
        "integrity  passed\n",
        "reevaluation not run\n",
        "obligation  oracle  uncheckable  recorded oracle version not installed\n",
        "obligation  claim  checkable\n",
    ] {
        assert!(bare.contains(line), "{line:?} in {bare}");
    }
    assert!(!bare.contains("reevaluation agreed"), "{bare}");
}

#[test]
fn integrity_failures_exit_six_and_unreadable_bundles_are_usage_errors() {
    let directory = tempfile::tempdir().unwrap();
    let root = copy_bundle(directory.path());
    let path = root.to_str().unwrap();
    let flow = flow_path(&root);
    fs::remove_file(root.join(&flow)).unwrap();
    let response = json(
        &scourge(directory.path(), &["--json", "bundle", "check", path])
            .output()
            .unwrap(),
        6,
    );
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"]["code"], "INTEGRITY_FAILURE");
    let check = &response["bundle_check"];
    assert_eq!(check["integrity"]["status"], "failed");
    assert_eq!(
        check["integrity"]["failures"],
        serde_json::json!([{"kind": "missing_file", "subject": flow}])
    );
    assert_eq!(check["provenance"]["status"], "unestablished");
    let text = scourge(directory.path(), &["bundle", "check", path])
        .output()
        .unwrap();
    assert_eq!(text.status.code(), Some(6));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains(&format!("failure  missing_file  {flow}\n"))
    );
    assert!(
        String::from_utf8(text.stderr)
            .unwrap()
            .starts_with("INTEGRITY_FAILURE  ")
    );

    fs::write(root.join("manifest.json.new"), b"{\"schema\":").unwrap();
    fs::rename(root.join("manifest.json.new"), root.join("manifest.json")).unwrap();
    for args in [
        &["--json", "bundle", "check", path][..],
        &[
            "--json",
            "bundle",
            "check",
            directory.path().to_str().unwrap(),
        ],
        &["--json", "bundle", "check"],
        &["--json", "bundle"],
        &["--json", "--workspace", path, "bundle", "check", path],
    ] {
        let response = json(&scourge(directory.path(), args).output().unwrap(), 2);
        assert_eq!(response["error"]["code"], "USAGE_ERROR", "{args:?}");
        assert_eq!(response["effects"], "none");
    }
}

/// Plan §10.2 and INV-15: the check runs nothing from the bundle and sends no
/// traffic. The Linux guard kills the process on any socket or process
/// creation syscall and reports any open of a watched path.
#[cfg(target_os = "linux")]
#[test]
fn the_check_executes_nothing_and_sends_nothing() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = tempfile::tempdir().unwrap();
    let guard = directory.path().join("read guard");
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&guard)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/read_guard.c"))
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{compiled:?}");
    let guarded = |watched: &[&Path], program: &Path| {
        let mut command = Command::new(&guard);
        command
            .env_clear()
            .current_dir(directory.path())
            .args(watched)
            .arg("--")
            .arg(program);
        command
    };

    // The guard is not vacuous: a child process or a socket kills the child.
    let shell = guarded(&[], Path::new("/bin/sh"))
        .args(["-c", "/bin/true; exit 0"])
        .output()
        .unwrap();
    assert_eq!(shell.status.code(), Some(125), "{shell:?}");

    // A bundle carrying an executable hook, and a promised path that is a
    // symlink to a file outside the bundle holding the right bytes.
    let root = copy_bundle(directory.path());
    let hook = root.join("check-hook.sh");
    fs::write(&hook, "#!/bin/sh\ntouch hook-ran\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    for entry in fs::read_dir(root.join("files/sha256")).unwrap() {
        fs::set_permissions(entry.unwrap().path(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let binary = Path::new(env!("CARGO_BIN_EXE_scourge"));
    let check = |root: &Path, watched: &[&Path], exit: i32| {
        let output = guarded(watched, binary)
            .args(["--format", "json", "bundle", "check"])
            .arg(root)
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("read guard"),
            "{output:?}"
        );
        json(&output, exit)
    };
    let response = check(&root, &[&hook], 0);
    assert_eq!(response["bundle_check"]["integrity"]["status"], "passed");
    assert_eq!(
        response["bundle_check"]["findings"][0]["records"][0]["reevaluation"],
        "agreed"
    );

    let outside = directory.path().join("outside flow");
    let flow = flow_path(&root);
    fs::rename(root.join(&flow), &outside).unwrap();
    symlink(&outside, root.join(&flow)).unwrap();
    let response = check(&root, &[&hook, &outside], 6);
    assert_eq!(
        response["bundle_check"]["integrity"]["failures"],
        serde_json::json!([{"kind": "unsafe_file", "subject": flow}])
    );
    assert!(!directory.path().join("hook-ran").exists());
    assert!(!root.join("hook-ran").exists());
}

const FIXTURE_V2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/contracts/bundle/redacted-v2"
);

/// A private copy of a checked-in bundle tree.
fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// bn-3d3o: the checked-in v2 bundle, whose flows carry two declared values
/// redacted in place, re-evaluates every obligation with the stock binary,
/// vouches for its report view, and a tampered redacted original fails with a
/// named reason.
#[test]
fn a_recipient_rechecks_flows_redacted_in_place_and_sees_tampering() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("bundle");
    copy_tree(Path::new(FIXTURE_V2), &root);
    let path = root.to_str().unwrap();
    let response = json(
        &scourge(directory.path(), &["--json", "bundle", "check", path])
            .output()
            .unwrap(),
        0,
    );
    let check = &response["bundle_check"];
    assert_eq!(check["integrity"]["status"], "passed");
    assert_eq!(check["views"], json!(["report/snapshot.md"]));
    let finding = &check["findings"][0];
    assert_eq!(
        finding["stated_at_snapshot"]["caveat"]["code"],
        "shared_custody"
    );
    let record = &finding["records"][0];
    assert_eq!(record["reevaluation"], "agreed");
    assert_eq!(record["over_redacted_originals"], true);
    assert!(
        record["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|obligation| obligation["inspectability"] == "checkable")
    );
    let text = scourge(directory.path(), &["bundle", "check", path])
        .output()
        .unwrap();
    assert!(text.status.success(), "{text:?}");
    let text = String::from_utf8(text.stdout).unwrap();
    for line in [
        "record  V-5c0f1e2d3c4b5a69788796a5b4c3d2e1  reevaluation agreed  over redacted originals\n",
        "evidence  flow  redacted in place  13\n",
        "evidence  identity_probe  redacted in place  4\n",
        "obligation  capability  checkable\n",
        "obligation  reproduction  checkable\n",
        "caveat  shared_custody  ",
        "view  report/snapshot.md  vouched\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }

    // One byte of a redacted original changed under its promised digest.
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("manifest.json")).unwrap()).unwrap();
    let redacted = manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["form"] == "redacted_in_place")
        .unwrap()["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut bytes = fs::read(root.join(&redacted)).unwrap();
    bytes[0] ^= 1;
    fs::remove_file(root.join(&redacted)).unwrap();
    fs::write(root.join(&redacted), bytes).unwrap();
    let text = scourge(directory.path(), &["bundle", "check", path])
        .output()
        .unwrap();
    assert_eq!(text.status.code(), Some(6), "{text:?}");
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(
        stdout.contains(&format!("failure  digest_mismatch  {redacted}\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains("obligation  oracle  uncheckable  "),
        "{stdout}"
    );
}
