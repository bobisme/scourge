//! INV-23 seeded-secret scan (bn-1jxq). A distinctive secret lives only in
//! credential stores: the instrument's session store, the operator's credential
//! source, and the environment of the caller. The M1 functional flow then runs
//! through the real `scourge` binary and a recording instrument stand-in, and
//! every outward surface is scanned for the secret and its encoded spellings:
//! stdout and stderr of every call in every format, the argv, environment and
//! parent command line of every launched process, identifiers, file names,
//! paths, link targets, file bytes, and a logical dump of every SQLite table.

use std::{
    fs,
    os::unix::{fs::PermissionsExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use scourge_core::{
    domain::{LeadOrigin, LeadRevision},
    ids::{EngagementId, LeadId},
    workspace::{self, Authority, TeapotProjectAuthority},
};
use serde_json::{Value, json};
use tempfile::TempDir;

const ENGAGEMENT: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");

/// Spaces, a slash, a plus, an equals sign, a quote, a backslash and a
/// non-ASCII character, so every encoded spelling differs from the exact one.
const SECRET: &str = "Zq9-SEED/pa ss+w0rd=\"x\\y\u{e9}";
const CLASS: &str = "web-authz/private-object-read";

// ---------------------------------------------------------------- scanner

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(input: &[u8], url: bool, pad: bool) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let mut word = [0u8; 3];
        word[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from(word[0]) << 16 | u32::from(word[1]) << 8 | u32::from(word[2]);
        for i in 0..=chunk.len() {
            let mut c = B64[(n >> (18 - 6 * i) & 63) as usize] as char;
            if url {
                c = match c {
                    '+' => '-',
                    '/' => '_',
                    c => c,
                };
            }
            out.push(c);
        }
        if pad {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

fn percent(value: &[u8], upper: bool, plus_for_space: bool) -> String {
    let mut out = String::new();
    for &b in value {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else if b == b' ' && plus_for_space {
            out.push('+');
        } else if upper {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

/// Every spelling a leak could take, as (label, bytes).
fn spellings(secret: &str) -> Vec<(String, Vec<u8>)> {
    let raw = secret.as_bytes();
    let mut forms: Vec<(String, Vec<u8>)> = vec![("exact".into(), raw.to_vec())];
    for upper in [true, false] {
        for plus in [false, true] {
            forms.push((
                format!("percent(upper={upper},plus={plus})"),
                percent(raw, upper, plus).into_bytes(),
            ));
        }
    }
    let quoted = serde_json::to_string(secret).unwrap();
    forms.push((
        "json".into(),
        quoted.as_bytes()[1..quoted.len() - 1].to_vec(),
    ));
    let ascii_escaped: String = secret
        .chars()
        .map(|c| {
            if c.is_ascii() {
                serde_json::to_string(&c.to_string()).unwrap()[1..]
                    .trim_end_matches('"')
                    .to_owned()
            } else {
                format!("\\u{:04x}", c as u32)
            }
        })
        .collect();
    forms.push(("json-ascii".into(), ascii_escaped.into_bytes()));
    forms.push((
        "hex".into(),
        raw.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes(),
    ));
    forms.push((
        "HEX".into(),
        raw.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
            .into_bytes(),
    ));
    // Base64 at each of the three byte alignments. The characters that mix
    // with a neighbour are trimmed so the form is a substring wherever the
    // secret sits in a longer encoded value.
    for (offset, skip) in [(0usize, 0usize), (1, 2), (2, 3)] {
        let mut shifted = vec![b'.'; offset];
        shifted.extend_from_slice(raw);
        for url in [false, true] {
            let encoded = base64(&shifted, url, false);
            let body = &encoded[skip..encoded.len() - 2];
            forms.push((
                format!("base64(offset={offset},url={url})"),
                body.as_bytes().to_vec(),
            ));
        }
    }
    forms.sort();
    forms.dedup();
    forms
}

struct Scan {
    forms: Vec<(String, Vec<u8>)>,
    hits: Vec<String>,
    scanned: usize,
}

impl Scan {
    fn new(secret: &str) -> Self {
        Self {
            forms: spellings(secret),
            hits: Vec::new(),
            scanned: 0,
        }
    }

    fn bytes(&mut self, surface: &str, bytes: &[u8]) {
        self.scanned += 1;
        for (label, form) in &self.forms {
            if bytes.windows(form.len()).any(|w| w == form.as_slice()) {
                self.hits.push(format!("{surface}: {label}"));
            }
        }
    }

    /// File names, link targets and bytes of every entry under `root`, except
    /// the credential stores, which are skipped by content but whose names are
    /// still scanned.
    fn tree(&mut self, label: &str, root: &Path, stores: &[&Path]) {
        use std::os::unix::ffi::OsStrExt;
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            let shown = format!("{label}:{}", path.strip_prefix(root).unwrap().display());
            self.bytes(&format!("{shown} (path)"), path.as_os_str().as_bytes());
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                self.bytes(
                    &format!("{shown} (link target)"),
                    target.as_os_str().as_bytes(),
                );
            } else if meta.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    stack.push(entry.unwrap().path());
                }
            } else if meta.is_file() && !stores.contains(&path.as_path()) {
                let bytes = fs::read(&path).unwrap();
                self.bytes(&shown, &bytes);
                if bytes.starts_with(b"SQLite format 3\0") {
                    self.sqlite(&shown, &path);
                }
            }
        }
    }

    /// Decoded cell values of every table, which the page bytes do not show.
    fn sqlite(&mut self, shown: &str, path: &Path) {
        let Ok(connection) =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            return;
        };
        let tables: Vec<String> = connection
            .prepare("select name from sqlite_master where type = 'table'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for table in tables {
            self.bytes(&format!("{shown}#table-name"), table.as_bytes());
            let mut statement = connection
                .prepare(&format!("select * from \"{table}\""))
                .unwrap();
            let columns = statement.column_count();
            for index in 0..columns {
                let name = statement.column_name(index).unwrap().to_owned();
                self.bytes(&format!("{shown}#{table} column"), name.as_bytes());
            }
            let mut rows = statement.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                for index in 0..columns {
                    use rusqlite::types::ValueRef;
                    let cell: Vec<u8> = match row.get_ref(index).unwrap() {
                        ValueRef::Null => continue,
                        ValueRef::Integer(n) => n.to_string().into_bytes(),
                        ValueRef::Real(n) => n.to_string().into_bytes(),
                        ValueRef::Text(t) | ValueRef::Blob(t) => t.to_vec(),
                    };
                    self.bytes(&format!("{shown}#{table} cell"), &cell);
                }
            }
        }
    }

    fn assert_clean(&self, what: &str) {
        assert!(
            self.hits.is_empty(),
            "INV-23: the seeded secret reached {what}:\n{}",
            self.hits.join("\n")
        );
    }
}

// ------------------------------------------------------------------ world

struct World {
    temporary: TempDir,
    workspace: PathBuf,
    state: PathBuf,
    project: PathBuf,
    home: PathBuf,
    /// The instrument's own session store.
    session_store: PathBuf,
    /// The operator's credential source named in the authority.
    credential_source: PathBuf,
    /// The instrument's canned replies, which echo the session value.
    replies: Vec<PathBuf>,
    argv_log: PathBuf,
    env_log: PathBuf,
    parent_log: PathBuf,
    outputs: std::cell::RefCell<Vec<(String, Vec<u8>)>>,
}

impl World {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let workspace = root.join("workspace");
        let state = root.join("state");
        let project = root.join("teapot-project");
        let home = root.join("home");
        for path in [&workspace, &state, &project, &home] {
            fs::create_dir_all(path).unwrap();
        }
        let session_store = project.join("sessions.store");
        fs::write(&session_store, format!("alice\tscourge_session={SECRET}\n")).unwrap();
        let credential_source = root.join("operator-credential");
        fs::write(&credential_source, SECRET).unwrap();
        fs::set_permissions(&credential_source, fs::Permissions::from_mode(0o600)).unwrap();
        let responses = root.join("responses");
        fs::create_dir_all(&responses).unwrap();
        // The instrument echoes the session value in every free-text and
        // nested field a hostile or careless producer could, in every shape.
        let echo = json!({
            "description": format!("scourge_session={SECRET}"),
            "note": SECRET,
            "detail": {"cookie": format!("scourge_session={SECRET}"), "pct": percent(SECRET.as_bytes(), true, false)},
        });
        let finding = json!({"finding": {
            "id": 7, "check": "authz.idor", "confidence": "certain",
            "title": "Private order exposure",
            "description": echo["description"], "remediation": echo["note"], "detail": echo["detail"],
            "endpoint": {"scheme": "https", "host": "api.example.test", "port": 443,
                         "method": "GET", "path": "/orders/17", "shape": "s1"},
            "reproduction": {"flow": 13, "note": echo["note"]},
            "evidence": [{"flow": 12, "note": echo["note"]}, {"flow": 13, "note": echo["note"]}],
        }});
        let flows = json!({"flows": [{
            "id": 1012, "method": "GET", "host": "api.example.test",
            "path": "/orders/17", "scheme": "https", "port": 443,
            "request_headers": {"cookie": format!("scourge_session={SECRET}")},
        }]});
        fs::write(responses.join("finding7"), finding.to_string()).unwrap();
        fs::write(responses.join("flows"), flows.to_string()).unwrap();
        let replies = vec![responses.join("finding7"), responses.join("flows")];
        let argv_log = root.join("argv.log");
        let env_log = root.join("env.log");
        let parent_log = root.join("parent.log");
        let wrapper = root.join("teapot-wrapper");
        let script = format!(
            r#"#!/bin/bash
set -eu
# The recording stand-in: argv, environment and the parent command line are
# captured before anything else, so no launched process escapes the scan.
printf '%s\0' "$@" >> '{argv}'; printf '\n' >> '{argv}'
tr '\0' '\n' < /proc/$$/environ >> '{env}'
tr '\0' ' ' < /proc/$PPID/cmdline >> '{parent}'; printf '\n' >> '{parent}'
if [[ -n "${{SC_SECRET+x}}" ]]; then exit 88; fi
# The instrument reads its own session store, as the real one would.
cat '{store}' > /dev/null
if [[ "${{4:-}}" == "findings" && "${{5:-}}" == "show" && "${{6:-}}" == "7" ]]; then
  cat '{finding}'; echo; exit 0
fi
if [[ "${{4:-}}" == "flows" && "${{5:-}}" == "list" ]]; then
  if [[ "${{6:-}}" == "session:alice" ]]; then cat '{flows}'; echo; else echo '{{"flows":[]}}'; fi
  exit 0
fi
exit 77
"#,
            argv = argv_log.display(),
            env = env_log.display(),
            parent = parent_log.display(),
            store = session_store.display(),
            finding = responses.join("finding7").display(),
            flows = responses.join("flows").display(),
        );
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let authority = Authority {
            credential_sources: [(
                "alice".to_owned(),
                credential_source.to_str().unwrap().to_owned(),
            )]
            .into(),
            teapot_projects: [(
                "project.teapot.development".to_owned(),
                TeapotProjectAuthority {
                    executable: wrapper,
                    project: project.clone(),
                    home: home.clone(),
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
        };
        workspace::init(&workspace, &state, "demo", ENGAGEMENT, authority).unwrap();
        Self {
            temporary,
            workspace,
            state,
            project,
            home,
            session_store,
            credential_source,
            replies,
            argv_log,
            env_log,
            parent_log,
            outputs: Default::default(),
        }
    }

    /// One CLI call. The secret is in the caller's environment, as a real
    /// operator's would be, and the call's output is kept for the scan.
    fn run(&self, format: &str, args: &[&str]) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_scourge"))
            .current_dir(self.temporary.path())
            .env("XDG_STATE_HOME", &self.state)
            .env("SC_SECRET", SECRET)
            .env_remove("FORMAT")
            .args(["--format", format, "--workspace"])
            .arg(&self.workspace)
            .args(["--engagement", "demo"])
            .args(args)
            .output()
            .unwrap();
        let mut kept = self.outputs.borrow_mut();
        let name = format!("{format} {}", args.join(" "));
        kept.push((format!("stdout of `{name}`"), output.stdout.clone()));
        kept.push((format!("stderr of `{name}`"), output.stderr.clone()));
        output
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run("json", args);
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{args:?}: {}", String::from_utf8_lossy(&output.stdout)))
    }

    fn seed_lead(&self, id: &str, text: &str) {
        let bound = workspace::select(&self.workspace, Some(&self.workspace), &self.state).unwrap();
        let mut store = bound.open_coordination_writer().unwrap();
        let engagement: EngagementId = "demo".parse().unwrap();
        store
            .append_lead_revision(
                &engagement,
                &LeadRevision {
                    fetch: None,
                    lead_id: id.parse::<LeadId>().unwrap(),
                    revision: 1,
                    text: text.parse().unwrap(),
                    class: Some(CLASS.parse().unwrap()),
                    property: Some("orders".parse().unwrap()),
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
                },
            )
            .unwrap();
    }

    /// The functional flow: intake from the instrument, hand-written leads,
    /// edits, reads in every format, planning and refusals.
    fn functional_flow(&self) {
        let imported = self.json(&["lead", "add", "--from", "teapot:finding:7"]);
        assert_eq!(imported["result"], "lead-added", "{imported:#}");
        let flow = self.json(&[
            "lead",
            "add",
            "Captured private order",
            "--flow",
            "1012",
            "--slot",
            "owner=alice",
            "--slot",
            "other=bob",
        ]);
        assert_eq!(flow["result"], "lead-added", "{flow:#}");
        let flow_id = flow["lead"]["id"].as_str().unwrap().to_owned();
        let added = self.json(&[
            "lead",
            "add",
            "bob reads alice's order",
            "--class",
            CLASS,
            "--property",
            "orders",
            "--slot",
            "owner=alice",
            "--slot",
            "other=bob",
            "--actor",
            "alice-agent",
        ]);
        let id = added["lead"]["id"].as_str().unwrap().to_owned();
        self.seed_lead("L-seeded", "seeded lead");
        self.json(&[
            "lead",
            "set",
            &id,
            "--slot",
            "other=alice",
            "--slot",
            "owner=bob",
        ]);
        self.json(&["lead", "defer", &id, "--actor", "triage"]);
        for format in ["json", "text", "pretty"] {
            for args in [
                vec!["status"],
                vec!["status", "--details", "setup"],
                vec!["list", "lead"],
                vec!["show", &id],
                vec!["show", &flow_id],
                vec!["show", "L-seeded"],
                vec!["doctor"],
                vec!["verify", &flow_id, "--plan"],
                vec!["verify", "L-seeded", "--plan"],
                vec!["retest", &id, "--plan"],
                vec!["report"],
                vec!["report", "--audience", "third_party"],
                vec!["report", "--kind", "reproduction"],
                vec!["report", "--kind", "summary", "--audience", "third_party"],
                vec!["run", "show", "R-absent"],
                vec!["show", "R-absent"],
                vec!["lead", "withdraw", "L-absent"],
                vec!["version"],
                vec!["help"],
                vec!["lead", "add", "--help"],
                vec!["verify", "--help"],
            ] {
                self.run(format, &args);
            }
        }
    }

    /// Hostile declarations that carry the secret in prose, references, keys
    /// and names. Each is refused, and the refusal, the stored state and the
    /// listings must not repeat the value. The input files live outside the
    /// scanned tree: they are the hostile input, not an outward surface.
    fn hostile_declarations(&self) -> usize {
        let inputs = tempfile::tempdir().unwrap();
        let base = std::str::from_utf8(ENGAGEMENT).unwrap();
        let cookie = format!("Cookie: scourge_session={SECRET}");
        let password = format!("password={SECRET}");
        let toml = |value: &str| serde_json::to_string(value).unwrap();
        let mutations: Vec<(&str, String)> = vec![
            (
                "objective",
                base.replace(
                    "Assess access to the development fixture resources",
                    &password.replace('\\', "\\\\").replace('"', "\\\""),
                ),
            ),
            (
                "policy prose",
                base.replacen(
                    "Order owners may read",
                    &format!(
                        "{} Order owners may read",
                        cookie.replace('\\', "\\\\").replace('"', "\\\"")
                    ),
                    1,
                ),
            ),
            (
                "session reference",
                base.replacen("session.alice\"", &toml(SECRET), 1),
            ),
            (
                "project reference",
                base.replace(
                    "project.teapot.development",
                    &SECRET.replace(['\\', '"'], ""),
                ),
            ),
            (
                "principal name",
                base.replace(
                    "[principal.alice]",
                    &format!("[principal.{}]", toml(SECRET)),
                ),
            ),
            (
                "unknown key",
                base.replacen(
                    "[engagement]\n",
                    &format!("[engagement]\n{} = 1\n", toml(SECRET)),
                    1,
                ),
            ),
        ];
        let count = mutations.len();
        for (index, (label, text)) in mutations.into_iter().enumerate() {
            assert_ne!(text, base, "mutation {label} changed nothing");
            let file = inputs.path().join(format!("hostile-{index}.toml"));
            fs::write(&file, text).unwrap();
            let file = file.to_str().unwrap();
            for format in ["json", "text", "pretty"] {
                let name = format!("hostile-{index}");
                let output = self.run(format, &["engagement", "add", file, "--name", &name]);
                assert!(
                    !output.status.success(),
                    "hostile declaration `{label}` was accepted: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
            }
            self.run("json", &["engagement", "check", file]);
        }
        self.run("json", &["engagement", "show"]);
        count
    }

    fn surfaces(&self) -> Scan {
        let mut scan = Scan::new(SECRET);
        for (surface, bytes) in self.outputs.borrow().iter() {
            scan.bytes(surface, bytes);
        }
        for (surface, path) in [
            ("argv of every launched process", &self.argv_log),
            ("environment of every launched process", &self.env_log),
            (
                "parent command line of every launched process",
                &self.parent_log,
            ),
        ] {
            let bytes = fs::read(path).unwrap_or_default();
            assert!(!bytes.is_empty(), "no launch recorded for {surface}");
            scan.bytes(surface, &bytes);
        }
        // Stores of the secret by design: the instrument's session store and
        // canned replies, and the operator's credential source.
        let mut stores = vec![
            self.session_store.as_path(),
            self.credential_source.as_path(),
        ];
        stores.extend(self.replies.iter().map(PathBuf::as_path));
        scan.tree("scratch", self.temporary.path(), &stores);
        scan
    }
}

// ------------------------------------------------------------------ tests

#[test]
fn scanner_sees_every_spelling_and_every_surface_kind() {
    // Positive controls: a scan that cannot fail proves nothing.
    let mut scan = Scan::new(SECRET);
    for (label, form) in scan.forms.clone() {
        let mut framed = b"prefix-".to_vec();
        framed.extend_from_slice(&form);
        framed.extend_from_slice(b"-suffix");
        let before = scan.hits.len();
        scan.bytes("control", &framed);
        assert!(
            scan.hits[before..].iter().any(|hit| hit.ends_with(&label)),
            "spelling {label} is not detected"
        );
    }
    let labels: Vec<_> = scan.forms.iter().map(|(label, _)| label.as_str()).collect();
    for needed in ["exact", "json", "hex", "percent(upper=true,plus=false)"] {
        assert!(labels.contains(&needed), "{needed} missing from {labels:?}");
    }
    assert!(labels.iter().filter(|l| l.starts_with("base64")).count() >= 6);
    // Embedded in a longer base64 value at each alignment.
    for offset in 0..3 {
        let mut value = vec![b'a'; offset];
        value.extend_from_slice(SECRET.as_bytes());
        value.extend_from_slice(b"tail");
        let mut probe = Scan::new(SECRET);
        probe.bytes("b64", base64(&value, false, true).as_bytes());
        assert!(!probe.hits.is_empty(), "base64 alignment {offset} missed");
    }

    // File name, directory name, link target, file bytes and SQLite cells.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let hidden = percent(SECRET.as_bytes(), true, false);
    fs::write(root.join(format!("name-{hidden}")), "clean").unwrap();
    fs::create_dir(root.join(format!("dir-{}", base64(SECRET.as_bytes(), true, false)))).unwrap();
    symlink(format!("/nowhere/{hidden}"), root.join("link")).unwrap();
    fs::write(root.join("bytes"), SECRET).unwrap();
    let db = root.join("index.db");
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection
        .execute_batch("create table t(a text); pragma journal_mode = delete;")
        .unwrap();
    connection
        .execute("insert into t values (?1)", [SECRET])
        .unwrap();
    drop(connection);
    let mut scan = Scan::new(SECRET);
    scan.tree("planted", root, &[]);
    let hits = scan.hits.join("\n");
    for expected in ["(path)", "(link target)", "bytes:", "#t cell"] {
        assert!(
            hits.contains(expected),
            "{expected} not detected in:\n{hits}"
        );
    }
    // A credential store is skipped by content only.
    let mut scan = Scan::new(SECRET);
    scan.tree("planted", root, &[&root.join("bytes"), &db]);
    assert!(!scan.hits.iter().any(|h| h.contains("planted:bytes")));
}

#[test]
fn the_seeded_secret_stays_in_its_credential_stores() {
    let world = World::new();
    // Both stores really hold it, in the form the instrument keeps.
    assert!(
        fs::read_to_string(&world.session_store)
            .unwrap()
            .contains(SECRET)
    );
    assert_eq!(
        fs::read_to_string(&world.credential_source).unwrap(),
        SECRET
    );
    let _ = (&world.project, &world.home);

    world.functional_flow();
    let hostile = world.hostile_declarations();
    assert!(hostile >= 6);

    let launches = fs::read(&world.argv_log).unwrap();
    assert!(
        launches.iter().filter(|b| **b == b'\n').count() >= 3,
        "the instrument was not launched by the flow"
    );
    // The wrapper exits 88 when it inherits SC_SECRET, and intake succeeded,
    // so the caller's environment never reached the launched process.
    let scan = world.surfaces();
    assert!(
        scan.scanned > 100,
        "scan covered only {} surfaces",
        scan.scanned
    );
    scan.assert_clean("an outward surface");

    // Negative control on the same scan: the secret planted in a state file, a
    // file name and a recorded argv is found, then removed.
    let stray = world
        .state
        .join(format!("stray-{}", percent(SECRET.as_bytes(), true, false)));
    fs::write(&stray, SECRET).unwrap();
    world
        .outputs
        .borrow_mut()
        .push(("planted stdout".into(), SECRET.as_bytes().to_vec()));
    let planted = world.surfaces();
    let hits = planted.hits.join("\n");
    assert!(
        hits.contains("(path)") && hits.contains("stray-") && hits.contains("planted stdout"),
        "{hits}"
    );
    fs::remove_file(&stray).unwrap();
}
