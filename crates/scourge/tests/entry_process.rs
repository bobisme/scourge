use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, symlink},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use rusqlite::Connection;
use scourge_core::{
    canonical::{self, Sha256Digest},
    domain::{LeadRevision, Run, VerificationIndex},
    ids::EngagementId,
    response::Context,
    store::{
        Store, StoreError,
        checks::{RecordedCheck, Stage},
        entry::{TeapotObservation, teapot_route_digest},
    },
    verification::registry,
    wire::{
        self, Action, Artifact, Checkpoint, Cleanup, DiagnosticCode, Effect, ErrorCode,
        PublicationIntentV1, PublicationIntentV1Tag, PublicationState, ResponseV1, TransportKind,
    },
    workspace::{self, Authority},
};
use tempfile::TempDir;

#[path = "fixtures/historical_run.rs"]
mod historical_run;
#[path = "support/transport.rs"]
mod transport;

const DECLARATION: &[u8] =
    include_bytes!("../../../fixtures/target/schema-examples/engagement.toml");
const LEAD_BODY: &str = "hostile lead body\nNext  unexpected-action\u{1b}[2J";
const OBSERVED: &str = "2026-11-24T16:00:00Z";
static ACTION_TRACE: AtomicUsize = AtomicUsize::new(0);

struct TestWorkspace {
    temporary: TempDir,
    root: PathBuf,
    state: PathBuf,
    action_path: PathBuf,
    declaration: PathBuf,
    unrelated: PathBuf,
    id: EngagementId,
}

impl TestWorkspace {
    fn from(temporary: TempDir, authority: Authority) -> Self {
        let root = temporary.path().join("bound workspace");
        let state = temporary.path().join("operator state");
        let action_path = temporary.path().join("action path with spaces");
        let declaration = temporary.path().join("catalog engagement.toml");
        let unrelated = temporary.path().join("unrelated directory with spaces");
        fs::create_dir(&state).unwrap();
        fs::create_dir(&action_path).unwrap();
        fs::create_dir(&unrelated).unwrap();
        fs::write(&declaration, DECLARATION).unwrap();
        let launcher =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/action-launcher.sh");
        symlink(launcher, action_path.join("scourge")).unwrap();
        let id: EngagementId = "orders".parse().unwrap();
        workspace::init(&root, &state, id.as_str(), DECLARATION, authority).unwrap();
        Self {
            temporary,
            root,
            state,
            action_path,
            declaration,
            unrelated,
            id,
        }
    }

    fn new() -> Self {
        Self::from(tempfile::tempdir().unwrap(), Authority::default())
    }

    fn database(&self) -> PathBuf {
        self.root.join(".scourge/state.sqlite3")
    }

    fn store(&self) -> Store {
        Store::open(self.database()).unwrap()
    }

    fn call(&self, args: &[&str]) -> Output {
        launch(&self.root, &self.state, args)
    }

    fn follow(&self, action: &Action) -> ResponseV1 {
        assert_eq!(action.argv[0].as_str(), "scourge");
        machine(self.launch_action(action))
    }

    fn launch_action(&self, action: &Action) -> Output {
        let argv = action
            .argv
            .iter()
            .map(|word| word.as_str())
            .collect::<Vec<_>>();
        assert_eq!(argv.first().copied(), Some("scourge"));
        assert!(
            argv.windows(2).any(|pair| pair == ["--format", "json"]),
            "suggested argv must select JSON explicitly: {argv:?}"
        );
        let trace = self.temporary.path().join(format!(
            "action-trace-{}",
            ACTION_TRACE.fetch_add(1, Ordering::Relaxed)
        ));
        let output = Command::new(argv[0])
            .args(&argv[1..])
            .current_dir(&self.unrelated)
            .env_clear()
            .env("PATH", &self.action_path)
            .env("HOME", &self.state)
            .env("XDG_STATE_HOME", &self.state)
            .env("SCOURGE_ACTION_BINARY", transport::scourge())
            .env("SCOURGE_ACTION_TRACE", &trace)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let trace = fs::read(trace).expect("the PATH-resolved launcher must record the process");
        let mut fields = trace.split(|byte| *byte == 0);
        assert_eq!(
            fields.next().unwrap(),
            self.unrelated.as_os_str().as_encoded_bytes(),
            "suggested action must run from the unrelated directory"
        );
        assert_eq!(
            fields.next().unwrap(),
            b"",
            "FORMAT must be absent from the launched process"
        );
        assert_eq!(
            fields.next().unwrap(),
            (argv.len() - 1).to_string().as_bytes()
        );
        for expected in &argv[1..] {
            assert_eq!(fields.next().unwrap(), expected.as_bytes());
        }
        assert_eq!(fields.next(), Some(&b""[..]));
        assert_eq!(fields.next(), None);
        output
    }
}

fn launch(cwd: &Path, state: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(transport::scourge())
        .current_dir(cwd)
        .env_remove("FORMAT")
        .env("XDG_STATE_HOME", state)
        .env("HOME", state)
        .env("PATH", cwd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Drain both pipes while waiting: a response larger than the pipe buffer
    // (one page when the host is short of pipe memory) would block the child.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = drain(child.stderr.take().map(|p| Box::new(p) as _));
    // A hang limit, not a speed limit: a loaded host can take seconds (bn-2ogh).
    let timeout = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= timeout {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("scourge {args:?} did not exit");
        }
        thread::sleep(Duration::from_millis(5));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn machine(output: Output) -> ResponseV1 {
    assert!(output.status.success(), "{output:?}");
    let result = envelope(&output);
    assert!(result.ok);
    assert_eq!(result.effects, Effect::None);
    result
}

fn envelope(output: &Output) -> ResponseV1 {
    assert_eq!(
        output.stdout.iter().filter(|&&byte| byte == b'\n').count(),
        1
    );
    assert!(output.stdout.ends_with(b"\n"));
    wire::from_slice(&output.stdout).unwrap()
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ActionScope {
    workspace: Option<String>,
    engagement: Option<String>,
}

impl ActionScope {
    fn from_response(response: &ResponseV1) -> Self {
        Self {
            workspace: response
                .workspace
                .as_ref()
                .map(|path| path.as_str().to_owned()),
            engagement: response
                .engagement
                .as_ref()
                .map(|id| id.as_str().to_owned()),
        }
    }

    fn from_argv(argv: &[String]) -> Self {
        let mut scope = Self {
            workspace: None,
            engagement: None,
        };
        let mut words = argv.iter().peekable();
        while let Some(word) = words.next() {
            match word.as_str() {
                "--workspace" => scope.workspace = words.next().cloned(),
                "--engagement" => scope.engagement = words.next().cloned(),
                value if value.starts_with("--workspace=") => {
                    scope.workspace = value.split_once('=').map(|(_, value)| value.to_owned());
                }
                value if value.starts_with("--engagement=") => {
                    scope.engagement = value.split_once('=').map(|(_, value)| value.to_owned());
                }
                _ => {}
            }
        }
        scope
    }

    fn preserved_by(&self, response: &ResponseV1) -> bool {
        *self == Self::from_response(response)
    }
}

#[derive(Default)]
struct ActionHarness {
    emitted: BTreeMap<Vec<String>, ActionScope>,
    launched: BTreeSet<Vec<String>>,
    responses: usize,
}

impl ActionHarness {
    fn collect(&mut self, response: &ResponseV1) {
        self.responses += 1;
        let response_scope = ActionScope::from_response(response);
        for action in response.next.iter().chain(
            response
                .transport
                .iter()
                .filter_map(|transport| transport.action.as_ref()),
        ) {
            assert_eq!(action.effects, scourge_core::wire::ActionEffect::None);
            let argv = action
                .argv
                .iter()
                .map(|word| word.as_str().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(argv.first().map(String::as_str), Some("scourge"));
            assert!(argv.windows(2).any(|pair| pair == ["--format", "json"]));
            let action_scope = ActionScope::from_argv(&argv);
            let required_scope = if argv.iter().any(|word| word == "--help" || word == "-h") {
                ActionScope::default()
            } else {
                response_scope.clone()
            };
            assert_eq!(
                action_scope, required_scope,
                "an action must encode its exact required scope: {argv:?}"
            );
            if let Some(previous) = self.emitted.insert(argv.clone(), action_scope.clone()) {
                assert_eq!(
                    previous, action_scope,
                    "one argv cannot carry two implicit scopes"
                );
            }
        }
    }

    fn launch_all(&mut self, fixture: &TestWorkspace) {
        while let Some(argv) = self
            .emitted
            .keys()
            .find(|argv| !self.launched.contains(*argv))
            .cloned()
        {
            assert!(
                self.launched.len() < 128,
                "suggested action graph did not converge"
            );
            let scope = self.emitted[&argv].clone();
            let action = Action {
                effects: scourge_core::wire::ActionEffect::None,
                argv: argv.iter().map(|word| word.parse().unwrap()).collect(),
            };
            self.launched.insert(argv);
            let response = machine(fixture.launch_action(&action));
            assert!(
                scope.preserved_by(&response),
                "launcher-started response dropped or changed its encoded scope: {action:?}"
            );
            self.collect(&response);
        }
        assert!(
            !self.launched.is_empty(),
            "positive action control is required"
        );
        assert!(self.complete(), "every emitted action must be exercised");
    }

    fn complete(&self) -> bool {
        self.emitted.keys().collect::<BTreeSet<_>>()
            == self.launched.iter().collect::<BTreeSet<_>>()
    }
}

fn expand_seed(seed: &[String], fixture: &TestWorkspace) -> Vec<Vec<String>> {
    let mut expanded = vec![Vec::new()];
    for word in seed {
        let values: Vec<String> = match word.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some("ID") => vec!["L-00000".into(), "L-absent".into()],
            Some("STATUS") => vec!["open".into(), "not-a-status".into()],
            Some("LIMIT") => vec!["5".into()],
            Some("OFFSET") => vec!["1".into()],
            Some("PATH") => vec![fixture.root.to_str().unwrap().into()],
            Some("FILE") => vec![fixture.declaration.to_str().unwrap().into()],
            Some("NAME") => vec!["catalog-extra".into()],
            Some("TEXT") => vec!["catalog lead".into()],
            Some("SOURCE") => vec!["teapot:finding:1".into()],
            Some("CLASS") => vec!["web-authz/private-object-read".into()],
            Some("PROPERTY") => vec!["orders".into()],
            Some("FETCH") => vec!["webhook_test".into()],
            Some("NAME=VALUE") => vec!["owner=alice".into()],
            Some("ACTOR") => vec!["catalog-agent".into()],
            Some("LEAD") => vec!["L-00000".into(), "L-absent".into()],
            Some("FINDING") => vec!["finding:L-00000".into(), "L-absent".into()],
            Some("ROUNDS") => vec!["2".into()],
            Some("N") => vec!["1".into()],
            Some("K") => vec!["1".into()],
            Some("TARGET") => vec!["slice:1/2".into(), "finding:L-absent".into()],
            Some("ITEM") => vec!["bn-1".into()],
            Some("COMMAND") => vec!["true".into()],
            Some("REF") => vec!["teapot:flow:1".into()],
            Some("RUN") => vec!["R-absent".into()],
            Some("KEY") => vec!["rk_absent".into()],
            Some("SECS") => vec!["0".into()],
            Some("BYTES") => vec!["4096".into(), "99".into()],
            // Not loopback: serve refuses the relay before binding anything.
            Some("HOST:PORT") => vec!["10.0.0.1:80".into()],
            Some("CHANNEL") => vec!["flow".into()],
            Some(name) => panic!("new CLI fixture value {name:?} needs an explicit safe seed"),
            None => vec![word.clone()],
        };
        expanded = expanded
            .into_iter()
            .flat_map(|prefix| {
                values.iter().map(move |value| {
                    let mut seed = prefix.clone();
                    seed.push(value.clone());
                    seed
                })
            })
            .collect();
    }
    expanded
}

fn seed_lead(store: &mut Store, engagement: &EngagementId, id: usize, body: &str) {
    store
        .append_lead_revision(
            engagement,
            &LeadRevision {
                fetch: None,
                lead_id: format!("L-{id:05}").parse().unwrap(),
                revision: 1,
                text: body.parse().unwrap(),
                class: None,
                property: None,
                slots: BTreeMap::new(),
                proposed_policy: None,
                origin: scourge_core::domain::LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            },
        )
        .unwrap();
}

fn verification_bytes(
    index: &VerificationIndex,
    run: &Run,
    predecessor: Option<&Sha256Digest>,
) -> Vec<u8> {
    let mut record = canonical::parse(include_bytes!(
        "../../../fixtures/contracts/scourge-v1/verification-record.json"
    ))
    .unwrap();
    record["record_id"] = serde_json::json!(index.record_id);
    record["engagement"] = serde_json::json!(index.engagement);
    record["sequence"] = serde_json::json!(index.sequence);
    record["prev_record_digest"] =
        predecessor.map_or(serde_json::Value::Null, |digest| serde_json::json!(digest));
    record["lead_id"] = serde_json::json!(index.lead_id);
    record["lead_revision"] = serde_json::json!(1);
    record["engagement_revision"] = serde_json::json!(1);
    record["run_id"] = serde_json::json!(index.run_id);
    record["experiment_digest"] = serde_json::json!(run.experiment_digest);
    record["oracle"]["digest"] = serde_json::json!(registry::oracle_digest());
    record["limitations"] = serde_json::json!(registry::KNOWN_MISSES);
    canonical::to_vec(&record).unwrap()
}

fn text(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(
        output.stdout.len() <= 2048,
        "{} output bytes",
        output.stdout.len()
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("Next  "))
            .count(),
        1
    );
    output
}

fn content(path: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fs::read_dir(path)
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                content(&path).into_iter().collect::<Vec<_>>()
            } else {
                vec![(path.clone(), fs::read(path).unwrap())]
            }
        })
        .collect()
}

#[test]
fn every_suggested_argv_runs_exactly_from_an_unrelated_process() {
    let fixture = TestWorkspace::new();
    workspace::add_engagement(&fixture.root, None, &fixture.state, "second", DECLARATION).unwrap();
    let mut store = fixture.store();
    for id in 0..25 {
        seed_lead(&mut store, &fixture.id, id, LEAD_BODY);
    }
    drop(store);

    let mut harness = ActionHarness::default();
    let catalog = scourge::cli_action_discovery_seeds();
    assert!(!catalog.is_empty());
    // The catalog now includes valid local lead mutations. Those may change
    // only the coordination store; operator binding and workspace selection
    // metadata remain immutable under action discovery.
    let binding_before = content(&fixture.state);
    let config_before = fs::read(fixture.root.join("scourge.toml")).unwrap();
    for seed in &catalog {
        for seed in expand_seed(seed, &fixture) {
            let mut scoped = vec![
                "--json".to_owned(),
                "--engagement".to_owned(),
                fixture.id.as_str().to_owned(),
            ];
            scoped.extend(seed);
            let args = scoped.iter().map(String::as_str).collect::<Vec<_>>();
            let output = fixture.call(&args);
            let response = envelope(&output);
            assert_eq!(response.effects, Effect::None, "{args:?}");
            harness.collect(&response);
        }
    }

    let outside = fixture.temporary.path().join("unbound caller with spaces");
    fs::create_dir(&outside).unwrap();
    for seed in &catalog {
        for seed in expand_seed(seed, &fixture) {
            let mut args = vec!["--json".to_owned()];
            args.extend(seed);
            let args = args.iter().map(String::as_str).collect::<Vec<_>>();
            let output = launch(&outside, &fixture.state, &args);
            let response = envelope(&output);
            assert_eq!(response.effects, Effect::None, "{args:?}");
            harness.collect(&response);
        }
    }
    assert_eq!(
        content(&fixture.state),
        binding_before,
        "catalog discovery changed operator authority"
    );
    assert_eq!(
        fs::read(fixture.root.join("scourge.toml")).unwrap(),
        config_before,
        "catalog discovery changed workspace selection"
    );

    harness.launch_all(&fixture);
    assert!(harness.responses > catalog.len());
    assert!(
        harness
            .launched
            .iter()
            .all(|argv| argv.windows(2).any(|pair| pair == ["--format", "json"]))
    );
}

#[test]
fn launcher_scope_check_rejects_missing_values() {
    let expected = ActionScope {
        workspace: Some("/workspace with spaces".into()),
        engagement: Some("orders".into()),
    };
    let mut response = Context::for_command("status").success("bound");
    assert!(!expected.preserved_by(&response));
    response.workspace = Some("/workspace with spaces".parse().unwrap());
    assert!(!expected.preserved_by(&response));
    response.engagement = Some("orders".parse().unwrap());
    assert!(expected.preserved_by(&response));
}

#[test]
fn newly_emitting_catalog_command_is_incomplete_until_launched() {
    let mut response = Context::for_command("version").success("version");
    response.next.push(Context::default().action(
        scourge_core::wire::ActionEffect::None,
        ["--help".parse().unwrap()],
    ));
    let mut harness = ActionHarness::default();
    harness.collect(&response);
    assert!(
        !harness.complete(),
        "an emitted action is incomplete until a launcher process exercises it"
    );
}

#[test]
fn outside_aliases_are_equivalent_and_create_nothing() {
    let workspace = tempfile::tempdir().unwrap();
    let state = workspace.path().join("state never created");
    let bare = launch(workspace.path(), &state, &[]);
    let normal = text(bare);
    assert!(normal.contains("scourge init PATH --engagement FILE"));
    assert!(normal.contains("Verification requires independent controls"));
    let expected = machine(launch(workspace.path(), &state, &["--json"]));
    assert_eq!(expected.blockers, [ErrorCode::WorkspaceUnbound]);
    assert_eq!(expected.next.len(), 1);
    let next = expected.next[0]
        .argv
        .iter()
        .skip(1)
        .map(|word| word.as_str())
        .collect::<Vec<_>>();
    let help = machine(launch(workspace.path(), &state, &next));
    assert_eq!(help.command.unwrap().as_str(), "init");
    assert_eq!(help.result.unwrap().as_str(), "help");
    for alias in ["status", "tldr", "brief", "onboard"] {
        assert_eq!(text(launch(workspace.path(), &state, &[alias])), normal);
        assert_eq!(
            machine(launch(workspace.path(), &state, &[alias, "--json"])),
            expected
        );
    }
    assert!(!state.exists());
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
fn compact_entry_measures_zero_ten_and_ten_thousand_leads_without_mutation() {
    let fixture = TestWorkspace::new();
    let mut store = None;
    let long_claim = LEAD_BODY.repeat(1000);
    let mut prior = 0;
    for total in [0, 10, 10_000] {
        for id in prior..total {
            seed_lead(
                store.get_or_insert_with(|| fixture.store()),
                &fixture.id,
                id,
                if id == 0 { &long_claim } else { LEAD_BODY },
            );
        }
        prior = total;
        let before = (content(&fixture.root), content(&fixture.state));
        for args in [
            &[][..],
            &["status"],
            &["--format", "text", "status"],
            &["--format", "pretty", "status"],
        ] {
            let output = text(fixture.call(args));
            assert!(
                output.contains(&format!("{total} recorded leads,")),
                "{output}"
            );
            assert!(output.contains(&format!("{total} leads via scourge list leads")));
            assert!(
                output.contains("Shared custody allows the same account to alter its local state.")
            );
            assert!(
                output.contains("Pass validity and current findings require separate evidence.")
            );
            assert!(output.contains("alice, bob"));
            assert!(output.contains("web-authz/private-object-read"));
            assert!(!output.contains("hostile lead body"));
            assert!(!output.contains('\u{1b}'));
        }
        for args in [&["--json"][..], &["status", "--format", "json"]] {
            let output = fixture.call(args);
            assert!(
                output.stdout.len() <= 2048,
                "{} bytes {}",
                output.stdout.len(),
                String::from_utf8_lossy(&output.stdout)
            );
            let response = machine(output);
            assert_eq!(response.next.len(), 1);
            assert_eq!(response.extensions["counts"]["leads"], total);
            assert_eq!(response.extensions["counts"]["leads_omitted"], total);
            assert!(response.finding.is_none());
            assert_eq!(
                fixture.follow(&response.next[0]).engagement,
                Some(fixture.id.clone())
            );
        }
        assert_eq!((content(&fixture.root), content(&fixture.state)), before);
    }
}

#[test]
fn selects_one_engagement_and_follows_scoped_argv_from_another_directory() {
    let fixture = TestWorkspace::new();
    workspace::add_engagement(&fixture.root, None, &fixture.state, "second", DECLARATION).unwrap();
    let mut store = fixture.store();
    seed_lead(&mut store, &fixture.id, 1, LEAD_BODY);
    let ambiguous = machine(fixture.call(&["--json"]));
    assert_eq!(ambiguous.engagement, None);
    assert!(ambiguous.blockers.contains(&ErrorCode::EngagementRequired));
    assert_eq!(
        ambiguous.extensions["engagements"],
        serde_json::json!(["orders", "second"])
    );
    let first = fixture.follow(&ambiguous.next[0]);
    assert_eq!(first.engagement, None);
    assert_eq!(
        first.extensions["engagements"],
        ambiguous.extensions["engagements"]
    );
    for (id, count) in [("orders", 1), ("second", 0)] {
        let chosen = machine(fixture.call(&["--json", "--engagement", id, "brief"]));
        assert_eq!(chosen.engagement.as_ref().unwrap().as_str(), id);
        assert_eq!(chosen.extensions["counts"]["leads"], count);
        assert_eq!(
            fixture.follow(&chosen.next[0]).engagement.unwrap().as_str(),
            id
        );
    }
}

#[test]
fn uncertain_effects_then_cleanup_then_broken_chain_win_next() {
    let fixture = TestWorkspace::new();
    let mut store = fixture.store();
    seed_lead(&mut store, &fixture.id, 1, LEAD_BODY);
    let mut unknown = Run::declare(fixture.id.clone(), Sha256Digest::of(b"experiment"));
    unknown.id = "R-effects".parse().unwrap();
    unknown.effects = Effect::Unknown;
    let unknown_revision = historical_run::seed(&fixture.database(), &unknown);
    let mut cleanup = Run::declare(fixture.id.clone(), Sha256Digest::of(b"experiment"));
    cleanup.id = "R-cleanup".parse().unwrap();
    cleanup.cleanup = Cleanup::Partial;
    let cleanup_revision = historical_run::seed(&fixture.database(), &cleanup);
    let raw = Connection::open(fixture.database()).unwrap();
    raw.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    raw.execute(
        "UPDATE engagements SET head_sequence=1, head_digest=?",
        [Sha256Digest::of(b"missing record").as_str()],
    )
    .unwrap();

    let check = |blocker, expected: &[&str], caveat| {
        let response = machine(fixture.call(&["--json", "status"]));
        assert!(response.blockers.contains(&blocker));
        assert_eq!(response.next.len(), 1);
        let argv = response.next[0]
            .argv
            .iter()
            .map(|arg| arg.as_str())
            .collect::<Vec<_>>();
        assert!(argv.ends_with(expected), "{argv:?}");
        assert!(text(fixture.call(&[])).contains(caveat));
        assert_eq!(
            fixture.follow(&response.next[0]).engagement,
            Some(fixture.id.clone())
        );
    };
    check(
        ErrorCode::EffectUnknown,
        &["show", "R-effects"],
        "Effects are unknown.",
    );
    unknown.effects = Effect::None;
    store.record_run(&unknown, Some(unknown_revision)).unwrap();
    check(
        ErrorCode::ConflictingRun,
        &["show", "R-cleanup"],
        "Cleanup remains owed.",
    );
    cleanup.cleanup = Cleanup::Complete;
    store.record_run(&cleanup, Some(cleanup_revision)).unwrap();
    check(
        ErrorCode::IntegrityFailure,
        &["status", "--details", "records"],
        "The local record chain is broken.",
    );
    let status = machine(fixture.call(&["--json"]));
    let chain = fixture.follow(&status.next[0]);
    assert_eq!(chain.extensions["local_chain"]["head_sequence"], 1);
    assert_eq!(chain.extensions["local_chain"]["linked_records"], 0);
}

#[test]
fn linked_record_ids_are_inspectable_with_finding_claims_withheld() {
    let fixture = TestWorkspace::new();
    let mut store = fixture.store();
    seed_lead(&mut store, &fixture.id, 1, LEAD_BODY);
    let mut run = Run::declare(fixture.id.clone(), Sha256Digest::of(b"experiment"));
    let revision = historical_run::seed(&fixture.database(), &run);
    run.state = scourge_core::wire::RunState::Finalized;
    store.record_run(&run, Some(revision)).unwrap();
    let mut index = VerificationIndex {
        engagement: fixture.id.clone(),
        sequence: 1,
        record_id: "V-local".parse().unwrap(),
        run_id: run.id.clone(),
        lead_id: "L-00001".parse().unwrap(),
        record: Artifact {
            artifact_id: "artifact.pointer".parse().unwrap(),
            digest: Sha256Digest::of(b"only a coordination pointer"),
        },
    };
    let record_bytes = verification_bytes(&index, &run, None);
    index.record.digest = Sha256Digest::of(&record_bytes);
    let intent = PublicationIntentV1 {
        schema: PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: "P-local".parse().unwrap(),
        engagement: fixture.id.clone(),
        run_id: index.run_id.clone(),
        record_id: index.record_id.clone(),
        record_digest: index.record.digest.clone(),
        expected_head: Checkpoint {
            engagement: fixture.id.clone(),
            sequence: 0,
            record_digest: None,
        },
        state: PublicationState::Pending,
        artifact_id: None,
    };
    historical_run::seed_linked_record(&fixture.database(), &intent, &index, Some(&record_bytes));
    let status = machine(fixture.call(&["--json"]));
    assert_eq!(status.extensions["counts"]["linked_records"], 1);
    assert!(status.extensions["counts"]["verified_findings"].is_null());
    assert!(!status.blockers.contains(&ErrorCode::IntegrityFailure));
    let details = machine(fixture.call(&["status", "--details", "records", "--json"]));
    assert_eq!(
        details.extensions["local_chain"]["record_ids"],
        serde_json::json!(["V-local"])
    );
    assert_eq!(
        fixture.follow(&details.next[0]).extensions["record"]["id"],
        "V-local"
    );
}

#[test]
fn bound_transport_observations_are_typed_and_status_touches_no_capability() {
    bound_transport_observations(tempfile::tempdir().unwrap());
}

/// INV-30 at the longest directory that still holds the teapot socket: a
/// Unix socket address takes 107 bytes, so `<dir>/teapot-socket` fixes it.
#[test]
fn brief_entry_fits_with_the_longest_socket_bearing_workspace_path() {
    const SOCKET_ADDRESS: usize = 107;
    let base = std::env::temp_dir();
    let name_len = (SOCKET_ADDRESS - "/teapot-socket".len())
        .checked_sub(base.as_os_str().len() + 1)
        .filter(|length| *length > 0)
        .expect("TMPDIR is too long to hold a socket-bearing workspace");
    let temporary = tempfile::Builder::new()
        .prefix("")
        .rand_bytes(name_len)
        .tempdir_in(&base)
        .unwrap();
    assert_eq!(
        temporary.path().join("teapot-socket").as_os_str().len(),
        SOCKET_ADDRESS
    );
    bound_transport_observations(temporary);
}

fn bound_transport_observations(temporary: TempDir) {
    let root = temporary.path();
    let marker = root.join("subprocess-marker");
    let executable = root.join("teapot");
    let fixture_script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/entry-subprocess");
    symlink(fixture_script, &executable).unwrap();
    assert!(Command::new(&executable).status().unwrap().success());
    assert!(marker.exists());
    fs::remove_file(&marker).unwrap();

    let socket = root.join("teapot-socket");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    drop(UnixStream::connect(&socket).unwrap());
    drop(listener.accept().unwrap());

    let credential = root.join("credential-source");
    assert!(
        Command::new("mkfifo")
            .arg(&credential)
            .status()
            .unwrap()
            .success()
    );
    let mut witness = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(2048)
        .open(&credential)
        .unwrap();
    witness.write_all(b"positive").unwrap();
    let mut positive = [0_u8; 8];
    witness.read_exact(&mut positive).unwrap();
    assert_eq!(&positive, b"positive");
    witness.write_all(b"untouched secret").unwrap();

    let fixture = TestWorkspace::from(
        temporary,
        Authority {
            executables: BTreeMap::from([("teapot".into(), executable)]),
            sockets: BTreeMap::from([("teapot".into(), socket.clone())]),
            credential_sources: BTreeMap::from([(
                "session".into(),
                credential.to_str().unwrap().into(),
            )]),
            ..Authority::default()
        },
    );
    let route = teapot_route_digest(
        TransportKind::TeapotProject,
        socket.to_str().unwrap(),
        "project.teapot.development",
    );
    let unobserved = machine(fixture.call(&["--json"]));
    assert!(!unobserved.extensions.contains_key("teapot"));
    let transport = unobserved.transport.unwrap();
    assert_eq!(transport.kind, TransportKind::TeapotProject);
    assert_eq!(transport.endpoint.as_str(), socket.to_str().unwrap());
    assert_eq!(
        fixture
            .follow(transport.action.as_ref().unwrap())
            .command
            .unwrap()
            .as_str(),
        "doctor"
    );

    let mut store = fixture.store();
    let evidence_digest = Sha256Digest::of(b"inventory snapshot");
    store
        .record_teapot_observation(
            &fixture.id,
            &route,
            &TeapotObservation {
                observed_at: OBSERVED.parse().unwrap(),
                evidence_digest: evidence_digest.clone(),
                unrecorded_findings: Some(3),
                unrecorded_leads: None,
            },
        )
        .unwrap();
    let delayed = TeapotObservation {
        observed_at: "2026-11-24T15:00:00Z".parse().unwrap(),
        evidence_digest: Sha256Digest::of(b"older inventory snapshot"),
        unrecorded_findings: Some(44),
        unrecorded_leads: Some(8),
    };
    assert!(matches!(
        store.record_teapot_observation(&fixture.id, &route, &delayed),
        Err(StoreError::Conflict)
    ));
    let response = machine(fixture.call(&["--json", "onboard"]));
    assert_eq!(
        response.extensions["teapot"]["evidence_digest"],
        evidence_digest.as_str()
    );
    assert_eq!(response.extensions["teapot"]["unrecorded_findings"], 3);
    assert!(response.extensions["teapot"]["unrecorded_leads"].is_null());
    let human = text(fixture.call(&[]));
    assert!(human.contains("Teapot finding count 3, Teapot lead count unavailable"));
    assert!(human.contains("A Teapot finding or Teapot lead is a discovery input."));

    for (code, native_exit) in [
        (DiagnosticCode::WrongListener, Some(0)),
        (DiagnosticCode::ToolUnavailable, None),
    ] {
        store
            .record_check(
                &fixture.id,
                &RecordedCheck {
                    stage: Stage::Describe,
                    observed_at: OBSERVED.parse().unwrap(),
                    code: Some(code),
                    native_exit,
                    wrapper_exit: Some(0),
                    run_id: None,
                },
            )
            .unwrap();
        let output = fixture.call(&["--json", "tldr"]);
        assert!(
            output.stdout.len() <= 2048,
            "{} bytes {}",
            output.stdout.len(),
            String::from_utf8_lossy(&output.stdout)
        );
        let typed: wire::DiagnosticV1 = wire::from_slice(&output.stderr).unwrap();
        let status = machine(output);
        assert!(status.blockers.contains(&ErrorCode::DependencyUnavailable));
        assert_eq!(
            status.diagnostics.as_slice(),
            std::slice::from_ref(&typed.diagnostic)
        );
        assert_eq!(typed.diagnostic.code, code);
        assert_eq!(typed.diagnostic.wrapper_exit, Some(0));
        // The brief entry may omit a transport action that repeats next[0].
        let transport = status.transport.unwrap();
        let doctor = fixture.follow(transport.action.as_ref().or(status.next.first()).unwrap());
        assert_eq!(doctor.diagnostics[0].code, code);
    }
    assert!(!marker.exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let mut remaining = Vec::new();
    Read::by_ref(&mut witness)
        .take(16)
        .read_to_end(&mut remaining)
        .unwrap();
    assert_eq!(remaining, b"untouched secret");
}

fn words(action: &Action) -> Vec<&str> {
    action.argv.iter().map(|word| word.as_str()).collect()
}

#[test]
fn cold_agent_reaches_verify_plan_from_discovery_and_supplied_lead() {
    const CLOSING: &str =
        "A lead is free to record. Only scourge verify can make a finding verified.";
    let fixture = TestWorkspace::new();

    // The bare screen opens with the purpose and workflow, lists only shipped
    // commands, keeps its state lines and ends with the closing line.
    let screen = text(fixture.call(&[]));
    let lines = screen.lines().collect::<Vec<_>>();
    assert_eq!(
        lines[..6],
        [
            "scourge: verify security findings. You explore; scourge proves.",
            "Explore  use teapot directly (teapot guide)",
            "Record   scourge lead add \"what you saw\" --class web-authz/private-object-read --property PROPERTY --slot other=PRINCIPAL --slot owner=PRINCIPAL",
            "Check    scourge verify LEAD --plan    shows the experiment; sends nothing",
            "Verify   scourge verify LEAD           runs it with independent controls",
            "Inspect  scourge show ID | scourge list | scourge next",
        ]
    );
    assert_eq!(lines.last(), Some(&CLOSING));
    for kept in [
        "State  0 recorded leads",
        "Principals  alice, bob",
        "Classes  ",
        "Caveat  ",
        "Next  ",
    ] {
        assert!(
            lines.iter().any(|line| line.starts_with(kept)),
            "{kept}: {screen}"
        );
    }
    // Property names may contain these words; only the workflow is checked.
    let workflow = lines[..6].join("\n");
    for future in ["retest", "report", "handoff", "import"] {
        assert!(!workflow.contains(future), "{workflow}");
    }
    // AUTHORITY_REQUIRED carries its meaning and what still works.
    assert!(screen.contains(
        "Blocker  AUTHORITY_REQUIRED  No operator-bound verifier runtime or transport. Lead add and verify --plan work; live verify needs the operator to bind one.\n"
    ));

    let status = machine(fixture.call(&["--json"]));
    assert_eq!(status.blockers, [ErrorCode::AuthorityRequired]);
    assert_eq!(status.advice.len(), 1);
    assert_eq!(status.advice[0].r#type.as_str(), "authority-required");
    assert_eq!(
        status.extensions["orientation"].as_str().unwrap(),
        lines[..6].join("\n")
    );
    assert_eq!(status.extensions["closing"], CLOSING);
    assert_eq!(status.next.len(), 1);

    // Discovery: status -> setup details -> lead add help, with a template.
    let setup = fixture.follow(&status.next[0]);
    assert_eq!(setup.command.as_ref().unwrap().as_str(), "status");
    assert_eq!(
        words(&setup.next[0]),
        ["scourge", "--format", "json", "lead", "add", "--help"]
    );
    let template = setup.extensions["lead_template"]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect::<Vec<_>>();
    let scope = ActionScope::from_argv(
        &template
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>(),
    );
    assert!(scope.preserved_by(&setup));
    let lead = template.iter().position(|word| *word == "lead").unwrap();
    assert_eq!(
        template[lead..],
        [
            "lead",
            "add",
            "TEXT",
            "--class",
            "web-authz/private-object-read",
            "--property",
            "PROPERTY",
            "--slot",
            "other=PRINCIPAL",
            "--slot",
            "owner=PRINCIPAL",
        ]
    );
    // The template names catalog keys, never a catalog value.
    let catalog = ["principals", "properties"]
        .iter()
        .flat_map(|key| setup.extensions["setup"][key].as_array().unwrap())
        .map(|name| name.as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(catalog.contains(&"orders") && catalog.contains(&"bob"));
    assert!(
        template[lead..]
            .iter()
            .all(|word| catalog.iter().all(|name| !word.contains(name))),
        "{template:?}"
    );
    assert_eq!(setup.extensions["lead_template"]["explore"], "teapot guide");
    let help = fixture.follow(&setup.next[0]);
    assert_eq!(help.result.unwrap().as_str(), "help");
    let help = help.extensions["help"].as_str().unwrap();
    assert!(help.contains(
        "scourge status --details setup lists the declared classes, properties and principals."
    ));
    assert!(help.contains("teapot guide"));

    let empty = machine(fixture.call(&["--json", "list", "leads"]));
    assert_eq!(
        words(&empty.next[0]),
        ["scourge", "--format", "json", "lead", "add", "--help"]
    );
    assert_eq!(
        empty.extensions["lead_template"],
        setup.extensions["lead_template"]
    );
    let empty_text = String::from_utf8(fixture.call(&["list", "leads"]).stdout).unwrap();
    assert!(empty_text.contains(
        "template  scourge lead add TEXT --class web-authz/private-object-read --property PROPERTY"
    ));

    // Record a lead from the template with test catalog names.
    let mut added = template.clone();
    added[lead + 2] = "catalog lead";
    added[lead + 6] = "orders";
    added[lead + 8] = "other=bob";
    added[lead + 10] = "owner=alice";
    let added = machine(fixture.call(&added[1..]));
    let id = added.extensions["lead"]["id"].as_str().unwrap().to_owned();

    // Supplied lead: status -> list leads -> verify --plan, and show agrees.
    let status = machine(fixture.call(&["--json"]));
    let listed = fixture.follow(&status.next[0]);
    assert_eq!(listed.command.as_ref().unwrap().as_str(), "list");
    let plan = &listed.next[0];
    let expected = {
        let mut argv = vec!["scourge", "--format", "json", "--workspace"];
        argv.push(fixture.root.to_str().unwrap());
        argv.extend(["--engagement", "orders", "verify", &id, "--plan"]);
        argv
    };
    assert_eq!(words(plan), expected);
    let shown = machine(fixture.call(&["--json", "show", &id]));
    assert_eq!(shown.next, std::slice::from_ref(plan));
    let show_text = String::from_utf8(fixture.call(&["show", &id]).stdout).unwrap();
    assert!(
        show_text.ends_with(&format!(" verify {id} --plan\n")),
        "{show_text}"
    );
    let planned = fixture.follow(plan);
    assert_eq!(planned.command.unwrap().as_str(), "verify");
    assert_eq!(planned.result.unwrap().as_str(), "planned");
    assert_eq!(planned.extensions["experiment"]["lead_id"], id.as_str());
    assert_eq!(planned.extensions["experiment"]["target_traffic"], false);
}

/// The fixed `next` order of plan §8.3.
const NEXT_ORDER: [&str; 9] = [
    "unknown_effects",
    "owed_cleanup",
    "integrity_problem",
    "lead_ready",
    "lead_stalled",
    "lead_missing_slots",
    "finding_awaiting_retest_or_report",
    "cell_adjacent",
    "cell_untested",
];

fn seed_next_lead(store: &mut Store, engagement: &EngagementId, id: &str, class: Option<&str>) {
    let complete = class == Some("web-authz/private-object-read");
    store
        .append_lead_revision(
            engagement,
            &LeadRevision {
                fetch: None,
                lead_id: id.parse().unwrap(),
                revision: 1,
                text: LEAD_BODY.parse().unwrap(),
                class: class.map(|class| class.parse().unwrap()),
                property: complete.then(|| "orders".parse().unwrap()),
                slots: if complete {
                    BTreeMap::from([
                        ("owner".parse().unwrap(), serde_json::json!("alice")),
                        ("other".parse().unwrap(), serde_json::json!("bob")),
                    ])
                } else {
                    BTreeMap::new()
                },
                proposed_policy: None,
                origin: scourge_core::domain::LeadOrigin::Local,
                source_ref: None,
                endpoint: None,
                flow_ids: Vec::new(),
                producer_confidence: None,
            },
        )
        .unwrap();
}

/// A two-engagement workspace holding `highest` and every category after it
/// in the fixed order, plus leads that `next` must pass over: a withdrawn
/// complete lead and a lead whose class has no template.
fn next_fixture(highest: &str) -> TestWorkspace {
    let rank = NEXT_ORDER.iter().position(|name| *name == highest).unwrap();
    let present = |name: &str| NEXT_ORDER.iter().position(|item| *item == name).unwrap() >= rank;
    let fixture = TestWorkspace::new();
    workspace::add_engagement(&fixture.root, None, &fixture.state, "second", DECLARATION).unwrap();
    let mut store = fixture.store();
    let class = Some("web-authz/private-object-read");

    // Skipped: withdrawn, and a class with no compiled template.
    seed_next_lead(&mut store, &fixture.id, "L-00001", class);
    store
        .append_lead_event(&scourge_core::domain::LeadEvent {
            lead_id: "L-00001".parse().unwrap(),
            lead_revision: 1,
            kind: scourge_core::domain::LeadEventKind::Withdrawn,
            actor: "test".parse().unwrap(),
            reason: "withdrawn".parse().unwrap(),
            evidence: Vec::new(),
            recorded_at: OBSERVED.parse().unwrap(),
        })
        .unwrap();
    seed_next_lead(
        &mut store,
        &fixture.id,
        "L-00003",
        Some("web-authz/no-template"),
    );
    // Skipped: a complete lead blocked by a model refusal (bn-1xki) is never
    // tested here; another authorized model picks it up.
    seed_next_lead(&mut store, &fixture.id, "L-00006", class);
    store
        .append_lead_event(&scourge_core::domain::LeadEvent {
            lead_id: "L-00006".parse().unwrap(),
            lead_revision: 1,
            kind: scourge_core::domain::LeadEventKind::Blocked {
                code: "model_refused".parse().unwrap(),
            },
            actor: "test".parse().unwrap(),
            reason: "refused".parse().unwrap(),
            evidence: Vec::new(),
            recorded_at: OBSERVED.parse().unwrap(),
        })
        .unwrap();

    if present("finding_awaiting_retest_or_report") {
        seed_next_lead(&mut store, &fixture.id, "L-00005", None);
        let mut run = Run::declare(fixture.id.clone(), Sha256Digest::of(b"experiment"));
        run.id = "R-finding".parse().unwrap();
        let revision = historical_run::seed(&fixture.database(), &run);
        run.state = scourge_core::wire::RunState::Finalized;
        store.record_run(&run, Some(revision)).unwrap();
        let mut index = VerificationIndex {
            engagement: fixture.id.clone(),
            sequence: 1,
            record_id: "V-local".parse().unwrap(),
            run_id: run.id.clone(),
            lead_id: "L-00005".parse().unwrap(),
            record: Artifact {
                artifact_id: "artifact.pointer".parse().unwrap(),
                digest: Sha256Digest::of(b"only a coordination pointer"),
            },
        };
        let record_bytes = verification_bytes(&index, &run, None);
        index.record.digest = Sha256Digest::of(&record_bytes);
        let intent = PublicationIntentV1 {
            schema: PublicationIntentV1Tag::PublicationIntentV1,
            intent_id: "P-local".parse().unwrap(),
            engagement: fixture.id.clone(),
            run_id: index.run_id.clone(),
            record_id: index.record_id.clone(),
            record_digest: index.record.digest.clone(),
            expected_head: Checkpoint {
                engagement: fixture.id.clone(),
                sequence: 0,
                record_digest: None,
            },
            state: PublicationState::Pending,
            artifact_id: None,
        };
        historical_run::seed_linked_record(
            &fixture.database(),
            &intent,
            &index,
            Some(&record_bytes),
        );
    }
    if present("lead_missing_slots") {
        seed_next_lead(&mut store, &fixture.id, "L-00004", None);
    }
    if present("lead_ready") {
        seed_next_lead(&mut store, &fixture.id, "L-00002", class);
    }
    let raw = Connection::open(fixture.database()).unwrap();
    raw.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
        false,
    )
    .unwrap();
    raw.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    if present("integrity_problem") {
        raw.execute(
            "UPDATE engagements SET head_sequence=head_sequence+1 WHERE id=?",
            [fixture.id.as_str()],
        )
        .unwrap();
    }
    if present("owed_cleanup") {
        // Only a recorded `engagement check` obligation says cleanup is owed:
        // the run's own summary reads not_required.
        let mut run = Run::declare(fixture.id.clone(), Sha256Digest::of(b"check"));
        run.id = "R-cleanup".parse().unwrap();
        historical_run::seed(&fixture.database(), &run);
        raw.execute(
            "INSERT INTO run_check_cleanup (run_id, property, object_id, ownership, outcome)
             VALUES ('R-cleanup', 'orders', 'object-1', 'established', 'failed')",
            [],
        )
        .unwrap();
    }
    if present("unknown_effects") {
        // The stored column says none; the step intent with no outcome makes
        // the derived effects unknown, as list and show derive them.
        let mut run = Run::declare(fixture.id.clone(), Sha256Digest::of(b"killed"));
        run.id = "R-effects".parse().unwrap();
        run.steps.push(scourge_core::domain::RunStep {
            number: 1,
            step: "round.1.P".parse().unwrap(),
            request_digest: Sha256Digest::of(b"plant"),
            flow_id_floor: Some(30),
            instrument_reference: None,
            effects: None,
            flows: Vec::new(),
        });
        historical_run::seed(&fixture.database(), &run);
    }
    fixture
}

/// `next` puts `expected` first, keeps the fixed order, and every argv it
/// prints passes the M1.2.5 launch check. An attention item is also what
/// status's Next line names.
fn assert_next_first(expected: &str) -> ResponseV1 {
    let fixture = next_fixture(expected);
    let response = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    assert_eq!(response.command.as_ref().unwrap().as_str(), "next");
    assert_eq!(response.engagement, Some(fixture.id.clone()));
    let suggestions = response.extensions["suggestions"].as_array().unwrap();
    let ranks = suggestions
        .iter()
        .map(|item| {
            assert!(!item["reason"].as_str().unwrap().is_empty(), "{item}");
            assert_eq!(item["effects"], "none");
            NEXT_ORDER
                .iter()
                .position(|name| *name == item["category"])
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(suggestions[0]["category"], expected, "{suggestions:?}");
    assert!(ranks.is_sorted(), "{suggestions:?}");
    assert!((1..=3).contains(&suggestions.len()));
    assert_eq!(response.next.len(), suggestions.len());
    // Leads passed over never appear.
    for skipped in ["L-00001", "L-00003", "L-00006"] {
        assert!(
            suggestions.iter().all(|item| item["subject"] != skipped),
            "{suggestions:?}"
        );
    }

    let mut harness = ActionHarness::default();
    harness.collect(&response);
    harness.launch_all(&fixture);

    if NEXT_ORDER[..3].contains(&expected) {
        let status = machine(fixture.call(&["--json", "--engagement", "orders", "status"]));
        assert_eq!(status.next[0], response.next[0], "status and next disagree");
    }
    response
}

#[test]
fn next_puts_unknown_effects_first_when_it_is_the_highest_present() {
    let response = assert_next_first("unknown_effects");
    assert_eq!(
        response.extensions["suggestions"][0]["subject"],
        "R-effects"
    );
    assert!(words(&response.next[0]).ends_with(&["show", "R-effects"]));
    // Six lead and run categories are present; three are suggested and the
    // rest counted, with the declaration's untested cells after them.
    assert_eq!(response.next.len(), 3);
    assert!(
        response.extensions["suggestions_omitted"].as_u64().unwrap() > 3,
        "{:?}",
        response.extensions
    );
}

#[test]
fn next_puts_owed_cleanup_first_when_it_is_the_highest_present() {
    let response = assert_next_first("owed_cleanup");
    assert_eq!(
        response.extensions["suggestions"][0]["subject"],
        "R-cleanup"
    );
    assert!(words(&response.next[0]).ends_with(&["show", "R-cleanup"]));
}

#[test]
fn next_puts_integrity_problems_first_when_it_is_the_highest_present() {
    let response = assert_next_first("integrity_problem");
    assert!(words(&response.next[0]).ends_with(&["status", "--details", "records"]));
}

#[test]
fn next_puts_ready_leads_first_when_it_is_the_highest_present() {
    let response = assert_next_first("lead_ready");
    let suggestions = &response.extensions["suggestions"];
    assert_eq!(suggestions[0]["subject"], "L-00002");
    assert!(words(&response.next[0]).ends_with(&["verify", "L-00002", "--plan"]));
    assert_eq!(suggestions[1]["category"], "lead_missing_slots");
    assert_eq!(
        suggestions[2]["category"],
        "finding_awaiting_retest_or_report"
    );
}

#[test]
fn next_puts_leads_missing_slots_first_when_it_is_the_highest_present() {
    let response = assert_next_first("lead_missing_slots");
    let suggestions = &response.extensions["suggestions"];
    assert_eq!(suggestions[0]["subject"], "L-00004");
    assert_eq!(suggestions[0]["missing"], serde_json::json!(["class"]));
    assert!(words(&response.next[0]).ends_with(&["verify", "L-00004", "--plan"]));
}

#[test]
fn next_puts_findings_awaiting_retest_or_report_first_when_it_is_the_highest_present() {
    let response = assert_next_first("finding_awaiting_retest_or_report");
    assert_eq!(
        response.extensions["suggestions"][0]["subject"],
        "finding:L-00005"
    );
    assert!(words(&response.next[0]).ends_with(&["show", "finding:L-00005", "--depth", "full"]));
    // The declaration's untested cells follow the finding.
    let suggestions = response.extensions["suggestions"].as_array().unwrap();
    assert!(
        suggestions[1..]
            .iter()
            .all(|item| item["category"] == "cell_untested"),
        "{suggestions:?}"
    );
}

/// The schema example with every audience public: no pair is forbidden, so
/// the engagement declares no coverage cell.
fn open_declaration() -> Vec<u8> {
    let text = std::str::from_utf8(DECLARATION).unwrap();
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with("readers = ") {
            out.push_str("readers = \"public\"");
        } else if line.starts_with("writers = ") {
            out.push_str("writers = \"public\"");
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out.into_bytes()
}

#[test]
fn next_with_nothing_to_do_suggests_nothing_and_says_so() {
    let fixture = TestWorkspace::new();
    workspace::add_engagement(
        &fixture.root,
        None,
        &fixture.state,
        "open",
        &open_declaration(),
    )
    .unwrap();
    let response = machine(fixture.call(&["--json", "--engagement", "open", "next"]));
    assert_eq!(response.result.unwrap().as_str(), "none");
    assert!(response.next.is_empty());
    assert_eq!(response.extensions["suggestions"], serde_json::json!([]));
    let text = String::from_utf8(fixture.call(&["--engagement", "open", "next"]).stdout).unwrap();
    assert!(text.starts_with("next  none  "), "{text}");

    let busy = next_fixture("unknown_effects");
    let text = String::from_utf8(busy.call(&["--engagement", "orders", "next"]).stdout).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert!(
        lines[0].starts_with("1  unknown_effects  R-effects  Effects are unknown."),
        "{text}"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("omitted  ")),
        "{text}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("next  "))
            .count(),
        3
    );
}

/// bn-bko: with no lead or run, `next` suggests the declaration's untested
/// cells in consequence order (a write before a read, no login before a
/// principal), each with the read-only map action and the lead that would
/// test it, which runs as printed.
#[test]
fn a_fresh_engagement_suggests_untested_cells_by_consequence() {
    let fixture = TestWorkspace::new();
    let response = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    assert_eq!(response.result.unwrap().as_str(), "next");
    let suggestions = response.extensions["suggestions"].as_array().unwrap();
    assert_eq!(suggestions.len(), 3, "{suggestions:?}");
    for item in suggestions {
        assert_eq!(item["category"], "cell_untested", "{item}");
        assert_eq!(item["effects"], "none");
    }
    // The only declared write is orders'; its no-login cells come first.
    let first = &suggestions[0];
    assert_eq!(first["cell"]["operation"], "write", "{first}");
    assert!(first["cell"]["actor"].is_null(), "{first}");
    assert_eq!(first["cell"]["property"], "orders", "{first}");
    assert_eq!(suggestions[1]["cell"]["operation"], "write");
    assert!(words(&response.next[0]).ends_with(&["map"]));
    let record: Vec<String> = first["record"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap().to_owned())
        .collect();
    assert!(
        record.ends_with(&[
            "--class".to_owned(),
            "web-authz/state-change".to_owned(),
            "--property".to_owned(),
            "orders".to_owned(),
            "--slot".to_owned(),
            "other=bob".to_owned(),
            "--slot".to_owned(),
            "owner=alice".to_owned(),
        ]),
        "{record:?}"
    );
    // The printed record runs: it adds the lead, which next then names.
    let argv: Vec<&str> = record.iter().skip(1).map(String::as_str).collect();
    let added = machine(fixture.call(&argv));
    assert!(added.error.is_none(), "{:?}", added.error);
    let after = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    let names_lead = after.extensions["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["category"] == "lead_ready" || item["category"] == "lead_missing_slots");
    assert!(names_lead, "{:?}", after.extensions["suggestions"]);
    assert_ne!(
        after.extensions["suggestions"][0]["subject"], first["subject"],
        "the cell a lead now maps to is not suggested again"
    );
    let text = String::from_utf8(fixture.call(&["--engagement", "orders", "next"]).stdout).unwrap();
    assert!(
        text.lines()
            .any(|line| line.starts_with("record  scourge ")),
        "{text}"
    );
}

/// Three verify attempts of `lead` at revision 1 with no valid result: two
/// invalid finalized runs and one whose acquisition failed, admitted in that
/// order (receipt revisions 1 to 3; the run IDs sort the other way).
fn seed_attempts(fixture: &TestWorkspace, engagement: &EngagementId, lead: &str) {
    for (index, run_id) in ["R-c", "R-b", "R-a"].into_iter().enumerate() {
        let run_id = format!("{run_id}-{}", engagement.as_str());
        let mut run = Run::declare(engagement.clone(), Sha256Digest::of(run_id.as_bytes()));
        run.id = run_id.parse().unwrap();
        if index < 2 {
            run.state = scourge_core::wire::RunState::Finalized;
            run.oracle_result = Some(scourge_core::wire::OracleResult::Invalid);
        } else {
            run.state = scourge_core::wire::RunState::Running;
        }
        historical_run::seed(&fixture.database(), &run);
        let raw = Connection::open(fixture.database()).unwrap();
        raw.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
            false,
        )
        .unwrap();
        raw.execute(
            "INSERT INTO request_keys (key, engagement_id, binding, command, input,
             input_digest, run_id, receipt_revision, lead_id, lead_revision, engagement_revision)
             VALUES (?1, ?2, 'binding', 'verify', '{}', ?3, ?4, ?5, ?6, 1, 1)",
            rusqlite::params![
                run.request_key.as_str(),
                engagement.as_str(),
                Sha256Digest::of(b"input").as_str(),
                run.id.as_str(),
                i64::try_from(index + 1).unwrap(),
                lead,
            ],
        )
        .unwrap();
        if index == 2 {
            raw.execute(
                "INSERT INTO run_acquisition_failures (run_id, cause, code, recorded_at, revision)
                 VALUES (?1, 'Evidence.BackendTimeout', 'EVIDENCE_INCOMPLETE', ?2, 1)",
                rusqlite::params![run.id.as_str(), OBSERVED],
            )
            .unwrap();
        }
    }
}

/// bn-bko: after `stall_after` attempts (3 by default) of one lead revision
/// with no valid result, `next` names the lead as stalled with its repeated
/// blocker and the latest run, and stops suggesting it for verify. An
/// engagement that declares a higher `stall_after` keeps it ready.
#[test]
fn a_lead_whose_attempts_change_nothing_is_named_as_stalled() {
    let fixture = TestWorkspace::new();
    let text = String::from_utf8(DECLARATION.to_vec()).unwrap();
    let patient = text.replacen(
        "audience = \"internal\"",
        "stall_after = 4\naudience = \"internal\"",
        1,
    );
    workspace::add_engagement(
        &fixture.root,
        None,
        &fixture.state,
        "patient",
        patient.as_bytes(),
    )
    .unwrap();
    let patient_id: EngagementId = "patient".parse().unwrap();
    let mut store = fixture.store();
    let class = Some("web-authz/private-object-read");
    seed_next_lead(&mut store, &fixture.id, "L-00002", class);
    seed_next_lead(&mut store, &patient_id, "L-00012", class);
    drop(store);
    seed_attempts(&fixture, &fixture.id, "L-00002");
    seed_attempts(&fixture, &patient_id, "L-00012");

    let response = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    let suggestions = response.extensions["suggestions"].as_array().unwrap();
    let stalled = &suggestions[0];
    assert_eq!(stalled["category"], "lead_stalled", "{suggestions:?}");
    assert_eq!(stalled["subject"], "L-00002");
    assert_eq!(stalled["stall_after"], 3);
    // Two invalid results outnumber the one acquisition failure.
    assert_eq!(stalled["blocker"], "oracle invalid", "{stalled}");
    assert_eq!(stalled["repeated"], 2);
    // Admission order, not run ID order: R-a was admitted last.
    assert_eq!(
        stalled["runs"],
        serde_json::json!(["R-c-orders", "R-b-orders", "R-a-orders"])
    );
    assert!(words(&response.next[0]).ends_with(&["show", "R-a-orders"]));
    assert!(
        suggestions
            .iter()
            .all(|item| item["category"] != "lead_ready"),
        "a stalled lead is not suggested for verify: {suggestions:?}"
    );
    let text = String::from_utf8(fixture.call(&["--engagement", "orders", "next"]).stdout).unwrap();
    assert!(
        text.lines()
            .next()
            .is_some_and(|line| line.contains("blocker=oracle invalid  runs=3")),
        "{text}"
    );

    let patient = machine(fixture.call(&["--json", "--engagement", "patient", "next"]));
    let first = &patient.extensions["suggestions"][0];
    assert_eq!(first["category"], "lead_ready", "{first}");
    assert_eq!(first["subject"], "L-00012");
}

/// Plan §7.5 (bn-1duk): a run the operator disposed of keeps its unknown
/// effects in every read. `next` and status order an undisposed run first and
/// name the disposed one with its own reason; `show` and `list runs` carry the
/// disposition with the actor and reason withheld.
#[test]
fn a_disposed_run_keeps_unknown_effects_in_status_next_show_and_list() {
    let fixture = next_fixture("unknown_effects");
    // A second unknown-effects run, after R-effects in ID order.
    let mut later = Run::declare(fixture.id.clone(), Sha256Digest::of(b"later"));
    later.id = "R-later".parse().unwrap();
    later.steps.push(scourge_core::domain::RunStep {
        number: 1,
        step: "round.1.P".parse().unwrap(),
        request_digest: Sha256Digest::of(b"plant"),
        flow_id_floor: Some(40),
        instrument_reference: None,
        effects: None,
        flows: Vec::new(),
    });
    historical_run::seed(&fixture.database(), &later);
    let raw = Connection::open(fixture.database()).unwrap();
    raw.execute("UPDATE runs SET state='finalized' WHERE id='R-effects'", [])
        .unwrap();
    raw.execute(
        "INSERT INTO run_dispositions (run_id, actor, reason, disposed_at, revision)
         VALUES ('R-effects', 'actor-text-Zq81', 'reason-text-Zq81', ?1, 1)",
        [OBSERVED],
    )
    .unwrap();
    drop(raw);

    let next = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    let suggestions = next.extensions["suggestions"].as_array().unwrap();
    assert_eq!(suggestions[0]["subject"], "R-later", "{suggestions:?}");
    assert_eq!(
        suggestions[0]["reason"],
        "Effects are unknown. Review the run before continuing."
    );
    assert_eq!(suggestions[1]["subject"], "R-effects", "{suggestions:?}");
    assert_eq!(suggestions[1]["category"], "unknown_effects");
    assert!(
        suggestions[1]["reason"]
            .as_str()
            .unwrap()
            .contains("The operator disposed of the run by name"),
        "{suggestions:?}"
    );
    let status = machine(fixture.call(&["--json", "--engagement", "orders", "status"]));
    assert_eq!(status.next[0], next.next[0], "status and next disagree");
    assert_eq!(status.extensions["counts"]["attention_runs"], 3);

    let shown = machine(fixture.call(&["--json", "--engagement", "orders", "show", "R-effects"]));
    assert_eq!(shown.extensions["run_effects"], "unknown");
    assert_eq!(shown.extensions["disposition"]["disposed"], true);
    assert_eq!(shown.extensions["disposition"]["text_withheld"], true);
    let listed = machine(fixture.call(&["--json", "--engagement", "orders", "list", "runs"]));
    assert_eq!(listed.extensions["run_effects"]["R-effects"], "unknown");
    assert_eq!(
        listed.extensions["run_dispositions"]["R-effects"]["disposed"],
        true
    );
    assert!(
        listed.extensions["run_dispositions"]
            .get("R-later")
            .is_none()
    );
    for response in [&next, &status, &shown, &listed] {
        let text = serde_json::to_string(response).unwrap();
        assert!(!text.contains("Zq81"), "{text}");
    }

    // With only the disposed run left, it still takes status's Next line,
    // with its own caveat: its effects stay unknown.
    let raw = Connection::open(fixture.database()).unwrap();
    raw.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER,
        false,
    )
    .unwrap();
    raw.execute("DELETE FROM run_steps WHERE run_id='R-later'", [])
        .unwrap();
    raw.execute(
        "UPDATE runs SET state='finalized', effects='none' WHERE id='R-later'",
        [],
    )
    .unwrap();
    drop(raw);
    let status = machine(fixture.call(&["--json", "--engagement", "orders", "status"]));
    assert!(words(&status.next[0]).ends_with(&["show", "R-effects"]));
    assert!(
        status.extensions["caveats"]
            .as_array()
            .unwrap()
            .iter()
            .any(|caveat| caveat
                .as_str()
                .unwrap()
                .contains("disposed of the run by name")),
        "{status:?}"
    );
}

#[test]
fn next_names_a_disputed_finding_until_its_objection_is_withdrawn() {
    let fixture = next_fixture("finding_awaiting_retest_or_report");
    let suggestion = |fixture: &TestWorkspace| {
        let response = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
        let mut harness = ActionHarness::default();
        harness.collect(&response);
        harness.launch_all(fixture);
        response.extensions["suggestions"][0].clone()
    };
    assert!(suggestion(&fixture).get("disputed").is_none());

    let objected = fixture.call(&[
        "--json",
        "--engagement",
        "orders",
        "finding",
        "object",
        "finding:L-00005",
        "--reason",
        "the control was not independent",
        "--actor",
        "reviewer",
    ]);
    assert!(objected.status.success(), "{objected:?}");
    let disputed = suggestion(&fixture);
    assert_eq!(disputed["category"], "finding_awaiting_retest_or_report");
    assert_eq!(disputed["subject"], "finding:L-00005");
    assert_eq!(disputed["disputed"], true);
    assert!(
        disputed["reason"]
            .as_str()
            .unwrap()
            .starts_with("An objection is recorded and not withdrawn."),
        "{disputed}"
    );

    let withdrawn = fixture.call(&[
        "--json",
        "--engagement",
        "orders",
        "finding",
        "object",
        "finding:L-00005",
        "--withdraw",
        "--reason",
        "checked again",
        "--actor",
        "reviewer",
    ]);
    assert!(withdrawn.status.success(), "{withdrawn:?}");
    assert!(suggestion(&fixture).get("disputed").is_none());
}

fn handoff_json(fixture: &TestWorkspace, extra: &[&str]) -> (Output, ResponseV1) {
    let mut args = vec!["--json", "--engagement", "orders", "handoff"];
    args.extend_from_slice(extra);
    let output = fixture.call(&args);
    let response = machine(Output {
        status: output.status,
        stdout: output.stdout.clone(),
        stderr: output.stderr.clone(),
    });
    (output, response)
}

/// A successor given only the handoff can name the target, the claim, the
/// strongest caveat, the unknown effects and the next action; the action is
/// the one `next` and `status` name, and it runs as printed.
#[test]
fn handoff_names_target_claim_caveat_unknown_effects_and_next_action() {
    let fixture = next_fixture("unknown_effects");
    let before = (content(&fixture.root), content(&fixture.state));
    let (_, response) = handoff_json(&fixture, &[]);
    assert_eq!(response.command.as_ref().unwrap().as_str(), "handoff");
    let handoff = &response.extensions["handoff"];
    assert_eq!(handoff["target"]["engagement"], "orders");
    assert_eq!(handoff["target"]["required_custody"], "shared");
    assert_eq!(handoff["caveat"]["code"], "unknown_effects");
    assert!(
        handoff["caveat"]["text"]
            .as_str()
            .unwrap()
            .starts_with("Effects are unknown.")
    );
    assert_eq!(handoff["unknown_effects"]["runs"][0], "R-effects");
    assert!(
        handoff["unknown_effects"]["note"]
            .as_str()
            .unwrap()
            .starts_with("Do not repeat")
    );
    assert_eq!(handoff["owed_cleanup"]["runs"][0], "R-cleanup");
    assert!(handoff["claim"]["id"].as_str().unwrap().starts_with("L-"));
    // Lead text is withheld, as in every read; the claim is named by its
    // declared class, property and principals.
    assert_eq!(handoff["claim"]["text_withheld"], true);
    assert!(!handoff.to_string().contains("hostile lead body"));

    let next = machine(fixture.call(&["--json", "--engagement", "orders", "next"]));
    let status = machine(fixture.call(&["--json", "--engagement", "orders", "status"]));
    assert_eq!(response.next, [next.next[0].clone()]);
    assert_eq!(response.next[0], status.next[0]);
    assert!(words(&response.next[0]).ends_with(&["show", "R-effects"]));
    assert_eq!(
        handoff["next_action"]["argv"].as_array().unwrap().len(),
        response.next[0].argv.len()
    );
    let mut harness = ActionHarness::default();
    harness.collect(&response);
    harness.launch_all(&fixture);

    // Text carries the same fields, and a recorded value never starts a label line.
    let text = text(fixture.call(&["--engagement", "orders", "handoff"]));
    let labels: Vec<_> = text
        .lines()
        .map(|line| line.split("  ").next().unwrap())
        .collect();
    for label in [
        "Target",
        "Claim",
        "Caveat",
        "Unknown effects",
        "Cleanup owed",
        "Next",
    ] {
        assert_eq!(
            labels.iter().filter(|l| **l == label).count(),
            1,
            "{label}: {text}"
        );
    }
    assert!(
        text.contains("Unknown effects  1 run(s)  R-effects"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert_eq!((content(&fixture.root), content(&fixture.state)), before);
}

#[test]
fn handoff_with_nothing_recorded_says_so_and_points_at_lead_add() {
    let fixture = TestWorkspace::new();
    let (_, response) = handoff_json(&fixture, &[]);
    let handoff = &response.extensions["handoff"];
    assert!(handoff["claim"].is_null());
    assert_eq!(handoff["unknown_effects"]["count"], 0);
    assert_eq!(handoff["caveat"]["code"], "shared_state");
    assert!(words(&response.next[0]).ends_with(&["lead", "add", "--help"]));
    let text = text(fixture.call(&["handoff"]));
    assert!(text.contains("Claim  none recorded"), "{text}");
    assert!(text.contains("Unknown effects  none"), "{text}");
}

/// The bound is on the encoded response, exact: the full response fits at its
/// own size and loses an entry one byte below it. With thousands of leads the
/// default stays within 16 KiB and keeps every fixed field.
#[test]
fn handoff_is_bounded_exactly_and_by_default_to_16_kib() {
    let fixture = TestWorkspace::new();
    let mut store = fixture.store();
    for id in 0..300 {
        seed_next_lead(
            &mut store,
            &fixture.id,
            &format!("L-{id:05}"),
            Some("web-authz/private-object-read"),
        );
    }
    drop(store);
    let (full, response) = handoff_json(&fixture, &["--max-bytes", "65536"]);
    let size = full.stdout.len();
    assert!((10_000..65_536).contains(&size), "{size}");
    assert_eq!(response.extensions["handoff"]["entries_omitted"], 0);
    assert_eq!(
        response.extensions["handoff"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        300
    );

    let exact = size.to_string();
    let (at, response) = handoff_json(&fixture, &["--max-bytes", &exact]);
    assert_eq!(at.stdout.len(), size);
    assert_eq!(response.extensions["handoff"]["entries_omitted"], 0);

    let below = (size - 1).to_string();
    let (under, response) = handoff_json(&fixture, &["--max-bytes", &below]);
    assert!(under.stdout.len() < size, "{} {size}", under.stdout.len());
    let handoff = &response.extensions["handoff"];
    assert_eq!(handoff["entries_omitted"], 1);
    assert_eq!(handoff["entries"].as_array().unwrap().len(), 299);

    // Default: 16 KiB, and a shorter bound fits in turn.
    let (default, response) = handoff_json(&fixture, &[]);
    assert!(
        default.stdout.len() <= 16 * 1024,
        "{}",
        default.stdout.len()
    );
    assert_eq!(response.extensions["handoff"]["bound_bytes"], 16 * 1024);
    for bound in [4096usize, 8192, 16 * 1024] {
        let (output, response) = handoff_json(&fixture, &["--max-bytes", &bound.to_string()]);
        assert!(
            output.stdout.len() <= bound,
            "{bound}: {}",
            output.stdout.len()
        );
        let handoff = &response.extensions["handoff"];
        assert_eq!(handoff["counts"]["leads"], 300);
        assert!(handoff["entries_omitted"].as_u64().unwrap() > 0, "{bound}");
        for field in [
            "target",
            "claim",
            "caveat",
            "unknown_effects",
            "next_action",
        ] {
            assert!(!handoff[field].is_null(), "{bound}: {field}");
        }
        let text = fixture.call(&[
            "--engagement",
            "orders",
            "handoff",
            "--max-bytes",
            &bound.to_string(),
        ]);
        assert!(
            text.stdout.len() <= bound,
            "{bound}: text {}",
            text.stdout.len()
        );
        assert!(
            String::from_utf8(text.stdout)
                .unwrap()
                .contains("Omitted  ")
        );
    }

    // Outside the supported range is a usage error and nothing runs.
    for bad in ["4095", "262145", "0", "many"] {
        let output = fixture.call(&["--engagement", "orders", "handoff", "--max-bytes", bad]);
        assert_eq!(output.status.code(), Some(2), "{bad}: {output:?}");
    }
}

#[test]
fn handoff_stays_within_the_default_bound_with_two_thousand_leads_and_many_runs() {
    let fixture = next_fixture("unknown_effects");
    let mut store = fixture.store();
    for id in 100..2100 {
        seed_lead(&mut store, &fixture.id, id, LEAD_BODY);
    }
    drop(store);
    let (output, response) = handoff_json(&fixture, &[]);
    assert!(output.stdout.len() <= 16 * 1024, "{}", output.stdout.len());
    let handoff = &response.extensions["handoff"];
    assert!(handoff["entries_omitted"].as_u64().unwrap() > 1000);
    assert_eq!(handoff["unknown_effects"]["runs"][0], "R-effects");
    assert_eq!(handoff["caveat"]["code"], "unknown_effects");
}

/// M3.6a: `handoff --slice K --of N` splits the coverage cells by resource
/// class. Every cell is in exactly one slice, a slice lists only its own
/// cells and leads, K outside 1..N is refused, and nothing is written.
#[test]
fn a_slice_handoff_lists_only_its_own_cells_and_the_slices_cover_every_cell() {
    let fixture = TestWorkspace::new();
    let before = (content(&fixture.root), content(&fixture.state));
    let coverage = machine(fixture.call(&["--json", "--engagement", "orders", "coverage"]));
    let key = |cell: &serde_json::Value| {
        format!(
            "{}/{}/{}/{}",
            cell["resource"], cell["operation"], cell["owner"], cell["actor"]
        )
    };
    let mut expected: Vec<String> = coverage.extensions["coverage"]["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(key)
        .collect();
    expected.sort();
    assert!(!expected.is_empty());

    for of in ["1", "2", "3"] {
        let mut seen = Vec::new();
        let mut owned = Vec::new();
        for index in 1..=of.parse::<usize>().unwrap() {
            let (output, response) =
                handoff_json(&fixture, &["--slice", &index.to_string(), "--of", of]);
            assert!(output.status.success(), "{output:?}");
            let slice = &response.extensions["handoff"]["slice"];
            assert_eq!(slice["index"], index);
            assert_eq!(slice["cells_omitted"], 0);
            let resources: Vec<String> = slice["resources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect();
            for cell in slice["cells"].as_array().unwrap() {
                assert!(resources.contains(&cell["resource"].as_str().unwrap().to_owned()));
                seen.push(key(cell));
            }
            owned.extend(resources);
            assert_eq!(slice["authority"]["required_custody"], "shared");
            assert!(slice["authority"]["allow_effects"].is_array());
            assert!(slice["bindings"]["operator_slots"].is_object());
            assert!(!response.next.is_empty());
        }
        seen.sort();
        assert_eq!(seen, expected, "every cell in exactly one of {of} slices");
        let unique: std::collections::BTreeSet<&String> = owned.iter().collect();
        assert_eq!(unique.len(), owned.len(), "no resource class in two slices");
        // The same inputs give the same slices.
        let (_, again) = handoff_json(&fixture, &["--slice", "1", "--of", of]);
        let (_, first) = handoff_json(&fixture, &["--slice", "1", "--of", of]);
        assert_eq!(
            again.extensions["handoff"]["slice"],
            first.extensions["handoff"]["slice"]
        );
    }

    let output = fixture.call(&[
        "--json",
        "--engagement",
        "orders",
        "handoff",
        "--slice",
        "3",
        "--of",
        "2",
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let refused: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refused["error"]["code"], "USAGE_ERROR");
    assert_eq!(refused["error"]["commit_status"], "not_committed");
    let output = fixture.call(&[
        "--json",
        "--engagement",
        "orders",
        "handoff",
        "--slice",
        "1",
    ]);
    assert!(!output.status.success(), "--slice needs --of");

    let text = text(fixture.call(&[
        "--engagement",
        "orders",
        "handoff",
        "--slice",
        "1",
        "--of",
        "2",
    ]));
    assert!(text.starts_with("Target"), "{text}");
    assert!(text.contains("\nSlice  1 of 2  "), "{text}");
    assert_eq!((content(&fixture.root), content(&fixture.state)), before);
}

#[test]
fn work_links_are_recorded_and_read_without_bn_and_change_no_state() {
    let fixture = TestWorkspace::new();
    // PATH is the workspace root. A `bn` there records any call, so the
    // test shows that no work command, status or handoff ever runs it.
    let marker = fixture.state.join("bn-called");
    let bn = fixture.root.join("bn");
    std::fs::write(
        &bn,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(
        &bn,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .unwrap();
    let call = |args: &[&str]| {
        let mut argv = vec!["--json", "--engagement", "orders"];
        argv.extend_from_slice(args);
        fixture.call(&argv)
    };
    let value =
        |output: Output| -> serde_json::Value { serde_json::from_slice(&output.stdout).unwrap() };

    let empty = value(call(&["work", "list"]));
    assert_eq!(empty["result"], "work-links");
    assert_eq!(empty["work_links"]["total"], 0);
    let status = value(call(&["status"]));
    assert!(status.get("work_links").is_none(), "{status}");
    let coverage_before = call(&["coverage"]).stdout;
    let next_before = call(&["next"]).stdout;

    let linked = call(&[
        "work",
        "link",
        "slice:1/2",
        "--item",
        "bn-abc",
        "--actor",
        "w1",
    ]);
    assert!(linked.status.success(), "{linked:?}");
    let linked = value(linked);
    assert_eq!(linked["result"], "work-linked");
    assert_eq!(linked["work_link"]["target"], "slice:1/2");
    assert_eq!(linked["work_link"]["item"], "bn-abc");
    assert_eq!(linked["work_link"]["linked_by"], "w1");
    assert!(
        call(&["work", "link", "slice:1/2", "--item", "bn-def"])
            .status
            .success()
    );

    // Refusals write nothing.
    for (args, code) in [
        (
            vec!["work", "link", "slice:3/2", "--item", "x"],
            "USAGE_ERROR",
        ),
        (
            vec!["work", "link", "slice:1/65", "--item", "x"],
            "USAGE_ERROR",
        ),
        (
            vec!["work", "link", "lead:L-1", "--item", "x"],
            "USAGE_ERROR",
        ),
        (
            vec!["work", "link", "slice:1/2", "--item", "  "],
            "USAGE_ERROR",
        ),
        (
            vec!["work", "link", "finding:L-absent", "--item", "x"],
            "OBJECT_NOT_FOUND",
        ),
    ] {
        let refused = value(call(&args));
        assert_eq!(refused["error"]["code"], code, "{args:?}: {refused}");
        assert_eq!(refused["error"]["commit_status"], "not_committed");
    }

    let listed = value(call(&["work", "list"]));
    assert_eq!(listed["work_links"]["total"], 2);
    let items: Vec<_> = listed["work_links"]["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|link| link["item"].as_str().unwrap())
        .collect();
    assert_eq!(items, ["bn-def", "bn-abc"], "newest first");

    let status = value(call(&["status"]));
    assert_eq!(status["work_links"]["total"], 2, "{status}");
    let text = fixture.call(&["--engagement", "orders", "status"]);
    assert!(
        String::from_utf8_lossy(&text.stdout)
            .contains("Work links  2: slice:1/2 bn-def, slice:1/2 bn-abc"),
        "{text:?}"
    );

    let (_, own) = handoff_json(&fixture, &["--slice", "1", "--of", "2"]);
    assert_eq!(
        own.extensions["handoff"]["slice"]["work_items"],
        serde_json::json!({"items": ["bn-def", "bn-abc"], "total": 2})
    );
    let (_, other) = handoff_json(&fixture, &["--slice", "2", "--of", "2"]);
    assert!(
        other.extensions["handoff"]["slice"]
            .get("work_items")
            .is_none()
    );
    let (_, thirds) = handoff_json(&fixture, &["--slice", "1", "--of", "3"]);
    assert!(
        thirds.extensions["handoff"]["slice"]
            .get("work_items")
            .is_none()
    );

    // No lead, run, finding or coverage state reads a link.
    assert_eq!(call(&["coverage"]).stdout, coverage_before);
    assert_eq!(call(&["next"]).stdout, next_before);
    assert!(!marker.exists(), "a command called bn");
}

/// `work start` through a stand-in Vessel: one worker per slice, each given
/// only its own slice's handoff, recording leads in parallel through the CLI.
/// Without Vessel only `work start` refuses; `--plan` and every other
/// command work.
#[test]
fn managed_workers_take_one_slice_each_and_refuse_only_without_vessel() {
    let fixture = TestWorkspace::new();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let out = fixture.temporary.path().join("worker out");
    let vessel_state = fixture.temporary.path().join("vessel state");
    fs::create_dir(&out).unwrap();
    let start = |path: &Path, extra: &[&str]| -> serde_json::Value {
        let worker = fixtures.join("slice-worker.sh");
        let scourge = transport::scourge();
        let mut argv = vec!["--json", "--engagement", "orders", "work", "start"];
        argv.extend_from_slice(extra);
        argv.extend([
            "--",
            "/bin/sh",
            worker.to_str().unwrap(),
            scourge.to_str().unwrap(),
        ]);
        // An operator command, run outside any worker boundary; the
        // workers' own commands take the lane's transport.
        let output = Command::new(transport::direct())
            .current_dir(&fixture.root)
            .env_remove("FORMAT")
            .env("XDG_STATE_HOME", &fixture.state)
            .env("HOME", &fixture.state)
            .env("PATH", path)
            .env("FAKE_VESSEL_STATE", &vessel_state)
            .env("WORKER_OUT", &out)
            .args(&argv)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    };

    // No Vessel on PATH: a typed refusal that starts and writes nothing.
    let refused = start(&fixture.root, &["--slices", "2"]);
    assert_eq!(
        refused["error"]["code"], "CAPABILITY_UNAVAILABLE",
        "{refused}"
    );
    assert_eq!(refused["error"]["commit_status"], "not_committed");
    assert_eq!(refused["advice"][0]["type"], "worker-runtime-unavailable");
    assert!(fs::read_dir(&out).unwrap().next().is_none());
    let status: serde_json::Value =
        serde_json::from_slice(&fixture.call(&["--json", "status"]).stdout).unwrap();
    assert_eq!(status["ok"], true);
    // A plan needs no Vessel and starts nothing.
    let plan = start(&fixture.root, &["--slices", "2", "--plan"]);
    assert_eq!(plan["result"], "workers-planned", "{plan}");
    let planned = plan["workers"]["workers"].as_array().unwrap();
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[1]["vessel"][0], "vessel");
    assert_eq!(
        planned[1]["vessel"].as_array().unwrap().last().unwrap(),
        "HANDOFF"
    );
    assert!(planned[1]["handoff"].as_array().unwrap().ends_with(&[
        "--slice".into(),
        "2".into(),
        "--of".into(),
        "2".into()
    ]));
    assert!(fs::read_dir(&out).unwrap().next().is_none());

    // With Vessel: one worker per slice, each with its own handoff only.
    let bin = fixture.temporary.path().join("bin");
    fs::create_dir(&bin).unwrap();
    symlink(fixtures.join("fake-vessel.sh"), bin.join("vessel")).unwrap();
    let finished = start(&bin, &["--slices", "2", "--timeout", "60"]);
    assert_eq!(finished["result"], "workers-finished", "{finished}");
    let workers = finished["workers"]["workers"].as_array().unwrap();
    assert_eq!(workers.len(), 2);
    assert_eq!(finished["workers"]["failed"], 0, "{finished}");
    assert_eq!(finished["workers"]["leads_recorded"], 2, "{finished}");
    let mut resources = Vec::new();
    for worker in workers {
        let name = worker["name"].as_str().unwrap();
        assert_eq!(worker["exit_code"], 0, "{worker}");
        let handoff = fs::read_to_string(out.join(format!("{name}.handoff"))).unwrap();
        let slice = format!("Slice  {} of 2  ", worker["slice"]);
        assert!(handoff.contains(&slice), "{handoff}");
        let env = fs::read_to_string(out.join(format!("{name}.env"))).unwrap();
        assert_eq!(env.trim(), format!("{name} {}/2", worker["slice"]));
        let line = handoff
            .lines()
            .find(|line| line.starts_with("Slice  "))
            .unwrap();
        resources.push(line.rsplit("  ").next().unwrap().to_owned());
        let lead: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join(format!("{name}.lead"))).unwrap()).unwrap();
        assert_eq!(lead["ok"], true, "{lead}");
    }
    // Disjoint slices: no worker's handoff names another's resource classes.
    for (index, own) in resources.iter().enumerate() {
        let other = &resources[1 - index];
        let name = workers[index]["name"].as_str().unwrap();
        let handoff = fs::read_to_string(out.join(format!("{name}.handoff"))).unwrap();
        for resource in other.split(',') {
            assert!(!own.split(',').any(|mine| mine == resource));
            assert!(!handoff.contains(resource), "{name} sees {resource}");
        }
    }
    let leads: serde_json::Value =
        serde_json::from_slice(&fixture.call(&["--json", "list", "leads"]).stdout).unwrap();
    assert_eq!(leads["ok"], true);
}
