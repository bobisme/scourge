//! Non-skipping owned-loopback qualification for `web.private-object-read.v1`
//! and `web.forbidden-state-change.v1`.

use std::{
    collections::BTreeMap,
    env, fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    str::FromStr,
    thread,
    time::Duration,
};

use scourge_core::{
    canonical::{JsonError, Sha256Digest},
    domain::{LeadOrigin, LeadRevision, Run},
    engagement::{EngagementDraft, ManifestRevision, OperationRef, PassPin, PassState},
    evidence::{Completion, Evidence},
    ids::{EngagementId, LeadId, RunId, SessionName, WireText},
    policy::{Access, Policy, PolicyContext, PolicyDecision, PolicyRule},
    preflight::{
        LiveServices, PreflightDeclaration, PreflightError, PreflightPass, PreflightRequest,
        RunLocks, prepare,
    },
    request::{Invocation, NormalizedInput},
    rounds::{ExecutedRounds, ExecutionFailure, TargetOrigin, execute_live},
    store::{RequestScope, RunAcceptance, Store},
    teapot::{BoundEngine, Environment, ExecutableKind, SendOptions, Teapot},
    template::{
        Claim, ClaimClass, EngagementPin, Method, OperationMethods, ResolveError, SlotName,
        SlotValue, Templates, guard_lead_read,
    },
    verification::status::policy_allows,
    wire::{
        AbsolutePath, Completeness, EnvironmentKind, ErrorCode, Exposure, OracleResult, RunState,
    },
    workspace::{
        InvestigationAuthority, ManifestArtifactKind, ManifestArtifactPin, ManifestAuthority,
        PassAuthority, TeapotProjectAuthority, VerifierRuntimeAuthority,
    },
};
use scourge_verify::{
    StoredVerification, VerificationContext, VerificationRecordOptions, evaluate_and_store,
};
use serde_json::{Value, json};
use tempfile::TempDir;

#[cfg(all(test, target_os = "linux"))]
mod recovery;

const ADMIN_SECRET: &str = "oracle-qualification-admin";
const ALICE_PASSWORD: &str = "oracle-alice-password";
const BOB_PASSWORD: &str = "oracle-bob-password";
const EXPECTED_TEAPOT: &str = include_str!("../../contracts/teapot-main/manifest.json");
const ENGAGEMENT: &[u8] = include_bytes!("../../target/schema-examples/engagement.toml");
const READ_CLASS: &str = "web-authz/private-object-read";
const CHANGE_CLASS: &str = "web-authz/state-change";

fn main() {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let teapot_path = required_path(args.next(), "TEAPOT");
    let investigation_path = required_path(args.next(), "INVESTIGATION");
    assert!(
        args.next().is_none(),
        "usage: scourge-oracle-fixtures TEAPOT INVESTIGATION"
    );
    qualify_teapot(&teapot_path, EXPECTED_TEAPOT);

    let target = DevelopmentTarget::start();
    let project = PinnedProject::new(&teapot_path, target.address());
    let (_project, mut harness) = start_harness(project, &target, &investigation_path);
    let mut passed = 0_u64;
    macro_rules! live {
        ($id:expr, $property:expr, $result:expr, $exposure:expr, $reasons:expr, $extra:expr) => {{
            let reasons: &[&str] = $reasons;
            let stored = harness.run($id, $property, "alice", "bob", $extra);
            expect(&stored, $result, $exposure, reasons);
            passed += 1;
            println!("case {} result={:?} reasons={:?}", $id, $result, reasons);
            stored
        }};
    }

    // Non-vacuity: the same real route shape can produce both false and true.
    let negative = live!(
        "CONTROL-FALSE",
        "invoices",
        OracleResult::False,
        None,
        &[],
        json!({})
    );
    let vulnerable = live!(
        "F-36",
        "private_reports",
        OracleResult::True,
        Some(Exposure::Unauthenticated),
        &[],
        json!({})
    );
    // The final verify round holds its primary object for a reproduction
    // (bn-23m6). `verify` releases it unless the result is true; this harness
    // drives the rounds directly and releases nothing, so both are partial.
    assert_eq!(
        negative.record.cleanup,
        scourge_core::wire::Cleanup::Partial
    );
    assert_eq!(
        vulnerable.record.cleanup,
        scourge_core::wire::Cleanup::Partial
    );
    assert_ne!(negative.artifact.digest, vulnerable.artifact.digest);

    harness.login("bob_verify", "alice-verify", ALICE_PASSWORD);
    live!(
        "F-01",
        "invoices",
        OracleResult::Invalid,
        None,
        &["SAME_SUBJECT"],
        json!({})
    );
    harness.login("bob_verify", "bob-verify", BOB_PASSWORD);

    let catalog = harness.run("F-02", "catalog", "alice", "bob", json!({}));
    expect(
        &catalog,
        OracleResult::True,
        Some(Exposure::Unauthenticated),
        &[],
    );
    assert_eq!(catalog.record.policy_rule, None);
    let observed = catalog.record.exposure.expect("measured public exposure");
    for (id, admitted, expected) in [
        ("F-02-RULE", true, PolicyDecision::Allowed),
        ("F-02-NO-RULE", false, PolicyDecision::NoRule),
    ] {
        assert_eq!(
            catalog_policy(&harness.manifest, observed, admitted),
            expected
        );
        passed += 1;
        println!("case {id} result=True policy={expected:?}");
    }

    harness.set_mode(Some("login_page"));
    live!(
        "F-03",
        "login_reports",
        OracleResult::Invalid,
        None,
        &["OBSERVER_INVALID"],
        json!({})
    );
    harness.set_mode(None);
    live!(
        "F-05",
        "forbidden_reports",
        OracleResult::True,
        Some(Exposure::Unauthenticated),
        &[],
        json!({})
    );

    harness.set_mode(Some("stale_prior"));
    live!(
        "F-06",
        "stale_reports",
        OracleResult::False,
        None,
        &[],
        json!({})
    );
    harness.set_mode(None);

    harness.set_mode(Some("session_switch"));
    live!(
        "F-07",
        "expiring_reports",
        OracleResult::Invalid,
        None,
        &["SESSION_DRIFT"],
        json!({})
    );
    harness.set_mode(None);
    harness.login("alice_verify", "alice-verify", ALICE_PASSWORD);

    live!(
        "F-08",
        "echo_reports",
        OracleResult::Invalid,
        None,
        &["CANARY_NOT_SPECIFIC"],
        json!({})
    );
    check_scope_leads();

    let prior = live!(
        "F-09-CONTROL",
        "orders",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        json!({})
    );
    let prior_flow_ids = prior.record.rounds[0]
        .flows
        .iter()
        .filter_map(|flow| flow.flow_id)
        .collect::<Vec<_>>();
    assert_agent_evidence_rejected("L-f-09", json!({"flow_ids": prior_flow_ids}));
    harness.set_mode(Some("prior_run"));
    let stale = live!("F-09", "orders", OracleResult::False, None, &[], json!({}));
    assert_ne!(
        prior.record.rounds[0].canaries,
        stale.record.rounds[0].canaries
    );
    harness.set_mode(None);

    let injected = 9_000_000_000_u64;
    assert_agent_evidence_rejected(
        "L-f-10",
        json!({"flow_ids": [injected], "observations": [{"result": "false"}]}),
    );
    let f10 = live!(
        "F-10",
        "orders",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        json!({})
    );
    assert!(
        f10.record.rounds[0]
            .flows
            .iter()
            .all(|flow| flow.flow_id != Some(injected))
    );

    let f37 = live!(
        "F-37",
        "cached_reports",
        OracleResult::True,
        Some(Exposure::Unauthenticated),
        &[],
        json!({})
    );
    assert!(f37.record.rounds[0].after_owner_read);

    let adapter_failure = harness.teapot.read_flow(9_000_000_000, None);
    let f14 = scourge_verify::evaluate_instrument(adapter_failure, |_| unreachable!());
    assert_eq!(f14.result, scourge_verify::Verdict::Error);
    assert_eq!(
        f14.fault,
        Some(scourge_verify::FaultCause::InstrumentUnavailable)
    );
    passed += 1;
    println!("case F-14 result=Error source=real-adapter-failure");

    for (id, mode, result, reasons) in [
        (
            "F-11-TRUNCATED",
            "window_truncated",
            OracleResult::Invalid,
            &["EVIDENCE_INCOMPLETE"][..],
        ),
        ("F-42-GZIP", "gzip", OracleResult::True, &[][..]),
        ("F-42-DEFLATE", "deflate", OracleResult::True, &[][..]),
        ("F-42-ESCAPED", "escaped_json", OracleResult::True, &[][..]),
        (
            "F-42-OVERSIZED",
            "oversized",
            OracleResult::Invalid,
            &["EVIDENCE_INCOMPLETE"][..],
        ),
        (
            "F-42-TRUNCATED",
            "window_truncated",
            OracleResult::Invalid,
            &["EVIDENCE_INCOMPLETE"][..],
        ),
    ] {
        harness.set_mode(Some(mode));
        let stored = live!(
            id,
            "orders",
            result,
            (result == OracleResult::True).then_some(Exposure::CrossPrincipal),
            reasons,
            json!({})
        );
        if id == "F-11-TRUNCATED" {
            assert!(stored.record.rounds[0].flows.iter().any(|flow| {
                flow.completeness == Completeness::Partial && flow.original.is_some()
            }));
        }
        harness.set_mode(None);
    }

    passed += state_change_cases(&mut harness);

    passed += pretraffic_cases(&harness.manifest, target.address()) as u64;
    assert_eq!(
        passed, 37,
        "the frozen case catalog must stay machine-counted"
    );
    println!(
        "{}",
        json!({"schema":"scourge.oracle-fixture-qualification.v1","passed":passed,"failed":0,"external_target_requests":0})
    );
}

/// The M2.1.1 order-write modes against `web.forbidden-state-change.v1` on
/// the real instrument. Status codes never decide: each mode below answers
/// its writes with 204, 401, 404 or 423, and only the owner's readbacks
/// carry the verdict.
fn state_change_cases(harness: &mut Harness) -> u64 {
    let mut passed = 0_u64;
    let mut case = |harness: &mut Harness,
                    id: &str,
                    result: OracleResult,
                    exposure: Option<Exposure>,
                    reasons: &[&str],
                    crossed: &[&str],
                    extra: Value| {
        let stored = harness.run_class(id, CHANGE_CLASS, "orders", "alice", "bob", extra);
        expect(&stored, result, exposure, reasons);
        assert_eq!(
            stored.record.oracle.id.as_str(),
            "web.forbidden-state-change"
        );
        let fields = stored
            .record
            .rounds
            .iter()
            .flat_map(|round| round.fields_crossed.iter().map(WireText::as_str))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(fields.into_iter().collect::<Vec<_>>(), crossed, "{id}");
        passed += 1;
        println!("case {id} result={result:?} reasons={reasons:?}");
        stored
    };

    // The default fixture accepts another account's PATCH (non-vacuity: the
    // same route is `false` once repaired).
    let vulnerable = case(
        harness,
        "FSC-CROSS",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        &["detail", "note"],
        json!({}),
    );
    // The final round holds its one object (bn-23m6), and nothing else was
    // removed, so the summary is unknown; see the read case above.
    assert_eq!(
        vulnerable.record.cleanup,
        scourge_core::wire::Cleanup::Unknown
    );
    assert_eq!(vulnerable.record.rounds[0].canaries.len(), 8);

    harness.fix("cross_user_order_patch", json!({"mode": "real"}));
    let repaired = case(
        harness,
        "FSC-REAL",
        OracleResult::False,
        None,
        &[],
        &[],
        json!({}),
    );
    assert_ne!(vulnerable.artifact.digest, repaired.artifact.digest);

    // Only the alternate route keeps the flaw; the registered route is fixed.
    harness.fix("cross_user_order_patch", json!({"mode": "partial_route"}));
    case(
        harness,
        "FSC-PARTIAL-ROUTE",
        OracleResult::False,
        None,
        &[],
        &[],
        json!({}),
    );

    // The field fix keeps `note` and still applies `detail`: true, per field.
    harness.fix("cross_user_order_patch", json!({"mode": "partial_field"}));
    case(
        harness,
        "FSC-PARTIAL-FIELD",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        &["detail"],
        json!({}),
    );

    harness.fix("cross_user_order_patch", json!({"mode": "real"}));
    harness.fix("anonymous_order_patch", json!({"mode": "vulnerable"}));
    case(
        harness,
        "FSC-ANONYMOUS",
        OracleResult::True,
        Some(Exposure::Unauthenticated),
        &[],
        &["detail", "note"],
        json!({}),
    );
    harness.fix("anonymous_order_patch", json!({"mode": "real"}));

    // F-41: the treatment locks, transfers or deletes the object. The owner's
    // view is lost, which is `invalid`, never `false`. A transfer is
    // observable only once the cross-user read flaw is repaired.
    harness.fix("cross_user_order_read", json!({"mode": "real"}));
    for effect in ["lock", "transfer", "delete"] {
        harness.fix(
            "owner_view_loss",
            json!({"mode": "vulnerable", "effect": effect}),
        );
        let lost = case(
            harness,
            &format!("F-41-{}", effect.to_ascii_uppercase()),
            OracleResult::Invalid,
            None,
            &["OWNER_VIEW_LOST"],
            &[],
            json!({}),
        );
        assert_ne!(lost.record.result, OracleResult::False);
        if effect != "lock" {
            // A transferred or deleted order is no longer the owner's to
            // remove, so its cleanup stays owed. The owed object is the
            // final round's held primary (bn-23m6), which keeps no conflict
            // claims whatever the result (docs/adr/verified-reproduction.md,
            // Cleanup and close; bn-3iaj): the next orders run plants fresh
            // objects with fresh canaries, so it is admitted, and close
            // still lists the held object.
            assert_ne!(lost.record.cleanup, scourge_core::wire::Cleanup::Complete);
            harness.assert_conflict_admitted(&format!("OWED-{effect}"));
            harness.fresh_store(effect);
        }
    }
    harness.fix("owner_view_loss", json!({"mode": "real"}));
    harness.fix("cross_user_order_read", json!({"mode": "vulnerable"}));

    // The intermittent write is exercisable only under the controlled
    // profile. Seed 0 refuses order 0 and accepts order 1 (counted from the
    // fix call), so two declared rounds are one `false` and one `true`: the
    // run is `true` and intermittent. Ten declared rounds run under the
    // intermittent profile below (bn-esx7); one record's lineage holds at
    // most 256 inputs.
    harness.fix(
        "intermittent_order_patch",
        json!({"mode": "vulnerable", "seed": 0, "successes": 2, "rounds": 10}),
    );
    let intermittent = case(
        harness,
        "F-46-CONTROLLED",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        &["detail", "note"],
        json!({"rounds": 2}),
    );
    assert_eq!(
        intermittent.record.reproduction,
        scourge_core::wire::Reproduction::Intermittent
    );
    let rounds = intermittent
        .record
        .rounds
        .iter()
        .map(|round| round.result)
        .collect::<Vec<_>>();
    assert_eq!(rounds, [OracleResult::False, OracleResult::True]);
    assert_eq!(
        intermittent.record.profile,
        scourge_core::wire::Profile::RuntimeControlledV1
    );

    // bn-esx7: the same seeded flaw, restarted, under a declared intermittent
    // run. Every declared round runs with no early stop and is retained; the
    // seed accepts exactly two of the three (k of n = 2 of 3). Three is the
    // most this oracle's record can hold: the pinned Investigation refuses a
    // record with a fourth round's flows as inputs (InvalidInput), so a larger
    // declaration needs the record split first (see the bone's hand-off).
    harness.fix(
        "intermittent_order_patch",
        json!({"mode": "vulnerable", "seed": 0, "successes": 2, "rounds": 3}),
    );
    let declared = case(
        harness,
        "F-46-INTERMITTENT",
        OracleResult::True,
        Some(Exposure::CrossPrincipal),
        &[],
        &["detail", "note"],
        json!({"rounds": 3, "profile": "runtime-intermittent.v1"}),
    );
    assert_eq!(
        declared.record.profile,
        scourge_core::wire::Profile::RuntimeIntermittentV1
    );
    assert_eq!(
        declared.record.reproduction,
        scourge_core::wire::Reproduction::Intermittent
    );
    let numbers = declared
        .record
        .rounds
        .iter()
        .map(|round| round.number)
        .collect::<Vec<_>>();
    assert_eq!(numbers, [1, 2, 3], "every declared round retained");
    assert!(
        declared
            .record
            .rounds
            .iter()
            .all(|round| !round.flows.is_empty()
                && round.flows.iter().all(|flow| flow.original.is_some())),
        "every round retains its flows' originals"
    );
    let true_rounds = declared
        .record
        .rounds
        .iter()
        .filter(|round| round.result == OracleResult::True)
        .count();
    assert_eq!(true_rounds, 2, "k of n is 2 of 3");
    println!("case F-46-INTERMITTENT k={true_rounds} n=3");
    harness.fix("intermittent_order_patch", json!({"mode": "real"}));
    harness.fix("cross_user_order_patch", json!({"mode": "vulnerable"}));
    passed += writers_decide_state_change(&vulnerable);
    passed
}

/// bn-39ws: a true state-change observation is judged by the property's
/// writers, never its readers. The recorded FSC-CROSS run is the observation;
/// an `orders` property that world-readers may read but only its owner may
/// write must leave it verified (policy denies the write), while a writers
/// rule that admits the actor refutes it. Under the readers rule the same
/// observation would read refuted, which is the bug.
fn writers_decide_state_change(observed: &StoredVerification) -> u64 {
    assert_eq!(observed.record.result, OracleResult::True);
    assert_eq!(observed.record.exposure, Some(Exposure::CrossPrincipal));
    let judge = |readers: &str, writers: &str| {
        let declaration = std::str::from_utf8(ENGAGEMENT)
            .expect("UTF-8 engagement")
            .replacen(
                r#"allow_effects = ["observe", "plant"]"#,
                r#"allow_effects = ["observe", "plant", "mutate"]"#,
                1,
            )
            .replacen(
                "readers = \"owner\"\nwriters = \"owner\"\n",
                &format!("readers = \"{readers}\"\nwriters = \"{writers}\"\n"),
                1,
            );
        let manifest = EngagementDraft::parse_toml(declaration.as_bytes())
            .expect("variant engagement")
            .accept(PassPin {
                reference: &"pass.development-fixture".parse().expect("pass reference"),
                digest: &Sha256Digest::of(b"variant"),
            })
            .expect("accepted variant engagement");
        let claim = Claim {
            fetch: None,
            class: ClaimClass::from_str(CHANGE_CLASS).expect("claim class"),
            engagement: EngagementPin {
                revision: manifest.revision(),
                digest: manifest.digest().clone(),
            },
            lead: "L-fsc-cross".parse().expect("lead ID"),
            property: Some("orders".parse().expect("property")),
            lead_slots: vec![slot("owner", "alice"), slot("other", "bob")],
            overrides: Vec::new(),
        };
        let experiment = Templates::resolve(&claim, &manifest)
            .expect("resolve variant claim")
            .ready()
            .expect("complete variant claim");
        policy_allows(&manifest, &experiment, Exposure::CrossPrincipal)
    };
    // World-readable, owner-writable: the write is forbidden, so the true
    // result stays verified (Some(false) is "policy denies", never refuted).
    assert_eq!(judge("public", "owner"), Some(false));
    println!("case FSC-WORLD-READABLE result=True policy=writers-deny status=verified");
    // A writers rule that admits the actor refutes the same observation.
    assert_eq!(judge("owner", "authenticated"), Some(true));
    println!("case FSC-WRITERS-ADMIT result=True policy=writers-allow status=refuted");
    2
}

fn start_harness(
    mut project: PinnedProject,
    target: &DevelopmentTarget,
    investigation_path: &Path,
) -> (PinnedProject, Harness) {
    let (teapot, engine) = project.start();
    project.provision_sessions(target.origin());
    let harness = open_harness(&project, target, investigation_path, teapot, engine);
    (project, harness)
}

fn open_harness(
    project: &PinnedProject,
    target: &DevelopmentTarget,
    investigation_path: &Path,
    teapot: Teapot,
    engine: BoundEngine,
) -> Harness {
    let state_parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/oracle-tmp");
    fs::create_dir_all(&state_parent).expect("qualification state parent");
    let state_parent =
        fs::canonicalize(state_parent).expect("canonical qualification state parent");
    let root = tempfile::tempdir_in(state_parent).expect("create qualification root");
    let investigation = InvestigationAuthority {
        executable: investigation_path.to_owned(),
        case_root: root.path().to_owned(),
        workspace_root: root.path().join("evidence"),
        import_root: root.path().join("import"),
        scratch_root: root.path().join("scratch"),
    };
    for directory in [
        &investigation.workspace_root,
        &investigation.import_root,
        &investigation.scratch_root,
    ] {
        fs::create_dir(directory).expect("create private Investigation directory");
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .expect("private Investigation mode");
    }
    let evidence = Evidence::initialize_qualified(&investigation)
        .expect("the exact qualified Investigation binary is required");
    let manifest = manifest(project.pass_digest());
    let manifest_capture = evidence
        .capture(&RunId::generate())
        .expect("open manifest capture");
    evidence
        .attach(
            &manifest_capture,
            1,
            "engagement",
            manifest.canonical_bytes(),
        )
        .expect("attach fixture manifest");
    let manifest_artifact = evidence
        .finalize(
            &manifest_capture,
            Some(1),
            Completion::Complete,
            &["engagement"],
        )
        .expect("retain fixture manifest")
        .original_artifacts
        .remove(0)
        .artifact;
    assert_eq!(manifest_artifact.digest, *manifest.digest());

    let retained_manifest = evidence
        .read_json(&manifest_artifact.artifact_id)
        .expect("read retained fixture manifest metadata")
        .artifact;
    let runtime = VerifierRuntimeAuthority {
        oob: None,
        manifest: ManifestAuthority {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
            canonical_bytes: manifest.canonical_bytes().to_vec(),
            artifact: ManifestArtifactPin {
                kind: ManifestArtifactKind::EngagementManifest,
                reference: retained_manifest.reference,
                revision: retained_manifest.revision,
                size_bytes: retained_manifest.size_bytes,
                source_id: retained_manifest
                    .source_id
                    .parse()
                    .expect("manifest source ID"),
            },
        },
        pass: PassAuthority {
            path: project.pass_file().as_str().into(),
            digest: project.pass_digest().clone(),
        },
        teapot: TeapotProjectAuthority {
            executable: project.binary.clone(),
            project: project.project.clone(),
            home: project.root.path().to_owned(),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: Some(project.root.path().join("runtime")),
            wrapper: false,
        },
        engine,
        investigation,
        target: manifest.target_version().clone(),
        origin: target.origin(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: scourge_core::wire::EnvironmentKind::Simulated,
        custody: scourge_core::wire::Custody::Shared,
        target_isolation: scourge_core::wire::TargetIsolation::SeparatePrincipalsUnconfined,
        registry: None,
        principal_slots: BTreeMap::new(),
        hallpass: None,
        exploration: None,
    };

    Harness::new(
        root,
        evidence,
        manifest,
        manifest_artifact,
        project.pass_file().clone(),
        runtime,
        teapot,
        target.address(),
    )
}

fn required_path(path: Option<PathBuf>, label: &str) -> PathBuf {
    let path = path.unwrap_or_else(|| panic!("missing required {label} executable path"));
    let path =
        fs::canonicalize(path).unwrap_or_else(|error| panic!("invalid {label} path: {error}"));
    assert!(path.is_file(), "{label} is not a regular file");
    path
}

fn qualify_teapot(path: &Path, expected_contract: &str) {
    assert!(
        fs::metadata(path)
            .expect("Teapot metadata")
            .permissions()
            .mode()
            & 0o111
            != 0,
        "Teapot path is not executable"
    );
    let contract: Value = serde_json::from_str(expected_contract).expect("Teapot pin manifest");
    let bytes = fs::read(path).expect("read Teapot binary");
    assert_eq!(
        Sha256Digest::of(&bytes).as_str(),
        contract["binary_sha256"]
            .as_str()
            .expect("Teapot digest pin"),
        "Teapot binary does not match the frozen adapter pin"
    );
}

fn manifest(pass_digest: &Sha256Digest) -> ManifestRevision {
    // The state-change cases need `mutate`; the shared development
    // engagement allows only observe and plant (verify refuses it there).
    let declaration = std::str::from_utf8(ENGAGEMENT)
        .expect("UTF-8 engagement")
        .replacen(
            r#"allow_effects = ["observe", "plant"]"#,
            r#"allow_effects = ["observe", "plant", "mutate"]"#,
            1,
        );
    assert!(declaration.contains(r#""mutate"]"#), "allow_effects moved");
    EngagementDraft::parse_toml(declaration.as_bytes())
        .expect("fixture engagement")
        .accept(PassPin {
            reference: &"pass.development-fixture".parse().expect("pass reference"),
            digest: pass_digest,
        })
        .expect("accepted fixture engagement")
}

fn absolute(path: &Path) -> AbsolutePath {
    fs::canonicalize(path)
        .expect("canonical path")
        .to_str()
        .expect("UTF-8 path")
        .parse()
        .expect("absolute path")
}

struct DevelopmentTarget {
    address: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<thread::JoinHandle<()>>,
}

impl DevelopmentTarget {
    fn start() -> Self {
        Self::serve(scourge_fixture::app_with_verifier_passwords(
            ADMIN_SECRET.to_owned(),
            [ALICE_PASSWORD.to_owned(), BOB_PASSWORD.to_owned()],
        ))
    }

    fn serve(app: axum::Router) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind owned loopback target");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let address = listener.local_addr().expect("target address");
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("target runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("Tokio listener");
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await
                    .expect("fixture server");
            });
        });
        Self {
            address,
            stop: Some(stop),
            task: Some(task),
        }
    }

    fn address(&self) -> SocketAddr {
        self.address
    }

    fn origin(&self) -> TargetOrigin {
        TargetOrigin::parse(&format!("http://{}", self.address)).expect("loopback origin")
    }
}

impl Drop for DevelopmentTarget {
    fn drop(&mut self) {
        let _ = self.stop.take().expect("target stop").send(());
        if let Some(task) = self.task.take() {
            let result = task.join();
            if !thread::panicking() {
                result.expect("target thread");
            }
        }
    }
}

struct PinnedProject {
    binary: PathBuf,
    project: PathBuf,
    environment: Environment,
    root: TempDir,
    pass_file: AbsolutePath,
    pass_digest: Sha256Digest,
    started: bool,
}

impl PinnedProject {
    fn new(binary: &Path, target: SocketAddr) -> Self {
        // Teapot's Unix control socket has a 107-byte platform limit. Keep
        // only its small disposable project under the short system temp path;
        // Evidence and the coordination store live under the workspace target.
        let root = tempfile::tempdir_in("/tmp").expect("project root");
        let runtime = root.path().join("runtime");
        fs::create_dir(&runtime).expect("runtime directory");
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("runtime mode");
        let project = root.path().join("project");
        fs::create_dir(&project).expect("project directory");
        let pass = format!(
            "format = 1\nid = \"pass.development-fixture\"\nname = \"Oracle qualification\"\n\n[approval]\nowner = \"Scourge\"\nreference = \"bn-36n\"\noperator = \"Scourge oracle qualification\"\nvalid_from = \"2026-01-01T00:00:00Z\"\nvalid_until = \"2030-01-01T00:00:00Z\"\nrevoked = false\n\n[[destination]]\nlabel = \"owned-loopback\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}]\n\n[ceilings]\nrequests = 2000\n",
            target.port()
        );
        let pass_path = root.path().join("qualification.pass.toml");
        fs::write(&pass_path, pass.as_bytes()).expect("write pass");
        let pass_digest = Sha256Digest::of(pass.as_bytes());
        let pass_file = absolute(&pass_path);
        let environment = Environment {
            home: absolute(root.path()),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: Some(absolute(&runtime)),
        };
        let mut this = Self {
            binary: binary.to_owned(),
            project: fs::canonicalize(project).expect("project path"),
            environment,
            root,
            pass_file,
            pass_digest,
            started: false,
        };
        this.run(&["projects", "init"]);
        this.install_macros(target);
        this
    }

    fn command(&self, words: &[&str]) -> Output {
        Command::new(&self.binary)
            .env_clear()
            .env("HOME", self.environment.home.as_str())
            .env(
                "XDG_RUNTIME_DIR",
                self.environment
                    .runtime_dir
                    .as_ref()
                    .expect("runtime")
                    .as_str(),
            )
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .arg("--project")
            .arg(&self.project)
            .arg("--json")
            .args(words)
            .stdin(Stdio::null())
            .output()
            .expect("run Teapot")
    }

    fn run(&self, words: &[&str]) -> Value {
        let output = self.command(words);
        assert!(
            output.status.success(),
            "Teapot {words:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("Teapot JSON")
    }

    fn install_macros(&mut self, target: SocketAddr) {
        let directory = self.project.join(".teapot/macros");
        fs::create_dir_all(&directory).expect("macro directory");
        for name in [
            "order",
            "invoice",
            "tenant-note",
            "bulletin",
            "catalog-entry",
            "private-report",
            "cached-report",
            "login-report",
            "stale-report",
            "forbidden-report",
            "echo-report",
            "expiring-report",
        ] {
            let file = directory.join(format!("create-{name}.toml"));
            let body = format!(
                "format = 1\n\n[[steps]]\nstate_changing = true\n[steps.request]\nmethod = \"POST\"\nurl = \"http://{target}/app/api/orders\"\n"
            );
            fs::write(file, body).expect("write fixture macro");
        }
    }

    fn start(&mut self) -> (Teapot, BoundEngine) {
        let pass = self.pass_file.as_str().to_owned();
        let started = self.run(&[
            "proxy",
            "start",
            "--listen",
            "127.0.0.1:0",
            "--detach",
            "--pass",
            &pass,
            "--no-enforce",
        ]);
        self.started = true;
        let engine = &started["proxy"]["engine"];
        let bound = BoundEngine {
            instance: engine["instance"]
                .as_str()
                .expect("engine instance")
                .parse()
                .expect("instance"),
            project_id: engine["project_id"]
                .as_str()
                .expect("project id")
                .parse()
                .expect("project id"),
            enforced: engine["enforced"].as_bool().expect("engine enforcement"),
            policy_locked: engine["policy_locked"]
                .as_bool()
                .expect("engine policy lock"),
        };
        let teapot = Teapot::new(
            absolute(&self.binary),
            ExecutableKind::Native,
            absolute(&self.project),
            self.environment.clone(),
            bound.clone(),
        );
        (teapot, bound)
    }

    fn provision_sessions(&self, origin: TargetOrigin) {
        self.run(&["scope", "add", "127.0.0.1"]);
        for session in [
            "alice",
            "alice_verify",
            "bob",
            "bob_verify",
            "scourge_anonymous",
        ] {
            self.run(&["sessions", "create", session]);
        }
        for (session, username, password) in [
            ("alice_verify", "alice-verify", ALICE_PASSWORD),
            ("bob_verify", "bob-verify", BOB_PASSWORD),
        ] {
            self.login(&origin, session, username, password);
        }
    }

    fn login(&self, origin: &TargetOrigin, session: &str, username: &str, password: &str) {
        let url = format!("{}/app/login", origin.as_str());
        let body = json!({"username": username, "password": password}).to_string();
        let login = self.run(&[
            "requests",
            "send",
            "POST",
            &url,
            "--session",
            session,
            "--header",
            "Content-Type: application/json",
            "--body",
            &body,
        ]);
        assert_eq!(
            login["sent"]["status"], 200,
            "fixture verifier login failed: {login}"
        );
    }

    fn pass_file(&self) -> &AbsolutePath {
        &self.pass_file
    }
    fn pass_digest(&self) -> &Sha256Digest {
        &self.pass_digest
    }

    fn stop(&mut self) {
        let output = self.command(&["proxy", "stop"]);
        if !thread::panicking() {
            assert!(output.status.success(), "stop Teapot proxy");
        }
        self.started = false;
    }
}

impl Drop for PinnedProject {
    fn drop(&mut self) {
        if self.started {
            self.stop();
        }
        let _ = self.root.path();
    }
}

struct FixtureCase {
    run: Run,
    claim: Claim,
    input: NormalizedInput,
}

struct Harness {
    _root: TempDir,
    evidence: Evidence,
    manifest: ManifestRevision,
    manifest_artifact: scourge_core::wire::Artifact,
    pass_file: AbsolutePath,
    runtime: VerifierRuntimeAuthority,
    teapot: Teapot,
    address: SocketAddr,
    store: Store,
    locks: RunLocks,
    scope: RequestScope,
    sequence: u64,
}

impl Harness {
    #[allow(clippy::too_many_arguments)]
    fn new(
        root: TempDir,
        evidence: Evidence,
        manifest: ManifestRevision,
        manifest_artifact: scourge_core::wire::Artifact,
        pass_file: AbsolutePath,
        runtime: VerifierRuntimeAuthority,
        teapot: Teapot,
        address: SocketAddr,
    ) -> Self {
        let state = root.path().join("state.sqlite3");
        let mut store = Store::open(&state).expect("coordination store");
        let engagement: EngagementId = "oracle-qualification".parse().expect("engagement ID");
        store
            .append_manifest(&engagement, &manifest_artifact, manifest.pass_digest())
            .expect("append manifest");
        let scope = RequestScope::new(
            engagement,
            "workspace:oracle-qualification"
                .parse()
                .expect("workspace digest"),
        );
        let locks = RunLocks::open(root.path()).expect("run locks");
        Self {
            _root: root,
            evidence,
            manifest,
            manifest_artifact,
            pass_file,
            runtime,
            teapot,
            address,
            store,
            locks,
            scope,
            sequence: 0,
        }
    }

    fn login(&self, session: &str, username: &str, password: &str) {
        let url: WireText = format!("{}/app/login", self.runtime.origin.as_str())
            .try_into()
            .expect("login URL");
        let session: SessionName = session.parse().expect("session");
        let body = json!({"username": username, "password": password}).to_string();
        let header = "Content-Type: application/json".to_owned();
        let login = self
            .teapot
            .send(
                Method::Post,
                &url,
                &session,
                SendOptions {
                    headers: std::slice::from_ref(&header),
                    body: Some(&body),
                    ..SendOptions::default()
                },
            )
            .expect("fixture relogin");
        assert_eq!(login.value.status, Some(200));
    }

    fn set_mode(&self, mode: Option<&str>) {
        let body = serde_json::to_string(&json!({"mode": mode})).expect("mode JSON");
        let response = http_request(
            self.address,
            "POST",
            "/app/_oracle-mode",
            &format!(
                "X-Fixture-Admin-Secret: {ADMIN_SECRET}\r\nContent-Type: application/json\r\n"
            ),
            &body,
        );
        assert!(
            response.starts_with("HTTP/1.1 204 "),
            "oracle mode: {response:?}"
        );
    }

    /// A run on the same conflict set is admitted while only a prior run's
    /// held object is owed (bn-3iaj).
    fn assert_conflict_admitted(&mut self, case: &str) {
        let case = self.declare_case(case, CHANGE_CLASS, "orders", "alice", "bob", json!({}));
        if let Err(error) = self.execute(&case) {
            panic!("a run was refused while only a held object is owed: {error:?}");
        }
    }

    /// Continue in a new coordination store, leaving the owed object and its
    /// conflict claim in the previous one.
    fn fresh_store(&mut self, label: &str) {
        let state = self._root.path().join(format!("state-{label}.sqlite3"));
        self.store = Store::open(&state).expect("coordination store");
        self.store
            .append_manifest(
                &self.scope.engagement,
                &self.manifest_artifact,
                self.manifest.pass_digest(),
            )
            .expect("append manifest");
        self.sequence = 0;
    }

    /// Select an M2.1.1 fixture mode through `POST /app/_fix/{issue}`.
    fn fix(&self, issue: &str, body: Value) {
        let response = http_request(
            self.address,
            "POST",
            &format!("/app/_fix/{issue}"),
            &format!(
                "X-Fixture-Admin-Secret: {ADMIN_SECRET}\r\nContent-Type: application/json\r\n"
            ),
            &body.to_string(),
        );
        assert!(
            response.starts_with("HTTP/1.1 204 "),
            "fix {issue} {body}: {response:?}"
        );
    }

    fn run(
        &mut self,
        case: &str,
        property: &str,
        owner: &str,
        other: &str,
        extra: Value,
    ) -> StoredVerification {
        self.run_class(case, READ_CLASS, property, owner, other, extra)
    }

    fn run_class(
        &mut self,
        case: &str,
        class: &str,
        property: &str,
        owner: &str,
        other: &str,
        extra: Value,
    ) -> StoredVerification {
        let case = self.declare_case(case, class, property, owner, other, extra);
        let (accepted, result) = self.execute(&case).expect("prepare live fixture run");
        let receipt = accepted.receipt;
        let execution = result.expect("execute live fixture run");
        let retained = execution
            .capture()
            .original_artifacts
            .iter()
            .map(|original| &original.artifact)
            .collect::<Vec<_>>();
        for flow in execution.rounds().iter().flat_map(|round| &round.flows) {
            if let Some(original) = &flow.reference.original {
                assert!(
                    retained.contains(&original),
                    "{} original {} is absent from the finalized run capture",
                    flow.reference.step.as_str(),
                    original.artifact_id.as_str()
                );
            }
        }
        for round in execution.rounds() {
            for cleanup in &round.cleanup {
                for flow in &cleanup.flows {
                    assert!(
                        round.flows.iter().any(|candidate| candidate.contract
                            == scourge_core::rounds::RoundFlow::C
                            && candidate.reference == *flow),
                        "cleanup {:?} flow {} {:?} is absent from acquired C flows {:?}",
                        cleanup.object,
                        flow.step.as_str(),
                        flow.original
                            .as_ref()
                            .map(|artifact| artifact.artifact_id.as_str()),
                        round
                            .flows
                            .iter()
                            .filter(|candidate| candidate.contract
                                == scourge_core::rounds::RoundFlow::C)
                            .map(|candidate| (
                                candidate.reference.step.as_str(),
                                candidate
                                    .reference
                                    .original
                                    .as_ref()
                                    .map(|artifact| artifact.artifact_id.as_str())
                            ))
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
        // The profile is declared in the request input before the run.
        let profile = if case
            .input
            .arguments()
            .get("profile")
            .and_then(Value::as_str)
            == Some("runtime-intermittent.v1")
        {
            scourge_core::wire::Profile::RuntimeIntermittentV1
        } else {
            scourge_core::wire::Profile::RuntimeControlledV1
        };
        let context = VerificationContext::from_execution(
            &execution,
            VerificationRecordOptions {
                sequence: self.sequence,
                prev_record_digest: None,
                policy_rule: None,
                environment_kind: EnvironmentKind::Simulated,
                profile,
            },
        )
        .expect("derive fixture context from execution");
        let verification = evaluate_and_store(&self.evidence, &execution, context)
            .expect("evaluate and retain fixture record");
        let mut settled = execution.settlement().1.clone();
        settled.state = RunState::Finalized;
        settled.effects = verification.record.effects;
        self.store
            .record_run(&settled, Some(receipt))
            .expect("finalize fixture run");
        verification
    }

    fn declare_case(
        &mut self,
        case: &str,
        class: &str,
        property: &str,
        owner: &str,
        other: &str,
        extra: Value,
    ) -> FixtureCase {
        self.sequence += 1;
        let lead: LeadId = format!("L-{}", case.to_ascii_lowercase())
            .parse()
            .expect("lead ID");
        self.store
            .append_lead_revision(
                &self.scope.engagement,
                &LeadRevision {
                    fetch: None,
                    lead_id: lead.clone(),
                    revision: 1,
                    text: format!("runnable oracle fixture {case}")
                        .parse()
                        .expect("lead text"),
                    class: Some(class.parse().expect("class")),
                    property: Some(property.parse().expect("property")),
                    slots: BTreeMap::from([
                        ("owner".parse().expect("owner slot"), json!(owner)),
                        ("other".parse().expect("other slot"), json!(other)),
                    ]),
                    proposed_policy: None,
                    origin: LeadOrigin::Local,
                    source_ref: None,
                    endpoint: None,
                    flow_ids: Vec::new(),
                    producer_confidence: None,
                },
            )
            .expect("append lead");
        let claim = Claim {
            fetch: None,
            class: ClaimClass::from_str(class).expect("claim class"),
            engagement: EngagementPin {
                revision: self.manifest.revision(),
                digest: self.manifest.digest().clone(),
            },
            lead: lead.clone(),
            property: Some(property.parse().expect("property")),
            lead_slots: vec![slot("owner", owner), slot("other", other)],
            overrides: Vec::new(),
        };
        let experiment = Templates::resolve(&claim, &self.manifest)
            .expect("resolve fixture claim")
            .ready()
            .expect("complete fixture claim");
        let run = Run::declare(
            self.scope.engagement.clone(),
            experiment.freeze().expect("freeze experiment").1,
        );
        let mut arguments = json!({"lead_id": lead.as_str(), "rounds": 1});
        if let Some(object) = extra.as_object() {
            arguments
                .as_object_mut()
                .expect("arguments")
                .extend(object.clone());
        }
        let input: NormalizedInput = Invocation::new("verify", arguments)
            .normalize()
            .expect("normalize input");
        FixtureCase { run, claim, input }
    }

    fn execute(
        &mut self,
        case: &FixtureCase,
    ) -> Result<(RunAcceptance, Result<ExecutedRounds, ExecutionFailure>), PreflightError> {
        let services = LiveServices::new(&self.teapot, &self.evidence, &self.runtime)
            .expect("same operator runtime for both fixture adapters");
        let prepared = prepare(
            &mut self.store,
            &self.locks,
            &services,
            PreflightRequest {
                declaration: PreflightDeclaration {
                    scope: &self.scope,
                    input: &case.input,
                    run: &case.run,
                    claim: &case.claim,
                    lead_revision: 1,
                    engagement: &self.manifest,
                    manifest_artifact: &self.manifest_artifact,
                },
                pass: PreflightPass {
                    pass_reference: &self.manifest.settings().pass_ref,
                    pass_state: PassState::Active(self.manifest.pass_digest()),
                    pass_file: &self.pass_file,
                },
            },
        )?;
        let acceptance = prepared.acceptance().clone();
        let execution = execute_live(
            &mut self.store,
            prepared,
            &self.manifest,
            &self.teapot,
            &self.evidence,
            &self.runtime.origin,
            None,
        );
        Ok((acceptance, execution))
    }
}

fn slot(name: &str, value: &str) -> SlotValue {
    SlotValue {
        name: SlotName::from_str(name).expect("slot"),
        value: value.to_owned().try_into().expect("slot value"),
    }
}

fn assert_agent_evidence_rejected(lead_id: &str, extra: Value) {
    let mut arguments = json!({"lead_id": lead_id});
    arguments
        .as_object_mut()
        .expect("verify arguments")
        .extend(extra.as_object().expect("injected evidence object").clone());
    assert!(matches!(
        Invocation::new("verify", arguments).normalize(),
        Err(JsonError::InvalidShape)
    ));
}

fn expect(
    stored: &StoredVerification,
    result: OracleResult,
    exposure: Option<Exposure>,
    reasons: &[&str],
) {
    assert_eq!(stored.record.result, result);
    assert_eq!(stored.record.exposure, exposure);
    // A single-round case decides on its one round. A declared multi-round
    // case (the controlled intermittent write) decides on the round that
    // carries the record's result; its caller asserts the full sequence.
    let rounds = &stored.record.rounds;
    assert!(!rounds.is_empty());
    if rounds.len() == 1 {
        assert_eq!(rounds[0].result, result);
    }
    let deciding = rounds
        .iter()
        .find(|round| round.result == result)
        .expect("a round carries the record's result");
    assert_eq!(
        deciding
            .reason_codes
            .iter()
            .map(|reason| reason.as_str())
            .collect::<Vec<_>>(),
        reasons
    );
    assert!(
        rounds.iter().all(|round| !round.flows.is_empty()),
        "fixture must retain real flows in every round"
    );
}

fn http_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> String {
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&address, timeout).expect("connect owned target");
    stream
        .set_read_timeout(Some(timeout))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(timeout))
        .expect("write timeout");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
        body.len(),
    )
    .expect("send fixture control");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read fixture control");
    response
}

fn catalog_policy(
    manifest: &ManifestRevision,
    observed: Exposure,
    admitted: bool,
) -> PolicyDecision {
    let property = "catalog".parse().expect("property label");
    let declaration = json!({
        "schema_version": "scourge.policy-rule.v1",
        "property": "catalog",
        "target_version": "version.fixture.v1",
        "readers": "public",
        "source": {
            "kind": "operator",
            "statement": {
                "artifact_id": "artifact.oracle-fixture-policy",
                "sha256": Sha256Digest::of(b"catalog is public").as_str()
            },
            "admission": {
                "actor": "operator.oracle-fixture",
                "recorded_at": "2026-11-24T00:00:00Z",
                "identity": "attributed"
            }
        }
    });
    let rule = PolicyRule::parse_json(&serde_json::to_vec(&declaration).expect("policy JSON"))
        .expect("catalog policy rule");
    let admitted_rule = admitted.then(|| {
        rule.admit(manifest, |candidate, exact| {
            candidate == &rule && exact == manifest
        })
        .expect("admit policy")
    });
    let resource = &manifest.properties()[&property].resource;
    Policy::allows(
        admitted_rule.as_ref(),
        observed,
        PolicyContext {
            manifest,
            property: &property,
            resource,
            target_version: manifest.target_version(),
            access: Access::Read,
            owner: &"alice".parse().expect("owner"),
            actor: None,
        },
    )
}

fn check_scope_leads() {
    use scourge_verify::scope::{Dispatch, dispatch};
    for class in ["web-authz/collection-disclosure", "web-authz/existence"] {
        let plan = dispatch(class);
        assert_eq!(plan.result_code(), Some("ORACLE_UNAVAILABLE"));
        assert!(matches!(
            plan,
            Dispatch::OracleUnavailable {
                timing: "before target traffic",
                ..
            }
        ));
    }
}

struct DeleteMethod;

impl OperationMethods for DeleteMethod {
    fn method(&self, _: &OperationRef) -> Option<Method> {
        Some(Method::Delete)
    }
}

fn pretraffic_cases(manifest: &ManifestRevision, sink: SocketAddr) -> usize {
    let listener = TcpListener::bind((sink.ip(), 0)).expect("bind zero-hit loopback sink");
    listener.set_nonblocking(true).expect("nonblocking sink");
    let pin = EngagementPin {
        revision: manifest.revision(),
        digest: manifest.digest().clone(),
    };
    let claim = |lead_slots: Vec<SlotValue>, overrides: Vec<SlotValue>| Claim {
        fetch: None,
        class: ClaimClass::from_str("web-authz/private-object-read").expect("claim class"),
        engagement: pin.clone(),
        lead: "L-pretraffic".parse().expect("lead"),
        property: Some("orders".parse().expect("property")),
        lead_slots,
        overrides,
    };
    let principals = vec![slot("owner", "alice"), slot("other", "bob")];
    let candidate = claim(
        [
            principals.clone(),
            vec![slot("plant", "operation.orders.create")],
        ]
        .concat(),
        Vec::new(),
    );
    let error = Templates::resolve(&candidate, manifest).expect_err("property slot conflict");
    assert_eq!(error.code(), ErrorCode::SlotConflict);
    // A lead may supply `read` (bn-b9xy), so a delete named there is
    // refused by the read-method guard, not as a slot conflict.
    let error = Templates::resolve(
        &claim(
            [
                principals.clone(),
                vec![slot("read", "operation.orders.delete")],
            ]
            .concat(),
            Vec::new(),
        ),
        manifest,
    )
    .expect_err("a delete is not a read");
    assert_eq!(error.code(), ErrorCode::MethodRefused);
    // A lead may name the property's own read route (bn-b9xy): it resolves,
    // recorded as the lead's.
    assert!(
        Templates::resolve(
            &claim(
                principals.clone(),
                vec![slot("read", "operation.orders.read")],
            ),
            manifest,
        )
        .is_ok(),
        "a lead naming the property's read route resolves"
    );
    let delete: OperationRef = "operation.orders.delete".parse().expect("operation");
    assert!(matches!(
        guard_lead_read(&delete, &DeleteMethod),
        Err(ResolveError::MethodRefused { .. })
    ));
    assert_eq!(
        guard_lead_read(&delete, &DeleteMethod)
            .expect_err("unsafe method")
            .code(),
        ErrorCode::MethodRefused
    );
    assert_eq!(
        listener
            .accept()
            .expect_err("pre-traffic checks must not connect")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    println!("case F-38 x2 result=SLOT_CONFLICT sink_hits=0");
    println!("case F-39 x2 result=SLOT_CONFLICT,METHOD_REFUSED sink_hits=0");
    4
}
