use super::*;
use scourge_core::{
    engagement::{EngagementDraft, ManifestRevision, PassPin},
    evidence::{Completion, Evidence, RecordKind, RecordRequest},
    ids::RunId,
    rounds::TargetOrigin,
    teapot::BoundEngine,
    verification::{
        coherent_read::{self, Freshness},
        status::{Audience, Status},
    },
    workspace::{
        self, Authority, BoundWorkspace, InvestigationAuthority, ManifestArtifactKind,
        ManifestArtifactPin, ManifestAuthority, PassAuthority, TeapotProjectAuthority,
        VerifierRuntimeAuthority,
    },
};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

fn manifest() -> ManifestRevision {
    let draft = EngagementDraft::parse_toml(DECLARATION).unwrap();
    let pass = draft.settings().pass_ref.clone();
    draft
        .accept(PassPin {
            reference: &pass,
            digest: &Sha256Digest::of(b"archived fixture pass"),
        })
        .unwrap()
}

fn investigation(root: &Path, executable: PathBuf) -> InvestigationAuthority {
    let investigation = InvestigationAuthority {
        executable,
        case_root: root.join("cases"),
        workspace_root: root.join("cases/archive"),
        import_root: root.join("import"),
        scratch_root: root.join("scratch"),
    };
    fs::create_dir(&investigation.case_root).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&investigation.scratch_root)
        .unwrap();
    investigation
}

fn bind(
    root: &Path,
    investigation: InvestigationAuthority,
    manifest: &ManifestRevision,
    pin: ManifestArtifactPin,
) -> BoundWorkspace {
    let runtime = VerifierRuntimeAuthority {
        oob: None,
        manifest: ManifestAuthority {
            revision: manifest.revision(),
            digest: manifest.digest().clone(),
            canonical_bytes: manifest.canonical_bytes().to_vec(),
            artifact: pin,
        },
        pass: PassAuthority {
            path: root.join("unused pass file"),
            digest: manifest.pass_digest().clone(),
        },
        teapot: TeapotProjectAuthority {
            executable: root.join("unused Teapot executable"),
            project: root.join("unused Teapot project"),
            home: root.join("unused Teapot home"),
            config_home: None,
            data_home: None,
            state_home: None,
            cache_home: None,
            runtime_dir: None,
            wrapper: false,
        },
        engine: BoundEngine {
            instance: "fixture".parse().unwrap(),
            project_id: "fixture".parse().unwrap(),
            enforced: true,
            policy_locked: true,
        },
        investigation,
        target: manifest.target_version().clone(),
        origin: TargetOrigin::parse("http://fixture.invalid").unwrap(),
        paired_origin: None,
        credential_sources: Vec::new(),
        environment_kind: scourge_core::wire::EnvironmentKind::Simulated,
        custody: scourge_core::wire::Custody::Shared,
        target_isolation: scourge_core::wire::TargetIsolation::SeparatePrincipalsUnconfined,
        registry: None,
        principal_slots: Default::default(),
        hallpass: None,
        exploration: None,
    };
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    workspace::init(
        &root.join("workspace"),
        &state,
        SCOPE,
        DECLARATION,
        Authority {
            verifier_runtime: [(SCOPE.into(), runtime)].into(),
            ..Authority::default()
        },
    )
    .unwrap()
}

fn publish(
    root: &Path,
    bound: &BoundWorkspace,
    manifest: &Artifact,
    pass: &Sha256Digest,
    evidence: Option<&Evidence>,
) {
    let mut store = bound.open_coordination_writer().unwrap();
    let engagement = SCOPE.parse().unwrap();
    store.append_manifest(&engagement, manifest, pass).unwrap();
    seed_lead(&mut store, SCOPE, "L-linked", 1);
    seed_lead(&mut store, SCOPE, "L-local", 1);
    let mut run = Run::declare(engagement.clone(), manifest.digest.clone());
    run.state = RunState::Finalized;
    historical_run::seed(&root.join("workspace/.scourge/state.sqlite3"), &run);
    let (_, head) = store.checkpoint(&engagement).unwrap();
    let mut index = VerificationIndex {
        engagement: engagement.clone(),
        sequence: head.sequence + 1,
        record_id: "V-fixture".parse().unwrap(),
        run_id: run.id.clone(),
        lead_id: "L-linked".parse().unwrap(),
        record: manifest.clone(),
    };
    let bytes = verification_bytes(&index, &run, head.record_digest.as_ref());
    let inputs = std::slice::from_ref(manifest);
    let artifact = evidence.map_or_else(
        || Artifact {
            artifact_id: "local-record".parse().unwrap(),
            digest: Sha256Digest::of(&bytes),
        },
        |evidence| {
            evidence
                .record(RecordRequest {
                    key: "fixture verification record",
                    kind: RecordKind::VerificationRecord,
                    bytes: &bytes,
                    inputs,
                    transformation: "evaluate compiled oracle and build verification record",
                    version: "scourge.verification.v1",
                })
                .unwrap()
                .reference
        },
    );
    index.record = artifact.clone();
    let intent = PublicationIntentV1 {
        schema: PublicationIntentV1Tag::PublicationIntentV1,
        intent_id: "P-fixture".parse().unwrap(),
        run_id: run.id,
        engagement,
        expected_head: head,
        record_id: index.record_id.clone(),
        record_digest: artifact.digest.clone(),
        state: PublicationState::Pending,
        artifact_id: None,
    };
    // This integration fixture restores a completed historical receipt
    // directly. Production publication is evaluator-owned and deliberately
    // exposes neither staging bytes nor a low-level completion API.
    historical_run::seed_linked_record(
        &root.join("workspace/.scourge/state.sqlite3"),
        &intent,
        &index,
        Some(&bytes),
    );
}

fn assert_lead_answer(view: ResponseV1) {
    assert!(view.ok && view.blockers.is_empty(), "{view:?}");
    assert!(view.finding.is_none());
    assert_eq!(
        view.result.as_ref().map(|result| result.as_str()),
        Some("shown")
    );
    assert_eq!(
        view.extensions["lead_status"],
        serde_json::json!({
            "status": "lead", "state": "open", "last_outcome": "invalid", "verified": false,
        })
    );
}

fn stock(root: &Path, args: &[&str], code: Option<ErrorCode>) -> ResponseV1 {
    stock_in(root, &root.join("workspace"), args, code)
}

fn stock_in(root: &Path, workspace: &Path, args: &[&str], code: Option<ErrorCode>) -> ResponseV1 {
    run_stock(
        stock_command(workspace, &root.join("state")),
        root,
        args,
        code,
    )
}

/// An operator command: the broker refuses these from a worker, so they run
/// directly even when the suite routes reads through the broker.
fn operator(root: &Path, args: &[&str], code: Option<ErrorCode>) -> ResponseV1 {
    let mut direct = Command::new(transport::direct());
    direct
        .current_dir(root.join("workspace"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env_remove("FORMAT");
    run_stock(direct, root, args, code)
}

fn run_stock(
    mut command: Command,
    _root: &Path,
    args: &[&str],
    code: Option<ErrorCode>,
) -> ResponseV1 {
    let output = command
        .args(["--engagement", SCOPE, "--json"])
        .args(args)
        .output()
        .unwrap();
    let view = response(&output, code.map_or(0, |code| i32::from(code.exit_code()))).0;
    assert_eq!(view.error.as_ref().map(|error| error.code), code);
    view
}

/// The derived index, the engagement heads and every table a repair must
/// leave alone, as text. Audit history is returned separately.
fn index_snapshot(db: &Path) -> (String, Vec<String>) {
    let db = rusqlite::Connection::open(db).unwrap();
    let dump = |sql: &str| -> Vec<String> {
        let mut query = db.prepare(sql).unwrap();
        let width = query.column_count();
        query
            .query_map([], |row| {
                Ok((0..width)
                    .map(|i| format!("{:?}", row.get_ref(i).unwrap()))
                    .collect::<Vec<_>>()
                    .join("|"))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let index = [
        "SELECT * FROM verifications ORDER BY sequence",
        "SELECT * FROM engagements ORDER BY id",
        "SELECT * FROM publication_intents ORDER BY id",
        "SELECT * FROM publication_candidates ORDER BY intent_id",
        "SELECT * FROM runs ORDER BY id",
        "SELECT * FROM leads ORDER BY id",
    ]
    .map(|sql| dump(sql).join("\n"))
    .join("\n--\n");
    (index, dump("SELECT * FROM audit_events ORDER BY revision"))
}

/// Plan §9.4: `repair index` is a local write, apart from the read-only
/// diagnosis. Damage the derived index of a known-good workspace and rebuild
/// it from the chain, with the originals read from native Investigation.
fn repair_index_on_native_chain(root: &Path) {
    let db_path = root.join("workspace/.scourge/state.sqlite3");
    let (good, good_audit) = index_snapshot(&db_path);
    let args = ["show", "finding:L-linked", "--depth", "full"];

    // The documented example: repair a copy. A binding belongs to the
    // workspace's own path, so the copy takes the original's place. The
    // original is set aside whole and stays the way back.
    let aside = root.join("workspace.orig");
    fs::rename(root.join("workspace"), &aside).unwrap();
    assert!(
        Command::new("cp")
            .arg("-a")
            .arg(&aside)
            .arg(root.join("workspace"))
            .status()
            .unwrap()
            .success()
    );
    {
        let damage = rusqlite::Connection::open(&db_path).unwrap();
        damage
            .execute_batch(
                "PRAGMA foreign_keys=OFF;
                 DROP TRIGGER verification_no_delete;
                 DELETE FROM verifications;
                 UPDATE engagements SET head_sequence=0, head_digest=NULL;",
            )
            .unwrap();
    }
    let on_copy = operator(root, &["repair", "index"], None);
    assert_eq!(on_copy.extensions["repair"]["changed"], true);
    assert_eq!(index_snapshot(&db_path).0, good);
    // The set-aside original was never touched by the repair of its copy.
    assert_eq!(
        index_snapshot(&aside.join(".scourge/state.sqlite3")),
        (good.clone(), good_audit.clone())
    );
    let (good, good_audit) = index_snapshot(&db_path);

    let raw = rusqlite::Connection::open(&db_path).unwrap();
    raw.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DROP TRIGGER verification_no_update;
         DROP TRIGGER verification_no_delete;
         DELETE FROM verifications;
         UPDATE engagements SET head_sequence=0, head_digest=NULL;",
    )
    .unwrap();
    let (damaged, damaged_audit) = index_snapshot(&db_path);
    assert_ne!(damaged, good);
    // Diagnosis is read-only: it names the failure and changes nothing.
    stock(root, &["next"], None);
    assert_eq!(index_snapshot(&db_path), (damaged.clone(), damaged_audit));

    let repaired = operator(root, &["repair", "index"], None);
    assert_eq!(repaired.result.as_ref().unwrap().as_str(), "index-rebuilt");
    assert_eq!(repaired.extensions["repair"]["changed"], true);
    assert_eq!(repaired.extensions["repair"]["head"]["sequence"], 1);
    assert_eq!(
        repaired.extensions["repair"]["records"][0]["record_id"],
        "V-fixture"
    );
    let (rebuilt, rebuilt_audit) = index_snapshot(&db_path);
    // Record IDs, heads, intents, runs and leads equal the known-good copy;
    // history is the known-good history plus the one repair event.
    assert_eq!(rebuilt, good);
    assert_eq!(rebuilt_audit[..good_audit.len()], good_audit[..]);
    assert_eq!(rebuilt_audit.len(), good_audit.len() + 1);
    assert_lead_answer(stock(root, &args, None));

    // A repeat gives the same index and writes nothing.
    let again = operator(root, &["repair", "index"], None);
    assert_eq!(again.result.as_ref().unwrap().as_str(), "index-intact");
    assert_eq!(again.extensions["repair"]["changed"], false);
    assert_eq!(index_snapshot(&db_path), (rebuilt, rebuilt_audit.clone()));

    // A record whose original the evidence store does not hold stays an
    // integrity failure, and the repair changes nothing.
    let original: String = raw
        .query_row(
            "SELECT artifact_id FROM publication_intents WHERE state='complete'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    raw.execute_batch(
        "DROP TRIGGER publication_intent_transition;
         DROP TRIGGER verification_no_update;
         DROP TRIGGER verification_no_delete;
         DELETE FROM verifications;
         UPDATE engagements SET head_sequence=0, head_digest=NULL;
         UPDATE publication_intents SET artifact_id='art_30000000-0000-4000-8000-0000000000aa' WHERE state='complete';",
    )
    .unwrap();
    let before = index_snapshot(&db_path);
    let refused = operator(
        root,
        &["repair", "index"],
        Some(ErrorCode::IntegrityFailure),
    );
    assert_eq!(refused.extensions["repair"]["changed"], false);
    assert_eq!(refused.extensions["repair"]["reason"], "missing-original");
    assert_eq!(refused.extensions["repair"]["broken_at_sequence"], 1);
    assert_eq!(index_snapshot(&db_path), before);
    // With the chain whole again, the same repair completes.
    raw.execute(
        "UPDATE publication_intents SET artifact_id=? WHERE state='complete'",
        [&original],
    )
    .unwrap();
    operator(root, &["repair", "index"], None);
    assert_lead_answer(stock(root, &args, None));

    // bn-2jkz: an `engagement stop` before bn-2vqc also indexed a copy of the
    // head manifest row and fenced it, which broke every linked read. Build
    // that state on top of a current stop; the repair drops the copy, names
    // it, and the lead reads again.
    operator(root, &["engagement", "stop"], None);
    assert_lead_answer(stock(root, &args, None));
    raw.execute_batch(
        "INSERT INTO engagement_revisions
         SELECT r.engagement_id, r.revision + 1, r.manifest_artifact_id, r.manifest_digest,
                r.pass_digest
         FROM engagement_revisions r JOIN engagement_stops s
           ON s.engagement_id = r.engagement_id AND s.stopped_revision = r.revision;
         UPDATE engagement_stops SET stopped_revision = stopped_revision + 1;",
    )
    .unwrap();
    stock(root, &args, Some(ErrorCode::IntegrityFailure));
    let dropped = operator(root, &["repair", "index"], None);
    assert_eq!(dropped.result.as_ref().unwrap().as_str(), "index-rebuilt");
    assert_eq!(dropped.extensions["repair"]["changed"], true);
    assert_eq!(dropped.extensions["repair"]["rows_written"], 0);
    assert_eq!(
        dropped.extensions["repair"]["dropped_stop_copy"],
        serde_json::json!({"dropped_revision": 2, "fenced_revision": 1})
    );
    assert_lead_answer(stock(root, &args, None));
    let again = operator(root, &["repair", "index"], None);
    assert_eq!(again.result.as_ref().unwrap().as_str(), "index-intact");
    assert_eq!(
        again.extensions["repair"]["dropped_stop_copy"],
        serde_json::Value::Null
    );
    // Lift the fence again for the cases that follow.
    raw.execute("DELETE FROM engagement_stops", []).unwrap();
}

pub(super) fn passive_reads_stay_local() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let mut investigation = investigation(&root, root.join("unavailable executable"));
    investigation.workspace_root = root.join("outside approved case root");
    let manifest = manifest();
    let pin = ManifestArtifactPin {
        kind: ManifestArtifactKind::EngagementManifest,
        reference: Artifact {
            artifact_id: "art_10000000-0000-4000-8000-000000000001".parse().unwrap(),
            digest: manifest.digest().clone(),
        },
        revision: 1,
        size_bytes: manifest.canonical_bytes().len(),
        source_id: "src_10000000-0000-4000-8000-000000000001".parse().unwrap(),
    };
    let bound = bind(&root, investigation, &manifest, pin.clone());
    publish(&root, &bound, &pin.reference, manifest.pass_digest(), None);
    for args in [
        &["doctor"][..],
        &["list", "findings"],
        &["show", "L-local", "--depth", "full"],
        &["show", "L-linked", "--depth", "summary"],
        &["show", "finding:L-linked", "--depth", "title"],
        &["show", "V-fixture", "--depth", "full"],
    ] {
        assert!(stock(&root, args, None).ok);
    }
    for id in ["L-linked", "finding:L-linked"] {
        stock(
            &root,
            &["show", id, "--depth", "full"],
            Some(ErrorCode::IntegrityFailure),
        );
    }
    assert_eq!(root.join("scratch").read_dir().unwrap().count(), 0);
    // The repair needs the originals. Without qualified evidence it refuses
    // before any write.
    let db_path = root.join("workspace/.scourge/state.sqlite3");
    let before = index_snapshot(&db_path);
    let refused = operator(
        &root,
        &["repair", "index"],
        Some(ErrorCode::IntegrityFailure),
    );
    assert_eq!(refused.extensions["repair"]["changed"], false);
    assert_eq!(index_snapshot(&db_path), before);
}

fn qualified_backend(binary: PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let paths = investigation(&root, binary);
    let evidence =
        Evidence::initialize(&paths.executable, &paths.workspace_root, &paths.import_root).unwrap();
    let capture = evidence.capture(&RunId::generate()).unwrap();
    evidence
        .attach(&capture, 1, "description", b"fixture manifest origin")
        .unwrap();
    let original = evidence
        .finalize(&capture, Some(1), Completion::Complete, &["description"])
        .unwrap()
        .original_artifacts
        .remove(0)
        .artifact;
    let manifest = manifest();
    let retained = evidence
        .record(RecordRequest {
            key: "fixture acceptance",
            kind: RecordKind::EngagementManifest,
            bytes: manifest.canonical_bytes(),
            inputs: &[original],
            transformation: "accept local declaration",
            version: "1",
        })
        .unwrap();
    let pin = ManifestArtifactPin {
        kind: ManifestArtifactKind::EngagementManifest,
        reference: retained.reference,
        revision: retained.revision,
        size_bytes: retained.size_bytes,
        source_id: retained.source_id.parse().unwrap(),
    };
    let scratch = paths.scratch_root.clone();
    let bound = bind(&root, paths, &manifest, pin.clone());
    let qualified = bound
        .open_verifier_evidence(&SCOPE.parse().unwrap())
        .unwrap();
    let staged: Vec<_> = scratch
        .read_dir()
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(staged.len(), 1);
    assert_eq!(
        staged[0].metadata().unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(staged[0].join("investigation").is_file());
    assert_eq!(qualified.evidence().case_id(), evidence.case_id());

    publish(
        &root,
        &bound,
        &pin.reference,
        manifest.pass_digest(),
        Some(&evidence),
    );
    let coherent = coherent_read::read_qualified(
        &bound.open_coordination().unwrap(),
        &qualified,
        &"L-linked".parse().unwrap(),
        Audience::Internal,
        3,
    )
    .unwrap();
    assert_eq!(coherent.freshness, Freshness::Current);
    assert!(matches!(coherent.computed.status, Status::Lead { .. }));
    drop(qualified);
    assert_eq!(scratch.read_dir().unwrap().count(), 0);

    let args = ["show", "finding:L-linked", "--depth", "full"];
    // The retained outcome is invalid, so a coherent read cannot award a
    // badge. That is an answer: the lead stays a lead with its last outcome.
    assert_lead_answer(stock(&root, &args, None));
    repair_index_on_native_chain(&root);

    // Change only the indexed pass. The manifest artifact and revision remain
    // unchanged, so a read must independently compare the pass digest.
    let mut writer = bound.open_coordination_writer().unwrap();
    let db = rusqlite::Connection::open(root.join("workspace/.scourge/state.sqlite3")).unwrap();
    let set_pass = |digest: &Sha256Digest| {
        let changed = db.execute(
            "UPDATE engagement_revisions SET pass_digest=? WHERE engagement_id=? AND revision=1",
            [digest.as_str(), SCOPE],
        ).unwrap();
        assert_eq!(changed, 1);
    };
    set_pass(&Sha256Digest::of(b"another pass"));
    stock(&root, &args, Some(ErrorCode::IntegrityFailure));
    set_pass(manifest.pass_digest());
    assert_eq!(
        db.execute(
            "DELETE FROM engagement_revisions WHERE engagement_id=? AND revision=1",
            [SCOPE],
        )
        .unwrap(),
        1
    );
    stock(&root, &args, Some(ErrorCode::IntegrityFailure));
    drop(db);
    writer
        .append_manifest(
            &SCOPE.parse().unwrap(),
            &pin.reference,
            manifest.pass_digest(),
        )
        .unwrap();
    assert_lead_answer(stock(&root, &args, None));

    // The original retained bytes still validate, but the newer indexed
    // manifest revision does not match the operator's accepted pin.
    writer
        .append_manifest(
            &SCOPE.parse().unwrap(),
            &pin.reference,
            manifest.pass_digest(),
        )
        .unwrap();
    stock(&root, &args, Some(ErrorCode::IntegrityFailure));
    assert_eq!(scratch.read_dir().unwrap().count(), 0);
}

pub(super) fn native_cases() {
    let binary = env::var_os("SCOURGE_INVESTIGATION_BIN")
        .expect("set SCOURGE_INVESTIGATION_BIN to the qualified executable");
    qualified_backend(binary.into());
    println!("qualified Investigation read projection passed");
}
