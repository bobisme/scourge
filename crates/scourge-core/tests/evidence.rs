use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use scourge_core::{
    canonical::Sha256Digest,
    evidence::{
        CaptureHandle, Completion, Evidence, EvidenceError, RecordKind, RecordRequest, Withdrawal,
    },
    ids::RunId,
    wire::Artifact,
};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    binary: PathBuf,
    evidence: Evidence,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let binary = binary();
        let evidence = Evidence::initialize(
            &binary,
            &root.path().join("evidence"),
            &root.path().join("import"),
        )
        .unwrap();
        Self {
            root,
            binary,
            evidence,
        }
    }

    fn fresh(&self) -> Evidence {
        Evidence::open(
            &self.binary,
            &self.root.path().join("evidence"),
            &self.root.path().join("import"),
        )
        .unwrap()
    }

    fn original(&self, bytes: &[u8]) -> Artifact {
        let capture = self.evidence.capture(&RunId::generate()).unwrap();
        self.evidence.attach(&capture, 1, "flow", bytes).unwrap();
        self.evidence
            .finalize(&capture, Some(1), Completion::Complete, &["flow"])
            .unwrap()
            .original_artifacts
            .remove(0)
            .artifact
    }

    fn native(&self, args: &[&str], payload: Option<Value>) -> Value {
        let mut process = Command::new(&self.binary)
            .env_clear()
            .arg("--workspace")
            .arg(self.root.path().join("evidence"))
            .args([
                "--case",
                self.evidence.case_id(),
                "--format",
                "json",
                "--actor",
                "agent:scourge",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(payload) = payload {
            process
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&payload).unwrap())
                .unwrap();
        }
        let output = process.wait_with_output().unwrap();
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(output.status.success(), "{reply}");
        reply
    }
}

fn binary() -> PathBuf {
    PathBuf::from(
        std::env::var_os("SCOURGE_INVESTIGATION_BIN")
            .expect("set SCOURGE_INVESTIGATION_BIN to the exact qualified executable"),
    )
}

#[test]
fn refuses_unqualified_executable_before_creating_workspace() {
    let root = tempfile::tempdir().unwrap();
    let wrong = root.path().join("unqualified");
    fs::write(&wrong, "unqualified").unwrap();
    let workspace = root.path().join("evidence");
    let result = Evidence::initialize(&wrong, &workspace, &root.path().join("import"));
    assert!(matches!(
        result,
        Err(EvidenceError::UnqualifiedInvestigation)
    ));
    assert!(!workspace.exists());
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn capture_read_and_retry_are_bound_to_one_immutable_artifact() {
    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    let run = RunId::generate();
    let capture = evidence.capture(&run).unwrap();
    let name = "flow";
    let mut bytes = vec![b'z'; 36_000];
    bytes[32_767..32_771].copy_from_slice(&[0xff, 0, b'\r', b'\n']);
    let first = evidence.attach(&capture, 1, name, &bytes).unwrap();
    assert!(matches!(
        evidence.attach(&capture, 1, name, b"other"),
        Err(EvidenceError::Conflict)
    ));
    assert!(matches!(
        evidence.finalize(&capture, Some(1), Completion::Complete, &["other"]),
        Err(EvidenceError::Conflict)
    ));
    let reopened = fixture.fresh();
    assert_eq!(reopened.capture(&run).unwrap(), capture);
    assert_eq!(reopened.attach(&capture, 1, name, &bytes).unwrap(), first);
    assert!(
        reopened
            .recover(&capture.handle)
            .unwrap()
            .finalized
            .is_none()
    );
    let sealed = reopened
        .finalize(&capture, Some(1), Completion::Complete, &[name])
        .unwrap();
    assert_eq!(
        evidence
            .finalize(&capture, Some(1), Completion::Complete, &[name])
            .unwrap(),
        sealed
    );
    assert_eq!(evidence.attach(&capture, 1, name, &bytes).unwrap(), first);
    assert!(matches!(
        evidence.attach(&capture, 2, "late", b"late"),
        Err(EvidenceError::Conflict)
    ));
    let original = &sealed.original_artifacts[0].artifact;
    let read = reopened.read(&original.artifact_id).unwrap();
    assert_eq!(&read.artifact.reference, original);
    assert_eq!(original.digest, Sha256Digest::of(&bytes));
    assert!(read.artifact.lineage.is_empty());
    assert_eq!(read.bytes, bytes);
    assert_eq!(
        reopened
            .read_range(&original.artifact_id, 32_767..32_771)
            .unwrap()
            .bytes,
        [255, 0, 13, 10]
    );
    assert!(matches!(
        reopened.read_range(&original.artifact_id, 0..0),
        Err(EvidenceError::InvalidRange)
    ));
    assert!(matches!(
        reopened.read_range(&original.artifact_id, 0..36_001),
        Err(EvidenceError::InvalidRange)
    ));
    let native = fixture.native(
        &["show", &capture.investigation_run_id, "--depth", "full"],
        None,
    );
    assert_eq!(
        native["record"]["body"]["capture"]["metadata"]["scourge_investigation"],
        serde_json::to_value(evidence.investigation()).unwrap()
    );
}

fn derive<'a>(
    key: &'a str,
    kind: RecordKind,
    bytes: &'a [u8],
    inputs: &'a [Artifact],
) -> RecordRequest<'a> {
    RecordRequest {
        key,
        kind,
        bytes,
        inputs,
        transformation: "scourge-test",
        version: "1",
    }
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn derivatives_preserve_ordered_lineage_and_strict_structured_input() {
    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    let original_bytes = b"private\x00\xff\r\n";
    let original = fixture.original(original_bytes);
    let other = fixture.original(b"  { \"control\": true }\r\n");
    let inputs = [original.clone(), other.clone()];
    let redacted = evidence
        .record(derive(
            "redaction",
            RecordKind::Redaction,
            b"[redacted]\r\n",
            &inputs,
        ))
        .unwrap();
    assert_eq!(
        fixture
            .fresh()
            .recover_record("redaction")
            .unwrap()
            .unwrap()
            .reference,
        redacted.reference
    );
    assert!(
        fixture
            .fresh()
            .recover_record("record-shaped-lookalike")
            .unwrap()
            .is_none()
    );
    assert_ne!(redacted.reference, original);
    assert_eq!(
        redacted
            .lineage
            .iter()
            .map(|link| &link.input)
            .collect::<Vec<_>>(),
        vec![&original, &other]
    );
    assert_eq!(redacted.lineage[0].transformation, "scourge-test");
    assert_eq!(redacted.lineage[0].version, "1");
    assert_eq!(
        evidence.read(&original.artifact_id).unwrap().bytes,
        original_bytes
    );
    assert_eq!(
        evidence
            .read(&redacted.reference.artifact_id)
            .unwrap()
            .bytes,
        b"[redacted]\r\n"
    );
    assert_eq!(
        fixture
            .fresh()
            .record(derive(
                "redaction",
                RecordKind::Redaction,
                b"[redacted]\r\n",
                &inputs
            ))
            .unwrap(),
        redacted
    );
    assert!(matches!(
        evidence.record(derive(
            "redaction",
            RecordKind::Redaction,
            b"edited",
            &inputs
        )),
        Err(EvidenceError::Conflict)
    ));
    let structured = b" { \"result\": 0, \"nested\": { \"key\": \"value\" } }\n";
    let invalid: &[&[u8]] = &[
        b"{\"nested\":{\"key\":1,\"key\":2}}",
        b"[] {}",
        b"{\"n\":9007199254740992}",
        b"{\"n\":1e999}",
        b"\xff",
    ];
    for invalid in invalid {
        let raw = fixture.original(invalid);
        assert_eq!(evidence.read(&raw.artifact_id).unwrap().bytes, *invalid);
        assert!(matches!(
            evidence.read_json(&raw.artifact_id),
            Err(EvidenceError::InvalidJson)
        ));
        assert!(matches!(
            evidence.record(derive(
                "structured",
                RecordKind::VerificationRecord,
                invalid,
                &inputs
            )),
            Err(EvidenceError::InvalidJson)
        ));
    }
    let record = evidence
        .record(derive(
            "structured",
            RecordKind::VerificationRecord,
            structured,
            &inputs,
        ))
        .unwrap();
    assert_eq!(
        evidence
            .read_json(&record.reference.artifact_id)
            .unwrap()
            .bytes,
        structured
    );
    assert_eq!(record.reference.digest, Sha256Digest::of(structured));
    assert_eq!(
        evidence.read_json(&other.artifact_id).unwrap().bytes,
        b"  { \"control\": true }\r\n"
    );
    let mut changed = inputs;
    changed[0].digest = Sha256Digest::of(b"different");
    assert!(matches!(
        evidence.record(derive(
            "wrong-digest",
            RecordKind::Experiment,
            structured,
            &changed
        )),
        Err(EvidenceError::Integrity)
    ));
}

#[test]
#[ignore = "requires the exact qualified Investigation executable and a disposable case"]
fn wide_derived_record_describe_read_and_receipt_recovery() {
    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    let bytes = b"{}";
    let digest = Sha256Digest::of(bytes);
    let paths: Vec<String> = (0..44)
        .map(|index| format!("parent-{index:02}.json"))
        .collect();
    for path in &paths {
        fs::write(fixture.root.path().join("import").join(path), bytes).unwrap();
    }
    let mut inputs = Vec::new();
    // Investigation admits at most 32 paths per ingest transaction.
    for (batch, chunk) in paths.chunks(32).enumerate() {
        let parents = fixture.native(
            &["ingest", "--input", "-"],
            Some(json!({
                "schema_version": "inv.ingest.v1", "actor": "agent:scourge",
                "case_id": evidence.case_id(), "command_id": format!("wide-parents-{batch}"),
                "source": {"title": "Wide lineage parents", "format": "application/json"},
                "paths": chunk,
            })),
        );
        let items = parents["items"].as_array().unwrap();
        assert_eq!(items.len(), chunk.len());
        inputs.extend(items.iter().map(|item| Artifact {
            artifact_id: item["artifact_id"].as_str().unwrap().parse().unwrap(),
            digest: digest.clone(),
        }));
    }
    assert_eq!(inputs.len(), 44);
    let key = "wide-derived-record";
    let recorded = evidence
        .record(derive(key, RecordKind::VerificationRecord, bytes, &inputs))
        .unwrap();
    let id = &recorded.reference.artifact_id;
    let described = evidence.describe(id).unwrap();
    assert_eq!(described, recorded);
    assert_eq!(described.lineage.len(), 44);
    assert_eq!(evidence.read(id).unwrap().bytes, bytes);
    assert_eq!(evidence.recover_record(key).unwrap().unwrap(), described);
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn withdrawal_refuses_direct_and_inherited_evidentiary_use() {
    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    let original = fixture.original(b"capture");
    let other = fixture.original(b"other");
    let redacted = evidence
        .record(derive(
            "derivative",
            RecordKind::Redaction,
            b"derived",
            std::slice::from_ref(&original),
        ))
        .unwrap();
    for (operation, subject, id, scope) in [
        (
            "artifact.withdraw",
            "artifact_ref",
            original.artifact_id.as_str(),
            json!({"extent":"partial","statement":"part of the data"}),
        ),
        (
            "source.withdraw",
            "source_ref",
            evidence
                .describe(&other.artifact_id)
                .unwrap()
                .source_id
                .as_str(),
            json!({"extent":"entire"}),
        ),
    ] {
        fixture.native(
            &["record", "--input", "-"],
            Some(json!({
                "schema_version":"inv.command.v1", "actor":"agent:scourge",
                "case_id":evidence.case_id(), "command_id":operation, "preconditions":[],
                "operations":[{"op":operation, "payload":{
                    (subject):{"id":id,"revision":1}, "scope":scope,
                    "reason":"collection_error", "rationale":"Withdrawal contract fixture",
                    "evidence_refs":[],
                }}],
            })),
        );
    }
    for (artifact, expected) in [
        (&original, Withdrawal::Partial),
        (&redacted.reference, Withdrawal::Partial),
        (&other, Withdrawal::Entire),
    ] {
        assert!(matches!(evidence.read(&artifact.artifact_id),
            Err(EvidenceError::Withdrawn { artifact: id, state }) if id == artifact.artifact_id && state == expected
        ));
        assert!(matches!(
            evidence.record(derive("after-withdrawal", RecordKind::Redaction, b"derived", std::slice::from_ref(artifact))),
            Err(EvidenceError::Withdrawn { state, .. }) if state == expected
        ));
    }
    // A status read must see retracted evidence, not fail on it. The labeled
    // read returns the retained bytes and names the withdrawal, directly and
    // through lineage; the strict read above still refuses the same artifacts.
    for (artifact, bytes, expected) in [
        (&original, &b"capture"[..], Withdrawal::Partial),
        (&redacted.reference, &b"derived"[..], Withdrawal::Partial),
        (&other, &b"other"[..], Withdrawal::Entire),
    ] {
        let (read, state) = evidence.read_labeled(&artifact.artifact_id).unwrap();
        assert_eq!(read.bytes, bytes);
        assert_eq!(state, Some(expected));
    }
    let native = fixture.native(
        &[
            "evidence",
            "read",
            original.artifact_id.as_str(),
            "--selector-file",
            "-",
        ],
        Some(json!({
            "schema_version":"inv.selector.v1",
            "artifact_digest":format!("sha256:{}", original.digest.as_str()),
            "selector":{"type":"whole"}
        })),
    );
    assert_eq!(native["excerpt"]["text"], "capture");
    assert_eq!(native["evidentiary_use"]["state"], "partially_withdrawn");
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn withdrawal_beyond_native_lineage_scan_refuses_every_use() {
    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    let bytes = b"{\"value\":1}\n";
    let original = fixture.original(bytes);
    let digest = format!("sha256:{}", original.digest.as_str());
    fs::write(fixture.root.path().join("import/item"), bytes).unwrap();
    let mut descendant = original.artifact_id.clone();
    // Construct the lineage through the public pinned CLI so the fixture does
    // not depend on the bridge's admission rule or perform repeated full walks.
    for depth in 1..=65 {
        let receipt = fixture.native(
            &["ingest", "--input", "-"],
            Some(json!({
                "schema_version":"inv.ingest.v1", "actor":"agent:scourge",
                "case_id":evidence.case_id(), "command_id":format!("long-chain-{depth}"),
                "source":{"title":"Deep lineage witness","format":"application/json"},
                "paths":["item"], "validate_as":"strict_json",
                "derived_from":{"transformation":"fixture","version":"1","inputs":[
                    {"artifact_ref":{"id":descendant,"revision":1}, "digest":digest},
                ]},
            })),
        );
        descendant = receipt["items"][0]["artifact_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        if depth == 1 {
            assert_eq!(evidence.read_json(&descendant).unwrap().bytes, bytes);
        }
    }
    assert_eq!(evidence.read(&original.artifact_id).unwrap().bytes, bytes);
    assert_eq!(evidence.read(&descendant).unwrap().bytes, bytes);
    assert_eq!(
        evidence.describe(&descendant).unwrap().reference.digest,
        original.digest
    );
    let derivative = Artifact {
        artifact_id: descendant.clone(),
        digest: original.digest,
    };
    for (revision, scope, expected) in [
        (
            1,
            json!({"extent":"partial","statement":"part of the artifact"}),
            Withdrawal::Partial,
        ),
        (2, json!({"extent":"entire"}), Withdrawal::Entire),
    ] {
        fixture.native(
            &["record", "--input", "-"],
            Some(json!({
                "schema_version":"inv.command.v1", "actor":"agent:scourge",
                "case_id":evidence.case_id(), "command_id":format!("deep-withdrawal-{revision}"),
                "preconditions":[], "operations":[{"op":"artifact.withdraw", "payload":{
                    "artifact_ref":{"id":original.artifact_id,"revision":revision}, "scope":scope,
                    "reason":"collection_error", "rationale":"Deep withdrawal contract fixture",
                    "evidence_refs":[],
                }}],
            })),
        );
        let native = fixture.native(&["show", descendant.as_str(), "--depth", "full"], None);
        // The pinned scan visits at most 64 current records, and every level
        // contributes an Artifact and a Source, so the withdrawn ancestor is
        // outside it and the native answer alone is not evidence of use.
        assert_eq!(native["evidentiary_use"]["state"], "in_use");
        assert_eq!(native["evidentiary_use"]["withdrawals"], json!([]));
        assert!(matches!(
            evidence.describe(&descendant),
            Err(EvidenceError::Withdrawn { artifact, state }) if artifact == descendant && state == expected
        ));
        for read in [
            evidence.read(&descendant),
            evidence.read_range(&descendant, 0..1),
            evidence.read_json(&descendant),
        ] {
            assert!(matches!(read,
                Err(EvidenceError::Withdrawn { artifact, state }) if artifact == descendant && state == expected
            ));
        }
        assert!(matches!(
            evidence.read(&original.artifact_id),
            Err(EvidenceError::Withdrawn { artifact, state }) if artifact == original.artifact_id && state == expected
        ));
        assert!(matches!(
            evidence.record(derive("deep-after-withdrawal", RecordKind::Experiment, bytes, std::slice::from_ref(&derivative))),
            Err(EvidenceError::Withdrawn { artifact, state }) if artifact == descendant && state == expected
        ));
    }
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn killed_producer_recovers_only_acknowledged_prefix() {
    let fixture = Fixture::new();
    let mut producer = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "producer_child", "--ignored", "--nocapture"])
        .env("SCOURGE_EVIDENCE_CHILD_ROOT", fixture.root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = producer.stdout.take().unwrap();
    let handle: CaptureHandle = BufReader::new(stdout)
        .lines()
        .map(|line| line.unwrap())
        .find_map(|line| {
            // A serial libtest run can prefix the child's output with its test name.
            line.split_once("capture-producer-ready ")
                .map(|(_, handle)| handle.parse().unwrap())
        })
        .expect("producer acknowledgement");
    producer.kill().unwrap();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(producer.wait().unwrap().signal(), Some(9));
    let evidence = fixture.fresh();
    let state = evidence.recover(&handle).unwrap();
    assert_eq!(state.last_position, Some(1));
    assert_eq!(
        state.attachments[0].digest,
        Sha256Digest::of(b"acknowledged")
    );
    assert!(state.finalized.is_none());
    assert!(matches!(
        evidence.finalize(
            &state.capture,
            Some(2),
            Completion::Complete,
            &["first", "missing"]
        ),
        Err(EvidenceError::Conflict)
    ));
    let seal = evidence
        .finalize(
            &state.capture,
            Some(2),
            Completion::Interrupted,
            &["first", "missing"],
        )
        .unwrap();
    assert!(!seal.complete);
    assert_eq!(seal.missing_positions, vec![2]);
    assert_eq!(seal.original_artifacts.len(), 1);
    assert_eq!(
        evidence
            .read(&seal.original_artifacts[0].artifact.artifact_id)
            .unwrap()
            .bytes,
        b"acknowledged"
    );
}

#[test]
#[ignore = "only run as the child of the interrupted capture test"]
fn producer_child() {
    let Some(root) = std::env::var_os("SCOURGE_EVIDENCE_CHILD_ROOT") else {
        return;
    };
    let root = Path::new(&root);
    let evidence = Evidence::open(&binary(), &root.join("evidence"), &root.join("import")).unwrap();
    let capture = evidence.capture(&RunId::generate()).unwrap();
    evidence
        .attach(&capture, 1, "first", b"acknowledged")
        .unwrap();
    println!("capture-producer-ready {}", capture.handle.as_str());
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
}

#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn checkpoint_tracks_evidence_changes_and_is_stable_without_writes() {
    let fixture = Fixture::new();
    let original = fixture.original(b"checkpoint anchor");
    let first = fixture
        .evidence
        .checkpoint_for(&original.artifact_id)
        .unwrap();
    assert_eq!(
        first,
        fixture
            .fresh()
            .checkpoint_for(&original.artifact_id)
            .unwrap()
    );
    let _second = fixture.original(b"another committed artifact");
    let changed = fixture
        .evidence
        .checkpoint_for(&original.artifact_id)
        .unwrap();
    assert_ne!(first, changed);
    assert!(changed["sequence"].as_u64().unwrap() > first["sequence"].as_u64().unwrap());
    assert_eq!(
        changed,
        fixture
            .fresh()
            .checkpoint_for(&original.artifact_id)
            .unwrap()
    );
}

const BUNDLE_SECRET: &str = "seeded-secret-Kq81vZr0";

fn bundle_record_bytes(
    record_id: &str,
    custody: &str,
    experiment: &Artifact,
    originals: &std::collections::BTreeMap<String, Artifact>,
) -> Vec<u8> {
    fn visit(value: &mut Value, each: &mut impl FnMut(&mut serde_json::Map<String, Value>)) {
        match value {
            Value::Object(object) if object.contains_key("artifact_id") => each(object),
            Value::Object(object) => object.values_mut().for_each(|value| visit(value, each)),
            Value::Array(values) => values.iter_mut().for_each(|value| visit(value, each)),
            _ => {}
        }
    }
    let mut value: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/contracts/scourge-v1/verification-record.json"
    ))
    .unwrap();
    visit(&mut value, &mut |object| {
        let original = &originals[object["artifact_id"].as_str().unwrap()];
        *object = serde_json::to_value(original)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
    });
    value["record_id"] = json!(record_id);
    value["custody"] = json!(custody);
    value["experiment_digest"] = json!(experiment.digest);
    let record: scourge_core::wire::VerificationV1 =
        scourge_core::wire::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
    scourge_core::wire::to_vec(&record).unwrap()
}

/// Every relative path and every byte under a bundle root.
fn bundle_contents(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                found.push((relative, Vec::new()));
                pending.push(path);
            } else {
                found.push((relative, fs::read(&path).unwrap()));
            }
        }
    }
    found
}

/// M2.5.2: a bundle is assembled from the shipped read and record interface
/// alone. Run with `just evidence-bridge-check`.
#[test]
#[ignore = "requires the M0.6 Investigation executable"]
fn bundle_export_reads_by_id_and_records_redaction_lineage() {
    use scourge_core::{
        bundle::{
            self, Channel, ExportOptions, OmissionReason, Redactor, Secret, Selection,
            manifest::{BundleManifest, Form},
        },
        domain::{LeadEvent, LeadEventKind},
        verification::{
            coherent_read::{self, CoherentRead, Freshness, SnapshotName},
            status::{Applicability, Audience, Computed, Status},
        },
        wire::Custody,
    };

    let fixture = Fixture::new();
    let evidence = &fixture.evidence;
    // One sealed capture holds the frozen experiment and every original the
    // contract record cites. The flow response carries the seeded secret.
    let experiment_bytes =
        include_bytes!("../../../fixtures/contracts/bundle/frozen-experiment.json");
    let ids = [
        "flow-17",
        "flow-16",
        "plan",
        "pass-after",
        "debit",
        "flow-index",
        "edit-surface-start",
        "edit-surface-end",
    ];
    let capture = evidence.capture(&RunId::generate()).unwrap();
    let mut keys = vec!["frozen-experiment".to_owned()];
    evidence
        .attach(&capture, 1, "frozen-experiment", experiment_bytes)
        .unwrap();
    for (index, id) in ids.iter().enumerate() {
        let bytes = if *id == "flow-17" {
            format!("HTTP/1.1 200 OK\r\nset-cookie: sid={BUNDLE_SECRET}\r\n\r\n{{\"label\":\"x\"}}")
        } else {
            format!("original {id}")
        };
        evidence
            .attach(&capture, index as u64 + 2, id, bytes.as_bytes())
            .unwrap();
        keys.push((*id).to_owned());
    }
    let finalized = evidence
        .finalize(
            &capture,
            Some(keys.len() as u64),
            Completion::Complete,
            &keys.iter().map(String::as_str).collect::<Vec<_>>(),
        )
        .unwrap();
    let mut retained = finalized
        .original_artifacts
        .into_iter()
        .map(|original| original.artifact);
    let experiment = retained.next().unwrap();
    let originals: std::collections::BTreeMap<_, _> = ids
        .iter()
        .map(|id| ((*id).to_owned(), retained.next().unwrap()))
        .collect();

    let record = |record_id: &str, custody: &str| {
        let bytes = bundle_record_bytes(record_id, custody, &experiment, &originals);
        let parsed: scourge_core::wire::VerificationV1 =
            scourge_core::wire::from_slice(&bytes).unwrap();
        let inputs = parsed.lineage_inputs(&experiment).unwrap();
        evidence
            .record(RecordRequest {
                key: &format!("bundle fixture {record_id}"),
                kind: RecordKind::VerificationRecord,
                bytes: &bytes,
                inputs: &inputs,
                transformation: scourge_core::evidence::VERIFICATION_TRANSFORMATION,
                version: scourge_core::evidence::VERIFICATION_TRANSFORMATION_VERSION,
            })
            .unwrap()
            .reference
    };
    let shared = record("V-shared", "shared");
    let isolated = record("V-isolated", "isolated");

    let events = vec![LeadEvent {
        lead_id: "L-1".parse().unwrap(),
        lead_revision: 3,
        kind: LeadEventKind::Objection {
            chain_sequence: 2,
            chain_digest: Some(isolated.digest.clone()),
        },
        actor: "reviewer".to_owned().try_into().unwrap(),
        reason: format!("token {BUNDLE_SECRET} reused").try_into().unwrap(),
        evidence: Vec::new(),
        recorded_at: "2026-11-24T10:00:00Z".parse().unwrap(),
    }];
    let read = CoherentRead {
        name: SnapshotName {
            coordination_revision: 4,
            chain: scourge_core::wire::Checkpoint {
                engagement: "orders-api".parse().unwrap(),
                sequence: 2,
                record_digest: Some(isolated.digest.clone()),
            },
            evidence: evidence.checkpoint_for(&isolated.artifact_id).unwrap(),
            registry_version: coherent_read::registry_version(),
        },
        freshness: Freshness::Current,
        computed: Computed {
            status: Status::Verified,
            applicability: Applicability::AsObserved,
            status_record: Some("V-isolated".parse().unwrap()),
            deciding_record: Some("V-isolated".parse().unwrap()),
            qualified: true,
        },
        standing_true: Vec::new(),
        objections: scourge_core::verification::status::objections(&events, None),
        events,
        lead_revision: Some(3),
        records: vec![shared.clone(), isolated.clone()],
        status_record: None,
        finding: None,
        after_owner_read: None,
    };
    let mut selection = Selection::new(Audience::ThirdParty);
    selection
        .push(
            "L-1".parse().unwrap(),
            scourge_core::domain::LeadOrigin::Local,
            read,
        )
        .unwrap();
    let options = ExportOptions {
        secrets: vec![Secret::new(BUNDLE_SECRET).unwrap()],
        omit: Default::default(),
        views: Default::default(),
    };
    let destination = fixture.root.path().join("bundle");
    let exported = bundle::export(evidence, &selection, &options, &destination).unwrap();
    let manifest = &exported.manifest;
    let on_disk = fs::read(destination.join(bundle::MANIFEST_PATH)).unwrap();
    assert_eq!(
        &scourge_core::wire::from_slice::<BundleManifest>(&on_disk).unwrap(),
        manifest
    );

    // The Investigation version that served the reads is recorded.
    let identity = evidence.investigation();
    assert_eq!(manifest.investigation.version, identity.version);
    assert_eq!(manifest.investigation.source_commit, identity.source_commit);
    assert_eq!(manifest.investigation.binary_sha256, identity.binary_sha256);

    // Every promised file resolves to its digest; originals are exact reads.
    for file in &manifest.files {
        let bytes = fs::read(destination.join(&file.path)).unwrap();
        assert_eq!(Sha256Digest::of(&bytes), file.digest);
        assert_eq!(file.artifact.digest, file.digest);
        assert_eq!(
            evidence.read(&file.artifact.artifact_id).unwrap().bytes,
            bytes
        );
    }
    assert_eq!(manifest.files.len(), 2 + 1 + ids.len());

    // Each record ships as its original with the tier it was acquired in.
    for (reference, tier, qualifies) in [
        (&shared, Custody::Shared, false),
        (&isolated, Custody::Isolated, true),
    ] {
        let file = manifest
            .files
            .iter()
            .find(|file| file.artifact == *reference)
            .unwrap();
        assert_eq!(file.form, Form::Original);
        let section = manifest.findings[0]
            .custody
            .iter()
            .find(|section| section.custody == tier)
            .unwrap();
        assert_eq!(section.qualifies_for_audience, qualifies);
    }

    // The seeded secret is in no exported byte, path, identifier or index.
    let redactor = Redactor::new(options.secrets.clone());
    for (path, bytes) in bundle_contents(&destination) {
        assert!(!redactor.found_in(path.as_bytes()));
        assert!(!redactor.found_in(&bytes), "secret in {path}");
    }

    // Investigation holds the redacted derivative with its own digest and
    // lineage to the untouched original, which keeps its original digest.
    let original = &originals["flow-17"];
    let derived = manifest
        .files
        .iter()
        .find(|file| file.form == Form::Redacted)
        .unwrap();
    let stored = evidence.describe(&derived.artifact.artifact_id).unwrap();
    assert_eq!(stored.reference, derived.artifact);
    assert_eq!(stored.lineage.len(), 1);
    assert_eq!(stored.lineage[0].input, *original);
    assert_eq!(
        stored.lineage[0].transformation,
        bundle::REDACTION_TRANSFORMATION
    );
    assert_eq!(stored.lineage[0].version, bundle::REDACTION_VERSION);
    let kept = evidence.read(&original.artifact_id).unwrap();
    assert_eq!(kept.artifact.reference, *original);
    assert_eq!(Sha256Digest::of(&kept.bytes), original.digest);
    let omission = &manifest.omissions[0];
    assert_eq!(manifest.omissions.len(), 1);
    assert_eq!(
        (omission.channel, omission.reason, &omission.artifacts),
        (
            Channel::Flow,
            OmissionReason::Redacted,
            &vec![original.clone()]
        )
    );

    // A repeated export reuses the same derivative rather than adding another.
    let again = bundle::export(
        evidence,
        &selection,
        &options,
        &fixture.root.path().join("again"),
    )
    .unwrap();
    assert_eq!(again.manifest.files, manifest.files);
}
