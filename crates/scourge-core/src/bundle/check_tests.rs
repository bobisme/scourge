//! The recipient check over bundles exported from a genuine record: one that
//! the production oracle evaluated and stored, so re-evaluation really runs.
//! The process-level witness (no traffic, no child process, nothing outside
//! the root opened) is `crates/scourge/tests/bundle_process.rs`.

use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{
    check::{
        Availability, CheckError, CheckReport, EVALUATED_OBLIGATIONS, FailureKind, Inspectability,
        IntegrityStatus, LocalOracles, MAX_MANIFEST_BYTES, ManifestError, ProvenanceReason,
        ProvenanceStatus, RecordCheck, Reevaluation, Uncheckable, check, read_manifest,
    },
    manifest::{self, Form},
    tests::DoubleEvidence,
    *,
};
use crate::{
    verification::{
        coherent_read::registry_version,
        record::tests::{GenuineRecord, genuine_record},
        status::{Applicability, Status},
    },
    wire::Checkpoint,
};

/// Checked-in `scourge.bundle-manifest.v1` output of the bn-1td exporter
/// with no omission, frozen: a v1 bundle must keep checking (bn-3d3o).
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/contracts/bundle/complete"
);

/// The `bundle_manifest` fuzz seed that copies the v1 fixture manifest.
const COMPLETE_SEED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fuzz/corpus/bundle_manifest/complete.json"
);

/// Checked-in `scourge.bundle-manifest.v2` output of [`redacted_in_place`],
/// for process tests and a clean recipient (bn-3d3o). Regenerate with
/// `SCOURGE_WRITE_BUNDLE_FIXTURE=1 cargo test -p scourge-core --lib bundle::check_tests`.
const FIXTURE_V2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/contracts/bundle/redacted-v2"
);

/// The `bundle_manifest` fuzz seed cut from the v2 fixture manifest
/// ([`v2_seed`]).
const REDACTED_V2_SEED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fuzz/corpus/bundle_manifest/redacted-v2.json"
);

/// Two values every flow of the genuine record carries in its retained heads
/// and nothing else cites: stand-ins for two bound session credentials.
const FLOW_SECRETS: [&str; 2] = ["teapot/0.1.0", "Python/3.14.5"];

/// The report view the v2 fixture lists.
const VIEW: (&str, &[u8]) = (
    "snapshot.md",
    b"# Report\n\nThe report of the exported snapshot.\n",
);

struct Bundle {
    _directory: tempfile::TempDir,
    root: PathBuf,
    genuine: GenuineRecord,
}

fn snapshot_name() -> SnapshotName {
    SnapshotName {
        coordination_revision: 11,
        chain: Checkpoint {
            engagement: "record-test".parse().unwrap(),
            sequence: 1,
            record_digest: Some(Sha256Digest::of(b"chain head")),
        },
        evidence: json!({"head": 42}),
        registry_version: registry_version(),
    }
}

/// A verified coherent read of the genuine record at [`snapshot_name`].
fn read_at(genuine: &GenuineRecord, record: Artifact, freshness: Freshness) -> CoherentRead {
    CoherentRead {
        name: snapshot_name(),
        freshness,
        computed: Computed {
            status: Status::Verified,
            applicability: Applicability::AsObserved,
            status_record: Some(genuine.verification.record_id.clone()),
            deciding_record: Some(genuine.verification.record_id.clone()),
            qualified: true,
        },
        standing_true: Vec::new(),
        objections: Vec::new(),
        events: Vec::new(),
        lead_revision: Some(genuine.verification.lead_revision),
        records: vec![record],
        finding: None,
        after_owner_read: None,
        status_record: None,
    }
}

/// Export the genuine record for an internal audience. `edit` may rewrite
/// the record before it is stored, as a dishonest producer could.
fn export_genuine(omit: &[Channel], freshness: Freshness, edit: impl FnOnce(&mut Value)) -> Bundle {
    export_genuine_with(
        ExportOptions {
            secrets: Vec::new(),
            omit: omit.iter().copied().collect(),
            views: Default::default(),
        },
        freshness,
        edit,
    )
}

/// The genuine record with [`FLOW_SECRETS`] declared and [`VIEW`] beside it.
fn redacted_in_place() -> Bundle {
    redacted_with(&FLOW_SECRETS)
}

fn redacted_with(secrets: &[&str]) -> Bundle {
    export_genuine_with(
        ExportOptions {
            secrets: secrets
                .iter()
                .map(|value| Secret::new(*value).unwrap())
                .collect(),
            omit: Default::default(),
            views: [(VIEW.0.to_owned(), VIEW.1.to_vec())].into(),
        },
        Freshness::Current,
        |_| {},
    )
}

fn export_genuine_with(
    options: ExportOptions,
    freshness: Freshness,
    edit: impl FnOnce(&mut Value),
) -> Bundle {
    let genuine = genuine_record();
    let store = DoubleEvidence::default();
    let mut record = None;
    let mut edit = Some(edit);
    for (artifact, bytes, inputs) in &genuine.artifacts {
        let bytes = if *artifact == genuine.record {
            let mut value: Value = serde_json::from_slice(bytes).unwrap();
            edit.take().unwrap()(&mut value);
            let edited = wire::to_vec(&value).unwrap();
            assert!(wire::from_slice::<VerificationV1>(&edited).is_ok());
            edited
        } else {
            bytes.clone()
        };
        let stored = store.insert(artifact.artifact_id.as_str(), &bytes, inputs, "capture");
        if artifact.artifact_id == genuine.record.artifact_id {
            record = Some(stored);
        }
    }
    let record = record.unwrap();
    let mut selection = Selection::new(Audience::Internal);
    selection
        .push(
            genuine.verification.lead_id.clone(),
            crate::domain::LeadOrigin::Local,
            read_at(&genuine, record, freshness),
        )
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("bundle");
    export_with(&store, &selection, &options, &root).unwrap();
    Bundle {
        _directory: directory,
        root,
        genuine,
    }
}

#[test]
fn withdrawn_evidence_is_never_shipped_so_a_bundle_declares_no_withdrawal() {
    // `bundle check` treats every shipped original as not withdrawn because
    // the v1 manifest has no withdrawal field and export reads through
    // Investigation's refusing `read`: an export whose record cites
    // withdrawn evidence fails with INTEGRITY_FAILURE and writes nothing.
    let genuine = genuine_record();
    let store = DoubleEvidence::default();
    let mut record = None;
    let mut flow = None;
    for (artifact, bytes, inputs) in &genuine.artifacts {
        let stored = store.insert(artifact.artifact_id.as_str(), bytes, inputs, "capture");
        if artifact.artifact_id == genuine.record.artifact_id {
            record = Some(stored);
        } else if artifact.artifact_id.as_str().starts_with("art_flow_") {
            flow = Some(stored);
        }
    }
    store.withdrawn.borrow_mut().push(flow.unwrap().artifact_id);
    let mut selection = Selection::new(Audience::Internal);
    selection
        .push(
            genuine.verification.lead_id.clone(),
            crate::domain::LeadOrigin::Local,
            read_at(&genuine, record.unwrap(), Freshness::Current),
        )
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("bundle");
    let error = export_with(&store, &selection, &ExportOptions::default(), &root).unwrap_err();
    assert!(matches!(
        error,
        ExportError::Evidence(EvidenceError::Withdrawn { .. })
    ));
    assert_eq!(error.code(), ErrorCode::IntegrityFailure);
    assert!(!root.exists());
}

fn complete() -> Bundle {
    export_genuine(&[], Freshness::Current, |_| {})
}

fn manifest_of(root: &Path) -> BundleManifest {
    read_manifest(&fs::read(root.join(MANIFEST_PATH)).unwrap()).unwrap()
}

fn write_manifest(root: &Path, manifest: &BundleManifest) {
    let path = root.join(MANIFEST_PATH);
    fs::remove_file(&path).unwrap();
    fs::write(
        path,
        canonical::encode(&serde_json::to_value(manifest).unwrap(), None).unwrap(),
    )
    .unwrap();
}

/// The one promised file cited under `channel` whose bytes are an original.
fn file_in(root: &Path, channel: Channel) -> manifest::FileEntry {
    manifest_of(root)
        .files
        .into_iter()
        .find(|file| file.form == Form::Original && file.channels == [channel])
        .unwrap_or_else(|| panic!("no {channel:?} file"))
}

fn only_record(report: &CheckReport) -> &RecordCheck {
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].records.len(), 1);
    &report.findings[0].records[0]
}

/// Obligations by inspectability, with the reasons of the uncheckable ones.
fn uncheckable(record: &RecordCheck) -> BTreeMap<Obligation, Vec<Uncheckable>> {
    assert_eq!(record.obligations.len(), 11);
    record
        .obligations
        .iter()
        .filter(|check| check.inspectability == Inspectability::Uncheckable)
        .map(|check| {
            assert!(!check.reasons.is_empty());
            (check.obligation, check.reasons.clone())
        })
        .collect()
}

fn failures(report: &CheckReport) -> Vec<(FailureKind, String)> {
    report
        .integrity
        .failures
        .iter()
        .map(|failure| (failure.kind, failure.subject.clone()))
        .collect()
}

fn assert_unsigned(report: &CheckReport) {
    assert_eq!(report.provenance.status, ProvenanceStatus::Unestablished);
    assert_eq!(report.provenance.reason, ProvenanceReason::Unsigned);
}

#[test]
fn a_complete_bundle_passes_integrity_and_every_obligation_is_rechecked() {
    let bundle = complete();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    assert_eq!(report.integrity.status, IntegrityStatus::Passed);
    assert!(report.integrity_passed());
    assert_unsigned(&report);
    let record = only_record(&report);
    assert_eq!(record.record_id, bundle.genuine.verification.record_id);
    assert_eq!(record.reevaluation, Reevaluation::Agreed);
    assert_eq!(uncheckable(record), BTreeMap::new());
    assert_eq!(
        Sha256Digest::of(&fs::read(bundle.root.join(MANIFEST_PATH)).unwrap()),
        report.manifest_digest
    );
}

#[test]
fn a_recipient_finds_the_claim_custody_effects_and_where_each_original_is() {
    // bn-1td: what a reviewer needs without the producer's help is in the
    // check result itself, not only in the manifest.
    let bundle = complete();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let manifest = manifest_of(&bundle.root);
    let finding = &report.findings[0];
    assert_eq!(finding.claim, manifest.findings[0].claim);
    assert!(finding.claim.property.is_some() && finding.claim.template.is_some());
    assert!(!finding.claim.not_tested.is_empty());
    let record = only_record(&report);
    let custody = record.custody.as_ref().expect("custody label");
    assert_eq!(custody.custody, manifest.findings[0].custody[0].custody);
    assert_eq!(
        custody.qualifies_for_audience,
        manifest.findings[0].custody[0].qualifies_for_audience
    );
    let effects = record.effects.as_ref().expect("effects label");
    assert_eq!(
        effects.cleanup,
        manifest.findings[0].challenges.effects[0].cleanup
    );
    assert!(!record.evidence.is_empty());
    for link in &record.evidence {
        assert_eq!(link.availability, Availability::Shipped);
        assert!(
            manifest
                .files
                .iter()
                .any(|file| file.digest == link.digest && file.form == Form::Original),
            "{link:?} is not a shipped original"
        );
    }
}

#[test]
fn an_omitted_channel_is_listed_with_its_cause_beside_each_cited_original() {
    let bundle = export_genuine(&[Channel::Flow], Freshness::Current, |_| {});
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let record = only_record(&report);
    let flows: Vec<_> = record
        .evidence
        .iter()
        .filter(|link| link.channel == Channel::Flow)
        .collect();
    assert!(!flows.is_empty());
    for link in flows {
        assert_eq!(
            link.availability,
            Availability::Omitted {
                cause: OmissionReason::Excluded
            }
        );
    }
    // Custody and effects are still stated: they do not depend on the flows.
    assert!(record.custody.is_some() && record.effects.is_some());
}

#[test]
fn the_complete_bundle_without_its_oracle_version_is_uncheckable_not_failed() {
    // F-45: the same complete bundle on a recipient whose verifier cannot
    // evaluate the recorded oracle version.
    let bundle = complete();
    let report = check(&bundle.root, &LocalOracles::none()).unwrap();
    assert_eq!(failures(&report), []);
    assert_unsigned(&report);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::NotRun);
    assert_eq!(
        uncheckable(record),
        EVALUATED_OBLIGATIONS
            .iter()
            .map(|obligation| (*obligation, vec![Uncheckable::OracleUnavailable]))
            .collect()
    );
}

#[test]
fn a_declared_omission_leaves_its_obligations_uncheckable_without_failing_integrity() {
    let bundle = export_genuine(&[Channel::Flow], Freshness::Current, |_| {});
    let manifest = manifest_of(&bundle.root);
    assert!(
        manifest
            .omissions
            .iter()
            .any(|omission| omission.channel == Channel::Flow)
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::NotRun);
    // The identity probes cite the same flow originals, so the exporter
    // declares them omitted under both channels.
    let omitted = vec![
        Uncheckable::Omitted {
            channel: Channel::Flow,
            cause: OmissionReason::Excluded,
        },
        Uncheckable::Omitted {
            channel: Channel::IdentityProbe,
            cause: OmissionReason::Excluded,
        },
    ];
    // Exactly the obligations the oracle decides: it cannot run without the
    // flows. Claim, target, policy, setup, freshness and disclosure stay
    // checkable.
    assert_eq!(
        uncheckable(record),
        EVALUATED_OBLIGATIONS
            .iter()
            .map(|obligation| (*obligation, omitted.clone()))
            .collect()
    );
}

#[test]
fn an_omitted_record_leaves_every_obligation_uncheckable() {
    let bundle = export_genuine(&[Channel::VerificationRecord], Freshness::Current, |_| {});
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.oracle, None);
    let reasons = uncheckable(record);
    assert_eq!(reasons.len(), 11);
    assert!(reasons.values().all(|reasons| reasons
        == &[Uncheckable::Omitted {
            channel: Channel::VerificationRecord,
            cause: OmissionReason::Excluded,
        }]));
}

#[test]
fn a_missing_promised_file_fails_integrity() {
    let bundle = complete();
    let flow = file_in(&bundle.root, Channel::Flow);
    fs::remove_file(bundle.root.join(&flow.path)).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(report.integrity.status, IntegrityStatus::Failed);
    assert_eq!(failures(&report), [(FailureKind::MissingFile, flow.path)]);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::NotRun);
    let damaged = vec![Uncheckable::IntegrityFailure {
        channel: Channel::Flow,
    }];
    assert_eq!(
        uncheckable(record),
        EVALUATED_OBLIGATIONS
            .iter()
            .map(|obligation| (*obligation, damaged.clone()))
            .collect()
    );
}

#[test]
fn an_altered_file_fails_integrity() {
    let bundle = complete();
    let flow = file_in(&bundle.root, Channel::Flow);
    let path = bundle.root.join(&flow.path);
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::remove_file(&path).unwrap();
    fs::write(&path, &bytes).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        failures(&report),
        [(FailureKind::DigestMismatch, flow.path)]
    );
    assert_eq!(only_record(&report).reevaluation, Reevaluation::NotRun);
    assert_unsigned(&report);
}

#[test]
fn an_unsigned_copy_with_a_replaced_file_and_edited_digest_has_unestablished_provenance() {
    // A copy whose record is replaced (a field no section derives from) and
    // whose manifest entry is edited to the new digest is self-consistent:
    // integrity passes and re-evaluation agrees. Nothing in an unsigned
    // bundle can tell it from the original, so provenance stays unestablished.
    let bundle = complete();
    let original = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let mut manifest = manifest_of(&bundle.root);
    let entry = manifest
        .files
        .iter_mut()
        .find(|file| file.channels.contains(&Channel::VerificationRecord))
        .unwrap();
    let old_path = bundle.root.join(&entry.path);
    let mut record: Value = serde_json::from_slice(&fs::read(&old_path).unwrap()).unwrap();
    record["lead_revision"] = json!(record["lead_revision"].as_u64().unwrap() + 1);
    let replaced = wire::to_vec(&record).unwrap();
    let digest = Sha256Digest::of(&replaced);
    fs::remove_file(&old_path).unwrap();
    entry.path = format!("{FILES_DIR}/{}", digest.as_str());
    entry.digest = digest.clone();
    entry.artifact.digest = digest;
    entry.size_bytes = replaced.len() as u64;
    fs::write(bundle.root.join(&entry.path), &replaced).unwrap();
    write_manifest(&bundle.root, &manifest);

    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    assert_eq!(only_record(&report).reevaluation, Reevaluation::Agreed);
    assert_unsigned(&report);
    assert_ne!(report.manifest_digest, original.manifest_digest);
}

#[test]
fn a_disagreement_on_reevaluation_fails_integrity() {
    // The producer shipped a record whose stored result the originals do not
    // support. Digests all match; only re-evaluation can see it.
    let bundle = export_genuine(&[], Freshness::Current, |record| {
        assert_eq!(record["result"], "true");
        record["result"] = json!("false");
        record["exposure"] = Value::Null;
    });
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let record_id = bundle.genuine.verification.record_id.as_str().to_owned();
    assert_eq!(
        failures(&report),
        [(FailureKind::ReevaluationDisagrees, record_id)]
    );
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::Disagreed);
    assert_eq!(
        uncheckable(record),
        EVALUATED_OBLIGATIONS
            .iter()
            .map(|obligation| (*obligation, vec![Uncheckable::ReevaluationDisagrees]))
            .collect()
    );

    // Without the oracle the same bundle cannot be re-evaluated, so the
    // disagreement is unseen; the assertion above is not vacuous.
    let blind = check(&bundle.root, &LocalOracles::none()).unwrap();
    assert_eq!(failures(&blind), []);
}

#[test]
fn a_linked_run_with_a_part_missing_fails_integrity() {
    // The producer shipped the second and last part of a run without its
    // first. Every digest matches and the part re-evaluates on its own; only
    // the run is broken, and it is never read as a shorter run.
    let bundle = export_genuine(&[], Freshness::Current, |record| {
        record["part"] = json!({"index": 2, "of": 2, "first_round": 1, "last_round": 1});
    });
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let record_id = bundle.genuine.verification.record_id.as_str().to_owned();
    assert_eq!(
        failures(&report),
        [(FailureKind::LinkedRunBroken, record_id)]
    );

    // The same record as a run of one record is whole.
    let whole = export_genuine(&[], Freshness::Current, |_| {});
    assert_eq!(
        failures(&check(&whole.root, &LocalOracles::installed()).unwrap()),
        []
    );
}

#[test]
fn a_section_that_contradicts_its_record_fails_integrity() {
    let bundle = complete();
    let mut manifest = manifest_of(&bundle.root);
    manifest.findings[0].oracle[0].result = wire::OracleResult::False;
    write_manifest(&bundle.root, &manifest);
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        failures(&report),
        [(
            FailureKind::SectionMismatch,
            bundle.genuine.verification.record_id.as_str().to_owned()
        )]
    );
}

#[test]
fn the_operator_registry_digest_is_a_checked_section_field() {
    let bundle = complete();
    let pinned = bundle
        .genuine
        .verification
        .operator_registry_digest
        .clone()
        .expect("the genuine record pins an operator registry");
    let manifest = manifest_of(&bundle.root);
    assert_eq!(
        manifest.findings[0].versions[0].operator_registry_digest,
        Some(pinned.clone())
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    assert_eq!(
        only_record(&report).operator_registry_digest,
        Some(pinned.clone())
    );

    // Dropping or swapping the digest in the manifest contradicts the record.
    for forged in [None, Some(Sha256Digest::of(b"another registry"))] {
        let mut manifest = manifest_of(&bundle.root);
        manifest.findings[0].versions[0].operator_registry_digest = forged;
        write_manifest(&bundle.root, &manifest);
        let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
        assert_eq!(
            failures(&report),
            [(
                FailureKind::SectionMismatch,
                bundle.genuine.verification.record_id.as_str().to_owned()
            )]
        );
    }
}

#[test]
fn a_built_in_record_has_no_operator_registry_digest_in_its_bundle() {
    let bundle = export_genuine(&[], Freshness::Current, |record| {
        assert!(
            record
                .as_object_mut()
                .unwrap()
                .remove("operator_registry_digest")
                .is_some()
        );
    });
    let manifest = manifest_of(&bundle.root);
    assert_eq!(
        manifest.findings[0].versions[0].operator_registry_digest,
        None
    );
    let text = std::fs::read_to_string(bundle.root.join("manifest.json")).unwrap();
    assert!(!text.contains("operator_registry_digest"));
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    assert_eq!(only_record(&report).operator_registry_digest, None);
}

#[test]
fn the_historical_status_is_shown_at_its_named_snapshot() {
    let bundle = export_genuine(&[], Freshness::Historical, |_| {});
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(report.snapshot.freshness, manifest::Freshness::Historical);
    assert_eq!(report.snapshot.coordination_revision, 11);
    assert_eq!(report.snapshot.chain, snapshot_name().chain);
    assert_eq!(report.snapshot.registry_version, registry_version());
    let finding = &report.findings[0];
    assert_eq!(finding.lead_id, bundle.genuine.verification.lead_id);
    assert_eq!(
        finding.stated_at_snapshot.status,
        manifest::Status::Verified
    );
    assert_eq!(
        finding.stated_at_snapshot.status_record,
        Some(bundle.genuine.verification.record_id.clone())
    );
    // Beside it, what this recipient could check.
    assert_eq!(finding.records[0].reevaluation, Reevaluation::Agreed);
}

// -- Hostile input ---------------------------------------------------------------

#[test]
fn unsafe_manifest_paths_are_refused_before_any_file_is_read() {
    let bundle = complete();
    let manifest = manifest_of(&bundle.root);
    let hex = manifest.files[0].digest.as_str().to_owned();
    for path in [
        format!("/etc/{hex}"),
        format!("/{FILES_DIR}/{hex}"),
        format!("files/sha256/../sha256/{hex}"),
        format!("../bundle/files/sha256/{hex}"),
        format!("files/sha256/./{hex}"),
        format!("files//sha256/{hex}"),
        format!("files/sha256/{}", hex.to_uppercase()),
        format!("files/sha256/{hex}/"),
        "files/sha256/..".to_owned(),
        "manifest.json".to_owned(),
    ] {
        let mut hostile = manifest.clone();
        hostile.files[0].path = path.clone();
        let bytes = canonical::encode(&serde_json::to_value(&hostile).unwrap(), None).unwrap();
        assert_eq!(
            read_manifest(&bytes),
            Err(ManifestError::UnsafePath),
            "{path}"
        );
        write_manifest(&bundle.root, &hostile);
        assert_eq!(
            check(&bundle.root, &LocalOracles::installed()),
            Err(CheckError::Manifest(ManifestError::UnsafePath)),
            "{path}"
        );
    }
}

#[test]
fn a_symlink_anywhere_on_a_promised_path_fails_closed() {
    // The link targets hold the right bytes, so following one would pass:
    // an UnsafeFile failure shows the check did not follow it.
    let bundle = complete();
    let outside = bundle._directory.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let flow = file_in(&bundle.root, Channel::Flow);
    let target = outside.join("flow");
    fs::copy(bundle.root.join(&flow.path), &target).unwrap();
    fs::remove_file(bundle.root.join(&flow.path)).unwrap();
    symlink(&target, bundle.root.join(&flow.path)).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), [(FailureKind::UnsafeFile, flow.path)]);

    // The content directory itself replaced by a link to a full copy.
    let bundle = complete();
    let copy = bundle._directory.path().join("copy");
    fs::rename(bundle.root.join("files"), &copy).unwrap();
    symlink(&copy, bundle.root.join("files")).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    let manifest = manifest_of(&bundle.root);
    assert!(!manifest.files.is_empty());
    assert!(
        report
            .integrity
            .failures
            .iter()
            .all(|failure| failure.kind == FailureKind::UnsafeFile
                || failure.kind == FailureKind::RecordMissing)
    );
    for file in &manifest.files {
        assert!(
            failures(&report).contains(&(FailureKind::UnsafeFile, file.path.clone())),
            "{}",
            file.path
        );
    }

    // A manifest that is a link to a valid manifest is not read.
    let bundle = complete();
    let manifest = bundle._directory.path().join("manifest.json");
    fs::rename(bundle.root.join(MANIFEST_PATH), &manifest).unwrap();
    symlink(&manifest, bundle.root.join(MANIFEST_PATH)).unwrap();
    assert_eq!(
        check(&bundle.root, &LocalOracles::installed()),
        Err(CheckError::ManifestUnreadable)
    );
}

#[test]
fn a_fifo_or_directory_at_a_promised_path_is_never_opened() {
    let bundle = complete();
    let flow = file_in(&bundle.root, Channel::Flow);
    let path = bundle.root.join(&flow.path);
    fs::remove_file(&path).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    // Opening a FIFO for reading would block until a writer appears.
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        failures(&report),
        [(FailureKind::UnsafeFile, flow.path.clone())]
    );
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), [(FailureKind::UnsafeFile, flow.path)]);
}

#[test]
fn an_oversized_or_malformed_manifest_is_a_usage_error() {
    let bundle = complete();
    let path = bundle.root.join(MANIFEST_PATH);
    let valid = fs::read(&path).unwrap();
    let mut pretty =
        serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&valid).unwrap()).unwrap();
    pretty.push(b'\n');
    let mut unknown: Value = serde_json::from_slice(&valid).unwrap();
    unknown["signature"] = json!("from the bundle");
    let mut oversized = valid.clone();
    oversized.resize(usize::try_from(MAX_MANIFEST_BYTES).unwrap() + 1, b' ');
    for (bytes, expected) in [
        (
            b"{".to_vec(),
            ManifestError::Malformed(JsonError::Malformed),
        ),
        (Vec::new(), ManifestError::Malformed(JsonError::Malformed)),
        (
            vec![0xff, 0xfe],
            ManifestError::Malformed(JsonError::Malformed),
        ),
        (
            b"[]".to_vec(),
            ManifestError::Malformed(JsonError::InvalidShape),
        ),
        (pretty, ManifestError::Malformed(JsonError::NonCanonical)),
        (
            wire::to_vec(&unknown).unwrap(),
            ManifestError::Malformed(JsonError::InvalidShape),
        ),
        (oversized, ManifestError::TooLarge),
    ] {
        assert_eq!(read_manifest(&bytes).unwrap_err(), expected);
        fs::remove_file(&path).unwrap();
        fs::write(&path, &bytes).unwrap();
        let error = check(&bundle.root, &LocalOracles::installed()).unwrap_err();
        assert_eq!(error, CheckError::Manifest(expected));
        assert_eq!(error.code(), ErrorCode::UsageError);
    }
    fs::remove_file(&path).unwrap();
    assert_eq!(
        check(&bundle.root, &LocalOracles::installed()),
        Err(CheckError::ManifestUnreadable)
    );
    assert_eq!(
        check(&bundle.root.join("absent"), &LocalOracles::installed()),
        Err(CheckError::Root)
    );
}

#[test]
fn the_check_has_no_network_or_process_sink() {
    // The lexical guard the record module uses, over this module; the
    // seccomp process witness is in crates/scourge/tests/bundle_process.rs.
    fn sinks(source: &str) -> usize {
        [
            "TcpStream",
            "UdpSocket",
            "UnixStream",
            "Command::new",
            "process::",
            "teapot",
        ]
        .iter()
        .map(|needle| source.matches(needle).count())
        .sum()
    }
    assert_eq!(sinks(include_str!("check.rs")), 0);
    assert_eq!(sinks("std::process::Command::new(bundled)"), 2);
}

#[test]
fn the_checked_in_v1_bundle_still_checks() {
    // bn-3d3o: the v1 fixture is frozen as the bn-1td exporter wrote it.
    let fixture = Path::new(FIXTURE);
    let bytes = fs::read(fixture.join(crate::bundle::MANIFEST_PATH)).unwrap();
    assert_eq!(
        bytes,
        fs::read(COMPLETE_SEED).unwrap(),
        "the complete fuzz seed is the v1 fixture manifest"
    );
    assert_eq!(
        read_manifest(&bytes).unwrap().schema,
        manifest::Schema::BundleManifestV1
    );
    let report = check(fixture, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::Agreed);
    assert!(!record.over_redacted_originals);
    assert_eq!(uncheckable(record), BTreeMap::new());
    assert_eq!(report.views, Vec::<String>::new());
    assert_eq!(report.findings[0].stated_at_snapshot.caveat, None);
}

#[test]
fn the_checked_in_v2_bundle_is_current() {
    let bundle = redacted_in_place();
    let fixture = Path::new(FIXTURE_V2);
    if std::env::var_os("SCOURGE_WRITE_BUNDLE_FIXTURE").is_some() {
        let _ = fs::remove_dir_all(fixture);
        fs::create_dir_all(fixture.join(FILES_DIR)).unwrap();
        fs::create_dir_all(fixture.join(VIEWS_DIR)).unwrap();
        for (path, bytes) in tree(&bundle.root) {
            fs::write(fixture.join(path), bytes).unwrap();
        }
        fs::write(
            REDACTED_V2_SEED,
            v2_seed(&fs::read(fixture.join(crate::bundle::MANIFEST_PATH)).unwrap()),
        )
        .unwrap();
    }
    assert_eq!(
        tree(fixture),
        tree(&bundle.root),
        "regenerate with SCOURGE_WRITE_BUNDLE_FIXTURE=1"
    );
    let seed = fs::read(REDACTED_V2_SEED).unwrap();
    assert_eq!(
        v2_seed(&fs::read(fixture.join(crate::bundle::MANIFEST_PATH)).unwrap()),
        seed,
        "the redacted-v2 fuzz seed is cut from the fixture manifest; regenerate with SCOURGE_WRITE_BUNDLE_FIXTURE=1"
    );
    assert_eq!(
        read_manifest(&seed).unwrap().schema,
        manifest::Schema::BundleManifestV2
    );
    let report = check(fixture, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::Agreed);
    assert!(record.over_redacted_originals);
    assert_eq!(uncheckable(record), BTreeMap::new());
}

/// The v2 fixture manifest cut under the fuzz input cap: no findings and
/// two files, one of them redacted in place. Still an accepted v2 manifest.
fn v2_seed(manifest: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(manifest).unwrap();
    value["findings"] = json!([]);
    let files = value["files"].as_array_mut().unwrap();
    let in_place = files
        .iter()
        .position(|file| file["form"] == "redacted_in_place")
        .unwrap();
    let kept = vec![files[0].clone(), files[in_place].clone()];
    *files = kept;
    canonical::encode(&value, None).unwrap()
}

/// The files of `root`'s manifest redacted in place.
fn in_place_files(root: &Path) -> Vec<manifest::FileEntry> {
    manifest_of(root)
        .files
        .into_iter()
        .filter(|file| file.form == Form::RedactedInPlace)
        .collect()
}

#[test]
fn credentials_redacted_in_place_leave_every_flow_obligation_rechecked() {
    // bn-3d3o: before, a flow holding a bound credential was declared omitted
    // whole, and capability, observation, causality, oracle and reproduction
    // read uncheckable. Redacted in place, they are re-evaluated and agree.
    let bundle = redacted_in_place();
    let manifest = manifest_of(&bundle.root);
    assert_eq!(manifest.schema, manifest::Schema::BundleManifestV2);
    assert_eq!(manifest.omissions, []);
    assert_eq!(
        manifest.redaction.substitutions,
        Some(vec![
            manifest::Substitution {
                tag: "c1".into(),
                placeholder: "[REDACTED:c1]".into(),
            },
            manifest::Substitution {
                tag: "c2".into(),
                placeholder: "[REDACTED:c2]".into(),
            },
        ])
    );
    let flows = in_place_files(&bundle.root);
    let mut cited_flows: Vec<Artifact> = Vec::new();
    for round in &bundle.genuine.verification.rounds {
        for original in round.flows.iter().filter_map(|flow| flow.original.clone()) {
            if !cited_flows.contains(&original) {
                cited_flows.push(original);
            }
        }
    }
    assert_eq!(flows.len(), cited_flows.len());
    for file in &flows {
        let derivation = file.derived_from.as_ref().unwrap();
        // The derivative chains to exactly the original the record cites.
        assert!(cited_flows.contains(&derivation.original));
        assert_ne!(file.digest, derivation.original.digest);
        assert_eq!(derivation.version, REDACTION_VERSION);
        let bytes = fs::read(bundle.root.join(&file.path)).unwrap();
        for (tag, value) in ["c1", "c2"].iter().zip(FLOW_SECRETS) {
            assert!(!bytes.windows(value.len()).any(|w| w == value.as_bytes()));
            let count = occurrences(&bytes, placeholder(tag).as_bytes()) as u64;
            assert!(count > 0);
            assert!(
                derivation
                    .substitutions
                    .as_ref()
                    .unwrap()
                    .contains(&manifest::Replaced {
                        tag: (*tag).into(),
                        count,
                    })
            );
        }
    }
    // No declared value anywhere in the bundle (INV-23).
    let redactor = Redactor::new(
        FLOW_SECRETS
            .map(|value| Secret::new(value).unwrap())
            .to_vec(),
    );
    for (path, bytes) in tree(&bundle.root) {
        assert!(!redactor.found_in(path.as_bytes()));
        assert!(!redactor.found_in(&bytes), "a declared value in {path}");
    }

    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::Agreed);
    assert!(record.over_redacted_originals);
    assert_eq!(uncheckable(record), BTreeMap::new());
    for link in &record.evidence {
        let expected = if matches!(link.channel, Channel::Flow | Channel::IdentityProbe) {
            Availability::RedactedInPlace
        } else {
            Availability::Shipped
        };
        assert_eq!(link.availability, expected, "{:?}", link.channel);
    }
    // Without the oracle, the five it decides say so and nothing else does.
    let without = check(&bundle.root, &LocalOracles::none()).unwrap();
    assert_eq!(
        uncheckable(only_record(&without)),
        EVALUATED_OBLIGATIONS
            .iter()
            .map(|obligation| (*obligation, vec![Uncheckable::OracleUnavailable]))
            .collect()
    );
}

/// Replace one in-place file's bytes and, when `follow`, edit its manifest
/// entry to match, as a forger with write access to the bundle would.
fn replace_in_place(root: &Path, change: impl FnOnce(&mut Vec<u8>), follow: bool) -> String {
    replace_cited(root, &[Channel::Flow], change, follow)
}

fn replace_cited(
    root: &Path,
    channels: &[Channel],
    change: impl FnOnce(&mut Vec<u8>),
    follow: bool,
) -> String {
    let mut manifest = manifest_of(root);
    let entry = manifest
        .files
        .iter_mut()
        .find(|file| file.form == Form::RedactedInPlace && file.channels == channels)
        .unwrap();
    let old = root.join(&entry.path);
    let mut bytes = fs::read(&old).unwrap();
    change(&mut bytes);
    fs::remove_file(&old).unwrap();
    if !follow {
        fs::write(&old, &bytes).unwrap();
        return entry.path.clone();
    }
    let digest = Sha256Digest::of(&bytes);
    entry.path = format!("{FILES_DIR}/{}", digest.as_str());
    entry.digest = digest.clone();
    entry.artifact.digest = digest;
    entry.size_bytes = bytes.len() as u64;
    fs::write(root.join(&entry.path), &bytes).unwrap();
    let path = entry.path.clone();
    write_manifest(root, &manifest);
    path
}

fn replace_text(bytes: &mut Vec<u8>, from: &str, to: &str) {
    let text = String::from_utf8(std::mem::take(bytes)).unwrap();
    assert!(text.contains(from), "{from:?} not in the file");
    *bytes = text.replacen(from, to, 1).into_bytes();
}

#[test]
fn a_tampered_redacted_original_fails_integrity_with_a_named_reason() {
    // Altered bytes under the promised digest.
    let bundle = redacted_in_place();
    let path = replace_in_place(&bundle.root, |bytes| bytes[0] ^= 1, false);
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), [(FailureKind::DigestMismatch, path)]);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::NotRun);
    assert!(
        uncheckable(record)[&Obligation::Oracle].contains(&Uncheckable::IntegrityFailure {
            channel: Channel::Flow
        })
    );

    // A placeholder removed, with the manifest digest edited to match: the
    // file no longer holds what its derivation declares.
    let bundle = redacted_in_place();
    let path = replace_in_place(
        &bundle.root,
        |bytes| replace_text(bytes, "[REDACTED:c1]", "teapot/0.2.0"),
        true,
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), [(FailureKind::RedactionMismatch, path)]);
    assert_eq!(only_record(&report).reevaluation, Reevaluation::NotRun);

    // A placeholder that names no declared credential.
    let bundle = redacted_in_place();
    let path = replace_in_place(
        &bundle.root,
        |bytes| replace_text(bytes, "Server: ", "Server: [REDACTED:c9] "),
        true,
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), [(FailureKind::RedactionMismatch, path)]);

    // The observed identity changed and every digest edited to match: the
    // placeholders still agree, re-evaluation over the file does not.
    let bundle = redacted_in_place();
    replace_cited(
        &bundle.root,
        &[Channel::Flow, Channel::IdentityProbe],
        |bytes| {
            let mut value: Value = serde_json::from_slice(bytes).unwrap();
            // `{"id":"mallory"}`: another subject than the record pins.
            value["flow"]["response_body_base64"] = json!("eyJpZCI6Im1hbGxvcnkifQ==");
            *bytes = wire::to_vec(&value).unwrap();
        },
        true,
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    // The identity no longer carries the subject digest the record pins.
    assert_eq!(
        failures(&report),
        [(
            FailureKind::ReevaluationFailed,
            bundle.genuine.verification.record_id.as_str().to_owned()
        )]
    );
    assert_ne!(only_record(&report).reevaluation, Reevaluation::Agreed);
}

#[test]
fn a_derivation_must_name_exactly_the_original_the_record_cites() {
    // The chain's first link: derived_from.original is the record's citation,
    // ID and digest. An edited original digest is a named failure.
    let bundle = redacted_in_place();
    let mut manifest = manifest_of(&bundle.root);
    let entry = manifest
        .files
        .iter_mut()
        .find(|file| file.form == Form::RedactedInPlace)
        .unwrap();
    let original = &mut entry.derived_from.as_mut().unwrap().original;
    original.digest = Sha256Digest::of(b"another original");
    let id = original.artifact_id.as_str().to_owned();
    write_manifest(&bundle.root, &manifest);
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert!(
        failures(&report).contains(&(FailureKind::RedactionMismatch, id)),
        "{:?}",
        failures(&report)
    );
    assert_ne!(only_record(&report).reevaluation, Reevaluation::Agreed);

    // A redaction in place cited by a channel the oracle does not read a
    // response from is refused.
    let bundle = redacted_in_place();
    let mut manifest = manifest_of(&bundle.root);
    let entry = manifest
        .files
        .iter_mut()
        .find(|file| file.form == Form::RedactedInPlace)
        .unwrap();
    entry.channels.push(Channel::Accounting);
    let path = entry.path.clone();
    write_manifest(&bundle.root, &manifest);
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert!(failures(&report).contains(&(FailureKind::RedactionOutOfChannel, path)));
}

#[test]
fn a_redaction_the_producer_cannot_reevaluate_over_is_declared_omitted() {
    // A declared value that the oracle depends on: replacing it leaves no
    // decodable flow. The producer's own re-evaluation refuses, so the
    // originals fall back to the declared omission (cause redacted).
    let bundle = redacted_with(&[r#""status":200"#]);
    let manifest = manifest_of(&bundle.root);
    assert!(in_place_files(&bundle.root).is_empty());
    assert!(
        manifest
            .files
            .iter()
            .any(|file| file.form == Form::Redacted)
    );
    assert!(
        manifest
            .omissions
            .iter()
            .any(|omission| omission.channel == Channel::Flow
                && omission.reason == OmissionReason::Redacted)
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(failures(&report), []);
    let record = only_record(&report);
    assert_eq!(record.reevaluation, Reevaluation::NotRun);
    assert!(
        uncheckable(record)[&Obligation::Observation].contains(&Uncheckable::Omitted {
            channel: Channel::Flow,
            cause: OmissionReason::Redacted,
        })
    );
}

/// The decoded request and response bodies of a retained flow.
fn flow_bodies(bytes: &[u8]) -> Vec<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    ["request_body_base64", "response_body_base64"]
        .iter()
        .filter_map(|field| value["flow"][field].as_str())
        .filter_map(|encoded| STANDARD.decode(encoded).ok())
        .collect()
}

#[test]
fn a_credential_a_flow_body_echoes_in_base64_is_declared_omitted_not_in_place() {
    // bn-1tbf: a placeholder inside a body's base64 breaks the encoding, so
    // a flow whose body echoes a declared credential never ships in place.
    // The credential is cut from a genuine response body at each alignment,
    // so it occurs in the retained flow only as base64.
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let genuine = genuine_record();
    let mut flows: Vec<Artifact> = Vec::new();
    for round in &genuine.verification.rounds {
        for original in round.flows.iter().filter_map(|flow| flow.original.clone()) {
            if !flows.contains(&original) {
                flows.push(original);
            }
        }
    }
    let bytes_of = |artifact: &Artifact| {
        genuine
            .artifacts
            .iter()
            .find(|(candidate, _, _)| candidate == artifact)
            .map(|(_, bytes, _)| bytes.clone())
            .unwrap()
    };
    let anywhere = |needle: &[u8]| {
        genuine
            .artifacts
            .iter()
            .any(|(_, bytes, _)| bytes.windows(needle.len()).any(|w| w == needle))
    };
    for offset in 0..3 {
        // The first 10-byte window of a response body at this alignment that
        // occurs as plain bytes in no artifact.
        let (echo, inner) = flows
            .iter()
            .find_map(|flow| {
                let value: Value = serde_json::from_slice(&bytes_of(flow)).ok()?;
                let body = STANDARD
                    .decode(value["flow"]["response_body_base64"].as_str()?)
                    .ok()?;
                let encoded = value["flow"]["response_body_base64"].as_str()?.to_owned();
                (offset..body.len().saturating_sub(10))
                    .step_by(3)
                    .map(|start| (start, &body[start..start + 10]))
                    .find(|(_, window)| std::str::from_utf8(window).is_ok() && !anywhere(window))
                    .map(|(start, window)| {
                        let inner =
                            encoded[(8 * start).div_ceil(6)..8 * (start + 10) / 6].to_owned();
                        (String::from_utf8(window.to_vec()).unwrap(), inner)
                    })
            })
            .expect("a genuine response body long enough to echo a credential");
        let echoing: Vec<&Artifact> = flows
            .iter()
            .filter(|flow| {
                flow_bodies(&bytes_of(flow))
                    .iter()
                    .any(|body| body.windows(echo.len()).any(|w| w == echo.as_bytes()))
            })
            .collect();
        assert!(!echoing.is_empty());

        let secrets = [FLOW_SECRETS[0], FLOW_SECRETS[1], echo.as_str()];
        let bundle = redacted_with(&secrets);
        let manifest = manifest_of(&bundle.root);
        for (path, bytes) in tree(&bundle.root) {
            assert!(
                !String::from_utf8_lossy(&bytes).contains(&inner),
                "offset {offset}: the echoed credential ships in {path}"
            );
        }
        let redactor = Redactor::new(
            secrets
                .iter()
                .map(|value| Secret::new(*value).unwrap())
                .collect(),
        );
        for (path, bytes) in tree(&bundle.root) {
            assert!(!redactor.found_in(&bytes), "offset {offset}: {path}");
        }
        for flow in &flows {
            let file = manifest
                .files
                .iter()
                .find(|file| {
                    file.derived_from
                        .as_ref()
                        .is_some_and(|derivation| derivation.original == *flow)
                })
                .unwrap();
            let found = redactor.spellings_in(&bytes_of(flow));
            if echoing.contains(&flow) {
                assert!(found.contains(&Spelling {
                    tag: "c3".into(),
                    spelling: format!("{BASE64_STANDARD}(offset={offset})"),
                    encoded: true,
                }));
                assert_eq!(file.form, Form::Redacted, "offset {offset}");
                assert!(manifest.omissions.iter().any(|omission| {
                    omission.channel == Channel::Flow
                        && omission.reason == OmissionReason::Redacted
                        && omission.artifacts.contains(flow)
                }));
            } else {
                // A flow that holds only the plain cookies still stands for
                // its original, as before.
                assert!(found.iter().all(|spelling| !spelling.encoded));
                assert_ne!(file.form, Form::Original);
            }
        }
        // The fallback is a declared omission, never an integrity failure.
        let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
        assert_eq!(failures(&report), []);
        let record = only_record(&report);
        assert_eq!(record.reevaluation, Reevaluation::NotRun);
        assert!(
            uncheckable(record)[&Obligation::Observation].contains(&Uncheckable::Omitted {
                channel: Channel::Flow,
                cause: OmissionReason::Redacted,
            })
        );
    }
}

#[test]
fn report_views_are_listed_and_vouched_for() {
    let bundle = redacted_in_place();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(report.views, vec![format!("{VIEWS_DIR}/{}", VIEW.0)]);
    let path = bundle.root.join(VIEWS_DIR).join(VIEW.0);
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"# A different report\n").unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        failures(&report),
        [(FailureKind::SizeMismatch, format!("{VIEWS_DIR}/{}", VIEW.0))]
    );
    assert!(report.views.is_empty());
    fs::remove_file(&path).unwrap();
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        failures(&report),
        [(FailureKind::MissingFile, format!("{VIEWS_DIR}/{}", VIEW.0))]
    );
}

#[test]
fn the_manifest_carries_the_caveat_the_report_shows() {
    let bundle = redacted_in_place();
    let manifest = manifest_of(&bundle.root);
    let genuine = &bundle.genuine;
    let read = read_at(genuine, genuine.record.clone(), Freshness::Current);
    let expected = crate::report::caveat(
        &read.computed,
        crate::domain::LeadOrigin::Local,
        Some(genuine.verification.custody),
        None,
        Freshness::Current,
    );
    assert_eq!(
        manifest.findings[0].status.caveat,
        Some(manifest::Caveat {
            code: expected.code,
            text: expected.text,
        })
    );
    let report = check(&bundle.root, &LocalOracles::installed()).unwrap();
    assert_eq!(
        report.findings[0].stated_at_snapshot.caveat,
        manifest.findings[0].status.caveat
    );
}

#[test]
fn each_schema_version_reads_only_its_own_fields() {
    let v1: Value =
        serde_json::from_slice(&fs::read(Path::new(FIXTURE).join(MANIFEST_PATH)).unwrap()).unwrap();
    let v2: Value =
        serde_json::from_slice(&fs::read(Path::new(FIXTURE_V2).join(MANIFEST_PATH)).unwrap())
            .unwrap();
    let encode = |value: &Value| canonical::encode(value, None).unwrap();
    assert!(read_manifest(&encode(&v1)).is_ok());
    assert!(read_manifest(&encode(&v2)).is_ok());
    let mut edits: Vec<(Value, ManifestError)> = Vec::new();
    // A v1 manifest with a v2 field.
    let mut views = v1.clone();
    views["views"] = json!([]);
    edits.push((views, ManifestError::Version));
    let mut caveat = v1.clone();
    caveat["findings"][0]["status"]["caveat"] = json!({"code": "as_observed", "text": "x"});
    edits.push((caveat, ManifestError::Version));
    // A v2 manifest without one.
    let mut no_caveat = v2.clone();
    no_caveat["findings"][0]["status"]
        .as_object_mut()
        .unwrap()
        .remove("caveat");
    edits.push((no_caveat, ManifestError::Version));
    let mut no_views = v2.clone();
    no_views.as_object_mut().unwrap().remove("views");
    edits.push((no_views, ManifestError::Version));
    // A v1 manifest renamed v2 lacks every v2 field.
    let mut renamed = v1.clone();
    renamed["schema"] = json!(manifest::SCHEMA);
    edits.push((renamed, ManifestError::Version));
    // A placeholder that is not its tag's.
    let mut placeholder = v2.clone();
    placeholder["redaction"]["substitutions"][0]["placeholder"] = json!("[REDACTED]");
    edits.push((placeholder, ManifestError::Version));
    // An in-place file without its counts.
    let mut uncounted = v2.clone();
    let file = uncounted["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|file| file["form"] == "redacted_in_place")
        .unwrap();
    file["derived_from"]
        .as_object_mut()
        .unwrap()
        .remove("substitutions");
    edits.push((uncounted, ManifestError::Derivation));
    // A view path outside report/.
    let mut escape = v2.clone();
    escape["views"][0]["path"] = json!("report/../manifest.json");
    edits.push((escape, ManifestError::UnsafeView));
    for (value, expected) in edits {
        assert_eq!(
            read_manifest(&encode(&value)).unwrap_err(),
            expected,
            "{value}"
        );
    }
}

/// Every regular file under `root`, by relative path.
fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                found.insert(relative, fs::read(&path).unwrap());
            }
        }
    }
    found
}
