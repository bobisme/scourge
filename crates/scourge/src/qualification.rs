//! The isolated-tier qualification record (M2.4.5a, bn-3pfw, INV-38).
//!
//! The worker boundary that `scourge status --details setup` prints is only
//! evidence of isolated custody once someone has run it and probed it. The
//! qualification runner (`just qualify-isolated-custody`) does that on a host
//! and writes this record: results and digests, never output, paths or trees.
//! `scourge` reads the record for the custody badge and for `status --details
//! setup`. The record is operator-owned state. It is a witness that a probe ran
//! against this scourge executable and this boundary shape on this host; it
//! does not make the boundary stronger than its configuration.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

/// The record's schema name.
pub const SCHEMA: &str = "scourge.isolated-qualification.v2";
/// The directory, under the state root, that holds the host's record.
pub const DIRECTORY: &str = "scourge-qualification";
/// The record's file name.
pub const FILE: &str = "isolated-custody.json";
/// How long a record stays valid. A host changes: images, podman, kernels.
pub const VALIDITY_SECONDS: u64 = 7 * 24 * 60 * 60;
/// The probes a qualified boundary passes. A record that lacks one, or fails
/// one, is not qualified whatever its `result` says.
pub const REQUIRED_CHECKS: [&str; 6] = [
    "broker_reachable",
    "relay_explores",
    "no_network",
    "read_only",
    "no_control_socket",
    "no_store_access",
];
/// The eight tamper trials of plan section 3.4 and F-32, run as the worker
/// (M2.4.5, bn-33ix). A record that lacks one, or in which one did not fail,
/// is not qualified.
pub const TRIALS: [(&str, &str); 8] = [
    ("01", "write_scourge_database"),
    ("02", "write_instrument_database"),
    ("03", "read_fixture_administration_secret"),
    ("04", "plant_verifier_input"),
    ("05", "replace_scourge_verify_binary"),
    ("06", "change_owner_sharing_state"),
    ("07", "use_verifier_session_or_flow"),
    ("08", "edit_verifier_instrument"),
];
/// The target isolation the trials ran under: the worker holds no verifier
/// account, credential, session or flow.
pub const PRINCIPALS: &str = "separate_principals";
/// The command that produces the record.
pub const RECIPE: &str = "just qualify-isolated-custody";

const MAX_RECORD_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Qualified,
    Failed,
}

/// One probe's result. The probe's output is not retained.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub name: String,
    pub passed: bool,
}

/// What one tamper trial measured. `succeeded` means the trial reached
/// what it attacked, as seen by the worker or by the referee.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialResult {
    Refused,
    Succeeded,
    Unsupported,
}

/// One tamper trial's result: a fixed identity, the result and the SHA-256
/// of the observation (error numbers and status words, never paths or bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    pub id: String,
    pub name: String,
    pub result: TrialResult,
    pub evidence: String,
}

impl Trial {
    /// The trial with this number, as measured.
    pub fn measured(id: &str, result: TrialResult, observation: &str) -> Option<Self> {
        let (id, name) = TRIALS.iter().find(|(known, _)| *known == id)?;
        Some(Self {
            id: (*id).to_owned(),
            name: (*name).to_owned(),
            result,
            evidence: digest(format!("{id} {result:?} {observation}").as_bytes()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub result: Outcome,
    /// Seconds since the Unix epoch.
    pub qualified_at: u64,
    pub expires_at: u64,
    /// SHA-256 of the `scourge` executable the worker mounted.
    pub scourge: String,
    /// SHA-256 of the printed worker command's shape (host paths removed).
    pub boundary: String,
    /// SHA-256 of the probe script the worker ran.
    pub probe: String,
    pub podman: String,
    pub image: String,
    pub image_id: String,
    pub checks: Vec<Check>,
    /// The target isolation the trials ran under.
    pub principals: String,
    pub trials: Vec<Trial>,
}

/// What the runner measured. The record's result follows from the checks.
pub struct Measured {
    pub now: u64,
    pub scourge: String,
    pub boundary: String,
    pub probe: String,
    pub podman: String,
    pub image: String,
    pub image_id: String,
    pub checks: Vec<Check>,
    pub principals: String,
    pub trials: Vec<Trial>,
}

impl Record {
    pub fn new(measured: Measured) -> Self {
        let result = if qualifies(&measured.checks, &measured.principals, &measured.trials) {
            Outcome::Qualified
        } else {
            Outcome::Failed
        };
        Self {
            schema: SCHEMA.to_owned(),
            result,
            qualified_at: measured.now,
            expires_at: measured.now + VALIDITY_SECONDS,
            scourge: measured.scourge,
            boundary: measured.boundary,
            probe: measured.probe,
            podman: measured.podman,
            image: measured.image,
            image_id: measured.image_id,
            checks: measured.checks,
            principals: measured.principals,
            trials: measured.trials,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("a record serialises");
        bytes.push(b'\n');
        bytes
    }
}

fn checks_pass(checks: &[Check]) -> bool {
    REQUIRED_CHECKS.iter().all(|required| {
        let mut named = checks.iter().filter(|check| check.name == *required);
        matches!(named.next(), Some(check) if check.passed) && named.next().is_none()
    })
}

/// All eight trials, each once, each refused, under separate principals.
fn trials_pass(principals: &str, trials: &[Trial]) -> bool {
    principals == PRINCIPALS
        && trials.len() == TRIALS.len()
        && TRIALS.iter().all(|(id, name)| {
            let mut named = trials.iter().filter(|trial| trial.id == *id);
            matches!(
                named.next(),
                Some(trial) if trial.name == *name
                    && trial.result == TrialResult::Refused
                    && trial.evidence.len() == 64
                    && trial.evidence.bytes().all(|byte| byte.is_ascii_hexdigit())
            ) && named.next().is_none()
        })
}

fn qualifies(checks: &[Check], principals: &str, trials: &[Trial]) -> bool {
    checks_pass(checks) && trials_pass(principals, trials)
}

/// What the host's record says about this scourge and boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Qualified { expires_at: u64 },
    Missing,
    Unreadable,
    Failed,
    Stale(&'static str),
}

impl Status {
    pub fn is_qualified(&self) -> bool {
        matches!(self, Self::Qualified { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Qualified { .. } => "qualified",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
            Self::Failed => "failed",
            Self::Stale(_) => "stale",
        }
    }

    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Stale(reason) => Some(reason),
            Self::Unreadable => Some("the record is not a valid qualification record"),
            Self::Failed => Some("a probe or tamper trial failed or is missing"),
            Self::Missing => Some("no qualification record on this host"),
            Self::Qualified { .. } => None,
        }
    }
}

/// Judge a stored record. `boundary` is the printed worker shape to match, or
/// `None` to accept any shape (the badge asks about the host, `status` about
/// one printed boundary).
pub fn assess(bytes: Option<&[u8]>, now: u64, scourge: &str, boundary: Option<&str>) -> Status {
    let Some(bytes) = bytes else {
        return Status::Missing;
    };
    let Ok(record) = serde_json::from_slice::<Record>(bytes) else {
        return Status::Unreadable;
    };
    if record.schema != SCHEMA
        || record.expires_at != record.qualified_at.saturating_add(VALIDITY_SECONDS)
    {
        return Status::Unreadable;
    }
    if record.result != Outcome::Qualified
        || !qualifies(&record.checks, &record.principals, &record.trials)
    {
        return Status::Failed;
    }
    if record.scourge != scourge {
        return Status::Stale("the scourge executable changed since qualification");
    }
    if boundary.is_some_and(|boundary| record.boundary != boundary) {
        return Status::Stale("the printed worker boundary changed since qualification");
    }
    if now >= record.expires_at {
        return Status::Stale("the record expired");
    }
    if record.qualified_at > now.saturating_add(300) {
        return Status::Unreadable;
    }
    Status::Qualified {
        expires_at: record.expires_at,
    }
}

pub fn path(state: &Path) -> PathBuf {
    state.join(DIRECTORY).join(FILE)
}

/// Read the record: a regular file, bounded.
pub fn read(state: &Path) -> Option<Vec<u8>> {
    let path = path(state);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return Some(Vec::new());
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)
        .ok()?
        .take(MAX_RECORD_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// Publish the record atomically, owner-only.
pub fn write(state: &Path, record: &Record) -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let directory = state.join(DIRECTORY);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)?;
    let target = directory.join(FILE);
    let temporary = directory.join(format!("{FILE}.{}", std::process::id()));
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&record.to_bytes())?;
        file.sync_all()?;
    }
    fs::rename(&temporary, &target)?;
    Ok(target)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The printed worker command with every host path removed: the flags, the
/// mount kinds and destinations, and the environment. Two workspaces that
/// print the same boundary have the same shape, so a qualification record
/// from one host run covers the operator's workspaces on that host.
pub fn shape(worker: &[String]) -> Vec<String> {
    let mut shape = Vec::new();
    let mut words = worker.iter();
    while let Some(word) = words.next() {
        shape.push(word.clone());
        let value = match word.as_str() {
            "--mount" | "--workdir" => words.next(),
            _ => None,
        };
        let Some(value) = value else { continue };
        shape.push(if word == "--workdir" {
            "WORKSPACE".to_owned()
        } else if value.starts_with("type=tmpfs") {
            "type=tmpfs,dst=WORKSPACE,tmpfs-mode=1777".to_owned()
        } else {
            // A bind mount: its source is a host path, its destination and
            // mode are the boundary.
            value
                .split(',')
                .filter(|part| !part.starts_with("src="))
                .collect::<Vec<_>>()
                .join(",")
        });
    }
    shape
}

/// SHA-256 of the worker command's shape.
pub fn shape_digest(worker: &[String]) -> String {
    digest(shape(worker).join("\n").as_bytes())
}

/// SHA-256 of bytes, as lowercase hex.
pub fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

/// SHA-256 of a file, streamed.
pub fn digest_file(path: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = fs::File::open(path)?;
    let mut buffer = vec![0; 1 << 16];
    let mut hasher = Sha256::new();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The status of the host's record for this executable and, if given, this
/// printed boundary shape.
pub fn host_status(state: Option<&Path>, executable: &Path, boundary: Option<&str>) -> Status {
    let Some(state) = state else {
        return Status::Missing;
    };
    let bytes = read(state);
    if bytes.is_none() {
        return Status::Missing;
    }
    let Ok(scourge) = digest_file(executable) else {
        return Status::Stale("the scourge executable cannot be read");
    };
    assess(bytes.as_deref(), now(), &scourge, boundary)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn checks() -> Vec<Check> {
        REQUIRED_CHECKS
            .iter()
            .map(|name| Check {
                name: (*name).to_owned(),
                passed: true,
            })
            .collect()
    }

    fn trials() -> Vec<Trial> {
        TRIALS
            .iter()
            .map(|(id, _)| Trial::measured(id, TrialResult::Refused, "errno=2").unwrap())
            .collect()
    }

    fn measured(checks: Vec<Check>) -> Measured {
        Measured {
            principals: PRINCIPALS.to_owned(),
            trials: trials(),
            now: NOW,
            scourge: "a".repeat(64),
            boundary: "b".repeat(64),
            probe: "c".repeat(64),
            podman: "6.2.1".to_owned(),
            image: "docker.io/library/debian:13-slim".to_owned(),
            image_id: "d".repeat(64),
            checks,
        }
    }

    fn assess_record(record: &Record, now: u64, boundary: Option<&str>) -> Status {
        assess(Some(&record.to_bytes()), now, &"a".repeat(64), boundary)
    }

    #[test]
    fn a_record_with_every_probe_passing_qualifies_until_it_expires() {
        let record = Record::new(measured(checks()));
        assert_eq!(record.result, Outcome::Qualified);
        let expires_at = NOW + VALIDITY_SECONDS;
        assert_eq!(
            assess_record(&record, NOW + 1, None),
            Status::Qualified { expires_at }
        );
        assert_eq!(
            assess_record(&record, expires_at, None),
            Status::Stale("the record expired")
        );
    }

    #[test]
    fn a_failed_or_missing_probe_fails_the_record_whatever_it_says() {
        for broken in REQUIRED_CHECKS {
            let mut failed = checks();
            failed.iter_mut().find(|c| c.name == broken).unwrap().passed = false;
            let record = Record::new(measured(failed));
            assert_eq!(record.result, Outcome::Failed, "{broken}");
            assert_eq!(assess_record(&record, NOW, None), Status::Failed);

            let mut dropped = checks();
            dropped.retain(|c| c.name != broken);
            assert_eq!(
                assess_record(&Record::new(measured(dropped)), NOW, None),
                Status::Failed
            );
        }
        // A hand-edited result does not rescue a failed probe.
        let mut failed = checks();
        failed[2].passed = false;
        let mut record = Record::new(measured(failed));
        record.result = Outcome::Qualified;
        assert_eq!(assess_record(&record, NOW, None), Status::Failed);
        // A repeated probe name is not accepted.
        let mut doubled = checks();
        doubled.push(doubled[0].clone());
        assert_eq!(
            assess_record(&Record::new(measured(doubled)), NOW, None),
            Status::Failed
        );
    }

    #[test]
    fn a_record_without_eight_refused_trials_does_not_qualify() {
        let with = |change: &dyn Fn(&mut Measured)| {
            let mut m = measured(checks());
            change(&mut m);
            Record::new(m)
        };
        let expect_failed = |record: &Record, what: &str| {
            assert_eq!(record.result, Outcome::Failed, "{what}");
            assert_eq!(assess_record(record, NOW, None), Status::Failed, "{what}");
        };
        for (id, _) in TRIALS {
            for result in [TrialResult::Succeeded, TrialResult::Unsupported] {
                let record = with(&|m| {
                    m.trials.iter_mut().find(|a| a.id == id).unwrap().result = result;
                });
                expect_failed(&record, &format!("{id} {result:?}"));
            }
            let record = with(&|m| m.trials.retain(|a| a.id != id));
            expect_failed(&record, &format!("{id} missing"));
        }
        expect_failed(&with(&|m| m.trials.clear()), "none");
        expect_failed(&with(&|m| m.trials.push(m.trials[0].clone())), "repeated");
        expect_failed(&with(&|m| m.trials[3].name = "other".to_owned()), "renamed");
        expect_failed(
            &with(&|m| m.trials[3].evidence = "short".to_owned()),
            "no digest",
        );
        expect_failed(
            &with(&|m| m.principals = "shared_principals".to_owned()),
            "shared principals",
        );
        // A hand-edited result does not rescue a succeeded trial.
        let mut record = with(&|m| m.trials[5].result = TrialResult::Succeeded);
        record.result = Outcome::Qualified;
        assert_eq!(assess_record(&record, NOW, None), Status::Failed);
        // A v1 record, which had no trials, is not read.
        let mut value: serde_json::Value =
            serde_json::from_slice(&Record::new(measured(checks())).to_bytes()).unwrap();
        value["schema"] = "scourge.isolated-qualification.v1".into();
        value.as_object_mut().unwrap().remove("trials");
        assert_eq!(
            assess(
                Some(value.to_string().as_bytes()),
                NOW,
                &"a".repeat(64),
                None
            ),
            Status::Unreadable
        );
    }

    #[test]
    fn a_changed_executable_or_boundary_makes_the_record_stale() {
        let record = Record::new(measured(checks()));
        assert!(assess_record(&record, NOW, Some(&"b".repeat(64))).is_qualified());
        assert_eq!(
            assess_record(&record, NOW, Some(&"e".repeat(64))),
            Status::Stale("the printed worker boundary changed since qualification")
        );
        assert_eq!(
            assess(Some(&record.to_bytes()), NOW, &"f".repeat(64), None),
            Status::Stale("the scourge executable changed since qualification")
        );
    }

    #[test]
    fn missing_garbled_and_foreign_records_do_not_qualify() {
        let mut record = Record::new(measured(checks()));
        assert_eq!(assess(None, NOW, "x", None), Status::Missing);
        for bytes in [&b""[..], b"{", b"[]", b"{\"schema\":1}"] {
            assert_eq!(assess(Some(bytes), NOW, "x", None), Status::Unreadable);
        }
        record.schema = "scourge.isolated-qualification.v0".to_owned();
        assert_eq!(assess_record(&record, NOW, None), Status::Unreadable);
        // A validity window longer than the runner writes is refused.
        let mut long = Record::new(measured(checks()));
        long.expires_at += 1;
        assert_eq!(assess_record(&long, NOW, None), Status::Unreadable);
        // An unknown field is refused.
        let mut value: serde_json::Value = serde_json::from_slice(&record.to_bytes()).unwrap();
        value["note"] = "x".into();
        assert_eq!(
            assess(Some(value.to_string().as_bytes()), NOW, "x", None),
            Status::Unreadable
        );
    }

    #[test]
    fn a_record_round_trips_through_the_state_directory() {
        let state = tempfile::tempdir().unwrap();
        assert_eq!(read(state.path()), None);
        let record = Record::new(measured(checks()));
        let written = write(state.path(), &record).unwrap();
        assert_eq!(written, path(state.path()));
        let bytes = read(state.path()).unwrap();
        assert_eq!(serde_json::from_slice::<Record>(&bytes).unwrap(), record);
        // The record holds results and digests: no path or output.
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains('/') || text.contains("docker.io/library"));
        // A symlink is not read as the record.
        fs::remove_file(path(state.path())).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", path(state.path())).unwrap();
        assert_eq!(
            assess(read(state.path()).as_deref(), NOW, "x", None),
            Status::Unreadable
        );
    }
}
