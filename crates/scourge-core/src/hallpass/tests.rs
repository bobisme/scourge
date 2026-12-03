//! Replies recorded from the pinned Hallpass (`hallpass --format json status`
//! against one pass file, then the same file expired, revoked, not yet valid,
//! unparsable and missing). Only the file path was rewritten.

use std::{os::unix::fs::PermissionsExt, path::Path};

use super::*;

const FILE: &str = "/operator/pass.toml";
const ACTIVE: &[u8] = include_bytes!("replies/active.json");
const EXPIRED: &[u8] = include_bytes!("replies/expired.json");
const REVOKED: &[u8] = include_bytes!("replies/revoked.json");
const NOT_YET_VALID: &[u8] = include_bytes!("replies/not-yet-valid.json");
const INVALID: &[u8] = include_bytes!("replies/invalid.json");
const MISSING: &[u8] = include_bytes!("replies/missing.json");

fn digest_of(reply: &[u8]) -> Sha256Digest {
    let reply: Value = serde_json::from_slice(reply).unwrap();
    reply["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .parse()
        .unwrap()
}

fn classify_as(
    exit: i32,
    reply: &[u8],
    pinned: &Sha256Digest,
) -> Result<PassObservation, HallpassError> {
    classify(Some(exit), reply, Path::new(FILE), pinned)
}

#[test]
fn the_pinned_pass_in_its_window_is_active() {
    let pinned = digest_of(ACTIVE);
    assert_eq!(classify_as(0, ACTIVE, &pinned), Ok(PassObservation::Active));
    assert_eq!(
        PassObservation::Active.state(&pinned),
        PassState::Active(&pinned)
    );
}

#[test]
fn a_changed_expired_or_revoked_pass_is_named_and_never_active() {
    let pinned = digest_of(ACTIVE);
    // Each edit below changed the pinned bytes.
    assert_eq!(
        classify_as(2, EXPIRED, &pinned),
        Ok(PassObservation::Changed)
    );
    assert_eq!(
        classify_as(2, REVOKED, &pinned),
        Ok(PassObservation::Revoked)
    );
    assert_eq!(
        classify_as(2, NOT_YET_VALID, &pinned),
        Ok(PassObservation::Changed)
    );
    assert_eq!(
        classify_as(1, INVALID, &pinned),
        Ok(PassObservation::Changed)
    );
    // A valid pass with other bytes is changed, never active.
    let other = Sha256Digest::of(b"another pass");
    assert_eq!(classify_as(0, ACTIVE, &other), Ok(PassObservation::Changed));
    // The same bytes whose window closed or has not opened.
    assert_eq!(
        classify_as(2, EXPIRED, &digest_of(EXPIRED)),
        Ok(PassObservation::Expired)
    );
    assert_eq!(
        classify_as(2, NOT_YET_VALID, &digest_of(NOT_YET_VALID)),
        Ok(PassObservation::NotYetValid)
    );
    assert_eq!(
        classify_as(2, REVOKED, &digest_of(REVOKED)),
        Ok(PassObservation::Revoked)
    );
    for (observation, state) in [
        (PassObservation::Changed, PassState::Changed),
        (PassObservation::Expired, PassState::Expired),
        (PassObservation::Revoked, PassState::Revoked),
        (PassObservation::NotYetValid, PassState::NotYetValid),
    ] {
        assert_eq!(observation.state(&pinned), state);
    }
}

#[test]
fn an_unreadable_or_inconsistent_reply_is_unavailable_never_a_pass() {
    let pinned = digest_of(ACTIVE);
    assert_eq!(
        classify_as(1, MISSING, &pinned),
        Err(HallpassError::Unavailable)
    );
    // Exit status and result must agree.
    assert_eq!(
        classify_as(2, ACTIVE, &pinned),
        Err(HallpassError::Protocol)
    );
    assert_eq!(
        classify_as(0, EXPIRED, &pinned),
        Err(HallpassError::Protocol)
    );
    assert_eq!(
        classify(None, ACTIVE, Path::new(FILE), &pinned),
        Err(HallpassError::Protocol)
    );
    // A reply about another file, another command, or under a test clock.
    assert_eq!(
        classify(Some(0), ACTIVE, Path::new("/operator/other.toml"), &pinned),
        Err(HallpassError::Protocol)
    );
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut reply: Value = serde_json::from_slice(ACTIVE).unwrap();
        change(&mut reply);
        serde_json::to_vec(&reply).unwrap()
    };
    for reply in [
        edit(&|reply| reply["command"] = "check".into()),
        edit(&|reply| reply["test_clock"] = true.into()),
        edit(&|reply| reply["digest"] = "8cceb55b".into()),
        edit(&|reply| reply["window"] = Value::Null),
        b"not json".to_vec(),
    ] {
        assert_eq!(
            classify_as(0, &reply, &pinned),
            Err(HallpassError::Protocol)
        );
    }
    // A refusal Scourge does not know, over a valid window, is not a grant.
    let refused = edit(&|reply| {
        reply["result"] = "refused".into();
        reply["refusal"] = serde_json::json!({"code": "ledger-changed", "message": "x"});
    });
    assert_eq!(
        classify_as(2, &refused, &pinned),
        Err(HallpassError::Unavailable)
    );
    assert_eq!(
        HallpassError::Unavailable.code(),
        ErrorCode::DependencyUnavailable
    );
    assert_eq!(
        HallpassError::Executable.code(),
        ErrorCode::IntegrityFailure
    );
}

#[test]
fn the_pin_matches_the_harness_pin() {
    let owner = include_str!("../../../../scripts/candidate-topology.py");
    assert!(owner.contains(&format!("HALLPASS_PIN = '{PINNED_SHA256}'")));
    assert!(PINNED_SHA256.parse::<Sha256Digest>().is_ok());
}

/// A stand-in executable that answers with one recorded reply.
struct Fake {
    _directory: tempfile::TempDir,
    hallpass: Hallpass,
    pass: std::path::PathBuf,
}

fn fake(reply: &[u8], exit: i32) -> Fake {
    let directory = tempfile::tempdir().unwrap();
    let pass = directory.path().join("pass.toml");
    let reply = String::from_utf8(reply.to_vec())
        .unwrap()
        .replace(FILE, pass.to_str().unwrap());
    let answer = directory.path().join("reply.json");
    std::fs::write(&answer, reply).unwrap();
    let log = directory.path().join("argv");
    let executable = directory.path().join("hallpass");
    std::fs::write(
        &executable,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$HOME\" \"$@\" > '{}'\ncat '{}'\nexit {exit}\n",
            log.display(),
            answer.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sha256 = Sha256Digest::of(&std::fs::read(&executable).unwrap());
    Fake {
        hallpass: Hallpass {
            executable,
            sha256,
            environment: vec![("HOME", directory.path().to_owned())],
        },
        pass,
        _directory: directory,
    }
}

#[test]
fn observe_runs_status_on_the_pass_file_and_classifies_the_reply() {
    let fake = fake(EXPIRED, 2);
    assert_eq!(
        fake.hallpass.observe(&fake.pass, &digest_of(EXPIRED)),
        Ok(PassObservation::Expired)
    );
    let argv = std::fs::read_to_string(fake.pass.with_file_name("argv")).unwrap();
    let home = fake.pass.parent().unwrap().to_str().unwrap();
    assert_eq!(
        argv,
        format!("{home}\n--format\njson\nstatus\n{}\n", fake.pass.display())
    );
}

#[test]
fn observe_refuses_an_executable_that_changed_since_admission() {
    let mut fake = fake(ACTIVE, 0);
    fake.hallpass.sha256 = Sha256Digest::of(b"another build");
    assert_eq!(
        fake.hallpass.observe(&fake.pass, &digest_of(ACTIVE)),
        Err(HallpassError::Executable)
    );
    assert!(!fake.pass.with_file_name("argv").exists(), "it ran anyway");
}

#[test]
fn the_requests_counter_remaining_is_read_from_the_status_reply() {
    let file = Path::new(FILE);
    assert_eq!(remaining_requests(ACTIVE, file), Ok(Some(100)));
    // A pass with no request ceiling declares no such counter.
    let mut reply: Value = serde_json::from_slice(ACTIVE).unwrap();
    reply["counters"] = serde_json::json!([]);
    assert_eq!(
        remaining_requests(&serde_json::to_vec(&reply).unwrap(), file),
        Ok(None)
    );
    // A reply for another file, a malformed counter or no counters are not relied on.
    assert_eq!(
        remaining_requests(ACTIVE, Path::new("/other/pass.toml")),
        Err(HallpassError::Protocol)
    );
    reply["counters"] = serde_json::json!([{"name": "requests", "remaining": -1}]);
    assert_eq!(
        remaining_requests(&serde_json::to_vec(&reply).unwrap(), file),
        Err(HallpassError::Protocol)
    );
    reply.as_object_mut().unwrap().remove("counters");
    assert_eq!(
        remaining_requests(&serde_json::to_vec(&reply).unwrap(), file),
        Err(HallpassError::Protocol)
    );
}
