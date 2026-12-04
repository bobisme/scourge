use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Value, json};

use super::{
    ACTOR, ArtifactRef, Evidence, EvidenceError, InvestigationIdentity, MAX_ARTIFACT_BYTES,
    RecordRef, Result as EvidenceResult, bad_reply, command_key, digest, field, full_id, hash,
    matches_field,
};
use crate::{
    canonical::Sha256Digest,
    ids::{RunId, text_type},
};

const PROTOCOL: &str = "inv.capture.v1";

/// Time `capture finalize` may take for each attached item, on top of the
/// ordinary command allowance. Investigation imports every staged item into
/// the case when it commits the manifest, about three fsyncs per item, so the
/// call's cost grows with the inventory while its CPU time stays near zero.
/// Measured on the pinned build (bn-1hxx): an 80-round retest's 977 items
/// took 31.3 s of wall time and 0.35 s of CPU, past the flat 30-second
/// command deadline, which killed the child before it committed. The
/// allowance is three times that measured per-item cost.
const FINALIZE_ITEM_ALLOWANCE: Duration = Duration::from_millis(100);

/// The deadline budget of one `capture finalize` over `items` attachments.
fn finalize_allowance(items: usize) -> Duration {
    let items = u32::try_from(items).unwrap_or(u32::MAX);
    super::transport::COMMAND_TIMEOUT.saturating_add(FINALIZE_ITEM_ALLOWANCE.saturating_mul(items))
}

text_type!(
    CaptureHandle,
    "Investigation capture handle",
    |value: &str| full_id(value, "handle_")
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub handle: CaptureHandle,
    pub investigation_run_id: String,
    pub investigation: InvestigationIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub key: String,
    pub position: u64,
    pub digest: Sha256Digest,
    pub size_bytes: usize,
    pub request_digest: Sha256Digest,
    pub accepted_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    pub attachment: Attachment,
    pub artifact: ArtifactRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finalized {
    pub complete: bool,
    pub original_artifacts: Vec<Original>,
    pub manifest_digest: Sha256Digest,
    pub missing_positions: Vec<u64>,
    pub transaction_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureState {
    pub capture: Capture,
    pub last_position: Option<u64>,
    pub attachments: Vec<Attachment>,
    pub finalized: Option<Finalized>,
    /// Investigation sealed the handle but never committed its finalization:
    /// a `capture finalize` was killed between the seal and the commit
    /// (bn-1qtz). A sealed handle accepts only the identical finalize request
    /// that sealed it; [`Evidence::finish_sealed`] resends it.
    pub sealed: bool,
}

/// What [`Evidence::remove_import_leftovers`] found and removed under
/// Investigation's `state/tmp`: the `capture-import_*.tmp` files a killed
/// `capture finalize` left while it copied staged items into the case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ImportLeftovers {
    /// Leftover files removed.
    pub removed: u64,
    /// Their total size.
    pub bytes: u64,
    /// How many of them held exactly the bytes of one of this capture's
    /// items; the rest were cut short by the kill or came from another
    /// killed finalize.
    pub of_capture: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    Complete,
    Partial,
    Interrupted,
}

impl Evidence {
    /// Declare a capture without performing any producer action. Retrying the
    /// same Scourge run ID returns the original Investigation handle.
    pub fn capture(&self, run: &RunId) -> EvidenceResult<Capture> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.evidence_capture();
            return Ok(Capture {
                handle: "handle_00000000-0000-0000-0000-000000000000"
                    .parse()
                    .unwrap(),
                investigation_run_id: format!("probe-{}", run.as_str()),
                investigation: self.investigation().clone(),
            });
        }
        let key = command_key("capture/begin", run.as_str())?;
        let request = json!({
            "key": key,
            "actor": ACTOR,
            "producer": {"name": "scourge", "version": env!("CARGO_PKG_VERSION")},
            "external_run_id": run,
            "intent": {"label": "Scourge evidence capture"},
            "case": {"kind": "existing", "case_id": self.case_id},
            "protocol": PROTOCOL,
            "metadata": {"scourge_investigation": self.investigation()},
        });
        let reply = self
            .backend
            .call(&["capture", "begin", "--input", "-"], Some(&request))?;
        matches_field(&reply, "protocol", PROTOCOL)?;
        matches_field(&reply["commit"], "command_id", &key)?;
        // The qualified begin receipt contains the handle and record ID.
        // Confirm the external run against the retained record rather than
        // demanding the field provided by capture recover's inventory.
        if reply.get("external_run_id").is_some() {
            matches_field(&reply, "external_run_id", run.as_str())?;
        }
        let capture = self.capture_reference(&reply, None)?;
        self.retained_capture(&capture, Some(run))?;
        Ok(capture)
    }

    /// Attach original output to one capture position. Investigation verifies
    /// the exact bytes before it acknowledges a durable staging receipt.
    pub fn attach(
        &self,
        capture: &Capture,
        position: u64,
        key: &str,
        bytes: &[u8],
    ) -> EvidenceResult<Attachment> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.evidence_attachment();
            return Ok(Attachment {
                key: key.to_owned(),
                position,
                digest: Sha256Digest::of(bytes),
                size_bytes: bytes.len(),
                request_digest: Sha256Digest::of(b"execution probe attachment"),
                accepted_at: "1970-01-01T00:00:00Z".to_owned(),
            });
        }
        if position == 0 || key.is_empty() {
            return Err(EvidenceError::InvalidInput);
        }
        if key.len() > 256 {
            return Err(EvidenceError::RequestTooLarge);
        }
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(EvidenceError::TooLarge);
        }
        if capture.investigation != *self.investigation() {
            return Err(EvidenceError::UnqualifiedInvestigation);
        }
        let sha256 = Sha256Digest::of(bytes);
        let path = format!(
            "scourge-{}",
            Sha256Digest::of(
                &serde_json::to_vec(&(&capture.handle, key, &sha256)).map_err(bad_reply)?
            )
            .as_str()
        );
        let request = json!({
            "handle": capture.handle, "position": position, "key": key,
            "role": "original-output", "source": {"kind": "file", "path": path},
            "expected_digest": hash(&sha256), "expected_size_bytes": bytes.len(),
        });
        let receipt = self.backend.attach(&path, &request, bytes)?;
        let item = attachment(&receipt, capture)?;
        if item.position != position
            || item.key != key
            || item.digest != sha256
            || item.size_bytes != bytes.len()
        {
            return Err(EvidenceError::Integrity);
        }
        Ok(item)
    }

    /// Seal a declared inventory. Complete capture requires Investigation's
    /// strict inventory gate. Partial/interrupted capture preserves gaps.
    pub fn finalize(
        &self,
        capture: &Capture,
        expected_position: Option<u64>,
        completion: Completion,
        item_keys: &[&str],
    ) -> EvidenceResult<Finalized> {
        #[cfg(test)]
        if let Some(effects) = &self.execution_effects {
            effects.evidence_finalize();
            return Ok(Finalized {
                complete: completion == Completion::Complete,
                original_artifacts: Vec::new(),
                manifest_digest: Sha256Digest::of(b"execution probe manifest"),
                missing_positions: Vec::new(),
                transaction_id: format!("probe-{}", capture.handle.as_str()),
            });
        }
        if item_keys.len() > 100_000
            || item_keys.iter().any(|key| key.len() > 256)
            || item_keys.iter().map(|key| key.len() + 3).sum::<usize>()
                > super::transport::MAX_CONTROL_BYTES
        {
            return Err(EvidenceError::RequestTooLarge);
        }
        if capture.investigation != *self.investigation() {
            return Err(EvidenceError::UnqualifiedInvestigation);
        }
        let key = command_key("capture/finalize", capture.handle.as_str())?;
        let request = json!({
            "handle": capture.handle, "key": key, "expected_last_position": expected_position,
            "completion": completion, "strict_artifact_inventory": completion == Completion::Complete,
            "execution": {"state": "unknown"}, "declared_artifacts": item_keys,
            "metadata": {"scourge_investigation": self.investigation()},
        });
        let receipt = self.backend.call_until(
            &["capture", "finalize", "--input", "-"],
            Some(&request),
            Instant::now() + finalize_allowance(item_keys.len()),
        )?;
        matches_field(&receipt["commit"], "command_id", &key)?;
        let state = self.recover(&capture.handle)?;
        let finalized = state.finalized.ok_or(EvidenceError::Integrity)?;
        if state.capture != *capture
            || finalized.transaction_id != field::<String>(&receipt["commit"], "transaction_id")?
            || finalized.manifest_digest != digest(&receipt, "manifest_digest")?
        {
            return Err(EvidenceError::Integrity);
        }
        Ok(finalized)
    }

    /// Recover only the accepted prefix. A staged attachment has no published
    /// Artifact ID until Investigation commits the capture manifest.
    pub fn recover(&self, handle: &CaptureHandle) -> EvidenceResult<CaptureState> {
        self.recover_capture(handle, None)
    }

    pub(crate) fn recover_for_run(
        &self,
        handle: &CaptureHandle,
        run: &RunId,
    ) -> EvidenceResult<CaptureState> {
        #[cfg(test)]
        if let Some((retained_run, state)) = &self.retained_capture {
            return (retained_run == run && &state.capture.handle == handle)
                .then(|| state.clone())
                .ok_or(EvidenceError::Integrity);
        }
        self.recover_capture(handle, Some(run))
    }

    fn recover_capture(
        &self,
        handle: &CaptureHandle,
        run: Option<&RunId>,
    ) -> EvidenceResult<CaptureState> {
        let reply = self
            .backend
            .call(&["capture", "recover", "--handle", handle.as_str()], None)?;
        let handles: Vec<Value> = field(&reply, "handles")?;
        let item = match handles.as_slice() {
            [item] => item,
            [] => return Err(EvidenceError::Missing),
            _ => return Err(EvidenceError::Protocol),
        };
        if let Some(run) = run {
            matches_field(item, "external_run_id", run.as_str())?;
            matches_field(&item["producer"], "name", "scourge")?;
        }
        let capture = self.capture_reference(item, run)?;
        if capture.handle != *handle {
            return Err(EvidenceError::Integrity);
        }
        let retained_run = self.retained_capture(&capture, run)?;
        let body = &retained_run["record"]["body"];
        let attachments = field::<Vec<Value>>(item, "artifacts")?
            .iter()
            .map(|value| attachment(value, &capture))
            .collect::<EvidenceResult<Vec<_>>>()?;
        let last_position = optional(item, "last_position")?;
        if attachments.last().map(|item| item.position) != last_position
            || attachments
                .iter()
                .enumerate()
                .any(|(offset, item)| item.position != offset as u64 + 1)
        {
            return Err(EvidenceError::Integrity);
        }
        let (finalized, sealed) = match item["seal"].as_str() {
            Some("open") if item.get("finalized").is_none() => (None, false),
            // Sealed, finalization not committed: the finalize was killed
            // after the seal. Its staging is kept (`capture recover` names a
            // `resend_finalize` next step).
            Some("sealed") if item.get("finalized").is_none() => (None, true),
            Some("finalized") => (
                Some(read_finalized(
                    &capture,
                    &attachments,
                    &item["finalized"],
                    &body["capture_finalization"],
                )?),
                false,
            ),
            _ => return Err(EvidenceError::Protocol),
        };
        Ok(CaptureState {
            capture,
            last_position,
            attachments,
            finalized,
            sealed,
        })
    }

    /// Finish a finalize that was killed after Investigation sealed the
    /// handle (bn-1qtz). A sealed handle accepts nothing but the identical
    /// sealing request ("If `seal` is not `open`, resend the identical
    /// `finalize`", `investigation docs producer`), and a different request
    /// under the same key is refused with `IDEMPOTENCY_KEY_REUSED` and
    /// changes nothing.
    ///
    /// Every Scourge finalize of a capture uses the one key
    /// `capture/finalize/HANDLE`, declares every accepted attachment key in
    /// position order and expects the last accepted position (the verifier's
    /// [`Self::finalize`] call and reconciliation's interrupted seal). Only
    /// the completion it claimed is not recoverable from the sealed
    /// inventory, so this resends the complete request and, if Investigation
    /// refuses it as a different request, the interrupted one. The result is
    /// the finalization the verifier itself asked for; nothing is attached,
    /// rerun or re-sealed.
    pub fn finish_sealed(&self, state: &CaptureState) -> EvidenceResult<Finalized> {
        if !state.sealed || state.finalized.is_some() {
            return Err(EvidenceError::Conflict);
        }
        let keys = state
            .attachments
            .iter()
            .map(|attachment| attachment.key.as_str())
            .collect::<Vec<_>>();
        match self.finalize(
            &state.capture,
            state.last_position,
            Completion::Complete,
            &keys,
        ) {
            Err(EvidenceError::Conflict) => self.finalize(
                &state.capture,
                state.last_position,
                Completion::Interrupted,
                &keys,
            ),
            finished => finished,
        }
    }

    /// Remove the `capture-import_*.tmp` leftovers of a killed `capture
    /// finalize` from Investigation's `state/tmp` (bn-1qtz). Investigation
    /// describes such a file as the non-canonical leftover of an interrupted
    /// write, to be removed only while no command runs, and never removes
    /// one itself. This holds the workspace commit lock, which every
    /// committing Investigation command (finalize among them) holds while it
    /// writes, so no running finalize owns a file removed here. The bytes of
    /// `capture`'s items count toward [`ImportLeftovers::of_capture`].
    pub fn remove_import_leftovers(&self, capture: &Finalized) -> EvidenceResult<ImportLeftovers> {
        let digests = capture
            .original_artifacts
            .iter()
            .map(|original| original.attachment.digest.clone())
            .collect();
        self.backend.remove_import_leftovers(&digests)
    }

    fn retained_capture(&self, capture: &Capture, run: Option<&RunId>) -> EvidenceResult<Value> {
        let retained = self.show(&capture.investigation_run_id)?;
        let body = &retained["record"]["body"];
        matches_field(&body["capture"], "handle", capture.handle.as_str())?;
        matches_field(&body["capture"], "protocol", PROTOCOL)?;
        if let Some(run) = run {
            matches_field(body, "external_ref", run.as_str())?;
            matches_field(body, "producer", ACTOR)?;
        }
        let pinned: InvestigationIdentity =
            field(&body["capture"]["metadata"], "scourge_investigation")?;
        if pinned != capture.investigation {
            return Err(EvidenceError::UnqualifiedInvestigation);
        }
        Ok(retained)
    }

    fn capture_reference(
        &self,
        reply: &Value,
        expected_run: Option<&RunId>,
    ) -> EvidenceResult<Capture> {
        matches_field(reply, "case_id", &self.case_id)?;
        if let Some(run) = expected_run {
            matches_field(reply, "external_run_id", run.as_str())?;
        }
        let investigation_run_id = field::<String>(reply, "run_id")?;
        if !full_id(&investigation_run_id, "run_") {
            return Err(EvidenceError::Protocol);
        }
        Ok(Capture {
            handle: field(reply, "handle")?,
            investigation_run_id,
            investigation: self.investigation().clone(),
        })
    }
}

fn attachment(value: &Value, capture: &Capture) -> EvidenceResult<Attachment> {
    matches_field(value, "role", "original-output")?;
    if value["availability"] == "missing" {
        return Err(EvidenceError::Integrity);
    }
    matches_field(value, "availability", "staged")?;
    let receipt = &value["receipt"];
    matches_field(receipt, "handle", capture.handle.as_str())?;
    matches_field(receipt, "run_id", &capture.investigation_run_id)?;
    if !matches!(
        receipt["result"].as_str(),
        Some("accepted" | "already_accepted")
    ) {
        return Err(EvidenceError::Protocol);
    }
    Ok(Attachment {
        key: field(receipt, "key")?,
        position: field(receipt, "position")?,
        digest: digest(value, "digest")?,
        size_bytes: field(value, "size_bytes")?,
        request_digest: digest(receipt, "request_digest")?,
        accepted_at: field(receipt, "accepted_at")?,
    })
}

fn read_finalized(
    capture: &Capture,
    attachments: &[Attachment],
    receipt: &Value,
    manifest: &Value,
) -> EvidenceResult<Finalized> {
    matches_field(receipt, "handle", capture.handle.as_str())?;
    matches_field(receipt, "run_id", &capture.investigation_run_id)?;
    let finalization: String = field(receipt, "finalization")?;
    matches_field(manifest, "finalization", &finalization)?;
    let complete = match finalization.as_str() {
        "finalized" => true,
        "finalized_partial" => false,
        _ => return Err(EvidenceError::Protocol),
    };
    let manifest_digest = digest(receipt, "manifest_digest")?;
    if manifest_digest != digest(&manifest["manifest"], "digest")? {
        return Err(EvidenceError::Integrity);
    }
    let inventory: Vec<Value> = field(manifest, "artifacts")?;
    let mut originals = Vec::with_capacity(attachments.len());
    for entry in inventory {
        let retention = &entry["retention"];
        match retention["state"].as_str() {
            Some("retained") => {}
            Some("missing") if !complete => continue,
            _ => return Err(EvidenceError::Integrity),
        }
        let item = attachments
            .get(originals.len())
            .ok_or(EvidenceError::Integrity)?;
        let key: String = field(&entry, "key")?;
        if key != item.key
            || field::<u64>(&entry, "position")? != item.position
            || digest(retention, "digest")? != item.digest
            || field::<usize>(retention, "size_bytes")? != item.size_bytes
        {
            return Err(EvidenceError::Integrity);
        }
        let identity: RecordRef = field(retention, "artifact_ref")?;
        if identity.revision != 1 || !full_id(&identity.id, "art_") {
            return Err(EvidenceError::Protocol);
        }
        originals.push(Original {
            attachment: item.clone(),
            artifact: ArtifactRef {
                artifact_id: identity.id.parse().map_err(bad_reply)?,
                digest: item.digest.clone(),
            },
        });
    }
    if originals.len() != attachments.len() {
        return Err(EvidenceError::Integrity);
    }
    Ok(Finalized {
        complete,
        original_artifacts: originals,
        manifest_digest,
        missing_positions: optional(receipt, "missing_positions")?.unwrap_or_default(),
        transaction_id: field(&receipt["commit"], "transaction_id")?,
    })
}

fn optional<T: serde::de::DeserializeOwned>(value: &Value, key: &str) -> EvidenceResult<Option<T>> {
    match value.get(key) {
        Some(value) => serde_json::from_value(value.clone()).map_err(bad_reply),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{execution_effects::ExecutionEffects, wire::Artifact};

    fn probe(effects: ExecutionEffects) -> Evidence {
        Evidence::execution_probe(
            Artifact {
                artifact_id: "art_capture_probe".parse().unwrap(),
                digest: Sha256Digest::of(b"capture probe"),
            },
            effects,
        )
    }

    #[test]
    fn capture_begin_reference_requires_the_exact_external_run() {
        let effects = ExecutionEffects::default();
        let evidence = probe(effects.clone());
        let expected: RunId = "R-expected".parse().unwrap();
        let reply = json!({
            "case_id": "case_execution_probe",
            "external_run_id": "R-other",
            "run_id": "run_12345678-1234-4234-8234-123456789abc",
            "handle": "handle_12345678-1234-4234-8234-123456789abc",
        });
        assert!(matches!(
            evidence.capture_reference(&reply, Some(&expected)),
            Err(EvidenceError::Protocol)
        ));
        assert_eq!(effects.snapshot(), Default::default());
    }

    /// bn-1hxx: finalizing an 80-round retest's capture must not hit the
    /// call deadline. The fake models the pinned Investigation's measured
    /// cost (977 items committed in 31.3 s, I/O bound) and, like the real
    /// bridge, times out when the deadline it is given is shorter. The flat
    /// 30-second command deadline failed exactly this call in the native
    /// intermittent lane, after every step had run.
    #[test]
    fn finalize_deadline_covers_an_eighty_round_inventory() {
        const MEASURED_ITEMS: usize = 977;
        const MEASURED: Duration = Duration::from_millis(31_300);
        let investigation = probe(ExecutionEffects::default()).investigation().clone();
        let backend =
            super::super::transport::Investigation::fake_fixture(move |args, payload, deadline| {
                assert_eq!(args, ["capture", "finalize", "--input", "-"]);
                let declared = payload.unwrap()["declared_artifacts"]
                    .as_array()
                    .unwrap()
                    .len();
                let cost = MEASURED * u32::try_from(declared).unwrap()
                    / u32::try_from(MEASURED_ITEMS).unwrap();
                if deadline < Instant::now() + cost {
                    return Err(EvidenceError::timeout());
                }
                // Past the deadline check the fake has no receipt to give.
                Err(EvidenceError::Protocol)
            });
        let evidence = Evidence {
            backend,
            case_id: "case_finalize_deadline".into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: None,
            retained_reads: Vec::new(),
        };
        let capture = Capture {
            handle: "handle_12345678-1234-4234-8234-123456789abc"
                .parse()
                .unwrap(),
            investigation_run_id: "run_12345678-1234-4234-8234-123456789abc".into(),
            investigation,
        };
        let keys: Vec<String> = (1..=MEASURED_ITEMS).map(|n| format!("r-s{n}")).collect();
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        let finalized = evidence.finalize(
            &capture,
            Some(u64::try_from(MEASURED_ITEMS).unwrap()),
            Completion::Complete,
            &keys,
        );
        assert!(
            matches!(finalized, Err(EvidenceError::Protocol)),
            "the finalize call was given too short a deadline: {finalized:?}"
        );
    }

    /// bn-1qtz: a `capture finalize` killed after Investigation sealed the
    /// handle. The fake answers as the pinned Investigation does for that
    /// handle: `capture recover` reports `seal: "sealed"` with no
    /// finalization, a finalize under the same key that differs from the
    /// sealing request is refused (`IDEMPOTENCY_KEY_REUSED`, mapped to
    /// `Conflict`) and commits nothing, and only the identical request
    /// commits the manifest. The verifier sealed this one as interrupted.
    #[test]
    fn a_finalize_killed_after_the_seal_is_finished_by_resending_the_sealing_request() {
        use std::{cell::RefCell, rc::Rc};
        const CASE: &str = "case_01a24021-c8ca-7c62-993d-be1261ec4d25";
        const HANDLE: &str = "handle_01a24026-fb7e-74e0-b870-197e3b219cec";
        const RUN: &str = "run_01a24026-fb7e-74e0-b870-198ffbd01b50";
        const SCOURGE_RUN: &str = "R-e2e85cb36e84422883ac26933a79f6d2";
        let investigation = probe(ExecutionEffects::default()).investigation().clone();
        let items = [
            ("edit-surface-start", b"start".as_slice()),
            ("flow-1", b"one"),
        ];
        let artifacts = items
            .iter()
            .enumerate()
            .map(|(index, (key, bytes))| {
                json!({
                    "role": "original-output", "availability": "staged",
                    "digest": hash(&Sha256Digest::of(bytes)), "size_bytes": bytes.len(),
                    "receipt": {
                        "handle": HANDLE, "run_id": RUN, "result": "already_accepted",
                        "key": key, "position": index + 1,
                        "request_digest": hash(&Sha256Digest::of(key.as_bytes())),
                        "accepted_at": "2026-12-04T08:23:46Z",
                    },
                })
            })
            .collect::<Vec<_>>();
        let manifest = hash(&Sha256Digest::of(b"sealed manifest"));
        let sealing = json!(["interrupted", false]);
        let committed = Rc::new(RefCell::new(false));
        let finalizes = Rc::new(RefCell::new(Vec::<Value>::new()));
        let (state, sent) = (committed.clone(), finalizes.clone());
        let fake_identity = investigation.clone();
        let backend = super::super::transport::Investigation::fake_fixture(
            move |args, payload, _deadline| {
                let committed = *state.borrow();
                let receipt = json!({
                    "handle": HANDLE, "run_id": RUN, "finalization": "finalized_partial",
                    "manifest_digest": manifest, "missing_positions": [],
                    "commit": {
                        "command_id": command_key("capture/finalize", HANDLE).unwrap(),
                        "transaction_id": "tx_01a24026-fb7e-74e0-b870-1997ea50bea4",
                    },
                });
                match args {
                    ["capture", "recover", "--handle", HANDLE] => {
                        let mut item = json!({
                            "case_id": CASE, "run_id": RUN, "handle": HANDLE,
                            "external_run_id": SCOURGE_RUN,
                            "producer": {"name": "scourge", "version": "0.1.0"},
                            "artifacts": artifacts, "last_position": artifacts.len(),
                            "seal": if committed { "finalized" } else { "sealed" },
                        });
                        if committed {
                            item["finalized"] = receipt;
                        }
                        Ok(json!({"handles": [item]}))
                    }
                    ["--case", CASE, "show", RUN, "--depth", "full"] => {
                        let inventory = items
                            .iter()
                            .enumerate()
                            .map(|(index, (key, bytes))| {
                                json!({
                                    "key": key, "position": index + 1,
                                    "retention": {
                                        "state": "retained",
                                        "digest": hash(&Sha256Digest::of(bytes)),
                                        "size_bytes": bytes.len(),
                                        "artifact_ref": {
                                            "id": format!("art_01a24169-e811-7033-a53d-b90f212c9b1{index}"),
                                            "revision": 1,
                                        },
                                    },
                                })
                            })
                            .collect::<Vec<_>>();
                        Ok(json!({
                            "result": "record_shown", "id": RUN,
                            "record": {"header": {"case_id": CASE}, "body": {
                                "external_ref": SCOURGE_RUN, "producer": ACTOR,
                                "capture": {
                                    "handle": HANDLE, "protocol": PROTOCOL,
                                    "metadata": {"scourge_investigation": fake_identity},
                                },
                                "capture_finalization": committed.then(|| json!({
                                    "finalization": "finalized_partial",
                                    "manifest": {"digest": manifest},
                                    "artifacts": inventory,
                                })),
                            }},
                        }))
                    }
                    ["capture", "finalize", "--input", "-"] => {
                        let request = payload.unwrap().clone();
                        sent.borrow_mut().push(request.clone());
                        let identical =
                            json!([request["completion"], request["strict_artifact_inventory"]])
                                == sealing
                                && request["declared_artifacts"]
                                    == json!(["edit-surface-start", "flow-1"])
                                && request["expected_last_position"] == 2;
                        if !identical {
                            return Err(EvidenceError::Conflict);
                        }
                        *state.borrow_mut() = true;
                        Ok(receipt)
                    }
                    other => panic!("unexpected Investigation call {other:?}"),
                }
            },
        );
        let evidence = Evidence {
            backend,
            case_id: CASE.into(),
            execution_effects: None,
            probe_artifact: None,
            retained_capture: None,
            retained_reads: Vec::new(),
        };
        let handle: CaptureHandle = HANDLE.parse().unwrap();
        let run: RunId = SCOURGE_RUN.parse().unwrap();

        let sealed = evidence.recover_for_run(&handle, &run).unwrap();
        assert!(sealed.sealed, "a sealed handle is read, not refused");
        assert_eq!(sealed.finalized, None);
        assert_eq!(sealed.last_position, Some(2));

        let finished = evidence.finish_sealed(&sealed).unwrap();
        assert!(
            !finished.complete,
            "the verifier's interrupted claim stands"
        );
        assert_eq!(finished.original_artifacts.len(), 2);
        let sent = finalizes.borrow();
        assert_eq!(sent.len(), 2, "complete was refused, interrupted committed");
        assert_eq!(sent[0]["completion"], "complete");
        assert_eq!(sent[1]["completion"], "interrupted");
        assert!(sent.iter().all(|request| request["key"] == sent[0]["key"]));

        let state = evidence.recover_for_run(&handle, &run).unwrap();
        assert!(!state.sealed);
        assert_eq!(state.finalized, Some(finished));
        assert!(
            matches!(evidence.finish_sealed(&state), Err(EvidenceError::Conflict)),
            "a committed capture is never finalized again"
        );
    }
}
