use super::{
    Artifact, BUSY_TIMEOUT, CleanupObjectRole, Flow, RUN_RECONCILE, RequestScope, Result,
    RoundFlow, RunAcceptance, RunCleanup, RunId, RunStep, Store, StoreError, Transaction,
    TransactionBehavior, acceptance, commit, conflicts_resolved, insert_run, json, json_value,
    linked_experiment, load_run, one, original_enrichment, params, put_step,
    require_unbound_import_key, stored_request, stored_step, tag, validate_run_update,
};
use crate::{
    canonical::Sha256Digest,
    domain::CleanupObjectOutcome,
    evidence::{
        Capture, CaptureHandle, CaptureState, Completion, Evidence, Finalized, ImportLeftovers,
        Original,
    },
    ids::{ArtifactId, RequestKey, WireText},
    rounds::{
        DispatchFailure, PreDispatchRefusal, decode_retained_refusal_instrument, flow_original_key,
        refusal_from_authority,
    },
    teapot::{InstrumentQuery, Teapot, decode_retained_flow},
    wire::{Effect, RunFlag, RunState, Timestamp},
};
use rusqlite::OptionalExtension;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const RUN_CANCEL: &str = "run.cancel";
/// The audit operation of an operator's run disposition (plan §7.5).
pub(super) const RUN_DISPOSE: &str = "run.dispose";
/// The schema that added `run_dispositions` (migration 21).
pub(super) const DISPOSITION_SCHEMA_VERSION: usize = 21;
/// The schema whose `run_recovery_queries` records a finished sealed capture
/// and its import leftovers (migration 24, bn-1qtz).
pub(super) const SEALED_CAPTURE_SCHEMA_VERSION: usize = 24;

/// The audit operation that records why a run's acquisition failed (bn-1hxx).
pub(super) const RUN_ACQUISITION_FAILURE: &str = "run.acquisition.failure";
/// The schema that added `run_acquisition_failures` (migration 23).
pub(super) const ACQUISITION_FAILURE_SCHEMA_VERSION: usize = 23;

/// Why a run's acquisition failed after the run was accepted (bn-1hxx): the
/// error's variant path and the error code its response carried. The cause
/// holds identifiers only, never a payload value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAcquisitionFailure {
    pub run_id: RunId,
    /// The variant path, such as `Evidence.BackendTimeout`.
    pub cause: String,
    pub code: crate::wire::ErrorCode,
    pub recorded_at: Timestamp,
    /// The store revision that recorded the failure.
    pub revision: u64,
}

/// What `run cancel` observed about a run's work after requesting its
/// cancellation. Only an observation yields `Stopped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobTermination {
    /// No verifier holds the run, and the instrument answered every step the
    /// run started.
    Stopped,
    /// A live verifier still held the run when the wait ended.
    Running,
    /// No verifier holds the run, but at least one started step has no
    /// recorded instrument outcome: its send may still be in flight, and
    /// nothing here can observe it.
    Unknown,
}

/// The outcome of one `run cancel`: request, observation, reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCancellation {
    /// This call set the durable cancellation request; false when an
    /// earlier request or a finalized run made it unnecessary.
    pub newly_requested: bool,
    pub termination: JobTermination,
    /// Started steps with no recorded instrument outcome.
    pub unobserved_steps: Vec<u64>,
    /// Present once the run's execution lease was held; absent while a
    /// verifier still runs.
    pub reconciliation: Option<RunReconciliation>,
    /// The run as stored when this call returned.
    pub run: crate::domain::Run,
}

/// The operator's durable disposition of a run whose effects stayed unknown
/// (plan §7.5). It rewrites nothing about the run: effects stay unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDisposition {
    pub run_id: RunId,
    pub actor: WireText,
    pub reason: WireText,
    pub disposed_at: Timestamp,
    /// The store revision that recorded the disposition.
    pub revision: u64,
}

/// Why `run dispose` refused a run. Nothing is written for a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisposalRefusal {
    /// The run is declared or running: reconcile it first. A live verifier
    /// holding the run is reported as a store conflict instead.
    NotFinalized,
    /// Every reader establishes the run's effects; there is nothing unknown
    /// to dispose of.
    EffectsEstablished,
}

/// The outcome of one `run dispose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunDisposal {
    Disposed {
        disposition: RunDisposition,
        /// This call wrote the disposition; false when it already existed.
        newly_disposed: bool,
        /// The conflict keys this call released, in key order. Empty on a
        /// repeat call.
        released: Vec<String>,
        run: crate::domain::Run,
    },
    Refused {
        refusal: DisposalRefusal,
        run: crate::domain::Run,
    },
}

/// Result of reconciling one service-issued recovery identity. `committed`
/// describes the local recovery metadata write; the acceptance itself was
/// necessarily durable before this operation could resolve it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReconciliation {
    pub acceptance: RunAcceptance,
    pub capture_handle: Option<CaptureHandle>,
    pub effects: Effect,
    pub committed: bool,
    pub revision: u64,
    /// What the first reconciliation of this interrupted run read from the
    /// instrument and did with its capture, when it had that authority.
    pub query: Option<RecoveryQuery>,
}

/// How reconciliation left the run's own Investigation capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureSeal {
    /// The run never opened a capture.
    None,
    /// The capture stayed open: Investigation could not be read or sealed.
    Open,
    /// The run's own execution had already finalized the capture.
    Finalized,
    /// Reconciliation finalized the open capture as interrupted, or finished
    /// the verifier's own interrupted finalize that a kill left sealed.
    Interrupted,
    /// The verifier's complete finalize was killed after Investigation
    /// sealed the handle; reconciliation resent the identical request and
    /// Investigation committed the manifest (bn-1qtz).
    Finished,
    /// Investigation sealed the handle but its finalization is still not
    /// committed: resending the sealing request failed. Investigation keeps
    /// the staging and the run has no published originals.
    Sealed,
}

/// The durable record of plan §7.5 recovery for an interrupted run: query
/// the job, record `units_left` when readable, finalize with what was
/// captured. `units_left` is the pass-wide count the instrument reported at
/// `observed_at`, not this run's charge, and it is written once: a later
/// reading never replaces it, so no refund is assumed (F-13). `live_jobs`
/// names the live jobs visible to the bound engine; null means unreadable.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryQuery {
    pub observed_at: Timestamp,
    pub units_left: Option<u64>,
    pub live_jobs: Option<Vec<u64>>,
    pub capture: CaptureSeal,
    pub originals_linked: u64,
    /// The `capture-import_*.tmp` files a killed finalize left in
    /// Investigation's `state/tmp`, removed once reconciliation finished that
    /// finalize. Null when no sealed finalize was finished or the workspace
    /// stayed busy.
    pub import_leftovers: Option<ImportLeftovers>,
}

/// The reads reconciliation may make of the bound instrument and of the run's
/// own Investigation capture. None of them sends target traffic, spends
/// units or creates a run; each failure leaves the projection unknown.
pub(crate) trait RecoveryServices {
    fn authenticate_refusal(
        &self,
        db: &rusqlite::Connection,
        run: &RunId,
    ) -> Option<AuthenticatedPreDispatchRefusal>;
    fn query_instrument(&self) -> InstrumentQuery;
    fn recover_capture(&self, handle: &CaptureHandle, run: &RunId) -> Option<CaptureState>;
    fn attach(&self, capture: &Capture, position: u64, key: &str, bytes: &[u8]) -> bool;
    fn finalize_interrupted(
        &self,
        capture: &Capture,
        last_position: Option<u64>,
        keys: &[&str],
    ) -> Option<Finalized>;
    /// Resend the identical finalize that sealed `state` ([`Evidence::finish_sealed`]).
    fn finish_sealed(&self, state: &CaptureState) -> Option<Finalized>;
    /// Remove the leftovers of the killed finalize of `finalized`
    /// ([`Evidence::remove_import_leftovers`]).
    fn remove_import_leftovers(&self, finalized: &Finalized) -> Option<ImportLeftovers>;
    /// Link each `(step, flow)` original from the run's finalized capture
    /// and return how many were linked. The capture's inventory is read once
    /// for the whole set ([`Store::recover_flow_originals`]), so the cost is
    /// linear in the number of originals (bn-txc2).
    fn link_originals(
        &self,
        store: &mut Store,
        handle: &CaptureHandle,
        run: &RunId,
        flows: &[(u64, u64)],
    ) -> u64;
}

struct LiveRecovery<'a> {
    evidence: &'a Evidence,
    teapot: &'a Teapot,
}

impl RecoveryServices for LiveRecovery<'_> {
    fn authenticate_refusal(
        &self,
        db: &rusqlite::Connection,
        run: &RunId,
    ) -> Option<AuthenticatedPreDispatchRefusal> {
        authenticate_pre_dispatch_refusal(db, self.evidence, self.teapot, run)
            .ok()
            .flatten()
    }

    fn query_instrument(&self) -> InstrumentQuery {
        self.teapot.recovery_query()
    }

    fn recover_capture(&self, handle: &CaptureHandle, run: &RunId) -> Option<CaptureState> {
        self.evidence.recover_for_run(handle, run).ok()
    }

    fn attach(&self, capture: &Capture, position: u64, key: &str, bytes: &[u8]) -> bool {
        self.evidence.attach(capture, position, key, bytes).is_ok()
    }

    fn finalize_interrupted(
        &self,
        capture: &Capture,
        last_position: Option<u64>,
        keys: &[&str],
    ) -> Option<Finalized> {
        self.evidence
            .finalize(capture, last_position, Completion::Interrupted, keys)
            .ok()
    }

    fn finish_sealed(&self, state: &CaptureState) -> Option<Finalized> {
        self.evidence.finish_sealed(state).ok()
    }

    fn remove_import_leftovers(&self, finalized: &Finalized) -> Option<ImportLeftovers> {
        self.evidence.remove_import_leftovers(finalized).ok()
    }

    fn link_originals(
        &self,
        store: &mut Store,
        handle: &CaptureHandle,
        run: &RunId,
        flows: &[(u64, u64)],
    ) -> u64 {
        store
            .recover_flow_originals(self.evidence, handle, run, flows)
            .map_or(0, |linked| {
                linked.iter().filter(|outcome| outcome.is_ok()).count() as u64
            })
    }
}

impl Store {
    #[cfg(test)]
    pub(crate) fn classify_production_recovery_fixture(
        &self,
        run: &mut crate::domain::Run,
    ) -> Result<Effect> {
        project_recovery_steps(&self.db, run, None)?;
        Ok(recovery_effect(run))
    }

    /// Retain the Investigation handle issued for the exact accepted run.
    /// Execution calls this immediately after capture creation and before the
    /// first target adapter call.
    pub(super) fn record_capture_handle(
        &mut self,
        run: &RunId,
        handle: &CaptureHandle,
    ) -> Result<u64> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let accepted = exact_recovery_acceptance(&tx, None, run)?;
        if accepted.capture_handle.as_ref() == Some(handle) && accepted.trusted_evidence {
            return Ok(accepted.acceptance.receipt);
        }
        if accepted.capture_handle.is_some() {
            return Err(StoreError::Conflict);
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM run_recovery WHERE capture_handle=?1 AND run_id<>?2)",
            params![handle.as_str(), run.as_str()],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(StoreError::Conflict);
        }
        one(tx.execute(
            "UPDATE run_recovery SET capture_handle=?1, trusted_evidence=1
             WHERE run_id=?2 AND request_key=?3 AND capture_handle IS NULL",
            params![
                handle.as_str(),
                run.as_str(),
                accepted.acceptance.run.request_key.as_str()
            ],
        )?)?;
        commit(tx, "run.capture", run.as_str())
    }

    /// Link a finalized audit original without changing the failed step's effect.
    pub(super) fn record_dispatch_failure(
        &mut self,
        run: &RunId,
        step: &super::RunStep,
        failure: &DispatchFailure,
        capture_handle: &CaptureHandle,
        original: &Original,
    ) -> Result<WireText> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let accepted = exact_recovery_acceptance(&tx, None, run)?;
        if !accepted.trusted_evidence
            || accepted.capture_handle.as_ref() != Some(capture_handle)
            || super::reconciled_run(&tx, run)?
            || stored_step(&tx, run, step.number)?.as_ref() != Some(step)
        {
            return Err(StoreError::Conflict);
        }
        let reference = failure
            .bind_original(run, &accepted.acceptance.run.request_key, step, original)
            .ok_or(StoreError::Conflict)?;
        let mut linked = step.clone();
        linked.instrument_reference = Some(reference.clone());
        put_step(&tx, run, &linked)?;
        commit(tx, "run.dispatch_failure", run.as_str())?;
        Ok(reference)
    }

    /// Reconcile one accepted run strictly from its already-durable instrument
    /// record. This method has no adapter or Evidence handle and therefore
    /// cannot resend, retry, mint a run, or infer an outcome from absence.
    pub fn reconcile_run(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
    ) -> Result<RunReconciliation> {
        self.reconcile_run_inner(scope, run, None)
    }

    /// Reconcile with qualified Investigation authority. Only this path may
    /// promote a typed pre-dispatch refusal to `Effect::None`; all Evidence or
    /// runtime mismatches fail closed to the ordinary unknown projection.
    ///
    /// For an interrupted run this is also plan §7.5's recovery: it queries
    /// the bound engine's units and live jobs, finalizes the run's still-open
    /// capture as interrupted with what it holds, links each retained flow
    /// original to its step, and records that once (`run_recovery_queries`).
    pub fn reconcile_run_with_evidence(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        evidence: &Evidence,
        teapot: &Teapot,
    ) -> Result<RunReconciliation> {
        self.reconcile_run_inner(scope, run, Some(&LiveRecovery { evidence, teapot }))
    }

    #[cfg(test)]
    pub(crate) fn reconcile_run_with_services(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        services: &dyn RecoveryServices,
    ) -> Result<RunReconciliation> {
        self.reconcile_run_inner(scope, run, Some(services))
    }

    /// Query the instrument and seal the capture of an interrupted run that
    /// has not been reconciled or queried before. Returns what to record.
    fn observe_interrupted(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        services: &dyn RecoveryServices,
    ) -> Result<Option<RecoveryQuery>> {
        let exact = exact_recovery_acceptance(&self.db, Some(scope), run)?;
        let current = exact.acceptance.run;
        if !exact.trusted_evidence
            || current.state == RunState::Finalized
            || super::reconciled_run(&self.db, run)?
            || recorded_query(&self.db, run, super::MIGRATIONS.len())?.is_some()
        {
            return Ok(None);
        }
        let instrument = services.query_instrument();
        let mut capture = CaptureSeal::None;
        let mut originals_linked = 0;
        let mut import_leftovers = None;
        if let Some(handle) = &exact.capture_handle {
            capture = CaptureSeal::Open;
            let finalized = match services.recover_capture(handle, run) {
                Some(CaptureState {
                    finalized: Some(finalized),
                    ..
                }) => {
                    capture = CaptureSeal::Finalized;
                    Some(finalized)
                }
                // bn-1qtz: the finalize was killed after the seal. Nothing
                // can be attached to a sealed handle; finish the finalize
                // the verifier asked for, then clear what the killed import
                // left in Investigation's state/tmp.
                Some(sealed) if sealed.sealed => {
                    capture = CaptureSeal::Sealed;
                    services.finish_sealed(&sealed).inspect(|finished| {
                        capture = if finished.complete {
                            CaptureSeal::Finished
                        } else {
                            CaptureSeal::Interrupted
                        };
                        import_leftovers = services.remove_import_leftovers(finished);
                    })
                }
                Some(open) => {
                    // Retain the instrument's own replies beside what the
                    // killed verifier captured, then seal exactly the prefix
                    // Investigation accepted.
                    let mut position = open.last_position.unwrap_or(0);
                    for (key, bytes) in &instrument.originals {
                        position += 1;
                        if !services.attach(&open.capture, position, key, bytes) {
                            break;
                        }
                    }
                    services
                        .recover_capture(handle, run)
                        .filter(|state| state.finalized.is_none())
                        .and_then(|state| {
                            let keys = state
                                .attachments
                                .iter()
                                .map(|attachment| attachment.key.as_str())
                                .collect::<Vec<_>>();
                            services.finalize_interrupted(
                                &state.capture,
                                state.last_position,
                                &keys,
                            )
                        })
                        .inspect(|_| capture = CaptureSeal::Interrupted)
                }
                None => None,
            };
            if let Some(finalized) = finalized {
                let retained = finalized
                    .original_artifacts
                    .iter()
                    .map(|original| original.attachment.key.as_str())
                    .collect::<BTreeSet<_>>();
                let mut flows = Vec::new();
                for step in &current.steps {
                    for flow in &step.flows {
                        let (Some(id), None) = (flow.flow_id, &flow.original) else {
                            continue;
                        };
                        let Ok((key, _)) = original_identity(step, flow, id) else {
                            continue;
                        };
                        if retained.contains(key.as_str()) {
                            flows.push((step.number, id));
                        }
                    }
                }
                if !flows.is_empty() {
                    originals_linked = services.link_originals(self, handle, run, &flows);
                }
            }
        }
        Ok(Some(RecoveryQuery {
            observed_at: instrument.observed_at,
            units_left: instrument.units_left,
            live_jobs: instrument.live_jobs,
            capture,
            originals_linked,
            import_leftovers,
        }))
    }

    fn reconcile_run_inner(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        authority: Option<&dyn RecoveryServices>,
    ) -> Result<RunReconciliation> {
        let _turn = self.await_reconcile_turn(run)?;
        // A live execution writer holds this lease across every adapter call.
        // Recovery never waits on it unboundedly and never guesses: a live
        // owner past BUSY_TIMEOUT is a typed conflict (`CONFLICTING_RUN`),
        // while process death releases the kernel lease before this proceeds.
        let _lease = self
            .await_execution_lease(run, BUSY_TIMEOUT)?
            .ok_or(StoreError::Conflict)?;
        self.reconcile_leased(scope, run, authority)
    }

    /// Every entry that reaches [`Self::reconcile_leased`] (reconcile and
    /// cancel) takes this run's reconciliation turn first, then the
    /// execution lease, and drops them in reverse order (locals drop in
    /// reverse declaration order).
    ///
    /// Concurrent reconciliation of one run is serialized, not refused: a
    /// later reconciler or canceller waits for the earlier one to finish and
    /// then replays its committed result (`committed: false`), so two
    /// operators running `scourge run reconcile` or `run cancel` together
    /// both succeed and leave one `run.reconcile` record. Only a live
    /// execution writer, which never takes the turn, can still make the
    /// bounded lease wait end in `CONFLICTING_RUN`. A turn holder's waits are
    /// all bounded (`BUSY_TIMEOUT`, or a cancel's caller-supplied `wait`), so
    /// the queue drains. Every SQLite write these entries make for the run,
    /// including cancel's durable request, happens under the turn, so they
    /// never race one another on the database write lock; no write
    /// transaction is open across Investigation or instrument calls.
    fn await_reconcile_turn(&self, run: &RunId) -> Result<crate::preflight::RunLease> {
        self.execution_locks()?
            .await_reconcile_turn(run)
            .map_err(|_| StoreError::ConnectionSettings)
    }

    /// Wait up to `wait` for the run's execution lease. `None` means a live
    /// execution writer still held it when the wait ended. Callers hold the
    /// reconciliation turn ([`Self::await_reconcile_turn`]).
    fn await_execution_lease(
        &self,
        run: &RunId,
        wait: Duration,
    ) -> Result<Option<crate::preflight::RunLease>> {
        let until = Instant::now() + wait;
        let locks = self.execution_locks()?;
        loop {
            match locks.acquire_recovery(run) {
                Ok(lease) => return Ok(Some(lease)),
                Err(crate::preflight::LockError::Busy) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(crate::preflight::LockError::Busy) => return Ok(None),
                Err(crate::preflight::LockError::Unsafe) => {
                    return Err(StoreError::ConnectionSettings);
                }
            }
        }
    }

    /// Request cancellation of one accepted run, observe whether its work
    /// stopped, then reconcile what remains (plan §7.7). This sends no
    /// target traffic and never creates or retries a run.
    ///
    /// The request is durable: the `cancel_requested` flag fences every new
    /// step intent, so a live verifier stops at its next step boundary.
    /// Termination is observed, never assumed. It is
    /// [`JobTermination::Stopped`] only when no verifier holds the run's
    /// execution lease and every step intent has the instrument's recorded
    /// outcome. A step intent without an outcome means a send whose
    /// instrument-side state nothing here can observe, so termination is
    /// [`JobTermination::Unknown`] and effects stay unknown.
    pub fn cancel_run(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        wait: Duration,
    ) -> Result<RunCancellation> {
        self.cancel_run_inner(scope, run, wait, None)
    }

    /// [`Self::cancel_run`] whose reconciliation may use qualified
    /// Investigation authority, as [`Self::reconcile_run_with_evidence`].
    pub fn cancel_run_with_evidence(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        wait: Duration,
        evidence: &Evidence,
        teapot: &Teapot,
    ) -> Result<RunCancellation> {
        self.cancel_run_inner(scope, run, wait, Some(&LiveRecovery { evidence, teapot }))
    }

    #[cfg(test)]
    pub(crate) fn cancel_run_with_services(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        wait: Duration,
        services: &dyn RecoveryServices,
    ) -> Result<RunCancellation> {
        self.cancel_run_inner(scope, run, wait, Some(services))
    }

    fn cancel_run_inner(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        wait: Duration,
        authority: Option<&dyn RecoveryServices>,
    ) -> Result<RunCancellation> {
        // The turn comes before the durable cancel request (bn-2a7c). Every
        // reconcile-path write to this run then happens under the turn, so a
        // reconciler that is descheduled inside its short write transaction
        // makes this cancel queue on the turn (no deadline) instead of
        // exhausting SQLite's busy timeout and failing `Busy`. The fence still
        // lands before the bounded wait for a live verifier below; queuing
        // can delay it only behind another turn holder, whose waits are all
        // bounded, and a reconciler ahead of us finalizes the run anyway.
        let _turn = self.await_reconcile_turn(run)?;
        let newly_requested = self.request_cancel(scope, run)?;
        let Some(_lease) = self.await_execution_lease(run, wait)? else {
            return Ok(RunCancellation {
                newly_requested,
                termination: JobTermination::Running,
                unobserved_steps: Vec::new(),
                reconciliation: None,
                run: exact_recovery_acceptance(&self.db, Some(scope), run)?
                    .acceptance
                    .run,
            });
        };
        // No verifier can write to this run while the lease is held, and the
        // fence refuses any later step intent. What is durable now is final.
        let mut unobserved_steps = exact_recovery_acceptance(&self.db, Some(scope), run)?
            .acceptance
            .run
            .steps
            .iter()
            .filter(|step| step.effects.is_none())
            .map(|step| step.number)
            .collect::<Vec<_>>();
        let reconciliation = self.reconcile_leased(scope, run, authority)?;
        // Only an authenticated refusal recorded before dispatch can settle
        // such a step: it establishes that nothing was sent.
        unobserved_steps.retain(|number| {
            reconciliation
                .acceptance
                .run
                .steps
                .iter()
                .find(|step| step.number == *number)
                .is_none_or(|step| matches!(step.effects, None | Some(Effect::Unknown)))
        });
        let termination = if unobserved_steps.is_empty() {
            JobTermination::Stopped
        } else {
            JobTermination::Unknown
        };
        Ok(RunCancellation {
            newly_requested,
            termination,
            unobserved_steps,
            run: reconciliation.acceptance.run.clone(),
            reconciliation: Some(reconciliation),
        })
    }

    /// Record the operator's disposition of a finalized run whose effects are
    /// still unknown, and release its conflict claims (plan §7.5). This
    /// sends no target traffic, never rewrites the run's effects, steps or
    /// cleanup, and is idempotent by run: a repeat returns the stored
    /// disposition and writes nothing. A run that is not finalized, or whose
    /// effects are established, is refused with nothing written; a live
    /// verifier holding the run is a conflict.
    pub fn dispose_run(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        actor: &WireText,
        reason: &WireText,
    ) -> Result<RunDisposal> {
        let _turn = self.await_reconcile_turn(run)?;
        let _lease = self
            .await_execution_lease(run, BUSY_TIMEOUT)?
            .ok_or(StoreError::Conflict)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = exact_recovery_acceptance(&tx, Some(scope), run)?
            .acceptance
            .run;
        if let Some(disposition) = run_disposition(&tx, run)? {
            return Ok(RunDisposal::Disposed {
                disposition,
                newly_disposed: false,
                released: Vec::new(),
                run: current,
            });
        }
        if current.state != RunState::Finalized {
            return Ok(RunDisposal::Refused {
                refusal: DisposalRefusal::NotFinalized,
                run: current,
            });
        }
        // The derivation every reader applies (list, show, status, next,
        // engagement close), not the stored column alone.
        if !super::read::run_attention(&tx, &scope.engagement)?
            .unknown_effects
            .contains(run)
        {
            return Ok(RunDisposal::Refused {
                refusal: DisposalRefusal::EffectsEstablished,
                run: current,
            });
        }
        let released = super::conflict_keys(&tx, run)?.into_iter().collect();
        super::release_conflict_rows(&tx, run)?;
        let revision = super::advance(&tx, RUN_DISPOSE, run.as_str())?;
        let disposition = RunDisposition {
            run_id: run.clone(),
            actor: actor.clone(),
            reason: reason.clone(),
            disposed_at: Timestamp::now_utc(),
            revision,
        };
        one(tx.execute(
            "INSERT INTO run_dispositions (run_id, actor, reason, disposed_at, revision)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run.as_str(),
                disposition.actor.as_str(),
                disposition.reason.as_str(),
                disposition.disposed_at.as_str(),
                i64::try_from(revision).map_err(|_| StoreError::CounterRange)?,
            ],
        )?)?;
        tx.commit()?;
        Ok(RunDisposal::Disposed {
            disposition,
            newly_disposed: true,
            released,
            run: current,
        })
    }

    /// Record why the run's acquisition failed (bn-1hxx). The first failure
    /// recorded for a run is kept: a repeat writes nothing and returns the
    /// stored row. The cause must be a variant path (identifiers joined by
    /// dots), which the schema also enforces.
    pub fn record_acquisition_failure(
        &mut self,
        run: &RunId,
        cause: &str,
        code: crate::wire::ErrorCode,
    ) -> Result<RunAcquisitionFailure> {
        if cause.is_empty()
            || cause.len() > 256
            || !cause.starts_with(|c: char| c.is_ascii_uppercase())
            || !cause
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            return Err(StoreError::Conflict);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(stored) = run_acquisition_failure(&tx, run)? {
            return Ok(stored);
        }
        let revision = super::advance(&tx, RUN_ACQUISITION_FAILURE, run.as_str())?;
        let failure = RunAcquisitionFailure {
            run_id: run.clone(),
            cause: cause.to_owned(),
            code,
            recorded_at: Timestamp::now_utc(),
            revision,
        };
        one(tx.execute(
            "INSERT INTO run_acquisition_failures (run_id, cause, code, recorded_at, revision)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run.as_str(),
                failure.cause,
                failure.code.as_str(),
                failure.recorded_at.as_str(),
                i64::try_from(revision).map_err(|_| StoreError::CounterRange)?,
            ],
        )?)?;
        tx.commit()?;
        Ok(failure)
    }

    /// Durably flag the run for cancellation. A finalized run has nothing
    /// left to start and keeps its flags.
    pub(super) fn request_cancel(&mut self, scope: &RequestScope, run: &RunId) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exact = exact_recovery_acceptance(&tx, Some(scope), run)?;
        let current = &exact.acceptance.run;
        if current.state == RunState::Finalized || current.flags.contains(&RunFlag::CancelRequested)
        {
            return Ok(false);
        }
        super::mark_cancel_requested(&tx, run)?;
        commit(tx, RUN_CANCEL, run.as_str())?;
        Ok(true)
    }

    fn reconcile_leased(
        &mut self,
        scope: &RequestScope,
        run: &RunId,
        authority: Option<&dyn RecoveryServices>,
    ) -> Result<RunReconciliation> {
        // Investigation can take seconds. Authenticate while the kernel
        // recovery lease excludes product writers, but before opening the
        // SQLite write transaction. The transaction reloads the exact row.
        let query = match authority {
            Some(services) => self.observe_interrupted(scope, run, services)?,
            None => None,
        };
        let authenticated_refusal =
            authority.and_then(|services| services.authenticate_refusal(&self.db, run));
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut exact = exact_recovery_acceptance(&tx, Some(scope), run)?;
        let mut update = exact.acceptance.run.clone();
        let already_reconciled = super::reconciled_run(&tx, run)?;
        let steps_changed = if exact.trusted_evidence {
            project_recovery_steps(&tx, &mut update, authenticated_refusal.as_ref())?
        } else {
            false
        };
        let effects = if exact.trusted_evidence {
            recovery_effect(&update)
        } else {
            // Pre-v15 rows share the historical writer lane with a former
            // public API. Their step claims are retained for audit only.
            Effect::Unknown
        };

        // A bare untrusted declaration has no authenticated refusal or exact
        // send record and stays untouched. Once the exact production capture
        // is durable, even a capture-to-first-intent crash must transfer
        // ownership monotonically to recovery: finalize it unknown and record
        // run.reconcile so no later preparation or writer can resume it.
        let mut changed = steps_changed;
        let trusted_empty_fence =
            exact.trusted_evidence && update.steps.is_empty() && !already_reconciled;
        if trusted_empty_fence
            || !update.steps.is_empty()
                && (update.state != RunState::Finalized || update.effects != effects)
        {
            update.state = RunState::Finalized;
            update.effects = effects;
            if !update.flags.contains(&RunFlag::ReconciliationRequired) {
                update.flags.push(RunFlag::ReconciliationRequired);
            }
            changed = true;
        }

        let (revision, recorded) = if changed {
            if steps_changed {
                for step in &update.steps {
                    put_step(&tx, run, step)?;
                }
            }
            let valid = if trusted_empty_fence {
                validate_trusted_empty_recovery_update(&tx, &update)?
            } else if exact.trusted_evidence {
                validate_run_update(&tx, &update)?
            } else {
                validate_untrusted_recovery_update(&tx, &update)?
            };
            if !valid {
                return Err(StoreError::Conflict);
            }
            insert_run(&tx, &update)?;
            if effects != Effect::Unknown && conflicts_resolved(&tx, run)? {
                super::release_conflict_rows(&tx, run)?;
            }
            if let Some(query) = &query {
                insert_recovery_query(&tx, run, query)?;
            }
            let recorded = recorded_query(&tx, run, super::MIGRATIONS.len())?;
            (commit(tx, RUN_RECONCILE, run.as_str())?, recorded)
        } else {
            let revision = super::run_metadata_revision(&tx, run)?
                .map(|(revision, _)| revision)
                .ok_or(StoreError::Integrity)?;
            (revision, recorded_query(&tx, run, super::MIGRATIONS.len())?)
        };
        exact.acceptance.run = update;
        Ok(RunReconciliation {
            acceptance: exact.acceptance,
            capture_handle: exact.capture_handle,
            effects,
            committed: changed,
            revision,
            query: recorded,
        })
    }

    /// Attach a missing original from this run's finalized Investigation
    /// capture to an existing step flow and its existing cleanup projection.
    /// This recovery has no authority to initiate work or change outcomes.
    pub fn recover_flow_original(
        &mut self,
        evidence: &Evidence,
        handle: &CaptureHandle,
        run: &RunId,
        step_number: u64,
        flow_id: u64,
    ) -> Result<()> {
        let step = stored_step(&self.db, run, step_number)?.ok_or(StoreError::SelectorNotFound)?;
        let flow = recorded_flow(&step, flow_id)?;
        original_identity(&step, flow, flow_id)?;
        let finalized = self.linkable_capture(evidence, handle, run)?;
        self.link_flow_original(evidence, &finalized, run, step_number, flow_id)
    }

    /// [`Self::recover_flow_original`] for many flows of one run, with the
    /// run's experiment and the capture's inventory read once for the whole
    /// set instead of once per flow (bn-txc2: an 80-round run's 960 originals
    /// each re-read the 977-item inventory, so linking took minutes). Every
    /// flow still gets its own exact checks: its step, flow and attachment
    /// key, exactly one inventory entry with that key, and a read of the
    /// original whose artifact reference, size, digest and decoded
    /// completeness must match. The outer error means nothing could be
    /// linked; otherwise there is one outcome per flow, in order.
    pub fn recover_flow_originals(
        &mut self,
        evidence: &Evidence,
        handle: &CaptureHandle,
        run: &RunId,
        flows: &[(u64, u64)],
    ) -> Result<Vec<Result<()>>> {
        let finalized = self.linkable_capture(evidence, handle, run)?;
        Ok(flows
            .iter()
            .map(|&(step, flow)| self.link_flow_original(evidence, &finalized, run, step, flow))
            .collect())
    }

    /// The run's finalized capture, read once from Investigation after
    /// checking the run's retained experiment.
    fn linkable_capture(
        &self,
        evidence: &Evidence,
        handle: &CaptureHandle,
        run: &RunId,
    ) -> Result<Finalized> {
        let experiment = linked_experiment(&self.db, &load_run(&self.db, run)?)?;
        if evidence
            .describe(&experiment.artifact_id)
            .map_err(|_| StoreError::Integrity)?
            .reference
            != experiment
        {
            return Err(StoreError::Integrity);
        }
        let state = evidence
            .recover_for_run(handle, run)
            .map_err(|_| StoreError::Integrity)?;
        state.finalized.ok_or(StoreError::Conflict)
    }

    /// Link one flow's original from `finalized`, the capture
    /// [`Self::linkable_capture`] read for this run.
    fn link_flow_original(
        &mut self,
        evidence: &Evidence,
        finalized: &Finalized,
        run: &RunId,
        step_number: u64,
        flow_id: u64,
    ) -> Result<()> {
        let step = stored_step(&self.db, run, step_number)?.ok_or(StoreError::SelectorNotFound)?;
        let flow = recorded_flow(&step, flow_id)?;
        let (key, cleanup) = original_identity(&step, flow, flow_id)?;
        let mut originals = finalized
            .original_artifacts
            .iter()
            .filter(|original| original.attachment.key == key);
        let original = originals.next().ok_or(StoreError::SelectorNotFound)?;
        if originals.next().is_some() {
            return Err(StoreError::Integrity);
        }
        let read = evidence
            .read(&original.artifact.artifact_id)
            .map_err(|_| StoreError::Integrity)?;
        if read.artifact.reference != original.artifact
            || read.artifact.size_bytes != original.attachment.size_bytes
            || original.artifact.digest != original.attachment.digest
            || decode_retained_flow(&read.bytes, flow_id)
                .map_err(|_| StoreError::Integrity)?
                .retained_response()
                .completeness
                != flow.completeness
        {
            return Err(StoreError::Integrity);
        }
        self.attach_verified_original(run, &step, flow_id, cleanup, &original.artifact)
    }

    fn attach_verified_original(
        &mut self,
        run: &RunId,
        observed: &RunStep,
        flow_id: u64,
        cleanup: Option<(u64, CleanupObjectRole)>,
        artifact: &Artifact,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_unbound_import_key(&tx, run)?;
        let stored = stored_step(&tx, run, observed.number)?.ok_or(StoreError::SelectorNotFound)?;
        let mut expected = observed.clone();
        expected.flows.clone_from(&stored.flows);
        if expected != stored || !original_enrichment(&observed.flows, &stored.flows) {
            return Err(StoreError::Conflict);
        }
        let flow = recorded_flow(&stored, flow_id)?;
        if original_identity(&stored, flow, flow_id)?.1 != cleanup {
            return Err(StoreError::Conflict);
        }

        let mut linked = stored.clone();
        attach_original(&mut linked.flows, flow, artifact)?;
        if linked != stored {
            one(tx.execute(
                "UPDATE run_steps SET flow_refs=?1 WHERE run_id=?2 AND number=?3 AND flow_refs=?4",
                params![
                    json(&linked.flows)?,
                    run.as_str(),
                    stored.number.to_string(),
                    json(&stored.flows)?
                ],
            )?)?;
        }
        let cleanup_updated = if let Some((round, object)) = cleanup {
            recover_cleanup_original(&tx, run, &stored, flow, artifact, round, object)?
        } else {
            false
        };
        if linked == stored && !cleanup_updated {
            return Ok(());
        }
        commit(tx, "run.original.recover", run.as_str())?;
        Ok(())
    }
}

fn insert_recovery_query(
    tx: &rusqlite::Connection,
    run: &RunId,
    query: &RecoveryQuery,
) -> Result<()> {
    let units_left = query
        .units_left
        .map(i64::try_from)
        .transpose()
        .map_err(|_| StoreError::CounterRange)?;
    let live_jobs = query.live_jobs.as_ref().map(json).transpose()?;
    let count = |value: u64| i64::try_from(value).map_err(|_| StoreError::CounterRange);
    let leftovers = query
        .import_leftovers
        .map(|left| {
            Ok::<_, StoreError>((
                count(left.removed)?,
                count(left.bytes)?,
                count(left.of_capture)?,
            ))
        })
        .transpose()?;
    one(tx.execute(
        "INSERT INTO run_recovery_queries
             (run_id, observed_at, units_left, live_jobs, capture, originals_linked,
              leftovers_removed, leftovers_bytes, leftovers_of_capture)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            run.as_str(),
            query.observed_at.as_str(),
            units_left,
            live_jobs,
            tag(query.capture)?,
            count(query.originals_linked)?,
            leftovers.map(|left| left.0),
            leftovers.map(|left| left.1),
            leftovers.map(|left| left.2),
        ],
    )?)
}

/// The operator's disposition of the run, if one is recorded. The caller
/// checks the schema has `run_dispositions` ([`DISPOSITION_SCHEMA_VERSION`]).
pub(super) fn run_disposition(
    db: &rusqlite::Connection,
    run: &RunId,
) -> Result<Option<RunDisposition>> {
    let row: Option<(String, String, String, i64)> = db
        .query_row(
            "SELECT actor, reason, disposed_at, revision FROM run_dispositions WHERE run_id=?1",
            [run.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    row.map(|(actor, reason, disposed_at, revision)| {
        Ok(RunDisposition {
            run_id: run.clone(),
            actor: actor.parse().map_err(|_| StoreError::Decode)?,
            reason: reason.parse().map_err(|_| StoreError::Decode)?,
            disposed_at: disposed_at.parse().map_err(|_| StoreError::Decode)?,
            revision: u64::try_from(revision).map_err(|_| StoreError::Decode)?,
        })
    })
    .transpose()
}

/// Why the run's acquisition failed, if recorded. The caller checks the
/// schema has `run_acquisition_failures`
/// ([`ACQUISITION_FAILURE_SCHEMA_VERSION`]).
pub(super) fn run_acquisition_failure(
    db: &rusqlite::Connection,
    run: &RunId,
) -> Result<Option<RunAcquisitionFailure>> {
    let row: Option<(String, String, String, i64)> = db
        .query_row(
            "SELECT cause, code, recorded_at, revision FROM run_acquisition_failures
             WHERE run_id=?1",
            [run.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    row.map(|(cause, code, recorded_at, revision)| {
        Ok(RunAcquisitionFailure {
            run_id: run.clone(),
            cause,
            code: code.try_into().map_err(|_| StoreError::Decode)?,
            recorded_at: recorded_at.parse().map_err(|_| StoreError::Decode)?,
            revision: u64::try_from(revision).map_err(|_| StoreError::Decode)?,
        })
    })
    .transpose()
}

/// The recovery query recorded for a run, if any. `schema_version` is the
/// store's: one opened before migration 19 has no query, and one opened
/// before migration 24 has no import leftovers.
pub(super) fn recorded_query(
    db: &rusqlite::Connection,
    run: &RunId,
    schema_version: usize,
) -> Result<Option<RecoveryQuery>> {
    type Leftovers = (Option<i64>, Option<i64>, Option<i64>);
    type Row = (String, Option<i64>, Option<String>, String, i64, Leftovers);
    let leftovers = if schema_version < SEALED_CAPTURE_SCHEMA_VERSION {
        "NULL, NULL, NULL"
    } else {
        "leftovers_removed, leftovers_bytes, leftovers_of_capture"
    };
    let row: Option<Row> = db
        .query_row(
            &format!(
                "SELECT observed_at, units_left, live_jobs, capture, originals_linked, {leftovers}
                 FROM run_recovery_queries WHERE run_id=?1"
            ),
            [run.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    (row.get(5)?, row.get(6)?, row.get(7)?),
                ))
            },
        )
        .optional()?;
    let count = |value: i64| u64::try_from(value).map_err(|_| StoreError::Decode);
    row.map(
        |(observed_at, units_left, live_jobs, capture, linked, leftovers)| {
            Ok(RecoveryQuery {
                observed_at: observed_at.try_into().map_err(|_| StoreError::Decode)?,
                units_left: units_left
                    .map(u64::try_from)
                    .transpose()
                    .map_err(|_| StoreError::Decode)?,
                live_jobs: live_jobs
                    .map(|value| json_value::<Vec<u64>>(&value))
                    .transpose()?,
                capture: serde_json::from_value(serde_json::Value::String(capture))
                    .map_err(|_| StoreError::Decode)?,
                originals_linked: u64::try_from(linked).map_err(|_| StoreError::Decode)?,
                import_leftovers: match leftovers {
                    (None, None, None) => None,
                    (Some(removed), Some(bytes), Some(of_capture)) => Some(ImportLeftovers {
                        removed: count(removed)?,
                        bytes: count(bytes)?,
                        of_capture: count(of_capture)?,
                    }),
                    _ => return Err(StoreError::Decode),
                },
            })
        },
    )
    .transpose()
}

fn validate_untrusted_recovery_update(
    db: &rusqlite::Connection,
    update: &crate::domain::Run,
) -> Result<bool> {
    let mut expected = load_run(db, &update.id)?;
    expected.state = RunState::Finalized;
    expected.effects = Effect::Unknown;
    if !expected.flags.contains(&RunFlag::ReconciliationRequired) {
        expected.flags.push(RunFlag::ReconciliationRequired);
    }
    Ok(&expected == update)
}

fn validate_trusted_empty_recovery_update(
    db: &rusqlite::Connection,
    update: &crate::domain::Run,
) -> Result<bool> {
    let mut expected = load_run(db, &update.id)?;
    if !expected.steps.is_empty() {
        return Ok(false);
    }
    expected.state = RunState::Finalized;
    expected.effects = Effect::Unknown;
    if !expected.flags.contains(&RunFlag::ReconciliationRequired) {
        expected.flags.push(RunFlag::ReconciliationRequired);
    }
    Ok(&expected == update)
}

struct ExactRecovery {
    acceptance: RunAcceptance,
    capture_handle: Option<CaptureHandle>,
    trusted_evidence: bool,
}

/// Rebuild the exact request acceptance and its recovery context in the
/// caller's transaction. The canonical request bytes, digest, key, run and
/// optional workspace scope must all agree before any outcome is considered.
fn exact_recovery_acceptance(
    db: &rusqlite::Connection,
    scope: Option<&RequestScope>,
    run: &RunId,
) -> Result<ExactRecovery> {
    type ContextRow = (String, String, Option<String>, bool, String, String);
    let row: ContextRow = db
        .query_row(
            "SELECT rr.request_key, rr.input_digest, rr.capture_handle, rr.trusted_evidence,
                    q.engagement_id, q.binding
             FROM run_recovery rr
             JOIN request_keys q ON q.key=rr.request_key AND q.run_id=rr.run_id
             JOIN runs r ON r.id=rr.run_id AND r.request_key=rr.request_key
             WHERE rr.run_id=?1
               AND NOT EXISTS (
                   SELECT 1 FROM request_keys other
                   WHERE other.run_id=rr.run_id AND other.key<>rr.request_key
               )",
            [run.as_str()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?
        .ok_or(StoreError::SelectorNotFound)?;
    if scope
        .is_some_and(|scope| row.4 != scope.engagement.as_str() || row.5 != scope.binding.as_str())
    {
        return Err(StoreError::SelectorNotFound);
    }
    let key = RequestKey::try_from(row.0).map_err(|_| StoreError::Integrity)?;
    let stored = stored_request(db, &key)?.ok_or(StoreError::Integrity)?;
    let input = stored.verify()?;
    let canonical = input.to_bytes().map_err(|_| StoreError::Integrity)?;
    if crate::canonical::Sha256Digest::of(&canonical).as_str() != row.1
        || !stored.in_scope(&RequestScope::new(
            row.4.parse().map_err(|_| StoreError::Integrity)?,
            row.5.parse().map_err(|_| StoreError::Integrity)?,
        ))
    {
        return Err(StoreError::Integrity);
    }
    let acceptance = acceptance(db, &key, &stored)?;
    if acceptance.run.id != *run || acceptance.run.request_key != key {
        return Err(StoreError::Conflict);
    }
    let capture_handle = row
        .2
        .map(|handle| handle.parse().map_err(|_| StoreError::Integrity))
        .transpose()?;
    Ok(ExactRecovery {
        acceptance,
        capture_handle,
        trusted_evidence: row.3,
    })
}

/// Establish the aggregate only from exact per-step durable records. A digest
/// match is deliberately irrelevant. A flow claimed by another run in the
/// workspace store is conflicting evidence, not a basis for attribution.
fn recovery_effect(run: &crate::domain::Run) -> Effect {
    if run.steps.is_empty() {
        return Effect::Unknown;
    }
    let mut aggregate = Effect::None;
    for step in &run.steps {
        if step.instrument_reference.as_ref().map(WireText::as_str) == Some("sent:no-flow")
            || step.flows.iter().any(|flow| flow.flow_id.is_none())
        {
            return Effect::Unknown;
        }
        match step.effects {
            None | Some(Effect::Unknown) => aggregate = Effect::Unknown,
            Some(Effect::None) => {}
            Some(Effect::Observed) => {
                if aggregate != Effect::Unknown {
                    aggregate = Effect::Observed;
                }
            }
        }
    }
    aggregate
}

/// Validate and monotonically project exact service outcomes already bound to
/// this run and step. `flow:N` establishes a send, a private `refusal:DIGEST`
/// receipt can establish a qualified pre-dispatch refusal, and
/// `sent:no-flow` and `dispatch:` establish neither effect nor absence. Historical
/// `not-sent` words remain unauthoritative. Matching prose or an exit code
/// never enters this decision.
fn project_recovery_steps(
    db: &rusqlite::Connection,
    run: &mut crate::domain::Run,
    authenticated_refusal: Option<&AuthenticatedPreDispatchRefusal>,
) -> Result<bool> {
    let mut changed = false;
    let mut claimed_ids = BTreeSet::new();
    let run_id = run.id.clone();
    let request_key = run.request_key.clone();
    for step in &mut run.steps {
        let mut step_flow_ids = BTreeSet::new();
        let reference = step.instrument_reference.as_ref().map(WireText::as_str);
        let dispatch_failure = reference.is_some_and(|value| value.starts_with("dispatch:"));
        if dispatch_failure && step.effects != Some(Effect::Unknown) {
            return Err(StoreError::Conflict);
        }
        let reference_flow = match reference {
            Some(reference) if reference.starts_with("flow:") => Some(
                reference
                    .strip_prefix("flow:")
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|id| *id > 0)
                    .ok_or(StoreError::Conflict)?,
            ),
            Some("not-sent" | "sent:no-flow") | None => None,
            Some(reference) if dispatch_failure || reference.starts_with("refusal:") => {
                let (_, encoded) = reference.split_once(':').ok_or(StoreError::Conflict)?;
                Sha256Digest::try_from(encoded.to_owned()).map_err(|_| StoreError::Conflict)?;
                None
            }
            Some(_) => return Err(StoreError::Conflict),
        };
        let typed_refusal = match reference.and_then(|value| value.strip_prefix("refusal:")) {
            Some(_) => load_pre_dispatch_refusal(
                db,
                &run_id,
                &request_key,
                step,
                reference.ok_or(StoreError::Conflict)?,
                authenticated_refusal,
            )?,
            None => None,
        };
        if let Some(id) = reference_flow
            && (step.flow_id_floor.is_some_and(|floor| id <= floor) || !claimed_ids.insert(id))
        {
            return Err(StoreError::Conflict);
        }
        let mut has_missing = false;
        for flow in &step.flows {
            let Some(id) = flow.flow_id else {
                if flow.completeness != crate::wire::Completeness::Missing
                    || flow.original.is_some()
                    || flow.decoder.is_some()
                {
                    return Err(StoreError::Conflict);
                }
                has_missing = true;
                continue;
            };
            if id == 0
                || step.flow_id_floor.is_some_and(|floor| id <= floor)
                || !step_flow_ids.insert(id)
                || (reference_flow != Some(id) && !claimed_ids.insert(id))
            {
                return Err(StoreError::Conflict);
            }
        }

        match step.effects {
            None => {
                if reference.is_some()
                    || !step.flows.is_empty()
                        && !authenticated_partial_cleanup_step(db, &run.id, step)?
                {
                    return Err(StoreError::Conflict);
                }
            }
            Some(Effect::Unknown) => {
                if has_missing || reference == Some("sent:no-flow") || dispatch_failure {
                    // An unresolved action stays unknown even when another
                    // action in the same step retained a flow.
                } else if reference_flow.is_some() || !step.flows.is_empty() {
                    step.effects = Some(Effect::Observed);
                    changed = true;
                } else if typed_refusal.is_some() {
                    if !step.flows.is_empty() {
                        return Err(StoreError::Conflict);
                    }
                    step.effects = Some(Effect::None);
                    changed = true;
                } else if reference.is_some_and(|value| value.starts_with("refusal:")) {
                    // A crash before the service-issued original was linked,
                    // or a locally seeded reference without that linkage,
                    // proves nothing and stays Unknown.
                } else if !matches!(reference, Some("not-sent" | "sent:no-flow") | None) {
                    return Err(StoreError::Conflict);
                }
            }
            Some(Effect::None) => {
                if typed_refusal.is_none() || !step.flows.is_empty() || has_missing {
                    return Err(StoreError::Conflict);
                }
            }
            Some(Effect::Observed) => {
                if has_missing
                    || reference.is_none()
                    || (reference_flow.is_none() && step.flows.is_empty())
                    || reference == Some("sent:no-flow")
                    || typed_refusal.is_some()
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
    }

    if !claimed_ids.is_empty() {
        let mut rows = db.prepare("SELECT s.flow_refs FROM run_steps s WHERE s.run_id<>?1")?;
        let other = rows.query_map([run.id.as_str()], |row| row.get::<_, String>(0))?;
        for flows in other {
            for flow in json_value::<Vec<Flow>>(&flows?)? {
                if flow.flow_id.is_some_and(|id| claimed_ids.contains(&id)) {
                    return Err(StoreError::Conflict);
                }
            }
        }
        let mut references = db.prepare(
            "SELECT s.instrument_reference FROM run_steps s
             WHERE s.run_id<>?1 AND s.instrument_reference GLOB 'flow:*'",
        )?;
        for reference in references.query_map([run.id.as_str()], |row| row.get::<_, String>(0))? {
            if reference?
                .strip_prefix("flow:")
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|id| claimed_ids.contains(&id))
            {
                return Err(StoreError::Conflict);
            }
        }
    }
    Ok(changed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredPreDispatchRefusal {
    receipt_digest: String,
    reference: String,
    run_id: String,
    request_key: String,
    step_number: String,
    step: String,
    request_digest: String,
    action_index: i64,
    argv_digest: String,
    instrument_digest: String,
    target_digest: String,
    lookup_digest: String,
    source_commit: String,
    binary_digest: String,
    engine_instance: String,
    project_id: String,
    reason: String,
    capture_handle: String,
    attachment_key: String,
    attachment_position: i64,
    attachment_request_digest: String,
    artifact_id: String,
    artifact_digest: String,
    authority_original: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct AuthenticatedPreDispatchRefusal {
    stored: StoredPreDispatchRefusal,
    refusal: PreDispatchRefusal,
}

pub(super) fn authenticate_pre_dispatch_refusal(
    db: &rusqlite::Connection,
    evidence: &Evidence,
    teapot: &Teapot,
    run_id: &RunId,
) -> Result<Option<AuthenticatedPreDispatchRefusal>> {
    let run = load_run(db, run_id)?;
    let mut candidates = run.steps.iter().filter_map(|step| {
        step.instrument_reference
            .as_ref()
            .and_then(|reference| reference.as_str().strip_prefix("refusal:"))
            .map(|digest| (step, digest))
    });
    let Some((step, receipt_digest)) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some() {
        return Ok(None);
    }
    let Some(stored) =
        stored_pre_dispatch_refusal(db, receipt_digest, run_id, &run.request_key, step.number)?
    else {
        return Ok(None);
    };
    let Some(capture_handle) = stored.capture_handle.parse::<CaptureHandle>().ok() else {
        return Ok(None);
    };
    if !db.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM run_recovery
             WHERE run_id=?1 AND request_key=?2 AND capture_handle=?3
               AND trusted_evidence=1
        )",
        params![
            run_id.as_str(),
            run.request_key.as_str(),
            capture_handle.as_str()
        ],
        |row| row.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    let Ok(state) = evidence.recover_for_run(&capture_handle, run_id) else {
        return Ok(None);
    };
    let Some(finalized) = state.finalized else {
        return Ok(None);
    };
    if !finalized.missing_positions.is_empty() {
        return Ok(None);
    }
    let Some(start_original) = exact_original(&finalized.original_artifacts, "edit-surface-start")
    else {
        return Ok(None);
    };
    let Some(end_original) = exact_original(&finalized.original_artifacts, "edit-surface-end")
    else {
        return Ok(None);
    };
    let Some(refusal_original) = exact_original(
        &finalized.original_artifacts,
        stored.attachment_key.as_str(),
    ) else {
        return Ok(None);
    };
    let Ok(position) = u64::try_from(stored.attachment_position) else {
        return Ok(None);
    };
    let Some(attachment_request_digest) = stored
        .attachment_request_digest
        .parse::<Sha256Digest>()
        .ok()
    else {
        return Ok(None);
    };
    let Some(artifact_id) = stored.artifact_id.parse::<ArtifactId>().ok() else {
        return Ok(None);
    };
    let Some(artifact_digest) = stored.artifact_digest.parse::<Sha256Digest>().ok() else {
        return Ok(None);
    };
    if start_original.attachment.position >= end_original.attachment.position
        || end_original.attachment.position >= refusal_original.attachment.position
        || refusal_original.attachment.position != position
        || refusal_original.attachment.request_digest != attachment_request_digest
        || refusal_original.artifact.artifact_id != artifact_id
        || refusal_original.artifact.digest != artifact_digest
        || refusal_original.attachment.digest != artifact_digest
    {
        return Ok(None);
    }
    let Some(start_bytes) = read_original(evidence, start_original) else {
        return Ok(None);
    };
    let Some(end_bytes) = read_original(evidence, end_original) else {
        return Ok(None);
    };
    let Some(authority_bytes) = read_original(evidence, refusal_original) else {
        return Ok(None);
    };
    if authority_bytes != stored.authority_original {
        return Ok(None);
    }
    let Some(start) = decode_retained_refusal_instrument(&start_bytes, "edit-surface-start") else {
        return Ok(None);
    };
    let Some(end) = decode_retained_refusal_instrument(&end_bytes, "edit-surface-end") else {
        return Ok(None);
    };
    let Some(refusal) = refusal_from_authority(&authority_bytes, &start, &end, teapot) else {
        return Ok(None);
    };
    let expected_key = format!("pre-dispatch-refusal-{}", refusal.reference.as_str());
    if stored.attachment_key != expected_key
        || refusal_original.attachment.key != expected_key
        || refusal.start_observation_digest.as_ref() != Some(&start_original.artifact.digest)
        || refusal.end_observation_digest.as_ref() != Some(&end_original.artifact.digest)
        || !stored_matches_refusal(&stored, &refusal)
    {
        return Ok(None);
    }
    Ok(Some(AuthenticatedPreDispatchRefusal { stored, refusal }))
}

fn exact_original<'a>(originals: &'a [Original], key: &str) -> Option<&'a Original> {
    let mut matches = originals
        .iter()
        .filter(|original| original.attachment.key == key);
    let original = matches.next()?;
    matches.next().is_none().then_some(original)
}

fn read_original(evidence: &Evidence, original: &Original) -> Option<Vec<u8>> {
    let read = evidence.read(&original.artifact.artifact_id).ok()?;
    (read.artifact.reference == original.artifact
        && read.artifact.size_bytes == original.attachment.size_bytes
        && original.artifact.digest == original.attachment.digest
        && Sha256Digest::of(&read.bytes) == original.artifact.digest)
        .then_some(read.bytes)
}

fn stored_matches_refusal(stored: &StoredPreDispatchRefusal, refusal: &PreDispatchRefusal) -> bool {
    stored.receipt_digest == refusal.receipt_digest.as_str()
        && stored.reference == refusal.reference.as_str()
        && stored.run_id == refusal.run_id.as_str()
        && stored.request_key == refusal.request_key.as_str()
        && stored.step_number == refusal.step_number.to_string()
        && stored.step == refusal.step.as_str()
        && stored.request_digest == refusal.request_digest.as_str()
        && u64::try_from(stored.action_index).ok() == Some(refusal.action_index)
        && stored.argv_digest == refusal.argv_digest.as_str()
        && stored.instrument_digest == refusal.instrument_digest.as_str()
        && stored.target_digest == refusal.target_digest.as_str()
        && stored.lookup_digest == refusal.lookup_digest.as_str()
        && stored.source_commit == refusal.source_commit.as_str()
        && stored.binary_digest == refusal.binary_digest.as_str()
        && stored.engine_instance == refusal.engine_instance.as_str()
        && stored.project_id == refusal.project_id.as_str()
        && stored.reason == refusal.reason.as_str()
        && stored.artifact_digest == Sha256Digest::of(&refusal.authority_original).as_str()
}

fn load_pre_dispatch_refusal(
    db: &rusqlite::Connection,
    run: &RunId,
    request_key: &RequestKey,
    step: &RunStep,
    step_reference: &str,
    authenticated: Option<&AuthenticatedPreDispatchRefusal>,
) -> Result<Option<PreDispatchRefusal>> {
    let receipt_digest = step_reference
        .strip_prefix("refusal:")
        .ok_or(StoreError::Conflict)?;
    let Some(authenticated) = authenticated else {
        return Ok(None);
    };
    let stored = stored_pre_dispatch_refusal(db, receipt_digest, run, request_key, step.number)?;
    let refusal = &authenticated.refusal;
    if !refusal.validates()
        || stored.as_ref() != Some(&authenticated.stored)
        || refusal.run_id != *run
        || refusal.request_key != *request_key
        || refusal.step_number != step.number
        || refusal.step != step.step
        || refusal.request_digest != step.request_digest
        || refusal.receipt_digest.as_str() != receipt_digest
        || step.instrument_reference.as_ref().map(WireText::as_str) != Some(step_reference)
        || !step.flows.is_empty()
    {
        return Ok(None);
    }
    Ok(Some(refusal.clone()))
}

fn stored_pre_dispatch_refusal(
    db: &rusqlite::Connection,
    receipt_digest: &str,
    run: &RunId,
    request_key: &RequestKey,
    step_number: u64,
) -> Result<Option<StoredPreDispatchRefusal>> {
    db.query_row(
        "SELECT receipt_digest, reference, run_id, request_key, step_number,
                step, request_digest, action_index, argv_digest,
                instrument_digest, target_digest, lookup_digest,
                source_commit, binary_digest, engine_instance, project_id,
                reason, capture_handle, attachment_key, attachment_position,
                attachment_request_digest, artifact_id, artifact_digest,
                authority_original
           FROM run_pre_dispatch_refusals
          WHERE receipt_digest=?1 AND run_id=?2 AND request_key=?3
            AND step_number=?4",
        params![
            receipt_digest,
            run.as_str(),
            request_key.as_str(),
            step_number.to_string()
        ],
        |row| {
            Ok(StoredPreDispatchRefusal {
                receipt_digest: row.get(0)?,
                reference: row.get(1)?,
                run_id: row.get(2)?,
                request_key: row.get(3)?,
                step_number: row.get(4)?,
                step: row.get(5)?,
                request_digest: row.get(6)?,
                action_index: row.get(7)?,
                argv_digest: row.get(8)?,
                instrument_digest: row.get(9)?,
                target_digest: row.get(10)?,
                lookup_digest: row.get(11)?,
                source_commit: row.get(12)?,
                binary_digest: row.get(13)?,
                engine_instance: row.get(14)?,
                project_id: row.get(15)?,
                reason: row.get(16)?,
                capture_handle: row.get(17)?,
                attachment_key: row.get(18)?,
                attachment_position: row.get(19)?,
                attachment_request_digest: row.get(20)?,
                artifact_id: row.get(21)?,
                artifact_digest: row.get(22)?,
                authority_original: row.get(23)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn authenticated_partial_cleanup_step(
    db: &rusqlite::Connection,
    run: &RunId,
    step: &RunStep,
) -> Result<bool> {
    let Some(round) = super::frozen_cleanup_round(step) else {
        return Ok(false);
    };
    if step.instrument_reference.is_some() || step.effects.is_some() || step.flows.is_empty() {
        return Ok(false);
    }

    let mut retained = 0usize;
    for object in [CleanupObjectRole::Primary, CleanupObjectRole::Control] {
        let flows = step
            .flows
            .iter()
            .filter(|flow| super::cleanup_flow_role(flow) == Some(object))
            .cloned()
            .collect::<Vec<_>>();
        if flows.is_empty() {
            continue;
        }
        retained += flows.len();
        if flows
            .iter()
            .any(|flow| flow.original.is_some() || flow.decoder.is_some())
        {
            return Ok(false);
        }
        let Some(cleanup) = super::cleanup_object(db, run, round, object)? else {
            return Ok(false);
        };
        if cleanup.cleanup_step != Some(step.number)
            || cleanup.flow_id_floor != step.flow_id_floor
            || cleanup.effects.is_none()
        {
            return Ok(false);
        }
        if cleanup.flows.is_empty() {
            if cleanup.outcome != CleanupObjectOutcome::InFlight {
                return Ok(false);
            }
            let established = match cleanup.instrument_reference.as_ref().map(WireText::as_str) {
                Some("sent:no-flow") => flows.iter().any(|flow| flow.flow_id.is_none()),
                Some(reference) => reference
                    .strip_prefix("flow:")
                    .and_then(|id| id.parse::<u64>().ok())
                    .is_some_and(|id| flows.iter().any(|flow| flow.flow_id == Some(id))),
                None => false,
            };
            if !established {
                return Ok(false);
            }
        } else if cleanup.flows != flows {
            return Ok(false);
        }
    }
    Ok(retained == step.flows.len())
}

fn recorded_flow(step: &RunStep, id: u64) -> Result<&Flow> {
    if step.effects.is_none() || id == 0 || step.flow_id_floor.is_some_and(|floor| id <= floor) {
        return Err(StoreError::Conflict);
    }
    let mut matching = step.flows.iter().filter(|flow| flow.flow_id == Some(id));
    let flow = matching.next().ok_or(StoreError::SelectorNotFound)?;
    if matching.next().is_some() {
        return Err(StoreError::Integrity);
    }
    Ok(flow)
}

fn original_identity(
    step: &RunStep,
    flow: &Flow,
    id: u64,
) -> Result<(String, Option<(u64, CleanupObjectRole)>)> {
    let [prefix, round, name]: [&str; 3] = step
        .step
        .as_str()
        .split('.')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| StoreError::Conflict)?;
    let round_number = round.parse::<u64>().map_err(|_| StoreError::Conflict)?;
    if round != round_number.to_string() {
        return Err(StoreError::Conflict);
    }
    let round = round_number;
    let contract = RoundFlow::named(name);
    if prefix != "round"
        || contract.and_then(|contract| contract.step_number(round)) != Some(step.number)
    {
        return Err(StoreError::Conflict);
    }
    let suffix = flow
        .step
        .as_str()
        .strip_prefix(name)
        .and_then(|part| part.strip_prefix('.'))
        .ok_or(StoreError::Conflict)?;
    let (role, cleanup) = if contract == Some(RoundFlow::C) {
        let (object, role) = suffix.split_once('.').ok_or(StoreError::Conflict)?;
        // A removal's confirming read keeps its original under the plain
        // role's key, as `execute_step` attached it (bn-3e9a).
        let role = role.strip_prefix("read.").unwrap_or(role);
        let object = match object {
            "primary" => CleanupObjectRole::Primary,
            "control" => CleanupObjectRole::Control,
            _ => return Err(StoreError::Conflict),
        };
        (role, Some((round, object)))
    } else {
        (suffix, None)
    };
    if !matches!(role, "request" | "redirect" | "login" | "retry") {
        return Err(StoreError::Conflict);
    }
    Ok((flow_original_key(round, step.number, role, id), cleanup))
}

fn recover_cleanup_original(
    tx: &Transaction<'_>,
    run: &RunId,
    step: &RunStep,
    flow: &Flow,
    artifact: &Artifact,
    round: u64,
    object: CleanupObjectRole,
) -> Result<bool> {
    let stored =
        super::cleanup_object(tx, run, round, object)?.ok_or(StoreError::SelectorNotFound)?;
    if !cleanup_matches_step(&stored, step) {
        return Err(StoreError::Conflict);
    }
    let mut linked = stored.flows.clone();
    attach_original(&mut linked, flow, artifact)?;
    if linked == stored.flows {
        return Ok(false);
    }
    one(tx.execute(
        "UPDATE run_cleanup SET flow_refs=?1 WHERE run_id=?2 AND round=?3 AND object=?4 AND flow_refs=?5",
        params![json(&linked)?, run.as_str(), round.to_string(), tag(object)?, json(&stored.flows)?],
    )?)?;
    Ok(true)
}

/// The cleanup row and the `C` step it names agree on the step, the floor
/// and this object's flows. The row's request digest is not the step's: each
/// object binds its own one-action request, and the step binds the batch
/// (`rounds.rs`), so a live two-object step never has equal digests. Linking
/// after execution (`cleanup_bound_to_step`) binds them the same way.
fn cleanup_matches_step(cleanup: &RunCleanup, step: &RunStep) -> bool {
    let prefix = match cleanup.object {
        CleanupObjectRole::Primary => "C.primary.",
        CleanupObjectRole::Control => "C.control.",
    };
    let step_flows = step
        .flows
        .iter()
        .filter(|flow| flow.step.as_str().starts_with(prefix))
        .cloned()
        .collect::<Vec<_>>();
    cleanup.cleanup_step == Some(step.number)
        && cleanup.cleanup_request_digest.is_some()
        && cleanup.flow_id_floor == step.flow_id_floor
        && original_enrichment(&cleanup.flows, &step_flows)
}

fn attach_original(flows: &mut [Flow], flow: &Flow, artifact: &Artifact) -> Result<()> {
    let mut matching = flows.iter_mut().filter(|candidate| {
        candidate.step == flow.step
            && candidate.flow_id == flow.flow_id
            && candidate.completeness == flow.completeness
            && candidate.decoder == flow.decoder
    });
    let existing = matching.next().ok_or(StoreError::SelectorNotFound)?;
    if matching.next().is_some() {
        return Err(StoreError::Integrity);
    }
    match &existing.original {
        Some(original) if original != artifact => Err(StoreError::Conflict),
        Some(_) => Ok(()),
        None => {
            existing.original = Some(artifact.clone());
            Ok(())
        }
    }
}

#[cfg(test)]
mod cleanup_binding_tests {
    use super::*;
    use crate::domain::{CleanupObjectOutcome, CleanupOwnership};
    use crate::wire::Completeness;

    fn flow(step: &str, id: u64) -> Flow {
        Flow {
            step: step.parse().unwrap(),
            flow_id: Some(id),
            original: None,
            completeness: Completeness::Complete,
            decoder: None,
        }
    }

    /// A live `C` step removes the primary and the control object. Each
    /// cleanup row binds its own one-action digest, never the batch digest
    /// of the step, and recovery must still link both originals (plan §7.5
    /// "capture interrupted": keep them).
    #[test]
    fn a_two_object_cleanup_step_binds_each_object_by_its_own_flows() {
        let step = RunStep {
            number: 12,
            step: "round.1.C".parse().unwrap(),
            request_digest: Sha256Digest::of(b"batch of two deletes"),
            flow_id_floor: Some(11),
            instrument_reference: Some("flow:12".parse().unwrap()),
            effects: Some(Effect::Observed),
            flows: vec![flow("C.primary.request", 12), flow("C.control.request", 13)],
        };
        let cleanup = |object, digest: &[u8], id| RunCleanup {
            round: 1,
            object,
            plant_step: 3,
            plant_request_digest: Sha256Digest::of(b"plant"),
            object_id: Some("object".parse().unwrap()),
            delete_key: None,
            ownership: CleanupOwnership::Established,
            cleanup_step: Some(12),
            cleanup_request_digest: Some(Sha256Digest::of(digest)),
            flow_id_floor: Some(11),
            instrument_reference: Some(format!("flow:{id}").parse().unwrap()),
            effects: Some(Effect::Observed),
            response_status: Some(204),
            confirm_status: None,
            flows: vec![flow(
                match object {
                    CleanupObjectRole::Primary => "C.primary.request",
                    CleanupObjectRole::Control => "C.control.request",
                },
                id,
            )],
            outcome: CleanupObjectOutcome::Complete,
        };
        let primary = cleanup(CleanupObjectRole::Primary, b"delete primary", 12);
        let control = cleanup(CleanupObjectRole::Control, b"delete control", 13);
        assert!(cleanup_matches_step(&primary, &step));
        assert!(cleanup_matches_step(&control, &step));

        // Another step, another floor, a foreign flow or no cleanup intent
        // still never binds.
        let mut other = primary.clone();
        other.cleanup_step = Some(24);
        assert!(!cleanup_matches_step(&other, &step));
        let mut other = primary.clone();
        other.flow_id_floor = Some(10);
        assert!(!cleanup_matches_step(&other, &step));
        let mut other = primary.clone();
        other.flows = vec![flow("C.primary.request", 13)];
        assert!(!cleanup_matches_step(&other, &step));
        let mut other = primary;
        other.cleanup_request_digest = None;
        assert!(!cleanup_matches_step(&other, &step));
    }
}
