//! Named fault points for the plan §7.5 crash matrix.
//!
//! This module exists only in a build with the `fault-injection` feature.
//! No workspace member enables that feature, so ordinary, test and release
//! builds contain neither this module nor any call into it: every call site
//! is itself behind `#[cfg(feature = "fault-injection")]`. `just
//! crash-matrix` builds an instrumented `scourge` in its own target
//! directory and checks that the release binary carries no hook.
//!
//! A point is reached at a named site, such as a run step. The process
//! stops only when [`SELECT`] names exactly `POINT@SITE`. It then appends
//! that label to the file named by [`RECORD`], syncs it, and sends itself
//! `SIGKILL`: no destructor, buffered write or lock release in user space
//! runs, exactly as when an operator or the kernel kills the verifier.
//!
//! A pause is not a §7.5 row. It holds the process still at a named step
//! boundary so a runner can act on a verifier that is provably alive there,
//! such as `scourge run cancel` (M2.3.4). Selection and the record are the
//! same; the process then sends itself `SIGSTOP` and continues only when the
//! runner sends `SIGCONT`.
//!
//! Two rows stop inside an instrument call rather than at a line of run
//! orchestration. Run execution names the step whose sends follow with
//! [`step`], the Teapot adapter marks each call that draws units from the
//! pass with [`spending`], and the process runner reports the two moments
//! the verifier cannot otherwise observe: [`spending_started`], once the
//! instrument's process owns the draw and the send, and
//! [`spending_answered`], once it has exited with a reply the verifier has
//! not yet read.

use std::{
    cell::{Cell, RefCell},
    fs::OpenOptions,
    io::Write,
};

/// The environment variable that selects one `POINT@SITE`.
pub const SELECT: &str = "SCOURGE_FAULT_POINT";
/// The environment variable that names the append-only fault record.
pub const RECORD: &str = "SCOURGE_FAULT_RECORD";

pub const BEFORE_RUN_ROW: &str = "before-run-row";
pub const RUN_DECLARED_NO_INTENT: &str = "run-declared-no-intent";
pub const BUDGET_DRAW: &str = "budget-draw";
pub const INTENT_PERSISTED_RESPONSE_UNAVAILABLE: &str = "intent-persisted-response-unavailable";
pub const VERIFIER_KILLED_MID_RUN: &str = "verifier-killed-mid-run";
pub const CAPTURE_INTERRUPTED: &str = "capture-interrupted";
pub const EVIDENCE_STORED_ACK_LOST: &str = "evidence-stored-ack-lost";
pub const RECORD_STORED_HEAD_NOT_ADVANCED: &str = "record-stored-head-not-advanced";
pub const REPORT_RENDER_FAILED: &str = "report-render-failed";

/// One point per §7.5 row, in the table's order. `scripts/crash-matrix.py`
/// lists the same rows; its unit test compares the two.
pub const POINTS: [&str; 9] = [
    BEFORE_RUN_ROW,
    RUN_DECLARED_NO_INTENT,
    BUDGET_DRAW,
    INTENT_PERSISTED_RESPONSE_UNAVAILABLE,
    VERIFIER_KILLED_MID_RUN,
    CAPTURE_INTERRUPTED,
    EVIDENCE_STORED_ACK_LOST,
    RECORD_STORED_HEAD_NOT_ADVANCED,
    REPORT_RENDER_FAILED,
];

/// The verifier is about to write a new step intent: the previous step's
/// outcome is durable and no store transaction is open.
pub const CANCEL_WINDOW: &str = "cancel-window";

/// Pauses, which `scripts/cancel-check.py` drives. Not crash-matrix rows.
pub const PAUSES: [&str; 1] = [CANCEL_WINDOW];

/// The environment variable that shortens the demo pass's approval window to
/// this many seconds, so `scripts/pass-check.py` can watch the pinned pass
/// expire with its bytes unchanged (INV-45). Not a §7.5 row.
pub const PASS_WINDOW: &str = "SCOURGE_FAULT_PASS_WINDOW";

/// The shortened demo pass window, if the runner set one.
pub fn pass_window() -> Option<u16> {
    std::env::var(PASS_WINDOW)
        .ok()?
        .parse()
        .ok()
        .filter(|seconds| *seconds > 0)
}

/// Kill this process at `point` reached at `site` if the runner selected it.
pub fn reach(point: &'static str, site: &str) {
    assert!(POINTS.contains(&point), "unregistered fault point {point}");
    if !selected_and_recorded(point, site) {
        return;
    }
    let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
    std::process::abort();
}

/// Stop this process at `point` reached at `site` if the runner selected it,
/// and continue once the runner sends `SIGCONT`.
pub fn pause(point: &'static str, site: &str) {
    assert!(PAUSES.contains(&point), "unregistered pause point {point}");
    if !selected_and_recorded(point, site) {
        return;
    }
    if rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP)
        .is_err()
    {
        std::process::abort();
    }
}

fn selected_and_recorded(point: &'static str, site: &str) -> bool {
    let Some(selected) = std::env::var_os(SELECT) else {
        return false;
    };
    let label = format!("{point}@{site}");
    if selected != label.as_str() {
        return false;
    }
    if let Some(path) = std::env::var_os(RECORD) {
        let written = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .and_then(|mut file| {
                file.write_all(format!("{label}\n").as_bytes())?;
                file.sync_all()
            });
        if written.is_err() {
            // An unrecorded kill could not be told apart from an unrelated
            // one. Abort instead, so the runner sees SIGABRT and fails.
            std::process::abort();
        }
    }
    true
}

thread_local! {
    static STEP: RefCell<Option<String>> = const { RefCell::new(None) };
    static SPENDING: Cell<bool> = const { Cell::new(false) };
}

/// Names the run step whose instrument calls follow, until dropped.
#[must_use]
pub struct StepSite(());

impl Drop for StepSite {
    fn drop(&mut self) {
        STEP.with(|step| *step.borrow_mut() = None);
    }
}

/// Name the run step whose instrument calls follow.
pub fn step(site: &str) -> StepSite {
    STEP.with(|step| *step.borrow_mut() = Some(site.to_owned()));
    StepSite(())
}

/// Marks one instrument call that draws units from the pass, until dropped.
#[must_use]
pub struct Spending(());

impl Drop for Spending {
    fn drop(&mut self) {
        SPENDING.with(|spending| spending.set(false));
    }
}

/// Mark the instrument call that follows as one that spends pass units.
pub fn spending() -> Spending {
    SPENDING.with(|spending| spending.set(true));
    Spending(())
}

fn spending_step() -> Option<String> {
    SPENDING
        .with(Cell::get)
        .then(|| STEP.with(|step| step.borrow().clone()))
        .flatten()
}

/// §7.5 "during the instrument's budget draw": the spending process has
/// started, so the instrument alone decides whether the unit is drawn and the
/// request sent, and no reply can reach the verifier.
pub fn spending_started() {
    if let Some(site) = spending_step() {
        reach(BUDGET_DRAW, &site);
    }
}

/// §7.5 "step intent persisted, response unavailable": the spending process
/// has exited, so the instrument has finished the send, and its reply dies
/// unread with the verifier.
pub fn spending_answered() {
    if let Some(site) = spending_step() {
        reach(INTENT_PERSISTED_RESPONSE_UNAVAILABLE, &site);
    }
}
