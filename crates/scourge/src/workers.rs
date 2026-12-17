//! `scourge work start`: one short-lived managed worker per surface slice,
//! started through Vessel (M3.6d, notes/plan.later.md §1.6).
//!
//! Hub and spoke, not a council. Each worker gets the handoff of its own
//! slice as its only instruction and is never given another worker's
//! handoff or output. A worker records leads only through the `scourge`
//! commands it runs, so this command writes nothing itself; verification
//! stays serialized by the run lock (M3.6b). An absent Vessel blocks only
//! this command. In isolated custody Scourge never runs the worker boundary
//! (INV-43): it prints each worker's command inside the printed boundary.

use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use scourge_core::{
    coverage::MAX_SLICES,
    ids::{EngagementId, WireText},
    response::Context,
    wire::{
        ActionEffect, Advice, AdviceLevel, CommitStatus, Custody, Effect, ErrorCode, ResponseV1,
    },
    workspace::BoundWorkspace,
};
use serde_json::{Value, json};

use crate::{Format, handoff, work::WorkStartArgs};

/// The label every managed worker carries.
const LABEL: &str = "scourge-worker";
/// Where the handoff goes in a printed plan.
const HANDOFF: &str = "HANDOFF";

pub(crate) fn start(
    context: &Context,
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    declaration: &[u8],
    args: &WorkStartArgs,
) -> ResponseV1 {
    let refuse =
        |code, message| context.failure(code, message, CommitStatus::NotCommitted, Effect::None);
    if !(1..=MAX_SLICES).contains(&args.slices) {
        return refuse(ErrorCode::UsageError, "--slices must be 1 to 64.");
    }
    if !(1..=MAX_TIMEOUT).contains(&args.timeout) {
        return refuse(
            ErrorCode::UsageError,
            "--timeout must be 1 to 86400 seconds.",
        );
    }
    if args.command.is_empty() || args.command.iter().any(|word| word.contains('\0')) {
        return refuse(ErrorCode::UsageError, "Name the worker command after --.");
    }
    let Ok(draft) = crate::coverage::parse_draft(declaration) else {
        return crate::workspace_failure(
            context,
            scourge_core::workspace::WorkspaceError::InvalidEngagement,
        );
    };
    let isolated = draft.settings().required_custody == Custody::Isolated;
    let tag = run_tag();
    let workers: Vec<Worker> = (1..=args.slices)
        .map(|index| Worker::new(&tag, index, args.slices))
        .collect();

    if args.plan || isolated {
        let boundary = isolated.then(|| boundary_argv(workspace));
        let mut response = context.success("workers-planned");
        response.extensions.insert(
            "workers".into(),
            json!({
                "run": tag,
                "slices": args.slices,
                "custody": if isolated { "isolated" } else { "shared" },
                "workers": workers
                    .iter()
                    .map(|worker| {
                        let command = worker.command(args, boundary.as_deref(), HANDOFF);
                        json!({
                            "slice": worker.index,
                            "of": worker.of,
                            "name": worker.name,
                            "vessel": spawn_argv(worker, workspace, args.timeout, &command),
                            "handoff": handoff_argv(context, worker),
                        })
                    })
                    .collect::<Vec<_>>(),
                "note": PLAN_NOTE,
            }),
        );
        if isolated && !args.plan {
            response.blockers.push(ErrorCode::AuthorityRequired);
            response.advice.push(advice(
                AdviceLevel::Warn,
                "worker-boundary-operator-run",
                "In isolated custody Scourge never runs the worker boundary. Run each printed command on the host, with HANDOFF replaced by the output of its handoff command and IMAGE by the worker image.",
            ));
        }
        return response;
    }

    let Some(vessel) = find_on_path("vessel") else {
        let mut response = refuse(
            ErrorCode::CapabilityUnavailable,
            "The worker runtime (Vessel) is not on PATH, so no managed worker can start. Every other command works without it.",
        );
        response.advice.push(advice(
            AdviceLevel::Error,
            "worker-runtime-unavailable",
            "Install Vessel or put it on PATH to start managed workers. Workers can also be started by hand from scourge handoff --slice K --of N.",
        ));
        return response;
    };

    // Every handoff is built before any worker starts, so a refusal starts
    // nothing.
    let mut handoffs = Vec::new();
    for worker in &workers {
        match slice_handoff(context, workspace, engagement, declaration, worker) {
            Ok(text) => handoffs.push(text),
            Err(refused) => return *refused,
        }
    }
    let before = lead_count(workspace, engagement);

    let mut started: Vec<String> = Vec::new();
    for (worker, text) in workers.iter().zip(&handoffs) {
        let command = worker.command(args, None, text);
        let argv = spawn_argv(worker, workspace, args.timeout, &command);
        let spawned = Command::new(&vessel)
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !spawned.is_ok_and(|status| status.success()) {
            for name in &started {
                let _ = Command::new(&vessel)
                    .args(["kill", name])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let mut response = refuse(
                ErrorCode::DependencyUnavailable,
                "Vessel did not start a worker. The workers already started were stopped.",
            );
            response.advice.push(advice(
                AdviceLevel::Error,
                "worker-runtime-unavailable",
                "Check vessel doctor, then run work start again.",
            ));
            return response;
        }
        started.push(worker.name.clone());
    }

    // `vessel wait` returns when every worker has exited; each worker's own
    // timeout stops it first, so the wait is bounded.
    let _ = Command::new(&vessel)
        .args(["wait", "--exited", "-t", &(args.timeout + 30).to_string()])
        .args(&started)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let listed = Command::new(&vessel)
        .args([
            "list",
            "--all",
            "--label",
            &run_label(&tag),
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|output| serde_json::from_slice::<Value>(&output.stdout).ok());
    let agents = listed
        .as_ref()
        .and_then(|value| value["agents"].as_array())
        .cloned()
        .unwrap_or_default();
    let after = lead_count(workspace, engagement);

    let reports: Vec<Value> = workers
        .iter()
        .map(|worker| {
            let agent = agents
                .iter()
                .find(|agent| agent["id"].as_str() == Some(worker.name.as_str()));
            json!({
                "slice": worker.index,
                "of": worker.of,
                "name": worker.name,
                "state": agent.and_then(|agent| agent["state"].as_str()).unwrap_or("unknown"),
                "exit_code": agent.map_or(Value::Null, |agent| agent["exit_code"].clone()),
                "exit_reason": agent.map_or(Value::Null, |agent| agent["exit_reason"].clone()),
            })
        })
        .collect();
    let failed = reports
        .iter()
        .filter(|report| report["exit_code"] != json!(0))
        .count();
    let mut response = context.success("workers-finished");
    response.extensions.insert(
        "workers".into(),
        json!({
            "run": tag,
            "slices": args.slices,
            "custody": "shared",
            "workers": reports,
            "failed": failed,
            "leads_recorded": match (before, after) {
                (Some(before), Some(after)) => json!(after.saturating_sub(before)),
                _ => Value::Null,
            },
            "note": FINISHED_NOTE,
        }),
    );
    if failed > 0 {
        response.advice.push(advice(
            AdviceLevel::Warn,
            "worker-failed",
            "A worker exited with a non-zero status, was stopped at its timeout, or was not found. vessel dump NAME shows its transcript.",
        ));
    }
    response.next.push(context.action(
        ActionEffect::None,
        ["list", "leads"].map(|word| word.parse::<WireText>().expect("static word")),
    ));
    response
}

const MAX_TIMEOUT: u64 = 86_400;

const PLAN_NOTE: &str = "Nothing was started. Each vessel argv runs one worker in the workspace with its slice's handoff as the last argument: replace HANDOFF with the output of the handoff argv.";

const FINISHED_NOTE: &str = "Each worker had only its own slice's handoff. Leads came only through the scourge commands the workers ran; their runs and effects are in list runs and status.";

struct Worker {
    tag: String,
    index: usize,
    of: usize,
    name: String,
}

impl Worker {
    fn new(tag: &str, index: usize, of: usize) -> Self {
        Self {
            tag: tag.to_owned(),
            index,
            of,
            name: format!("scourge-{tag}-{index}of{of}"),
        }
    }

    /// The worker's command line: the boundary, when one wraps it, then the
    /// operator's command and the handoff.
    fn command(
        &self,
        args: &WorkStartArgs,
        boundary: Option<&[String]>,
        handoff: &str,
    ) -> Vec<String> {
        let mut command: Vec<String> = args.command.clone();
        command.push(handoff.to_owned());
        match boundary {
            Some(boundary) => boundary
                .iter()
                .flat_map(|word| {
                    if word == "COMMAND" {
                        command.clone()
                    } else {
                        vec![word.clone()]
                    }
                })
                .collect(),
            None => command,
        }
    }
}

/// `vessel spawn` for one worker, starting with `vessel`.
fn spawn_argv(
    worker: &Worker,
    workspace: &BoundWorkspace,
    timeout: u64,
    command: &[String],
) -> Vec<String> {
    let mut argv: Vec<String> = [
        "vessel",
        "spawn",
        "--name",
        &worker.name,
        "--label",
        LABEL,
        "--label",
        &run_label(&worker.tag),
        "--cwd",
        &workspace.root.to_string_lossy(),
        "--timeout",
        &timeout.to_string(),
        "--env",
        &format!("AGENT={}", worker.name),
        "--env",
        &format!("SCOURGE_WORKER_SLICE={}/{}", worker.index, worker.of),
    ]
    .map(str::to_owned)
    .to_vec();
    // The worker runs the same scourge and state root as the operator.
    for key in ["PATH", "XDG_STATE_HOME"] {
        if let Some(value) = env::var_os(key).and_then(|value| value.into_string().ok()) {
            argv.push("--env".into());
            argv.push(format!("{key}={value}"));
        }
    }
    argv.push("--".into());
    argv.extend(command.iter().cloned());
    argv
}

fn run_label(tag: &str) -> String {
    format!("scourge-work-{tag}")
}

/// The handoff command a planned worker's HANDOFF comes from.
fn handoff_argv(context: &Context, worker: &Worker) -> Vec<String> {
    let mut argv = vec!["scourge".to_owned()];
    if let Some(engagement) = &context.engagement {
        argv.extend(["--engagement".to_owned(), engagement.as_str().to_owned()]);
    }
    argv.extend([
        "handoff".to_owned(),
        "--slice".to_owned(),
        worker.index.to_string(),
        "--of".to_owned(),
        worker.of.to_string(),
    ]);
    argv
}

/// The printed worker boundary of this workspace, with `COMMAND` left for
/// the worker's command.
fn boundary_argv(workspace: &BoundWorkspace) -> Vec<String> {
    crate::boundary::setup(workspace, None, false)["worker"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// One slice's handoff as text, the worker's only instruction.
fn slice_handoff(
    context: &Context,
    workspace: &BoundWorkspace,
    engagement: &EngagementId,
    declaration: &[u8],
    worker: &Worker,
) -> Result<String, Box<ResponseV1>> {
    let mut handoff_context = context.clone();
    handoff_context.command = Some("handoff".parse().expect("static word"));
    let args = handoff::HandoffArgs {
        slice: Some(worker.index),
        of: Some(worker.of),
        ..handoff::HandoffArgs::default()
    };
    let response = handoff::dispatch(
        handoff_context,
        workspace,
        engagement.clone(),
        declaration,
        &args,
    );
    if !response.ok {
        let mut refused = context.failure(
            response
                .error
                .as_ref()
                .map_or(ErrorCode::DependencyUnavailable, |error| error.code),
            "A slice's handoff could not be built, so no worker was started.",
            CommitStatus::NotCommitted,
            Effect::None,
        );
        refused.extensions.insert(
            "slice".into(),
            json!({"index": worker.index, "of": worker.of}),
        );
        return Err(Box::new(refused));
    }
    let mut text = Vec::new();
    handoff::write_human(&response, Format::Text, &mut text).expect("write to memory");
    Ok(String::from_utf8_lossy(&text).into_owned())
}

fn lead_count(workspace: &BoundWorkspace, engagement: &EngagementId) -> Option<u64> {
    let store = workspace.open_coordination().ok()?;
    store
        .snapshot(|snapshot| Ok(snapshot.scope(engagement.clone())?.entry_status()?.leads))
        .ok()
}

/// A short tag naming this start's workers.
fn run_tag() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "{:08x}",
        (nanos ^ u128::from(std::process::id()) << 32) as u32
    )
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path: OsString = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn advice(level: AdviceLevel, kind: &str, message: &str) -> Advice {
    Advice {
        level,
        r#type: kind.parse().expect("valid advice type"),
        message: message.parse().expect("valid advice text"),
    }
}
