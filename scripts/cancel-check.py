#!/usr/bin/env python3
"""Run `scourge run cancel` on the development fixture with the real instrument (M2.3.4).

Plan §7.7: cancel means request, observe acknowledgment and termination, then
reconcile what remains. Killing the CLI does not show that the instrument's
work stopped. Two cases run through the public CLI on a disposable
`scourge demo` workspace with the pinned Teapot and Investigation:

* cancelled-at-step-boundary: a live verifier is held at the `cancel-window`
  pause before its plant step. `run cancel` records the request and waits
  while the verifier lives; once the verifier continues, it is refused its
  next step, exits, and cancel reports the job observed stopped with effects
  reconciled.
* killed-cli: the verifier is killed at the crash matrix's
  `verifier-killed-mid-run` point, after Teapot answered the plant and before
  the answer was persisted. The run's effects are unknown; `run cancel`
  reports the job state unknown, never stopped, and the run stays blocked.

The runner reuses scripts/crash-matrix.py: its pins, instrumented build and
fixture. It is a qualification lane, not part of `just check`. Output is one
line per case and one `scourge.cancel-check.v1` summary line.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("crash_matrix", ROOT / "scripts/crash-matrix.py")
matrix = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = matrix
SPEC.loader.exec_module(matrix)

SCHEMA = "scourge.cancel-check.v1"
# The pause point in crates/scourge-core/src/fault.rs.
PAUSE = "cancel-window"
KILL = "verifier-killed-mid-run"
PLANT = "round.1.P"
DEADLINE = 120
require = matrix.require
RowFailure = matrix.RowFailure


def until(condition, what: str, process: subprocess.Popen | None = None) -> None:
    """Wait for an observable condition, failing at a deadline or on exit."""
    deadline = time.monotonic() + DEADLINE
    while not condition():
        if process is not None and process.poll() is not None:
            raise RowFailure(f"{what}: the process exited {process.returncode} first")
        if time.monotonic() > deadline:
            raise RowFailure(f"{what}: not observed within {DEADLINE}s")
        time.sleep(0.02)


def stopped(pid: int) -> bool:
    """The kernel reports the process in the stopped state."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] == "T"


def popen(ctx, args: list[str], fault: str | None = None) -> subprocess.Popen:
    return subprocess.Popen(
        [str(ctx.scourge), *args], cwd=ctx.root, env=ctx.env(fault),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def reply_of(process: subprocess.Popen, what: str) -> tuple[int, dict]:
    stdout, _ = process.communicate(timeout=matrix.TIMEOUT)
    try:
        reply = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise RowFailure(f"{what}: no JSON reply (exit {process.returncode}): {error}") from None
    require((process.returncode == 0) == bool(reply.get("ok")), f"{what}: exit and ok disagree")
    return process.returncode, reply


def verify_argv(ctx) -> list[str]:
    lead = ctx.ok(ctx.follow(ctx.start))
    plan = ctx.ok(ctx.follow(lead))
    verify = ctx.follow(plan, effects="plant")
    require(verify[6] == "verify" and "--plan" not in verify, f"unexpected verify argv {verify}")
    require(ctx.ok(ctx.cli("list", "runs"))["runs"] == [], "the fixture already has a run")
    return verify


def only_run(ctx) -> str:
    runs = ctx.ok(ctx.cli("list", "runs"))["runs"]
    require(len(runs) == 1, f"runs {runs}")
    return runs[0]["id"]


def cancelled_at_step_boundary(ctx) -> str:
    point = f"{PAUSE}@{PLANT}"
    verify = verify_argv(ctx)
    verifier = popen(ctx, verify, fault=point)
    try:
        until(lambda: ctx.faults() == [point] and stopped(verifier.pid),
              "the verifier paused before its plant", verifier)
        run = only_run(ctx)
        before = ctx.ok(ctx.cli("run", "show", run))
        steps = matrix.step_summary(before["steps"])
        require([step[0] for step in steps] == ["round.1.I1", "round.1.I2"], f"steps {steps}")
        require(all(step[1] == "observed" for step in steps), f"identity steps {steps}")

        # Request. While the verifier lives, cancel waits and reports nothing.
        canceller = popen(ctx, ctx.cli("run", "cancel", run))
        until(lambda: "cancel_requested" in ctx.ok(ctx.cli("run", "show", run))["run"]["flags"],
              "the durable cancellation request", canceller)
        require(canceller.poll() is None, "cancel returned while the verifier still held the run")
        require(stopped(verifier.pid), "the verifier moved before it was continued")
    finally:
        if verifier.poll() is None:
            os.kill(verifier.pid, signal.SIGCONT)

    # The verifier continues, is refused its next step intent, and exits.
    code, verified = reply_of(verifier, "verify")
    require(code != 0 and verified["error"]["code"] == "CONFLICTING_RUN",
            f"verify after the request {verified.get('error')}")
    code, cancelled = reply_of(canceller, "run cancel")
    require(code == 0 and cancelled["result"] == "cancelled", f"cancel {cancelled.get('error')}")
    detail = cancelled["cancellation"]
    require(detail["termination"] == "stopped", f"termination {detail}")
    require(detail["unobserved_steps"] == [] and detail["target_requests"] == 0, f"{detail}")
    require(cancelled["run"]["state"] == "finalized", f"state {cancelled['run']['state']}")
    require("cancel_requested" in cancelled["run"]["flags"], "the request is not on the run")
    effects = cancelled["reconciliation"]["effects"]
    require(effects != "unknown" and cancelled["effects"] == effects, f"effects {effects}")

    after = ctx.ok(ctx.cli("run", "show", run))
    require(matrix.step_summary(after["steps"]) == steps, "a step started after the request")
    require(after["run_effects"] == effects, f"shown effects {after['run_effects']}")
    require("EFFECT_UNKNOWN" not in after["blockers"], f"blockers {after['blockers']}")
    require(after["reconciliation"]["unresolved"] is False, "the run is still unresolved")
    return (f"paused at {point}; cancel waited for the live verifier; verify=CONFLICTING_RUN "
            f"job=stopped effects={effects} cleanup={cancelled['run']['cleanup']}")


def killed_cli(ctx) -> str:
    point = f"{KILL}@{PLANT}"
    verify = verify_argv(ctx)
    killed = ctx.raw(verify, fault=point)
    require(killed.returncode == -signal.SIGKILL, f"verify exited {killed.returncode}, not SIGKILL")
    require(ctx.faults() == [point], f"fault record {ctx.faults()}")
    run = only_run(ctx)

    shown = ctx.ok(ctx.cli("run", "show", run))
    require(shown["run_effects"] == "unknown", f"effects after the kill {shown['run_effects']}")
    require("EFFECT_UNKNOWN" in shown["blockers"], f"blockers {shown['blockers']}")
    plant = [step["number"] for step in shown["steps"] if step["step"] == PLANT]
    require(len(plant) == 1, f"steps {shown['steps']}")

    code, cancelled = ctx.call(ctx.cli("run", "cancel", run))
    require(code != 0 and cancelled["error"]["code"] == "EFFECT_UNKNOWN",
            f"cancel {cancelled.get('error')}")
    detail = cancelled["cancellation"]
    require(detail["termination"] == "unknown", f"cancel claimed {detail['termination']}")
    require(detail["unobserved_steps"] == plant, f"unobserved {detail['unobserved_steps']}")
    require(cancelled["reconciliation"]["effects"] == "unknown", "cancel settled the effects")

    # Repetition and reconciliation never turn the unknown into a stop.
    _, again = ctx.call(ctx.cli("run", "cancel", run))
    require(again["cancellation"]["termination"] == "unknown", f"again {again['cancellation']}")
    _, reconciled = ctx.call(ctx.cli("run", "reconcile", run))
    require(reconciled["error"]["code"] == "EFFECT_UNKNOWN", f"reconcile {reconciled.get('error')}")
    after = ctx.ok(ctx.cli("run", "show", run))
    require(after["run_effects"] == "unknown" and "EFFECT_UNKNOWN" in after["blockers"],
            f"after {after['run_effects']} {after['blockers']}")
    code, retry = ctx.call(verify)
    require(code != 0 and retry["error"]["code"] == "CONFLICTING_RUN", f"retry {retry.get('error')}")
    return (f"killed at {point}; effects=unknown; cancel job=unknown "
            f"unobserved={detail['unobserved_steps']}; run stays blocked")


CASES = (
    ("cancelled-at-step-boundary", cancelled_at_step_boundary),
    ("killed-cli", killed_cli),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    args = parser.parse_args(argv)
    # Teapot's Unix control socket path is short; keep scratch under /tmp.
    root = Path(tempfile.mkdtemp(prefix="sg-cancel-", dir="/tmp"))
    try:
        admitted = {role: matrix.admit(role, path, root / "pins" / role)
                    for role, path in (("teapot", args.teapot),
                                       ("investigation", args.investigation))}
        scourge = matrix.build()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"cancel check unavailable\n{error}", file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
        return 1
    print(f"cancel check: revision={matrix.revision()} " + " ".join(
        f"{role}={matrix.pin(role)[:12]}" for role in admitted), flush=True)
    passed = 0
    for name, check in CASES:
        scratch = root / name
        scratch.mkdir(mode=0o700)
        try:
            with matrix.Context(scourge, admitted, scratch) as ctx:
                detail = check(ctx)
            outcome = "passed"
            passed += 1
        except (RowFailure, KeyError, IndexError, TypeError, OSError,
                subprocess.SubprocessError) as error:
            outcome, detail = "failed", f"{type(error).__name__}: {error}"
        print(f"case {name}: {outcome} ({detail})", flush=True)
    summary = {"schema": SCHEMA, "cases": len(CASES), "passed": passed,
               "complete": passed == len(CASES)}
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    if summary["complete"]:
        shutil.rmtree(root, ignore_errors=True)
    else:
        print(f"scratch kept at {root}", file=sys.stderr)
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
