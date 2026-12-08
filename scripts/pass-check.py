#!/usr/bin/env python3
"""Run the pass lifecycle and engagement stop on real Hallpass (M2.7.1).

Plan §7.1 and INV-45: a changed, expired or revoked pass stops new runs, and
an engagement stop blocks new runs at once and requests cancellation of the
active one. Every case runs through the public CLI on a disposable `scourge
demo` workspace bound to the pinned Teapot, Investigation and Hallpass:

* changed: a verify under the pinned pass is verified; the operator then
  edits the pass, and the next verify is refused with AUTHORITY_REQUIRED and
  pass state `changed` before any step or target request.
* revoked: the pass records the owner's revocation; the next verify is
  refused with pass state `revoked`.
* expired: the demo pass is written with a short window (the instrumented
  build's SCOURGE_FAULT_PASS_WINDOW). Once real Hallpass reports the
  unchanged pass expired, the next verify is refused with pass state
  `expired`.
* engagement-stop: a live verifier is held before its plant step;
  `engagement stop` records the stop, a new verify is refused at once with
  AUTHORITY_REQUIRED while the stop still waits, and once the verifier
  continues it is refused its next step and the stop reports the run's job
  observed stopped through the `run cancel` path.
* stop-after-verify: a verify completes as verified; the operator then runs
  `engagement stop` (twice). `report` and `show finding:<lead> --depth full`
  still read the finding as verified on the same record, with no
  INTEGRITY_FAILURE (bn-2vqc: the old stop indexed a copied manifest
  revision that broke every linked read).

The runner reuses scripts/crash-matrix.py and scripts/cancel-check.py: their
pins, instrumented build and fixture. It is a qualification lane, not part of
`just check`. Output is one line per case and one `scourge.pass-check.v1`
summary line.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import add_keep_argument, make_scratch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


matrix = load("crash_matrix", "crash-matrix.py")
cancel = load("cancel_check", "cancel-check.py")

SCHEMA = "scourge.pass-check.v1"
# The demo pass window, in seconds, for the expired case. Long enough for
# demo setup and the lead, short enough to wait for.
WINDOW = 30
DEADLINE = 120
require = matrix.require
RowFailure = matrix.RowFailure


class Context(matrix.Context):
    """A demo workspace whose runtime also binds the pinned Hallpass."""

    window: int | None = None

    def __enter__(self) -> "Context":
        self.state.mkdir(mode=0o700)
        env = self.env()
        if self.window is not None:
            env["SCOURGE_FAULT_PASS_WINDOW"] = str(self.window)
        done = subprocess.run(
            [str(self.scourge), "--format", "json", "demo", str(self.workspace),
             "--teapot", str(self.instruments["teapot"]),
             "--investigation", str(self.instruments["investigation"]),
             "--hallpass", str(self.instruments["hallpass"])],
            cwd=self.root, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=matrix.TIMEOUT,
        )
        start = json.loads(done.stdout)
        require(done.returncode == 0 and start["result"] == "demo-ready",
                f"demo: {start.get('error')}")
        self.stop_argv = start["demo"]["stop_argv"][1:]
        self.start = start
        passes = list(self.state.rglob("demo.pass.toml"))
        require(len(passes) == 1, f"demo pass files {passes}")
        self.pass_file = passes[0]
        return self

    def hallpass(self) -> dict:
        """Real Hallpass's own view of the demo pass, as the operator sees it."""
        done = subprocess.run(
            [str(self.instruments["hallpass"]), "--format", "json", "status", str(self.pass_file)],
            env={"HOME": str(self.root), "PATH": "/usr/bin:/bin"}, capture_output=True,
            timeout=30,
        )
        return json.loads(done.stdout)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def edit_pass(ctx: Context, old: str, new: str) -> None:
    text = ctx.pass_file.read_text()
    require(text.count(old) == 1, f"the demo pass has no single {old!r}")
    ctx.pass_file.write_text(text.replace(old, new))


def refused_by_pass(ctx: Context, verify: list[str], state: str) -> int:
    """The verify is refused for the pass before any run row: no run, no
    conflict, the refusal in the store's audit, and nothing sent (Teapot's
    flows and Hallpass's ledger unchanged). Returns the audit revision."""
    before = ctx.ok(ctx.cli("list", "runs"))["runs"]
    flows, ledger = ctx.flow_ids(), ctx.ledger()
    code, reply = ctx.call(verify)
    require(code == 8 and reply["error"]["code"] == "AUTHORITY_REQUIRED",
            f"verify under a {state} pass: exit {code} {reply.get('error')}")
    passed = reply.get("pass") or {}
    require(passed.get("observed_by") == "hallpass" and passed.get("state") == state,
            f"pass {reply.get('pass')}")
    require(isinstance(passed.get("audit_revision"), int), f"unrecorded refusal {passed}")
    require(reply["error"]["commit_status"] == "not_committed", f"commit {reply['error']}")
    require(reply["effects"] == "none", f"effects {reply.get('effects')}")
    require(reply.get("run") is None, f"the refusal created run {reply.get('run')}")
    require(ctx.ok(ctx.cli("list", "runs"))["runs"] == before, "the refusal changed the runs")
    require(ctx.flow_ids() == flows, "Teapot recorded a new flow")
    require(ctx.ledger() == ledger, "Hallpass recorded a new ledger entry")
    return passed["audit_revision"]


def verify_argv(ctx: Context) -> list[str]:
    return cancel.verify_argv(ctx)


def changed(ctx: Context) -> str:
    verify = verify_argv(ctx)
    pinned = sha256(ctx.pass_file)
    status = ctx.hallpass()
    require(status["result"] == "ok" and status["digest"] == f"sha256:{pinned}",
            f"hallpass before {status.get('result')} {status.get('digest')}")
    # The gate admits the pinned pass: one verified run first.
    first = ctx.ok(verify)
    require(first["result"] == "verified", f"baseline verify {first['result']}")

    edit_pass(ctx, 'name = "Scourge local tutorial"', 'name = "Scourge local tutorial, edited"')
    status = ctx.hallpass()
    require(status["result"] == "ok" and status["digest"] != f"sha256:{pinned}",
            "hallpass does not see a new, still valid pass")
    audit = refused_by_pass(ctx, verify, "changed")

    # Restoring the pinned bytes lets the same lead verify again: the
    # refusal left no conflict behind (no CONFLICTING_RUN).
    edit_pass(ctx, 'name = "Scourge local tutorial, edited"', 'name = "Scourge local tutorial"')
    require(sha256(ctx.pass_file) == pinned, "the restored pass is not the pinned bytes")
    code, again = ctx.call(verify)
    require(code == 0 and again.get("result") == "verified",
            f"verify after restoring the pass: exit {code} {again.get('error') or again.get('result')}")
    return (f"baseline verify=verified; edited pass digest={status['digest'][7:19]} "
            f"(window valid); verify=AUTHORITY_REQUIRED pass=changed run=none audit@{audit} "
            f"flows+ledger unchanged; restored pass verify {again['run']['id']}=verified")


def revoked(ctx: Context) -> str:
    verify = verify_argv(ctx)
    edit_pass(ctx, "revoked = false", "revoked = true")
    status = ctx.hallpass()
    require(status["window"]["state"] == "revoked" and status["refusal"]["code"] == "revoked",
            f"hallpass {status.get('window')}")
    audit = refused_by_pass(ctx, verify, "revoked")
    return (f"hallpass window=revoked; verify=AUTHORITY_REQUIRED pass=revoked run=none "
            f"audit@{audit} flows+ledger unchanged")


def expired(ctx: Context) -> str:
    verify = verify_argv(ctx)
    pinned = sha256(ctx.pass_file)
    status = ctx.hallpass()
    require(status["window"]["state"] == "valid", f"the pass is already {status['window']}")
    # Wait for Hallpass itself to report the window closed. The bytes stay.
    cancel.until(lambda: ctx.hallpass()["window"]["state"] == "expired",
                 "Hallpass reports the demo pass expired")
    require(sha256(ctx.pass_file) == pinned, "the pass bytes changed")
    audit = refused_by_pass(ctx, verify, "expired")
    return (f"window={ctx.window}s; hallpass window=expired, digest unchanged; "
            f"verify=AUTHORITY_REQUIRED pass=expired run=none audit@{audit} "
            f"flows+ledger unchanged")


def engagement_stop(ctx: Context) -> str:
    point = f"{cancel.PAUSE}@{cancel.PLANT}"
    verify = verify_argv(ctx)
    verifier = cancel.popen(ctx, verify, fault=point)
    try:
        cancel.until(lambda: ctx.faults() == [point] and cancel.stopped(verifier.pid),
                     "the verifier paused before its plant", verifier)
        run = cancel.only_run(ctx)
        steps = matrix.step_summary(ctx.ok(ctx.cli("run", "show", run))["steps"])
        require([step[0] for step in steps] == ["round.1.I1", "round.1.I2"], f"steps {steps}")

        stopper = cancel.popen(ctx, ctx.cli("engagement", "stop"))
        cancel.until(lambda: "cancel_requested" in ctx.ok(ctx.cli("run", "show", run))["run"]["flags"],
                     "the durable stop", stopper)
        # At once: a new run is refused while the stop still waits on the
        # live verifier. It leaves no run row.
        code, refused = ctx.call(verify)
        require(code == 8 and refused["error"]["code"] == "AUTHORITY_REQUIRED",
                f"verify after the stop: exit {code} {refused.get('error')}")
        require(refused["run"] is None, "the refused verify left a run")
        require(len(ctx.ok(ctx.cli("list", "runs"))["runs"]) == 1, "a run row was added")
        require(stopper.poll() is None, "the stop returned while the verifier held the run")
        require(cancel.stopped(verifier.pid), "the verifier moved before it was continued")
    finally:
        if verifier.poll() is None:
            os.kill(verifier.pid, signal.SIGCONT)

    code, verified = cancel.reply_of(verifier, "verify")
    require(code != 0 and verified["error"]["code"] == "CONFLICTING_RUN",
            f"verify after the stop {verified.get('error')}")
    code, stopped = cancel.reply_of(stopper, "engagement stop")
    require(code == 0 and stopped["result"] == "engagement-stopped", f"stop {stopped.get('error')}")
    detail = stopped["stop"]
    require(detail["newly_stopped"] is True and detail["target_requests"] == 0, f"{detail}")
    require(len(detail["runs"]) == 1, f"runs {detail['runs']}")
    entry = detail["runs"][0]
    require(entry["run_id"] == run and entry["termination"] == "stopped", f"{entry}")
    require(entry["unobserved_steps"] == [] and entry["state"] == "finalized", f"{entry}")
    after = ctx.ok(ctx.cli("run", "show", run))
    require(matrix.step_summary(after["steps"]) == steps, "a step started after the stop")
    require("EFFECT_UNKNOWN" not in after["blockers"], f"blockers {after['blockers']}")

    # The stop is durable: a later verify and a repeated stop.
    code, later = ctx.call(verify)
    require(code == 8 and later["error"]["code"] == "AUTHORITY_REQUIRED", f"later {later.get('error')}")
    again = ctx.ok(ctx.cli("engagement", "stop"))
    require(again["stop"]["newly_stopped"] is False and again["stop"]["runs"] == [],
            f"again {again['stop']}")
    require(again["stop"]["revision"] == detail["revision"], "a second stop revision")
    return (f"paused at {point}; stop revision={detail['revision']}; new verify=AUTHORITY_REQUIRED "
            f"while the stop waited; paused verify=CONFLICTING_RUN; job=stopped "
            f"effects={entry['effects']}")


def stop_after_verify(ctx: Context) -> str:
    verify = verify_argv(ctx)
    lead = verify[7]
    require(lead.startswith("L-"), f"verify argv names no lead: {verify}")
    verified = ctx.ok(verify)
    require(verified["result"] == "verified", f"verify {verified['result']}")
    finding = f"finding:{lead}"

    def read(when: str) -> tuple[str, str]:
        code, shown = ctx.call(ctx.cli("show", finding, "--depth", "full"))
        require(code == 0, f"show {finding} {when}: exit {code} {shown.get('error')}")
        found = shown["finding"]
        require(found is not None and found["status"] == "verified",
                f"show {finding} {when}: {found}")
        code, reported = ctx.call(ctx.cli("report"))
        require(code == 0, f"report {when}: exit {code} {reported.get('error')}")
        sections = {section["name"]: section for section in reported["report"]["sections"]}
        require(sections["integrity_failure"]["count"] == 0,
                f"report {when}: integrity failures {sections['integrity_failure']}")
        entries = [(section["name"], item) for section in reported["report"]["sections"]
                   for item in section["findings"] if item["lead_id"] == lead]
        require(len(entries) == 1 and entries[0][0] == "verified_open"
                and entries[0][1]["status"] == "verified"
                and entries[0][1]["status_record"] == found["status_record"],
                f"report {when}: the lead reads {entries}")
        return found["status_record"], reported["report"]["snapshot"]["engagement_revision"]

    record, revision = read("before the stop")
    stopped = ctx.ok(ctx.cli("engagement", "stop"))
    require(stopped["result"] == "engagement-stopped" and stopped["stop"]["newly_stopped"] is True,
            f"stop {stopped.get('stop')}")
    after, after_revision = read("after the stop")
    again = ctx.ok(ctx.cli("engagement", "stop"))
    require(again["stop"]["newly_stopped"] is False, f"again {again['stop']}")
    read("after a repeated stop")
    require(after == record, f"the stop changed the deciding record {record} -> {after}")
    require(after_revision == revision == stopped["stop"]["revision"],
            f"the stop indexed an engagement revision {revision} -> {after_revision}")
    return (f"verified {record}; stop revision={stopped['stop']['revision']}; report and "
            f"show {finding} --depth full read verified on the same record after the stop "
            f"and a repeated stop; engagement revision stays {revision}")


CASES = (
    ("changed", changed, None),
    ("revoked", revoked, None),
    ("expired", expired, WINDOW),
    ("engagement-stop", engagement_stop, None),
    ("stop-after-verify", stop_after_verify, None),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path)
    parser.add_argument("--investigation", type=Path, required=True)
    add_keep_argument(parser)
    args = parser.parse_args(argv)
    # Scratch honours TMPDIR (keep it short: Teapot's Unix socket path limit).
    root = make_scratch("sg-pass-", keep=args.keep)
    try:
        hallpass = args.hallpass or matrix.default_hallpass()
        admitted = {role: matrix.admit(role, path, root / "pins" / role)
                    for role, path in (("teapot", args.teapot),
                                       ("hallpass", hallpass),
                                       ("investigation", args.investigation))}
        scourge = matrix.build()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"pass check unavailable\n{error}", file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
        return 1
    print(f"pass check: revision={matrix.revision()} " + " ".join(
        f"{role}={matrix.pin(role)[:12]}" for role in admitted), flush=True)
    passed = 0
    for name, check, window in CASES:
        scratch = root / name
        scratch.mkdir(mode=0o700)
        started = time.monotonic()
        try:
            context = Context(scourge, admitted, scratch)
            context.window = window
            with context as ctx:
                detail = check(ctx)
            outcome = "passed"
            passed += 1
        except (RowFailure, KeyError, IndexError, TypeError, OSError, json.JSONDecodeError,
                subprocess.SubprocessError) as error:
            outcome, detail = "failed", f"{type(error).__name__}: {error}"
        print(f"case {name}: {outcome} in {time.monotonic() - started:.1f}s ({detail})", flush=True)
    summary = {"schema": SCHEMA, "cases": len(CASES), "passed": passed,
               "complete": passed == len(CASES)}
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
