#!/usr/bin/env python3
"""Run the plan §7.5 crash matrix on the development fixture (M2.3).

Every row of the §7.5 table is a row here, in the table's order. A row
passes only when its fault fires at its named point in an instrumented
`scourge` and the durable result matches the table through the public CLI.
A row with no check yet is `unimplemented`, and a row left out by `--row` is
`not-run`; either one fails the matrix, as does a failed row. The runner is a
qualification lane, not part of `just check`. See docs/m2-checks.md.

Fault points live in crates/scourge-core/src/fault.rs behind the
`fault-injection` feature. The runner builds that feature into its own
target directory, and first proves that the release binary carries no hook.
Output is one line per row and one summary line; scratch state stays under
/tmp and is removed after a passing run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import add_keep_argument, make_scratch  # noqa: E402
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "fixtures/contracts"
SCHEMA = "scourge.crash-matrix.v1"
OUTCOMES = ("passed", "failed", "unimplemented", "not-run")
# Bytes that only the fault module puts in a binary.
HOOK_MARKERS = (b"SCOURGE_FAULT_POINT", b"SCOURGE_FAULT_RECORD")
INSTRUMENTED_TARGET = ROOT / "target/crash-matrix"
TIMEOUT = 600


class RowFailure(Exception):
    """A row ran and its durable result differs from §7.5."""


@dataclass(frozen=True)
class Row:
    id: str  # also the fault point name in fault.rs
    interruption: str  # the §7.5 "Interruption" cell
    owner: str  # the bone that makes the row behave as the table says
    instruments: tuple[str, ...]
    check: Callable[["Context"], str] | None = None


ALL_INSTRUMENTS = ("teapot", "hallpass", "investigation")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RowFailure(message)


# ---------------------------------------------------------------- instruments


def pin(role: str) -> str:
    if role == "teapot":
        return json.loads((CONTRACTS / "teapot-main/manifest.json").read_text())["binary_sha256"]
    if role == "investigation":
        conformance = json.loads((CONTRACTS / "evidence/investigation-conformance.json").read_text())
        return conformance["investigation"]["binary_sha256"]
    if role == "hallpass":
        # The pin every Hallpass-using harness enforces: `PINNED_SHA256` in the
        # hallpass module. `scripts/build-hallpass-pin.py` builds it reproducibly
        # into the cache.
        return re.search(r'^pub const PINNED_SHA256: &str = "([0-9a-f]{64})";$',
                         (ROOT / "crates/scourge-core/src/hallpass.rs").read_text(), re.M)[1]
    raise ValueError(f"unknown instrument {role}")


def default_hallpass() -> Path | None:
    """The cached reproducible Hallpass, or None after printing how to build it."""
    cached = Path.home() / ".cache/scourge-pins" / f"hallpass-{pin('hallpass')[:12]}"
    if cached.is_file():
        return cached
    print(f"no cached Hallpass at {cached}; build it with:\n"
          f"  python3 -B scripts/build-hallpass-pin.py --repo /path/to/hallpass", file=sys.stderr)
    return None


def admit(role: str, path: Path | None, snapshot: Path) -> Path:
    """Copy one opened executable privately and check the copied bytes."""
    if path is None:
        raise ValueError(f"{role}: missing --{role}")
    expected = pin(role)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode) or not mode & 0o111:
            raise ValueError(f"{role}: {path} must be an executable regular file")
        snapshot.parent.mkdir(mode=0o700, exist_ok=True)
        digest = hashlib.sha256()
        with snapshot.open("xb") as target:
            while chunk := os.read(fd, 1024 * 1024):
                target.write(chunk)
                digest.update(chunk)
            if digest.hexdigest() != expected:
                raise ValueError(f"{role}: {path} has SHA-256 {digest.hexdigest()}, expected {expected}")
            target.flush()
            os.fchmod(target.fileno(), 0o500)
            os.fsync(target.fileno())
    finally:
        os.close(fd)
    return snapshot


def preflight(rows: list[Row], paths: dict[str, Path | None], root: Path) -> dict[str, Path]:
    errors = []
    if platform.system() != "Linux":
        errors.append("the crash matrix requires Linux")
    if shutil.which("cargo") is None:
        errors.append("missing cargo")
    needed = [role for role in ALL_INSTRUMENTS if any(role in row.instruments for row in rows)]
    admitted = {}
    for role in needed:
        try:
            if role == "hallpass" and paths[role] is None:
                paths[role] = default_hallpass()
            admitted[role] = admit(role, paths[role], root / "pins" / role)
        except (KeyError, OSError, ValueError) as error:
            errors.append(str(error))
    if errors:
        raise ValueError("\n".join(errors))
    return admitted


# --------------------------------------------------------------------- builds


def build() -> Path:
    """Build the instrumented CLI, and prove the release CLI has no hook."""
    cargo = ["cargo", "build", "--offline", "--locked", "-p", "scourge", "--quiet"]
    env = {**os.environ, "CARGO_NET_OFFLINE": "true"}
    subprocess.run([*cargo, "--release"], cwd=ROOT, env=env, check=True)
    subprocess.run(
        [*cargo, "--features", "fault-injection", "--target-dir", str(INSTRUMENTED_TARGET)],
        cwd=ROOT, env=env, check=True,
    )
    release = (ROOT / "target/release/scourge").read_bytes()
    instrumented_path = INSTRUMENTED_TARGET / "debug/scourge"
    instrumented = instrumented_path.read_bytes()
    found = [marker.decode() for marker in HOOK_MARKERS if marker in release]
    if found:
        raise ValueError(f"release scourge contains fault hooks: {found}")
    missing = [marker.decode() for marker in HOOK_MARKERS if marker not in instrumented]
    if missing:
        raise ValueError(f"instrumented scourge lacks fault hooks: {missing}")
    return instrumented_path


# ---------------------------------------------------------------- the fixture


class Context:
    """One disposable `scourge demo` workspace driven through the public CLI."""

    def __init__(self, scourge: Path, instruments: dict[str, Path], root: Path):
        self.scourge = scourge
        self.instruments = instruments
        self.root = root
        self.state = root / "state"
        self.workspace = root / "workspace"
        self.record = root / "faults.log"
        self.stop_argv = None
        self.explore = None

    def env(self, fault: str | None = None) -> dict[str, str]:
        env = {"XDG_STATE_HOME": str(self.state), "PATH": "/usr/bin:/bin"}
        if fault is not None:
            env["SCOURGE_FAULT_POINT"] = fault
            env["SCOURGE_FAULT_RECORD"] = str(self.record)
        return env

    def raw(self, args: list[str], fault: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.scourge), *args], cwd=self.root, env=self.env(fault),
            stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT,
        )

    def call(self, args: list[str], fault: str | None = None) -> tuple[int, dict]:
        done = self.raw(args, fault)
        try:
            reply = json.loads(done.stdout)
        except json.JSONDecodeError as error:
            raise RowFailure(f"{label(args)}: no JSON reply (exit {done.returncode}): {error}") from None
        require(reply.get("schema") == "scourge.response.v1", f"{label(args)}: not a response")
        require((done.returncode == 0) == bool(reply.get("ok")), f"{label(args)}: exit and ok disagree")
        return done.returncode, reply

    def ok(self, args: list[str]) -> dict:
        code, reply = self.call(args)
        require(code == 0, f"{label(args)}: exit {code} {reply.get('error')}")
        return reply

    def cli(self, *words: str) -> list[str]:
        return ["--format", "json", "--workspace", str(self.workspace), "--engagement", "demo", *words]

    def follow(self, reply: dict, effects: str = "none") -> list[str]:
        """Return the reply's first generated argv without its program name."""
        action = reply["next"][0]
        require(action["effects"] == effects, f"next action effects {action['effects']}")
        require(action["argv"][0] == "scourge", "generated argv names another program")
        return action["argv"][1:]

    def __enter__(self) -> "Context":
        self.state.mkdir(mode=0o700)
        start = self.ok([
            "--format", "json", "demo", str(self.workspace),
            "--teapot", str(self.instruments["teapot"]),
            "--investigation", str(self.instruments["investigation"]),
        ])
        require(start["result"] == "demo-ready", f"demo: {start.get('result')}")
        self.stop_argv = start["demo"]["stop_argv"][1:]
        self.start = start
        return self

    def __exit__(self, *_exc) -> None:
        if self.stop_argv is not None:
            done = self.raw(self.stop_argv)
            if done.returncode != 0 and _exc[0] is None:
                raise RowFailure(f"demo stop failed: exit {done.returncode}")

    def faults(self) -> list[str]:
        return self.record.read_text().splitlines() if self.record.exists() else []

    # Independent reads of the instruments, outside Scourge. They are passive:
    # Teapot's `pass show`, `flows list` and `jobs list` and Hallpass's
    # `ledger` send no target traffic and spend no units.

    def teapot(self, *words: str) -> dict:
        if self.explore is None:
            self.explore = self.ok(self.cli("status", "--details", "setup"))["explore"]["argv"]
        done = subprocess.run([*self.explore, "--json", *words], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=TIMEOUT)
        require(done.returncode == 0, f"teapot {' '.join(words)}: exit {done.returncode}")
        return json.loads(done.stdout)

    def units(self) -> tuple[int, int]:
        """Teapot's (spent, left) for the pass's request ceiling."""
        [ceiling] = [row for row in self.teapot("pass", "show")["pass"]["ceilings"]
                     if row["counter"] == "requests"]
        return ceiling["spent"], ceiling["left"]

    def flow_ids(self) -> list[int]:
        return sorted(flow["id"] for flow in self.teapot("flows", "list")["flows"])

    def live_jobs(self) -> list[int]:
        return sorted(job["id"] for job in self.teapot("jobs", "list")["jobs"] if job["live"])

    def ledger(self) -> list[dict]:
        """Hallpass's own ledger of the engagement's pass: every block drawn."""
        pass_file = self.teapot("pass", "show")["pass"]["pass_file"]
        done = subprocess.run([str(self.instruments["hallpass"]), "--format", "json", "ledger",
                               pass_file], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=TIMEOUT)
        require(done.returncode == 0, f"hallpass ledger: exit {done.returncode}")
        reply = json.loads(done.stdout)
        require(reply["result"] == "ok" and reply["verified"] is True,
                f"hallpass ledger did not verify: {reply.get('result')}")
        return reply["entries"]

    def wait_for_orphaned_send(self) -> None:
        """Wait until no `teapot requests send` the killed verifier started
        is still running, so later reads see the instrument's final state."""
        require(self.explore is not None, "the bound Teapot is unknown")
        executable = os.path.realpath(next(word for word in self.explore[1:] if "=" not in word))
        deadline = time.monotonic() + 60
        while True:
            running = []
            for pid in filter(str.isdigit, os.listdir("/proc")):
                try:
                    if os.readlink(f"/proc/{pid}/exe") != executable:
                        continue
                    argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
                except OSError:
                    continue
                if b"requests" in argv and b"send" in argv:
                    running.append(pid)
            if not running:
                return
            require(time.monotonic() < deadline, f"orphaned teapot send still running: {running}")
            time.sleep(0.05)


def label(args: list[str]) -> str:
    return " ".join(word for word in args if not word.startswith(("/", "--"))
                    and word not in ("json", "demo"))[:60]


def step_summary(steps: list[dict]) -> list[tuple]:
    return [(step["step"], step["effects"], tuple(step["flow_ids"])) for step in steps]


# ------------------------------------------------------------------ the rows


def prepare_verify(ctx: Context) -> list[str]:
    """Add the demo lead and return the generated live `verify` argv."""
    lead = ctx.ok(ctx.follow(ctx.start))
    plan = ctx.ok(ctx.follow(lead))
    verify = ctx.follow(plan, effects="plant")
    require(verify[6] == "verify" and "--plan" not in verify, f"unexpected verify argv {verify}")
    require(ctx.ok(ctx.cli("list", "runs"))["runs"] == [], "the fixture already has a run")
    return verify


def kill(ctx: Context, verify: list[str], point: str) -> None:
    killed = ctx.raw(verify, fault=point)
    require(killed.returncode == -signal.SIGKILL, f"verify exited {killed.returncode}, not SIGKILL")
    require(killed.stdout == b"", "a killed verifier wrote a reply")
    require(ctx.faults() == [point], f"fault record {ctx.faults()}")


def only_run(ctx: Context, state: str) -> tuple[str, dict]:
    runs = ctx.ok(ctx.cli("list", "runs"))["runs"]
    require(len(runs) == 1 and runs[0]["state"] == state, f"runs {runs}")
    run = runs[0]["id"]
    shown = ctx.ok(ctx.cli("run", "show", run))
    by_key = ctx.ok(ctx.cli("run", "show", "--request-key", shown["request_key"]))
    require(by_key["run"]["id"] == run, "the request key recovers another run")
    return run, shown


def instruments(ctx: Context) -> tuple:
    """Everything the instruments say that recovery must leave alone."""
    return ctx.units(), ctx.flow_ids(), ctx.ledger()


def refused_retry(ctx: Context, verify: list[str], run: str) -> None:
    """A new request for the lead is refused before any step: the run's
    conflict holds and nothing is repeated automatically (INV-14)."""
    code, retry = ctx.call(verify)
    require(code != 0 and retry["error"]["code"] == "CONFLICTING_RUN", f"retry {retry.get('error')}")
    require(retry["run"]["id"] != run, "the retry reopened the run")
    require(ctx.ok(ctx.cli("run", "show", retry["run"]["id"]))["steps"] == [],
            "the refused retry recorded a step")


def keyed_replay(ctx: Context, verify: list[str], run: str, key: str) -> None:
    """The same request key returns the started run as it stands."""
    code, replay = ctx.call([*verify, "--request-key", key])
    require(code != 0 and replay["error"]["code"] == "EFFECT_UNKNOWN", f"keyed {replay.get('error')}")
    require(replay["run"]["id"] == run and replay["request_key"] == key, "keyed replay names another run")
    require(replay["recovery"]["target_requests"] == 0, "keyed replay sent")


def reconcile_unknown(ctx: Context, run: str, owes_cleanup: bool = True) -> dict:
    """Reconcile twice: committed once, effects unknown, cleanup still owed
    when the run reached a plant, the instrument queried once and its record
    never replaced."""
    _, first = ctx.call(ctx.cli("run", "reconcile", run))
    _, again = ctx.call(ctx.cli("run", "reconcile", run))
    for reply in (first, again):
        require(reply["error"]["code"] == "EFFECT_UNKNOWN", f"reconcile {reply.get('error')}")
        require(reply["error"]["commit_status"] == "committed", "reconcile commit status")
        require(reply["run"]["state"] == "finalized", f"reconciled state {reply['run']['state']}")
        require("reconciliation_required" in reply["run"]["flags"], "no reconciliation flag")
        require(not owes_cleanup or reply["run"]["cleanup"] not in ("complete", "not_required"),
                f"cleanup {reply['run']['cleanup']} is no longer owed")
        detail = reply["reconciliation"]
        require(detail["effects"] == "unknown", f"reconciled effects {detail['effects']}")
        require(detail["target_requests"] == 0 and detail["new_runs"] == 0, f"reconcile {detail}")
    require(first["reconciliation"]["committed"] is True, "first reconcile committed nothing")
    require(again["reconciliation"]["committed"] is False, "second reconcile committed again")
    require(again["reconciliation"]["revision"] == first["reconciliation"]["revision"],
            "second reconcile moved the revision")
    query = first["reconciliation"]["query"]
    require(query is not None, "reconcile did not query the instrument")
    require(again["reconciliation"]["query"] == query, "a later reconcile replaced the query")
    require(ctx.ok(ctx.cli("run", "show", run))["reconciliation"]["query"] == query,
            "run show does not keep the recorded query")
    # Query the job and record units_left when readable (§7.5): the record is
    # the instrument's own reading at that moment.
    _, left = ctx.units()
    require(query["units_left"] == left, f"recorded units_left {query['units_left']}, Teapot {left}")
    require(query["live_jobs"] == ctx.live_jobs(), f"recorded live jobs {query['live_jobs']}")
    return query


def owed_cleanup(shown: dict) -> list[str]:
    names = [item["name"] for item in shown["cleanup"] if item["unresolved"]]
    require(names, f"no cleanup obligation is owed: {shown['cleanup']}")
    return names


def before_run_row(ctx: Context) -> str:
    """§7.5: nothing happened; a new command is safe."""
    point = "before-run-row@verify"
    verify = prepare_verify(ctx)
    before = instruments(ctx)
    kill(ctx, verify, point)
    require(ctx.ok(ctx.cli("list", "runs"))["runs"] == [], "a run row exists")
    require(instruments(ctx) == before, "the instruments changed before the run row")
    done = ctx.ok(verify)
    runs = ctx.ok(ctx.cli("list", "runs"))["runs"]
    require([run["id"] for run in runs] == [done["run"]["id"]], f"runs after the new command {runs}")
    require(runs[0]["state"] == "finalized", f"new command state {runs[0]['state']}")
    return f"killed at {point}; runs=0 units,flows,ledger unchanged; new command={done['result']}"


def run_declared_no_intent(ctx: Context) -> str:
    """§7.5: no step can have started; the same request key reopens the run."""
    point = "run-declared-no-intent@verify"
    verify = prepare_verify(ctx)
    before = instruments(ctx)
    kill(ctx, verify, point)
    run, shown = only_run(ctx, "declared")
    require(shown["steps"] == [], f"steps {shown['steps']}")
    require(instruments(ctx) == before, "the instruments changed before any step intent")
    key = shown["request_key"]
    code, unknown = ctx.call([*verify, "--request-key", "rk_" + "0" * 32])
    require(code != 0 and unknown["error"]["code"] == "OBJECT_NOT_FOUND",
            f"an unissued key {unknown.get('error')}")
    reopened = ctx.ok([*verify, "--request-key", key])
    require(reopened["run"]["id"] == run and reopened["request_key"] == key,
            "the request key did not reopen the declared run")
    runs = ctx.ok(ctx.cli("list", "runs"))["runs"]
    require([item["id"] for item in runs] == [run], f"runs after reopening {runs}")
    require(runs[0]["state"] == "finalized", f"reopened state {runs[0]['state']}")
    return f"killed at {point}; steps=0 instruments unchanged; same key reopened {run}: {reopened['result']}"


def budget_draw(ctx: Context) -> str:
    """§7.5: a charge may have committed; record units_left when readable; no
    refund is assumed (F-13). The first send of a fresh engine makes Teapot
    draw a block of request units from the pass's Hallpass ledger. The
    verifier dies once that send's process has started, so only the
    instruments know whether the block was drawn and the request sent."""
    point = "budget-draw@round.1.I1"
    verify = prepare_verify(ctx)
    require(ctx.ledger() == [], "a block was drawn before the run")
    kill(ctx, verify, point)
    ctx.wait_for_orphaned_send()
    run, shown = only_run(ctx, "declared")
    steps = step_summary(shown["steps"])
    require(steps == [("round.1.I1", None, ())], f"steps {steps}")
    require(shown["run_effects"] == "unknown", f"run effects {shown['run_effects']}")
    require("EFFECT_UNKNOWN" in shown["blockers"], f"blockers {shown['blockers']}")
    drawn = instruments(ctx)
    blocks = drawn[2]
    require(len(blocks) <= 1 and all(entry["note"].startswith("teapot") for entry in blocks),
            f"ledger after the kill {blocks}")

    # I1 plants nothing, so the run owes no cleanup.
    query = reconcile_unknown(ctx, run, owes_cleanup=False)
    require(query["capture"] == "interrupted", f"capture {query['capture']}")
    refused_retry(ctx, verify, run)
    keyed_replay(ctx, verify, run, shown["request_key"])
    # The charge stands: no refund entry, no new draw, no repeated send.
    require(instruments(ctx) == drawn, "recovery changed the instruments")
    after = step_summary(ctx.ok(ctx.cli("run", "show", run))["steps"])
    require(after == steps, f"steps changed by recovery: {after}")
    spent, left = drawn[0]
    return (f"killed at {point}; ledger blocks={len(blocks)} teapot spent={spent} "
            f"units_left={query['units_left']} recorded; effects=unknown; no refund, nothing repeated")


def intent_persisted_response_unavailable(ctx: Context) -> str:
    """§7.5: the request may have reached the target; effects stay unknown
    without evidence bound to this run and step, conflicting runs stay
    blocked, nothing is repeated, and the operator disposes by name. The
    verifier dies after Teapot finished the plant and before it read the
    reply, so the plant did reach the target: a flow above the step's floor
    is not evidence bound to the step (INV-41)."""
    point = "intent-persisted-response-unavailable@round.1.P"
    verify = prepare_verify(ctx)
    kill(ctx, verify, point)
    run, shown = only_run(ctx, "declared")
    steps = step_summary(shown["steps"])
    require([step[0] for step in steps] == ["round.1.I1", "round.1.I2", "round.1.P"],
            f"steps {steps}")
    require(steps[2][1:] == (None, ()), f"the plant claims an outcome: {steps[2]}")
    floor = shown["steps"][2]["flow_id_floor"]
    sent = instruments(ctx)
    require(any(flow > floor for flow in sent[1]), "the instrument kept no flow for the plant")
    require(shown["run_effects"] == "unknown", f"run effects {shown['run_effects']}")
    names = owed_cleanup(shown)

    query = reconcile_unknown(ctx, run)
    require(query["capture"] == "interrupted" and query["originals_linked"] == 2,
            f"capture {query}")
    refused_retry(ctx, verify, run)
    keyed_replay(ctx, verify, run, shown["request_key"])
    require(instruments(ctx) == sent, "recovery sent or spent")
    later = ctx.ok(ctx.cli("run", "show", run))
    require(step_summary(later["steps"]) == steps, "recovery changed the steps")
    require(owed_cleanup(later) == names, "recovery resolved a cleanup obligation")
    result = dispose_then_verify(ctx, verify, run, names)
    return (f"killed at {point}; plant flow above floor {floor} kept unknown; "
            f"reconcile=unknown,idempotent owed={','.join(name.split('/')[1] for name in names)}; "
            f"{result}")


def dispose_then_verify(ctx: Context, verify: list[str], run: str, names: list[str]) -> str:
    """§7.5: "the operator then disposes of the run by name" (bn-1duk). The
    disposition releases the run's conflict keys and changes nothing else:
    effects stay unknown, cleanup stays owed, the run stays listed. A new
    verification of the same lead then reaches a result. A repeat is
    idempotent, and a run whose effects are established is refused."""
    reason = "crash matrix: the operator checked the target by hand"
    disposed = ctx.ok(ctx.cli("run", "dispose", run, "--reason", reason, "--actor", "operator"))
    detail = disposed["disposition"]
    require(disposed["result"] == "run-disposed" and detail["newly_disposed"] is True,
            f"dispose {disposed.get('result')} {detail}")
    require(detail["conflict_keys_released"], f"no conflict key released: {detail}")
    require(detail["target_requests"] == 0 and detail["new_runs"] == 0, f"dispose {detail}")
    require(disposed["run_effects"] == "unknown", f"dispose effects {disposed['run_effects']}")
    again = ctx.ok(ctx.cli("run", "dispose", run, "--reason", "again"))
    require(again["disposition"]["newly_disposed"] is False
            and again["disposition"]["revision"] == detail["revision"]
            and again["disposition"]["reason"] == reason, f"repeat {again['disposition']}")
    shown = ctx.ok(ctx.cli("run", "show", run))
    require(shown["run_effects"] == "unknown", f"disposed effects {shown['run_effects']}")
    require(shown["disposition"]["disposed"] is True, f"show disposition {shown['disposition']}")
    require("EFFECT_UNKNOWN" in shown["blockers"], f"blockers {shown['blockers']}")
    require(owed_cleanup(shown) == names, "the disposition resolved a cleanup obligation")
    listed = ctx.ok(ctx.cli("list", "runs"))
    require(listed["run_effects"].get(run) == "unknown", f"listed {listed['run_effects']}")
    require(run in listed.get("run_dispositions", {}), "list runs does not name the disposition")

    done = ctx.ok(verify)
    require(done["run"]["id"] != run and done["run"]["state"] == "finalized",
            f"verify after dispose {done.get('run')}")
    code, refused = ctx.call(ctx.cli("run", "dispose", done["run"]["id"], "--reason", reason))
    require(code != 0 and refused["error"]["code"] == "OBJECT_NOT_FOUND"
            and refused["disposition"]["refused"] == "effects_established",
            f"dispose of a settled run {refused.get('error')}")
    return (f"disposed {run}: released {len(detail['conflict_keys_released'])} keys, "
            f"effects unknown, repeat idempotent; verify after dispose={done['result']}")


def verifier_killed_mid_run(ctx: Context) -> str:
    """§7.5: the instrument's job may continue; query the job; finalize with
    what was captured; cleanup remains owed. The verifier dies right after
    the instrument answered the plant and before any of its reply is
    persisted.
    """
    point = "verifier-killed-mid-run@round.1.P"
    verify = prepare_verify(ctx)
    kill(ctx, verify, point)

    # The run is listed and recoverable by its key; nothing claims an effect.
    run, shown = only_run(ctx, "declared")
    listed = ctx.ok(ctx.cli("list", "runs"))["run_effects"]
    require(listed == {run: "unknown"}, f"list runs effects {listed}")
    require(shown["run_effects"] == "unknown", f"run effects {shown['run_effects']}")
    require("EFFECT_UNKNOWN" in shown["blockers"], f"blockers {shown['blockers']}")
    require(shown["reconciliation"]["unresolved"] is True, "the run is not unresolved")
    require(shown["reconciliation"]["query"] is None, "a query exists before reconcile")
    steps = step_summary(shown["steps"])
    require([step[0] for step in steps] == ["round.1.I1", "round.1.I2", "round.1.P"],
            f"steps {steps}")
    require(all(step[1] == "observed" and step[2] for step in steps[:2]), f"identity steps {steps}")
    require(steps[2][1:] == (None, ()), f"the plant claims an outcome: {steps[2]}")
    require(all(original is None for step in shown["steps"] for original in step["originals"]),
            "an original was linked before reconcile")
    names = owed_cleanup(shown)

    refused_retry(ctx, verify, run)
    sent = instruments(ctx)

    # Query the job, finalize the open capture as interrupted with what the
    # killed verifier captured, link each retained original to its step,
    # keep effects unknown and cleanup owed, send nothing; idempotent.
    query = reconcile_unknown(ctx, run)
    require(query["capture"] == "interrupted", f"capture {query['capture']}")
    require(query["live_jobs"] == [], f"live jobs {query['live_jobs']}")
    after = ctx.ok(ctx.cli("run", "show", run))
    require(step_summary(after["steps"]) == steps, f"steps changed by reconcile: {after['steps']}")
    originals = [step["originals"] for step in after["steps"]]
    require(all(original for original in originals[0] + originals[1]) and originals[2] == [],
            f"originals after reconcile {originals}")
    require(query["originals_linked"] == 2, f"originals linked {query['originals_linked']}")
    require(owed_cleanup(after) == names, "reconcile resolved a cleanup obligation")
    keyed_replay(ctx, verify, run, shown["request_key"])
    require(instruments(ctx) == sent, "recovery sent or spent")
    return (f"killed at {point}; steps={len(steps)} effects=unknown retry=CONFLICTING_RUN "
            f"reconcile: units_left={query['units_left']} live_jobs=0 capture=interrupted "
            f"originals=2 owed={len(names)} idempotent")


def lead_status(ctx: Context, lead: str) -> tuple[str | None, str | None]:
    """The lead's finding status and deciding record, as `show` computes them."""
    finding = ctx.ok(ctx.cli("show", lead, "--depth", "full"))["finding"]
    return (None, None) if finding is None else (finding["status"], finding["deciding_record"])


def store_rows(ctx: Context) -> list[tuple]:
    """Every row of the coordination store, read-only: what "no change to the
    store" is checked against."""
    path = ctx.workspace / ".scourge" / "state.sqlite3"
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = [row[0] for row in db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")]
        return [(table, sorted(map(repr, db.execute(f'SELECT * FROM "{table}"'))))
                for table in tables]
    finally:
        db.close()


def reconcile_twice(ctx: Context, run: str) -> tuple[dict, dict]:
    _, first = ctx.call(ctx.cli("run", "reconcile", run))
    _, again = ctx.call(ctx.cli("run", "reconcile", run))
    for reply in (first, again):
        detail = reply["reconciliation"]
        require(detail["target_requests"] == 0 and detail["new_runs"] == 0, f"reconcile {detail}")
    require(again["reconciliation"]["committed"] is False, "a second reconcile committed")
    return first, again


def capture_interrupted(ctx: Context) -> str:
    """§7.5: partial originals; keep them; the oracle returns
    EVIDENCE_INCOMPLETE. M0-ADD-02: the interrupted capture is retained,
    unsettled and invalid, with no inferred claim. The verifier dies after
    every step answered and the end observation was attached, while the
    capture is still open: only recovery can seal it."""
    point = "capture-interrupted@capture.end"
    verify = prepare_verify(ctx)
    lead = verify[7]
    kill(ctx, verify, point)
    run, shown = only_run(ctx, "declared")
    steps = shown["steps"]
    require(steps and all(step["effects"] == "observed" and step["flow_ids"] for step in steps),
            f"steps {step_summary(steps)}")
    require(all(original is None for step in steps for original in step["originals"]),
            "an original was linked before recovery")
    # The final round's primary is held for the reproduction (bn-23m6), so
    # it stays owed while the run is open; nothing else is.
    require(not [item for item in shown["cleanup"]
                 if item["unresolved"] and not item.get("held")],
            f"cleanup owed {shown['cleanup']}")
    require(lead_status(ctx, lead) == (None, None), "a verdict exists before recovery")
    sent = instruments(ctx)

    first, again = reconcile_twice(ctx, run)
    for reply in (first, again):
        require(reply["error"]["code"] == "EVIDENCE_INCOMPLETE", f"reconcile {reply.get('error')}")
        require(reply["error"]["commit_status"] == "committed", "reconcile commit status")
        require(reply["run"]["state"] == "finalized" and reply["run"]["oracle_result"] is None,
                f"reconciled run {reply['run']}")
        require(reply["reconciliation"]["effects"] == "observed", "reconcile lost the effects")
    require(first["reconciliation"]["committed"] is True, "the first reconcile committed nothing")
    query = first["reconciliation"]["query"]
    require(query is not None and query["capture"] == "interrupted", f"query {query}")
    require(again["reconciliation"]["query"] == query, "a later reconcile replaced the query")
    flows = sum(len(step["flow_ids"]) for step in steps)
    require(query["originals_linked"] == flows, f"linked {query['originals_linked']} of {flows}")

    # Keep them: every flow's original is retained and linked to its step.
    after = ctx.ok(ctx.cli("run", "show", run))
    require(step_summary(after["steps"]) == step_summary(steps), "recovery changed the steps")
    require(all(original for step in after["steps"] for original in step["originals"]),
            "an original was not kept")
    require(after["reconciliation"]["query"]["capture"] == "interrupted", "run show lost the seal")
    # Unsettled and invalid: no verdict, nothing sent, and a deliberate new
    # verification is a new run.
    require(lead_status(ctx, lead) == (None, None), "the interrupted capture produced a verdict")
    require(instruments(ctx) == sent, "recovery sent or spent")
    fresh = ctx.ok(verify)
    require(fresh["run"]["id"] != run and fresh["result"] == "verified", f"new run {fresh.get('result')}")
    require(lead_status(ctx, lead)[1] == fresh["verification"]["record_id"],
            "the verdict rests on another run")
    return (f"killed at {point}; reconcile=EVIDENCE_INCOMPLETE effects=observed capture=interrupted "
            f"originals kept {flows}/{flows}; no verdict; idempotent; a new run verified")


def lead_finding(ctx: Context, lead: str) -> dict | None:
    return ctx.ok(ctx.cli("show", lead, "--depth", "full"))["finding"]


def publication_row(ctx: Context, point: str) -> str:
    """The run is settled and the verifier-owned publication intents of all
    its parts are pending when the verifier dies. Four rounds do not fit one
    record, so the run is published as two linked parts (bn-2a1o), every
    intent staged before the first write and every part linked in one
    transaction. `run reconcile` finishes every pending part from its intent
    and Investigation's same-key receipt, links all of them or none, and
    sends nothing."""
    verify = prepare_verify(ctx)
    lead = verify[7]
    rounds = verify.index("--rounds")
    verify = [*verify[:rounds + 1], "4", *verify[rounds + 2:]]
    kill(ctx, verify, point)
    run, shown = only_run(ctx, "finalized")
    require(shown["run_effects"] == "observed", f"run effects {shown['run_effects']}")
    require(lead_finding(ctx, lead) is None, "the chain head advanced before recovery")
    sent = instruments(ctx)

    first, again = reconcile_twice(ctx, run)
    require(first["ok"] and first["result"] == "reconciled", f"reconcile {first.get('error')}")
    published = first["publication"]
    parts = published["parts"]
    require(published["state"] == "complete" and published["finished"] is True
            and len(parts) == 2 and all(part["state"] == "complete" for part in parts),
            f"publication {published}")
    require(published["sequence"] == 2, f"the last part is at sequence {published['sequence']}")
    require(again["ok"] and again["publication"]["finished"] is False
            and again["publication"]["state"] == "complete"
            and [part["intent_id"] for part in again["publication"]["parts"]]
            == [part["intent_id"] for part in parts],
            f"second reconcile {again.get('publication')}")
    finding = lead_finding(ctx, lead)
    require(finding is not None and finding["status"] == "verified"
            and finding["status_record"] == published["record_id"] == parts[-1]["record_id"],
            f"lead {finding}")
    records = ctx.ok(ctx.cli("show", run))["records"]
    require([(item["part_index"], item["part_of"], item["sequence"], item["record_id"])
             for item in records]
            == [(1, 2, 1, parts[0]["record_id"]), (2, 2, 2, parts[1]["record_id"])],
            f"run records {records}")
    # The report reads the linked run as one record: k of n over every
    # part's rounds, with both parts' artifacts.
    [entry] = [record for section in ctx.ok(ctx.cli("report"))["report"]["sections"]
               for item in section["findings"] for record in item["records"]]
    observed = entry["observed"]
    require(observed["rounds"] == 4 and 1 <= observed["true_rounds"] <= 4
            and len(entry["evidence"]["parts"]) == 2,
            f"the lead does not read k of 4 over both parts: {observed}")
    require(instruments(ctx) == sent, "recovery sent or spent")
    # Nothing to repeat: the same request key returns the finished run.
    keyed = ctx.ok([*verify, "--request-key", shown["request_key"]])
    require(keyed["run"]["id"] == run, "the request key started another run")
    require(len(ctx.ok(ctx.cli("list", "runs"))["runs"]) == 1, "recovery started a run")
    require(instruments(ctx) == sent, "the keyed replay sent or spent")
    return (f"killed at {point}; reconcile linked both parts of a 4-round run "
            f"(last at sequence 2), lead {observed['true_rounds']} of 4; idempotent; nothing sent")


def evidence_stored_ack_lost(ctx: Context) -> str:
    """§7.5: the artifact may exist; retry with the same ID. Investigation
    committed part 1 under its intent's command key and the verifier died
    before reading the receipt, so part 2 was never written."""
    return publication_row(ctx, "evidence-stored-ack-lost@verification-publication")


def record_stored_head_not_advanced(ctx: Context) -> str:
    """§7.5: the artifact may belong to an interrupted publication; reconcile
    matches each part against its persisted intent and finishes only that
    publication. The verifier died after it read and checked both stored
    parts, before the one chain transaction."""
    return publication_row(ctx, "record-stored-head-not-advanced@publication")


def report_render_failed(ctx: Context) -> str:
    """§7.5: evidence intact; render again. The report dies after both views
    are rendered and staged and before either is at its path."""
    point = "report-render-failed@report"
    verify = prepare_verify(ctx)
    require(ctx.ok(verify)["result"] == "verified", "the fixture did not verify")
    reports = ctx.workspace / ".scourge" / "generated" / "reports"
    store, sent = store_rows(ctx), instruments(ctx)
    argv = ctx.cli("report")
    kill(ctx, argv, point)
    left = sorted(path.name for path in reports.iterdir())
    require(not [name for name in left if name.endswith((".md", ".json"))], f"a view was published: {left}")
    require(len([name for name in left if name.startswith(".partial-")]) == 2, f"staging {left}")
    require(store_rows(ctx) == store, "the killed render changed the store")

    rendered = ctx.ok(argv)
    snapshot = rendered["report"]["snapshot"]["id"]
    views = {kind: Path(path) for kind, path in rendered["report_files"].items()}
    require(sorted(path.name for path in reports.iterdir())
            == [".lock", f"{snapshot}.json", f"{snapshot}.md"],
            f"reports after rendering again {sorted(reports.iterdir())}")
    first = {kind: path.read_bytes() for kind, path in views.items()}
    again = ctx.ok(argv)
    require(again["report"]["snapshot"]["id"] == snapshot, "rendering again named another snapshot")
    require({kind: path.read_bytes() for kind, path in views.items()} == first,
            "rendering again changed the views")
    require(store_rows(ctx) == store and instruments(ctx) == sent, "rendering changed the stores")
    return (f"killed at {point}; no view published, store unchanged; rendered again as "
            f"snapshot {snapshot[:12]}, the same twice; dead staging removed")


ROWS: tuple[Row, ...] = (
    Row("before-run-row", "Before the run row", "bn-2kqf", ALL_INSTRUMENTS, before_run_row),
    Row("run-declared-no-intent", "Run declared, no step intent persisted", "bn-2kqf",
        ALL_INSTRUMENTS, run_declared_no_intent),
    Row("budget-draw", "During the instrument's budget draw", "bn-2kqf", ALL_INSTRUMENTS,
        budget_draw),
    Row("intent-persisted-response-unavailable", "Step intent persisted, response unavailable",
        "bn-2kqf", ALL_INSTRUMENTS, intent_persisted_response_unavailable),
    Row("verifier-killed-mid-run", "Verifier killed mid-run", "bn-2kqf", ALL_INSTRUMENTS,
        verifier_killed_mid_run),
    Row("capture-interrupted", "Capture interrupted", "bn-3rtt", ALL_INSTRUMENTS,
        capture_interrupted),
    Row("evidence-stored-ack-lost", "Evidence stored, acknowledgment lost", "bn-3rtt",
        ALL_INSTRUMENTS, evidence_stored_ack_lost),
    Row("record-stored-head-not-advanced", "Record stored, chain head not advanced", "bn-3rtt",
        ALL_INSTRUMENTS, record_stored_head_not_advanced),
    Row("report-render-failed", "Report render failed", "bn-3rtt", ALL_INSTRUMENTS,
        report_render_failed),
)


# ----------------------------------------------------------------- accounting


def select(requested: list[str] | None) -> list[Row]:
    if not requested:
        return list(ROWS)
    known = {row.id for row in ROWS}
    unknown = [row for row in requested if row not in known]
    if unknown:
        raise ValueError(f"unknown rows: {unknown}")
    return [row for row in ROWS if row.id in requested]


def account(results: list[tuple[str, str, str]]) -> dict:
    """Count one result per §7.5 row. Only a matrix of passes is complete."""
    if [row_id for row_id, _, _ in results] != [row.id for row in ROWS]:
        raise ValueError("the results must name every §7.5 row once, in table order")
    counts = dict.fromkeys(OUTCOMES, 0)
    for row_id, outcome, _ in results:
        if outcome not in counts:
            raise ValueError(f"{row_id}: unknown outcome {outcome!r}")
        counts[outcome] += 1
    summary = {"schema": SCHEMA, "rows": len(ROWS)}
    summary.update({outcome.replace("-", "_"): count for outcome, count in counts.items()})
    summary["complete"] = counts["passed"] == len(ROWS)
    return summary


def run_rows(selected: list[Row], run_one: Callable[[Row], str]) -> list[tuple[str, str, str]]:
    results = []
    for row in ROWS:
        if row not in selected:
            results.append((row.id, "not-run", "left out by --row"))
        elif row.check is None:
            results.append((row.id, "unimplemented", f"no check yet; {row.owner}"))
        else:
            try:
                results.append((row.id, "passed", run_one(row)))
            except (RowFailure, KeyError, IndexError, TypeError, OSError,
                    subprocess.SubprocessError) as error:
                results.append((row.id, "failed", f"{type(error).__name__}: {error}"))
    return results


def report(results: list[tuple[str, str, str]]) -> dict:
    for row_id, outcome, detail in results:
        print(f"row {row_id}: {outcome} ({detail})", flush=True)
    summary = account(results)
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    return summary


def revision() -> str:
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True)
    return f"{head.stdout.strip()} tree={'dirty' if dirty.stdout.strip() else 'clean'}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--teapot", type=Path)
    parser.add_argument("--hallpass", type=Path)
    parser.add_argument("--investigation", type=Path)
    parser.add_argument("--row", action="append", help="run only this row; the matrix still fails")
    add_keep_argument(parser)
    args = parser.parse_args(argv)
    try:
        selected = select(args.row)
    except ValueError as error:
        parser.error(str(error))
    paths = {"teapot": args.teapot, "hallpass": args.hallpass, "investigation": args.investigation}
    # Scratch honours TMPDIR (keep it short: Teapot's Unix socket path limit).
    root = make_scratch("sg-crash-", keep=args.keep)
    try:
        admitted = preflight(selected, paths, root)
        scourge = build()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"crash matrix unavailable; no row was run\n{error}", file=sys.stderr)
        report([(row.id, "not-run", "unavailable") for row in ROWS])
        shutil.rmtree(root, ignore_errors=True)
        return 1
    print(f"crash matrix: revision={revision()} " + " ".join(
        f"{role}={pin(role)[:12]}" for role in admitted), flush=True)

    def run_one(row: Row) -> str:
        scratch = root / row.id
        scratch.mkdir(mode=0o700)
        with Context(scourge, admitted, scratch) as ctx:
            return row.check(ctx)

    # make_scratch removes the scratch root at exit unless --keep is set.
    summary = report(run_rows(selected, run_one))
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
