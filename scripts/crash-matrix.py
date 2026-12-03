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
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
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
        return json.loads((CONTRACTS / "manifest.json").read_text())["binary_sha256"]
    if role == "investigation":
        conformance = json.loads((CONTRACTS / "evidence/investigation-conformance.json").read_text())
        return conformance["investigation"]["binary_sha256"]
    if role == "hallpass":
        # The pin every Hallpass-using harness enforces (docs/tamper-matrix.md).
        # `scripts/build-hallpass-pin.py` builds it reproducibly into the cache.
        return re.search(r"^HALLPASS_PIN = '([0-9a-f]{64})'$",
                         (ROOT / "scripts/candidate-topology.py").read_text(), re.M)[1]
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


def label(args: list[str]) -> str:
    return " ".join(word for word in args if not word.startswith(("/", "--"))
                    and word not in ("json", "demo"))[:60]


def step_summary(steps: list[dict]) -> list[tuple]:
    return [(step["step"], step["effects"], tuple(step["flow_ids"])) for step in steps]


# ------------------------------------------------------------------ the rows


def verifier_killed_mid_run(ctx: Context) -> str:
    """§7.5: the instrument's job may continue; finalize with what was
    captured; cleanup remains owed. The verifier dies right after the
    instrument answered the plant and before any of its reply is persisted.
    """
    point = "verifier-killed-mid-run@round.1.P"
    lead = ctx.ok(ctx.follow(ctx.start))
    plan = ctx.ok(ctx.follow(lead))
    verify = ctx.follow(plan, effects="plant")
    require(verify[6] == "verify" and "--plan" not in verify, f"unexpected verify argv {verify}")
    require(ctx.ok(ctx.cli("list", "runs"))["runs"] == [], "the fixture already has a run")

    killed = ctx.raw(verify, fault=point)
    require(killed.returncode == -signal.SIGKILL, f"verify exited {killed.returncode}, not SIGKILL")
    require(killed.stdout == b"", "a killed verifier wrote a reply")
    require(ctx.faults() == [point], f"fault record {ctx.faults()}")

    # The run is listed and recoverable by its key; nothing claims an effect.
    runs = ctx.ok(ctx.cli("list", "runs"))["runs"]
    require(len(runs) == 1 and runs[0]["state"] == "declared", f"runs after kill {runs}")
    run = runs[0]["id"]
    listed = ctx.ok(ctx.cli("list", "runs"))["run_effects"]
    require(listed == {run: "unknown"}, f"list runs effects {listed}")
    shown = ctx.ok(ctx.cli("run", "show", run))
    by_key = ctx.ok(ctx.cli("run", "show", "--request-key", shown["request_key"]))
    require(by_key["run"]["id"] == run, "the request key recovers another run")
    require(shown["run_effects"] == "unknown", f"run effects {shown['run_effects']}")
    require("EFFECT_UNKNOWN" in shown["blockers"], f"blockers {shown['blockers']}")
    require(shown["reconciliation"]["unresolved"] is True, "the run is not unresolved")
    steps = step_summary(shown["steps"])
    require([step[0] for step in steps] == ["round.1.I1", "round.1.I2", "round.1.P"],
            f"steps {steps}")
    require(all(step[1] == "observed" and step[2] for step in steps[:2]), f"identity steps {steps}")
    require(steps[2][1:] == (None, ()), f"the plant claims an outcome: {steps[2]}")

    # A new request for the same lead is refused before any step: the
    # killed run's conflict holds and nothing is repeated automatically.
    code, retry = ctx.call(verify)
    require(code != 0 and retry["error"]["code"] == "CONFLICTING_RUN", f"retry {retry.get('error')}")
    require(retry["run"]["id"] != run, "the retry reopened the killed run")
    require(ctx.ok(ctx.cli("run", "show", retry["run"]["id"]))["steps"] == [],
            "the refused retry recorded a step")

    # Reconciliation finalizes what was captured, keeps effects unknown and
    # cleanup owed, sends nothing and is idempotent.
    _, first = ctx.call(ctx.cli("run", "reconcile", run))
    _, again = ctx.call(ctx.cli("run", "reconcile", run))
    for reply in (first, again):
        require(reply["error"]["code"] == "EFFECT_UNKNOWN", f"reconcile {reply.get('error')}")
        require(reply["error"]["commit_status"] == "committed", "reconcile commit status")
        require(reply["run"]["state"] == "finalized", f"reconciled state {reply['run']['state']}")
        require("reconciliation_required" in reply["run"]["flags"], "no reconciliation flag")
        require(reply["run"]["cleanup"] not in ("complete", "not_required"),
                f"cleanup {reply['run']['cleanup']} is no longer owed")
        detail = reply["reconciliation"]
        require(detail["effects"] == "unknown", f"reconciled effects {detail['effects']}")
        require(detail["target_requests"] == 0 and detail["new_runs"] == 0, f"reconcile {detail}")
    require(first["reconciliation"]["committed"] is True, "first reconcile committed nothing")
    require(again["reconciliation"]["committed"] is False, "second reconcile committed again")
    require(again["reconciliation"]["revision"] == first["reconciliation"]["revision"],
            "second reconcile moved the revision")
    after = step_summary(ctx.ok(ctx.cli("run", "show", run))["steps"])
    require(after == steps, f"steps changed by retry or reconcile: {after}")
    return (f"killed at {point}; steps={len(steps)} effects=unknown "
            f"cleanup={first['run']['cleanup']} retry=CONFLICTING_RUN reconcile=finalized,idempotent")


ROWS: tuple[Row, ...] = (
    Row("before-run-row", "Before the run row", "bn-2kqf", ALL_INSTRUMENTS),
    Row("run-declared-no-intent", "Run declared, no step intent persisted", "bn-2kqf",
        ALL_INSTRUMENTS),
    Row("budget-draw", "During the instrument's budget draw", "bn-2kqf", ALL_INSTRUMENTS),
    Row("intent-persisted-response-unavailable", "Step intent persisted, response unavailable",
        "bn-2kqf", ALL_INSTRUMENTS),
    Row("verifier-killed-mid-run", "Verifier killed mid-run", "bn-1bxq",
        ("teapot", "investigation"), verifier_killed_mid_run),
    Row("capture-interrupted", "Capture interrupted", "bn-3rtt", ALL_INSTRUMENTS),
    Row("evidence-stored-ack-lost", "Evidence stored, acknowledgment lost", "bn-3rtt",
        ALL_INSTRUMENTS),
    Row("record-stored-head-not-advanced", "Record stored, chain head not advanced", "bn-3rtt",
        ALL_INSTRUMENTS),
    Row("report-render-failed", "Report render failed", "bn-3rtt", ALL_INSTRUMENTS),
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
    args = parser.parse_args(argv)
    try:
        selected = select(args.row)
    except ValueError as error:
        parser.error(str(error))
    paths = {"teapot": args.teapot, "hallpass": args.hallpass, "investigation": args.investigation}
    # Teapot's Unix control socket path is short; keep scratch under /tmp.
    root = Path(tempfile.mkdtemp(prefix="sg-crash-", dir="/tmp"))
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

    summary = report(run_rows(selected, run_one))
    if summary["failed"]:
        print(f"scratch kept at {root}", file=sys.stderr)
    else:
        shutil.rmtree(root, ignore_errors=True)
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
