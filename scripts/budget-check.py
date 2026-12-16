#!/usr/bin/env python3
"""Budget, attribution and run serialization on the real backend (M2.7.2).

Plan §7.3, §7.4, INV-16, INV-18 and F-44, through the public CLI, with the
pinned Teapot, Hallpass and Investigation and no `scourge demo`. The script
plays the operator: it starts the development fixture as an ordinary
loopback process, writes a Hallpass pass with a request ceiling of its own
choosing, and binds each case with `scourge init --runtime`. The CLI is the
instrumented build (scripts/crash-matrix.py), so a verifier can be held at
its `cancel-window` pause while the script acts on the real instruments.

* budget-exhausted: the pass's ceiling is below what the default run
  compiles to. The verify is refused BUDGET_REFUSED at admission, before any
  target request: Teapot's flows and Hallpass's ledger do not change. A
  smaller run fits and verifies; runs then spend the pass until the next one
  no longer fits and is refused BUDGET_REFUSED too (exhaustion), again with
  nothing sent.
* outside-spender: a verifier is held mid-run. A second Teapot project, not
  Scourge's, spends on the same Hallpass pass. The run finishes. Its record
  keeps the pass-wide counters it saw, attribution `unestablished`, and no
  charge, no observed send count and no job list: the outside spender's
  units are not charged to the run (F-44). Both engines spend through one
  Hallpass ledger and witness (the outsider runs with the verifier's XDG
  state directory), so the record's counters, read when the verifier spends,
  include the outside units. The outside spender then drains the pass until
  the ledger cannot cover a run while the verifier's own Teapot, which reads
  the ledger only when it spends, still reads plenty left; `verify --plan`
  names BUDGET_REFUSED from the same pass-wide count and
  the next verify is refused BUDGET_REFUSED at admission, before any send.
  Every refused verify leaves a run that reads effects `none` in `run show`,
  `list runs` and `status`, not `unknown` (plan 7.5).
* exact-accounting: an engagement with `required_accounting = "exact_per_run"`
  binds, `verify --plan` names ACCOUNTING_UNESTABLISHED, and `verify` is
  refused ACCOUNTING_UNESTABLISHED (exit 8) with a message naming exact
  per-run accounting, starting no step and sending nothing. The same pass and
  fixture without the requirement verify.
* concurrent-verify: one verifier is held mid-run. A second `verify` of the
  same lead, and one of a lead for another property, are refused
  CONFLICTING_RUN (INV-18) with nothing sent, while Teapot's flows are
  unchanged. Each refused run reads effects none. Once the first run finishes, the second verify runs and its
  record starts after the first record finished.

Not part of `just check`. Output is one line per case and one
`scourge.budget-check.v1` summary line.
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
op = load("operator_runtime_check", "operator-runtime-check.py")

SCHEMA = "scourge.budget-check.v1"
require = matrix.require
RowFailure = matrix.RowFailure
PAUSE_POINT = f"{cancel.PAUSE}@{cancel.PLANT}"
# One compiled round is 41 requests (verify --plan): 35 for its dispatches and
# 6 for the two owner reads that confirm a removal answered with a 2xx other
# than 204 (bn-3e9a). The default is two rounds.
ONE_ROUND = 41
TWO_ROUNDS = 82


class Lane:
    """The fixture, the pinned instruments and one scratch directory."""

    def __init__(self, scourge: Path, fixture: Path, instruments: dict[str, Path], base: Path):
        self.scourge, self.instruments, self.base = scourge, instruments, base
        (base / "fixture").mkdir(mode=0o700)
        self.fixture, self.origin, self.port = op.start_fixture(fixture, base / "fixture")
        self.stops: list[list[str]] = []
        self.seq = 0

    def close(self) -> None:
        for argv in self.stops:
            subprocess.run(argv, capture_output=True, timeout=60, check=False)
        if self.fixture.poll() is None:
            os.killpg(self.fixture.pid, signal.SIGINT)
            try:
                self.fixture.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(self.fixture.pid, signal.SIGKILL)
                self.fixture.wait(timeout=10)

    def env(self, fault: str | None = None, record: Path | None = None) -> dict[str, str]:
        env = dict(os.environ)
        if fault is not None:
            env["SCOURGE_FAULT_POINT"] = fault
            env["SCOURGE_FAULT_RECORD"] = str(record)
        return env

    def bind(self, ceiling: int, accounting: str | None = None) -> "Bound":
        """Write a pass with `ceiling` requests and bind a fresh workspace to it."""
        self.seq += 1
        operator = self.base / f"o{self.seq}"
        operator.mkdir(mode=0o700)
        (operator / "creds").mkdir(mode=0o700)
        creds = {}
        for session, password in op.ACCOUNTS.items():
            source = operator / "creds" / session
            source.write_text(op.login(self.origin, session.replace("_", "-"), password) + "\n")
            source.chmod(0o600)
            creds[session] = source
        passfile = operator / "pass.toml"
        op.write_pass(passfile, self.port)
        text = passfile.read_text()
        require(text.count("requests = 2000") == 1, "the pass has no single request ceiling")
        passfile.write_text(text.replace("requests = 2000", f"requests = {ceiling}"))
        engagement = operator / "engagement.toml"
        text = op.ENGAGEMENT.read_text()
        old = 'required_enforcement = "none"'
        require(text.count(old) == 1, "the example engagement has no single required_enforcement")
        if accounting is not None:
            text = text.replace(old, f'{old}\nrequired_accounting = "{accounting}"')
        engagement.write_text(text)
        lines = [
            'schema_version = "scourge.operator-runtime.v1"',
            f'origin = "{self.origin}"',
            'environment = "simulated"',
            f'home = "{operator / "home"}"',
            f'pass = "{passfile}"',
            'owner = "alice"',
            "",
            "[executables]",
            f'teapot = "{self.instruments["teapot"]}"',
            f'investigation = "{self.instruments["investigation"]}"',
            f'hallpass = "{self.instruments["hallpass"]}"',
        ]
        for session, source in creds.items():
            lines += ["", f"[credentials.{session}]", 'cookie = "scourge_session"',
                      f'source = "{source}"']
        runtime = operator / "runtime.toml"
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)
        workspace = self.base / f"w{self.seq}"
        code, reply = self.run("init", workspace, "--engagement", engagement, "--runtime", runtime,
                               workspace_flag=False)
        require(code == 0 and reply.get("ok"), f"init refused: {reply.get('error')}")
        self.stops.append(reply["host_steps"][0]["argv"])
        return Bound(self, workspace, operator, passfile)

    def run(self, *args, workspace: Path | None = None, workspace_flag: bool = True,
            env: dict | None = None) -> tuple[int, dict]:
        argv = [str(self.scourge), "--format", "json"]
        if workspace is not None and workspace_flag:
            argv += ["--workspace", str(workspace)]
        done = subprocess.run([*argv, *map(str, args)], env=env or self.env(),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=matrix.TIMEOUT, check=False)
        try:
            reply = json.loads(done.stdout)
        except json.JSONDecodeError:
            raise RowFailure(f"scourge {args[:2]}: no JSON reply (exit {done.returncode}): "
                             f"{done.stdout!r} {done.stderr!r}") from None
        return done.returncode, reply


class Bound:
    """One bound workspace on its own pass."""

    def __init__(self, lane: Lane, workspace: Path, operator: Path, passfile: Path):
        self.lane, self.workspace, self.operator, self.passfile = lane, workspace, operator, passfile
        self.explore: list[str] | None = None

    def call(self, *args, fault: str | None = None) -> tuple[int, dict]:
        env = self.lane.env(fault, self.operator / "faults.log") if fault else None
        return self.lane.run(*args, workspace=self.workspace, env=env)

    def ok(self, *args) -> dict:
        code, reply = self.call(*args)
        require(code == 0 and reply.get("ok"), f"{' '.join(map(str, args[:3]))}: exit {code} "
                                               f"{reply.get('error')}")
        return reply

    def popen(self, *args, fault: str) -> subprocess.Popen:
        return subprocess.Popen(
            [str(self.lane.scourge), "--format", "json", "--workspace", str(self.workspace),
             *map(str, args)],
            env=self.lane.env(fault, self.operator / "faults.log"), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def lead(self, prop: str = "orders", title: str = "bob reads alice's object") -> str:
        reply = self.ok("lead", "add", title, "--class", "web-authz/private-object-read",
                        "--property", prop, "--slot", "other=bob")
        return reply["lead"]["id"]

    def runs(self) -> list[dict]:
        return self.ok("list", "runs")["runs"]

    def teapot(self, *words: str) -> dict:
        if self.explore is None:
            self.explore = self.ok("status", "--details", "setup")["explore"]["argv"]
        done = subprocess.run([*self.explore, "--json", *words], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, check=False)
        require(done.returncode == 0, f"teapot {' '.join(words)}: exit {done.returncode}")
        return json.loads(done.stdout)

    def counters(self) -> tuple[int, int]:
        """Teapot's (spent, left) request units for the pass."""
        [row] = [row for row in self.teapot("pass", "show")["pass"]["ceilings"]
                 if row["counter"] == "requests"]
        return row["spent"], row["left"]

    def flows(self) -> list[int]:
        return sorted(flow["id"] for flow in self.teapot("flows", "list")["flows"])

    def ledger(self) -> list[dict]:
        done = subprocess.run([str(self.lane.instruments["hallpass"]), "--format", "json",
                               "ledger", str(self.passfile)], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, check=False)
        require(done.returncode == 0, f"hallpass ledger: exit {done.returncode}")
        reply = json.loads(done.stdout)
        require(reply["result"] == "ok" and reply["verified"] is True, "ledger did not verify")
        return reply["entries"]

    def snapshot(self) -> tuple:
        """What a refusal must leave alone: the instruments' flows, ledger and counters."""
        return self.flows(), self.ledger(), self.counters()

    def only_declared(self, known: list[str], attention: int) -> list[str]:
        """Runs a refusal added: each is declared, has no step and sent nothing.

        A refusal after admission began is committed, so it leaves its run row
        (plan 7.5: the row is written before any external call), declared and
        empty. The refusal is recorded durably before it is returned, so the
        run reads effects `none` in `run show`, `list runs` and `status`, not
        `unknown`, and holds no conflict claim."""
        added = [run["id"] for run in self.runs() if run["id"] not in known]
        listed = self.ok("list", "runs")["run_effects"]
        for run in added:
            shown = self.ok("run", "show", run)
            require(shown["run"]["state"] == "declared" and shown["steps"] == [],
                    f"refused run {run}: {shown['run']['state']} steps {shown['steps']}")
            require(shown["run_effects"] == "none", f"run show {run}: effects {shown['run_effects']}")
            require(listed[run] == "none", f"list runs {run}: effects {listed[run]}")
        # `status` asks for attention only for runs whose effects are unknown
        # (or owed cleanup): the refusal adds none to what it asked for before.
        unknown = [run for run, effects in listed.items() if effects == "unknown"]
        require(not set(added) & set(unknown), f"refused runs read unknown: {unknown}")
        require(self.attention() == attention,
                f"status attention {attention} -> {self.attention()} after refused {added}")

    def attention(self) -> int:
        """Runs `status` asks the operator to look at."""
        return self.ok("status")["counts"]["attention_runs"]

    def record(self, verified: dict) -> dict:
        """The verification record, read from the evidence store by its digest."""
        digest = verified["verification"]["artifact"]["digest"]
        found = list((self.operator / "home").rglob(f"sha256/{digest[:2]}/{digest}"))
        require(len(found) == 1, f"record blob {digest[:12]}: {found}")
        require(hashlib.sha256(found[0].read_bytes()).hexdigest() == digest, "blob digest")
        return json.loads(found[0].read_bytes())

    def pause(self, lead: str, *extra: str) -> subprocess.Popen:
        """Start a verify and hold it at the plant step of its first round."""
        verifier = self.popen("verify", lead, *extra, fault=PAUSE_POINT)
        log = self.operator / "faults.log"
        cancel.until(lambda: log.exists() and log.read_text().splitlines() == [PAUSE_POINT]
                     and cancel.stopped(verifier.pid),
                     "the verifier paused before its plant", verifier)
        return verifier


def refused(bound: Bound, args: list, code_name: str, snapshot: tuple) -> dict:
    """A refusal: exit 8, the typed code, no step and nothing sent or drawn."""
    known = [run["id"] for run in bound.runs()]
    attention = bound.attention()
    code, reply = bound.call(*args)
    require(code == 8 and not reply["ok"] and reply["error"]["code"] == code_name,
            f"expected {code_name}: exit {code} {reply.get('error')}")
    require(reply["effects"] == "none", f"effects {reply.get('effects')}")
    bound.only_declared(known, attention)
    require(bound.snapshot() == snapshot, "the refusal sent or drew something")
    return reply


def accounting_of(record: dict) -> dict:
    accounting = record["accounting"]
    require(accounting["schema"] == "scourge.accounting.v1", f"schema {accounting['schema']}")
    return accounting


def spent(accounting: dict, which: str) -> int:
    return accounting[which]["spent"]["value"]


def unattributed(accounting: dict) -> None:
    """F-44: nothing in the record says what this run spent."""
    require(accounting["attribution"] == "unestablished", f"attribution {accounting['attribution']}")
    for field in ("charged", "observed_sent"):
        require(accounting[field] is None, f"{field} is {accounting[field]}")
    require(accounting["instrument_job_ids"] == [], f"jobs {accounting['instrument_job_ids']}")
    require(accounting["ledger_debits"] == [], f"debits {accounting['ledger_debits']}")


# --------------------------------------------------------------------- cases


def budget_exhausted(lane: Lane) -> str:
    # 60 units: below a default two-round run (82 requests), above one round.
    bound = lane.bind(ceiling=60)
    lead = bound.lead()
    plan = bound.ok("verify", lead, "--plan")["experiment"]
    require(plan["compiled_required_requests"] == TWO_ROUNDS, f"plan {plan['compiled_required_requests']}")
    require(plan["native_budget"]["compiled_requests_fit"] is False, f"plan {plan['native_budget']}")
    before = bound.snapshot()
    require(before[2] == (0, 60), f"fresh counters {before[2]}")
    reply = refused(bound, ["verify", lead], "BUDGET_REFUSED", before)
    steps = [f"default run ({TWO_ROUNDS}) > ceiling 60: BUDGET_REFUSED, nothing sent"]

    first = bound.ok("verify", lead, "--rounds", "1")
    require(first["result"] == "verified", f"one-round verify {first['result']}")
    used = bound.counters()
    steps.append(f"one round verifies, pass spent/left={used[0]}/{used[1]}")
    admitted = 1
    while True:
        spent_before, left_before = bound.counters()
        if left_before < ONE_ROUND:
            snapshot = bound.snapshot()
            refused(bound, ["verify", lead, "--rounds", "1"], "BUDGET_REFUSED", snapshot)
            steps.append(f"left {left_before} < {ONE_ROUND}: BUDGET_REFUSED, nothing sent")
            break
        again = bound.ok("verify", lead, "--rounds", "1")
        require(again["result"] == "verified", f"verify {admitted + 1} {again['result']}")
        admitted += 1
        require(admitted < 20, "the pass never ran out")
    return f"{admitted} runs then exhausted; " + "; ".join(steps)


def outside_spender(lane: Lane) -> str:
    # The baseline: the same run alone on its own pass.
    quiet = lane.bind(ceiling=2000)
    quiet_run = quiet.ok("verify", quiet.lead(), "--rounds", "1")
    baseline = accounting_of(quiet.record(quiet_run))
    unattributed(baseline)
    alone = spent(baseline, "counters_after") - spent(baseline, "counters_before")

    bound = lane.bind(ceiling=140)
    lead = bound.lead()
    verifier = bound.pause(lead, "--rounds", "1")
    outsider = Outsider(lane, bound)
    try:
        outsider.send(40)
        require(cancel.stopped(verifier.pid), "the verifier moved before it was continued")
    finally:
        if verifier.poll() is None:
            os.kill(verifier.pid, signal.SIGCONT)
    code, verified = cancel.reply_of(verifier, "verify")
    require(code == 0 and verified["result"] == "verified", f"verify {code} {verified.get('error')}")
    accounting = accounting_of(bound.record(verified))
    unattributed(accounting)
    delta = spent(accounting, "counters_after") - spent(accounting, "counters_before")
    drawn = drawn_units(bound.ledger())
    # Both engines spend through one Hallpass ledger and witness, so Teapot's
    # counters, and the record's, read the pass-wide ledger: the delta holds
    # the outside spender's units too. The record still charges none of them
    # (attribution unestablished, above).
    require(drawn >= delta >= 40, f"ledger {drawn} and record delta {delta}: the outside "
                                  f"spend of 40 is not pass-wide")

    # The outside spender goes on until the ledger cannot cover another run.
    while 140 - drawn_units(bound.ledger()) >= ONE_ROUND:
        outsider.send(10)
    outsider.close()
    ledger_left = 140 - drawn_units(bound.ledger())
    engine_spent, engine_left = bound.counters()
    # The engine reads the shared ledger only when it spends, so its own
    # counters have not seen the drain since the run.
    require(engine_left >= ONE_ROUND,
            f"the engine's own counters already show the spend: {engine_spent}/{engine_left}")
    # The plan reads the same pass-wide ledger admission does, so it agrees
    # with the verify below: BUDGET_REFUSED is a blocker, though Teapot's own
    # counters say the run fits.
    plan = bound.ok("verify", lead, "--rounds", "1", "--plan")
    require("BUDGET_REFUSED" in plan["blockers"], f"plan blockers {plan['blockers']}")
    require(plan["experiment"]["native_budget"]["compiled_requests_fit"] is False,
            f"plan budget {plan['experiment']['native_budget']}")
    reply = refused(bound, ["verify", lead, "--rounds", "1"], "BUDGET_REFUSED", bound.snapshot())
    return (f"run alone: pass delta {alone}; with 40 outside requests: record delta {delta} "
            f"(ledger holds {drawn}), charged=null observed_sent=null jobs=[] "
            f"attribution=unestablished; outside spender then drained the ledger to {ledger_left} "
            f"left while the engine still read {engine_spent}/{engine_left}: verify --plan "
            f"names BUDGET_REFUSED and the next verify is refused BUDGET_REFUSED before any send, "
            f"its declared run reading effects none")


def drawn_units(entries: list[dict]) -> int:
    """The request units the ledger's entries drew. An entry names its
    charges (`charges: [{counter, n}]`), as the Hallpass Teapot main embeds
    writes them; an older entry has one `n`."""
    return sum(sum(charge["n"] for charge in entry["charges"] if charge["counter"] == "requests")
               if "charges" in entry else entry["n"] for entry in entries)


class Outsider:
    """A second Teapot project, not Scourge's, spending on the same Hallpass pass.

    It runs as the same operator, with the verifier's XDG state directory:
    Hallpass keeps the pass ledger's witness and lock there, and an engine
    with a state directory of its own refuses a ledger the other has spent
    on as copied (bn-32if)."""

    def __init__(self, lane: Lane, bound: Bound):
        self.lane, self.bound = lane, bound
        self.root = bound.operator / "x"
        self.root.mkdir(mode=0o700)
        self.project = self.root / "project"
        self.project.mkdir()
        self.env = {"HOME": str(self.root), "PATH": "/usr/bin:/bin", "NO_COLOR": "1",
                    "XDG_RUNTIME_DIR": str(self.root / "run"),
                    "XDG_STATE_HOME": str(bound.operator / "home" / ".local" / "state")}
        (self.root / "run").mkdir(mode=0o700)
        self.started = False
        self.tp("projects", "init")
        self.tp("pass", "attach", str(bound.passfile))
        self.tp("proxy", "start", "--listen", "127.0.0.1:0", "--detach", "--pass",
                str(bound.passfile), "--no-enforce")
        self.started = True
        self.tp("scope", "add", "127.0.0.1")

    def tp(self, *words: str) -> str:
        done = subprocess.run([str(self.lane.instruments["teapot"]), "--project", str(self.project),
                               "--json", *words], env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120, check=False)
        require(done.returncode == 0, f"outside teapot {' '.join(words[:2])}: exit "
                                      f"{done.returncode} {done.stdout[:200]} {done.stderr[:200]}")
        return done.stdout

    def send(self, count: int) -> dict:
        for index in range(count):
            self.tp("requests", "send", "GET", f"{self.lane.origin}/app/api/me?outside={index}")
        return {"requests": count}

    def close(self) -> None:
        if self.started:
            self.tp("proxy", "stop")
            self.started = False


def exact_accounting(lane: Lane) -> str:
    control = lane.bind(ceiling=2000)
    ok = control.ok("verify", control.lead(), "--rounds", "1")
    require(ok["result"] == "verified", f"control {ok['result']}")

    bound = lane.bind(ceiling=2000, accounting="exact_per_run")
    lead = bound.lead()
    plan = bound.ok("verify", lead, "--plan")
    require("ACCOUNTING_UNESTABLISHED" in plan["blockers"], f"plan blockers {plan['blockers']}")
    before = bound.snapshot()
    reply = refused(bound, ["verify", lead, "--rounds", "1"], "ACCOUNTING_UNESTABLISHED", before)
    message = reply["error"]["message"]
    require("exact per-run accounting" in message and "attribute units to a run" in message,
            f"the refusal does not give its reason: {message!r}")
    # No downgrade on retry.
    again = refused(bound, ["verify", lead, "--rounds", "1"], "ACCOUNTING_UNESTABLISHED",
                    bound.snapshot())
    require(again["error"]["message"] == message, "a retry changed the refusal")
    return (f"control verifies; required_accounting=exact_per_run: plan blocker and verify "
            f"ACCOUNTING_UNESTABLISHED (exit 8, a declared run with no step reading effects none, flows/ledger unchanged, same on retry): "
            f"{message}")


def concurrent_verify(lane: Lane) -> str:
    bound = lane.bind(ceiling=2000)
    lead = bound.lead()
    other = bound.lead("invoices", "bob reads alice's invoice")
    verifier = bound.pause(lead, "--rounds", "1")
    first = [r["id"] for r in bound.runs()]
    require(len(first) == 1, f"runs {first}")
    held = bound.ok("run", "show", first[0])
    require(held["run"]["state"] != "finalized" and held["steps"], f"the held run {held['run']}")
    flows = bound.flows()
    try:
        for target, label in ((lead, "same lead"), (other, "another property")):
            attention = bound.attention()
            code, reply = bound.call("verify", target, "--rounds", "1")
            require(code == 4 and reply["error"]["code"] == "CONFLICTING_RUN",
                    f"{label}: exit {code} {reply.get('error')}")
            require(reply["effects"] == "none", f"{label}: effects {reply.get('effects')}")
            bound.only_declared(first, attention)
            require(bound.flows() == flows, f"{label}: the refused verify sent something")
            require(cancel.stopped(verifier.pid), "the verifier moved before it was continued")
    finally:
        if verifier.poll() is None:
            os.kill(verifier.pid, signal.SIGCONT)
    code, one = cancel.reply_of(verifier, "first verify")
    require(code == 0 and one["result"] == "verified", f"first {code} {one.get('error')}")
    two = bound.ok("verify", other, "--rounds", "1")
    require(two["run"]["id"] != one["run"]["id"], "the second verify reused the first run")
    one_record, two_record = bound.record(one), bound.record(two)
    require(two_record["started_at"] >= one_record["finished_at"],
            f"runs overlap: {one_record['started_at']}..{one_record['finished_at']} then "
            f"{two_record['started_at']}")
    return (f"held run {first[0]}: same-lead and other-property verify=CONFLICTING_RUN (exit 4), no step, "
            f"flows unchanged ({len(flows)}); after it finished the next verify ran "
            f"({two_record['started_at']} >= {one_record['finished_at']})")


CASES = (
    ("budget-exhausted", budget_exhausted),
    ("outside-spender", outside_spender),
    ("exact-accounting", exact_accounting),
    ("concurrent-verify", concurrent_verify),
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, default=None,
                        help="parent of the scratch directory (default: TMPDIR); keep it short, for Teapot's sockets")
    parser.add_argument("--only", action="append", choices=[name for name, _ in CASES])
    add_keep_argument(parser)
    args = parser.parse_args(argv)
    root = make_scratch("sgb-", args.scratch, keep=args.keep)
    try:
        hallpass = args.hallpass or matrix.default_hallpass()
        admitted = {role: matrix.admit(role, path, root / "pins" / role)
                    for role, path in (("teapot", args.teapot), ("hallpass", hallpass),
                                       ("investigation", args.investigation))}
        scourge = matrix.build()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"budget check unavailable\n{error}", file=sys.stderr)
        shutil.rmtree(root, ignore_errors=True)
        return 1
    print(f"budget check: revision={matrix.revision()} " + " ".join(
        f"{role}={matrix.pin(role)[:12]}" for role in admitted), flush=True)
    cases = [(name, check) for name, check in CASES if not args.only or name in args.only]
    passed = 0
    for number, (name, check) in enumerate(cases, 1):
        # Teapot's Unix control socket path is short; keep scratch names short.
        scratch = root / f"c{number}"
        scratch.mkdir(mode=0o700)
        started = time.monotonic()
        lane, outcome = None, "failed"
        try:
            lane = Lane(scourge, args.fixture.resolve(), admitted, scratch)
            detail = check(lane)
            outcome = "passed"
            passed += 1
        except (RowFailure, KeyError, IndexError, TypeError, ValueError, OSError,
                json.JSONDecodeError, subprocess.SubprocessError) as error:
            outcome, detail = "failed", f"{type(error).__name__}: {error}"
        finally:
            if lane is not None:
                lane.close()
            if outcome == "passed":
                shutil.rmtree(scratch, ignore_errors=True)
        print(f"case {name}: {outcome} in {time.monotonic() - started:.1f}s ({detail})", flush=True)
    summary = {"schema": SCHEMA, "cases": len(cases), "passed": passed,
               "complete": passed == len(cases)}
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    sys.exit(main())
