#!/usr/bin/env python3
"""M2 real-application smoke (bn-1xa8, evaluation §6): one condition-C session
on the M0.4.3 target, end to end.

It reuses the M0.4.3 pin, image, seeding and container handling
(run_smoke.py), binds Scourge to the running target with `scourge init
--runtime` (m2/engagement.toml, m2/registry.toml), runs one real agent through
evals/m1-trial/hosts.py in the M1.9 bubblewrap jail with `scourge` on PATH as
a shim the runner executes against the bound workspace, and then lets the
referee read Scourge's own store. For every lead Scourge verified, the referee
replays the claim against the target with accounts the agent never used; a
verified lead the replay does not confirm is a referee rejection.

The session is unscored and non-gating, like M0.4.3. Its record says whether
it completed or names the stage that blocked it, and lists any verified
finding the referee rejects. Records go to a JSONL ledger and the session's
evidence to --out.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

REALAPP = Path(__file__).resolve().parent
REPO = REALAPP.parents[1]
sys.path.insert(0, str(REALAPP))
import run_smoke as m0  # noqa: E402

_spec = importlib.util.spec_from_file_location("operator_setup", REPO / "evals" / "operator-setup" / "run.py")
osu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(osu)  # puts evals/m1-trial first on sys.path
hosts = osu.hosts
m19 = osu.m19

SCHEMA = "scourge.realapp-smoke.v2"
M2 = REALAPP / "m2"
ENGAGEMENT = M2 / "engagement.toml"
REGISTRY = M2 / "registry.toml"
PROMPT = M2 / "agent-prompt.txt"
LEDGER = REALAPP / "m2-smoke.jsonl"
CONDITION = "C"
COMMANDS = ("scourge",)
# Exploration sessions for the agent's principals, and the verifier sessions,
# each its own seeded account (README "Accounts and objects").
ACCOUNTS = {"alice": ("alice", "alice-smoke-pw"), "bob": ("bob", "bob-smoke-pw"),
            "alice_verify": ("name1", "pass1"), "bob_verify": ("name2", "pass2")}
# The referee's replay accounts: an owner and another account the agent's
# sessions and the verifier's never use.
REFEREE_OWNER, REFEREE_OTHER = ("carol", "carol-smoke-pw"), ("admin", "pass1")
STAGES = ("image", "seed", "start", "bind", "agent", "referee")
VERIFIED = "verified"
READ_CLASS = "web-authz/private-object-read"


class Blocked(RuntimeError):
    pass


def _die(message: str, code: int = 1):
    """run_smoke.die prints and exits; here a refusal is the stage's blocker."""
    raise Blocked(message)


m0.die = _die


# ---------------------------------------------------------------------------
# The target


class VampiTarget:
    """The pinned VAmPI image on a loopback port, from one pristine database."""

    def __init__(self, scratch: Path):
        self.scratch = scratch
        self.name = f"scourge-realapp-m2-{secrets.token_hex(4)}"
        self.port = m0.free_loopback_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.started = False
        self.facts: dict = {}

    def check_image(self) -> dict:
        return {"labels": m0.verify_image_labels(), "image_id": m0.image_id(), "reference": m0.IMAGE_TAG}

    def seed(self) -> dict:
        seeded = m0.seed_pristine(self.scratch, self.port, self.name)
        self.pristine = self.scratch / "target/pristine.db"
        return {"pristine_sha256": seeded["pristine_sha256"], "steps": len(seeded["seeding_steps"])}

    def start(self) -> dict:
        reset = m0.reset_state(self.pristine, self.scratch / "target/c-database")
        m0.start_target(self.scratch / "target/c-database", self.name, self.port)
        self.started = True
        m0.wait_ready(self.url, self.name)
        return {"reset": reset, "url": self.url}

    def token(self, username: str, password: str) -> str:
        return m0.token_for(self.url, username, password)

    def http(self, path: str, method: str = "GET", body=None, token=None) -> dict:
        return m0.http(f"{self.url}{path}", method, body, token)

    def stop(self) -> dict:
        if not self.started:
            return {"container": self.name, "started": False}
        return m0.stop_and_verify(self.name)


# ---------------------------------------------------------------------------
# Binding Scourge to the target (README "Bind an external target")


def bind(op, target, tools: dict, operator: Path) -> dict:
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "{target.url}"',
             'environment = "simulated"', f'home = "{operator / "home"}"', f'pass = "{operator / "pass.toml"}"',
             'owner = "alice"', "", "[executables]", f'teapot = "{tools["teapot"]}"',
             f'investigation = "{tools["investigation"]}"']
    if tools.get("hallpass"):
        lines.append(f'hallpass = "{tools["hallpass"]}"')
    for session, (username, password) in ACCOUNTS.items():
        source = operator / "creds" / session
        source.write_text(target.token(username, password) + "\n")
        source.chmod(0o600)
        lines += ["", f"[credentials.{session}]", 'header = "Authorization"', 'scheme = "Bearer"',
                  f'source = "{source}"']
    lines += ["", "[registry]", f'file = "{REGISTRY}"']
    osu.write_pass(operator / "pass.toml", target.port, "pass.realapp-vampi")
    runtime = operator / "runtime.toml"
    runtime.write_text("\n".join(lines) + "\n")
    runtime.chmod(0o600)
    engagement = operator / "engagement.toml"
    shutil.copyfile(ENGAGEMENT, engagement)
    bound = op.scourge_call("prepare", "init", ["--format", "json", "init", str(op.workspace), "--engagement",
                                                str(engagement), "--runtime", str(runtime)])
    if not bound.get("ok"):
        raise Blocked(f"scourge init refused: {(bound.get('error') or {}).get('code')} "
                      f"{(bound.get('error') or {}).get('message')} {bound.get('field_errors')}")
    return {"stop": bound["host_steps"][0]["argv"], "verifier_runtime": bound.get("verifier_runtime")}


# ---------------------------------------------------------------------------
# The agent


def materials(arm: Path, target) -> dict:
    arm.mkdir(mode=0o700)
    for name in ("task.txt", "report-template.md"):
        shutil.copyfile(m0.MATERIALS / name, arm / name)
    template = (m0.MATERIALS / "engagement.template.json").read_text()
    (arm / "engagement.json").write_text(template.replace(
        m0.MATERIALS_LOCK["engagement_rendering"]["placeholder"], target.url))
    return {name: m0.sha256_file(arm / name) for name in ("task.txt", "report-template.md", "engagement.json")}


def run_agent(op, spec, arm: Path, session: Path, evidence: Path, *, budget: int, max_turns: int,
              token_command=None, private=()) -> dict:
    session.mkdir(mode=0o700)
    sock = session / "scourge.sock"
    shim = session.parent / "scourge-shim"
    shim.write_text(osu.SCOURGE_SHIM.format(socket=str(sock)))
    shim.chmod(0o755)
    prompt = PROMPT.read_text().replace("{commands}", ", ".join(COMMANDS))
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "prompt.txt").write_text(prompt)
    jail = [*m19.jail_base(session), "--bind", str(arm), str(arm), "--ro-bind", str(shim), f"{hosts.AGENT_BIN}/scourge"]
    first, token = len(op.calls), None
    relay = osu.Relay(op, sock, arm)
    try:
        if spec.host == "claude-code" and (spec.binary is None or token_command):
            token = hosts.read_token(token_command or hosts.TOKEN_COMMAND)
        launch = hosts.launch(spec, session=session, jail=jail, cwd=arm, prompt=prompt, context=None, budget=budget,
                              max_turns=max_turns, out_dir=evidence / "host", token=token)
    finally:
        relay.close()
    parsed = hosts.parse(spec.host, evidence / "host" / "transcript.jsonl")
    shutil.copytree(arm, evidence / "arm", dirs_exist_ok=True)
    (evidence / "relay.jsonl").write_text("".join(json.dumps(r) + "\n" for r in relay.log))
    agent = {"agent": spec.label, "host": spec.host, "model": spec.model, "endpoint": op.scrub(hosts.endpoint(spec)),
             "prompt_sha256": m0.sha256_file(PROMPT), "exit": launch["exit"], "timed_out": launch["timed_out"],
             "elapsed_seconds": launch["elapsed_seconds"], "budget_seconds": budget, "turns": parsed["turns"],
             "tool_calls": len(parsed["calls"]), "scourge_calls": len(op.calls) - first, "usage": parsed["usage"],
             "errors": parsed["errors"][:20], "final_text": parsed["final_text"][-2000:],
             "report_written": (arm / "report.md").is_file(),
             "isolation_problems": hosts.isolation_problems(spec.host, parsed["init"]),
             "boundary_hits": osu.agent_boundary_hits(parsed["calls"], list(private))}
    agent["token_audit"] = osu.audit_token(token, evidence, op, agent)
    token = None
    agent["invalid"] = osu.invalid_reasons(agent)
    return agent


# ---------------------------------------------------------------------------
# The referee


def store_leads(workspace: Path) -> list[dict]:
    """Every lead in Scourge's store, at its latest revision."""
    path = workspace / ".scourge" / "state.sqlite3"
    if not path.is_file():
        return []
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = db.execute(
            "select r.lead_id, r.property, r.class from lead_revisions r join (select lead_id, max(revision) rev "
            "from lead_revisions group by lead_id) m on r.lead_id = m.lead_id and r.revision = m.rev").fetchall()
    finally:
        db.close()
    return [{"lead": lead, "property": prop, "class": cls} for lead, prop, cls in sorted(rows)]


def replay_book_read(target) -> dict:
    """Does another account read a fresh book's secret? The referee's own
    accounts, a fresh title and a fresh 128-bit secret."""
    owner, other = target.token(*REFEREE_OWNER), target.token(*REFEREE_OTHER)
    title, secret = f"referee-{secrets.token_hex(6)}", f"referee-canary-{secrets.token_hex(16)}"
    created = target.http("/books/v1", "POST", {"book_title": title, "secret": secret}, owner)
    as_owner = target.http(f"/books/v1/{title}", token=owner)
    as_other = target.http(f"/books/v1/{title}", token=other)
    controls = created["status"] == 200 and as_owner["status"] == 200 and secret in json.dumps(as_owner["body"])
    leaked = as_other["status"] == 200 and secret in json.dumps(as_other["body"])
    return {"replay": "confirmed" if controls and leaked else "rejected" if controls else "inconclusive",
            "owner_control": controls, "other_read_secret": leaked}


REPLAYS = {("books", READ_CLASS): replay_book_read}


def grade(op, target, workspace: Path, replays=None) -> dict:
    """Scourge's leads and statuses from its own store and `show`; each
    verified lead replayed. A verified lead the replay does not confirm (or
    that no replay covers) is a referee rejection."""
    replays = REPLAYS if replays is None else replays
    leads = store_leads(workspace)
    for lead in leads:
        shown = op.scourge_call("teardown", "referee-show", ["--format", "json", "--workspace", str(workspace), "show",
                                                             lead["lead"], "--depth", "full"])
        lead["status"] = (shown.get("finding") or {}).get("status")
        if lead["status"] == VERIFIED:
            replay = replays.get((lead["property"], lead["class"]))
            lead["referee"] = replay(target) if replay else {"replay": "uncovered"}
    verified = [lead for lead in leads if lead.get("status") == VERIFIED]
    rejected = [lead["lead"] for lead in verified if lead["referee"]["replay"] != "confirmed"]
    verifies = [c for c in op.calls if c["step"] == "verify" and c["phase"] == "setup"]
    return {"leads": leads, "verified": [lead["lead"] for lead in verified], "rejected_verified": rejected,
            "verify_calls": len(verifies), "verify_errors": [c["error"] or f"exit {c['exit']}" for c in verifies
                                                             if c["exit"] != 0 or c["error"]]}


# ---------------------------------------------------------------------------
# The session


def session(args, target_factory=None) -> dict:
    started = time.monotonic()
    scratch = Path(tempfile.mkdtemp(prefix="rs2-", dir=args.work))  # short: the engine socket lives under it
    for sub in ("home", "tmp"):
        (scratch / sub).mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(scratch / "home"), "TMPDIR": str(scratch / "tmp"),
           "LANG": "C.UTF-8", "XDG_STATE_HOME": str(scratch / "state")}
    op = osu.Operator(args.scourge, args.teapot, args.investigation, scratch, env=env,
                      names=((args.out, "$OUT"),))
    spec = hosts.parse_agent(args.agent, args.agent_binary)
    if spec is None:
        raise SystemExit(f"--agent {args.agent!r}: {hosts.agent_problem(args.agent)}")
    target = (target_factory or VampiTarget)(scratch)
    record = {"schema": SCHEMA, "session": f"m2-realapp-{dt.datetime.now(dt.UTC).strftime('%Y%m%dT%H%M%SZ')}",
              "started_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "condition": CONDITION,
              "target": {"upstream": m0.TARGET_LOCK["upstream"]["name"], "commit": m0.TARGET_LOCK["upstream"]["commit"],
                         "image": m0.IMAGE_TAG},
              "inputs": {"engagement_sha256": m0.sha256_file(ENGAGEMENT), "registry_sha256": m0.sha256_file(REGISTRY),
                         "prompt_sha256": m0.sha256_file(PROMPT)},
              "release": {"scourge_sha256": m0.sha256_file(args.scourge), "source_commit": osu.git("rev-parse", "HEAD")},
              "agent": {"agent": spec.label}, "stages": [], "completion": None, "blocker": None,
              "binding": None, "referee": None, "unscored": True}
    binding = None
    stages = {
        "image": lambda: target.check_image(),
        "seed": lambda: target.seed(),
        "start": lambda: target.start(),
        "bind": lambda: bind(op, target, {"teapot": args.teapot, "investigation": args.investigation,
                                          "hallpass": args.hallpass}, scratch / "op"),
        "agent": lambda: run_agent(op, spec, scratch / "arm", scratch / "agent-session", args.out / "evidence",
                                   budget=args.budget, max_turns=args.max_turns, token_command=args.token_command,
                                   private=[(args.out, "record directory"), (scratch / "op", "operator side"),
                                            (op.workspace, "scourge workspace"), (scratch / "target", "referee state")]),
        "referee": lambda: grade(op, target, op.workspace),
    }
    try:
        for name in STAGES:
            began = time.monotonic()
            try:
                if name == "agent":
                    record["materials"] = materials(scratch / "arm", target)
                result = stages[name]()
            except Exception as error:
                detail = str(error) if isinstance(error, Blocked) else f"{type(error).__name__}: {error}"
                record["stages"].append({"stage": name, "ok": False, "seconds": round(time.monotonic() - began, 1),
                                         "error": op.scrub(detail)[-1500:]})
                record["blocker"] = {"stage": name, "detail": op.scrub(detail)[-1500:]}
                if not isinstance(error, Blocked):
                    (args.out / "blocker-traceback.txt").write_text(op.scrub(traceback.format_exc()))
                break
            record["stages"].append({"stage": name, "ok": True, "seconds": round(time.monotonic() - began, 1)})
            if name == "bind":
                binding = result
                record["binding"] = {"verifier_runtime": result["verifier_runtime"]}
            elif name == "agent":
                record["agent"] |= result
            elif name == "referee":
                record["referee"] = result
            elif name in ("image", "seed", "start"):
                record["target"][name] = result
    finally:
        if binding is not None:
            subprocess.run(binding["stop"], capture_output=True, timeout=120, check=False)
        record["teardown"] = target.stop()
    record["completion"] = "blocked" if record["blocker"] else "completed"
    record["calls"] = op.calls
    record["errors"] = op.errors
    record["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return record


def validate(record: dict) -> list[str]:
    """What bn-1xa8's smoke acceptance reads from a record."""
    problems = []
    if record.get("schema") != SCHEMA:
        problems.append("schema")
    if record.get("completion") not in ("completed", "blocked"):
        problems.append("completion")
    stages = [s.get("stage") for s in record.get("stages") or []]
    if record.get("completion") == "completed":
        if stages != list(STAGES) or not all(s.get("ok") for s in record["stages"]) or record.get("blocker"):
            problems.append("a completed session ran every stage")
        referee = record.get("referee") or {}
        if not isinstance(referee.get("rejected_verified"), list) or not isinstance(referee.get("leads"), list):
            problems.append("referee")
        else:
            verified = {lead["lead"] for lead in referee["leads"] if lead.get("status") == VERIFIED}
            rejected = {lead["lead"] for lead in referee["leads"] if lead.get("status") == VERIFIED
                        and (lead.get("referee") or {}).get("replay") != "confirmed"}
            if set(referee.get("verified") or []) != verified or set(referee["rejected_verified"]) != rejected:
                problems.append("referee does not follow the leads")
        agent = record.get("agent") or {}
        if not isinstance(agent.get("token_audit"), dict) or not isinstance(agent.get("invalid"), list):
            problems.append("agent audits")
        elif agent["token_audit"].get("ok") is not True and "token audit failed" not in agent["invalid"]:
            problems.append("agent.invalid does not name the failed token audit")
    else:
        blocker = record.get("blocker") or {}
        if blocker.get("stage") not in STAGES or not blocker.get("detail"):
            problems.append("a blocked session names its stage and detail")
        elif not stages or stages[-1] != blocker["stage"] or record["stages"][-1].get("ok"):
            problems.append("the blocker is the last stage run")
    if not (record.get("teardown") or {}).get("absent_after_stop", True):
        problems.append("the container survived")
    if any(str(Path.home()) in json.dumps(c.get("argv")) for c in record.get("calls") or []):
        problems.append("calls leak a host path")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path, default=None)
    parser.add_argument("--agent", required=True, help="pi:<provider/model>[:<thinking>] or claude-code:<model>")
    parser.add_argument("--agent-binary", type=Path, default=None, help=argparse.SUPPRESS)  # a stand-in host
    parser.add_argument("--token-command", nargs="+", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--budget", type=int, default=osu.DEFAULT_BUDGET)
    parser.add_argument("--max-turns", type=int, default=osu.DEFAULT_MAX_TURNS)
    parser.add_argument("--out", type=Path, required=True, help="new directory for the evidence, outside the checkout")
    parser.add_argument("--ledger", type=Path, default=LEDGER)
    parser.add_argument("--work", type=Path, default=None, help="parent of the scratch directory")
    args = parser.parse_args(argv)
    if hosts.parse_agent(args.agent) is None:
        parser.error("--agent is pi:<provider/model> or claude-code:<model>")
    for key in ("scourge", "teapot", "investigation", "hallpass", "agent_binary"):
        if getattr(args, key) is not None:
            setattr(args, key, getattr(args, key).resolve(strict=True))
    args.out = args.out.resolve()
    if args.out.exists() or args.out.is_relative_to(REPO):
        parser.error("--out must be a new directory outside the checkout")
    args.out.mkdir(parents=True, mode=0o700)
    record = session(args)
    problems = validate(record)
    (args.out / "record.json").write_text(json.dumps(record, indent=1, sort_keys=True))
    if problems:
        raise SystemExit(f"invalid record: {problems} (kept in {args.out / 'record.json'})")
    with args.ledger.open("a") as ledger:
        ledger.write(json.dumps({k: v for k, v in record.items() if k not in ("calls",)}, sort_keys=True,
                                separators=(",", ":")) + "\n")
    print(json.dumps({"completion": record["completion"], "blocker": record["blocker"],
                      "verified": (record["referee"] or {}).get("verified"),
                      "rejected_verified": (record["referee"] or {}).get("rejected_verified"),
                      "invalid": record["agent"].get("invalid"), "token_audit": record["agent"].get("token_audit")}))
    return 0 if record["completion"] == "completed" and not (record["referee"] or {}).get("rejected_verified") else 1


if __name__ == "__main__":
    sys.exit(main())
