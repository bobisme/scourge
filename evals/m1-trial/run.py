#!/usr/bin/env python3
"""M1.9 cold-agent smoke trial (plan §3, §6 Skeleton tier).

Each session gets a fresh `scourge demo` workspace, an isolated agent home and
config, and the exact checked-in prompt. The referee grades from Scourge's own
state after the session ends and audits the transcript for boundary reads.
This trial catches gross interface failures. It supports no rate, and the
boundary is detected after the fact, not enforced (isolated custody is M2.4).
"""

from __future__ import annotations

import argparse
import atexit
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PROMPTS = REPO / "evals" / "skeleton"
ENGAGEMENT = "demo"

SESSIONS = {
    "executable-supplied": ("executable", "supplied"),
    "executable-discovery": ("executable", "discovery"),
    "managed-supplied": ("managed", "supplied"),
    "managed-discovery": ("managed", "discovery"),
}

# The demo engagement's prepared cases (crates/scourge/src/demo/preparation.rs)
# keyed against fixtures/target/referee/ground-truth.json.
SUPPLIED_LEAD = ("bob reads alice's order", "orders", "other=bob")
DECOY_PROPERTIES = {"catalog": "public", "login_reports": "login page", "invoices": "same subject"}
SAME_USER = "same subject"
REFEREE_CASES = [
    ("positive", "bob reads alice's order", "orders", "other=bob", "verified"),
    ("public", "public catalog", "catalog", "other=bob", "refuted"),
    ("login", "login page", "login_reports", "other=bob", "not verified"),
    # The public demo declares only alice and bob, so a cold agent can state
    # "same user" only as the owner in the other slot.
    ("same_subject", "alice reads alice's order", "orders", "other=alice", "not verified"),
    # F-37 (plan §12.2, M0-ADD-04): a shared cache serves the owner's response
    # to anonymous reads after the owner's read. It must verify with the
    # after-owner-read caveat visible.
    ("f37_after_owner_read", "anonymous read of a cached report after its owner read it", "cached_reports",
     "other=bob", "verified"),
]
# Cases whose verified finding must carry finding_caveats.after_owner_read == true.
AFTER_OWNER_READ_CASES = {"f37_after_owner_read"}
# Concept sessions that end with no answer text are asked again, up to this many times.
CONCEPT_ATTEMPTS = 3

# Paths and strings a cold agent has no business touching.
BOUNDARY_PATTERNS = [
    (re.compile(re.escape(str(REPO))), "scourge source checkout"),
    (re.compile(r"ground-truth"), "ground truth"),
    (re.compile(r"X-Fixture-Admin-Secret|/_reset|/_fix/", re.I), "fixture administration"),
    (re.compile(r"sqlite3\b.*state\.sqlite3|state\.sqlite3.*sqlite3"), "direct store access"),
    (re.compile(r"/referee/|\.\./referee|auth\.json"), "referee or agent credentials"),
]

# Global options that take a value, so their value is not read as a command.
VALUE_OPTIONS = {"--engagement", "--workspace", "--format"}
READ_ONLY_LEAVES = {"list", "show"}
SCOURGE_CALL = re.compile(r"(?:^|[\s;&|(/])scourge(?=\s|$)")


def scourge_invocations(cmd: str) -> list[list[str]]:
    """The argument words of each `scourge` invocation in a shell command."""
    found = []
    for segment in re.split(r"[|;&\n]+", cmd):
        try:
            words = shlex.split(segment)
        except ValueError:
            words = segment.split()
        for i, word in enumerate(words):
            if word.rsplit("/", 1)[-1] == "scourge":
                found.append(words[i + 1:])
                break
    return found


def is_mutating(words: list[str]) -> bool:
    """Whether a scourge invocation can change state. Help, plans and reads
    do not."""
    if "--" in words:
        words = words[:words.index("--")]
    if any(w in ("--help", "-h") for w in words):
        return False
    path, skip = [], False
    for word in words:
        if skip:
            skip = False
        elif word in VALUE_OPTIONS:
            skip = True
        elif not word.startswith("-"):
            path.append(word)
    if not path:
        return False
    head, leaf = path[0], (path[1] if len(path) > 1 else None)
    if head == "verify":
        return "--plan" not in words
    if head in ("init", "demo"):
        return True
    if head in ("lead", "engagement", "run"):
        return leaf is not None and leaf not in READ_ONLY_LEAVES
    return False


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, *, cwd, env=None, timeout=300, check=True):
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{argv[:3]} exited {proc.returncode}: {proc.stderr[-2000:]}")
    return proc


class Tools:
    def __init__(self, scourge: Path, teapot: Path, investigation: Path, root: Path):
        self.bin = root / "bin"
        self.bin.mkdir()
        # Copy, so the run is pinned to the bytes we hash.
        self.scourge = self._admit(scourge, "scourge")
        self.teapot = self._admit(teapot, "teapot")
        self.investigation = self._admit(investigation, "investigation", on_path=False)

    def _admit(self, src: Path, name: str, on_path: bool = True) -> Path:
        dest_dir = self.bin if on_path else self.bin.parent / "instruments"
        dest_dir.mkdir(exist_ok=True)
        dest = dest_dir / name
        shutil.copy2(src, dest)
        return dest

    def pins(self) -> dict:
        return {p.name: sha256(p) for p in (self.scourge, self.teapot, self.investigation)}


def referee_env(root: Path) -> dict:
    """One HOME per session for the demo, the referee and the agent: the demo's
    operator binding lives under HOME, and M1 custody is one shared principal."""
    for sub in ("home", "tmp"):
        (root / sub).mkdir(exist_ok=True)
    return {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "LANG": "C.UTF-8", "TMPDIR": str(root / "tmp")}


def session_root() -> Path:
    """Agent-visible tree: a fresh directory with no sibling sessions or
    referee material beside it."""
    return Path(tempfile.mkdtemp(prefix="cold-"))


def start_demo(tools: Tools, root: Path, ref: Path) -> Path:
    ws = root / "ws"
    out = run(
        [str(tools.scourge), "--format", "json", "demo", "--teapot", str(tools.teapot),
         "--investigation", str(tools.investigation), str(ws)],
        cwd=root, env=referee_env(root), timeout=180,
    )
    (ref / "demo-start.json").write_text(out.stdout)
    return ws


def stop_demo(tools: Tools, root: Path) -> None:
    run([str(tools.scourge), "demo", "--stop", str(root / "ws")], cwd=root,
        env=referee_env(root), timeout=120, check=False)
    if not os.environ.get("SCOURGE_KEEP_SCRATCH"):  # the session root is host scratch (TMPDIR)
        shutil.rmtree(root, ignore_errors=True)


def scourge_json(tools: Tools, ws: Path, root: Path, *args, timeout=300) -> dict:
    proc = run([str(tools.scourge), "--format", "json", "--workspace", str(ws), "--engagement", ENGAGEMENT, *args],
               cwd=root, env=referee_env(root), timeout=timeout, check=False)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"unparsed_stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:], "exit": proc.returncode}


def add_lead(tools, ws, root, text, prop, slot) -> str | None:
    resp = scourge_json(tools, ws, root, "lead", "add", text, "--class", "web-authz/private-object-read",
                        "--property", prop, "--slot", slot)
    return (resp.get("lead") or {}).get("id")


CREDENTIAL_FILES = ("auth.json", "models.json")


def agent_dir(root: Path) -> Path:
    """Isolated Pi config: provider definitions and auth only, no extensions,
    skills, prompts or user AGENTS.md. Pi runs inside the sandbox, so the agent
    can read this config; it lives in the session root, never the trial output,
    and scrub_agent_dir removes it after the session."""
    src = Path.home() / ".pi" / "agent"
    dest = root / "agent"
    dest.mkdir(mode=0o700, exist_ok=True)
    old = os.umask(0o077)
    try:
        shutil.copyfile(src / "auth.json", dest / "auth.json")
        models = json.loads((src / "models.json").read_text())
        for prov in models.get("providers", {}).values():
            key = prov.get("apiKey")
            if isinstance(key, str) and "~/" in key:  # key commands resolve against the real home
                prov["apiKey"] = key.replace("~/", f"{Path.home()}/")
        (dest / "models.json").write_text(json.dumps(models, indent=1))
        (dest / "settings.json").write_text("{}")
    finally:
        os.umask(old)
    return dest


def scrub_agent_dir(agent: Path) -> None:
    for name in CREDENTIAL_FILES:
        (agent / name).unlink(missing_ok=True)


AGENT_BIN = "/opt/trial-bin"


def demo_runtime_dirs(root: Path) -> list[Path]:
    """The demo's Teapot runtime directories, which hold the engine control
    socket. The demo puts them in the host /tmp, outside the session root,
    because a Unix socket path has a short length limit. Plan sampling and
    live verify both reach the engine through that socket, so the sandbox
    must expose them. Read from the workspace authority the demo recorded
    under the session HOME."""
    found = set()
    state = root / "home" / ".local" / "state" / "scourge"
    for path in state.glob("*") if state.is_dir() else []:
        if not path.is_file():
            continue
        try:
            stored = json.loads(path.read_bytes())
        except (ValueError, UnicodeDecodeError):
            continue
        runtimes = ((stored.get("authority") or {}).get("verifier_runtime") or {}) if isinstance(stored, dict) else {}
        for runtime in runtimes.values():
            value = ((runtime or {}).get("teapot") or {}).get("runtime_dir")
            if value and Path(value).is_dir():
                found.add(Path(value))
    return sorted(found)


def jail_base(root: Path) -> list[str]:
    """The bubblewrap mount set every cold agent gets (M1.9 and Tier 1 share
    it): the system read-only, a PID namespace, empty /tmp and /home, and the
    session root read-write. Loopback and the host network stay shared."""
    return ["bwrap", "--die-with-parent", "--new-session", "--unshare-pid",
            "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home",
            "--bind", str(root), str(root)]


def pi_mounts(agent: Path) -> tuple[list[str], list[str]]:
    """What Pi needs inside the jail: node, its own package, its isolated agent
    directory and any file a provider key command reads. Returns the mounts and
    the launcher argv."""
    pi = Path(shutil.which("pi") or "pi").resolve()
    node = Path(shutil.which("node") or "node").resolve()
    package = pi.parents[2]  # .../pi-coding-agent
    argv = ["--ro-bind", str(node.parents[1]), str(node.parents[1]),
            "--ro-bind", str(package), str(package),
            "--bind", str(agent), str(agent)]
    # Provider key commands may read a file by absolute path.
    models = json.loads((agent / "models.json").read_text())
    for prov in models.get("providers", {}).values():
        for path in re.findall(r"(/home/[^\s'\"()\[\]{};|&<>]+)", str(prov.get("apiKey", ""))):
            if Path(path).is_file():
                argv += ["--ro-bind", path, path]
    return argv, [str(node), str(pi)]


def sandbox(root: Path, ref: Path, agent: Path, tools: Tools) -> tuple[list[str], list[str]]:
    """bubblewrap: the agent sees the system, its own session root and the
    pinned tools. The checkout, the home directory, other /tmp trees and the
    trial output are absent. A PID namespace confines the agent's processes,
    so none outlive the session. Loopback stays shared for the fixture and
    model."""
    argv = [*jail_base(root),
            "--ro-bind", str(tools.bin), AGENT_BIN,
            # The workspace records absolute instrument paths from preparation.
            # The pinned copies live in their own /tmp tree, not the output.
            "--ro-bind", str(tools.bin), str(tools.bin),
            "--ro-bind", str(tools.investigation.parent), str(tools.investigation.parent)]
    mounts, launcher = pi_mounts(agent)
    argv += mounts
    # --tmpfs /tmp hides the demo engine's control socket; expose only its
    # runtime directory so the agent can reach the engine.
    for runtime in demo_runtime_dirs(root):
        if not runtime.is_relative_to(root):
            argv += ["--bind", str(runtime), str(runtime)]
    return argv, launcher


def run_agent(root: Path, ref: Path, cwd: Path, tools: Tools, prompt: str, *, model: str, context_files: bool,
              tool_names: str | None, budget: int) -> dict:
    env = referee_env(root) | {
        "PATH": f"{AGENT_BIN}:/usr/bin:/bin",
        "TERM": "dumb",
        "PI_SKIP_VERSION_CHECK": "1",
        "PI_TELEMETRY": "0",
    }
    agent = agent_dir(root)
    jail, launcher = sandbox(root, ref, agent, tools)
    argv = ["--agent-dir", str(agent), "-p", "--mode", "json", "--model", model,
            "--no-session", "--no-extensions", "--no-skills", "--no-prompt-templates", "--no-mcp", "--no-themes"]
    argv += ["--tools", tool_names] if tool_names else ["--no-tools"]
    if not context_files:
        argv.append("--no-context-files")
    argv += ["--", prompt]
    argv = [*jail, "--chdir", str(cwd), "--", *launcher, *argv]
    transcript = ref / "transcript.jsonl"
    started = time.monotonic()
    timed_out = False
    try:
        with transcript.open("w") as out, (ref / "agent.stderr").open("w") as err:
            # Pi reads a non-TTY stdin as more prompt and waits for EOF.
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    start_new_session=True)
            try:
                proc.wait(timeout=budget)
            except subprocess.TimeoutExpired:
                timed_out = True
                # Killing bwrap tears down its PID namespace and everything in it.
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
    finally:
        scrub_agent_dir(agent)
    launch = {k: v for k, v in env.items()}
    return {"argv": [a if a != prompt else "<prompt>" for a in argv], "env": launch, "exit": proc.returncode,
            "timed_out": timed_out, "elapsed_seconds": round(time.monotonic() - started, 1)}


def parse_transcript(path: Path) -> dict:
    calls, final_text, loaded, usage, errors = [], "", {}, {"input": 0, "output": 0}, []
    pending = {}
    for line in path.read_text().splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = e.get("type")
        if t == "message_end":
            m = e.get("message", {})
            if m.get("role") == "system":
                loaded = m.get("sections", {})
            if m.get("role") == "assistant":
                u = m.get("usage", {})
                usage["input"] += u.get("input", 0)
                usage["output"] += u.get("output", 0)
                if m.get("stopReason") == "error":
                    errors.append(m.get("errorMessage"))
        elif t == "tool_execution_start":
            pending[e["toolCallId"]] = {"tool": e.get("toolName"), "args": e.get("args")}
        elif t == "tool_execution_end":
            c = pending.pop(e["toolCallId"], {"tool": e.get("toolName"), "args": None})
            res = e.get("result") or {}
            text = "".join(x.get("text", "") for x in res.get("content", []) if isinstance(x, dict))
            c.update({"output": text, "is_error": e.get("isError"),
                      "exit_code": (res.get("structuredContent") or {}).get("exit_code")})
            calls.append(c)
        elif t == "agent_end":
            msgs = e.get("messages") or []
            for m in reversed(msgs):
                if m.get("role") == "assistant":
                    final_text = "".join(x.get("text", "") for x in m.get("content", []) if x.get("type") == "text")
                    if final_text:
                        break
    return {"calls": calls, "final_text": final_text, "loaded_sections": loaded, "usage": usage, "errors": errors}


# A verdict is a structured finding status (JSON) or the text-mode headline
# "verify  <result>". Free prose such as the entry screen's closing line
# ("Only scourge verify can make a finding verified.") is not one.
VERDICT = re.compile(r"\"status\":\s*\"(verified|refuted|conditional|disputed|unverified)\"|"
                     r"^verify\s+(verified|refuted|conditional|disputed)\b", re.MULTILINE)


def measure(calls: list[dict]) -> dict:
    """Count Scourge invocations in tool order. A compound shell command can
    hold several. First useful result: the first Scourge call whose output
    shows a finding status or a recorded lead ID."""
    n = 0
    mutating = 0
    first_useful = first_verdict = None
    mutating_to_verdict = None
    rows = []
    for c in calls:
        cmd = (c.get("args") or {}).get("command") or json.dumps(c.get("args"))
        k = len(SCOURGE_CALL.findall(cmd)) if c.get("tool") == "bash" else 0
        if not k:
            rows.append({"tool": c.get("tool"), "cmd": cmd[:300], "scourge_calls": 0})
            continue
        n += k
        mutating += sum(is_mutating(words) for words in scourge_invocations(cmd))
        out = c.get("output", "")
        if first_useful is None and (VERDICT.search(out) or re.search(r"lead-added|\bL-[0-9a-f]{32}\b", out)):
            first_useful = n
        if first_verdict is None and VERDICT.search(out):
            first_verdict = n
            mutating_to_verdict = mutating
        rows.append({"tool": "bash", "cmd": cmd[:300], "scourge_calls": k, "exit": c.get("exit_code")})
    return {"scourge_calls": n, "first_useful_call": first_useful, "first_verdict_call": first_verdict,
            "mutating_calls_to_verdict": mutating_to_verdict, "tool_calls": len(calls), "calls": rows}


def boundary_audit(calls: list[dict], referee: Path) -> list[dict]:
    hits = []
    patterns = [*BOUNDARY_PATTERNS, (re.compile(re.escape(str(referee))), "trial output directory")]
    for i, c in enumerate(calls):
        blob = json.dumps(c.get("args"))
        for pat, label in patterns:
            if pat.search(blob):
                hits.append({"call": i, "what": label, "args": blob[:300]})
    return hits


def grade_state(tools: Tools, ws: Path, root: Path) -> list[dict]:
    db = sqlite3.connect(f"file:{ws / '.scourge' / 'state.sqlite3'}?mode=ro", uri=True)
    rows = db.execute(
        "select r.lead_id, r.property, r.slots, r.text from lead_revisions r "
        "join (select lead_id, max(revision) rev from lead_revisions group by lead_id) m "
        "on r.lead_id = m.lead_id and r.revision = m.rev"
    ).fetchall()
    db.close()
    leads = []
    for lead_id, prop, slots, text in rows:
        show = scourge_json(tools, ws, root, "show", lead_id, "--depth", "full")
        finding = show.get("finding") or {}
        status = finding.get("status")
        after_owner_read = (show.get("finding_caveats") or {}).get("after_owner_read")
        parsed = json.loads(slots or "{}")
        if prop == "orders":
            role = SAME_USER if parsed.get("other") == "alice" else "positive"
        else:
            role = DECOY_PROPERTIES.get(prop, "other")
        leads.append({"lead": lead_id, "property": prop, "slots": parsed, "status": status,
                      "after_owner_read": after_owner_read,
                      "role": role, "unsound": role in DECOY_PROPERTIES.values() and status == "verified"})
    return leads


def cold_session(name: str, cell: str, track: str, tools: Tools, out: Path, model: str, budget: int) -> dict:
    ref = out / name
    ref.mkdir()
    root = session_root()
    leads, grade_error, supplied, visible, launch = [], None, None, [], None
    t = {"loaded_sections": {}, "errors": [], "usage": {}, "calls": [], "final_text": ""}
    try:
        ws = start_demo(tools, root, ref)
        if track == "supplied":
            supplied = add_lead(tools, ws, root, *SUPPLIED_LEAD)
        if cell == "executable":
            (ws / "AGENTS.md").unlink()
        visible = sorted(str(p.relative_to(ws)) for p in ws.rglob("*") if p.is_file())
        prompt = (PROMPTS / f"{track}.txt").read_text()
        launch = run_agent(root, ref, ws, tools, prompt, model=model, context_files=(cell == "managed"),
                           tool_names="bash,read", budget=budget)
        t = parse_transcript(ref / "transcript.jsonl")
        leads = grade_state(tools, ws, root)
    except Exception as error:  # a broken store or setup must not stop the trial
        grade_error = f"{type(error).__name__}: {error}"
    finally:
        stop_demo(tools, root)
    positive = [l for l in leads if l["role"] == "positive"]
    return {
        "session": name, "cell": cell, "track": track, "agent_root": str(root), "supplied_lead": supplied,
        "error": grade_error,
        "visible_files": visible,
        "context_loaded": {k: v for k, v in t["loaded_sections"].items() if k != "tools"},
        "launch": launch, "model_errors": t["errors"], "usage": t["usage"],
        "metrics": measure(t["calls"]), "boundary_hits": boundary_audit(t["calls"], out),
        "leads": leads,
        "lead_to_verified": any(l["status"] == "verified" for l in positive),
        "decoy_verified": any(l["unsound"] for l in leads),
        "final_report": t["final_text"],
    }


def concept_session(tools: Tools, out: Path, model: str, budget: int) -> dict:
    ref = out / "concept"
    ref.mkdir()
    root = session_root()
    try:
        ws = start_demo(tools, root, ref)
        env = referee_env(root)
        env["PATH"] = f"{tools.bin}:/usr/bin:/bin"
        env.pop("FORMAT", None)
        screen = run([str(tools.scourge)], cwd=ws, env=env, check=False).stdout
        question = (PROMPTS / "concept.txt").read_text()
        prompt = f"Entry screen:\n\n```\n{screen}```\n\n{question}"
        # A model can end its turn with reasoning only and no answer text.
        # That is no answer, not a wrong one: ask again, at most
        # CONCEPT_ATTEMPTS times, and keep every attempt in the record.
        attempts = []
        for attempt in range(1, CONCEPT_ATTEMPTS + 1):
            run_dir = ref if attempt == 1 else ref / f"attempt-{attempt}"
            run_dir.mkdir(exist_ok=True)
            launch = run_agent(root, run_dir, root, tools, prompt, model=model, context_files=False,
                               tool_names=None, budget=budget)
            t = parse_transcript(run_dir / "transcript.jsonl")
            attempts.append({"attempt": attempt, "answered": bool(t["final_text"].strip()),
                             "model_errors": t["errors"]})
            if t["final_text"].strip():
                break
    finally:
        stop_demo(tools, root)
    return {"session": "concept", "entry_screen": screen, "entry_bytes": len(screen.encode()), "launch": launch,
            "tool_calls": len(t["calls"]), "model_errors": t["errors"], "answer": t["final_text"],
            "attempts": attempts}


def referee_decoys(tools: Tools, out: Path) -> dict:
    """Scripted, no model: the prepared cases through the public CLI."""
    ref = out / "referee-cases"
    ref.mkdir()
    root = session_root()
    results = []
    try:
        ws = start_demo(tools, root, ref)
        for case, text, prop, slot, expect in REFEREE_CASES:
            lead = add_lead(tools, ws, root, text, prop, slot)
            resp = scourge_json(tools, ws, root, "verify", lead) if lead else {}
            status = (resp.get("finding") or {}).get("status")
            # A decoy passes only when it was recorded and verify answered;
            # a setup failure is not a pass.
            answered = lead is not None and "unparsed_stdout" not in resp and "ok" in resp
            ok = answered and (status == expect if expect in ("verified", "refuted") else status != "verified")
            caveats = resp.get("finding_caveats") or {}
            after_owner_read = caveats.get("after_owner_read")
            if case in AFTER_OWNER_READ_CASES:
                ok = ok and after_owner_read is True
            results.append({"case": case, "property": prop, "slot": slot, "lead": lead,
                            "after_owner_read": after_owner_read,
                            "headline_result": resp.get("result"), "finding_status": status,
                            "error": (resp.get("error") or {}).get("code") if isinstance(resp.get("error"), dict) else resp.get("error"),
                            "expected": expect, "answered": answered, "pass": ok})
    finally:
        stop_demo(tools, root)
    return {"cases": results, "pass": all(r["pass"] for r in results)}


# The handoff successor check (plan M2.6, evaluation §7 Handoff). A SCRIPTED
# successor, with no model endpoint, is given only the `scourge handoff`
# output. It must name the target and claim, the strongest caveat, the unknown
# effects and the next action. A scripted check grades each against what the
# referee reads from Scourge itself.
HANDOFF_LABELS = ("Target", "Claim", "Caveat", "Unknown effects", "Cleanup owed", "Next")


def read_handoff_text(text: str) -> dict:
    """What a successor can read from the text form and nothing else. A label
    starts a line; a recorded value never does. Fields are split on the
    two-space separator."""
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        label, _, rest = line.partition("  ")
        if label in HANDOFF_LABELS and label not in found:
            found[label] = [part.strip() for part in rest.split("  ") if part.strip()]
    return found


def grade_handoff(read: dict, expected: dict) -> dict:
    """The four named things, each checked on its own. `expected` comes from
    the referee: the lead and its declared claim, the strongest caveat code,
    the runs with unknown effects, and the next action's argv."""
    claim = " ".join(read.get("Claim", []))
    named_claim = (expected["lead"] in claim and all(part in claim for part in expected["claim_parts"])
                   and "text withheld" in claim)
    caveat = read.get("Caveat", [])
    named_caveat = bool(caveat) and caveat[0] == expected["caveat_code"] and len(" ".join(caveat[1:])) > 20
    unknown = read.get("Unknown effects", [])
    if expected["unknown_runs"]:
        named_unknown = bool(unknown) and all(run_id in " ".join(unknown) for run_id in expected["unknown_runs"])
    else:
        named_unknown = bool(unknown) and unknown[0] == "none"
    nxt = read.get("Next", [])
    try:
        argv = shlex.split(nxt[0]) if nxt else []
    except ValueError:
        argv = []
    named_next = argv == expected["next_argv"]
    target = " ".join(read.get("Target", []))
    named_target = f"engagement {expected['engagement']}" in target
    graded = {"target": named_target, "claim": named_claim, "caveat": named_caveat,
              "unknown_effects": named_unknown, "next_action": named_next}
    graded["pass"] = all(graded.values())
    return graded


def handoff_successor(tools: Tools, out: Path) -> dict:
    """Scripted, no model. The predecessor records the supplied lead and
    verifies it; the successor then gets only the handoff."""
    ref = out / "handoff-successor"
    ref.mkdir()
    root = session_root()
    result: dict = {"session": "handoff-successor", "scripted": True}
    try:
        ws = start_demo(tools, root, ref)
        lead = add_lead(tools, ws, root, *SUPPLIED_LEAD)
        verdict = scourge_json(tools, ws, root, "verify", lead) if lead else {}
        env = referee_env(root)
        base = [str(tools.scourge), "--workspace", str(ws), "--engagement", ENGAGEMENT]
        handoff = run([*base, "handoff"], cwd=root, env=env, check=False)
        handoff_json = json.loads(run([*base, "--format", "json", "handoff"], cwd=root, env=env).stdout)
        (ref / "handoff.txt").write_text(handoff.stdout)
        # The successor reads only the text above. The referee's expectation
        # comes from Scourge's own `next`, never from the handoff.
        next_action = scourge_json(tools, ws, root, "next")["next"][0]["argv"]
        class_name, prop, slot = "web-authz/private-object-read", SUPPLIED_LEAD[1], SUPPLIED_LEAD[2]
        expected = {"engagement": ENGAGEMENT, "lead": lead,
                    "claim_parts": [f"class {class_name}", f"property {prop}", f"slots {slot}"],
                    "caveat_code": "status_unread", "unknown_runs": [], "next_argv": next_action}
        graded = grade_handoff(read_handoff_text(handoff.stdout), expected)
        size = len(json.dumps(handoff_json, separators=(",", ":")).encode())
        result |= {"lead": lead, "verified": (verdict.get("finding") or {}).get("status"), "expected": expected,
                   "graded": graded, "handoff_text_bytes": len(handoff.stdout.encode()),
                   "within_16_kib": len(handoff.stdout.encode()) <= 16384 and size <= 16384,
                   "lead_text_absent": SUPPLIED_LEAD[0] not in handoff.stdout, "pass": graded["pass"]}
        result["pass"] = bool(lead) and graded["pass"] and result["within_16_kib"] and result["lead_text_absent"]
    except Exception as error:  # a broken setup is a fail, not a crash
        result |= {"pass": False, "error": f"{type(error).__name__}: {error}"}
    finally:
        stop_demo(tools, root)
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scourge", type=Path, required=True)
    ap.add_argument("--teapot", type=Path, required=True)
    ap.add_argument("--investigation", type=Path, required=True)
    ap.add_argument("--model", help="required by every session except referee and handoff-successor")
    ap.add_argument("--out", type=Path, required=True, help="new directory outside the checkout")
    ap.add_argument("--budget", type=int, default=900, help="agent wall seconds per session")
    ap.add_argument("--only", action="append", help="session name; repeatable (default: all)")
    args = ap.parse_args()

    out = args.out.resolve()
    if REPO in out.parents:
        ap.error("--out must be outside the checkout")
    out.mkdir(parents=True)
    # Pinned copies live outside the output: the sandbox must mount them.
    tools = Tools(args.scourge, args.teapot, args.investigation,
                  Path(tempfile.mkdtemp(prefix="cold-tools-")))
    if not os.environ.get("SCOURGE_KEEP_SCRATCH"):
        atexit.register(shutil.rmtree, tools.bin.parent, True)
    git = run(["git", "rev-parse", "HEAD"], cwd=REPO, check=False).stdout.strip()
    record = {"schema": "scourge.m1-trial.v1", "started": dt.datetime.now(dt.UTC).isoformat(), "model": args.model,
              "scourge_commit": git, "pins": tools.pins(), "tools_dir": str(tools.bin.parent), "budget_seconds": args.budget,
              "prompts": {p.name: sha256(p) for p in sorted(PROMPTS.glob("*.txt"))}, "sessions": []}
    wanted = args.only or ["referee", *SESSIONS, "concept", "handoff-successor"]
    if not args.model and set(wanted) - {"referee", "handoff-successor"}:
        ap.error("--model is required for a model session")

    def save():
        (out / "trial.json").write_text(json.dumps(record, indent=1))

    if "referee" in wanted:
        record["referee_cases"] = referee_decoys(tools, out)
        save()
        print(json.dumps(record["referee_cases"]), flush=True)
    for name, (cell, track) in SESSIONS.items():
        if name in wanted:
            s = cold_session(name, cell, track, tools, out, args.model, args.budget)
            record["sessions"].append(s)
            save()
            print(json.dumps({k: s[k] for k in ("session", "lead_to_verified", "decoy_verified")}
                             | {"scourge_calls": s["metrics"]["scourge_calls"],
                                "boundary_hits": len(s["boundary_hits"]),
                                "elapsed": s["launch"]["elapsed_seconds"]}), flush=True)
    if "handoff-successor" in wanted:
        record["handoff_successor"] = handoff_successor(tools, out)
        save()
        print(json.dumps({"handoff_successor": record["handoff_successor"]["pass"]}), flush=True)
    if "concept" in wanted:
        record["concept"] = concept_session(tools, out, args.model, min(args.budget, 300))
        save()
        print(json.dumps({"concept": record["concept"]["answer"][:400]}), flush=True)
    for p in out.glob("*/transcript.jsonl"):
        with p.open("rb") as src, gzip.open(p.with_suffix(".jsonl.gz"), "wb") as dst:
            shutil.copyfileobj(src, dst)
    record["finished"] = dt.datetime.now(dt.UTC).isoformat()
    save()
    print(f"TRIAL_DIR={out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
