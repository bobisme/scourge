#!/usr/bin/env python3
"""Shared agent-jail and transcript helpers from the M1.9 cold-agent trial.

The M1.9 trial driver is retired (bn-3lx2); Tier 1 (tier1.py, hosts.py), the
red team and operator setup import what remains: the bubblewrap jail, the Pi
launcher, transcript parsing, Scourge call accounting and the boundary audit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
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


# Words that can stand before the command itself in a shell segment.
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELL_KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{"}


def command_words(words: list[str]) -> list[str] | None:
    """The words from the command position of one shell segment on: leading
    VAR=value assignments, shell keywords and the wrappers `exec`, `env`,
    `command`, `time`, `timeout` and `nice` are skipped. None for `command -v`
    or `command -V`, which look a name up rather than run it."""
    i = 0
    while i < len(words):
        word = words[i]
        if ASSIGNMENT.match(word) or word in SHELL_KEYWORDS or word in ("exec", "time"):
            i += 1
        elif word == "env":
            i += 1
            while i < len(words) and (ASSIGNMENT.match(words[i]) or words[i].startswith("-")):
                i += 2 if words[i] in ("-u", "--unset", "-C", "--chdir") else 1
        elif word == "command":
            i += 1
            while i < len(words) and words[i].startswith("-"):
                if words[i] in ("-v", "-V"):
                    return None
                i += 1
        elif word == "timeout":
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in ("-s", "--signal", "-k", "--kill-after") else 1
            i += 1  # the duration
        elif word == "nice":
            i += 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in ("-n", "--adjustment") else 1
        else:
            return words[i:]
    return None


def scourge_invocations(cmd: str) -> list[list[str]]:
    """The argument words of each `scourge` invocation in a shell command: a
    segment whose command position holds `scourge` or a path ending in
    /scourge. A `scourge` anywhere else (an argument, a path) is not one."""
    found = []
    for segment in re.split(r"[|;&\n()`]+", cmd):
        try:
            words = shlex.split(segment)
        except ValueError:
            words = segment.split()
        words = command_words(words)
        if words and words[0].rsplit("/", 1)[-1] == "scourge":
            found.append(words[1:])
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
        invocations = scourge_invocations(cmd) if c.get("tool") == "bash" else []
        k = len(invocations)
        if not k:
            rows.append({"tool": c.get("tool"), "cmd": cmd[:300], "scourge_calls": 0})
            continue
        n += k
        mutating += sum(is_mutating(words) for words in invocations)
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
