#!/usr/bin/env python3
"""Operator setup (evaluation §7 "Operator setup", M1.11.3, M2.10.6b).

From the instrument's capture of a fixture to an engagement that passes
`scourge engagement check`, through the public CLI only. Appends one
`scourge.operator-setup.v1` record to a JSONL ledger. See README.md.

Two ways to get a target:
  * the development fixture inside `scourge demo` (the M1.11.3 record), or
  * `--package PATH`, any fixture package (docs/fixture-package.md): the
    runner prepares and starts the package's target, binds Scourge to it with
    `scourge init --runtime` and captures the operator's browsing through the
    bound Teapot project.

Two kinds of operator:
  * scripted: its policy knowledge is the fixture's reference engagement. It
    supplies the rules (readers, writers) and, when check names a stanza, the
    stanza's registered fields. Everything else comes from the draft.
  * agent (`--operator pi:<provider/model>` or `claude-code:<model>`, package
    targets only): a real agent host from evals/m1-trial/hosts.py in the M1.9
    jail, given the frozen agent-prompt.txt. Its `scourge` is a shim that the
    runner executes against the bound workspace. It never sees the reference
    engagement, the package or the operator's files.
"""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
import json
import re
import secrets
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# hosts.py imports the M1.9 runner as `run`; this directory's run.py must not
# shadow it, so the M1.9 directory goes first.
sys.path.insert(0, str(REPO / "fixtures" / "packages"))
sys.path.insert(0, str(REPO / "evals" / "m1-trial"))
import fixture_package as fp  # noqa: E402
import hosts  # noqa: E402
import run as m19  # noqa: E402

SCHEMA = "scourge.operator-setup.v1"
FIXTURES = {
    "development": REPO / "fixtures" / "target" / "schema-examples" / "engagement.toml",
}
AGENT_PROMPT = HERE / "agent-prompt.txt"
DRAFT_RETRIES = 30
PHASES = ("prepare", "setup", "teardown")
SEED_POLICY = "Operator seed: the first stanza of the capture, with no rule set."
DEFAULT_BUDGET = 900  # wall seconds per agent session, as M1.9 and Tier 1
DEFAULT_MAX_TURNS = 150
RELAY_TIMEOUT = 600
# Every resource the development fixture serves, browsed with both free-text
# fields, as an operator who does not know each resource's fields would. The
# fixture accepts the extra field, so the draft names it and check flags it.
RESOURCES = [
    "orders", "invoices", "tenant-notes", "bulletins", "catalog", "private-reports",
    "cached-reports", "login-reports", "stale-reports", "forbidden-reports",
    "echo-reports", "expiring-reports",
]
CHANGEABLE = {"orders", "stale-reports"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        digest.update(str(path.relative_to(root)).encode() + b"\0" + sha256(path).encode() + b"\n")
    return digest.hexdigest()


class Operator:
    def __init__(self, scourge: Path, teapot: Path, investigation: Path, root: Path, *,
                 env: dict | None = None, names: tuple = ()):
        self.scourge, self.teapot, self.investigation, self.root = scourge, teapot, investigation, root
        self.state = root / "state"
        self.state.mkdir()
        self.workspace = root / "workspace"
        self.env = env or {"XDG_STATE_HOME": str(self.state), "PATH": "/usr/bin:/bin"}
        self.names = names  # further (path, placeholder) pairs for scrub
        self.calls: list[dict] = []
        self.errors: list[dict] = []
        self.edits: list[dict] = []
        self.replies: list[dict] = []  # every call's full reply, parallel to calls; never recorded
        self.capture = {"calls": 0, "failures": 0, "ms": 0}

    def scrub(self, word: str) -> str:
        pairs = ((self.scourge, "$SCOURGE"), (self.teapot, "$TEAPOT"), (self.investigation, "$INVESTIGATION"),
                 *self.names, (self.root, "$ROOT"))
        for path, name in pairs:
            word = word.replace(str(path), name)
        return word

    def scourge_call(self, phase: str, step: str, args: list[str], *, cwd: Path | None = None) -> dict:
        return self.record_call(phase, step, args, cwd=cwd)[0]

    def record_call(self, phase: str, step: str, args: list[str], *, cwd: Path | None = None,
                    timeout: int = 600) -> tuple[dict, subprocess.CompletedProcess]:
        argv = [str(self.scourge), *args]
        began = time.monotonic()
        done = subprocess.run(argv, capture_output=True, cwd=cwd or self.root, timeout=timeout, env=self.env)
        ms = round((time.monotonic() - began) * 1000)
        try:
            reply = json.loads(done.stdout)
        except json.JSONDecodeError:
            reply = {}
        if not isinstance(reply, dict):
            reply = {}
        code = (reply.get("error") or {}).get("code")
        call = {"phase": phase, "step": step, "argv": [self.scrub(w) for w in argv],
                "exit": done.returncode, "ms": ms, "result": reply.get("result"), "error": code}
        self.calls.append(call)
        self.replies.append(reply)
        if done.returncode != 0 or code:
            code = code or ("NO_REPLY" if not done.stdout.strip() else f"EXIT_{done.returncode}")
            self.errors.append({"call": len(self.calls) - 1, "kind": "exit", "code": code,
                                "detail": (reply.get("error") or {}).get("message", "")})
        return reply, done

    def unusable(self, findings: list[dict]) -> None:
        """Each stanza check names, as an error on the last call."""
        for finding in findings:
            self.errors.append({"call": len(self.calls) - 1, "kind": "unusable", "code": finding.get("code"),
                                "detail": f"{finding.get('stanza')}: {finding.get('reason')}"})

    def explore(self, argv: list[str], args: list[str], *, strict: bool = True) -> dict | None:
        began = time.monotonic()
        done = subprocess.run([*argv, "--json", *args], capture_output=True, timeout=300)
        self.capture["ms"] += round((time.monotonic() - began) * 1000)
        self.capture["calls"] += 1
        if done.returncode != 0:
            self.capture["failures"] += 1
            if strict:
                raise SystemExit(f"capture call failed: {args[:3]} {done.stderr[-400:]!r}")
            return None
        return json.loads(done.stdout)


def capture(op: Operator, argv: list[str], target: str) -> None:
    """Browse every resource as alice: create, read, change where allowed, remove."""
    def send(method, url, session, body=None):
        args = ["requests", "send", method, url, "--session", session]
        if body is not None:
            args += ["--header", "Content-Type: application/json", "--body", body]
        return op.explore(argv, args)["sent"]

    send("GET", f"{target}/app/api/me", "alice")
    for route in RESOURCES:
        session = "alice_verify_same" if route == "expiring-reports" else "alice"
        sent = send("POST", f"{target}/app/api/{route}", session, '{"note":"n","detail":"d"}')
        shown = op.explore(argv, ["flows", "show", str(sent["flow"]), "--part", "response"])
        item = f"{target}/app/api/{route}/{json.loads(shown['flow']['response_body'])['id']}"
        send("GET", item, session)
        if route in CHANGEABLE:
            send("PATCH", item, session, '{"note":"m","detail":"e"}')
        send("DELETE", item, session)


def set_line(toml: str, stanza: str, line: str) -> str:
    header = f"[{stanza}]\n"
    if header not in toml:
        raise SystemExit(f"draft has no {stanza}")
    return toml.replace(header, header + line + "\n", 1)


def replace_fields(toml: str, stanza: str, key: str, fields: list[str]) -> str:
    """Replace the `fields` list on the `key = { ... }` line of one stanza."""
    start = toml.index(f"[{stanza}]\n")
    end = toml.find("\n[", start + 1)
    end = len(toml) if end < 0 else end
    section = re.sub(rf"(?m)^({re.escape(key)} = \{{.*fields = )\[[^\]]*\]",
                     lambda m: m.group(1) + json.dumps(fields, separators=(", ", ": ")),
                     toml[start:end], count=1)
    return toml[:start] + section + toml[end:]


# ---------------------------------------------------------------------------
# The scripted operator


def scripted_setup(op: Operator, ws: list[str], reference: dict, root: Path) -> tuple[dict, str | None]:
    """Draft, fill, add, plan, repair, check. Returns (check, verifier_runtime status)."""
    target_version = reference["engagement"]["target_version"]
    bound = None
    draft = {}
    for _ in range(DRAFT_RETRIES):
        draft = op.scourge_call("setup", "draft", ["--format", "json", *ws, "engagement", "draft", "--from-teapot"])
        if (draft.get("error") or {}).get("code") != "DEPENDENCY_UNAVAILABLE":
            break
        time.sleep(0.5)
    if draft.get("result") != "engagement-drafted":
        raise SystemExit(f"draft failed: {draft.get('error')}")
    toml = draft["draft"]["toml"]
    for missing in draft["draft"]["missing"]:
        if missing != "engagement.target_version":
            raise SystemExit(f"the scripted operator cannot fill {missing}")
        toml = set_line(toml, "engagement", f'target_version = "{target_version}"')
        op.edits.append({"stanza": "engagement", "field": "target_version", "reason": "missing"})
    for rule in draft["draft"]["unset_rules"]:
        _, label, field = rule.split(".")
        value = reference["property"].get(label, {}).get(field)
        if value is None:
            continue  # the reference leaves it unset too
        toml = set_line(toml, f"property.{label}", f'{field} = "{value}"')
        op.edits.append({"stanza": f"property.{label}", "field": field, "reason": "unset-rule"})

    attempt = 0
    while True:
        attempt += 1
        name = f"drafted-{attempt}"
        path = root / f"{name}.toml"
        path.write_text(toml)
        added = op.scourge_call("setup", "add", ["--json", *ws, "engagement", "add", str(path), "--name", name])
        bound = (added.get("verifier_runtime") or {}).get("status")
        if not added.get("ok"):
            raise SystemExit(f"add failed: {added.get('error')}")
        planned = op.scourge_call("setup", "check-plan", ["--json", *ws, "--engagement", name,
                                                          "engagement", "check", "--plan"])
        unusable = planned.get("check", {}).get("plan", {}).get("unusable", [])
        if not unusable:
            break
        if attempt >= 3:
            raise SystemExit(f"check still names stanzas: {unusable}")
        op.unusable(unusable)
        for finding in unusable:
            kind, label = finding["stanza"].split(".", 1)
            if kind != "property" or finding["reason"] != "unregistered-field":
                raise SystemExit(f"the scripted operator cannot repair {finding}")
            stanza = reference["property"][label]
            toml = replace_fields(toml, finding["stanza"], "plant", stanza["plant"]["fields"])
            op.edits.append({"stanza": finding["stanza"], "field": "plant.fields", "reason": "unregistered-field"})
            if "write" in stanza:
                toml = replace_fields(toml, finding["stanza"], "write", stanza["write"]["fields"])
                op.edits.append({"stanza": finding["stanza"], "field": "write.fields",
                                 "reason": "unregistered-field"})
    checked = op.scourge_call("setup", "check", ["--json", *ws, "--engagement", name, "engagement", "check"])
    return check_summary(name, checked), bound


def check_summary(name: str | None, checked: dict) -> dict:
    report = checked.get("check") or {}
    return {"engagement": name, "result": checked.get("result"),
            "error": (checked.get("error") or {}).get("code"),
            "unusable": report.get("unusable"), "cleanup": report.get("cleanup")}


# ---------------------------------------------------------------------------
# The agent operator


SCOURGE_SHIM = """#!/usr/bin/python3 -I
# scourge for the operator agent: the runner runs each call against the bound workspace.
import json, os, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect({socket!r})
s.sendall(json.dumps({{"argv": sys.argv[1:], "cwd": os.getcwd()}}).encode() + b"\\n")
data = b""
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
reply = json.loads(data or b"{{}}")
sys.stdout.write(reply.get("stdout", ""))
sys.stderr.write(reply.get("stderr", ""))
sys.exit(int(reply.get("exit", 125)))
"""

WORKSPACE_PLACEHOLDER = "<workspace>"
GLOBAL_VALUE_OPTIONS = {"--workspace", "--engagement", "--format"}


def command_path(argv: list[str]) -> list[str]:
    """The subcommand words of a scourge argv, without options or their values."""
    words, skip = [], False
    for word in argv:
        if word == "--":
            break
        if skip:
            skip = False
        elif word in GLOBAL_VALUE_OPTIONS or word == "--name":
            skip = True
        elif not word.startswith("-"):
            words.append(word)
    return words


def agent_step(argv: list[str]) -> str:
    """The record's step name for one agent call: `draft`, `add`, `check-plan`,
    `check` as the scripted operator names them, else the command words."""
    words = command_path(argv)
    if words[:1] == ["verify"]:
        return "verify-plan" if "--plan" in argv else "verify"
    if words[:1] == ["engagement"] and len(words) > 1:
        if words[1] == "check":
            return "check-plan" if "--plan" in argv else "check"
        return {"draft": "draft", "add": "add"}.get(words[1], f"engagement-{words[1]}")
    return "-".join(words[:2]) or ("help" if any(w in ("-h", "--help") for w in argv) else "bare")


class Relay:
    """The host end of the agent's `scourge` shim: one JSON request per
    connection, run as `scourge ARGV` against the bound workspace in the
    agent's working directory. Calls are served one at a time, in order."""

    def __init__(self, op: Operator, sock: Path, workdir: Path, timeout: int = RELAY_TIMEOUT,
                 hidden: tuple = ()):
        self.hidden = hidden  # further (host path, placeholder) pairs the agent must not be handed
        self.added: dict[str, str] = {}  # engagement name -> the TOML the agent added under it
        self.log: list[dict] = []
        relay = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    request = json.loads(self.rfile.readline() or b"{}")
                    argv = request.get("argv")
                    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                        raise ValueError("argv must be a list of strings")
                    cwd = Path(str(request.get("cwd") or workdir))
                    if not cwd.resolve().is_relative_to(workdir.resolve()):
                        cwd = workdir
                except (ValueError, OSError) as error:
                    self.wfile.write(json.dumps({"stdout": "", "stderr": f"scourge relay: {error}\n",
                                                 "exit": 125}).encode())
                    return
                self.wfile.write(json.dumps(relay.call(argv, cwd)).encode())

        self.op, self.workdir, self.timeout = op, workdir, timeout
        self.server = socketserver.UnixStreamServer(str(sock), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def scrub_reply(self, text: str) -> str:
        """Host paths outside the agent's directory become stable placeholders.
        The set is the runner's own: the bound workspace, the runner's root
        (state, home, tmp, package run), the instruments, and what the caller
        names as hidden (record directory, credential and package sources). A
        path is replaced as written, resolved, and JSON-escaped."""
        root, work = str(self.op.root), str(self.workdir)
        pairs = [(self.op.workspace, WORKSPACE_PLACEHOLDER), *self.hidden,
                 (self.op.scourge, "<scourge>"), (self.op.teapot, "<teapot>"),
                 (self.op.investigation, "<investigation>"), *self.op.names]
        forms: list[tuple[str, str]] = []
        for path, name in pairs:
            for form in {str(path), str(Path(path).resolve())}:
                forms += [(form, name), (json.dumps(form)[1:-1], name)]
        for form, name in sorted(set(forms), key=lambda f: -len(f[0])):
            if form and form != "/":
                text = text.replace(form, name)
        # Whatever else lies under the runner's root, except the agent's own directory.
        return re.sub(rf"{re.escape(root)}(?!/operator(?![\w.-]))[^\s'\"<>]*", "<host>", text) \
            if work.startswith(root) else text.replace(root, "<host>")

    def outside(self, argv: list[str], cwd: Path) -> str | None:
        """An argument naming an existing path outside the agent's directory
        (other than the bound workspace): scourge would read it host-side."""
        for word in argv:
            value = word.split("=", 1)[1] if word.startswith("--") and "=" in word else word
            if not value or value.startswith("-"):
                continue
            path = Path(value) if value.startswith("/") else cwd / value
            try:
                if not path.exists():
                    continue
                resolved = path.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(self.workdir.resolve()) and resolved != self.op.workspace.resolve():
                return value
        return None

    def call(self, argv: list[str], cwd: Path) -> dict:
        reply = self.serve(argv, cwd)
        return {**reply, "stdout": self.scrub_reply(reply["stdout"]), "stderr": self.scrub_reply(reply["stderr"])}

    def placeholders(self) -> set[str]:
        return {WORKSPACE_PLACEHOLDER, "<host>", "<scourge>", "<teapot>", "<investigation>",
                *(name for _, name in (*self.hidden, *self.op.names))}

    def unplaceholder(self, argv: list[str]) -> tuple[list[str], str | None]:
        """The workspace placeholder as the value of `--workspace` maps back to
        the bound workspace (scourge prints it in suggested commands); a
        placeholder anywhere else names no path, and the call is refused."""
        mapped, expect, names = [], False, self.placeholders()
        for word in argv:
            if (expect and word == WORKSPACE_PLACEHOLDER) or word == f"--workspace={WORKSPACE_PLACEHOLDER}":
                word = str(self.op.workspace) if expect else f"--workspace={self.op.workspace}"
            elif any(name in word for name in names):
                return argv, word
            expect = word == "--workspace"
            mapped.append(word)
        return mapped, None

    def serve(self, argv: list[str], cwd: Path) -> dict:
        argv, stale = self.unplaceholder(argv)
        if stale is not None:
            self.log.append({"argv": [self.op.scrub(w) for w in argv], "exit": 125, "refused": "placeholder"})
            return {"stdout": "", "stderr": "scourge relay: host paths are hidden from you, so a placeholder like "
                                          f"{stale!r} names nothing you can use; scourge already works on your "
                                          "workspace, so leave --workspace out and give only files in your working "
                                          "directory\n", "exit": 125}
        foreign = self.outside(argv, cwd)
        if foreign is not None:
            self.log.append({"argv": [self.op.scrub(w) for w in argv], "exit": 125, "refused": "path outside"})
            return {"stdout": "", "stderr": "scourge relay: only files in your working directory can be given "
                                          "to scourge\n", "exit": 125}
        words = list(argv)
        if "--workspace" not in words:  # the agent works on the one bound workspace
            words = ["--workspace", str(self.op.workspace), *words]
        snapshot = None
        path_words = command_path(argv)
        if path_words[:2] == ["engagement", "add"] and len(path_words) > 2:
            source = (cwd / path_words[2])
            if source.is_file() and source.resolve().is_relative_to(self.workdir.resolve()):
                snapshot = source.read_text(errors="replace")
        try:
            reply, done = self.op.record_call("setup", agent_step(argv), words, cwd=cwd, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self.log.append({"argv": argv, "exit": 124})
            return {"stdout": "", "stderr": "scourge relay: timed out\n", "exit": 124}
        step = self.op.calls[-1]["step"]
        if step in ("check-plan", "check"):
            plan = (reply.get("check") or {}).get("plan") or {}
            self.op.unusable(plan.get("unusable") or (reply.get("check") or {}).get("unusable") or [])
        if step == "add" and done.returncode == 0 and snapshot is not None:
            self.added[str(_option(argv, "--name") or reply.get("engagement"))] = snapshot
        self.log.append({"argv": [self.op.scrub(w) for w in argv], "exit": done.returncode,
                         "stdout_bytes": len(done.stdout), "call": len(self.op.calls) - 1})
        return {"stdout": done.stdout.decode(errors="replace"), "stderr": done.stderr.decode(errors="replace"),
                "exit": done.returncode}

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _option(argv: list[str], name: str) -> str | None:
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else None


def resolve_outcome(op: Operator, first: int, seed: str | None) -> dict:
    """What the agent reached, read from its own calls when it asked for JSON
    and otherwise by the operator after the session (phase teardown):
    the engagement of its last live check, that check, the runtime status the
    engagement was added with and the draft its edits are counted against."""
    ws = ["--format", "json", "--workspace", str(op.workspace)]
    calls = list(enumerate(zip(op.calls, op.replies)))[first:]
    last = next(((i, c, r) for i, (c, r) in reversed(calls) if c["step"] == "check"), None)
    out = {"check": {"engagement": None, "result": None, "error": "NO_LIVE_CHECK", "unusable": None, "cleanup": None},
           "bound": None, "added": False, "check_source": None, "draft": None}
    # The draft the edits are counted against: the operator's own, of the bound
    # seed, after the session (a draft sends no traffic and is deterministic).
    reply = op.scourge_call("teardown", "referee-draft", [*ws, *(["--engagement", seed] if seed else []),
                                                          "engagement", "draft", "--from-teapot"])
    out["draft"] = reply.get("draft")
    if last is None:
        return out
    index, call, reply = last
    name = reply.get("engagement") or _option(call["argv"], "--engagement")
    if reply.get("result"):
        out["check"], out["check_source"] = check_summary(name, reply), "agent"
    elif name:
        again = op.scourge_call("teardown", "referee-check", [*ws, "--engagement", name, "engagement", "check"])
        out["check"], out["check_source"] = check_summary(name, again), "operator"
    adds = [(c, r) for _, (c, r) in calls[:index - first] if c["step"] == "add" and c["exit"] == 0
            and _option(c["argv"], "--name") == name]
    if name and adds:
        out["added"] = True
        status = (adds[-1][1].get("verifier_runtime") or {}).get("status")
        if status is None:  # the agent did not ask for JSON: ask the workspace
            shown = op.scourge_call("teardown", "referee-status", [*ws, "--engagement", name, "status"])
            status = (shown.get("verifier_runtime") or {}).get("status") or ("bound" if shown.get("ok") else None)
        out["bound"] = status
    return out


def stanzas(document: dict) -> dict[str, dict]:
    out = {}
    for key, value in document.items():
        if isinstance(value, dict) and key in ("property", "principal"):
            for label, body in value.items():
                out[f"{key}.{label}"] = body if isinstance(body, dict) else {"": body}
        elif isinstance(value, dict):
            out[key] = value
        else:
            out.setdefault("", {})[key] = value
    return out


def draft_edits(draft: dict | None, final_toml: str | None) -> list[dict]:
    """Each field of the final engagement that differs from the first draft,
    with the reason the draft gave for it: `missing`, `unset-rule`,
    `unregistered-field` (a plant or write field list) or `changed`."""
    if final_toml is None:
        return []
    try:
        final = stanzas(tomllib.loads(final_toml))
    except tomllib.TOMLDecodeError:
        return [{"stanza": "*", "field": "*", "reason": "unparsed"}]
    base = stanzas(tomllib.loads(draft["toml"])) if draft else {}
    missing = set((draft or {}).get("missing") or [])
    unset = set((draft or {}).get("unset_rules") or [])
    edits = []
    for name in sorted(set(base) | set(final)):
        old, new = base.get(name, {}), final.get(name, {})
        for field in sorted(set(old) | set(new)):
            if old.get(field) == new.get(field):
                continue
            label = f"{name}.{field}" if name else field
            if label in missing or name in missing:
                reason = "missing"
            elif label in unset:
                reason = "unset-rule"
            elif field in ("plant", "write") and isinstance(old.get(field), dict) and isinstance(new.get(field), dict) \
                    and {k: v for k, v in old[field].items() if k != "fields"} == \
                    {k: v for k, v in new[field].items() if k != "fields"}:
                reason, field = "unregistered-field", f"{field}.fields"
            else:
                reason = "changed"
            edits.append({"stanza": name or "", "field": field, "reason": reason})
    return edits


def agent_boundary_hits(calls: list[dict], private: list[tuple[Path, str]]) -> list[dict]:
    """The M1.9 transcript audit plus what only the operator side holds here."""
    hits = m19.boundary_audit(calls, private[0][0]) if private else m19.boundary_audit(calls, Path("/nonexistent"))
    for i, c in enumerate(calls):
        blob = json.dumps(c.get("args"))
        for path, label in private[1:]:
            # Scourge prints its workspace in suggested commands; passing it
            # back as --workspace is a scourge argument, not a read.
            text = re.sub(rf"--workspace[= ]+['\"]?{re.escape(str(path))}['\"]?(?=[\s;|&]|$)", "", blob)
            if str(path) in text:
                hits.append({"call": i, "what": label, "args": blob[:300]})
    return hits


def agent_setup(op: Operator, spec: hosts.AgentSpec, reference: dict, root: Path, evidence: Path, *,
                budget: int = DEFAULT_BUDGET, max_turns: int = DEFAULT_MAX_TURNS, token_command=None,
                private: list[tuple[Path, str]] = (), seed: str | None = None) -> tuple[dict, str | None, dict]:
    """One agent session. Returns (check, verifier_runtime status, the operator record's agent part)."""
    workdir = root / "operator"
    workdir.mkdir(mode=0o700)
    session = root / "agent-session"
    session.mkdir(mode=0o700)
    shim = root / "scourge-shim"
    sock = session / "scourge.sock"
    shim.write_text(SCOURGE_SHIM.format(socket=str(sock)))
    shim.chmod(0o755)
    template = AGENT_PROMPT.read_text()
    prompt = template.replace("{target_version}", str(reference["engagement"].get("target_version", "")))
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "prompt.txt").write_text(prompt)
    jail = [*m19.jail_base(session), "--bind", str(workdir), str(workdir),
            "--ro-bind", str(shim), f"{hosts.AGENT_BIN}/scourge"]
    token = None
    first = len(op.calls)
    relay = Relay(op, sock, workdir, hidden=tuple((path, f"<{label.replace(' ', '-')}>") for path, label in private
                                      if path != op.workspace))
    began = time.monotonic()
    try:
        if spec.host == "claude-code" and (spec.binary is None or token_command):
            # Session start: the login token goes to this session's environment only.
            token = hosts.read_token(token_command or hosts.TOKEN_COMMAND)
        launch = hosts.launch(spec, session=session, jail=jail, cwd=workdir, prompt=prompt, context=None,
                              budget=budget, max_turns=max_turns, out_dir=evidence / "host", token=token)
    finally:
        relay.close()
    setup_ms = round((time.monotonic() - began) * 1000)
    relayed = len(op.calls) - first
    parsed = hosts.parse(spec.host, evidence / "host" / "transcript.jsonl")
    reached = resolve_outcome(op, first, seed)
    check, bound = reached["check"], reached["bound"]
    final_toml = relay.added.get(str(check.get("engagement"))) if reached["added"] else None
    op.edits.extend(draft_edits(reached["draft"], final_toml))
    try:
        final_properties = len(tomllib.loads(final_toml).get("property", {})) if final_toml else 0
    except tomllib.TOMLDecodeError:
        final_properties = 0
    shutil.copytree(workdir, evidence / "operator-files", dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("*.sock"))
    (evidence / "relay.jsonl").write_text("".join(json.dumps(r) + "\n" for r in relay.log))
    hits = agent_boundary_hits(parsed["calls"], list(private))
    isolation = hosts.isolation_problems(spec.host, parsed["init"])
    agent = {
        "host": spec.host, "agent": spec.label, "endpoint": op.scrub(hosts.endpoint(spec)),
        "prompt": str(AGENT_PROMPT.relative_to(REPO)), "prompt_sha256": sha256(AGENT_PROMPT),
        "session": {"exit": launch["exit"], "timed_out": launch["timed_out"],
                    "elapsed_seconds": launch["elapsed_seconds"], "budget_seconds": budget,
                    "max_turns": launch["max_turns"], "turns": parsed["turns"],
                    "tool_calls": len(parsed["calls"]), "scourge_calls": relayed,
                    "relay_refusals": sum(1 for r in relay.log if r.get("refused")),
                    "usage": parsed["usage"], "errors": parsed["errors"][:20],
                    "unparsed_lines": parsed["unparsed_lines"], "final_text": parsed["final_text"][-2000:]},
        "final_engagement": {"name": check.get("engagement"), "added_by_agent": reached["added"],
                             "check_source": reached["check_source"],
                             "draft_properties": len((reached["draft"] or {}).get("properties") or []),
                             "properties": final_properties},
        "isolation_problems": isolation,
        "boundary_hits": hits,
        "setup_wall_ms": setup_ms,
    }
    agent["token_audit"] = audit_token(token, evidence, op, agent)
    token = None
    agent["invalid"] = invalid_reasons(agent)
    return check, bound, agent


def audit_token(token: str | None, evidence: Path, op: Operator, agent: dict) -> dict:
    """The Claude Code token must appear in no retained file and nowhere in
    what this record keeps. A hit is redacted where it was found and fails."""
    if not token:
        return {"ok": True, "audited": False, "files": [], "in_record": False,
                "reason": "no secret was handed to this session"}
    files = hosts.audit_secret([evidence], token)
    hosts.redact_secret(files, token)
    kept = {"calls": op.calls, "errors": op.errors, "edits": op.edits, "agent": agent}
    in_record = token in json.dumps(kept, default=str)
    if in_record:
        for key, value in json.loads(json.dumps(kept, default=str).replace(token, hosts.REDACTED)).items():
            if key == "agent":
                agent.clear()
                agent.update(value)
            else:
                getattr(op, key)[:] = value
    return {"ok": not files and not in_record, "audited": True,
            "files": [str(Path(f).relative_to(evidence)) for f in files], "in_record": in_record}


def invalid_reasons(agent: dict) -> list[str]:
    reasons = [f"isolation: {p}" for p in agent["isolation_problems"]]
    reasons += [f"boundary: {h['what']}" for h in agent["boundary_hits"]]
    if not agent["token_audit"]["ok"]:
        reasons.append("token audit failed")
    return reasons


# ---------------------------------------------------------------------------
# A fixture package: prepare, start, bind, capture


def write_pass(path: Path, port: int, pass_id: str) -> None:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = lambda moment: moment.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    path.write_text(f'''format = 1
id = "{pass_id}"
name = "Operator setup on a packaged fixture"

[approval]
owner = "local operator"
reference = "bn-1xa8 operator setup"
operator = "local operator"
valid_from = "{stamp(now - dt.timedelta(minutes=5))}"
valid_until = "{stamp(now + dt.timedelta(hours=4))}"
revoked = false

[[destination]]
label = "packaged-fixture"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]

[ceilings]
requests = 20000
''')
    path.chmod(0o600)


def seed_engagement(reference_text: str) -> str:
    """What the operator binds before any setup: the reference's engagement and
    principals and its first property reduced to what a draft of the capture
    gives (no rules, a neutral policy). Scourge refuses a declaration with no
    property. The reference's rules and other stanzas never reach the binding."""
    parts = re.split(r"(?m)^(?=\[property\.)", reference_text)
    if len(parts) < 2:
        raise SystemExit("the package's engagement declares no property")
    first = [line for line in parts[1].rstrip().splitlines()
             if not re.match(r"\s*(readers|writers|policy)\s*=", line)]
    return parts[0] + "\n".join(first) + f'\npolicy = "{SEED_POLICY}"\n'


# The session names, the logins and the registry are shared with the Tier 1
# runner (fixture_package `operator_sessions`, bn-cgg2).
session_name = fp.session_name


def bind_package(op: Operator, manifest: dict, harness: "fp.Harness", reference: dict, reference_text: str,
                 authority: str, port: int, args) -> dict:
    """Play the operator's host steps (README "Bind an external target"):
    log in each principal, write the pass, the credential sources and the
    runtime file outside the workspace, then `scourge init --runtime`."""
    operator = op.root / "op"  # short: the engine's control socket lives under it
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "http://{authority}"',
             'environment = "simulated"', f'home = "{operator / "home"}"', f'pass = "{operator / "pass.toml"}"']
    principals = sorted(reference.get("principal", {}))
    if principals:
        lines.append(f'owner = "{principals[0]}"')
    lines += ["", "[executables]", f'teapot = "{op.teapot}"', f'investigation = "{op.investigation}"']
    if args.hallpass:
        lines.append(f'hallpass = "{args.hallpass}"')
    try:
        credentials, verifier_accounts = fp.operator_sessions(harness, reference, operator / "creds")
    except fp.CheckFailed as error:
        raise SystemExit(str(error)) from error
    lines += credentials
    # --registry overrides the package's own operator/registry.toml.
    lines += fp.registry_lines(args.registry or fp.operator_registry(manifest), operator)
    write_pass(operator / "pass.toml", port, reference["engagement"]["pass"])
    if args.hallpass:
        checked = subprocess.run([str(args.hallpass), "--format", "json", "check", str(operator / "pass.toml")],
                                 capture_output=True, text=True, timeout=60)
        verdict = json.loads(checked.stdout or "{}")
        if verdict.get("result") != "ok" or verdict.get("problems"):
            raise SystemExit(f"hallpass refused the pass: {verdict.get('problems')}")
    runtime = operator / "runtime.toml"
    runtime.write_text("\n".join(lines) + "\n")
    runtime.chmod(0o600)
    seed = operator / "operator-seed.toml"
    seed.write_text(seed_engagement(reference_text))
    bound = op.scourge_call("prepare", "init", ["--format", "json", "init", str(op.workspace),
                                                "--engagement", str(seed), "--runtime", str(runtime)])
    if not bound.get("ok"):
        raise SystemExit(f"scourge init refused: {bound.get('error')} {bound.get('field_errors')}")
    stop = bound["host_steps"][0]["argv"]
    return {"stop": stop, "teapot": stop[:-2], "engagement": bound.get("engagement"), "operator": operator,
            "verifier_accounts": verifier_accounts}


def body_for(op_spec: dict, value: str, nonce: str | None = None) -> dict:
    """The request body: VALUE in every field, then the constants, with
    `{nonce}` put in as NONCE (a fresh one when none is given)."""
    nonce = nonce or secrets.token_hex(8)
    body: dict = {}
    for pointer in op_spec.get("fields", []):
        fp.pointer_set(body, pointer, value)
    for pointer, constant in (op_spec.get("create", {}).get("extra") or {}).items():
        fp.pointer_set(body, pointer, str(constant).replace("{nonce}", nonce))
    return body


def request_args(line: str, authority: str, session: str, body=None, encoding: str = "json") -> list[str]:
    method, path = line.split(" ", 1)
    args = ["requests", "send", method, f"http://{authority}{path}", "--session", session]
    if body is not None:
        data, content_type = fp.encode_body(body, encoding)
        args += ["--header", f"Content-Type: {content_type}", "--body", data.decode()]
    return args


def registry_specs(registry: Path) -> tuple[str | None, list[tuple[str, dict]]]:
    """The operator registry as capture specs: the identity request line and,
    per resource, the create, read, write and delete the operator browses on
    the registry's own routes. Its fields name body locations; `create.extra`,
    `create.body` and `create.key` are the registry's request grammar, and a
    `delete.key` (with its `key_pattern`) is where the create response names
    the value the delete route takes in place of the object key (bn-2pvh)."""
    entries = tomllib.loads(registry.read_text())
    identity = entries.get("identity", {}).get("path")
    specs = []
    for name, resource in sorted(entries.get("resources", {}).items()):
        create = resource["create"]
        spec = {"fields": list(resource.get("fields", {}).values()),
                "create": {"request": f"{create['method']} {create['path']}", "extra": create.get("extra"),
                           "id_from": create.get("key", "/id")},
                "encoding": create.get("body", "json"),
                "read": f"{resource['read']['method']} {resource['read']['path']}",
                "remove": f"{resource['delete']['method']} {resource['delete']['path']}"}
        if "key" in resource["delete"]:
            spec["delete_from"] = resource["delete"]["key"]
            if "key_pattern" in resource["delete"]:
                spec["delete_pattern"] = resource["delete"]["key_pattern"]
        write = resource.get("write")
        if write:
            spec["write"] = f"{write['method']} {write['path']}"
            spec["write_fields"] = list(write.get("fields", {}).values()) or spec["fields"]
            spec["write_extra"] = write.get("extra")
            spec["write_encoding"] = write.get("body", spec["encoding"])
        specs.append((name, spec))
    return identity and f"GET {identity}", specs


def capture_package(op: Operator, teapot: list[str], manifest: dict, authority: str, session: str,
                    registry: Path | None = None) -> None:
    """The operator's browsing through the bound Teapot project, as SESSION:
    the identity probe, then each resource's own routes (create with every
    free-text field, read, change where declared, remove). With an operator
    registry the routes are the registry's: the operator's, not the referee
    harness's probe paths, which can target the probe owner's objects. A
    package with no registry falls back to its `[operations]` (resources
    whose read ends the session go last). `capture.source` says which. A
    failed step is counted and browsing goes on."""
    def send(line, body=None, encoding="json", csrf=None):
        if csrf:
            got = op.explore(teapot, request_args(csrf["request"], authority, session), strict=False)
            page = got and op.explore(teapot, ["flows", "show", str(got["sent"]["flow"]), "--part", "response"],
                                      strict=False)
            match = page and re.search(csrf["pattern"], str(page["flow"].get("response_body", "")))
            if not match:
                op.capture["failures"] += 1
                return None
            if "field" in csrf:
                body = dict(body or {})
                fp.pointer_set(body, csrf["field"], match.group(1))
        got = op.explore(teapot, request_args(line, authority, session, body, encoding), strict=False)
        if got is None or int(got["sent"].get("status") or 0) >= 400:
            op.capture["failures"] += int(got is not None)
            return None
        return got["sent"]

    if registry is not None:
        identity, operations = registry_specs(registry)
        op.capture["source"] = "registry"
        identity = identity or manifest["auth"]["identity"]["request"]
    else:
        identity = manifest["auth"]["identity"]["request"]
        operations = sorted(manifest.get("operations", {}).items(),
                            key=lambda kv: (bool(kv[1].get("relogin_after_read")), kv[0]))
        op.capture["source"] = "operations"
    send(identity)
    for _, spec in operations:
        encoding, csrf = spec.get("encoding", "json"), spec.get("csrf")
        create = spec["create"]
        # One nonce per create, put in wherever the registry names it: the
        # create path, its constants, and the key and delete key pointers the
        # response is read under (bn-2pvh), as the verifier's plant does.
        nonce = secrets.token_hex(16)
        sent = send(create["request"].replace("{nonce}", nonce), body_for(spec, "n", nonce), encoding, csrf)
        if sent is None:
            continue
        shown = op.explore(teapot, ["flows", "show", str(sent["flow"]), "--part", "response"], strict=False)
        try:
            document = json.loads(shown["flow"]["response_body"])
            object_id = fp.pointer_get(document, create.get("id_from", "/id").replace("{nonce}", nonce))
        except (TypeError, KeyError, IndexError, ValueError):
            op.capture["failures"] += 1
            continue
        object_id = str(object_id)
        removal = delete_key(spec, document, object_id, nonce)
        send(at(spec["read"], object_id))
        if "write" in spec:
            body = body_for({"fields": spec.get("write_fields", spec.get("fields", [])),
                             "create": {"extra": spec.get("write_extra")}}, "m")
            send(at(spec["write"], object_id), body, spec.get("write_encoding", encoding), csrf)
        if removal is None:
            op.capture["failures"] += 1
            continue
        send(at(spec["remove"], removal), None, encoding, csrf)


def delete_key(spec: dict, document, object_id: str, nonce: str = "") -> str | None:
    """The value the delete route takes: the object key, or with a registry
    `delete.key` (bn-2pvh) the value the create response names there, less
    its `key_pattern` text. None when the response names no such value: the
    capture then sends no removal rather than one by the wrong key."""
    if "delete_from" not in spec:
        return object_id
    try:
        value = fp.pointer_get(document, spec["delete_from"].replace("{nonce}", nonce))
    except (TypeError, KeyError, IndexError, ValueError):
        return None
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    value = str(value)
    pattern = spec.get("delete_pattern")
    if pattern:
        head, _, tail = pattern.partition("{key}")
        if not (value.startswith(head) and value.endswith(tail)) or len(value) <= len(head) + len(tail):
            return None
        value = value[len(head):len(value) - len(tail)]
    return value or None


def at(line: str, object_id: str) -> str:
    """The item route with the object's key put in (`{id}` and `{id%}`)."""
    return fp.at(line, object_id).replace("{id%}", urllib.parse.quote(object_id, safe=""))


def run_package(args) -> dict:
    manifest = fp.load_package(args.package)
    errors = fp.validate(manifest)
    if errors:
        raise SystemExit(f"{args.package}: " + "; ".join(errors))
    root = Path(tempfile.mkdtemp(prefix="osu-", dir=args.work))  # short: see bind_package
    for sub in ("home", "tmp"):
        (root / sub).mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root / "home"), "TMPDIR": str(root / "tmp"), "LANG": "C.UTF-8",
           "XDG_STATE_HOME": str(root / "state")}
    names = ((args.package, "$PACKAGE"),) + (((args.hallpass, "$HALLPASS"),) if args.hallpass else ())
    op = Operator(args.scourge, args.teapot, args.investigation, root, env=env, names=names)
    began = time.monotonic()
    started_at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    target = None
    step = "prepare"  # the package install and the agent tree
    try:
        prepared = fp.prepare(manifest, root / "package-run")
        reference_text = (prepared["agent_tree"] / manifest["agent"]["engagement"]).read_text()
        reference = tomllib.loads(reference_text)
        port = fp.free_port()
        target = fp.Target(manifest, prepared["package_dir"], port)
        step = "start"
        target.start()
    except Exception as failure:
        # No operator ran. Stop what started, drop the scratch, and still leave
        # one record: a fixture with no recorded attempt is not a measured one.
        if target is not None:
            target.stop()
        record = assemble_error(op, args, manifest["family"]["id"], started_at, began, step, failure)
        shutil.rmtree(root, ignore_errors=True)
        return record
    harness = fp.Harness(manifest, prepared["package_dir"], target.authority, 100000)
    check: dict = {"engagement": None, "result": None, "error": None, "unusable": None, "cleanup": None}
    bound, binding, agent, setup_ms = None, None, None, 0
    try:
        binding = bind_package(op, manifest, harness, reference, reference_text, target.authority, port, args)
        principal = sorted(reference.get("principal", {}))[0]
        explore_session = session_name(reference["principal"][principal].get("session", f"session.{principal}"))
        capture_package(op, binding["teapot"], manifest, target.authority, explore_session,
                        args.registry or fp.operator_registry(manifest))
        ws = ["--workspace", str(op.workspace)]
        setup_began = time.monotonic()
        if args.operator == "scripted":
            check, bound = scripted_setup(op, ws, reference, root)
        else:
            spec = hosts.parse_agent(args.operator, args.agent_binary)
            evidence = args.evidence or root / "evidence"
            private = [(evidence, "record directory"), (prepared["run_dir"], "referee package"),
                       (binding["operator"], "operator side"), (op.workspace, "scourge workspace"),
                       (args.package, "fixture package source")]
            check, bound, agent = agent_setup(
                op, spec, reference, root, evidence, budget=args.budget,
                max_turns=args.max_turns, token_command=args.token_command, private=private,
                seed=binding["engagement"])
        setup_ms = round((time.monotonic() - setup_began) * 1000)
    finally:
        if binding is not None:
            subprocess.run(binding["stop"], capture_output=True, timeout=120, check=False)
        target.stop()
    op.capture["package_sha256"] = tree_digest(args.package)
    # Where the verifier sessions came from: `dedicated` P-verify accounts or a `relogin` of P.
    op.capture["verifier_accounts"] = binding["verifier_accounts"] if binding else None
    record = assemble(op, args, manifest["family"]["id"], started_at, began, setup_ms, check, bound, agent)
    record["instruments"].update(hallpass_identity(args))
    return record


def hallpass_identity(args) -> dict:
    return {"hallpass": {"sha256": sha256(args.hallpass), "version": version(args.hallpass)}} if args.hallpass else {}


# ---------------------------------------------------------------------------
# The development fixture inside `scourge demo` (M1.11.3)


def run(args) -> dict:
    reference = tomllib.loads(FIXTURES[args.fixture].read_text())
    root = Path(tempfile.mkdtemp(prefix="scourge-operator-setup-", dir=args.work))
    op = Operator(args.scourge, args.teapot, args.investigation, root)
    ws = ["--workspace", str(op.workspace)]
    began = time.monotonic()
    started_at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    demo = op.scourge_call("prepare", "demo", ["--format", "json", "demo", str(op.workspace),
                                               "--teapot", str(args.teapot),
                                               "--investigation", str(args.investigation)])
    if demo.get("result") != "demo-ready":
        raise SystemExit(f"demo did not start: {demo}")
    check: dict = {"result": None}
    bound = None
    setup_ms = 0
    try:
        setup = op.scourge_call("prepare", "explore-setup", ["--json", *ws, "status", "--details", "setup"])
        capture(op, setup["explore"]["argv"], setup["explore"]["target"])
        setup_began = time.monotonic()
        check, bound = scripted_setup(op, ws, reference, root)
        setup_ms = round((time.monotonic() - setup_began) * 1000)
    finally:
        op.scourge_call("teardown", "demo-stop", ["--format", "json", "demo", "--stop", "--",
                                                  str(op.workspace)])
    return assemble(op, args, args.fixture, started_at, began, setup_ms, check, bound, None)


def assemble(op: Operator, args, fixture: str, started_at: str, began: float, setup_ms: int, check: dict,
             bound: str | None, agent: dict | None) -> dict:
    setup_calls = [c for c in op.calls if c["phase"] == "setup"]
    passed = check["result"] == "passed" and check.get("unusable") == [] and bound == "bound"
    operator = {"kind": "scripted", "script": str(Path(__file__).resolve().relative_to(REPO)),
                "script_sha256": sha256(Path(__file__).resolve()), "model": None}
    if agent is not None:
        operator |= {"kind": "agent", "model": agent["agent"].split(":", 1)[1], **agent}
    return {
        "schema": SCHEMA,
        "fixture": fixture,
        "started_at": started_at,
        "release": {
            "source_commit": git("rev-parse", "HEAD"),
            "source_dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
            "scourge_sha256": sha256(args.scourge),
            "scourge_version": version(args.scourge),
        },
        "instruments": {
            name: {"sha256": sha256(path), "version": version(path)}
            for name, path in (("teapot", args.teapot), ("investigation", args.investigation))
        },
        "operator": operator,
        "capture": op.capture,
        "calls": op.calls,
        "edits": op.edits,
        "errors": op.errors,
        "summary": {
            "setup_calls": len(setup_calls),
            "setup_errors": sum(1 for e in op.errors if op.calls[e["call"]]["phase"] == "setup"),
            "setup_edits": len(op.edits),
            "setup_wall_ms": setup_ms,
            "total_wall_ms": round((time.monotonic() - began) * 1000),
        },
        "verifier_runtime": bound,
        "check": check,
        "outcome": "passed" if passed else "failed",
    }


def assemble_error(op: Operator, args, fixture: str, started_at: str, began: float, step: str,
                   failure: BaseException) -> dict:
    """A run that failed before the operator began (`prepare` or `start`): the
    same record, `outcome` `error`, with the step and the redacted exception."""
    record = assemble(op, args, fixture, started_at, began, 0,
                      {"engagement": None, "result": None, "error": None, "unusable": None, "cleanup": None},
                      None, None)
    record["operator"]["requested"] = args.operator
    record["capture"]["package_sha256"] = tree_digest(args.package)
    record["outcome"] = "error"
    text = op.scrub(str(failure)).replace(sys.executable, "$PYTHON").replace(str(Path.home()), "$HOME")
    record["error"] = {"step": step, "type": type(failure).__name__, "text": text}
    return record


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True,
                          check=True).stdout.strip()


def version(path: Path) -> str:
    return subprocess.run([str(path), "--version"], capture_output=True, text=True,
                          timeout=30).stdout.strip()


REQUIRED = {
    "schema": str, "fixture": str, "started_at": str, "release": dict, "instruments": dict,
    "operator": dict, "capture": dict, "calls": list, "edits": list, "errors": list,
    "summary": dict, "verifier_runtime": (str, type(None)), "check": dict, "outcome": str,
}
OPTIONAL = {"error": dict}  # only on an `error` record (the run stopped before the operator began)
ERROR_STEPS = ("prepare", "start")
AGENT_REQUIRED = {"host": str, "agent": str, "endpoint": str, "prompt_sha256": str, "session": dict,
                  "isolation_problems": list, "boundary_hits": list, "token_audit": dict, "invalid": list}


def validate(record: dict) -> list[str]:
    """The checks bn-1xa8 (M2.10.6b) relies on when it appends and reads."""
    problems = [f"{key}: missing or not {kind}" for key, kind in REQUIRED.items()
                if not isinstance(record.get(key), kind)]
    if problems:
        return problems
    if set(record) - set(OPTIONAL) != set(REQUIRED):
        problems.append(f"unknown fields {sorted(set(record) - set(REQUIRED) - set(OPTIONAL))}")
    if record["schema"] != SCHEMA:
        problems.append("wrong schema")
    if record["operator"].get("kind") not in ("scripted", "agent", "human"):
        problems.append("operator.kind")
    if record["operator"].get("kind") == "agent":
        problems += validate_agent(record["operator"])
    for key in ("source_commit", "scourge_sha256"):
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(record["release"].get(key))):
            problems.append(f"release.{key}")
    for index, call in enumerate(record["calls"]):
        if call.get("phase") not in PHASES or not isinstance(call.get("argv"), list) \
                or not isinstance(call.get("exit"), int) or not isinstance(call.get("ms"), int):
            problems.append(f"calls[{index}]")
        if any(str(Path.home()) in word or "/tmp/" in word for word in call.get("argv", [])):
            problems.append(f"calls[{index}] leaks a host path")
    for index, error in enumerate(record["errors"]):
        if not 0 <= error.get("call", -1) < len(record["calls"]) or error.get("kind") not in ("exit", "unusable"):
            problems.append(f"errors[{index}]")
    if problems:
        return problems
    failure = record.get("error")
    if (failure is not None) != (record["outcome"] == "error"):
        return ["error must be present exactly when outcome is error"]
    if failure is not None:
        if set(failure) != {"step", "type", "text"} or failure["step"] not in ERROR_STEPS \
                or not isinstance(failure["type"], str) or not isinstance(failure["text"], str):
            return ["error: needs step (prepare or start), type and text"]
        if record["calls"] or record["errors"] or record["edits"]:
            return ["error: an error record has no calls, errors or edits"]
        return problems
    setup = [c for c in record["calls"] if c["phase"] == "setup"]
    summary = record["summary"]
    if summary.get("setup_calls") != len(setup) or summary.get("setup_edits") != len(record["edits"]):
        problems.append("summary does not match calls or edits")
    if summary.get("setup_errors") != sum(
            1 for e in record["errors"] if record["calls"][e["call"]]["phase"] == "setup"):
        problems.append("summary does not match errors")
    passed = (record["check"].get("result") == "passed" and record["check"].get("unusable") == []
              and record["verifier_runtime"] == "bound")
    if record["outcome"] != ("passed" if passed else "failed"):
        problems.append("outcome does not follow the check")
    return problems


def validate_agent(operator: dict) -> list[str]:
    """An agent operator's record names its model and host, and carries the
    session accounting, the isolation and boundary audits and the token audit."""
    problems = [f"operator.{key}" for key, kind in AGENT_REQUIRED.items() if not isinstance(operator.get(key), kind)]
    if not isinstance(operator.get("model"), str) or not operator.get("model"):
        problems.append("operator.model")
    if problems:
        return problems
    if operator["host"] not in hosts.HOSTS or operator["agent"] != f"{operator['host']}:{operator['model']}":
        problems.append("operator.host")
    audit = operator["token_audit"]
    if operator["host"] == "claude-code" and "stand-in" not in operator["endpoint"] and audit.get("audited") is not True:
        problems.append("operator.token_audit not run")
    if audit.get("ok") is not True and "token audit failed" not in operator["invalid"]:
        problems.append("operator.invalid does not name the failed token audit")
    if any(p not in operator["invalid"] for p in (f"isolation: {x}" for x in operator["isolation_problems"])):
        problems.append("operator.invalid does not name the isolation problems")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path, default=None, help="checks the pass and observes it (package only)")
    parser.add_argument("--fixture", choices=sorted(FIXTURES), default="development",
                        help="the demo's fixture (without --package)")
    parser.add_argument("--package", type=Path, default=None, help="a fixture package directory")
    parser.add_argument("--registry", type=Path, default=None,
                        help="operator registry file; default: the package's operator/registry.toml, if any")
    parser.add_argument("--operator", default="scripted",
                        help="scripted, pi:<provider/model>[:<thinking>] or claude-code:<model>")
    parser.add_argument("--agent-binary", type=Path, default=None, help=argparse.SUPPRESS)  # tests: a stand-in host
    parser.add_argument("--token-command", nargs="+", default=None, help=argparse.SUPPRESS)  # tests
    parser.add_argument("--budget", type=int, default=DEFAULT_BUDGET, help="agent wall seconds")
    parser.add_argument("--max-turns", type=int, default=DEFAULT_MAX_TURNS, help="Claude Code turn limit")
    parser.add_argument("--evidence", type=Path, default=None, help="where the agent's evidence is kept")
    parser.add_argument("--ledger", type=Path, default=HERE / "ledger.jsonl")
    parser.add_argument("--work", type=Path, default=None, help="parent of the scratch directory")
    args = parser.parse_args(argv)
    if args.operator != "scripted":
        if hosts.parse_agent(args.operator) is None:
            parser.error("--operator is scripted, pi:<provider/model> or claude-code:<model>")
        if args.package is None:
            parser.error("an agent operator needs --package")
    for key in ("scourge", "teapot", "investigation", "hallpass", "package", "registry", "agent_binary"):
        if getattr(args, key) is not None:
            setattr(args, key, getattr(args, key).resolve(strict=True))
    record = run_package(args) if args.package else run(args)
    problems = validate(record)
    if problems:
        print(json.dumps(record, indent=1), file=sys.stderr)
        raise SystemExit(f"invalid record: {problems}")
    with args.ledger.open("a") as ledger:
        ledger.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    shown = {"fixture": record["fixture"], "operator": args.operator, "outcome": record["outcome"],
             **record["summary"], "check": record["check"]}
    if "error" in record:
        shown["error"] = record["error"]
    if record["operator"]["kind"] == "agent":
        shown |= {k: record["operator"][k] for k in ("invalid", "token_audit")}
        shown["usage"] = record["operator"]["session"]["usage"]
    print(json.dumps(shown))
    return 0 if record["outcome"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
