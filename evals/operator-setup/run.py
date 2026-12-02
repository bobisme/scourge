#!/usr/bin/env python3
"""Scripted operator setup (evaluation §7 "Operator setup", M1.11.3).

From the instrument's capture of a fixture to an engagement that passes
`scourge engagement check`, through the public CLI only. Appends one
`scourge.operator-setup.v1` record to a JSONL ledger. See README.md.

The scripted operator's policy knowledge is the fixture's reference
engagement: it supplies the rules (readers, writers) and, when check names a
stanza, the stanza's registered fields. Everything else comes from the draft.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCHEMA = "scourge.operator-setup.v1"
FIXTURES = {
    "development": REPO / "fixtures" / "target" / "schema-examples" / "engagement.toml",
}
TARGET_VERSION = "version.fixture.v1"
DRAFT_RETRIES = 30
PHASES = ("prepare", "setup", "teardown")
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


class Operator:
    def __init__(self, scourge: Path, teapot: Path, investigation: Path, root: Path):
        self.scourge, self.teapot, self.investigation, self.root = scourge, teapot, investigation, root
        self.state = root / "state"
        self.state.mkdir()
        self.workspace = root / "workspace"
        self.calls: list[dict] = []
        self.errors: list[dict] = []
        self.edits: list[dict] = []
        self.capture = {"calls": 0, "failures": 0, "ms": 0}

    def scrub(self, word: str) -> str:
        for path, name in ((self.scourge, "$SCOURGE"), (self.teapot, "$TEAPOT"),
                           (self.investigation, "$INVESTIGATION"), (self.root, "$ROOT")):
            word = word.replace(str(path), name)
        return word

    def scourge_call(self, phase: str, step: str, args: list[str]) -> dict:
        argv = [str(self.scourge), *args]
        began = time.monotonic()
        done = subprocess.run(argv, capture_output=True, cwd=self.root, timeout=600,
                              env={"XDG_STATE_HOME": str(self.state), "PATH": "/usr/bin:/bin"})
        ms = round((time.monotonic() - began) * 1000)
        try:
            reply = json.loads(done.stdout)
        except json.JSONDecodeError:
            reply = {}
        code = (reply.get("error") or {}).get("code")
        call = {"phase": phase, "step": step, "argv": [self.scrub(w) for w in argv],
                "exit": done.returncode, "ms": ms, "result": reply.get("result"), "error": code}
        self.calls.append(call)
        if done.returncode != 0 or code:
            self.errors.append({"call": len(self.calls) - 1, "kind": "exit", "code": code or "NO_REPLY",
                                "detail": (reply.get("error") or {}).get("message", "")})
        return reply

    def explore(self, argv: list[str], args: list[str]) -> dict:
        began = time.monotonic()
        done = subprocess.run([*argv, "--json", *args], capture_output=True, timeout=300)
        self.capture["ms"] += round((time.monotonic() - began) * 1000)
        self.capture["calls"] += 1
        if done.returncode != 0:
            self.capture["failures"] += 1
            raise SystemExit(f"capture call failed: {args[:3]} {done.stderr[-400:]!r}")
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
    try:
        setup = op.scourge_call("prepare", "explore-setup", ["--json", *ws, "status", "--details", "setup"])
        capture(op, setup["explore"]["argv"], setup["explore"]["target"])
        setup_began = time.monotonic()

        draft = {}
        for _ in range(DRAFT_RETRIES):
            draft = op.scourge_call("setup", "draft", ["--format", "json", *ws, "engagement", "draft",
                                                       "--from-teapot"])
            if (draft.get("error") or {}).get("code") != "DEPENDENCY_UNAVAILABLE":
                break
            time.sleep(0.5)
        if draft.get("result") != "engagement-drafted":
            raise SystemExit(f"draft failed: {draft.get('error')}")
        toml = draft["draft"]["toml"]
        for missing in draft["draft"]["missing"]:
            if missing != "engagement.target_version":
                raise SystemExit(f"the scripted operator cannot fill {missing}")
            toml = set_line(toml, "engagement", f'target_version = "{TARGET_VERSION}"')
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
            added = op.scourge_call("setup", "add", ["--json", *ws, "engagement", "add", str(path),
                                                     "--name", name])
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
            for finding in unusable:
                op.errors.append({"call": len(op.calls) - 1, "kind": "unusable", "code": finding["code"],
                                  "detail": f"{finding['stanza']}: {finding['reason']}"})
                kind, label = finding["stanza"].split(".", 1)
                if kind != "property" or finding["reason"] != "unregistered-field":
                    raise SystemExit(f"the scripted operator cannot repair {finding}")
                stanza = reference["property"][label]
                toml = replace_fields(toml, finding["stanza"], "plant", stanza["plant"]["fields"])
                op.edits.append({"stanza": finding["stanza"], "field": "plant.fields",
                                 "reason": "unregistered-field"})
                if "write" in stanza:
                    toml = replace_fields(toml, finding["stanza"], "write", stanza["write"]["fields"])
                    op.edits.append({"stanza": finding["stanza"], "field": "write.fields",
                                     "reason": "unregistered-field"})
        checked = op.scourge_call("setup", "check", ["--json", *ws, "--engagement", name,
                                                     "engagement", "check"])
        report = checked.get("check", {})
        check = {"engagement": name, "result": checked.get("result"),
                 "error": (checked.get("error") or {}).get("code"),
                 "unusable": report.get("unusable"), "cleanup": report.get("cleanup")}
        setup_ms = round((time.monotonic() - setup_began) * 1000)
    finally:
        op.scourge_call("teardown", "demo-stop", ["--format", "json", "demo", "--stop", "--",
                                                  str(op.workspace)])
    setup_calls = [c for c in op.calls if c["phase"] == "setup"]
    passed = check["result"] == "passed" and check["unusable"] == [] and bound == "bound"
    return {
        "schema": SCHEMA,
        "fixture": args.fixture,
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
        "operator": {"kind": "scripted", "script": str(Path(__file__).relative_to(REPO)),
                     "script_sha256": sha256(Path(__file__)), "model": None},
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


def validate(record: dict) -> list[str]:
    """The checks bn-1xa8 (M2.10.6b) relies on when it appends and reads."""
    problems = [f"{key}: missing or not {kind}" for key, kind in REQUIRED.items()
                if not isinstance(record.get(key), kind)]
    if problems:
        return problems
    if set(record) != set(REQUIRED):
        problems.append(f"unknown fields {sorted(set(record) - set(REQUIRED))}")
    if record["schema"] != SCHEMA:
        problems.append("wrong schema")
    if record["operator"].get("kind") not in ("scripted", "agent", "human"):
        problems.append("operator.kind")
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--fixture", choices=sorted(FIXTURES), default="development")
    parser.add_argument("--ledger", type=Path, default=HERE / "ledger.jsonl")
    parser.add_argument("--work", type=Path, default=None, help="parent of the scratch directory")
    args = parser.parse_args()
    for key in ("scourge", "teapot", "investigation"):
        setattr(args, key, getattr(args, key).resolve(strict=True))
    record = run(args)
    problems = validate(record)
    if problems:
        print(json.dumps(record, indent=1), file=sys.stderr)
        raise SystemExit(f"invalid record: {problems}")
    with args.ledger.open("a") as ledger:
        ledger.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    print(json.dumps({"outcome": record["outcome"], **record["summary"], "check": record["check"]}))
    return 0 if record["outcome"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
