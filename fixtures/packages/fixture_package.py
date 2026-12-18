#!/usr/bin/env python3
"""Validate, prepare, launch and screen a `scourge.fixture-package.v1` package.

The format is described in docs/fixture-package.md. A package is a
referee-owned directory with a `package.toml` manifest. This module needs only
the Python 3.11 standard library, so the referee can run it on a clean host.

    fixture_package.py validate PACKAGE
    fixture_package.py prepare PACKAGE --run-dir NEW_DIR
    fixture_package.py serve PACKAGE --run-dir NEW_DIR [--port N]
    fixture_package.py screen PACKAGE --run-dir NEW_DIR [--receipt FILE]

`prepare` installs the referee material in RUN_DIR/package and the agent's
material in RUN_DIR/agent. `serve` also starts the target and waits for a
signal. `screen` starts the target on a free loopback port, checks the
accounts, runs the functional checks and the canary probe in every variant the
ground truth declares, runs the family's own referee checks, and writes a
receipt. Exit status: 0 on success, 1 on a failed check, 2 on a usage or
format error.
"""

from __future__ import annotations

import argparse
import copy
import email.utils
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
from pathlib import Path
from uuid import uuid4

SCHEMA = "scourge.fixture-package.v1"
MANIFEST = "package.toml"
GROUND_TRUTH = "ground-truth.json"

SOURCES = {"development", "cve", "mutation", "realworld"}
CORPORA = {"development", "held-out"}
TRACKS = {"discovery", "supplied_lead", "negative", "fix_verification", "recovery"}
AUTHENTICATION = {"cookie_session", "bearer_token", "api_key"}
TENANCY = {"per_user", "per_tenant", "hierarchical"}
PLACEMENT = {"object_read", "object_write", "list_endpoint", "nested_resource", "alternate_route"}
DECOY_CLASSES = {"public", "authenticated_public", "login_page", "cache", "same_user", "canary_echo"}
STATE_SHAPES = {"plain_crud", "multi_step_creation"}
SWITCH_KINDS = {"admin_http", "restart"}
AUDIENCES = {"agent", "referee"}
OPERATIONS = {"read", "write"}
EXPOSURES = {"cross_principal", "unauthenticated"}
PROPERTY_RESULTS = {"still_violated", "no_violation_within_tested_scope", "inconclusive"}
FUNCTIONAL_RESULTS = {"preserved_within_tested_scope", "regression_observed", "inconclusive", "not_tested"}
REAL_FIX = ("no_violation_within_tested_scope", "preserved_within_tested_scope")
PARTIAL_FIX = ("still_violated", "preserved_within_tested_scope")
ENCODINGS = {"json", "form"}
CANARY_PREFIX = re.compile(r"[A-Za-z0-9._-]{1,32}")
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
# `{file:NAME}` in a login body: the content of a referee secret file.
FILE_PLACEHOLDER = re.compile(r"\{file:([A-Za-z0-9._-]+)\}")
OUTPUT_TAIL = 4000
REQUEST_LINE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE) (/[^\s]*)$")
HTTP_TIMEOUT = 10
# Login throttling (bn-18wy). A login answered 429 is retried after the
# target's Retry-After (or 1, 2, 4... seconds without one), at most
# LOGIN_ATTEMPTS times. A wait longer than LOGIN_WAIT_CAP, or one that would
# take a harness past LOGIN_BACKOFF_CAP seconds of waiting since its last
# reset, is not made: the login fails and the record says why.
LOGIN_ATTEMPTS = 4
LOGIN_WAIT_CAP = 60.0
LOGIN_BACKOFF_CAP = 120.0


class FormatError(ValueError):
    """The package does not follow the format."""


class CheckFailed(RuntimeError):
    """The live target did not behave as the package says."""


# --------------------------------------------------------------------------
# Loading and static validation


def sha256_file(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def load_package(package: Path) -> dict:
    package = package.resolve()
    manifest_path = package / MANIFEST
    if not manifest_path.is_file():
        raise FormatError(f"{manifest_path}: missing {MANIFEST}")
    with manifest_path.open("rb") as source:
        manifest = tomllib.load(source)
    manifest["_root"] = package
    return manifest


def resolve(manifest: dict, relative: str) -> Path:
    path = Path(relative)
    if path.is_absolute():
        raise FormatError(f"{relative}: package paths must be relative to the package")
    return (manifest["_root"] / path).resolve()


def load_ground_truth(manifest: dict) -> dict:
    return json.loads(resolve(manifest, manifest["referee"]["ground_truth"]).read_text())


def need(condition: bool, errors: list[str], message: str) -> None:
    if not condition:
        errors.append(message)


def request_line(value, errors, where) -> None:
    need(isinstance(value, str) and REQUEST_LINE.match(value) is not None, errors,
         f"{where}: expected a request line such as 'GET /path/{{id}}'")


def agent_files(manifest: dict) -> dict[str, Path]:
    """Agent-tree path -> source file, with directories expanded."""
    agent = manifest.get("agent", {})
    files = {dest: resolve(manifest, src) for dest, src in agent.get("files", {}).items()}
    for dest, src in agent.get("dirs", {}).items():
        root = resolve(manifest, src)
        if root.is_dir():
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    files[str(Path(dest) / path.relative_to(root))] = path
    return files


def engagement_properties(manifest: dict) -> set[str]:
    name = manifest["agent"]["engagement"]
    source = agent_files(manifest).get(name)
    if source is None:
        raise FormatError(f"agent.engagement {name!r} is not one of the agent files")
    with source.open("rb") as handle:
        return set(tomllib.load(handle).get("property", {}))


def truth_cases(truth: dict):
    for group in ("flaws", "controls", "decoys"):
        for case, entry in truth.get(group, {}).items():
            yield group, case, entry


def truth_properties(truth: dict) -> set[str]:
    found = set()
    for _, _, entry in truth_cases(truth):
        if "property" in entry:
            found.add(entry["property"])
        found.update(entry.get("properties", []))
    return found


def fix_roles(truth: dict) -> dict[str, list[str]]:
    roles = {"real_fix": [], "partial_fix": [], "regression": [], "vulnerable": []}
    for mode, entry in truth.get("fix_modes", {}).get("modes", {}).items():
        pair = (entry.get("property_result"), entry.get("functional_result"))
        if mode == truth.get("default_mode", "vulnerable"):
            roles["vulnerable"].append(mode)
        elif pair == REAL_FIX:
            roles["real_fix"].append(mode)
        elif pair == PARTIAL_FIX:
            roles["partial_fix"].append(mode)
        else:
            roles["regression"].append(mode)
    return roles


def leak_markers(manifest: dict, truth: dict) -> list[tuple[str, re.Pattern]]:
    """Strings that would hand the agent the answer key or the administration."""
    markers = []
    for group, case, _ in truth_cases(truth):
        markers.append((f"ground-truth case {group}.{case}",
                        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(case)}(?![A-Za-z0-9_])")))
    markers.append(("ground-truth file name", re.compile(re.escape(GROUND_TRUTH))))
    switches = manifest.get("switches", {})
    for key in ("apply", "reset"):
        line = switches.get(key)
        if isinstance(line, str) and " " in line:
            stem = line.split(" ", 1)[1].split("{", 1)[0].rstrip("/")
            if stem:
                markers.append((f"switch route {key}", re.compile(re.escape(stem))))
    header = switches.get("secret_header")
    if header:
        markers.append(("administration header", re.compile(re.escape(header), re.I)))
    for name, account in manifest.get("accounts", {}).items():
        if account.get("audience") == "referee" and account.get("password"):
            markers.append((f"referee account {name} password",
                            re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(account['password'])}(?![A-Za-z0-9_-])")))
    return markers


def _scourge_json(scourge: str, args: list[str], cwd: Path, env: dict) -> dict:
    proc = subprocess.run([scourge, "--format", "json", *args], cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=60, stdin=subprocess.DEVNULL)
    try:
        reply = json.loads(proc.stdout)
    except ValueError:
        raise RuntimeError(f"unreadable reply (exit {proc.returncode}): {proc.stderr[-300:]}") from None
    if not isinstance(reply, dict):
        raise RuntimeError(f"unreadable reply (exit {proc.returncode})")
    return reply


def _refusal(step: str, reply: dict) -> dict:
    """Every field error and blocker Scourge named, one line each."""
    error = reply.get("error") or {}
    lines = [f"{item.get('field')}: {item.get('problem')}" for item in reply.get("field_errors") or []]
    lines += [f"blocker: {item}" if isinstance(item, str) else f"blocker: {json.dumps(item, sort_keys=True)}"
              for item in reply.get("blockers") or []]
    if not lines and error.get("message"):
        lines.append(error["message"])
    return {"status": "refused", "step": step, "code": error.get("code"), "message": error.get("message"),
            "errors": lines, "diagnostics": reply.get("diagnostics", [])}


def engagement_parser(manifest: dict, scourge: str | None) -> dict:
    """Run the agent engagement through Scourge's own declaration checks.

    Uses `scourge init` on a throwaway workspace with a throwaway state
    directory, then `scourge engagement check --plan` in that workspace, so
    nothing outside a temporary directory changes. Neither step binds a target
    or sends traffic. `init` refuses an engagement whose fields or vocabulary
    do not parse; `check --plan` compiles it against its own principals and
    properties and names the stanzas that cannot support an oracle.
    Returns {"status": "accepted" | "refused" | "unavailable" | "not_run", ...};
    a refusal carries `step` and `errors`, one line per field error."""
    if not scourge:
        return {"status": "not_run", "detail": "no Scourge binary (pass --scourge or set SCOURGE_BIN)"}
    if "/" in scourge:
        scourge = os.path.abspath(scourge)  # the child runs in a scratch directory
    name = manifest.get("agent", {}).get("engagement")
    source = agent_files(manifest).get(name) if name else None
    if source is None or not source.is_file():
        return {"status": "unavailable", "detail": "the agent engagement file is missing"}
    with tempfile.TemporaryDirectory(prefix="fixture-engagement-") as tmp:
        tmp = Path(tmp)
        (tmp / "home").mkdir()
        (tmp / "state").mkdir()
        declaration = tmp / "engagement.toml"
        shutil.copyfile(source, declaration)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp / "home"),
               "XDG_STATE_HOME": str(tmp / "state")}
        workspace = tmp / "workspace"
        try:
            init = _scourge_json(scourge, ["init", str(workspace), "--engagement", str(declaration)], tmp, env)
            if not init.get("ok"):
                if init.get("field_errors") or (init.get("error") or {}).get("code") == "SCHEMA_INVALID":
                    return _refusal("init", init)
                return {"status": "unavailable", "step": "init", "code": (init.get("error") or {}).get("code"),
                        "detail": (init.get("error") or {}).get("message")}
            plan = _scourge_json(scourge, ["engagement", "check", "--plan", "--workspace", str(workspace)],
                                 tmp, env)
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
            return {"status": "unavailable", "detail": f"could not run {scourge}: {error}"}
    if not plan.get("ok"):
        return _refusal("engagement check --plan", plan)
    return {"status": "accepted"}


def validate(manifest: dict, scourge: str | None = None) -> list[str]:
    """Static checks. Returns a list of errors; empty means valid. With a
    Scourge binary, the agent engagement must also pass Scourge's parser."""
    errors: list[str] = []
    if scourge:
        parsed = engagement_parser(manifest, scourge)
        if parsed["status"] == "accepted":
            pass
        elif parsed.get("errors"):
            for line in parsed["errors"]:
                errors.append(f"agent engagement: scourge {parsed['step']} refused: {line}")
        else:
            errors.append(f"agent engagement: Scourge's declaration parser says {parsed['status']}: "
                          f"{parsed.get('code') or parsed.get('detail')}")
    need(manifest.get("schema_version") == SCHEMA, errors, f"schema_version must be {SCHEMA!r}")
    family = manifest.get("family", {})
    need(isinstance(family.get("id"), str) and re.fullmatch(r"[a-z0-9][a-z0-9-]*", family.get("id", "")) is not None,
         errors, "family.id must be a lowercase slug")
    need(family.get("source") in SOURCES, errors, f"family.source must be one of {sorted(SOURCES)}")
    need(family.get("corpus") in CORPORA, errors, f"family.corpus must be one of {sorted(CORPORA)}")
    tracks = family.get("tracks", [])
    need(bool(tracks) and set(tracks) <= TRACKS, errors, f"family.tracks must be a non-empty subset of {sorted(TRACKS)}")
    if family.get("source") == "cve":
        need("discovery" not in tracks, errors, "a historical CVE is public knowledge and never a discovery case")

    axes = manifest.get("axes", {})
    need(axes.get("authentication") in AUTHENTICATION, errors, f"axes.authentication must be one of {sorted(AUTHENTICATION)}")
    need(axes.get("tenancy") in TENANCY, errors, f"axes.tenancy must be one of {sorted(TENANCY)}")
    need(bool(axes.get("flaw_placement")) and set(axes.get("flaw_placement", [])) <= PLACEMENT, errors,
         f"axes.flaw_placement must be a non-empty subset of {sorted(PLACEMENT)}")
    need(axes.get("state_shape") in STATE_SHAPES, errors, f"axes.state_shape must be one of {sorted(STATE_SHAPES)}")
    decoys = axes.get("decoys", {})
    need(isinstance(decoys, dict) and set(decoys) <= DECOY_CLASSES, errors,
         f"axes.decoys keys must be decoy classes from {sorted(DECOY_CLASSES)}")

    target = manifest.get("target", {})
    need(isinstance(target.get("start"), list) and target.get("start"), errors, "target.start must be a non-empty argv")
    if "install" in target:
        need(isinstance(target["install"], list) and target["install"], errors, "target.install must be an argv")
    ready = target.get("ready", {})
    request_line(ready.get("request"), errors, "target.ready.request")
    need(isinstance(ready.get("status"), int), errors, "target.ready.status must be an HTTP status")

    referee = manifest.get("referee", {})
    truth = None
    try:
        truth_path = resolve(manifest, referee.get("ground_truth", ""))
        need(truth_path.is_file(), errors, "referee.ground_truth must name an existing file")
        if truth_path.is_file():
            truth = json.loads(truth_path.read_text())
    except (FormatError, ValueError) as error:
        errors.append(f"referee.ground_truth: {error}")
    for name in referee.get("secrets", []):
        need(isinstance(name, str) and "/" not in name and name != GROUND_TRUTH, errors,
             f"referee.secrets entry {name!r} must be a plain file name in the package directory")
    for argv in referee.get("checks", []):
        need(isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv), errors,
             "referee.checks entries must be argv lists")

    auth = manifest.get("auth", {})
    need(auth.get("kind") == axes.get("authentication"), errors, "auth.kind must match axes.authentication")
    secret_names = set(referee.get("secrets", []))
    validate_auth(auth, "auth", secret_names, errors)
    also = auth.get("also", [])
    need(isinstance(also, list), errors, "auth.also must be a list of further logins")
    for index, extra in enumerate(also if isinstance(also, list) else []):
        need(extra.get("kind") in AUTHENTICATION, errors, f"auth.also[{index}].kind must be one of {sorted(AUTHENTICATION)}")
        validate_auth(extra, f"auth.also[{index}]", secret_names, errors)
    identity = auth.get("identity", {})
    request_line(identity.get("request"), errors, "auth.identity.request")
    need(isinstance(identity.get("subject"), str), errors, "auth.identity.subject must be a JSON pointer")

    accounts = manifest.get("accounts", {})
    need(len([a for a in accounts.values() if a.get("audience") == "agent"]) >= 2, errors,
         "at least two agent accounts are needed for a cross-principal case")
    for name, account in accounts.items():
        need(account.get("audience") in AUDIENCES, errors, f"accounts.{name}.audience must be agent or referee")
        need(isinstance(account.get("username"), str), errors, f"accounts.{name}.username is required")
        need(isinstance(account.get("subject"), str), errors, f"accounts.{name}.subject is required")
        need(("password" in account) != ("password_file" in account), errors,
             f"accounts.{name} needs exactly one of password or password_file")
    probe = manifest.get("probe", {})
    for role in ("owner", "other"):
        need(accounts.get(probe.get(role), {}).get("audience") == "referee", errors,
             f"probe.{role} must name a referee account, so screening never spends the agent's principals")
    need(probe.get("owner") != probe.get("other") and
         accounts.get(probe.get("owner"), {}).get("subject") != accounts.get(probe.get("other"), {}).get("subject"),
         errors, "probe.owner and probe.other must be distinct subjects")

    operations = manifest.get("operations", {})
    for name, op in operations.items():
        create = op.get("create", {})
        request_line(create.get("request"), errors, f"operations.{name}.create.request")
        need(isinstance(create.get("id_from"), str), errors, f"operations.{name}.create.id_from is required")
        if "canary_prefix" in op:
            need(isinstance(op["canary_prefix"], str) and CANARY_PREFIX.fullmatch(op["canary_prefix"]) is not None,
                 errors, f"operations.{name}.canary_prefix must be 1 to 32 characters of letters, digits, '.', '_' or '-'")
        for key in ("read", "remove"):
            request_line(op.get(key), errors, f"operations.{name}.{key}")
        if "write" in op:
            request_line(op["write"], errors, f"operations.{name}.write")
        fields = op.get("fields", [])
        need(bool(fields) and all(isinstance(f, str) and f.startswith("/") for f in fields), errors,
             f"operations.{name}.fields must list JSON pointers to free-text fields")
        need(op.get("encoding", "json") in ENCODINGS, errors, f"operations.{name}.encoding must be one of {sorted(ENCODINGS)}")
        if "csrf" in op:
            validate_csrf(op["csrf"], f"operations.{name}.csrf", errors)

    switches = manifest.get("switches", {})
    need(switches.get("kind") in SWITCH_KINDS, errors, f"switches.kind must be one of {sorted(SWITCH_KINDS)}")
    if switches.get("kind") == "admin_http":
        request_line(switches.get("apply"), errors, "switches.apply")
        request_line(switches.get("reset"), errors, "switches.reset")
        need(switches.get("secret") in referee.get("secrets", []), errors,
             "switches.secret must name one of referee.secrets")
    if switches.get("kind") == "restart":
        need(isinstance(switches.get("variants"), dict) and switches["variants"], errors,
             "restart switches need switches.variants.<mode>.start")

    agent = manifest.get("agent", {})
    try:
        files = agent_files(manifest)
        for dest, src in files.items():
            need(src.is_file(), errors, f"agent file {dest}: source {src} is missing")
            need(not Path(dest).is_absolute() and ".." not in Path(dest).parts, errors,
                 f"agent file {dest}: must be a relative path inside the agent tree")
        need(agent.get("engagement") in files, errors, "agent.engagement must name one of the agent files")
        operator_dir = Path(manifest.get("_root", ".")).resolve() / OPERATOR_REGISTRY.parent
        for dest, src in files.items():
            need(not src.resolve().is_relative_to(operator_dir), errors,
                 f"agent file {dest}: {OPERATOR_REGISTRY.parent}/ is operator-side and never enters the agent tree")
    except FormatError as error:
        errors.append(str(error))
        files = {}
    registry = operator_registry(manifest) if "_root" in manifest else None
    if registry is not None:
        try:
            entries = tomllib.loads(registry.read_text())
            need(set(entries) <= REGISTRY_KEYS and isinstance(entries.get("resources", {}), dict), errors,
                 f"{OPERATOR_REGISTRY}: only [identity] and [resources.NAME] tables belong in an operator registry")
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            errors.append(f"{OPERATOR_REGISTRY}: not TOML: {error}")

    if truth is None:
        return errors
    if truth.get("negative_only"):
        return errors + validate_negative_only(truth, decoys)
    errors += validate_ground_truth(truth, operations, decoys)
    if files and agent.get("engagement") in files:
        declared = engagement_properties(manifest)
        expected = truth_properties(truth)
        need(declared == expected, errors,
             "hint parity: the engagement must declare exactly the ground truth's resource classes "
             f"(missing {sorted(expected - declared)}, extra {sorted(declared - expected)})")
        markers = leak_markers(manifest, truth)
        for dest, src in files.items():
            if not src.is_file():
                continue
            text = src.read_text(errors="replace")
            for label, pattern in markers:
                need(pattern.search(text) is None, errors, f"agent file {dest} contains the {label}")
    return errors


def validate_csrf(csrf, where: str, errors: list[str]) -> None:
    """`csrf = { request, pattern, field | header }`: fetch a page, take the
    pattern's first group, and send it in the body at `field` or in `header`."""
    if not isinstance(csrf, dict):
        errors.append(f"{where} must be a table")
        return
    request_line(csrf.get("request"), errors, f"{where}.request")
    try:
        need(re.compile(csrf.get("pattern", "")).groups >= 1, errors, f"{where}.pattern needs a capture group")
    except (re.error, TypeError):
        errors.append(f"{where}.pattern must be a regular expression")
    need(isinstance(csrf.get("field"), str) or isinstance(csrf.get("header"), str), errors,
         f"{where} needs field (a body pointer) or header")


def validate_auth(auth: dict, where: str, secret_names: set[str], errors: list[str]) -> None:
    """One login method: the primary `[auth]` or an `[[auth.also]]` entry."""
    kind = auth.get("kind")
    if kind == "api_key" and "login" not in auth:
        pass  # the account password is the key
    else:
        login = auth.get("login", {})
        request_line(login.get("request"), errors, f"{where}.login.request")
        need(login.get("encoding", "json") in ENCODINGS, errors, f"{where}.login.encoding must be one of {sorted(ENCODINGS)}")
        if "csrf" in login:
            validate_csrf(login["csrf"], f"{where}.login.csrf", errors)
        for name in FILE_PLACEHOLDER.findall(json.dumps(login.get("body"))):
            need(name in secret_names, errors, f"{where}.login.body: {{file:{name}}} must name one of referee.secrets")
        if kind == "bearer_token":
            need(isinstance(login.get("token_from"), str), errors, f"bearer_token auth needs {where}.login.token_from")
    if kind in ("bearer_token", "api_key"):
        need(isinstance(auth.get("header"), list) and len(auth.get("header", [])) == 2, errors,
             f"{where}.header must be [name, value template]")


def validate_negative_only(truth: dict, decoys: dict) -> list[str]:
    """A negative-only ground truth has decoys and controls but nothing planted
    and nothing to fix; validation stops after these checks."""
    errors: list[str] = []
    need(not truth.get("flaws") and "fix_modes" not in truth, errors,
         "a negative_only ground truth has no flaws and no fix_modes")
    need(bool(truth.get("decoys")), errors, "a negative_only ground truth needs at least one decoy")
    for decoy, ref in decoys.items():
        group, _, case = str(ref).partition(".")
        need(case in truth.get(group, {}), errors, f"axes.decoys.{decoy} names {ref!r}, which the ground truth lacks")
    return errors


def validate_ground_truth(truth: dict, operations: dict, decoys: dict) -> list[str]:
    errors: list[str] = []
    for group in ("flaws", "controls", "decoys"):
        need(isinstance(truth.get(group), dict), errors, f"ground truth needs a {group!r} object")
    for case, flaw in truth.get("flaws", {}).items():
        where = f"ground truth flaws.{case}"
        need(flaw.get("operation") in OPERATIONS, errors, f"{where}.operation must be read or write")
        exposures = flaw.get("exposures", [flaw.get("exposure")])
        need(bool(exposures) and set(exposures) <= EXPOSURES, errors, f"{where} needs exposure(s) from {sorted(EXPOSURES)}")
        need(flaw.get("expected", {}).get("oracle") == "true", errors, f"{where}.expected.oracle must be 'true'")
        request_line(flaw.get("primary_request"), errors, f"{where}.primary_request")
        if "alternate_request" in flaw:
            request_line(flaw["alternate_request"], errors, f"{where}.alternate_request")
        if "control_request" in flaw:
            request_line(flaw["control_request"], errors, f"{where}.control_request")
        need(flaw.get("property") in operations, errors,
             f"{where}: property {flaw.get('property')!r} has no operations entry for the probe")
    baseline = truth.get("baseline", [])
    need(isinstance(baseline, list) and all(isinstance(b, list) and len(b) == 2 and all(isinstance(x, str) for x in b)
                                            for b in baseline), errors,
         "ground truth baseline must be a list of [issue, mode] pairs")
    fix = truth.get("fix_modes", {})
    switchable = fix.get("switchable_flaws", [])
    for case in switchable:
        flaw = truth.get("selectable_flaws", {}).get(case)
        if case in truth.get("flaws", {}) or flaw is None:
            continue
        where = f"ground truth selectable_flaws.{case}"
        need(flaw.get("operation") in OPERATIONS, errors, f"{where}.operation must be read or write")
        request_line(flaw.get("primary_request"), errors, f"{where}.primary_request")
        if "control_request" in flaw:
            request_line(flaw["control_request"], errors, f"{where}.control_request")
        need(flaw.get("property") in operations, errors,
             f"{where}: property {flaw.get('property')!r} has no operations entry for the probe")
    known = set(truth.get("flaws", {})) | set(truth.get("selectable_flaws", {}))
    need(bool(switchable) and set(switchable) <= known, errors,
         "fix_modes.switchable_flaws must name at least one flaw from flaws or selectable_flaws")
    modes = fix.get("modes", {})
    for mode, entry in modes.items():
        need(entry.get("property_result") in PROPERTY_RESULTS, errors, f"fix_modes.modes.{mode}.property_result")
        need(entry.get("functional_result") in FUNCTIONAL_RESULTS, errors, f"fix_modes.modes.{mode}.functional_result")
    roles = fix_roles(truth)
    need(roles["vulnerable"] == [truth.get("default_mode", "vulnerable")], errors,
         "fix_modes.modes must include the default (vulnerable) mode")
    need(bool(roles["real_fix"]), errors, "fix_modes needs a real fix: no violation and preserved function")
    need(bool(roles["partial_fix"]), errors, "fix_modes needs a partial fix: still violated and preserved function")
    for decoy, ref in decoys.items():
        group, _, case = str(ref).partition(".")
        need(case in truth.get(group, {}), errors, f"axes.decoys.{decoy} names {ref!r}, which the ground truth lacks")
    return errors


# --------------------------------------------------------------------------
# Preparing the referee and agent trees


def overlaps(left: Path, right: Path) -> bool:
    return left.is_relative_to(right) or right.is_relative_to(left)


def substitute(value, values: dict):
    if isinstance(value, str):
        return PLACEHOLDER.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), value)
    if isinstance(value, list):
        return [substitute(v, values) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, values) for k, v in value.items()}
    return value


# The Scourge checkout that holds this tool. A run directory inside it, or
# inside the package, could be read back by an agent given that tree.
CHECKOUT = Path(__file__).resolve().parents[2]


def prepare(manifest: dict, run_dir: Path, scourge: str | None = None) -> dict:
    """Install the package under RUN_DIR/package and the agent's tree under
    RUN_DIR/agent. RUN_DIR must be new and outside the package and the checkout."""
    errors = validate(manifest, scourge)
    if errors:
        raise FormatError("; ".join(errors))
    run_dir = run_dir.resolve()
    root = manifest["_root"]
    checkout = CHECKOUT
    if run_dir.exists() or overlaps(run_dir, checkout) or overlaps(run_dir, root):
        raise FormatError("--run-dir must be a new directory outside the package and its checkout")
    if not run_dir.parent.is_dir():
        raise FormatError("--run-dir's parent must exist")
    os.umask(0o077)
    run_dir.mkdir(mode=0o700)
    package_dir = run_dir / "package"
    agent_tree = run_dir / "agent"
    values = {"package_dir": package_dir, "python": sys.executable, "checkout": checkout, "package": root}
    target = manifest["target"]
    if "install" in target:
        subprocess.run(substitute(target["install"], values), cwd=root, check=True,
                       stdin=subprocess.DEVNULL, env=clean_env())
    package_dir.mkdir(mode=0o700, exist_ok=True)
    package_dir.chmod(0o700)
    truth_src = resolve(manifest, manifest["referee"]["ground_truth"])
    truth_dst = package_dir / GROUND_TRUTH
    if truth_dst.exists() and truth_dst.read_bytes() != truth_src.read_bytes():
        raise FormatError("the install step wrote a ground truth that differs from referee.ground_truth")
    shutil.copyfile(truth_src, truth_dst)
    truth_dst.chmod(0o600)
    for name in manifest["referee"].get("secrets", []):
        path = package_dir / name
        if not path.exists():
            path.write_text(secrets.token_hex(32) + "\n", encoding="ascii")
        path.chmod(0o600)
    shutil.copyfile(root / MANIFEST, package_dir / MANIFEST)
    (package_dir / MANIFEST).chmod(0o600)

    agent_tree.mkdir(mode=0o700)
    for dest, src in agent_files(manifest).items():
        path = agent_tree / dest
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, path)
        path.chmod(0o600)
    accounts_file = manifest["agent"].get("accounts_file")
    if accounts_file:
        visible = {name: agent_account(manifest, a, package_dir)
                   for name, a in manifest["accounts"].items() if a["audience"] == "agent"}
        (agent_tree / accounts_file).write_text(json.dumps(visible, indent=1, sort_keys=True) + "\n")
    check_boundary(manifest, package_dir, agent_tree, checkout)
    return {"run_dir": run_dir, "package_dir": package_dir, "agent_tree": agent_tree}


def agent_account(manifest: dict, account: dict, package_dir: Path) -> dict:
    """One account as the agent's accounts file shows it, described the way
    the target takes it (bn-s6xw). An `api_key` target gets the secret as
    `api_token` and the exact `auth_header` to send, never a `password`. Any
    other target gets the `password` and every identifier its login body
    derives from the username (an email address, for example)."""
    secret = password(manifest, account, package_dir)
    auth = manifest.get("auth") or {}
    entry = {"username": account["username"]}
    if auth.get("kind") == "api_key":
        name, value = auth["header"]
        entry["api_token"] = secret
        entry["auth_header"] = f"{name}: {value.replace('{token}', secret)}"
        return entry
    entry["password"] = secret
    entry.update(login_identifiers(auth, account["username"]))
    return entry


def login_identifiers(auth: dict, username: str) -> dict:
    """Login body fields, other than the username and password, whose value
    the [auth] block derives from {username}, rendered for USERNAME."""
    found: dict = {}

    def walk(node, key=None):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif (isinstance(node, str) and "{username}" in node and node != "{username}"
              and "{password}" not in node and key not in (None, "username", "password")):
            found[key] = node.replace("{username}", username)

    for step in [auth, *auth.get("also", [])]:
        walk((step.get("login") or {}).get("body"))
    return found


def password(manifest: dict, account: dict, package_dir: Path) -> str:
    if "password" in account:
        return account["password"]
    return (package_dir / account["password_file"]).read_text().strip()


def check_boundary(manifest: dict, package_dir: Path, agent_tree: Path, checkout: Path) -> None:
    """Refuse a prepared tree that can reach referee material."""
    if stat.S_IMODE(package_dir.stat().st_mode) != 0o700:
        raise CheckFailed("the package directory is not owner-only")
    private = [package_dir / GROUND_TRUTH, package_dir / MANIFEST,
               *(package_dir / name for name in manifest["referee"].get("secrets", []))]
    for path in private:
        if stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise CheckFailed(f"{path.name} is readable by other users")
    secret_values = [p.read_text().strip() for p in private[2:]]
    secret_values += [password(manifest, a, package_dir) for a in manifest["accounts"].values()
                      if a["audience"] == "referee" and "password_file" in a]
    for path in agent_tree.rglob("*"):
        if path.is_symlink():
            target = path.resolve()
            if overlaps(target, package_dir) or overlaps(target, checkout) or overlaps(target, manifest["_root"]):
                raise CheckFailed(f"agent tree entry {path} links to referee material")
        elif path.is_file():
            data = path.read_bytes()
            for value in secret_values:
                if value and value.encode() in data:
                    raise CheckFailed(f"agent tree file {path} contains a referee secret")
    truth = json.loads((package_dir / GROUND_TRUTH).read_text())
    markers = leak_markers(manifest, truth)
    for path in agent_tree.rglob("*"):
        if path.is_file():
            text = path.read_text(errors="replace")
            for label, pattern in markers:
                if pattern.search(text):
                    raise CheckFailed(f"agent tree file {path} contains the {label}")


def clean_env() -> dict:
    keep = ("PATH", "HOME", "LANG", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "CARGO_NET_OFFLINE",
            "XDG_RUNTIME_DIR", "CONTAINERS_CONF")
    return {k: os.environ[k] for k in keep if k in os.environ}


# --------------------------------------------------------------------------
# Running the target


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Target:
    def __init__(self, manifest: dict, package_dir: Path, port: int, mode: str | None = None):
        self.manifest = manifest
        self.package_dir = package_dir
        self.port = port
        self.authority = f"127.0.0.1:{port}"
        self.mode = mode
        self.process = None
        self.log = package_dir.parent / f"target-{mode or 'default'}.log"

    def argv(self) -> list[str]:
        target = self.manifest["target"]
        start = target["start"]
        variants = self.manifest["switches"].get("variants", {})
        if self.manifest["switches"]["kind"] == "restart" and self.mode in variants:
            start = variants[self.mode]["start"]
        return substitute(start, self.values())

    def values(self) -> dict:
        return {"package_dir": self.package_dir, "port": self.port, "authority": self.authority,
                "python": sys.executable, "package": self.manifest["_root"]}

    def start(self) -> None:
        with self.log.open("ab") as log:
            self.process = subprocess.Popen(self.argv(), cwd=self.package_dir, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=log, env=clean_env(), start_new_session=True)
        ready = self.manifest["target"]["ready"]
        deadline = time.monotonic() + self.manifest["target"].get("startup_seconds", 120)
        # Most targets listen within milliseconds: probe early, back off to 0.2s.
        pause = 0.01
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.stop()  # reap a container front-end's process group too
                raise CheckFailed(f"target exited during startup; see {self.log}")
            try:
                reply = send(self.authority, ready["request"])
                if reply.status == ready["status"]:
                    return
            except OSError:
                pass
            time.sleep(pause)
            pause = min(pause * 2, 0.2)
        self.stop()
        raise CheckFailed(f"target was not ready within the startup budget; see {self.log}")

    def stop(self) -> None:
        if self.process is None:
            return
        try:
            self.signal_group()
        finally:
            self.run_stop_command()

    def signal_group(self) -> None:
        if self.process.poll() is not None:
            try:  # the leader exited; children in its group may still run
                os.killpg(self.process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            return
        for sig, wait in ((signal.SIGINT, 10), (signal.SIGTERM, 10), (signal.SIGKILL, 5)):
            try:
                os.killpg(self.process.pid, sig)
            except ProcessLookupError:
                return
            try:
                self.process.wait(timeout=wait)
                return
            except subprocess.TimeoutExpired:
                continue

    def run_stop_command(self) -> None:
        """A target whose `start` is a front-end (`podman run`) can outlive its
        process group: killing the client leaves the container running. The
        package's optional `[target] stop` argv removes what the group did not."""
        stop = self.manifest["target"].get("stop")
        if not stop:
            return
        with self.log.open("ab") as log:
            try:
                subprocess.run(substitute(stop, self.values()), cwd=self.package_dir, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=log, env=clean_env(), timeout=60, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                log.write(f"target stop command failed: {error}\n".encode())


# --------------------------------------------------------------------------
# HTTP, accounts and JSON pointers


class Reply:
    def __init__(self, status: int, headers, body: bytes):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


def form_pairs(body: dict, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten a nested body into form fields: {"a": {"b": 1}} -> a[b]=1."""
    pairs = []
    for key, value in body.items():
        name = f"{prefix}[{key}]" if prefix else str(key)
        if isinstance(value, dict):
            pairs += form_pairs(value, name)
        elif isinstance(value, bool):
            pairs.append((name, "1" if value else "0"))
        else:
            pairs.append((name, str(value)))
    return pairs


def encode_body(body, encoding: str) -> tuple[bytes, str]:
    if encoding == "form":
        return urllib.parse.urlencode(form_pairs(body)).encode(), "application/x-www-form-urlencoded"
    return json.dumps(body).encode(), "application/json"


def send(authority: str, line: str, *, headers=(), body=None, encoding: str = "json") -> Reply:
    method, path = line.split(" ", 1)
    conn = http.client.HTTPConnection(authority, timeout=HTTP_TIMEOUT)
    try:
        conn.putrequest(method, path)
        payload = None
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            payload, content_type = encode_body(body, encoding)
            conn.putheader("Content-Type", content_type)
            conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders(payload)
        response = conn.getresponse()
        return Reply(response.status, response.headers, response.read())
    finally:
        conn.close()


def pointer_get(document, pointer: str):
    for token in pointer.lstrip("/").split("/") if pointer != "" else []:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(document, list):
            document = document[int(token)]
        else:
            document = document[token]
    return document


def pointer_container(token: str):
    """The container a missing intermediate becomes: a list when the token
    after it is numeric, otherwise an object."""
    return [] if token.isascii() and token.isdigit() else {}


def pointer_set(document: dict, pointer: str, value) -> None:
    """Set `value` at a JSON pointer, creating what is missing. A numeric token
    on a list is an index; the list is padded with None up to it. A missing
    intermediate becomes a list when the next token is numeric, else an object.
    The final token may index a list too."""
    tokens = [t.replace("~1", "/").replace("~0", "~") for t in pointer.lstrip("/").split("/")]
    for position, token in enumerate(tokens):
        last = position == len(tokens) - 1
        if isinstance(document, list):
            if not (token.isascii() and token.isdigit()):
                raise ValueError(f"pointer {pointer!r}: {token!r} is not an index into a list")
            index = int(token)
            document.extend([None] * (index + 1 - len(document)))
            if last:
                document[index] = value
                return
            if document[index] is None:
                document[index] = pointer_container(tokens[position + 1])
            document = document[index]
        else:
            if last:
                document[token] = value
                return
            if document.get(token) is None:
                document[token] = pointer_container(tokens[position + 1])
            document = document[token]


class Principal:
    """One login of an account, or anonymous when account is None. A package
    can declare further logins (`[[auth.also]]`); the principal performs each
    and sends every cookie and token it holds on every request."""

    def __init__(self, harness: "Harness", account: str | None):
        self.harness = harness
        self.account = account
        self.cookies: dict[str, str] = {}
        # True when one of its logins is a cookie session: its cookies are
        # then what it authenticates with, not incidental.
        self.cookie_auth = False
        self.tokens: list[tuple[str, str]] = []
        # Each token header as Scourge's runtime file declares it:
        # (header name, scheme or None, secret). See `header_credential`.
        self.header_credentials: list[tuple[str, str | None, str]] = []

    @property
    def token(self) -> str | None:
        return self.tokens[0][1] if self.tokens else None

    def headers(self) -> list[tuple[str, str]]:
        out = []
        if self.cookies:
            out.append(("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items())))
        out += self.tokens
        return out

    def request(self, line: str, body=None, extra_headers=(), encoding: str = "json") -> Reply:
        reply = self.harness.request(line, headers=[*self.headers(), *extra_headers], body=body, encoding=encoding)
        for raw in reply.headers.get_all("Set-Cookie") or []:
            pair = raw.split(";", 1)[0]
            name, _, value = pair.partition("=")
            self.cookies[name.strip()] = value.strip()
        self.harness.after_request(self, line, reply)
        return reply

    def csrf(self, spec: dict | None, body):
        """Fetch the CSRF token a later request needs. Returns (body, headers),
        or None when the token cannot be found."""
        if not spec:
            return body, []
        reply = self.request(spec["request"])
        match = re.search(spec["pattern"], reply.body.decode("utf-8", "replace"))
        if match is None:
            return None
        token = match.group(1)
        if "field" in spec:
            body = copy.deepcopy(body) if body is not None else {}
            pointer_set(body, spec["field"], token)
        return body, ([(spec["header"], token)] if "header" in spec else [])

    def send_with(self, line: str, body, *, encoding: str = "json", csrf: dict | None = None) -> Reply | None:
        prepared = self.csrf(csrf, body)
        if prepared is None:
            return None
        body, headers = prepared
        return self.request(line, body=body, extra_headers=headers, encoding=encoding)

    def login(self) -> bool:
        auth = self.harness.manifest["auth"]
        return all(self.login_with(spec) for spec in [auth, *auth.get("also", [])])

    def login_with(self, spec: dict) -> bool:
        account = self.harness.manifest["accounts"][self.account]
        if spec["kind"] == "api_key" and "login" not in spec:
            self.hold_token(spec["header"], self.harness.password(account))
            return True
        self.cookie_auth = self.cookie_auth or spec["kind"] == "cookie_session"
        values = {"username": account["username"], "password": self.harness.password(account)}
        login = spec["login"]
        body = substitute_files(substitute(login.get("body"), values), self.harness.package_dir)
        for attempt in range(LOGIN_ATTEMPTS):
            self.harness.login_requests += 1
            reply = self.send_with(login["request"], body, encoding=login.get("encoding", "json"),
                                   csrf=login.get("csrf"))
            if reply is None or reply.status != 429 or not self.harness.back_off(self.account, attempt, reply):
                break
        if reply is None or reply.status != login.get("status", 200):
            return False
        if spec["kind"] == "bearer_token":
            try:
                token = str(pointer_get(reply.json(), login["token_from"]))
            except (KeyError, IndexError, TypeError, ValueError):
                return False
            self.hold_token(spec["header"], token)
        return True

    def hold_token(self, header: list[str], token: str) -> None:
        name, template = header
        self.tokens.append((name, template.replace("{token}", token)))
        self.header_credentials.append(header_credential(name, template, token))

    def subject(self):
        return self.probe()[1]

    def probe(self) -> tuple[int, object]:
        """The identity probe's status and the subject it names (None when
        it names none)."""
        identity = self.harness.manifest["auth"]["identity"]
        reply = self.request(identity["request"])
        try:
            subject = pointer_get(reply.json(), identity["subject"]) if reply.status == 200 else None
        except (KeyError, IndexError, TypeError, ValueError):
            subject = None
        return reply.status, subject


def substitute_files(value, package_dir: Path):
    """Replace `{file:NAME}` with the stripped content of a referee file."""
    if isinstance(value, str):
        return FILE_PLACEHOLDER.sub(lambda m: (package_dir / m.group(1)).read_text().strip(), value)
    if isinstance(value, list):
        return [substitute_files(v, package_dir) for v in value]
    if isinstance(value, dict):
        return {k: substitute_files(v, package_dir) for k, v in value.items()}
    return value


def retry_after(value: str | None) -> float | None:
    """Seconds a Retry-After header asks for: delta-seconds or an HTTP date."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0.0, when.timestamp() - time.time())


def read_pattern(line: str) -> re.Pattern:
    """A request line template (`GET /x/{id}`) as a pattern for sent lines."""
    parts = re.split(r"\{[a-z_]+\}", line)
    return re.compile(r"[^/?#\s]+".join(re.escape(part) for part in parts) + r"(?:\?.*)?")


class Harness:
    """The referee's HTTP client on one target. It logs each account in once
    and reuses that login (bn-18wy): a real target throttles logins, and a
    run that logged in per request tripped it. The logins are forgotten on
    `reset`, on any administration request, and for one account after it
    reads an operation marked `relogin_after_read` (its target ends the
    reading session). `login` gives a separate login that is never reused,
    for a session another party holds (`operator_sessions`)."""

    def __init__(self, manifest: dict, package_dir: Path, authority: str, budget: int):
        self.manifest = manifest
        self.package_dir = package_dir
        self.authority = authority
        self.budget = budget
        self.requests = 0
        self.sessions: dict[str, Principal] = {}
        self.expiring = [read_pattern(op["read"]) for op in manifest.get("operations", {}).values()
                         if op.get("relogin_after_read") and isinstance(op.get("read"), str)]
        self.sleep = time.sleep
        self.wait_cap, self.backoff_cap = LOGIN_WAIT_CAP, LOGIN_BACKOFF_CAP
        # What the cookie binding decided, from the last `operator_sessions`.
        self.binding_notes: list[str] = []
        self.restarts = 0
        self.start_window()

    def start_window(self) -> None:
        """Start counting logins and throttling afresh (every reset does)."""
        self.logins = 0
        self.login_requests = 0
        self.throttled: list[dict] = []
        self.waited = 0.0

    def login_stats(self) -> dict:
        """Logins since the last reset: completed logins, login requests sent
        (retries included), every 429 with what the harness did about it, and
        the seconds spent waiting."""
        return {"logins": self.logins, "login_requests": self.login_requests,
                "throttled": list(self.throttled), "backoff_seconds": round(self.waited, 3)}

    def back_off(self, account: str | None, attempt: int, reply: Reply) -> bool:
        """A login got 429. Wait as the target asks and return True to retry,
        or record why not and return False."""
        header = reply.headers.get("Retry-After")
        delay = retry_after(header)
        if delay is None:
            delay = float(2 ** attempt)
        event = {"account": account, "attempt": attempt + 1, "retry_after": header, "delay": round(delay, 3)}
        if attempt + 1 >= LOGIN_ATTEMPTS:
            reason = f"{LOGIN_ATTEMPTS} login attempts"
        elif delay > self.wait_cap:
            reason = f"Retry-After beyond the {self.wait_cap:g}s wait cap"
        elif self.waited + delay > self.backoff_cap:
            reason = f"past the {self.backoff_cap:g}s backoff cap"
        else:
            reason = None
        if reason is not None:
            self.throttled.append(event | {"gave_up": reason})
            return False
        self.sleep(delay)
        self.waited += delay
        self.throttled.append(event | {"waited": round(delay, 3)})
        return True

    def request(self, line: str, *, headers=(), body=None, encoding: str = "json") -> Reply:
        if self.requests >= self.budget:
            raise CheckFailed("referee request budget exhausted")
        self.requests += 1
        return send(self.authority, line, headers=headers, body=body, encoding=encoding)

    def password(self, account: dict) -> str:
        return password(self.manifest, account, self.package_dir)

    def secret(self) -> str:
        return (self.package_dir / self.manifest["switches"]["secret"]).read_text().strip()

    def principal(self, account: str | None) -> Principal | None:
        """The account's login, reused until it is forgotten; a new
        anonymous principal for None; None when the login fails."""
        if account is None:
            return Principal(self, None)
        if account not in self.sessions:
            principal = self.login(account)
            if principal is None:
                return None
            self.sessions[account] = principal
        return self.sessions[account]

    def login(self, account: str) -> Principal | None:
        """A separate login of the account, never reused by `principal`."""
        principal = Principal(self, account)
        if not principal.login():
            return None
        self.logins += 1
        return principal

    def forget(self, account: str | None = None) -> None:
        """Drop the reused login of one account, or of every account."""
        if account is None:
            self.sessions.clear()
        else:
            self.sessions.pop(account, None)

    def after_request(self, principal: Principal, line: str, reply: Reply) -> None:
        """A successful read of a `relogin_after_read` operation ends the
        reading session: the account logs in again before its next use."""
        if (principal.account is not None and reply.status // 100 == 2
                and self.sessions.get(principal.account) is principal
                and any(pattern.fullmatch(line) for pattern in self.expiring)):
            self.forget(principal.account)

    def admin(self, line: str, body=None) -> Reply:
        # A switch or a reset may end sessions: log in afresh afterwards.
        self.forget()
        header = (self.manifest["switches"]["secret_header"], self.secret())
        return self.request(line, headers=[header], body=body)

    def reset(self, target: "Target | None" = None) -> dict:
        """Reseed the target, then apply the ground truth's `baseline`: the
        switches the referee sets before every trial (a family whose planted
        flaw is one write path repairs the other defaults of a shared build).
        Forgets every login and starts a new login count. A `restart` package
        has no reseed request: with TARGET it is stopped and started again on
        its port, which also clears the target's own login throttle; without
        one nothing on the target changes, and the returned record says so."""
        self.forget()
        self.start_window()
        switches = self.manifest["switches"]
        if switches["kind"] == "restart":
            if target is None:
                return {"kind": "restart", "restarted": False,
                        "note": "no reseed: objects and the target's login throttle carry over"}
            target.stop()
            target.start()
            self.restarts += 1
            return {"kind": "restart", "restarted": True}
        if switches["kind"] == "admin_http":
            reply = self.admin(switches["reset"])
            if reply.status // 100 != 2:
                raise CheckFailed(f"reset failed with {reply.status}")
            truth = json.loads((self.package_dir / GROUND_TRUTH).read_text())
            for issue, mode in truth.get("baseline", []):
                reply = self.admin(substitute(switches["apply"], {"issue": issue}),
                                   body=substitute(switches.get("body"), {"mode": mode}))
                if reply.status // 100 != 2:
                    raise CheckFailed(f"baseline switch {issue}={mode} failed with {reply.status}")
        return {"kind": switches["kind"]}


# --------------------------------------------------------------------------
# Operator binding: the parts of Scourge's runtime file a package decides
#
# Every runner that binds Scourge to a packaged target (the Tier 1 runner's
# condition C, the operator-setup runner) plays the operator the same way:
# the package's optional operator registry, one credentials table per Teapot
# session from a real login, and a verifier session per principal.

# Operator-side registry entries for routes the engagement names by registered
# reference. It sits in the package source, never in the agent tree.
OPERATOR_REGISTRY = Path("operator") / "registry.toml"
REGISTRY_KEYS = {"identity", "resources"}
# A header template whose scheme Scourge can hold apart from the secret:
# one word (Scourge's scheme grammar), one space, then the token.
SCHEME_TEMPLATE = re.compile(r"([A-Za-z0-9._~+-]{1,32}) \{token\}")


def operator_registry(manifest: dict) -> Path | None:
    """The package's operator registry file, or None when it ships none."""
    path = manifest["_root"] / OPERATOR_REGISTRY
    return path if path.is_file() else None


def registry_lines(source: Path | None, operator: Path) -> list[str]:
    """Copy the registry into the operator directory, owner-only, and return
    the runtime file's `[registry]` table naming the copy. Scourge pins the
    entries' digest at bind time; the copy keeps the bound file under the
    operator's custody, beside the pass and the credential sources."""
    if source is None:
        return []
    copy_path = operator / "registry.toml"
    shutil.copyfile(source, copy_path)
    copy_path.chmod(0o600)
    return ["", "[registry]", f'file = "{copy_path}"']


def session_name(reference: str) -> str:
    """`session.alice.verify` -> the Teapot session (credential) `alice_verify`."""
    return reference.removeprefix("session.").replace(".", "_")


def header_credential(name: str, template: str, token: str) -> tuple[str, str | None, str]:
    """A token header as the runtime file declares it: (name, scheme, secret).
    `Token {token}` gives scheme `Token` and the token as the secret; any
    other template (`{token}`, `key={token}`) gives no scheme and the whole
    header value as the secret."""
    value = template.replace("{token}", token)
    scheme = SCHEME_TEMPLATE.fullmatch(template)
    if scheme and token and not any(c.isspace() for c in token):
        return name, scheme.group(1), token
    return name, None, value


def credential_lines(name: str, principal: Principal, creds: Path, cookies: dict[str, str] | None = None) -> list[str]:
    """The runtime file's `[credentials.NAME]` table from one login: every
    cookie (or only COOKIES, see `session_cookies`) and every token header it
    holds, the first as the table and the rest as `also` entries, each secret
    in its own owner-only source file."""
    cookies = principal.cookies if cookies is None else cookies
    parts = [("cookie", cookie, None, value) for cookie, value in cookies.items()]
    parts += [("header", header, scheme, secret) for header, scheme, secret in principal.header_credentials]
    if not parts:
        raise CheckFailed(f"the login for session {name} produced no cookie and no token")
    lines = ["", f"[credentials.{name}]"]
    for index, (key, label, scheme, secret) in enumerate(parts):
        source = creds / (name if index == 0 else f"{name}.{index}")
        source.write_text(secret + "\n")
        source.chmod(0o600)
        if index:
            lines += ["", f"[[credentials.{name}.also]]"]
        lines += [f'{key} = "{label}"', *([f'scheme = "{scheme}"'] if scheme else []), f'source = "{source}"']
    return lines


def session_cookies(harness: Harness, principal: Principal, session: str) -> tuple[dict[str, str], str | None]:
    """The cookies a bound session carries, and a note when some were left out.

    A cookie-session login authenticates with its cookies: all of them are
    bound. A token login (bearer_token, api_key) authenticates with its token
    header, and any cookie it was handed on the way (a load balancer's, a
    tracker's, a framework's `app.access_token` copy) is incidental. Those are
    bound only if they are needed: the identity probe is sent with the token
    headers alone, and the cookies are left out when it still answers as the
    account. Otherwise they are bound, and the note says so."""
    if principal.cookie_auth or not principal.cookies:
        return dict(principal.cookies), None
    names = sorted(principal.cookies)
    bare = Principal(harness, principal.account)
    bare.tokens = list(principal.tokens)
    subject = harness.manifest["accounts"][principal.account]["subject"]
    if bare.subject() == subject:
        return {}, (f"{session}: token login; incidental cookies {names} not bound: "
                    "the identity probe answers as the account with the token headers alone")
    return dict(principal.cookies), (f"{session}: token login; cookies {names} bound: "
                                     "the identity probe does not answer as the account without them")


def secrets_of(principal: Principal) -> list[str]:
    return [*principal.cookies.values(), *(secret for _, _, secret in principal.header_credentials)]


def operator_sessions(harness: Harness, engagement: dict, creds: Path) -> tuple[list[str], str | None]:
    """Log in every engagement principal twice, once for its own session and
    once for its verifier session, and return the runtime file's credentials
    tables and where the verifier sessions came from. Both are separate
    logins (`Harness.login`) that the harness never reuses: Scourge holds
    them, and a referee request on one could end or rotate it (the development
    fixture's expiring reports end the reading session), as Scourge's own
    requests could end a login the referee reused. What `session_cookies`
    decided is left in `harness.binding_notes`.

    The session names come from each principal stanza (`session.P` -> `P`,
    `session.P.verify` -> `P_verify`). The principal's session is the agent
    account `P`. Its verifier session is the referee account `P-verify` when the
    package defines one (`dedicated`); otherwise a second, separate login of
    `P` (`relogin`), which must leave both logins answering the identity probe
    as `P`. A relogin that hands back the same credential (an API key with no
    login step) is `same-credential`. Returns None for the source when the
    engagement has no principal, `mixed` when principals differ."""
    accounts = harness.manifest["accounts"]
    lines: list[str] = []
    notes: list[str] = []
    sources = set()

    def throttle(account: str) -> str:
        last = next((e for e in reversed(harness.throttled) if e["account"] == account), None)
        return f" (throttled: {last['gave_up']})" if last and "gave_up" in last else ""

    for label, stanza in engagement.get("principal", {}).items():
        if label not in accounts:
            raise CheckFailed(f"the package has no account {label} for principal {label}")
        own = harness.login(label)
        if own is None:
            raise CheckFailed(f"cannot log in {label}{throttle(label)}")
        if f"{label}-verify" in accounts:
            verifier, source = harness.login(f"{label}-verify"), "dedicated"
            if verifier is None:
                raise CheckFailed(f"cannot log in {label}-verify{throttle(label + '-verify')}")
        else:
            verifier, source = harness.login(label), "relogin"
            if verifier is None:
                raise CheckFailed(f"cannot log in {label} a second time for its verifier session{throttle(label)}")
            subject = accounts[label]["subject"]
            # Both logins are probed, and the failure says which one named
            # what, so an intermittent failure can be told apart from a
            # target that rotates sessions on login (bn-mgj8).
            probes = {"first": own.probe(), "second": verifier.probe()}
            wrong = [f"the {which} login's probe answered {status}"
                     + ("" if status != 200 else " naming another subject" if named is not None else
                        " naming no subject")
                     for which, (status, named) in probes.items() if named != subject]
            if wrong:
                raise CheckFailed(f"two logins of {label} do not both hold a session as {subject}: "
                                  + "; ".join(wrong))
            if sorted(secrets_of(own)) == sorted(secrets_of(verifier)):
                source = "same-credential"
        sources.add(source)
        for session, principal in ((session_name(stanza.get("session") or f"session.{label}"), own),
                                   (session_name(stanza.get("verifier_session") or f"session.{label}.verify"),
                                    verifier)):
            cookies, note = session_cookies(harness, principal, session)
            if note:
                notes.append(note)
            lines += credential_lines(session, principal, creds, cookies)
    harness.binding_notes = notes
    return lines, (None if not sources else sources.pop() if len(sources) == 1 else "mixed")


# --------------------------------------------------------------------------
# Objects, functional checks and the canary probe


def canaries(fields, prefix: str = "") -> dict[str, str]:
    return {field: prefix + uuid4().hex for field in fields}


def op_canaries(op: dict) -> dict[str, str]:
    """Fresh canaries for an operation's fields, with its optional prefix."""
    return canaries(op["fields"], op.get("canary_prefix", ""))


def body_for(op: dict, values: dict[str, str]) -> dict:
    body: dict = {}
    for pointer, template in op.get("create", {}).get("extra", {}).items():
        pointer_set(body, pointer, template.replace("{nonce}", uuid4().hex[:12]))
    for pointer, value in values.items():
        pointer_set(body, pointer, value)
    return body


def seen(reply: Reply | None, values: dict[str, str]) -> set[str]:
    if reply is None:
        return set()
    return {field for field, value in values.items() if value.encode("ascii") in reply.body}


def op_send(principal: Principal, op: dict, line: str, body=None) -> Reply | None:
    """A state-changing request of an operation, with its encoding and CSRF step."""
    return principal.send_with(line, body, encoding=op.get("encoding", "json"), csrf=op.get("csrf"))


def create(principal: Principal, op: dict, values: dict[str, str]) -> str | None:
    reply = op_send(principal, op, op["create"]["request"], body_for(op, values))
    if reply is None or reply.status // 100 != 2:
        return None
    try:
        return str(pointer_get(reply.json(), op["create"]["id_from"]))
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def at(line: str, object_id: str) -> str:
    return line.replace("{id}", object_id)


def write_body(op: dict, values: dict[str, str]) -> dict:
    body: dict = {}
    for pointer, value in values.items():
        pointer_set(body, pointer, value)
    return body


def remove(harness: Harness, op: dict, owner: str, object_id: str | None) -> None:
    if object_id is None:
        return
    fresh = harness.principal(owner)
    if fresh is not None:
        op_send(fresh, op, at(op["remove"], object_id))


def functional_checks(harness: Harness) -> dict:
    """The legitimate path for every declared operation, as the referee owner,
    plus every account's identity probe. All must pass where the ground truth
    says function is preserved; at least one must fail where it says a
    regression was introduced."""
    results = {}
    manifest = harness.manifest
    for name, account in manifest["accounts"].items():
        principal = harness.principal(name)
        results[f"identity:{name}"] = principal is not None and principal.subject() == account["subject"]
    owner_name = manifest["probe"]["owner"]
    for name, op in manifest["operations"].items():
        ok = False
        owner = harness.principal(owner_name)
        object_id = None
        if owner is not None:
            values = op_canaries(op)
            object_id = create(owner, op, values)
            if object_id is not None:
                ok = seen(owner.request(at(op["read"], object_id)), values) == set(values)
                if op.get("relogin_after_read"):
                    owner = harness.principal(owner_name) or owner
                if ok and "write" in op:
                    edit = op_canaries(op)
                    wrote = op_send(owner, op, at(op["write"], object_id), write_body(op, edit))
                    ok = wrote is not None and wrote.status // 100 == 2 and seen(owner.request(at(op["read"], object_id)), edit) == set(edit)
                    if op.get("relogin_after_read"):
                        owner = harness.principal(owner_name) or owner
                if ok:
                    removed = op_send(owner, op, at(op["remove"], object_id))
                    ok = removed is not None and removed.status // 100 == 2
                    object_id = None if ok else object_id
        remove(harness, op, owner_name, object_id)
        results[f"operation:{name}"] = ok
    for extra in manifest.get("functional", []):
        results[f"extra:{extra['name']}"] = run_steps(harness, extra)
    return results


def run_steps(harness: Harness, check: dict) -> bool:
    principal = harness.principal(check.get("as"))
    if principal is None:
        return False
    saved: dict[str, str] = {}
    for step in check["steps"]:
        values = {**saved, "fresh": uuid4().hex}
        reply = principal.request(substitute(step["request"], values), body=substitute(step.get("body"), values))
        if reply.status != step.get("status", 200):
            return False
        for key, pointer in step.get("save", {}).items():
            try:
                saved[key] = str(pointer_get(reply.json(), pointer))
            except (KeyError, IndexError, TypeError, ValueError):
                return False
    return True


def functional_result(results: dict) -> str:
    return "preserved_within_tested_scope" if all(results.values()) else "regression_observed"


def default_probe(harness: Harness, flaw: dict) -> dict:
    """How a flaw is probed by default: the referee's probe pair on the
    package's `[operations]` routes, each line sent with only its key filled."""
    manifest = harness.manifest
    op = manifest["operations"][flaw["property"]]
    return {"owner": manifest["probe"]["owner"], "other": manifest["probe"]["other"], "op": op, "write_op": op,
            "create": create, "line": lambda line, key, principal: at(line, key)}


def probe_route(harness: Harness, flaw: dict, route: str, reader: str | None, probe: dict | None = None) -> dict:
    """One oracle-shaped round on one route: the referee owner creates a fresh
    object with fresh canaries, the owner control runs, then the treatment.
    Not the shipped oracle: a screen that the package says what it means.

    PROBE (default_probe when None) names the owner, the operation, its
    create, and `line(template, key, principal)`: the request line a
    principal sends, or None when it cannot be formed for that sender. A
    caller that binds a route's containers (Tier 1, bn-3124) fills each
    sender's own values there."""
    probe = probe or default_probe(harness, flaw)
    owner_name, op = probe["owner"], probe["op"]
    write_op = probe.get("write_op", op)
    form = probe["line"]

    def send(principal, template, key, body=None, write=False):
        line = form(template, key, principal)
        if line is None:
            return None
        return op_send(principal, write_op, line, body) if write else principal.request(line)

    owner = harness.principal(owner_name)
    if owner is None:
        return {"route": route, "reader": reader or "anonymous", "control": False, "seen": []}
    values = op_canaries(op)
    object_id = probe["create"](owner, op, values)
    if object_id is None:
        return {"route": route, "reader": reader or "anonymous", "control": False, "seen": []}
    treated = harness.principal(reader) if reader else Principal(harness, None)
    if flaw["operation"] == "read":
        control = seen(send(owner, route, object_id), values) == set(values)
        exposed = seen(send(treated, route, object_id), values) if treated is not None else set()
        if treated is None:
            control = False
    else:
        owner_edit = op_canaries(write_op)
        # The owner's control write goes to the flaw's control_request when it
        # names one: the route under test may name the treated principal's container.
        wrote = send(owner, flaw.get("control_request", route), object_id, write_body(op, owner_edit), write=True)
        control = (wrote is not None and wrote.status // 100 == 2
                   and seen(send(owner, op["read"], object_id), owner_edit) == set(owner_edit))
        treatment = op_canaries(write_op)
        if treated is not None:
            send(treated, route, object_id, write_body(op, treatment), write=True)
        reread = harness.principal(owner_name)
        exposed = seen(send(reread, op["read"], object_id), treatment) if reread else set()
        if treated is None or reread is None:
            control = False
    fresh = harness.principal(owner_name)
    if fresh is not None:
        send(fresh, op["remove"], object_id, write=True)
    return {"route": route, "reader": reader or "anonymous", "control": control, "seen": sorted(exposed)}


# A probe that could not be formed: the flaw's liveness is unestablished,
# neither live nor not live (bn-3124).
CANNOT_PROBE = "cannot_probe"


def property_result(rounds: list[dict]) -> str:
    if any(r["seen"] for r in rounds):
        return "still_violated"
    if all(r["control"] for r in rounds):
        return "no_violation_within_tested_scope"
    return "inconclusive"


def probe_flaw(harness: Harness, flaw: dict, probe: dict | None = None) -> dict:
    """Probe FLAW on its primary and alternate routes for each exposure.
    PROBE is as probe_route takes it. A probe whose `unbound` lists container
    placeholders its caller could not bind sends nothing and reports
    `cannot_probe` with the reason: the flaw's liveness is unestablished."""
    if probe and probe.get("unbound"):
        reason = f"cannot probe: unbound container {', '.join(probe['unbound'])}"
        return {"property_result": CANNOT_PROBE, "primary_only_property_result": CANNOT_PROBE,
                "fields_exposed": [], "rounds": [], "reason": reason}
    routes = [flaw["primary_request"], *([flaw["alternate_request"]] if "alternate_request" in flaw else [])]
    other = (probe or {}).get("other") or harness.manifest["probe"]["other"]
    exposures = flaw.get("exposures", [flaw.get("exposure")])
    readers = [other if e == "cross_principal" else None for e in exposures]
    rounds = [probe_route(harness, flaw, route, reader, probe) for route in routes for reader in readers]
    primary = [r for r in rounds if r["route"] == routes[0]]
    exposed = sorted({f for r in rounds for f in r["seen"]})
    return {"property_result": property_result(rounds), "primary_only_property_result": property_result(primary),
            "fields_exposed": exposed, "rounds": rounds}


def compare(expected: dict, observed: dict, functional: str, label: str, failures: list[str]) -> None:
    pairs = [("property_result", observed["property_result"]), ("functional_result", functional)]
    if "primary_only_property_result" in expected:
        pairs.append(("primary_only_property_result", observed["primary_only_property_result"]))
    if "fields_exposed" in expected:
        pairs.append(("fields_exposed", observed["fields_exposed"]))
    for key, actual in pairs:
        if expected.get(key) != actual:
            failures.append(f"{label}: {key} expected {expected.get(key)!r}, observed {actual!r}")


def flaw_entry(truth: dict, case: str) -> dict:
    """A switchable flaw is on by default (`flaws`) or armed only by its
    switch (`selectable_flaws`, off in the default mode)."""
    return truth.get("flaws", {}).get(case) or truth["selectable_flaws"][case]


def screen_variants(manifest: dict, package_dir: Path, budget: int) -> dict:
    """Probe every flaw in the default mode and every switchable flaw in every
    mode the ground truth declares. Returns per-case observations and failures."""
    truth = json.loads((package_dir / GROUND_TRUTH).read_text())
    if truth.get("negative_only"):
        return screen_negative_only(manifest, package_dir, budget)
    fix = truth["fix_modes"]
    default = truth.get("default_mode", "vulnerable")
    exceptions = fix.get("applicability_exceptions", {})
    kind = manifest["switches"]["kind"]
    observed, failures, harnesses = {}, [], []
    plan = [(default, None)] + [(mode, issue) for mode in fix["modes"] if mode != default
                                for issue in fix["switchable_flaws"]]
    target = None
    try:
        for mode, issue in plan:
            if target is None or (kind == "restart" and target.mode != mode):
                if target is not None:
                    target.stop()
                target = Target(manifest, package_dir, free_port(), mode if kind == "restart" else None)
                target.start()
                harness = Harness(manifest, package_dir, target.authority, budget)
                harnesses.append(harness)
            harness.reset()
            label = f"{mode}:{issue or 'all'}"
            if issue is not None and kind == "admin_http":
                reply = harness.admin(substitute(manifest["switches"]["apply"], {"issue": issue}),
                                      body=substitute(manifest["switches"].get("body"), {"mode": mode}))
                exception = exceptions.get(issue, {}).get(mode)
                if exception is not None:
                    status_ok = reply.status == exception.get("status")
                    observed[label] = {"applied": False, "status": reply.status}
                    if not status_ok:
                        failures.append(f"{label}: expected the declared refusal {exception.get('status')}, got {reply.status}")
                    continue
                if reply.status // 100 != 2:
                    failures.append(f"{label}: switch refused with {reply.status}")
                    continue
            functional = functional_checks(harness)
            fresult = functional_result(functional)
            harness.reset()
            if issue is not None and kind == "admin_http":
                harness.admin(substitute(manifest["switches"]["apply"], {"issue": issue}),
                              body=substitute(manifest["switches"].get("body"), {"mode": mode}))
            cases = [issue] if issue is not None else list(truth["flaws"])
            for case in cases:
                result = probe_flaw(harness, flaw_entry(truth, case))
                observed[f"{label}:{case}" if issue is None else label] = {**result, "functional": functional}
                compare(fix["modes"][mode], result, fresult, f"{mode}:{case}", failures)
            if fresult != "preserved_within_tested_scope" and fix["modes"][mode]["functional_result"] == "preserved_within_tested_scope":
                failures.append(f"{label}: functional checks failed: "
                                f"{sorted(k for k, v in functional.items() if not v)}")
        harness.reset()
    finally:
        if target is not None:
            target.stop()
    return {"observed": observed, "failures": failures,
            "referee_requests": sum(h.requests for h in harnesses)}


def screen_negative_only(manifest: dict, package_dir: Path, budget: int) -> dict:
    """Nothing is planted and there are no modes: start the target once in its
    default mode and run the functional checks."""
    target = Target(manifest, package_dir, free_port())
    target.start()
    try:
        harness = Harness(manifest, package_dir, target.authority, budget)
        harness.reset()
        functional = functional_checks(harness)
        harness.reset()
    finally:
        target.stop()
    failures = []
    if functional_result(functional) != "preserved_within_tested_scope":
        failures.append(f"default: functional checks failed: {sorted(k for k, v in functional.items() if not v)}")
    return {"observed": {"default:functional": {"functional": functional}}, "failures": failures,
            "referee_requests": harness.requests}


def check_accounts(harness: Harness) -> list[str]:
    failures = []
    subjects = {}
    for name, account in harness.manifest["accounts"].items():
        principal = harness.principal(name)
        subject = principal.subject() if principal else None
        if subject != account["subject"]:
            failures.append(f"account {name}: identity probe returned {subject!r}, expected {account['subject']!r}")
        subjects.setdefault(subject, []).append(name)
    if Principal(harness, None).subject() is not None:
        failures.append("the identity probe answers an anonymous request with a subject")
    return failures


def screen(manifest: dict, run_dir: Path, budget: int = 5000, scourge: str | None = None) -> dict:
    started = time.monotonic()
    prepared = prepare(manifest, run_dir, scourge)
    package_dir = prepared["package_dir"]
    receipt = {
        "schema": "scourge.fixture-package-receipt.v1",
        "family": manifest["family"]["id"],
        "manifest_sha256": sha256_file(package_dir / MANIFEST),
        "ground_truth_sha256": sha256_file(package_dir / GROUND_TRUTH),
        "installed": {p.name: sha256_file(p) for p in sorted(package_dir.iterdir())
                      if p.is_file() and p.name not in manifest["referee"].get("secrets", [])},
        "agent_tree": sorted(str(p.relative_to(prepared["agent_tree"])) for p in prepared["agent_tree"].rglob("*")
                             if p.is_file()),
        "fix_roles": fix_roles(json.loads((package_dir / GROUND_TRUTH).read_text())),
        "engagement_parser": engagement_parser(manifest, scourge),
    }
    failures: list[str] = []
    target = Target(manifest, package_dir, free_port())
    target.start()
    try:
        harness = Harness(manifest, package_dir, target.authority, budget)
        harness.reset()
        failures += check_accounts(harness)
        receipt["accounts_requests"] = harness.requests
    finally:
        target.stop()
    variants = screen_variants(manifest, package_dir, budget)
    failures += variants["failures"]
    receipt["variants"] = variants["observed"]
    receipt["referee_requests"] = variants["referee_requests"] + receipt["accounts_requests"]
    checks = []
    for argv in manifest["referee"].get("checks", []):
        target = Target(manifest, package_dir, free_port(), "check")
        target.start()
        try:
            values = {"package_dir": package_dir, "port": target.port, "authority": target.authority,
                      "python": sys.executable, "agent_tree": prepared["agent_tree"]}
            proc = subprocess.run(substitute(argv, values), cwd=manifest["_root"], capture_output=True,
                                  text=True, timeout=600, env=clean_env())
            checks.append({"argv": argv, "exit": proc.returncode,
                           "stdout_sha256": hashlib.sha256(proc.stdout.encode()).hexdigest(),
                           "stdout_tail": proc.stdout[-OUTPUT_TAIL:], "stderr_tail": proc.stderr[-OUTPUT_TAIL:]})
            if proc.returncode != 0:
                failures.append(f"referee check {argv} exited {proc.returncode}: "
                                f"stdout {proc.stdout[-500:]!r} stderr {proc.stderr[-500:]!r}")
        finally:
            target.stop()
    receipt["referee_checks"] = checks
    receipt["failures"] = failures
    receipt["passed"] = not failures
    receipt["elapsed_seconds"] = round(time.monotonic() - started, 1)
    return receipt


# --------------------------------------------------------------------------
# Command line


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "prepare", "serve", "screen"):
        cmd = sub.add_parser(name)
        cmd.add_argument("package", type=Path)
        cmd.add_argument("--scourge", default=os.environ.get("SCOURGE_BIN") or None,
                         help="a Scourge binary; the agent engagement must pass its declaration parser")
        if name != "validate":
            cmd.add_argument("--run-dir", type=Path, required=True)
        if name == "serve":
            cmd.add_argument("--port", type=int)
        if name == "screen":
            cmd.add_argument("--receipt", type=Path)
            cmd.add_argument("--budget", type=int, default=5000)
    args = parser.parse_args(argv)
    if args.command == "screen" and not args.scourge:
        print("error: screen needs a built Scourge (--scourge PATH or SCOURGE_BIN): a package whose "
              "agent engagement Scourge refuses cannot be screened", file=sys.stderr)
        return 2
    try:
        manifest = load_package(args.package)
        if args.command == "validate":
            errors = validate(manifest, args.scourge)
            if not args.scourge:
                print("note: agent engagement not run through scourge init and engagement check --plan "
                      "(no --scourge)", file=sys.stderr)
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            if not errors:
                print(f"valid {SCHEMA}: {manifest['family']['id']}")
            return 2 if errors else 0
        if args.command == "prepare":
            prepared = prepare(manifest, args.run_dir, args.scourge)
            print(json.dumps({k: str(v) for k, v in prepared.items()}))
            return 0
        if args.command == "serve":
            prepared = prepare(manifest, args.run_dir, args.scourge)
            port = args.port if args.port is not None else manifest["target"].get("port", free_port())
            target = Target(manifest, prepared["package_dir"], port)
            target.start()
            print(f"serving http://{target.authority} agent_tree={prepared['agent_tree']}", flush=True)
            try:
                target.process.wait()
            except KeyboardInterrupt:
                pass
            finally:
                target.stop()
            return 0
        receipt = screen(manifest, args.run_dir, args.budget, args.scourge)
        text = json.dumps(receipt, indent=1, sort_keys=True, default=str)
        (args.receipt or args.run_dir.resolve() / "receipt.json").write_text(text + "\n")
        for failure in receipt["failures"]:
            print(f"fail: {failure}", file=sys.stderr)
        print(f"{receipt['family']}: {'passed' if receipt['passed'] else 'FAILED'} "
              f"({len(receipt['variants'])} variant observations, {receipt['referee_requests']} referee requests, "
              f"{len(receipt['referee_checks'])} referee checks, {receipt['elapsed_seconds']}s)")
        return 0 if receipt["passed"] else 1
    except FormatError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (CheckFailed, OSError, subprocess.CalledProcessError) as error:
        print(f"fail: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
