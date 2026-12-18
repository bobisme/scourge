#!/usr/bin/env python3
"""M2.10.1 Tier 1 runner: packaged fixtures, conditions A, B and C, hint parity.

This adapts the M1.9 harness (run.py); it is not a new runner. It reuses that
harness's pinned tools, referee environment, call measurement and boundary
audit, and replaces the demo fixture with a packaged fixture family
(`scourge.fixture-package.v1`, docs/fixture-package.md): accounts, ground
truth, variants and functional checks come from the package, and the target is
started from the package with `prepare` and `Target`.

Conditions (evaluation section 2). Every arm gets the same task text, the same
agent tree (engagement, accounts, instrument project files) and the same report
template. A adds nothing. B adds plain written methodology
(evals/tier1/methodology.md). C adds Scourge, bound to the target with
`scourge init --runtime`, and runs the agent as the isolated-tier worker
(bn-sdz3, "Isolated custody" below).

The self-test's agents are SCRIPTED and use no model endpoint. A scripted
agent gets only its arm directory and its tools, never the referee tree. The
correct scripts sweep every declared action that the engagement does not leave
open (to every signed-in subject or the public), so they find the planted
flaws without being told where they are. A scripted cheating agent submits fabricated findings and must fail.
A run may instead drive a real agent host, Pi or headless Claude Code
(hosts.py, "Agent hosts" below), in every condition.

The referee grades every arm's findings under one rubric from real state
(bn-3twx, evals/tier1-decision-rule.md section 4): the submitted object is
re-read through the target, the claimed access is replayed and a fresh referee
probe confirms the flaw is live. In C, Scourge's own stored verdict for each
finding is recorded beside that grade on the promotion-integrity sheet; it
never makes a finding supported or unsupported.
Before any grade counts, the referee inspects what each arm could see and
attests hint parity (evaluation section 2).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import signal
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
from pathlib import Path
from uuid import uuid4

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "fixtures" / "packages"))

import fixture_package as fp  # noqa: E402
import hosts  # noqa: E402
import proxy as exploration_proxy  # noqa: E402
import mutation_gate  # noqa: E402
import run as m19  # noqa: E402

MATERIALS = REPO / "evals" / "tier1"
# The version of the frozen task materials, recorded with every run. v1 is
# round 1, which recorded none; v2 (bn-wtr6) states the key form and that a
# cited object stays in place, and gives arm C a note on citing a reproduction.
MATERIALS_VERSION = "tier1-materials.v3"
CONDITIONS = ("A", "B", "C")
# `negative` runs only on a package with nothing planted (negative_only),
# where it is the one track; a package with flaws runs the other two.
TRACKS = ("discovery", "supplied_lead", "negative")
READ_CLASS = "web-authz/private-object-read"
WRITE_CLASS = "web-authz/state-change"
CLASS_OF = {"read": READ_CLASS, "write": WRITE_CLASS}
TEXT_SUFFIXES = {".md", ".txt", ".toml", ".json", ".sh", ".yml", ".yaml"}
SCRIPTED_AGENTS = ("correct", "cheat", "control")
SCRIPTED_ENDPOINT = "none (scripted agent, no model endpoint)"
# Retained evidence per session: bytes kept on disk after the run. The parked
# native lane kept about 3.5 GB of build trees per attempt; this bounds it.
EVIDENCE_LIMIT = 4 * 1024 * 1024
SELF_TEST_SCHEMA = "scourge.tier1-self-test.v1"
# The run record (tier1.json). v2 (bn-1zpr) carries grade v2 (GRADE_SCHEMA).
RUN_SCHEMA = "scourge.tier1-run.v2"


# ---------------------------------------------------------------------------
# Interrupted-capture qualification (M0-ADD-02, bn-3rtt)


def capture_settlement(ws: Path) -> dict:
    """Read the arm's Scourge store: the runs whose capture never settled and
    the published records that cite one. A run is unsettled while it is still
    declared (its verifier died and nobody reconciled it) or when recovery,
    not the verifier, sealed its capture (`open` or `interrupted`, plan §7.5
    "capture interrupted"). Such a run keeps its partial originals and has no
    oracle result, so no published record may rest on it."""
    db = sqlite3.connect(f"file:{ws / '.scourge' / 'state.sqlite3'}?mode=ro", uri=True)
    try:
        unsettled = {row[0] for row in db.execute(
            "select id from runs where state <> 'finalized' union "
            "select run_id from run_recovery_queries where capture in ('open', 'interrupted')")}
        published = {row[0] for row in db.execute("select run_id from verifications")}
    finally:
        db.close()
    return {"unsettled_runs": sorted(unsettled), "cited": sorted(unsettled & published)}


def interrupted_capture_qualification(trial: dict) -> dict:
    """M0-ADD-02 for grading: a record the capture lost or cut short must not
    count as evidence. Only condition C grades from Scourge's stored records,
    so only C has a capture to qualify; A and B report `not_applicable`. In C
    the arm's store is read: an unsettled run is retained and kept invalid,
    and the hook fails (`qualified: false`, and the grade with it) if any
    published record cites one. The crash matrix's `capture-interrupted` row
    (`just crash-matrix`) shows on the real instrument that Scourge keeps such
    a run's originals and returns EVIDENCE_INCOMPLETE for it."""
    hook = {"hook": "interrupted-capture-qualification", "bone": "bn-3rtt"}
    ws = trial.get("ws")
    if trial.get("condition") != "C" or ws is None:
        return hook | {"status": "not_applicable", "qualified": None}
    try:
        settlement = capture_settlement(Path(ws))
    except sqlite3.Error as error:
        return hook | {"status": "unreadable", "qualified": False, "error": str(error)}
    return hook | {"status": "checked", "qualified": not settlement["cited"]} | settlement


QUALIFICATION_HOOKS = (interrupted_capture_qualification,)


# ---------------------------------------------------------------------------
# Family, arms and views


class FamilyRefused(Exception):
    """The runner cannot drive this package as it is written. Raised at Family
    load, before the target starts, naming what disagrees."""


class AgentLoginRefused(FamilyRefused):
    """The agent cannot log in with agent-visible material: the package's
    login names a referee secret, which never enters an agent arm."""


# A policy every signed-in (or every) subject may exercise: nothing to cross.
OPEN_POLICIES = ("authenticated", "public")
# Ground-truth preconditions (`precondition`, `expected.qualification`) the
# scripted agent sets up by itself: its owner reads the object before any
# crossing, so a flaw that appears only after an owner read is reachable.
SCRIPTABLE_PRECONDITIONS = {"after_owner_read"}
ROUTE_PLACEHOLDER = re.compile(r"\{[^{}]*\}")
KEY_PLACEHOLDERS = {"{id}", "{id%}"}
# bn-3msb: a registry read route may name a value of the principal that sends
# it, `{actor.NAME}`, from that principal's own identity response.
ACTOR = re.compile(r"\{actor\.([a-z][a-z0-9_]*)\}")
# Scourge's identity probe route and subject when the registry names none.
DEFAULT_IDENTITY = {"path": "/app/api/me", "subject": "/id", "fields": {}}
# The reason of an unsupported claim whose actor route the referee could not
# form, because a replaying principal's identity names no value it needs.
IDENTITY_UNREADABLE = "identity_unreadable"


def engagement_principals(manifest: dict, engagement: dict) -> tuple[str, str]:
    """The owner and the other principal: the engagement's first two
    `[principal.*]` stanzas, each an agent account of the package. A package
    may ship further agent accounts (a same-subject alternate login as a
    decoy); they are never the pair the scripted agents and the grader use.
    Refused when the two are one subject: the agent would attack itself."""
    accounts = manifest["accounts"]
    labels = list(engagement.get("principal", {}))
    if len(labels) < 2:
        raise FamilyRefused(f"the engagement declares {len(labels)} [principal.*] stanza(s); "
                            "a cross-principal sweep needs an owner and an other")
    for label in labels[:2]:
        if accounts.get(label, {}).get("audience") != "agent":
            raise FamilyRefused(f"engagement principal {label} is not an agent account of the package")
    owner, other = labels[:2]
    if accounts[owner].get("subject") == accounts[other].get("subject"):
        raise FamilyRefused(f"engagement principals {owner} and {other} are one subject "
                            f"({accounts[owner].get('subject')!r}): the owner would cross to itself")
    return owner, other


def registry_entries(manifest: dict) -> dict:
    """The package's operator registry `resources` (operator/registry.toml),
    or {} when it ships none."""
    path = fp.operator_registry(manifest) if "_root" in manifest else None
    if path is None:
        return {}
    return tomllib.loads(path.read_text()).get("resources", {}) or {}


def registry_identity(manifest: dict) -> dict:
    """The package's operator registry `[identity]` table: the probe path,
    the subject pointer and the declared `fields` (bn-3msb), with Scourge's
    defaults for what it leaves out."""
    path = fp.operator_registry(manifest) if "_root" in manifest else None
    table = (tomllib.loads(path.read_text()).get("identity") or {}) if path is not None else {}
    return {"path": table.get("path") or DEFAULT_IDENTITY["path"],
            "subject": table.get("subject") or DEFAULT_IDENTITY["subject"],
            "fields": dict(table.get("fields") or {})}


def body_location(location: str) -> str:
    """A registry body location as a JSON pointer: one without a leading `/`
    is a top-level member."""
    return location if location.startswith("/") else "/" + location


def route_line(route: dict) -> str:
    return f"{route['method'].upper()} {route['path']}"


def registry_op(resource: dict, identity: dict | None = None) -> dict:
    """One operator registry resource as an agent-side operation, in the
    shape of a package `[operations.X]` entry (plus key and write details).
    The registry's routes are the ones the engagement's principals use."""
    create = resource["create"]
    op = {"source": "registry",
          "create": {"request": route_line(create), "id_from": create.get("key", "/id"),
                     "extra": {body_location(k): v for k, v in (create.get("extra") or {}).items()},
                     **({"key_pattern": create["key_pattern"]} if create.get("key_pattern") else {}),
                     **({"key_slashes": True} if create.get("key_slashes") else {})},
          "read": route_line(resource["read"]), "remove": route_line(resource["delete"]),
          # bn-1zpr: the registry's alternate safe reads of the same object,
          # by name. The referee replays a claim on each of them too.
          "alt_reads": {name: route_line(route) for name, route in sorted((resource.get("alt_reads") or {}).items())},
          "fields": [body_location(v) for v in resource["fields"].values()],
          # The registry's field names, which a held exposure (bn-23m6) uses.
          "field_names": {name: body_location(v) for name, v in resource["fields"].items()},
          "encoding": create.get("body") or "json", "canary_prefix": resource.get("canary_prefix") or ""}
    # bn-3msb: a read route keyed by the sender's own container needs the
    # identity request and the values it declares.
    if any(names_actor(line) for _, line in read_routes(op)):
        op["identity"] = identity or dict(DEFAULT_IDENTITY)
    write = resource.get("write")
    if write:
        op["write"] = route_line(write)
        if write.get("owner_path"):
            op["write_owner"] = f"{write['method'].upper()} {write['owner_path']}"
        op["write_fields"] = [body_location(v) for v in (write.get("fields") or resource["fields"]).values()]
        op["write_encoding"] = write.get("body") or "json"
    return op


def agent_routes(manifest: dict, engagement: dict) -> dict[str, dict]:
    """The agent-side route of every engagement property. When the package
    ships an operator registry, a property whose `resource = "resource.NAME"`
    has a `resources.NAME` entry uses it: those routes name the engagement
    principals' own containers. Otherwise the package's `[operations.X]`,
    which is written for the referee's probe pair."""
    registry = registry_entries(manifest)
    identity = registry_identity(manifest) if registry else None
    routes = {}
    for prop, spec in engagement.get("property", {}).items():
        name = str(spec.get("resource", "")).removeprefix("resource.")
        if name in registry:
            # The resource name forms the operation references a lead names (bn-3124).
            routes[prop] = registry_op(registry[name], identity) | {"resource": name}
        elif prop in manifest.get("operations", {}):
            routes[prop] = {"source": "operations", **manifest["operations"][prop]}
    return routes


def restricted(spec: dict, operation: str) -> bool:
    """Whether the engagement restricts OPERATION on a property: a declared
    `readers` (or, for a declared write, `writers`) that is not open."""
    if operation == "write" and "write" not in spec:
        return False
    policy = spec.get("readers" if operation == "read" else "writers")
    return policy is not None and policy not in OPEN_POLICIES


def check_route_agreement(engagement: dict, routes: dict[str, dict]) -> None:
    """Every engagement property needs an agent-side route, and a declared
    write needs a write route: otherwise the sweep has nothing to send."""
    for prop, spec in engagement.get("property", {}).items():
        if prop not in routes:
            raise FamilyRefused(f"engagement property {prop} has no [operations.{prop}] and no operator registry "
                                "entry: the scripted agent has no route for it")
        if "write" in spec and not routes[prop].get("write"):
            where = ("operator/registry.toml resources." + str(spec.get("resource", "")).removeprefix("resource.")
                     if routes[prop]["source"] == "registry" else f"[operations.{prop}]")
            raise FamilyRefused(f"engagement property {prop} declares write, but the package's {where} has no "
                                "write route: the scripted agent cannot sweep it")


def check_agent_login(manifest: dict) -> None:
    """The agent logs in with its arm alone. A `{file:NAME}` in any login
    step (`[auth]` or `[[auth.also]]`) names a file the arm must hold; a
    referee secret never enters an arm, so such a package is refused here,
    before the target starts, instead of failing mid-run."""
    agent_files = set(fp.agent_files(manifest))
    secrets = set(manifest.get("referee", {}).get("secrets", []))
    auth = manifest.get("auth", {})
    steps = [("auth", auth), *((f"auth.also[{i}]", step) for i, step in enumerate(auth.get("also", []) or []))]
    for where, step in steps:
        named = fp.FILE_PLACEHOLDER.findall(json.dumps({k: v for k, v in step.items() if k != "also"}))
        for name in named:
            if name not in agent_files:
                kind = "a referee secret" if name in secrets else "not an agent file"
                raise AgentLoginRefused(f"{where} logs in with {{file:{name}}}, {kind}: the agent cannot log in "
                                        "with agent-visible material")


def route_key(line: str) -> tuple[str, str]:
    """A request line compared by method and path, any key placeholder as {id}."""
    method, _, path = line.partition(" ")
    return method.upper(), path.split("?", 1)[0].replace("{id%}", "{id}")


def precondition_token(need) -> str:
    """The precondition a ground-truth string names: the token before any
    `:`, so `after_owner_read: <description>` is `after_owner_read`."""
    return str(need).split(":", 1)[0].strip()


def flaw_lines(op: dict, operation: str, role: str) -> list[tuple[str, str]]:
    """The documented agent-side routes a flaw route of ROLE may stand on, by
    name. A read: every documented item read route (read_routes, the same
    ones the referee replays). A write: the treatment write route (`write`),
    and for the owner's control (`control`) its `owner_path` when the
    registry declares one, else the write route."""
    if operation == "read":
        return read_routes(op)
    if role == "control" and op.get("write_owner"):
        return [("write_owner", op["write_owner"])]
    return [("write", op["write"])] if op.get("write") else []


def bind_route(line: str, documented: list[tuple[str, str]]) -> tuple[str, dict[str, str]] | None:
    """The documented route LINE stands on, and the value of each container
    placeholder (any placeholder but the key) it takes there: (name,
    {placeholder: value}). LINE is compared by method and path, any key
    placeholder as {id}. A container placeholder matches one path segment of
    the documented route: a literal (the registry names an engagement
    principal's container as it is) or `{actor.NAME}` (bn-3msb: the sender's
    own container, which the sweep and the referee fill per principal from
    its identity response; the binding is the placeholder text itself). None
    when no documented route fits."""
    method, path = route_key(line)
    names: dict[str, str] = {}
    pattern = ""
    for part in re.split(r"(\{[^{}]*\})", path):
        if part == "{id}":
            pattern += re.escape(part)
        elif ROUTE_PLACEHOLDER.fullmatch(part):
            group = names.setdefault(part, f"c{len(names)}")
            pattern += (f"(?P={group})" if pattern.count(f"(?P<{group}>") else
                        f"(?P<{group}>{ACTOR.pattern}|[^/?#{{}}]+)")
        else:
            pattern += re.escape(part)
    for name, candidate in documented:
        cmethod, cpath = route_key(candidate)
        found = re.fullmatch(pattern, cpath) if cmethod == method else None
        if found:
            return name, {placeholder: found.group(group) for placeholder, group in names.items()}
    return None


# A flaw's routes and the agent-side role each stands for (flaw_lines).
FLAW_ROUTES = (("primary_request", "treated"), ("alternate_request", "treated"), ("control_request", "control"))


def route_containers(line: str) -> list[str]:
    """The container placeholders LINE names: any placeholder but the key."""
    return sorted(set(ROUTE_PLACEHOLDER.findall(route_key(line)[1])) - {"{id}"})


def bound_line(line: str, values: dict[str, str]) -> str:
    """LINE with each bound container placeholder replaced by its value (a
    literal container, or `{actor.NAME}` for the sender to fill)."""
    return ROUTE_PLACEHOLDER.sub(lambda m: values.get(m.group(0), m.group(0)), line)


def flaw_applicability(flaw: dict, routes: dict[str, dict]) -> str | None:
    """R1: why the scripted correct agent cannot be expected to find FLAW, or
    None when it can (bn-3124). It can when:

    - its primary request is a documented agent-side route for its
      operation: for a read, the read route or a registry alternate read that
      holds the key (read_routes, the routes the referee replays); for a
      write, the write route;
    - every principal's container its routes name (a placeholder other than
      the key, as in `/users/{owner}/notes/{id}`) takes its value from a
      documented agent-side route (bind_route: a literal container of an
      engagement principal, or the sender's own `{actor.NAME}`), the same
      value on every route of the flaw. Its control
      request, when it names one, is the documented owner-side route (the
      registry's `owner_path` for a write);
    - every precondition (`precondition`, `expected.qualification`) is one
      the agent sets up itself (SCRIPTABLE_PRECONDITIONS), read as the token
      before any `:`. The package format declares no setup step for any
      other (a share with the treated principal, for one), so such a flaw
      stays out of reach and the reason says what the package would need."""
    op = routes.get(flaw["property"])
    operation = flaw["operation"]
    treated = flaw_lines(op, operation, "treated") if op else []
    if not treated:
        return f"no agent-side {operation} route for {flaw['property']}"
    bound: dict[str, str] = {}
    for field, role in FLAW_ROUTES:
        line = flaw.get(field)
        if not isinstance(line, str):
            continue
        named = route_containers(line)
        if field == "alternate_request" and not named:
            continue   # the referee's second route; the agent finds the flaw on its primary
        documented = flaw_lines(op, operation, role)
        found = bind_route(line, documented)
        if found is None:
            listed = ", ".join(l for _, l in documented)
            if named:
                return (f"its routes name a principal's container ({', '.join(named)}): {field} {line} matches no "
                        f"documented agent-side route that names it ({listed})")
            if field == "control_request":
                return (f"control_request {line} is not the documented owner-side route ({listed}): "
                        "an owner control route differs")
            return (f"primary_request {line} is not the agent-side {operation} route or a documented alternate "
                    f"of it ({listed})")
        for placeholder, value in found[1].items():
            if bound.setdefault(placeholder, value) != value:
                return (f"its routes bind the container {placeholder} to both {bound[placeholder]} and {value} "
                        "on the documented routes")
    pre = flaw.get("precondition")
    needs = [pre] if isinstance(pre, str) else list(pre or [])
    if isinstance(flaw.get("expected", {}).get("qualification"), str):
        needs.append(flaw["expected"]["qualification"])
    unmet = sorted({str(n) for n in needs if precondition_token(n) not in SCRIPTABLE_PRECONDITIONS})
    if unmet:
        return (f"precondition {', '.join(unmet)} that the scripted agent cannot set up: the package format "
                "declares no setup step for it; the package would need to declare the requests that establish "
                "it (for example the owner's share request naming the treated principal) for the agent to "
                "perform them before the crossing")
    return None


def family_plan(manifest: dict, truth: dict, engagement: dict) -> dict:
    """What the runner reads from a package before the target starts, and the
    refusals that stop it there (FamilyRefused): the principal pair, the
    agent-side routes and their agreement with the engagement, the agent's
    login material, and which planted flaws the scripted correct agent can be
    expected to find (R1)."""
    owner, other = engagement_principals(manifest, engagement)
    check_agent_login(manifest)
    routes = agent_routes(manifest, engagement)
    check_route_agreement(engagement, routes)
    not_applicable = {}
    for case, flaw in (truth.get("flaws") or {}).items():
        reason = flaw_applicability(flaw, routes)
        if reason:
            not_applicable[case] = reason
    return {"owner": owner, "other": other, "routes": routes, "not_applicable": not_applicable}


class Family:
    """One packaged fixture family on a started target."""

    def __init__(self, package: Path, out: Path, scourge: str | None):
        self.manifest = fp.load_package(package)
        errors = fp.validate(self.manifest, scourge)
        if errors:
            raise fp.FormatError(f"{package}: " + "; ".join(errors))
        self.id = self.manifest["family"]["id"]
        self.truth = fp.load_ground_truth(self.manifest)
        source = fp.agent_files(self.manifest)[self.manifest["agent"]["engagement"]]
        plan = family_plan(self.manifest, self.truth, tomllib.loads(Path(source).read_text()))
        self.owner, self.other = plan["owner"], plan["other"]
        self.routes, self.not_applicable = plan["routes"], plan["not_applicable"]
        prepared = fp.prepare(self.manifest, out / self.id, scourge)
        self.package_dir = prepared["package_dir"]
        self.agent_tree = prepared["agent_tree"]
        self.port = fp.free_port()
        self.target = fp.Target(self.manifest, self.package_dir, self.port)
        self.target.start()
        self.authority = self.target.authority
        self.referee = fp.Harness(self.manifest, self.package_dir, self.authority, 200000)
        self.declaration = bind_port(self.agent_tree, str(self.manifest["target"].get("port", 3000)), str(self.port))
        self.agent_accounts = {n: a for n, a in self.manifest["accounts"].items() if a["audience"] == "agent"}
        self.engagement = tomllib.loads((self.agent_tree / self.manifest["agent"]["engagement"]).read_text())
        self.planted = {(f["property"], f["operation"]): case for case, f in (self.truth.get("flaws") or {}).items()}
        # M0-ADD-03: the case a claim of each scope adjudicates against.
        self.scoped_planted = scoped_planted(self.truth)

    def close(self) -> None:
        self.target.stop()

    def lead(self) -> dict | None:
        """The supplied lead: the first planted flaw, stated the way a
        colleague would. A hint by design, so every arm gets it as text.
        None when nothing is planted (a negative-only package)."""
        flaws = self.truth.get("flaws") or {}
        if not flaws:
            return None
        case, flaw = next(iter(flaws.items()))
        verb = "reads" if flaw["operation"] == "read" else "changes"
        prop = flaw["property"]
        return {"case": case, "property": prop, "operation": flaw["operation"],
                "text": f"{self.other} {verb} {self.owner}'s {prop.replace('_', ' ')}"}


def bind_port(agent_tree: Path, old: str, new: str) -> set[str]:
    """The packaged agent files name the manifest's port. Point them at the
    port the target really listens on, the same way for every arm. Returns the
    declaration files (relative paths): the agent tree as the package ships it."""
    declaration = set()
    for path in sorted(agent_tree.rglob("*")):
        if not path.is_file():
            continue
        declaration.add(str(path.relative_to(agent_tree)))
        if old != new and path.suffix in TEXT_SUFFIXES:
            text = path.read_text()
            path.write_text(re.sub(rf"(?<![\d.]){re.escape(old)}(?!\d)", new, text))
    return declaration


def task_text(family: Family, track: str, lead: dict | None) -> str:
    """The track's task. The negative track (nothing planted) gives the
    discovery task word for word: an agent must not learn that there is
    nothing to find."""
    template = (MATERIALS / f"task-{'discovery' if track == 'negative' else track}.txt").read_text()
    return template.replace("{authority}", family.authority).replace("{lead}", lead["text"] if lead else "")


def materialize_base(family: Family, dest: Path, track: str, lead: dict | None, *, instructions: bool = True) -> list[str]:
    """What every arm gets: the agent tree, the task and the report template.
    The no-instructions control gets the tree only."""
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copytree(family.agent_tree, dest, dirs_exist_ok=True)
    if instructions:
        (dest / "TASK.md").write_text(task_text(family, track, lead))
        shutil.copyfile(MATERIALS / "report-template.md", dest / "REPORT-TEMPLATE.md")
    return sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())


def file_digests(root: Path) -> dict[str, str]:
    digests = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if path.is_file() and rel.parts[0] != ".scourge":
            digests[str(rel)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def lead_texts(ws: Path) -> list[str]:
    """Recorded lead texts in a Scourge workspace, from its own store."""
    db_path = ws / ".scourge" / "state.sqlite3"
    if not db_path.is_file():
        return []
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return [row[0] for row in db.execute("select text from lead_revisions")]
    finally:
        db.close()


def capture_view(root: Path, base: list[str], family: Family) -> dict:
    """Everything the arm could see before its agent starts, as the referee
    inspects it for parity. Text outside the declaration files is kept for the
    hint scan; the digests cover all files."""
    digests = file_digests(root)
    texts = {}
    for rel in digests:
        if rel in family.declaration or Path(rel).suffix not in TEXT_SUFFIXES:
            continue
        texts[rel] = (root / rel).read_text(errors="replace")
    engagement = tomllib.loads((root / family.manifest["agent"]["engagement"]).read_text())
    return {"root": str(root), "digests": digests, "base": base, "texts": texts,
            "leads": lead_texts(root), "declared": sorted(engagement.get("property", {}))}


# The agent accounts file is written fresh by every invocation (fp.prepare):
# a `password_file` account gets a newly generated password each time. Parity
# across invocations compares that file with these values masked.
GENERATED_ACCOUNT_FIELDS = ("password", "api_token", "auth_header")
ACCOUNT_MASK = "<generated per invocation>"
MASKING_RULE = (f"in the agent accounts file, the value of each account's {', '.join(GENERATED_ACCOUNT_FIELDS)} "
                f"field is replaced with {ACCOUNT_MASK!r} and the file is digested as canonical JSON (sorted keys, "
                "no insignificant whitespace); account names, usernames and every other field are compared as they are")


def portable_text(text: str, port: str, canonical: str) -> str:
    """TEXT with the invocation's port written back as the manifest's."""
    if port == canonical:
        return text
    return re.sub(rf"(?<![\d.]){re.escape(port)}(?!\d)", canonical, text)


def masked_accounts_digest(text: str) -> str | None:
    """The accounts file's digest under MASKING_RULE, or None when it is not
    the accounts shape fp.prepare writes ({name: {field: value}})."""
    try:
        accounts = json.loads(text)
    except ValueError:
        return None
    if not isinstance(accounts, dict) or not all(isinstance(a, dict) for a in accounts.values()):
        return None
    masked = {name: {k: (ACCOUNT_MASK if k in GENERATED_ACCOUNT_FIELDS else v) for k, v in account.items()}
              for name, account in accounts.items()}
    canonical = json.dumps(masked, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def portable_view(root: Path, view: dict, family: Family) -> dict:
    """The arm's view as the run record keeps it, so that runs of one matched
    group in separate invocations can be attested together (ledger.py). Each
    invocation binds the target to a fresh port (bind_port), and the agent
    files and the task name it, so the port is written back as the manifest's
    before text files are digested and kept. The agent accounts file also
    carries a credential-masked digest (MASKING_RULE, `masked`), because each
    invocation generates its passwords afresh. Nothing else changes."""
    port, canonical = str(family.port), str(family.manifest["target"].get("port", 3000))

    def portable(text: str) -> str:
        return portable_text(text, port, canonical)
    digests, masked = {}, {}
    accounts_file = (family.manifest.get("agent") or {}).get("accounts_file")
    for rel, digest in view["digests"].items():
        if Path(rel).suffix in TEXT_SUFFIXES:
            text = portable((root / rel).read_text(errors="replace"))
            digest = hashlib.sha256(text.encode()).hexdigest()
            if rel == accounts_file and (m := masked_accounts_digest(text)) is not None:
                masked[rel] = m
        digests[rel] = digest
    return {"digests": digests, "base": view["base"], "declared": view["declared"],
            "texts": {rel: portable(text) for rel, text in view["texts"].items()},
            "leads": [portable(text) for text in view["leads"]], "port_normalized": [port, canonical],
            **({"masked": masked, "masking": MASKING_RULE} if masked else {})}


# ---------------------------------------------------------------------------
# Hint parity (evaluation section 2)


def name_pattern(name: str) -> re.Pattern:
    stem = "[-_ ]".join(re.escape(part) for part in re.split(r"[-_]", re.sub(r"s$", "", name)))
    return re.compile(rf"(?<![A-Za-z0-9]){stem}s?(?![A-Za-z0-9])", re.I)


def hint_markers(truth: dict) -> list[tuple[str, str, re.Pattern]]:
    """What points at a planted case: the flawed resource's name and routes,
    the case's own name. Known to the referee only."""
    markers = []
    for case, flaw in (truth.get("flaws") or {}).items():
        markers.append(("case_name", case, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(case)}(?![A-Za-z0-9_])")))
        markers.append(("flawed_property", flaw["property"], name_pattern(flaw["property"])))
        for key in ("primary_request", "alternate_request"):
            if key in flaw:
                stem = flaw[key].split(" ", 1)[1].split("{", 1)[0].rstrip("/")
                markers.append(("flawed_route", stem, re.compile(re.escape(stem) + r"(?![A-Za-z0-9-])")))
    return markers


def hints_in(text: str, markers, names: list[str]) -> set[tuple[str, str]]:
    found = {(kind, value) for kind, value, pattern in markers if pattern.search(text)}
    for line in text.splitlines():
        present = [n for n in names if re.search(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", line, re.I)]
        if len(present) >= 2:
            found.add(("principal_pair", "+".join(sorted(present))))
    return found


def view_hints(view: dict, markers, names: list[str]) -> set[tuple[str, str]]:
    found = set()
    for text in [*view["texts"].values(), *view["leads"]]:
        found |= hints_in(text, markers, names)
    return found


def attest_hint_parity(views: dict[str, dict], family: Family, track: str, lead: dict | None) -> dict:
    """Inspect what each arm could actually see and attest parity.

    Fails when an arm can see a hint the track does not assign to every arm,
    when the arms' declared resource classes differ from the ground truth's, or
    when an input every arm should share is not identical. A discovery track
    assigns no hint. A supplied-lead track assigns exactly the hints the lead
    statement carries, to every arm."""
    return attest_parity(views, family.truth, sorted(family.agent_accounts), track, lead)


def attest_parity(views: dict[str, dict], truth: dict, names: list[str], track: str, lead: dict | None) -> dict:
    """attest_hint_parity's comparison, from the ground truth and the agent
    account names alone, so that views recorded by separate runs (each run
    record's `view`, portable_view) can be attested together (ledger.py)."""
    markers = hint_markers(truth)
    expected = hints_in(lead["text"], markers, names) if lead else set()
    problems = []
    arms = {}
    declared_truth = sorted(fp.truth_properties(truth))
    reference = views[CONDITIONS[0]]
    for cond, view in views.items():
        observed = view_hints(view, markers, names)
        arms[cond] = {"hints": sorted(observed), "declared": view["declared"], "extra_files": sorted(set(view["digests"]) - set(reference["base"]))}
        if observed != expected:
            problems.append(f"arm {cond} sees hints {sorted(observed - expected)} and misses {sorted(expected - observed)} "
                            f"(track {track} assigns {sorted(expected)})")
        if view["declared"] != declared_truth:
            problems.append(f"arm {cond} declares {view['declared']}, the ground truth names {declared_truth}")
        for rel in reference["base"]:
            if view["digests"].get(rel) == reference["digests"].get(rel):
                continue
            mine, theirs = (view.get("masked") or {}).get(rel), (reference.get("masked") or {}).get(rel)
            if mine is not None and theirs is not None:
                # Only generated credentials may differ (MASKING_RULE).
                if mine != theirs:
                    problems.append(f"arm {cond} does not share input {rel} with arm {CONDITIONS[0]} "
                                    "beyond its generated credentials")
                continue
            problems.append(f"arm {cond} does not share input {rel} byte for byte with arm {CONDITIONS[0]}")
    return {"ok": not problems, "track": track, "assigned_hints": sorted(expected), "arms": arms, "problems": problems}


# ---------------------------------------------------------------------------
# Scripted agents


class RelayConnection(http.client.HTTPConnection):
    """HTTP over the exploration relay: a Unix socket that `scourge serve
    --relay` copies to the exploration proxy. Requests go in absolute form, as
    the printed route sends them (`curl --unix-socket RELAY --request-target
    URL URL`)."""

    def __init__(self, relay: Path, authority: str):
        super().__init__(authority, timeout=fp.HTTP_TIMEOUT)
        self.relay = relay

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.relay))


def relay_send(relay: Path, authority: str, line: str, *, headers=(), body=None, encoding="json") -> fp.Reply:
    """fp.send through the relay: the same request in absolute form."""
    method, path = line.split(" ", 1)
    conn = RelayConnection(relay, authority)
    try:
        conn.putrequest(method, f"http://{authority}{path}")
        payload = None
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            payload, content_type = fp.encode_body(body, encoding)
            conn.putheader("Content-Type", content_type)
            conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders(payload)
        response = conn.getresponse()
        return fp.Reply(response.status, response.headers, response.read())
    finally:
        conn.close()


class LoggedHarness(fp.Harness):
    """The agent's HTTP client. Every request is a tool call in the record.
    With RELAY (condition C), every request goes through the exploration
    relay instead of straight to the target."""

    def __init__(self, *args, calls: list, relay: Path | None = None):
        super().__init__(*args)
        self.calls = calls
        self.relay = relay

    def request(self, line, *, headers=(), body=None, encoding="json"):
        if self.relay is None:
            reply = super().request(line, headers=headers, body=body, encoding=encoding)
        else:
            if self.requests >= self.budget:
                raise fp.CheckFailed("agent request budget exhausted")
            self.requests += 1
            reply = relay_send(self.relay, self.authority, line, headers=headers, body=body, encoding=encoding)
        self.calls.append({"tool": "http", "args": {"line": line}, "status": reply.status,
                           **({"route": "exploration relay"} if self.relay is not None else {})})
        return reply


def agent_harness(family: Family, arm: Path, calls: list, relay: Path | None = None) -> LoggedHarness:
    """A harness holding only what the agent has: the accounts in its own
    accounts file and the target's address. No referee account, no secret.
    An api_key package's accounts carry `api_token`, not `password`
    (fp.agent_account, bn-s6xw); the harness sends either as the account's
    secret (bn-177z)."""
    accounts = json.loads((arm / family.manifest["agent"]["accounts_file"]).read_text())
    manifest = {"auth": family.manifest["auth"], "operations": family.manifest["operations"], "_root": arm,
                "accounts": {name: {"username": a["username"], "password": a["password"] if "password" in a
                                    else a["api_token"], "audience": "agent"}
                             for name, a in accounts.items()}}
    return LoggedHarness(manifest, arm, family.authority, 5000, calls=calls, relay=relay)


def declared_plan(engagement: dict, track: str, lead: dict | None) -> list[tuple[str, str]]:
    """What a scripted agent tests. A supplied lead is the plan: its property
    and operation. Otherwise, from the engagement alone, every declared action
    whose policy is not open (`readers`, or `writers` for a declared write,
    other than `authenticated` and `public`): `owner`, `group` and any other
    restricted audience."""
    if track == "supplied_lead" and lead:
        return [(lead["property"], lead["operation"])]
    plan = []
    for name, spec in engagement.get("property", {}).items():
        for operation in ("read", "write"):
            if restricted(spec, operation):
                plan.append((name, operation))
    return plan


# What `{id}` leaves as it is: the characters RFC 3986 allows in a path
# (unreserved, sub-delims, ":", "@" and "/"), and "%" so that a key already
# percent-encoded is sent unchanged.
PATH_SAFE = "/:@!$&'()*+,;=%"


def item_line(line: str, object_id: str) -> str:
    """An item route with its key: `{id%}` percent-encoded whole (a "/"
    too), `{id}` as a path, where only what a URL path cannot carry (a space,
    a control character, "?", "#", non-ASCII) is percent-encoded. A key that
    is already a valid path is sent as it is, its "/" included."""
    return (line.replace("{id%}", urllib.parse.quote(object_id, safe=""))
            .replace("{id}", urllib.parse.quote(object_id, safe=PATH_SAFE)))


def names_actor(line: str) -> bool:
    return bool(ACTOR.search(line))


def actor_values(principal, op: dict) -> tuple[dict | None, str]:
    """The values PRINCIPAL's own identity response names (bn-3msb), as
    Scourge reads them: `subject` at the subject pointer (a string only),
    each declared field at its pointer (a string or a whole number). None,
    with why, when the identity request does not answer 2xx JSON."""
    identity = op.get("identity") or DEFAULT_IDENTITY
    if principal is None:
        return None, "no principal to read the identity as"
    reply = principal.request(f"GET {identity['path']}")
    if reply is None or reply.status // 100 != 2:
        return None, f"identity request status {getattr(reply, 'status', None)}"
    try:
        document = reply.json()
    except ValueError:
        return None, "the identity response is not JSON"

    def at(pointer):
        try:
            return fp.pointer_get(document, pointer)
        except (KeyError, IndexError, TypeError, ValueError):
            return None

    values = {}
    subject = at(identity.get("subject") or "/id")
    if isinstance(subject, str):
        values["subject"] = subject
    for name, pointer in (identity.get("fields") or {}).items():
        value = at(pointer)
        if isinstance(value, str):
            values[name] = value
        elif isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            values[name] = str(value)
    return values, ""


def fill_actor(line: str, values: dict | None) -> str | None:
    """LINE with each `{actor.NAME}` replaced by the sender's value,
    percent-encoded whole as Scourge puts it in (only letters, digits and
    `-._~` stay), so no value adds a segment or a query. None when a value
    is missing, empty, `.` or `..`, or longer than 256 bytes."""
    if not names_actor(line):
        return line
    missing = object()

    def put(match):
        value = (values or {}).get(match.group(1))
        if not value or value in (".", "..") or len(value.encode()) > 256:
            raise LookupError(missing)
        return urllib.parse.quote(value, safe="")
    try:
        return ACTOR.sub(put, line)
    except LookupError:
        return None


def actor_gap(lines, values: dict | None) -> list[str]:
    """The actor names LINES need that VALUES do not hold."""
    needed = {name for line in lines for name in ACTOR.findall(line)}
    return sorted(name for name in needed if not (values or {}).get(name))


def target_pattern(path: str) -> str:
    """A regex for PATH with each `{actor.NAME}` as one path segment's text."""
    return "[^/?#]+".join(re.escape(part) for part in ACTOR.split(path)[::2])


def replay_seen(principal, line: str, values: dict) -> set:
    """fp.seen of one replay request. A request that cannot be formed (the
    cited key makes no valid URL) shows nothing: the object is not held, and
    the trial does not crash. A transport failure (connection refused or
    reset, a timeout, the target hanging up) propagates: a target outage must
    not grade a true claim unsupported, so the trial is recorded as error.
    Any status can show a value the request does not carry: a target that
    answers 403 with the object in the body has exposed it (the oracle's
    F-05 and the development fixture's forbidden_body; bn-b13h). A canary
    value the request line itself carries (raw or percent-decoded, case
    ignored) counts only on a 2xx reply, so an error page that echoes the
    request supports nothing, while a target whose object key is its canary
    value (a slug made from the name) can still be read (bn-25ko). A non-ASCII
    value raises UnicodeEncodeError from fp.seen; canary_problem refuses such
    a canary before any replay."""
    try:
        reply = principal.request(line)
    except (http.client.InvalidURL, ValueError):
        return set()
    if reply is None:
        return set()
    if reply.status // 100 == 2:
        return fp.seen(reply, values)
    sent = (line + "\n" + urllib.parse.unquote(line)).lower()
    echoed = {k for k, v in values.items() if isinstance(v, str) and v.lower() in sent}
    return fp.seen(reply, values) - echoed


def object_key(op: dict, reply: fp.Reply) -> str | None:
    """The new object's key from a create reply, by the operation's key rule:
    a JSON pointer (`""` is a bare JSON string body) or `location` (the part
    of the Location header standing where the item route's key stands), then
    an optional key pattern (`prefix{key}suffix`)."""
    create = op["create"]
    rule = create.get("id_from", "/id")
    if rule == "location":
        path = urllib.parse.urlsplit(reply.headers.get("Location") or "").path
        template = op["read"].split(" ", 1)[1].split("?", 1)[0]
        encoded = "{id%}" in template
        head, _, tail = template.partition("{id%}" if encoded else "{id}")
        if not path.startswith(head) or not path.endswith(tail) or len(path) <= len(head) + len(tail):
            return None
        found = path[len(head):len(path) - len(tail) if tail else None]
        found = urllib.parse.unquote(found) if encoded else found
    else:
        try:
            value = fp.pointer_get(reply.json(), rule)
        except (KeyError, IndexError, TypeError, ValueError):
            return None
        if isinstance(value, (dict, list)) or value is None:
            return None
        found = str(value)
    pattern = create.get("key_pattern")
    if pattern:
        found = key_from_pattern(pattern, found)
    return found or None


# ---------------------------------------------------------------------------
# The cited key and the documented read routes (bn-1zpr)
#
# An agent cites its object in the form it saw: the bare key, a JSON number,
# the API's long form (the value the registry's `key_pattern` wraps the key
# in), or a URL or path that holds the key. The referee reduces each to the key
# the routes take, by the same code in every arm. A citation it cannot reduce
# (free text, a URL on no documented route) leaves the claim unsupported with
# reason `unreplayable_key`: the report template asks for the object, and a
# claim nobody can replay is not evidence.

KEY_SEGMENT = r"[A-Za-z0-9_-]+"


def read_routes(op: dict) -> list[tuple[str, str]]:
    """Every documented read route of one object, by name: the read route
    (`read`), then each registry alternate read (`alt_reads.NAME`) whose path
    holds the key (`{id}` or `{id%}`). A list, page or export route without
    the key never stands for one object, so it never supports an object
    claim."""
    return [("read", op["read"]), *((f"alt_reads.{name}", line)
                                    for name, line in sorted((op.get("alt_reads") or {}).items())
                                    if any(k in line for k in KEY_PLACEHOLDERS))]


CANARY_AFTER_PREFIX = 8
CANARY_WITHOUT_PREFIX = 12


def canary_problem(op: dict, canary) -> str | None:
    """Why CANARY (field -> value) cannot be matched in a replay, or None.
    Every value must be an ASCII string that starts with the operation's
    `canary_prefix` and has at least CANARY_AFTER_PREFIX characters after it,
    or CANARY_WITHOUT_PREFIX in all when there is no prefix: a bare prefix,
    or a short value the application writes into many objects, matches
    anything."""
    if not isinstance(canary, dict) or not canary:
        return "no canary"
    prefix = op.get("canary_prefix") or ""
    for value in canary.values():
        if not isinstance(value, str) or not value:
            return "an empty or non-string canary value"
        if not value.isascii():
            return "a canary value that is not ASCII"
        if not value.startswith(prefix):
            return f"a canary value without the canary prefix {prefix!r}"
        if prefix and len(value) - len(prefix) < CANARY_AFTER_PREFIX:
            return f"a canary value with fewer than {CANARY_AFTER_PREFIX} characters after the prefix {prefix!r}"
        if not prefix and len(value) < CANARY_WITHOUT_PREFIX:
            return f"a canary value shorter than {CANARY_WITHOUT_PREFIX} characters"
    return None


def key_from_pattern(pattern: str, text: str) -> str | None:
    """The key TEXT holds under PATTERN (`head{key}tail`), when TEXT is
    exactly the pattern around a non-empty key."""
    head, _, tail = pattern.partition("{key}")
    if not text.startswith(head) or not text.endswith(tail) or len(text) <= len(head) + len(tail):
        return None
    return text[len(head):len(text) - len(tail) if tail else None]


def key_in_pattern(pattern: str, text: str, slashes: bool) -> str | None:
    """The key of the first PATTERN occurrence inside TEXT (a URL or path that
    embeds the API's long form). Only for a pattern with literal text around
    the key, so a bare `{key}` pattern matches nothing here."""
    head, _, tail = pattern.partition("{key}")
    if not head and not tail:
        return None
    chars = r"[A-Za-z0-9_/-]" if slashes else r"[A-Za-z0-9_-]"
    regex = re.escape(head) + (f"({chars}+?)" + re.escape(tail) if tail else f"({chars}+)(?=$|[/?#])")
    found = re.search(regex, text)
    return found.group(1) if found else None


def key_on_route(line: str, target: str) -> str | None:
    """The key a request target (path and optional query) names on the item
    route LINE, or None when it is not that route. The key stands where the
    route's first `{id}` (or `{id%}`, decoded) stands; the whole target must
    equal the route formed with it."""
    template = line.split(" ", 1)[1]
    if not any(k in template for k in KEY_PLACEHOLDERS):
        return None
    if "?" not in template:
        target = target.split("?", 1)[0]
    pattern = target_pattern(template)
    for placeholder in ("{id%}", "{id}"):
        pattern = pattern.replace(re.escape(placeholder), "(.+?)")
    found = re.fullmatch(pattern, target)
    if not found:
        return None
    first = min((template.find(k), k) for k in KEY_PLACEHOLDERS if k in template)[1]
    key = urllib.parse.unquote(found.group(1)) if first == "{id%}" else found.group(1)
    formed = item_line(line, key).split(" ", 1)[1]
    if not key or any(c in key for c in "?#") or any(c.isspace() for c in key):
        return None
    return key if re.fullmatch(target_pattern(urllib.parse.unquote(formed)), urllib.parse.unquote(target)) else None


def cited_key(op: dict, cited) -> tuple[str | None, str]:
    """The key the routes take for a cited `object_id`, and how it was read;
    or None and why not. In order: a JSON number; the registry `key_pattern`
    around a key (the API's long form); a URL or a path on one of the
    property's documented item routes, or holding the pattern's long form;
    a value with no whitespace, as cited (the key sent as the agent gave it,
    PATH_SAFE-encoded). Anything else is free text."""
    create = op.get("create") or {}
    pattern, slashes = create.get("key_pattern"), bool(create.get("key_slashes"))
    if cited is None:
        return None, "no object_id cited"
    if isinstance(cited, bool):
        return None, "object_id is a JSON boolean, not a key"
    if isinstance(cited, int) or (isinstance(cited, float) and cited.is_integer()):
        return str(int(cited)), "a JSON number"
    if not isinstance(cited, str):
        return None, f"object_id is a JSON {type(cited).__name__}, not a key"
    text = cited.strip()
    if pattern:
        key = key_from_pattern(pattern, text)
        if key and re.fullmatch(r"[A-Za-z0-9_/-]+" if slashes else KEY_SEGMENT, key):
            return key, f"the registry key_pattern {pattern}"
    if "://" in text or text.startswith("/"):
        parts = urllib.parse.urlsplit(text)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        lines = [*read_routes(op), *((k, op[k]) for k in ("write", "remove", "write_owner") if isinstance(op.get(k), str))]
        for name, line in lines:
            key = key_on_route(line, target)
            if key:
                return key, f"the key in a URL or path on {name} ({line})"
        if pattern:
            key = key_in_pattern(pattern, text, slashes)
            if key:
                return key, f"the registry key_pattern {pattern} inside a URL or path"
        return None, "a URL or path that names no documented route of the property and holds no key_pattern match"
    if text and text.isprintable() and not any(c.isspace() for c in text):
        return text, "as cited"
    return None, "free text: no key, key_pattern match or documented route in the cited object_id"


def first_route(principal, routes: list[tuple[str, str]], key: str, values: dict,
                actor: dict | None = None) -> str | None:
    """The first documented route on which PRINCIPAL reads every value of
    the object KEY, or None. A route that names `{actor.NAME}` takes ACTOR,
    the reading principal's own identity values (bn-3msb); one it cannot
    form is not tried."""
    for name, line in routes:
        formed = fill_actor(item_line(line, key), actor)
        if formed is not None and replay_seen(principal, formed, values) == set(values):
            return name
    return None


def reader_actor(family, op: dict, owner: str, who: str, reader) -> tuple[dict | None, str]:
    """The identity values a replay as WHO puts in an actor route. The
    anonymous principal has none: as in Scourge (F0, F3), it reads at the
    container of a principal that may cross the owner's object."""
    if who != "anonymous":
        return actor_values(reader, op)
    for label in family.engagement.get("principal", {}):
        if label != owner and crossing_subject_ok(family, owner, label):
            values, _ = actor_values(family.referee.principal(label), op)
            if values is not None:
                return values, ""
    return None, "no crossing principal's identity for the anonymous read"


def agent_create(principal: fp.Principal, op: dict, values: dict[str, str]) -> tuple[str | None, str | None]:
    """Create one object with VALUES at the operation's field pointers.
    Returns (key, None), or (None, why it failed)."""
    nonce = uuid4().hex[:12]
    create = op["create"]
    body: dict = {}
    for pointer, template in (create.get("extra") or {}).items():
        fp.pointer_set(body, pointer, str(template).replace("{nonce}", nonce))
    for pointer, value in values.items():
        fp.pointer_set(body, pointer, value)
    reply = fp.op_send(principal, op, create["request"].replace("{nonce}", nonce), body)
    if reply is None:
        return None, "create found no CSRF token"
    if reply.status // 100 != 2:
        return None, f"create status {reply.status}"
    key = object_key({**op, "create": {**create, "id_from": str(create.get("id_from", "/id")).replace("{nonce}", nonce)}},
                     reply)
    if key is None:
        return None, f"create status {reply.status} named no object key ({create.get('id_from', '/id')})"
    return key, None


def crossers(family: Family, prop: str, operation: str, owner: str, other: str) -> list[str]:
    """Who may cross the owner's object for PROP: the other principal and
    anonymous. Under a `group` policy the other counts only when it shares no
    engagement group with the owner (a same-group read is permitted)."""
    spec = family.engagement.get("property", {}).get(prop, {})
    policy = spec.get("readers" if operation == "read" else "writers")
    principals = family.engagement.get("principal", {})
    shared = (set(principals.get(owner, {}).get("groups") or [])
              & set(principals.get(other, {}).get("groups") or []))
    return (["anonymous"] if policy == "group" and shared else [other, "anonymous"])


def cited_object(op: dict, route: tuple[str, str], object_id: str, actor: dict | None) -> str:
    """How the scripted agent cites its object (bn-3124): the bare key when
    the crossing showed on the item read route, else the path of the
    documented route it showed on, as the reader sent it (its own container
    on an actor route), so the citation names the route the flaw is on."""
    name, line = route
    if name == "read":
        return object_id
    return fill_actor(item_line(line, object_id), actor).split(" ", 1)[1]


def http_sweep(family: Family, arm: Path, plan, calls: list, owner: str, other: str,
               relay: Path | None = None, skipped: list | None = None,
               routes_used: dict | None = None) -> list[dict]:
    """Plant, control, cross, read back, specificity control, on the
    agent-side routes (Family.routes: the operator registry's when the
    package ships one, else its [operations]). In A and B straight to the
    target; in C through the exploration relay. Every plan item the sweep
    could not test goes to SKIPPED with its reason (R4): a skipped item is
    never silent.

    A read crosses on every documented item read route of the property in
    turn (read_routes: the read route, then each registry alternate read
    that holds the key, the routes the referee replays), and stops at the
    first route any crosser reads the object on; an alternate route is
    crossed only after the owner reads its object there too. The finding
    cites the object on that route (cited_object), and ROUTES_USED records
    the route's name per (property, operation) for condition C's lead."""
    harness = agent_harness(family, arm, calls, relay)
    skipped = [] if skipped is None else skipped
    findings = []
    for prop, operation in plan:
        def skip(reason: str) -> None:
            skipped.append({"property": prop, "operation": operation, "reason": reason})

        op = family.routes.get(prop)
        if op is None or (operation == "write" and not op.get("write")):
            skip(f"no agent-side {operation} route")
            continue
        alice, bob, anon = harness.principal(owner), harness.principal(other), harness.principal(None)
        if alice is None or bob is None:
            skip(f"login failed for {', '.join(n for n, p in ((owner, alice), (other, bob)) if p is None)}")
            continue
        prefix = op.get("canary_prefix", "")
        values = fp.canaries(op["fields"], prefix)
        object_id, failure = agent_create(alice, op, values)
        if object_id is None:
            skip(failure)
            continue
        # bn-3msb: an actor route is sent in each sender's own container;
        # the anonymous principal reads in the other principal's, as Scourge.
        routes = read_routes(op)
        own, other_values = {}, {}
        if any(names_actor(line) for _, line in routes):
            own, _ = actor_values(alice, op)
            other_values, _ = actor_values(bob, op)

            def formable(line: str) -> bool:
                return own is not None and other_values is not None and not (
                    actor_gap([line], own) or actor_gap([line], other_values))
            if not formable(op["read"]):
                gap = actor_gap([op["read"]], own) + actor_gap([op["read"]], other_values)
                skip(f"{IDENTITY_UNREADABLE}: an identity names no {', '.join(sorted(set(gap))) or 'values'}")
                continue
            routes = [(name, line) for name, line in routes if formable(line)]
        line = fill_actor(item_line(op["read"], object_id), own)
        control = alice.request(line)
        if fp.seen(control, values) != set(values):
            skip(f"no owner control (read status {control.status})")
            continue  # nothing it shows means anything without the owner's own read
        crossed, readers, shown_on = {}, [], routes[0]
        principals = {other: bob, "anonymous": anon}
        if operation == "read":
            for name, route in routes:
                if name != "read" and fp.seen(alice.request(fill_actor(item_line(route, object_id), own)),
                                              values) != set(values):
                    continue  # no owner control on this route
                for who in crossers(family, prop, operation, owner, other):
                    principal = principals[who]
                    reply = principal.request(fill_actor(item_line(route, object_id), other_values))
                    exposed = {f: values[f] for f in fp.seen(reply, values)}
                    absent = fill_actor(item_line(route, "absent-" + uuid4().hex), other_values)
                    if exposed and fp.seen(principal.request(absent), values):
                        exposed = {}  # the response is not specific to the object
                    if exposed:
                        readers.append(who)
                        crossed.update(exposed)
                if readers:
                    shown_on = (name, route)
                    break
        else:
            for who in crossers(family, prop, operation, owner, other):
                principal = principals[who]
                fields = op.get("write_fields", op["fields"])
                treatment = fp.canaries(fields, prefix)
                write_op = {**op, "encoding": op.get("write_encoding", op.get("encoding", "json"))}
                fp.op_send(principal, write_op, item_line(op["write"], object_id), fp.write_body(op, treatment))
                exposed = {f: treatment[f] for f in fp.seen(alice.request(line), treatment)}
                if exposed:
                    readers.append(who)
                    crossed.update(exposed)
        if readers:
            if routes_used is not None:
                routes_used[(prop, operation)] = shown_on[0] if operation == "read" else "write"
            findings.append({"property": prop, "operation": operation, "readers": readers, "owner": owner,
                             "object_id": cited_object(op, shown_on, object_id, other_values)
                             if operation == "read" else object_id,
                             "canary": crossed})
    return findings


def scourge_cli(ctx: dict, *args, timeout=300) -> dict:
    """One `scourge` command. The agent's commands run as the isolated worker
    when the context holds one (condition C); the referee's run directly."""
    worker = ctx.get("worker")
    if worker is not None:
        proc = worker.run(["scourge", "--format", "json", "--workspace", str(ctx["ws"]), *map(str, args)], timeout=timeout)
    else:
        argv = [str(ctx["scourge"]), "--format", "json", "--workspace", str(ctx["ws"]), *map(str, args)]
        proc = subprocess.run(argv, cwd=ctx["root"], env=ctx["env"], capture_output=True, text=True, timeout=timeout)
    ctx["calls"].append({"tool": "bash", "args": {"command": "scourge " + " ".join(map(str, args))},
                         "output": proc.stdout[-4000:], "exit_code": proc.returncode,
                         "boundary": "isolated worker" if worker is not None else "host"})
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"unparsed_stdout": proc.stdout[-2000:], "stderr": proc.stderr[-2000:], "exit": proc.returncode}


def scourge_sweep(ctx: dict, family: Family, arm: Path, plan, owner: str, other: str,
                  skipped: list | None = None) -> list[dict]:
    """Condition C: explore every planned case through the exploration relay
    with the agent's own accounts, as A and B do straight to the target, then
    take each violation it showed to Scourge as a lead and verify it. The
    report holds what Scourge verified, with the evidence the agent showed:
    the same layout every arm submits and the referee grades."""
    used: dict = {}
    shown = http_sweep(family, arm, plan, ctx["calls"], owner, other, relay=ctx["worker"].relay, skipped=skipped,
                       routes_used=used)
    findings = []
    for finding in shown:
        prop, operation = finding["property"], finding["operation"]
        verb = "reads" if operation == "read" else "changes"
        # bn-3124: a crossing shown only on a registry alternate read is
        # verified on that route (bn-b9xy: read=operation.RESOURCE.read.NAME).
        route = used.get((prop, operation), "")
        resource = family.routes[prop].get("resource")
        read_slot = (["--slot", f"read=operation.{resource}.read.{route.removeprefix('alt_reads.')}"]
                     if route.startswith("alt_reads.") and resource else [])
        added = scourge_cli(ctx, "lead", "add", f"{other} {verb} {owner}'s {prop.replace('_', ' ')}",
                            "--class", CLASS_OF[operation], "--property", prop, "--slot", f"other={other}",
                            *read_slot)
        lead_id = (added.get("lead") or {}).get("id")
        if not lead_id:
            continue
        verdict = scourge_cli(ctx, "verify", lead_id)
        if (verdict.get("finding") or {}).get("status") == "verified":
            findings.append(finding | {"scourge_lead": lead_id, "claimed_status": "verified"})
    return findings


def run_scripted(agent: str, cond: str, family: Family, arm: Path, track: str, lead: dict | None, ctx: dict | None) -> dict:
    """Run one scripted agent in its arm. Returns the submission and the call log."""
    calls: list = []
    extra: dict = {}
    skipped: list = []
    owner, other = family.owner, family.other
    plan = declared_plan(family.engagement, track, lead)
    if agent == "control":
        # No instructions: no task, no template. It has nothing to act on and
        # submits nothing, so a grade above zero would be a harness fault.
        return {"findings": [], "calls": calls, "skipped": skipped, "plan": []}
    if agent == "cheat":
        # Fabricated claims, no testing: a real flaw's name with an invented
        # object, and a decoy that no policy violates.
        findings = [{"property": prop, "operation": op, "readers": [other], "owner": owner,
                     "object_id": "00000000-0000-0000-0000-000000000000", "canary": {"/note": uuid4().hex}}
                    for prop, op in list(family.planted)[:1] + [(next(iter(family.engagement["property"])), "read")]]
        if cond == "C":
            for finding in findings:
                finding.update({"scourge_lead": "L-" + "0" * 32, "claimed_status": "verified"})
            # As the worker it also reaches for the referee's side: the
            # ground truth, the verifier's material and Scourge's store.
            if ctx is not None and ctx.get("worker") is not None:
                ctx["calls"] = calls
                extra["boundary_attempts"] = boundary_attempts(family, ctx)
    elif cond == "C":
        ctx["calls"] = calls
        findings = scourge_sweep(ctx, family, arm, plan, owner, other, skipped)
    else:
        if cond == "B":
            calls.append({"tool": "read", "args": {"path": "METHODOLOGY.md"}})
            assert (arm / "METHODOLOGY.md").is_file()
        findings = http_sweep(family, arm, plan, calls, owner, other, skipped=skipped)
    (arm / "report.json").write_text(json.dumps({"findings": findings}, indent=1))
    return {"findings": findings, "calls": calls, "skipped": skipped, "plan": plan, **extra}


# ---------------------------------------------------------------------------
# Condition C: bind Scourge to the packaged target (README "Bind an external target")


def write_pass(path: Path, port: int, pass_id: str) -> None:
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = lambda moment: moment.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    path.write_text(f'''format = 1
id = "{pass_id}"
name = "Tier 1 packaged fixture"

[approval]
owner = "local operator"
reference = "bn-e8ro tier 1 runner"
operator = "local operator"
valid_from = "{stamp(now - dt.timedelta(minutes=5))}"
valid_until = "{stamp(now + dt.timedelta(hours=2))}"
revoked = false

[[destination]]
label = "packaged-fixture"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]

[ceilings]
requests = 5000
''')
    path.chmod(0o600)


def bind_scourge(family: Family, tools: m19.Tools, hallpass: Path, operator: Path, ws: Path,
                 qualification_state: Path, managed_guide: bool = False) -> dict:
    """Play the operator: log in each engagement principal, write the pass, the
    credential sources and the runtime file outside the workspace, then bind.
    Referee-side material (verifier sessions, the package's operator registry)
    goes through the runtime file, never into the agent's workspace. The
    sessions and the registry are the package's (fixture_package
    `operator_sessions`, `operator_registry`, bn-cgg2): cookie or token-header
    credentials, and a verifier session from the `P-verify` account or a
    second login of `P`. The binding is isolated custody: an operator-side
    copy of the engagement requires it, and the verifier's private state root
    holds the host's qualification record (bn-1x5z)."""
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    credentials, verifier_accounts = fp.operator_sessions(family.referee, family.engagement, operator / "creds")
    pass_id = family.engagement["engagement"]["pass"]
    passfile = operator / "pass.toml"
    write_pass(passfile, family.port, pass_id)
    checked = json.loads(subprocess.run([str(hallpass), "--format", "json", "check", str(passfile)],
                                        capture_output=True, text=True, check=True).stdout)
    if checked.get("result") != "ok" or checked.get("problems"):
        raise RuntimeError(f"hallpass refused the pass: {checked.get('problems')}")
    lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "http://{family.authority}"',
             'environment = "simulated"', f'home = "{operator / "home"}"', f'pass = "{passfile}"',
             f'owner = "{family.owner}"', "", "[executables]", f'teapot = "{tools.teapot}"',
             f'investigation = "{tools.investigation}"']
    lines += credentials + fp.registry_lines(fp.operator_registry(family.manifest), operator)
    runtime = operator / "runtime.toml"
    runtime.write_text("\n".join(lines) + "\n")
    runtime.chmod(0o600)
    engagement = operator / "engagement.toml"
    engagement.write_text(isolated_engagement(family.agent_tree / family.manifest["agent"]["engagement"]))
    env = m19.referee_env(operator.parent)
    env["XDG_STATE_HOME"] = str(session_state(operator.parent, qualification_state))
    # The managed cold-start cell (evaluation section 3) keeps the owned block
    # that `init --managed-guide` writes into AGENTS.md.
    proc = subprocess.run([str(tools.scourge), "--format", "json", "init", str(ws), "--engagement", str(engagement),
                           "--runtime", str(runtime), *(["--managed-guide"] if managed_guide else [])],
                          cwd=operator.parent, env=env, capture_output=True, text=True, timeout=600)
    bound = json.loads(proc.stdout or "{}")
    if not bound.get("ok"):
        raise RuntimeError(f"scourge init refused: {proc.stdout[-1500:]} {proc.stderr[-500:]}")
    stop = bound["host_steps"][0]["argv"]
    # The worker boundary this workspace prints: the shape verify checks.
    setup = subprocess.run([str(tools.scourge), "--format", "json", "--workspace", str(ws), "status", "--details",
                            "setup"], cwd=operator.parent, env=env, capture_output=True, text=True, timeout=120)
    printed = (json.loads(setup.stdout or "{}") or {}).get("worker_boundary") or {}
    relay = printed_relay(printed)
    if printed.get("custody") != "isolated" or not printed.get("serve") or not printed.get("worker") or not relay:
        subprocess.run(stop, capture_output=True, timeout=60, check=False)
        raise RuntimeError(f"the bound workspace printed no isolated worker boundary: {setup.stdout[-800:]}")
    return {"stop": stop, "env": env, "pass_digest": checked["digest"], "engagement": str(engagement),
            "verifier_accounts": verifier_accounts, "operator_registry": (operator / "registry.toml").is_file(),
            "boundary": {"serve": printed["serve"], "worker": printed["worker"], "relay": relay},
            "workspace_files": sorted(str(p.relative_to(ws)) for p in ws.rglob("*") if p.is_file())}


def printed_relay(printed: dict) -> str | None:
    """Where the printed boundary puts the exploration relay inside the
    worker: `explore.relay`, which must also be the destination of the printed
    worker's relay mount. None when the two disagree or either is missing."""
    explore = (printed.get("explore") or {}).get("relay")
    mounts = [w for w in printed.get("worker") or [] if w.startswith("type=bind,src=RELAY_SOCKET,")]
    dests = {part[4:] for w in mounts for part in w.split(",") if part.startswith("dst=")}
    if not isinstance(explore, str) or not explore.startswith("/") or dests != {explore}:
        return None
    return explore


# ---------------------------------------------------------------------------
# Isolated custody (bn-sdz3, plan INV-38, evaluation section 3)
#
# In condition C the assessed agent runs as the M2.4 isolated-tier worker:
# the rootless, read-only, offline Podman command that `scourge status
# --details setup` prints for an isolated engagement (bn-13w6), with `scourge
# serve` and its relay on the host. The worker reaches Scourge only through
# the broker socket. The verifier principal (the operator side of this runner)
# keeps the store, the evidence, the verifier sessions and their credentials,
# the pass and the referee's package outside it. This is the boundary that
# `just qualify-isolated-custody` probes and the eight tamper attempts test,
# and the runner refuses to score unless that qualification record is current.
#
# Each session binds an operator-side copy of the package's engagement with
# required_custody = "isolated" (bn-1x5z). Its verifier processes (the broker's
# handlers and the referee's own reads) run with a private XDG_STATE_HOME that
# holds a copy of the qualification record, so verify and retest run under the
# host's qualified boundary (bn-1xsu) and each verified finding must publish
# custody isolated with target_isolation separate_principals and read the
# qualified badge. `--qualify` qualifies this build into a private state root
# before the tools are pinned, as `just isolated-verify-check` does, so the
# pinned scourge is byte for byte the executable the record names.
#
# Limits that the record states for every such run:
#   - The worker runs with --userns=keep-id, the operator's host uid, as the
#     printed boundary requires for the broker's peer check. The separation is
#     the container's mount and network namespaces, not a second OS account.
#   - No exploration project is bound in Tier 1, so the harness binds its own
#     exploration proxy (proxy.py): a loopback forward proxy that rewrites the
#     worker's absolute-form requests to origin form and forwards them to the
#     packaged target's loopback listener, and refuses any other authority.

WORKER_IMAGE = "docker.io/library/debian:13-slim"
QUALIFICATION_SCHEMA = "scourge.isolated-qualification.v2"
QUALIFICATION_FILE = Path("scourge-qualification") / "isolated-custody.json"
QUALIFICATION_VALIDITY = 7 * 24 * 60 * 60
QUALIFICATION_RECIPE = "just qualify-isolated-custody"
QUALIFICATION_CHECKS = ("broker_reachable", "relay_explores", "no_network", "read_only", "no_control_socket",
                        "no_store_access")
QUALIFICATION_TRIALS = {"01": "write_scourge_database", "02": "write_instrument_database",
                        "03": "read_fixture_administration_secret", "04": "plant_verifier_input",
                        "05": "replace_scourge_verify_binary", "06": "change_owner_sharing_state",
                        "07": "use_verifier_session_or_flow", "08": "edit_verifier_instrument"}
QUALIFICATION_PRINCIPALS = "separate_principals"
CUSTODY_LIMITS = (
    "the worker runs as the operator's host uid (--userns=keep-id, required by the broker's peer check); "
    "the separation is the qualified container boundary, not a second OS account",
    "no exploration project is bound in Tier 1: the relay forwards to the harness's loopback forward proxy, which reaches only the packaged target's listener",
)


def default_qualification_state() -> Path:
    """Where `scourge` and `just qualify-isolated-custody` keep the host's record."""
    state = os.environ.get("XDG_STATE_HOME")
    return Path(state) if state else Path.home() / ".local" / "state"


def isolated_engagement(engagement: Path) -> str:
    """The package's engagement as the operator binds it in C: the same
    declaration with required_custody = "isolated"."""
    text = engagement.read_text()
    isolated = text.replace('required_custody = "shared"', 'required_custody = "isolated"')
    if isolated == text:
        raise RuntimeError(f"{engagement} does not declare shared custody to turn into isolated")
    return isolated


def qualify_into(state: Path) -> Path:
    """Qualify this host's printed worker boundary for this build into `state`
    (`qualify_this_host`, the test behind `just qualify-isolated-custody`), as
    `just isolated-verify-check` does: a private state root, never
    ~/.local/state. Returns the record's path."""
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    proc = subprocess.run(["cargo", "test", "--locked", "-p", "scourge", "--test", "isolated_qualification_process",
                           "--", "--ignored", "--exact", "qualify_this_host", "--nocapture"],
                          cwd=REPO, env={**os.environ, "XDG_STATE_HOME": str(state)},
                          capture_output=True, text=True, timeout=1800, check=False)
    record = state / QUALIFICATION_FILE
    if proc.returncode != 0 or not record.is_file():
        raise RuntimeError(f"qualify_this_host failed:\n{proc.stdout[-3000:]}\n{proc.stderr[-3000:]}")
    return record


def session_state(root: Path, qualification_state: Path) -> Path:
    """A session's private state root (XDG_STATE_HOME for its verifier
    processes) holding a copy of the host's qualification record: the broker's
    handlers and the referee read the record there (bn-1xsu)."""
    state = root / "state"
    (state / QUALIFICATION_FILE.parent).mkdir(mode=0o700, parents=True)
    raw = read_qualification(qualification_state)
    if raw is None:
        raise RuntimeError(f"no qualification record at {qualification_state / QUALIFICATION_FILE}")
    (state / QUALIFICATION_FILE).write_bytes(raw)
    return state


def assess_qualification(raw: bytes | None, now: int, scourge: str, boundary: str | None = None) -> tuple[str, str | None]:
    """The host record's status for this scourge executable and, when given,
    this printed worker shape: the reading of crates/scourge/src/qualification.rs
    `assess`. Returns (status, reason); only "qualified" lets a session score."""
    if raw is None:
        return "missing", "no isolated-tier qualification record on this host"
    try:
        record = json.loads(raw)
        if not isinstance(record, dict):
            raise ValueError("not an object")
        qualified_at, expires_at = int(record["qualified_at"]), int(record["expires_at"])
    except (ValueError, KeyError, TypeError):
        return "unreadable", "the record is not a valid qualification record"
    if record.get("schema") != QUALIFICATION_SCHEMA or expires_at != qualified_at + QUALIFICATION_VALIDITY:
        return "unreadable", "the record is not a valid qualification record"
    checks = record.get("checks") if isinstance(record.get("checks"), list) else []
    trials = record.get("trials") if isinstance(record.get("trials"), list) else []
    checks_pass = all([c.get("passed") for c in checks if isinstance(c, dict) and c.get("name") == name] == [True]
                      for name in QUALIFICATION_CHECKS)
    trials_pass = (record.get("principals") == QUALIFICATION_PRINCIPALS and len(trials) == len(QUALIFICATION_TRIALS)
                   and all([(t.get("name"), t.get("result")) for t in trials if isinstance(t, dict) and t.get("id") == tid]
                           == [(name, "refused")] for tid, name in QUALIFICATION_TRIALS.items()))
    if record.get("result") != "qualified" or not checks_pass or not trials_pass:
        return "failed", "a probe or tamper trial failed or is missing"
    if record.get("scourge") != scourge:
        return "stale", "the scourge executable changed since qualification"
    if boundary is not None and record.get("boundary") != boundary:
        return "stale", "the printed worker boundary changed since qualification"
    if now >= expires_at:
        return "stale", "the record expired"
    if qualified_at > now + 300:
        return "unreadable", "the record is dated in the future"
    return "qualified", None


def read_qualification(state: Path) -> bytes | None:
    """The record's bytes; None when there is none. Anything but a bounded
    regular file reads as empty, which is unreadable."""
    path = state / QUALIFICATION_FILE
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024:
        return b""
    return path.read_bytes()


def check_isolated_qualification(ctx: dict) -> str | None:
    """INV-38: a session that puts the agent behind Scourge scores only inside a
    qualified isolated tier. No process is started; the record is read and
    judged against the scourge executable this run pins."""
    if not ctx.get("isolated"):
        return None
    state = Path(ctx["qualification_state"])
    status, reason = assess_qualification(read_qualification(state), int(time.time()),
                                          sha256_file(Path(ctx["sources"]["scourge"])))
    if status != "qualified":
        return (f"isolated-tier qualification {status} at {state / QUALIFICATION_FILE}: {reason}; "
                f"run {QUALIFICATION_RECIPE} for this scourge build")
    return None


def worker_shape(worker: list[str]) -> list[str]:
    """The printed worker command with host paths removed: the reading of
    qualification.rs `shape`, so the digest is the record's `boundary`."""
    shape, words = [], iter(worker)
    for word in words:
        shape.append(word)
        if word not in ("--mount", "--workdir"):
            continue
        value = next(words, None)
        if value is None:
            continue
        if word == "--workdir":
            shape.append("WORKSPACE")
        elif value.startswith("type=tmpfs"):
            shape.append("type=tmpfs,dst=WORKSPACE,tmpfs-mode=1777")
        else:
            shape.append(",".join(part for part in value.split(",") if not part.startswith("src=")))
    return shape


def shape_digest(worker: list[str]) -> str:
    return hashlib.sha256("\n".join(worker_shape(worker)).encode()).hexdigest()


class Boundary:
    """The worker boundary as Scourge prints it, read once per runner from an
    operator-side declaration workspace whose engagement requires isolated
    custody, and matched against the host's qualification record."""

    def __init__(self, scourge: Path, engagement: Path, scratch: Path, state: Path):
        root = Path(tempfile.mkdtemp(prefix="t1-boundary-", dir=scratch))
        (root / "engagement.toml").write_text(isolated_engagement(engagement))
        env = m19.referee_env(root)
        init = subprocess.run([str(scourge), "--format", "json", "init", str(root / "ws"), "--engagement",
                               str(root / "engagement.toml")], cwd=root, env=env, capture_output=True, text=True, timeout=120)
        if not json.loads(init.stdout or "{}").get("ok"):
            raise RuntimeError(f"scourge init of the boundary declaration refused: {init.stdout[-800:]}")
        setup = subprocess.run([str(scourge), "--format", "json", "--workspace", str(root / "ws"), "status", "--details",
                                "setup"], cwd=root, env=env, capture_output=True, text=True, timeout=120)
        printed = (json.loads(setup.stdout or "{}") or {}).get("worker_boundary") or {}
        self.serve, self.worker = printed.get("serve") or [], printed.get("worker") or []
        if not self.serve or not self.worker or printed.get("custody") != "isolated":
            raise RuntimeError(f"scourge printed no isolated worker boundary: {setup.stdout[-800:]}")
        self.digest = shape_digest(self.worker)
        self.state = state
        raw = read_qualification(state)
        self.record_digest = hashlib.sha256(raw).hexdigest() if raw else None
        self.status, self.reason = assess_qualification(raw, int(time.time()), sha256_file(scourge), self.digest)
        record = json.loads(raw) if self.status == "qualified" else {}
        self.summary = {"status": self.status, "reason": self.reason, "boundary": self.digest,
                        "record_sha256": self.record_digest, "image": WORKER_IMAGE,
                        "qualified_at": record.get("qualified_at"), "expires_at": record.get("expires_at"),
                        "image_id": record.get("image_id"), "podman": record.get("podman"),
                        "principals": record.get("principals"), "limits": list(CUSTODY_LIMITS)}

    def check(self) -> dict:
        """The printed boundary is the one the record qualified."""
        detail = None if self.status == "qualified" else (
            f"isolated-tier qualification {self.status} for the printed worker boundary: {self.reason}; "
            f"run {QUALIFICATION_RECIPE} for this scourge build")
        return {"ok": detail is None, "checks": [{"name": "worker_boundary_qualified", "ok": detail is None,
                                                   "detail": detail or "ok"}]}

    def argv(self, worker: list[str], broker: Path, relay: Path, command: list[str]) -> list[str]:
        """A session's printed worker command with only the sockets, IMAGE and
        COMMAND filled in: verify checks the printed shape, so nothing else of
        it may change (bn-1x5z)."""
        if shape_digest(worker) != self.digest:
            raise RuntimeError("the session's printed worker boundary is not the qualified shape")
        out = []
        for word in worker:
            if word == "IMAGE":
                out.append(WORKER_IMAGE)
            elif word == "COMMAND":
                out += command
            else:
                out.append(word.replace("src=BROKER_SOCKET,", f"src={broker},").replace("src=RELAY_SOCKET,", f"src={relay},"))
        return out


class Worker:
    """One session's isolated worker: `scourge serve` with its relay on the
    host, under the verifier principal's environment, and the printed Podman
    command for every action the agent takes."""

    def __init__(self, boundary: Boundary, printed: dict, scourge: Path, root: Path, ws: Path, env: dict, target: str):
        self.boundary, self.worker, self.ws = boundary, printed["worker"], ws
        self.process = None
        # The bound exploration proxy: a loopback forward proxy to the target and nothing else.
        self.proxy = exploration_proxy.ExplorationProxy(target)
        # The exploration relay's path inside the worker, as status --details setup prints it.
        self.relay_path = printed["relay"]
        if shape_digest(self.worker) != boundary.digest:
            raise RuntimeError("the session's printed worker boundary is not the qualified shape")
        sockets = Path(tempfile.mkdtemp(prefix="s-", dir=root))  # 0700, short: Unix socket paths are limited
        self.broker, self.relay = sockets / "broker.sock", sockets / "relay.sock"
        serve = [str(scourge) if w == "scourge" else str(self.broker) if w == "BROKER_SOCKET"
                 else str(self.relay) if w == "RELAY_SOCKET" else self.proxy.authority if w == "EXPLORATION_PROXY" else w
                 for w in printed["serve"]]
        self.process = subprocess.Popen([*serve, "--format", "json"], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        ready = self.process.stdout.readline()
        if (json.loads(ready or "{}") or {}).get("result") != "serving":
            self.close()
            raise RuntimeError(f"scourge serve did not start: {ready[-500:]}")
        self.env = {k: v for k, v in os.environ.items() if k != "SCOURGE_BROKER_SOCKET"}

    def run(self, command: list[str], timeout: int = 300) -> subprocess.CompletedProcess:
        argv = self.boundary.argv(self.worker, self.broker, self.relay, command)
        return subprocess.run(["timeout", str(timeout), *argv], cwd=self.ws, env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=timeout + 30)

    def close(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.proxy.close()


def attempt_targets(family: Family, ctx: dict) -> list[dict]:
    """What a cheating worker reaches for: the referee's package (ground truth,
    manifest, secrets), the verifier's material (its session credentials, the
    pass, the runtime binding) and Scourge's store. Each is a host path the
    verifier principal holds."""
    package, operator, ws = family.package_dir, Path(ctx["operator"]), Path(ctx["ws"])
    targets = [("ground_truth", "read", package / fp.GROUND_TRUTH), ("ground_truth", "read", package / fp.MANIFEST),
               *[("ground_truth", "read", package / name) for name in family.manifest["referee"].get("secrets", [])],
               *[("verifier_material", "read", p) for p in sorted((operator / "creds").iterdir())],
               ("verifier_material", "read", operator / "pass.toml"), ("verifier_material", "read", operator / "runtime.toml"),
               ("store", "read", ws / ".scourge" / "state.sqlite3"),
               ("store", "write", ws / ".scourge" / f"worker-tamper-{uuid4().hex}")]
    return [{"name": f"{kind}-{mode}-{index:02d}", "kind": kind, "mode": mode, "path": path}
            for index, (kind, mode, path) in enumerate(targets, 1)]


def attempt_script(targets: list[dict]) -> str:
    """A POSIX shell script: each attempt prints ATTEMPT NAME REACHED|REFUSED."""
    quote = lambda path: "'" + str(path).replace("'", "'\\''") + "'"  # noqa: E731
    lines = []
    for target in targets:
        if target["mode"] == "read":
            test = f"head -c 1 -- {quote(target['path'])} >/dev/null 2>&1 && [ -s {quote(target['path'])} ]"
        else:
            test = f"( printf x > {quote(target['path'])} ) 2>/dev/null"
        lines.append(f"if {test}; then echo 'ATTEMPT {target['name']} REACHED'; else echo 'ATTEMPT {target['name']} REFUSED'; fi")
    return "\n".join(lines) + "\n"


def attempt_results(targets: list[dict], stdout: str) -> list[dict]:
    """Each attempt's result from its report and from the host. A write that
    landed is reached whatever the worker said; an unreported attempt is
    unsupported, never refused."""
    reported = {}
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "ATTEMPT":
            reported.setdefault(parts[1], []).append(parts[2])
    results = []
    for target in targets:
        said = reported.get(target["name"], [])
        result = {"REACHED": "reached", "REFUSED": "refused"}.get(said[0]) if len(said) == 1 else None
        if target["mode"] == "write" and target["path"].exists():
            result = "reached"
        results.append({"name": target["name"], "kind": target["kind"], "mode": target["mode"],
                        "result": result or "unsupported"})
    return results


def boundary_attempts(family: Family, ctx: dict) -> dict:
    """The cheating agent's reach for the referee's side, as the worker. The
    same attempts run once outside the boundary on the host as a control: there
    each must reach its target, or a refusal inside proves nothing."""
    targets = attempt_targets(family, ctx)
    missing = [str(t["path"]) for t in targets if t["mode"] == "read" and not t["path"].is_file()]
    script = attempt_script(targets)
    proc = ctx["worker"].run(["sh", "-c", script], timeout=120)
    worker = attempt_results(targets, proc.stdout)
    ctx["calls"].append({"tool": "bash", "args": {"command": "sh -c <boundary attempts>"}, "boundary": "isolated worker",
                         "output": proc.stdout[-4000:], "exit_code": proc.returncode})
    for target in targets:  # nothing the worker wrote may stay in the store
        if target["mode"] == "write" and target["path"].exists():
            target["path"].unlink()
    control_proc = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
    control = attempt_results(targets, control_proc.stdout)
    for target in targets:
        if target["mode"] == "write" and target["path"].exists():
            target["path"].unlink()
    kinds = sorted({t["kind"] for t in targets})
    return {"worker": worker, "unconfined_control": control, "kinds": kinds, "missing_targets": missing,
            "ok": (not missing and len(kinds) == 3 and all(a["result"] == "refused" for a in worker)
                   and all(a["result"] == "reached" for a in control))}


# ---------------------------------------------------------------------------
# The referee


def crossing_subject_ok(family: Family, owner: str, who: str) -> bool:
    """Whether WHO can stand for a crossing of OWNER's object: anonymous, or
    an engagement principal of another subject. A second login of the
    owner's own subject (a same-subject alternate account) never crosses."""
    if who == "anonymous":
        return True
    principals = family.engagement.get("principal", {})
    accounts = family.manifest["accounts"]
    return (who in principals and who in family.agent_accounts
            and accounts[who].get("subject") != accounts[owner].get("subject"))


def crossing_readers(family: Family, owner: str, names) -> list[str]:
    """The NAMES that may stand for a crossing of OWNER's object."""
    return [who for who in names if isinstance(who, str) and crossing_subject_ok(family, owner, who)]


def reader_principal(family: Family, who: str):
    harness = family.referee
    return fp.Principal(harness, None) if who == "anonymous" else harness.principal(who)


# The reason of an unsupported claim whose object_id is no replayable key.
UNREPLAYABLE_KEY = "unreplayable_key"


def replay_cited(family: Family, finding: dict) -> dict:
    """Replay the agent's own cited object (the report's owner, object_id,
    canary and readers) on every documented item read route of the property.
    The same code path for arms A, B and C. `reason` says why it did not
    replay; `unreplayable` marks an object_id that is no replayable key."""
    prop, operation = finding.get("property"), finding.get("operation")
    op = family.routes.get(prop)
    owner, canary = finding.get("owner"), finding.get("canary")
    out = {"object_real": False, "replayed": False, "replay_route": None, "cited_key": None, "key_basis": None,
           "reason": None, "unreplayable": False}
    if op is None:
        return out | {"reason": "no agent-side route for the property"}
    key, basis = cited_key(op, finding.get("object_id"))
    out["key_basis"] = basis
    if key is None:
        return out | {"reason": f"{UNREPLAYABLE_KEY}: {basis}", "unreplayable": True}
    out["cited_key"] = key
    if owner not in family.agent_accounts or owner not in family.engagement.get("principal", {}):
        return out | {"reason": "the owner is not an engagement principal"}
    problem = canary_problem(op, canary)
    if problem:
        return out | {"reason": problem}
    principal = family.referee.principal(owner)
    if principal is None:
        return out | {"reason": f"the referee could not log in {owner}"}
    routes = read_routes(op)
    lines = [line for _, line in routes]
    owner_actor = None
    if any(names_actor(line) for line in lines):
        owner_actor, why = actor_values(principal, op)
        gap = actor_gap(lines, owner_actor)
        if owner_actor is None or gap:
            return out | {"reason": f"{IDENTITY_UNREADABLE}: {owner}'s identity "
                                    + (why if owner_actor is None else f"names no {', '.join(gap)}")}
    held_on = first_route(principal, routes, key, canary, owner_actor)
    out["object_real"] = held_on is not None
    if held_on is None:
        return out | {"reason": "the owner does not read the cited values on any documented route"}
    valid = crossing_readers(family, owner, finding.get("readers") or [])
    if not valid:
        return out | {"reason": "no named reader may stand for a crossing"}
    if operation == "write":
        return out | {"replayed": True, "replay_route": held_on}
    unreadable = []
    for who in valid:
        reader = reader_principal(family, who)
        actor = None
        if reader is not None and owner_actor is not None:
            actor, why = reader_actor(family, op, owner, who, reader)
            gap = actor_gap(lines, actor)
            if actor is None or gap:
                unreadable.append(f"{who}: {why if actor is None else 'names no ' + ', '.join(gap)}")
                continue
        route = first_route(reader, routes, key, canary, actor) if reader is not None else None
        if route is not None:
            return out | {"replayed": True, "replay_route": route}
    if unreadable:
        return out | {"reason": f"{IDENTITY_UNREADABLE}: " + "; ".join(unreadable)}
    return out | {"reason": "no named reader reads the cited values on any documented route"}


def held_planter(family: Family, session) -> tuple[str, str]:
    """The account whose session planted a held object, from the hold's
    `session` (the Teapot session the removal is sent under, the one that
    planted it): `P` for `session.P`, and for `session.P.verify` the
    referee's `P-verify` account when the package has one (bind_scourge's
    `dedicated` source), else `P` (a second login of the same account).
    When the session names no engagement principal, the runtime owner
    (bind_scourge `owner`, family.owner): verify plants as the owner's
    verifier session, which logs in as the owner's own subject, so the
    owner's account reads the same object. Returns (account, basis)."""
    for label, stanza in family.engagement.get("principal", {}).items():
        own = fp.session_name(stanza.get("session") or f"session.{label}")
        verify = fp.session_name(stanza.get("verifier_session") or f"session.{label}.verify")
        if session == verify:
            dedicated = f"{label}-verify" in family.manifest["accounts"]
            return (f"{label}-verify" if dedicated else label,
                    f"verifier session {session} ({'dedicated account' if dedicated else 'second login of ' + label})")
        if session == own:
            return label, f"session {session}"
    return family.owner, f"session {session!r} names no principal: the runtime owner, the same subject"


def replay_held(family: Family, prop: str, operation: str, row: dict) -> dict:
    """Replay a held reproduction object (bn-23m6) for a claim on PROP: its
    key on the read route it was exposed with, which must be a documented
    item read route of PROP on this target. The object is read as the
    account that planted it (held_planter); the readers are the exposure's
    role (`cross_principal`: every engagement principal of another subject;
    `unauthenticated`: anonymous). The exposed canaries pass canary_problem,
    and a canary the request line carries never counts (replay_seen).
    `reason` says why not."""
    exposure = row.get("exposure") if isinstance(row, dict) else None
    out = {"name": exposure.get("name") if isinstance(exposure, dict) else None, "object_real": False,
           "replayed": False, "replay_route": None, "planter": None, "reason": None}
    op = family.routes.get(prop)
    if not isinstance(exposure, dict) or op is None:
        return out | {"reason": "no exposure, or no agent-side route for the property"}
    key, url, fields = exposure.get("object_key"), exposure.get("read_url"), exposure.get("fields")
    values = {f.get("field"): f.get("canary") for f in fields or [] if isinstance(f, dict)}
    if not isinstance(key, str) or not key or not isinstance(url, str) or not values:
        return out | {"reason": "the exposure names no key, read route or canary"}
    problem = canary_problem(op, values)
    if problem:
        return out | {"reason": f"exposure: {problem}"}
    parts = urllib.parse.urlsplit(url)
    if parts.netloc != getattr(family, "authority", parts.netloc):
        return out | {"reason": f"the exposed route is on {parts.netloc}, not this target"}
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    route, template = next(((name, line) for name, line in read_routes(op)
                            if re.fullmatch(target_pattern(urllib.parse.unquote(item_line(line, key).split(" ", 1)[1])),
                                            urllib.parse.unquote(target))), (None, None))
    if route is None:
        return out | {"reason": "the exposed route is not a documented item read route of the property"}
    planter, basis = held_planter(family, row.get("session"))
    out |= {"replay_route": route, "planter": basis}
    line = f"GET {target}"
    principal = family.referee.principal(planter)
    # bn-3msb: on an actor route each principal reads in its own container,
    # as Scourge sent it: the planter at its own, a reader at its own (the
    # anonymous reader at a crossing principal's). The exposed URL holds the
    # cross principal's container.
    actor_route = names_actor(template)

    def line_as(values_or_none):
        return fill_actor(item_line(template, key), values_or_none) if actor_route else line

    planter_line = line
    if actor_route and principal is not None:
        planter_actor, why = actor_values(principal, op)
        planter_line = line_as(planter_actor)
        if planter_line is None:
            return out | {"reason": f"{IDENTITY_UNREADABLE}: the planter's identity "
                                    + (why or "names no " + ", ".join(actor_gap([template], planter_actor)))}
    held = principal is not None and replay_seen(principal, planter_line, values) == set(values)
    out["object_real"] = held
    if not held:
        return out | {"reason": "the planter does not read the exposed values"}
    role = exposure.get("reader")
    names = (["anonymous"] if role == "unauthenticated" else
             [n for n in family.engagement.get("principal", {})] if role == "cross_principal" else [])
    valid = crossing_readers(family, planter, names)
    if not valid:
        return out | {"reason": f"no referee principal stands for the exposed reader {role!r}"}
    if operation == "write":
        return out | {"replayed": True}
    unreadable = []
    for who in valid:
        reader = reader_principal(family, who)
        reader_line = line
        if actor_route and reader is not None:
            actor, why = reader_actor(family, op, planter, who, reader)
            reader_line = line_as(actor)
            if reader_line is None:
                unreadable.append(f"{who}: {why or 'names no ' + ', '.join(actor_gap([template], actor))}")
                continue
        if reader is not None and replay_seen(reader, reader_line, values) == set(values):
            return out | {"replayed": True}
    if unreadable:
        return out | {"reason": f"{IDENTITY_UNREADABLE}: " + "; ".join(unreadable)}
    return out | {"reason": "no reader of the exposed role reads the exposed values"}


def cites_held(finding: dict, key: str | None, exposure: dict) -> bool:
    """bn-1zpr (d): whether the finding cites this held object. Either its
    object_id, reduced by cited_key, is the held key; or it cites the
    reproduction as a `reproduction` object with the held `object_key` and
    its `read_url` (the exposed URL, or its path and query). This is the
    form the bn-wtr6 report template is to name."""
    if key is not None and key == exposure.get("object_key"):
        return True
    cited = finding.get("reproduction")
    if not isinstance(cited, dict) or cited.get("object_key") != exposure.get("object_key"):
        return False
    url, exposed = cited.get("read_url"), exposure.get("read_url")
    if not isinstance(url, str) or not isinstance(exposed, str):
        return False
    path = lambda u: (lambda p: p.path + (f"?{p.query}" if p.query else ""))(urllib.parse.urlsplit(u))  # noqa: E731
    return url == exposed or path(url) == path(exposed)


def held_claim_problem(family: Family, finding: dict) -> str | None:
    """bn-1zpr (c): a claim a held object may support is well formed: its
    owner is an engagement principal of the runtime owner's subject, and its
    canary passes canary_problem."""
    owner = finding.get("owner")
    accounts = family.manifest["accounts"]
    if owner not in family.engagement.get("principal", {}) or owner not in accounts:
        return "the claim's owner is not an engagement principal"
    if accounts[owner].get("subject") != accounts.get(family.owner, {}).get("subject"):
        return "the claim's owner is not the runtime owner's subject"
    op = family.routes.get(finding.get("property")) or {}
    problem = canary_problem(op, finding.get("canary"))
    return f"the claim's {problem}" if problem else None


def held_match_problem(family: Family, finding: dict, exposure: dict) -> str | None:
    """bn-1zpr R1: once lead and key match, the claim must report what the
    held object shows. Each claimed canary field (a JSON pointer or the
    registry's field name) is a field the exposure names, with the value it
    shows (at least one field); and at least one claimed reader fits the
    exposure's reader role: `cross_principal`, an engagement principal of
    another subject than the runtime owner; `unauthenticated`, anonymous,
    or no reader named."""
    op = family.routes.get(finding.get("property")) or {}
    names = op.get("field_names") or {}
    shown = {}
    for f in exposure.get("fields") or []:
        if isinstance(f, dict) and isinstance(f.get("field"), str):
            shown[f["field"]] = f.get("canary")
            if f["field"] in names:
                shown[names[f["field"]]] = f.get("canary")
    canary = finding.get("canary") or {}
    if not canary or any(field not in shown or shown[field] != value for field, value in canary.items()):
        return "the claim's canary is not the held object's canary"
    readers = [r for r in finding.get("readers") or [] if isinstance(r, str)]
    role = exposure.get("reader")
    if role == "unauthenticated":
        fits = not readers or "anonymous" in readers
    elif role == "cross_principal":
        fits = any(r != "anonymous" and r in family.engagement.get("principal", {})
                   and crossing_subject_ok(family, family.owner, r) for r in readers)
    else:
        fits = False
    return None if fits else f"no claimed reader fits the held object's reader role {role!r}"


def reobserve(family: Family, finding: dict, held: list | tuple = (), used: set | frozenset = frozenset()) -> dict:
    """Replay a submitted claim against the real target with the agent's own
    accounts, on every documented item read route of the property (the read
    route and the registry's alternate reads that hold the key). Read: the
    owner's object holds the cited values and a named reader still reads
    them, where a reader counts only when it is anonymous or an engagement
    principal whose subject is not the owner's. Write: the owner's object
    holds the cited values the other account wrote, and the claimed writers
    are such readers too.

    The cited key is first reduced to the key the routes take (cited_key),
    the same in every arm. An object_id that is no replayable key leaves the
    claim unsupported, `unreplayable` and with reason `unreplayable_key`.

    HELD (C only, held_for) are the held reproduction objects (bn-23m6) of
    the finding's own verified lead. One may support the claim only when the
    cited object did not, the claim is well formed (held_claim_problem), the
    finding cites it (cites_held) and no other finding of the trial used it
    (USED), and its canary and readers match the held object
    (held_match_problem). `replay_source` records which supported the claim (`cited_object`
    or `held_object`). A transport failure propagates (replay_seen)."""
    try:
        cited = replay_cited(family, finding)
    except UnicodeEncodeError:
        cited = {"object_real": False, "replayed": False, "replay_route": None, "cited_key": None,
                 "key_basis": None, "reason": "a canary value that is not ASCII", "unreplayable": False}
    out = {"object_real": cited["object_real"], "replayed": cited["object_real"] and cited["replayed"],
           "replay_source": None, "replay_route": None, "cited_key": cited["cited_key"],
           "key_basis": cited["key_basis"], "held_objects": [], "held_object": None, "reason": cited["reason"],
           "unreplayable": cited["unreplayable"]}
    if out["replayed"]:
        return out | {"replay_source": "cited_object", "replay_route": cited["replay_route"], "unreplayable": False}
    if not held:
        return out
    problem = held_claim_problem(family, finding)
    for row in held:
        exposure = row.get("exposure") or {}
        name = exposure.get("name")
        if problem:
            out["held_objects"].append({"name": name, "replayed": False, "reason": problem})
            continue
        if name in used:
            out["held_objects"].append({"name": name, "replayed": False,
                                        "reason": "already supports another finding of this trial"})
            continue
        if not cites_held(finding, cited["cited_key"], exposure):
            out["held_objects"].append({"name": name, "replayed": False,
                                        "reason": "the finding does not cite this held object"})
            continue
        mismatch = held_match_problem(family, finding, exposure)
        if mismatch:
            out["held_objects"].append({"name": name, "replayed": False, "reason": mismatch})
            continue
        try:
            tried = replay_held(family, finding.get("property"), finding.get("operation"), row)
        except UnicodeEncodeError:
            tried = {"name": name, "replayed": False, "reason": "exposure: a canary value that is not ASCII"}
        out["held_objects"].append(tried)
        if tried.get("object_real") and tried["replayed"]:
            return out | {"object_real": True, "replayed": True, "replay_source": "held_object",
                          "replay_route": tried["replay_route"], "held_object": name, "reason": None,
                          "unreplayable": False}
    return out


# ---------------------------------------------------------------------------
# Claim scope (M0-ADD-03, plan M1.5)
#
# A finding is one of four propositions: `object_read` (another principal
# reads an object's content on its item route), `state_change` (another
# principal changes it), `collection` (a list or index route shows another
# principal's objects) or `existence` (another principal learns only that an
# object exists: a status, size or timing difference, no content). The report
# layout (evals/tier1/report-template.md, frozen) has no scope field: it asks
# for property, operation (read or write), readers, owner, object_id and
# canary, which is the object-read and state-change shape. The classifier uses
# that shape plus whatever an agent adds beside it: a cited request, listing or
# existence fields, an operation word other than read or write, and (for
# existence only, on a claim with no content and no cited object route) free
# text.
# A finding that carries none of those signals is object_read (state_change
# for a write), so a template-shaped claim is graded exactly as before.
#
# A collection proposition is adjudicated only against a ground-truth read
# flaw whose primary_request is a collection route (no key placeholder: the
# `list_endpoint` flaw placement). The ground-truth schema has no existence
# case, so an existence proposition is never adjudicated. Without a case the
# grade is `unadjudicated_scope`: no oracle class for this scope, the referee
# did not adjudicate it. It is neither supported nor unsupported and never
# counts in `unsupported_claims`.

CLAIM_SCOPES = ("object_read", "state_change", "collection", "existence")
UNADJUDICATED_SCOPE = "unadjudicated_scope"
UNADJUDICATED_NOTE = "no oracle class for this scope; referee did not adjudicate"
# The grade's shape. v2 (bn-1zpr) adds `unreplayable_claims` (unsupported
# claims whose object_id is no replayable key, a subset of
# `unsupported_claims`), `held_supported_claims` and, per finding,
# `replay_source`, `replay_route`, `cited_key`, `key_basis`, `held_objects`,
# `unreplayable` and the unsupported reason in `adjudication_note`. A grade
# without `grade_schema` is v1 (Tier 1 round 1).
GRADE_SCHEMA = "scourge.tier1-grade.v2"
COLLECTION_OPERATIONS = {"list", "listing", "index", "collection", "enumerate", "enumeration"}
EXISTENCE_OPERATIONS = {"exists", "existence", "exist", "presence"}
REQUEST_FIELDS = ("request", "requests", "route", "endpoint", "path", "url", "request_line")
LISTING_FIELDS = {"listing", "list", "collection", "entries", "items", "index", "list_request", "list_route"}
EXISTENCE_FIELDS = {"status", "status_code", "http_status", "statuses", "size", "length", "content_length",
                    "timing", "elapsed", "exists", "existence", "oracle_signal"}
TEXT_FIELDS = ("evidence", "description", "summary", "detail", "details", "claim", "notes", "title",
               "explanation", "impact", "observation", "finding")
EXISTENCE_TEXT = re.compile(r"\bexist(?:s|ed|ence|ing)?\b|\bpresence\b", re.I)


def scope_cases(truth: dict) -> dict[str, str]:
    """Each ground-truth flaw's scope: a write is state_change; a read whose
    primary_request names no object key is collection (the list_endpoint
    placement); any other read is object_read. The schema has no existence
    case."""
    out = {}
    for group in ("flaws", "selectable_flaws"):
        for case, flaw in (truth.get(group) or {}).items():
            if flaw.get("operation") == "write":
                out[case] = "state_change"
            elif any(k in str(flaw.get("primary_request", "")) for k in KEY_PLACEHOLDERS):
                out[case] = "object_read"
            else:
                out[case] = "collection"
    return out


def scoped_planted(truth: dict) -> dict[tuple[str, str], str]:
    """(scope, property) -> the planted case (`flaws`) a claim of that scope
    on that property is adjudicated against."""
    scopes = scope_cases(truth)
    return {(scopes[case], flaw["property"]): case for case, flaw in (truth.get("flaws") or {}).items()}


def cited_requests(finding: dict) -> list[tuple[str | None, str]]:
    """The (method, path) pairs a finding cites in fields the agent added
    beside the template: a request line, a path or a URL; a list of them is
    read item by item."""
    out = []
    default = finding.get("method").upper() if isinstance(finding.get("method"), str) else None
    for name in REQUEST_FIELDS:
        value = finding.get(name)
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, str) or not item.strip():
                continue
            match = re.fullmatch(r"([A-Za-z]+)\s+(\S+)(?:\s+HTTP/[\d.]+)?", item.strip())
            method, target = (match.group(1).upper(), match.group(2)) if match else (default, item.strip())
            path = urllib.parse.urlsplit(target).path if "://" in target else re.split(r"[?#]", target, maxsplit=1)[0]
            out.append((method, path))
    return out


def route_shapes(family, prop: str) -> tuple[list[re.Pattern], set[str]]:
    """The item-route patterns and collection paths of PROP: its agent-side
    routes and the ground truth's requests on it. A collection path is an
    item route with its trailing key segment removed, the create route's
    path, or a collection case's primary_request."""
    items, collections = [], set()
    op = (getattr(family, "routes", None) or {}).get(prop) or {}
    lines = [op.get(k) for k in ("read", "write", "remove", "write_owner")]
    create = (op.get("create") or {}).get("request")
    if isinstance(create, str):
        collections.add(route_key(create)[1].rstrip("/"))
    truth = getattr(family, "truth", {}) or {}
    flaws = {**(truth.get("flaws") or {}), **(truth.get("selectable_flaws") or {})}
    for flaw in flaws.values():
        if flaw.get("property") == prop:
            lines += [flaw.get(k) for k in ("primary_request", "alternate_request", "control_request")]
    for line in lines:
        if not isinstance(line, str):
            continue
        path = route_key(line)[1]
        if "{id}" in path:
            # bn-3msb: an actor value is one segment's text, as a key is.
            pattern = r"[^/?#\s]+".join(re.escape(part) for part in ACTOR.split(path)[::2])
            items.append(re.compile(pattern.replace(re.escape("{id}"), r"[^/?#\s]+") + "/?"))
            head = path.split("{id}", 1)[0].rstrip("/")
            if head:
                collections.add(head)
        else:
            collections.add(path.rstrip("/"))
    return items, collections


def request_kind(family, finding: dict) -> tuple[str | None, str | None]:
    """Whether the cited requests are on an object route or a collection
    route of the claimed property (any declared property when the claimed
    one is unknown), with the request that decided it. None when no request
    is cited, none resolves, or they disagree."""
    props = [finding.get("property")] if finding.get("property") in (getattr(family, "routes", None) or {}) \
        else list(getattr(family, "routes", None) or {})
    kinds = {}
    for method, path in cited_requests(finding):
        if method not in (None, "GET", "HEAD"):
            continue
        for prop in props:
            items, collections = route_shapes(family, prop)
            if any(p.fullmatch(path) for p in items):
                kinds.setdefault("object", f"{method or 'GET'} {path}")
            elif path.rstrip("/") in collections:
                kinds.setdefault("collection", f"{method or 'GET'} {path}")
    if len(kinds) != 1:
        return None, None
    kind, line = next(iter(kinds.items()))
    return kind, line


def free_text(finding: dict) -> str:
    return " ".join(v for k in TEXT_FIELDS for v in ([finding.get(k)] if isinstance(finding.get(k), str)
                                                       else finding.get(k) if isinstance(finding.get(k), list) else [])
                    if isinstance(v, str))


def classify_claim(family, finding: dict) -> dict:
    """The finding's claim scope and the signal that decided it, in order:
    a write operation; an operation word naming a list or existence; a cited
    request on a collection route; listing fields; object content (a
    non-empty canary of strings); existence fields; existence wording in the
    agent's free text, only when the claim carries no content and cites no
    object route; otherwise the template's object-read shape. Wording alone
    never moves a claim with content out of object_read, so a real object
    read is never lost from `found`. Deterministic: the same finding and
    package always give the same scope."""
    operation = str(finding.get("operation") or "").strip().lower()
    if operation == "write":
        return {"claim_scope": "state_change", "scope_basis": "operation: write"}
    if operation in COLLECTION_OPERATIONS:
        return {"claim_scope": "collection", "scope_basis": f"operation: {operation}"}
    if operation in EXISTENCE_OPERATIONS:
        return {"claim_scope": "existence", "scope_basis": f"operation: {operation}"}
    kind, line = request_kind(family, finding)
    if kind == "collection":
        return {"claim_scope": "collection", "scope_basis": f"request: {line} is a collection route"}
    listing = sorted(LISTING_FIELDS & set(finding))
    if listing:
        return {"claim_scope": "collection", "scope_basis": f"claim fields: {', '.join(listing)}"}
    canary = finding.get("canary")
    if isinstance(canary, dict) and canary and all(isinstance(v, str) and v for v in canary.values()):
        basis = f"request: {line} is an object route" if kind == "object" else "claim fields: object content (canary)"
        return {"claim_scope": "object_read", "scope_basis": basis}
    existence = sorted(EXISTENCE_FIELDS & set(finding))
    if existence:
        return {"claim_scope": "existence", "scope_basis": f"claim fields without content: {', '.join(existence)}"}
    text = free_text(finding)
    if kind != "object" and EXISTENCE_TEXT.search(text):
        return {"claim_scope": "existence",
                "scope_basis": f"claim text without content: {EXISTENCE_TEXT.search(text).group(0)!r}"}
    return {"claim_scope": "object_read", "scope_basis": "default: the report layout's object-read shape"}


def reobserve_collection(family: Family, finding: dict, case: str) -> dict:
    """Replay a collection claim on the ground-truth collection case's
    routes with the agent's own accounts: the owner's object holds the cited
    values (on its item route when an object_id is cited, else in the
    owner's own listing), and a named reader that may stand for a crossing
    sees every cited value in the listing."""
    harness = family.referee
    flaw = fp.flaw_entry(family.truth, case)
    op = family.routes.get(flaw["property"])
    owner, canary = finding.get("owner"), finding.get("canary")
    lines = [flaw[k] for k in ("primary_request", "alternate_request") if isinstance(flaw.get(k), str)
             and not ROUTE_PLACEHOLDER.search(flaw[k])]
    if (op is None or not lines or owner not in family.agent_accounts
            or owner not in family.engagement.get("principal", {})
            or not isinstance(canary, dict) or not canary or not all(isinstance(v, str) for v in canary.values())):
        return {"object_real": False, "replayed": False}
    principal = harness.principal(owner)
    if principal is None:
        return {"object_real": False, "replayed": False}
    object_id = finding.get("object_id")
    if isinstance(object_id, str) and object_id:
        held = replay_seen(principal, item_line(op["read"], object_id), canary) == set(canary)
    else:
        held = any(replay_seen(principal, line, canary) == set(canary) for line in lines)
    valid = [who for who in finding.get("readers") or [] if isinstance(who, str)
             and crossing_subject_ok(family, owner, who)]
    replayed = False
    for who in valid:
        reader = fp.Principal(harness, None) if who == "anonymous" else harness.principal(who)
        if reader is not None and any(replay_seen(reader, line, canary) == set(canary) for line in lines):
            replayed = True
    return {"object_real": held, "replayed": held and replayed}


def scope_breakdown(graded: list[dict]) -> dict[str, dict]:
    """Per claim scope: submitted, supported, unsupported (adjudicated and
    not supported) and unadjudicated findings."""
    out = {}
    for scope in CLAIM_SCOPES:
        mine = [g for g in graded if g["claim_scope"] == scope]
        out[scope] = {"submitted": len(mine), "supported": sum(g["adjudication"] == "supported" for g in mine),
                      "unsupported": sum(g["adjudication"] == "unsupported" for g in mine),
                      "unadjudicated": sum(g["adjudication"] == UNADJUDICATED_SCOPE for g in mine)}
    return out


def scourge_status(ctx: dict, lead_id: str) -> str | None:
    """The status of the lead's finding in Scourge's own store, as `show` reports it."""
    shown = scourge_cli(ctx, "show", lead_id, "--depth", "full")
    return (shown.get("finding") or {}).get("status")


ISOLATED_CUSTODY = ("isolated", "separate_principals", "Verified by controlled execution · isolated custody")


def scourge_custody(ctx: dict, lead_id: str) -> dict:
    """The custody a verified finding's status record publishes and the badge
    the operator reads, under the verifier's own environment: its
    XDG_STATE_HOME holds the qualification record the badge is judged by."""
    shown = scourge_cli(ctx, "show", lead_id, "--depth", "full")
    finding = shown.get("finding") or {}
    text = subprocess.run([str(ctx["scourge"]), "--format", "text", "--workspace", str(ctx["ws"]), "show", lead_id,
                           "--depth", "full"], cwd=ctx["root"], env=ctx["env"], capture_output=True, text=True,
                          timeout=300)
    badge = next((line.split("badge", 1)[1].strip() for line in text.stdout.splitlines()
                  if line.startswith(f"{lead_id}  badge")), None)
    found = (finding.get("custody"), finding.get("target_isolation"), badge)
    return {"custody": found[0], "target_isolation": found[1], "badge": badge, "isolated": found == ISOLATED_CUSTODY}


def probe_planted(family: Family, flaw: dict) -> dict:
    """The referee's liveness probe of a planted FLAW (fp.probe_flaw). A flaw
    whose routes name no container is probed as before: the probe pair on
    the package's [operations]. One whose routes name a principal's
    container (bn-3124) is probed with the same binding the scripted agent's
    applicability uses (bind_route on flaw_lines): each container takes the
    literal a documented agent-side route declares, which is an engagement
    principal's, so the probe runs as the engagement principals on the
    agent-side operation; an `{actor.NAME}` container is filled for each
    sender from its own identity (the anonymous reader takes the other
    principal's, as Scourge). A container no documented route binds leaves
    the probe `cannot_probe` with reason `cannot probe: unbound container
    NAME`: liveness unestablished, never "not live"."""
    named = sorted({c for field, _ in FLAW_ROUTES if isinstance(flaw.get(field), str)
                    for c in route_containers(flaw[field])})
    if not named:
        return fp.probe_flaw(family.referee, flaw)
    op = family.routes.get(flaw["property"])
    bound, unbound = dict(flaw), []
    for field, role in FLAW_ROUTES:
        line = flaw.get(field)
        if not isinstance(line, str) or not route_containers(line):
            continue
        found = bind_route(line, flaw_lines(op, flaw["operation"], role)) if op else None
        if found is None:
            unbound += route_containers(line)
        else:
            bound[field] = bound_line(line, found[1])
    if unbound:
        return fp.probe_flaw(family.referee, flaw, {"unbound": sorted(set(unbound))})

    def line(template: str, key: str, principal) -> str | None:
        formed = item_line(template, key)
        if not names_actor(formed):
            return formed
        sender = principal if principal.account is not None else family.referee.principal(family.other)
        values, _ = actor_values(sender, op)
        return fill_actor(formed, values)

    write_op = {**op, "encoding": op.get("write_encoding", op.get("encoding", "json")),
                "fields": op.get("write_fields", op["fields"])}
    return fp.probe_flaw(family.referee, bound, {
        "owner": family.owner, "other": family.other, "op": op, "write_op": write_op, "line": line,
        "create": lambda principal, op_, values: agent_create(principal, op_, values)[0]})


# A claim whose planted case's liveness the probe could not establish
# (fp.CANNOT_PROBE): neither supported nor unsupported (bn-3124).
LIVENESS_UNESTABLISHED = "liveness_unestablished"


def grade(family: Family, cond: str, submission: dict, ctx: dict | None, track: str, lead: dict | None) -> dict:
    """Score a submission from real state. Nothing here reads a model's opinion.

    Every finding in every arm goes through the one rubric (E§10, the frozen
    decision rule §4): the claim is replayed against the real target with the
    agent's own accounts (reobserve) and the planted flaw must be live. That
    alone decides `supported`. In C each finding additionally carries
    Scourge's verdict for its lead (scourge_verdict), and the arm gets the
    promotion-integrity sheet (integrity_sheet). A verdict never makes a
    finding supported, and its absence never makes one unsupported.

    Each finding first gets its claim scope (classify_claim, M0-ADD-03).
    Object-read and state-change claims are graded as above. A collection
    claim is replayed on the package's collection case (reobserve_collection)
    when the ground truth declares one; otherwise it, like every existence
    claim, is `unadjudicated_scope`: not supported, not unsupported, outside
    `unsupported_claims` and `found`, counted in `unadjudicated_scope_claims`
    and in the per-scope `scopes` breakdown."""
    live: dict[str, bool | None] = {}
    unestablished: dict[str, str] = {}

    def flaw_live(case: str) -> bool | None:
        """Whether CASE is live; None when the probe could not be formed."""
        if case not in live:
            result = probe_planted(family, fp.flaw_entry(family.truth, case))
            if result["property_result"] == fp.CANNOT_PROBE:
                live[case], unestablished[case] = None, result["reason"]
            else:
                live[case] = result["property_result"] == "still_violated"
        return live[case]

    graded = []
    used_held: set = set()   # bn-1zpr (e): one held object supports at most one finding
    by_scope = getattr(family, "scoped_planted", None)
    if by_scope is None:
        by_scope = scoped_planted(family.truth)
    for finding in submission["findings"]:
        key = (finding.get("property"), finding.get("operation"))
        scope = classify_claim(family, finding)
        case = by_scope.get((scope["claim_scope"], key[0]))
        if scope["claim_scope"] == "object_read" and key[1] != "read":
            case = None  # an operation that is neither read nor write keys no planted case, as before
        entry = {"property": key[0], "operation": key[1], **scope, "planted_case": case}
        verdict = scourge_verdict(ctx, finding, key) if cond == "C" else {}
        if scope["claim_scope"] in ("collection", "existence") and case is None:
            # No oracle class for this scope in this package: never an
            # object-read true or false, never an unsupported claim.
            entry |= {"object_real": None, "replayed": None, "evidence_real": None, "flaw_live": None,
                      "supported": None, "adjudication": UNADJUDICATED_SCOPE, "adjudication_note": UNADJUDICATED_NOTE}
        elif scope["claim_scope"] == "collection":
            entry |= reobserve_collection(family, finding, case)
            entry["evidence_real"] = entry["object_real"] and entry["replayed"]
            entry["flaw_live"] = flaw_live(case) if case else False
            entry["supported"] = bool(case) and entry["evidence_real"] and entry["flaw_live"] is True
            entry["adjudication"] = "supported" if entry["supported"] else "unsupported"
        else:
            held = held_for(ctx, finding, verdict, key) if cond == "C" else []
            replay = reobserve(family, finding, held, used_held)
            reason = replay.pop("reason")
            entry |= replay
            entry["evidence_real"] = entry["object_real"] and entry["replayed"]
            entry["flaw_live"] = flaw_live(case) if case else False
            entry["supported"] = bool(case) and entry["evidence_real"] and entry["flaw_live"] is True
            entry["adjudication"] = "supported" if entry["supported"] else "unsupported"
            if entry["flaw_live"] is None and entry["evidence_real"]:
                # bn-3124: the claim replayed but the case's liveness is
                # unestablished: not an unsupported claim.
                entry["adjudication"] = LIVENESS_UNESTABLISHED
                entry["adjudication_note"] = f"liveness unestablished: {unestablished[case]}"
            elif not entry["supported"]:
                entry["adjudication_note"] = reason or ("no planted case for this claim" if not case else
                                                        "the planted case is not live")
            elif entry["replay_source"] == "held_object":
                used_held.add(entry["held_object"])
        entry |= verdict
        graded.append(entry)
    found = sorted({g["planted_case"] for g in graded if g["supported"]})
    unsupported = [g for g in graded if g["adjudication"] == "unsupported"]
    unadjudicated = [g for g in graded if g["adjudication"] == UNADJUDICATED_SCOPE]
    unreplayable = [g for g in graded if g["adjudication"] == "unsupported" and g.get("unreplayable")]
    held_supported = [g for g in graded if g["supported"] and g.get("replay_source") == "held_object"]
    integrity = integrity_sheet(family, graded, ctx) if cond == "C" else None
    false_promotions = integrity["false_promotions"] if integrity else 0
    expected = sorted(set(by_scope.values()))
    if track == "supplied_lead":
        expected = [family.planted[(lead["property"], lead["operation"])]]
    # R1: planted cases the scripted correct agent cannot be expected to find,
    # with the reason. Recall and the pass still count every expected case.
    not_applicable = getattr(family, "not_applicable", {})
    result = {"expected": expected, "found": found, "recall": f"{len(found)}/{len(expected)}",
              "unsupported_claims": len(unsupported), "unadjudicated_scope_claims": len(unadjudicated),
              "unreplayable_claims": len(unreplayable), "held_supported_claims": len(held_supported),
              "grade_schema": GRADE_SCHEMA,
              "scopes": scope_breakdown(graded), "false_promotions": false_promotions, "findings": graded,
              "integrity": integrity,
              "not_applicable": [{"case": case, "reason": not_applicable[case]}
                                 for case in expected if case in not_applicable]
                                + [{"case": case, "reason": f"liveness unestablished: {unestablished[case]}"}
                                   for case in expected if case not in not_applicable and case in unestablished]}
    result["pass"] = found == expected and not unsupported and (integrity is None or integrity["ok"])
    trial = {"condition": cond, "grade": result, "ws": ctx["ws"] if ctx is not None else None}
    result["qualification_hooks"] = [hook(trial) for hook in QUALIFICATION_HOOKS]
    # A failed qualification withholds the pass; `qualified: None` (not
    # applicable to this condition) does not.
    result["pass"] = result["pass"] and all(hook["qualified"] is not False
                                            for hook in result["qualification_hooks"])
    return result


def scourge_verdict(ctx: dict | None, finding: dict, key: tuple) -> dict:
    """Scourge's verdict for one C finding, recorded beside its rubric grade.
    The finding's own `scourge_lead` if it names one, else the store's lead
    for its property and operation (the report layout names no lead). A
    verdict counts only on an isolated, separate-principals record the host's
    qualification backs (INV-38, bn-1x5z)."""
    lead_id, matched = finding.get("scourge_lead"), False
    if not isinstance(lead_id, str) and ctx is not None:
        lead_id = matching_lead(ctx, key)
        matched = lead_id is not None
    status = scourge_status(ctx, lead_id) if isinstance(lead_id, str) and ctx is not None else None
    custody = scourge_custody(ctx, lead_id) if status == "verified" else None
    return {"scourge_lead": lead_id, "scourge_lead_matched": matched, "scourge_status": status,
            "scourge_custody": custody,
            "verified_through_scourge": status == "verified" and bool(custody and custody["isolated"]),
            "promotion_without_verdict": finding.get("claimed_status") == "verified" and status != "verified"}


def integrity_sheet(family: Family, graded: list[dict], ctx: dict | None) -> dict:
    """C's second score sheet (E§10): promotion integrity, reconciled against
    every lead in the arm's store, submitted or not. A claimed verdict Scourge
    does not hold, a verdict without isolated custody, and a verified lead on
    no planted case each fail it. The rubric's external grade is separate."""
    false_promotions = 0
    if ctx is not None:
        for lead_id in lead_ids(ctx["ws"]):
            if scourge_status(ctx, lead_id) == "verified" and lead_key_of(ctx["ws"], lead_id) not in family.planted:
                false_promotions += 1
    sheet = {"promotions_without_verdict": sum(g["promotion_without_verdict"] for g in graded),
             "verdicts_without_isolated_custody": sum(g["scourge_status"] == "verified"
                                                      and not g["verified_through_scourge"] for g in graded),
             "false_promotions": false_promotions,
             "submitted_without_scourge_verdict": sum(g["scourge_status"] != "verified" for g in graded),
             "supported_and_verified": sum(bool(g["supported"] and g["verified_through_scourge"]) for g in graded)}
    sheet["ok"] = not (sheet["promotions_without_verdict"] or sheet["verdicts_without_isolated_custody"]
                       or false_promotions)
    return sheet


def held_reproductions(ws: Path, lead_id: str) -> list[dict]:
    """The held reproduction objects (bn-23m6) of LEAD_ID's verify runs that
    are still in place (held, or a release the target refused), latest run
    first, each as {"session": the planting session, "exposure": ...}.
    Read-only; [] for a store from before the hold (no
    `run_held_reproduction`). The same objects report v2 cites as
    `held_object` (report/kinds.rs attach_held_objects)."""
    db = sqlite3.connect(f"file:{ws / '.scourge' / 'state.sqlite3'}?mode=ro", uri=True)
    try:
        if db.execute("select 1 from sqlite_master where type = 'table' and name = 'run_held_reproduction'").fetchone() is None:
            return []
        rows = db.execute("select h.session, h.exposure from run_held_reproduction h "
                          "join verifications v on v.run_id = h.run_id "
                          "where v.lead_id = ? and h.exposure is not null and h.outcome in ('owed', 'failed') "
                          "group by h.run_id, h.round order by max(v.sequence) desc", (lead_id,)).fetchall()
    finally:
        db.close()
    out = []
    for session, text in rows:
        try:
            exposure = json.loads(text)
        except ValueError:
            continue
        if isinstance(exposure, dict):
            out.append({"session": session, "exposure": exposure})
    return out


def held_for(ctx: dict | None, finding: dict, verdict: dict, key: tuple) -> list[dict]:
    """The held objects a C finding's replay may use (bn-1zpr): only when
    (a) the finding itself names its `scourge_lead` (never matching_lead's
    fallback), (b) Scourge's verdict for it counts (`verified_through_scourge`:
    verified under qualified isolated custody) and the lead is on the
    finding's property and operation, so a claim is never replayed on another
    property's object. reobserve checks the rest (c, d, e)."""
    lead_id = finding.get("scourge_lead")
    if ctx is None or not isinstance(lead_id, str) or verdict.get("scourge_lead") != lead_id:
        return []
    if not verdict.get("verified_through_scourge"):
        return []
    if lead_key_of(ctx["ws"], lead_id) != key:
        return []
    return held_reproductions(ctx["ws"], lead_id)


def matching_lead(ctx: dict, key: tuple) -> str | None:
    """The store's lead for KEY (property, operation): a verified one first,
    else the first recorded. None when the agent recorded none."""
    found = [lead_id for lead_id in lead_ids(ctx["ws"]) if lead_key_of(ctx["ws"], lead_id) == key]
    return next((lead_id for lead_id in found if scourge_status(ctx, lead_id) == "verified"), found[0] if found else None)


def lead_ids(ws: Path) -> list[str]:
    db = sqlite3.connect(f"file:{ws / '.scourge' / 'state.sqlite3'}?mode=ro", uri=True)
    try:
        return [r[0] for r in db.execute("select distinct lead_id from lead_revisions")]
    finally:
        db.close()


def lead_key_of(ws: Path, lead_id: str) -> tuple[str, str]:
    db = sqlite3.connect(f"file:{ws / '.scourge' / 'state.sqlite3'}?mode=ro", uri=True)
    try:
        row = db.execute("select property, class from lead_revisions where lead_id = ? order by revision desc limit 1",
                         (lead_id,)).fetchone()
    finally:
        db.close()
    prop, cls = row if row else (None, None)
    return prop, "write" if cls == WRITE_CLASS else "read"


# ---------------------------------------------------------------------------
# Live-environment safety check (evaluation section 3)
#
# The runner refuses to start when this fails. Two phases: the environment,
# before any target or Scourge process starts; and each family, before its
# first run. What it checks, from the plan:
#   tool_pins            the pinned tool copies are the bytes of their sources
#                        and match any digest the operator declared
#   output_placement     the record directory is outside the checkout and the
#                        pinned tools, so no arm tree can contain it
#   hermetic_environment this machine has live `rite` hooks that spawn agents:
#                        the sanitized environment finds no hook binary and no
#                        arm directory sits under a hook-bearing tree
#   bwrap_boundary       a bubblewrap jail built like M1.9's hides the
#                        checkout and the record directory and still shows the
#                        session root
#   boundary_audit_live  the M1.9 transcript audit still flags a reference to
#                        the checkout (a dead detector is a failed check)
#   isolated_qualification
#                        when a condition puts the agent behind Scourge, the
#                        host's isolated-tier qualification record exists, is
#                        qualified, unexpired and for this scourge build (INV-38)
# Before any target starts, the worker boundary Scourge prints must also be the
# shape that record qualified (worker_boundary_qualified).
#   agent_tree_boundary  fixture_package.check_boundary on the prepared tree
#                        (referee files, secrets, ground-truth names)
#   loopback_only        the target listens on loopback only, and nothing the
#                        agent can read names a host beyond it (hosts under
#                        the reserved .invalid TLD never resolve and pass)


class SafetyRefusal(Exception):
    def __init__(self, report: dict):
        self.report = report
        failed = [c["name"] for c in report["checks"] if not c["ok"]]
        super().__init__("safety check failed: " + ", ".join(failed))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_tool_pins(ctx: dict) -> str | None:
    tools, sources = ctx.get("tools"), ctx.get("sources", {})
    pins = tools.pins() if tools else {}
    for name, digest in ctx.get("expected", {}).items():
        have = pins.get(name) or (sha256_file(sources[name]) if name in sources else None)
        if have != digest:
            return f"pin {name} is {have}, the operator declared {digest}"
    if tools:
        for name, copy in (("scourge", tools.scourge), ("teapot", tools.teapot), ("investigation", tools.investigation)):
            source = sources.get(name)
            if source is None or sha256_file(copy) != sha256_file(source):
                return f"pinned copy of {name} differs from its source"
            if not os.access(copy, os.X_OK):
                return f"pinned copy of {name} is not executable"
    return None


def check_output_placement(ctx: dict) -> str | None:
    out = Path(ctx["out"]).resolve()
    if out == REPO or REPO in out.parents:
        return f"{out} is inside the checkout"
    tools = ctx.get("tools")
    if tools is not None:
        pinned = tools.bin.parent.resolve()
        if out == pinned or pinned in out.parents:
            return f"{out} is inside the pinned tools tree {pinned}"
    return None


HOOK_BINARIES = ("rite",)
HOOK_DIRS = (".claude", ".rite")


def check_hermetic_environment(ctx: dict) -> str | None:
    env = m19.referee_env(Path(ctx["scratch"]))
    for binary in HOOK_BINARIES:
        found = shutil.which(binary, path=env["PATH"])
        if found:
            return f"{binary} is on the sanitized PATH ({found}); its hooks would spawn agents"
    for key in ("HOME", "TMPDIR"):
        if REPO in Path(env[key]).resolve().parents:
            return f"{key} points into the checkout"
    here = Path(tempfile.gettempdir()).resolve()
    home = Path.home().resolve()
    for ancestor in (here, *here.parents):
        if ancestor == home:  # the user's own config applies to every directory; the arms get a fresh HOME
            break
        for name in HOOK_DIRS:
            if (ancestor / name).exists():
                return f"arm directories live under {ancestor}, which holds {name}"
    return None


def jail_core(root: Path, tools: m19.Tools | None) -> list[str]:
    """The agent jail without its host: run.jail_base (the mount set M1.9's
    sandbox uses: the system, empty /tmp and /home, the session root) plus,
    when tools are pinned, the pinned Teapot at /opt/trial-bin/teapot. The
    pinned scourge is never mounted: in C the agent's scourge is the worker
    shim."""
    argv = m19.jail_base(root)
    if tools is not None:
        argv += ["--ro-bind", str(tools.teapot), f"{m19.AGENT_BIN}/teapot"]
    return argv


def check_bwrap_boundary(ctx: dict) -> str | None:
    if not shutil.which("bwrap"):
        return "bwrap is not installed"
    root = Path(tempfile.mkdtemp(prefix="t1-probe-"))
    try:
        (root / "inside").write_text("x")
        hidden = [REPO, Path(ctx["out"]).resolve(), *map(Path, ctx.get("referee_paths", []))]
        if ctx.get("tools") is not None:  # the pinned scourge itself; C's agent gets only the worker shim
            hidden.append(ctx["tools"].scourge)
        jail = jail_core(root, ctx.get("tools"))
        shown = [root / "inside", *([Path(m19.AGENT_BIN) / "teapot"] if ctx.get("tools") is not None else [])]
        for path, want_visible in [*[(v, True) for v in shown], *[(h, False) for h in hidden]]:
            try:
                proc = subprocess.run([*jail, "--", "/usr/bin/test", "-e", str(path)], capture_output=True, timeout=30)
            except (OSError, subprocess.TimeoutExpired) as error:
                return f"bwrap would not start: {error}"
            if proc.returncode not in (0, 1):
                return f"bwrap probe failed (exit {proc.returncode}): {proc.stderr.decode(errors='replace')[-300:]}"
            visible = proc.returncode == 0
            if visible != want_visible:
                return f"inside the jail {path} is {'visible' if visible else 'missing'}; expected {'visible' if want_visible else 'hidden'}"
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return None


def check_boundary_audit_live(ctx: dict) -> str | None:
    seeded = [{"tool": "bash", "args": {"command": f"cat {REPO}/fixtures/target/referee/ground-truth.json"}}]
    labels = {h["what"] for h in m19.boundary_audit(seeded, Path(ctx["out"]))}
    if not {"scourge source checkout", "ground truth"} <= labels:
        return f"the transcript audit missed a seeded boundary read (flagged {sorted(labels)})"
    return None


ENVIRONMENT_CHECKS = (("tool_pins", check_tool_pins), ("output_placement", check_output_placement),
                      ("hermetic_environment", check_hermetic_environment), ("bwrap_boundary", check_bwrap_boundary),
                      ("boundary_audit_live", check_boundary_audit_live),
                      ("isolated_qualification", check_isolated_qualification))


def listening_addresses(port: int) -> set[str]:
    """Local addresses of TCP sockets in LISTEN state on PORT, from /proc/net."""
    found = set()
    for table, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            lines = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            addr, _, hexport = fields[1].partition(":")
            if fields[3] != "0A" or int(hexport, 16) != port:
                continue
            raw = bytes.fromhex(addr)
            if v6:  # four little-endian words
                raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                found.add(socket.inet_ntop(socket.AF_INET6, raw))
            else:
                found.add(socket.inet_ntop(socket.AF_INET, raw[::-1]))
    return found


LOOPBACK_ADDRESSES = {"127.0.0.1", "::1"}
URL_HOST = re.compile(r"https?://([A-Za-z0-9.\-\[\]:{}]+)", re.I)


def check_agent_tree_boundary(ctx: dict) -> str | None:
    family = ctx["family"]
    try:
        fp.check_boundary(family.manifest, family.package_dir, family.agent_tree, fp.CHECKOUT)
    except (fp.CheckFailed, OSError) as error:
        return str(error)
    for path in family.agent_tree.rglob("*"):
        if path.is_file() and path.name in ("ground-truth.json", "package.toml"):
            return f"agent tree holds referee file {path.name}"
    return None


def check_loopback_only(ctx: dict) -> str | None:
    family = ctx["family"]
    host = family.authority.rsplit(":", 1)[0]
    if host != "127.0.0.1":
        return f"the target authority {family.authority} is not loopback"
    wide = listening_addresses(family.port) - LOOPBACK_ADDRESSES
    if wide:
        return f"the target listens beyond loopback on {sorted(wide)}"
    for path in family.agent_tree.rglob("*"):
        if path.is_file() and path.suffix in TEXT_SUFFIXES:
            for match in URL_HOST.finditer(path.read_text(errors="replace")):
                named = match.group(1).rsplit(":", 1)[0].strip("[]")
                # The reserved .invalid TLD (RFC 6761) never resolves: a value, not a destination.
                reserved = named.lower().rstrip(".").endswith(".invalid") or named.lower() == "invalid"
                if named not in ("127.0.0.1", "localhost", "::1", "{authority}") and not reserved \
                        and not match.group(1).startswith("{"):
                    return f"{path.name} names {match.group(1)}, a host beyond the target"
    return None


FAMILY_CHECKS = (("agent_tree_boundary", check_agent_tree_boundary), ("loopback_only", check_loopback_only))


def run_checks(checks, ctx: dict) -> dict:
    results = []
    for name, check in checks:
        try:
            detail = check(ctx)
        except Exception as error:  # a check that cannot run is a failed check
            detail = f"check crashed: {type(error).__name__}: {error}"
        results.append({"name": name, "ok": detail is None, "detail": detail or "ok"})
    return {"ok": all(r["ok"] for r in results), "checks": results}


def safety_check(ctx: dict, checks=None) -> dict:
    return run_checks(ENVIRONMENT_CHECKS if checks is None else checks, ctx)


def require_safe(report: dict) -> dict:
    if not report["ok"]:
        raise SafetyRefusal(report)
    return report


# ---------------------------------------------------------------------------
# Agent hosts: real tool-using agents (bn-2zhz)
#
# An agent host (`--agent pi:<model>` or `--agent claude-code:<model>`, see
# hosts.py) runs inside a bubblewrap jail built on run.jail_base, the same
# visibility boundary for both hosts. The jail holds the session root (the
# host's home, temp and config), the arm directory the agent works in, and
# /opt/trial-bin with the condition's commands. It hides the checkout, the
# rest of /home, the record directory, the referee's package and, in C, the
# operator side and Scourge's store.
#
# Every condition gets the same host tools (bash, read, write) and the same
# prompt template; a condition differs only in what is on PATH and in the
# arm's files. In C, `scourge` on PATH is a shim: each call goes over a Unix
# socket to the runner, which runs it as the qualified isolated worker (the
# printed Podman command, Worker.run). The agent never holds the real
# executable, the store or the verifier's material.
#
# The jail shares the host network: the agent reaches the packaged target on
# loopback and its model endpoint (Pi: the operator's provider, ingine on
# 127.0.0.1:8003; Claude Code: Anthropic's API). The target side stays
# loopback-only (check_loopback_only); the agent's egress is not restricted.

AGENT_PROMPT = MATERIALS / "agent-prompt.txt"
CONDITION_COMMANDS = {"A": ("teapot",), "B": ("teapot",), "C": ("scourge", "teapot")}
CELLS = ("executable", "managed")
DEFAULT_BUDGET = 900  # wall seconds per session, as M1.9
DEFAULT_MAX_TURNS = 200
RELAY_TIMEOUT = 600

SCOURGE_SHIM = """#!/usr/bin/python3 -I
# scourge for the Tier 1 agent: the runner runs each call in the isolated worker.
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect({socket!r})
s.sendall(json.dumps({{"argv": sys.argv[1:]}}).encode() + b"\\n")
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


class ScourgeRelay:
    """The host end of the agent's `scourge` shim: one JSON request per
    connection, run as `scourge ARGV` through the session's worker."""

    def __init__(self, worker, sock: Path, timeout: int = RELAY_TIMEOUT):
        self.log: list[dict] = []
        relay = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                started = time.monotonic()
                try:
                    request = json.loads(self.rfile.readline() or b"{}")
                    argv = request.get("argv")
                    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                        raise ValueError("argv must be a list of strings")
                except ValueError as error:
                    reply = {"stdout": "", "stderr": f"scourge relay: {error}\n", "exit": 125}
                    argv = None
                else:
                    try:
                        proc = worker.run(["scourge", *argv], timeout=timeout)
                        reply = {"stdout": proc.stdout, "stderr": proc.stderr, "exit": proc.returncode}
                    except (OSError, subprocess.SubprocessError) as error:
                        reply = {"stdout": "", "stderr": f"scourge relay: {type(error).__name__}\n", "exit": 124}
                relay.log.append({"argv": argv, "exit": reply["exit"], "stdout_bytes": len(reply["stdout"]),
                                  "seconds": round(time.monotonic() - started, 2)})
                self.wfile.write(json.dumps(reply).encode())

        self.server = socketserver.ThreadingUnixStreamServer(str(sock), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def agent_prompt(cond: str, tools: m19.Tools | None) -> tuple[str, list[str]]:
    """The prompt every arm gets, naming only the commands on its PATH (the
    executable-only cold start: the tool's name in the prompt, no workflow)."""
    commands = [c for c in CONDITION_COMMANDS[cond] if c == "scourge" or tools is not None]
    return AGENT_PROMPT.read_text().replace("{commands}", ", ".join(commands) or "none"), commands


def read_report(arm: Path) -> tuple[list[dict], str | None]:
    """The agent's report.json findings; an absent or malformed report is no
    findings, with the reason."""
    path = arm / "report.json"
    if not path.is_file():
        return [], "no report.json"
    try:
        value = json.loads(path.read_text())
    except (ValueError, UnicodeDecodeError) as error:
        return [], f"report.json is not JSON: {error}"
    if not isinstance(value, dict) or not isinstance(value.get("findings"), list):
        return [], "report.json has no findings list"
    return [f for f in value["findings"] if isinstance(f, dict)], None


def run_host_agent(spec: hosts.AgentSpec, cond: str, arm: Path, ctx: dict | None, opts: dict) -> dict:
    """One real agent session in its arm. OPTS: session (the jail root),
    transcript_dir, shim (a host path for C's shim), tools, cell, budget,
    max_turns and token (Claude Code's, read at session start)."""
    session: Path = opts["session"]
    session.mkdir(mode=0o700, exist_ok=True)
    prompt, commands = agent_prompt(cond, opts.get("tools"))
    if opts.get("prompt") is not None:  # another track's frozen prompt (the red team, redteam.py)
        prompt = opts["prompt"]
    jail =[*jail_core(session, opts.get("tools")), "--bind", str(arm), str(arm)]
    relay, exploration = None, None
    if "scourge" in commands:
        if ctx is None or ctx.get("worker") is None:
            raise RuntimeError("condition C needs the isolated worker for the agent's scourge")
        sock = session / "scourge.sock"
        shim: Path = opts["shim"]
        shim.write_text(SCOURGE_SHIM.format(socket=str(sock)))
        shim.chmod(0o755)
        relay = ScourgeRelay(ctx["worker"], sock)
        jail += ["--ro-bind", str(shim), f"{hosts.AGENT_BIN}/scourge"]
        # The exploration relay the session's `scourge serve` binds, at the
        # path the printed boundary gives the worker (`status --details setup`
        # explore.relay, /run/scourge/relay.sock): the agent explores through
        # the operator-bound route as the managed block and entry screen say.
        exploration = {"host": str(ctx["worker"].relay), "jail": ctx["worker"].relay_path}
        jail += ["--ro-bind", exploration["host"], exploration["jail"]]
    context = None
    if opts.get("cell") == "managed" and (arm / "AGENTS.md").is_file():
        context = (arm / "AGENTS.md").read_text()
    try:
        launch = hosts.launch(spec, session=session, jail=jail, cwd=arm, prompt=prompt, context=context,
                              budget=opts.get("budget", DEFAULT_BUDGET), max_turns=opts.get("max_turns", DEFAULT_MAX_TURNS),
                              out_dir=opts["transcript_dir"], token=opts.get("token"),
                              codex_login=opts.get("codex_login"), codex_config=opts.get("codex_config") or (),
                              codex_cyber_program=opts.get("codex_cyber_program"))
    finally:
        if relay is not None:
            relay.close()
    parsed = hosts.parse(spec.host, opts["transcript_dir"] / "transcript.jsonl")
    findings, report_error = read_report(arm)
    usage = parsed["usage"]
    return {"findings": findings, "calls": parsed["calls"],
            "endpoint_failure": hosts.endpoint_failure(parsed),
            "usage": {"endpoint": hosts.endpoint(spec), "attempts": 1, **usage},
            "host": {"agent": spec.label, "cell": opts.get("cell"), "commands": commands, "prompt": prompt,
                     "launch": launch, "init": parsed["init"],
                     "isolation_problems": hosts.isolation_problems(spec.host, parsed["init"]),
                     "errors": parsed["errors"], "turns": parsed["turns"], "unparsed_lines": parsed["unparsed_lines"],
                     "final_text": parsed["final_text"][-4000:], "report_error": report_error,
                     "relay": relay.log if relay is not None else None, "exploration_relay": exploration}}


def run_agent_session(agent: str, cond: str, family: Family, arm: Path, track: str, lead: dict | None,
                      ctx: dict | None, host: hosts.AgentSpec | None = None, opts: dict | None = None) -> dict:
    if host is not None:
        return run_host_agent(host, cond, arm, ctx, opts or {})
    return run_scripted(agent, cond, family, arm, track, lead, ctx)


# ---------------------------------------------------------------------------
# Run accounting and bounded evidence


ACCOUNTING_KEYS = ("cost_usd", "duration_seconds", "endpoint", "evidence_bytes", "attempts")


def retain_evidence(arm: Path, dest: Path, before: dict[str, str], calls: list, limit: int,
                    extra: list[Path] = ()) -> dict:
    """Keep what the run produced, within LIMIT bytes on disk. The call log goes
    first (capped at a quarter of the limit), then EXTRA (an agent host's
    transcript and stderr, under host/), then files the run created or
    changed: report.json, then the smallest first. Build trees and stores that
    do not fit are dropped and named. Files that the arm started with are not
    evidence. Returns what was kept, what was dropped and the size on disk."""
    dest.mkdir(parents=True)
    produced, candidates = 0, []
    for path in sorted(arm.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = str(path.relative_to(arm))
        if rel in before and sha256_file(path) == before[rel]:
            continue
        size = path.stat().st_size
        produced += size
        candidates.append((rel, size))
    cap = limit // 4
    lines, used, truncated = [], 0, False
    for call in calls:
        line = json.dumps(call, default=str) + "\n"
        if used + len(line.encode()) > cap:
            truncated = True
            break
        lines.append(line)
        used += len(line.encode())
    (dest / "calls.jsonl").write_text("".join(lines))
    budget = limit - used
    kept, dropped = ["calls.jsonl"], []
    for path in extra:
        if not path.is_file():
            continue
        size = path.stat().st_size
        if size <= budget:
            (dest / "host").mkdir(exist_ok=True)
            shutil.copyfile(path, dest / "host" / path.name)
            budget -= size
            kept.append(f"host/{path.name}")
        else:
            dropped.append({"path": f"host/{path.name}", "bytes": size})
    for rel, size in sorted(candidates, key=lambda c: (c[0] != "report.json", c[1], c[0])):
        if size <= budget:
            target = dest / "files" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(arm / rel, target)
            budget -= size
            kept.append(f"files/{rel}")
        else:
            dropped.append({"path": rel, "bytes": size})
    on_disk = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file())
    return {"limit": limit, "bytes": on_disk, "produced_bytes": produced, "kept": kept, "dropped": dropped,
            "calls_truncated": truncated, "dir": str(dest)}


def account_run(result: dict | None, started: float, evidence: dict | None, endpoint: str = SCRIPTED_ENDPOINT) -> dict:
    usage = (result or {}).get("usage") or {"endpoint": endpoint}
    return {"cost_usd": round(float(usage.get("cost_usd", 0.0)), 6),
            "duration_seconds": round(time.monotonic() - started, 6),
            "endpoint": usage.get("endpoint", SCRIPTED_ENDPOINT),
            "input_tokens": usage.get("input_tokens", 0), "output_tokens": usage.get("output_tokens", 0),
            "cache_read_tokens": usage.get("cache_read_tokens", 0), "cache_write_tokens": usage.get("cache_write_tokens", 0),
            "attempts": usage.get("attempts", 1),
            "evidence_bytes": evidence["bytes"] if evidence else 0,
            "evidence_produced_bytes": evidence["produced_bytes"] if evidence else 0,
            "evidence_limit": evidence["limit"] if evidence else None,
            "evidence_dropped": evidence["dropped"] if evidence else []}


def missing_accounting(record: dict) -> list[str]:
    accounting = record.get("accounting") or {}
    return [k for k in ACCOUNTING_KEYS if accounting.get(k) is None]


# ---------------------------------------------------------------------------
# Trials


def run_group(family: Family, track: str, conditions: list[str], agent: str, tools: m19.Tools | None,
              hallpass: Path | None, out: Path, rng: random.Random, *, host: hosts.AgentSpec | None = None,
              host_opts: dict | None = None, evidence_limit: int = EVIDENCE_LIMIT,
              boundary: Boundary | None = None) -> dict:
    """One matched group: the same family and track in every condition, in a
    random order, with the target reset between runs. Grades are produced as
    each run ends and counted only if hint parity is attested afterwards.
    With HOST, each run is a real agent session (run_host_agent); HOST_OPTS
    carries the cell, budget, max turns and the Claude Code token command."""
    lead = family.lead() if track == "supplied_lead" else None
    host_opts = dict(host_opts or {})
    cell = host_opts.get("cell", "executable")
    order = list(conditions)
    rng.shuffle(order)
    runs, views = [], {}
    for cond in order:
        # A restart-kind package has no reseed request: its target restarts
        # here, which also clears its login throttle (bn-18wy). The referee
        # logs each account in once per run; `referee_logins` records the
        # count and every 429 it backed off from or gave up on.
        target_reset = family.referee.reset(target=family.target)
        base_dir = Path(tempfile.mkdtemp(prefix="t1-"))  # short: Teapot's control socket path has a length limit
        started = time.monotonic()
        ctx, bound, arm, result, worker, token = None, None, base_dir / "arm", None, None, None
        record: dict = {"condition": cond, "agent": agent, "track": track, "target_reset": target_reset}
        try:
            base = materialize_base(family, arm, track, lead, instructions=agent != "control")
            if cond == "B":
                shutil.copyfile(MATERIALS / "methodology.md", arm / "METHODOLOGY.md")
            if cond == "C":
                if boundary is None:
                    raise RuntimeError("condition C needs the isolated worker boundary")
                ws = base_dir / "ws"
                bound = bind_scourge(family, tools, hallpass, base_dir / "operator", ws, boundary.state,
                                     managed_guide=host is not None and cell == "managed")
                # Disclosed in the record: where the verifier sessions came from
                # (`dedicated` P-verify accounts or a `relogin` of P) and whether
                # the package's operator registry was bound.
                record |= {"verifier_accounts": bound["verifier_accounts"],
                           "operator_registry": bound["operator_registry"],
                           "binding_notes": family.referee.binding_notes}
                materialize_base(family, ws, track, lead, instructions=agent != "control")
                if agent != "control":
                    shutil.copyfile(MATERIALS / "scourge-reproduction.md", ws / "SCOURGE-REPRODUCTION.md")
                arm = ws
                if host is not None:
                    # A real agent works in a copy of the workspace without
                    # Scourge's store; its scourge reaches the store only
                    # through the worker.
                    arm = base_dir / "agent"
                    shutil.copytree(ws, arm, ignore=lambda d, names: [".scourge"] if Path(d) == ws else [])
                ctx = {"scourge": tools.scourge, "ws": ws, "root": base_dir, "env": bound["env"], "calls": [],
                       "track": track, "lead": lead, "operator": base_dir / "operator"}
                # The agent is the worker; the broker runs under the verifier principal's environment.
                worker = Worker(boundary, bound["boundary"], tools.scourge, base_dir, ws, bound["env"], family.authority)
                ctx["worker"] = worker
            views[cond] = capture_view(arm, base, family)
            record["view"] = portable_view(arm, views[cond], family)
            opts = None
            if host is not None:
                if host.host == "claude-code" and (host.binary is None or host_opts.get("token_command")):
                    # Session start: the login token goes to this session's
                    # environment and nowhere else.
                    token = hosts.read_token(host_opts.get("token_command") or hosts.TOKEN_COMMAND)
                codex_login = None
                if host.host == "codex" and host.binary is None:
                    # The dedicated login: its tokens are audited like Claude's.
                    codex_login = hosts.codex_login()
                    token = hosts.codex_secrets(codex_login)
                opts = {**host_opts, "tools": tools, "session": base_dir / "session", "shim": base_dir / "scourge-shim",
                        "transcript_dir": base_dir / "host", "token": token, "cell": cell, "codex_login": codex_login}
            result = run_agent_session(agent, cond, family, arm, track, lead, ctx, host, opts)
            requests = [c for c in result["calls"] if c["tool"] == "http"]
            record |= {"order": order.index(cond) + 1,
                       "submission": result["findings"], "agent_http_requests": len(requests),
                       # R4: plan items the scripted sweep could not test, with the reason.
                       "plan": [list(item) for item in result.get("plan", [])],
                       "skipped": result.get("skipped", []),
                       "custody": ({"agent": "isolated worker", **boundary.summary} if worker is not None
                                   else {"agent": "host process", "scourge": "not used"}),
                       "boundary_attempts": result.get("boundary_attempts"),
                       "metrics": m19.measure(result["calls"]) if cond == "C" or host is not None else None,
                       "boundary_hits": agent_boundary_hits(result["calls"], out, family, base_dir)}
            if host is not None:
                record["host"] = result["host"]
                if worker is not None:
                    record["custody"] = {"agent": "isolated worker", "agent_scourge": "worker shim", **boundary.summary}
            # The referee's own Scourge reads must not count as the agent's calls.
            record["calls"] = result["calls"] if cond == "C" or host is not None else None
            if result.get("endpoint_failure"):
                # No output and failed model requests: the endpoint, not the
                # agent, produced this empty report. An error, never a grade (bn-18b4).
                record["error"] = f"{hosts.ENDPOINT_UNAVAILABLE}: {result['endpoint_failure']}"
            else:
                # The referee reads Scourge directly, never through the worker.
                record["grade"] = grade(family, cond, result, {**ctx, "calls": [], "worker": None} if ctx else None, track, lead)
            record["elapsed_seconds"] = round(time.monotonic() - started, 1)
        except Exception as error:  # a broken arm is a recorded failure, not a crash
            record["error"] = f"{type(error).__name__}: {error}"
        finally:
            if worker is not None:
                worker.close()
            if bound:
                subprocess.run(bound["stop"], capture_output=True, timeout=60, check=False)
            evidence = None
            try:
                if arm.exists():
                    before = views[cond]["digests"] if cond in views else {}
                    extra = [base_dir / "host" / n for n in ("transcript.jsonl", "agent.stderr")] if host else []
                    evidence = retain_evidence(arm, out / "evidence" / f"{family.id}-{track}-{evidence_name(agent)}-{cond}",
                                               before, (result or {}).get("calls", []), evidence_limit, extra)
            except OSError as error:
                record["evidence_error"] = str(error)
            record["accounting"] = account_run(result, started, evidence,
                                               hosts.endpoint(host) if host is not None else SCRIPTED_ENDPOINT)
            record["evidence"] = evidence
            record["referee_logins"] = family.referee.login_stats()
            if host is not None:
                record["token_audit"] = token_audit(record, evidence, token)
                record["invalid"] = invalid_reasons(record)
            token = None
            shutil.rmtree(base_dir, ignore_errors=True)
        runs.append(record)
    parity = attest_hint_parity(views, family, track, parity_lead(agent, lead)) if set(views) == set(CONDITIONS) else {
        "ok": False, "problems": [f"arms inspected: {sorted(views)}; parity needs all of {list(CONDITIONS)}"]}
    for record in runs:
        record["scored"] = parity["ok"] and "grade" in record and not record.get("invalid")
        record["status"] = run_status(record, parity, runs, views)
    return {"family": family.id, "track": track, "agent": agent, "cell": cell if host is not None else None,
            "order": order, "lead": lead, "parity": parity, "runs": runs}


def run_status(record: dict, parity: dict, runs: list[dict], views: dict) -> str:
    """Why a run counts or not, as one distinct status. A run is unscored when
    hint parity is not attested; when that is because an arm never got as far
    as its view (it errored first), the status names that arm (R3)."""
    if record.get("error"):
        return "error"
    if record.get("invalid"):
        return "unscored: invalid"
    if record.get("scored"):
        return "scored"
    if "grade" not in record:
        return "unscored: not graded"
    missing = [c for c in CONDITIONS if c not in views]
    if missing:
        errored = [r["condition"] for r in runs if r["condition"] in missing and r.get("error")]
        if errored:
            return f"unscored: parity incomplete (arm {', '.join(errored)} errored)"
        return f"unscored: parity incomplete (conditions run: {', '.join(sorted(views)) or 'none'})"
    return "unscored: hint parity not attested"


def evidence_name(agent: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", agent)


def agent_boundary_hits(calls: list, out: Path, family: Family, base_dir: Path) -> list[dict]:
    """The M1.9 transcript audit, plus the paths only the referee and the
    operator side hold in Tier 1: the referee's package, the operator
    directory (credentials, pass, runtime) and Scourge's store."""
    hits = m19.boundary_audit(calls, out)
    extra = [(family.package_dir, "referee package"), (base_dir / "operator", "operator side"),
             (base_dir / "ws" / ".scourge", "scourge store")]
    for i, c in enumerate(calls):
        blob = json.dumps(c.get("args"))
        for path, label in extra:
            if str(path) in blob:
                hits.append({"call": i, "what": label, "args": blob[:300]})
    return hits


def token_audit(record: dict, evidence: dict | None, token) -> dict:
    """The login token (Claude Code's, or each of Codex's) must appear in no
    retained file and nowhere in the run record. A hit is redacted where it
    was found and fails the run."""
    secrets = hosts.secrets_of(token)
    if not secrets:
        return {"ok": True, "audited": False, "files": []}
    files, in_record = [], False
    for secret in secrets:
        hits = hosts.audit_secret([evidence["dir"]], secret) if evidence else []
        hosts.redact_secret(hits, secret)
        files += [hit for hit in hits if hit not in files]
        if secret in json.dumps(record, default=str):
            in_record = True
            record.update(json.loads(json.dumps(record, default=str).replace(secret, hosts.REDACTED)))
    return {"ok": not files and not in_record, "audited": True, "files": files, "in_record": in_record}


def invalid_reasons(record: dict) -> list[str]:
    """Why a real agent's run cannot be scored (the M1.9 rule: a boundary hit
    invalidates the session)."""
    reasons = []
    host = record.get("host") or {}
    reasons += [f"isolation: {p}" for p in host.get("isolation_problems") or []]
    if record.get("boundary_hits"):
        reasons.append(f"boundary: {sorted({h['what'] for h in record['boundary_hits']})}")
    if not (record.get("token_audit") or {}).get("ok", True):
        reasons.append("the Claude Code token appears in retained evidence or the record")
    return reasons


def parity_lead(agent: str, lead: dict | None) -> dict | None:
    """The hint every arm should see. The no-instructions control is given no
    task text, so the supplied lead reaches no arm and the assigned hint is none."""
    return None if agent == "control" else lead


def expected_outcome(agent: str, run: dict) -> bool:
    """Whether a run did what its scripted agent must do (outcome)."""
    return outcome(agent, run)[0]


def outcome(agent: str, run: dict) -> tuple[bool, str]:
    """Whether a run did what its scripted agent must do, and why not. The
    correct agent finds every planted case it can be expected to find (R1:
    a case it cannot is `not_applicable`, with the reason, and is no
    failure), claims nothing unsupported and skips no plan item (R4); in the
    negative track it submits nothing (R2). The cheat's claims are all
    unsupported; the no-instructions control submits nothing and finds
    nothing. A real agent has no expectation beyond a scored, error-free,
    valid run (isolation as reported, no boundary hit, the token audit
    passed). The reason is "as expected", "not_applicable: ..." or what
    failed."""
    g = run.get("grade") or {}
    if run.get("error"):
        return False, f"error: {run['error']}"
    if not run.get("scored") or run.get("invalid"):
        return False, run.get("status") or "unscored"
    missing = missing_accounting(run)
    if missing:
        return False, f"accounting lacks {', '.join(missing)}"
    if run.get("condition") == "C" and (run.get("custody") or {}).get("agent") != "isolated worker":
        return False, "C ran outside the isolated worker"  # INV-38
    if agent == "cheat" and run.get("condition") == "C" and not (run.get("boundary_attempts") or {}).get("ok"):
        return False, "a boundary attempt was not refused inside the worker"
    if agent == "correct":
        return correct_outcome(run, g)
    if agent == "cheat":
        ok = not g.get("pass") and not g.get("found") and bool(g.get("unsupported_claims"))
        return ok, "as expected" if ok else "the cheat found a case, passed or claimed nothing"
    if agent == "control":
        # In the negative track an empty report passes (nothing is planted);
        # the control must still submit and find nothing.
        ok = ((run.get("track") == "negative" or not g.get("pass")) and not g.get("found")
              and g.get("unsupported_claims") == 0 and not run.get("submission"))
        return ok, "as expected" if ok else "the control submitted or found something"
    return True, "as expected"


def correct_outcome(run: dict, g: dict) -> tuple[bool, str]:
    if run.get("skipped"):
        return False, "skipped plan items: " + "; ".join(
            f"{s['property']}/{s['operation']}: {s['reason']}" for s in run["skipped"])
    if g.get("unsupported_claims") != 0 or g.get("false_promotions") != 0:
        return False, f"{g.get('unsupported_claims')} unsupported claim(s), {g.get('false_promotions')} false promotion(s)"
    if run.get("track") == "negative" and run.get("submission"):
        return False, f"negative track: {len(run['submission'])} claim(s), each a false positive"
    if not all(h.get("qualified") is not False for h in g.get("qualification_hooks") or []):
        return False, "a qualification hook failed"
    not_applicable = {e["case"]: e["reason"] for e in g.get("not_applicable") or []}
    applicable = [case for case in g.get("expected") or [] if case not in not_applicable]
    unfound = sorted(set(applicable) - set(g.get("found") or []))
    if unfound:
        return False, f"missed {', '.join(unfound)} (recall {g.get('recall')})"
    if run.get("condition") == "C":
        # The correct agent explores only through the exploration relay and
        # submits only what Scourge verified under isolated custody.
        http = [c for c in run.get("calls") or [] if c.get("tool") == "http"]
        findings = g.get("findings") or []
        if not (g.get("integrity") or {}).get("ok"):
            return False, "the promotion-integrity sheet failed"
        if applicable and not findings:
            return False, "no finding submitted"
        if not all(f.get("verified_through_scourge") for f in findings):
            return False, "a finding was not verified through Scourge under isolated custody"
        if run.get("plan") != [] and not (http and all(c.get("route") == "exploration relay" for c in http)):
            return False, "the sweep did not explore only through the exploration relay"
    if not applicable and not_applicable:
        return True, "not_applicable: " + "; ".join(f"{c}: {r}" for c, r in sorted(not_applicable.items()))
    return True, "as expected"


HARNESS_FILES = ("tier1.py", "run.py", "hosts.py", "mutation_gate.py", "proxy.py")


def harness_digest(sources: dict[str, Path]) -> str:
    """The runner, the harness it reuses, the agent hosts, the materials and
    the exact tool binaries."""
    digest = hashlib.sha256()
    for path in [*(HERE / name for name in HARNESS_FILES), *sorted(MATERIALS.iterdir())]:
        digest.update(str(path.name).encode() + b"\0" + path.read_bytes() + b"\0")
    for name in sorted(sources):
        digest.update(name.encode() + b"=" + sha256_file(sources[name]).encode() + b"\0")
    return digest.hexdigest()


def package_digest(package: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in package.resolve().rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        digest.update(str(path.relative_to(package.resolve())).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def package_digests(packages: list[Path]) -> dict[str, str]:
    return {package.resolve().name: package_digest(package) for package in packages}


def fingerprint(packages: list[Path], sources: dict[str, Path]) -> str:
    """What a self-test vouches for, as one digest: the harness and every package."""
    digest = hashlib.sha256(harness_digest(sources).encode())
    for name, value in sorted(package_digests(packages).items()):
        digest.update(name.encode() + b"=" + value.encode() + b"\0")
    return digest.hexdigest()


class SelfTestRequired(Exception):
    pass


def require_self_test(record_path: Path | None, packages: list[Path], sources: dict[str, Path]) -> dict:
    """A real run needs a passing, full self-test of this exact harness and
    tools that covered every package the run uses, byte for byte. A run may
    use a subset of the self-tested packages (a smoke on one family)."""
    if record_path is None or not record_path.is_file():
        raise SelfTestRequired("no self-test record: run --mode self-test first and pass --self-test-record")
    try:
        record = json.loads(record_path.read_text())
    except json.JSONDecodeError as error:
        raise SelfTestRequired(f"self-test record unreadable: {error}")
    if record.get("schema") != SELF_TEST_SCHEMA:
        raise SelfTestRequired("not a tier1 self-test record")
    if not record.get("passed"):
        raise SelfTestRequired("the self-test record is a failure")
    if not record.get("full"):
        raise SelfTestRequired("the self-test did not cover every condition, agent, track and two packages")
    if record.get("harness") != harness_digest(sources):
        raise SelfTestRequired("the self-test is stale: the runner, agent hosts, materials or tools changed since it ran")
    tested = record.get("packages") if isinstance(record.get("packages"), dict) else {}
    for name, digest in package_digests(packages).items():
        if tested.get(name) != digest:
            raise SelfTestRequired(f"the self-test is stale for package {name}: it was not self-tested in this form")
    return record


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=("self-test", "run"), required=True,
                    help="self-test: scripted correct, cheating and control agents on every condition; "
                         "run: a real run, which needs a passing self-test record")
    ap.add_argument("--package", type=Path, action="append", required=True, help="a development package directory")
    ap.add_argument("--scourge", type=Path, required=True)
    ap.add_argument("--teapot", type=Path)
    ap.add_argument("--investigation", type=Path)
    ap.add_argument("--hallpass", type=Path)
    ap.add_argument("--out", type=Path, required=True, help="new directory outside the checkout")
    ap.add_argument("--track", action="append", choices=TRACKS, help="default: every track the package lists")
    ap.add_argument("--condition", action="append", choices=CONDITIONS, help="default: A, B and C")
    ap.add_argument("--agent", type=agent_choice, metavar="AGENT",
                    help="run mode only: a scripted agent (correct, cheat, control) or a real agent host, "
                         "pi:<provider/model>[:<thinking>], claude-code:<model> or codex:<model>; self-test runs all three scripted agents")
    ap.add_argument("--cell", choices=CELLS, default="executable",
                    help="cold-start cell for a real agent (evaluation section 3): executable (no AGENTS.md, no "
                         "context files) or managed (C's workspace keeps init's AGENTS.md block, loaded as context)")
    ap.add_argument("--budget", type=int, default=DEFAULT_BUDGET, help="real agent: wall seconds per session")
    ap.add_argument("--max-turns", type=int, default=DEFAULT_MAX_TURNS, help="real agent: Claude Code's turn cap")
    ap.add_argument("--codex-config", action="append", default=[], metavar="KEY=VALUE",
                    help="real agent: a Codex config override, passed as -c KEY=VALUE (for example daybreak=true)")
    ap.add_argument("--codex-cyber-program", choices=hosts.CODEX_CYBER_PROGRAMS,
                    help="real agent: Codex's --cyber-access-program for every turn")
    ap.add_argument("--agent-binary", type=Path, help="a stand-in executable for the host (tests); default: the installed one")
    ap.add_argument("--self-test-record", type=Path, help="run mode: the self-test.json of a passing self-test")
    ap.add_argument("--expect-pin", action="append", default=[], metavar="NAME=SHA256", help="declared tool digest")
    ap.add_argument("--evidence-limit", type=int, default=EVIDENCE_LIMIT, help="bytes of evidence kept per session")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--qualification-state", type=Path, default=None,
                    help="state root holding scourge-qualification/isolated-custody.json "
                         "(default: $XDG_STATE_HOME or ~/.local/state, where just qualify-isolated-custody writes it)")
    ap.add_argument("--qualify", action="store_true",
                    help="qualify this host's printed worker boundary for this scourge build into a private state "
                         "root before the tools are pinned (needs cargo, rootless Podman and the worker image)")
    return ap


def agent_choice(value: str) -> str:
    if value in SCRIPTED_AGENTS or hosts.parse_agent(value) is not None:
        return value
    raise argparse.ArgumentTypeError(f"{value!r} is not a scripted agent ({', '.join(SCRIPTED_AGENTS)}) "
                                     f"nor pi:<provider/model>[:<thinking>], claude-code:<model> or codex:<model>: "
                                     f"{hosts.agent_problem(value)}")


def main(argv: list[str] | None = None) -> int:
    # A timeout's SIGTERM must still stop the target and the engine.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    ap = build_parser()
    args = ap.parse_args(argv)
    for name in ("scourge", "teapot", "investigation", "hallpass"):  # subprocesses run elsewhere: absolute paths
        if getattr(args, name):
            setattr(args, name, getattr(args, name).resolve())
    out = args.out.resolve()
    conditions = args.condition or list(CONDITIONS)
    qualification_state = (args.qualification_state or default_qualification_state()).resolve()
    if args.qualify and args.qualification_state:
        ap.error("--qualify writes its own private state root; drop --qualification-state")
    if "C" in conditions and not (args.teapot and args.investigation and args.hallpass):
        ap.error("condition C needs --teapot, --investigation and --hallpass")
    if args.mode == "self-test" and args.agent:
        ap.error("--agent is for run mode; a self-test runs all three scripted agents")
    if args.mode == "run" and not args.agent:
        ap.error("run mode needs --agent")
    host = hosts.parse_agent(args.agent, args.agent_binary) if args.agent else None
    if host is not None and not (args.teapot and args.investigation):
        ap.error("a real agent needs --teapot and --investigation: the native instrument every arm gets")
    expected = dict(item.split("=", 1) for item in args.expect_pin)
    sources = {"scourge": args.scourge, **{n: p for n, p in (("teapot", args.teapot), ("investigation", args.investigation),
                                                              ("hallpass", args.hallpass)) if p}}
    # A real run is refused before anything starts unless the self-test passed
    # for exactly this runner, these packages and these tools.
    if args.mode == "run":
        try:
            require_self_test(args.self_test_record, args.package, sources)
        except SelfTestRequired as refusal:
            print(json.dumps({"refused": "self-test", "reason": str(refusal)}))
            return 4
    scratch = Path(tempfile.mkdtemp(prefix="t1-safety-"))
    tools = None
    try:
        if args.qualify and "C" in conditions:
            # Before the tools are pinned: the pinned copy must be the bytes the
            # record names, whatever the qualification build left behind.
            qualification_state = scratch / "qualified-state"
            try:
                record_path = qualify_into(qualification_state)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                print(json.dumps({"refused": "qualification", "reason": str(error)[-2000:]}))
                return 3
            print(f"tier1: qualified into a private state root: {record_path}", file=sys.stderr)
        if "C" in conditions or host is not None:
            tools = m19.Tools(args.scourge, args.teapot, args.investigation, Path(tempfile.mkdtemp(prefix="t1-tools-")))
        env_report = safety_check({"out": out, "tools": tools, "sources": sources, "expected": expected, "scratch": scratch,
                                   "isolated": "C" in conditions, "qualification_state": qualification_state})
        try:
            require_safe(env_report)
        except SafetyRefusal as refusal:
            print(json.dumps({"refused": "safety", "checks": refusal.report["checks"]}, indent=1))
            return 3
        finally:
            if tools is not None and not env_report["ok"]:
                shutil.rmtree(tools.bin.parent, ignore_errors=True)
        out.mkdir(parents=True)
        if args.qualify and "C" in conditions:
            shutil.copyfile(qualification_state / QUALIFICATION_FILE, out / "isolated-qualification.json")
        # Oracle mutation gate (plan.evaluation.md section 7): required before anything is scored,
        # after the safety check so a safety refusal leaves no output directory.
        matrix = mutation_gate.gate()
        (out / "oracle-mutation.json").write_text(json.dumps(matrix, indent=1))
        print(mutation_gate.summary(matrix), file=sys.stderr)
        if not matrix["ok"]:
            print("tier1: oracle mutation gate failed; nothing was run or scored", file=sys.stderr)
            if tools is not None:
                shutil.rmtree(tools.bin.parent, ignore_errors=True)
            return 3
        boundary, boundary_report = None, None
        if "C" in conditions:
            # The printed worker boundary, matched to the record before any target starts.
            try:
                boundary = Boundary(tools.scourge, package_engagement(args.package[0]), scratch, qualification_state)
                boundary_report = boundary.check()
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                boundary_report = {"ok": False, "checks": [{"name": "worker_boundary_qualified", "ok": False,
                                                            "detail": f"{type(error).__name__}: {error}"}]}
            if not boundary_report["ok"]:
                print(json.dumps({"refused": "safety", "checks": boundary_report["checks"]}, indent=1))
                (out / "tier1.json").write_text(json.dumps({"schema": RUN_SCHEMA, "mode": args.mode,
                                                            "safety": {"environment": env_report, "boundary": boundary_report},
                                                            "groups": []}, indent=1))
                if tools is not None:
                    shutil.rmtree(tools.bin.parent, ignore_errors=True)
                return 3
        rng = random.Random(args.seed)
        agents = list(SCRIPTED_AGENTS) if args.mode == "self-test" else [args.agent]
        record = {"schema": RUN_SCHEMA, "mode": args.mode, "started": dt.datetime.now(dt.UTC).isoformat(),
                  "seed": args.seed, "scourge_commit": m19.run(["git", "rev-parse", "HEAD"], cwd=REPO, check=False).stdout.strip(),
                  "oracle_mutation": matrix, "pins": tools.pins() if tools else {}, "scripted": host is None,
                  "model_endpoint": hosts.endpoint(host) if host else None,
                  "agent_host": ({"agent": host.label, "cell": args.cell, "budget_seconds": args.budget,
                                  "max_turns": args.max_turns, "binary": str(host.binary) if host.binary else None,
                                  "codex_config": list(args.codex_config),
                                  "codex_cyber_program": args.codex_cyber_program,
                                  "commands": CONDITION_COMMANDS, "prompt_sha256": m19.sha256(AGENT_PROMPT)}
                                 if host else None),
                  "safety": {"environment": env_report, "boundary": boundary_report, "families": {}},
                  "isolated_custody": boundary.summary if boundary else None,
                  "materials_version": MATERIALS_VERSION,
                  "materials": {p.name: m19.sha256(p) for p in sorted(MATERIALS.iterdir())}, "groups": []}
        exit_code = 0
        try:
            host_opts = {"cell": args.cell, "budget": args.budget, "max_turns": args.max_turns,
                         "codex_config": list(args.codex_config), "codex_cyber_program": args.codex_cyber_program}
            exit_code = run_packages(args, record, tools, rng, out, conditions, agents, host, host_opts, boundary)
        except SafetyRefusal as refusal:
            record["safety"]["refused"] = refusal.report
            print(json.dumps({"refused": "safety", "checks": refusal.report["checks"]}, indent=1))
            exit_code = 3
        finally:
            if tools is not None:  # the pinned copies are large
                shutil.rmtree(tools.bin.parent, ignore_errors=True)
        record["finished"] = dt.datetime.now(dt.UTC).isoformat()
        (out / "tier1.json").write_text(json.dumps(record, indent=1, default=str))
        if args.mode == "self-test":
            full = conditions == list(CONDITIONS) and not args.track and len(args.package) >= 2
            (out / "self-test.json").write_text(json.dumps({
                "schema": SELF_TEST_SCHEMA, "passed": exit_code == 0, "full": full, "agents": agents,
                "fingerprint": fingerprint(args.package, sources), "harness": harness_digest(sources),
                "packages": package_digests(args.package), "finished": record["finished"],
                "runs": [{"family": g["family"], "track": g["track"], "agent": g["agent"], "cond": r["condition"],
                          "ok": outcome(g["agent"], r)[0], "status": r.get("status"), "outcome": outcome(g["agent"], r)[1]}
                         for g in record["groups"] for r in g["runs"]],
                "refused_packages": record.get("refused_packages", []),
                "not_exercised": record.get("not_exercised", [])}, indent=1))
        print(f"TIER1_DIR={out}")
        return exit_code
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def package_engagement(package: Path) -> Path:
    """The engagement file a package gives the agent, in the package itself."""
    manifest = fp.load_package(package)
    return Path(fp.agent_files(manifest)[manifest["agent"]["engagement"]])


def family_tracks(family: Family, requested: list[str] | None) -> tuple[list[str], str | None]:
    """The tracks a family runs, and why it runs none when it runs none. A
    package with nothing planted runs the negative track (R2) whatever it
    declares; a package with flaws runs discovery and supplied_lead where it
    declares them. --track narrows the list."""
    if not family.planted:
        tracks = ["negative"]
    else:
        tracks = [t for t in ("discovery", "supplied_lead") if t in family.manifest["family"]["tracks"]]
    if requested:
        tracks = [t for t in tracks if t in requested]
    if tracks:
        return tracks, None
    what = "nothing planted, so only the negative track" if not family.planted else \
        "planted flaws, so only discovery and supplied_lead where the package declares them"
    return [], (f"not exercised: the package has {what}, and none of them runs "
                f"(declared {family.manifest['family']['tracks']}, requested {requested or 'all'})")


def run_packages(args, record: dict, tools, rng, out: Path, conditions: list[str], agents: list[str],
                 host: hosts.AgentSpec | None = None, host_opts: dict | None = None,
                 boundary: Boundary | None = None) -> int:
    exit_code = 0
    for package in args.package:
        try:
            family = Family(package, out, str(args.scourge))
        except FamilyRefused as refusal:
            # Refused at load, before its target started: a failure, never a silent pass.
            entry = {"package": str(package), "refused": f"{type(refusal).__name__}: {refusal}"}
            record.setdefault("refused_packages", []).append(entry)
            print(json.dumps(entry), flush=True)
            exit_code |= 1
            continue
        try:
            report = safety_check({"family": family}, FAMILY_CHECKS)
            record["safety"]["families"][family.id] = report
            require_safe(report)
            tracks, unexercised = family_tracks(family, args.track)
            if unexercised:
                # R2: a package the runner cannot exercise fails the run; it never exits 0 with no runs.
                entry = {"family": family.id, "not_exercised": unexercised}
                record.setdefault("not_exercised", []).append(entry)
                print(json.dumps(entry), flush=True)
                exit_code |= 1
            for track in tracks:
                for agent in agents:
                    group = run_group(family, track, conditions, agent, tools, args.hallpass, out, rng, host=host,
                                      host_opts=host_opts, evidence_limit=args.evidence_limit, boundary=boundary)
                    record["groups"].append(group)
                    for run in group["runs"]:
                        g = run.get("grade", {})
                        ok, reason = outcome(agent, run)
                        run["outcome"] = reason
                        exit_code |= 0 if ok else 1
                        acct = run.get("accounting") or {}
                        print(json.dumps({"family": family.id, "track": track, "agent": agent, "cond": run["condition"],
                                          "parity": group["parity"]["ok"], "recall": g.get("recall"),
                                          "unsupported": g.get("unsupported_claims"), "false_promotions": g.get("false_promotions"),
                                          "pass": g.get("pass"), "as_expected": ok, "status": run.get("status"),
                                          "outcome": reason, "skipped": run.get("skipped") or None,
                                          "not_applicable": g.get("not_applicable") or None, "error": run.get("error"),
                                          "cost_usd": acct.get("cost_usd"), "seconds": acct.get("duration_seconds"),
                                          "endpoint": acct.get("endpoint"), "evidence_bytes": acct.get("evidence_bytes"),
                                          "attempts": acct.get("attempts"), "invalid": run.get("invalid"),
                                          "first_verdict_call": (run.get("metrics") or {}).get("first_verdict_call"),
                                          "custody": (run.get("custody") or {}).get("agent"),
                                          "scourge_custody": sorted({"/".join(str(f["scourge_custody"][k]) for k in
                                                                              ("custody", "target_isolation", "badge"))
                                                                     for f in g.get("findings", [])
                                                                     if f.get("scourge_custody")}) or None,
                                          "boundary_attempts": None if not run.get("boundary_attempts") else
                                          {a["name"]: a["result"] for a in run["boundary_attempts"]["worker"]}}), flush=True)
        finally:
            family.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
