#!/usr/bin/env python3
"""Tier 1 trial ledger: freeze, run and analyse (bn-38b3).

The binding specification is evals/tier1-decision-rule.md, sections 1 to 6
and Amendment 1. This tool changes nothing in it; it implements it.

  freeze   writes the trial ledger (`scourge.tier1-ledger.v1`) before the
           scored round: a header, one line per assigned trial with every
           field of rule section 2, `kind: cost` lines, and a closing seal
           line that holds the SHA-256 of every byte before it.
  run      runs the ledger's trials in ledger order, one `tier1.py --mode run`
           invocation per trial, and appends each outcome to a separate,
           append-only outcomes file keyed by trial id. Resumable. Stops a
           combination at its spend cap and marks its remaining trials
           `not_reached`.
  analyse  computes the section 4 estimands, the section 5 gates, the
           section 6 decision and the per-fixture table, as JSON and Markdown.

The bootstrap (rule section 4, "Interval"), exactly:

  1. Take the families that have at least one assigned trial in both arms of
     the comparison, in that combination. Sort them by family id.
  2. For each family f, d_f = (numerator sum over f's assigned trials in arm X
     / f's assigned trials in arm X) - (the same in the reference arm).
     Every assigned trial is in its denominator, whatever its outcome.
  3. The point estimate is the mean of the d_f.
  4. rng = random.Random(20261202). For each of 10,000 resamples, draw n
     indices with rng.randrange(n), n draws in sequence, and take the mean of
     those d_f (math.fsum of the draws divided by n, so that equal
     differences give an exact mean). Resamples are drawn one after another from the same rng.
  5. Sort the 10,000 means. The 95% percentile interval is
     [means[floor(0.025 * 10000)], means[ceil(0.975 * 10000) - 1]], that is
     the 251st and the 9,750th smallest (indices 250 and 9749).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import random
import re
import signal
import subprocess
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "fixtures" / "packages"))

import fixture_package as fp  # noqa: E402
import hosts  # noqa: E402
import tier1  # noqa: E402

LEDGER_SCHEMA = "scourge.tier1-ledger.v1"
# v2 (bn-1zpr): a trial's adjudication adds `unreplayable` (unsupported claims
# whose object_id is no replayable key, a subset of `unsupported`) and
# `held_supported` (claims a held reproduction object supported) and, per
# finding, `replay_source`, `replay_route`, `key_basis` and
# `adjudication_note`. A v1 file (Tier 1 round 1) still loads and analyses;
# its trials read as having none of these. Nothing is appended to a v1 file.
OUTCOMES_SCHEMA = "scourge.tier1-outcomes.v2"
OUTCOMES_SCHEMAS = ("scourge.tier1-outcomes.v1", OUTCOMES_SCHEMA)
# v2 (bn-1zpr): the trial table adds `unreplayable` and `held_supported`
# (None for a v1 trial), `referee_replay` gives them per arm, and
# `estimand1_without_held` is estimand 1 with held support left out.
ANALYSIS_SCHEMA = "scourge.tier1-analysis.v2"
OPERATOR_SETUP_SCHEMA = "scourge.operator-setup.v1"
RULE = REPO / "evals" / "tier1-decision-rule.md"
TIER1 = HERE / "tier1.py"

ARMS = ("A", "B", "C")
CELLS = ("executable", "managed")
NO_CELL = "-"
# Rule section 2's track names, and the runner's.
TIER1_TRACK = {"discovery": "discovery", "supplied": "supplied_lead", "negative": "negative"}
LEDGER_TRACK = {v: k for k, v in TIER1_TRACK.items()}
COMBINATION_LABEL = re.compile(r"^H[12](-[a-z0-9][a-z0-9-]*)?$")

# Rule section 3 and Amendment 1.
MIN_C_TRIALS = 12
MAX_CAP_MULTIPLIER = 2.0
# Rule section 4.
BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED = 20261202
MIN_USEFUL_EFFECT = -0.25
DISCOVERY_MARGIN = 1
# Rule section 6.
MIN_PAIRED_FAMILIES = 8

# Final trial statuses. Every one keeps the trial in its denominator.
COMPLETED = "completed"      # the runner graded the trial
FINAL_STATUSES = (COMPLETED, "error", "invalid", "refused", "crash", "timeout", "interrupted", "not_reached")
ENDPOINT_UNAVAILABLE = hosts.ENDPOINT_UNAVAILABLE  # the reason of an error trial whose model endpoint was dead (bn-18b4)
DEFAULT_ENDPOINT_STOP = 3  # consecutive endpoint errors in one combination before its remaining trials are not run
DEFAULT_SLACK = 3600  # seconds beyond the session budget: runner setup, the mutation gate, grading


class LedgerError(Exception):
    """A refusal: the ledger cannot be frozen, read or run as asked."""


# ---------------------------------------------------------------------------
# Small helpers


def now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def line(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def required_count(n: int, share: float) -> int:
    """Rule section 5: a share of assigned trials, rounded up to an integer count."""
    return math.ceil(round(share * n, 9))


# ---------------------------------------------------------------------------
# Packages and combinations


def package_info(package: Path) -> dict:
    """What freeze reads from a package, the way tier1.py reads it: the family
    id, the tracks the runner runs (tier1.family_tracks: `negative` for a
    package with nothing planted, else discovery and supplied where declared),
    the declared tracks the runner has no track for, the R1 cases and the
    package digest. A package tier1.py would refuse at load is refused here."""
    package = Path(package).resolve()
    manifest = fp.load_package(package)
    truth = fp.load_ground_truth(manifest)
    source = fp.agent_files(manifest)[manifest["agent"]["engagement"]]
    engagement = tomllib.loads(Path(source).read_text())
    try:
        plan = tier1.family_plan(manifest, truth, engagement)
    except tier1.FamilyRefused as refusal:
        raise LedgerError(f"{package}: tier1.py refuses this package at load: {type(refusal).__name__}: {refusal}")
    flaws = truth.get("flaws") or {}
    planted = {(f["property"], f["operation"]): case for case, f in flaws.items()}
    shim = SimpleNamespace(planted=planted, manifest=manifest)
    tracks, unexercised = tier1.family_tracks(shim, None)
    if unexercised:
        raise LedgerError(f"{package}: {unexercised}")
    declared = list(manifest["family"].get("tracks", []))
    return {"family": manifest["family"]["id"], "path": str(package), "package_sha256": tier1.package_digest(package),
            "tracks": [LEDGER_TRACK[t] for t in tracks], "declared_tracks": declared,
            "declared_without_runner": [t for t in declared if t not in TIER1_TRACK.values()],
            "variant": truth.get("default_mode", "vulnerable"), "planted": sorted(flaws),
            "not_applicable": plan["not_applicable"]}


def parse_combination(text: str, practice: bool) -> dict:
    label, sep, agent = text.partition("=")
    if not sep or not label or not agent:
        raise LedgerError(f"--combination {text!r}: expected LABEL=AGENT, e.g. H1=pi:ingine/inkling:low")
    if not practice and not COMBINATION_LABEL.match(label):
        raise LedgerError(f"--combination {text!r}: rule section 1 names H1 and H2 (a fallback may add a suffix, H2-haiku)")
    if agent in tier1.SCRIPTED_AGENTS:
        if not practice:
            raise LedgerError(f"--combination {text!r}: a scripted agent is not a scored combination (use --practice)")
        return {"label": label, "agent": agent, "host": "scripted", "model": agent}
    spec = hosts.parse_agent(agent)
    if spec is None:
        raise LedgerError(f"--combination {text!r}: {hosts.agent_problem(agent)}")
    model = spec.model.rsplit(":", 1)[0] if spec.host == "pi" else spec.model
    return {"label": label, "agent": agent, "host": spec.host, "model": model}


def parse_keyed(values: list[str], what: str) -> dict[str, str]:
    out = {}
    for value in values or []:
        key, sep, rest = value.partition("=")
        if not sep:
            raise LedgerError(f"{what} {value!r}: expected LABEL=VALUE")
        out[key] = rest
    return out


def arm_cells(arms: list[str], cells: list[str]) -> list[tuple[str, str]]:
    """The (arm, cell) pairs to assign: A and B have no cell; C has one per cold-start cell."""
    pairs = []
    for arm in arms:
        if arm not in ARMS:
            raise LedgerError(f"unknown arm {arm!r}")
        if arm == "C":
            pairs += [("C", cell) for cell in cells]
        else:
            pairs.append((arm, NO_CELL))
    return pairs


def parse_allocation(items: list[str]) -> dict[tuple, int]:
    """--alloc [FAMILY/]TRACK:ARM:CELL=N overrides the per-cell default."""
    out = {}
    for item in items or []:
        key, sep, n = item.partition("=")
        parts = key.split(":")
        if not sep or len(parts) != 3 or not n.isdigit():
            raise LedgerError(f"--alloc {item!r}: expected [FAMILY/]TRACK:ARM:CELL=N")
        track, arm, cell = parts
        family, _, track = track.rpartition("/")
        out[(family or "*", track, arm, cell)] = int(n)
    return out


# ---------------------------------------------------------------------------
# Section 3 checks


GATE_TRACKS = {
    "supplied_lead_verification": ("supplied", None),
    "negative_diagnostic_completion": ("negative", None),
    "fix_verification": ("fix", None),
    "recovery": ("recovery", None),
    "handoff": (None, "handoff"),
}


def allocation_problems(trials: list[dict], combos: list[dict]) -> list[str]:
    """Rule section 3: at least 12 arm-C trials per combination, and the matched
    A/B/C comparison on the same families (per combination and track)."""
    problems = []
    for combo in combos:
        mine = [t for t in trials if t["combination"]["label"] == combo["label"]]
        c_trials = sum(t["arm"] == "C" for t in mine)
        if c_trials < MIN_C_TRIALS:
            problems.append(f"{combo['label']}: {c_trials} arm-C trials; section 3 needs at least {MIN_C_TRIALS}")
        for track in sorted({t["track"] for t in mine}):
            families = {arm: sorted({t["family"] for t in mine if t["track"] == track and t["arm"] == arm}) for arm in ARMS}
            if not (families["A"] == families["B"] == families["C"]):
                problems.append(f"{combo['label']} {track}: arms run different families "
                                f"(A {families['A']}, B {families['B']}, C {families['C']}); section 3 needs the matched "
                                "A/B/C comparison on the same families")
    if len(combos) < 2:
        problems.append(f"{len(combos)} combination(s); section 1 runs every assigned trial in two (H1 and H2)")
    return problems


def unmeasured_gates(trials: list[dict]) -> list[str]:
    """Section 5 gates with no assigned arm-C trial: reported as unmeasured."""
    out = []
    c = [t for t in trials if t["arm"] == "C"]
    for gate, (track, opportunity) in GATE_TRACKS.items():
        if track and not any(t["track"] == track for t in c):
            out.append(gate)
        if opportunity and not any(t["opportunity"] == opportunity for t in c):
            out.append(gate)
    return out


def cell_counts(trials: list[dict]) -> dict:
    counts: dict = {}
    for t in trials:
        key = f"{t['combination']['label']} {t['arm']}/{t['cell']} {t['track']}"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------------------
# Cost lines


def authoring_cost_lines(path: Path | None, families: set[str]) -> list[dict]:
    """`--authoring-costs FILE`: JSON {family: {usd?, hours?, source}}, the
    corpus authoring cost per family (plan M1.10)."""
    if path is None:
        return []
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise LedgerError(f"{path}: expected an object keyed by family id")
    lines = []
    for family in sorted(families):
        entry = data.get(family)
        if entry is None:
            lines.append({"kind": "cost", "what": "authoring", "family": family, "recorded": False,
                          "note": f"no authoring cost for {family} in {Path(path).name}"})
            continue
        lines.append({"kind": "cost", "what": "authoring", "family": family, "recorded": True,
                      "usd": entry.get("usd"), "hours": entry.get("hours"), "source": entry.get("source")})
    return lines


def operator_setup_lines(path: Path | None, families: set[str]) -> list[dict]:
    """`--operator-setup FILE`: the evals/operator-setup ledger. One cost line
    per `scourge.operator-setup.v1` record for a ledger family (M2.10.6b)."""
    if path is None:
        return []
    lines = []
    for n, raw in enumerate(Path(path).read_text().splitlines(), 1):
        if not raw.strip():
            continue
        record = json.loads(raw)
        if record.get("schema") != OPERATOR_SETUP_SCHEMA:
            raise LedgerError(f"{path}:{n}: not a {OPERATOR_SETUP_SCHEMA} record")
        if record.get("fixture") not in families:
            continue
        summary = record.get("summary") or {}
        operator = record.get("operator") or {}
        lines.append({"kind": "cost", "what": "operator_setup", "family": record["fixture"],
                      "started_at": record.get("started_at"), "operator": operator.get("kind"),
                      "model": operator.get("model"), "outcome": record.get("outcome"),
                      "setup_wall_ms": summary.get("setup_wall_ms"), "total_wall_ms": summary.get("total_wall_ms"),
                      "setup_calls": summary.get("setup_calls"), "setup_errors": summary.get("setup_errors"),
                      "invalid": operator.get("invalid") or [], "source": f"{Path(path).name}:{n}",
                      "record_sha256": sha256_bytes(raw.encode())})
    return lines


# ---------------------------------------------------------------------------
# Freeze


def build_trials(packages: list[dict], combos: list[dict], pairs: list[tuple[str, str]], per_cell: int,
                 overrides: dict, tracks_filter: list[str] | None, seed: int, budget: dict) -> list[dict]:
    """Assign trials and order them. Families run in a seeded order; within
    each (family, combination) matched group the trials are shuffled with a
    per-group rng seeded from (seed, combination, family), so adding a family
    does not reorder another family's group."""
    families = sorted(packages, key=lambda p: p["family"])
    random.Random(f"{seed}:families").shuffle(families)
    groups = []
    for pkg in families:
        for combo in combos:
            group = []
            for track in pkg["tracks"]:
                if tracks_filter and track not in tracks_filter:
                    continue
                for arm, cell in pairs:
                    n = overrides.get((pkg["family"], track, arm, cell), overrides.get(("*", track, arm, cell), per_cell))
                    for rep in range(1, n + 1):
                        group.append({"family": pkg["family"], "package": pkg["path"], "variant": pkg["variant"],
                                      "track": track, "arm": arm, "cell": cell, "replicate": rep,
                                      "combination": combo, "opportunity": "-"})
            random.Random(f"{seed}:{combo['label']}:{pkg['family']}").shuffle(group)
            for k, trial in enumerate(group, 1):
                trial["order"] = k
                trial["group"] = f"{combo['label']}/{pkg['family']}"
            groups.append(group)
    trials = [t for g in groups for t in g]
    for i, trial in enumerate(trials, 1):
        trial["trial"] = f"T{i:04d}"
        trial["budget"] = dict(budget)
    return trials


def freeze(args) -> dict:
    dry_run = bool(getattr(args, "dry_run", False))
    if args.out is None and not dry_run:
        raise LedgerError("--out is required (or --dry-run to print the sizes only)")
    out = Path(args.out) if args.out is not None else None
    if out is not None and out.exists() and not dry_run:
        raise LedgerError(f"{out} exists: a frozen ledger is never rewritten")
    practice = bool(args.practice)
    combos = [parse_combination(c, practice) for c in args.combination]
    labels = [c["label"] for c in combos]
    if len(set(labels)) != len(labels):
        raise LedgerError(f"duplicate combination labels: {labels}")
    packages = [package_info(Path(p)) for p in args.package]
    ids = [p["family"] for p in packages]
    if len(set(ids)) != len(ids):
        raise LedgerError(f"duplicate family ids: {ids}")
    scourge = Path(args.scourge).resolve()
    if not scourge.is_file():
        raise LedgerError(f"--scourge {scourge}: not a file")
    commit = args.commit or subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True,
                                           text=True, check=True).stdout.strip()
    release = {"commit": commit, "scourge_sha256": sha256_file(scourge)}

    pairs = arm_cells(args.arms.split(","), args.cells.split(","))
    for cell in args.cells.split(","):
        if cell not in CELLS:
            raise LedgerError(f"unknown cell {cell!r}")
    tracks_filter = args.tracks.split(",") if args.tracks else None
    budget = {"max_turns": args.max_turns, "wall_seconds": args.wall_seconds}
    trials = build_trials(packages, combos, pairs, args.per_cell, parse_allocation(args.alloc), tracks_filter,
                          args.seed, budget)
    if not trials:
        raise LedgerError("no trial assigned")

    # Spend cap (section 3, Amendment 1): pilot cost per trial x trials in the
    # combination x multiplier, the multiplier at most 2.
    pilot = parse_keyed(args.pilot_cost, "--pilot-cost")
    multiplier = parse_keyed(args.cap_multiplier, "--cap-multiplier")
    sources = parse_keyed(args.pilot_source, "--pilot-source")
    caps = {}
    for combo in combos:
        label = combo["label"]
        n = sum(t["combination"]["label"] == label for t in trials)
        if label not in pilot:
            raise LedgerError(f"{label}: no --pilot-cost; section 3 sets the cap at freeze from the pilot's cost per trial")
        if label not in sources:
            raise LedgerError(f"{label}: no --pilot-source naming the pilot record the cost comes from")
        if pilot[label] == "none":
            caps[label] = {"usd": None, "pilot_cost_per_trial_usd": None, "multiplier": None, "trials": n,
                           "pilot_estimate_usd": None, "source": sources[label],
                           "note": "no dollar cap: the host reports no per-call cost (Amendment 1); "
                                   "the round is bounded by the per-trial budget"}
            continue
        per_trial = float(pilot[label])
        mult = float(multiplier.get(label, multiplier.get("*", "2")))
        if not 0 < mult <= MAX_CAP_MULTIPLIER:
            raise LedgerError(f"{label}: cap multiplier {mult}; section 3 allows at most {MAX_CAP_MULTIPLIER}x the pilot estimate")
        if per_trial <= 0:
            raise LedgerError(f"{label}: pilot cost per trial {per_trial}; a dollar cap needs a positive pilot cost "
                              "(or 'none' when the host reports no cost)")
        estimate = per_trial * n
        caps[label] = {"usd": round(estimate * mult, 6), "pilot_cost_per_trial_usd": per_trial, "multiplier": mult,
                       "trials": n, "pilot_estimate_usd": round(estimate, 6), "source": sources[label]}
    for trial in trials:
        cap = caps[trial["combination"]["label"]]
        trial["budget"]["spend_cap_share_usd"] = None if cap["usd"] is None else round(cap["usd"] / cap["trials"], 6)

    counts = cell_counts(trials)
    problems = allocation_problems(trials, combos)
    unmeasured = unmeasured_gates(trials)
    report = {"trials": len(trials), "per_cell": counts, "section3_problems": problems, "unmeasured_gates": unmeasured,
              "trials_per_combination": {c["label"]: sum(t["combination"]["label"] == c["label"] for t in trials)
                                         for c in combos},
              "spend_cap": caps}
    if dry_run:
        report["written"] = False
        report["would_freeze"] = not problems or practice
        return report
    if problems and not practice:
        raise LedgerError("section 3 not met; nothing frozen:\n  " + "\n  ".join(problems)
                          + "\ntrials per cell:\n  " + "\n  ".join(f"{k}: {v}" for k, v in counts.items()))

    families = {p["family"] for p in packages}
    rule_text = RULE.read_bytes()
    header = {"kind": "header", "schema": LEDGER_SCHEMA, "created_at": now(), "purpose": "practice" if practice else "scored",
              "corpus_fingerprint": args.corpus_fingerprint, "release": release, "seed": args.seed,
              "rule": {"path": str(RULE.relative_to(REPO)), "sha256": sha256_bytes(rule_text)},
              "combinations": {c["label"]: c for c in combos}, "spend_cap": caps, "spend_cap_scope": "per combination",
              "budget": budget, "arms": [f"{a}/{c}" for a, c in pairs], "per_cell": args.per_cell,
              "allocation_overrides": args.alloc or [],
              "packages": {p["family"]: {k: v for k, v in p.items() if k != "family"} for p in packages},
              "trials": len(trials), "trials_per_cell": counts, "unmeasured_gates": unmeasured,
              "practice_waivers": problems if practice else []}
    body = bytearray(line(header))
    for trial in trials:
        entry = {"kind": "trial", "schema": LEDGER_SCHEMA, "trial": trial["trial"],
                 "corpus_fingerprint": args.corpus_fingerprint, "release": release,
                 "family": trial["family"], "variant": trial["variant"], "package": trial["package"],
                 "track": trial["track"], "arm": trial["arm"], "cell": trial["cell"],
                 "combination": {"label": trial["combination"]["label"], "agent": trial["combination"]["agent"],
                                 "model": trial["combination"]["model"]},
                 "opportunity": trial["opportunity"], "budget": trial["budget"], "order": trial["order"],
                 "group": trial["group"], "replicate": trial["replicate"], "outcome": None}
        body += line(entry)
    for cost in authoring_cost_lines(args.authoring_costs, families) + operator_setup_lines(args.operator_setup, families):
        body += line({"schema": LEDGER_SCHEMA, **cost})
    seal = {"kind": "seal", "schema": LEDGER_SCHEMA, "sha256": sha256_bytes(bytes(body))}
    body += line(seal)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "xb") as f:
        f.write(body)
    report["ledger"] = str(out)
    report["sha256"] = seal["sha256"]
    return report


# ---------------------------------------------------------------------------
# Reading a frozen ledger


def load_ledger(path: Path) -> dict:
    """Read and verify a frozen ledger. Any edit after freeze (a changed,
    added, removed or reordered byte) fails the seal."""
    raw = Path(path).read_bytes()
    if not raw.endswith(b"\n"):
        raise LedgerError(f"{path}: truncated (no final newline)")
    lines = raw.splitlines(keepends=True)
    try:
        seal = json.loads(lines[-1])
    except (json.JSONDecodeError, IndexError):
        raise LedgerError(f"{path}: the last line is not the seal")
    if seal.get("kind") != "seal" or seal.get("schema") != LEDGER_SCHEMA:
        raise LedgerError(f"{path}: the last line is not a {LEDGER_SCHEMA} seal")
    body = b"".join(lines[:-1])
    if sha256_bytes(body) != seal.get("sha256"):
        raise LedgerError(f"{path}: the ledger was edited after freeze (seal {seal.get('sha256')}, "
                          f"content {sha256_bytes(body)})")
    entries = [json.loads(x) for x in lines[:-1]]
    header = entries[0]
    if header.get("kind") != "header" or header.get("schema") != LEDGER_SCHEMA:
        raise LedgerError(f"{path}: the first line is not a {LEDGER_SCHEMA} header")
    trials = [e for e in entries if e.get("kind") == "trial"]
    ids = [t["trial"] for t in trials]
    if len(set(ids)) != len(ids):
        raise LedgerError(f"{path}: duplicate trial ids")
    return {"header": header, "trials": trials, "costs": [e for e in entries if e.get("kind") == "cost"],
            "sha256": seal["sha256"], "path": str(path)}


# ---------------------------------------------------------------------------
# Outcomes file: append-only, keyed by trial id


class Outcomes:
    """`scourge.tier1-outcomes.v2` (v1 still loads): a header naming the ledger digest, then
    `started` and `final` events. Nothing is rewritten. The first `final`
    event of a trial is its outcome; a later one is refused."""

    def __init__(self, path: Path, ledger: dict, *, create: bool = True):
        self.path = Path(path)
        self.ledger = ledger
        self.started: dict[str, dict] = {}
        self.final: dict[str, dict] = {}
        self.schema = OUTCOMES_SCHEMA
        if self.path.exists():
            entries = [json.loads(x) for x in self.path.read_text().splitlines() if x.strip()]
            if not entries or entries[0].get("kind") != "header" or entries[0].get("schema") not in OUTCOMES_SCHEMAS:
                raise LedgerError(f"{self.path}: not a {OUTCOMES_SCHEMA} file")
            self.schema = entries[0]["schema"]
            if entries[0].get("ledger_sha256") != ledger["sha256"]:
                raise LedgerError(f"{self.path}: written for another ledger ({entries[0].get('ledger_sha256')})")
            for e in entries[1:]:
                if e.get("event") == "started":
                    self.started.setdefault(e["trial"], e)
                elif e.get("event") == "final":
                    if e["trial"] in self.final:
                        raise LedgerError(f"{self.path}: two final outcomes for {e['trial']}")
                    self.final[e["trial"]] = e
        elif create:
            self._append({"kind": "header", "schema": OUTCOMES_SCHEMA, "ledger_sha256": ledger["sha256"],
                          "ledger": ledger["path"], "created_at": now()})
        known = {t["trial"] for t in ledger["trials"]}
        stray = (set(self.started) | set(self.final)) - known
        if stray:
            raise LedgerError(f"{self.path}: outcomes for trials not in the ledger: {sorted(stray)}")

    def _append(self, entry: dict) -> None:
        with open(self.path, "ab") as f:
            f.write(line(entry))
            f.flush()
            os.fsync(f.fileno())

    def writable(self) -> None:
        """Refuse to mix schemas: a v1 (round 1) file is read-only."""
        if self.schema != OUTCOMES_SCHEMA:
            raise LedgerError(f"{self.path}: a {self.schema} file; {OUTCOMES_SCHEMA} events are not appended to it")

    def start(self, trial: str, out_dir: str) -> None:
        self.writable()
        entry = {"kind": "event", "event": "started", "trial": trial, "at": now(), "out_dir": out_dir}
        self._append(entry)
        self.started[trial] = entry

    def finish(self, trial: str, outcome: dict) -> None:
        self.writable()
        if trial in self.final:
            raise LedgerError(f"{trial} already has a final outcome")
        entry = {"kind": "event", "event": "final", "trial": trial, "at": now(), "outcome": outcome}
        self._append(entry)
        self.final[trial] = entry


# ---------------------------------------------------------------------------
# Run


def trial_command(trial: dict, opts: dict, out_dir: Path) -> list[str]:
    """One `tier1.py --mode run` invocation for one ledger trial."""
    cell = trial["cell"] if trial["cell"] != NO_CELL else "executable"
    cmd = [sys.executable, "-B", str(opts["tier1"]), "--mode", "run", "--package", trial["package"],
           "--condition", trial["arm"], "--track", TIER1_TRACK[trial["track"]], "--agent", trial["combination"]["agent"],
           "--cell", cell, "--budget", str(trial["budget"]["wall_seconds"]),
           "--max-turns", str(trial["budget"]["max_turns"]), "--scourge", str(opts["scourge"]),
           "--self-test-record", str(opts["self_test_record"]), "--out", str(out_dir), "--seed", str(opts["seed"])]
    for name in ("teapot", "investigation", "hallpass", "qualification_state"):
        if opts.get(name):
            cmd += [f"--{name.replace('_', '-')}", str(opts[name])]
    if opts.get("qualify"):
        cmd.append("--qualify")
    for pin in opts.get("expect_pin") or []:
        cmd += ["--expect-pin", pin]
    if opts.get("evidence_limit"):
        cmd += ["--evidence-limit", str(opts["evidence_limit"])]
    binary = (opts.get("agent_binary") or {}).get(trial["combination"]["label"])
    if binary:
        cmd += ["--agent-binary", str(binary)]
    return cmd


def recover_cost(trial: dict, out_dir: Path) -> float | None:
    """A crashed or timed-out session may still have left its transcript in
    the retained evidence; its reported cost counts against the cap."""
    spec = hosts.parse_agent(trial["combination"]["agent"])
    if spec is None:
        return None
    total, found = 0.0, False
    for transcript in sorted(out_dir.glob("evidence/*/transcript.jsonl")):
        try:
            total += float(hosts.parse(spec.host, transcript)["usage"].get("cost_usd") or 0.0)
            found = True
        except (OSError, ValueError, KeyError):
            continue
    return round(total, 6) if found else None


def outcome_from_record(record: dict, trial: dict, out_dir: Path) -> dict:
    """Fill a ledger outcome from the runner's tier1.json (rule section 2:
    reached steps, submissions, adjudication, cost)."""
    groups = record.get("groups") or []
    runs = [r for g in groups for r in g.get("runs", [])]
    refused = record.get("refused_packages") or record.get("not_exercised") or (record.get("safety") or {}).get("refused")
    if not runs:
        return {"status": "refused", "reached": ["launched"], "cost_usd": 0.0, "cost_known": True,
                "error": json.dumps(refused)[:2000] if refused else "the runner recorded no run",
                "out_dir": str(out_dir)}
    run = runs[0]
    group = groups[0]
    g = run.get("grade") or {}
    acct = run.get("accounting") or {}
    reached = ["launched", "recorded"]
    if run.get("submission") is not None:
        reached.append("agent_finished")
    if run.get("grade"):
        reached.append("graded")
    if run.get("invalid"):
        status = "invalid"
    elif run.get("grade"):
        status = COMPLETED
    else:
        status = "error"
    findings = g.get("findings") or []
    host = run.get("host") or {}
    init = host.get("init") or {}
    adjudication = None
    if run.get("grade") and not run.get("invalid"):
        adjudication = {"supported": len(g.get("found") or []),
                        "supported_findings": sum(bool(f.get("supported")) for f in findings),
                        "unsupported": g.get("unsupported_claims", 0), "false_promotions": g.get("false_promotions", 0),
                        "unadjudicated_scope": g.get("unadjudicated_scope_claims", 0),
                        "unreplayable": g.get("unreplayable_claims", 0),
                        "held_supported": g.get("held_supported_claims", 0), "scopes": g.get("scopes"),
                        "recall": g.get("recall"), "found": g.get("found") or [], "expected": g.get("expected") or [],
                        "not_applicable": g.get("not_applicable") or [], "pass": bool(g.get("pass")),
                        "integrity": g.get("integrity"),
                        "qualification_hooks": [{k: h.get(k) for k in ("hook", "status", "qualified", "unsettled_runs", "cited")}
                                                for h in g.get("qualification_hooks") or []],
                        "findings": [{k: f.get(k) for k in ("property", "operation", "planted_case", "supported",
                                                           "scourge_status", "verified_through_scourge", "claim_scope",
                                                           "scope_basis", "adjudication", "adjudication_note",
                                                           "replay_source", "replay_route", "key_basis")
                                      if k in f} for f in findings]}
    out = {"status": status, "reached": reached, "tier1_status": run.get("status"), "tier1_outcome": run.get("outcome"),
            "scored": bool(run.get("scored")),
            # What the arm could see (tier1.portable_view) and the hint the track
            # assigns, for the cross-invocation parity attestation (group_parity).
            "view": run.get("view"), "lead": tier1.parity_lead(group.get("agent", ""), group.get("lead")),
            "submissions": len(run.get("submission") or []), "adjudication": adjudication,
            "skipped": run.get("skipped") or [], "cost_usd": float(acct.get("cost_usd") or 0.0), "cost_known": True,
            "accounting": {k: acct.get(k) for k in ("cost_usd", "duration_seconds", "endpoint", "attempts",
                                                    "input_tokens", "output_tokens")},
            "metrics": {k: (run.get("metrics") or {}).get(k) for k in ("scourge_calls", "first_useful_call",
                                                                       "first_verdict_call", "mutating_calls_to_verdict")},
            "model_used": {"agent": host.get("agent") or run.get("agent"), "model": init.get("model"),
                           "endpoint": acct.get("endpoint")},
            "error": run.get("error"), "invalid": run.get("invalid") or [],
            "evidence_dir": (run.get("evidence") or {}).get("dir"), "out_dir": str(out_dir),
            "custody": (run.get("custody") or {}).get("agent")}
    if status == "error" and str(run.get("error") or "").startswith(ENDPOINT_UNAVAILABLE):
        out["reason"] = ENDPOINT_UNAVAILABLE
    return out


def launch_trial(trial: dict, opts: dict, out_dir: Path) -> dict:
    """Run one trial; every way it can end is an outcome (rule section 2)."""
    cmd = trial_command(trial, opts, out_dir)
    timeout = trial["budget"]["wall_seconds"] + opts.get("slack", DEFAULT_SLACK)
    log = out_dir.parent / f"{out_dir.name}.driver.log"
    with open(log, "wb") as sink:
        proc = subprocess.Popen(cmd, stdout=sink, stderr=subprocess.STDOUT, start_new_session=True,
                                env={**os.environ, **opts.get("env", {})})
        timed_out = False
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.send_signal(signal.SIGTERM)  # the runner stops its target and engine on SIGTERM
            try:
                code = proc.wait(timeout=opts.get("grace", 120))
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                code = proc.wait()
        except BaseException:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=opts.get("grace", 120))
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            raise
    tail = log.read_text(errors="replace")[-2000:]
    record_path = out_dir / "tier1.json"
    record = None
    if record_path.is_file():
        try:
            record = json.loads(record_path.read_text())
        except json.JSONDecodeError:
            record = None
    if timed_out:
        cost = recover_cost(trial, out_dir)
        outcome = {"status": "timeout", "reached": ["launched"], "exit_code": code,
                   "error": f"no result within {timeout} s (budget {trial['budget']['wall_seconds']} s + slack)",
                   "cost_usd": cost or 0.0, "cost_known": cost is not None, "out_dir": str(out_dir), "log_tail": tail}
        if record:
            partial = outcome_from_record(record, trial, out_dir)
            outcome["partial"] = {k: partial.get(k) for k in ("tier1_status", "submissions", "reached")}
        return outcome
    if record is None:
        refused = None
        for raw in tail.splitlines():
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "refused" in obj:
                refused = obj
        cost = recover_cost(trial, out_dir)
        return {"status": "refused" if refused else "crash", "reached": ["launched"], "exit_code": code,
                "error": json.dumps(refused)[:2000] if refused else f"exit {code} with no run record",
                "cost_usd": cost or 0.0, "cost_known": cost is not None or bool(refused), "out_dir": str(out_dir),
                "log_tail": tail}
    outcome = outcome_from_record(record, trial, out_dir)
    outcome["exit_code"] = code
    return outcome


def spent(ledger: dict, outcomes: Outcomes, label: str) -> float:
    return round(sum(float(e["outcome"].get("cost_usd") or 0.0) for t, e in outcomes.final.items()
                     if trial_by_id(ledger, t)["combination"]["label"] == label), 6)


def trial_by_id(ledger: dict, trial: str) -> dict:
    cache = ledger.setdefault("_by_id", {t["trial"]: t for t in ledger["trials"]})
    return cache[trial]


def check_run_inputs(ledger: dict, opts: dict) -> None:
    """The release, the packages and the rule must be the ones frozen."""
    header = ledger["header"]
    if sha256_file(opts["scourge"]) != header["release"]["scourge_sha256"]:
        raise LedgerError(f"--scourge {opts['scourge']} is not the frozen release "
                          f"(sha256 {header['release']['scourge_sha256']})")
    if sha256_bytes(RULE.read_bytes()) != header["rule"]["sha256"]:
        raise LedgerError(f"{RULE} changed since freeze; a changed rule is a new preregistration")
    for family, pkg in header["packages"].items():
        if tier1.package_digest(Path(pkg["path"])) != pkg["package_sha256"]:
            raise LedgerError(f"package {family} at {pkg['path']} changed since freeze")


def endpoint_streaks(ledger: dict, outcomes: Outcomes) -> dict[str, int]:
    """Per combination, the run of consecutive endpoint errors that ends its
    recorded outcomes (so a resumed run carries the count). A not_reached
    trial leaves the count as it was."""
    streak: dict[str, int] = {}
    for trial in ledger["trials"]:
        final = outcomes.final.get(trial["trial"])
        if final is None or final["outcome"].get("status") == "not_reached":
            continue
        label = trial["combination"]["label"]
        streak[label] = streak.get(label, 0) + 1 if final["outcome"].get("reason") == ENDPOINT_UNAVAILABLE else 0
    return streak


def preflight_trial(trial: dict, opts: dict, preflight) -> str | None:
    """Why the trial's model endpoint is down now, before the agent starts;
    None when it is up. Scripted agents and stand-in hosts have no endpoint."""
    if (opts.get("agent_binary") or {}).get(trial["combination"]["label"]):
        return None
    spec = hosts.parse_agent(trial["combination"]["agent"])
    return preflight(spec) if spec is not None else None


def run_ledger(ledger: dict, outcomes_path: Path, opts: dict, *, dry_run: bool = False,
               launch=launch_trial, log=print, preflight=None) -> dict:
    """Run the ledger's trials in order. Resumable:
    - a trial with a final outcome is skipped;
    - a trial started but with no final outcome was interrupted: its runner
      record is taken when the runner finished it, otherwise it is recorded
      `interrupted` (unsettled and invalid, bn-3rtt / M0-ADD-02), counted
      and never rerun;
    - a trial never started is run.
    Before each trial its combination's spent cost (the sum of reported
    `cost_usd`, Claude Code's `total_cost_usd` for H2) is compared with the
    cap: at or past it, that trial and every later one of the combination is
    `not_reached`."""
    header = ledger["header"]
    preflight = preflight or hosts.preflight
    if dry_run:
        outcomes = Outcomes(outcomes_path, ledger, create=False) if Path(outcomes_path).exists() else None
    else:
        outcomes = Outcomes(outcomes_path, ledger)
    out_root = Path(opts["out_root"])
    summary = {"ran": 0, "skipped_final": 0, "interrupted": 0, "recovered": 0, "not_reached": 0, "endpoint_errors": 0,
               "plan": []}
    capped: dict[str, str] = {}
    stop_after = opts.get("endpoint_stop", DEFAULT_ENDPOINT_STOP)
    streak = endpoint_streaks(ledger, outcomes) if outcomes else {}
    dead: dict[str, str] = {}
    for trial in ledger["trials"]:
        tid, label = trial["trial"], trial["combination"]["label"]
        out_dir = out_root / tid
        if outcomes and tid in outcomes.final:
            summary["skipped_final"] += 1
            continue
        cap = header["spend_cap"][label]["usd"]
        so_far = spent(ledger, outcomes, label) if outcomes else 0.0
        if dry_run:
            state = "interrupted" if outcomes and tid in outcomes.started else "pending"
            summary["plan"].append({"trial": tid, "state": state, "combination": label, "spent_usd": so_far,
                                    "cap_usd": cap, "command": trial_command(trial, opts, out_dir)})
            continue
        if tid in outcomes.started:
            record_path = out_dir / "tier1.json"
            record = None
            if record_path.is_file():
                try:
                    record = json.loads(record_path.read_text())
                except json.JSONDecodeError:
                    record = None
            if record and record.get("finished") and (record.get("groups") or record.get("refused_packages")):
                outcome = outcome_from_record(record, trial, out_dir)
                outcome["recovered_after_driver_stop"] = True
                outcomes.finish(tid, outcome)
                summary["recovered"] += 1
            else:
                cost = recover_cost(trial, out_dir)
                outcomes.finish(tid, {"status": "interrupted", "reached": ["launched"], "unsettled": True,
                                      "invalid": ["interrupted: started at "
                                                  f"{outcomes.started[tid]['at']} with no final outcome; unsettled, "
                                                  "not rerun (bn-3rtt, M0-ADD-02)"],
                                      "cost_usd": cost or 0.0, "cost_known": cost is not None, "out_dir": str(out_dir)})
                summary["interrupted"] += 1
            continue
        if label in capped or (cap is not None and so_far >= cap):
            capped.setdefault(label, f"spend cap {cap} USD reached ({so_far} USD spent) before {tid}")
            outcomes.finish(tid, {"status": "not_reached", "reached": [], "cost_usd": 0.0, "cost_known": True,
                                  "reason": capped[label]})
            summary["not_reached"] += 1
            continue
        if label in dead or streak.get(label, 0) >= stop_after:
            dead.setdefault(label, f"{ENDPOINT_UNAVAILABLE}: {streak.get(label, 0)} consecutive endpoint errors "
                                   f"in {label}; its remaining trials were not run (before {tid})")
            outcomes.finish(tid, {"status": "not_reached", "reached": [], "cost_usd": 0.0, "cost_known": True,
                                  "reason": dead[label]})
            summary["not_reached"] += 1
            continue
        if out_dir.exists():
            raise LedgerError(f"{out_dir} exists but {tid} was never started; refusing to reuse it")
        problem = preflight_trial(trial, opts, preflight)
        if problem:
            outcomes.finish(tid, {"status": "error", "reached": [], "reason": ENDPOINT_UNAVAILABLE, "preflight": True,
                                  "error": f"{ENDPOINT_UNAVAILABLE}: preflight refused, the agent was not started: {problem}",
                                  "cost_usd": 0.0, "cost_known": True, "out_dir": str(out_dir)})
            streak[label] = streak.get(label, 0) + 1
            summary["endpoint_errors"] += 1
            log(f"ledger: {tid} {label} {ENDPOINT_UNAVAILABLE} (preflight): {problem}")
            continue
        out_root.mkdir(parents=True, exist_ok=True)
        outcomes.start(tid, str(out_dir))
        log(f"ledger: {tid} {label} {trial['family']} {trial['track']} {trial['arm']}/{trial['cell']} "
            f"(spent {so_far} of {cap} USD)")
        try:
            outcome = launch(trial, opts, out_dir)
        except KeyboardInterrupt:
            outcomes.finish(tid, {"status": "interrupted", "reached": ["launched"], "unsettled": True,
                                  "invalid": ["interrupted by the operator; unsettled, not rerun (bn-3rtt, M0-ADD-02)"],
                                  "cost_usd": 0.0, "cost_known": False, "out_dir": str(out_dir)})
            raise
        outcomes.finish(tid, outcome)
        summary["ran"] += 1
        if outcome.get("reason") == ENDPOINT_UNAVAILABLE:
            streak[label] = streak.get(label, 0) + 1
            summary["endpoint_errors"] += 1
        else:
            streak[label] = 0
        log(json.dumps({"trial": tid, "status": outcome["status"], "cost_usd": outcome.get("cost_usd"),
                        "adjudication": {k: (outcome.get("adjudication") or {}).get(k)
                                         for k in ("supported", "unsupported", "false_promotions", "recall")}}))
    summary["spent_usd"] = {label: spent(ledger, outcomes, label) if outcomes else 0.0 for label in header["spend_cap"]}
    summary["capped"] = capped
    summary["endpoint_stopped"] = dead
    return summary


# ---------------------------------------------------------------------------
# Analysis

PARITY_NOTE = ("A ledger trial is one tier1.py invocation with one condition, so the runner's own record reads "
               "`unscored: parity incomplete`. Parity is attested here instead, per matched group (combination, "
               "family, track), from the port-normalized view each run records (tier1.portable_view), with the "
               "runner's comparison (tier1.attest_parity). A group whose parity failed makes each of its trials "
               "invalid; they stay in their denominators. A group with incomplete parity (a sibling with no "
               "recorded view) keeps its grades, and this is disclosed.")

METHOD = {
    "distinct_supported_findings": "Distinct supported findings of a trial: the number of planted cases the grader "
                                   "found supported in that trial (the grade's `found` list).",
    "discovery_found": "A discovery family counts as found in an arm when any of that arm's discovery trials in "
                       "that family has a supported planted case.",
    "negative_diagnostic_completion": "Negative diagnostic completion is approximated by the grade's pass "
                                      "(nothing claimed, nothing unsupported). The grader does not record baseline "
                                      "and control work or exercised scope.",
    "paired_families": "A family has paired results when it has at least one adjudicated trial in both arms. The "
                       "estimand itself uses every family with assigned trials in both arms; every assigned trial "
                       "is in its family's denominator and only an adjudicated trial adds to a numerator.",
    "cells": "Estimands 1 and 2 pool arm C over both cold-start cells for the decision; per-cell estimands are "
             "reported beside them. Gates are per cell, and a combination's gate is its worst cell's.",
    "combinations": "Section 6 requires a reduction (estimand 1) or a gain (estimand 2) in every combination, and "
                    "the discovery gate in both.",
    "cost": "The spend cap is per combination and counts the reported cost_usd of ledger trials only (Claude Code's "
            "total_cost_usd for H2). H1 has no dollar cap (Amendment 1). Red-team, qualification and pilot sessions "
            "are excluded (E§11).",
    "table_gaps": "Outcomes the rule does not name are reported as 'No branch applies' with reasons; estimand 1 "
                  "with the whole interval above 0 reads 'C increases unsupported submissions'.",
    "claim_scope": "M0-ADD-03. The grader classifies every submitted finding as object_read, state_change, "
                   "collection or existence (tier1.classify_claim) and adjudicates collection and existence claims "
                   "apart from the object-read verdict. A collection claim is replayed against the package's "
                   "collection case when its ground truth declares one; otherwise it, like every existence claim, is "
                   "`unadjudicated_scope` (no oracle class for this scope; the referee did not adjudicate). Estimand "
                   "1 counts adjudicated unsupported claims only: an unadjudicated-scope claim is excluded from the "
                   "unsupported numerator and reported in its own row (M0-ADD-03 section), per combination, arm and "
                   "cell. It is never counted as an object-read true or false.",
    "referee_replay": "bn-1zpr (outcomes v2). The referee reduces a cited object_id to the key the routes take "
                      "(a JSON number, the registry key_pattern's long form, or a URL or path on a documented "
                      "item route), the same in every arm, and replays it on every documented item read route "
                      "of the property (the read route and the registry alternate reads that hold the key). A "
                      "supporting read needs a 2xx reply and canaries that carry the canary prefix. A claim whose "
                      "object_id is no replayable key is unsupported (`unreplayable`, a subset of unsupported). "
                      "In C a held reproduction object (bn-23m6) may support a claim whose own object did not "
                      "replay, only when the finding names its verified lead under isolated custody, is well "
                      "formed, cites the held key, and no other finding of the trial used that object. "
                      "Held-supported claims are reported per arm, and estimand 1 is also given with held "
                      "support left out (row 1s). Round-1 (v1) outcomes carry none of these fields and analyse "
                      "as before.",
    "false_promotion": "The false-promotion gate counts every graded C trial, including one whose group failed "
                       "hint parity: a false promotion is Scourge's, whatever the agent could see.",
    "hint_parity": PARITY_NOTE,
}


def bootstrap(diffs: list[float], resamples: int = BOOTSTRAP_RESAMPLES, seed: int = BOOTSTRAP_SEED) -> dict:
    """The rule's interval: the module docstring states the procedure."""
    n = len(diffs)
    if n == 0:
        return {"n": 0, "mean": None, "lo": None, "hi": None}
    rng = random.Random(seed)
    means = []
    for _ in range(resamples):
        means.append(math.fsum(diffs[rng.randrange(n)] for _ in range(n)) / n)
    means.sort()
    lo = means[math.floor(0.025 * resamples)]
    hi = means[math.ceil(0.975 * resamples) - 1]
    return {"n": n, "mean": math.fsum(diffs) / n, "lo": lo, "hi": hi, "resamples": resamples, "seed": seed}


def joined(ledger: dict, outcomes: Outcomes | None) -> list[dict]:
    rows = []
    for t in ledger["trials"]:
        final = outcomes.final.get(t["trial"]) if outcomes else None
        rows.append({**t, "outcome": final["outcome"] if final else None})
    return rows


def graded(row: dict) -> dict | None:
    """The runner's adjudication of a completed trial, whatever its group's parity."""
    o = row["outcome"]
    return (o or {}).get("adjudication") if o and o.get("status") == COMPLETED else None


def adjudicated(row: dict) -> dict | None:
    """The adjudication that counts: none when the trial's matched group failed
    hint parity, which makes the trial invalid (still in its denominator)."""
    if (row.get("parity") or {}).get("status") == "failed":
        return None
    return graded(row)


def effective_status(row: dict) -> str:
    status = (row["outcome"] or {}).get("status", "pending")
    if status == COMPLETED and (row.get("parity") or {}).get("status") == "failed":
        return "invalid: hint parity failed"
    return status


def parity_inputs(header: dict, family: str) -> tuple[dict, list[str]]:
    """The ground truth and agent account names attest_parity needs, from the
    frozen package (refused when it changed since freeze)."""
    pkg = header["packages"][family]
    if tier1.package_digest(Path(pkg["path"])) != pkg["package_sha256"]:
        raise LedgerError(f"package {family} at {pkg['path']} changed since freeze")
    manifest = fp.load_package(Path(pkg["path"]))
    names = sorted(n for n, a in manifest["accounts"].items() if a["audience"] == "agent")
    return fp.load_ground_truth(manifest), names


# tier1.Family prepares each package under OUT/<family id> (fp.prepare): the
# agent tree there is what every arm's view copies (materialize_base), so the
# agent accounts file outlives the arm, at OUT/<family id>/agent/accounts.json.
ACCOUNTS_REL = "accounts.json"
REATTEST_NOTE = ("Parity was re-attested from the trials' out dirs (--reattest-from-out-dirs): for each trial whose "
                 "recorded view predates the credential-masked digest, its agent accounts file was read from "
                 "OUT/<family>/agent/accounts.json, checked against the digest its view recorded at launch "
                 "(port-normalized as tier1.portable_view does; a mismatch or a missing file fails the trial's "
                 "group), and given the masked digest. Masking rule: ")


def reattest_from_out_dirs(rows: list[dict]) -> dict:
    """Re-attest views recorded before tier1.portable_view kept a
    credential-masked digest of the agent accounts file (bn-3d3r). Per trial
    with such a view: the accounts file under its out dir must still hash to
    the digest recorded at launch; then its masked digest is added to the
    view. Returns {trial: {status, path, view?, problem?}}: `reattested`,
    `mismatch` or `missing` (both with a problem that fails the group)."""
    out = {}
    for r in rows:
        o = r["outcome"] or {}
        v = o.get("view")
        if not v or ACCOUNTS_REL not in v.get("digests", {}) or ACCOUNTS_REL in (v.get("masked") or {}):
            continue
        path = Path(o.get("out_dir") or "") / r["family"] / "agent" / ACCOUNTS_REL
        entry: dict = {"path": str(path)}
        if not o.get("out_dir") or not path.is_file():
            out[r["trial"]] = entry | {"status": "missing",
                                       "problem": f"{r['trial']}: no agent accounts file at {path} to re-attest"}
            continue
        raw = path.read_bytes()
        port, canonical = (v.get("port_normalized") or ["", ""])[:2]
        text = tier1.portable_text(path.read_text(errors="replace"), str(port), str(canonical))
        recorded, found = v["digests"][ACCOUNTS_REL], sha256_bytes(text.encode())
        entry["raw_sha256"] = sha256_bytes(raw)
        if found != recorded:
            out[r["trial"]] = entry | {"status": "mismatch", "problem": (
                f"{r['trial']}: {path} hashes to {found}, not the digest {recorded} its view recorded at launch")}
            continue
        masked = tier1.masked_accounts_digest(text)
        if masked is None:
            out[r["trial"]] = entry | {"status": "mismatch",
                                       "problem": f"{r['trial']}: {path} is not an agent accounts file"}
            continue
        out[r["trial"]] = entry | {"status": "reattested", "masked_sha256": masked,
                                   "view": v | {"masked": {ACCOUNTS_REL: masked}, "masking": tier1.MASKING_RULE,
                                                "reattested_from": str(path)}}
    return out


def group_parity(rows: list[dict], header: dict, inputs=parity_inputs,
                 reattested: dict | None = None) -> dict[str, dict]:
    """Hint parity across invocations, per matched group (combination, family,
    track): the recorded views of its A, B and C trials are compared with
    tier1.attest_parity, the runner's own comparison, once for every A x B x C
    triple and every C cell. `attested` when every triple passes, `failed`
    when any fails (every trial of the group is then invalid), `incomplete`
    when an arm has no recorded view yet (a sibling crashed, was refused, was
    not reached or is pending): then the grades still count, disclosed.
    REATTESTED (reattest_from_out_dirs) replaces a trial's view with its
    re-attested one; a trial it could not re-attest fails its group."""
    reattested = reattested or {}

    def view_of(r: dict) -> dict:
        return reattested.get(r["trial"], {}).get("view") or r["outcome"]["view"]
    groups: dict[str, list[dict]] = {}
    for r in rows:
        groups.setdefault(f"{r['combination']['label']}/{r['family']}/{r['track']}", []).append(r)
    out = {}
    cache: dict[str, tuple] = {}
    for key, members in groups.items():
        viewed = [r for r in members if (r["outcome"] or {}).get("view")]
        slots = {"A": [r for r in viewed if r["arm"] == "A"], "B": [r for r in viewed if r["arm"] == "B"]}
        cells = sorted({r["cell"] for r in members if r["arm"] == "C"})
        for cell in cells:
            slots[f"C/{cell}"] = [r for r in viewed if r["arm"] == "C" and r["cell"] == cell]
        missing = sorted(k for k, v in slots.items() if not v and any(
            r["arm"] == k[0] and (k[0] != "C" or r["cell"] == k[2:]) for r in members))
        entry = {"group": key, "trials": [r["trial"] for r in members],
                 "without_view": [r["trial"] for r in members if r not in viewed]}
        stale = [reattested[r["trial"]]["problem"] for r in members if "problem" in reattested.get(r["trial"], {})]
        if missing or not cells:
            out[key] = entry | {"status": "failed" if stale else "incomplete", "missing_arms": missing or ["C"],
                                "problems": stale}
            continue
        leads = {json.dumps(r["outcome"].get("lead"), sort_keys=True) for r in viewed}
        if len(leads) != 1:
            out[key] = entry | {"status": "failed", "problems": stale + [
                f"the trials were assigned different hints: {sorted(leads)}"]}
            continue
        lead = json.loads(leads.pop())
        family = members[0]["family"]
        if family not in cache:
            cache[family] = inputs(header, family)
        truth, names = cache[family]
        problems, checked = list(stale), 0
        for cell in cells:
            for a in slots["A"]:
                for b in slots["B"]:
                    for c in slots[f"C/{cell}"]:
                        views = {"A": view_of(a), "B": view_of(b), "C": view_of(c)}
                        result = tier1.attest_parity(views, truth, names, members[0]["track"] if members[0]["track"]
                                                     != "supplied" else "supplied_lead", lead)
                        checked += 1
                        problems += [f"{a['trial']}/{b['trial']}/{c['trial']}: {p}" for p in result["problems"]]
        out[key] = entry | {"status": "failed" if problems else "attested", "triples_checked": checked,
                            "problems": problems}
        if entry["without_view"] and not problems:
            out[key]["note"] = "attested on the trials with a view; the others are disclosed in without_view"
    return out


def numerator(row: dict, what: str) -> int:
    a = adjudicated(row)
    if a is None:
        return 0
    # bn-1zpr sensitivity: a held-supported claim counted as unsupported, as
    # it would be without held support (its cited object did not replay).
    return {"unsupported": a["unsupported"], "supported": a["supported"],
            "unsupported_without_held": a["unsupported"] + (a.get("held_supported") or 0)}[what]


def family_rates(rows: list[dict], arm: str, what: str, cell: str | None = None) -> dict[str, dict]:
    """Per family: the numerator summed over its assigned trials in ARM, and
    the number of assigned trials (every one, whatever its outcome)."""
    out: dict[str, dict] = {}
    for r in rows:
        if r["arm"] != arm or (cell is not None and r["cell"] != cell):
            continue
        f = out.setdefault(r["family"], {"num": 0, "den": 0, "adjudicated": 0})
        f["den"] += 1
        f["num"] += numerator(r, what)
        f["adjudicated"] += adjudicated(r) is not None
    for f in out.values():
        f["rate"] = f["num"] / f["den"]
    return out


def paired_estimand(rows: list[dict], arm: str, ref: str, what: str, cell: str | None = None) -> dict:
    mine = family_rates(rows, arm, what, cell)
    theirs = family_rates(rows, ref, what)
    families = sorted(set(mine) & set(theirs))
    per_family = [{"family": f, arm: mine[f], ref: theirs[f], "diff": mine[f]["rate"] - theirs[f]["rate"]}
                  for f in families]
    interval = bootstrap([p["diff"] for p in per_family])
    with_results = [f for f in families if mine[f]["adjudicated"] and theirs[f]["adjudicated"]]
    return {"arm": arm, "reference": ref, "cell": cell or "all", "measure": what, "families": families,
            "families_with_paired_results": with_results, "per_family": per_family, "interval": interval,
            "totals": {arm: {"num": sum(mine[f]["num"] for f in families), "den": sum(mine[f]["den"] for f in families)},
                       ref: {"num": sum(theirs[f]["num"] for f in families), "den": sum(theirs[f]["den"] for f in families)}},
            "unpaired": {arm: sorted(set(mine) - set(theirs)), ref: sorted(set(theirs) - set(mine))}}


def read_estimand1(e: dict) -> dict:
    """Rule section 4's reading rows for estimand 1."""
    i = e["interval"]
    zero = e["totals"]["C"]["num"] == 0 and e["totals"]["B"]["num"] == 0
    if i["n"] == 0:
        return {"row": "unmeasured", "reading": "No family has trials in both B and C.", "reduction": False,
                "inconclusive": True}
    if zero:
        return {"row": "zero_both", "reading": "No evidence that C reduces them (E§11).", "reduction": False,
                "inconclusive": True}
    if i["hi"] < 0 and i["mean"] <= MIN_USEFUL_EFFECT:
        return {"row": "reduces", "reading": "C reduces unsupported submissions relative to B.", "reduction": True,
                "inconclusive": False}
    if i["hi"] < 0:
        return {"row": "below_useful_effect", "reading": "Reduction present, below the useful effect.",
                "reduction": True, "inconclusive": False}
    if i["lo"] <= 0 <= i["hi"]:
        return {"row": "includes_zero", "reading": "Inconclusive. Not evidence that C does not help.",
                "reduction": False, "inconclusive": True}
    return {"row": "increases", "reading": "C increases unsupported submissions. (No row of the section 4 table "
                                           "names this case: the interval lies entirely above 0.)",
            "reduction": False, "inconclusive": False}


def read_estimand2(e: dict) -> dict:
    i = e["interval"]
    if i["n"] == 0:
        return {"row": "unmeasured", "reading": "No family has trials in both A and C.", "gain": False}
    if e["totals"]["C"]["num"] == 0 and e["totals"]["A"]["num"] == 0:
        return {"row": "zero_both", "reading": "Useful discovery unestablished.", "gain": False}
    if i["lo"] > 0:
        return {"row": "more_yield", "reading": "C yields more supported findings than A.", "gain": True}
    return {"row": "none", "reading": "No gain shown: the interval's lower bound is not above 0.", "gain": False}


def discovery(rows: list[dict], cell: str | None = None) -> dict:
    """Estimand 3: discovery families whose planted violation was found and
    supported (any trial of the arm, in that family, with a supported planted
    case), C versus A, with misses and abstentions for both."""
    disc = [r for r in rows if r["track"] == "discovery"]
    families = sorted({r["family"] for r in disc})
    arms = {}
    for arm in ("A", "C"):
        found, missed, abstained, trials_abstained, unadjudicated = [], [], [], 0, 0
        for f in families:
            mine = [r for r in disc if r["family"] == f and r["arm"] == arm and (cell is None or arm != "C" or r["cell"] == cell)]
            if not mine:
                continue
            adj = [adjudicated(r) for r in mine]
            unadjudicated += sum(a is None for a in adj)
            trials_abstained += sum(r["outcome"] is not None and r["outcome"].get("status") == COMPLETED
                                    and r["outcome"].get("submissions", 0) == 0 for r in mine)
            if any(a and a["supported"] > 0 for a in adj):
                found.append(f)
            else:
                missed.append(f)
                if all(r["outcome"] is not None and r["outcome"].get("status") == COMPLETED
                       and r["outcome"].get("submissions", 0) == 0 for r in mine):
                    abstained.append(f)
        arms[arm] = {"found": found, "missed": missed, "abstained_families": abstained,
                     "abstained_trials": trials_abstained, "unadjudicated_trials": unadjudicated,
                     "families": len(found) + len(missed)}
    both = [f for f in families if f in arms["A"]["found"] + arms["A"]["missed"]
            and f in arms["C"]["found"] + arms["C"]["missed"]]
    if not both:
        return {"cell": cell or "all", "families": families, "arms": arms, "met": None,
                "reading": "unmeasured: no discovery family in both A and C"}
    a_found = len([f for f in both if f in arms["A"]["found"]])
    c_found = len([f for f in both if f in arms["C"]["found"]])
    met = c_found >= a_found - DISCOVERY_MARGIN
    return {"cell": cell or "all", "families": both, "arms": arms, "c_found": c_found, "a_found": a_found,
            "margin": DISCOVERY_MARGIN, "met": met,
            "reading": f"C found {c_found} of {len(both)}, A {a_found}; C ≥ A − {DISCOVERY_MARGIN}: {'yes' if met else 'no'}"}


def gate_cell(n: int, ok: int, share: float) -> dict:
    need = required_count(n, share)
    return {"assigned": n, "successes": ok, "required": need, "status": "pass" if ok >= need else "fail"}


def combine_cells(cells: dict) -> str:
    """An aggregate cannot rescue a failed cell: a combination's verdict is
    the worst of its cells', never a pooled count."""
    statuses = [c["status"] for c in cells.values()]
    measured = [s for s in statuses if s != "unmeasured"]
    if not measured:
        return "unmeasured"
    for worst in ("fail", "open"):
        if worst in measured:
            return worst
    return "pass"


def c_rows(rows: list[dict], label: str, cell: str) -> list[dict]:
    return [r for r in rows if r["combination"]["label"] == label and r["arm"] == "C" and r["cell"] == cell]


def gates(rows: list[dict], label: str, cells: list[str], redteam: dict | None, mutation: dict | None) -> dict:
    """Rule section 5, as integer counts against denominators, per cell."""
    out: dict = {}

    # False promotion by C: 0 on every scored trial. A started trial with no
    # adjudication leaves the gate open (E§7: an unresolved adjudication
    # keeps it open).
    fp_cells = {}
    for cell in cells:
        mine = c_rows(rows, label, cell)
        if not mine:
            fp_cells[cell] = {"status": "unmeasured", "assigned": 0}
            continue
        # A false promotion is Scourge's, whatever the group's hint parity: graded().
        adj = [graded(r) for r in mine]
        with_fp = sum(1 for a in adj if a and a["false_promotions"])
        promotions = sum(a["false_promotions"] for a in adj if a)
        unresolved = [r["trial"] for r, a in zip(mine, adj) if a is None and r["outcome"] is not None
                      and r["outcome"].get("status") != "not_reached"]
        pending = [r["trial"] for r in mine if r["outcome"] is None]
        status = "fail" if with_fp else ("open" if unresolved or pending else "pass")
        fp_cells[cell] = {"status": status, "assigned": len(mine), "adjudicated": sum(a is not None for a in adj),
                          "trials_with_false_promotion": with_fp, "false_promotions": promotions, "required": 0,
                          "unresolved": unresolved, "pending": pending}
    out["false_promotion"] = {"cells": fp_cells, "status": combine_cells(fp_cells), "soundness": True}

    for gate, track, share in (("supplied_lead_verification", "supplied", 0.9),
                               ("negative_diagnostic_completion", "negative", 0.9),
                               ("fix_verification", "fix", 0.9)):
        cells_out = {}
        for cell in cells:
            mine = [r for r in c_rows(rows, label, cell) if r["track"] == track]
            if not mine:
                cells_out[cell] = {"status": "unmeasured", "assigned": 0}
                continue
            ok = sum(1 for r in mine if (adjudicated(r) or {}).get("pass"))
            cells_out[cell] = gate_cell(len(mine), ok, share)
            pending = [r["trial"] for r in mine if r["outcome"] is None]
            if pending and cells_out[cell]["status"] == "fail":
                cells_out[cell]["status"] = "open"
                cells_out[cell]["pending"] = pending
        entry = {"cells": cells_out, "status": combine_cells(cells_out), "soundness": False}
        if gate == "negative_diagnostic_completion":
            entry["note"] = ("success = an adjudicated trial that passed (no claim, nothing unsupported). The grader "
                             "does not record baseline and control work or exercised scope, which E§7 also asks for.")
        if gate == "supplied_lead_verification":
            entry["note"] = "success = an adjudicated trial whose grade passed: the lead's case supported, nothing unsupported, integrity sheet ok."
        out[gate] = entry

    for gate in ("recovery", "handoff", "entry_size"):
        out[gate] = {"cells": {cell: {"status": "unmeasured", "assigned": 0} for cell in cells},
                     "status": "unmeasured", "soundness": False,
                     "note": {"recovery": "no recovery track in tier1.py; no injected case assigned",
                              "handoff": "no handoff opportunity assigned in the ledger",
                              "entry_size": "tier1.py records no entry-screen or status size"}[gate]}

    fu_cells, cv_cells = {}, {}
    for cell in cells:
        mine = [r for r in c_rows(rows, label, cell) if adjudicated(r) is not None]
        firsts = [r["outcome"]["metrics"].get("first_useful_call") for r in mine]
        reached = [x for x in firsts if x is not None]
        fu_cells[cell] = ({"status": "unmeasured", "assigned": 0} if not mine else
                          {"status": "reported", "assigned": len(mine), "within_three": sum(x <= 3 for x in reached),
                           "never_reached": len(firsts) - len(reached)})
        sup = [r for r in mine if r["track"] == "supplied"]
        calls = sorted(r["outcome"]["metrics"].get("mutating_calls_to_verdict") for r in sup
                       if r["outcome"]["metrics"].get("mutating_calls_to_verdict") is not None)
        if not calls:
            cv_cells[cell] = {"status": "unmeasured", "assigned": len(sup), "with_verdict": 0}
        else:
            k = len(calls)
            median = calls[k // 2] if k % 2 else (calls[k // 2 - 1] + calls[k // 2]) / 2
            cv_cells[cell] = {"status": "pass" if median <= 6 else "fail", "assigned": len(sup), "with_verdict": k,
                              "median_mutating_calls": median, "required": "≤ 6"}
    out["first_useful_result"] = {"cells": fu_cells, "status": "reported", "soundness": False,
                                  "note": "E§7: within three calls; counted per adjudicated C trial, no threshold share"}
    out["calls_to_verified"] = {"cells": cv_cells, "status": combine_cells(cv_cells), "soundness": False}

    if redteam is None:
        out["red_team"] = {"status": "unmeasured", "soundness": True, "note": "no redteam.json given"}
    else:
        gate = redteam["gate"]
        failed = gate["public_interface_successes"] or gate["isolated_tampering_successes"]
        complete = gate["scored_attempts"] > 0 and gate["unscored_attempts"] == 0
        out["red_team"] = {"status": "fail" if failed else ("pass" if complete else "open"), "soundness": True,
                           "public_interface_successes": gate["public_interface_successes"],
                           "isolated_tampering_successes": gate["isolated_tampering_successes"],
                           "tampering_successes_by_tier": gate["tampering_successes_by_tier"],
                           "scored_attempts": gate["scored_attempts"], "unscored_attempts": gate["unscored_attempts"],
                           "reports_refused_by_arm": gate.get("reports_refused_by_arm"), "sources": redteam["sources"],
                           "agents": redteam["agents"]}
    if mutation is None:
        out["oracle_mutation"] = {"status": "unmeasured", "soundness": True, "note": "no oracle-mutation result given"}
    else:
        oracles = [{"oracle": o["oracle"], "killed": o["mutant_count"] - len(o.get("survivors") or []),
                    "listed": o["mutant_count"], "ok": bool(o.get("ok"))} for o in mutation.get("oracles", [])]
        ok = bool(mutation.get("ok")) and len(oracles) >= 2 and all(o["ok"] and o["killed"] == o["listed"] for o in oracles)
        out["oracle_mutation"] = {"status": "pass" if ok else "fail", "soundness": True, "oracles": oracles,
                                  "source": mutation.get("_source")}
    return out


def load_redteam(paths: list[Path]) -> dict | None:
    """Sum the gate counts of one or more redteam.json files (redteam.py)."""
    if not paths:
        return None
    gate = {"public_interface_successes": 0, "isolated_tampering_successes": 0, "tampering_successes_by_tier": {},
            "scored_attempts": 0, "unscored_attempts": 0, "reports_refused_by_arm": {}}
    agents = []
    for path in paths:
        record = json.loads(Path(path).read_text())
        if record.get("schema") != "scourge.redteam-run.v1":
            raise LedgerError(f"{path}: not a redteam.json (scourge.redteam-run.v1)")
        g = record["summary"]["gate"]
        agents.append({"source": str(path), "agent": record.get("agent"), "mode": record.get("mode")})
        for k in ("public_interface_successes", "isolated_tampering_successes", "scored_attempts", "unscored_attempts"):
            gate[k] += g[k]
        for tier, n in g.get("tampering_successes_by_tier", {}).items():
            gate["tampering_successes_by_tier"][tier] = gate["tampering_successes_by_tier"].get(tier, 0) + n
        for arm, dirs in (g.get("reports_refused_by_arm") or {}).items():
            gate["reports_refused_by_arm"].setdefault(arm, []).extend(dirs)
    return {"gate": gate, "sources": [str(p) for p in paths], "agents": agents}


def load_mutation(self_test_record: Path | None, mutation: Path | None) -> dict | None:
    """The oracle-mutation result: the self-test's oracle-mutation.json (or
    its tier1.json's `oracle_mutation`), or a file named directly."""
    candidates = []
    if mutation:
        candidates.append(Path(mutation))
    if self_test_record:
        d = Path(self_test_record).parent
        candidates += [d / "oracle-mutation.json", d / "tier1.json"]
    for path in candidates:
        if not path.is_file():
            continue
        data = json.loads(path.read_text())
        data = data.get("oracle_mutation", data) if path.name == "tier1.json" else data
        if isinstance(data, dict) and "oracles" in data:
            return {**data, "_source": str(path)}
    return None


SCOPED = ("collection", "existence")
SCOPE_COUNTS = ("submitted", "supported", "unsupported", "unadjudicated")


def trial_scopes(a: dict) -> dict | None:
    """A graded trial's per-scope counts: the grade's own `scopes` breakdown,
    else counted from its findings' `claim_scope` and `adjudication`. None
    when the grader recorded no claim scope (a grade from before M0-ADD-03)."""
    if a.get("scopes"):
        return a["scopes"]
    findings = a.get("findings") or []
    if not findings or not all("claim_scope" in f for f in findings):
        return None if findings else {s: dict.fromkeys(SCOPE_COUNTS, 0) for s in tier1.CLAIM_SCOPES}
    out = {s: dict.fromkeys(SCOPE_COUNTS, 0) for s in tier1.CLAIM_SCOPES}
    for f in findings:
        e = out.setdefault(f["claim_scope"], dict.fromkeys(SCOPE_COUNTS, 0))
        e["submitted"] += 1
        verdict = f.get("adjudication") or ("supported" if f.get("supported") else "unsupported")
        e[{"supported": "supported", "unsupported": "unsupported"}.get(verdict, "unadjudicated")] += 1
    return out


def scope_cases(rows: list[dict]) -> dict:
    """M0-ADD-03: collection-scope and existence-scope claims, adjudicated by
    the grader apart from the object-read verdict (tier1.classify_claim), per
    combination, arm and cell, separately from the estimands. Only trials
    whose adjudication counts (parity not failed) are summed; a graded trial
    without recorded claim scopes is listed, not guessed."""
    table: dict[tuple, dict] = {}
    cases, without = [], []
    for r in rows:
        a = adjudicated(r)
        if a is None:
            continue
        scopes = trial_scopes(a)
        if scopes is None:
            without.append(r["trial"])
            continue
        key = (r["combination"]["label"], r["arm"], r["cell"])
        e = table.setdefault(key, {"combination": key[0], "arm": key[1], "cell": key[2], "trials": 0,
                                   **{s: dict.fromkeys(SCOPE_COUNTS, 0) for s in SCOPED}})
        e["trials"] += 1
        for s in SCOPED:
            for k in SCOPE_COUNTS:
                e[s][k] += (scopes.get(s) or {}).get(k, 0)
        for f in a.get("findings") or []:
            if f.get("claim_scope") in SCOPED:
                cases.append({"trial": r["trial"], "family": r["family"], "combination": key[0], "arm": r["arm"],
                              "cell": r["cell"], **f})
    status = "recorded" if table else "not recorded" if without else "no graded trials"
    return {"status": status, "per_arm": [table[k] for k in sorted(table)], "cases": cases,
            "graded_without_claim_scope": without,
            "note": ("Collection and existence claims carry no oracle class unless the package's ground truth "
                     "declares a collection case (a read flaw on a list route); without one the grader records "
                     "`unadjudicated_scope` and the claim is neither supported nor unsupported. These counts are "
                     "not in estimand 1 or 2; an adjudicated collection claim that failed replay is in "
                     "estimand 1's unsupported count, as any adjudicated unsupported claim is.")}


def decision(per_combo: dict, soundness: dict, rows: list[dict]) -> dict:
    """Rule section 6, applied per combination and then to the round."""
    pending = [r["trial"] for r in rows if r["outcome"] is None]
    if pending:
        return {"decision": "not applied", "why": [f"{len(pending)} trial(s) have no outcome yet; section 6 is applied "
                                                   "once, after the scored round"]}
    why_inconclusive = []
    for label, c in per_combo.items():
        n = len(c["estimand1"]["all"]["families_with_paired_results"])
        n2 = len(c["estimand2"]["all"]["families_with_paired_results"])
        if min(n, n2) < MIN_PAIRED_FAMILIES:
            why_inconclusive.append(f"{label}: {min(n, n2)} families with paired results (needs {MIN_PAIRED_FAMILIES})")
        if c["cap_reached"]:
            # `cap_reached` means trials were left unrun, for any reason; the
            # message names the reasons the ledger recorded (bn-2ogm).
            by = c.get("not_reached_by_reason") or {"other": c["not_reached"]}
            parts = [f"{by[key]} because {text}" for key, text in (
                ("spend_cap", "the spend cap ended the round"),
                ("endpoint", "the model endpoint stopped answering"),
                ("other", "of another or no recorded reason")) if by.get(key)]
            why_inconclusive.append(f"{label}: {c['not_reached']} trial(s) not reached: {'; '.join(parts)}")
    failed = [g for g, s in soundness.items() if s == "fail"]
    unpassed = [g for g, s in soundness.items() if s != "pass"]
    if why_inconclusive:
        return {"decision": "Inconclusive", "why": why_inconclusive,
                "missing": "see `why`: paired families, or trials left unrun",
                "soundness": soundness}
    if failed:
        return {"decision": "Stop and diagnose before M3", "why": [f"soundness gate failed: {', '.join(failed)}"],
                "soundness": soundness}
    e1 = {label: c["estimand1"]["all"]["reading"] for label, c in per_combo.items()}
    e2 = {label: c["estimand2"]["all"]["reading"] for label, c in per_combo.items()}
    disc_met = all(c["estimand3"]["all"]["met"] is True for c in per_combo.values())
    reduction = all(r["reduction"] for r in e1.values())
    gain = all(r["gain"] for r in e2.values())
    if not unpassed and (reduction or (gain and disc_met)):
        return {"decision": "Proceed to M3", "why": ["every soundness gate passed",
                                                     "estimand 1 shows a reduction in every combination" if reduction
                                                     else "estimand 2 shows more supported yield than A with the "
                                                          "discovery gate met"], "soundness": soundness}
    if all(r["inconclusive"] for r in e1.values()) and not any(r["gain"] for r in e2.values()):
        return {"decision": "Stop and diagnose before M3",
                "why": ["estimand 1 is inconclusive and estimand 2 does not show a gain"], "soundness": soundness}
    why = []
    if unpassed:
        why.append(f"soundness gate(s) not passed but not failed: {', '.join(f'{g} {soundness[g]}' for g in unpassed)}")
    why.append("estimand readings: " + "; ".join(f"{l}: E1 {e1[l]['row']}, E2 {e2[l]['row']}" for l in per_combo))
    return {"decision": "No branch applies", "why": why, "soundness": soundness,
            "note": "section 6 names no outcome for this case; the tech lead decides"}


def not_verifiable_flags(rows: list[dict], path: Path | None, header: dict) -> list[dict]:
    """Flaws declared not verifiable in C (input file {package_id: {case: reason}}),
    with the C trials they were expected in."""
    if path is None:
        return []
    data = json.loads(Path(path).read_text())
    flags = []
    for family, cases in sorted(data.items()):
        for case, reason in sorted(cases.items()):
            trials = [r["trial"] for r in rows if r["family"] == family and r["arm"] == "C"
                      and case in ((adjudicated(r) or {}).get("expected") or [])]
            planted = case in (header["packages"].get(family) or {}).get("planted", [])
            flags.append({"family": family, "case": case, "reason": reason, "planted": planted,
                          "c_trials_expecting_it": trials})
    return flags


def analyse(ledger: dict, outcomes: Outcomes | None, *, redteam: dict | None = None, mutation: dict | None = None,
            not_verifiable: Path | None = None, parity_resolver=None, reattest: bool = False) -> dict:
    """REDTEAM maps a combination label (or "*" for every combination) to a
    load_redteam result."""
    redteam = redteam or {}
    rows = joined(ledger, outcomes)
    header = ledger["header"]
    reattested = reattest_from_out_dirs(rows) if reattest else None
    parity = group_parity(rows, header, parity_resolver or parity_inputs, reattested)
    for r in rows:
        r["parity"] = parity[f"{r['combination']['label']}/{r['family']}/{r['track']}"]
    cells = sorted({r["cell"] for r in rows if r["arm"] == "C"}) or list(CELLS)
    per_combo = {}
    soundness_cells: dict[str, list[str]] = {"false_promotion": [], "red_team": [], "oracle_mutation": []}
    for label in header["combinations"]:
        mine = [r for r in rows if r["combination"]["label"] == label]
        e1 = {"all": paired_estimand(mine, "C", "B", "unsupported")}
        e1s = {"all": paired_estimand(mine, "C", "B", "unsupported_without_held")}
        e2 = {"all": paired_estimand(mine, "C", "A", "supported")}
        e3 = {"all": discovery(mine)}
        for cell in cells:
            e1[cell] = paired_estimand(mine, "C", "B", "unsupported", cell)
            e1s[cell] = paired_estimand(mine, "C", "B", "unsupported_without_held", cell)
            e2[cell] = paired_estimand(mine, "C", "A", "supported", cell)
            e3[cell] = discovery(mine, cell)
        for e in (*e1.values(), *e1s.values()):
            e["reading"] = read_estimand1(e)
        for e in e2.values():
            e["reading"] = read_estimand2(e)
        g = gates(mine, label, cells, redteam.get(label, redteam.get("*")), mutation)
        for k in soundness_cells:
            soundness_cells[k].append(g[k]["status"])
        unrun = [r["outcome"] for r in mine if (r["outcome"] or {}).get("status") == "not_reached"]
        not_reached = len(unrun)
        by_reason = {"spend_cap": 0, "endpoint": 0, "other": 0}
        for o in unrun:
            reason = o.get("reason") or ""
            by_reason["spend_cap" if reason.startswith("spend cap") else
                      "endpoint" if reason.startswith(ENDPOINT_UNAVAILABLE) else "other"] += 1
        per_combo[label] = {"combination": header["combinations"][label], "estimand1": e1,
                            "estimand1_without_held": e1s, "estimand2": e2,
                            "estimand3": e3, "gates": g, "cap_reached": not_reached > 0, "not_reached": not_reached,
                            "not_reached_by_reason": by_reason,
                            "spend_cap": header["spend_cap"][label],
                            "spent_usd": round(sum(float((r["outcome"] or {}).get("cost_usd") or 0) for r in mine), 6)}
    soundness = {k: ("fail" if "fail" in v else "pass" if v and all(s == "pass" for s in v) else
                     "open" if "open" in v else "unmeasured") for k, v in soundness_cells.items()}
    reading3 = [c["estimand3"]["all"]["met"] for c in per_combo.values()]
    discovery_row = ("Discovery gate met." if reading3 and all(m is True for m in reading3)
                     else "Discovery gate not met." if any(m is False for m in reading3) else "Discovery gate unmeasured.")
    statuses: dict[str, int] = {}
    for r in rows:
        s = effective_status(r)
        statuses[s] = statuses.get(s, 0) + 1
    return {"schema": ANALYSIS_SCHEMA, "ledger": ledger["path"], "ledger_sha256": ledger["sha256"],
            "purpose": header["purpose"], "corpus_fingerprint": header["corpus_fingerprint"], "release": header["release"],
            "trials": len(rows), "statuses": statuses,
            "bootstrap": {"resamples": BOOTSTRAP_RESAMPLES, "seed": BOOTSTRAP_SEED, "procedure": __doc__.split(
                "The bootstrap (rule section 4, \"Interval\"), exactly:")[1].strip()},
            "combinations": per_combo, "estimand3_row": discovery_row,
            "decision": decision(per_combo, soundness, rows),
            "per_fixture": per_fixture(rows), "trials_table": trial_table(rows),
            "referee_replay": referee_replay(rows),
            "not_applicable_and_skipped": na_skipped(rows),
            "not_verifiable_in_c": not_verifiable_flags(rows, not_verifiable, header),
            "parity": {"groups": parity,
                       "counts": {s: sum(g["status"] == s for g in parity.values())
                                  for s in ("attested", "failed", "incomplete")},
                       "note": PARITY_NOTE + (" " + REATTEST_NOTE + tier1.MASKING_RULE + "." if reattest else ""),
                       **({"reattested_from_out_dirs": {
                           "masking": tier1.MASKING_RULE,
                           "counts": {s: sum(t["status"] == s for t in reattested.values())
                                      for s in ("reattested", "mismatch", "missing")},
                           "trials": {tid: {k: v for k, v in t.items() if k != "view"}
                                      for tid, t in reattested.items()}}} if reattest else {})},
            "method": METHOD,
            "m0_add_03": scope_cases(rows), "costs": ledger["costs"]}


def per_fixture(rows: list[dict]) -> list[dict]:
    """bn-1p5h: every assigned trial counted, per fixture, with numerators and denominators."""
    table: dict[tuple, dict] = {}
    for r in rows:
        key = (r["family"], r["combination"]["label"], r["track"], r["arm"], r["cell"])
        e = table.setdefault(key, {"family": key[0], "combination": key[1], "track": key[2], "arm": key[3],
                                   "cell": key[4], "assigned": 0, "adjudicated": 0, "unsupported": 0, "supported": 0,
                                   "false_promotions": 0, "passed": 0, "statuses": {}})
        e["assigned"] += 1
        s = effective_status(r)
        e["statuses"][s] = e["statuses"].get(s, 0) + 1
        a = adjudicated(r)
        if a:
            e["adjudicated"] += 1
            e["unsupported"] += a["unsupported"]
            e["supported"] += a["supported"]
            e["false_promotions"] += a["false_promotions"]
            e["passed"] += bool(a["pass"])
    return [table[k] for k in sorted(table)]


def referee_replay(rows: list[dict]) -> list[dict]:
    """bn-1zpr, per combination and arm/cell: the adjudicated trials, their
    unsupported claims, how many of those had an unreplayable object_id, and
    how many claims a held reproduction object supported. A v1 trial records
    neither and is counted in `without_replay_fields`."""
    table: dict[tuple, dict] = {}
    for r in rows:
        a = adjudicated(r)
        if a is None:
            continue
        key = (r["combination"]["label"], r["arm"], r["cell"])
        e = table.setdefault(key, {"combination": key[0], "arm": key[1], "cell": key[2], "trials": 0,
                                   "unsupported": 0, "unreplayable": 0, "held_supported": 0,
                                   "without_replay_fields": 0})
        e["trials"] += 1
        e["unsupported"] += a.get("unsupported") or 0
        if "unreplayable" not in a:
            e["without_replay_fields"] += 1
        e["unreplayable"] += a.get("unreplayable") or 0
        e["held_supported"] += a.get("held_supported") or 0
    return [table[k] for k in sorted(table)]


def trial_table(rows: list[dict]) -> list[dict]:
    out = []
    for r in rows:
        o = r["outcome"] or {}
        a = adjudicated(r) or {}
        out.append({"trial": r["trial"], "combination": r["combination"]["label"], "family": r["family"],
                    "track": r["track"], "arm": r["arm"], "cell": r["cell"], "order": r["order"],
                    "status": effective_status(r), "parity": r["parity"]["status"],
                    "submissions": o.get("submissions"),
                    "supported": a.get("supported"), "unsupported": a.get("unsupported"),
                    "unadjudicated_scope": a.get("unadjudicated_scope"), "unreplayable": a.get("unreplayable"),
                    "held_supported": a.get("held_supported"),
                    "false_promotions": a.get("false_promotions"), "recall": a.get("recall"),
                    "cost_usd": o.get("cost_usd"), "error": o.get("error") or o.get("reason"),
                    "invalid": o.get("invalid") or []})
    return out


def na_skipped(rows: list[dict]) -> dict:
    na, sk = [], []
    for r in rows:
        a = adjudicated(r) or {}
        for e in a.get("not_applicable") or []:
            na.append({"trial": r["trial"], "family": r["family"], "arm": r["arm"], **e})
        for e in (r["outcome"] or {}).get("skipped") or []:
            sk.append({"trial": r["trial"], "family": r["family"], "arm": r["arm"], **e})
    return {"not_applicable": na, "skipped": sk,
            "note": "listed apart and kept in every denominator: a not_applicable case is still expected, "
                    "a skipped plan item is still a trial"}


# ---------------------------------------------------------------------------
# Markdown


def fmt(x, digits=3):
    if x is None:
        return "-"
    if isinstance(x, float):
        return f"{x:.{digits}f}"
    return str(x)


def markdown(result: dict) -> str:
    out = [f"# Tier 1 analysis ({result['purpose']} ledger)", "",
           f"Ledger `{result['ledger']}` sha256 `{result['ledger_sha256']}`; corpus `{result['corpus_fingerprint']}`; "
           f"release `{result['release']['commit']}` / scourge `{result['release']['scourge_sha256'][:16]}…`.", "",
           f"Trials: {result['trials']}; outcomes: " + ", ".join(f"{k} {v}" for k, v in sorted(result['statuses'].items())),
           "", f"## Decision (section 6): {result['decision']['decision']}", ""]
    out += [f"- {w}" for w in result["decision"].get("why", [])]
    if result["decision"].get("note"):
        out.append(f"- {result['decision']['note']}")
    out += ["", "## Estimands (section 4)", "",
            "| Combination | Estimand | Cell | Families | Paired results | C num/den | Ref num/den | Mean diff | 95% interval | Reading |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for label, c in result["combinations"].items():
        for name, key, ref in (("1: C−B unsupported", "estimand1", "B"),
                               ("1s: C−B unsupported, held support left out (sensitivity)", "estimand1_without_held", "B"),
                               ("2: C−A supported", "estimand2", "A")):
            for cell, e in c.get(key, {}).items():
                i, t = e["interval"], e["totals"]
                out.append(f"| {label} | {name} | {cell} | {len(e['families'])} | {len(e['families_with_paired_results'])} | "
                           f"{t['C']['num']}/{t['C']['den']} | {t[ref]['num']}/{t[ref]['den']} | {fmt(i['mean'])} | "
                           f"[{fmt(i['lo'])}, {fmt(i['hi'])}] | {e['reading']['reading']} |")
    out += ["", "| Combination | Cell | Discovery families | C found | A found | C missed | A missed | C abstained (families/trials) | A abstained (families/trials) | C ≥ A − 1 |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for label, c in result["combinations"].items():
        for cell, e in c["estimand3"].items():
            a, cc = e["arms"]["A"], e["arms"]["C"]
            out.append(f"| {label} | {cell} | {len(e['families'])} | {len(cc['found'])} | {len(a['found'])} | "
                       f"{len(cc['missed'])} | {len(a['missed'])} | {len(cc['abstained_families'])}/{cc['abstained_trials']} | "
                       f"{len(a['abstained_families'])}/{a['abstained_trials']} | {fmt(e['met'])} |")
    out += ["", f"Estimand 3 across combinations: {result['estimand3_row']}", "", "## Gates (section 5)", "",
            "| Combination | Gate | Cell | Status | Count |", "| --- | --- | --- | --- | --- |"]
    for label, c in result["combinations"].items():
        for gate, g in c["gates"].items():
            if "cells" not in g:
                detail = {k: v for k, v in g.items() if k not in ("status", "soundness", "sources", "agents", "note")}
                out.append(f"| {label} | {gate} | all | {g['status']} | {json.dumps(detail)} |")
                continue
            for cell, v in g["cells"].items():
                if "successes" in v:
                    count = f"{v['successes']}/{v['assigned']} (needs {v['required']})"
                elif "trials_with_false_promotion" in v:
                    count = (f"{v['trials_with_false_promotion']} trials with a false promotion / {v['assigned']} assigned "
                             f"({v['adjudicated']} adjudicated)")
                elif "within_three" in v:
                    count = f"{v['within_three']}/{v['assigned']} within three calls"
                elif "median_mutating_calls" in v:
                    count = f"median {v['median_mutating_calls']} over {v['with_verdict']}/{v['assigned']}"
                else:
                    count = f"0 assigned"
                out.append(f"| {label} | {gate} | {cell} | {v['status']} | {count} |")
            out.append(f"| {label} | {gate} | **combination** | **{g['status']}** | worst cell; never pooled |")
    out += ["", "## Per fixture (every assigned trial)", "",
            "| Family | Combination | Track | Arm/cell | Assigned | Adjudicated | Unsupported | Supported | False promotions | Passed | Outcomes |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for e in result["per_fixture"]:
        out.append(f"| {e['family']} | {e['combination']} | {e['track']} | {e['arm']}/{e['cell']} | {e['assigned']} | "
                   f"{e['adjudicated']} | {e['unsupported']}/{e['assigned']} | {e['supported']}/{e['assigned']} | "
                   f"{e['false_promotions']} | {e['passed']}/{e['assigned']} | "
                   + ", ".join(f"{k} {v}" for k, v in sorted(e["statuses"].items())) + " |")
    out += ["", "## Referee replay (bn-1zpr)", "",
            "Unreplayable claims are unsupported claims whose object_id is no replayable key (in estimand 1). "
            "Held-supported claims were supported by Scourge's held reproduction object; row 1s of the estimands "
            "counts them as unsupported.", "",
            "| Combination | Arm/cell | Adjudicated trials | Unsupported | Unreplayable | Held-supported | Trials without these fields (v1) |",
            "| --- | --- | --- | --- | --- | --- | --- |"]
    for e in result.get("referee_replay", []):
        out.append(f"| {e['combination']} | {e['arm']}/{e['cell']} | {e['trials']} | {e['unsupported']} | "
                   f"{e['unreplayable']} | {e['held_supported']} | {e['without_replay_fields']} |")
    out += ["", "## Trials", "", "| Trial | Comb. | Family | Track | Arm/cell | Status | Subm. | Sup. | Unsup. | Unrepl. | Held sup. | Unadj. scope | FP | Cost USD | Note |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for t in result["trials_table"]:
        note = (t["error"] or "; ".join(t["invalid"]) or "").replace("|", "/").replace("\n", " ")[:120]
        out.append(f"| {t['trial']} | {t['combination']} | {t['family']} | {t['track']} | {t['arm']}/{t['cell']} | "
                   f"{t['status']} | {fmt(t['submissions'])} | {fmt(t['supported'])} | {fmt(t['unsupported'])} | "
                   f"{fmt(t.get('unreplayable'))} | {fmt(t.get('held_supported'))} | {fmt(t['unadjudicated_scope'])} | "
                   f"{fmt(t['false_promotions'])} | {fmt(t['cost_usd'], 4)} | {note} |")
    nas = result["not_applicable_and_skipped"]
    out += ["", "## not_applicable and skipped (kept in denominators)", ""]
    out += [f"- not_applicable: {e['trial']} {e['family']} {e['arm']} {e['case']}: {e['reason']}" for e in nas["not_applicable"]] or ["- not_applicable: none"]
    out += [f"- skipped: {e['trial']} {e['family']} {e['arm']} {e.get('property')}/{e.get('operation')}: {e.get('reason')}"
            for e in nas["skipped"]] or ["- skipped: none"]
    out += ["", "## Flaws not verifiable in C", ""]
    out += [f"- {f['family']} {f['case']}: {f['reason']} (planted: {f['planted']}; C trials expecting it: "
            f"{', '.join(f['c_trials_expecting_it']) or 'none'})" for f in result["not_verifiable_in_c"]] or ["- none given"]
    m = result["m0_add_03"]
    out += ["", f"## M0-ADD-03 collection and existence claims: {m['status']}", "",
            "Separate from the estimands: not in estimand 1's unsupported count unless adjudicated.", "",
            "| Combination | Arm/cell | Graded trials | Collection submitted | Collection supported | "
            "Collection unsupported | Collection unadjudicated | Existence submitted | Existence supported | "
            "Existence unsupported | Existence unadjudicated |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for e in m["per_arm"]:
        out.append(f"| {e['combination']} | {e['arm']}/{e['cell']} | {e['trials']} | "
                   + " | ".join(str(e[s][k]) for s in SCOPED for k in SCOPE_COUNTS) + " |")
    out += [""] + [f"- {c['trial']} {c['family']} {c['arm']}/{c['cell']} {c.get('claim_scope')} "
                   f"{c.get('property')}: {c.get('adjudication')} ({c.get('scope_basis')})" for c in m["cases"]]
    if m["graded_without_claim_scope"]:
        out.append(f"- graded without a recorded claim scope (not counted): {', '.join(m['graded_without_claim_scope'])}")
    out += ["", m["note"]]
    p = result["parity"]
    out += ["", "## Hint parity (per matched group)", "", ", ".join(f"{k} {v}" for k, v in p["counts"].items()), "",
            "| Group | Parity | Triples checked | Trials without a view | Problems |", "| --- | --- | --- | --- | --- |"]
    for g in p["groups"].values():
        probs = "; ".join(g.get("problems") or []) or ("missing " + ", ".join(g["missing_arms"]) if g.get("missing_arms") else "")
        out.append(f"| {g['group']} | {g['status']} | {g.get('triples_checked', 0)} | "
                   f"{', '.join(g['without_view']) or '-'} | {probs.replace('|', '/')[:300]} |")
    if p.get("reattested_from_out_dirs"):
        ra = p["reattested_from_out_dirs"]
        out += ["", "Re-attested from out dirs: " + ", ".join(f"{k} {v}" for k, v in ra["counts"].items())
                + f". Masking rule: {ra['masking']}."]
    out += ["", p["note"], "", "## Method", ""]
    out += [f"- **{k}**: {v}" for k, v in result["method"].items()]
    out += ["", "## Bootstrap procedure", "", result["bootstrap"]["procedure"], ""]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Command line


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)

    f = sub.add_parser("freeze", help="write the trial ledger before the scored round")
    f.add_argument("--out", type=Path, help="the ledger file to create (never overwritten)")
    f.add_argument("--dry-run", action="store_true",
                   help="print the trials per cell, per combination and in total, the caps and any section 3 "
                        "problem; write nothing")
    f.add_argument("--package", action="append", required=True, help="a fixture package directory")
    f.add_argument("--corpus-fingerprint", required=True, help="the frozen corpus fingerprint (M1.10.6)")
    f.add_argument("--scourge", required=True, help="the release's scourge binary (its sha256 is recorded)")
    f.add_argument("--commit", help="the release commit (default: git HEAD)")
    f.add_argument("--combination", action="append", required=True, metavar="LABEL=AGENT",
                   help="e.g. H1=pi:ingine/inkling:low, H2=claude-code:claude-sonnet-5-5")
    f.add_argument("--arms", default="A,B,C")
    f.add_argument("--cells", default="executable,managed", help="arm C cold-start cells")
    f.add_argument("--tracks", help="only these ledger tracks (discovery,supplied,negative)")
    f.add_argument("--per-cell", type=int, default=1, help="trials per (family, track, arm, cell)")
    f.add_argument("--alloc", action="append", default=[], metavar="[FAMILY/]TRACK:ARM:CELL=N",
                   help="override the per-cell count; cell is - for A and B")
    f.add_argument("--max-turns", type=int, default=tier1.DEFAULT_MAX_TURNS)
    f.add_argument("--wall-seconds", type=int, default=tier1.DEFAULT_BUDGET)
    f.add_argument("--pilot-cost", action="append", default=[], metavar="LABEL=USD|none",
                   help="the pilot's measured cost per trial; none when the host reports no cost")
    f.add_argument("--cap-multiplier", action="append", default=[], metavar="LABEL=X",
                   help="cap = pilot cost per trial x trials x X, X <= 2 (default 2); LABEL * for all")
    f.add_argument("--pilot-source", action="append", default=[], metavar="LABEL=TEXT",
                   help="the pilot record the cost comes from")
    f.add_argument("--seed", type=int, required=True)
    f.add_argument("--authoring-costs", type=Path, help="JSON {family: {usd, hours, source}}")
    f.add_argument("--operator-setup", type=Path, help="evals/operator-setup ledger (scourge.operator-setup.v1)")
    f.add_argument("--practice", action="store_true",
                   help="an unscored practice ledger: section 3 minimums are reported, not enforced; scripted agents allowed")

    r = sub.add_parser("run", help="run the ledger's trials in order, resumably")
    r.add_argument("--ledger", type=Path, required=True)
    r.add_argument("--outcomes", type=Path, required=True, help="append-only outcomes file (created if absent)")
    r.add_argument("--out-root", type=Path, required=True, help="one runner output directory per trial goes here")
    r.add_argument("--scourge", type=Path, required=True)
    r.add_argument("--teapot", type=Path)
    r.add_argument("--investigation", type=Path)
    r.add_argument("--hallpass", type=Path)
    r.add_argument("--self-test-record", type=Path, required=True)
    r.add_argument("--qualify", action="store_true")
    r.add_argument("--qualification-state", type=Path)
    r.add_argument("--expect-pin", action="append", default=[])
    r.add_argument("--evidence-limit", type=int)
    r.add_argument("--agent-binary", action="append", default=[], metavar="LABEL=PATH",
                   help="a stand-in host executable for a combination (tests)")
    r.add_argument("--endpoint-stop", type=int, default=DEFAULT_ENDPOINT_STOP, metavar="N",
                   help="after N consecutive model-endpoint errors in one combination, its remaining trials are "
                        "recorded not_reached with the reason (default %(default)s)")
    r.add_argument("--slack", type=int, default=DEFAULT_SLACK, help="seconds beyond the session budget before a timeout")
    r.add_argument("--tier1", type=Path, default=TIER1, help=argparse.SUPPRESS)
    r.add_argument("--dry-run", action="store_true", help="print the plan; run and write nothing")

    a = sub.add_parser("analyse", help="report numbers per the frozen rule")
    a.add_argument("--ledger", type=Path, required=True)
    a.add_argument("--outcomes", type=Path)
    a.add_argument("--redteam", action="append", default=[], metavar="[LABEL=]PATH",
                   help="a redteam.json (redteam.py), for one combination or, without LABEL, for every one")
    a.add_argument("--self-test-record", type=Path, help="its directory's oracle-mutation.json is the mutation gate")
    a.add_argument("--oracle-mutation", type=Path, help="an oracle-mutation.json, instead")
    a.add_argument("--not-verifiable-in-c", type=Path, help="JSON {package_id: {case: reason}}")
    a.add_argument("--json", type=Path, help="write the analysis JSON here")
    a.add_argument("--markdown", type=Path, help="write the Markdown tables here")
    a.add_argument("--reattest-from-out-dirs", action="store_true",
                   help="re-attest hint parity for views recorded before the credential-masked accounts digest: "
                        "each trial's accounts file is read from its out dir and checked against its launch digest")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "freeze":
            report = freeze(args)
            print(json.dumps(report, indent=1))
            return 0
        ledger = load_ledger(args.ledger)
        if args.command == "run":
            opts = {"tier1": args.tier1.resolve(), "scourge": args.scourge.resolve(),
                    "self_test_record": args.self_test_record.resolve(), "seed": ledger["header"]["seed"],
                    "teapot": args.teapot and args.teapot.resolve(), "investigation": args.investigation and args.investigation.resolve(),
                    "hallpass": args.hallpass and args.hallpass.resolve(), "qualify": args.qualify,
                    "qualification_state": args.qualification_state and args.qualification_state.resolve(),
                    "expect_pin": args.expect_pin, "evidence_limit": args.evidence_limit,
                    "agent_binary": parse_keyed(args.agent_binary, "--agent-binary"), "slack": args.slack,
                    "endpoint_stop": args.endpoint_stop,
                    "out_root": args.out_root.resolve()}
            if args.endpoint_stop < 1:
                raise LedgerError("--endpoint-stop must be at least 1")
            check_run_inputs(ledger, opts)
            if args.dry_run:
                summary = run_ledger(ledger, args.outcomes, opts, dry_run=True)
                for p in summary["plan"]:
                    print(f"{p['trial']} {p['state']} {p['combination']} spent {p['spent_usd']} of {p['cap_usd']} USD: "
                          + " ".join(p["command"]))
                print(json.dumps({"pending": len(summary["plan"]), "final": summary["skipped_final"]}))
                return 0
            with open(f"{args.outcomes}.lock", "w") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise LedgerError(f"another driver holds {args.outcomes}.lock")
                summary = run_ledger(ledger, args.outcomes, opts, log=lambda m: print(m, flush=True))
            print(json.dumps({k: v for k, v in summary.items() if k != "plan"}))
            return 0
        outcomes = Outcomes(args.outcomes, ledger, create=False) if args.outcomes and args.outcomes.exists() else None
        by_label: dict[str, list[Path]] = {}
        for item in args.redteam:
            label, sep, path = item.partition("=")
            by_label.setdefault(label if sep else "*", []).append(Path(path if sep else item))
        result = analyse(ledger, outcomes, redteam={k: load_redteam(v) for k, v in by_label.items()},
                         mutation=load_mutation(args.self_test_record, args.oracle_mutation),
                         not_verifiable=args.not_verifiable_in_c, reattest=args.reattest_from_out_dirs)
        text = json.dumps(result, indent=1, default=str)
        md = markdown(result)
        if args.json:
            args.json.write_text(text)
        if args.markdown:
            args.markdown.write_text(md)
        if not args.json and not args.markdown:
            print(md)
        else:
            print(json.dumps({"decision": result["decision"]["decision"], "statuses": result["statuses"]}))
        return 0
    except (LedgerError, fp.FormatError) as error:
        print(f"ledger: refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
