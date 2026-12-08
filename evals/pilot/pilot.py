#!/usr/bin/env python3
"""Maintainer-decision pilot ledger (evaluation §14, M2.10.6b, development only).

One JSON line per reviewer decision on one previously resolved, permission-
cleared case, in one arm (native evidence, the written guidance, or the
Scourge report), and the maintainer's verdict on that decision. The pilot
chooses report changes. It supports no comparative claim, so a record holds
decisions and verdicts only: no rate, score, comparison or conclusion, and the
ledger has no summary command.

  python3 -B evals/pilot/pilot.py add --case C --panel P --arm scourge --reviewer R \\
      --disposition fix --evidence-supported yes --minutes 12 --within-cutoff yes \\
      --verdict agree --note "..."
  python3 -B evals/pilot/pilot.py check     # validate every line (also in just check)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LEDGER = HERE / "ledger.jsonl"
PANEL = HERE / "panel"
SCHEMA = "scourge.maintainer-pilot.v1"
ARMS = ("native", "guidance", "scourge")
DISPOSITIONS = ("fix", "close", "request-evidence", "defer", "none")  # none: no disposition by the cutoff
VERDICTS = ("agree", "disagree", "partly", "undecided")
FIELDS = {"schema": str, "recorded_at": str, "development_only": bool, "case": str, "panel": str, "arm": str,
          "reviewer": str, "disposition": str, "evidence_supported": (bool, type(None)), "within_cutoff": bool,
          "minutes": int, "maintainer": dict}
MAINTAINER = {"verdict": str, "note": str}
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def validate(record: dict) -> list[str]:
    problems = [f"{k}: missing or not {t}" for k, t in FIELDS.items() if not isinstance(record.get(k), t)
                or (t is int and isinstance(record.get(k), bool))]
    if problems:
        return problems
    if set(record) != set(FIELDS):
        problems.append(f"fields beyond decisions and verdicts: {sorted(set(record) - set(FIELDS))}")
    if record["schema"] != SCHEMA:
        problems.append("schema")
    if record["development_only"] is not True:
        problems.append("the pilot is development only")
    for key in ("case", "panel", "reviewer"):
        if not LABEL.fullmatch(record[key]):
            problems.append(f"{key} is a label (letters, digits, . _ -), not free text")
    if record["arm"] not in ARMS:
        problems.append(f"arm is one of {ARMS}")
    if record["disposition"] not in DISPOSITIONS:
        problems.append(f"disposition is one of {DISPOSITIONS}")
    if record["disposition"] == "none" and (record["within_cutoff"] or record["evidence_supported"] is not None):
        problems.append("no disposition has no evidence support and is not within the cutoff")
    if record["minutes"] < 0:
        problems.append("minutes")
    maintainer = record["maintainer"]
    if set(maintainer) != set(MAINTAINER) or not all(isinstance(maintainer.get(k), t) for k, t in MAINTAINER.items()):
        problems.append("maintainer holds verdict and note only")
    elif maintainer["verdict"] not in VERDICTS:
        problems.append(f"maintainer.verdict is one of {VERDICTS}")
    return problems


def validate_ledger(rows: list[dict]) -> list[str]:
    """Every record, and the panel rule: one decision per case and arm, and a
    different reviewer in each arm of a case (evaluation §14)."""
    problems = [f"line {i + 1}: {p}" for i, row in enumerate(rows) for p in validate(row)]
    seen: dict[tuple, int] = {}
    reviewers: dict[str, dict[str, str]] = {}
    for i, row in enumerate(rows):
        if validate(row):
            continue
        key = (row["case"], row["arm"])
        if key in seen:
            problems.append(f"line {i + 1}: case {row['case']} already has a {row['arm']} decision (line {seen[key]})")
        seen[key] = i + 1
        arms = reviewers.setdefault(row["case"], {})
        for arm, reviewer in arms.items():
            if reviewer == row["reviewer"] and arm != row["arm"]:
                problems.append(f"line {i + 1}: reviewer {reviewer} already saw case {row['case']} in arm {arm}")
        arms[row["arm"]] = row["reviewer"]
    return problems


SECRET_LOOKING = re.compile(r"[A-Za-z0-9_-]{32,}")
FORBIDDEN_WORDS = ("/home/", "bearer ", "authorization:", "_fix", "ground-truth", "flaw", "decoy", "key.md")
PASSWORD_VALUE = re.compile(r'"password"\s*:\s*"(?!<redacted>")')
CASE_DIR = re.compile(r"case-\d{2}")


def key_dispositions(key: str) -> dict[str, str]:
    """Case label to the disposition written under its `## case-NN` heading in KEY.md."""
    found: dict[str, str] = {}
    case = None
    for line in key.splitlines():
        if line.startswith("## "):
            case = line[3:].strip()
        elif case and line.startswith("Disposition: "):
            found[case] = line[len("Disposition: "):].strip()
    return found


def validate_panel(panel: Path = PANEL) -> list[str]:
    """Every case has all three arms and a KEY entry, and no packet holds a local path, a token-looking
    string, a planted-defect hint or text from the KEY. Reviewers never see the KEY or the README."""
    problems: list[str] = []
    if not panel.is_dir():
        return [f"panel directory {panel.name} is missing"]
    cases = sorted(p.name for p in panel.iterdir() if p.is_dir())
    key_path = panel / "KEY.md"
    if not key_path.is_file():
        problems.append("KEY.md is missing")
    key = key_path.read_text() if key_path.is_file() else ""
    answers = key_dispositions(key)
    key_lines = {line.strip() for line in key.splitlines() if len(line.strip()) >= 30}
    if not (panel / "README.md").is_file():
        problems.append("README.md is missing")
    if not cases:
        problems.append("the panel has no cases")
    for case in cases:
        if not CASE_DIR.fullmatch(case):
            problems.append(f"{case}: a case directory is named case-NN")
        if answers.get(case) not in DISPOSITIONS[:4]:
            problems.append(f"{case}: KEY.md has no disposition of {DISPOSITIONS[:4]}")
        for arm in ARMS:
            packet = panel / case / arm / "packet.md"
            if not packet.is_file():
                problems.append(f"{case}/{arm}: packet.md is missing")
                continue
            text = packet.read_text()
            lowered = text.lower()
            for word in FORBIDDEN_WORDS:
                if word in lowered:
                    problems.append(f"{case}/{arm}: packet holds {word!r}")
            if PASSWORD_VALUE.search(text):
                problems.append(f"{case}/{arm}: packet holds a password value")
            for run in SECRET_LOOKING.findall(text):
                if sum(ch.isalnum() for ch in run) >= 8:
                    problems.append(f"{case}/{arm}: packet holds a token-looking string {run[:12]}...")
            for line in text.splitlines():
                if line.strip() in key_lines:
                    problems.append(f"{case}/{arm}: packet repeats KEY.md text")
        extra = sorted(p.name for p in (panel / case).iterdir() if p.name not in ARMS)
        if extra:
            problems.append(f"{case}: files beside the arm directories: {extra}")
    for case in answers:
        if case not in cases:
            problems.append(f"{case}: KEY.md names a case with no packets")
    return problems


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.is_file() else []


def yes_no(value: str) -> bool:
    if value not in ("yes", "no"):
        raise argparse.ArgumentTypeError("yes or no")
    return value == "yes"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ledger", type=Path, default=LEDGER)
    sub = parser.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="append one decision and the maintainer's verdict")
    add.add_argument("--case", required=True)
    add.add_argument("--panel", required=True, help="how the panel was chosen, as a label")
    add.add_argument("--arm", required=True, choices=ARMS)
    add.add_argument("--reviewer", required=True, help="a pseudonym")
    add.add_argument("--disposition", required=True, choices=DISPOSITIONS)
    add.add_argument("--evidence-supported", type=yes_no, default=None, help="yes or no; omit for no disposition")
    add.add_argument("--within-cutoff", type=yes_no, required=True)
    add.add_argument("--minutes", type=int, required=True)
    add.add_argument("--verdict", required=True, choices=VERDICTS)
    add.add_argument("--note", default="")
    sub.add_parser("check", help="validate every line")
    args = parser.parse_args(argv)
    rows = read(args.ledger)
    if args.command == "add":
        record = {"schema": SCHEMA, "recorded_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "development_only": True, "case": args.case, "panel": args.panel, "arm": args.arm,
                  "reviewer": args.reviewer, "disposition": args.disposition,
                  "evidence_supported": args.evidence_supported, "within_cutoff": args.within_cutoff,
                  "minutes": args.minutes, "maintainer": {"verdict": args.verdict, "note": args.note}}
        problems = validate_ledger([*rows, record])
        if problems:
            raise SystemExit("refused: " + "; ".join(problems))
        with args.ledger.open("a") as ledger:
            ledger.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        print(json.dumps(record))
        return 0
    problems = validate_ledger(rows) + [f"panel: {p}" for p in validate_panel()]
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"maintainer pilot ledger: {len(rows)} decisions, panel of {len(list(PANEL.glob('case-*')))} cases, "
          f"{len(problems)} problems (no claim is drawn from them)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
