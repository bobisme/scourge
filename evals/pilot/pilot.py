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
    problems = validate_ledger(rows)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"maintainer pilot ledger: {len(rows)} decisions, {len(problems)} problems (no claim is drawn from them)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
