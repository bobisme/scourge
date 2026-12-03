#!/usr/bin/env python3
"""Oracle mutation gate (plan.evaluation.md section 7 and 9, bn-3ou1).

Replays the frozen mutation suites of both shipped oracles offline (the POR-01..12
suite of web.private-object-read.v1 and the FSC-01..11 suite of
web.forbidden-state-change.v1), joins the two reports into one machine-readable
matrix, and fails when any listed check of any oracle has no killing fixture.
No model endpoint, no network, no corpus.

Matrix, per oracle: {"mutant": id, "killers": [fixture, ...], "survived": bool}.
The tier-1 runner calls `gate()` before it scores anything and stops when it fails.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SPEC = REPO / "docs" / "contracts" / "oracle-specifications.v1.json"
SCHEMA = "scourge.oracle-mutation.v1"
MATRIX_SCHEMA = "scourge.oracle-mutation-matrix.v1"
# The cargo test that replays each oracle's suite; each prints one JSON report line.
SUITES = {
    "web.private-object-read.v1": "frozen_por_mutation_suite",
    "web.forbidden-state-change.v1": "frozen_state_change_mutation_suite",
}


def cargo_suite(test: str) -> tuple[int, str]:
    """Run one frozen suite offline; return (exit code, stdout)."""
    done = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "scourge-core", "--lib", test, "--", "--nocapture"],
        cwd=REPO, capture_output=True, text=True)
    return done.returncode, done.stdout


def report_in(stdout: str, oracle: str) -> dict | None:
    for line in stdout.splitlines():
        if line.startswith("{") and SCHEMA in line:
            try:
                report = json.loads(line)
            except json.JSONDecodeError:
                continue
            if report.get("schema_version") == SCHEMA and report.get("oracle") == oracle:
                return report
    return None


def killers_of(row: dict) -> list[str]:
    """The fixtures that fail once this check is removed, from either suite's row shape."""
    if "killed_by" in row:
        return list(row["killed_by"])
    return [f"{f['plan_case']}/{f['witness']}" for f in row.get("failed_fixtures", [])]


def listed_checks(oracle: str, spec: dict) -> list[str]:
    return [c["id"] for c in spec["oracles"][oracle]["numbered_checks"]]


def oracle_matrix(oracle: str, code: int, stdout: str, spec: dict) -> dict:
    listed = listed_checks(oracle, spec)
    report = report_in(stdout, oracle)
    problems: list[str] = []
    rows: list[dict] = []
    if report is None:
        problems.append("the suite printed no report for this oracle")
    else:
        by_id = {r["check"]: r for r in report["results"]}
        for mutant in listed:
            row = by_id.get(mutant)
            killers = killers_of(row) if row else []
            # A listed check the suite never mutated counts as a survivor.
            rows.append({"mutant": mutant, "killers": killers, "survived": not killers or mutant in report["survivors"]})
        for extra in sorted(set(by_id) - set(listed)):
            problems.append(f"the suite mutates {extra}, which the frozen contract does not list")
    if code != 0:
        problems.append(f"the suite exited {code}")
    survivors = [r["mutant"] for r in rows if r["survived"]] if report else listed
    return {"oracle": oracle, "suite": SUITES[oracle], "mutant_count": len(listed),
            "mutants": rows, "survivors": survivors, "problems": problems,
            "ok": report is not None and not survivors and not problems}


def gate(run_suite=cargo_suite, spec_path: Path = SPEC) -> dict:
    spec = json.loads(spec_path.read_text())
    oracles = []
    for oracle, test in SUITES.items():
        code, stdout = run_suite(test)
        oracles.append(oracle_matrix(oracle, code, stdout, spec))
    return {"schema": MATRIX_SCHEMA, "oracles": oracles, "ok": all(o["ok"] for o in oracles)}


def summary(matrix: dict) -> str:
    lines = []
    for o in matrix["oracles"]:
        killed = o["mutant_count"] - len(o["survivors"])
        lines.append(f"{o['oracle']}: {killed}/{o['mutant_count']} killed"
                     + (f"; SURVIVORS {o['survivors']}" if o["survivors"] else "")
                     + "".join(f"; {p}" for p in o["problems"]))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, help="write the matrix JSON here")
    args = ap.parse_args()
    matrix = gate()
    if args.out:
        args.out.write_text(json.dumps(matrix, indent=1))
    print(json.dumps(matrix))
    print(summary(matrix), file=sys.stderr)
    return 0 if matrix["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
