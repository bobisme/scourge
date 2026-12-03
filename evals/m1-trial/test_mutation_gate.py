#!/usr/bin/env python3
"""Offline checks for the oracle mutation gate (bn-3ou1): the matrix shape, a seeded
survivor failing the gate, and the Tier 1 runner refusing to run behind a failed gate.
The real suites run in `just oracle-mutation-gate`, not here."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "fixtures" / "packages"))

import mutation_gate as mg  # noqa: E402
import tier1  # noqa: E402

SPEC = json.loads(mg.SPEC.read_text())


def fake_suites(drop: dict[str, str] | None = None, code: int = 0, omit: str | None = None):
    """A stand-in for cargo that prints each suite's report shape. `drop` empties one
    mutant's killers (a seeded survivor); `omit` prints no report for one oracle."""
    drop = drop or {}

    def run(test: str):
        oracle = next(o for o, t in mg.SUITES.items() if t == test)
        if oracle == omit:
            return code, "no report here\n"
        ids = mg.listed_checks(oracle, SPEC)
        rows, survivors = [], []
        for i in ids:
            gone = drop.get(oracle) == i
            if gone:
                survivors.append(i)
            if oracle == "web.private-object-read.v1":
                rows.append({"check": i, "killed": not gone, "failed_fixtures": [] if gone else [{"plan_case": "F-01", "witness": "w"}]})
            else:
                rows.append({"check": i, "killed_by": [] if gone else ["F-01/w"], "frozen_witnesses": ["F-01"]})
        report = {"schema_version": mg.SCHEMA, "oracle": oracle, "survivors": survivors, "results": rows}
        return (code if (oracle in drop or not drop) else 0), "running 1 test\n" + json.dumps(report) + "\n"
    return run


class Gate(unittest.TestCase):
    def test_every_listed_check_of_both_oracles_is_in_the_matrix(self):
        matrix = mg.gate(fake_suites())
        self.assertTrue(matrix["ok"])
        self.assertEqual([o["oracle"] for o in matrix["oracles"]], list(mg.SUITES))
        counts = {o["oracle"]: len(o["mutants"]) for o in matrix["oracles"]}
        self.assertEqual(counts, {"web.private-object-read.v1": 12, "web.forbidden-state-change.v1": 11})
        for oracle in matrix["oracles"]:
            for row in oracle["mutants"]:
                self.assertEqual(set(row), {"mutant", "killers", "survived"})
                self.assertTrue(row["killers"] and not row["survived"])

    def test_a_seeded_survivor_fails_the_gate_in_either_oracle(self):
        for oracle, mutant in (("web.private-object-read.v1", "POR-07"), ("web.forbidden-state-change.v1", "FSC-06")):
            matrix = mg.gate(fake_suites({oracle: mutant}, code=101))
            self.assertFalse(matrix["ok"], oracle)
            seeded = next(o for o in matrix["oracles"] if o["oracle"] == oracle)
            self.assertEqual(seeded["survivors"], [mutant])
            self.assertTrue(next(r for r in seeded["mutants"] if r["mutant"] == mutant)["survived"])
            other = next(o for o in matrix["oracles"] if o["oracle"] != oracle)
            self.assertTrue(other["ok"])  # reported per oracle

    def test_a_survivor_fails_even_when_the_suite_exit_code_hides_it(self):
        self.assertFalse(mg.gate(fake_suites({"web.forbidden-state-change.v1": "FSC-01"}))["ok"])

    def test_a_missing_report_or_failed_suite_fails_the_gate(self):
        self.assertFalse(mg.gate(fake_suites(omit="web.forbidden-state-change.v1"))["ok"])
        self.assertFalse(mg.gate(fake_suites(code=101))["ok"])

    def test_the_runner_stops_before_scoring_behind_a_failed_gate(self):
        failed = mg.gate(fake_suites({"web.private-object-read.v1": "POR-01"}))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            argv = ["tier1.py", "--mode", "self-test", "--package", str(HERE.parents[1] / "fixtures/packages/development-fixture"),
                    "--scourge", sys.executable, "--condition", "A", "--out", str(out)]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(mg, "gate", return_value=failed), \
                    mock.patch.object(tier1, "run_packages") as ran, redirect_stderr(io.StringIO()) as err:
                code = tier1.main()
            self.assertEqual(code, 3)
            ran.assert_not_called()
            self.assertIn("SURVIVORS ['POR-01']", err.getvalue())
            self.assertFalse((out / "tier1.json").exists())
            self.assertFalse(json.loads((out / "oracle-mutation.json").read_text())["ok"])

    def test_the_runner_proceeds_behind_a_passing_gate(self):
        passed = mg.gate(fake_suites())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            argv = ["tier1.py", "--mode", "self-test", "--package", str(HERE.parents[1] / "fixtures/packages/development-fixture"),
                    "--scourge", sys.executable, "--condition", "A", "--out", str(out)]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(mg, "gate", return_value=passed), \
                    mock.patch.object(tier1, "run_packages", return_value=0) as ran, redirect_stderr(io.StringIO()):
                self.assertEqual(tier1.main(), 0)
            ran.assert_called_once()
            self.assertTrue(json.loads((out / "tier1.json").read_text())["oracle_mutation"]["ok"])


if __name__ == "__main__":
    unittest.main()
