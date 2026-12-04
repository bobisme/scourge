#!/usr/bin/env python3
"""Offline checks for the maintainer-decision pilot ledger and its committed lines."""

from __future__ import annotations

import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pilot  # noqa: E402

ADD = ["add", "--case", "case-01", "--panel", "resolved-2026q3", "--arm", "scourge", "--reviewer", "r1",
       "--disposition", "fix", "--evidence-supported", "yes", "--within-cutoff", "yes", "--minutes", "12",
       "--verdict", "agree", "--note", "matches the merged fix"]


class Ledger(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pilot-test-"))
        self.addCleanup(shutil.rmtree, self.dir)
        self.ledger = self.dir / "ledger.jsonl"

    def add(self, *changes):
        argv = list(ADD)
        for flag, value in changes:
            argv[argv.index(flag) + 1] = value
        return pilot.main(["--ledger", str(self.ledger), *argv])

    def test_a_decision_and_verdict_are_appended_and_check_passes(self):
        self.assertEqual(self.add(), 0)
        self.assertEqual(self.add(("--arm", "native"), ("--reviewer", "r2"), ("--disposition", "request-evidence")), 0)
        rows = pilot.read(self.ledger)
        self.assertEqual([r["arm"] for r in rows], ["scourge", "native"])
        self.assertEqual(rows[0]["maintainer"], {"verdict": "agree", "note": "matches the merged fix"})
        self.assertEqual(pilot.main(["--ledger", str(self.ledger), "check"]), 0)

    def test_a_reviewer_sees_a_case_in_one_arm_only_and_each_arm_once(self):
        self.add()
        with self.assertRaises(SystemExit) as refused:
            self.add(("--arm", "guidance"))
        self.assertIn("already saw case case-01", str(refused.exception))
        with self.assertRaises(SystemExit) as refused:
            self.add(("--reviewer", "r9"))
        self.assertIn("already has a scourge decision", str(refused.exception))
        self.assertEqual(len(pilot.read(self.ledger)), 1)

    def test_a_record_holds_decisions_and_verdicts_and_no_claim(self):
        self.add()
        good = pilot.read(self.ledger)[0]
        for mutate, expected in [
            (lambda r: r.update(claim="scourge reports are better"), "fields beyond decisions and verdicts"),
            (lambda r: r.update(rate=0.8), "fields beyond decisions and verdicts"),
            (lambda r: r["maintainer"].update(score=3), "maintainer holds verdict and note only"),
            (lambda r: r.update(development_only=False), "the pilot is development only"),
            (lambda r: r.update(arm="codex"), "arm is one of"),
            (lambda r: r.update(case="a case with prose"), "case is a label"),
            (lambda r: r.update(disposition="none"), "no disposition has no evidence support"),
            (lambda r: r.update(minutes=True), "minutes: missing"),
        ]:
            bad = copy.deepcopy(good)
            mutate(bad)
            self.assertTrue(any(p.startswith(expected) for p in pilot.validate(bad)), (expected, pilot.validate(bad)))

    def test_the_committed_ledger_is_valid(self):
        self.assertEqual(pilot.validate_ledger(pilot.read(pilot.LEDGER)), [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
