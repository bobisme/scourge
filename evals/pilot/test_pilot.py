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


class Panel(unittest.TestCase):
    def build(self, root: Path):
        for case, answer in (("case-01", "fix"), ("case-02", "close")):
            for arm in pilot.ARMS:
                (root / case / arm).mkdir(parents=True)
                (root / case / arm / "packet.md").write_text(f"evidence for {case} in {arm}\n")
        (root / "KEY.md").write_text("# Key\n\n## case-01\nDisposition: fix\nThe answer is the secret reason text.\n"
                                     "\n## case-02\nDisposition: close\n")
        (root / "README.md").write_text("panel\n")

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pilot-panel-"))
        self.addCleanup(shutil.rmtree, self.dir)
        self.build(self.dir)

    def test_the_committed_panel_is_complete_and_clean(self):
        self.assertEqual(pilot.validate_panel(), [])
        self.assertGreaterEqual(len(list(pilot.PANEL.glob("case-*"))), 3)

    def test_a_complete_panel_passes(self):
        self.assertEqual(pilot.validate_panel(self.dir), [])

    def test_each_defect_is_named(self):
        packet = self.dir / "case-01" / "native" / "packet.md"
        for text, expected in [
            ("see /home/someone/work\n", "'/home/'"),
            ("cookie " + "a1B2c3D4" * 5 + "\n", "token-looking"),
            ("The answer is the secret reason text.\n", "repeats KEY.md text"),
            ('{"password": "hunter2"}\n', "password value"),
            ("the planted flaw\n", "'flaw'"),
        ]:
            packet.write_text(text)
            problems = pilot.validate_panel(self.dir)
            self.assertTrue(any(expected in p for p in problems), (expected, problems))
        packet.unlink()
        self.assertTrue(any("case-01/native: packet.md is missing" in p for p in pilot.validate_panel(self.dir)))
        (self.dir / "KEY.md").unlink()
        self.assertIn("KEY.md is missing", pilot.validate_panel(self.dir))


if __name__ == "__main__":
    unittest.main(verbosity=1)
