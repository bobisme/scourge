#!/usr/bin/env python3
"""Offline checks of the §1.5 end-to-end runner (bn-9dy): a skipped, blocked
or failed row fails the run, and each row's assertion refuses the wrong
durable result."""

import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("e2e_qualification",
                                              ROOT / "scripts/e2e-qualification.py")
e2e = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = e2e
SPEC.loader.exec_module(e2e)


def rows(outcome="passed", **overrides):
    return [{"id": row_id, "outcome": overrides.get(row_id, outcome)} for row_id in e2e.ROW_IDS]


class Accounting(unittest.TestCase):
    def test_the_rows_are_the_table_in_order(self):
        table = (ROOT / "notes/plan.md").read_text().split("### 1.5", 1)[1].split("## 2.", 1)[0]
        stages = [line.split("|")[1].strip() for line in table.splitlines()
                  if line.startswith("| ") and not line.startswith(("| Stage", "|---"))]
        self.assertEqual([stage for _, stage, _ in e2e.ROWS], stages)
        for _, stage, durable in e2e.ROWS:
            self.assertIn(durable, table, stage)

    def test_only_every_row_passed_in_both_tiers_completes(self):
        self.assertTrue(e2e.account({"shared": rows(), "isolated": rows()})["complete"])
        for outcome in ("failed", "blocked", "not-run"):
            summary = e2e.account({"shared": rows(), "isolated": rows(decoys=outcome)})
            self.assertFalse(summary["complete"], outcome)
        self.assertFalse(e2e.account({"shared": rows()})["complete"], "a tier left out passed")
        self.assertFalse(e2e.account({})["complete"])

    def test_rows_must_be_complete_and_known(self):
        with self.assertRaises(ValueError):
            e2e.account({"shared": rows()[1:], "isolated": rows()})
        with self.assertRaises(ValueError):
            e2e.account({"shared": rows(retest="skipped"), "isolated": rows()})


class FakeTier:
    """A tier whose rows pass, except those named in `broken`."""
    broken = set()

    def __init__(self, name, run, scratch):
        self.data, self.commands = {}, []

    def start(self):
        pass

    def stop(self):
        pass

    def __getattr__(self, name):
        if not name.startswith("row_"):
            raise AttributeError(name)

        def row():
            if name[4:] in self.broken:
                raise e2e.RowFailure("wrong durable result")
            return "ok"
        return row


class Running(unittest.TestCase):
    def run_tier(self, selected, broken=()):
        FakeTier.broken = set(broken)
        with mock.patch.object(e2e, "Tier", FakeTier), \
                contextlib.redirect_stdout(io.StringIO()):
            result, _, _ = e2e.run_tier("shared", None, None, selected)
        return {row["id"]: row["outcome"] for row in result}

    def test_a_row_left_out_is_not_run_and_fails_the_run(self):
        outcomes = self.run_tier({"orient", "explore"})
        self.assertEqual(outcomes["orient"], "passed")
        self.assertEqual(outcomes["retest"], "not-run")
        summary = e2e.account({"shared": [{"id": k, "outcome": v} for k, v in outcomes.items()],
                               "isolated": rows()})
        self.assertFalse(summary["complete"])

    def test_a_failed_row_blocks_the_rows_that_read_it(self):
        outcomes = self.run_tier(set(e2e.ROW_IDS), broken={"record"})
        self.assertEqual(outcomes["record"], "failed")
        self.assertEqual(outcomes["preview"], "blocked")
        self.assertEqual(outcomes["verify"], "blocked")
        self.assertEqual(outcomes["report"], "blocked")
        self.assertEqual(outcomes["decoys"], "passed")


def raises(test, check, *args):
    with test.assertRaises(e2e.RowFailure):
        check(*args)


class Assertions(unittest.TestCase):
    def test_orient_refuses_a_write_or_a_request(self):
        ok = {"ok": True, "effects": "none", "command": "status"}
        e2e.assert_orient(ok, [1], [1], 0)
        raises(self, e2e.assert_orient, ok, [1], [2], 0)
        raises(self, e2e.assert_orient, ok, [1], [1], 1)
        raises(self, e2e.assert_orient, dict(ok, effects="plant"), [1], [1], 0)

    def test_import_keeps_teapots_confidence_as_a_claim(self):
        good = {"ok": True, "result": "lead-added", "finding": None,
                "lead": {"origin": "teapot", "source_ref": "teapot:finding:3",
                         "producer_confidence": "firm", "producer_confidence_is_evidence": False}}
        e2e.assert_import(good, 3, "firm")
        evidence = dict(good, lead=dict(good["lead"], producer_confidence_is_evidence=True))
        raises(self, e2e.assert_import, evidence, 3, "firm")
        local = dict(good, lead=dict(good["lead"], origin="local"))
        raises(self, e2e.assert_import, local, 3, "firm")
        raises(self, e2e.assert_import, good, 3, "certain")

    def test_preview_sends_nothing_and_names_the_lead_flow(self):
        good = {"ok": True, "result": "planned", "effects": "none", "run": None,
                "experiment": {"target_traffic": False, "flow_ids": [7], "flows_per_round": ["I1"],
                               "effects": ["plant"], "missing": [], "highest_status": "verified"}}
        e2e.assert_preview(good, 7)
        raises(self, e2e.assert_preview, good, 8)
        raises(self, e2e.assert_preview, dict(good, run={"id": "R-1"}), 7)
        raises(self, e2e.assert_preview,
               dict(good, experiment=dict(good["experiment"], target_traffic=True)), 7)

    def test_decoys_refuse_false_and_verified(self):
        invalid = {"run": {"oracle_result": "invalid"},
                   "verification": {"reason_codes": ["OBSERVER_INVALID"]}, "finding": None}
        e2e.assert_invalid(invalid, "OBSERVER_INVALID")
        raises(self, e2e.assert_invalid, invalid, "SAME_SUBJECT")
        raises(self, e2e.assert_invalid, {"run": {"oracle_result": "false"},
                                          "verification": {}}, "OBSERVER_INVALID")
        refuted = {"run": {"oracle_result": "true"},
                   "finding": {"status": "refuted", "policy_source": "engagement",
                               "exposure": "unauthenticated"},
                   "verification": {"status_source": "operator_policy"}}
        e2e.assert_refuted(refuted)
        raises(self, e2e.assert_refuted, dict(refuted, finding=dict(refuted["finding"],
                                                                    status="verified")))

    def test_interrupt_refuses_a_repeat_and_an_unnamed_run(self):
        shown = {"run_effects": "unknown", "blockers": ["EFFECT_UNKNOWN"]}
        status = {"blockers": ["EFFECT_UNKNOWN"], "next": [{"argv": ["run", "show", "R-1"]}]}
        e2e.assert_interrupt({"ok": False}, shown, status, "R-1", 1, [("GET", "/x", False)])
        raises(self, e2e.assert_interrupt, {"ok": False}, shown, status, "R-1", 2, [])
        raises(self, e2e.assert_interrupt, {"ok": False}, shown, status, "R-1", 1,
               [("POST", "/app/api/invoices", False)])
        raises(self, e2e.assert_interrupt, {"ok": False}, shown, {"blockers": []}, "R-1", 1, [])
        raises(self, e2e.assert_interrupt, {"ok": False}, dict(shown, run_effects="observed"),
               status, "R-1", 1, [])

    def test_disposal_is_recorded_and_leaves_effects_unknown(self):
        disposed = {"result": "run-disposed", "run_effects": "unknown",
                    "disposition": {"run_id": "R-1", "newly_disposed": True,
                                    "conflict_keys_released": ["pass:p"],
                                    "target_requests": 0, "new_runs": 0}}
        shown = {"run_effects": "unknown", "disposition": {"disposed": True},
                 "blockers": ["EFFECT_UNKNOWN"]}
        listed = {"run_effects": {"R-1": "unknown"}, "run_dispositions": {"R-1": {}}}
        e2e.assert_disposed(disposed, shown, listed, "R-1", 0)
        raises(self, e2e.assert_disposed, disposed, shown, listed, "R-1", 1)
        raises(self, e2e.assert_disposed, dict(disposed, disposition=dict(
            disposed["disposition"], conflict_keys_released=[])), shown, listed, "R-1", 0)
        raises(self, e2e.assert_disposed, disposed, dict(shown, run_effects="observed"),
               listed, "R-1", 0)
        raises(self, e2e.assert_disposed, disposed, dict(shown, disposition={}), listed,
               "R-1", 0)
        raises(self, e2e.assert_disposed, disposed, dict(shown, blockers=[]), listed, "R-1", 0)
        raises(self, e2e.assert_disposed, disposed, shown, {"run_effects": {"R-1": "unknown"}},
               "R-1", 0)

    def test_a_fix_that_breaks_login_is_not_fixed(self):
        observed = {"property_result": "inconclusive", "functional_result": "regression_observed",
                    "passes": False}
        response = {"finding": {"applicability": "unestablished"}}
        e2e.assert_retest(observed, response, "inconclusive", "regression_observed", False)
        raises(self, e2e.assert_retest, observed, {"finding": {
            "applicability": "fixed_within_tested_scope"}}, "inconclusive", "regression_observed",
            False)
        raises(self, e2e.assert_retest, dict(observed, property_result="no_violation_within_"
                                             "tested_scope"), response, "inconclusive",
               "regression_observed", False)

    def test_canaries_must_be_fresh(self):
        e2e.assert_canaries([{"note": "a"}, {"note": "b"}], ["seen"])
        raises(self, e2e.assert_canaries, [{"note": "a"}, {"note": "a"}], [])
        raises(self, e2e.assert_canaries, [{"note": "a"}, {"note": "seen"}], ["seen"])


if __name__ == "__main__":
    unittest.main()
