#!/usr/bin/env python3
"""Negative regression tests for the browser oracle contract checker."""

from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts/check-browser-oracle.py"
SPEC = importlib.util.spec_from_file_location("browser_checker", CHECKER)
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class BrowserOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract, cls.adr = checker.load_inputs()

    def oracle(self, contract):
        return contract["oracles"][checker.ORACLE]

    def refused(self, contract=None, adr=None, message=""):
        with self.assertRaisesRegex(ValueError, message):
            checker.validate(deepcopy(self.contract) if contract is None else contract,
                             self.adr if adr is None else adr)

    def test_the_shipped_contract_validates(self):
        self.assertEqual(checker.validate(deepcopy(self.contract), self.adr), checker.CHECKS)

    def test_a_frozen_contract_must_be_qualified(self):
        contract = deepcopy(self.contract)
        contract["status"] = "frozen"
        self.refused(contract, message="must be qualified")

    def test_a_dropped_flow_is_refused(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["flows"].pop(3)
        self.refused(contract, message="flow records")

    def test_the_inert_marker_visit_keeps_its_failure_code(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["flows"][3]["failure_code"] = None
        self.refused(contract, message="wrong failure code for V1")

    def test_an_unavailable_browser_cannot_be_an_oracle_result(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["refusals"] = {}
        self.refused(contract, message="not a refusal")

    def test_a_check_with_no_killing_fixture_is_refused(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["numbered_checks"][3]["killed_by"] = []
        self.refused(contract, message="XSS-04: no killing fixture")

    def test_the_self_triggered_sentinel_fixture_is_required(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["numbered_checks"][3]["killed_by"] = ["something else"]
        self.refused(contract, message="self-triggered sentinel")

    def test_the_reflected_marker_fixture_is_required(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["numbered_checks"][7]["killed_by"] = ["something else"]
        self.refused(contract, message="marker reflected with no effect")

    def test_the_true_predicate_must_bind_the_calling_context(self):
        contract = deepcopy(self.contract)
        predicate = self.oracle(contract)["predicate"]
        predicate["true"] = predicate["true"].replace("page's own world", "page")
        self.refused(contract, message="calling context")

    def test_reordered_invalid_precedence_is_refused(self):
        contract = deepcopy(self.contract)
        precedence = self.oracle(contract)["predicate"]["invalid_precedence"]
        precedence[0], precedence[1] = precedence[1], precedence[0]
        self.refused(contract, message="precedence")

    def test_the_adr_must_name_the_teapot_requirements(self):
        adr = self.adr.replace("What Scourge needs from Teapot", "Requirements")
        self.refused(adr=adr, message="Teapot requirements")

    def test_the_adr_must_name_the_shared_custody_caveat(self):
        adr = self.adr.replace("token_readable_by_worker", "a caveat")
        self.refused(adr=adr, message="shared-custody caveat")


if __name__ == "__main__":
    unittest.main()
