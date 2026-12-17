#!/usr/bin/env python3
"""Negative regression tests for the out-of-band oracle contract checker."""

from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "scripts/check-out-of-band-oracle.py"
SPEC = importlib.util.spec_from_file_location("out_of_band_checker", CHECKER)
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class OutOfBandOracleTests(unittest.TestCase):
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
        contract["qualification"]["implementation_status"] = "contract_only"
        self.refused(contract, message="must be qualified")

    def test_a_proposed_contract_cannot_be_qualified(self):
        contract = deepcopy(self.contract)
        contract["status"] = "proposed"
        contract["qualification"]["implementation_status"] = "qualified"
        self.refused(contract, message="cannot be qualified")

    def test_a_dropped_flow_is_refused(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["flows"].pop(2)
        self.refused(contract, message="flow records")

    def test_a_baseline_without_its_failure_code_is_refused(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["flows"][2]["failure_code"] = None
        self.refused(contract, message="wrong failure code for B")

    def test_an_unavailable_collector_cannot_be_an_oracle_result(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["refusals"] = {}
        self.refused(contract, message="not a refusal")

    def test_a_check_with_no_killing_fixture_is_refused(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["numbered_checks"][3]["killed_by"] = []
        self.refused(contract, message="SSRF-04: no killing fixture")

    def test_the_worker_callback_fixture_is_required(self):
        contract = deepcopy(self.contract)
        self.oracle(contract)["numbered_checks"][3]["killed_by"] = ["something else"]
        self.refused(contract, message="worker-generated callback")

    def test_a_check_missing_from_the_adr_is_refused(self):
        self.refused(adr=self.adr.replace("| SSRF-05 |", "| SSRF-5 |"), message="SSRF-05")

    def test_the_adr_must_keep_the_custody_caveat(self):
        self.refused(adr=self.adr.replace("token_readable_by_worker", "a caveat"), message="caveat")


if __name__ == "__main__":
    unittest.main()
