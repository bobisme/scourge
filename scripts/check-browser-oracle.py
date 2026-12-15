#!/usr/bin/env python3
"""Validate the browser oracle contract against its ADR.

The contract is a separate file from the frozen v1 oracle registry, so that
registry does not change. Its status is `proposed` until the mutation suite
qualifies it (M3.5g) and `frozen` after.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "docs/contracts/browser-oracle.v1.json"
ADR = ROOT / "docs/adr/browser-observer.md"

ORACLE = "web.stored-script.v1"
PREFIX = "XSS"
FLOWS = ["I1", "I2", "B", "V1", "S", "V2", "W", "I3", "I4"]
FAILURES = {
    "I1": None,
    "I2": "SESSION_DRIFT",
    "B": None,
    "V1": "PRE_EXISTING_SCRIPT",
    "S": None,
    "V2": None,
    "W": "SESSION_DRIFT",
    "I3": "SESSION_DRIFT",
    "I4": "SESSION_DRIFT",
}
INVALID = [
    "OBSERVER_INVALID",
    "PRE_EXISTING_SCRIPT",
    "SESSION_DRIFT",
    "CONTEXT_EXCLUDED",
    "EVIDENCE_INCOMPLETE",
]
CHECK_KINDS = {"control", "freshness", "context", "window", "identity", "evidence", "vocabulary"}
CHECKS = 10
# The plan's §7 fixtures this oracle must answer.
REQUIRED_FIXTURES = ("self-triggered sentinel", "marker reflected with no effect", "replayed token")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate(contract: dict, adr: str) -> int:
    require(contract.get("schema_version") == "scourge.oracle-specifications.v1", "wrong schema version")
    status = contract.get("status")
    require(status in {"proposed", "frozen"}, f"unknown contract status {status}")
    require(contract.get("result_domain") == ["true", "false", "invalid", "error"], "wrong result domain")
    qualification = contract.get("qualification", {})
    require(qualification.get("required_kill_rate") == 1.0, "mutation kill rate is not 100%")
    implementation = qualification.get("implementation_status")
    require(implementation in {"contract_only", "qualified"}, "implementation status must stay explicit")
    require(status != "frozen" or implementation == "qualified", "a frozen contract must be qualified")
    require(status != "proposed" or implementation == "contract_only", "a proposed contract cannot be qualified")

    oracles = contract.get("oracles")
    require(isinstance(oracles, dict) and set(oracles) == {ORACLE}, "unexpected oracle keys")
    oracle = oracles[ORACLE]
    require(isinstance(oracle, dict), "the oracle entry is not an object")
    require(oracle.get("observer") == "victim-browser", "wrong observer")
    require(oracle.get("required_flows") == FLOWS, "wrong required flow order")
    flows = oracle.get("flows")
    require(isinstance(flows, list) and [flow.get("id") for flow in flows] == FLOWS,
            "flow records do not match required order")

    invalid = oracle.get("invalid_reasons")
    require(isinstance(invalid, dict) and list(invalid) == INVALID, "wrong invalid reason set or order")
    require(all(isinstance(text, str) and text for text in invalid.values()), "empty invalid reason")
    predicate = oracle.get("predicate", {})
    require(predicate.get("invalid_precedence") == INVALID, "invalid precedence and reason order differ")
    for key in ("true", "false", "context_rule", "error"):
        require(isinstance(predicate.get(key), str) and predicate[key], f"empty predicate {key}")
    require("Ts" in predicate["true"] and "page's own world" in predicate["true"],
            "the true predicate does not bind the token and the calling context")
    for flow in flows:
        require(flow.get("failure_code") == FAILURES[flow["id"]], f"wrong failure code for {flow['id']}")
        for field in ("principal", "action", "control"):
            require(isinstance(flow.get(field), str) and flow[field], f"empty flow {field}")
        require(f"| {flow['id']} |" in adr, f"flow {flow['id']} absent from ADR")
    for code in INVALID:
        require(f"`{code}`" in adr, f"{code} absent from ADR")

    refusals = oracle.get("refusals", {})
    require("CAPABILITY_UNAVAILABLE" in refusals and "never a negative" in refusals["CAPABILITY_UNAVAILABLE"],
            "an unavailable browser is not a refusal")
    require("CAPABILITY_UNAVAILABLE" not in invalid, "an unavailable browser cannot be an oracle result")

    checks = oracle.get("numbered_checks")
    require(isinstance(checks, list) and len(checks) == CHECKS, "wrong numbered check count")
    ids = [check.get("id") for check in checks]
    require(ids == [f"{PREFIX}-{index:02d}" for index in range(1, CHECKS + 1)],
            "checks are not contiguous and ordered")
    kinds = {check.get("kind") for check in checks}
    require(kinds <= CHECK_KINDS, f"unknown check kind {sorted(kinds - CHECK_KINDS)}")
    require(kinds == CHECK_KINDS, f"missing mutation check kind {sorted(CHECK_KINDS - kinds)}")
    for check in checks:
        require(isinstance(check.get("check"), str) and check["check"], f"{check['id']}: empty check")
        killed_by = check.get("killed_by")
        require(isinstance(killed_by, list) and bool(killed_by) and all(killed_by), f"{check['id']}: no killing fixture")
        require(adr.count(f"| {check['id']} |") == 1, f"{check['id']}: absent or duplicated in ADR")
    killers = " ".join(name for check in checks for name in check["killed_by"])
    for fixture in REQUIRED_FIXTURES:
        require(fixture in killers, f"no check is killed by a {fixture}")

    misses = oracle.get("known_misses")
    require(isinstance(misses, list) and len(misses) >= 4 and all(misses), "known misses are incomplete")
    require("token_readable_by_worker" in adr, "the shared-custody caveat is absent from the ADR")
    require("What Scourge needs from Teapot" in adr, "the Teapot requirements are absent")
    require(f"`{status}`" in adr, "the ADR does not state the contract status")
    return len(checks)


def load_inputs() -> tuple[dict, str]:
    return json.loads(CONTRACT.read_text(encoding="utf-8")), ADR.read_text(encoding="utf-8")


def main() -> int:
    try:
        contract, adr = load_inputs()
        checks = validate(contract, adr)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"browser oracle: {error}", file=sys.stderr)
        return 1
    print(f"browser oracle: {ORACLE} {contract['status']}, {checks} numbered mutation checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
