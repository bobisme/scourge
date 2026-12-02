#!/usr/bin/env python3
"""Offline checks for the operator setup runner and every committed record."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("operator_setup", HERE / "run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

LEDGER = HERE / "ledger.jsonl"


def records():
    return [json.loads(line) for line in LEDGER.read_text().splitlines() if line.strip()]


def test_committed_records_are_valid_and_the_development_fixture_has_one():
    rows = records()
    for row in rows:
        assert run.validate(row) == [], run.validate(row)
    development = [row for row in rows if row["fixture"] == "development"]
    assert development, "no development fixture record"
    assert any(row["outcome"] == "passed" for row in development)
    assert LEDGER.stat().st_size < 64 * 1024, "keep records small"


def test_outcome_follows_check_and_summary_follows_calls():
    good = records()[0]
    for mutate, expected in [
        (lambda r: r["check"].update(result="failed"), "outcome does not follow the check"),
        (lambda r: r.update(verifier_runtime="unbound"), "outcome does not follow the check"),
        (lambda r: r["summary"].update(setup_calls=0), "summary does not match calls or edits"),
        (lambda r: r["edits"].pop(), "summary does not match calls or edits"),
        (lambda r: r.update(extra=1), "unknown fields ['extra']"),
        (lambda r: r["calls"][0]["argv"].append("/tmp/x"), "calls[0] leaks a host path"),
        (lambda r: r["errors"].append({"call": 999, "kind": "exit"}), "errors["),
    ]:
        bad = copy.deepcopy(good)
        mutate(bad)
        problems = run.validate(bad)
        assert any(p.startswith(expected) for p in problems), (expected, problems)


def test_field_repair_touches_only_the_named_stanza():
    toml = (
        '[property.a]\nplant = { operation = "op.a", id_from = "s", fields = ["x.note", "x.detail"] }\n'
        '\n[property.b]\nplant = { operation = "op.b", id_from = "s", fields = ["y.note", "y.detail"] }\n'
    )
    fixed = run.replace_fields(toml, "property.b", "plant", ["y.note"])
    assert '"x.note", "x.detail"' in fixed
    assert 'fields = ["y.note"] }' in fixed
    assert run.set_line(fixed, "property.a", 'readers = "owner"').startswith(
        '[property.a]\nreaders = "owner"\n')


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print(f"ok {name}")
