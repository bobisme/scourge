#!/usr/bin/env python3
"""Offline checks of the crash-matrix runner's rows, accounting and inertness."""

import contextlib
import dataclasses
import importlib.util
import io
import re
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("crash_matrix", ROOT / "scripts/crash-matrix.py")
matrix = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = matrix
SPEC.loader.exec_module(matrix)
BUILD_SPEC = importlib.util.spec_from_file_location("build_hallpass_pin",
                                                    ROOT / "scripts/build-hallpass-pin.py")
build = importlib.util.module_from_spec(BUILD_SPEC)
sys.modules[BUILD_SPEC.name] = build
BUILD_SPEC.loader.exec_module(build)
FAULT = (ROOT / "crates/scourge-core/src/fault.rs").read_text()
CANCEL_SPEC = importlib.util.spec_from_file_location("cancel_check", ROOT / "scripts/cancel-check.py")
cancel = importlib.util.module_from_spec(CANCEL_SPEC)
CANCEL_SPEC.loader.exec_module(cancel)


def results(outcome="passed", **overrides):
    return [(row.id, overrides.get(row.id, outcome), "") for row in matrix.ROWS]


class Rows(unittest.TestCase):
    def test_rows_are_the_fault_points_in_table_order(self):
        constants = dict(re.findall(r'pub const ([A-Z_]+): &str = "([a-z-]+)";', FAULT))
        listed = re.search(r"pub const POINTS: \[&str; 9\] = \[(.*?)\];", FAULT, re.S)[1]
        points = [constants[name] for name in re.findall(r"[A-Z_]+", listed)]
        self.assertEqual([row.id for row in matrix.ROWS], points)
        self.assertEqual(len(points), 9)

    def test_the_cancel_check_names_registered_points(self):
        constants = dict(re.findall(r'pub const ([A-Z_]+): &str = "([a-z-]+)";', FAULT))
        listed = re.search(r"pub const PAUSES: \[&str; 1\] = \[(.*?)\];", FAULT, re.S)[1]
        self.assertEqual([constants[name] for name in re.findall(r"[A-Z_]+", listed)],
                         [cancel.PAUSE])
        self.assertIn(cancel.KILL, [row.id for row in matrix.ROWS])
        self.assertEqual([name for name, _ in cancel.CASES],
                         ["cancelled-at-step-boundary", "killed-cli"])

    def test_every_row_has_a_check_and_names_its_bone(self):
        for row in matrix.ROWS:
            self.assertIn(row.owner, ("bn-1bxq", "bn-2kqf", "bn-3rtt"))
            self.assertIsNotNone(row.check, row.id)

    def test_selection_rejects_unknown_rows(self):
        self.assertEqual(matrix.select(None), list(matrix.ROWS))
        self.assertEqual([row.id for row in matrix.select(["verifier-killed-mid-run"])],
                         ["verifier-killed-mid-run"])
        with self.assertRaises(ValueError):
            matrix.select(["verifier-killed"])


class Accounting(unittest.TestCase):
    def test_only_all_passes_complete_the_matrix(self):
        self.assertTrue(matrix.account(results())["complete"])
        for outcome in ("failed", "unimplemented", "not-run"):
            summary = matrix.account(results(**{"budget-draw": outcome}))
            self.assertFalse(summary["complete"], outcome)
            self.assertEqual(summary[outcome.replace("-", "_")], 1)
            self.assertEqual(summary["passed"], 8)

    def test_a_missing_duplicate_or_unknown_row_is_an_error(self):
        rows = results()
        for broken in (rows[1:], rows + rows[:1], list(reversed(rows)),
                       rows[:-1] + [(rows[-1][0], "skipped", "")]):
            with self.assertRaises(ValueError):
                matrix.account(broken)

    def test_rows_without_checks_and_unselected_rows_never_pass(self):
        ran = []
        unchecked = dataclasses.replace(matrix.ROWS[5], check=None)
        rows = [*matrix.ROWS[:5], unchecked, *matrix.ROWS[6:]]
        selected = [matrix.ROWS[4], unchecked]
        with mock.patch.object(matrix, "ROWS", tuple(rows)):
            outcome = matrix.run_rows(selected, lambda row: ran.append(row.id) or "ok")
        self.assertEqual(ran, ["verifier-killed-mid-run"])
        summary = matrix.account(outcome)
        self.assertEqual((summary["passed"], summary["unimplemented"], summary["not_run"]), (1, 1, 7))
        self.assertFalse(summary["complete"])

    def test_a_row_failure_is_reported_not_raised(self):
        def fail(row):
            raise matrix.RowFailure("effects were claimed")
        outcome = dict((row_id, status) for row_id, status, _ in
                       matrix.run_rows(list(matrix.ROWS), fail))
        self.assertEqual(outcome["verifier-killed-mid-run"], "failed")


class Admission(unittest.TestCase):
    def test_wrong_bytes_and_missing_instruments_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / "teapot"
            fake.write_bytes(b"#!/bin/sh\n")
            fake.chmod(0o700)
            rows = matrix.select(["verifier-killed-mid-run"])
            with self.assertRaisesRegex(ValueError, "expected 6d15d625") as caught:
                matrix.preflight(rows, {"teapot": fake, "investigation": None}, root)
            self.assertIn("investigation: missing --investigation", str(caught.exception))
            with mock.patch.object(matrix, "default_hallpass", return_value=None):
                with self.assertRaisesRegex(ValueError, "hallpass: missing --hallpass"):
                    matrix.preflight(list(matrix.ROWS), {"teapot": None, "hallpass": None,
                                                         "investigation": None}, root)

    def test_hallpass_defaults_to_the_cached_reproducible_build(self):
        digest = matrix.pin("hallpass")
        self.assertEqual(digest, build.pin())
        with tempfile.TemporaryDirectory() as home, mock.patch.object(Path, "home",
                                                                       return_value=Path(home)):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertIsNone(matrix.default_hallpass())
            self.assertIn("scripts/build-hallpass-pin.py", stderr.getvalue())
            cached = Path(home) / ".cache/scourge-pins" / f"hallpass-{digest[:12]}"
            cached.parent.mkdir(parents=True)
            cached.write_bytes(b"x")
            self.assertEqual(matrix.default_hallpass(), cached)


class HallpassBuild(unittest.TestCase):
    def test_the_build_script_matches_the_recorded_pin(self):
        self.assertEqual(build.pin(), "ac84e8d44a53bc5732c5f0e0dca47b7487c574b32b34a0c6f0d534331991fb7b")
        self.assertEqual(build.cached_path().name, "hallpass-ac84e8d44a53")
        self.assertRegex(build.SOURCE_COMMIT, "^44f749ac158e8378705bab80d855ed0a1f634a54$")

    def test_a_different_toolchain_installs_nothing(self):
        fake = mock.Mock(stdout="rustc 0.0.0 (fake)")
        with mock.patch.object(build.subprocess, "run", return_value=fake) as run, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(build.main([]), 1)
        self.assertEqual(run.call_count, 1)


class Inertness(unittest.TestCase):
    """No workspace member may turn the fault points on, so neither test
    builds nor release builds carry them (the runner also scans the binary)."""

    def test_no_manifest_enables_fault_injection(self):
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
        manifests = [ROOT / "Cargo.toml"] + [ROOT / member / "Cargo.toml"
                                             for member in workspace["workspace"]["members"]]
        definitions = 0
        for manifest in manifests:
            data = tomllib.loads(manifest.read_text())
            features = data.get("features", {})
            for name, enables in features.items():
                if name == "fault-injection":
                    definitions += 1
                    self.assertIn(enables, ([], ["scourge-core/fault-injection"]), manifest)
                else:
                    self.assertFalse(any("fault-injection" in item for item in enables),
                                     f"{manifest}: feature {name}")
            tables = [data.get(key, {}) for key in
                      ("dependencies", "dev-dependencies", "build-dependencies")]
            tables += [table.get(key, {}) for table in data.get("target", {}).values()
                       for key in ("dependencies", "dev-dependencies", "build-dependencies")]
            tables.append(data.get("workspace", {}).get("dependencies", {}))
            for table in tables:
                for name, spec in table.items():
                    if isinstance(spec, dict):
                        self.assertNotIn("fault-injection", spec.get("features", []),
                                         f"{manifest}: {name}")
        self.assertEqual(definitions, 2)

    def test_every_hook_is_behind_the_feature(self):
        for source in (ROOT / "crates").rglob("*.rs"):
            lines = source.read_text().splitlines()
            for index, line in enumerate(lines):
                if ("fault::reach(" in line or "fault::pause(" in line) and source.name != "fault.rs":
                    self.assertEqual(lines[index - 1].strip(),
                                     '#[cfg(feature = "fault-injection")]', f"{source}:{index + 1}")
        lib = (ROOT / "crates/scourge-core/src/lib.rs").read_text()
        self.assertIn('#[cfg(feature = "fault-injection")]\npub mod fault;', lib)


if __name__ == "__main__":
    unittest.main()
