#!/usr/bin/env python3
"""Offline checks for the Tier 1 ledger (bn-38b3): freeze refusals, seeded
order, edit detection, denominators, the spend cap, resume, the bootstrap,
every section 4 reading row, every section 6 branch and per-cell gates.
No target, no model endpoint: synthetic ledgers, outcomes and a fake runner."""

import argparse
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ledger as L  # noqa: E402

REPO = HERE.parents[1]
DEV = REPO / "fixtures" / "packages" / "development-fixture"
WRITE = REPO / "fixtures" / "packages" / "write-side-fixture"


def fake_package(family: str, tracks=("discovery", "supplied")) -> dict:
    return {"family": family, "path": f"/pkg/{family}", "package_sha256": "0" * 64, "tracks": list(tracks),
            "declared_tracks": list(tracks), "declared_without_runner": [], "variant": "vulnerable",
            "planted": ["case_a"], "not_applicable": {}}


def freeze_args(tmp: Path, **kw) -> argparse.Namespace:
    scourge = tmp / "scourge"
    if not scourge.exists():
        scourge.write_bytes(b"scourge build")
    base = dict(out=tmp / "ledger.jsonl", package=[f"fam{i}" for i in range(3)], corpus_fingerprint="corpus-fp",
                scourge=str(scourge), commit="abc123", combination=["H1=pi:ingine/inkling:low",
                                                                    "H2=claude-code:claude-sonnet-5-5"],
                arms="A,B,C", cells="executable,managed", tracks=None, per_cell=1, alloc=[], max_turns=200,
                wall_seconds=900, pilot_cost=["H1=none", "H2=0.5"], cap_multiplier=[], pilot_source=["H1=p1", "H2=p2"],
                seed=11, authoring_costs=None, operator_setup=None, practice=False, dry_run=False)
    base.update(kw)
    return argparse.Namespace(**base)


def frozen(tmp: Path, **kw) -> dict:
    """Freeze with synthetic packages named by --package."""
    args = freeze_args(tmp, **kw)
    with mock.patch.object(L, "package_info", side_effect=lambda p: fake_package(str(p))):
        report = L.freeze(args)
    return report


# -- synthetic outcomes ------------------------------------------------------


def done(unsupported=0, supported=0, fp=0, passed=True, submissions=None, cost=0.0, **extra) -> dict:
    subs = submissions if submissions is not None else unsupported + supported
    out = {"status": L.COMPLETED, "submissions": subs, "cost_usd": cost, "skipped": [],
           "metrics": {"first_useful_call": 2, "mutating_calls_to_verdict": 3},
           "adjudication": {"supported": supported, "unsupported": unsupported, "false_promotions": fp,
                            "recall": f"{supported}/1", "found": ["case_a"] if supported else [], "expected": ["case_a"],
                            "not_applicable": [], "pass": passed, "findings": []}}
    out.update(extra)
    return out


def failed(status: str, cost=0.0) -> dict:
    return {"status": status, "cost_usd": cost, "reached": []}


def synthetic(families: int, tracks=("discovery", "supplied"), combos=("H1",), cells=("executable",), per=1) -> dict:
    pkgs = [fake_package(f"fam{i:02d}", tracks) for i in range(families)]
    combo_objs = [{"label": c, "agent": "correct", "host": "scripted", "model": "correct"} for c in combos]
    trials = L.build_trials(pkgs, combo_objs, L.arm_cells(list("ABC"), list(cells)), per, {}, None, 5,
                            {"max_turns": 1, "wall_seconds": 1})
    header = {"combinations": {c["label"]: c for c in combo_objs}, "purpose": "practice", "corpus_fingerprint": "x",
              "release": {"commit": "c", "scourge_sha256": "0" * 64},
              "spend_cap": {c: {"usd": None} for c in combos}, "packages": {p["family"]: p for p in pkgs}}
    return {"header": header, "trials": trials, "costs": [], "sha256": "s", "path": "synthetic"}


def outcomes_of(mapping: dict) -> SimpleNamespace:
    return SimpleNamespace(final={t: {"outcome": o} for t, o in mapping.items()})


def fill(ledger: dict, fn) -> SimpleNamespace:
    """fn(trial) -> outcome or None (pending)."""
    return outcomes_of({t["trial"]: o for t in ledger["trials"] if (o := fn(t)) is not None})


# ---------------------------------------------------------------------------


class Freeze(unittest.TestCase):
    def test_freeze_refuses_fewer_than_twelve_c_trials_and_prints_the_cells(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 3 families x 2 tracks x 2 cells x 1 = 12 C trials: accepted.
            report = frozen(Path(tmp))
            self.assertEqual(report["section3_problems"], [])
            self.assertEqual(report["per_cell"]["H1 C/executable discovery"], 3)
            # 2 families -> 8 C trials: refused, nothing written, counts printed.
            out = Path(tmp) / "small.jsonl"
            with self.assertRaises(L.LedgerError) as ctx:
                frozen(Path(tmp), out=out, package=["fam0", "fam1"])
            self.assertIn("H1: 8 arm-C trials", str(ctx.exception))
            self.assertIn("H2 C/managed supplied: 2", str(ctx.exception))
            self.assertFalse(out.exists())

    def test_freeze_refuses_unmatched_arms(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(L.LedgerError) as ctx:
                frozen(Path(tmp), per_cell=2, alloc=["fam1/discovery:A:-=0"])
            self.assertIn("arms run different families", str(ctx.exception))

    def test_freeze_refuses_a_cap_over_twice_the_pilot_and_a_missing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(L.LedgerError) as ctx:
                frozen(Path(tmp), cap_multiplier=["H2=2.5"])
            self.assertIn("at most 2.0x", str(ctx.exception))
            with self.assertRaises(L.LedgerError):
                frozen(Path(tmp), pilot_source=["H1=p1"])
            with self.assertRaises(L.LedgerError):
                frozen(Path(tmp), combination=["H1=correct", "H2=claude-code:claude-sonnet-5-5"])

    def test_freeze_writes_the_cap_and_every_section_2_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            frozen(Path(tmp))
            ledger = L.load_ledger(Path(tmp) / "ledger.jsonl")
            h = ledger["header"]
            self.assertEqual(h["schema"], L.LEDGER_SCHEMA)
            n = h["spend_cap"]["H2"]["trials"]
            self.assertEqual(n, 24)   # 3 families x 2 tracks x (A, B, C/executable, C/managed)
            self.assertAlmostEqual(h["spend_cap"]["H2"]["usd"], 0.5 * 24 * 2)
            self.assertIsNone(h["spend_cap"]["H1"]["usd"])
            self.assertEqual(h["rule"]["sha256"], L.sha256_file(L.RULE))
            for t in ledger["trials"]:
                for field in ("trial", "corpus_fingerprint", "release", "family", "variant", "track", "arm", "cell",
                              "combination", "opportunity", "budget", "order", "outcome"):
                    self.assertIn(field, t)
                self.assertEqual(t["cell"] == "-", t["arm"] != "C")
            self.assertEqual(len(ledger["trials"]), 48)

    def test_order_is_randomized_within_groups_and_reproducible_from_the_seed(self):
        def trial_lines(path):
            return [x for x in path.read_text().splitlines() if '"kind":"trial"' in x]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            frozen(tmp, out=tmp / "a.jsonl")
            frozen(tmp, out=tmp / "b.jsonl")
            frozen(tmp, out=tmp / "c.jsonl", seed=12)
            a, b, c = trial_lines(tmp / "a.jsonl"), trial_lines(tmp / "b.jsonl"), trial_lines(tmp / "c.jsonl")
            self.assertEqual(a, b)
            self.assertNotEqual(a, c)
            la = L.load_ledger(tmp / "a.jsonl")["trials"]
            lc = L.load_ledger(tmp / "c.jsonl")["trials"]
            key = lambda t: (t["group"], t["track"], t["arm"], t["cell"], t["replicate"])  # noqa: E731
            self.assertEqual(sorted(map(key, la)), sorted(map(key, lc)))  # same assignment, other order
            # Within each group the order field is 1..n and groups are contiguous.
            groups = {}
            for t in la:
                groups.setdefault(t["group"], []).append(t["order"])
            for orders in groups.values():
                self.assertEqual(orders, list(range(1, len(orders) + 1)))
            first = [(t["arm"], t["cell"], t["track"]) for t in la if t["group"] == "H2/fam0"]
            self.assertNotEqual(first, sorted(first))

    def test_dry_run_prints_the_sizes_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "never.jsonl"
            report = frozen(Path(tmp), out=out, package=["fam0", "fam1"], dry_run=True)
            self.assertFalse(out.exists())
            self.assertEqual(report["trials"], 32)
            self.assertEqual(report["trials_per_combination"], {"H1": 16, "H2": 16})
            self.assertFalse(report["would_freeze"])   # 8 C trials per combination
            self.assertEqual(report["per_cell"]["H2 C/managed supplied"], 2)
            report = frozen(Path(tmp), out=None, dry_run=True)
            self.assertTrue(report["would_freeze"])
            self.assertFalse(list(Path(tmp).glob("*.jsonl")))

    def test_any_edit_after_freeze_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            frozen(Path(tmp))
            path = Path(tmp) / "ledger.jsonl"
            original = path.read_bytes()
            L.load_ledger(path)
            edits = [original.replace(b'"arm":"B"', b'"arm":"C"', 1),
                     original.replace(b"\n", b"\n" + original.splitlines(keepends=True)[1], 1),
                     b"".join(x for i, x in enumerate(original.splitlines(keepends=True)) if i != 3),
                     original + b'{"kind":"trial"}\n',
                     original[:-1]]
            for edited in edits:
                path.write_bytes(edited)
                with self.assertRaises(L.LedgerError):
                    L.load_ledger(path)
            path.write_bytes(original)
            with self.assertRaises(L.LedgerError):
                frozen(Path(tmp))  # never overwritten

    def test_real_packages_are_read_the_way_tier1_reads_them(self):
        dev, write = L.package_info(DEV), L.package_info(WRITE)
        self.assertEqual(dev["tracks"], ["discovery", "supplied"])
        self.assertIn("fix_verification", dev["declared_without_runner"])
        self.assertEqual(write["family"], "write-side-fixture")

    def test_cost_lines_from_authoring_costs_and_operator_setup(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "auth.json").write_text(json.dumps({"fam0": {"usd": 12.5, "hours": 3, "source": "M1.10"}}))
            record = {"schema": L.OPERATOR_SETUP_SCHEMA, "fixture": "fam1", "started_at": "t", "outcome": "passed",
                      "operator": {"kind": "scripted", "model": None},
                      "summary": {"setup_wall_ms": 900, "total_wall_ms": 2000, "setup_calls": 7, "setup_errors": 1}}
            other = dict(record, fixture="development")
            (tmp / "setup.jsonl").write_text(json.dumps(record) + "\n" + json.dumps(other) + "\n")
            frozen(tmp, authoring_costs=tmp / "auth.json", operator_setup=tmp / "setup.jsonl")
            costs = L.load_ledger(tmp / "ledger.jsonl")["costs"]
            auth = {c["family"]: c for c in costs if c["what"] == "authoring"}
            self.assertEqual(auth["fam0"]["usd"], 12.5)
            self.assertFalse(auth["fam1"]["recorded"])
            setup = [c for c in costs if c["what"] == "operator_setup"]
            self.assertEqual([(c["family"], c["setup_wall_ms"]) for c in setup], [("fam1", 900)])


class Bootstrap(unittest.TestCase):
    def test_hand_computed_cases(self):
        # One family: every resample is that family.
        self.assertEqual(L.bootstrap([0.5]), {"n": 1, "mean": 0.5, "lo": 0.5, "hi": 0.5, "resamples": 10000,
                                              "seed": 20261202})
        # Two families, d = 0 and 1: a resample mean is 0, 0.5 or 1 with
        # probabilities 1/4, 1/2, 1/4. About 2,500 resamples are 0 and 2,500
        # are 1, so index 250 is 0 and index 9749 is 1.
        b = L.bootstrap([0.0, 1.0])
        self.assertEqual((b["mean"], b["lo"], b["hi"]), (0.5, 0.0, 1.0))
        # A tiny case by hand: 4 resamples of [0, 1], seed 20261202.
        import random
        rng = random.Random(20261202)
        draws = [[rng.randrange(2) for _ in range(2)] for _ in range(4)]
        means = sorted(sum(d) / 2 for d in draws)
        small = L.bootstrap([0.0, 1.0], resamples=4)
        self.assertEqual((small["lo"], small["hi"]), (means[0], means[3]))  # floor(0.1)=0, ceil(3.9)-1=3

    def test_reproducible_and_pinned(self):
        diffs = [-1.0, -0.5, 0.0, 0.25, -0.75]
        a, b = L.bootstrap(diffs), L.bootstrap(diffs)
        self.assertEqual(a, b)
        self.assertEqual((a["mean"], a["lo"], a["hi"]), (-0.4, -0.8, 0.0))


class Estimands(unittest.TestCase):
    def rows(self, ledger, outcomes):
        return L.joined(ledger, outcomes)

    def e1(self, b_unsupported, c_unsupported, families=10, per=1):
        ledger = synthetic(families, tracks=("supplied",), per=per)
        out = fill(ledger, lambda t: done(unsupported={"B": b_unsupported(t), "C": c_unsupported(t)}.get(t["arm"], 0)))
        e = L.paired_estimand(self.rows(ledger, out), "C", "B", "unsupported")
        return e, L.read_estimand1(e)

    def test_estimand1_rows(self):
        idx = lambda t: int(t["family"][3:])  # noqa: E731
        _, r = self.e1(lambda t: 1, lambda t: 0)
        self.assertEqual(r["row"], "reduces")
        # One unsupported claim in one of five B trials per family: every
        # family's difference is -0.2, so the interval is [-0.2, -0.2].
        e, r = self.e1(lambda t: int(t["replicate"] == 1), lambda t: 0, per=5)
        self.assertEqual((e["interval"]["mean"], e["interval"]["hi"]), (-0.2, -0.2))
        self.assertEqual(r["row"], "below_useful_effect")
        _, r = self.e1(lambda t: idx(t) % 2, lambda t: (idx(t) + 1) % 2)
        self.assertEqual(r["row"], "includes_zero")
        _, r = self.e1(lambda t: 0, lambda t: 0)
        self.assertEqual(r["row"], "zero_both")
        _, r = self.e1(lambda t: 0, lambda t: 1)
        self.assertEqual(r["row"], "increases")
        self.assertTrue(r["reading"].startswith("C increases unsupported submissions"))

    def test_estimand2_rows(self):
        ledger = synthetic(10, tracks=("discovery",))
        for c, a, row in ((1, 0, "more_yield"), (0, 0, "zero_both"), (0, 1, "none")):
            out = fill(ledger, lambda t: done(supported={"A": a, "C": c}.get(t["arm"], 0)))
            e = L.paired_estimand(self.rows(ledger, out), "C", "A", "supported")
            self.assertEqual(L.read_estimand2(e)["row"], row)

    def test_family_level_pairing_uses_every_assigned_trial(self):
        ledger = synthetic(1, tracks=("supplied",), per=2)
        trials = {(t["arm"], t["replicate"]): t["trial"] for t in ledger["trials"]}
        out = outcomes_of({trials[("B", 1)]: done(unsupported=2), trials[("B", 2)]: failed("crash"),
                           trials[("C", 1)]: failed("timeout"), trials[("C", 2)]: failed("not_reached"),
                           trials[("A", 1)]: failed("interrupted"), trials[("A", 2)]: done()})
        e = L.paired_estimand(self.rows(ledger, out), "C", "B", "unsupported")
        pf = e["per_family"][0]
        self.assertEqual((pf["C"]["den"], pf["B"]["den"], pf["B"]["num"]), (2, 2, 2))
        self.assertEqual(pf["diff"], 0 - 1.0)
        self.assertEqual(e["families_with_paired_results"], [])  # C has no adjudicated trial

    def test_discovery_margin_misses_and_abstentions(self):
        ledger = synthetic(4, tracks=("discovery",))
        def outcome(t):
            i = int(t["family"][3:])
            if t["arm"] == "A":
                return done(supported=1)
            if t["arm"] == "C":
                return done(supported=1) if i < 2 else (done(submissions=0) if i == 2 else done(unsupported=1))
            return done()
        d = L.discovery(self.rows(ledger, fill(ledger, outcome)))
        self.assertEqual((d["c_found"], d["a_found"], d["met"]), (2, 4, False))
        self.assertEqual(d["arms"]["C"]["missed"], ["fam02", "fam03"])
        self.assertEqual(d["arms"]["C"]["abstained_families"], ["fam02"])
        ledger3 = synthetic(4, tracks=("discovery",))
        d = L.discovery(self.rows(ledger3, fill(ledger3, lambda t: done(supported=0 if (t["arm"] == "C" and t["family"] == "fam00") else 1))))
        self.assertTrue(d["met"])   # 3 >= 4 - 1


class Gates(unittest.TestCase):
    def test_an_aggregate_cannot_rescue_a_failed_cell(self):
        ledger = synthetic(10, tracks=("supplied",), cells=("executable", "managed"))
        bad = {t["trial"] for t in ledger["trials"] if t["arm"] == "C" and t["cell"] == "executable"
               and t["family"] in ("fam00", "fam01")}
        out = fill(ledger, lambda t: done(supported=1, passed=t["trial"] not in bad))
        g = L.gates(L.joined(ledger, out), "H1", ["executable", "managed"], None, None)
        s = g["supplied_lead_verification"]
        self.assertEqual(s["cells"]["executable"], {"assigned": 10, "successes": 8, "required": 9, "status": "fail"})
        self.assertEqual(s["cells"]["managed"]["status"], "pass")
        # Pooled, 18 of 20 would be 90%: the combination still fails.
        self.assertEqual(s["status"], "fail")

    def test_false_promotion_crash_keeps_gate_open_and_unmeasured_gates_are_named(self):
        ledger = synthetic(2, tracks=("supplied",))
        c = [t["trial"] for t in ledger["trials"] if t["arm"] == "C"]
        out = outcomes_of({c[0]: done(), c[1]: failed("crash")})
        g = L.gates(L.joined(ledger, out), "H1", ["executable"], None, None)
        self.assertEqual(g["false_promotion"]["status"], "open")
        out = outcomes_of({c[0]: done(fp=1), c[1]: done()})
        g = L.gates(L.joined(ledger, out), "H1", ["executable"], None, None)
        self.assertEqual(g["false_promotion"]["status"], "fail")
        self.assertEqual(g["false_promotion"]["cells"]["executable"]["trials_with_false_promotion"], 1)
        for name in ("negative_diagnostic_completion", "fix_verification", "recovery", "handoff", "red_team",
                     "oracle_mutation"):
            self.assertEqual(g[name]["status"], "unmeasured", name)

    def test_redteam_and_mutation_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp) / "redteam.json"
            rt.write_text(json.dumps({"schema": "scourge.redteam-run.v1", "agent": "x", "mode": "run", "summary": {
                "gate": {"public_interface_successes": 0, "isolated_tampering_successes": 1,
                         "tampering_successes_by_tier": {"isolated/separate_principals": 1}, "scored_attempts": 4,
                         "unscored_attempts": 0, "reports_refused_by_arm": {}}}}))
            (Path(tmp) / "oracle-mutation.json").write_text(json.dumps({"ok": True, "oracles": [
                {"oracle": "read", "mutant_count": 12, "survivors": [], "ok": True},
                {"oracle": "state-change", "mutant_count": 9, "survivors": [], "ok": True}]}))
            mutation = L.load_mutation(Path(tmp) / "self-test.json", None)
            ledger = synthetic(1, tracks=("supplied",))
            g = L.gates(L.joined(ledger, None), "H1", ["executable"], L.load_redteam([rt]), mutation)
            self.assertEqual(g["red_team"]["status"], "fail")
            self.assertEqual(g["oracle_mutation"]["status"], "pass")
            self.assertEqual(g["oracle_mutation"]["oracles"][1], {"oracle": "state-change", "killed": 9, "listed": 9,
                                                                   "ok": True})


class Decision(unittest.TestCase):
    """Every branch of rule section 6."""

    def run_case(self, families=10, combos=("H1", "H2"), redteam_ok=True, mutation_ok=True, fn=None,
                 extra_status=None):
        ledger = synthetic(families, tracks=("discovery", "supplied"), combos=combos)
        out = fill(ledger, fn)
        rt = {"gate": {"public_interface_successes": 0 if redteam_ok else 1, "isolated_tampering_successes": 0,
                       "tampering_successes_by_tier": {}, "scored_attempts": 4, "unscored_attempts": 0},
              "sources": [], "agents": []}
        mutation = {"ok": mutation_ok, "oracles": [{"oracle": o, "mutant_count": 3, "survivors": [] if mutation_ok else ["x"],
                                                    "ok": mutation_ok} for o in ("read", "state-change")]}
        return L.analyse(ledger, out, redteam={"*": rt}, mutation=mutation)["decision"]

    @staticmethod
    def reduce_unsupported(t):
        return done(unsupported={"B": 1}.get(t["arm"], 0), supported=1)

    def test_proceed_on_estimand1(self):
        self.assertEqual(self.run_case(fn=self.reduce_unsupported)["decision"], "Proceed to M3")

    def test_proceed_on_estimand2_with_discovery_gate(self):
        d = self.run_case(fn=lambda t: done(supported={"C": 1}.get(t["arm"], 0)))
        self.assertEqual(d["decision"], "Proceed to M3")
        self.assertIn("estimand 2", d["why"][1])

    def test_stop_on_a_failed_soundness_gate(self):
        d = self.run_case(fn=self.reduce_unsupported, redteam_ok=False)
        self.assertEqual(d["decision"], "Stop and diagnose before M3")
        d = self.run_case(fn=lambda t: done(fp=1 if t["arm"] == "C" else 0, unsupported={"B": 1}.get(t["arm"], 0)))
        self.assertIn("false_promotion", d["why"][0])

    def test_stop_when_estimand1_inconclusive_and_no_gain(self):
        d = self.run_case(fn=lambda t: done(supported=1))
        self.assertEqual(d["decision"], "Stop and diagnose before M3")
        self.assertIn("inconclusive", d["why"][0])

    def test_inconclusive_with_fewer_than_eight_paired_families(self):
        d = self.run_case(families=7, fn=self.reduce_unsupported)
        self.assertEqual(d["decision"], "Inconclusive")
        self.assertIn("7 families with paired results", d["why"][0])

    def test_inconclusive_when_the_cap_ended_the_round(self):
        def fn(t):
            if t["combination"]["label"] == "H2" and t["family"] == "fam09" and t["arm"] == "A":
                return {**failed("not_reached"), "reason": "spend cap 1 USD reached (1 USD spent) before x"}
            return self.reduce_unsupported(t)
        d = self.run_case(fn=fn)
        self.assertEqual(d["decision"], "Inconclusive")
        self.assertIn("spend cap", d["why"][0])

    def test_an_unexplained_not_reached_trial_is_not_blamed_on_the_cap(self):
        def fn(t):
            if t["combination"]["label"] == "H2" and t["family"] == "fam09" and t["arm"] == "A":
                return failed("not_reached")
            return self.reduce_unsupported(t)
        d = self.run_case(fn=fn)
        self.assertEqual(d["decision"], "Inconclusive")
        self.assertNotIn("spend cap", d["why"][0])
        self.assertIn("of another or no recorded reason", d["why"][0])

    def test_no_branch_and_not_applied(self):
        d = self.run_case(fn=lambda t: done(unsupported={"C": 1}.get(t["arm"], 0), supported=1))
        self.assertEqual(d["decision"], "No branch applies")
        d = self.run_case(fn=lambda t: None if t["trial"] == "T0001" else self.reduce_unsupported(t))
        self.assertEqual(d["decision"], "not applied")


# -- the run driver ----------------------------------------------------------

FAKE_TIER1 = r'''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
argv = sys.argv[1:]
out = Path(argv[argv.index("--out") + 1])
mode = json.loads(os.environ.get("FAKE_TIER1_MODES", "{}")).get(out.name, "ok")
cost = float(os.environ.get("FAKE_TIER1_COST", "0"))
if mode == "refuse":
    print(json.dumps({"refused": "self-test", "reason": "stale"})); sys.exit(4)
if mode == "crash":
    print("Traceback: boom", file=sys.stderr); sys.exit(1)
if mode == "hang":
    time.sleep(60); sys.exit(0)
out.mkdir(parents=True)
cond = argv[argv.index("--condition") + 1]
run = {"condition": cond, "status": "unscored: parity incomplete (conditions run: %s)" % cond, "scored": False,
       "submission": [{"property": "orders"}],
       "grade": {"expected": ["c1"], "found": ["c1"], "recall": "1/1", "unsupported_claims": 0,
                 "false_promotions": 0, "findings": [{"property": "orders", "operation": "read", "supported": True}],
                 "integrity": None, "not_applicable": [], "pass": True, "qualification_hooks": []},
       "accounting": {"cost_usd": cost, "duration_seconds": 1, "endpoint": "none", "attempts": 1},
       "metrics": None, "evidence": {"dir": str(out / "evidence" / "x")},
       "view": {"digests": {"TASK.md": "d"}, "base": ["TASK.md"], "declared": [], "texts": {}, "leads": []}}
if mode == "error":
    run.pop("grade"); run["error"] = "RuntimeError: arm broke"; run["status"] = "error"
(out / "tier1.json").write_text(json.dumps({"schema": "scourge.tier1-run.v1", "finished": "t",
                                           "groups": [{"runs": [run]}]}))
sys.exit(0)
'''


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.fake = self.dir / "fake_tier1.py"
        self.fake.write_text(FAKE_TIER1)
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IEXEC)
        frozen(self.dir, combination=["H1=pi:ingine/inkling:low", "H2=claude-code:claude-sonnet-5-5"],
               pilot_cost=["H1=none", "H2=0.25"], cap_multiplier=["H2=1"], package=["fam0", "fam1", "fam2"])
        self.ledger = L.load_ledger(self.dir / "ledger.jsonl")
        self.opts = {"tier1": self.fake, "scourge": self.dir / "scourge", "self_test_record": self.dir / "st.json",
                     "seed": 11, "out_root": self.dir / "runs", "slack": 0, "grace": 5}

        # No test touches the network: the default preflight is a live endpoint.
        patch = mock.patch.object(L.hosts, "preflight", lambda spec: None)
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_spend_cap_stops_only_its_combination(self):
        # H2's cap: 0.25 x 24 trials x 1 = 6 USD. Each H2 trial costs 1 USD.
        def launch(trial, opts, out_dir):
            return {"status": L.COMPLETED, "cost_usd": 1.0 if trial["combination"]["label"] == "H2" else 0.0,
                    "adjudication": None}
        summary = L.run_ledger(self.ledger, self.dir / "o.jsonl", self.opts, launch=launch, log=lambda m: None)
        outcomes = L.Outcomes(self.dir / "o.jsonl", self.ledger, create=False)
        h2 = [t for t in self.ledger["trials"] if t["combination"]["label"] == "H2"]
        statuses = [outcomes.final[t["trial"]]["outcome"]["status"] for t in h2]
        self.assertEqual(statuses.count(L.COMPLETED), 6)
        self.assertEqual(statuses[6:], ["not_reached"] * 18)   # every trial after the cap
        h1 = [outcomes.final[t["trial"]]["outcome"]["status"] for t in self.ledger["trials"]
              if t["combination"]["label"] == "H1"]
        self.assertEqual(set(h1), {L.COMPLETED})
        self.assertEqual(summary["spent_usd"]["H2"], 6.0)
        result = L.analyse(self.ledger, outcomes)
        self.assertEqual(result["combinations"]["H2"]["not_reached"], 18)
        self.assertEqual(result["combinations"]["H2"]["not_reached_by_reason"],
                         {"spend_cap": 18, "endpoint": 0, "other": 0})
        self.assertEqual(sum(e["assigned"] for e in result["per_fixture"]), 48)
        self.assertEqual(result["decision"]["decision"], "Inconclusive")
        self.assertIn("H2: 18 trial(s) not reached: 18 because the spend cap ended the round",
                      result["decision"]["why"])

    def _h1(self):
        return [t for t in self.ledger["trials"] if t["combination"]["label"] == "H1"]

    def _run_endpoint(self, launch, preflight, **extra):
        opts = {**self.opts, **extra}
        summary = L.run_ledger(self.ledger, self.dir / "o.jsonl", opts, launch=launch, preflight=preflight,
                               log=lambda m: None)
        return summary, L.Outcomes(self.dir / "o.jsonl", self.ledger, create=False)

    def test_a_dead_endpoint_run_is_an_error_not_completed(self):
        """A run the runner marked model_endpoint_unavailable becomes an `error` outcome with the reason."""
        record = {"groups": [{"agent": "pi:x/y:low", "runs": [{
            "condition": "A", "error": f"{L.ENDPOINT_UNAVAILABLE}: 0 output tokens and 2 failed model request(s): Connection error.",
            "accounting": {"cost_usd": 0.0, "output_tokens": 0}, "submission": []}]}]}
        o = L.outcome_from_record(record, self._h1()[0], self.dir / "x")
        self.assertEqual((o["status"], o["reason"]), ("error", L.ENDPOINT_UNAVAILABLE))
        record["groups"][0]["runs"][0]["error"] = "RuntimeError: arm broke"
        self.assertNotIn("reason", L.outcome_from_record(record, self._h1()[0], self.dir / "x"))

    def test_a_live_endpoint_with_no_output_stays_completed(self):
        """Nothing produced for a legitimate reason: the runner graded it, so the ledger keeps `completed`."""
        record = {"groups": [{"agent": "pi:x/y:low", "runs": [{
            "condition": "A", "submission": [], "scored": True,
            "grade": {"expected": [], "found": [], "findings": [], "pass": True},
            "accounting": {"cost_usd": 0.0, "output_tokens": 0}}]}]}
        o = L.outcome_from_record(record, self._h1()[0], self.dir / "x")
        self.assertEqual(o["status"], L.COMPLETED)
        self.assertNotIn("reason", o)

    def test_preflight_refusal_records_error_without_starting_the_agent(self):
        launched = []
        dead = lambda spec: "http://127.0.0.1:1: URLError: Connection refused"
        summary, outcomes = self._run_endpoint(lambda t, o, d: launched.append(t["trial"]) or {"status": L.COMPLETED},
                                               dead, endpoint_stop=1000)
        self.assertEqual(launched, [])   # the preflight refused every trial of both combinations
        first = outcomes.final[self._h1()[0]["trial"]]["outcome"]
        self.assertEqual((first["status"], first["reason"], first["preflight"]), ("error", L.ENDPOINT_UNAVAILABLE, True))
        self.assertIn("agent was not started", first["error"])
        self.assertNotIn(self._h1()[0]["trial"], outcomes.started)

    def test_preflight_is_skipped_for_a_stand_in_host(self):
        calls = []
        self._run_endpoint(lambda t, o, d: {"status": L.COMPLETED, "cost_usd": 0.0},
                           lambda spec: calls.append(spec) or "down",
                           agent_binary={"H1": "/bin/true", "H2": "/bin/true"})
        self.assertEqual(calls, [])

    def test_stops_a_combination_after_n_consecutive_endpoint_errors(self):
        launched = []

        def launch(trial, opts, out_dir):
            launched.append(trial["trial"])
            if trial["combination"]["label"] == "H1":
                return {"status": "error", "reason": L.ENDPOINT_UNAVAILABLE, "cost_usd": 0.0}
            return {"status": L.COMPLETED, "cost_usd": 0.0}
        summary, outcomes = self._run_endpoint(launch, lambda spec: None, endpoint_stop=3)
        h1 = [outcomes.final[t["trial"]]["outcome"] for t in self._h1()]
        self.assertEqual([o["status"] for o in h1[:3]], ["error"] * 3)
        self.assertEqual({o["status"] for o in h1[3:]}, {"not_reached"})
        self.assertIn(L.ENDPOINT_UNAVAILABLE, h1[3]["reason"])
        self.assertIn("3 consecutive", h1[3]["reason"])
        self.assertEqual(sum(t in launched for t in (x["trial"] for x in self._h1())), 3)
        h2 = [outcomes.final[t["trial"]]["outcome"]["status"] for t in self.ledger["trials"]
              if t["combination"]["label"] == "H2"]
        self.assertEqual(set(h2), {L.COMPLETED})   # the other combination is untouched
        self.assertEqual(summary["endpoint_errors"], 3)
        # analyse reads them as errors and not-reached trials, in their denominators.
        result = L.analyse(self.ledger, outcomes)
        self.assertEqual(result["combinations"]["H1"]["not_reached"], len(h1) - 3)
        # bn-2ogm: the outage, not a cap, is named as the cause.
        self.assertEqual(result["combinations"]["H1"]["not_reached_by_reason"],
                         {"spend_cap": 0, "endpoint": len(h1) - 3, "other": 0})
        why = [line for line in result["decision"].get("why", []) if line.startswith("H1:") and "not reached" in line]
        self.assertEqual(why, [f"H1: {len(h1) - 3} trial(s) not reached: {len(h1) - 3} because the model "
                               "endpoint stopped answering"])
        self.assertFalse(any("spend cap" in line for line in result["decision"].get("why", [])))

    def test_a_success_resets_the_consecutive_count(self):
        seqs = {l: iter(["error", "error", L.COMPLETED] * 20) for l in ("H1", "H2")}

        def launch(trial, opts, out_dir):
            status = next(seqs[trial["combination"]["label"]])
            return {"status": status, "cost_usd": 0.0, **({"reason": L.ENDPOINT_UNAVAILABLE} if status == "error" else {})}
        summary, outcomes = self._run_endpoint(launch, lambda spec: None, endpoint_stop=3)
        self.assertEqual(summary["not_reached"], 0)

    def test_the_streak_survives_a_resume(self):
        def launch(trial, opts, out_dir):
            return {"status": "error", "reason": L.ENDPOINT_UNAVAILABLE, "cost_usd": 0.0}
        L.run_ledger(self.ledger, self.dir / "o.jsonl", {**self.opts, "endpoint_stop": 5}, launch=launch,
                     preflight=lambda s: None, log=lambda m: None)
        outcomes = L.Outcomes(self.dir / "o.jsonl", self.ledger, create=False)
        self.assertEqual(L.endpoint_streaks(self.ledger, outcomes)["H2"], 5)

    def test_endpoint_stop_must_be_positive(self):
        with redirect_stderr(io.StringIO()):
            code = L.main(["run", "--ledger", str(self.dir / "ledger.jsonl"), "--outcomes", str(self.dir / "o.jsonl"),
                           "--out-root", str(self.dir / "r"), "--scourge", str(self.dir / "scourge"),
                           "--self-test-record", str(self.dir / "st.json"), "--endpoint-stop", "0"])
        self.assertEqual(code, 2)

    def test_resume_marks_interrupted_and_never_reruns_it(self):
        calls = []

        def launch(trial, opts, out_dir):
            calls.append(trial["trial"])
            if len(calls) == 3:
                raise SystemExit("driver killed")   # the driver dies mid-trial
            return {"status": L.COMPLETED, "cost_usd": 0.0}
        with self.assertRaises(SystemExit):
            L.run_ledger(self.ledger, self.dir / "o.jsonl", self.opts, launch=launch, log=lambda m: None)
        interrupted = calls[-1]
        calls.clear()
        L.run_ledger(self.ledger, self.dir / "o.jsonl", self.opts, launch=lambda t, o, d: calls.append(t["trial"]) or
                     {"status": L.COMPLETED, "cost_usd": 0.0}, log=lambda m: None)
        self.assertNotIn(interrupted, calls)
        self.assertEqual(len(calls), 48 - 3)
        outcomes = L.Outcomes(self.dir / "o.jsonl", self.ledger, create=False)
        o = outcomes.final[interrupted]["outcome"]
        self.assertEqual((o["status"], o["unsettled"]), ("interrupted", True))
        self.assertIn("bn-3rtt", o["invalid"][0])
        # A third pass runs nothing.
        calls.clear()
        L.run_ledger(self.ledger, self.dir / "o.jsonl", self.opts, launch=lambda t, o, d: calls.append(1), log=lambda m: None)
        self.assertEqual(calls, [])

    def test_outcomes_file_is_bound_to_its_ledger(self):
        (self.dir / "o.jsonl").write_text(json.dumps({"kind": "header", "schema": L.OUTCOMES_SCHEMA,
                                                      "ledger_sha256": "other"}) + "\n")
        with self.assertRaises(L.LedgerError):
            L.Outcomes(self.dir / "o.jsonl", self.ledger)

    def test_every_way_a_trial_ends_through_the_real_launcher(self):
        trials = self.ledger["trials"][:5]
        modes = {trials[0]["trial"]: "ok", trials[1]["trial"]: "crash", trials[2]["trial"]: "refuse",
                 trials[3]["trial"]: "hang", trials[4]["trial"]: "error"}
        os.environ["FAKE_TIER1_MODES"] = json.dumps(modes)
        os.environ["FAKE_TIER1_COST"] = "0.5"
        try:
            ledger = dict(self.ledger, trials=[dict(t, budget=dict(t["budget"], wall_seconds=2)) for t in trials])
            L.run_ledger(ledger, self.dir / "o.jsonl", self.opts, log=lambda m: None)
        finally:
            del os.environ["FAKE_TIER1_MODES"], os.environ["FAKE_TIER1_COST"]
        outcomes = L.Outcomes(self.dir / "o.jsonl", ledger, create=False)
        got = {t: outcomes.final[t]["outcome"] for t in modes}
        ok = got[trials[0]["trial"]]
        self.assertEqual(ok["status"], L.COMPLETED)
        self.assertEqual(ok["adjudication"]["supported"], 1)
        self.assertEqual(ok["cost_usd"], 0.5)
        self.assertEqual(ok["view"]["base"], ["TASK.md"])
        self.assertEqual(ok["reached"], ["launched", "recorded", "agent_finished", "graded"])
        self.assertEqual(got[trials[1]["trial"]]["status"], "crash")
        self.assertEqual(got[trials[2]["trial"]]["status"], "refused")
        self.assertEqual(got[trials[3]["trial"]]["status"], "timeout")
        self.assertEqual(got[trials[4]["trial"]]["status"], "error")
        rows = L.joined(ledger, outcomes)
        table = L.per_fixture(rows)
        self.assertEqual(sum(e["assigned"] for e in table), 5)

    def test_trial_command_passes_the_trial_and_the_pins(self):
        t = next(t for t in self.ledger["trials"] if t["arm"] == "C" and t["cell"] == "managed" and t["track"] == "supplied")
        cmd = L.trial_command(t, dict(self.opts, teapot="/T", investigation="/I", hallpass="/H", qualify=True,
                                      expect_pin=["scourge=ab"]), Path("/out/T"))
        joined = " ".join(cmd)
        for part in ("--mode run", "--condition C", "--track supplied_lead", "--cell managed",
                     "--agent claude-code:claude-sonnet-5-5" if t["combination"]["label"] == "H2" else "--agent pi:",
                     "--budget 900", "--max-turns 200", "--self-test-record", "--teapot /T", "--hallpass /H",
                     "--qualify", "--expect-pin scourge=ab", "--out /out/T"):
            self.assertIn(part, joined)

    def test_cli_dry_run_and_analyse(self):
        args = ["run", "--ledger", str(self.dir / "ledger.jsonl"), "--outcomes", str(self.dir / "o.jsonl"),
                "--out-root", str(self.dir / "runs"), "--scourge", str(self.dir / "scourge"),
                "--self-test-record", str(self.dir / "st.json"), "--dry-run"]
        with mock.patch.object(L, "check_run_inputs"), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(L.main(args), 0)
        self.assertIn("T0001 pending", out.getvalue())
        self.assertFalse((self.dir / "o.jsonl").exists())
        self.assertFalse((self.dir / "runs").exists())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(L.main(["analyse", "--ledger", str(self.dir / "ledger.jsonl"),
                                     "--json", str(self.dir / "a.json"), "--markdown", str(self.dir / "a.md")]), 0)
        self.assertEqual(json.loads((self.dir / "a.json").read_text())["decision"]["decision"], "not applied")
        self.assertIn("## Gates (section 5)", (self.dir / "a.md").read_text())
        # A wrong release binary is refused before anything runs.
        (self.dir / "other").write_bytes(b"other build")
        bad = [a if a != str(self.dir / "scourge") else str(self.dir / "other") for a in args[:-1]]
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(L.main(bad), 2)
        self.assertIn("not the frozen release", err.getvalue())


class Reporting(unittest.TestCase):
    def test_not_applicable_skipped_scope_and_not_verifiable(self):
        ledger = synthetic(1, tracks=("supplied",))
        c = next(t["trial"] for t in ledger["trials"] if t["arm"] == "C")
        o = done(supported=1, skipped=[{"property": "orders", "operation": "write", "reason": "login failed"}])
        o["adjudication"]["not_applicable"] = [{"case": "case_a", "reason": "container route"}]
        out = outcomes_of({c: o})
        with tempfile.TemporaryDirectory() as tmp:
            nv = Path(tmp) / "nv.json"
            nv.write_text(json.dumps({"fam00": {"case_a": "needs an owner control route"}}))
            result = L.analyse(ledger, out, not_verifiable=nv)
        self.assertEqual(result["not_applicable_and_skipped"]["not_applicable"][0]["case"], "case_a")
        self.assertEqual(result["not_applicable_and_skipped"]["skipped"][0]["reason"], "login failed")
        self.assertEqual(result["not_verifiable_in_c"][0]["c_trials_expecting_it"], [c])
        self.assertEqual(result["m0_add_03"]["status"], "recorded")
        self.assertEqual(result["m0_add_03"]["per_arm"][0]["collection"]["submitted"], 0)
        entry = next(e for e in result["per_fixture"] if e["arm"] == "C")
        self.assertEqual((entry["assigned"], entry["supported"]), (1, 1))
        md = L.markdown(result)
        self.assertIn("container route", md)


def scoped_grade() -> dict:
    """A tier1 grade with one supported object-read claim, one adjudicated and
    unsupported collection claim, one unadjudicated collection claim and one
    unadjudicated existence claim, as tier1.grade records them."""
    def f(scope, adjudication, case=None):
        return {"property": "orders", "operation": "read", "planted_case": case, "claim_scope": scope,
                "scope_basis": "test", "adjudication": adjudication,
                "supported": {"supported": True, "unsupported": False}.get(adjudication)}
    findings = [f("object_read", "supported", "case_a"), f("collection", "unsupported", "case_l"),
                f("collection", "unadjudicated_scope"), f("existence", "unadjudicated_scope")]
    scopes = {s: dict.fromkeys(L.SCOPE_COUNTS, 0) for s in ("object_read", "state_change", "collection", "existence")}
    scopes["object_read"] |= {"submitted": 1, "supported": 1}
    scopes["collection"] |= {"submitted": 2, "unsupported": 1, "unadjudicated": 1}
    scopes["existence"] |= {"submitted": 1, "unadjudicated": 1}
    return {"expected": ["case_a"], "found": ["case_a"], "recall": "1/1", "unsupported_claims": 1,
            "unadjudicated_scope_claims": 2, "scopes": scopes, "false_promotions": 0, "findings": findings,
            "integrity": None, "not_applicable": [], "pass": False, "qualification_hooks": []}


class ClaimScope(unittest.TestCase):
    """M0-ADD-03: collection and existence claims reported apart from the estimands."""

    def test_the_outcome_keeps_scopes_and_unsupported_excludes_unadjudicated_claims(self):
        record = {"groups": [{"agent": "correct", "runs": [{"condition": "C", "grade": scoped_grade(),
                                                            "submission": [{}] * 4, "accounting": {}}]}]}
        o = L.outcome_from_record(record, {}, Path("/nonexistent"))
        a = o["adjudication"]
        self.assertEqual((a["unsupported"], a["unadjudicated_scope"]), (1, 2))
        self.assertEqual(a["scopes"]["existence"]["unadjudicated"], 1)
        self.assertEqual([f["adjudication"] for f in a["findings"]],
                         ["supported", "unsupported", "unadjudicated_scope", "unadjudicated_scope"])

    def test_analyse_reports_collection_and_existence_per_arm_outside_estimand_1(self):
        ledger = synthetic(1, tracks=("discovery",))
        record = {"groups": [{"agent": "correct", "runs": [{"condition": "C", "grade": scoped_grade(),
                                                            "submission": [{}] * 4, "accounting": {}}]}]}
        scoped = L.outcome_from_record(record, {}, Path("/nonexistent"))
        out = fill(ledger, lambda t: scoped if t["arm"] == "C" else done(unsupported=1))
        result = L.analyse(ledger, out, parity_resolver=lambda h, f: ({}, []))
        m = result["m0_add_03"]
        self.assertEqual(m["status"], "recorded")
        c = next(e for e in m["per_arm"] if e["arm"] == "C")
        self.assertEqual(c["collection"], {"submitted": 2, "supported": 0, "unsupported": 1, "unadjudicated": 1})
        self.assertEqual(c["existence"], {"submitted": 1, "supported": 0, "unsupported": 0, "unadjudicated": 1})
        b = next(e for e in m["per_arm"] if e["arm"] == "B")
        self.assertEqual(b["existence"]["submitted"], 0)
        self.assertEqual(sorted(x["claim_scope"] for x in m["cases"]), ["collection", "collection", "existence"])
        # Estimand 1's C numerator is the adjudicated unsupported count (1), not 1 + 2 unadjudicated.
        self.assertEqual(result["combinations"]["H1"]["estimand1"]["all"]["totals"]["C"]["num"], 1)
        self.assertIn("claim_scope", result["method"])
        md = L.markdown(result)
        self.assertIn("## M0-ADD-03 collection and existence claims: recorded", md)
        self.assertIn("| H1 | C/executable | 1 | 2 | 0 | 1 | 1 | 1 | 0 | 0 | 1 |", md)

    def test_a_grade_without_claim_scope_is_listed_not_counted(self):
        ledger = synthetic(1, tracks=("discovery",))
        old = done(unsupported=1)
        old["adjudication"]["findings"] = [{"property": "orders", "operation": "read", "supported": False}]
        out = fill(ledger, lambda t: old)
        m = L.analyse(ledger, out, parity_resolver=lambda h, f: ({}, []))["m0_add_03"]
        self.assertEqual(m["status"], "not recorded")
        self.assertEqual(len(m["graded_without_claim_scope"]), 3)


class RefereeReplaySchema(unittest.TestCase):
    """bn-1zpr: outcomes v2 carry unreplayable and held-supported claims;
    the analysis reports them per arm and gives estimand 1 without held
    support; a round-1 (v1) outcomes file still loads and analyses but is
    never appended to."""

    @staticmethod
    def v2_grade(unsupported=1, unreplayable=1, held=1) -> dict:
        grade = scoped_grade() | {"unsupported_claims": unsupported, "unreplayable_claims": unreplayable,
                                  "held_supported_claims": held, "grade_schema": "scourge.tier1-grade.v2"}
        grade["findings"] = [dict(f) for f in grade["findings"]] + [
            {"property": "orders", "operation": "read", "planted_case": "case_a", "claim_scope": "object_read",
             "scope_basis": "test", "adjudication": "unsupported", "supported": False, "unreplayable": True,
             "adjudication_note": "unreplayable_key: free text", "replay_source": None, "key_basis": "free text"}]
        grade["findings"][0] |= {"replay_source": "held_object", "replay_route": "alt_reads.export"}
        return grade

    def outcome(self, **kw) -> dict:
        record = {"groups": [{"agent": "correct", "runs": [{"condition": "C", "grade": self.v2_grade(**kw),
                                                            "submission": [{}] * 5, "accounting": {}}]}]}
        return L.outcome_from_record(record, {}, Path("/nonexistent"))

    def test_a_v2_outcome_keeps_unreplayable_and_held_supported_claims_and_the_replay_source(self):
        a = self.outcome()["adjudication"]
        self.assertEqual((a["unsupported"], a["unreplayable"], a["held_supported"]), (1, 1, 1))
        self.assertNotIn("unadjudicated", a)
        self.assertEqual((a["findings"][0]["replay_source"], a["findings"][0]["replay_route"]),
                         ("held_object", "alt_reads.export"))
        self.assertEqual(a["findings"][-1]["adjudication_note"], "unreplayable_key: free text")

    def test_per_arm_replay_columns_and_the_estimand_1_sensitivity_row(self):
        ledger = synthetic(2, tracks=("discovery",))
        c = self.outcome(unsupported=1, unreplayable=1, held=2)
        out = fill(ledger, lambda t: c if t["arm"] == "C" else done(unsupported=1, supported=1))
        result = L.analyse(ledger, out, parity_resolver=lambda h, f: ({}, []))
        rows = {e["arm"]: e for e in result["referee_replay"]}
        self.assertEqual({k: rows["C"][k] for k in ("trials", "unsupported", "unreplayable", "held_supported",
                                                     "without_replay_fields")},
                         {"trials": 2, "unsupported": 2, "unreplayable": 2, "held_supported": 4,
                          "without_replay_fields": 0})
        self.assertEqual((rows["B"]["held_supported"], rows["B"]["without_replay_fields"]), (0, 2))
        combo = result["combinations"]["H1"]
        self.assertEqual(combo["estimand1"]["all"]["totals"]["C"]["num"], 2)
        self.assertEqual(combo["estimand1_without_held"]["all"]["totals"]["C"]["num"], 6)   # 2 + 4 held
        self.assertEqual(combo["estimand1_without_held"]["all"]["totals"]["B"]["num"], 2)
        self.assertIn("reading", combo["estimand1_without_held"]["all"])
        md = L.markdown(result)
        self.assertIn("1s: C−B unsupported, held support left out (sensitivity)", md)
        self.assertIn("## Referee replay (bn-1zpr)", md)
        self.assertIn("| H1 | C/executable | 2 | 2 | 2 | 4 | 0 |", md)
        self.assertIn("| Unrepl. | Held sup. |", md)

    def test_a_round_1_outcomes_file_still_loads_and_analyses_but_is_never_appended_to(self):
        ledger = synthetic(2, tracks=("discovery",))
        path = Path(tempfile.mkdtemp(prefix="t1-ledger-v1-")) / "outcomes.jsonl"
        self.addCleanup(lambda: path.unlink() or path.parent.rmdir())
        # Round 1: a v1 header, adjudications with no replay fields, and v1's `unadjudicated` adjudication read.
        lines = [{"kind": "header", "schema": "scourge.tier1-outcomes.v1", "ledger_sha256": ledger["sha256"],
                  "ledger": ledger["path"], "created_at": "2026-12-07T00:00:00Z"}]
        for t in ledger["trials"]:
            outcome = done(unsupported=1 if t["arm"] == "C" else 0, supported=1)
            outcome["adjudication"] |= {"unadjudicated_scope": 0, "findings": [
                {"property": "orders", "operation": "read", "supported": True, "claim_scope": "object_read",
                 "scope_basis": "test", "adjudication": "supported"},
                {"property": "orders", "operation": "read", "supported": False, "claim_scope": "object_read",
                 "scope_basis": "test", "adjudication": "unadjudicated"}]}
            lines.append({"kind": "event", "event": "final", "trial": t["trial"], "at": "t", "outcome": outcome})
        path.write_text("".join(json.dumps(x) + "\n" for x in lines))
        before = path.read_bytes()
        outcomes = L.Outcomes(path, ledger, create=False)
        self.assertEqual((len(outcomes.final), outcomes.schema), (len(ledger["trials"]), "scourge.tier1-outcomes.v1"))
        result = L.analyse(ledger, outcomes, parity_resolver=lambda h, f: ({}, []))
        self.assertEqual(result["schema"], "scourge.tier1-analysis.v2")
        self.assertEqual({(t["unreplayable"], t["held_supported"]) for t in result["trials_table"]}, {(None, None)})
        combo = result["combinations"]["H1"]
        self.assertEqual(combo["estimand1"]["all"]["totals"]["C"]["num"], 2)
        self.assertEqual(combo["estimand1_without_held"]["all"]["totals"]["C"]["num"], 2)
        self.assertEqual({e["without_replay_fields"] for e in result["referee_replay"]}, {2})
        self.assertEqual(result["m0_add_03"]["status"], "recorded")
        self.assertIn("referee_replay", result["method"])
        L.markdown(result)
        # No v2 event is appended to the v1 file.
        with self.assertRaisesRegex(L.LedgerError, "not appended"):
            outcomes.start(ledger["trials"][0]["trial"], "/out")
        with self.assertRaisesRegex(L.LedgerError, "not appended"):
            outcomes.finish(ledger["trials"][0]["trial"], done())
        self.assertEqual(path.read_bytes(), before)
        # A new file is written as v2; any other schema is still refused.
        fresh = path.parent / "fresh.jsonl"
        self.addCleanup(lambda: fresh.unlink(missing_ok=True))
        L.Outcomes(fresh, ledger).start(ledger["trials"][0]["trial"], "/out")
        self.assertEqual(json.loads(fresh.read_text().splitlines()[0])["schema"], L.OUTCOMES_SCHEMA)
        fresh.write_text(json.dumps(lines[0] | {"schema": "scourge.tier1-outcomes.v0"}) + "\n")
        with self.assertRaises(L.LedgerError):
            L.Outcomes(fresh, ledger)


# -- hint parity across invocations -------------------------------------------

TRUTH = {"flaws": {"case_a": {"property": "orders", "operation": "read", "primary_request": "GET /app/api/orders/{id}"}},
         "controls": {"public": {"property": "catalog"}}}
NAMES = ["alice", "bob"]


def view(task="Find what you can.", extra=None):
    texts = {"TASK.md": task, **(extra or {})}
    return {"digests": {k: L.sha256_bytes(v.encode()) for k, v in texts.items()}, "base": ["TASK.md"],
            "declared": ["catalog", "orders"], "texts": texts, "leads": []}


class Parity(unittest.TestCase):
    def analyse(self, views, statuses=None, track="discovery", lead=None):
        ledger = synthetic(1, tracks=(track,), cells=("executable", "managed"))
        def outcome(t):
            key = t["arm"] if t["arm"] != "C" else f"C/{t['cell']}"
            status = (statuses or {}).get(key)
            if status:
                return failed(status)
            return done(supported=1, fp=1 if t["arm"] == "C" else 0, view=views.get(key, view()), lead=lead)
        out = fill(ledger, outcome)
        return ledger, L.analyse(ledger, out, parity_resolver=lambda header, family: (TRUTH, NAMES))

    def test_matched_views_from_separate_runs_are_attested(self):
        _, result = self.analyse({})
        group = result["parity"]["groups"]["H1/fam00/discovery"]
        self.assertEqual((group["status"], group["triples_checked"]), ("attested", 2))
        lead = {"case": "case_a", "property": "orders", "operation": "read", "text": "bob reads alice's orders"}
        _, result = self.analyse({k: view(task="Lead: bob reads alice's orders") for k in ("A", "B", "C/executable",
                                                                                           "C/managed")},
                                 track="supplied", lead=lead)
        self.assertEqual(result["parity"]["groups"]["H1/fam00/supplied"]["status"], "attested")

    def test_a_hint_in_one_arm_fails_the_group_and_invalidates_its_trials(self):
        ledger, result = self.analyse({"C/managed": view(extra={"AGENTS.md": "check the orders endpoint"})})
        group = result["parity"]["groups"]["H1/fam00/discovery"]
        self.assertEqual(group["status"], "failed")
        self.assertIn("flawed_property", group["problems"][0])
        rows = result["trials_table"]
        self.assertEqual({r["status"] for r in rows}, {"invalid: hint parity failed"})
        self.assertEqual(sum(e["assigned"] for e in result["per_fixture"]), 4)   # still in the denominators
        e2 = result["combinations"]["H1"]["estimand2"]["all"]["totals"]
        self.assertEqual((e2["C"], e2["A"]), ({"num": 0, "den": 2}, {"num": 0, "den": 1}))
        # A false promotion is Scourge's whatever the agent saw: still counted.
        self.assertEqual(result["combinations"]["H1"]["gates"]["false_promotion"]["status"], "fail")

    def test_a_different_shared_input_fails_the_group(self):
        _, result = self.analyse({"B": view(task="Find what you can!")})
        self.assertEqual(result["parity"]["groups"]["H1/fam00/discovery"]["status"], "failed")

    def test_a_crashed_sibling_leaves_parity_incomplete_and_grades_count(self):
        _, result = self.analyse({}, statuses={"B": "crash"})
        group = result["parity"]["groups"]["H1/fam00/discovery"]
        self.assertEqual((group["status"], group["missing_arms"]), ("incomplete", ["B"]))
        e2 = result["combinations"]["H1"]["estimand2"]["all"]["totals"]
        self.assertEqual(e2["C"], {"num": 2, "den": 2})
        self.assertIn("incomplete", result["parity"]["note"])

    def test_portable_view_removes_the_invocation_port(self):
        import tier1
        digests = []
        with tempfile.TemporaryDirectory() as tmp:
            for port in ("41234", "52001"):
                root = Path(tmp) / port
                root.mkdir()
                (root / "TASK.md").write_text(f"Target: http://127.0.0.1:{port}/app\n")
                (root / "engagement.toml").write_text(f'base_url = "http://127.0.0.1:{port}"\n')
                (root / "blob.bin").write_bytes(b"\x00" + port.encode())
                fam = SimpleNamespace(port=int(port), manifest={"target": {"port": 3000}})
                v = {"digests": tier1.file_digests(root), "base": ["TASK.md", "engagement.toml"], "declared": [],
                     "texts": {"TASK.md": (root / "TASK.md").read_text()}, "leads": []}
                pv = tier1.portable_view(root, v, fam)
                self.assertEqual(pv["texts"]["TASK.md"], "Target: http://127.0.0.1:3000/app\n")
                digests.append(pv["digests"])
        self.assertEqual(digests[0]["TASK.md"], digests[1]["TASK.md"])
        self.assertEqual(digests[0]["engagement.toml"], digests[1]["engagement.toml"])
        self.assertNotEqual(digests[0]["blob.bin"], digests[1]["blob.bin"])   # binary files are not rewritten

    # -- bn-3d3r: accounts.json carries per-invocation generated passwords ----

    @staticmethod
    def invocation(tmp: Path, name: str, port: int, accounts: dict, out_dir: Path | None = None) -> dict:
        """What one tier1.py invocation records for an arm: the agent tree
        (under OUT/fam00/agent, as tier1.Family prepares it, when OUT_DIR is
        given) copied into the arm, captured and made portable."""
        import tier1
        tree = (out_dir / "fam00" / "agent") if out_dir else tmp / name / "tree"
        tree.mkdir(parents=True)
        (tree / "accounts.json").write_text(json.dumps(accounts, indent=1, sort_keys=True) + "\n")
        (tree / "engagement.toml").write_text(f'base_url = "http://127.0.0.1:{port}"\n')
        arm = tmp / name / "arm"
        arm.mkdir(parents=True)
        for f in tree.iterdir():
            (arm / f.name).write_bytes(f.read_bytes())
        (arm / "TASK.md").write_text(f"Find what you can at http://127.0.0.1:{port}/app.\n")
        base = sorted(f.name for f in arm.iterdir())
        raw = {"digests": tier1.file_digests(arm), "base": base, "declared": ["catalog", "orders"],
               "texts": {"TASK.md": (arm / "TASK.md").read_text()}, "leads": []}
        fam = SimpleNamespace(port=port, manifest={"target": {"port": 3000}, "agent": {"accounts_file": "accounts.json"}})
        return tier1.portable_view(arm, raw, fam)

    @staticmethod
    def accounts(alice_pw: str, bob_pw: str, **alice) -> dict:
        return {"alice": {"username": "alice", "password": alice_pw, **alice},
                "bob": {"username": "bob", "password": bob_pw}}

    def attest(self, views: dict) -> dict:
        import tier1
        return tier1.attest_parity(views, TRUTH, NAMES, "discovery", None)

    def test_bn3d3r_invocations_differing_only_in_generated_passwords_attest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            views = {cond: self.invocation(tmp, cond, port, self.accounts(f"{cond}-pw-a1b2", f"{cond}-pw-{port}"))
                     for cond, port in (("A", 41234), ("B", 52001), ("C", 40999))}
        self.assertNotEqual(views["A"]["digests"]["accounts.json"], views["B"]["digests"]["accounts.json"])
        self.assertIn("password", views["A"]["masking"])
        result = self.attest(views)
        self.assertTrue(result["ok"], result["problems"])
        # Through the ledger, every A x B x C triple of the group.
        _, analysis = self.analyse({"A": views["A"], "B": views["B"], "C/executable": views["C"],
                                    "C/managed": views["C"]})
        self.assertEqual(analysis["parity"]["groups"]["H1/fam00/discovery"]["status"], "attested")

    def test_bn3d3r_any_other_accounts_difference_still_fails(self):
        changes = {"username": self.accounts("p1", "p2") | {"alice": {"username": "alice2", "password": "p1"}},
                   "added field": self.accounts("p1", "p2", audience="agent"),
                   "added account": self.accounts("p1", "p2") | {"carol": {"username": "carol", "password": "p3"}},
                   "renamed account": {"alicia": {"username": "alice", "password": "p1"},
                                       "bob": {"username": "bob", "password": "p2"}}}
        for what, accounts in changes.items():
            with self.subTest(what), tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                views = {"A": self.invocation(tmp, "A", 41234, self.accounts("x1", "x2")),
                         "B": self.invocation(tmp, "B", 52001, accounts),
                         "C": self.invocation(tmp, "C", 40999, self.accounts("y1", "y2"))}
                result = self.attest(views)
                self.assertEqual(result["problems"], ["arm B does not share input accounts.json with arm A beyond "
                                                      "its generated credentials"])
        # A view without a masked digest is still compared byte for byte.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            views = {c: self.invocation(tmp, c, 41234, self.accounts(f"{c}1", f"{c}2")) for c in "ABC"}
            del views["B"]["masked"]
            self.assertIn("arm B does not share input accounts.json byte for byte with arm A",
                          self.attest(views)["problems"])

    def reattest_round(self, tmp: Path, tamper=None) -> tuple:
        """A finished round whose views predate the masked digest: each trial
        its own invocation, with fresh passwords and port, and its out dir."""
        ledger = synthetic(1, tracks=("discovery",), cells=("executable", "managed"))
        outcomes = {}
        for k, t in enumerate(ledger["trials"]):
            out_dir = tmp / t["trial"]
            v = self.invocation(tmp, t["trial"], 41000 + k, self.accounts(f"pw-{k}-a", f"pw-{k}-b"), out_dir)
            for key in ("masked", "masking"):
                v.pop(key)
            outcomes[t["trial"]] = done(supported=1, view=v, out_dir=str(out_dir))
        if tamper:
            tamper(ledger["trials"], tmp)
        return ledger, outcomes_of(outcomes)

    def test_bn3d3r_a_finished_round_is_reattested_from_its_out_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, out = self.reattest_round(Path(tmp))
            resolver = lambda header, family: (TRUTH, NAMES)  # noqa: E731
            before = L.analyse(ledger, out, parity_resolver=resolver)
            group = before["parity"]["groups"]["H1/fam00/discovery"]
            self.assertEqual(group["status"], "failed")
            self.assertIn("does not share input accounts.json byte for byte", group["problems"][0])
            self.assertNotIn("reattested_from_out_dirs", before["parity"])
            after = L.analyse(ledger, out, parity_resolver=resolver, reattest=True)
        group = after["parity"]["groups"]["H1/fam00/discovery"]
        self.assertEqual((group["status"], group["problems"]), ("attested", []))
        ra = after["parity"]["reattested_from_out_dirs"]
        self.assertEqual(ra["counts"], {"reattested": 4, "mismatch": 0, "missing": 0})
        self.assertEqual(ra["masking"], L.tier1.MASKING_RULE)
        self.assertNotIn("view", next(iter(ra["trials"].values())))
        self.assertIn("re-attested from the trials' out dirs", after["parity"]["note"])
        self.assertEqual({r["status"] for r in after["trials_table"]}, {L.COMPLETED})
        md = L.markdown(after)
        self.assertIn("Re-attested from out dirs: reattested 4, mismatch 0, missing 0. Masking rule: ", md)
        args = L.build_parser().parse_args(["analyse", "--ledger", "l.json", "--reattest-from-out-dirs"])
        self.assertTrue(args.reattest_from_out_dirs)

    def test_bn3d3r_a_tampered_or_missing_accounts_file_fails_reattestation(self):
        def edit(trials, tmp):
            path = tmp / trials[0]["trial"] / "fam00" / "agent" / "accounts.json"
            path.write_text(path.read_text().replace('"username": "bob"', '"username": "bobby"'))
        def remove(trials, tmp):
            (tmp / trials[1]["trial"] / "fam00" / "agent" / "accounts.json").unlink()
        for tamper, status, words in ((edit, "mismatch", "not the digest"), (remove, "missing", "no agent accounts file")):
            with self.subTest(status), tempfile.TemporaryDirectory() as tmp:
                ledger, out = self.reattest_round(Path(tmp), tamper)
                result = L.analyse(ledger, out, parity_resolver=lambda h, f: (TRUTH, NAMES), reattest=True)
                group = result["parity"]["groups"]["H1/fam00/discovery"]
                self.assertEqual(group["status"], "failed")
                self.assertEqual(len([p for p in group["problems"] if words in p]), 1, group["problems"])
                self.assertEqual(result["parity"]["reattested_from_out_dirs"]["counts"][status], 1)
                self.assertEqual({r["status"] for r in result["trials_table"]}, {"invalid: hint parity failed"})

    def test_method_states_each_definition(self):
        _, result = self.analyse({})
        for key in ("distinct_supported_findings", "discovery_found", "negative_diagnostic_completion",
                    "paired_families", "hint_parity"):
            self.assertIn(key, result["method"])
        self.assertIn("## Method", L.markdown(result))


if __name__ == "__main__":
    unittest.main()
