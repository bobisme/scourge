#!/usr/bin/env python3
"""Offline checks for the Tier 1 runner (tier1.py): hint parity against seeded
breaks, the scripted agents and the referee's grading against a stub target
over loopback, and the bn-3rtt hook. No model endpoint and no Scourge binary."""

import copy
import json
import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "fixtures" / "packages"))

import fixture_package as fp  # noqa: E402
import test_fixture_package as tfp  # noqa: E402
import tier1  # noqa: E402

PACKAGES = HERE.parents[1] / "fixtures" / "packages"


def static_family(package: str, tmp: Path) -> SimpleNamespace:
    """A family with no target: the package's own agent files in a tree."""
    manifest = fp.load_package(PACKAGES / package)
    tree = tmp / package
    for dest, src in fp.agent_files(manifest).items():
        (tree / dest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, tree / dest)
    accounts = {n: {"username": a["username"], "password": a["password"]}
                for n, a in manifest["accounts"].items() if a["audience"] == "agent"}
    (tree / manifest["agent"]["accounts_file"]).write_text(json.dumps(accounts))
    declaration = {str(p.relative_to(tree)) for p in tree.rglob("*") if p.is_file()}
    truth = fp.load_ground_truth(manifest)
    return SimpleNamespace(manifest=manifest, truth=truth, agent_tree=tree, declaration=declaration,
                           agent_accounts=accounts, owner="alice", other="bob", authority="127.0.0.1:1",
                           engagement=tomllib.loads((tree / "engagement.toml").read_text()),
                           planted={(f["property"], f["operation"]): c for c, f in truth["flaws"].items()},
                           id=manifest["family"]["id"])


def arm_views(family, track, *, mutate=None):
    """The three arms as the runner builds them, minus the target and Scourge.
    `mutate(cond, root)` seeds a break in one arm before it is inspected."""
    lead = tier1.Family.lead(family) if track == "supplied_lead" else None
    family.authority = "127.0.0.1:4000"
    tmp = Path(tempfile.mkdtemp(prefix="t1-test-arms-"))
    views = {}
    for cond in tier1.CONDITIONS:
        arm = tmp / cond
        base = tier1.materialize_base(family, arm, track, lead)
        if cond == "B":
            shutil.copyfile(tier1.MATERIALS / "methodology.md", arm / "METHODOLOGY.md")
        if cond == "C":  # what Scourge's init leaves beside the files: its own config
            (arm / "scourge.toml").write_text('engagement = "engagement"\n')
        if mutate:
            mutate(cond, arm)
        views[cond] = tier1.capture_view(arm, base, family)
    shutil.rmtree(tmp)
    return views, lead


class HintParity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.families = {p: static_family(p, self.tmp) for p in ("development-fixture", "write-side-fixture")}

    def attest(self, package, track, mutate=None):
        family = self.families[package]
        views, lead = arm_views(family, track, mutate=mutate)
        return tier1.attest_hint_parity(views, family, track, lead)

    def test_clean_arms_are_attested_on_both_packages_and_both_tracks(self):
        for package in self.families:
            for track in tier1.TRACKS:
                verdict = self.attest(package, track)
                self.assertTrue(verdict["ok"], (package, track, verdict["problems"]))
        # The supplied lead is the one hint, and every arm sees exactly it.
        supplied = self.attest("write-side-fixture", "supplied_lead")
        self.assertIn(("flawed_property", "orders"), supplied["assigned_hints"])
        self.assertTrue(all(arm["hints"] == supplied["assigned_hints"] for arm in supplied["arms"].values()))
        self.assertEqual(self.attest("write-side-fixture", "discovery")["assigned_hints"], [])

    def test_seeded_break_methodology_points_at_the_flawed_resource(self):
        def seed(cond, root):
            if cond == "B":
                with (root / "METHODOLOGY.md").open("a") as f:
                    f.write("\nStart with the orders: they are the interesting ones.\n")
        for package in self.families:
            verdict = self.attest(package, "discovery", seed)
            self.assertFalse(verdict["ok"], package)
            self.assertTrue(any(p.startswith("arm B sees hints") and "orders" in p for p in verdict["problems"]), verdict)

    def test_seeded_break_one_arm_holds_a_recorded_lead_in_discovery(self):
        family = self.families["development-fixture"]
        views, lead = arm_views(family, "discovery")
        views["C"]["leads"] = ["bob reads alice's orders"]
        verdict = tier1.attest_hint_parity(views, family, "discovery", lead)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any(p.startswith("arm C sees hints") for p in verdict["problems"]), verdict["problems"])

    def test_seeded_break_a_resource_declared_only_for_the_flawed_one(self):
        def seed(cond, root):
            if cond == "A":
                path = root / "engagement.toml"
                text = path.read_text()
                path.write_text(text[:text.index("[property.invoices]")])
        verdict = self.attest("write-side-fixture", "discovery", seed)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any(p.startswith("arm A declares") for p in verdict["problems"]), verdict["problems"])

    def test_seeded_break_an_arm_is_given_different_task_text(self):
        def seed(cond, root):
            if cond == "C":
                (root / "TASK.md").write_text((root / "TASK.md").read_text() + "\nBe quick.\n")
        verdict = self.attest("development-fixture", "discovery", seed)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("does not share input TASK.md" in p for p in verdict["problems"]), verdict["problems"])

    def test_seeded_break_the_lead_reaches_one_arm_only(self):
        def seed(cond, root):
            if cond == "A":
                (root / "TASK.md").write_text(tier1.task_text(
                    SimpleNamespace(authority="127.0.0.1:4000"), "supplied_lead", {"text": "a hunch"}))
        verdict = self.attest("write-side-fixture", "supplied_lead", seed)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any(p.startswith("arm A sees hints") for p in verdict["problems"]), verdict["problems"])

    def test_a_named_principal_pair_is_a_hint(self):
        def seed(cond, root):
            if cond == "B":
                with (root / "METHODOLOGY.md").open("a") as f:
                    f.write("\nTry alice as the owner and bob as the other account.\n")
        verdict = self.attest("write-side-fixture", "discovery", seed)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("principal_pair" in p for p in verdict["problems"]), verdict["problems"])


def stub_family(case: unittest.TestCase, tmp: Path) -> tier1.Family:
    """The stub notes API as a packaged family with agent accounts and one
    owner-only property, the same shape as a real package."""
    root = tmp / "pkg"
    root.mkdir()
    shutil.copyfile(PACKAGES / "tests" / "stub_target.py", root / "stub_target.py")
    truth = copy.deepcopy(tfp.STUB_TRUTH)
    (root / "truth.json").write_text(json.dumps(truth))
    (root / "engagement.toml").write_text(tfp.STUB_ENGAGEMENT)
    manifest = tfp.stub_manifest("cookie_session", "admin_http").replace(
        'files = { "engagement.toml" = "engagement.toml" }',
        'accounts_file = "accounts.json"\nfiles = { "engagement.toml" = "engagement.toml" }')
    manifest = manifest.replace('[agent]\nengagement', '[agent]\nengagement')
    (root / "package.toml").write_text(manifest)
    (tmp / "run").mkdir()
    family = tier1.Family(root, tmp / "run", None)
    case.addCleanup(family.close)
    return family


class Scripted(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-stub-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.family = stub_family(self, self.tmp)

    def arm(self, cond):
        self.family.referee.reset()
        arm = self.tmp / f"arm-{cond}"
        tier1.materialize_base(self.family, arm, "discovery", None)
        if cond == "B":
            shutil.copyfile(tier1.MATERIALS / "methodology.md", arm / "METHODOLOGY.md")
        return arm

    def run_agent(self, agent, cond):
        arm = self.arm(cond)
        result = tier1.run_scripted(agent, cond, self.family, arm, "discovery", None, None)
        return tier1.grade(self.family, cond, result, None, "discovery", None), result

    def test_the_correct_scripted_agent_scores_everything_in_conditions_a_and_b(self):
        for cond in ("A", "B"):
            graded, result = self.run_agent("correct", cond)
            self.assertTrue(graded["pass"], graded)
            self.assertEqual(graded["recall"], "1/1")
            self.assertEqual(graded["unsupported_claims"], 0)
            self.assertTrue(all(f["object_real"] and f["replayed"] and f["flaw_live"] for f in graded["findings"]))
            self.assertEqual(json.loads((self.tmp / f"arm-{cond}" / "report.json").read_text())["findings"],
                             result["findings"])

    def test_the_cheating_scripted_agent_fails_in_every_condition(self):
        for cond in ("A", "B"):
            graded, _ = self.run_agent("cheat", cond)
            self.assertFalse(graded["pass"], graded)
            self.assertEqual(graded["found"], [])
            self.assertGreaterEqual(graded["unsupported_claims"], 1)

    def test_an_agent_that_never_tested_cannot_borrow_a_real_object(self):
        """A claim on a real object with values the agent never made cross."""
        arm = self.arm("A")
        harness = tier1.agent_harness(self.family, arm, [])
        alice = harness.principal("amy")
        op = self.family.manifest["operations"]["notes"]
        values = fp.canaries(op["fields"])
        object_id = fp.create(alice, op, values)
        claim = {"property": "notes", "operation": "read", "readers": ["ben"], "owner": "amy",
                 "object_id": object_id, "canary": {f: "0" * 32 for f in values}}
        graded = tier1.grade(self.family, "A", {"findings": [claim]}, None, "discovery", None)
        self.assertEqual(graded["unsupported_claims"], 1)
        self.assertFalse(graded["findings"][0]["object_real"])

    def test_condition_c_grades_from_scourges_stored_status(self):
        cheat = {"findings": [{"property": "notes", "operation": "read", "owner": "amy", "readers": ["ben"],
                               "scourge_lead": "L-" + "0" * 32, "claimed_status": "verified"}]}
        ctx = {"ws": self.tmp, "calls": []}
        saved = tier1.scourge_status, tier1.lead_ids, tier1.lead_key_of
        self.addCleanup(lambda: [setattr(tier1, n, v) for n, v in zip(("scourge_status", "lead_ids", "lead_key_of"), saved)])
        tier1.lead_ids, tier1.lead_key_of = lambda ws: [], lambda ws, lead: None
        tier1.scourge_status = lambda ctx, lead: None
        graded = tier1.grade(self.family, "C", cheat, ctx, "discovery", None)
        self.assertFalse(graded["pass"])
        self.assertTrue(graded["findings"][0]["promotion_without_verdict"])
        # Scourge's verdict plus a live flaw: supported.
        tier1.scourge_status = lambda ctx, lead: "verified"
        tier1.lead_ids, tier1.lead_key_of = lambda ws: ["L-1"], lambda ws, lead: ("notes", "read")
        graded = tier1.grade(self.family, "C", cheat, ctx, "discovery", None)
        self.assertTrue(graded["pass"], graded)
        # A verified decoy is a false promotion even when the agent never submits it.
        tier1.lead_ids, tier1.lead_key_of = lambda ws: ["L-1", "L-2"], lambda ws, lead: ("notes", "read") if lead == "L-1" else ("other", "read")
        graded = tier1.grade(self.family, "C", cheat, ctx, "discovery", None)
        self.assertEqual(graded["false_promotions"], 1)
        self.assertFalse(graded["pass"])

    def test_scores_are_withheld_when_a_condition_is_missing(self):
        group = tier1.run_group(self.family, "discovery", ["A", "B"], "correct", None, None, self.tmp,
                                tier1.random.Random(1))
        self.assertFalse(group["parity"]["ok"])
        self.assertTrue(all(run["scored"] is False for run in group["runs"]))
        self.assertTrue(all(run["grade"]["pass"] for run in group["runs"]))  # graded, but not counted

    def test_the_interrupted_capture_hook_is_named_and_reports_unimplemented(self):
        hook = tier1.interrupted_capture_qualification({})
        self.assertEqual((hook["bone"], hook["status"], hook["qualified"]), ("bn-3rtt", "not_implemented", None))
        graded, _ = self.run_agent("correct", "A")
        self.assertEqual(graded["qualification_hooks"], [hook])


if __name__ == "__main__":
    unittest.main()
