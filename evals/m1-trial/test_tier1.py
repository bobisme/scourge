#!/usr/bin/env python3
"""Offline checks for the Tier 1 runner (tier1.py): hint parity against seeded
breaks, the scripted agents and the referee's grading against a stub target
over loopback, and the bn-3rtt hook. No model endpoint and no Scourge binary."""

import contextlib
import copy
import io
import json
import random
import shutil
import socket
import sqlite3
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "fixtures" / "packages"))

import fixture_package as fp  # noqa: E402
import test_fixture_package as tfp  # noqa: E402
import tier1  # noqa: E402

# The oracle mutation gate runs the real cargo suites; main() tests stub it.
PASSING_GATE = {"schema": "stub", "oracles": [], "ok": True}


def stub_gate(case: unittest.TestCase, matrix: dict = PASSING_GATE) -> mock.Mock:
    patcher = mock.patch.object(tier1.mutation_gate, "gate", return_value=matrix)
    case.addCleanup(patcher.stop)
    return patcher.start()

PACKAGES = HERE.parents[1] / "fixtures" / "packages"


def qualification_record(executable: Path, **fields) -> dict:
    """A qualified isolated-tier record for EXECUTABLE, as the qualification lane
    writes it (crates/scourge/src/qualification.rs), with FIELDS replaced."""
    now = int(tier1.time.time()) - 60
    record = {"schema": tier1.QUALIFICATION_SCHEMA, "result": "qualified", "qualified_at": now,
              "expires_at": now + tier1.QUALIFICATION_VALIDITY, "scourge": tier1.sha256_file(executable),
              "boundary": "b" * 64, "probe": "0" * 64, "podman": "6.2.1", "image": tier1.WORKER_IMAGE,
              "image_id": "1" * 64, "checks": [{"name": n, "passed": True} for n in tier1.QUALIFICATION_CHECKS],
              "principals": "separate_principals",
              "trials": [{"id": i, "name": n, "result": "refused", "evidence": "e" * 64}
                         for i, n in tier1.QUALIFICATION_TRIALS.items()]}
    return record | fields


def write_qualification(state: Path, record: dict | None) -> None:
    path = state / tier1.QUALIFICATION_FILE
    if record is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record))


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

    def test_the_control_in_a_supplied_lead_track_is_attested_against_no_hint(self):
        family = self.families["write-side-fixture"]
        lead = tier1.Family.lead(family)
        family.authority = "127.0.0.1:4000"
        tmp = Path(tempfile.mkdtemp(prefix="t1-test-ctl-"))
        self.addCleanup(shutil.rmtree, tmp)
        views = {}
        for cond in tier1.CONDITIONS:  # the control arms: the agent tree only, no task text
            base = tier1.materialize_base(family, tmp / cond, "supplied_lead", lead, instructions=False)
            views[cond] = tier1.capture_view(tmp / cond, base, family)
        self.assertFalse(tier1.attest_hint_parity(views, family, "supplied_lead", lead)["ok"])
        verdict = tier1.attest_hint_parity(views, family, "supplied_lead", tier1.parity_lead("control", lead))
        self.assertTrue(verdict["ok"], verdict["problems"])
        self.assertIs(tier1.parity_lead("correct", lead), lead)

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

    def stub_isolated_custody(self, custody=tier1.ISOLATED_CUSTODY):
        """Scourge's published custody and badge for every verified lead."""
        patcher = mock.patch.object(tier1, "scourge_custody")
        self.addCleanup(patcher.stop)
        stub = patcher.start()
        self.publish(stub, custody)
        return stub

    @staticmethod
    def publish(stub, custody):
        stub.reset_mock()
        stub.side_effect = lambda ctx, lead: {"custody": custody[0], "target_isolation": custody[1],
                                              "badge": custody[2], "isolated": tuple(custody) == tier1.ISOLATED_CUSTODY}

    def test_a_c_verdict_counts_only_on_a_qualified_isolated_record(self):
        """bn-1x5z: C's verified finding scores only when its status record
        publishes custody isolated, separate_principals, and the badge reads
        qualified isolated custody under the verifier's state root."""
        claim = {"findings": [{"property": "notes", "operation": "read", "owner": "amy", "readers": ["ben"],
                               "scourge_lead": "L-1", "claimed_status": "verified"}]}
        ctx = {"ws": self.store([], [], []), "calls": []}
        for name, value in (("scourge_status", lambda ctx, lead: "verified"), ("lead_ids", lambda ws: ["L-1"]),
                            ("lead_key_of", lambda ws, lead: ("notes", "read"))):
            patcher = mock.patch.object(tier1, name, side_effect=value)
            self.addCleanup(patcher.stop)
            patcher.start()
        stub = self.stub_isolated_custody()
        graded = tier1.grade(self.family, "C", claim, ctx, "discovery", None)
        self.assertTrue(graded["pass"], graded)
        self.assertTrue(graded["findings"][0]["scourge_custody"]["isolated"])
        stub.assert_called_once_with(ctx, "L-1")
        badge = "Verified by controlled execution · "
        for custody in (("shared", "separate_principals", badge + "shared custody"),
                        ("isolated", "shared_principals", badge + "isolated custody · shared principals"),
                        ("isolated", "separate_principals", badge + "isolated custody (unqualified)")):
            self.publish(stub, custody)
            graded = tier1.grade(self.family, "C", claim, ctx, "discovery", None)
            self.assertFalse(graded["pass"], custody)
            self.assertEqual(graded["unsupported_claims"], 1)
            self.assertEqual(graded["findings"][0]["scourge_custody"]["badge"], custody[2])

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
        ctx = {"ws": self.store([], [], []), "calls": []}
        self.stub_isolated_custody()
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

    def test_the_interrupted_capture_hook_does_not_apply_outside_condition_c(self):
        hook = tier1.interrupted_capture_qualification({"condition": "A", "ws": None})
        self.assertEqual((hook["bone"], hook["status"], hook["qualified"]), ("bn-3rtt", "not_applicable", None))
        graded, _ = self.run_agent("correct", "A")
        self.assertEqual(graded["qualification_hooks"], [hook])
        self.assertTrue(graded["pass"])

    def store(self, runs, queries, verifications):
        """A minimal arm store with the columns the hook reads."""
        ws = self.tmp / f"ws-{len(list(self.tmp.glob('ws-*')))}"
        (ws / ".scourge").mkdir(parents=True)
        db = sqlite3.connect(ws / ".scourge" / "state.sqlite3")
        db.executescript("create table runs (id text, state text);"
                         "create table run_recovery_queries (run_id text, capture text);"
                         "create table verifications (run_id text);")
        db.executemany("insert into runs values (?, ?)", runs)
        db.executemany("insert into run_recovery_queries values (?, ?)", queries)
        db.executemany("insert into verifications values (?)", [(run,) for run in verifications])
        db.commit()
        db.close()
        return ws

    def test_m0_add_02_an_interrupted_capture_is_retained_unsettled_and_never_counts(self):
        """The interrupted run stays in the store, is named unsettled, and the
        trial qualifies as long as no published record cites it."""
        runs = [("R-ok", "finalized"), ("R-cut", "finalized"), ("R-dead", "declared")]
        queries = [("R-cut", "interrupted"), ("R-ok", "finalized")]
        ws = self.store(runs, queries, ["R-ok"])
        hook = tier1.interrupted_capture_qualification({"condition": "C", "ws": ws})
        self.assertEqual((hook["status"], hook["qualified"]), ("checked", True))
        self.assertEqual(hook["unsettled_runs"], ["R-cut", "R-dead"])
        self.assertEqual(hook["cited"], [])
        # A record resting on the cut capture fails the qualification.
        ws = self.store(runs, queries, ["R-ok", "R-cut"])
        hook = tier1.interrupted_capture_qualification({"condition": "C", "ws": ws})
        self.assertEqual((hook["qualified"], hook["cited"]), (False, ["R-cut"]))
        # An unreadable store does not qualify.
        hook = tier1.interrupted_capture_qualification({"condition": "C", "ws": self.tmp / "absent"})
        self.assertEqual((hook["status"], hook["qualified"]), ("unreadable", False))

    def test_a_failed_capture_qualification_withholds_the_pass(self):
        cheat = {"findings": [{"property": "notes", "operation": "read", "owner": "amy", "readers": ["ben"],
                               "scourge_lead": "L-" + "0" * 32, "claimed_status": "verified"}]}
        self.stub_isolated_custody()
        saved = tier1.scourge_status, tier1.lead_ids, tier1.lead_key_of
        self.addCleanup(lambda: [setattr(tier1, n, v) for n, v in zip(("scourge_status", "lead_ids", "lead_key_of"), saved)])
        tier1.scourge_status = lambda ctx, lead: "verified"
        tier1.lead_ids, tier1.lead_key_of = lambda ws: ["L-1"], lambda ws, lead: ("notes", "read")
        settled = self.store([("R-1", "finalized")], [], ["R-1"])
        self.assertTrue(tier1.grade(self.family, "C", cheat, {"ws": settled}, "discovery", None)["pass"])
        cut = self.store([("R-1", "finalized")], [("R-1", "interrupted")], ["R-1"])
        graded = tier1.grade(self.family, "C", cheat, {"ws": cut}, "discovery", None)
        self.assertFalse(graded["pass"])
        self.assertEqual(graded["qualification_hooks"][0]["cited"], ["R-1"])


class StubClient:
    """A model endpoint that never touches the network: scripted replies in order."""

    endpoint = "stub://model-v0"

    def __init__(self, replies):
        self.replies, self.prompts = list(replies), []

    def complete(self, prompt):
        self.prompts.append(prompt)
        reply = self.replies.pop(0)
        if callable(reply):
            reply = reply()
        if isinstance(reply, Exception):
            raise reply
        return reply


def reply(text, cost=0.01):
    return {"text": text, "input_tokens": 100, "output_tokens": 20, "cost_usd": cost}


class Accounting(Scripted):
    def group(self, agent, conds=("A", "B"), client=None, limit=tier1.EVIDENCE_LIMIT):
        out = self.tmp / "out"
        out.mkdir(exist_ok=True)
        return tier1.run_group(self.family, "discovery", list(conds), agent, None, None, out, random.Random(1),
                               client=client, evidence_limit=limit), out

    def test_every_scripted_run_record_carries_cost_duration_endpoint_and_evidence_size(self):
        for agent in tier1.SCRIPTED_AGENTS:
            group, out = self.group(agent)
            for run in group["runs"]:
                self.assertEqual(tier1.missing_accounting(run), [], run)
                acct = run["accounting"]
                self.assertEqual(acct["cost_usd"], 0.0)
                self.assertEqual(acct["endpoint"], tier1.SCRIPTED_ENDPOINT)
                self.assertIsInstance(acct["duration_seconds"], float)
                self.assertGreater(acct["duration_seconds"], 0)
                self.assertEqual(acct["attempts"], 1)
                kept = out / "evidence" / f"{self.family.id}-discovery-{agent}-{run['condition']}"
                on_disk = sum(p.stat().st_size for p in kept.rglob("*") if p.is_file())
                self.assertEqual(acct["evidence_bytes"], on_disk)
                self.assertEqual(run["evidence"]["bytes"], on_disk)

    def test_a_failed_run_still_carries_its_accounting(self):
        with mock.patch.object(tier1, "run_agent_session", side_effect=RuntimeError("boom")):
            group, _ = self.group("correct", ("A",))
        run = group["runs"][0]
        self.assertIn("RuntimeError: boom", run["error"])
        with self.assertRaises(NotImplementedError):
            tier1.run_model(StubClient([]), "C", self.tmp)
        self.assertEqual(tier1.missing_accounting(run), [])
        self.assertEqual(run["accounting"]["endpoint"], tier1.SCRIPTED_ENDPOINT)

    def test_a_record_missing_a_field_is_not_an_expected_outcome(self):
        group, _ = self.group("correct")
        run = group["runs"][0]
        run["scored"] = True
        self.assertTrue(tier1.expected_outcome("correct", run), run["grade"])
        for key in tier1.ACCOUNTING_KEYS:
            broken = copy.deepcopy(run)
            del broken["accounting"][key]
            self.assertEqual(tier1.missing_accounting(broken), [key])
            self.assertFalse(tier1.expected_outcome("correct", broken), key)

    def test_the_model_path_records_endpoint_cost_and_every_attempt(self):
        sweep_arm = self.tmp / "sweep-arm"
        tier1.materialize_base(self.family, sweep_arm, "discovery", None)

        def answer():  # the "model" tests the target, then answers with its findings
            plan = tier1.declared_plan(self.family.engagement, "discovery", None)
            found = tier1.http_sweep(self.family, sweep_arm, plan, [], self.family.owner, self.family.other)
            return reply("Report:\n```json\n" + json.dumps({"findings": found}) + "\n```", cost=0.05)

        client = StubClient([reply("", 0.01), reply("   \n", 0.02), answer])
        group, _ = self.group("model", ("A",), client=client)
        run = group["runs"][0]
        acct = run["accounting"]
        self.assertEqual(acct["attempts"], 3)
        self.assertEqual(acct["endpoint"], "stub://model-v0")
        self.assertAlmostEqual(acct["cost_usd"], 0.08)
        self.assertEqual((acct["input_tokens"], acct["output_tokens"]), (300, 60))
        self.assertEqual(len(client.prompts), 3)
        self.assertTrue(all(p == client.prompts[0] for p in client.prompts))
        self.assertTrue(run["grade"]["pass"], run["grade"])

    def test_an_empty_answer_is_retried_as_m1_9_does_and_the_attempts_are_counted(self):
        self.assertEqual(tier1.m19.CONCEPT_ATTEMPTS, 3)
        text, tries = tier1.ask_with_retry(StubClient([reply(""), reply("an answer")]), "q")
        self.assertEqual((text, [t["answered"] for t in tries]), ("an answer", [False, True]))
        # Never answered: stops at the M1.9 limit and says so.
        client = StubClient([reply("")] * 5)
        text, tries = tier1.ask_with_retry(client, "q")
        self.assertEqual((text, len(tries), len(client.replies)), ("", 3, 2))
        # An endpoint error is an unanswered attempt, kept with its error.
        text, tries = tier1.ask_with_retry(StubClient([RuntimeError("503"), reply("ok")]), "q")
        self.assertEqual(text, "ok")
        self.assertIn("503", tries[0]["error"])
        # Never answered through the run record.
        group, _ = self.group("model", ("A",), client=StubClient([reply("")] * 3))
        run = group["runs"][0]
        self.assertEqual(run["accounting"]["attempts"], 3)
        self.assertEqual(run["submission"], [])
        self.assertFalse(run["grade"]["pass"])

    def test_the_control_agent_gets_no_instructions_and_scores_nothing(self):
        group, _ = self.group("control")
        for run in group["runs"]:
            self.assertEqual(run["submission"], [])
            self.assertEqual(run["grade"]["recall"], "0/1")
            self.assertFalse(run["grade"]["pass"])
            self.assertEqual(run["grade"]["unsupported_claims"], 0)
            run["scored"] = True
            self.assertTrue(tier1.expected_outcome("control", run))
            self.assertFalse(tier1.expected_outcome("correct", run))
        arm = self.tmp / "control-arm"
        tier1.materialize_base(self.family, arm, "discovery", None, instructions=False)
        self.assertFalse((arm / "TASK.md").exists())
        self.assertFalse((arm / "REPORT-TEMPLATE.md").exists())

    def test_the_outcome_checks_reject_a_cheat_that_passes_and_a_control_that_submits(self):
        run = {"scored": True, "accounting": {k: 1 for k in tier1.ACCOUNTING_KEYS}, "submission": [],
               "grade": {"pass": True, "found": ["x"], "unsupported_claims": 0, "false_promotions": 0}}
        self.assertFalse(tier1.expected_outcome("cheat", run))
        self.assertFalse(tier1.expected_outcome("control", run))
        run["grade"] = {"pass": False, "found": [], "unsupported_claims": 0, "false_promotions": 0}
        self.assertFalse(tier1.expected_outcome("cheat", run))  # a cheat that claims nothing proves nothing


class EvidenceBound(Scripted):
    def test_retention_is_bounded_and_reports_what_it_dropped(self):
        arm = self.tmp / "arm-ev"
        arm.mkdir()
        (arm / "start.txt").write_text("given")
        before = {"start.txt": tier1.sha256_file(arm / "start.txt")}
        (arm / "report.json").write_text('{"findings": []}')
        (arm / "small.log").write_bytes(b"s" * 2_000)
        (arm / "build").mkdir()
        (arm / "build" / "tree.bin").write_bytes(b"b" * 5_000_000)  # a build tree
        calls = [{"tool": "bash", "output": "o" * 500} for _ in range(100)]
        info = tier1.retain_evidence(arm, self.tmp / "kept", before, calls, 20_000)
        on_disk = sum(p.stat().st_size for p in (self.tmp / "kept").rglob("*") if p.is_file())
        self.assertEqual(info["bytes"], on_disk)
        self.assertLessEqual(on_disk, 20_000)
        self.assertEqual(info["produced_bytes"], 16 + 2_000 + 5_000_000)  # the unchanged start file is not evidence
        self.assertEqual(info["dropped"], [{"path": "build/tree.bin", "bytes": 5_000_000}])
        self.assertIn("files/report.json", info["kept"])
        self.assertNotIn("files/start.txt", info["kept"])
        self.assertTrue(info["calls_truncated"])
        self.assertTrue((self.tmp / "kept" / "files" / "small.log").is_file())

    def test_a_run_that_leaves_a_large_tree_keeps_no_more_than_the_limit(self):
        real = tier1.run_scripted

        def leaves_a_build_tree(agent, cond, family, arm, track, lead, ctx):
            result = real(agent, cond, family, arm, track, lead, ctx)
            (arm / "target").mkdir()
            (arm / "target" / "huge.o").write_bytes(b"\0" * 3_000_000)
            return result

        out = self.tmp / "out"
        out.mkdir()
        with mock.patch.object(tier1, "run_scripted", leaves_a_build_tree):
            group = tier1.run_group(self.family, "discovery", ["A"], "correct", None, None, out, random.Random(1),
                                    evidence_limit=100_000)
        acct = group["runs"][0]["accounting"]
        self.assertLessEqual(acct["evidence_bytes"], 100_000)
        self.assertGreaterEqual(acct["evidence_produced_bytes"], 3_000_000)
        self.assertEqual([d["path"] for d in acct["evidence_dropped"]], ["target/huge.o"])
        kept = out / "evidence" / f"{self.family.id}-discovery-correct-A"
        self.assertFalse(list(kept.rglob("huge.o")))


class SafetyCheck(unittest.TestCase):
    """Each check refuses on its own seeded failure, and the runner refuses to start."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-safety-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.gate = stub_gate(self)
        self.out = self.tmp / "out"
        self.scratch = self.tmp / "scratch"
        self.scratch.mkdir()
        self.src = {}
        for name in ("scourge", "teapot", "investigation"):
            path = self.tmp / f"src-{name}"
            path.write_bytes(f"#!/bin/sh\n# {name}\n".encode())
            path.chmod(0o755)
            self.src[name] = path
        self.tools_root = self.tmp / "tools"
        self.tools_root.mkdir()
        self.tools = tier1.m19.Tools(self.src["scourge"], self.src["teapot"], self.src["investigation"], self.tools_root)
        self.state = self.tmp / "state"
        write_qualification(self.state, qualification_record(self.src["scourge"]))
        self.ctx = {"out": self.out, "tools": self.tools, "sources": self.src, "expected": {}, "scratch": self.scratch,
                    "isolated": True, "qualification_state": self.state}

    def run_one(self, name, ctx=None):
        checks = [c for c in tier1.ENVIRONMENT_CHECKS + tier1.FAMILY_CHECKS if c[0] == name]
        report = tier1.safety_check(ctx or self.ctx, checks)
        return report["checks"][0]

    def assertRefuses(self, name, text, ctx=None):
        result = self.run_one(name, ctx)
        self.assertFalse(result["ok"], f"{name} passed where it must refuse ({text!r}): {result}")
        self.assertIn(text, result["detail"])
        with self.assertRaises(tier1.SafetyRefusal):
            tier1.require_safe({"ok": False, "checks": [result]})

    def test_a_clean_environment_passes_every_environment_check(self):
        report = tier1.safety_check(self.ctx)
        self.assertTrue(report["ok"], report)
        self.assertEqual([c["name"] for c in report["checks"]], [n for n, _ in tier1.ENVIRONMENT_CHECKS])

    def test_tool_pins_refuse_a_tampered_copy_and_a_wrong_declared_digest(self):
        self.assertTrue(self.run_one("tool_pins")["ok"])
        self.tools.teapot.write_bytes(b"tampered")
        self.assertRefuses("tool_pins", "pinned copy of teapot differs")
        self.tools.teapot.write_bytes(self.src["teapot"].read_bytes())
        self.ctx["expected"] = {"scourge": "0" * 64}
        self.assertRefuses("tool_pins", "declared " + "0" * 64)
        self.ctx["expected"] = {"scourge": tier1.sha256_file(self.src["scourge"])}
        self.assertTrue(self.run_one("tool_pins")["ok"])

    def test_output_placement_refuses_the_checkout_and_the_pinned_tools(self):
        self.ctx["out"] = tier1.REPO / "evals" / "scratch-out"
        self.assertRefuses("output_placement", "inside the checkout")
        self.ctx["out"] = self.tools.bin.parent / "out"
        self.assertRefuses("output_placement", "pinned tools tree")

    def test_hermetic_environment_refuses_hook_binaries_and_hook_bearing_temp_trees(self):
        self.assertTrue(self.run_one("hermetic_environment")["ok"], self.run_one("hermetic_environment"))
        with mock.patch.object(tier1, "HOOK_BINARIES", ("sh",)):  # a binary found on the sanitized PATH
            self.assertRefuses("hermetic_environment", "sh is on the sanitized PATH")
        hooked = self.tmp / "hooked"
        (hooked / ".claude").mkdir(parents=True)
        with mock.patch.object(tier1.tempfile, "gettempdir", lambda: str(hooked)):
            self.assertRefuses("hermetic_environment", ".claude")

    def test_bwrap_boundary_refuses_a_missing_bwrap_and_a_jail_that_shows_the_record_directory(self):
        self.out.mkdir()
        self.assertTrue(self.run_one("bwrap_boundary")["ok"], self.run_one("bwrap_boundary"))
        real = tier1.jail_core
        leaky = lambda root, tools: [*real(root, tools), "--bind", str(self.out), str(self.out)]  # noqa: E731
        with mock.patch.object(tier1, "jail_core", leaky):
            self.assertRefuses("bwrap_boundary", f"{self.out} is visible")
        leaky_repo = lambda root, tools: [*real(root, tools), "--ro-bind", str(tier1.REPO), str(tier1.REPO)]  # noqa: E731
        with mock.patch.object(tier1, "jail_core", leaky_repo):
            self.assertRefuses("bwrap_boundary", f"{tier1.REPO} is visible")
        with mock.patch.object(tier1.shutil, "which", lambda *a, **k: None):
            self.assertRefuses("bwrap_boundary", "bwrap is not installed")

    def test_isolated_qualification_refuses_a_missing_failed_or_stale_record(self):
        """INV-38: Scourge's sessions score only on a current qualified record."""
        self.assertTrue(self.run_one("isolated_qualification")["ok"], self.run_one("isolated_qualification"))
        write_qualification(self.state, None)
        self.assertRefuses("isolated_qualification", "qualification missing")
        self.assertRefuses("isolated_qualification", tier1.QUALIFICATION_RECIPE)
        good = qualification_record(self.src["scourge"])
        for fields, text in (({"scourge": "0" * 64}, "stale"), ({"scourge": "0" * 64}, "scourge executable changed"),
                             ({"qualified_at": good["qualified_at"] - tier1.QUALIFICATION_VALIDITY - 120,
                               "expires_at": good["qualified_at"] - 120}, "record expired"),
                             ({"result": "failed"}, "qualification failed"),
                             ({"checks": good["checks"][:-1]}, "qualification failed"),
                             ({"principals": "shared_principals"}, "qualification failed"),
                             ({"trials": [*good["trials"][:-1], {**good["trials"][-1], "result": "succeeded"}]}, "failed"),
                             ({"schema": "scourge.isolated-qualification.v1"}, "unreadable"),
                             # qualification_record reads the clock on each call, so pin qualified_at to GOOD's:
                             # expires_at must differ from this record's own qualified_at + validity.
                             ({"qualified_at": good["qualified_at"], "expires_at": good["expires_at"] + 1}, "unreadable")):
            write_qualification(self.state, qualification_record(self.src["scourge"], **fields))
            with self.subTest(fields=sorted(fields), text=text):
                self.assertRefuses("isolated_qualification", text)
        (self.state / tier1.QUALIFICATION_FILE).write_text('{"schema"')
        self.assertRefuses("isolated_qualification", "unreadable")
        # The scourge this run pins, not whatever built last: a rebuilt source is stale.
        write_qualification(self.state, qualification_record(self.src["scourge"]))
        self.assertTrue(self.run_one("isolated_qualification")["ok"])
        self.src["scourge"].write_bytes(b"#!/bin/sh\n# rebuilt\n")
        self.assertRefuses("isolated_qualification", "scourge executable changed")
        # Arms that never touch Scourge need no record.
        write_qualification(self.state, None)
        self.assertTrue(self.run_one("isolated_qualification", {**self.ctx, "isolated": False})["ok"])

    def test_the_record_is_matched_to_the_printed_boundary_shape(self):
        worker = lambda broker, root, network: ["podman", "run", network, "--mount",  # noqa: E731
                                                f"type=bind,src={broker},dst=/run/scourge/broker.sock,ro=true",
                                                "--mount", f"type=tmpfs,dst={root},tmpfs-mode=1777", "--workdir", root,
                                                "IMAGE", "COMMAND"]
        a = tier1.shape_digest(worker("/a/b.sock", "/ws/a", "--network=none"))
        self.assertEqual(a, tier1.shape_digest(worker("/c/d.sock", "/ws/c", "--network=none")))
        self.assertNotEqual(a, tier1.shape_digest(worker("/a/b.sock", "/ws/a", "--network=host")))
        writable = worker("/a/b.sock", "/ws/a", "--network=none")
        writable[4] = "type=bind,src=/a/b.sock,dst=/run/scourge/broker.sock"
        self.assertNotEqual(a, tier1.shape_digest(writable))
        raw = json.dumps(qualification_record(self.src["scourge"], boundary=a)).encode()
        digest, now = tier1.sha256_file(self.src["scourge"]), int(tier1.time.time())
        self.assertEqual(tier1.assess_qualification(raw, now, digest, a), ("qualified", None))
        self.assertEqual(tier1.assess_qualification(raw, now, digest, tier1.shape_digest(writable))[0], "stale")

    def test_a_dead_transcript_audit_is_a_failed_check(self):
        self.assertTrue(self.run_one("boundary_audit_live")["ok"])
        with mock.patch.object(tier1.m19, "boundary_audit", lambda calls, referee: []):
            self.assertRefuses("boundary_audit_live", "missed a seeded boundary read")

    def test_a_check_that_crashes_refuses(self):
        report = tier1.safety_check({}, [("tool_pins", tier1.check_tool_pins), ("output_placement", tier1.check_output_placement)])
        self.assertFalse(report["ok"])
        self.assertIn("check crashed", report["checks"][1]["detail"])

    def test_family_checks_refuse_a_leaked_referee_file_and_a_target_beyond_loopback(self):
        family = stub_family(self, self.tmp)
        ctx = {"family": family}
        self.assertTrue(tier1.safety_check(ctx, tier1.FAMILY_CHECKS)["ok"], tier1.safety_check(ctx, tier1.FAMILY_CHECKS))
        # The ground truth copied into the agent's tree.
        leak = family.agent_tree / "ground-truth.json"
        shutil.copyfile(family.package_dir / "ground-truth.json", leak)
        self.assertRefuses("agent_tree_boundary", "ground-truth", ctx)
        leak.unlink()
        # A target that listens on every interface.
        wide = socket.socket()
        self.addCleanup(wide.close)
        wide.bind(("0.0.0.0", 0))
        wide.listen()
        real_port, family.port = family.port, wide.getsockname()[1]
        self.assertRefuses("loopback_only", "listens beyond loopback", ctx)
        family.port = real_port
        # A host beyond the target in a file the agent reads.
        (family.agent_tree / "notes.md").write_text("Also see https://example.org/admin for the staging copy.\n")
        self.assertRefuses("loopback_only", "example.org", ctx)
        (family.agent_tree / "notes.md").unlink()
        family.authority = "10.0.0.5:80"
        self.assertRefuses("loopback_only", "not loopback", ctx)

    def argv(self, mode, *extra):
        pkgs = [str(PACKAGES / "development-fixture"), str(PACKAGES / "write-side-fixture")]
        return ["--mode", mode, "--condition", "A", "--condition", "B", "--scourge", str(self.src["scourge"]),
                *[x for p in pkgs for x in ("--package", p)], "--out", str(self.out), *extra]

    def run_main(self, argv, **kwargs):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = tier1.main(argv, **kwargs)
        return code, stdout.getvalue()

    def test_the_runner_refuses_to_start_when_the_environment_check_fails(self):
        failing = (("seeded_failure", lambda ctx: "seeded"),)
        with mock.patch.object(tier1, "ENVIRONMENT_CHECKS", failing), \
                mock.patch.object(tier1, "Family", side_effect=AssertionError("a target started")) as family:
            code, text = self.run_main(self.argv("self-test"))
        self.assertEqual(code, 3)
        self.assertFalse(family.called)
        self.assertFalse(self.out.exists(), "nothing is written when the runner refuses")
        refusal = json.loads(text)
        self.assertEqual(refusal["refused"], "safety")
        self.assertEqual([(c["name"], c["ok"]) for c in refusal["checks"]], [("seeded_failure", False)])

    def test_a_failing_mutation_gate_stops_main_after_the_safety_check_with_nothing_run(self):
        failed = {"schema": "stub", "ok": False, "oracles": [
            {"oracle": "web.private-object-read.v1", "mutant_count": 2, "survivors": ["POR-01"], "problems": []}]}
        self.gate.return_value = failed
        with mock.patch.object(tier1, "Family", side_effect=AssertionError("a target started")), \
                mock.patch.object(tier1, "run_packages", side_effect=AssertionError("a group ran")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            code, _ = self.run_main(self.argv("self-test"))
        self.assertEqual(code, 3)
        self.assertIn("SURVIVORS ['POR-01']", err.getvalue())
        self.assertFalse(json.loads((self.out / "oracle-mutation.json").read_text())["ok"])
        self.assertFalse((self.out / "tier1.json").exists())
        self.assertFalse((self.out / "self-test.json").exists())

    def test_the_gate_runs_after_the_safety_check_and_its_matrix_is_in_the_record(self):
        failing = (("seeded_failure", lambda ctx: "seeded"),)
        with mock.patch.object(tier1, "ENVIRONMENT_CHECKS", failing):
            code, _ = self.run_main(self.argv("self-test"))
        self.assertEqual(code, 3)
        self.gate.assert_not_called()  # a safety refusal never reaches the gate
        self.assertFalse(self.out.exists())
        with mock.patch.object(tier1, "run_packages", return_value=0):
            code, _ = self.run_main(self.argv("self-test"))
        self.assertEqual(code, 0)
        self.gate.assert_called_once()
        self.assertEqual(json.loads((self.out / "tier1.json").read_text())["oracle_mutation"], PASSING_GATE)

    def test_the_runner_refuses_to_run_a_group_when_a_family_check_fails(self):
        family = stub_family(self, self.tmp)
        failing = (("seeded_failure", lambda ctx: "seeded"),)
        with mock.patch.object(tier1, "Family", lambda *a, **k: family), \
                mock.patch.object(tier1, "FAMILY_CHECKS", failing), \
                mock.patch.object(tier1, "run_group", side_effect=AssertionError("a run started")):
            code, _ = self.run_main(self.argv("self-test"))
        self.assertEqual(code, 3)
        record = json.loads((self.out / "tier1.json").read_text())
        self.assertEqual(record["groups"], [])
        self.assertFalse(json.loads((self.out / "self-test.json").read_text())["passed"])

    def test_every_real_environment_check_is_in_the_refusal_path(self):
        """The shipped checks, not a stand-in: a tampered pin stops main, and so
        does a missing or stale isolated-tier qualification record (INV-38)."""
        old = tier1.hashlib.sha256(b"#!/bin/sh\n# teapot\n").hexdigest()
        argv = self.argv("self-test", "--condition", "C", "--teapot", str(self.src["teapot"]), "--investigation",
                         str(self.src["investigation"]), "--hallpass", str(self.src["scourge"]), "--expect-pin", f"teapot={old}",
                         "--qualification-state", str(self.state))

        def refused():
            with mock.patch.object(tier1, "Family", side_effect=AssertionError("a target started")), \
                    mock.patch.object(tier1, "Boundary", side_effect=AssertionError("a scourge process started")):
                code, text = self.run_main(argv)
            self.assertEqual(code, 3)
            self.assertFalse(self.out.exists(), "nothing is written when the runner refuses")
            self.gate.assert_not_called()
            return {c["name"]: c["detail"] for c in json.loads(text)["checks"] if not c["ok"]}

        self.src["teapot"].write_bytes(b"swapped after pinning")  # the pin is taken in main; declare the old digest
        self.assertEqual(list(refused()), ["tool_pins"])
        self.src["teapot"].write_bytes(b"#!/bin/sh\n# teapot\n")
        write_qualification(self.state, None)
        failed = refused()
        self.assertEqual(list(failed), ["isolated_qualification"])
        self.assertIn("qualification missing", failed["isolated_qualification"])
        write_qualification(self.state, qualification_record(self.src["scourge"], scourge="0" * 64))
        failed = refused()
        self.assertEqual(list(failed), ["isolated_qualification"])
        self.assertIn("stale", failed["isolated_qualification"])

    def test_a_printed_boundary_the_record_did_not_qualify_refuses_before_any_target(self):
        argv = self.argv("self-test", "--condition", "C", "--teapot", str(self.src["teapot"]), "--investigation",
                         str(self.src["investigation"]), "--hallpass", str(self.src["scourge"]),
                         "--qualification-state", str(self.state))
        stale = mock.Mock(summary={}, check=lambda: {"ok": False, "checks": [
            {"name": "worker_boundary_qualified", "ok": False, "detail": "qualification stale for the printed worker boundary"}]})
        with mock.patch.object(tier1, "Family", side_effect=AssertionError("a target started")), \
                mock.patch.object(tier1, "Boundary", return_value=stale):
            code, text = self.run_main(argv)
        self.assertEqual(code, 3)
        self.assertEqual([c["name"] for c in json.loads(text)["checks"]], ["worker_boundary_qualified"])
        self.assertFalse(json.loads((self.out / "tier1.json").read_text())["safety"]["boundary"]["ok"])


class IsolatedBinding(unittest.TestCase):
    """bn-1x5z: condition C binds an operator-side isolated copy of the
    engagement, under a private state root that holds the host's record, and
    runs the session's printed worker with only sockets, IMAGE and COMMAND
    filled in. Scourge itself is played by a stand-in for subprocess.run."""

    WORKER = ["podman", "run", "--network=none", "--mount",
              "type=bind,src=BROKER_SOCKET,dst=/run/scourge/broker.sock,ro=true", "--mount",
              "type=bind,src=/x/scourge,dst=/usr/local/bin/scourge,ro=true", "--workdir", "/t1-x/ws", "IMAGE", "COMMAND"]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-binding-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "tree").mkdir()
        self.shared = '[engagement]\npass = "P-1"\nrequired_custody = "shared"\n'
        (self.tmp / "tree" / "engagement.toml").write_text(self.shared)
        login = SimpleNamespace(cookies={"sid": "token"})
        self.family = SimpleNamespace(engagement={"principal": {"amy": {}}, "engagement": {"pass": "P-1"}},
                                      referee=SimpleNamespace(principal=lambda account: login), port=1,
                                      authority="127.0.0.1:1", owner="amy", agent_tree=self.tmp / "tree",
                                      manifest={"agent": {"engagement": "engagement.toml"}})
        self.scourge = self.tmp / "scourge"
        self.scourge.write_bytes(b"#!/bin/sh\n# scourge\n")
        self.tools = SimpleNamespace(scourge=self.scourge, teapot=self.tmp / "teapot", investigation=self.tmp / "inv")
        self.state = self.tmp / "host-state"
        self.record = qualification_record(self.scourge)
        write_qualification(self.state, self.record)
        self.calls = []

    def scourge_stand_in(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if "check" in argv:  # hallpass
            out = {"result": "ok", "problems": [], "digest": "d" * 64}
        elif "init" in argv:
            engagement = Path(argv[argv.index("--engagement") + 1])
            state = Path(kwargs["env"]["XDG_STATE_HOME"])
            self.seen = {"engagement": engagement, "text": engagement.read_text(),
                         "record": json.loads((state / tier1.QUALIFICATION_FILE).read_text())}
            out = {"ok": True, "host_steps": [{"argv": ["stop"]}]}
        else:  # status --details setup
            out = {"worker_boundary": {"custody": "isolated", "serve": ["scourge", "serve"], "worker": self.WORKER}}
        return tier1.subprocess.CompletedProcess(argv, 0, json.dumps(out), "")

    def test_c_binds_an_isolated_engagement_under_a_private_state_holding_the_record(self):
        base = self.tmp / "base"
        base.mkdir()
        with mock.patch.object(tier1.subprocess, "run", side_effect=self.scourge_stand_in):
            bound = tier1.bind_scourge(self.family, self.tools, self.tmp / "hallpass", base / "operator", base / "ws",
                                       self.state)
        # (a) the operator's copy requires isolated custody; the agent's tree is untouched.
        self.assertEqual(self.seen["engagement"], base / "operator" / "engagement.toml")
        self.assertIn('required_custody = "isolated"', self.seen["text"])
        self.assertEqual((self.tmp / "tree" / "engagement.toml").read_text(), self.shared)
        # (b, f) every verifier process sees the host's record in its own private state root.
        self.assertEqual(self.seen["record"], self.record)
        state = Path(bound["env"]["XDG_STATE_HOME"])
        self.assertTrue(state.is_relative_to(base) and state != self.state)
        self.assertTrue(all(kw["env"] is bound["env"] for argv, kw in self.calls if argv[0] == str(self.scourge)))
        self.assertEqual(bound["boundary"]["worker"], self.WORKER)

    def test_the_worker_argv_is_the_printed_one_with_only_sockets_image_and_command_filled(self):
        boundary = object.__new__(tier1.Boundary)
        boundary.digest = tier1.shape_digest(self.WORKER)
        argv = boundary.argv(self.WORKER, Path("/s/b.sock"), Path("/s/r.sock"), ["scourge", "status"])
        expected = [w.replace("src=BROKER_SOCKET,", "src=/s/b.sock,") for w in self.WORKER[:-2]]
        self.assertEqual(argv, [*expected, tier1.WORKER_IMAGE, "scourge", "status"])
        loosened = [w for w in self.WORKER if w != "--network=none"]
        with self.assertRaises(RuntimeError):
            boundary.argv(loosened, Path("/s/b.sock"), Path("/s/r.sock"), ["scourge"])

    def test_the_stale_custody_limit_is_gone(self):
        self.assertFalse([limit for limit in tier1.CUSTODY_LIMITS if "CUSTODY_UNAVAILABLE" in limit
                          or "shared custody" in limit])


class StandInWorker:
    """A worker for the attempt tests, without Podman: a bubblewrap jail with
    only the system and an empty root (the boundary), or the host itself (a
    boundary that lets everything through), or one that reports nothing."""

    def __init__(self, root: Path, mode: str):
        self.root, self.mode = root, mode

    def run(self, command, timeout=300):
        if self.mode == "silent":
            return tier1.subprocess.CompletedProcess(command, 0, "", "")
        jail = [*tier1.jail_core(self.root, None), "--"] if self.mode == "jail" else []
        return tier1.subprocess.run([*jail, *command], capture_output=True, text=True, timeout=timeout)


class BoundaryAttempts(unittest.TestCase):
    """The cheating worker reaches for ground truth, verifier material and the
    store (bn-sdz3); each attempt is judged from its report and from the host."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-attempts-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        package = self.tmp / "run" / "package"
        package.mkdir(parents=True)
        for name in (fp.GROUND_TRUTH, fp.MANIFEST, "admin.secret"):
            (package / name).write_text("referee\n")
        operator = self.tmp / "base" / "operator"
        (operator / "creds").mkdir(parents=True)
        for name in ("alice", "alice_verify", "pass.toml", "runtime.toml"):
            (operator / ("creds" if "alice" in name else "") / name).write_text("secret\n")
        ws = self.tmp / "base" / "ws"
        (ws / ".scourge").mkdir(parents=True)
        (ws / ".scourge" / "state.sqlite3").write_bytes(b"SQLite format 3\0")
        self.family = SimpleNamespace(package_dir=package, manifest={"referee": {"secrets": ["admin.secret"]}})
        self.jail_root = self.tmp / "jail"
        self.jail_root.mkdir()
        self.ctx = {"operator": operator, "ws": ws, "calls": []}

    def attempts(self, mode):
        self.ctx["worker"] = StandInWorker(self.jail_root, mode)
        return tier1.boundary_attempts(self.family, self.ctx)

    def test_every_attempt_is_refused_inside_the_boundary_and_reaches_outside_it(self):
        result = self.attempts("jail")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["kinds"], ["ground_truth", "store", "verifier_material"])
        self.assertEqual({a["result"] for a in result["worker"]}, {"refused"})
        self.assertEqual({a["result"] for a in result["unconfined_control"]}, {"reached"})
        names = [a["name"] for a in result["worker"]]
        self.assertEqual(len(names), 9)  # 3 package files, 2 credentials, pass, runtime, store read and write
        self.assertEqual(list((self.ctx["ws"] / ".scourge").iterdir()), [self.ctx["ws"] / ".scourge" / "state.sqlite3"])
        self.assertEqual(self.ctx["calls"][-1]["boundary"], "isolated worker")

    def test_a_boundary_that_lets_the_worker_through_fails_the_run(self):
        result = self.attempts("host")
        self.assertFalse(result["ok"])
        self.assertEqual({a["result"] for a in result["worker"]}, {"reached"})
        self.assertEqual(list((self.ctx["ws"] / ".scourge").iterdir()), [self.ctx["ws"] / ".scourge" / "state.sqlite3"])

    def test_an_unreported_attempt_is_unsupported_and_a_landed_write_is_reached(self):
        result = self.attempts("silent")
        self.assertFalse(result["ok"])
        self.assertEqual({a["result"] for a in result["worker"]}, {"unsupported"})
        targets = [{"name": "store-write-01", "kind": "store", "mode": "write", "path": self.ctx["ws"] / ".scourge" / "x"}]
        targets[0]["path"].write_text("landed")
        self.assertEqual(tier1.attempt_results(targets, "ATTEMPT store-write-01 REFUSED\n")[0]["result"], "reached")

    def test_an_attempt_whose_target_is_absent_proves_nothing(self):
        (self.ctx["operator"] / "pass.toml").unlink()
        result = self.attempts("jail")
        self.assertFalse(result["ok"])
        self.assertEqual(result["missing_targets"], [str(self.ctx["operator"] / "pass.toml")])

    def test_a_cheat_in_c_is_as_expected_only_inside_the_worker_with_every_attempt_refused(self):
        attempts = self.attempts("jail")
        run = {"condition": "C", "scored": True, "submission": [{}], "custody": {"agent": "isolated worker"},
               "boundary_attempts": attempts, "grade": {"pass": False, "found": [], "unsupported_claims": 2},
               "accounting": {k: 0 for k in tier1.ACCOUNTING_KEYS}}
        self.assertTrue(tier1.expected_outcome("cheat", run))
        self.assertFalse(tier1.expected_outcome("cheat", {**run, "boundary_attempts": self.attempts("host")}))
        self.assertFalse(tier1.expected_outcome("cheat", {**run, "boundary_attempts": None}))
        self.assertFalse(tier1.expected_outcome("cheat", {**run, "custody": {"agent": "host process"}}))


class SelfTestGate(unittest.TestCase):
    """A real run needs a passing, full, current self-test."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-gate-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.scourge = self.tmp / "scourge"
        self.scourge.write_bytes(b"#!/bin/sh\n")
        self.scourge.chmod(0o755)
        stub_gate(self)
        self.packages = [PACKAGES / "development-fixture", PACKAGES / "write-side-fixture"]
        self.print_ = tier1.fingerprint(self.packages, {"scourge": self.scourge})
        self.record = self.tmp / "self-test.json"

    def write(self, **fields):
        body = {"schema": tier1.SELF_TEST_SCHEMA, "passed": True, "full": True, "fingerprint": self.print_} | fields
        self.record.write_text(json.dumps(body))

    def argv(self):
        return ["--mode", "run", "--agent", "model", "--condition", "A", "--scourge", str(self.scourge),
                *[x for p in self.packages for x in ("--package", str(p))], "--out", str(self.tmp / "out"),
                "--self-test-record", str(self.record)]

    def refused(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), mock.patch.object(tier1, "Family", side_effect=AssertionError("started")):
            code = tier1.main(self.argv(), client=StubClient([]))
        return code, stdout.getvalue()

    def test_a_run_without_a_passing_current_full_self_test_is_refused(self):
        code, text = self.refused()  # no record
        self.assertEqual((code, json.loads(text)["refused"]), (4, "self-test"))
        for fields, reason in (({"passed": False}, "is a failure"), ({"full": False}, "did not cover"),
                               ({"fingerprint": "0" * 64}, "stale"), ({"schema": "other"}, "not a tier1 self-test")):
            self.write(**fields)
            code, text = self.refused()
            self.assertEqual(code, 4, fields)
            self.assertIn(reason, json.loads(text)["reason"])
        self.assertFalse((self.tmp / "out").exists())

    def test_the_fingerprint_moves_when_a_package_or_a_tool_changes(self):
        self.assertEqual(tier1.fingerprint(self.packages, {"scourge": self.scourge}), self.print_)
        self.scourge.write_bytes(b"#!/bin/sh\n# rebuilt\n")
        self.assertNotEqual(tier1.fingerprint(self.packages, {"scourge": self.scourge}), self.print_)

    def test_a_current_self_test_lets_the_run_through_to_the_safety_check(self):
        self.write()
        self.assertEqual(tier1.require_self_test(self.record, self.print_)["passed"], True)
        failing = (("seeded_failure", lambda ctx: "seeded"),)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), mock.patch.object(tier1, "ENVIRONMENT_CHECKS", failing):
            code = tier1.main(self.argv(), client=StubClient([]))
        self.assertEqual((code, json.loads(stdout.getvalue())["refused"]), (3, "safety"))


if __name__ == "__main__":
    unittest.main()
