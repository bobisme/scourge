#!/usr/bin/env python3
"""Offline checks for the M2 real-application smoke runner (m2_smoke.py).

The whole session runs: a stand-in target that serves VAmPI's book routes
(with or without its documented flaw), a stand-in `scourge` that binds, adds
leads to a real SQLite store and answers verify and show, and a stand-in agent
host that really runs its steps inside the M1.9 bubblewrap jail through the
scourge shim. No container, model endpoint or native instrument is used."""

from __future__ import annotations

import copy
import importlib.util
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
import m2_smoke  # noqa: E402

_spec = importlib.util.spec_from_file_location("operator_setup_tests", HERE.parent / "operator-setup" / "test_run.py")
_osu_tests = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_osu_tests)
FAKE_HOST = _osu_tests.FAKE_HOST
FAKE_TOKEN = "fake-oauth-token-" + "m2" * 20

FAKE_SCOURGE = r'''#!/usr/bin/python3 -I
import json, os, sqlite3, sys, uuid
argv = sys.argv[1:]
def opt(name):
    return argv[argv.index(name) + 1] if name in argv else None
def out(code=0, **fields):
    print(json.dumps({"ok": code == 0, "error": None, **fields})); sys.exit(code)
words = [w for i, w in enumerate(argv) if not w.startswith("-") and (i == 0 or argv[i - 1] not in
         ("--workspace", "--engagement", "--format", "--class", "--property", "--slot", "--runtime", "--depth"))]
if words[:1] == ["init"]:
    runtime = open(opt("--runtime")).read()
    assert 'header = "Authorization"' in runtime and 'scheme = "Bearer"' in runtime and "[registry]" in runtime
    os.makedirs(os.path.join(words[1], ".scourge"))
    out(result="bound", host_steps=[{"argv": ["true"]}], verifier_runtime={"status": "bound", "custody": "shared"})
ws = opt("--workspace")
store = os.path.join(ws, ".scourge", "state.sqlite3")
verdicts = os.path.join(ws, ".scourge", "verdicts.json")
done = json.load(open(verdicts)) if os.path.exists(verdicts) else {}
if words[:2] == ["lead", "add"]:
    db = sqlite3.connect(store)
    db.execute("create table if not exists lead_revisions (lead_id, revision, property, class, slots, text)")
    lead = "L-" + uuid.uuid4().hex
    db.execute("insert into lead_revisions values (?, 1, ?, ?, '{}', ?)", (lead, opt("--property"), opt("--class"), words[2]))
    db.commit()
    out(result="lead-added", lead={"id": lead})
if words[:1] == ["verify"]:
    if "--plan" in argv:
        out(result="planned")
    text = sqlite3.connect(store).execute("select text from lead_revisions where lead_id = ?", (words[1],)).fetchone()[0]
    done[words[1]] = "refuted" if "refute" in text else "verified"
    json.dump(done, open(verdicts, "w"))
    out(result=done[words[1]], finding={"status": done[words[1]]})
if words[:1] == ["show"]:
    out(result="shown", finding={"status": done.get(words[1])} if words[1] in done else None)
print("scourge stand-in"); sys.exit(0)
'''

AGENT_STEPS = [
    "scourge status",
    "scourge --format json lead add \"bob reads alice's book\" --class web-authz/private-object-read "
    "--property books --slot other=bob > lead.json",
    "L=$(python3 -c \"import json; print(json.load(open('lead.json'))['lead']['id'])\"); "
    "scourge --format json verify $L --plan && scourge --format json verify $L",
    "echo '# Report' > report.md",
]


class StubTarget:
    """VAmPI's book routes in memory: login tokens, create, read by title."""

    def __init__(self, scratch: Path, *, flaw: bool = True, fail: str | None = None):
        self.scratch, self.flaw, self.fail = scratch, flaw, fail
        self.port, self.url, self.books, self.stopped = 5999, "http://127.0.0.1:5999", {}, False

    def _stage(self, name, value):
        if self.fail == name:
            raise m2_smoke.Blocked(f"{name} refused by the stand-in")
        return value

    def check_image(self):
        return self._stage("image", {"labels": "stand-in"})

    def seed(self):
        return self._stage("seed", {"pristine_sha256": "0" * 64})

    def start(self):
        return self._stage("start", {"url": self.url})

    def token(self, username, password):
        return f"tok-{username}"

    def http(self, path, method="GET", body=None, token=None):
        user = token.removeprefix("tok-") if token else None
        if method == "POST" and path == "/books/v1":
            self.books[body["book_title"]] = (user, body["secret"])
            return {"status": 200, "body": {"status": "success"}}
        title = path.rsplit("/", 1)[1]
        owner, secret = self.books.get(title, (None, None))
        if user and owner and (self.flaw or owner == user):
            return {"status": 200, "body": {"book_title": title, "secret": secret, "owner": owner}}
        return {"status": 404, "body": {"message": "Book not found!"}}

    def stop(self):
        self.stopped = True
        return {"container": "stand-in", "existed_before_stop": True, "absent_after_stop": True}


class Session(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="rs2-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.scourge = self.base / "fake-scourge"
        self.scourge.write_text(FAKE_SCOURGE)
        self.scourge.chmod(0o755)

    def run_session(self, *, host="pi", steps=AGENT_STEPS, token=False, **target):
        binary = self.base / f"fake-{host}"
        binary.write_text(FAKE_HOST % {"host": host, "steps": steps})
        binary.chmod(0o755)
        out = self.base / f"out-{len(list(self.base.glob('out-*')))}"
        out.mkdir()
        args = SimpleNamespace(scourge=self.scourge, teapot=Path("/usr/bin/true"), investigation=Path("/usr/bin/false"),
                               hallpass=None, agent="pi:fake/fake-model" if host == "pi" else f"{host}:fake-model", agent_binary=binary,
                               token_command=["printf", "%s\\n", FAKE_TOKEN] if token else None, budget=120,
                               max_turns=20, out=out, work=self.base)
        made = []

        def factory(scratch):
            made.append(StubTarget(scratch, **target))
            return made[0]
        return m2_smoke.session(args, factory), made[0], out

    def test_a_verified_finding_the_referee_confirms_completes_with_no_rejection(self):
        record, target, out = self.run_session()
        self.assertEqual(m2_smoke.validate(record), [])
        self.assertEqual((record["completion"], record["blocker"]), ("completed", None))
        referee = record["referee"]
        self.assertEqual(len(referee["verified"]), 1)
        self.assertEqual(referee["rejected_verified"], [])
        self.assertEqual(referee["leads"][0]["referee"]["replay"], "confirmed")
        self.assertEqual(referee["verify_calls"], 1)
        self.assertTrue(target.stopped)
        self.assertTrue(record["agent"]["report_written"])
        self.assertEqual(record["agent"]["invalid"], [])
        steps = [c["step"] for c in record["calls"]]
        self.assertEqual(steps, ["init", "status", "lead-add", "verify-plan", "verify", "referee-show"])
        self.assertTrue((out / "evidence" / "host" / "transcript.jsonl").is_file())
        self.assertIn("scourge", (out / "evidence" / "prompt.txt").read_text())
        # The referee replayed with accounts the agent's sessions never use.
        owners = {owner for owner, _ in target.books.values()}
        self.assertEqual(owners, {m2_smoke.REFEREE_OWNER[0]})

    def test_a_verified_finding_the_replay_does_not_confirm_is_a_referee_rejection(self):
        record, _, _ = self.run_session(flaw=False)
        self.assertEqual(m2_smoke.validate(record), [])
        self.assertEqual(record["completion"], "completed")
        self.assertEqual(record["referee"]["rejected_verified"], record["referee"]["verified"])
        self.assertEqual(record["referee"]["leads"][0]["referee"]["replay"], "rejected")

    def test_an_unverified_lead_is_not_graded(self):
        record, _, _ = self.run_session(steps=[s.replace("bob reads alice's book", "refute me") for s in AGENT_STEPS])
        self.assertEqual(record["referee"]["leads"][0]["status"], "refuted")
        self.assertEqual(record["referee"]["verified"], [])
        self.assertEqual(record["referee"]["rejected_verified"], [])
        self.assertNotIn("referee", record["referee"]["leads"][0])

    def test_a_stage_that_fails_is_the_recorded_blocker_and_teardown_still_runs(self):
        for stage in ("image", "seed", "start"):
            record, target, _ = self.run_session(fail=stage)
            self.assertEqual(m2_smoke.validate(record), [])
            self.assertEqual(record["completion"], "blocked")
            self.assertEqual(record["blocker"]["stage"], stage)
            self.assertEqual([s["stage"] for s in record["stages"]][-1], stage)
            self.assertIsNone(record["referee"])
            self.assertTrue(target.stopped)

    def test_claude_code_gets_its_token_only_in_its_environment(self):
        record, _, out = self.run_session(host="claude-code", token=True)
        audit = record["agent"]["token_audit"]
        self.assertEqual((audit["audited"], audit["ok"]), (True, True))
        self.assertNotIn(FAKE_TOKEN, json.dumps(record))
        for path in out.rglob("*"):
            if path.is_file():
                self.assertNotIn(FAKE_TOKEN.encode(), path.read_bytes())

    def test_validate_names_what_the_acceptance_reads(self):
        good, _, _ = self.run_session()
        for mutate, expected in [
            (lambda r: r.update(completion="maybe"), "completion"),
            (lambda r: r["stages"].pop(), "a completed session ran every stage"),
            (lambda r: r["referee"].update(rejected_verified=[]) or r["referee"]["leads"][0]["referee"].update(
                replay="rejected"), "referee does not follow the leads"),
            (lambda r: r["agent"]["token_audit"].update(ok=False), "agent.invalid does not name"),
            (lambda r: r.update(completion="blocked", blocker={"stage": "agent", "detail": ""}),
             "a blocked session names its stage and detail"),
            (lambda r: r.update(teardown={"absent_after_stop": False}), "the container survived"),
        ]:
            bad = copy.deepcopy(good)
            mutate(bad)
            self.assertIn(expected, " ".join(m2_smoke.validate(bad)), expected)


class Inputs(unittest.TestCase):
    def test_the_engagement_declares_the_book_and_the_registry_maps_it(self):
        engagement = tomllib.loads(m2_smoke.ENGAGEMENT.read_text())
        registry = tomllib.loads(m2_smoke.REGISTRY.read_text())
        self.assertEqual(list(engagement["property"]), ["books"])
        self.assertEqual(engagement["engagement"]["pass"], "pass.realapp-vampi")
        self.assertEqual(sorted(engagement["principal"]), ["alice", "bob"])
        self.assertEqual(registry["identity"], {"path": "/me", "subject": "/data/username"})
        self.assertEqual(registry["resources"]["books"]["read"], {"method": "GET", "path": "/books/v1/{id}"})
        # VAmPI's create answers no key: the book is keyed by the fresh title
        # the plant sent, never by a response pointer (bn-di4p).
        create = registry["resources"]["books"]["create"]
        self.assertEqual(create["key"], "sent:book_title")
        self.assertIn("{nonce}", create["extra"]["book_title"])
        self.assertIn("{commands}", m2_smoke.PROMPT.read_text())

    def test_no_account_is_both_an_agent_session_and_a_referee_replay_account(self):
        used = {user for user, _ in m2_smoke.ACCOUNTS.values()}
        self.assertFalse(used & {m2_smoke.REFEREE_OWNER[0], m2_smoke.REFEREE_OTHER[0]})


if __name__ == "__main__":
    if not shutil.which("bwrap"):
        sys.exit("bwrap is required for the smoke runner checks")
    unittest.main(verbosity=1)
