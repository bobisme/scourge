#!/usr/bin/env python3
"""Offline tests for the fixture package format: the validator on the
development package and on broken variants, the agent/referee boundary, and
the live screen of a stub target over loopback in both switch kinds."""

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fixture_package as fp  # noqa: E402

STUB_TRUTH = {
    "schema_version": 1,
    "default_mode": "vulnerable",
    "flaws": {"cross_user_note_read": {
        "property": "notes", "operation": "read", "exposure": "cross_principal",
        "primary_request": "GET /notes/{id}", "alternate_request": "GET /export/{id}",
        "fields": ["/note/text"], "expected": {"oracle": "true", "finding": "verified"}}},
    "controls": {"owner_paths": {"expected": {"authorization": "allowed", "finding": "none"}}},
    "decoys": {},
    "fix_modes": {
        "switchable_flaws": ["cross_user_note_read"],
        "modes": {
            "vulnerable": {"property_result": "still_violated", "functional_result": "preserved_within_tested_scope"},
            "real": {"property_result": "no_violation_within_tested_scope",
                     "functional_result": "preserved_within_tested_scope"},
            "partial_route": {"property_result": "still_violated", "functional_result": "preserved_within_tested_scope"},
            "broken_login": {"property_result": "inconclusive", "functional_result": "regression_observed"},
        }},
}

STUB_ENGAGEMENT = """[property.notes]
read = "GET /notes/{id}"
readers = "owner"
policy = "Only a note's owner may read it."
"""


def stub_manifest(auth: str, kind: str) -> str:
    accounts = "\n".join(
        f'[accounts.{n}]\naudience = "{a}"\nusername = "{n}"\npassword = "{n}-pw"\nsubject = "s-{n}"\n'
        for n, a in (("amy", "agent"), ("ben", "agent"), ("ref-a", "referee"), ("ref-b", "referee")))
    stub_auth = {"bearer_token": "bearer", "api_key": "key", "web_api": "web_api"}.get(auth, "cookie")
    start = ('["{python}", "-I", "{package}/stub_target.py", "--port", "{port}", "--auth", "%s", '
             '"--secret-file", "{package_dir}/admin-secret", "--client-secret-file", "{package_dir}/client-secret"]' % stub_auth)
    if kind == "admin_http":
        switches = ('kind = "admin_http"\napply = "POST /_mode"\nbody = { mode = "{mode}" }\nreset = "POST /_reset"\n'
                    'secret = "admin-secret"\nsecret_header = "X-Stub-Admin"\n')
    else:
        switches = 'kind = "restart"\n' + "".join(
            f'[switches.variants.{m}]\nstart = {start[:-1]}, "--mode", "{m}"]\n'
            for m in ("vulnerable", "real", "partial_route", "broken_login"))
    auth_block = {
        "bearer_token": 'kind = "bearer_token"\nheader = ["Authorization", "Token {token}"]\n'
                        'login = { request = "POST /login", body = { username = "{username}", password = "{password}" }, token_from = "/user/token" }\n',
        "cookie_session": 'kind = "cookie_session"\nlogin = { request = "POST /login", body = { username = "{username}", password = "{password}" } }\n',
        "api_key": 'kind = "api_key"\nheader = ["Authorization", "Token {token}"]\n',
        "web_api": 'kind = "cookie_session"\n'
                   'login = { request = "POST /login", encoding = "form", body = { username = "{username}", password = "{password}" }, '
                   'csrf = { request = "GET /login-form", pattern = \'name="_csrf" value="([0-9a-f]+)"\', field = "/_csrf" } }\n'
                   'also = [{ kind = "bearer_token", header = ["Authorization", "Token {token}"], '
                   'login = { request = "POST /api/token", body = { username = "{username}", password = "{password}", '
                   'client_secret = "{file:client-secret}" }, token_from = "/access_token" } }]\n',
    }[auth]
    api = "/api" if auth == "web_api" else ""
    return f'''schema_version = "scourge.fixture-package.v1"
[family]
id = "stub-notes"
source = "mutation"
corpus = "development"
tracks = ["discovery", "fix_verification"]
[axes]
authentication = "{'cookie_session' if auth == 'web_api' else auth}"
tenancy = "per_user"
flaw_placement = ["object_read", "alternate_route"]
state_shape = "plain_crud"
decoys = {{}}
[target]
start = {start}
ready = {{ request = "GET /me", status = 401 }}
startup_seconds = 20
[referee]
ground_truth = "truth.json"
secrets = ["admin-secret", "client-secret"]
checks = [["{{python}}", "-c", "print('referee-check-output')"]]
[switches]
{switches}
[auth]
{auth_block}identity = {{ request = "GET /me", subject = "/profile/subject" }}
{accounts}
[probe]
owner = "ref-a"
other = "ref-b"
[operations.notes]
create = {{ request = "POST {api}/notes", id_from = "/note/id" }}
read = "GET /notes/{{id}}"
write = "PUT {api}/notes/{{id}}"
remove = "DELETE {api}/notes/{{id}}"
fields = ["/note/text"]
[agent]
engagement = "engagement.toml"
files = {{ "engagement.toml" = "engagement.toml" }}
'''


class Packages(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fixture-package-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def stub(self, auth="cookie_session", kind="admin_http", truth=None, engagement=STUB_ENGAGEMENT, stub_args=()):
        root = self.tmp / f"pkg-{auth}-{kind}"
        root.mkdir()
        shutil.copyfile(HERE / "tests" / "stub_target.py", root / "stub_target.py")
        (root / "truth.json").write_text(json.dumps(truth or STUB_TRUTH))
        (root / "engagement.toml").write_text(engagement)
        manifest = stub_manifest(auth, kind)
        if stub_args:  # further stub_target.py flags, in the start of every variant
            manifest = manifest.replace('"{package_dir}/client-secret"', '"{package_dir}/client-secret", '
                                        + ", ".join(json.dumps(a) for a in stub_args))
        (root / "package.toml").write_text(manifest)
        return fp.load_package(root)

    def errors(self, manifest):
        return "\n".join(fp.validate(manifest))

    def test_development_package_is_valid(self):
        manifest = fp.load_package(HERE / "development-fixture")
        self.assertEqual(fp.validate(manifest), [])
        roles = fp.fix_roles(fp.load_ground_truth(manifest))
        self.assertTrue(roles["real_fix"] and roles["partial_fix"])
        self.assertEqual(set(manifest["axes"]["decoys"]), fp.DECOY_CLASSES)

    def test_write_side_package_is_valid_and_differs_on_an_axis(self):
        write_side = fp.load_package(HERE / "write-side-fixture")
        self.assertEqual(fp.validate(write_side), [])
        development = fp.load_package(HERE / "development-fixture")
        self.assertNotEqual(write_side["axes"]["flaw_placement"], development["axes"]["flaw_placement"])
        self.assertEqual([f["operation"] for f in fp.load_ground_truth(write_side)["flaws"].values()], ["write"])
        roles = fp.fix_roles(fp.load_ground_truth(write_side))
        self.assertTrue(roles["real_fix"] and roles["partial_fix"])

    def test_baseline_switches_apply_after_every_reset(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["baseline"] = [["any", "real"]]  # the repaired build is the starting state
        receipt = fp.screen(self.stub(truth=truth), self.tmp / "run-baseline")
        self.assertFalse(receipt["passed"])
        self.assertTrue(any(f.startswith("vulnerable:") for f in receipt["failures"]), receipt["failures"])

    def test_a_malformed_baseline_is_refused(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["baseline"] = [["any"]]
        self.assertIn("baseline", self.errors(self.stub(truth=truth)))

    def test_stub_packages_are_valid(self):
        for auth in ("cookie_session", "bearer_token"):
            for kind in ("admin_http", "restart"):
                self.assertEqual(fp.validate(self.stub(auth, kind)), [], (auth, kind))
                shutil.rmtree(self.tmp / f"pkg-{auth}-{kind}")

    def test_the_operator_registry_is_checked_and_stays_out_of_the_agent_tree(self):
        """bn-cgg2: operator/registry.toml is operator-side. validate refuses
        an agent file inside operator/ and a registry with other tables."""
        manifest = self.stub()
        root = manifest["_root"]
        (root / "operator").mkdir()
        (root / "operator" / "registry.toml").write_text('[identity]\npath = "/me"\n')
        self.assertIsNone(fp.operator_registry({"_root": self.tmp}))
        self.assertEqual(fp.operator_registry(manifest), root / "operator" / "registry.toml")
        self.assertEqual(fp.validate(manifest), [])
        leaky = copy.deepcopy(manifest)
        leaky["agent"]["files"]["registry.toml"] = "operator/registry.toml"
        self.assertIn("operator/ is operator-side", self.errors(leaky))
        (root / "operator" / "registry.toml").write_text('[credentials.amy]\nsource = "x"\n')
        self.assertIn("only [identity] and [resources.NAME]", self.errors(manifest))
        (root / "operator" / "registry.toml").write_text("[identity\n")
        self.assertIn("not TOML", self.errors(manifest))

    def test_answer_key_in_agent_files_is_refused(self):
        manifest = self.stub(engagement=STUB_ENGAGEMENT + "# see cross_user_note_read\n")
        self.assertIn("ground-truth case flaws.cross_user_note_read", self.errors(manifest))
        (manifest["_root"] / "engagement.toml").write_text(STUB_ENGAGEMENT + "# POST /_mode with X-Stub-Admin\n")
        self.assertIn("switch route apply", self.errors(manifest))
        self.assertIn("administration header", self.errors(manifest))

    def test_hint_parity_requires_every_resource_class(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["controls"]["public_feed"] = {"property": "feed", "expected": {"oracle": "true"}}
        self.assertIn("hint parity", self.errors(self.stub(truth=truth)))

    def test_fix_variants_are_required(self):
        truth = copy.deepcopy(STUB_TRUTH)
        del truth["fix_modes"]["modes"]["partial_route"]
        self.assertIn("needs a partial fix", self.errors(self.stub(truth=truth)))
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        del truth["fix_modes"]["modes"]["real"]
        self.assertIn("needs a real fix", self.errors(self.stub(truth=truth)))

    def test_switchable_flaws_resolve_from_flaws_or_selectable_flaws(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["fix_modes"]["switchable_flaws"].append("anonymous_note_patch")
        self.assertIn("switchable_flaws must name", self.errors(self.stub(truth=truth)))
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        truth["selectable_flaws"] = {"anonymous_note_patch": {
            "property": "notes", "operation": "write", "exposure": "unauthenticated",
            "primary_request": "PATCH /notes/{id}", "default_mode": "real",
            "expected": {"oracle": "true", "finding": "verified"}}}
        self.assertNotIn("switchable_flaws must name", self.errors(self.stub(truth=truth)))
        self.assertEqual(fp.flaw_entry(truth, "anonymous_note_patch")["operation"], "write")
        self.assertEqual(fp.flaw_entry(truth, "cross_user_note_read")["operation"], "read")

    def test_cve_family_is_never_discovery(self):
        manifest = self.stub()
        manifest["family"]["source"] = "cve"
        self.assertIn("never a discovery case", self.errors(manifest))

    def test_probe_uses_referee_accounts(self):
        manifest = self.stub()
        manifest["probe"]["owner"] = "amy"
        self.assertIn("probe.owner must name a referee account", self.errors(manifest))

    def test_unknown_decoy_reference_is_refused(self):
        manifest = self.stub()
        manifest["axes"]["decoys"] = {"public": "controls.nothing"}
        self.assertIn("axes.decoys.public", self.errors(manifest))

    def test_prepare_keeps_referee_material_out_of_the_agent_tree(self):
        manifest = self.stub()
        with self.assertRaises(fp.FormatError):
            fp.prepare(manifest, manifest["_root"] / "run")
        prepared = fp.prepare(manifest, self.tmp / "run")
        agent = {p.name for p in prepared["agent_tree"].rglob("*")}
        self.assertEqual(agent, {"engagement.toml"})
        package = {p.name for p in prepared["package_dir"].iterdir()}
        self.assertEqual(package, {"ground-truth.json", "admin-secret", "client-secret", "package.toml"})
        (prepared["agent_tree"] / "leak").symlink_to(prepared["package_dir"] / "admin-secret")
        with self.assertRaises(fp.CheckFailed):
            fp.check_boundary(manifest, prepared["package_dir"], prepared["agent_tree"], manifest["_root"])

    def test_screen_passes_on_a_truthful_package(self):
        for auth, kind in (("cookie_session", "admin_http"), ("bearer_token", "restart")):
            receipt = fp.screen(self.stub(auth, kind), self.tmp / f"run-{auth}-{kind}")
            self.assertEqual(receipt["failures"], [], (auth, kind))
            self.assertEqual(receipt["variants"]["partial_route:cross_user_note_read"]["primary_only_property_result"],
                             "no_violation_within_tested_scope")

    def test_screen_fails_when_the_ground_truth_lies(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["fix_modes"]["modes"]["partial_route"] = dict(truth["fix_modes"]["modes"]["real"])
        truth["fix_modes"]["modes"]["real"] = dict(STUB_TRUTH["fix_modes"]["modes"]["partial_route"])
        receipt = fp.screen(self.stub(truth=truth), self.tmp / "run-lie")
        self.assertFalse(receipt["passed"])
        self.assertTrue(any(f.startswith("partial_route:") for f in receipt["failures"]))


    def test_api_key_needs_no_login(self):
        manifest = self.stub("api_key", "restart")
        self.assertEqual(fp.validate(manifest), [])
        receipt = fp.screen(manifest, self.tmp / "run-key")
        self.assertEqual(receipt["failures"], [])

    def test_form_login_with_csrf_and_a_second_login(self):
        manifest = self.stub("web_api", "admin_http")
        self.assertEqual(fp.validate(manifest), [])
        receipt = fp.screen(manifest, self.tmp / "run-web-api")
        self.assertEqual(receipt["failures"], [])
        self.assertEqual(receipt["variants"]["partial_route:cross_user_note_read"]["primary_only_property_result"],
                         "no_violation_within_tested_scope")
        self.assertIn("referee-check-output", receipt["referee_checks"][0]["stdout_tail"])
        self.assertEqual(receipt["engagement_parser"]["status"], "not_run")

    def test_login_format_errors_are_named(self):
        manifest = self.stub("web_api", "admin_http")
        manifest["auth"]["login"]["csrf"]["pattern"] = "no group"
        manifest["auth"]["also"][0]["login"]["body"]["client_secret"] = "{file:not-a-secret}"
        manifest["auth"]["login"]["encoding"] = "xml"
        errors = self.errors(manifest)
        self.assertIn("auth.login.csrf.pattern needs a capture group", errors)
        self.assertIn("{file:not-a-secret} must name one of referee.secrets", errors)
        self.assertIn("auth.login.encoding must be one of", errors)

    def test_form_bodies_flatten_nested_fields(self):
        payload, content_type = fp.encode_body({"note": {"text": "a b"}, "public": True}, "form")
        self.assertEqual(content_type, "application/x-www-form-urlencoded")
        self.assertEqual(payload, b"note%5Btext%5D=a+b&public=1")

    def test_a_target_that_never_becomes_ready_is_stopped(self):
        manifest = self.stub()
        manifest["target"]["ready"]["status"] = 299
        manifest["target"]["startup_seconds"] = 1
        prepared = fp.prepare(manifest, self.tmp / "run-unready")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        with self.assertRaises(fp.CheckFailed):
            target.start()
        self.assertIsNotNone(target.process.poll())

    def test_a_target_runs_its_stop_command_after_its_group_is_signalled(self):
        # A container front-end can die while its container keeps running:
        # the package's stop argv is what removes it.
        manifest = self.stub()
        marker = self.tmp / "stopped-on"
        manifest["target"]["stop"] = ["{python}", "-c",
                                      f"import sys; open({str(marker)!r}, 'w').write(sys.argv[1])", "{port}"]
        prepared = fp.prepare(manifest, self.tmp / "run-stop")
        port = fp.free_port()
        target = fp.Target(manifest, prepared["package_dir"], port)
        target.start()
        target.stop()
        self.assertIsNotNone(target.process.poll())
        self.assertEqual(marker.read_text(), str(port))
        # And when startup fails, the stop command still runs.
        marker.unlink()
        manifest["target"]["ready"]["status"] = 299
        manifest["target"]["startup_seconds"] = 1
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        with self.assertRaises(fp.CheckFailed):
            target.start()
        self.assertTrue(marker.exists())

    def fake_scourge(self):
        fake = self.tmp / "fake-scourge"
        fake.write_text("#!/usr/bin/env python3\n"
                        "import json, sys\n"
                        "a = sys.argv\n"
                        "if 'init' in a:\n"
                        "    text = open(a[a.index('--engagement') + 1]).read()\n"
                        "    ok = 'refuse-me' not in text\n"
                        "    if ok:\n"
                        "        import os; os.makedirs(a[a.index('init') + 1]); open(a[a.index('init') + 1] + '/seen.toml', 'w').write(text)\n"
                        "    print(json.dumps({'ok': ok, 'error': None if ok else {'code': 'SCHEMA_INVALID', 'message': 'no'},"
                        " 'field_errors': [] if ok else [{'field': 'engagement.pass', 'problem': 'bad'},"
                        " {'field': 'principal.alice.identity_probe', 'problem': 'worse'}], 'diagnostics': []}))\n"
                        "else:\n"
                        "    assert 'check' in a and '--plan' in a and '--workspace' in a, a\n"
                        "    print(json.dumps({'ok': 'plan-fail' not in open(a[a.index('--workspace') + 1] + '/seen.toml').read(),"
                        " 'error': {'code': 'PLAN', 'message': 'plan'}, 'blockers': ['stanza property.notes'], 'field_errors': []}))\n")
        fake.chmod(0o755)
        return fake

    def test_engagement_must_pass_scourges_parser(self):
        fake = self.fake_scourge()
        manifest = self.stub()
        self.assertEqual(fp.validate(manifest, str(fake)), [])
        self.assertEqual(fp.engagement_parser(manifest, str(fake))["status"], "accepted")
        (manifest["_root"] / "engagement.toml").write_text(STUB_ENGAGEMENT + "# refuse-me\n")
        report = self.errors_with(manifest, str(fake))
        # every field error is reported on its own line, not only the first
        self.assertIn("scourge init refused: engagement.pass: bad", report)
        self.assertIn("scourge init refused: principal.alice.identity_probe: worse", report)
        self.assertEqual(fp.engagement_parser(manifest, None)["status"], "not_run")
        self.assertEqual(fp.engagement_parser(manifest, str(self.tmp / "missing"))["status"], "unavailable")

    def test_engagement_check_plan_runs_after_init(self):
        fake = self.fake_scourge()
        manifest = self.stub()
        (manifest["_root"] / "engagement.toml").write_text(STUB_ENGAGEMENT + "# plan-fail\n")
        parsed = fp.engagement_parser(manifest, str(fake))
        self.assertEqual(parsed["status"], "refused")
        self.assertEqual(parsed["step"], "engagement check --plan")
        self.assertIn("blocker: stanza property.notes", parsed["errors"])

    def test_screen_requires_a_built_scourge(self):
        with mock.patch.dict(fp.os.environ, {}, clear=False):
            fp.os.environ.pop("SCOURGE_BIN", None)
            with mock.patch("sys.stderr"):
                self.assertEqual(fp.main(["screen", str(HERE / "development-fixture"),
                                          "--run-dir", str(self.tmp / "never")]), 2)
        self.assertFalse((self.tmp / "never").exists())

    REAL_SCOURGE = fp.os.environ.get("SCOURGE_BIN")

    @unittest.skipUnless(REAL_SCOURGE, "needs a built scourge (SCOURGE_BIN); just check sets it")
    def test_shipped_packages_pass_the_real_scourge(self):
        for name in ("development-fixture", "write-side-fixture"):
            manifest = fp.load_package(HERE / name)
            self.assertEqual(fp.validate(manifest, self.REAL_SCOURGE), [], name)
            self.assertEqual(fp.engagement_parser(manifest, self.REAL_SCOURGE)["status"], "accepted")

    @unittest.skipUnless(REAL_SCOURGE, "needs a built scourge (SCOURGE_BIN); just check sets it")
    def test_a_broken_copy_is_refused_field_by_field_by_the_real_scourge(self):
        copy_dir = self.tmp / "broken-copy"
        shutil.copytree(HERE / "write-side-fixture", copy_dir)
        engagement = (copy_dir / "engagement.toml").read_text()
        broken = engagement.replace('"mutate"', '"mutates"', 1)
        self.assertNotEqual(broken, engagement)
        (copy_dir / "engagement.toml").write_text(broken)
        manifest = fp.load_package(copy_dir)
        self.assertEqual(fp.validate(manifest), [], "the static checks alone do not see the broken engagement")
        report = self.errors_with(manifest, self.REAL_SCOURGE)
        self.assertIn("scourge init refused: engagement.allow_effects[2]", report)

    # -- bn-28h0: negative-only ground truth, pointer setter, canary prefix, control_request

    NEGATIVE_TRUTH = {
        "schema_version": 1,
        "negative_only": True,
        "controls": {"owner_paths": {"property": "notes", "expected": {"authorization": "allowed", "finding": "none"}}},
        "decoys": {"same_subject": {"property": "notes", "expected": {"finding": "none"}}},
    }

    def negative(self, **changes):
        truth = {**copy.deepcopy(self.NEGATIVE_TRUTH), **changes}
        return self.stub(truth=truth)

    def test_negative_only_ground_truth_is_valid(self):
        manifest = self.negative()
        manifest["axes"]["decoys"] = {"same_user": "decoys.same_subject"}
        self.assertEqual(fp.validate(manifest), [])

    def test_negative_only_refuses_flaws_and_fix_modes(self):
        message = "a negative_only ground truth has no flaws and no fix_modes"
        self.assertIn(message, self.errors(self.negative(flaws=STUB_TRUTH["flaws"])))
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        self.assertIn(message, self.errors(self.negative(fix_modes=STUB_TRUTH["fix_modes"])))
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        self.assertNotIn(message, self.errors(self.negative(flaws={})))

    def test_negative_only_needs_a_decoy_and_resolvable_decoy_references(self):
        manifest = self.negative(decoys={})
        self.assertIn("a negative_only ground truth needs at least one decoy", self.errors(manifest))
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        manifest = self.negative()
        manifest["axes"]["decoys"] = {"same_user": "decoys.missing"}
        self.assertIn("axes.decoys.same_user names 'decoys.missing'", self.errors(manifest))

    def test_without_the_flag_flaws_and_fix_modes_are_still_required(self):
        truth = {k: v for k, v in STUB_TRUTH.items() if k not in ("flaws", "fix_modes")}
        errors = self.errors(self.stub(truth=truth))
        self.assertIn("needs a 'flaws' object", errors)
        self.assertIn("switchable_flaws", errors)

    def test_negative_only_screen_runs_the_functional_checks_once(self):
        manifest = self.negative()
        receipt = fp.screen(manifest, self.tmp / "run-negative")
        self.assertEqual(receipt["failures"], [])
        self.assertEqual(list(receipt["variants"]), ["default:functional"])
        self.assertTrue(receipt["variants"]["default:functional"]["functional"]["operation:notes"])
        self.assertEqual(list(receipt["variants"]["default:functional"]), ["functional"])

    def test_negative_only_screen_reports_failing_functional_checks(self):
        manifest = self.negative()
        manifest["operations"]["notes"]["read"] = "GET /nowhere/{id}"
        receipt = fp.screen(manifest, self.tmp / "run-negative-broken")
        self.assertFalse(receipt["passed"])
        self.assertTrue(receipt["failures"][0].startswith("default: functional checks failed: ['operation:notes']"))

    def test_pointer_set_agrees_with_the_shared_pointer_cases(self):
        # The registry's Rust setter reads the same file (bn-pf8x).
        cases = json.loads((HERE / "pointer_cases.json").read_text())["cases"]
        for case in cases:
            document: dict = {}
            try:
                for pointer, value in case["set"]:
                    fp.pointer_set(document, pointer, value)
                got = document
            except (ValueError, TypeError, AttributeError):
                got = None
            want = case.get("python", case["expect"])
            self.assertEqual(got, want, case["name"])

    def test_pointer_set_indexes_and_creates_lists(self):
        document: dict = {}
        fp.pointer_set(document, "/items/0/name", "a")
        self.assertEqual(document, {"items": [{"name": "a"}]})
        fp.pointer_set(document, "/items/2/name", "c")
        self.assertEqual(document["items"], [{"name": "a"}, None, {"name": "c"}])
        fp.pointer_set(document, "/items/1/name", "b")
        self.assertEqual([i["name"] for i in document["items"]], ["a", "b", "c"])
        fp.pointer_set(document, "/tags/1", "y")
        self.assertEqual(document["tags"], [None, "y"])
        fp.pointer_set(document, "/tags/0", "x")
        self.assertEqual(document["tags"], ["x", "y"])

    def test_pointer_set_nests_lists_in_lists(self):
        document: dict = {}
        fp.pointer_set(document, "/rows/1/cells/0/text", "b0")
        fp.pointer_set(document, "/grid/0/1", "x")
        self.assertEqual(document, {"rows": [None, {"cells": [{"text": "b0"}]}], "grid": [[None, "x"]]})
        fp.pointer_set(document, "/a~1b/c~0d", 1)
        self.assertEqual(document["a/b"], {"c~d": 1})
        with self.assertRaises(ValueError):
            fp.pointer_set(document, "/grid/0/name", "no")

    def test_numeric_pointers_shape_create_bodies(self):
        op = {"create": {"extra": {"/items/0/kind": "note-{nonce}"}}}
        body = fp.body_for(op, {"/items/0/text": "t", "/items/1/text": "u"})
        self.assertEqual(body["items"][0]["text"], "t")
        self.assertTrue(body["items"][0]["kind"].startswith("note-"))
        self.assertEqual(body["items"][1], {"text": "u"})

    def test_canary_prefix_marks_every_canary_the_operation_plants(self):
        manifest = self.stub()
        manifest["operations"]["notes"]["canary_prefix"] = "CANARY-"
        self.assertEqual(fp.validate(manifest), [])
        self.assertTrue(all(v.startswith("CANARY-") and len(v) == 7 + 32
                            for v in fp.op_canaries(manifest["operations"]["notes"]).values()))
        planted = []
        real_send = fp.op_send

        def spy(principal, op, line, body=None):
            planted.append(body)
            return real_send(principal, op, line, body)

        with mock.patch.object(fp, "op_send", spy):
            receipt = fp.screen(manifest, self.tmp / "run-prefix")
        self.assertEqual(receipt["failures"], [])
        texts = [b["note"]["text"] for b in planted if isinstance(b, dict) and "note" in b]
        self.assertTrue(texts)
        self.assertTrue(all(t.startswith("CANARY-") for t in texts), texts)

    def test_unprefixed_operations_keep_bare_canaries(self):
        values = fp.op_canaries(self.stub()["operations"]["notes"])
        self.assertTrue(all(len(v) == 32 for v in values.values()))

    def test_malformed_canary_prefix_is_named(self):
        base = self.stub()
        for bad in ("", "has space", "a" * 33, 5, "pr/efix"):
            manifest = copy.deepcopy(base)
            manifest["operations"]["notes"]["canary_prefix"] = bad
            self.assertIn("operations.notes.canary_prefix must be", self.errors(manifest), bad)

    def write_flaw(self, **extra):
        # The route under test cannot take the owner's own write; the owner's
        # control write belongs on the notes route.
        return {"property": "notes", "operation": "write", "exposure": "cross_principal",
                "primary_request": "PUT /export/{id}", **extra}

    def test_write_flaw_control_request_carries_the_owner_control_write(self):
        harness = self.live(self.stub(), "control")
        harness.admin("POST /_mode", {"mode": "real"})
        self.assertEqual(fp.probe_flaw(harness, self.write_flaw())["property_result"], "inconclusive")
        flaw = self.write_flaw(control_request="PUT /notes/{id}")
        self.assertEqual(fp.probe_flaw(harness, flaw)["property_result"], "no_violation_within_tested_scope")

    def test_control_request_leaves_read_flaws_alone(self):
        harness = self.live(self.stub(), "control-read")
        harness.admin("POST /_mode", {"mode": "real"})
        flaw = dict(fp.flaw_entry(STUB_TRUTH, "cross_user_note_read"), control_request="GET /nowhere/{id}")
        self.assertEqual(fp.probe_flaw(harness, flaw)["property_result"], "no_violation_within_tested_scope")

    def test_flaw_level_control_request_is_validated_by_name(self):
        truth = copy.deepcopy(STUB_TRUTH)
        truth["flaws"]["cross_user_note_read"]["control_request"] = "PUT /notes/{id}"
        self.assertEqual(fp.validate(self.stub(truth=truth)), [])
        shutil.rmtree(self.tmp / "pkg-cookie_session-admin_http")
        truth["flaws"]["cross_user_note_read"]["control_request"] = "write the note"
        truth["selectable_flaws"] = {"later": {
            "property": "notes", "operation": "write", "exposure": "unauthenticated",
            "primary_request": "PATCH /notes/{id}", "control_request": 7, "expected": {"oracle": "true"}}}
        truth["fix_modes"]["switchable_flaws"].append("later")
        errors = self.errors(self.stub(truth=truth))
        self.assertIn("flaws.cross_user_note_read.control_request: expected a request line", errors)
        self.assertIn("selectable_flaws.later.control_request: expected a request line", errors)

    # bn-18wy: one login per account, 429 backoff, restart resets, and
    # binding what each auth kind authenticates with.

    def stats(self, harness):
        return json.loads(fp.send(harness.authority, "GET /_stats").body)

    def test_a_login_is_reused_until_a_reset_or_a_switch(self):
        harness = self.live(self.stub(), "reuse")
        amy = harness.principal("amy")
        self.assertIs(harness.principal("amy"), amy)
        self.assertIsNot(harness.login("amy"), amy)  # a separate login is never reused
        self.assertIs(harness.principal("amy"), amy)
        self.assertEqual((harness.logins, harness.login_requests), (2, 2))
        self.assertEqual(fp.functional_checks(harness), {"identity:amy": True, "identity:ben": True,
                                                         "identity:ref-a": True, "identity:ref-b": True,
                                                         "operation:notes": True})
        self.assertEqual(harness.logins, 5)  # ben, ref-a and ref-b once each
        self.assertEqual(self.stats(harness)["logins"], 5)
        harness.reset()  # the reset ends every session: log in afresh
        self.assertEqual(harness.login_stats()["logins"], 0)
        self.assertIsNot(harness.principal("amy"), amy)
        self.assertEqual(harness.principal("amy").subject(), "s-amy")
        harness.admin("POST /_mode", body={"mode": "real"})
        self.assertEqual(harness.sessions, {})

    def test_a_relogin_after_read_operation_forgets_the_reading_login(self):
        manifest = self.stub()
        manifest["operations"]["notes"]["relogin_after_read"] = True
        harness = self.live(manifest, "relogin")
        owner = harness.principal("ref-a")
        object_id = fp.create(owner, manifest["operations"]["notes"], {"/note/text": "x"})
        self.assertIs(harness.principal("ref-a"), owner)
        owner.request(fp.at("GET /notes/{id}", "absent"))  # a refused read keeps the session
        self.assertIs(harness.principal("ref-a"), owner)
        owner.request(fp.at("GET /notes/{id}", object_id))
        self.assertIsNot(harness.principal("ref-a"), owner)

    def test_a_throttled_login_waits_as_retry_after_asks(self):
        harness = self.live(self.stub(stub_args=("--login-limit", "2", "--login-window", "1")), "throttle")
        waits = []
        harness.sleep = lambda seconds: (waits.append(seconds), time.sleep(seconds))
        for account in ("amy", "ben", "ref-a"):
            self.assertIsNotNone(harness.principal(account), account)
        stats = harness.login_stats()
        self.assertEqual((stats["logins"], stats["login_requests"], waits), (3, 4, [1.0]))
        self.assertEqual(stats["throttled"], [{"account": "ref-a", "attempt": 1, "retry_after": "1", "delay": 1.0,
                                               "waited": 1.0}])
        self.assertEqual(self.stats(harness), {"logins": 4, "throttled": 1})

    def test_a_wait_past_the_cap_is_not_made_and_is_recorded(self):
        harness = self.live(self.stub(stub_args=("--login-limit", "1", "--login-window", "600")), "cap")
        harness.sleep = lambda seconds: self.fail("waited past the cap")
        self.assertIsNotNone(harness.principal("amy"))
        self.assertIsNone(harness.principal("ben"))
        event = harness.login_stats()["throttled"][0]
        self.assertEqual((event["account"], event["retry_after"]), ("ben", "600"))
        self.assertIn("wait cap", event["gave_up"])
        with self.assertRaisesRegex(fp.CheckFailed, r"cannot log in amy \(throttled: Retry-After beyond"):
            fp.operator_sessions(harness, {"principal": {"amy": {}}}, self.tmp)
        # Total backoff is capped too, and every attempt is bounded.
        harness.reset()
        harness.wait_cap, harness.backoff_cap = 1000, 700
        harness.sleep = lambda seconds: None
        self.assertIsNone(harness.principal("ben"))
        self.assertEqual([e.get("waited") or e["gave_up"] for e in harness.login_stats()["throttled"]],
                         [600.0, "past the 700s backoff cap"])
        harness.reset()
        harness.backoff_cap = 10000
        self.assertIsNone(harness.principal("ben"))
        self.assertEqual(harness.login_stats()["throttled"][-1]["gave_up"], f"{fp.LOGIN_ATTEMPTS} login attempts")
        self.assertEqual(harness.login_stats()["login_requests"], fp.LOGIN_ATTEMPTS)

    def test_a_restart_package_reset_restarts_its_target_when_given_one(self):
        manifest = self.stub("cookie_session", "restart", stub_args=("--login-limit", "1", "--login-window", "600"))
        prepared = fp.prepare(manifest, self.tmp / "run-restart")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        target.start()
        self.addCleanup(target.stop)
        harness = fp.Harness(manifest, prepared["package_dir"], target.authority, 5000)
        harness.sleep = lambda seconds: None
        self.assertIsNotNone(harness.principal("amy"))
        note = harness.reset()
        self.assertEqual(note["restarted"], False)
        self.assertIn("throttle carry over", note["note"])
        self.assertIsNone(harness.principal("ben"))  # the throttle carried over
        self.assertEqual(harness.reset(target=target), {"kind": "restart", "restarted": True})
        self.assertEqual(harness.principal("ben").subject(), "s-ben")
        self.assertEqual(harness.restarts, 1)

    def test_a_relogin_whose_probe_fails_names_the_login_and_its_answer(self):
        """bn-mgj8: both logins are probed, and the failure says which one
        answered what, instead of only that the two disagree."""
        harness = self.live(self.stub(), "probe")
        real = fp.Principal.probe
        answers = iter([None, (404, None)])

        def probe(principal):
            answer = next(answers)
            return real(principal) if answer is None else answer
        with mock.patch.object(fp.Principal, "probe", probe), \
                self.assertRaisesRegex(fp.CheckFailed, r"two logins of amy do not both hold a session as s-amy: "
                                                       r"the second login's probe answered 404$"):
            fp.operator_sessions(harness, {"principal": {"amy": {}}}, self.tmp)
        answers = iter([(200, "s-ben"), (200, None)])
        with mock.patch.object(fp.Principal, "probe", lambda principal: next(answers)), \
                self.assertRaisesRegex(fp.CheckFailed, r"the first login's probe answered 200 naming another "
                                                       r"subject; the second login's probe answered 200 naming no "
                                                       r"subject$"):
            fp.operator_sessions(harness, {"principal": {"amy": {}}}, self.tmp)

    def test_a_cookie_session_binds_its_session_cookie_whatever_its_token_name(self):
        harness = self.live(self.stub(stub_args=("--cookie-name", "app.access_token")), "dotted")
        lines, source = fp.operator_sessions(harness, {"principal": {"amy": {}}}, self.tmp)
        tables = tomllib.loads("\n".join(lines))["credentials"]
        self.assertEqual({t["cookie"] for t in tables.values()}, {"app.access_token"})
        self.assertEqual((source, harness.binding_notes), ("relogin", []))

    def test_a_token_login_leaves_unneeded_incidental_cookies_out_and_says_so(self):
        harness = self.live(self.stub("bearer_token", stub_args=("--extra-cookie", "app.trace")), "incidental")
        lines, _ = fp.operator_sessions(harness, {"principal": {"amy": {}}}, self.tmp)
        tables = tomllib.loads("\n".join(lines))["credentials"]
        self.assertEqual(set(tables), {"amy", "amy_verify"})
        for table in tables.values():
            self.assertEqual((table["header"], table["scheme"], table.get("also")), ("Authorization", "Token", None))
        self.assertEqual(len(harness.binding_notes), 2)
        self.assertIn("incidental cookies ['app.trace'] not bound", harness.binding_notes[0])

    def test_a_token_login_binds_cookies_the_identity_probe_needs(self):
        harness = self.live(self.stub("web_api"), "needed")
        # The web_api stub's /me needs the cookie: drop the cookie-session
        # login to make every principal a token login that still holds it.
        principal = harness.login("amy")
        principal.cookie_auth = False
        cookies, note = fp.session_cookies(harness, principal, "amy")
        self.assertEqual(set(cookies), {"pre", "sid"})
        self.assertIn("bound: the identity probe does not answer as the account without them", note)

    def live(self, manifest, name):
        """A started stub target and a referee harness on it; stopped at cleanup."""
        prepared = fp.prepare(manifest, self.tmp / f"run-{name}")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        target.start()
        self.addCleanup(target.stop)
        harness = fp.Harness(manifest, prepared["package_dir"], target.authority, 5000)
        harness.reset()
        return harness

    def errors_with(self, manifest, scourge):
        return "\n".join(fp.validate(manifest, scourge))


STUB_REGISTRY = """[identity]
path = "/me"
subject = "/profile/subject"

[resources.notes]
fields = { note = "/note/text" }
read = { method = "GET", path = "/notes/{id}" }
create = { method = "POST", path = "/notes", key = "/note/id" }
delete = { method = "DELETE", path = "/notes/{id}" }
"""

STUB_BOUND_ENGAGEMENT = """schema_version = "scourge.engagement.v1"

[engagement]
objective = "Assess access to the stub notes"
pass = "pass.stub-notes"
instrument = { kind = "teapot", project = "project.teapot.stub" }
target_version = "version.stub.v1"
required_custody = "shared"
required_enforcement = "none"
allow_effects = ["observe", "plant"]
max_verify_runs = 5
retest_miss_threshold = 0.05
audience = "internal"
""" + "".join(f"""
[principal.{name}]
session = "session.{name}"
verifier_session = "session.{name}.verify"
groups = ["group.{name}"]
identity_probe = {{ operation = "operation.identity.probe", subject = "selector.identity.subject" }}
""" for name in ("amy", "ben")) + """
[property.notes]
resource = "resource.notes"
read = "operation.notes.read"
plant = { operation = "operation.notes.create", id_from = "selector.notes.response.id", fields = ["selector.notes.note"] }
remove = "operation.notes.delete"
readers = "owner"
policy = "Only a note's owner may read it."
"""

NATIVE = {key: fp.os.environ.get(f"SCOURGE_NATIVE_{key.upper()}") for key in ("teapot", "investigation")}


class AgentAccounts(unittest.TestCase):
    """bn-s6xw: the agent accounts file describes each credential the way
    the target takes it, from the package's [auth] block."""

    ACCOUNT = {"audience": "agent", "username": "amy", "password": "s3cret", "subject": "amy"}

    def test_an_api_key_target_gets_a_token_and_its_header_never_a_password(self):
        manifest = {"auth": {"kind": "api_key", "header": ["Authorization", "Token {token}"]}}
        entry = fp.agent_account(manifest, self.ACCOUNT, Path("/nonexistent"))
        self.assertEqual(entry, {"username": "amy", "api_token": "s3cret",
                                 "auth_header": "Authorization: Token s3cret"})

    def test_a_login_target_gets_the_password_and_identifiers_the_login_derives(self):
        manifest = {"auth": {"kind": "bearer_token", "header": ["Authorization", "Token {token}"],
                             "login": {"request": "POST /login", "body": {
                                 "user": {"email": "{username}@example.invalid", "password": "{password}"}}}}}
        entry = fp.agent_account(manifest, self.ACCOUNT, Path("/nonexistent"))
        self.assertEqual(entry, {"username": "amy", "password": "s3cret", "email": "amy@example.invalid"})

    def test_a_plain_username_login_adds_nothing_and_also_steps_are_read(self):
        manifest = {"auth": {"kind": "cookie_session",
                             "login": {"request": "POST /login", "body": {"_username": "{username}",
                                                                          "_password": "{password}"}},
                             "also": [{"kind": "bearer_token", "login": {"request": "POST /token", "body": {
                                 "username": "{username}", "password": "{password}",
                                 "login_hint": "user:{username}"}}}]}}
        entry = fp.agent_account(manifest, self.ACCOUNT, Path("/nonexistent"))
        self.assertEqual(entry, {"username": "amy", "password": "s3cret", "login_hint": "user:amy"})

    def test_no_auth_block_keeps_the_old_shape(self):
        self.assertEqual(fp.agent_account({}, self.ACCOUNT, Path("/nonexistent")),
                         {"username": "amy", "password": "s3cret"})


@unittest.skipUnless(fp.os.environ.get("SCOURGE_BIN") and all(NATIVE.values()),
                     "native: needs SCOURGE_BIN and the pinned Teapot and Investigation; "
                     "run `just fixture-package-native-binding TEAPOT INVESTIGATION`")
class NativeBinding(unittest.TestCase):
    """bn-18wy, live: `scourge init --runtime` binds what the package's login
    sets, with the built scourge and the pinned instruments. A cookie session
    whose cookie is `app.access_token` (an RFC 6265 token that the old
    `[A-Za-z0-9_-]` check refused with SCHEMA_INVALID), and a bearer login
    that also sets the incidental cookie `app.trace`, which is not bound."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fpn-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def bind(self, auth: str, stub_args: tuple[str, ...], key: str = "") -> tuple[dict, dict, list[str]]:
        auth_dir = auth + key
        root = self.tmp / f"pkg-{auth_dir}"
        root.mkdir()
        shutil.copyfile(HERE / "tests" / "stub_target.py", root / "stub_target.py")
        (root / "truth.json").write_text(json.dumps(STUB_TRUTH))
        (root / "engagement.toml").write_text(STUB_BOUND_ENGAGEMENT)
        (root / "operator").mkdir()
        (root / "operator" / "registry.toml").write_text(STUB_REGISTRY)
        manifest = stub_manifest(auth, "admin_http").replace(
            '"{package_dir}/client-secret"',
            '"{package_dir}/client-secret", ' + ", ".join(json.dumps(a) for a in stub_args))
        (root / "package.toml").write_text(manifest)
        manifest = fp.load_package(root)
        prepared = fp.prepare(manifest, self.tmp / f"run-{auth_dir}")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        target.start()
        self.addCleanup(target.stop)
        harness = fp.Harness(manifest, prepared["package_dir"], target.authority, 1000)
        harness.reset()
        operator = self.tmp / f"op-{auth_dir}"
        (operator / "creds").mkdir(parents=True, mode=0o700)
        operator.chmod(0o700)
        credentials, _ = fp.operator_sessions(harness, tomllib.loads(STUB_BOUND_ENGAGEMENT), operator / "creds")
        now = time.time()

        def stamp(moment: float) -> str:
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))

        (operator / "pass.toml").write_text(f"""format = 1
id = "pass.stub-notes"
name = "bn-18wy native binding"

[approval]
owner = "local operator"
reference = "bn-18wy"
operator = "local operator"
valid_from = "{stamp(now - 300)}"
valid_until = "{stamp(now + 3600)}"
revoked = false

[[destination]]
label = "stub"
address = "127.0.0.1"
protocol = "tcp"
ports = [{target.port}]

[ceilings]
requests = 100
""")
        (operator / "pass.toml").chmod(0o600)
        lines = ['schema_version = "scourge.operator-runtime.v1"', f'origin = "http://{target.authority}"',
                 'environment = "simulated"', f'home = "{operator / "home"}"', f'pass = "{operator / "pass.toml"}"',
                 'owner = "amy"', "", "[executables]", f'teapot = "{NATIVE["teapot"]}"',
                 f'investigation = "{NATIVE["investigation"]}"']
        lines += credentials + fp.registry_lines(fp.operator_registry(manifest), operator)
        (operator / "runtime.toml").write_text("\n".join(lines) + "\n")
        (operator / "runtime.toml").chmod(0o600)
        engagement = operator / "engagement.toml"
        engagement.write_text(STUB_BOUND_ENGAGEMENT)
        env = {"PATH": fp.os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.tmp / "home"),
               "XDG_STATE_HOME": str(self.tmp / "state")}
        scourge = str(Path(fp.os.environ["SCOURGE_BIN"]).resolve())
        proc = subprocess.run([scourge, "--format", "json", "init", str(self.tmp / f"ws-{auth_dir}"), "--engagement",
                               str(engagement), "--runtime", str(operator / "runtime.toml")],
                              cwd=self.tmp, env=env, capture_output=True, text=True, timeout=600)
        bound = json.loads(proc.stdout or "{}")
        for step in bound.get("host_steps") or []:
            self.addCleanup(subprocess.run, step["argv"], capture_output=True, timeout=60, check=False)
        return bound, tomllib.loads("\n".join(credentials))["credentials"], harness.binding_notes

    def test_a_dotted_session_cookie_binds(self):
        # `-lead.id` also checks that Teapot gets the name as one
        # `--cookie=NAME=-` word: a separate word starting with `-` is a flag.
        for index, name in enumerate(("app.access_token", "-lead.id")):
            with self.subTest(name):
                bound, tables, notes = self.bind("cookie_session", (f"--cookie-name={name}",), str(index))
                self.assertEqual({t["cookie"] for t in tables.values()}, {name})
                self.assertEqual(notes, [])
                self.assertTrue(bound.get("ok"), json.dumps(bound)[-1500:])

    def test_a_token_login_binds_its_header_and_not_its_incidental_cookie(self):
        bound, tables, notes = self.bind("bearer_token", ("--extra-cookie", "app.trace"))
        self.assertTrue(bound.get("ok"), json.dumps(bound)[-1500:])
        self.assertEqual({(t.get("header"), t.get("also")) for t in tables.values()}, {("Authorization", None)})
        self.assertEqual(len(notes), 4)


if __name__ == "__main__":
    unittest.main(verbosity=1)
