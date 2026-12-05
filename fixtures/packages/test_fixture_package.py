#!/usr/bin/env python3
"""Offline tests for the fixture package format: the validator on the
development package and on broken variants, the agent/referee boundary, and
the live screen of a stub target over loopback in both switch kinds."""

import copy
import json
import shutil
import sys
import tempfile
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

    def stub(self, auth="cookie_session", kind="admin_http", truth=None, engagement=STUB_ENGAGEMENT):
        root = self.tmp / f"pkg-{auth}-{kind}"
        root.mkdir()
        shutil.copyfile(HERE / "tests" / "stub_target.py", root / "stub_target.py")
        (root / "truth.json").write_text(json.dumps(truth or STUB_TRUTH))
        (root / "engagement.toml").write_text(engagement)
        (root / "package.toml").write_text(stub_manifest(auth, kind))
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


if __name__ == "__main__":
    unittest.main(verbosity=1)
