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

    def test_stub_packages_are_valid(self):
        for auth in ("cookie_session", "bearer_token"):
            for kind in ("admin_http", "restart"):
                self.assertEqual(fp.validate(self.stub(auth, kind)), [], (auth, kind))
                shutil.rmtree(self.tmp / f"pkg-{auth}-{kind}")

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

    def test_engagement_must_pass_scourges_parser(self):
        fake = self.tmp / "fake-scourge"
        fake.write_text("#!/usr/bin/env python3\n"
                        "import json, sys\n"
                        "text = open(sys.argv[sys.argv.index('--engagement') + 1]).read()\n"
                        "ok = 'refuse-me' not in text\n"
                        "print(json.dumps({'ok': ok, 'error': None if ok else {'code': 'SCHEMA_INVALID', 'message': 'no'},"
                        " 'diagnostics': []}))\n")
        fake.chmod(0o755)
        manifest = self.stub()
        self.assertEqual(fp.validate(manifest, str(fake)), [])
        self.assertEqual(fp.engagement_parser(manifest, str(fake))["status"], "accepted")
        (manifest["_root"] / "engagement.toml").write_text(STUB_ENGAGEMENT + "# refuse-me\n")
        self.assertIn("parser says refused: SCHEMA_INVALID", self.errors_with(manifest, str(fake)))
        self.assertEqual(fp.engagement_parser(manifest, None)["status"], "not_run")
        self.assertEqual(fp.engagement_parser(manifest, str(self.tmp / "missing"))["status"], "unavailable")

    def errors_with(self, manifest, scourge):
        return "\n".join(fp.validate(manifest, scourge))


if __name__ == "__main__":
    unittest.main(verbosity=1)
