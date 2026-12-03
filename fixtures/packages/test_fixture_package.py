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
    start = '["{python}", "-I", "{package}/stub_target.py", "--port", "{port}", "--auth", "%s", "--secret-file", "{package_dir}/admin-secret"]' % (
        "bearer" if auth == "bearer_token" else "cookie")
    if kind == "admin_http":
        switches = ('kind = "admin_http"\napply = "POST /_mode"\nbody = { mode = "{mode}" }\nreset = "POST /_reset"\n'
                    'secret = "admin-secret"\nsecret_header = "X-Stub-Admin"\n')
    else:
        switches = 'kind = "restart"\n' + "".join(
            f'[switches.variants.{m}]\nstart = {start[:-1]}, "--mode", "{m}"]\n'
            for m in ("vulnerable", "real", "partial_route", "broken_login"))
    auth_block = ('kind = "bearer_token"\nheader = ["Authorization", "Token {token}"]\n'
                  'login = { request = "POST /login", body = { username = "{username}", password = "{password}" }, token_from = "/user/token" }\n'
                  if auth == "bearer_token" else
                  'kind = "cookie_session"\nlogin = { request = "POST /login", body = { username = "{username}", password = "{password}" } }\n')
    return f'''schema_version = "scourge.fixture-package.v1"
[family]
id = "stub-notes"
source = "mutation"
corpus = "development"
tracks = ["discovery", "fix_verification"]
[axes]
authentication = "{auth}"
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
secrets = ["admin-secret"]
[switches]
{switches}
[auth]
{auth_block}identity = {{ request = "GET /me", subject = "/profile/subject" }}
{accounts}
[probe]
owner = "ref-a"
other = "ref-b"
[operations.notes]
create = {{ request = "POST /notes", id_from = "/note/id" }}
read = "GET /notes/{{id}}"
write = "PUT /notes/{{id}}"
remove = "DELETE /notes/{{id}}"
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
        self.assertEqual(package, {"ground-truth.json", "admin-secret", "package.toml"})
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


if __name__ == "__main__":
    unittest.main(verbosity=1)
