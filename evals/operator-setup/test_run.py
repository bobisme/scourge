#!/usr/bin/env python3
"""Offline checks for the operator setup runner and every committed record.

The agent operator is tested without a model endpoint: stand-in `pi` and
`claude` executables print each host's stream format while really running
their steps inside the M1.9 bubblewrap jail, and a stand-in `scourge` on the
runner's side answers draft, add and check the way the real one does. So the
jail, the shim and relay, the call accounting, the edits, the final check, the
isolation and boundary audits and the token audit all run for real."""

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
spec = importlib.util.spec_from_file_location("operator_setup", HERE / "run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
hosts = run.hosts

LEDGER = HERE / "ledger.jsonl"
FAKE_TOKEN = "fake-oauth-token-" + "q9" * 20
REFERENCE = {"engagement": {"target_version": "version.fake.v1", "pass": "pass.fake"},
             "principal": {"alice": {}}, "property": {"orders": {"readers": "owner"}}}


def records():
    return [json.loads(line) for line in LEDGER.read_text().splitlines() if line.strip()]


# A stand-in for both hosts: runs STEPS with bash in its working directory and
# prints the events its host would print.
FAKE_HOST = r'''#!/usr/bin/python3 -I
import json, os, subprocess, sys
HOST = %(host)r
STEPS = %(steps)r
argv = sys.argv[1:]
def out(e):
    print(json.dumps(e), flush=True)
def flag(name):
    return argv[argv.index(name) + 1] if name in argv else None
def run(cmd):
    p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    return p.stdout + p.stderr, p.returncode
tools = flag("--tools").split(",")
if HOST == "pi":
    out({"type": "message_end", "message": {"role": "system", "content": "", "sections": {
        "tools": "".join("- %%s: x\n" %% t for t in tools)}}})
    for i, step in enumerate(STEPS):
        args = {"command": step}
        out({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "toolUse",
             "usage": {"input": 100, "output": 10, "cost": {"total": 0.0}}}})
        out({"type": "tool_execution_start", "toolCallId": "c%%d" %% i, "toolName": "bash", "args": args})
        text, code = run(step)
        out({"type": "tool_execution_end", "toolCallId": "c%%d" %% i, "toolName": "bash",
             "result": {"content": [{"type": "text", "text": text}], "structuredContent": {"exit_code": code}}, "isError": code != 0})
    final = {"role": "assistant", "content": [{"type": "text", "text": "FINAL"}], "usage": {"input": 5, "output": 5}, "stopReason": "stop"}
    out({"type": "message_end", "message": final})
    out({"type": "agent_end", "messages": [final]})
else:
    out({"type": "system", "subtype": "init", "cwd": os.getcwd(), "tools": tools, "mcp_servers": [], "slash_commands": [],
         "skills": [], "plugins": [], "memory_paths": None, "analytics_disabled": True,
         "permissionMode": flag("--permission-mode"), "model": flag("--model"), "additional_directories": []})
    for i, step in enumerate(STEPS):
        text, code = run(step)
        out({"type": "assistant", "message": {"id": "m%%d" %% i, "content": [{"type": "tool_use", "id": "t%%d" %% i,
             "name": "Bash", "input": {"command": step}}], "usage": {"input_tokens": 100, "output_tokens": 10}}})
        out({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t%%d" %% i, "content": text,
             "is_error": code != 0}]}})
    out({"type": "result", "subtype": "success", "is_error": False, "num_turns": len(STEPS), "result": "FINAL",
         "total_cost_usd": 0.01, "usage": {"input_tokens": 1000, "output_tokens": 70}})
'''

# A stand-in for the runner's scourge: the draft names an extra field on
# orders; add refuses a declaration with no target_version; check names the
# stanza while the extra field is still there.
FAKE_SCOURGE = r'''#!/usr/bin/python3 -I
import json, os, sys
argv = sys.argv[1:]
state = os.path.join(os.environ["XDG_STATE_HOME"], "fake.json")
added = json.load(open(state)) if os.path.exists(state) else {}
def reply(code=0, **fields):
    if "json" in argv:
        print(json.dumps({"ok": code == 0, "error": None, **fields}))
    else:  # text, as on a pipe
        print(" ".join(f"{k} {v}" for k, v in fields.items() if isinstance(v, str)))
    json.dump(added, open(state, "w"))
    sys.exit(code)
def opt(name):
    return argv[argv.index(name) + 1] if name in argv else None
if "--workspace" not in argv:
    print(json.dumps({"ok": False, "error": {"code": "WORKSPACE_REQUIRED", "message": "no workspace"}})); sys.exit(2)
words = [w for i, w in enumerate(argv) if not w.startswith("-") and argv[i - 1] not in ("--workspace", "--engagement", "--format", "--name")]
DRAFT = ('schema_version = "scourge.engagement.v1"\n\n[engagement]\npass = "pass.fake"\n\n'
         '[property.orders]\nresource = "resource.orders"\n'
         'plant = { operation = "operation.orders.create", fields = ["selector.orders.note", "selector.orders.detail"] }\n')
if words[:1] == ["where"]:  # names the host workspace, as scourge's suggested commands do
    ws = opt("--workspace")
    sys.stderr.write(f"note: try scourge --workspace {ws} status\n")
    if "json" in argv:
        print(json.dumps({"ok": True, "error": None, "workspace": ws, "hint": f"scourge --workspace {ws} status"}))
    else:
        print(f"workspace {ws}")
    sys.exit(0)
if words[:1] == ["status"]:
    reply(result="bound", engagement=opt("--engagement"))
if words[:2] == ["engagement", "draft"] and added and "--engagement" not in argv:
    print(json.dumps({"ok": False, "error": {"code": "ENGAGEMENT_REQUIRED", "message": "select one"}})); sys.exit(2)
if words[:2] == ["engagement", "draft"]:
    reply(result="engagement-drafted", engagement="operator-seed",
          draft={"toml": DRAFT, "missing": ["engagement.target_version"], "unset_rules": ["property.orders.readers"]})
if words[:2] == ["engagement", "add"]:
    text = open(words[2]).read()
    if "target_version" not in text:
        print(json.dumps({"ok": False, "result": None, "error": {"code": "SCHEMA_INVALID", "message": "target_version"}})
              if "json" in argv else "error SCHEMA_INVALID")
        sys.exit(2)
    added[opt("--name")] = text
    reply(result="bound", engagement="operator-seed", verifier_runtime={"status": "bound"})
if words[:2] == ["engagement", "check"]:
    name = opt("--engagement")
    unusable = ([{"stanza": "property.orders", "reason": "unregistered-field", "code": "CAPABILITY_UNAVAILABLE"}]
                if "selector.orders.detail" in added.get(name, "") else [])
    if "--plan" in argv:
        reply(result="planned", engagement=name, check={"plan": {"unusable": unusable}})
    reply(result="failed" if unusable else "passed", engagement=name or "operator-seed",
          check={"unusable": unusable, "cleanup": "complete"})
print("usage: scourge engagement draft|add|check"); sys.exit(0)
'''

# The steps a competent operator takes, as shell commands inside the jail.
AGENT_STEPS = [
    "scourge help engagement",
    "scourge --format json engagement draft --from-teapot > draft.json",
    "python3 -c \"import json; d = json.load(open('draft.json'))['draft']; "
    "open('mine.toml', 'w').write(d['toml'])\"",
    "scourge --format json engagement add mine.toml --name first",  # refused: no target_version
    "sed -i 's/^\\[engagement\\]$/[engagement]\\ntarget_version = \"version.fake.v1\"/' mine.toml",
    "sed -i 's/^\\[property.orders\\]$/[property.orders]\\nreaders = \"owner\"/' mine.toml",
    "scourge --format json engagement add mine.toml --name second",
    "scourge --format json --engagement second engagement check --plan",
    "sed -i 's/, \"selector.orders.detail\"//' mine.toml",
    "scourge --format json engagement add ./mine.toml --name third",
    "scourge --format json --engagement third engagement check",
]


class AgentOperator(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="osu-test-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.scourge = self.base / "fake-scourge"
        self.scourge.write_text(FAKE_SCOURGE)
        self.scourge.chmod(0o755)

    def session(self, host: str, steps: list[str], *, token: bool = False, private=()):
        root = self.base / f"root-{host}"
        root.mkdir()
        binary = self.base / f"fake-{host}"
        binary.write_text(FAKE_HOST % {"host": host, "steps": steps})
        binary.chmod(0o755)
        op = run.Operator(self.scourge, Path("/usr/bin/true"), Path("/usr/bin/false"), root,
                          env={"PATH": "/usr/bin:/bin", "XDG_STATE_HOME": str(root / "state")})
        spec = hosts.AgentSpec(host, "fake/model:low" if host == "pi" else "fake-model", binary)
        command = ["printf", "%s\\n", FAKE_TOKEN] if token else None
        check, bound, agent = run.agent_setup(op, spec, REFERENCE, root, root / "evidence", budget=120,
                                              token_command=command, private=list(private), seed="operator-seed")
        args = SimpleNamespace(scourge=self.scourge, teapot=Path("/usr/bin/true"), investigation=Path("/usr/bin/false"))
        record = run.assemble(op, args, "fake-fixture", "2026-12-04T00:00:00Z", 0.0, agent["setup_wall_ms"], check,
                              bound, agent)
        return record, root

    def test_a_pi_agent_reaches_a_passing_check_through_the_shim_and_is_recorded(self):
        record, root = self.session("pi", AGENT_STEPS)
        self.assertEqual(run.validate(record), [])
        self.assertEqual(record["outcome"], "passed")
        self.assertEqual(record["check"]["engagement"], "third")
        self.assertEqual(record["verifier_runtime"], "bound")
        op = record["operator"]
        self.assertEqual((op["kind"], op["host"], op["model"]), ("agent", "pi", "fake/model:low"))
        self.assertEqual(op["invalid"], [])
        steps = [c["step"] for c in record["calls"]]
        self.assertEqual(steps, ["help-engagement", "draft", "add", "add", "check-plan", "add", "check",
                                 "referee-draft"])
        self.assertEqual(record["calls"][-1]["argv"][1:7], ["--format", "json", "--workspace", "$ROOT/workspace",
                                                            "--engagement", "operator-seed"])
        # The relay put the bound workspace on every call; the agent named none.
        self.assertTrue(all(c["argv"][1:3] == ["--workspace", "$ROOT/workspace"] for c in record["calls"]
                            if c["phase"] == "setup"))
        # The refused add and the stanza check named are errors on their calls.
        self.assertEqual([(e["kind"], e["code"], record["calls"][e["call"]]["step"]) for e in record["errors"]],
                         [("exit", "SCHEMA_INVALID", "add"), ("unusable", "CAPABILITY_UNAVAILABLE", "check-plan")])
        # Edits: the final engagement against the first draft, with the draft's reasons.
        self.assertEqual(sorted((e["stanza"], e["field"], e["reason"]) for e in record["edits"]),
                         [("engagement", "target_version", "missing"),
                          ("property.orders", "plant.fields", "unregistered-field"),
                          ("property.orders", "readers", "unset-rule")])
        self.assertEqual(record["summary"]["setup_calls"], 7)
        self.assertEqual(op["session"]["tool_calls"], len(AGENT_STEPS))
        self.assertEqual(op["token_audit"]["audited"], False)
        evidence = root / "evidence"
        self.assertTrue((evidence / "host" / "transcript.jsonl").is_file())
        self.assertIn("version.fake.v1", (evidence / "prompt.txt").read_text())
        self.assertTrue((evidence / "operator-files" / "mine.toml").is_file())

    def test_an_agent_that_asks_for_text_is_resolved_by_the_operator_after_the_session(self):
        steps = [s.replace("--format json ", "") for s in AGENT_STEPS]
        steps[1] = "scourge engagement draft --from-teapot --format json > draft.json"  # the TOML needs JSON here
        record, _ = self.session("pi", steps)
        self.assertEqual(run.validate(record), [])
        self.assertEqual(record["outcome"], "passed")
        teardown = [c["step"] for c in record["calls"] if c["phase"] == "teardown"]
        self.assertEqual(teardown, ["referee-draft", "referee-check", "referee-status"])
        final = record["operator"]["final_engagement"]
        self.assertEqual((final["name"], final["added_by_agent"], final["check_source"]), ("third", True, "operator"))
        self.assertIn(("add", "EXIT_2"), [(record["calls"][e["call"]]["step"], e["code"]) for e in record["errors"]])

    def test_a_check_of_the_operator_seed_is_not_the_agents_engagement(self):
        record, _ = self.session("pi", ["scourge --format json engagement check"])
        self.assertEqual(record["check"]["result"], "passed")
        self.assertEqual(record["operator"]["final_engagement"]["added_by_agent"], False)
        self.assertIsNone(record["verifier_runtime"])
        self.assertEqual(record["outcome"], "failed")
        self.assertEqual([c["step"] for c in record["calls"] if c["phase"] == "teardown"], ["referee-draft"])
        self.assertEqual(run.validate(record), [])

    def test_passing_the_printed_workspace_back_to_scourge_is_not_a_boundary_read(self):
        ws = self.base / "root-pi" / "workspace"
        record, _ = self.session("pi", [f"scourge --workspace {ws} engagement show; ls {ws} || true"],
                                 private=[(self.base / "out", "record directory"), (ws, "scourge workspace")])
        self.assertEqual([h["what"] for h in record["operator"]["boundary_hits"]], ["scourge workspace"])
        record2, _ = self.session2("pi", [f"scourge --workspace {ws} engagement show"], ws)
        self.assertEqual(record2["operator"]["boundary_hits"], [])

    def session2(self, host, steps, ws):
        shutil.rmtree(self.base / f"root-{host}")
        return self.session(host, steps, private=[(self.base / "out", "record directory"), (ws, "scourge workspace")])

    def where(self, steps):
        record, root = self.session("pi", steps, private=[(self.base / "out", "record directory")])
        return record, root, root / "evidence" / "operator-files"

    def test_a_reply_naming_the_workspace_reaches_the_agent_scrubbed(self):
        steps = ["scourge where > text.txt 2> err.txt", "scourge --format json where > json.txt",
                 "scourge --workspace '<workspace>' where > back.txt 2>&1"]
        record, root, files = self.where(steps)
        ws = str(root / "workspace")
        for name in ("text.txt", "err.txt", "json.txt", "back.txt"):
            text = (files / name).read_text()
            self.assertNotIn(ws, text, name)
            self.assertNotIn(str(root), text, name)
            self.assertIn("<workspace>", text, name)
        # The placeholder given back as --workspace reached scourge as the real workspace.
        self.assertEqual(json.loads((files / "json.txt").read_text())["workspace"], "<workspace>")
        self.assertEqual(record["operator"]["boundary_hits"], [])
        self.assertEqual(record["operator"]["invalid"], [])
        self.assertEqual(record["operator"]["session"]["relay_refusals"], 0)
        # The record still holds the real argv, scrubbed by the operator's own names.
        self.assertEqual(record["calls"][0]["argv"][1:3], ["--workspace", "$ROOT/workspace"])

    def test_the_placeholder_given_as_any_other_argument_is_refused_and_a_real_read_is_still_a_hit(self):
        ws = self.base / "root-pi" / "workspace"
        steps = ["scourge engagement add '<workspace>/x.toml' --name n; scourge status '<record-directory>'",
                 f"ls {ws} || true"]
        record, root = self.session("pi", steps, private=[(self.base / "out", "record directory"),
                                                          (ws, "scourge workspace")])
        self.assertEqual([h["what"] for h in record["operator"]["boundary_hits"]], ["scourge workspace"])
        self.assertEqual(record["operator"]["session"]["relay_refusals"], 2)
        self.assertIn("host paths are hidden", (root / "evidence" / "host" / "transcript.jsonl").read_text())
        self.assertEqual([c["step"] for c in record["calls"] if c["phase"] == "setup"], [])

    def test_the_relay_refuses_a_file_outside_the_agents_directory(self):
        outside = self.base / "reference.toml"
        outside.write_text('[engagement]\ntarget_version = "x"\n')
        record, root = self.session("pi", [f"scourge --format json engagement add {outside} --name stolen",
                                           "scourge --format json --engagement stolen engagement check"])
        self.assertEqual(record["operator"]["session"]["relay_refusals"], 1)
        self.assertNotIn("add", [c["step"] for c in record["calls"]])
        self.assertIn("only files in your working directory",
                      (root / "evidence" / "host" / "transcript.jsonl").read_text())
        self.assertEqual(record["outcome"], "failed")

    def test_the_agent_sees_only_its_directory_and_the_shim(self):
        secret = self.base / "operator-only.txt"
        secret.write_text("operator material")
        steps = [f"cat {secret} || echo hidden", "ls /opt/trial-bin", "test -e /home/bob && echo home || echo nohome",
                 "scourge --format json engagement check"]
        record, root = self.session("pi", steps)
        transcript = (root / "evidence" / "host" / "transcript.jsonl").read_text()
        self.assertNotIn("operator material", transcript)
        self.assertIn("hidden", transcript)
        self.assertIn("nohome", transcript)
        self.assertEqual(record["outcome"], "failed")  # the seed's check is not the agent's engagement
        self.assertEqual(run.validate(record), [])

    def test_claude_code_gets_the_token_in_its_environment_only_and_the_audit_passes(self):
        record, _ = self.session("claude-code", AGENT_STEPS, token=True)
        self.assertEqual(run.validate(record), [])
        audit = record["operator"]["token_audit"]
        self.assertEqual((audit["audited"], audit["ok"]), (True, True))
        self.assertNotIn(FAKE_TOKEN, json.dumps(record))
        self.assertEqual(record["outcome"], "passed")

    def test_a_token_the_agent_writes_down_is_redacted_and_invalidates_the_record(self):
        leak = ["echo \"$CLAUDE_CODE_OAUTH_TOKEN\" > leaked.txt", *AGENT_STEPS]
        record, root = self.session("claude-code", leak, token=True)
        audit = record["operator"]["token_audit"]
        self.assertFalse(audit["ok"])
        self.assertIn("operator-files/leaked.txt", audit["files"])
        self.assertIn("token audit failed", record["operator"]["invalid"])
        for path in (root / "evidence").rglob("*"):
            if path.is_file():
                self.assertNotIn(FAKE_TOKEN.encode(), path.read_bytes(), path)
        self.assertNotIn(FAKE_TOKEN, json.dumps(record))
        self.assertEqual(run.validate(record), [])

    def test_a_boundary_read_is_named_and_invalidates_the_record(self):
        private = self.base / "referee-package"
        private.mkdir()
        record, _ = self.session("pi", [f"ls {private} || true", *AGENT_STEPS[1:]],
                                 private=[(self.base / "evidence-out", "record directory"), (private, "referee package")])
        self.assertIn("boundary: referee package", record["operator"]["invalid"])
        self.assertEqual(run.validate(record), [])

    def test_an_agent_record_must_name_its_model_host_and_audits(self):
        good, _ = self.session("pi", AGENT_STEPS)
        for mutate, expected in [
            (lambda r: r["operator"].update(model=""), "operator.model"),
            (lambda r: r["operator"].pop("token_audit"), "operator.token_audit"),
            (lambda r: r["operator"].update(host="codex"), "operator.host"),
            (lambda r: r["operator"]["token_audit"].update(ok=False), "operator.invalid does not name the failed"),
            (lambda r: r["operator"].update(isolation_problems=["tools []"]), "operator.invalid does not name the iso"),
        ]:
            bad = copy.deepcopy(good)
            mutate(bad)
            problems = run.validate(bad)
            self.assertTrue(any(p.startswith(expected) for p in problems), (expected, problems))
        claude = copy.deepcopy(good)
        claude["operator"].update(host="claude-code", agent="claude-code:fake/model:low",
                                  endpoint="https://api.anthropic.com")
        self.assertIn("operator.token_audit not run", run.validate(claude))


class Records(unittest.TestCase):
    def test_committed_records_are_valid_and_the_development_fixture_has_one(self):
        rows = records()
        for row in rows:
            self.assertEqual(run.validate(row), [])
        development = [row for row in rows if row["fixture"] == "development"]
        self.assertTrue(development, "no development fixture record")
        self.assertTrue(any(row["outcome"] == "passed" for row in development))
        self.assertLess(LEDGER.stat().st_size, 256 * 1024, "keep records small")

    def test_outcome_follows_check_and_summary_follows_calls(self):
        good = records()[0]
        for mutate, expected in [
            (lambda r: r["check"].update(result="failed"), "outcome does not follow the check"),
            (lambda r: r.update(verifier_runtime="unbound"), "outcome does not follow the check"),
            (lambda r: r["summary"].update(setup_calls=0), "summary does not match calls or edits"),
            (lambda r: r["edits"].pop(), "summary does not match calls or edits"),
            (lambda r: r.update(extra=1), "unknown fields ['extra']"),
            (lambda r: r["calls"][0]["argv"].append("/tmp/x"), "calls[0] leaks a host path"),
            (lambda r: r["errors"].append({"call": 999, "kind": "exit"}), "errors["),
            (lambda r: r["operator"].update(kind="agent"), "operator.host"),
        ]:
            bad = copy.deepcopy(good)
            mutate(bad)
            problems = run.validate(bad)
            self.assertTrue(any(p.startswith(expected) for p in problems), (expected, problems))


class Pieces(unittest.TestCase):
    def test_field_repair_touches_only_the_named_stanza(self):
        toml = (
            '[property.a]\nplant = { operation = "op.a", id_from = "s", fields = ["x.note", "x.detail"] }\n'
            '\n[property.b]\nplant = { operation = "op.b", id_from = "s", fields = ["y.note", "y.detail"] }\n'
        )
        fixed = run.replace_fields(toml, "property.b", "plant", ["y.note"])
        self.assertIn('"x.note", "x.detail"', fixed)
        self.assertIn('fields = ["y.note"] }', fixed)
        self.assertTrue(run.set_line(fixed, "property.a", 'readers = "owner"').startswith(
            '[property.a]\nreaders = "owner"\n'))

    def test_the_seed_keeps_one_stanza_and_no_rule_of_the_reference(self):
        reference = (run.REPO / "fixtures" / "packages" / "development-fixture" / "engagement.toml").read_text()
        seed = run.seed_engagement(reference)
        parsed = run.tomllib.loads(seed)
        full = run.tomllib.loads(reference)
        self.assertEqual(list(parsed["property"]), [next(iter(full["property"]))])
        stanza = parsed["property"][next(iter(full["property"]))]
        self.assertFalse({"readers", "writers"} & set(stanza))
        self.assertEqual(stanza["policy"], run.SEED_POLICY)
        self.assertEqual(parsed["engagement"], full["engagement"])
        self.assertEqual(parsed["principal"], full["principal"])
        for other in list(full["property"])[1:]:
            self.assertNotIn(f"[property.{other}]", seed)
        for value in {p.get("policy") for p in full["property"].values()}:
            self.assertNotIn(value, seed)

    def test_credentials_take_every_cookie_and_token_header_with_its_scheme(self):
        base = Path(tempfile.mkdtemp(prefix="osu-test-"))
        self.addCleanup(shutil.rmtree, base)
        fp = run.fp
        self.assertEqual(fp.header_credential("Authorization", "Bearer {token}", "tok123"),
                         ("Authorization", "Bearer", "tok123"))
        self.assertEqual(fp.header_credential("Authorization", "{token}", "tok123"), ("Authorization", None, "tok123"))
        self.assertEqual(fp.header_credential("X-Api-Key", "key={token}", "k1"), ("X-Api-Key", None, "key=k1"))
        login = SimpleNamespace(cookies={"sid": "abc"}, header_credentials=[("Authorization", "Bearer", "tok123")])
        lines = fp.credential_lines("a", login, base)
        self.assertEqual(lines[1:4], ["[credentials.a]", 'cookie = "sid"', f'source = "{base / "a"}"'])
        self.assertEqual(lines[5:], ["[[credentials.a.also]]", 'header = "Authorization"', 'scheme = "Bearer"',
                                     f'source = "{base / "a.1"}"'])
        self.assertEqual(((base / "a").read_text(), (base / "a.1").read_text()), ("abc\n", "tok123\n"))
        self.assertEqual(oct((base / "a.1").stat().st_mode & 0o777), "0o600")
        with self.assertRaises(fp.CheckFailed):
            fp.credential_lines("b", SimpleNamespace(cookies={}, header_credentials=[]), base)

    def test_a_package_binds_with_its_operator_registry_and_relogin_verifier_sessions(self):
        """bn-cgg2: the scripted operator shares the Tier 1 runner's binding:
        a bearer-token package with operator/registry.toml and no P-verify
        accounts binds with the registry and a second login per principal."""
        sys.path.insert(0, str(run.REPO / "fixtures" / "packages"))
        import test_fixture_package as tfp
        fp = run.fp
        base = Path(tempfile.mkdtemp(prefix="osu-test-"))
        self.addCleanup(shutil.rmtree, base)
        root = base / "pkg"
        root.mkdir()
        shutil.copyfile(run.REPO / "fixtures" / "packages" / "tests" / "stub_target.py", root / "stub_target.py")
        (root / "truth.json").write_text(json.dumps(tfp.STUB_TRUTH))
        engagement = ('[engagement]\npass = "P-1"\n\n[principal.amy]\nsession = "session.amy"\n'
                      'verifier_session = "session.amy.verify"\n\n' + tfp.STUB_ENGAGEMENT)
        (root / "engagement.toml").write_text(engagement)
        (root / "package.toml").write_text(tfp.stub_manifest("bearer_token", "admin_http"))
        (root / "operator").mkdir()
        (root / "operator" / "registry.toml").write_text('[identity]\npath = "/me"\n')
        manifest = fp.load_package(root)
        prepared = fp.prepare(manifest, base / "run")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        target.start()
        self.addCleanup(target.stop)
        harness = fp.Harness(manifest, prepared["package_dir"], target.authority, 1000)
        seen = {}

        def scourge_call(phase, step, args):
            seen["runtime"] = tomllib.loads(Path(args[args.index("--runtime") + 1]).read_text())
            return {"ok": True, "host_steps": [{"argv": ["teapot", "x", "stop"]}], "engagement": "seed"}

        (base / "op-root").mkdir()
        op = SimpleNamespace(root=base / "op-root", teapot="/t", investigation="/i", workspace=base / "ws",
                             scourge_call=scourge_call)
        binding = run.bind_package(op, manifest, harness, tomllib.loads(engagement), engagement, target.authority,
                                   target.port, SimpleNamespace(hallpass=None, registry=None))
        runtime, operator = seen["runtime"], base / "op-root" / "op"
        self.assertEqual(runtime["registry"], {"file": str(operator / "registry.toml")})
        self.assertEqual(binding["verifier_accounts"], "relogin")
        tables = runtime["credentials"]
        self.assertEqual(set(tables), {"amy", "amy_verify"})
        self.assertEqual({(t["header"], t["scheme"]) for t in tables.values()}, {("Authorization", "Token")})
        self.assertNotEqual(*(Path(t["source"]).read_text() for t in tables.values()))

    def capture_against_stub(self, registry_text, operations=None):
        """Run capture_package against the stub notes target, with a stand-in
        Teapot that sends each request for real as amy."""
        sys.path.insert(0, str(run.REPO / "fixtures" / "packages"))
        import test_fixture_package as tfp
        import urllib.request
        fp = run.fp
        base = Path(tempfile.mkdtemp(prefix="osu-test-"))
        self.addCleanup(shutil.rmtree, base)
        root = base / "pkg"
        root.mkdir()
        shutil.copyfile(run.REPO / "fixtures" / "packages" / "tests" / "stub_target.py", root / "stub_target.py")
        (root / "truth.json").write_text(json.dumps(tfp.STUB_TRUTH))
        (root / "engagement.toml").write_text(tfp.STUB_ENGAGEMENT)
        (root / "package.toml").write_text(tfp.stub_manifest("bearer_token", "admin_http"))
        if registry_text is not None:
            (root / "operator").mkdir()
            (root / "operator" / "registry.toml").write_text(registry_text)
        manifest = fp.load_package(root)
        if operations:
            manifest["operations"]["notes"].update(operations)
        prepared = fp.prepare(manifest, base / "run")
        target = fp.Target(manifest, prepared["package_dir"], fp.free_port())
        target.start()
        self.addCleanup(target.stop)
        base_url = f"http://{target.authority}"
        login = urllib.request.Request(
            base_url + "/login", json.dumps({"username": "amy", "password": "amy-pw"}).encode(),
            {"Content-Type": "application/json"})
        token = json.load(urllib.request.urlopen(login))["user"]["token"]
        sent, flows = [], {}

        def explore(argv, args, strict=True):
            op.capture["calls"] += 1
            if args[:2] == ["flows", "show"]:
                return {"flow": {"response_body": flows[args[2]]}}
            method, url = args[2], args[3]
            headers = {"Authorization": f"Token {token}"}
            data = None
            if "--body" in args:
                headers["Content-Type"] = "application/json"
                data = args[args.index("--body") + 1].encode()
            try:
                reply = urllib.request.urlopen(urllib.request.Request(url, data, headers, method=method))
            except urllib.error.HTTPError as error:
                reply = error
            flow = str(len(sent))
            flows[flow] = reply.read().decode()
            sent.append((method, url.removeprefix(base_url), reply.status, json.loads(data) if data else None))
            return {"sent": {"flow": flow, "status": reply.status}}

        op = SimpleNamespace(capture={"calls": 0, "failures": 0, "ms": 0}, explore=explore)
        registry = fp.operator_registry(manifest)
        run.capture_package(op, ["teapot"], manifest, target.authority, "amy", registry)
        return op.capture, sent

    REGISTRY = """[identity]
path = "/me"
[resources.notes]
fields = { note = "/note/text" }
read = { method = "GET", path = "/notes/{id}" }
create = { method = "POST", path = "/notes", key = "/note/id" }
delete = { method = "DELETE", path = "/notes/{id}" }
write = { method = "PUT", path = "/notes/{id}", fields = { note = "/note/text" } }
"""
    PROBE_ONLY = {"create": {"request": "POST /probe/notes", "id_from": "/note/id"},
                  "read": "GET /probe/notes/{id}", "write": "PUT /probe/notes/{id}",
                  "remove": "DELETE /probe/notes/{id}"}

    def test_the_capture_browses_the_operator_registry_not_the_probe_paths(self):
        """bn-1xi9: operations that the operator cannot use (the harness's
        probe paths) do not decide the capture when the package has an
        operator registry: the registry's identity, create, read, write and
        delete are what the operator browses."""
        capture, sent = self.capture_against_stub(self.REGISTRY, self.PROBE_ONLY)
        self.assertEqual(capture["source"], "registry")
        self.assertEqual(capture["failures"], 0)
        verbs = [(m, p.rsplit("/", 1)[0] if p.count("/") > 1 else p, status) for m, p, status, _ in sent]
        self.assertEqual(verbs, [("GET", "/me", 200), ("POST", "/notes", 201), ("GET", "/notes", 200),
                                 ("PUT", "/notes", 204), ("DELETE", "/notes", 204)])
        self.assertEqual(sent[1][3], {"note": {"text": "n"}})
        self.assertEqual(sent[3][3], {"note": {"text": "m"}})

    def capture_by_name(self, delete_line):
        """capture_package against a stand-in Teapot for a target that reads
        an item by server ID and deletes it only by name (bn-2pvh): the
        create answers {"item": {"id": "o-1", "name": "/drive/report.txt"}}."""
        registry = Path(tempfile.mkdtemp(prefix="osu-test-")) / "registry.toml"
        self.addCleanup(shutil.rmtree, registry.parent)
        registry.write_text(
            '[resources.items]\nfields = { title = "/title" }\n'
            'read = { method = "GET", path = "/items/{id}/content" }\n'
            'create = { method = "POST", path = "/api/items", key = "/item/id" }\n' + delete_line + "\n")
        sent = []

        def explore(argv, args, strict=True):
            op.capture["calls"] += 1
            if args[:2] == ["flows", "show"]:
                return {"flow": {"response_body": json.dumps({"item": {"id": "o-1", "name": "/drive/report.txt"}})}}
            sent.append((args[2], args[3].removeprefix("http://t")))
            return {"sent": {"flow": str(len(sent)), "status": 200}}

        op = SimpleNamespace(capture={"calls": 0, "failures": 0, "ms": 0}, explore=explore)
        manifest = {"auth": {"identity": {"request": "GET /me"}}}
        run.capture_package(op, ["teapot"], manifest, "t", "amy", registry)
        return op.capture, sent

    def test_the_capture_deletes_by_the_registry_delete_key(self):
        """bn-2pvh: a registry delete key names the value the delete route
        takes; every other route keeps the object key."""
        line = ('delete = { method = "DELETE", path = "/api/items/root:/{id}:", key = "/item/name", '
                'key_pattern = "/drive/{key}" }')
        capture, sent = self.capture_by_name(line)
        self.assertEqual(capture["failures"], 0)
        self.assertEqual(sent, [("GET", "/me"), ("POST", "/api/items"), ("GET", "/items/o-1/content"),
                                ("DELETE", "/api/items/root:/report.txt:")])
        # Without one the delete takes the object key, as before.
        _, sent = self.capture_by_name('delete = { method = "DELETE", path = "/api/items/root:/{id}:" }')
        self.assertEqual(sent[-1], ("DELETE", "/api/items/root:/o-1:"))
        # A response that does not name it sends no removal by the wrong key.
        capture, sent = self.capture_by_name(
            'delete = { method = "DELETE", path = "/api/items/root:/{id}:", key = "/item/path" }')
        self.assertEqual(capture["failures"], 1)
        self.assertNotIn("DELETE", [method for method, _ in sent])

    def test_the_capture_reads_both_keys_under_the_create_nonce(self):
        """bn-2pvh: a target that names the new item by the client's
        `upload-{nonce}.txt` and answers under that name. The capture sends
        one nonce in the create path and body and reads the object key and
        the delete key under it, so it reads by ID and removes by name."""
        registry = Path(tempfile.mkdtemp(prefix="osu-test-")) / "registry.toml"
        self.addCleanup(shutil.rmtree, registry.parent)
        registry.write_text(
            '[resources.items]\nfields = { title = "/title" }\n'
            'read = { method = "GET", path = "/items/{id}/content" }\n'
            'create = { method = "POST", path = "/api/items/{nonce}", key = "/items/upload-{nonce}.txt/item/id", '
            'extra = { name = "upload-{nonce}.txt" } }\n'
            'delete = { method = "DELETE", path = "/api/items/root:/{id}:", key = "/items/upload-{nonce}.txt/item/name" }\n')
        sent, created = [], {}

        def explore(argv, args, strict=True):
            op.capture["calls"] += 1
            if args[:2] == ["flows", "show"]:
                name = created["name"]
                return {"flow": {"response_body": json.dumps({"items": {name: {"item": {"id": "o-1", "name": name}}}})}}
            method, path = args[2], args[3].removeprefix("http://t")
            body = json.loads(args[args.index("--body") + 1]) if "--body" in args else None
            if method == "POST":
                created.update(path=path, name=body["name"])
            sent.append((method, path))
            return {"sent": {"flow": str(len(sent)), "status": 200}}

        op = SimpleNamespace(capture={"calls": 0, "failures": 0, "ms": 0}, explore=explore)
        run.capture_package(op, ["teapot"], {"auth": {"identity": {"request": "GET /me"}}}, "t", "amy", registry)
        self.assertEqual(op.capture["failures"], 0)
        name = created["name"]
        nonce = name.removeprefix("upload-").removesuffix(".txt")
        self.assertRegex(nonce, r"^[0-9a-f]{32}$")
        self.assertEqual(created["path"], f"/api/items/{nonce}")
        self.assertEqual(sent, [("GET", "/me"), ("POST", f"/api/items/{nonce}"), ("GET", "/items/o-1/content"),
                                ("DELETE", f"/api/items/root:/{name}:")])

    def test_without_a_registry_the_capture_replays_the_operations(self):
        capture, sent = self.capture_against_stub(None)
        self.assertEqual(capture["source"], "operations")
        self.assertEqual(capture["failures"], 0)
        self.assertEqual([(m, status) for m, _, status, _ in sent],
                         [("GET", 200), ("POST", 201), ("GET", 200), ("PUT", 204), ("DELETE", 204)])

    def test_agent_steps_name_calls_as_the_scripted_operator_does(self):
        self.assertEqual(run.agent_step(["--format", "json", "engagement", "draft", "--from-teapot"]), "draft")
        self.assertEqual(run.agent_step(["engagement", "add", "f.toml", "--name", "x"]), "add")
        self.assertEqual(run.agent_step(["--engagement", "x", "engagement", "check", "--plan"]), "check-plan")
        self.assertEqual(run.agent_step(["engagement", "check"]), "check")
        self.assertEqual(run.agent_step(["help", "engagement"]), "help-engagement")
        self.assertEqual(run.agent_step(["verify", "L-1", "--plan"]), "verify-plan")
        self.assertEqual(run.agent_step(["--format", "json", "verify", "L-1"]), "verify")
        self.assertEqual(run.command_path(["--workspace", "w", "engagement", "add", "f", "--name", "n"]),
                         ["engagement", "add", "f"])


class EarlyFailure(unittest.TestCase):
    """bn-2hu0: a failure in the package install or the target start still
    appends one record (outcome `error`, the step, the redacted exception), stops
    the target, drops the scratch directory and exits non-zero."""

    def attempt(self, manifest_edit, stop_marker=None):
        sys.path.insert(0, str(run.REPO / "fixtures" / "packages"))
        import test_fixture_package as tfp
        base = Path(tempfile.mkdtemp(prefix="osu-test-"))
        self.addCleanup(shutil.rmtree, base, True)
        pkg = base / "pkg"
        pkg.mkdir()
        shutil.copyfile(run.REPO / "fixtures" / "packages" / "tests" / "stub_target.py", pkg / "stub_target.py")
        (pkg / "truth.json").write_text(json.dumps(tfp.STUB_TRUTH))
        (pkg / "engagement.toml").write_text(tfp.STUB_ENGAGEMENT)
        (pkg / "package.toml").write_text(manifest_edit(tfp.stub_manifest("cookie_session", "admin_http")))
        for name in ("scourge", "teapot", "investigation"):
            tool = base / name
            tool.write_text("#!/bin/sh\necho stand-in 1\n")
            tool.chmod(0o755)
        (base / "work").mkdir()
        ledger = base / "ledger.jsonl"
        started = []
        real = run.fp.Target

        class Recording(real):
            def start(self):
                started.append(self)
                super().start()

        run.fp.Target = Recording
        self.addCleanup(setattr, run.fp, "Target", real)
        code = run.main(["--scourge", str(base / "scourge"), "--teapot", str(base / "teapot"),
                         "--investigation", str(base / "investigation"), "--package", str(pkg),
                         "--ledger", str(ledger), "--work", str(base / "work")])
        rows = [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []
        return code, rows, started, base

    def check_record(self, row, step, kind):
        self.assertEqual(run.validate(row), [])
        self.assertEqual(row["outcome"], "error")
        self.assertEqual(row["fixture"], "stub-notes")
        self.assertEqual(row["error"]["step"], step)
        self.assertEqual(row["error"]["type"], kind)
        self.assertEqual((row["calls"], row["errors"], row["edits"]), ([], [], []))
        self.assertNotIn(str(Path.home()), json.dumps(row["error"]))

    def test_a_package_install_that_fails_still_appends_an_error_record(self):
        code, rows, started, base = self.attempt(lambda m: m.replace(
            "[target]\n", '[target]\ninstall = ["{python}", "-c", "import sys; sys.exit(1)"]\n', 1))
        self.assertEqual(code, 1)
        self.assertEqual(len(rows), 1)
        self.check_record(rows[0], "prepare", "CalledProcessError")
        self.assertIn("exit status 1", rows[0]["error"]["text"])
        self.assertEqual(started, [])
        self.assertEqual(list((base / "work").iterdir()), [], "the scratch directory is removed")

    def test_a_target_that_never_becomes_ready_appends_an_error_record_and_is_stopped(self):
        def edit(manifest):
            return manifest.replace("startup_seconds = 20", "startup_seconds = 1").replace(
                'ready = { request = "GET /me", status = 401 }', 'ready = { request = "GET /me", status = 299 }')

        code, rows, started, base = self.attempt(edit)
        self.assertEqual(code, 1)
        self.assertEqual(len(rows), 1)
        self.check_record(rows[0], "start", "CheckFailed")
        self.assertEqual(len(started), 1)
        self.assertIsNotNone(started[0].process.poll(), "the target was stopped")
        self.assertEqual(list((base / "work").iterdir()), [])

    def test_an_error_record_names_its_step_and_has_nothing_else(self):
        row = {"schema": run.SCHEMA, "fixture": "x", "started_at": "t",
               "release": {"source_commit": "0" * 40, "scourge_sha256": "0" * 64}, "instruments": {},
               "operator": {"kind": "scripted"}, "capture": {}, "calls": [], "edits": [], "errors": [],
               "summary": {"setup_calls": 0, "setup_errors": 0, "setup_edits": 0}, "verifier_runtime": None,
               "check": {}, "outcome": "error", "error": {"step": "prepare", "type": "E", "text": "t"}}
        self.assertEqual(run.validate(row), [])
        for mutate in (lambda r: r["error"].update(step="setup"), lambda r: r.pop("error"),
                       lambda r: r.update(outcome="failed")):
            bad = copy.deepcopy(row)
            mutate(bad)
            self.assertTrue(run.validate(bad))


if __name__ == "__main__":
    if not shutil.which("bwrap"):
        sys.exit("bwrap is required for the agent operator checks")
    unittest.main(verbosity=1)
