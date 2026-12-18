#!/usr/bin/env python3
"""Offline checks for the agent hosts (hosts.py) and the Tier 1 runner's real
agent path (bn-2zhz). Stand-in `pi` and `claude` executables replay each
host's recorded stream format while really running their steps inside the
bubblewrap jail, so the launcher, the per-condition PATH, C's scourge shim and
relay, both transcript parsers, the accounting and the token audit are tested
without a model endpoint. testdata/ holds a real Pi session (ingine/inkling:low)
and a real Claude Code start with no login."""

import http.server
import json
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "fixtures" / "packages"))

import hosts  # noqa: E402
import run as m19  # noqa: E402
import test_tier1  # noqa: E402
import tier1  # noqa: E402

DATA = HERE / "testdata"
FAKE_TOKEN = "fake-oauth-token-" + "x7" * 20

# One stand-in for both hosts. It checks nothing itself: it records its argv
# and environment names in $HOME/launch.json, runs STEPS with bash in its
# working directory, and prints the events its host would print.
FAKE = r'''#!/usr/bin/python3 -I
import json, os, subprocess, sys
HOST = %(host)r
STEPS = %(steps)r
INIT = %(init)r
argv = sys.argv[1:]
with open(os.path.join(os.environ["HOME"], "launch.json"), "w") as f:
    auth = os.path.join(os.environ.get("CODEX_HOME", "/nonexistent"), "auth.json")
    json.dump({"argv": argv, "env": sorted(os.environ), "cwd": os.getcwd(),
               "token_len": len(os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")),
               "codex_auth": open(auth).read() if os.path.exists(auth) else None}, f)
    if os.path.exists(auth):  # a session that refreshes its login
        open(auth, "w").write(json.dumps({"tokens": {"refresh_token": "refreshed-" + "r" * 30}}))
def out(e):
    print(json.dumps(e), flush=True)
def flag(name):
    return argv[argv.index(name) + 1] if name in argv else None
def run(cmd):
    p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    return p.stdout + p.stderr, p.returncode
if HOST == "pi":
    tools = flag("--tools").split(",")
    out({"type": "session", "version": 3, "id": "fake", "cwd": os.getcwd()})
    out({"type": "message_end", "message": {"role": "system", "content": "", "sections": {
        "preamble": "fake", "tools": "<tools>\n" + "".join("- %%s: x\n" %% t for t in tools) + "</tools>"}}})
    for i, step in enumerate(STEPS):
        args = {"command": step["bash"]} if "bash" in step else {"path": step["write"], "content": step["content"]}
        name = "bash" if "bash" in step else "write"
        out({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "toolCall", "id": "c%%d" %% i, "name": name, "arguments": args}],
             "usage": {"input": 100, "output": 10, "cacheRead": 5, "cacheWrite": 0, "cost": {"total": 0.001}}, "stopReason": "toolUse"}})
        out({"type": "tool_execution_start", "toolCallId": "c%%d" %% i, "toolName": name, "args": args})
        if name == "bash":
            text, code = run(step["bash"])
        else:
            open(step["write"], "w").write(step["content"]); text, code = "written", 0
        out({"type": "tool_execution_end", "toolCallId": "c%%d" %% i, "toolName": name,
             "result": {"content": [{"type": "text", "text": text}], "structuredContent": {"exit_code": code}}, "isError": code != 0})
    final = {"role": "assistant", "content": [{"type": "text", "text": "FINAL"}], "usage": {"input": 50, "output": 5, "cost": {"total": 0.001}}, "stopReason": "stop"}
    out({"type": "message_end", "message": final})
    out({"type": "agent_end", "messages": [final]})
elif HOST == "codex":
    out({"type": "thread.started", "thread_id": "fake-thread"})
    out({"type": "turn.started"})
    for i, step in enumerate(STEPS):
        if "bash" in step:
            item = {"id": "item_%%d" %% i, "type": "command_execution", "command": step["bash"], "status": "in_progress"}
            out({"type": "item.started", "item": item})
            text, code = run(step["bash"])
            out({"type": "item.completed", "item": dict(item, aggregated_output=text, exit_code=code,
                 status="completed" if code == 0 else "failed")})
        else:
            open(step["write"], "w").write(step["content"])
            out({"type": "item.completed", "item": {"id": "item_%%d" %% i, "type": "file_change", "status": "completed",
                 "changes": [{"path": step["write"], "kind": "add"}]}})
    out({"type": "item.completed", "item": {"id": "item_z", "type": "agent_message", "text": "FINAL"}})
    out({"type": "turn.completed", "usage": {"input_tokens": 900, "cached_input_tokens": 400, "output_tokens": 60}})
else:
    tools = flag("--tools").split(",")
    init = {"type": "system", "subtype": "init", "cwd": os.getcwd(), "tools": tools, "mcp_servers": [], "slash_commands": [],
            "skills": [], "agents": ["claude"], "plugins": [{"name": "cc-plugin-privacy", "path": "builtin"}],
            "memory_paths": None, "analytics_disabled": True, "permissionMode": flag("--permission-mode"),
            "model": flag("--model"), "apiKeySource": "none", "additional_directories": []}
    init.update(INIT)
    out(init)
    names = {"bash": "Bash", "write": "Write"}
    for i, step in enumerate(STEPS):
        if "bash" in step:
            name, inp = "Bash", {"command": step["bash"]}
            text, code = run(step["bash"])
        else:
            name, inp = "Write", {"file_path": step["write"], "content": step["content"]}
            open(step["write"], "w").write(step["content"]); text, code = "written", 0
        out({"type": "assistant", "message": {"id": "m%%d" %% i, "content": [{"type": "tool_use", "id": "t%%d" %% i, "name": name, "input": inp}],
             "usage": {"input_tokens": 100, "output_tokens": 10}}})
        out({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t%%d" %% i,
             "content": text, "is_error": code != 0}]}})
    out({"type": "assistant", "message": {"id": "mz", "content": [{"type": "text", "text": "FINAL"}], "usage": {"input_tokens": 50, "output_tokens": 5}}})
    out({"type": "result", "subtype": "success", "is_error": False, "num_turns": len(STEPS) + 1, "result": "FINAL",
         "total_cost_usd": 0.0123, "usage": {"input_tokens": 1000, "output_tokens": 70, "cache_read_input_tokens": 300,
         "cache_creation_input_tokens": 20}, "terminal_reason": "completed"})
'''


def fake_host(path: Path, host: str, steps: list[dict], init: dict | None = None) -> Path:
    path.write_text(FAKE % {"host": host, "steps": steps, "init": init or {}})
    path.chmod(0o755)
    return path


class EndpointFailure(unittest.TestCase):
    """bn-18b4: a dead model endpoint is told from a model that had nothing to say."""

    def pi_stream(self, *messages):
        path = Path(tempfile.mkdtemp(prefix="t1-test-pi-")) / "t.jsonl"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text("".join(json.dumps({"type": "message_end", "message": {"role": "assistant", **m}}) + "\n"
                                for m in messages))
        return hosts.parse_pi(path)

    def test_pi_zero_output_with_a_failed_request_is_an_endpoint_failure(self):
        p = self.pi_stream({"stopReason": "error", "errorMessage": "Connection error.", "content": [],
                            "usage": {"input": 0, "output": 0}})
        self.assertIn("Connection error.", hosts.endpoint_failure(p))

    def test_pi_zero_output_with_no_failed_request_is_not(self):
        p = self.pi_stream({"stopReason": "stop", "content": [], "usage": {"input": 40, "output": 0}})
        self.assertIsNone(hosts.endpoint_failure(p))
        aborted = self.pi_stream({"stopReason": "aborted", "content": [], "usage": {"input": 0, "output": 0}})
        self.assertIsNone(hosts.endpoint_failure(aborted))

    def test_pi_a_failed_request_after_real_output_is_not(self):
        p = self.pi_stream({"stopReason": "stop", "content": [], "usage": {"input": 5, "output": 20}},
                           {"stopReason": "error", "errorMessage": "late", "content": [], "usage": {"output": 0}})
        self.assertIsNone(hosts.endpoint_failure(p))

    def claude_stream(self, *events):
        path = Path(tempfile.mkdtemp(prefix="t1-test-cc-")) / "t.jsonl"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text("".join(json.dumps(e) + "\n" for e in events))
        return hosts.parse_claude(path)

    def test_claude_code_api_errors_with_no_output_are_an_endpoint_failure(self):
        p = self.claude_stream(
            {"type": "assistant", "error": "unknown", "api_error": "ECONNREFUSED",
             "message": {"id": "m1", "content": [{"type": "text", "text": "API Error"}], "usage": {"output_tokens": 0}}},
            {"type": "result", "subtype": "success", "is_error": True, "usage": {"output_tokens": 0}})
        self.assertIn("unknown", hosts.endpoint_failure(p))

    def test_claude_code_clean_empty_result_is_not(self):
        p = self.claude_stream({"type": "result", "subtype": "success", "is_error": False, "result": "",
                                "usage": {"output_tokens": 0}})
        self.assertIsNone(hosts.endpoint_failure(p))

    def test_preflight_names_a_dead_endpoint_and_passes_a_live_one(self):
        spec = hosts.AgentSpec("claude-code", "m")
        self.assertIn("refused", hosts.preflight(spec, probe=lambda url, t: "ConnectionRefusedError: refused"))
        self.assertIsNone(hosts.preflight(spec, probe=lambda url, t: None))
        # A stand-in host has no endpoint to probe.
        self.assertIsNone(hosts.preflight(hosts.AgentSpec("pi", "p/m", Path("/bin/true")),
                                          probe=lambda url, t: self.fail("probed a stand-in")))

    def test_http_probe_treats_a_refused_connection_as_dead_and_any_status_as_live(self):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(401); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        port = srv.server_address[1]
        self.assertIsNone(hosts.http_probe(f"http://127.0.0.1:{port}/v1", 5))
        srv.shutdown(); srv.server_close()
        self.assertIsNotNone(hosts.http_probe(f"http://127.0.0.1:{port}/v1", 5))


class Recorded(unittest.TestCase):
    """The recorded streams parse to the shared accounting."""

    def test_a_real_pi_session_parses_to_calls_usage_and_final_text(self):
        t = hosts.parse_pi(DATA / "pi-echo.jsonl")
        self.assertEqual([(c["tool"], c["args"], c["output"], c["exit_code"]) for c in t["calls"]],
                         [("bash", {"command": "echo hi"}, "hi\n", 0)])
        self.assertEqual(t["final_text"], "DONE")
        self.assertEqual((t["usage"]["input_tokens"], t["usage"]["output_tokens"], t["usage"]["cache_read_tokens"]),
                         (1145 + 56, 50 + 13, 1145))
        self.assertEqual(t["turns"], 2)
        self.assertEqual(t["init"]["tools"], ["bash", "read", "write"])
        self.assertEqual(hosts.isolation_problems("pi", t["init"]), [])
        self.assertEqual(hosts.isolation_problems("pi", t["init"], ["bash", "read"]),
                         ["tools ['bash', 'read', 'write'], expected ['bash', 'read']"])

    def test_a_tool_result_whose_structured_content_is_text_parses(self):
        """Pi's read and write tools return structuredContent as a string (live smoke, bn-2zhz)."""
        path = Path(tempfile.mkdtemp(prefix="t1-test-pi-")) / "t.jsonl"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text("\n".join(json.dumps(e) for e in (
            {"type": "tool_execution_start", "toolCallId": "a", "toolName": "read", "args": {"path": "TASK.md"}},
            {"type": "tool_execution_end", "toolCallId": "a", "toolName": "read",
             "result": {"content": [{"type": "text", "text": "task"}], "structuredContent": "task"}, "isError": False},
            {"type": "tool_execution_end", "toolCallId": "b", "toolName": "write", "result": "odd"})) + "\n")
        calls = hosts.parse_pi(path)["calls"]
        self.assertEqual([(c["tool"], c["output"], c["exit_code"]) for c in calls], [("read", "task", None), ("write", "", None)])

    def test_a_real_claude_code_start_reports_its_isolation_and_a_missing_login_is_an_error(self):
        t = hosts.parse_claude(DATA / "claude-no-login.jsonl")
        self.assertEqual(hosts.isolation_problems("claude-code", t["init"]), [])
        self.assertEqual(t["init"]["tools"], ["Bash", "Read", "Write"])
        self.assertTrue(any("no_credential" in e for e in t["errors"]), t["errors"])
        self.assertEqual(t["calls"], [])
        self.assertIsNone(m19.measure(t["calls"])["first_verdict_call"])

    def test_isolation_problems_name_everything_a_session_must_not_load(self):
        init = hosts.parse_claude(DATA / "claude-no-login.jsonl")["init"]
        for change, word in (({"tools": ["Bash", "Read", "Write", "WebFetch"]}, "tools"),
                             ({"mcp_servers": [{"name": "x", "status": "connected"}]}, "mcp_servers"),
                             ({"skills": ["deep-research"]}, "skills"), ({"slash_commands": ["init"]}, "slash_commands"),
                             ({"memory_paths": {"auto": "/x"}}, "auto-memory"),
                             ({"plugins": [{"name": "mine", "path": "/home/u/.claude/plugins/mine"}]}, "non-built-in"),
                             ({"analytics_disabled": False}, "analytics"),
                             ({"permissionMode": "bypassPermissions"}, "permission mode"),
                             ({"additional_directories": ["/home"]}, "additional_directories")):
            problems = hosts.isolation_problems("claude-code", init | change)
            self.assertTrue(any(word in p for p in problems), (change, problems))
        self.assertEqual(hosts.isolation_problems("claude-code", None), ["claude-code reported no start-up state (no init/system event)"])

    def test_agent_specs_and_the_m1_9_thinking_convention(self):
        self.assertEqual(hosts.parse_agent("pi:ingine/inkling").model, "ingine/inkling:low")
        self.assertEqual(hosts.parse_agent("pi:ingine/inkling:high").model, "ingine/inkling:high")
        self.assertEqual(hosts.parse_agent("pi:ollama/qwen3:8b").model, "ollama/qwen3:8b:low")
        self.assertEqual(hosts.parse_agent("claude-code:claude-sonnet-5-5").model, "claude-sonnet-5-5")
        self.assertEqual(hosts.parse_agent("claude-code:claude-sonnet-5-5[1m]").model, "claude-sonnet-5-5[1m]")
        for bad in ("correct", "model", "gemini:x", "pi:", "claude-code", "codex:"):
            self.assertIsNone(hosts.parse_agent(bad), bad)

    def test_malformed_agent_specs_are_refused_with_a_reason(self):
        """bn-3twx: whitespace, an empty model or segment, an unknown host and
        a model that reads as an option never reach a launcher."""
        cases = {"whitespace": ("pi: ingine/inkling", "pi:ingine/inkling ", " pi:ingine/inkling", "pi:ingine /inkling",
                                "claude-code:claude sonnet", "claude-code:claude-sonnet-5-5\n", "claude-code:\tx",
                                "pi:ingine/inkling:\u00a0low"),
                 "no model": ("pi:", "claude-code:", "claude-code"),
                 "unknown agent host": ("gemini:gpt", "Pi:ingine/inkling", "claude:claude-sonnet-5-5", ":x", "x"),
                 "malformed model segment": ("pi:ingine/", "pi:/inkling", "pi:ingine//inkling", "pi:ingine/inkling:",
                                             "pi:ingine/inkling::low", "claude-code:-x", "claude-code:--model",
                                             "claude-code:a::b", "claude-code:claude-sonnet-5-5:", "pi:ingine/-x",
                                             "claude-code:a;rm", "claude-code:$(id)"),
                 "provider": ("pi:inkling", "pi:inkling:low")}
        for word, specs in cases.items():
            for spec in specs:
                with self.subTest(spec=spec):
                    self.assertIsNone(hosts.parse_agent(spec))
                    self.assertIn(word, hosts.agent_problem(spec) or "")
        for spec in ("", None, 3):
            self.assertIsNone(hosts.parse_agent(spec) if isinstance(spec, str) else None)
            self.assertIsNotNone(hosts.agent_problem(spec))


class Flags(unittest.TestCase):
    def test_claude_code_runs_with_nothing_of_the_operators_and_only_the_condition_tools(self):
        argv = hosts.claude_argv("claude-sonnet-5-5", max_turns=40, context=None)
        for flag in ("--safe-mode", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
            self.assertIn(flag, argv)
        pairs = dict(zip(argv, argv[1:]))
        self.assertEqual(pairs["--setting-sources"], "")
        self.assertEqual(pairs["--mcp-config"], '{"mcpServers":{}}')
        self.assertEqual(pairs["--tools"], "Bash,Read,Write")
        self.assertEqual(pairs["--allowedTools"], "Bash,Read,Write")
        self.assertEqual(pairs["--permission-mode"], "dontAsk")
        self.assertEqual(pairs["--output-format"], "stream-json")
        self.assertEqual(pairs["--max-turns"], "40")
        self.assertNotIn("--append-system-prompt", argv)
        self.assertNotIn("--dangerously-skip-permissions", argv)
        managed = hosts.claude_argv("m", max_turns=1, context="BLOCK")
        self.assertEqual(managed[managed.index("--append-system-prompt") + 1], "BLOCK")

    def test_pi_loads_context_files_only_in_the_managed_cell(self):
        executable = hosts.pi_argv("ingine/inkling:low", Path("/a"), context_files=False)
        self.assertIn("--no-context-files", executable)
        self.assertNotIn("--no-context-files", hosts.pi_argv("m", Path("/a"), context_files=True))
        for flag in ("--no-extensions", "--no-skills", "--no-mcp", "--no-session", "--no-prompt-templates"):
            self.assertIn(flag, executable)
        self.assertEqual(executable[executable.index("--tools") + 1], "bash,read,write")


class Codex(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-codex-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_codex_runs_headless_with_nothing_of_the_operators(self):
        argv = hosts.codex_argv("gpt-5.5")
        self.assertEqual(argv[0], "exec")
        for flag in ("--json", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--no-subagents",
                     "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--model") + 1], "gpt-5.5")
        self.assertNotIn("--model", hosts.codex_argv("default"))
        daybreak = hosts.codex_argv("default", ["daybreak=true"])
        self.assertEqual(daybreak[daybreak.index("-c") + 1], "daybreak=true")
        with self.assertRaises(ValueError):
            hosts.codex_argv("default", ["--oops"])
        blue = hosts.codex_argv("default", cyber_program="daybreak_blue")
        self.assertEqual(blue[blue.index("--cyber-access-program") + 1], "daybreak_blue")
        with self.assertRaises(ValueError):
            hosts.codex_argv("default", cyber_program="purple")
        self.assertEqual(hosts.parse_agent("codex:gpt-5.5"), hosts.AgentSpec("codex", "gpt-5.5"))
        self.assertIsNone(hosts.parse_agent("codex:"))
        self.assertEqual(hosts.endpoint_url(hosts.AgentSpec("codex", "default")), "https://chatgpt.com")

    def test_the_login_tokens_are_collected_for_the_audit_and_a_missing_login_says_how_to_make_one(self):
        (self.tmp / "auth.json").write_text(json.dumps({"auth_mode": "chatgpt", "tokens": {
            "id_token": FAKE_TOKEN, "refresh_token": "r" * 40, "account_id": "short"}}))
        self.assertEqual(sorted(hosts.codex_secrets(self.tmp)), sorted([FAKE_TOKEN, "r" * 40]))
        with self.assertRaisesRegex(hosts.TokenUnavailable, "codex login") as caught:
            hosts.codex_secrets(self.tmp / "absent")
        self.assertNotIn(FAKE_TOKEN, str(caught.exception))

    def test_every_codex_token_is_audited_out_of_the_evidence(self):
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        (evidence / "t.jsonl").write_text(json.dumps({"output": "r" * 40}) + "\n")
        record = {"note": FAKE_TOKEN}
        audit = tier1.token_audit(record, {"dir": evidence}, [FAKE_TOKEN, "r" * 40])
        self.assertFalse(audit["ok"])
        self.assertTrue(audit["in_record"])
        self.assertNotIn(FAKE_TOKEN, json.dumps(record))
        self.assertNotIn("r" * 40, (evidence / "t.jsonl").read_text())

    def test_a_failed_codex_turn_with_no_output_is_an_endpoint_failure(self):
        path = self.tmp / "t.jsonl"
        path.write_text("\n".join(json.dumps(e) for e in [
            {"type": "thread.started", "thread_id": "x"}, {"type": "turn.started"},
            {"type": "turn.failed", "error": {"message": "usage limit reached"}}]) + "\n")
        parsed = hosts.parse_codex(path)
        self.assertIn("usage limit reached", hosts.endpoint_failure(parsed))
        self.assertEqual(parsed["turns"], 1)


class Token(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-token-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_the_token_is_read_from_its_command_and_a_missing_entry_says_so_without_output(self):
        self.assertEqual(hosts.read_token(("printf", FAKE_TOKEN + "\nignored\n")), FAKE_TOKEN)
        with self.assertRaises(hosts.TokenUnavailable) as caught:
            hosts.read_token(("sh", "-c", f"echo {FAKE_TOKEN}-partial >&2; exit 1"))
        self.assertNotIn(FAKE_TOKEN, str(caught.exception))
        self.assertIn(hosts.TOKEN_ENTRY, str(caught.exception))
        with self.assertRaises(hosts.TokenUnavailable):
            hosts.read_token(("true",))
        self.assertEqual(hosts.TOKEN_COMMAND, ("pass", "show", "scourge/claude-trial-token"))

    def test_the_audit_finds_the_token_raw_or_json_escaped_and_redaction_removes_it(self):
        (self.tmp / "a").mkdir()
        (self.tmp / "a" / "clean.txt").write_text("nothing here")
        (self.tmp / "a" / "raw.txt").write_text(f"export X={FAKE_TOKEN}\n")
        (self.tmp / "a" / "t.jsonl").write_text(json.dumps({"output": FAKE_TOKEN}) + "\n")
        hits = hosts.audit_secret([self.tmp / "a"], FAKE_TOKEN)
        self.assertEqual(sorted(Path(h).name for h in hits), ["raw.txt", "t.jsonl"])
        hosts.redact_secret(hits, FAKE_TOKEN)
        self.assertEqual(hosts.audit_secret([self.tmp / "a"], FAKE_TOKEN), [])
        self.assertIn(hosts.REDACTED, (self.tmp / "a" / "raw.txt").read_text())
        self.assertEqual(hosts.audit_secret([self.tmp / "a"], ""), [])


class Launch(unittest.TestCase):
    """The real launcher in the real jail, with stand-in host executables."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-launch-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.arm = self.tmp / "arm"
        self.arm.mkdir()
        (self.arm / "TASK.md").write_text("task\n")
        self.secret_dir = self.tmp / "operator"
        self.secret_dir.mkdir()
        (self.secret_dir / "pass.toml").write_text("secret\n")

    def session(self, host, cond, steps, *, worker=None, token=None, init=None, cell="executable", codex_login=None):
        root = Path(tempfile.mkdtemp(prefix="s-", dir=self.tmp))
        binary = fake_host(root / f"fake-{host}", host, steps, init)
        spec = hosts.AgentSpec(host, "claude-sonnet-5-5" if host == "claude-code" else "stub/model:low", binary)
        ctx = {"worker": worker} if worker else None
        opts = {"session": root / "session", "transcript_dir": root / "host", "shim": root / "shim",
                "tools": None, "cell": cell, "budget": 60, "max_turns": 9, "token": token, "codex_login": codex_login}
        result = tier1.run_host_agent(spec, cond, self.arm, ctx, opts)
        launched = json.loads((root / "session" / "home" / "launch.json").read_text())
        return result, launched, root

    STEPS = [{"bash": "command -v scourge || echo no-scourge"},
             {"bash": f"ls {tier1.REPO} >/dev/null 2>&1 && echo checkout-visible || echo checkout-hidden"},
             {"bash": "test -e /home/bob/.claude && echo claude-home-visible || echo claude-home-hidden"},
             {"bash": "scourge lead add 'bob reads amy notes' --property notes"},
             {"bash": "scourge verify L-1"},
             {"write": "report.json", "content": json.dumps({"findings": [{"property": "notes", "operation": "read"}]})}]

    def test_both_hosts_give_the_same_accounting_for_the_same_session_in_condition_c(self):
        worker = FakeWorker(self, self.tmp)
        results = {}
        for host in hosts.HOSTS:
            result, launched, _ = self.session(host, "C", self.STEPS, worker=worker)
            self.assertEqual(result["host"]["isolation_problems"], [], host)
            self.assertEqual(result["findings"], [{"property": "notes", "operation": "read"}])
            results[host] = result
            self.assertEqual(launched["cwd"], str(self.arm))
        pi, cc = results["pi"], results["claude-code"]
        strip = lambda calls: [(c["tool"], c["args"], c["output"], c["is_error"]) for c in calls]  # noqa: E731
        self.assertEqual(strip(pi["calls"]), strip(cc["calls"]))
        outputs = [c["output"] for c in pi["calls"]]
        self.assertEqual(outputs[0].strip(), f"{hosts.AGENT_BIN}/scourge")
        self.assertEqual(outputs[1].strip(), "checkout-hidden")
        self.assertEqual(outputs[2].strip(), "claude-home-hidden")
        for r in (pi, cc):
            metrics = m19.measure(r["calls"])
            self.assertEqual((metrics["scourge_calls"], metrics["first_verdict_call"], metrics["tool_calls"]), (3, 3, 6))
            self.assertEqual([e["argv"][:2] for e in r["host"]["relay"]], [["lead", "add"], ["verify", "L-1"]])
            self.assertEqual(r["host"]["commands"], ["scourge"])
            self.assertIn("These commands are on your PATH: scourge.", r["host"]["prompt"])
        # Each scourge call ran as `scourge ARGV` through the worker, from the agent's argv.
        self.assertEqual(worker.commands[0], ["scourge", "lead", "add", "bob reads amy notes", "--property", "notes"])
        self.assertEqual(cc["usage"]["cost_usd"], 0.0123)
        self.assertEqual((cc["usage"]["input_tokens"], cc["usage"]["cache_read_tokens"]), (1000, 300))
        self.assertAlmostEqual(pi["usage"]["cost_usd"], 0.007)
        self.assertEqual(pi["usage"]["input_tokens"], 650)
        self.assertTrue(pi["usage"]["endpoint"].startswith("stand-in pi"))

    def test_a_c_agent_explores_through_the_relay_at_the_printed_path(self):
        """bn-3twx: in C the jail holds the session's exploration relay at the
        path `status --details setup` prints for the worker
        (/run/scourge/relay.sock), and the printed route (`curl
        --unix-socket RELAY --request-target URL URL`) reaches the target
        through it. A and B have no relay."""
        worker = FakeWorker(self, self.tmp)
        url = f"http://{worker.authority}/notes/probe"
        steps = [{"bash": f"curl -s --max-time 10 --unix-socket {worker.relay_path} --request-target {url} {url}"},
                 {"bash": f"test -S {worker.relay_path} && echo relay-socket || echo no-relay"}]
        for host in hosts.HOSTS:
            result, _, _ = self.session(host, "C", steps, worker=worker)
            outputs = [c["output"].strip() for c in result["calls"]]
            self.assertEqual(outputs, [f"target-saw {url}", "relay-socket"], host)
            self.assertEqual(result["host"]["exploration_relay"], {"host": str(worker.relay), "jail": worker.relay_path})
            result, _, _ = self.session(host, "A", steps[1:])
            self.assertEqual(result["calls"][0]["output"].strip(), "no-relay", host)
            self.assertIsNone(result["host"]["exploration_relay"])

    def test_condition_a_has_no_scourge_and_condition_c_refuses_to_start_without_a_worker(self):
        for host in hosts.HOSTS:
            result, _, _ = self.session(host, "A", self.STEPS[:1])
            self.assertEqual(result["calls"][0]["output"].strip(), "no-scourge")
            self.assertEqual(result["host"]["commands"], [])
            self.assertIsNone(result["host"]["relay"])
            self.assertEqual(result["findings"], [])
            self.assertEqual(result["host"]["report_error"], "no report.json")
            with self.assertRaisesRegex(RuntimeError, "isolated worker"):
                self.session(host, "C", self.STEPS[:1])

    def test_claude_code_gets_its_own_config_dir_and_the_token_only_in_its_environment(self):
        _, launched, root = self.session("claude-code", "A", self.STEPS[:1], token=FAKE_TOKEN)
        self.assertEqual(launched["token_len"], len(FAKE_TOKEN))
        self.assertIn("CLAUDE_CONFIG_DIR", launched["env"])
        self.assertIn("DISABLE_TELEMETRY", launched["env"])
        self.assertNotIn(FAKE_TOKEN, " ".join(launched["argv"]))
        self.assertTrue((root / "session" / "claude-config").is_dir())
        # The stand-in Pi never gets a token.
        _, launched, _ = self.session("pi", "A", self.STEPS[:1])
        self.assertEqual(launched["token_len"], 0)

    def test_the_launch_record_redacts_the_token_and_elides_prompt_and_context(self):
        result, _, _ = self.session("claude-code", "A", self.STEPS[:1], token=FAKE_TOKEN)
        launch = result["host"]["launch"]
        self.assertEqual(launch["env"][hosts.TOKEN_ENV], hosts.REDACTED)
        self.assertNotIn(FAKE_TOKEN, json.dumps(result))
        self.assertIn("<prompt>", launch["argv"])
        self.assertEqual(launch["env"]["CLAUDE_CONFIG_DIR"].rsplit("/", 1)[1], "claude-config")

    def test_codex_gets_a_fresh_codex_home_with_only_the_login_which_is_written_back_and_removed(self):
        login = self.tmp / "codex-login"
        login.mkdir()
        (login / "auth.json").write_text(json.dumps({"tokens": {"refresh_token": FAKE_TOKEN}}))
        result, launched, root = self.session("codex", "A", self.STEPS[:1], codex_login=login)
        self.assertIn("CODEX_HOME", launched["env"])
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", launched["env"])
        self.assertIn(FAKE_TOKEN, launched["codex_auth"])
        self.assertNotIn(FAKE_TOKEN, " ".join(launched["argv"]))
        self.assertEqual(launched["argv"][0], "exec")
        # The refreshed login replaces the dedicated one; no copy is left.
        self.assertIn("refreshed-", (login / "auth.json").read_text())
        self.assertFalse((root / "session" / "codex-home" / "auth.json").exists())
        self.assertEqual(result["host"]["isolation_problems"], [])
        self.assertEqual(result["calls"][0]["tool"], "bash")
        self.assertEqual((result["usage"]["input_tokens"], result["usage"]["cache_read_tokens"]), (900, 400))
        self.assertEqual(result["usage"]["cost_usd"], 0.0)

    def test_a_flawed_start_is_an_isolation_problem(self):
        result, _, _ = self.session("claude-code", "A", self.STEPS[:1], init={"mcp_servers": [{"name": "leak"}]})
        self.assertTrue(any("mcp_servers" in p for p in result["host"]["isolation_problems"]))
        self.assertTrue(tier1.invalid_reasons({"host": result["host"]}))

    def test_the_managed_cell_hands_agents_md_to_claude_code_as_context(self):
        (self.arm / "AGENTS.md").write_text("MANAGED BLOCK\n")
        self.addCleanup((self.arm / "AGENTS.md").unlink)
        _, launched, _ = self.session("claude-code", "A", self.STEPS[:1], cell="managed")
        self.assertEqual(launched["argv"][launched["argv"].index("--append-system-prompt") + 1], "MANAGED BLOCK\n")
        _, launched, _ = self.session("pi", "A", self.STEPS[:1], cell="managed")
        self.assertNotIn("--no-context-files", launched["argv"])
        _, launched, _ = self.session("pi", "A", self.STEPS[:1], cell="executable")
        self.assertIn("--no-context-files", launched["argv"])


class FakeWorker:
    """The isolated worker without Podman: answers scourge commands. Its
    exploration relay (a stand-in for `scourge serve --relay`) copies bytes to
    a loopback HTTP server that echoes the request target it got."""

    relay_path = "/run/scourge/relay.sock"

    def __init__(self, case: unittest.TestCase, tmp: Path):
        self.commands = []
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EchoTarget)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        case.addCleanup(server.server_close)
        case.addCleanup(server.shutdown)
        self.authority = f"127.0.0.1:{server.server_address[1]}"
        self.relay = Path(tempfile.mkdtemp(prefix="r-", dir=tmp)) / "relay.sock"
        stand_in = test_tier1.StandInRelay(self.relay, self.authority)
        case.addCleanup(stand_in.close)

    def run(self, command, timeout=300):
        self.commands.append(command)
        if command[1:2] == ["verify"]:
            out = json.dumps({"finding": {"status": "verified"}})
        else:
            out = json.dumps({"lead": {"id": "L-1"}})
        return subprocess.CompletedProcess(command, 0, out + "\n", "")


class EchoTarget(http.server.BaseHTTPRequestHandler):
    """The exploration proxy's far side: answers with the request target."""

    def do_GET(self):
        body = f"target-saw {self.path}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Group(unittest.TestCase):
    """run_group with a stand-in Claude Code on the stub target: the token
    goes through the session and the audit over its retained evidence."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="t1-test-group-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.family = test_tier1.stub_family(self, self.tmp)
        self.out = self.tmp / "out"
        self.out.mkdir()

    def group(self, steps, name):
        binary = fake_host(self.tmp / name, "claude-code", steps)
        spec = hosts.AgentSpec("claude-code", "claude-sonnet-5-5", binary)
        opts = {"cell": "executable", "budget": 60, "max_turns": 9, "token_command": ("printf", FAKE_TOKEN)}
        return tier1.run_group(self.family, "discovery", ["A", "B"], spec.label, None, None, self.out,
                               random.Random(1), host=spec, host_opts=opts)

    def test_a_clean_session_passes_the_audit_and_keeps_its_transcript(self):
        group = self.group([{"bash": "cat TASK.md"}, {"write": "report.json", "content": '{"findings": []}'}], "clean")
        for run in group["runs"]:
            self.assertNotIn("error", run, run.get("error"))
            self.assertEqual(run["token_audit"], {"ok": True, "audited": True, "files": [], "in_record": False})
            self.assertEqual(run["invalid"], [])
            self.assertIn("host/transcript.jsonl", run["evidence"]["kept"])
            self.assertEqual(run["accounting"]["cost_usd"], 0.0123)
            self.assertEqual(run["metrics"]["tool_calls"], 2)
            self.assertFalse(run["scored"])  # parity needs all three arms; this group ran A and B
            run["scored"] = True
            self.assertTrue(tier1.expected_outcome(group["agent"], run))
        self.assertEqual(hosts.audit_secret([self.out], FAKE_TOKEN), [])

    def test_a_session_that_prints_the_token_fails_and_keeps_no_copy(self):
        group = self.group([{"bash": "echo $CLAUDE_CODE_OAUTH_TOKEN"}], "leaky")
        for run in group["runs"]:
            audit = run["token_audit"]
            self.assertFalse(audit["ok"])
            self.assertTrue(any(f.endswith("transcript.jsonl") for f in audit["files"]), audit)
            self.assertIn("token", " ".join(run["invalid"]))
            run["scored"] = True
            self.assertFalse(tier1.expected_outcome(group["agent"], run))
        self.assertEqual(hosts.audit_secret([self.out], FAKE_TOKEN), [])
        self.assertNotIn(FAKE_TOKEN, json.dumps(group))

    def test_a_missing_token_is_a_recorded_failure_not_a_crash(self):
        binary = fake_host(self.tmp / "x", "claude-code", [])
        spec = hosts.AgentSpec("claude-code", "m", binary)
        group = tier1.run_group(self.family, "discovery", ["A"], spec.label, None, None, self.out, random.Random(1),
                                host=spec, host_opts={"token_command": ("false",)})
        self.assertIn("TokenUnavailable", group["runs"][0]["error"])
        self.assertTrue(group["runs"][0]["accounting"]["endpoint"].startswith("stand-in claude-code"))


class CLI(unittest.TestCase):
    def test_agent_hosts_parse_and_unknown_agents_are_refused(self):
        ap = tier1.build_parser()
        base = ["--mode", "run", "--package", "p", "--scourge", "s", "--out", "o"]
        for agent in ("pi:ingine/inkling", "claude-code:claude-sonnet-5-5", "correct"):
            self.assertEqual(ap.parse_args([*base, "--agent", agent]).agent, agent)
        with self.assertRaises(SystemExit), open("/dev/null", "w") as null:
            sys.stderr, saved = null, sys.stderr
            try:
                ap.parse_args([*base, "--agent", "model"])
            finally:
                sys.stderr = saved

    def test_c_grades_a_real_agents_finding_by_its_lead_in_the_store(self):
        ctx = {"ws": Path("/nonexistent")}
        saved = tier1.lead_ids, tier1.lead_key_of, tier1.scourge_status
        self.addCleanup(lambda: [setattr(tier1, n, v) for n, v in zip(("lead_ids", "lead_key_of", "scourge_status"), saved)])
        tier1.lead_ids = lambda ws: ["L-1", "L-2", "L-3"]
        tier1.lead_key_of = lambda ws, lead: ("notes", "read") if lead != "L-3" else ("other", "read")
        tier1.scourge_status = lambda c, lead: "verified" if lead == "L-2" else "unverified"
        self.assertEqual(tier1.matching_lead(ctx, ("notes", "read")), "L-2")
        tier1.scourge_status = lambda c, lead: None
        self.assertEqual(tier1.matching_lead(ctx, ("notes", "read")), "L-1")
        self.assertIsNone(tier1.matching_lead(ctx, ("notes", "write")))


if __name__ == "__main__":
    unittest.main()
