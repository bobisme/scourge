"""Agent hosts for the Tier 1 runner (bn-2zhz): Pi and headless Claude Code.

Both hosts run a real tool-using agent inside the same bubblewrap jail
(run.jail_base) with the same visibility boundary, and both transcripts parse
to one accounting: tool calls in order, usage and cost where the host reports
them, the final text, errors, and the isolation the host itself reports at
start.

Agent specs on the command line:
  pi:<provider/model>[:<thinking>]   Pi, the M1.9 launcher (run.pi_mounts). With
                                     no thinking suffix, `:low`, the level M1.9
                                     r4-r6 used for ingine/inkling.
  claude-code:<model>                `claude -p --output-format stream-json`.

Claude Code's login is a revocable token the operator keeps in `pass` at
TOKEN_ENTRY. The runner reads it at session start and hands it to that one
session as CLAUDE_CODE_OAUTH_TOKEN in the process environment only: never in
argv, never in a record. `audit_secret` then fails the session if the token
string appears in any retained file.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import run as m19

HOSTS = ("pi", "claude-code")
DEFAULT_PI_THINKING = "low"  # M1.9 r4-r6, ingine/inkling (docs/adr/m1-9-trial-rescope.md)
PI_THINKING = ("off", "minimal", "low", "medium", "high", "xhigh", "max")
TOKEN_ENTRY = "scourge/claude-trial-token"
TOKEN_COMMAND = ("pass", "show", TOKEN_ENTRY)
TOKEN_ENV = "CLAUDE_CODE_OAUTH_TOKEN"
REDACTED = "[REDACTED]"
AGENT_BIN = m19.AGENT_BIN
AGENT_DIR_IN_JAIL = "/opt/agent"
CLAUDE_IN_JAIL = f"{AGENT_DIR_IN_JAIL}/claude"
# The built-in tools each host gets. Every condition gets the same ones; what a
# condition adds is on PATH (tier1.CONDITION_COMMANDS).
HOST_TOOLS = {"pi": ("bash", "read", "write"), "claude-code": ("Bash", "Read", "Write")}
CLAUDE_PERMISSION_MODE = "dontAsk"  # allowed tools run, anything else is denied; nothing prompts
# Claude Code's own egress beyond the model API, switched off.
CLAUDE_QUIET_ENV = {"DISABLE_TELEMETRY": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                    "DISABLE_AUTOUPDATER": "1", "DISABLE_ERROR_REPORTING": "1"}
ENDPOINTS = {"claude-code": "https://api.anthropic.com (Claude Code subscription login)"}


@dataclass(frozen=True)
class AgentSpec:
    host: str
    model: str
    binary: Path | None = None  # a stand-in executable (tests) instead of the installed host

    @property
    def label(self) -> str:
        return f"{self.host}:{self.model}"


MODEL_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-\[\]@+]*")


def agent_problem(spec) -> str | None:
    """Why SPEC is not an agent host spec; None when it is one. A spec is
    `pi:<provider>/<model>[:<thinking>]` or `claude-code:<model>`: a known
    host, a non-empty model, no whitespace or control character anywhere, no
    empty `:` or `/` segment, and no segment that could read as an option."""
    if not isinstance(spec, str) or not spec:
        return "empty agent spec"
    if any(ch.isspace() or not ch.isprintable() for ch in spec):
        return "the agent spec holds whitespace or a control character"
    host, sep, model = spec.partition(":")
    if host not in HOSTS:
        return f"unknown agent host {host!r}; expected one of {', '.join(HOSTS)}"
    if not sep or not model:
        return f"no model after {host}:"
    parts = model.split(":")
    if host == "pi":
        if len(parts) > 1 and parts[-1] in PI_THINKING:
            parts = parts[:-1]
        provider, slash, name = ":".join(parts).partition("/")
        if not slash:
            return "a pi model is <provider>/<model>"
        words = [provider, *name.split("/")]
        words = [w for p in words for w in p.split(":")]
    else:
        words = parts
    bad = [w for w in words if not MODEL_WORD.fullmatch(w)]
    if bad:
        return f"malformed model segment {bad[0]!r} in {model!r}"
    return None


def parse_agent(spec: str, binary: Path | None = None) -> AgentSpec | None:
    """`pi:<provider/model>[:<thinking>]` or `claude-code:<model>`; None for
    anything else (agent_problem says why)."""
    if agent_problem(spec) is not None:
        return None
    host, _, model = spec.partition(":")
    if host == "pi":
        name, _, level = model.rpartition(":")
        if not name or level not in PI_THINKING:
            model = f"{model}:{DEFAULT_PI_THINKING}"
    return AgentSpec(host, model, binary)


def pi_endpoint(model: str) -> str:
    """The provider base URL Pi will call, from the operator's Pi config."""
    provider = model.split("/", 1)[0]
    try:
        models = json.loads((Path.home() / ".pi" / "agent" / "models.json").read_text())
    except (OSError, ValueError):
        return f"pi provider {provider}"
    url = ((models.get("providers") or {}).get(provider) or {}).get("baseUrl")
    return f"{url} (pi provider {provider})" if url else f"pi provider {provider}"


def endpoint(spec: AgentSpec) -> str:
    if spec.binary is not None:
        return f"stand-in {spec.host} at {spec.binary} (no model endpoint)"
    return pi_endpoint(spec.model) if spec.host == "pi" else ENDPOINTS[spec.host]


# ---------------------------------------------------------------------------
# The Claude Code login token


class TokenUnavailable(RuntimeError):
    pass


def read_token(command=TOKEN_COMMAND) -> str:
    """The token, read once per session. The value stays in memory; neither it
    nor the command's output is printed or recorded."""
    try:
        proc = subprocess.run(list(command), capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise TokenUnavailable(f"cannot run {command[0]}: {type(error).__name__}") from None
    lines = proc.stdout.splitlines()
    token = lines[0].strip() if lines else ""
    if proc.returncode != 0 or not token:
        raise TokenUnavailable(f"`{' '.join(command[:2])} {TOKEN_ENTRY}` gave no token (exit {proc.returncode}); "
                               "the operator has not stored it, or the store is locked")
    return token


def audit_secret(paths, secret: str | None) -> list[str]:
    """Every file under PATHS that holds SECRET, in any of the forms a record
    could carry it (raw or JSON-escaped). An empty secret audits nothing."""
    if not secret:
        return []
    needles = {secret.encode(), json.dumps(secret)[1:-1].encode()}
    hits = []
    for root in paths:
        root = Path(root)
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
        for path in files:
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if any(n in data for n in needles):
                hits.append(str(path))
    return hits


def redact_secret(files, secret: str) -> None:
    """Overwrite SECRET in FILES so a failed audit leaves no copy behind."""
    for name in files:
        path = Path(name)
        data = path.read_bytes()
        for needle in {secret.encode(), json.dumps(secret)[1:-1].encode()}:
            data = data.replace(needle, REDACTED.encode())
        path.write_bytes(data)


# ---------------------------------------------------------------------------
# Launch


def pi_argv(model: str, agent: Path, *, context_files: bool, tools=HOST_TOOLS["pi"]) -> list[str]:
    argv = ["--agent-dir", str(agent), "-p", "--mode", "json", "--model", model, "--no-session", "--no-extensions",
            "--no-skills", "--no-prompt-templates", "--no-mcp", "--no-themes", "--tools", ",".join(tools)]
    if not context_files:
        argv.append("--no-context-files")
    return argv


def claude_argv(model: str, *, max_turns: int, context: str | None, tools=HOST_TOOLS["claude-code"]) -> list[str]:
    """Headless Claude Code with nothing of the operator's: safe mode (no
    CLAUDE.md, skills, installed plugins, hooks, MCP servers, custom agents or
    auto-memory), no setting sources, an empty strict MCP config, no slash
    commands, the condition's tools only and no permission prompts. The
    session's init event is checked against this (isolation_problems)."""
    argv = ["-p", "--output-format", "stream-json", "--verbose", "--model", model, "--safe-mode",
            "--setting-sources", "", "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
            "--disable-slash-commands", "--tools", ",".join(tools), "--allowedTools", ",".join(tools),
            "--permission-mode", CLAUDE_PERMISSION_MODE, "--no-session-persistence", "--max-turns", str(max_turns)]
    if context is not None:
        # The managed cell's AGENTS.md, which Pi loads as a context file. Claude
        # Code in safe mode loads no project memory, so it is appended here.
        argv += ["--append-system-prompt", context]
    return argv


def host_binary(spec: AgentSpec) -> Path:
    if spec.binary is not None:
        return Path(spec.binary).resolve()
    found = shutil.which("claude" if spec.host == "claude-code" else "pi")
    if not found:
        raise FileNotFoundError(f"{spec.host} is not installed")
    return Path(found).resolve()


def launch(spec: AgentSpec, *, session: Path, jail: list[str], cwd: Path, prompt: str, context: str | None,
           budget: int, max_turns: int, out_dir: Path, token: str | None = None) -> dict:
    """Run one agent session inside JAIL (a bwrap argv whose root is SESSION)
    with CWD as its working directory. Writes transcript.jsonl and
    agent.stderr to OUT_DIR. Returns the launch record: argv with the prompt
    and context elided, the environment with the token redacted, exit, wall
    time and whether the budget ran out."""
    for sub in ("home", "tmp"):
        (session / sub).mkdir(exist_ok=True)
    env = {"PATH": f"{AGENT_BIN}:/usr/bin:/bin", "HOME": str(session / "home"), "LANG": "C.UTF-8",
           "TMPDIR": str(session / "tmp"), "TERM": "dumb"}
    agent = None
    if spec.host == "pi":
        env |= {"PI_SKIP_VERSION_CHECK": "1", "PI_TELEMETRY": "0"}
        if spec.binary is None:
            agent = m19.agent_dir(session)
            mounts, launcher = m19.pi_mounts(agent)
        else:
            agent = session / "agent"
            agent.mkdir(mode=0o700, exist_ok=True)
            (agent / "settings.json").write_text("{}")
            mounts, launcher = ["--ro-bind", str(host_binary(spec)), f"{AGENT_DIR_IN_JAIL}/pi"], [f"{AGENT_DIR_IN_JAIL}/pi"]
        argv = pi_argv(spec.model, agent, context_files=context is not None)
    else:
        config = session / "claude-config"
        config.mkdir(mode=0o700, exist_ok=True)
        env |= CLAUDE_QUIET_ENV | {"CLAUDE_CONFIG_DIR": str(config)}
        mounts, launcher = ["--ro-bind", str(host_binary(spec)), CLAUDE_IN_JAIL], [CLAUDE_IN_JAIL]
        argv = claude_argv(spec.model, max_turns=max_turns, context=context)
    full = [*jail, *mounts, "--chdir", str(cwd), "--", *launcher, *argv, "--", prompt]
    run_env = dict(env)
    if token:
        run_env[TOKEN_ENV] = token  # the process environment only
    out_dir.mkdir(parents=True, exist_ok=True)
    started, timed_out = time.monotonic(), False
    try:
        with (out_dir / "transcript.jsonl").open("w") as out, (out_dir / "agent.stderr").open("w") as err:
            proc = subprocess.Popen(full, cwd=cwd, env=run_env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    start_new_session=True)
            try:
                proc.wait(timeout=budget)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(proc.pid, signal.SIGTERM)  # bwrap's PID namespace takes every agent process with it
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
    finally:
        if agent is not None:
            m19.scrub_agent_dir(agent)
    shown = ["<prompt>" if a == prompt else "<context>" if context is not None and a == context else a for a in full]
    return {"host": spec.host, "model": spec.model, "argv": shown,
            "env": env | ({TOKEN_ENV: REDACTED} if token else {}), "exit": proc.returncode, "timed_out": timed_out,
            "elapsed_seconds": round(time.monotonic() - started, 1), "budget_seconds": budget,
            "max_turns": max_turns if spec.host == "claude-code" else None,
            "context_loaded": "AGENTS.md" if context is not None else None}


# ---------------------------------------------------------------------------
# Transcripts: one accounting for both hosts


def empty_usage() -> dict:
    return {"input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0, "cost_usd": 0.0}


def _events(path: Path) -> tuple[list[dict], int]:
    """The JSON objects of a JSON-lines transcript and the count of lines that
    were not one."""
    events, bad = [], 0
    for line in path.read_text(errors="replace").splitlines() if path.is_file() else []:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(event, dict):
            events.append(event)
        else:
            bad += 1
    return events, bad


def parse_pi(path: Path) -> dict:
    calls, pending, errors, failed = [], {}, [], []
    usage, final_text, last_text, turns, init = empty_usage(), "", "", 0, None
    events, unparsed = _events(path)
    for e in events:
        t = e.get("type")
        if t == "message_end":
            m = e.get("message") or {}
            if m.get("role") == "system":
                sections = m.get("sections") or {}
                init = {"sections": sorted(sections),
                        "tools": re.findall(r"^- ([A-Za-z0-9_]+):", sections.get("tools", ""), re.M)}
            elif m.get("role") == "assistant":
                turns += 1
                u = m.get("usage") or {}
                usage["input_tokens"] += int(u.get("input", 0))
                usage["output_tokens"] += int(u.get("output", 0))
                usage["cache_read_tokens"] += int(u.get("cacheRead", 0))
                usage["cache_write_tokens"] += int(u.get("cacheWrite", 0))
                usage["cost_usd"] += float((u.get("cost") or {}).get("total", 0) or 0)
                if m.get("stopReason") in ("error", "aborted"):
                    errors.append(m.get("errorMessage") or m.get("stopReason"))
                if m.get("stopReason") == "error":  # the model request itself failed; "aborted" is a stop, not a failure
                    failed.append(m.get("errorMessage") or "error")
                text = "".join(x.get("text", "") for x in m.get("content", []) if x.get("type") == "text")
                last_text = text or last_text
        elif t == "tool_execution_start":
            pending[e.get("toolCallId")] = {"tool": e.get("toolName"), "args": e.get("args")}
        elif t == "tool_execution_end":
            c = pending.pop(e.get("toolCallId"), {"tool": e.get("toolName"), "args": None})
            res = e.get("result") if isinstance(e.get("result"), dict) else {}
            text = "".join(x.get("text", "") for x in res.get("content") or [] if isinstance(x, dict))
            structured = res.get("structuredContent")  # a dict for bash; a string for some tools
            c.update({"output": text, "is_error": bool(e.get("isError")),
                      "exit_code": structured.get("exit_code") if isinstance(structured, dict) else None})
            calls.append(c)
        elif t == "agent_end":
            for m in reversed(e.get("messages") or []):
                if m.get("role") == "assistant":
                    final_text = "".join(x.get("text", "") for x in m.get("content", []) if x.get("type") == "text")
                    if final_text:
                        break
    for c in pending.values():  # started, never finished (budget ran out)
        calls.append(c | {"output": "", "is_error": True, "exit_code": None, "unfinished": True})
    return {"host": "pi", "calls": calls, "final_text": final_text or last_text, "usage": usage, "errors": errors,
            "request_errors": failed, "turns": turns, "init": init, "unparsed_lines": unparsed}


CLAUDE_TOOL_NAMES = {"Bash": "bash", "Read": "read", "Write": "write", "Edit": "edit"}


def claude_call(name: str, args) -> dict:
    """A Claude Code tool call in the accounting's terms: the tool names and
    argument keys Pi uses, so measure() and boundary_audit() read both."""
    args = dict(args) if isinstance(args, dict) else {"input": args}
    if "file_path" in args:
        args["path"] = args.pop("file_path")
    return {"tool": CLAUDE_TOOL_NAMES.get(name, name), "host_tool": name, "args": args}


def _tool_result_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(x.get("text", "") for x in content if isinstance(x, dict) and x.get("type") == "text")
    return ""


def parse_claude(path: Path) -> dict:
    calls, pending, order, errors, failed = [], {}, [], [], []
    per_message, result, init, last_text, turns = {}, None, None, "", 0
    events, unparsed = _events(path)
    for e in events:
        t = e.get("type")
        if t == "system" and e.get("subtype") == "init":
            init = {k: e.get(k) for k in ("tools", "mcp_servers", "slash_commands", "skills", "agents", "plugins",
                                          "memory_paths", "analytics_disabled", "permissionMode", "model",
                                          "apiKeySource", "additional_directories", "output_style",
                                          "claude_code_version", "cwd")}
        elif t == "assistant":
            m = e.get("message") or {}
            if e.get("error"):
                errors.append(f"{e.get('error')}: {e.get('api_error') or _tool_result_text(m.get('content'))}")
                failed.append(str(e.get("error")))
            mid = m.get("id")
            if mid not in per_message:
                turns += 1
            if isinstance(m.get("usage"), dict):
                per_message[mid] = m["usage"]
            for item in m.get("content") or []:
                if item.get("type") == "tool_use":
                    pending[item.get("id")] = claude_call(item.get("name"), item.get("input"))
                    order.append(item.get("id"))
                elif item.get("type") == "text" and item.get("text"):
                    last_text = item["text"]
        elif t == "user":
            for item in (e.get("message") or {}).get("content") or []:
                if isinstance(item, dict) and item.get("type") == "tool_result":
                    c = pending.pop(item.get("tool_use_id"), None)
                    if c is None:
                        continue
                    c.update({"output": _tool_result_text(item.get("content")), "is_error": bool(item.get("is_error")),
                              "exit_code": None})
                    calls.append(c)
        elif t == "result":
            result = e
    for tid in order:  # started, never answered (budget or turn limit ran out)
        if tid in pending:
            calls.append(pending.pop(tid) | {"output": "", "is_error": True, "exit_code": None, "unfinished": True})
    usage = empty_usage()
    source = [result.get("usage")] if result and isinstance(result.get("usage"), dict) else list(per_message.values())
    for u in source:
        usage["input_tokens"] += int(u.get("input_tokens", 0) or 0)
        usage["output_tokens"] += int(u.get("output_tokens", 0) or 0)
        usage["cache_read_tokens"] += int(u.get("cache_read_input_tokens", 0) or 0)
        usage["cache_write_tokens"] += int(u.get("cache_creation_input_tokens", 0) or 0)
    final_text = last_text
    if result is not None:
        usage["cost_usd"] = float(result.get("total_cost_usd", 0) or 0)
        turns = int(result.get("num_turns", turns) or turns)
        if isinstance(result.get("result"), str):
            final_text = result["result"]
        if result.get("is_error") or result.get("subtype") not in (None, "success"):
            errors.append(f"result {result.get('subtype')}: {result.get('api_error') or result.get('terminal_reason')}")
            if result.get("api_error"):
                failed.append(str(result["api_error"]))
    else:
        errors.append("no result event: the session did not finish")
    return {"host": "claude-code", "calls": calls, "final_text": final_text, "usage": usage,
            "errors": list(dict.fromkeys(e for e in errors if e)),
            "request_errors": list(dict.fromkeys(failed)), "turns": turns, "init": init,
            "unparsed_lines": unparsed, "terminal_reason": (result or {}).get("terminal_reason")}


ENDPOINT_UNAVAILABLE = "model_endpoint_unavailable"


def endpoint_failure(parsed: dict) -> str | None:
    """Why a session's model endpoint was unavailable; None when it was not.
    The signal is both: no output token at all, and the host's own report
    that a model request failed (Pi: an assistant message that stopped with
    `error`; Claude Code: an assistant event or result carrying an API
    error). A session that produced nothing without a failed request (a
    model that answered with an empty turn, a budget that ran out) is not
    an endpoint failure."""
    failed = parsed.get("request_errors") or []
    if (parsed.get("usage") or {}).get("output_tokens", 0) == 0 and failed:
        return f"0 output tokens and {len(failed)} failed model request(s): {'; '.join(failed)[:300]}"
    return None


def endpoint_url(spec: AgentSpec) -> str | None:
    """The URL to probe for SPEC's endpoint: Pi's provider base URL from the
    operator's Pi config, Claude Code's API host. None when there is nothing
    to probe (a stand-in host, or a Pi provider with no base URL)."""
    if spec.binary is not None:
        return None
    if spec.host == "claude-code":
        return "https://api.anthropic.com"
    provider = spec.model.split("/", 1)[0]
    try:
        models = json.loads((Path.home() / ".pi" / "agent" / "models.json").read_text())
    except (OSError, ValueError):
        return None
    url = ((models.get("providers") or {}).get(provider) or {}).get("baseUrl")
    return str(url) if url else None


def http_probe(url: str, timeout: float) -> str | None:
    """None when URL answers at all (any HTTP status: the endpoint is up);
    otherwise why it does not."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=timeout):
            return None
    except urllib.error.HTTPError as error:
        error.close()
        return None
    except (urllib.error.URLError, OSError, ValueError) as error:
        return f"{type(error).__name__}: {getattr(error, 'reason', error)}"


def preflight(spec: AgentSpec, probe=http_probe, timeout: float = 10.0) -> str | None:
    """Why SPEC's model endpoint cannot be reached now; None when it can, or
    when there is nothing to probe. No model call is made."""
    url = endpoint_url(spec)
    if url is None:
        return None
    problem = probe(url, timeout)
    return f"{url}: {problem}" if problem else None


def parse(host: str, path: Path) -> dict:
    return parse_pi(path) if host == "pi" else parse_claude(path)


def isolation_problems(host: str, init: dict | None, tools=None) -> list[str]:
    """What the host reported loading at start, against what the session was
    given. Any problem invalidates the session."""
    tools = sorted(tools or HOST_TOOLS[host])
    if not init:
        return [f"{host} reported no start-up state (no init/system event)"]
    problems = []
    if sorted(init.get("tools") or []) != tools:
        problems.append(f"tools {sorted(init.get('tools') or [])}, expected {tools}")
    if host == "pi":
        return problems
    for key in ("mcp_servers", "skills", "slash_commands", "additional_directories"):
        if init.get(key):
            problems.append(f"{key} loaded: {init.get(key)}")
    if init.get("memory_paths"):
        problems.append(f"auto-memory on: {init.get('memory_paths')}")
    foreign = [p for p in init.get("plugins") or [] if not isinstance(p, dict) or p.get("path") != "builtin"]
    if foreign:
        problems.append(f"non-built-in plugins loaded: {foreign}")
    if init.get("analytics_disabled") is not True:
        problems.append("analytics not disabled")
    if init.get("permissionMode") != CLAUDE_PERMISSION_MODE:
        problems.append(f"permission mode {init.get('permissionMode')}, expected {CLAUDE_PERMISSION_MODE}")
    return problems
