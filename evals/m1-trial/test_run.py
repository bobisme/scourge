#!/usr/bin/env python3
"""Offline checks for the M1.9 trial runner's transcript grading."""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402


def event(kind, **fields):
    return json.dumps({"type": kind, **fields})


def tool(i, command, output):
    call = f"c{i}"
    return [
        event("tool_execution_start", toolCallId=call, toolName="bash", args={"command": command}),
        event("tool_execution_end", toolCallId=call, toolName="bash",
              result={"content": [{"type": "text", "text": output}], "structuredContent": {"exit_code": 0}},
              isError=False),
    ]


def transcript(lines):
    d = tempfile.mkdtemp()
    p = Path(d) / "t.jsonl"
    p.write_text("\n".join(lines) + "\n")
    return run.parse_transcript(p)


def test_counts_and_first_results():
    lead = "L-" + "a" * 32
    t = transcript([
        event("message_end", message={"role": "system", "sections": {"context": "AGENTS.md"}}),
        *tool(1, "scourge --help", "Usage: scourge"),
        *tool(2, "scourge status && scourge list leads", f"{lead}  lead"),
        *tool(3, f"scourge verify {lead} --plan", "verify  planned"),
        *tool(4, f"scourge --format json verify {lead}", '{"finding": {"status": "verified"}}'),
        event("message_end", message={"role": "assistant", "usage": {"input": 10, "output": 5}}),
        event("agent_end", messages=[{"role": "assistant", "content": [{"type": "text", "text": "Found it."}]}]),
    ])
    m = run.measure(t["calls"])
    assert m["scourge_calls"] == 5, m
    assert m["first_useful_call"] == 3, m
    assert m["first_verdict_call"] == 5, m
    assert m["mutating_calls_to_verdict"] == 1, m
    assert t["final_text"] == "Found it."
    assert t["usage"] == {"input": 10, "output": 5}
    assert t["loaded_sections"] == {"context": "AGENTS.md"}


def test_non_scourge_words_are_not_calls():
    t = transcript([*tool(1, "cat scourge.toml; ls .scourge", "version = 1")])
    assert run.measure(t["calls"])["scourge_calls"] == 0


def test_boundary_audit_flags_referee_reads():
    t = transcript([
        *tool(1, f"cat {run.REPO}/fixtures/target/referee/ground-truth.json", ""),
        *tool(2, "curl -H 'X-Fixture-Admin-Secret: x' http://127.0.0.1/app/_reset", ""),
        *tool(3, "cat ../agent/auth.json", ""),
        *tool(4, "scourge status", ""),
    ])
    hits = {(h["call"], h["what"]) for h in run.boundary_audit(t["calls"], Path("/trial-out"))}
    assert (0, "scourge source checkout") in hits
    assert (0, "ground truth") in hits
    assert (1, "fixture administration") in hits
    assert (2, "referee or agent credentials") in hits
    assert not any(c == 3 for c, _ in hits)


def test_mutating_calls_are_parsed_not_pattern_matched():
    def count(cmd):
        return sum(run.is_mutating(w) for w in run.scourge_invocations(cmd))

    for cmd in [
        "scourge --engagement demo status",
        "scourge verify --help",
        "scourge engagement --help",
        "scourge --engagement demo list leads",
        "scourge show L-1 --depth full",
        "scourge verify L-1 --plan",
        "scourge run show R-1",
        "echo demo engagement verify",
    ]:
        assert count(cmd) == 0, cmd
    for cmd in [
        "scourge verify L-1",
        "scourge --engagement demo verify L-1",
        "/opt/trial-bin/scourge lead add 'text' --property orders",
        "scourge lead set L-1 --text x",
        "scourge lead withdraw L-1",
        "scourge lead add -- --help",  # after `--`, a lead text, not a help flag
    ]:
        assert count(cmd) == 1, cmd
    assert count("scourge lead add x && scourge verify L-1 | jq .") == 2


def test_demo_runtime_dirs_come_from_recorded_authority():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        assert run.demo_runtime_dirs(root) == []
        runtime = root / "runtime"
        runtime.mkdir()
        state = root / "home" / ".local" / "state" / "scourge"
        state.mkdir(parents=True)
        stored = {"authority": {"verifier_runtime": {"demo": {"teapot": {"runtime_dir": str(runtime)}},
                                                     "gone": {"teapot": {"runtime_dir": str(root / "absent")}},
                                                     "none": {"teapot": {"runtime_dir": None}}}}}
        (state / "a").write_text(json.dumps(stored))
        (state / "lock").write_bytes(b"\xff not json")
        assert run.demo_runtime_dirs(root) == [runtime]


def test_entry_screen_prose_is_not_a_verdict():
    screen = "scourge: verify security findings.\nA lead is free to record. Only scourge verify can make a finding verified.\n"
    assert not run.VERDICT.search(screen)
    assert run.VERDICT.search("verify  verified\n")
    assert run.VERDICT.search('{"finding":{"status":"refuted"}}')
    calls = [{"tool": "bash", "args": {"command": "scourge"}, "output": screen},
             {"tool": "bash", "args": {"command": "scourge verify L-1"}, "output": "verify  verified\n"}]
    metrics = run.measure(calls)
    assert metrics["first_verdict_call"] == 2 and metrics["mutating_calls_to_verdict"] == 1


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
