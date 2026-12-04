#!/usr/bin/env python3
"""Required enforcement that the instrument cannot give refuses (M2.7.3).

Plan §7.2, INV-17 and F-26: an engagement may require egress enforcement. When
the instrument cannot enforce the pass the run is refused, and no retry or
flag downgrades it. This lane runs that refusal on the native pins and real
Playpen, through the public CLI, with no `scourge demo`:

* the pinned Playpen executable is checked by digest, and its own `doctor`
  must report egress mode available, so the refusal below is not an absent or
  broken Playpen;
* the development fixture is started as an ordinary loopback process;
* control: bound with `required_enforcement = "none"`, the same fixture, pass
  and engine setup verify to oracle `true`;
* required: the same engagement with `required_enforcement = "egress"` is
  refused by `scourge init --runtime` with ENFORCEMENT_UNAVAILABLE (exit 8,
  not_committed). The real Teapot, given that Playpen through TEAPOT_PLAYPEN,
  cannot enforce a loopback pass. The message names the missing enforcement
  ("Required egress enforcement is unavailable"), not an unreachable engine
  or a generic readiness failure, and says no setting downgrades it;
* nothing is bound: no workspace is created, the engine that was started for
  the check is stopped, and a retry is refused identically (no downgrade).

Not part of `just check`. Exits nonzero on the first failed expectation.
"""

import argparse
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import make_scratch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PLAYPEN_PIN = "4bf7ade4fa677e15319b825d2bdd2c79ee247586adda1abd40f3b9880654548b"


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


op = load("operator_runtime_check", "operator-runtime-check.py")


def fail(message):
    sys.exit(f"enforcement-check: FAIL: {message}")


def require(condition, message):
    if not condition:
        fail(message)


def scourge(binary, env, *args):
    """Run the CLI; return (exit code, JSON reply). The reply may be a refusal."""
    done = subprocess.run([str(binary), "--format", "json", *map(str, args)], env=env,
                          capture_output=True, text=True, timeout=600, check=False)
    try:
        return done.returncode, json.loads(done.stdout)
    except json.JSONDecodeError:
        fail(f"scourge {' '.join(map(str, args[:3]))}: no JSON reply: "
             f"{done.stdout!r} {done.stderr!r}")


def bind_attempt(case, args, base, fixture_origin, fixture_port, required, env):
    """Write the operator files and run `scourge init --runtime`; return (code, reply)."""
    operator = base / case
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    credentials = {}
    for session, password in op.ACCOUNTS.items():
        source = operator / "creds" / session
        source.write_text(op.login(fixture_origin, session.replace("_", "-"), password) + "\n")
        source.chmod(0o600)
        credentials[session] = source
    passfile = operator / "pass.toml"
    op.write_pass(passfile, fixture_port)
    engagement = operator / "engagement.toml"
    text = op.ENGAGEMENT.read_text()
    old = 'required_enforcement = "none"'
    require(text.count(old) == 1, "the example engagement has no single required_enforcement")
    engagement.write_text(text.replace(old, f'required_enforcement = "{required}"'))
    lines = [
        'schema_version = "scourge.operator-runtime.v1"',
        f'origin = "{fixture_origin}"',
        'environment = "simulated"',
        f'home = "{operator / "home"}"',
        f'pass = "{passfile}"',
        'owner = "alice"',
        "",
        "[executables]",
        f'teapot = "{args.teapot.resolve()}"',
        f'investigation = "{args.investigation.resolve()}"',
    ]
    for session, source in credentials.items():
        lines += ["", f"[credentials.{session}]", 'cookie = "scourge_session"',
                  f'source = "{source}"']
    runtime = operator / "runtime.toml"
    runtime.write_text("\n".join(lines) + "\n")
    runtime.chmod(0o600)
    workspace = base / f"{case}-workspace"
    return scourge(args.scourge.resolve(), env, "init", workspace,
                   "--engagement", engagement, "--runtime", runtime)


def bind(case, args, base, fixture_origin, fixture_port, required, env):
    """Bind a workspace that must be accepted; return (workspace, reply)."""
    code, bound = bind_attempt(case, args, base, fixture_origin, fixture_port, required, env)
    require(code == 0 and bound.get("ok"), f"{case}: init refused: {bound.get('error')}")
    return base / f"{case}-workspace", bound


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("scourge", "fixture", "teapot", "investigation", "hallpass", "playpen"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    playpen = args.playpen.resolve()
    require(op.sha256(playpen) == PLAYPEN_PIN, "the Playpen executable does not match the pin")
    require(op.sha256(args.hallpass.resolve()) == op.HALLPASS_PIN,
            "the Hallpass executable does not match the recorded pin")
    doctor = json.loads(subprocess.run([str(playpen), "doctor", "--format", "json"],
                                       capture_output=True, text=True, check=False).stdout)
    require(doctor.get("ok") and doctor["capability"]["status"] == "available"
            and doctor["capability"]["mode"] == "egress",
            f"Playpen doctor does not report egress available: {doctor.get('capability')}")
    print(f"playpen: pinned build, doctor reports {doctor['capability']['mode']} "
          f"{doctor['capability']['status']}")

    # The CLI and the engine it starts inherit TEAPOT_PLAYPEN: real Playpen.
    env = dict(os.environ, TEAPOT_PLAYPEN=str(playpen))
    base = make_scratch("scg-enf-")
    fixture, stops = None, []
    try:
        (base / "fixture").mkdir(mode=0o700)
        fixture, origin, port = op.start_fixture(args.fixture.resolve(), base / "fixture")
        print(f"fixture: loopback process pid {fixture.pid} at {origin}")
        cli = args.scourge.resolve()

        def lead(workspace):
            code, reply = scourge(cli, env, "--workspace", workspace, "lead", "add",
                                  "bob reads alice's order", "--class",
                                  "web-authz/private-object-read", "--property", "orders",
                                  "--slot", "other=bob")
            require(code == 0 and reply.get("ok"), f"lead add: {reply.get('error')}")
            return reply["lead"]["id"]

        # Control: no requirement, same fixture, same engine setup.
        workspace, bound = bind("none", args, base, origin, port, "none", env)
        stops.append(bound["host_steps"][0]["argv"])
        lead_id = lead(workspace)
        code, verdict = scourge(cli, env, "--workspace", workspace, "verify", lead_id)
        require(code == 0 and (verdict.get("run") or {}).get("oracle_result") == "true",
                f"control verify (required_enforcement none) reached no verdict: "
                f"exit {code} {verdict.get('error')}")
        print("control: required_enforcement none verifies (oracle true)")

        # Required egress on the same target: refused at bind, twice.
        refusals = []
        for attempt in (1, 2):
            operator_dir = f"egress{attempt}"
            workspace = base / f"{operator_dir}-workspace"
            code, reply = bind_attempt(operator_dir, args, base, origin, port, "egress", env)
            if reply.get("ok") and reply.get("host_steps"):
                stops.append(reply["host_steps"][0]["argv"])  # stop what was wrongly bound
            print(f"init attempt {attempt}:", json.dumps(
                {k: reply.get(k) for k in ("ok", "error")}, sort_keys=True))
            require(code == 8 and reply.get("ok") is False
                    and reply["error"]["code"] == "ENFORCEMENT_UNAVAILABLE"
                    and reply["error"]["commit_status"] == "not_committed",
                    f"attempt {attempt}: exit {code} {reply.get('error')}")
            message = reply["error"]["message"]
            require("Required egress enforcement is unavailable" in message
                    and "downgrades" in message,
                    f"the refusal does not name the missing enforcement: {message!r}")
            require("engine" not in message.lower().replace("downgrades", ""),
                    f"the refusal reads as an unreachable engine: {message!r}")
            require(not workspace.exists(), f"a refused init created {workspace}")
            refusals.append(reply["error"])
        require(refusals[0] == refusals[1], "a retry changed the refusal")
        left = subprocess.run(["pgrep", "-f", str(base / "egress")], capture_output=True,
                              text=True, check=False).stdout.split()
        require(not left, f"the refused init left processes running: {left}")
        print("enforcement-check: OK: required egress enforcement refused with "
              "ENFORCEMENT_UNAVAILABLE naming the missing enforcement; nothing bound; "
              "no downgrade on retry")
    finally:
        for argv in stops:
            subprocess.run(argv, capture_output=True, timeout=60, check=False)
        if fixture is not None and fixture.poll() is None:
            os.killpg(fixture.pid, signal.SIGINT)
            try:
                fixture.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(fixture.pid, signal.SIGKILL)
                fixture.wait(timeout=10)
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
