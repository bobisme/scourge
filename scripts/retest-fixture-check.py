#!/usr/bin/env python3
"""Run `scourge retest` against the development fixture's fix modes on the
native Teapot, Investigation and Hallpass (bn-akc7).

The script plays the operator, as `operator-runtime-check.py` does. It starts
the fixture twice as ordinary processes: the build under test, and a second
instance that stays vulnerable and stands for the vulnerable build of a lab
with both builds reachable. A loopback proxy in front of the second instance
swaps the first instance's session cookie for the second's, so the one
credential source per account works on both (cookies are per host, and each
instance mints its own tokens). It binds the first as `origin` and the proxy
as `paired_baseline_origin`, takes one lead to a verdict, and then retests the
finding with the fix switch of `cross_user_order_read` set to each mode.

For every mode the pair `scourge retest` stores must equal the pair the
referee's ground truth names (plan 6.8, F-15 to F-18, F-47):

    real             no_violation_within_tested_scope  preserved_within_tested_scope
    partial_route    still_violated                    preserved_within_tested_scope
    partial_field    still_violated (/detail only)     preserved_within_tested_scope
    broken_login     inconclusive                      regression_observed
    removed_route    still_violated                    regression_observed

It also checks that the two results are stored apart in the record, that the
finding's applicability follows the deciding record, that a paired retest
passes on a real fix, and that a paired retest whose vulnerable build does not
show the violation is `inconclusive`. After the real fix it runs
`scourge report` (bn-1vw): both views name one snapshot with the verified
record and the passing retest, a third-party report does not present the
shared-custody finding as verified, an objection shows `disputed`, and no
session token appears in either view.

It then does the same for a `web-authz/state-change` lead (bn-3kz3) on a
fresh pair of instances: paired retests with `cross_user_order_patch` real,
still vulnerable, and repaired on both builds give the specified pair, and
the vulnerable build sees the recipe's whole round (plant, writes, owner
readbacks, cleanup). With `broken_login` on the build under test, paired
and sequential retests record each round there as invalid and give
`inconclusive` and `regression_observed` with applicability `unestablished`
instead of ending the run (bn-2o75). After each scenario `scourge status` must print `bound`
with no integrity blocker and count every linked record. Exits nonzero on the
first mismatch.

With --intermittent (bn-1g9c, F-46) the target is one fixture instance whose
`intermittent_order_patch` is seeded to accept 2 of every 10 orders (seed 0).
A state-change lead is verified as an intermittent run of 10 rounds (k of n =
2 of 10, 4 linked records). The flaw is then repaired and the finding retested
with 14 rounds, which is `inconclusive` with a stated miss probability of 59%
(5 linked records), and with the plan's 80 rounds, which is
`no_violation_within_tested_scope` with 5% (27 linked records). Both retests
run under the baseline's profile and store the sampling they rest on. The
whole scenario runs twice on fresh fixtures and workspaces and must give the
same round-by-round outcomes (same seed, same result), and `scourge status`
must then print `bound` with no integrity blocker and count all 36 linked
records. The 80-round retest is long.
"""

import argparse
import http.client
import http.server
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import signal
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import make_scratch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
GROUND_TRUTH = ROOT / "fixtures/target/referee/ground-truth.json"
ISSUE = "cross_user_order_read"
# The report view schema each `report --kind` writes (bn-fam1).
REPORT_SCHEMAS = {
    "reproduction": "scourge.report.reproduction.v2",
    "summary": "scourge.report.summary.v1",
}

spec = importlib.util.spec_from_file_location("operator_runtime_check", ROOT / "scripts/operator-runtime-check.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def fail(message):
    sys.exit(f"retest-fixture-check: FAIL: {message}")


base.fail = fail


# Seconds one scourge command may run. The 80-round intermittent retest
# publishes 27 linked records and runs far longer than any other command.
COMMAND_TIMEOUT = [900]


def scourge(binary, *args, expect_ok=True):
    result = subprocess.run([str(binary), "--format", "json", *map(str, args)],
                            capture_output=True, text=True, timeout=COMMAND_TIMEOUT[0], check=False)
    try:
        response = json.loads(result.stdout)
    except json.JSONDecodeError:
        fail(f"scourge {args[:3]} printed no JSON response: {result.stdout!r} {result.stderr!r}")
    if result.stderr.strip() and os.environ.get("RETEST_CHECK_STDERR"):
        print(f"stderr: {result.stderr.strip()}")
    if expect_ok and not response.get("ok"):
        fail(f"scourge {' '.join(map(str, args[:4]))} refused: {json.dumps(response['error'])} "
             f"{json.dumps(response.get('field_errors'))} {json.dumps(response.get('advice'))}")
    return result.returncode, response


base.scourge = scourge


def start_instance(binary, directory):
    directory.mkdir(mode=0o700)
    process, origin, port = base.start_fixture(binary, directory)
    return process, origin, port, (directory / "admin-secret").read_text().strip()


def set_mode(origin, secret, mode):
    request = urllib.request.Request(
        f"{origin}/app/_fix/{ISSUE}", data=json.dumps({"mode": mode}).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-Fixture-Admin-Secret": secret})
    with urllib.request.urlopen(request, timeout=10) as reply:
        if reply.status != 204:
            fail(f"setting {ISSUE} to {mode} answered {reply.status}")


def post_fix(origin, secret, issue, body):
    request = urllib.request.Request(
        f"{origin}/app/_fix/{issue}", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-Fixture-Admin-Secret": secret})
    with urllib.request.urlopen(request, timeout=10) as reply:
        if reply.status != 204:
            fail(f"setting {issue} to {body} answered {reply.status}")


SEEDED = {"mode": "vulnerable", "seed": 0, "successes": 2, "rounds": 10}
# Seed 0 accepts orders 1 and 5 of the first ten (fixtures/target/README.md).
BASELINE_ROUNDS = ["false", "true", "false", "false", "false",
                   "true", "false", "false", "false", "false"]
# The percentages F-46 states, and the four-place figures behind them.
F46 = {14: ("0.5918", 59, 5), 80: ("0.0499", 5, 27)}


def start_cookie_proxy(upstream_port, tokens):
    """Forward to the second instance, replacing the first instance's session
    tokens with the second instance's for the same account. The server's
    `seen` list holds the method and path of every request it forwarded."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_any(self):
            seen.append((self.command, self.path))
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("cookie", "content-type", "accept")}
            cookie = headers.get("Cookie") or headers.get("cookie")
            if cookie:
                for ours, theirs in tokens.items():
                    cookie = cookie.replace(ours, theirs)
                headers["Cookie"] = cookie
            connection = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
            connection.request(self.command, self.path, body=body, headers=headers)
            reply = connection.getresponse()
            payload = reply.read()
            self.send_response(reply.status)
            for name in ("Content-Type", "Cache-Control", "ETag", "Vary", "Set-Cookie"):
                for value in reply.headers.get_all(name) or []:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            connection.close()

        do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = handle_any

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = seen
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def write_pass(path, ports):
    base.write_pass(path, ports[0])
    text = path.read_text().replace(f"ports = [{ports[0]}]", f"ports = {json.dumps(ports)}")
    text = text.replace("requests = 2000", "requests = 50000")
    path.write_text(text)
    path.chmod(0o600)


def check_status(scourge_bin, ws, workspace, label):
    """`scourge status` after a lane's retests (bn-3kz3). Its result names
    the workspace binding, `bound`; it judges the record chain from the
    index, including every linked run's part set, and reports a broken one
    as an INTEGRITY_FAILURE blocker. After intact runs it must count every
    linked record and report no integrity blocker."""
    _, shown = base.scourge(scourge_bin, *ws, "status")
    store = sqlite3.connect(f"file:{workspace / '.scourge/state.sqlite3'}?mode=ro", uri=True)
    try:
        linked, runs, parts = store.execute(
            "SELECT count(*), count(DISTINCT run_id), sum(part_of > 1) FROM verifications").fetchone()
    finally:
        store.close()
    counts = shown.get("counts") or {}
    if shown.get("result") != "bound" or "INTEGRITY_FAILURE" in (shown.get("blockers") or []) \
            or counts.get("linked_records") != linked \
            or any("record chain is broken" in caveat for caveat in shown.get("caveats") or []):
        fail(f"status {label}: {json.dumps({k: shown.get(k) for k in ('result', 'blockers', 'counts', 'caveats')})[:1200]}")
    print(f"status {label}: result=bound, no integrity blocker, {linked} linked records "
          f"({parts} of them parts of linked runs) in {runs} runs")


def intermittent_run(args, scourge_bin, fixture_bin):
    """One F-46 scenario on a fresh fixture and workspace. Returns the
    round-by-round outcomes of the baseline and of each retest."""
    hallpass = args.hallpass.resolve()
    # Scratch goes under TMPDIR, not /tmp, and is removed at exit.
    root = make_scratch("scg-f46-", keep=bool(os.environ.get("RETEST_CHECK_KEEP")))
    operator, workspace = root / "operator", root / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    processes, engine_stop = [], None
    try:
        proc, origin, port, secret = start_instance(fixture_bin, operator / "build-under-test")
        processes = [proc]
        credentials = {}
        for session, password in base.ACCOUNTS.items():
            user = session.replace("_", "-")
            source = operator / "creds" / session
            source.write_text(base.login(origin, user, password) + "\n")
            source.chmod(0o600)
            credentials[session] = source
        passfile = operator / "pass.toml"
        write_pass(passfile, [port])
        checked = json.loads(subprocess.run(
            [str(hallpass), "--format", "json", "check", str(passfile)],
            capture_output=True, text=True, check=True).stdout)
        if checked.get("result") != "ok" or checked.get("problems"):
            fail(f"hallpass check refused the pass: {checked.get('problems')}")
        # The state-change oracle needs the mutate effect.
        text = base.ENGAGEMENT.read_text()
        allowed = text.replace('allow_effects = ["observe", "plant"]',
                               'allow_effects = ["observe", "plant", "mutate"]')
        if allowed == text:
            fail("the example engagement moved: allow_effects not found")
        engagement = operator / "engagement.toml"
        engagement.write_text(allowed)
        runtime = operator / "runtime.toml"
        lines = [
            'schema_version = "scourge.operator-runtime.v1"',
            f'origin = "{origin}"',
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
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)
        _, bound = base.scourge(scourge_bin, "init", workspace, "--engagement", engagement,
                                "--runtime", runtime)
        engine_stop = bound["host_steps"][0]["argv"]
        ws = ["--workspace", workspace]

        post_fix(origin, secret, "intermittent_order_patch", SEEDED)
        _, lead = base.scourge(scourge_bin, *ws, "lead", "add", "bob changes alice's order",
                               "--class", "web-authz/state-change", "--property", "orders",
                               "--slot", "other=bob")
        lead_id = lead["lead"]["id"]
        finding = f"finding:{lead_id}"

        def outcomes(response):
            """The result of each round, in order, over every record of the
            run, read from the records as published: (results, phases,
            profiles, record count)."""
            store = sqlite3.connect(f"file:{workspace / '.scourge/state.sqlite3'}?mode=ro", uri=True)
            try:
                rows = store.execute(
                    "SELECT c.record_bytes FROM verifications v JOIN publication_candidates c "
                    "ON c.intent_id = v.intent_id WHERE v.run_id = ? ORDER BY v.sequence",
                    (response["run"]["id"],)).fetchall()
            finally:
                store.close()
            records = [json.loads(row[0]) for row in rows]
            rounds = [round_ for record in records for round_ in record["rounds"]]
            return ([round_["result"] for round_ in rounds], [round_["phase"] for round_ in rounds],
                    sorted({record["profile"] for record in records}), len(records))

        # Baseline: 2 of 10, as 4 linked records.
        _, verdict = base.scourge(scourge_bin, *ws, "verify", lead_id, "--profile",
                                  "intermittent", "--rounds", "10")
        found = verdict["finding"]
        baseline, _, profiles, records = outcomes(verdict)
        if profiles != ["runtime-intermittent.v1"]:
            fail(f"the baseline records are published under {profiles}")
        if (verdict["run"]["oracle_result"], found["status"], found["true_rounds"],
                found["declared_rounds"], records) != ("true", "verified", 2, 10, 4):
            fail(f"the baseline is not 2 of 10 in 4 records: {json.dumps(verdict)[:800]}")
        if baseline != BASELINE_ROUNDS:
            fail(f"the seeded baseline rounds are {baseline}, expected {BASELINE_ROUNDS}")
        print(f"baseline: {lead_id} verified, {found['true_rounds']} of {found['declared_rounds']} "
              f"rounds true in {records} linked records: {','.join(baseline)}")

        # The plan states the records and the miss probability before anything runs.
        for rounds, (miss, percent, parts) in F46.items():
            _, plan = base.scourge(scourge_bin, *ws, "retest", finding, "--plan", "--rounds", rounds)
            section = plan["retest"]
            sampling = section["intermittent_sampling"]
            if (section["records"], sampling["miss_probability"], section["rounds"]["required"]) \
                    != (parts, miss, 80):
                fail(f"retest --plan --rounds {rounds}: {json.dumps(section)[:800]}")
            print(f"retest --plan --rounds {rounds}: {section['records']} records, "
                  f"miss probability {sampling['miss_probability']} ({percent}%)")

        # Repair the flaw: every retest round must now find the write refused.
        # The intermittent schedule replaces the default cross-user write
        # flaw while armed, so both are repaired.
        post_fix(origin, secret, "intermittent_order_patch", {"mode": "real"})
        post_fix(origin, secret, "cross_user_order_patch", {"mode": "real"})
        results = {}
        for rounds, (miss, percent, parts) in F46.items():
            code, response = base.scourge(scourge_bin, *ws, "retest", finding, "--rounds", rounds,
                                          expect_ok=False)
            if not response.get("ok"):
                fail(f"retest --rounds {rounds} refused: {json.dumps(response.get('error'))} "
                     f"{json.dumps(response.get('advice'))}")
            observed = response["retest"]
            sampling = observed["intermittent_sampling"]
            want = "inconclusive" if rounds == 14 else "no_violation_within_tested_scope"
            if observed["property_result"] != want \
                    or observed["functional_result"] != "preserved_within_tested_scope" \
                    or observed["profile"] != "runtime-intermittent.v1" \
                    or observed["rounds"]["on_build_under_test"] != rounds \
                    or (sampling["baseline_true"], sampling["baseline_rounds"]) != (2, 10) \
                    or (sampling["planned_rounds"], sampling["completed_rounds"]) != (rounds, rounds) \
                    or sampling["miss_probability"] != miss or sampling["miss_threshold"] != "0.05":
                fail(f"retest --rounds {rounds}: {json.dumps(observed)[:1000]}")
            if not any(item["type"] == "retest-miss-probability" and f"({percent}%)" in item["message"]
                       for item in response["advice"]):
                fail(f"retest --rounds {rounds} states no {percent}% miss probability: "
                     f"{json.dumps(response['advice'])[:600]}")
            outcome, phases, profiles, records = outcomes(response)
            if records != parts or outcome != ["false"] * rounds \
                    or phases != ["retest_candidate"] * rounds \
                    or profiles != ["runtime-intermittent.v1"]:
                fail(f"retest --rounds {rounds}: {records} records, outcomes {outcome}, "
                     f"phases {sorted(set(phases))}, profiles {profiles}")
            results[rounds] = outcome
            print(f"retest --rounds {rounds}: property_result={observed['property_result']} "
                  f"functional_result={observed['functional_result']}, {records} linked records, "
                  f"miss probability {sampling['miss_probability']} ({percent}%) against "
                  f"threshold {sampling['miss_threshold']}")
        check_status(scourge_bin, ws, workspace, "after the intermittent retests")
        return {"baseline": baseline, **{f"retest-{n}": r for n, r in results.items()}}
    finally:
        if engine_stop:
            subprocess.run(engine_stop, capture_output=True, timeout=60, check=False)
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
        if not os.environ.get("RETEST_CHECK_KEEP"):
            shutil.rmtree(root, ignore_errors=True)


def state_change_paired_run(args, scourge_bin, fixture_bin, sequential_broken_login=False):
    """Paired retest of a state-change claim (bn-3kz3, plan 6.8). Two fixture
    instances again, the second behind the cookie proxy as the vulnerable
    build. A `web-authz/state-change` lead on `orders` is verified, and the
    finding is retested in paired mode with `cross_user_order_patch` set on
    each build. Every paired round runs the recipe's own plant, writes, owner
    readbacks and cleanup on the vulnerable build (the proxy sees each kind
    of request), and the stored pair follows the vulnerable build's fresh
    true exactly as for a read claim.

    The last scenario is broken_login (bn-2o75): its refused plant leaves the
    run's cleanup owed, which blocks every later run on the same objects, so
    the paired broken_login retest ends this lane and the sequential one runs
    alone on a fresh pair (`sequential_broken_login`)."""
    hallpass = args.hallpass.resolve()
    root = make_scratch("scg-sc-", keep=bool(os.environ.get("RETEST_CHECK_KEEP")))
    operator, workspace = root / "operator", root / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    processes, engine_stop, proxy = [], None, None
    try:
        a_proc, a_origin, a_port, a_secret = start_instance(fixture_bin, operator / "build-under-test")
        b_proc, b_origin, b_port, b_secret = start_instance(fixture_bin, operator / "vulnerable-build")
        processes = [a_proc, b_proc]
        tokens, credentials = {}, {}
        for session, password in base.ACCOUNTS.items():
            user = session.replace("_", "-")
            ours = base.login(a_origin, user, password)
            tokens[ours] = base.login(b_origin, user, password)
            source = operator / "creds" / session
            source.write_text(ours + "\n")
            source.chmod(0o600)
            credentials[session] = source
        proxy = start_cookie_proxy(b_port, tokens)
        paired_origin = f"http://127.0.0.1:{proxy.server_address[1]}"
        print(f"state change: build under test {a_origin}; vulnerable build {b_origin} "
              f"behind {paired_origin}")
        passfile = operator / "pass.toml"
        write_pass(passfile, [a_port, proxy.server_address[1]])
        checked = json.loads(subprocess.run(
            [str(hallpass), "--format", "json", "check", str(passfile)],
            capture_output=True, text=True, check=True).stdout)
        if checked.get("result") != "ok" or checked.get("problems"):
            fail(f"hallpass check refused the pass: {checked.get('problems')}")
        # The state-change oracle needs the mutate effect.
        text = base.ENGAGEMENT.read_text()
        allowed = text.replace('allow_effects = ["observe", "plant"]',
                               'allow_effects = ["observe", "plant", "mutate"]')
        if allowed == text:
            fail("the example engagement moved: allow_effects not found")
        engagement = operator / "engagement.toml"
        engagement.write_text(allowed)
        runtime = operator / "runtime.toml"
        lines = [
            'schema_version = "scourge.operator-runtime.v1"',
            f'origin = "{a_origin}"',
            f'paired_baseline_origin = "{paired_origin}"',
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
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)
        _, bound = base.scourge(scourge_bin, "init", workspace, "--engagement", engagement,
                                "--runtime", runtime)
        engine_stop = bound["host_steps"][0]["argv"]
        ws = ["--workspace", workspace]
        _, lead = base.scourge(scourge_bin, *ws, "lead", "add", "bob changes alice's order",
                               "--class", "web-authz/state-change", "--property", "orders",
                               "--slot", "other=bob")
        lead_id = lead["lead"]["id"]
        finding = f"finding:{lead_id}"
        _, verdict = base.scourge(scourge_bin, *ws, "verify", lead_id)
        if (verdict["run"]["oracle_result"], verdict["finding"]["status"]) != ("true", "verified"):
            fail(f"verify did not confirm the cross-user order write: {json.dumps(verdict)[:600]}")
        print(f"state change verify: {lead_id} verified")

        def rounds_of(response):
            """(phase, result) of every round of the run, from its records."""
            store = sqlite3.connect(f"file:{workspace / '.scourge/state.sqlite3'}?mode=ro", uri=True)
            try:
                rows = store.execute(
                    "SELECT c.record_bytes FROM verifications v JOIN publication_candidates c "
                    "ON c.intent_id = v.intent_id WHERE v.run_id = ? ORDER BY v.sequence",
                    (response["run"]["id"],)).fetchall()
            finally:
                store.close()
            return [(r["phase"], r["result"]) for row in rows for r in json.loads(row[0])["rounds"]]

        def paired(label, baseline_result, candidate_result, property_result, reproduced,
                   functional_result="preserved_within_tested_scope"):
            proxy.seen.clear()
            _, response = base.scourge(scourge_bin, *ws, "retest", finding, "--mode", "paired",
                                       expect_ok=False)
            if not response.get("ok"):
                fail(f"{label}: paired retest refused: {json.dumps(response.get('error'))} "
                     f"{json.dumps(response.get('advice'))}")
            observed = response["retest"]
            got = (observed["property_result"], observed["functional_result"])
            if got != (property_result, functional_result):
                fail(f"{label}: stored {got}: {json.dumps(observed)[:800]}")
            if observed["mode"] != "paired" or "(paired)" not in response["result"] \
                    or observed["paired_baseline_reproduced"] is not reproduced \
                    or observed["paired_baseline_target"] != paired_origin:
                fail(f"{label}: {json.dumps(observed)[:800]}")
            rounds = rounds_of(response)
            baseline = [result for phase, result in rounds if phase == "paired_baseline"]
            candidates = [result for phase, result in rounds if phase == "retest_candidate"]
            phases = [phase for phase, _ in rounds]
            if not baseline or not candidates \
                    or phases != ["paired_baseline"] * len(baseline) + ["retest_candidate"] * len(candidates) \
                    or set(baseline) != {baseline_result} or set(candidates) != {candidate_result}:
                fail(f"{label}: rounds {rounds}")
            # The vulnerable build saw the recipe's whole round: identity
            # probes, the plant, the writes, the owner's readbacks and cleanup.
            methods = sorted({method for method, _ in proxy.seen})
            if methods != ["DELETE", "GET", "PATCH", "POST"]:
                fail(f"{label}: the vulnerable build saw {proxy.seen}")
            print(f"{label}: property_result={got[0]} functional_result={got[1]} "
                  f"paired_baseline_reproduced={reproduced}; rounds "
                  f"{len(baseline)} paired_baseline {baseline_result}, {len(candidates)} "
                  f"retest_candidate {candidate_result}; vulnerable build saw "
                  f"{len(proxy.seen)} requests ({', '.join(methods)}); "
                  f"applicability={response['finding']['applicability']}")
            return response

        def broken_login_settled(response, label):
            """A retest of a build whose owner cannot sign in neither passes
            nor fixes the finding: its applicability is unestablished."""
            if response["retest"]["passes"] \
                    or response["finding"]["applicability"] != "unestablished":
                fail(f"{label}: passes={response['retest']['passes']} applicability="
                     f"{response['finding']['applicability']}")

        if sequential_broken_login:
            post_fix(a_origin, a_secret, "cross_user_order_patch", {"mode": "broken_login"})
            _, response = base.scourge(scourge_bin, *ws, "retest", finding, "--mode",
                                       "sequential", expect_ok=False)
            if not response.get("ok"):
                fail(f"state change sequential broken_login refused: "
                     f"{json.dumps(response.get('error'))} {json.dumps(response.get('advice'))}")
            observed = response["retest"]
            got = (observed["property_result"], observed["functional_result"])
            rounds = rounds_of(response)
            if got != ("inconclusive", "regression_observed") \
                    or "(sequential; baseline historical)" not in response["result"] \
                    or not rounds or set(rounds) != {("retest_candidate", "invalid")}:
                fail(f"state change sequential broken_login: stored {got}, rounds {rounds}: "
                     f"{json.dumps(observed)[:800]}")
            broken_login_settled(response, "state change sequential broken_login")
            print(f"state change sequential broken_login: property_result={got[0]} "
                  f"functional_result={got[1]}; {len(rounds)} retest_candidate invalid; "
                  f"applicability={response['finding']['applicability']}")
            check_status(scourge_bin, ws, workspace, "after the sequential broken_login retest")
            return lead_id

        post_fix(a_origin, a_secret, "cross_user_order_patch", {"mode": "real"})
        response = paired("state change paired real", "true", "false",
                          "no_violation_within_tested_scope", True)
        if not response["retest"]["passes"] \
                or response["finding"]["applicability"] != "fixed_within_tested_scope":
            fail(f"a passing paired state-change retest did not fix the finding: "
                 f"{json.dumps(response['finding'])[:400]}")
        post_fix(a_origin, a_secret, "cross_user_order_patch", {"mode": "vulnerable"})
        paired("state change paired vulnerable", "true", "true", "still_violated", True)
        post_fix(b_origin, b_secret, "cross_user_order_patch", {"mode": "real"})
        post_fix(a_origin, a_secret, "cross_user_order_patch", {"mode": "real"})
        response = paired("state change paired real, baseline build fixed", "false", "false",
                          "inconclusive", False)
        if response["retest"]["passes"] \
                or response["finding"]["applicability"] == "fixed_within_tested_scope":
            fail("a paired state-change retest passed without a reproducing vulnerable build")

        # broken_login (bn-2o75, plan 6.8 item 1): the owner of the build
        # under test cannot sign in, so cannot plant. Each round on it is
        # recorded, invalid, as the functional regression signal; the run is
        # not aborted. The paired baseline still plants, writes, reads back
        # and cleans up on the vulnerable build. Last, as for the read claim:
        # the refused plant leaves its cleanup owed.
        post_fix(b_origin, b_secret, "cross_user_order_patch", {"mode": "vulnerable"})
        post_fix(a_origin, a_secret, "cross_user_order_patch", {"mode": "broken_login"})
        response = paired("state change paired broken_login", "true", "invalid", "inconclusive",
                          True, functional_result="regression_observed")
        broken_login_settled(response, "state change paired broken_login")
        check_status(scourge_bin, ws, workspace, "after the state-change retests")
        return lead_id
    finally:
        if engine_stop:
            subprocess.run(engine_stop, capture_output=True, timeout=60, check=False)
        if proxy is not None:
            proxy.shutdown()
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path, required=True)
    parser.add_argument("--intermittent", action="store_true",
                        help="the F-46 intermittent retest scenario, run twice (long)")
    args = parser.parse_args()
    scourge_bin, fixture_bin = args.scourge.resolve(), args.fixture.resolve()
    hallpass = args.hallpass.resolve()
    if base.sha256(hallpass) != base.HALLPASS_PIN:
        fail("the Hallpass executable does not match the recorded pin")
    if args.intermittent:
        COMMAND_TIMEOUT[0] = 4 * 3600
        first = intermittent_run(args, scourge_bin, fixture_bin)
        print("--- the same scenario again, on a fresh fixture and workspace")
        second = intermittent_run(args, scourge_bin, fixture_bin)
        if first != second:
            fail(f"the same seed gave different rounds: {first} then {second}")
        print("same seed: baseline and both retests repeat round for round")
        print("retest-fixture-check: OK (intermittent): 2 of 10 baseline in 4 records; 14 rounds "
              "inconclusive at 59% miss (5 records); 80 rounds no_violation_within_tested_scope "
              "at 5% (27 records)")
        return
    truth = json.loads(GROUND_TRUTH.read_text())["fix_modes"]["modes"]

    root = make_scratch("scg-rt-", keep=bool(os.environ.get("RETEST_CHECK_KEEP")))
    operator, workspace = root / "operator", root / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    processes, engine_stop, proxy = [], None, None
    try:
        a_proc, a_origin, a_port, a_secret = start_instance(fixture_bin, operator / "build-under-test")
        b_proc, b_origin, b_port, b_secret = start_instance(fixture_bin, operator / "vulnerable-build")
        processes = [a_proc, b_proc]
        tokens, credentials = {}, {}
        for session, password in base.ACCOUNTS.items():
            user = session.replace("_", "-")
            ours = base.login(a_origin, user, password)
            tokens[ours] = base.login(b_origin, user, password)
            source = operator / "creds" / session
            source.write_text(ours + "\n")
            source.chmod(0o600)
            credentials[session] = source
        proxy = start_cookie_proxy(b_port, tokens)
        paired_origin = f"http://127.0.0.1:{proxy.server_address[1]}"
        print(f"build under test {a_origin}; vulnerable build {b_origin} behind {paired_origin}")

        passfile = operator / "pass.toml"
        write_pass(passfile, [a_port, proxy.server_address[1]])
        checked = json.loads(subprocess.run(
            [str(hallpass), "--format", "json", "check", str(passfile)],
            capture_output=True, text=True, check=True).stdout)
        if checked.get("result") != "ok" or checked.get("problems"):
            fail(f"hallpass check refused the pass: {checked.get('problems')}")

        runtime = operator / "runtime.toml"
        lines = [
            'schema_version = "scourge.operator-runtime.v1"',
            f'origin = "{a_origin}"',
            f'paired_baseline_origin = "{paired_origin}"',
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
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)

        _, bound = base.scourge(scourge_bin, "init", workspace, "--engagement", base.ENGAGEMENT,
                                "--runtime", runtime)
        engine_stop = bound["host_steps"][0]["argv"]
        ws = ["--workspace", workspace]
        _, lead = base.scourge(scourge_bin, *ws, "lead", "add", "bob reads alice's order",
                               "--class", "web-authz/private-object-read",
                               "--property", "orders", "--slot", "other=bob")
        lead_id = lead["lead"]["id"]
        finding = f"finding:{lead_id}"

        # No baseline yet: a retest says so and sends nothing.
        _, early = base.scourge(scourge_bin, *ws, "retest", finding, expect_ok=False)
        if early.get("ok") or early.get("error", {}).get("code") != "OBJECT_NOT_FOUND":
            fail(f"a retest with no true verify record did not refuse: {json.dumps(early)[:300]}")

        _, verdict = base.scourge(scourge_bin, *ws, "verify", lead_id)
        if (verdict["run"]["oracle_result"], verdict["finding"]["status"]) != ("true", "verified"):
            fail("verify did not confirm the known cross-user order read")
        print(f"verify: {lead_id} verified")

        def retest(mode, *extra):
            code, response = base.scourge(scourge_bin, *ws, "retest", finding, "--mode", mode,
                                          *extra, expect_ok=False)
            if not response.get("ok"):
                fail(f"retest --mode {mode} refused: {json.dumps(response.get('error'))} "
                     f"{json.dumps(response.get('advice'))}")
            return response["retest"], response

        def expect(label, observed, property_result, functional_result, applicability):
            got = (observed["property_result"], observed["functional_result"])
            if got != (property_result, functional_result):
                fail(f"{label}: stored {got}, expected {(property_result, functional_result)}")
            print(f"{label}: property_result={got[0]} functional_result={got[1]} "
                  f"applicability={applicability}")

        tokens_seen = list(tokens) + list(tokens.values())

        def report(*extra):
            """Run `scourge report`; check both views name one snapshot."""
            _, response = base.scourge(scourge_bin, *ws, "report", *extra)
            view = response["report"]
            files = response["report_files"]
            markdown = Path(files["markdown"]).read_text()
            written = json.loads(Path(files["json"]).read_text())
            if written != view:
                fail("the written JSON view differs from the response's report")
            if f"Snapshot `{view['snapshot']['id']}`" not in markdown:
                fail("the Markdown view does not name the JSON view's snapshot")
            for finding in (f for section in view["sections"] for f in section["findings"]):
                head = markdown.index(f"### `{finding['lead_id']}` ({finding['status']}")
                for label, key in (("Status record", "status_record"),
                                   ("Deciding record", "deciding_record")):
                    shown = f"`{finding[key]}`" if finding[key] else "none"
                    if f"- {label}: {shown}" not in markdown[head:]:
                        fail(f"the Markdown view does not name the {key} {finding[key]}")
                for record in finding["records"]:
                    if record["reevaluation"] != "agrees":
                        fail(f"record {record['record_id']} did not re-evaluate: {record['reevaluation']}")
                    if record["target_isolation"] not in markdown:
                        fail("the Markdown view omits a record's target isolation")
            for token in tokens_seen:
                for name, text in (("markdown", markdown), ("json", json.dumps(view)),
                                   ("response", json.dumps(response))):
                    if token in text:
                        fail(f"a session token appears in the report {name}")
            return view

        def section(view, name):
            return next(s for s in view["sections"] if s["name"] == name)["findings"]

        def other_kind(kind, review, *extra):
            """Run `scourge report --kind KIND`; check it names the review's
            snapshot in both views, beside the review's files (bn-2y81)."""
            _, response = base.scourge(scourge_bin, *ws, "report", "--kind", kind, *extra)
            view = response["report"]
            snapshot = review["snapshot"]["id"]
            if view["snapshot"]["id"] != snapshot or view["snapshot"]["kind"] != kind \
                    or view["schema"] != REPORT_SCHEMAS[kind]:
                fail(f"--kind {kind} names another snapshot: {json.dumps(view['snapshot'])}")
            files = response["report_files"]
            for key, suffix in (("markdown", "md"), ("json", "json")):
                if Path(files[key]).name != f"{snapshot}.{kind}.{suffix}":
                    fail(f"--kind {kind} wrote {files[key]}")
            markdown = Path(files["markdown"]).read_text()
            if json.loads(Path(files["json"]).read_text()) != view:
                fail(f"--kind {kind}: the written JSON view differs from the response's report")
            if f"Snapshot `{snapshot}`" not in markdown:
                fail(f"--kind {kind}: the Markdown view does not name the snapshot")
            for token in tokens_seen:
                for name, text in (("markdown", markdown), ("response", json.dumps(response))):
                    if token in text:
                        fail(f"a session token appears in the {kind} report {name}")
            return view, markdown

        # Sequential retests of the fixture's fix switches, in the order the
        # ground truth lists them.
        # broken_login goes last: its owner cannot sign in, so what the plant
        # step sent has no confirmed outcome and the run owes cleanup, which
        # blocks every later run on the same objects.
        for mode in ("real", "partial_route", "partial_field", "removed_route"):
            set_mode(a_origin, a_secret, mode)
            observed, response = retest("sequential")
            want = truth[mode]
            expect(f"sequential {mode}", observed, want["property_result"],
                   want["functional_result"], response["finding"]["applicability"])
            if "(sequential; baseline historical)" not in response["result"]:
                fail(f"the result label does not name the mode: {response['result']}")
            exposed = sorted(f["field"] for f in observed["fields"] if f["standing"] == "still_exposed")
            hidden = sorted(f["field"] for f in observed["fields"] if f["standing"] == "not_exposed")
            if mode == "partial_field":
                if exposed != ["detail"] or hidden != ["note"]:
                    fail(f"partial_field: fields exposed {exposed}, not exposed {hidden}")
            applicability = response["finding"]["applicability"]
            passes = observed["passes"]
            if passes != (mode == "real"):
                fail(f"{mode}: passes={passes}")
            if (mode == "real") != (applicability == "fixed_within_tested_scope"):
                fail(f"{mode}: applicability {applicability}")
            if mode in ("partial_route", "partial_field", "removed_route") \
                    and applicability not in ("still_violated", "unestablished"):
                fail(f"{mode}: applicability {applicability}")
            if mode != "real":
                continue
            # F-43: the verified record and the passing retest, both shown.
            view = report("--audience", "internal")
            fixed = section(view, "verified_fixed_within_tested_scope")
            if [f["lead_id"] for f in fixed] != [lead_id] or view["integrity"] != "passed":
                fail(f"report after the real fix: {json.dumps(view)[:600]}")
            finding_view = fixed[0]
            roles = {r["record_id"]: r["role"] for r in finding_view["records"]}
            if (roles.get(finding_view["status_record"]) != "status"
                    or roles.get(finding_view["deciding_record"]) != "deciding"
                    or finding_view["applicability"] != "fixed_within_tested_scope"):
                fail(f"report roles after the real fix: {json.dumps(finding_view)[:600]}")
            print(f"report: {lead_id} verified on {finding_view['status_record']}, "
                  f"fixed_within_tested_scope by {finding_view['deciding_record']}, "
                  f"snapshot {view['snapshot']['id'][:16]}")
            # bn-2y81: reproduction and summary name the same snapshot. The
            # summary goes first: a reproduction report marks the verified
            # lead's held object releasable (bn-23m6), which advances the
            # coordination revision, so a later report names a new snapshot.
            summary, _ = other_kind("summary", view, "--audience", "internal")
            rows = [(r["lead_id"], r["section"]) for r in summary["findings"]]
            if (lead_id, "verified_fixed_within_tested_scope") not in rows:
                fail(f"summary view: {rows}")
            reproduction, markdown = other_kind("reproduction", view, "--audience", "internal")
            [entry] = [f for f in reproduction["findings"] if f["lead_id"] == lead_id]
            record = entry["reproduced_from"]
            flows = [flow for round_ in record["rounds"] for flow in round_["flows"]]
            if record["record_id"] != finding_view["status_record"] \
                    or record["reevaluation"] != "agrees" or not record["slots"] or not flows \
                    or any(set(slot) != {"name", "source", "digest"} for slot in record["slots"]) \
                    or f"scourge verify {lead_id} --plan" not in markdown:
                fail(f"reproduction view: {json.dumps(entry)[:800]}")
            print(f"report --kind reproduction/summary: snapshot {view['snapshot']['id'][:16]}; "
                  f"{len(record['slots'])} slots by digest, {len(flows)} flows by reference; "
                  f"{len(rows)} summary rows")
            # bn-2y81: the full read that can tell a finding from a lead
            # hands it to retest --plan and report.
            _, shown = base.scourge(scourge_bin, *ws, "show", finding, "--depth", "full")
            argvs = [action["argv"] for action in shown["next"]]
            if len(argvs) < 2 or argvs[-2][-3:] != ["retest", finding, "--plan"] \
                    or argvs[-1][-1] != "report" \
                    or any(action["effects"] != "none" for action in shown["next"]):
                fail(f"show {finding} --depth full next: {json.dumps(shown['next'])}")
            print(f"show {finding} --depth full: next hands it to retest --plan and report")
            # F-50: shared custody does not make it verified for a third party.
            third = report("--audience", "third_party")
            if [f["lead_id"] for f in section(third, "not_qualified_for_audience")] != [lead_id] \
                    or section(third, "verified_open") or section(third, "verified_fixed_within_tested_scope"):
                fail(f"third-party report: {json.dumps(third['sections'])[:600]}")
            if third["snapshot"]["id"] == view["snapshot"]["id"]:
                fail("the third-party report names the internal report's snapshot")
            print("report: third party sees a shared-custody finding as not qualified")
            # An open objection shows disputed and hides nothing (INV-42).
            base.scourge(scourge_bin, *ws, "finding", "object", finding,
                         "--reason", "retest observed a stale session")
            disputed = report()
            entries = section(disputed, "disputed_or_refuted")
            if [f["lead_id"] for f in entries] != [lead_id] or len(entries[0]["records"]) != 2:
                fail(f"report after an objection: {json.dumps(disputed['sections'])[:600]}")
            print("report: an open objection shows disputed with both records")

        # Paired: the vulnerable build shows a fresh true, the fixed one does not.
        set_mode(a_origin, a_secret, "real")
        observed, response = retest("paired")
        expect("paired real", observed, "no_violation_within_tested_scope",
               "preserved_within_tested_scope", response["finding"]["applicability"])
        if observed["paired_baseline_reproduced"] is not True or "(paired)" not in response["result"]:
            fail(f"paired real: {json.dumps(observed)}")
        if observed["paired_baseline_target"] != paired_origin:
            fail("the paired record does not name the paired target")
        set_mode(a_origin, a_secret, "partial_route")
        observed, _ = retest("paired")
        expect("paired partial_route", observed, "still_violated",
               "preserved_within_tested_scope", None)
        # A vulnerable build that does not show the violation is no baseline.
        set_mode(b_origin, b_secret, "real")
        set_mode(a_origin, a_secret, "real")
        observed, response = retest("paired")
        expect("paired real, baseline build fixed", observed, "inconclusive",
               "preserved_within_tested_scope", response["finding"]["applicability"])
        if observed["passes"] or observed["paired_baseline_reproduced"] is not False:
            fail("a paired retest passed without a reproducing vulnerable build")
        if response["finding"]["applicability"] == "fixed_within_tested_scope":
            fail("an inconclusive paired retest set the applicability to fixed")

        set_mode(a_origin, a_secret, "broken_login")
        observed, response = retest("sequential")
        expect("sequential broken_login", observed, truth["broken_login"]["property_result"],
               truth["broken_login"]["functional_result"], response["finding"]["applicability"])
        if observed["passes"] or response["finding"]["applicability"] == "fixed_within_tested_scope":
            fail("a retest of a build with broken login passed")

        # The chain reads back: every retest record is re-evaluated from its
        # retained originals on read, so a read that still succeeds is a
        # record the verifier would write again.
        check_status(scourge_bin, ws, workspace, "after the retests")
        print(f"retest-fixture-check: read claim OK: {lead_id}")
    finally:
        if engine_stop:
            subprocess.run(engine_stop, capture_output=True, timeout=60, check=False)
        if proxy is not None:
            proxy.shutdown()
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
        if not os.environ.get("RETEST_CHECK_KEEP"):
            shutil.rmtree(root, ignore_errors=True)
    changed = state_change_paired_run(args, scourge_bin, fixture_bin)
    broken = state_change_paired_run(args, scourge_bin, fixture_bin, sequential_broken_login=True)
    print(f"retest-fixture-check: OK: {lead_id}; state change {changed}; "
          f"state change sequential broken_login {broken}")


if __name__ == "__main__":
    main()
