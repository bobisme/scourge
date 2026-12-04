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
session token appears in either view. Exits nonzero on the first mismatch.
"""

import argparse
import http.client
import http.server
import importlib.util
import json
import os
import re
import shutil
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

spec = importlib.util.spec_from_file_location("operator_runtime_check", ROOT / "scripts/operator-runtime-check.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def fail(message):
    sys.exit(f"retest-fixture-check: FAIL: {message}")


base.fail = fail


def scourge(binary, *args, expect_ok=True):
    result = subprocess.run([str(binary), "--format", "json", *map(str, args)],
                            capture_output=True, text=True, timeout=900, check=False)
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


def start_cookie_proxy(upstream_port, tokens):
    """Forward to the second instance, replacing the first instance's session
    tokens with the second instance's for the same account."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_any(self):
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
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def write_pass(path, ports):
    base.write_pass(path, ports[0])
    text = path.read_text().replace(f"ports = [{ports[0]}]", f"ports = {json.dumps(ports)}")
    text = text.replace("requests = 2000", "requests = 50000")
    path.write_text(text)
    path.chmod(0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path, required=True)
    args = parser.parse_args()
    scourge_bin, fixture_bin = args.scourge.resolve(), args.fixture.resolve()
    hallpass = args.hallpass.resolve()
    if base.sha256(hallpass) != base.HALLPASS_PIN:
        fail("the Hallpass executable does not match the recorded pin")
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
        _, shown = base.scourge(scourge_bin, *ws, "status")
        print(f"status after the retests: {shown.get('result')}")
        print(f"retest-fixture-check: OK: {lead_id}")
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


if __name__ == "__main__":
    main()
