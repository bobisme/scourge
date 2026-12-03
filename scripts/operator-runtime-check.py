#!/usr/bin/env python3
"""Bind the development fixture as an external target with `scourge init
--runtime` and take one lead to a verdict (bn-2mgj).

This is the operator flow of the README's non-demo quick start, run on this
host's native binaries. The script plays the operator: it starts the
fixture as an ordinary process on a free loopback port, logs in each test
account to obtain the cookie values, writes them as owner-only credential
sources outside the workspace, writes and checks a Hallpass pass, and writes
the operator runtime file. Scourge then binds, and `lead add`, `verify
--plan` and `verify` run against the bound runtime. No `scourge demo` is
involved. Exits nonzero unless verify reaches a verdict on the known
cross-user order read.

With --routed (bn-cdn2) the target is the same fixture behind a loopback
reverse proxy that serves different route names and body field names:

    /edge/v2/whoami          -> /app/api/me
    /edge/v2/purchases[/ID]  -> /app/api/orders[/ID]
    body memo, remarks       -> note, detail

The operator declares those routes as registry entries in a file the runtime
file names (outside the workspace); the engagement names them by registered
reference (`resource.purchases`). The proxy answers 404 on the fixture's own
route names, so the run only succeeds through the operator-declared entries.
"""

import argparse
import datetime as dt
import hashlib
import http.client
import http.server
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = ROOT / "fixtures/target/example/engagement.toml"
HALLPASS_PIN = "ac84e8d44a53bc5732c5f0e0dca47b7487c574b32b34a0c6f0d534331991fb7b"
ACCOUNTS = {
    "alice": "alice-password",
    "bob": "bob-password",
    "alice_verify": "alice-verify-password",
    "bob_verify": "bob-verify-password",
}


def find_key(value, key):
    """The first value stored under `key` anywhere in a JSON document."""
    if isinstance(value, dict):
        if key in value:
            return value[key]
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            found = find_key(item, key)
            if found is not None:
                return found
    return None


def fail(message):
    sys.exit(f"operator-runtime-check: FAIL: {message}")


def sha256(path):
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def scourge(binary, *args, expect_ok=True):
    result = subprocess.run([str(binary), "--format", "json", *map(str, args)],
                            capture_output=True, text=True, timeout=600, check=False)
    try:
        response = json.loads(result.stdout)
    except json.JSONDecodeError:
        fail(f"scourge {args[:3]} printed no JSON response: {result.stdout!r} {result.stderr!r}")
    if expect_ok and not response.get("ok"):
        fail(f"scourge {' '.join(map(str, args[:4]))} refused: {json.dumps(response['error'])} "
             f"{json.dumps(response.get('field_errors'))} {json.dumps(response.get('advice'))}")
    return result.returncode, response


def login(origin, user, password):
    request = urllib.request.Request(
        f"{origin}/app/login", data=json.dumps({"username": user, "password": password}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=10) as reply:
        cookies = reply.headers.get_all("Set-Cookie") or []
    for cookie in cookies:
        name, _, rest = cookie.partition("=")
        if name.strip() == "scourge_session":
            return rest.split(";", 1)[0]
    fail(f"login for {user} returned no session cookie")


def start_fixture(binary, operator):
    secret = operator / "admin-secret"
    secret.write_text(os.urandom(16).hex() + "\n")
    secret.chmod(0o600)
    log = (operator / "fixture.log").open("w")
    process = subprocess.Popen(
        [str(binary), "--listen", "127.0.0.1:0", "--admin-secret-file", str(secret)],
        stdout=log, stderr=log, start_new_session=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        match = re.search(r"listening\s+http://(127\.0\.0\.1:\d+)",
                          (operator / "fixture.log").read_text())
        if match:
            return process, f"http://{match.group(1)}", int(match.group(1).rsplit(":", 1)[1])
        if process.poll() is not None:
            fail("the fixture exited during startup")
        time.sleep(0.05)
    fail("the fixture did not report its listener")


ROUTES = {"/edge/v2/whoami": "/app/api/me", "/edge/v2/purchases": "/app/api/orders"}
BODY_FIELDS = {"memo": "note", "remarks": "detail"}
REGISTRY_ENTRIES = """\
[identity]
path = "/edge/v2/whoami"

[resources.purchases]
fields = { note = "memo", detail = "remarks" }
read = { method = "GET", path = "/edge/v2/purchases/{id}" }
create = { method = "POST", path = "/edge/v2/purchases" }
delete = { method = "DELETE", path = "/edge/v2/purchases/{id}" }
"""


def upstream_path(path):
    """Map an edge route to the fixture's route, or None when it is not served."""
    if path in ROUTES:
        return ROUTES[path]
    collection, _, item = path.rpartition("/")
    if collection == "/edge/v2/purchases" and item and "/" not in item:
        return f"{ROUTES[collection]}/{item}"
    return None


def start_proxy(upstream_port):
    """A loopback reverse proxy that serves the fixture under other routes."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_any(self):
            target = upstream_path(self.path)
            seen.append((self.command, self.path, 404 if target is None else None))
            if target is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            if body and self.headers.get("Content-Type", "").startswith("application/json"):
                fields = json.loads(body)
                body = json.dumps({BODY_FIELDS.get(k, k): v for k, v in fields.items()}).encode()
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("cookie", "content-type", "accept")}
            connection = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
            connection.request(self.command, target, body=body, headers=headers)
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
    return server, seen


def write_pass(path, port):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = lambda moment: moment.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    path.write_text(f'''format = 1
id = "pass.development-fixture"
name = "Development fixture, external process"

[approval]
owner = "local operator"
reference = "bn-2mgj operator runtime check"
operator = "local operator"
valid_from = "{stamp(now - dt.timedelta(minutes=5))}"
valid_until = "{stamp(now + dt.timedelta(hours=2))}"
revoked = false

[[destination]]
label = "development-fixture"
address = "127.0.0.1"
protocol = "tcp"
ports = [{port}]

[ceilings]
requests = 2000
''')
    path.chmod(0o600)


def show(label, response):
    keep = {key: response.get(key) for key in
            ("ok", "command", "result", "effects", "error", "finding", "run", "next")}
    for key in ("verifier_runtime", "host_steps", "lead", "plan", "field_errors"):
        if key in response:
            keep[key] = response[key]
    print(f"--- {label}")
    print(json.dumps(keep, indent=1, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scourge", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--teapot", type=Path, required=True)
    parser.add_argument("--investigation", type=Path, required=True)
    parser.add_argument("--hallpass", type=Path, required=True)
    parser.add_argument("--routed", action="store_true",
                        help="serve the fixture behind a proxy with other route names and bind "
                             "it with operator-declared registry entries")
    args = parser.parse_args()
    scourge_bin, fixture_bin = args.scourge.resolve(), args.fixture.resolve()
    hallpass = args.hallpass.resolve()
    if sha256(hallpass) != HALLPASS_PIN:
        fail("the Hallpass executable does not match the recorded pin")

    # A short base keeps Teapot's control socket path within the Unix limit.
    base = Path(tempfile.mkdtemp(prefix="scg-op-", dir="/tmp"))
    operator, workspace = base / "operator", base / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    fixture, engine_stop, proxy, seen = None, None, None, []
    try:
        fixture, fixture_origin, fixture_port = start_fixture(fixture_bin, operator)
        print(f"fixture: external process pid {fixture.pid} at {fixture_origin}")
        origin, port = fixture_origin, fixture_port
        engagement, property_name = ENGAGEMENT, "orders"
        if args.routed:
            proxy, seen = start_proxy(fixture_port)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: serving the fixture under /edge/v2 at {origin}")
            try:
                urllib.request.urlopen(f"{origin}/app/api/orders", timeout=10)
                fail("the proxy served the fixture's own route name")
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    fail(f"the proxy answered {error.code} for the fixture's route name")
            print("proxy: /app/api/orders -> 404 (the fixture's own routes are not served)")
            text = ENGAGEMENT.read_text()
            for old, new in (("resource.orders", "resource.purchases"),
                             ("operation.orders.", "operation.purchases."),
                             ("selector.orders.", "selector.purchases."),
                             ("[property.orders]", "[property.purchases]")):
                text = text.replace(old, new)
            engagement = operator / "engagement.toml"
            engagement.write_text(text)
            property_name = "purchases"
            registry_file = operator / "registry.toml"
            registry_file.write_text(REGISTRY_ENTRIES)
            registry_file.chmod(0o600)

        credentials = {}
        for session, password in ACCOUNTS.items():
            source = operator / "creds" / session
            source.write_text(login(fixture_origin, session.replace("_", "-"), password) + "\n")
            source.chmod(0o600)
            credentials[session] = source

        passfile = operator / "pass.toml"
        write_pass(passfile, port)
        checked = json.loads(subprocess.run(
            [str(hallpass), "--format", "json", "check", str(passfile)],
            capture_output=True, text=True, check=True).stdout)
        if checked.get("result") != "ok" or checked.get("problems"):
            fail(f"hallpass check refused the pass: {checked.get('problems')}")
        pass_digest = checked["digest"]
        print(f"hallpass check: ok, pass {checked['pass_id']} {pass_digest}")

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
        if args.routed:
            lines += ["", "[registry]", f'file = "{registry_file}"']
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)

        _, bound = scourge(scourge_bin, "init", workspace, "--engagement", engagement,
                           "--runtime", runtime)
        engine_stop = bound["host_steps"][0]["argv"]
        if f'sha256:{bound["verifier_runtime"]["pass_sha256"]}' != pass_digest:
            fail("scourge bound a pass digest other than the one Hallpass checked")
        show("scourge init --runtime", bound)
        if args.routed:
            pinned = (bound["verifier_runtime"].get("registry") or {})
            if pinned.get("resources") != ["purchases"] or not pinned.get("digest"):
                fail(f"the binding did not pin the operator registry: {pinned}")
            print(f"binding pins operator registry {pinned['digest']}")
        text = json.dumps(bound)
        for source in credentials.values():
            if source.read_text().strip() in text:
                fail("a credential value appeared in the init response")

        _, status = scourge(scourge_bin, "--workspace", workspace, "status", "--details", "setup")
        print(f"--- status --details setup: result={status.get('result')} "
              f"blockers={json.dumps(status.get('blockers'))}")

        _, lead = scourge(scourge_bin, "--workspace", workspace, "lead", "add",
                          "bob reads alice's order", "--class", "web-authz/private-object-read",
                          "--property", property_name, "--slot", "other=bob")
        lead_id = lead["lead"]["id"]
        show("lead add", lead)
        _, plan = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id, "--plan")
        show("verify --plan", plan)
        found = find_key(plan, "operator_registry_digest")
        if args.routed:
            if found != pinned["digest"]:
                fail(f"verify --plan shows operator registry digest {found!r}, binding pins "
                     f"{pinned['digest']}")
            print(f"verify --plan shows operator registry {found}")
        elif found is not None:
            fail(f"verify --plan shows an operator registry digest {found!r} for built-in entries")
        code, verdict = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id,
                                expect_ok=False)
        show("verify", verdict)
        finding = verdict.get("finding") or {}
        if code != 0 or verdict.get("result") not in ("verified", "true", "false", "invalid") \
                or (verdict.get("run") or {}).get("oracle_result") not in ("true", "false"):
            fail(f"verify reached no verdict (exit {code})")
        if (verdict["run"]["oracle_result"], finding.get("status")) != ("true", "verified"):
            fail("verify did not confirm the known cross-user order read")
        if args.routed:
            hits = {(method, path.rsplit("/", 1)[0] if path.count("/") > 3 else path)
                    for method, path, refused in seen if refused is None}
            print("proxy served (method, route):", sorted(hits))
            needed = {("GET", "/edge/v2/whoami"), ("POST", "/edge/v2/purchases"),
                      ("GET", "/edge/v2/purchases"), ("DELETE", "/edge/v2/purchases")}
            if not needed <= hits:
                fail(f"the verifier did not use the operator routes: missing {needed - hits}")
            if any(not path.startswith("/edge/v2/") for _, path, _ in seen[1:]):
                fail("traffic reached a route outside the operator-declared layout")
        print(f"operator-runtime-check: OK: {lead_id} {finding.get('status')} "
              f"(oracle {verdict['run']['oracle_result']}, custody {finding.get('custody')}, "
              f"target_isolation {finding.get('target_isolation')})")
    finally:
        if engine_stop:
            subprocess.run(engine_stop, capture_output=True, timeout=60, check=False)
        if proxy is not None:
            proxy.shutdown()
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
