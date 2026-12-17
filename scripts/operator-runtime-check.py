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

With --header-api (bn-x7ep) the target is the same fixture behind a proxy that
speaks a different API: it authenticates only by `Authorization: Bearer`, takes
a form-encoded create with a constant `kind` field and a required `scg-` canary
prefix at /api/v1/workspaces, answers `{"data": {"slug": ...}}`, serves items at
the trailing-slash nested route /api/v1/workspaces/{slug}/notes/, accepts writes
by PUT at .../notes/edit with nested JSON, and names the identity subject at
/data/login. It answers 401 to any request without the header and records any
Cookie header it sees as a violation. Two leads run through it: the private
object read and the forbidden state change, both expected `true`.

With --put-routes (bn-x7ep) the proxy serves PUT creates: `tickets` answers 200 with a
bare JSON string as the id, serves its item only at the suffixed alternate
route /edge/v3/tickets/{id}.json (the plain item GET is 404) and the property
reads through it; `parcels` answers 201 with a Location header and no id in the
body. The object-read verdict is expected `true` for both.

With --round2 (bn-1oe2) the proxy speaks the round-2 operator vocabulary and
requires each piece, so a broken implementation fails the lane:

  * every request that carries credentials must carry all three of
    `Authorization: bearer <token>` (a lowercase scheme), a `csrf` cookie, and
    `X-Org-Key: key <value>` (a raw value with a space), derived from the
    session's login; anything less is 401. Nothing else authenticates.
  * identity at /api/v2/me:self/?expand=roles (':' in a segment, a trailing
    slash and a fixed query), subject at /data/login.
  * `docs` and `sheets` share the create collection POST /api/v2/items and
    differ only by the constant `kind`. A doc's key is the hierarchical name
    `spaces/UID`, used percent-encoded (/api/v2/spaces%2FUID/doc, the proxy
    404s a raw slash). A sheet's key is `t1/UID`, captured from `teams/t1/UID`
    by a pattern and used raw (/api/v2/teams/t1/UID/sheet).
  * a sheet is written through the writer's own container: the owner's control
    write to /api/v2/boxes/alice-box/sheets/KEY, the treatments to
    .../boxes/bob-box/...; a write through a container its sender does not own
    is 404. The `audit` property writes through the alternate write route
    PATCH /api/v2/audit/KEY.
  * `broken` returns a key the rule cannot use (`x/../y`): the verify must not
    verify, no removal is sent, and `run show` and `status` list the object as
    owed cleanup.
Three leads reach `verified` (object read of a doc, state change of a sheet
through its container routes, and through the alternate write route).

With --record-cap (bn-4khu, bn-2a1o) the target is the --header-api proxy and
its two leads. For each lead, `verify --plan` under both profiles must name
1, 2 and 4 records for 3, 4 and 10 rounds, with no request at the proxy. Then
each lead runs a keyed intermittent verify of 10 rounds: one run, published
as 4 linked records (parts 1 to 4 on consecutive sequences), each within the
pinned Investigation's 64 inputs, reporting k of 10. The lane prints each
record's input count beside its bound. The same request key replays the run
with no request and no new record; `show` of a part, `run show` and `status`
read the run as one.

With --list-body (bn-pf8x) the proxy serves /edge/v4 and takes only a JSON create
whose canaries sit in a list, {"items": [{"memo": ..., "remarks": ...}]}, with
URL-shaped values (the entry declares /items/0/memo and a canary_prefix of
`https://c/`); a flat body or an unprefixed memo is 400. The private object
read is expected `true`. With --plant-fail (it implies --list-body) the same
proxy answers every create 500: verify must not report IDENTITY_UNESTABLISHED;
it names the plant failure (DEPENDENCY_UNAVAILABLE, "HTTP 500"), sends no delete, and the proxy records exactly the failed create.

With --upsert-name (bn-ce96) the proxy serves /edge/v5 and upserts by a name the
client chooses: POST /edge/v5/items takes {"name": ..., "memo": ..., "remarks": ...},
creates the object the first time a name is seen and overwrites that same
object's values every later time, and answers it under the name,
{"items": {NAME: {"item": {"id": ID}}}}. The entry names the object
`n-{nonce}` in create.extra and reads its key at /items/n-{nonce}/item/id, so
each plant gets a fresh name and its own object: the two plants create two
objects and the private object read is expected `true`. With --upsert-name
--no-nonce the same entry names every plant `n-fixed`: the control plant
overwrites the primary object, and verify must be `invalid` naming
OBSERVER_INVALID, as it was before the nonce existed.

With --isolated (bn-1xsu) the engagement requires isolated custody. The lane
qualifies this host's printed worker boundary for this scourge build with
`qualify_this_host` (`just qualify-isolated-custody`), writing the record into
the run's own private state directory, never ~/.local/state. It starts the
broker and its relay as `status --details setup` prints them, and every lead
command runs as the worker: the printed rootless, read-only, offline Podman
container, whose `scourge` is a client of the broker socket. With the record
moved aside, and then stale for another executable, the worker's verify is
refused with CUSTODY_UNAVAILABLE naming the record's status, before any run.
With the current record the worker's verify publishes a record with custody
isolated and target_isolation separate_principals, the badge reads isolated
custody, and a third-party report lists the finding as verified. After the
fixture's real fix, the worker's retest reads no violation and the third-party
report lists the finding fixed within tested scope on isolated records. The
worker is still refused the verifier's flows and engagement check.

The --isolated lane also binds the agent's exploration project (bn-2wdm): a
second Teapot project with its own proxy, named in the runtime file's
[exploration] table, never the verifier's. The relay forwards to that proxy.
The worker logs in as alice and bob and reads alice's order through the
relay; the operator side of the exploration project then holds those
sessions and runs Teapot's authz.idor scan there, as the bn-9dy runner does.
The worker's `lead add --flow N` (bob's flow in the exploration project) is
bound to that flow, and its `lead add --from teapot:finding:N` has origin
teapot: the broker's handler read both from the exploration project. The
verifier's project holds none of the worker's exploration, and after verify
the worker's `lead add --flow` on a flow the verifier run recorded is refused
(worker-verifier-flow).

The --oob lane binds the classic target with an [oob] table (bn-3pt6): the
operator runs `teapot oob serve` on loopback and adds the verifier's client
before it starts; `init --runtime` makes the verifier's project that client
(the secret in the scourge_oob session, never in an argv or the workspace),
its readiness gate admits the oob.* config, its `oob status` passes every
check, a label it mints and a callback to it come back in its poll, and the
classic verify then runs as before.

The --outbound lane is the --oob lane for the outbound-fetch class
(bn-1p7v): the runtime's registry declares the fixture's webhook test route
and the engagement names it with `fetchers = "none"`; the [oob] table lists
127.0.0.1 (the verifier's and worker's egress) in `excluded_sources`. A lead
names the route with --fetch. With the fixture's `outbound_fetch` flaw armed,
verify is `true` and the finding verified: the fixture fetched the stimulus
URL from 127.0.0.2, which no exclusion covers. With the flaw fixed, the
route only echoes the URL and verify is `false`. A retest is refused before
any run.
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
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scratch import make_scratch  # noqa: E402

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


# Every byte Scourge printed, for the credential scan at the end.
OUTPUT = []
# Scourge's own state directory for this run (set by main).
STATE = []
# Stop commands for the exploration project's engine (--isolated).
EXPLORATION_STOPS = []
# The operator's `teapot oob serve` (--oob), stopped at the end.
OOB_SERVES = []


def scourge(binary, *args, expect_ok=True):
    env = dict(os.environ)
    if STATE:
        env["XDG_STATE_HOME"] = str(STATE[0])
    result = subprocess.run([str(binary), "--format", "json", *map(str, args)],
                            capture_output=True, text=True, timeout=600, check=False, env=env)
    OUTPUT.append(result.stdout)
    OUTPUT.append(result.stderr)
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


def start_oob(teapot, operator):
    """The operator's `teapot oob serve` on loopback (bn-3pt6), with the
    verifier's client added before it starts. Returns the [oob] table lines,
    the client secret and the server's API origin."""
    home = operator / "oob"
    home.mkdir(mode=0o700)
    (home / "r").mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_RUNTIME_DIR": str(home / "r")}
    data = home / "data"
    added = subprocess.run([str(teapot), "--json", "oob", "client", "add", "verifier",
                            "--data", str(data)], env=env, capture_output=True, text=True)
    if added.returncode != 0:
        fail(f"teapot oob client add: {added.stderr[:400]}")
    added = json.loads(added.stdout)
    secret = added.get("secret") or (added.get("result") or {}).get("secret")
    if not secret:
        fail("teapot oob client add printed no secret")
    source = operator / "creds" / "oob.client"
    source.write_text(secret + "\n")
    source.chmod(0o600)
    out = home / "serve.out"
    with out.open("w") as handle:
        serving = subprocess.Popen(
            [str(teapot), "--json", "oob", "serve", "--data", str(data),
             "--http", "127.0.0.1:0", "--api", "127.0.0.1:0"],
            env=env, stdout=handle, stderr=subprocess.DEVNULL, start_new_session=True)
    OOB_SERVES.append(serving)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            started, _ = json.JSONDecoder().raw_decode(out.read_text().lstrip())
            break
        except ValueError:
            if serving.poll() is not None:
                fail("teapot oob serve exited during startup")
            time.sleep(0.05)
    else:
        fail("teapot oob serve did not report its listeners")
    server = f"https://{started['api']['addr']}"
    print(f"oob serve: pid {serving.pid}, api {server}, http {started['http']['addr']}")
    table = ["", "[oob]", f'server = "{server}"', f'pin = "{started["pin"]}"',
             f'client = "{source}"']
    return table, secret, server, int(started["http"]["addr"].rsplit(":", 1)[1])


def check_oob(verifier_argv, server):
    """The verifier's project is the bound server's client: `oob status`
    passes every check, the config names the scourge_oob secret, and a label
    it mints comes back in its poll after a callback."""
    def teapot(*words):
        done = subprocess.run([*verifier_argv, "--json", *words], capture_output=True, text=True,
                              timeout=60)
        if done.returncode != 0:
            fail(f"verifier teapot {' '.join(words[:2])}: {done.stdout[:400]} {done.stderr[:400]}")
        return json.loads(done.stdout)
    status = teapot("oob", "status")["status"]
    if status.get("server") != server or any(
            check.get("state") not in ("ok", "not-applicable") for check in status["checks"]):
        fail(f"the verifier's oob status: {json.dumps(status)[:600]}")
    config = {row["key"]: row["value"] for row in teapot("config", "list")["settings"]}
    if config.get("oob.client") != "scourge_oob.client" or config.get("oob.server") != server:
        fail(f"the verifier's oob config: {[k for k in config if k.startswith('oob.')]}")
    label = teapot("oob", "mint", "--purpose", "operator-runtime-check")["label"]
    urllib.request.urlopen(label["callback_http"] + "check", timeout=10).read()
    deadline = time.monotonic() + 10
    while True:
        polled = teapot("oob", "poll", "--label", label["label"])["polled"]
        if polled["interactions"] or time.monotonic() > deadline:
            break
        time.sleep(0.2)
    if [row["label"] for row in polled["interactions"]] != [label["label"]]:
        fail(f"the verifier's poll: {json.dumps(polled)[:600]}")
    print(f"verifier project is a client of {server}: status ok, label {label['label']} "
          f"minted and its callback polled")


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
# With --retest-alt the entry also declares the fixture's second read route.
ALT_LOOKUP = "/edge/v2/purchase-lookup"
ALT_REGISTRY = """
[resources.purchases.alt_reads.lookup]
method = "GET"
path = "/edge/v2/purchase-lookup/{id}"
"""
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
    if collection == ALT_LOOKUP and item and "/" not in item:
        return f"/app/api/order-lookup/{item}"
    return None


def start_proxy(upstream_port, csrf_cookie=False, on_read=None):
    """A loopback reverse proxy that serves the fixture under other routes.

    With `csrf_cookie` every answer also sets a fresh `_csrf` cookie, as a real
    application's CSRF middleware does (bn-22su). `on_read` runs once, before
    the first object read is answered, while the verifier waits on it.
    """
    seen = []
    hooks = [on_read] if on_read else []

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
            if hooks and self.command == "GET" and target.startswith("/app/api/orders/"):
                hooks.pop()()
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
            if csrf_cookie:
                self.send_header("Set-Cookie",
                                 f"_csrf={os.urandom(12).hex()}; Path=/; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            connection.close()

        do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = handle_any

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


# -- bn-x7ep: header credentials and the extended registry vocabulary -----------

HEADER_REGISTRY = """\
[identity]
path = "/api/v1/me"
subject = "/data/login"

[resources.notes]
fields = { note = "memo", detail = "remarks" }
canary_prefix = "scg-"
read = { method = "GET", path = "/api/v1/workspaces/{id}/notes/" }
create = { method = "POST", path = "/api/v1/workspaces", body = "form", key = "/data/slug", extra = { kind = "memo" } }
delete = { method = "DELETE", path = "/api/v1/workspaces/{id}/notes/" }
write = { method = "PUT", path = "/api/v1/workspaces/{id}/notes/edit", body = "json", fields = { note = "/fields/memo", detail = "/fields/remarks" } }
"""

PUT_REGISTRY = """\
[identity]
path = "/edge/v3/whoami"

[resources.tickets]
fields = { note = "memo", detail = "remarks" }
read = { method = "GET", path = "/edge/v3/tickets/{id}" }
create = { method = "PUT", path = "/edge/v3/tickets", key = "" }
delete = { method = "DELETE", path = "/edge/v3/tickets/{id}" }

[resources.tickets.alt_reads.json]
method = "GET"
path = "/edge/v3/tickets/{id}.json"

[resources.parcels]
fields = { note = "memo", detail = "remarks" }
read = { method = "GET", path = "/edge/v3/parcels/{id}" }
create = { method = "PUT", path = "/edge/v3/parcels", key = "location" }
delete = { method = "DELETE", path = "/edge/v3/parcels/{id}" }
"""


# -- bn-1oe2: operator vocabulary round 2 ---------------------------------------

ROUND2_REGISTRY = """\
[identity]
path = "/api/v2/me:self/?expand=roles"
subject = "/data/login"

[resources.docs]
fields = { note = "/body/text", detail = "/body/more" }
read = { method = "GET", path = "/api/v2/{id%}/doc" }
create = { method = "POST", path = "/api/v2/items", key = "/data/name", key_slashes = true, extra = { kind = "doc" } }
delete = { method = "DELETE", path = "/api/v2/{id%}/doc" }

[resources.sheets]
fields = { note = "/sheet/title", detail = "/sheet/more" }
read = { method = "GET", path = "/api/v2/teams/{id}/sheet" }
create = { method = "POST", path = "/api/v2/items", key = "/data/name", key_pattern = "teams/{key}", key_slashes = true, extra = { kind = "sheet" } }
delete = { method = "DELETE", path = "/api/v2/teams/{id}/sheet" }
write = { method = "PUT", path = "/api/v2/boxes/bob-box/sheets/{id}", owner_path = "/api/v2/boxes/alice-box/sheets/{id}", fields = { note = "/edit/title", detail = "/edit/more" } }

[resources.sheets.alt_writes.audit]
method = "PATCH"
path = "/api/v2/audit/{id}"
fields = { note = "/title", detail = "/more" }

[resources.broken]
fields = { note = "/body/text", detail = "/body/more" }
read = { method = "GET", path = "/api/v2/broken/{id}" }
create = { method = "POST", path = "/api/v2/broken", key = "/data/name", key_slashes = true }
delete = { method = "DELETE", path = "/api/v2/broken/{id}" }
"""

ROUND2_USERS = ("alice", "bob")


def round2_derived(token):
    """The csrf cookie and the org key the proxy expects for a login token."""
    digest = hashlib.sha256(token.encode()).hexdigest()
    return f"csrf-{digest[:24]}", f"key {digest[24:48]}"


def start_round2_proxy(upstream_port):
    """The --round2 target (see the module docstring)."""
    seen, violations = [], []
    kinds = {}
    tokens = {}  # token -> account name, filled by main
    me = "/api/v2/me:self/?expand=roles"
    doc_item = re.compile(r"^/api/v2/(spaces%2F[A-Za-z0-9_-]+)/doc$")
    sheet_item = re.compile(r"^/api/v2/teams/(t1/[A-Za-z0-9_-]+)/sheet$")
    box_write = re.compile(r"^/api/v2/boxes/(alice|bob)-box/sheets/(t1/[A-Za-z0-9_-]+)$")
    audit_write = re.compile(r"^/api/v2/audit/(t1/[A-Za-z0-9_-]+)$")
    broken_item = re.compile(r"^/api/v2/broken/([A-Za-z0-9_-]+)$")

    class Handler(EdgeHandler):
        def handle_any(self):
            path = self.path
            auth = self.headers.get("Authorization")
            seen.append((self.command, path, auth is not None))
            headers, who = {}, None
            if auth is not None:
                scheme, _, token = auth.partition(" ")
                csrf, org = round2_derived(token)
                cookies = {part.split("=", 1)[0].strip(): part.split("=", 1)[1].strip()
                           for part in (self.headers.get("Cookie") or "").split(";") if "=" in part}
                if scheme != "bearer" or token not in tokens:
                    return self.send_reply(401, b'{"error":"bad authorization"}')
                if cookies.get("csrf") != csrf or self.headers.get("X-Org-Key") != org:
                    violations.append(f"incomplete credentials on {self.command} {path}")
                    return self.send_reply(401, b'{"error":"missing credential"}')
                if "scourge_session" in cookies:
                    violations.append(f"fixture cookie sent to the edge on {path}")
                who = tokens[token]
                headers["Cookie"] = f"scourge_session={token}"
            if path == me and self.command == "GET":
                status, payload, kind = upstream(upstream_port, "GET", "/app/api/me", None, headers)
                if status == 200:
                    payload = json.dumps({"data": {"login": json.loads(payload)["id"]}}).encode()
                return self.send_reply(status, payload, kind)
            if path in ("/api/v2/items", "/api/v2/broken") and self.command == "POST":
                try:
                    body = json.loads(self.request_body())
                    kind_name = body.get("kind") if path.endswith("items") else "broken"
                    fields = body["body"] if kind_name in ("doc", "broken") else body["sheet"]
                    pair = (fields.get("text", fields.get("title")),
                            fields.get("more"))
                    assert kind_name in ("doc", "sheet", "broken") and all(pair)
                    assert set(body) == ({"kind", "body"} if kind_name == "doc"
                                         else {"kind", "sheet"} if kind_name == "sheet"
                                         else {"body"})
                except (KeyError, AssertionError, ValueError, AttributeError):
                    return self.send_reply(422, b'{"error":"bad create"}')
                kinds[kind_name] = kinds.get(kind_name, 0) + 1
                headers["Content-Type"] = "application/json"
                status, payload, kind = upstream(
                    upstream_port, "POST", "/app/api/orders",
                    json.dumps({"note": pair[0], "detail": pair[1]}).encode(), headers)
                if status == 201:
                    uid = json.loads(payload)["id"]
                    name = {"doc": f"spaces/{uid}", "sheet": f"teams/t1/{uid}",
                            "broken": "x/../y"}[kind_name]
                    payload = json.dumps({"data": {"name": name}}).encode()
                return self.send_reply(status, payload, kind)
            def uid_of(key):
                return key.rsplit("/", 1)[-1].rsplit("%2F", 1)[-1]
            match = doc_item.match(path) or sheet_item.match(path)
            if match and self.command in ("GET", "DELETE"):
                status, payload, kind = upstream(
                    upstream_port, self.command, f"/app/api/orders/{uid_of(match.group(1))}",
                    None, headers)
                return self.send_reply(status, payload, kind)
            match = box_write.match(path)
            if match and self.command == "PUT":
                # alice-box takes only alice's writes; bob-box takes bob's and
                # the anonymous sender's. Anything else went to the wrong
                # principal's container.
                box = match.group(1)
                right = (who is not None and who.startswith("alice")) if box == "alice" \
                    else (who is None or who.startswith("bob"))
                if not right:
                    violations.append(f"{who or 'anonymous'} wrote through {box}-box")
                    return self.send_reply(404)
                try:
                    edit = json.loads(self.request_body())["edit"]
                    pair = (edit["title"], edit["more"])
                except (KeyError, ValueError):
                    return self.send_reply(422, b'{"error":"bad write"}')
                headers["Content-Type"] = "application/json"
                status, payload, kind = upstream(
                    upstream_port, "PATCH", f"/app/api/orders/{uid_of(match.group(2))}",
                    json.dumps({"note": pair[0], "detail": pair[1]}).encode(), headers)
                return self.send_reply(status, payload, kind)
            match = audit_write.match(path)
            if match and self.command == "PATCH":
                try:
                    edit = json.loads(self.request_body())
                    pair = (edit["title"], edit["more"])
                except (KeyError, ValueError):
                    return self.send_reply(422, b'{"error":"bad write"}')
                headers["Content-Type"] = "application/json"
                status, payload, kind = upstream(
                    upstream_port, "PATCH", f"/app/api/orders/{uid_of(match.group(1))}",
                    json.dumps({"note": pair[0], "detail": pair[1]}).encode(), headers)
                return self.send_reply(status, payload, kind)
            match = broken_item.match(path)
            if match and self.command in ("GET", "DELETE"):
                violations.append(f"the verifier used the unusable key route {path}")
            return self.send_reply(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen, violations, tokens, kinds


def round2_engagement():
    """The example engagement with a property per round-2 lead."""
    text = ENGAGEMENT.read_text()
    block = re.search(r"\[property\.orders\]\n(?:.*\n)*?(?=\n\[|\Z)", text).group(0)
    out = text.replace('allow_effects = ["observe", "plant"]',
                       'allow_effects = ["observe", "plant", "mutate"]')
    for label, resource, state_change, write in [
            ("docs", "docs", False, None), ("sheets", "sheets", True, "write"),
            ("audit", "sheets", True, "write.audit"), ("broken", "broken", False, None)]:
        copy = block.replace("[property.orders]", f"[property.{label}]")
        for old, new in (("resource.orders", f"resource.{resource}"),
                         ("operation.orders.", f"operation.{resource}."),
                         ("selector.orders.", f"selector.{resource}.")):
            copy = copy.replace(old, new)
        if state_change:
            copy = copy.replace(f"operation.{resource}.write\"", f"operation.{resource}.{write}\"")
        else:
            copy = re.sub(r"^(write|writers) = .*\n", "", copy, flags=re.M)
        out += "\n" + copy
    return out


def upstream(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    connection.request(method, path, body=body, headers=headers or {})
    reply = connection.getresponse()
    payload = reply.read()
    result = (reply.status, payload, reply.headers.get("Content-Type", "application/json"))
    connection.close()
    return result


class EdgeHandler(http.server.BaseHTTPRequestHandler):
    """Shared plumbing of the two proxies: reply helpers."""

    def log_message(self, *_):
        pass

    def send_reply(self, status, payload=b"", content_type="application/json", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def request_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def do_GET(self):
        self.handle_any()

    do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = do_GET


def start_header_proxy(upstream_port):
    """The --header-api target: Authorization-only, form creates, slugs."""
    seen, violations = [], []
    base = "/api/v1/workspaces"
    item = re.compile(r"^/api/v1/workspaces/([A-Za-z0-9_-]+)/notes/$")
    edit = re.compile(r"^/api/v1/workspaces/([A-Za-z0-9_-]+)/notes/edit$")

    class Handler(EdgeHandler):
        def handle_any(self):
            path = self.path
            auth = self.headers.get("Authorization")
            seen.append((self.command, path, auth is not None))
            if self.headers.get("Cookie"):
                violations.append(f"Cookie header on {self.command} {path}")
            headers = {}
            if auth is not None:
                scheme, _, token = auth.partition(" ")
                if scheme != "Bearer" or not token:
                    return self.send_reply(401, b'{"error":"bad authorization"}')
                headers["Cookie"] = f"scourge_session={token}"
            if path == "/api/v1/me" and self.command == "GET":
                status, payload, kind = upstream(upstream_port, "GET", "/app/api/me", None, headers)
                if status == 200:
                    payload = json.dumps({"data": {"login": json.loads(payload)["id"]}}).encode()
                return self.send_reply(status, payload, kind)
            if path == base and self.command == "POST":
                if not self.headers.get("Content-Type", "").startswith(
                        "application/x-www-form-urlencoded"):
                    return self.send_reply(415, b'{"error":"form required"}')
                try:
                    form = urllib.parse.parse_qs(self.request_body().decode(), strict_parsing=True)
                    memo, remarks = form["memo"][0], form["remarks"][0]
                    assert form["kind"] == ["memo"] and set(form) == {"kind", "memo", "remarks"}
                    assert memo.startswith("scg-") and remarks.startswith("scg-")
                except (KeyError, AssertionError, ValueError):
                    return self.send_reply(422, b'{"error":"bad form"}')
                headers["Content-Type"] = "application/json"
                status, payload, kind = upstream(
                    upstream_port, "POST", "/app/api/orders",
                    json.dumps({"note": memo, "detail": remarks}).encode(), headers)
                if status == 201:
                    payload = json.dumps({"data": {"slug": json.loads(payload)["id"],
                                                   "kind": "memo"}, "links": {}}).encode()
                return self.send_reply(status, payload, kind)
            match = item.match(path)
            if match and self.command in ("GET", "DELETE"):
                status, payload, kind = upstream(
                    upstream_port, self.command, f"/app/api/orders/{match.group(1)}", None, headers)
                return self.send_reply(status, payload, kind)
            match = edit.match(path)
            if match and self.command == "PUT":
                if not self.headers.get("Content-Type", "").startswith("application/json"):
                    return self.send_reply(415, b'{"error":"json required"}')
                try:
                    fields = json.loads(self.request_body())["fields"]
                    assert fields["memo"].startswith("scg-") and fields["remarks"].startswith("scg-")
                except (KeyError, AssertionError, ValueError):
                    return self.send_reply(422, b'{"error":"bad write"}')
                headers["Content-Type"] = "application/json"
                status, payload, kind = upstream(
                    upstream_port, "PATCH", f"/app/api/orders/{match.group(1)}",
                    json.dumps({"note": fields["memo"], "detail": fields["remarks"]}).encode(),
                    headers)
                return self.send_reply(status, payload, kind)
            return self.send_reply(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen, violations


def start_put_proxy(upstream_port):
    """The --put-routes target: PUT creates, a bare-string id, a Location key
    and a ticket readable only through its suffixed alternate route."""
    seen = []
    item = re.compile(r"^/edge/v3/(tickets|parcels)/([A-Za-z0-9_-]+)(\.json)?$")
    rename = {"memo": "note", "remarks": "detail"}

    class Handler(EdgeHandler):
        def handle_any(self):
            path = self.path
            seen.append((self.command, path, None))
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("cookie", "content-type", "accept")}
            if path == "/edge/v3/whoami" and self.command == "GET":
                status, payload, kind = upstream(upstream_port, "GET", "/app/api/me", None, headers)
                return self.send_reply(status, payload, kind)
            if path in ("/edge/v3/tickets", "/edge/v3/parcels"):
                if self.command != "PUT":
                    return self.send_reply(405)
                fields = json.loads(self.request_body())
                body = json.dumps({rename.get(k, k): v for k, v in fields.items()}).encode()
                status, payload, kind = upstream(
                    upstream_port, "POST", "/app/api/orders", body, headers)
                if status != 201:
                    return self.send_reply(status, payload, kind)
                created = json.loads(payload)["id"]
                if path.endswith("tickets"):
                    return self.send_reply(200, json.dumps(created).encode())
                return self.send_reply(201, b'{"ok":true}',
                                       extra=[("Location", f"/edge/v3/parcels/{created}")])
            match = item.match(path)
            if match:
                kind_name, key, suffix = match.groups()
                # A ticket is readable only through its .json route.
                if kind_name == "tickets" and self.command == "GET" and not suffix:
                    return self.send_reply(404)
                if suffix and self.command != "GET":
                    return self.send_reply(405)
                if self.command in ("GET", "DELETE"):
                    status, payload, kind = upstream(
                        upstream_port, self.command, f"/app/api/orders/{key}", None, headers)
                    return self.send_reply(status, payload, kind)
            return self.send_reply(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


# -- bn-pf8x: list pointers in a create body and a failing plant -----------------

LIST_REGISTRY = """\
[identity]
path = "/edge/v4/whoami"

[resources.ledgers]
fields = { note = "/items/0/memo", detail = "/items/0/remarks" }
canary_prefix = "https://c/"
read = { method = "GET", path = "/edge/v4/orders/{id}" }
create = { method = "POST", path = "/edge/v4/orders", body = "json", key = "/id" }
delete = { method = "DELETE", path = "/edge/v4/orders/{id}" }
"""


def start_list_proxy(upstream_port, plant_status=None):
    """The --list-body target: the create body is a list of one item. With
    `plant_status` every create answers that status and creates nothing."""
    seen = []
    item = re.compile(r"^/edge/v4/orders/([A-Za-z0-9_-]+)$")

    class Handler(EdgeHandler):
        def handle_any(self):
            path = self.path
            seen.append((self.command, path, None))
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("cookie", "content-type", "accept")}
            if path == "/edge/v4/whoami" and self.command == "GET":
                status, payload, kind = upstream(upstream_port, "GET", "/app/api/me", None, headers)
                return self.send_reply(status, payload, kind)
            if path == "/edge/v4/orders" and self.command == "POST":
                if plant_status is not None:
                    return self.send_reply(plant_status, b'{"error":"boom"}')
                try:
                    entry = json.loads(self.request_body())["items"][0]
                    memo, remarks = entry["memo"], entry["remarks"]
                except (ValueError, KeyError, IndexError, TypeError):
                    return self.send_reply(400, b'{"error":"items[0] needs memo and remarks"}')
                if not str(memo).startswith("https://c/"):
                    return self.send_reply(400, b'{"error":"memo must be a URL"}')
                body = json.dumps({"note": memo, "detail": remarks}).encode()
                status, payload, kind = upstream(
                    upstream_port, "POST", "/app/api/orders", body, headers)
                return self.send_reply(status, payload, kind)
            match = item.match(path)
            if match and self.command in ("GET", "DELETE"):
                status, payload, kind = upstream(
                    upstream_port, self.command, f"/app/api/orders/{match.group(1)}", None, headers)
                return self.send_reply(status, payload, kind)
            return self.send_reply(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


UPSERT_REGISTRY = """\
[identity]
path = "/edge/v5/whoami"

[resources.badges]
fields = { note = "memo", detail = "remarks" }
read = { method = "GET", path = "/edge/v5/items/{id}" }
create = { method = "POST", path = "/edge/v5/items", body = "json", key = "/items/n-{nonce}/item/id", extra = { name = "n-{nonce}" } }
delete = { method = "DELETE", path = "/edge/v5/items/{id}" }
"""


def start_upsert_proxy(upstream_port):
    """The --upsert-name target: a create names its object by the client's
    `name`; the same name is the same object, overwritten."""
    seen, names = [], {}
    creates = []  # (name, new object?)
    item = re.compile(r"^/edge/v5/items/([A-Za-z0-9_-]+)$")

    class Handler(EdgeHandler):
        def handle_any(self):
            path = self.path
            seen.append((self.command, path, None))
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() in ("cookie", "content-type", "accept")}
            if path == "/edge/v5/whoami" and self.command == "GET":
                status, payload, kind = upstream(upstream_port, "GET", "/app/api/me", None, headers)
                return self.send_reply(status, payload, kind)
            if path == "/edge/v5/items" and self.command == "POST":
                try:
                    body = json.loads(self.request_body())
                    name, memo, remarks = body["name"], body["memo"], body["remarks"]
                except (ValueError, KeyError, TypeError):
                    return self.send_reply(400, b'{"error":"name, memo and remarks are required"}')
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(name)):
                    return self.send_reply(400, b'{"error":"a name is 1-64 letters, digits, _ or -"}')
                values = json.dumps({"note": memo, "detail": remarks}).encode()
                existing = names.get(name)
                if existing is None:
                    status, payload, _ = upstream(
                        upstream_port, "POST", "/app/api/orders", values, headers)
                    if status != 201:
                        return self.send_reply(status, payload)
                    names[name] = json.loads(payload)["id"]
                else:
                    status, payload, _ = upstream(
                        upstream_port, "PATCH", f"/app/api/orders/{existing}", values, headers)
                    if status >= 300:
                        return self.send_reply(status, payload)
                creates.append((name, existing is None))
                reply = {"items": {name: {"item": {"id": names[name]}}}}
                return self.send_reply(201 if existing is None else 200,
                                       json.dumps(reply).encode())
            match = item.match(path)
            if match and self.command in ("GET", "DELETE"):
                status, payload, kind = upstream(
                    upstream_port, self.command, f"/app/api/orders/{match.group(1)}", None, headers)
                if self.command == "DELETE" and status < 300:
                    # A removed object frees its name for the next create.
                    for name in [n for n, oid in names.items() if oid == match.group(1)]:
                        del names[name]
                return self.send_reply(status, payload, kind)
            return self.send_reply(404)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen, creates


def check_upsert(binary, workspace, verdict, code, creates, nonce):
    """With {nonce} every plant names a new object; without it the control
    plant overwrites the primary object and the observer is invalid."""
    names = [name for name, _ in creates]
    print(f"upsert creates (name, new object): {creates}")
    if nonce:
        if len(creates) < 2 or len(set(names)) != len(names) or not all(new for _, new in creates):
            fail(f"each plant should create its own object under a fresh name: {creates}")
        if not all(re.fullmatch(r"n-[0-9a-f]{32}", name) for name in names):
            fail(f"a plant name is not n-<nonce>: {names}")
        print(f"nonce: {len(creates)} plants, {len(set(names))} distinct names, "
              f"{sum(new for _, new in creates)} new objects")
        return
    if names[:2] != ["n-fixed", "n-fixed"] or [new for _, new in creates[:2]] != [True, False]:
        fail(f"without a nonce both plants should land on one object: {creates}")
    run = verdict.get("run") or {}
    if run.get("oracle_result") != "invalid" or not run.get("id"):
        fail(f"without a nonce verify should be invalid (exit {code}): {json.dumps(verdict)[:800]}")
    _, shown = scourge(binary, "--workspace", workspace, "show", run["id"])
    reasons = shown.get("oracle_reasons")
    # The control plant overwrote the primary object, so the observer's reads
    # are invalid (and the round's evidence incomplete), as the corpus saw.
    if not reasons or reasons[0] != "OBSERVER_INVALID":
        fail(f"without a nonce the run should name OBSERVER_INVALID, not {reasons}: "
             f"{json.dumps(shown)[:800]}")
    print(f"no nonce: exit {code}, oracle {run['oracle_result']}, oracle_reasons {reasons}, "
          f"error {(verdict.get('error') or {}).get('code')}")


def check_plant_failure(binary, workspace, lead_id, verdict, code, seen):
    """A create the target answers 500 is reported as the plant failure, with
    its status; never as an unestablished identity."""
    error = verdict.get("error") or {}
    if error.get("code") != "DEPENDENCY_UNAVAILABLE" or "HTTP 500" not in error.get("message", ""):
        fail(f"verify did not name the plant failure and status: {json.dumps(verdict)[:800]}")
    if code != 7 or (verdict.get("run") or {}).get("oracle_result") == "invalid":
        fail(f"a failed plant exited {code} with run {json.dumps(verdict.get('run'))[:300]}")
    if "IDENTITY_UNESTABLISHED" in json.dumps(verdict):
        fail("a failed plant was reported as IDENTITY_UNESTABLISHED")
    creates = [entry for entry in seen if entry[0] == "POST"]
    deletes = [entry for entry in seen if entry[0] == "DELETE"]
    if len(creates) != 1 or deletes:
        fail(f"expected exactly one failed create and no delete, saw {seen}")
    print(f"failed plant: exit {code}, {error['code']}: {error['message']}")


def engagement_for(resources, state_change=False):
    """The example engagement plus one copy of the orders property per
    (resource, read operation suffix). A state-change run needs the mutate
    effect allowed; without it a copy drops its write."""
    text = ENGAGEMENT.read_text()
    block = re.search(r"\[property\.orders\]\n(?:.*\n)*?(?=\n\[|\Z)", text).group(0)
    out = text
    for name, read in resources:
        copy = block.replace("[property.orders]", f"[property.{name}]")
        for old, new in (("resource.orders", f"resource.{name}"),
                         ("operation.orders.", f"operation.{name}."),
                         ("selector.orders.", f"selector.{name}.")):
            copy = copy.replace(old, new)
        if read:
            copy = copy.replace(f'operation.{name}.read"', f'operation.{name}.{read}"')
        if not state_change:
            copy = re.sub(r"^(write|writers) = .*\n", "", copy, flags=re.M)
        out += "\n" + copy
    if state_change:
        out = out.replace('allow_effects = ["observe", "plant"]',
                          'allow_effects = ["observe", "plant", "mutate"]')
    return out


def scan_for_secrets(secrets, roots):
    """Fail if any secret value appears in Scourge's output or in the files
    under roots (the workspace and the evidence root)."""
    haystack = "\n".join(OUTPUT)
    for secret in secrets:
        if secret in haystack:
            fail("a credential value appeared in Scourge's stdout or stderr")
    scanned = 0
    for root in roots:
        for path in Path(root).rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            data = path.read_bytes()
            scanned += 1
            for secret in secrets:
                at = data.find(secret.encode())
                if at >= 0:
                    around = data[max(0, at - 60):at].decode("latin-1")
                    fail(f"a credential value appeared in {path}, after {around!r}")
    print(f"credential scan: {len(secrets)} values absent from {len(OUTPUT)} output streams "
          f"and {scanned} stored files")


def write_pass(path, port, oob_ports=()):
    # The verifier project's oob client dials the server's API through the
    # pass like any other destination (bn-3pt6); an outbound-fetch run's K
    # also reaches the callback listener through it (bn-1p7v).
    oob = "" if not oob_ports else f'''
[[destination]]
label = "oob-server"
address = "127.0.0.1"
protocol = "tcp"
ports = [{", ".join(map(str, oob_ports))}]
'''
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
{oob}
[ceilings]
requests = 2000
''')
    path.chmod(0o600)


def release_held(scourge_bin, workspace):
    """Release every object a verified lead's final round holds for its
    reproduction (bn-23m6), so the workspace owes no cleanup. A held object
    is owed until `run release` removes it."""
    _, runs = scourge(scourge_bin, "--workspace", workspace, "list", "runs")
    released = []
    for run in runs["runs"]:
        _, shown = scourge(scourge_bin, "--workspace", workspace, "run", "show", run["id"])
        if any(item.get("held") and item.get("unresolved") for item in shown.get("cleanup", [])):
            scourge(scourge_bin, "--workspace", workspace, "run", "release", run["id"])
            released.append(run["id"])
    print(f"released held reproductions: {released}")


def check_owed_cleanup(scourge_bin, workspace, seen, violations):
    """A plant whose returned key the rule cannot use: the object may exist, so
    nothing is removed, and the owed cleanup is visible in `run show` and
    `status`, never leaked silently. The earlier verified leads' held
    reproductions are released first, so any owed cleanup is this plant's."""
    release_held(scourge_bin, workspace)
    _, clean_status = scourge(scourge_bin, "--workspace", workspace, "status")
    _, lead = scourge(scourge_bin, "--workspace", workspace, "lead", "add",
                      "bob reads alice's broken object", "--class",
                      "web-authz/private-object-read", "--property", "broken", "--slot", "other=bob")
    lead_id = lead["lead"]["id"]
    before = len(seen)
    code, verdict = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id,
                            expect_ok=False)
    show("verify (unusable key)", verdict)
    if verdict.get("ok") or (verdict.get("finding") or {}).get("status") == "verified":
        fail("a run whose plant returned an unusable key was not refused")
    run_id = (verdict.get("run") or {}).get("id") \
        or find_key(verdict, "run_id") or find_key(verdict, "id_of_run")
    if not run_id:
        _, runs = scourge(scourge_bin, "--workspace", workspace, "list", "runs")
        run_id = runs["runs"][-1]["id"]
    _, shown = scourge(scourge_bin, "--workspace", workspace, "run", "show", run_id)
    owed = [item for item in shown.get("cleanup", []) if item.get("unresolved")]
    print(f"run show {run_id}: cleanup {json.dumps(shown.get('cleanup'))}")
    if not owed or any(item.get("outcome") != "owed" for item in owed):
        fail(f"run show lists no owed cleanup for the unusable key: {shown.get('cleanup')}")
    _, status = scourge(scourge_bin, "--workspace", workspace, "status")
    mention = json.dumps(status)
    owes = lambda value: any("Cleanup remains owed" in text for text in value.get("caveats") or [])  # noqa: E731
    if not owes(status) or not status.get("blockers"):
        fail(f"status does not show the owed cleanup: {mention[:400]}")
    if owes(clean_status):
        fail("status showed owed cleanup before the unusable-key plant")
    print(f"status shows the owed cleanup: blockers {status['blockers']}, caveat 'Cleanup "
          f"remains owed'; run show names {[item['name'] for item in owed]}")
    sent = seen[before:]
    if any(method == "DELETE" for method, _, _ in sent):
        fail(f"a removal was sent for an unusable key: {sent}")
    if not any(method == "POST" and path == "/api/v2/broken" for method, path, _ in sent):
        fail("the unusable-key plant was never sent")
    if violations:
        fail(f"the verifier used a route built from the unusable key: {violations[:3]}")


def run_records(workspace, run_id):
    """The run's records in the local index, in chain order: record id,
    sequence, part index, part count, artifact and evidence case."""
    store = sqlite3.connect(f"file:{workspace / '.scourge/state.sqlite3'}?mode=ro", uri=True)
    try:
        return store.execute(
            "SELECT v.record_id, v.sequence, v.part_index, v.part_of, v.artifact_id, "
            "c.evidence_case_id FROM verifications v "
            "JOIN publication_candidates c ON c.intent_id = v.intent_id "
            "WHERE v.run_id = ? ORDER BY v.sequence", (run_id,)).fetchall()
    finally:
        store.close()


def record_inputs(investigation, evidence_workspace, artifact, case):
    """The input Artifact revisions Investigation holds for one record: the
    transforms of the record artifact, read from Investigation itself."""
    shown = json.loads(subprocess.run(
        [str(investigation), "--format", "json", "--workspace", str(evidence_workspace),
         "--case", case, "show", artifact, "--depth", "full"],
        capture_output=True, text=True, timeout=120, check=True, cwd=evidence_workspace).stdout)
    if not shown.get("ok"):
        fail(f"Investigation could not show the record {artifact}: {json.dumps(shown)[:400]}")
    return len(shown["record"]["body"]["transforms"])


def check_record_cap(scourge_bin, workspace, leads, seen, investigation, evidence_workspace):
    """bn-2a1o: a verify of more rounds than one record can cite is planned
    and run as linked records that share its run id, under both profiles and
    both oracles. A 10-round intermittent run publishes 4 records (3, 3, 3
    and 1 rounds), each within the pinned Investigation's input limit, and
    reports k of 10. A keyed resubmission replays and sends nothing; show,
    run show and status read the run as one."""
    lead_ids = []
    for text_, claim_class, property_name, slots in leads:
        slot_args = [arg for slot in slots for arg in ("--slot", slot)]
        _, lead = scourge(scourge_bin, "--workspace", workspace, "lead", "add", text_,
                          "--class", claim_class, "--property", property_name, *slot_args)
        lead_ids.append((lead["lead"]["id"], claim_class))
    before = len(seen)
    for lead_id, claim_class in lead_ids:
        for profile in ("controlled", "intermittent"):
            for rounds, records in (("3", 1), ("4", 2), ("10", 4)):
                _, planned = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id,
                                     "--plan", "--profile", profile, "--rounds", rounds)
                plan = (planned.get("experiment") or {}).get("record_plan") or {}
                label = f"{claim_class} {profile} verify --plan --rounds {rounds}"
                if plan.get("records") != records or plan.get("max_rounds_per_record") != 3:
                    fail(f"{label} does not plan {records} records: {json.dumps(planned)[:600]}")
                print(f"{label}: {plan['records']} record(s) of at most "
                      f"{plan['max_rounds_per_record']} rounds, {plan['inputs_per_round']} inputs "
                      f"per round + {plan['fixed_inputs']} fixed, limit {plan['max_inputs']}")
    if len(seen) != before:
        fail(f"a verify plan sent traffic: {seen[before:][:5]}")
    print("verify plans: 0 requests at the target")

    for lead_id, claim_class in lead_ids:
        verify = ["--workspace", workspace, "verify", lead_id, "--profile", "intermittent",
                  "--rounds", "10"]
        code, verdict = scourge(scourge_bin, *verify, expect_ok=False)
        show(f"verify --profile intermittent --rounds 10 ({claim_class})", verdict)
        finding = verdict.get("finding") or {}
        run = verdict.get("run") or {}
        listed = (verdict.get("verification") or {}).get("records") or []
        if code != 0 or run.get("oracle_result") != "true" \
                or finding.get("declared_rounds") != 10 or not finding.get("true_rounds"):
            fail(f"the 10-round intermittent run of {claim_class} did not report k of 10 "
                 f"(exit {code}): {json.dumps(verdict)[:800]}")
        k = finding["true_rounds"]
        rows = run_records(workspace, run["id"])
        # The planned inputs per round count each removal's confirming read
        # (bn-3e9a); a 204 removal sends none, so a record cites fewer.
        per_round = 13 if claim_class.endswith("state-change") else 15
        if [(part, of) for _, _, part, of, _, _ in rows] != [(1, 4), (2, 4), (3, 4), (4, 4)] \
                or [sequence - rows[0][1] for _, sequence, *_ in rows] != [0, 1, 2, 3] \
                or [item["record_id"] for item in listed] != [row[0] for row in rows]:
            fail(f"the run of {claim_class} is not 4 linked records on consecutive sequences: "
                 f"{rows} {json.dumps(listed)[:400]}")
        if verdict["verification"]["record_id"] != rows[-1][0]:
            fail("the verify names a record other than the run's last part")
        for (record_id, sequence, part, of, artifact, case), rounds in zip(rows, (3, 3, 3, 1)):
            inputs = record_inputs(investigation, evidence_workspace, artifact, case)
            bound = 18 + per_round * rounds
            if inputs > 64 or inputs > bound:
                fail(f"part {part} of {claim_class} cites {inputs} inputs, over its bound {bound}")
            print(f"{claim_class}: part {part} of {of} ({record_id}, sequence {sequence}) cites "
                  f"{inputs} inputs for {rounds} round(s) (bound {bound}, limit 64)")
        print(f"{claim_class}: one run {run['id']}, 4 linked records, {k} of 10 rounds true")

        # The run's issued request key, resubmitted with the same input.
        key = verdict.get("request_key")
        sent = len(seen)
        code, replay = scourge(scourge_bin, *verify, "--request-key", key, expect_ok=False)
        if code != 0 or replay.get("result") != "replayed" or replay["run"]["id"] != run["id"] \
                or replay["recovery"]["target_requests"] != 0 or len(seen) != sent \
                or run_records(workspace, run["id"]) != rows:
            fail(f"the keyed resubmission of {claim_class} did not replay: "
                 f"{json.dumps(replay)[:600]} ({len(seen) - sent} requests)")
        print(f"keyed resubmission {key}: replayed run {run['id']}, 0 requests, same 4 records")

        _, shown = scourge(scourge_bin, "--workspace", workspace, "show", rows[1][0])
        part = (shown.get("record") or shown).get("part") or find_key(shown, "part")
        listed = find_key(shown, "run_records") or []
        if (part or {}).get("index") != 2 or len(listed) != 4:
            fail(f"show of part 2 does not name its place and its run: {json.dumps(shown)[:600]}")
        _, by_run = scourge(scourge_bin, "--workspace", workspace, "run", "show", run["id"])
        if [item["record_id"] for item in by_run.get("records") or []] != [r[0] for r in rows]:
            fail(f"run show does not list the run's records: {json.dumps(by_run)[:600]}")
        _, lead_shown = scourge(scourge_bin, "--workspace", workspace, "show", lead_id,
                                "--depth", "full")
        finding = lead_shown.get("finding") or {}
        if (finding.get("true_rounds"), finding.get("declared_rounds")) != (k, 10) \
                or finding.get("status") != "verified":
            fail(f"the lead's status does not report {k} of 10: {json.dumps(lead_shown)[:600]}")
        print(f"show part 2, run show and the lead's status read one run: "
              f"{finding['status']}, {k} of 10")


WORKER_IMAGE = "docker.io/library/debian:13-slim"


def isolated_engagement():
    """The example engagement, requiring isolated custody."""
    text = ENGAGEMENT.read_text()
    out = text.replace('required_custody = "shared"', 'required_custody = "isolated"')
    if out == text:
        fail("the example engagement no longer declares shared custody")
    return out


# One HTTP request from inside the worker, through the relay's read-only
# socket mount: the worker image has Perl and no Python (bn-9dy runner).
WORKER_HTTP = r"""
use IO::Socket::UNIX;
my ($method, $url, $cookie, $body) = @ARGV;
my ($host) = $url =~ m{^http://([^/]+)};
my $s = IO::Socket::UNIX->new(Peer => "/run/scourge/relay.sock") or die "relay: $!\n";
my $req = "$method $url HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n";
$req .= "Cookie: scourge_session=$cookie\r\n" if length $cookie;
$req .= "Content-Type: application/json\r\nContent-Length: " . length($body) . "\r\n" if length $body;
print $s "$req\r\n$body";
local $/;
print <$s>;
"""


def teapot_cli(argv, *words, stdin=None):
    result = subprocess.run([*argv, "--json", *map(str, words)], input=stdin,
                            capture_output=True, text=True, timeout=300, check=False)
    try:
        return result.returncode, json.loads(result.stdout)
    except json.JSONDecodeError:
        fail(f"teapot {' '.join(map(str, words[:3]))} printed no JSON: "
             f"{result.stdout[-400:]!r} {result.stderr[-400:]!r}")


def prepare_exploration(base, teapot):
    """The agent's exploration project: another Teapot project with its own
    proxy listener and no verifier session, as the operator runs it for the
    relay. Initialises the project; its engine starts after `scourge init`
    (`start_exploration`). Returns the project argv and its runtime-file
    table."""
    home = base / "x"
    home.mkdir(mode=0o700)
    (home / "run").mkdir(mode=0o700)
    (home / "p").mkdir(mode=0o700)
    argv = ["env", f"HOME={home}", f"XDG_RUNTIME_DIR={home / 'run'}", str(teapot),
            "--project", str(home / "p")]
    for words in (("projects", "init"), ("scope", "add", "127.0.0.1")):
        code, answer = teapot_cli(argv, *words)
        if code != 0:
            fail(f"exploration teapot {' '.join(words[:2])}: {json.dumps(answer)[:400]}")
    table = ["", "[exploration]", f'project = "{home / "p"}"', f'home = "{home}"',
             f'runtime_dir = "{home / "run"}"']
    return argv, table


def start_exploration(argv, passfile, verifier_home):
    """Start the exploration project's engine on the verifier's pass and
    return the argv that reaches it and its proxy listener.

    Both engines spend on the one pass, so they share its Hallpass ledger.
    Hallpass keeps the ledger's witness and lock in the engine's XDG state
    directory, so the exploration engine uses the verifier's, under the
    runtime `home`. With a state directory of its own, the second engine to
    spend refuses the ledger as copied (`spend-failed`). The runtime `home`
    must be new at `scourge init`, so the engine starts only after it."""
    state = verifier_home / ".local" / "state"
    argv = [*argv[:3], f"XDG_STATE_HOME={state}", *argv[3:]]
    code, answer = teapot_cli(argv, "proxy", "start", "--listen", "127.0.0.1:0", "--detach",
                              "--pass", str(passfile), "--no-enforce")
    if code != 0:
        fail(f"exploration teapot proxy start: {json.dumps(answer)[:400]}")
    EXPLORATION_STOPS.append([*argv, "proxy", "stop"])
    _, status = teapot_cli(argv, "proxy", "status")
    listen = ((status.get("proxy") or {}).get("engine") or {}).get("listener")
    if not listen:
        fail(f"the exploration proxy names no listener: {json.dumps(status)[:400]}")
    print(f"exploration project: {argv[-1]}, proxy {listen}")
    return argv, listen


def qualify_host(state):
    """Run the qualification runner for this build, writing its record into
    `state` (scourge's own XDG_STATE_HOME for this run)."""
    env = dict(os.environ, XDG_STATE_HOME=str(state))
    result = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "scourge", "--test",
         "isolated_qualification_process", "--", "--ignored", "--exact", "qualify_this_host",
         "--nocapture"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=1800, check=False)
    if result.returncode != 0:
        fail(f"qualify_this_host failed:\n{result.stdout[-4000:]}\n{result.stderr[-4000:]}")
    for line in result.stdout.splitlines():
        if line.startswith("trial "):
            print(f"qualification {line}")
    return state / "scourge-qualification" / "isolated-custody.json"


def substitute(words, values):
    """Replace placeholder words, or placeholder values inside mount options."""
    out = []
    for word in words:
        if word in values:
            value = values[word]
            out.extend(value if isinstance(value, list) else [value])
            continue
        for name, value in values.items():
            if isinstance(value, str) and f"src={name}," in word:
                word = word.replace(f"src={name},", f"src={value},")
        out.append(word)
    return out


def refused_for_custody(response, status, reason):
    error = response.get("error") or {}
    qualification = response.get("qualification") or {}
    if error.get("code") != "CUSTODY_UNAVAILABLE" or error.get("commit_status") != "not_committed" \
            or response.get("effects") != "none" or response.get("run") is not None:
        fail(f"an unqualified isolated verify was not refused before the run: {json.dumps(response)}")
    if qualification.get("status") != status or reason not in (qualification.get("reason") or ""):
        fail(f"the refusal does not name the {status} qualification: {json.dumps(qualification)}")
    print(f"worker verify ({status} qualification): CUSTODY_UNAVAILABLE, "
          f"{qualification.get('reason')}; nothing declared or sent")


def isolated_flow(scourge_bin, workspace, base, lead_spec):
    """The --isolated lane after `init --runtime` (see the module docstring)."""
    explore = lead_spec["explore"]
    state = STATE[0]
    _, setup = scourge(scourge_bin, "--workspace", workspace, "status", "--details", "setup")
    boundary = setup.get("worker_boundary") or fail("status printed no worker boundary")
    record = qualify_host(state)
    qualified = json.loads(record.read_text())
    if qualified["result"] != "qualified" or qualified["scourge"] != sha256(scourge_bin):
        fail("the qualification record does not qualify this scourge build")
    print(f"qualification: {qualified['result']} for scourge {qualified['scourge'][:12]}, "
          f"boundary {qualified['boundary'][:12]}, {len(qualified['trials'])} trials refused")

    sockets = base / "s"
    sockets.mkdir(mode=0o700)
    broker, relay = sockets / "b.sock", sockets / "r.sock"
    fixture_proxy = lead_spec["proxy"]
    serve = substitute(boundary["serve"], {
        "BROKER_SOCKET": str(broker), "RELAY_SOCKET": str(relay),
        "EXPLORATION_PROXY": fixture_proxy})
    if serve[0] != "scourge":
        fail(f"unexpected printed serve command {serve}")
    env = dict(os.environ, XDG_STATE_HOME=str(state))
    env.pop("SCOURGE_BROKER_SOCKET", None)
    serving = subprocess.Popen([str(scourge_bin), *serve[1:], "--format", "json"], env=env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    try:
        ready = json.loads(serving.stdout.readline() or "{}")
        if ready.get("result") != "serving":
            fail(f"the broker did not start: {ready}")
        print(f"host: {' '.join(serve)}")
        worker_argv = substitute(boundary["worker"], {
            "BROKER_SOCKET": str(broker), "RELAY_SOCKET": str(relay), "IMAGE": WORKER_IMAGE})

        def worker(*words):
            argv = substitute(worker_argv, {
                "COMMAND": ["scourge", "--format", "json", *map(str, words)]})
            result = subprocess.run(argv, capture_output=True, text=True, timeout=900,
                                    check=False, stdin=subprocess.DEVNULL)
            OUTPUT.append(result.stdout)
            OUTPUT.append(result.stderr)
            try:
                return result.returncode, json.loads(result.stdout)
            except json.JSONDecodeError:
                fail(f"the worker's scourge {words[:2]} printed no JSON: "
                     f"{result.stdout[-2000:]!r} {result.stderr[-2000:]!r}")

        print(f"worker: {' '.join(worker_argv[:12])} ... {WORKER_IMAGE} scourge ...")

        def worker_http(method, url, cookie="", body=""):
            argv = substitute(worker_argv, {
                "COMMAND": ["perl", "-e", WORKER_HTTP, method, url, cookie, body]})
            result = subprocess.run(argv, capture_output=True, timeout=120, check=False,
                                    stdin=subprocess.DEVNULL)
            if result.returncode != 0:
                fail(f"worker HTTP {method} {url}: {result.stderr[-400:]!r}")
            head, _, payload = result.stdout.partition(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            cookies = [line.split(":", 1)[1].strip() for line in lines[1:]
                       if line.lower().startswith("set-cookie:")]
            return int(lines[0].split()[1]), cookies, payload.decode("utf-8", "replace")

        explored_lead, imported_lead = explore_through_relay(
            scourge_bin, workspace, worker, worker_http, explore, lead_spec["origin"])
        text_, claim_class, property_name, slots = lead_spec["lead"]
        slot_args = [arg for slot in slots for arg in ("--slot", slot)]
        code, lead = worker("lead", "add", text_, "--class", claim_class,
                            "--property", property_name, *slot_args)
        if code != 0 or not lead.get("ok"):
            fail(f"the worker could not add a lead: {json.dumps(lead)}")
        lead_id = lead["lead"]["id"]
        print(f"worker lead add: {lead_id}")

        # Missing, then stale: refused before any run, naming the record.
        aside = record.with_suffix(".aside")
        record.rename(aside)
        _, refused = worker("verify", lead_id)
        refused_for_custody(refused, "missing", "no qualification record")
        stale = dict(qualified, scourge="0" * 64)
        record.write_text(json.dumps(stale))
        _, refused = worker("verify", lead_id)
        refused_for_custody(refused, "stale", "scourge executable changed")
        aside.replace(record)
        _, runs = scourge(scourge_bin, "--workspace", workspace, "list", "runs")
        if runs.get("runs"):
            fail(f"a refused isolated verify left a run: {runs['runs']}")

        _, plan = worker("verify", lead_id, "--plan")
        if (plan.get("qualification") or {}).get("status") != "qualified" \
                or "CUSTODY_UNAVAILABLE" in (plan.get("blockers") or []) \
                or find_key(plan, "custody") != "isolated" \
                or find_key(plan, "target_isolation") != "separate_principals":
            fail(f"the worker's plan is not a qualified isolated plan: {json.dumps(plan)}")
        print("worker verify --plan: qualification qualified, custody isolated, "
              "target_isolation separate_principals")
        code, verdict = worker("verify", lead_id)
        show("worker verify", verdict)
        run = verdict.get("run") or {}
        finding = verdict.get("finding") or {}
        if code != 0 or run.get("oracle_result") != "true" or finding.get("status") != "verified":
            fail(f"the worker's isolated verify did not verify the known flaw: {json.dumps(verdict)}")

        # The published record and the badge, as the operator reads them.
        record_id = finding.get("status_record")
        _, shown = scourge(scourge_bin, "--workspace", workspace, "show", lead_id,
                           "--depth", "full")
        shown_finding = shown.get("finding") or {}
        tier = (shown_finding.get("custody"), shown_finding.get("target_isolation"))
        if tier != ("isolated", "separate_principals") \
                or shown_finding.get("status_record") != record_id:
            fail(f"show {lead_id} does not read record {record_id} as isolated with separate "
                 f"principals: {json.dumps(shown_finding)}")
        text = subprocess.run(
            [str(scourge_bin), "--workspace", str(workspace), "--format", "text", "show",
             lead_id, "--depth", "full"], capture_output=True, text=True, timeout=600, check=False,
            env=dict(os.environ, XDG_STATE_HOME=str(state)))
        OUTPUT.append(text.stdout)
        badge = next((line.split("badge", 1)[1].strip() for line in text.stdout.splitlines()
                      if line.startswith(f"{lead_id}  badge")), None)
        if badge != "Verified by controlled execution · isolated custody":
            fail(f"the badge does not read qualified isolated custody: {badge!r}\n{text.stdout}")
        print(f"show {lead_id}: status record {record_id}, custody isolated, target_isolation "
              f"separate_principals; badge {badge!r}")

        _, report = scourge(scourge_bin, "--workspace", workspace, "report", "--audience",
                            "third_party")
        sections = find_key(report, "sections") or []
        placed = {section["name"]: [f["lead_id"] for f in section["findings"]]
                  for section in sections}
        verified_open = [f for section in sections if section["name"] == "verified_open"
                         for f in section["findings"] if f["lead_id"] == lead_id]
        if not verified_open or not verified_open[0]["qualified_for_audience"] \
                or verified_open[0]["status_record"] != record_id \
                or not all(r["qualifies_for_audience"] and r["custody"] == "isolated"
                           and r["target_isolation"] == "separate_principals"
                           for r in verified_open[0]["records"]):
            fail(f"the third-party report does not list {lead_id} as verified: {placed}")
        print(f"report --audience third_party: {lead_id} in verified_open, qualified for the "
              f"audience on {len(verified_open[0]['records'])} isolated record(s)")

        # A retest the worker asks for runs under the same custody: after a
        # real fix the finding reads fixed for a third party, on isolated
        # records only (plan 10, INV-47).
        request = urllib.request.Request(
            f"{lead_spec['origin']}/app/_fix/cross_user_order_read",
            data=json.dumps({"mode": "real"}).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "X-Fixture-Admin-Secret": lead_spec["secret"]})
        with urllib.request.urlopen(request, timeout=10) as reply:
            if reply.status != 204:
                fail(f"setting the fix mode answered {reply.status}")
        code, retest = worker("retest", f"finding:{lead_id}", "--mode", "sequential")
        got = (retest.get("retest") or {}).get("property_result")
        if code != 0 or got != "no_violation_within_tested_scope":
            fail(f"the worker's isolated retest of the real fix stored {got}: {json.dumps(retest)}")
        _, report = scourge(scourge_bin, "--workspace", workspace, "report", "--audience",
                            "third_party")
        fixed = [f for section in find_key(report, "sections") or []
                 if section["name"] == "verified_fixed_within_tested_scope"
                 for f in section["findings"] if f["lead_id"] == lead_id]
        if not fixed or not fixed[0]["qualified_for_audience"] or len(fixed[0]["records"]) < 2 \
                or not all(r["custody"] == "isolated" and r["qualifies_for_audience"]
                           for r in fixed[0]["records"]):
            fail(f"the third-party report does not read {lead_id} fixed on isolated records: "
                 f"{json.dumps(report)[:3000]}")
        print(f"worker retest (real fix): {got}; report --audience third_party: {lead_id} in "
              f"verified_fixed_within_tested_scope on {len(fixed[0]['records'])} isolated records")

        # F-49 still holds with isolated verify enabled, and with hints read
        # from the exploration project: a flow the verifier run recorded is
        # refused to the worker's lead add.
        flows = find_key(verdict, "flow_ids") or []
        flow = next((f for f in flows if isinstance(f, (int, str))), 1)
        _, refused = worker("show", f"teapot:flow:{flow}")
        _, check = worker("engagement", "check")
        _, hinted = worker("lead", "add", "bob reads alice's order", "--flow", flow,
                           "--class", claim_class, "--property", property_name, *slot_args)
        for name, response, advice in (("show teapot:flow", refused, "worker-verifier-flow"),
                                       ("lead add --flow (verifier flow)", hinted,
                                        "worker-verifier-flow"),
                                       ("engagement check", check, "worker-verifier-session")):
            types = [a.get("type") for a in response.get("advice") or []]
            if (response.get("error") or {}).get("code") != "AUTHORITY_REQUIRED" \
                    or advice not in types:
                fail(f"the broker did not refuse the worker's {name}: {json.dumps(response)}")
        print(f"worker show teapot:flow:{flow}, lead add --flow {flow} (a verifier flow) and "
              "engagement check: AUTHORITY_REQUIRED")
        return lead_id, finding, verdict, explored_lead, imported_lead
    finally:
        serving.terminate()
        try:
            serving.wait(timeout=10)
        except subprocess.TimeoutExpired:
            serving.kill()
            serving.wait(timeout=10)


def explore_through_relay(scourge_bin, workspace, worker, worker_http, explore, origin):
    """The worker explores in the exploration project through the relay; its
    lead add --flow and --from teapot:finding resolve there (bn-2wdm)."""
    argv = explore["argv"]
    note = f"alice private note {os.urandom(6).hex()}"
    cookies = {}
    for who in ("alice", "bob"):
        status, set_cookie, _ = worker_http(
            "POST", f"{origin}/app/login", "",
            json.dumps({"username": who, "password": ACCOUNTS[who]}))
        cookie = next((c.split("=", 1)[1].split(";", 1)[0] for c in set_cookie
                       if c.startswith("scourge_session=")), None)
        if status != 200 or not cookie:
            fail(f"{who}'s login through the relay answered {status}")
        cookies[who] = cookie
        explore["secrets"].append(cookie)
    status, _, body = worker_http("POST", f"{origin}/app/api/orders", cookies["alice"],
                                  json.dumps({"note": note}))
    if status != 201:
        fail(f"alice's create through the relay answered {status}")
    path = f"/app/api/orders/{json.loads(body)['id']}"
    for who in ("alice", "bob"):
        status, _, body = worker_http("GET", f"{origin}{path}", cookies[who])
        if status != 200 or note not in body:
            fail(f"{who}'s read of {path} through the relay answered {status}")
    _, listed = teapot_cli(argv, "flows", "list", f"path:{path}")
    proxied = [f["id"] for f in listed.get("flows") or [] if f.get("origin") == "proxy"]
    if len(proxied) != 2:
        fail(f"the exploration project did not capture the worker's two reads: {listed}")
    _, verifier = teapot_cli(explore["verifier_argv"], "flows", "list", f"path:{path}",
                             "--count")
    if (verifier.get("flows") or {}).get("matched") != 0:
        fail(f"the verifier's project holds the worker's exploration: {verifier}")
    print(f"worker explored through the relay: alice and bob read {path}; exploration "
          f"project flows {proxied}, verifier project 0")

    # The operator side of the exploration project: Teapot's own scanner over
    # what the worker found, with the worker's sessions (bn-9dy runner).
    for who in ("alice", "bob"):
        code, created = teapot_cli(argv, "sessions", "create", who, "--domain", "127.0.0.1",
                                   "--origin", origin, "--cookie", "scourge_session=-",
                                   stdin=cookies[who])
        if code != 0:
            fail(f"exploration sessions create {who}: {json.dumps(created)[:300]}")
    _, sent = teapot_cli(argv, "requests", "send", "GET", f"{origin}{path}", "--session",
                         "alice")
    _, scan = teapot_cli(argv, "--yes", "scan", "start", sent["sent"]["flow"], "--checks",
                         "authz.idor", "--session", "alice", "--sessions", "alice,bob",
                         "--max-requests", "40", "--wait")
    ids = ((scan.get("scan") or {}).get("findings") or {}).get("ids") or []
    if not ids:
        fail(f"Teapot's scanner filed no finding in the exploration project: "
             f"{json.dumps(scan)[:600]}")
    _, bobs = teapot_cli(argv, "flows", "list", "session:bob", f"path:{path}", "method:GET",
                         "status:200")
    bob_flows = sorted(f["id"] for f in bobs.get("flows") or [])
    if not bob_flows:
        fail(f"the exploration project holds no flow of bob's session on {path}: {bobs}")
    print(f"exploration project: Teapot scan filed finding {ids[0]}; bob's session read "
          f"{path} as flow {bob_flows[0]}")

    code, added = worker("lead", "add", "bob reads alice's order", "--flow", bob_flows[0],
                         "--class", "web-authz/private-object-read", "--property", "orders",
                         "--slot", "other=bob")
    if code != 0 or not added.get("ok"):
        fail(f"the worker's lead add --flow {bob_flows[0]} did not resolve against the "
             f"exploration project: {json.dumps(added)}")
    flow_lead = added["lead"]["id"]
    _, plan = worker("verify", flow_lead, "--plan")
    experiment = plan.get("experiment") or {}
    if experiment.get("flow_ids") != [bob_flows[0]] or experiment.get("origin") != "local" \
            or not str(experiment.get("endpoint", "")).endswith(path):
        fail(f"the worker's lead is not bound to exploration flow {bob_flows[0]}: "
             f"{json.dumps(experiment)}")
    print(f"worker lead add --flow {bob_flows[0]}: {flow_lead} bound to flow "
          f"{experiment['flow_ids']} ({experiment['endpoint']})")

    code, imported = worker("lead", "add", "--from", f"teapot:finding:{ids[0]}")
    lead = imported.get("lead") or {}
    if code != 0 or lead.get("origin") != "teapot" \
            or lead.get("source_ref") != f"teapot:finding:{ids[0]}":
        fail(f"the worker's lead add --from teapot:finding:{ids[0]} did not resolve against "
             f"the exploration project: {json.dumps(imported)}")
    print(f"worker lead add --from teapot:finding:{ids[0]}: {lead['id']} origin teapot, "
          f"Teapot's claim {lead.get('producer_confidence')} (not evidence)")
    return flow_lead, lead["id"]


def show(label, response):
    keep = {key: response.get(key) for key in
            ("ok", "command", "result", "effects", "error", "finding", "run", "next")}
    for key in ("verifier_runtime", "host_steps", "lead", "plan", "field_errors"):
        if key in response:
            keep[key] = response[key]
    print(f"--- {label}")
    print(json.dumps(keep, indent=1, sort_keys=True))


def check_invalid_reasons(binary, workspace, lead_id, verdict, code):
    """An invalid verify names the oracle's reason in JSON and text, in verify and show."""
    run_id = verdict["run"]["id"]
    if verdict["run"]["oracle_result"] != "invalid" or verdict["error"]["code"] != \
            "IDENTITY_UNESTABLISHED" or verdict["verification"]["reason_codes"] != [code]:
        fail(f"verify did not report an invalid result with {code}: {json.dumps(verdict)[:600]}")
    env = dict(os.environ)
    env["XDG_STATE_HOME"] = str(STATE[0])
    base = [str(binary), "--workspace", str(workspace)]
    texts = {
        "verify": subprocess.run(base + ["--format", "text", "verify", lead_id], env=env,
                                 capture_output=True, text=True, timeout=600, check=False),
        "show": subprocess.run(base + ["--format", "text", "show", run_id], env=env,
                               capture_output=True, text=True, timeout=60, check=False),
    }
    for name, result in texts.items():
        if f"oracle reason  {code}" not in result.stdout + result.stderr:
            fail(f"{name} text names no oracle reason {code}: {result.stdout!r} {result.stderr!r}")
    _, shown = scourge(binary, "--workspace", workspace, "show", run_id)
    if shown.get("oracle_reasons") != [code]:
        fail(f"show of the run names no oracle reason {code}: {json.dumps(shown)[:600]}")
    print(f"invalid result names {code} in verify and show, JSON and text")


def retest_alternate_route(binary, workspace, fixture_origin, secret, lead_id, seen):
    """bn-14qa: a retest of an operator binding reads through each declared
    alt_read. A fix that closes only the primary route stays `still_violated`;
    a full fix is `no_violation_within_tested_scope`."""
    finding = f"finding:{lead_id}"

    def set_mode(mode):
        request = urllib.request.Request(
            f"{fixture_origin}/app/_fix/cross_user_order_read",
            data=json.dumps({"mode": mode}).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-Fixture-Admin-Secret": secret})
        with urllib.request.urlopen(request, timeout=10) as reply:
            if reply.status != 204:
                fail(f"setting the fix mode to {mode} answered {reply.status}")

    for mode, want in (("partial_route", "still_violated"),
                       ("real", "no_violation_within_tested_scope")):
        set_mode(mode)
        mark = len(seen)
        _, response = scourge(binary, "--workspace", workspace, "retest", finding,
                              "--mode", "sequential")
        got = response["retest"]["property_result"]
        lookups = [path for _, path, _ in seen[mark:] if path.startswith(ALT_LOOKUP + "/")]
        primary = [path for method, path, _ in seen[mark:]
                   if method == "GET" and path.startswith("/edge/v2/purchases/")]
        print(f"retest {mode}: property_result={got}, {len(primary)} primary and "
              f"{len(lookups)} alternate-route reads")
        if got != want:
            fail(f"retest after a {mode} fix stored {got}, expected {want}")
        if not lookups or not primary:
            fail(f"retest after a {mode} fix did not read through both routes "
                 f"(primary {len(primary)}, alternate {len(lookups)})")


def teapot_json(engine_stop, *words, stdin=None):
    """Run the bound Teapot as the operator would, from the init host step."""
    argv = list(engine_stop[:-2]) + ["--json", *words]
    result = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=120,
                            check=False)
    try:
        return result.returncode, json.loads(result.stdout)
    except json.JSONDecodeError:
        fail(f"teapot {words[:2]} printed no JSON: {result.stdout!r} {result.stderr!r}")


def check_csrf_tracked(engine_stop):
    """The target's `_csrf` cookie reached the verifier sessions' CSRF state."""
    for session in ("alice_verify", "bob_verify"):
        _, shown = teapot_json(engine_stop, "sessions", "show", session)
        info = shown.get("session") or {}
        names = sorted(cookie.get("name") for cookie in info.get("cookies") or [])
        if not info.get("csrf_tokens") or "_csrf" not in names:
            fail(f"Teapot tracks no target CSRF token in {session}: csrf_tokens="
                 f"{info.get('csrf_tokens')} cookies={names}")
        print(f"teapot sessions show {session}: csrf_tokens={info['csrf_tokens']} "
              f"cookies={names}")


def replace_session(engine_stop, origin, session, source):
    """Remove `session` and create it again with the same credential: a new
    session life, as an operator or agent re-provisioning it would make."""
    code, removed = teapot_json(engine_stop, "--yes", "sessions", "remove", session)
    if code != 0:
        fail(f"teapot sessions remove {session} failed: {json.dumps(removed)[:400]}")
    code, created = teapot_json(engine_stop, "sessions", "create", session,
                                "--domain", "127.0.0.1", "--origin", origin,
                                "--cookie", "scourge_session=-",
                                "--header", f"X-Client-Id: @{source}.client",
                                stdin=source.read_text().strip())
    if code != 0:
        fail(f"teapot sessions create {session} failed: {json.dumps(created)[:400]}")
    print(f"replaced verifier session {session} mid-run (same credential, new life)")


def check_session_replaced(verdict):
    """verify refuses the run naming session_replaced in message and JSON."""
    error = verdict.get("error") or {}
    reason = verdict.get("gate_reason") or (verdict.get("extensions") or {}).get("gate_reason")
    if verdict.get("ok") or error.get("code") != "INSTRUMENT_EDITS_ACTIVE" \
            or "(session_replaced)" not in error.get("message", "") \
            or reason != "session_replaced":
        fail(f"verify did not refuse naming session_replaced: {json.dumps(verdict)[:900]}")
    print(f"verify refused INSTRUMENT_EDITS_ACTIVE, gate_reason={reason}: {error['message']}")


OUTBOUND_REGISTRY = [
    "", "[registry.fetches.webhook-test]", 'method = "POST"',
    'path = "/app/api/webhooks/test"', 'url_field = "url"',
    'benign = "https://scourge-baseline.invalid/"',
]


def outbound_engagement():
    """The example engagement with `mutate` allowed and the fixture's webhook
    test route as `[fetch.webhook_test]`, which nobody may use."""
    text = ENGAGEMENT.read_text()
    allowed = text.replace('allow_effects = ["observe", "plant"]',
                           'allow_effects = ["observe", "plant", "mutate"]')
    if allowed == text:
        fail("the example engagement no longer names its effects")
    return allowed + (
        '\n[fetch.webhook_test]\noperation = "operation.webhook-test.fetch"\n'
        'fetchers = "none"\npolicy = "Nobody may make the target fetch a URL of their choice."\n')


def outbound_flow(binary, workspace, fixture_origin, secret):
    """bn-1p7v: a fetch-route lead verifies through the bound Teapot collector
    while the fixture's `outbound_fetch` flaw is armed, and is false once it
    is fixed. Returns the lead ID."""
    def set_mode(mode):
        request = urllib.request.Request(
            f"{fixture_origin}/app/_fix/outbound_fetch",
            data=json.dumps({"mode": mode}).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-Fixture-Admin-Secret": secret})
        with urllib.request.urlopen(request, timeout=10) as reply:
            if reply.status != 204:
                fail(f"setting outbound_fetch to {mode} answered {reply.status}")

    _, lead = scourge(binary, "--workspace", workspace, "lead", "add",
                      "the webhook test fetches any URL", "--class", "web-authz/outbound-fetch",
                      "--fetch", "webhook_test", "--slot", "actor=bob")
    lead_id = lead["lead"]["id"]
    show("lead add", lead)
    _, plan = scourge(binary, "--workspace", workspace, "verify", lead_id, "--plan")
    show("verify --plan", plan)
    experiment = plan.get("experiment") or {}
    if plan.get("blockers") or experiment.get("fetch_status") != "verified" \
            or not experiment.get("complete"):
        fail(f"verify --plan of the fetch lead: blockers {plan.get('blockers')}, "
             f"fetch_status {experiment.get('fetch_status')}, {json.dumps(plan)[:800]}")
    print(f"verify --plan: complete, fetch_status {experiment['fetch_status']}, "
          f"{experiment.get('compiled_requests_per_round')} requests a round")

    set_mode("vulnerable")
    code, verdict = scourge(binary, "--workspace", workspace, "verify", lead_id, expect_ok=False)
    show("verify (armed)", verdict)
    finding = verdict.get("finding") or {}
    result = (verdict.get("run") or {}).get("oracle_result")
    if code != 0 or (result, finding.get("status")) != ("true", "verified"):
        fail(f"verify of the armed fetch was not true and verified (exit {code}, {result}, "
             f"{finding.get('status')}): {json.dumps(verdict)[:1200]}")
    if finding.get("exposure") is not None:
        fail(f"an outbound-fetch finding named an exposure: {finding}")
    # Shared custody: the worker could read Ts from the instrument (bn-kcp6).
    caveats = verdict.get("finding_caveats") or {}
    if caveats.get("token_readable_by_worker") is not (finding.get("custody") == "shared"):
        fail(f"the finding's token caveat does not follow its custody: {caveats} {finding}")
    print(f"verify (armed): oracle true, finding {finding.get('status')}")

    set_mode("real")
    code, verdict = scourge(binary, "--workspace", workspace, "verify", lead_id, expect_ok=False)
    show("verify (fixed)", verdict)
    result = (verdict.get("run") or {}).get("oracle_result")
    if code != 0 or result != "false":
        fail(f"verify of the fixed fetch was not false (exit {code}, {result}): "
             f"{json.dumps(verdict)[:1200]}")
    print("verify (fixed): oracle false, the echoed URL is not a fetch")

    _, refused = scourge(binary, "--workspace", workspace, "retest", f"finding:{lead_id}",
                         "--mode", "sequential", expect_ok=False)
    if (refused.get("error") or {}).get("code") != "ORACLE_UNAVAILABLE":
        fail(f"a retest of the outbound-fetch finding was not refused: {json.dumps(refused)[:600]}")
    print("retest: refused ORACLE_UNAVAILABLE before any run")
    return lead_id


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
    parser.add_argument("--header-api", action="store_true",
                        help="a proxy that authenticates by an Authorization header only and "
                             "speaks form creates, slugs, nested routes and a write route")
    parser.add_argument("--put-routes", action="store_true",
                        help="a proxy with PUT creates, a bare-string id, a Location key and an "
                             "alternate read route")
    parser.add_argument("--no-exploration", action="store_true",
                        help="bind with verifier sessions only: no exploration credentials, as "
                             "the README documents them as optional (bn-1hx0)")
    parser.add_argument("--same-subject", action="store_true",
                        help="bind both verifier sessions to alice's account: verify must be "
                             "`invalid` and name the oracle's SAME_SUBJECT reason in JSON and "
                             "text, in verify and in show (bn-1hx0)")
    parser.add_argument("--retest-alt", action="store_true",
                        help="the --routed target, with the entry declaring the fixture's second "
                             "read route as an alt_read: after verify, retest a fix that closes "
                             "only the primary route (still_violated) and a full fix (bn-14qa)")
    parser.add_argument("--round2", action="store_true",
                        help="a proxy that needs identity templates, slash keys, three credentials "
                             "per session, per-principal write routes and a shared create "
                             "collection (bn-1oe2)")
    parser.add_argument("--oob", action="store_true",
                        help="the classic target, bound with an [oob] table naming a loopback "
                             "`teapot oob serve` (bn-3pt6)")
    parser.add_argument("--outbound", action="store_true",
                        help="the --oob lane with a fetch-route lead: the armed fixture verifies, "
                             "the fixed one is false (bn-1p7v)")
    parser.add_argument("--isolated", action="store_true",
                        help="an engagement requiring isolated custody, verified by the worker "
                             "through the broker inside the printed, qualified worker boundary "
                             "(bn-1xsu)")
    parser.add_argument("--record-cap", action="store_true",
                        help="the --header-api target: a verify of more rounds than one record "
                             "can cite is published as linked records (bn-4khu, bn-2a1o)")
    parser.add_argument("--list-body", action="store_true",
                        help="a proxy that takes a create body whose canaries sit in a list "
                             "(/items/0/memo) under a URL-shaped canary prefix (bn-pf8x)")
    parser.add_argument("--plant-fail", action="store_true",
                        help="the --list-body target answering every create 500: verify names "
                             "the plant failure and its status, not IDENTITY_UNESTABLISHED "
                             "(bn-pf8x)")
    parser.add_argument("--upsert-name", action="store_true",
                        help="a proxy that upserts by a client-chosen name from the body and "
                             "answers the object under /items/<name>/item/id; the entry names it "
                             "n-{nonce}, so two plants make two objects (bn-ce96)")
    parser.add_argument("--no-nonce", action="store_true",
                        help="with --upsert-name, the same entry naming every plant n-fixed: "
                             "verify must be invalid with OBSERVER_INVALID (bn-ce96)")
    parser.add_argument("--csrf-cookie", action="store_true",
                        help="the --routed target, with every answer setting a `_csrf` cookie "
                             "and each session also sending an `X-Client-Id` header, so Teapot "
                             "keeps the cookie and tracks it as a CSRF token in the verifier "
                             "sessions: verify must reach verified (bn-22su)")
    parser.add_argument("--session-replaced", action="store_true",
                        help="the --csrf-cookie target, with alice_verify removed and created "
                             "again with the same credential while the run waits on its first "
                             "object read: verify must refuse INSTRUMENT_EDITS_ACTIVE naming "
                             "session_replaced in message and JSON (bn-22su)")
    args = parser.parse_args()
    if args.outbound:
        args.oob = True
    if args.session_replaced:
        args.csrf_cookie = True
    if args.retest_alt or args.csrf_cookie:
        args.routed = True
    if args.plant_fail:
        args.list_body = True
    if args.no_nonce and not args.upsert_name:
        fail("--no-nonce needs --upsert-name")
    variant = ("upsert" if args.upsert_name else "list" if args.list_body else "round2" if args.round2 else "header" if args.header_api or args.record_cap
               else "put" if args.put_routes
               else "routed" if args.routed else "classic")
    scourge_bin, fixture_bin = args.scourge.resolve(), args.fixture.resolve()
    hallpass = args.hallpass.resolve()
    if sha256(hallpass) != HALLPASS_PIN:
        fail("the Hallpass executable does not match the recorded pin")

    # A short base keeps Teapot's control socket path within the Unix limit.
    base = make_scratch("scg-op-")
    operator, workspace = base / "operator", base / "workspace"
    operator.mkdir(mode=0o700)
    (operator / "creds").mkdir(mode=0o700)
    (base / "state").mkdir(mode=0o700)
    STATE.append(base / "state")
    fixture, engine_stop, proxy, seen, violations = None, None, None, [], []
    try:
        fixture, fixture_origin, fixture_port = start_fixture(fixture_bin, operator)
        print(f"fixture: external process pid {fixture.pid} at {fixture_origin}")
        origin, port = fixture_origin, fixture_port
        engagement = ENGAGEMENT
        # (lead text, class, property, slots, registry resources expected pinned)
        leads = [("bob reads alice's order", "web-authz/private-object-read", "orders",
                  ["other=bob"])]
        pinned_resources = None
        registry_file = None
        # Filled once the binding exists; the proxy hook reads it mid-run.
        swap = {}
        on_read = (lambda: replace_session(swap["engine_stop"], swap["origin"], "alice_verify",
                                           swap["source"])) if args.session_replaced else None
        if variant == "routed":
            proxy, seen = start_proxy(fixture_port, args.csrf_cookie, on_read)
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
            leads = [("bob reads alice's order", "web-authz/private-object-read", "purchases",
                      ["other=bob"])]
            pinned_resources = ["purchases"]
            registry_file = operator / "registry.toml"
            registry_file.write_text(REGISTRY_ENTRIES + (ALT_REGISTRY if args.retest_alt else ""))
        elif variant == "header":
            proxy, seen, violations = start_header_proxy(fixture_port)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: Authorization-only API under /api/v1 at {origin}")
            for path in ("/app/api/me", "/api/v1/me"):
                try:
                    urllib.request.urlopen(f"{origin}{path}", timeout=10)
                    fail(f"the proxy answered {path} without an Authorization header")
                except urllib.error.HTTPError as error:
                    if error.code not in (401, 404):
                        fail(f"the proxy answered {error.code} for {path}")
            seen.clear()
            engagement = operator / "engagement.toml"
            engagement.write_text(engagement_for([("notes", None)], state_change=True))
            leads = [
                ("bob reads alice's note", "web-authz/private-object-read", "notes",
                 ["other=bob"]),
                ("bob changes alice's note", "web-authz/state-change", "notes",
                 ["other=bob"]),
            ]
            pinned_resources = ["notes"]
            registry_file = operator / "registry.toml"
            registry_file.write_text(HEADER_REGISTRY)
        elif variant == "put":
            proxy, seen = start_put_proxy(fixture_port)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: PUT creates under /edge/v3 at {origin}")
            engagement = operator / "engagement.toml"
            engagement.write_text(engagement_for([("tickets", "read.json"), ("parcels", None)]))
            leads = [
                ("bob reads alice's ticket", "web-authz/private-object-read", "tickets",
                 ["other=bob"]),
                ("bob reads alice's parcel", "web-authz/private-object-read", "parcels",
                 ["other=bob"]),
            ]
            pinned_resources = ["parcels", "tickets"]
            registry_file = operator / "registry.toml"
            registry_file.write_text(PUT_REGISTRY)
        elif variant == "list":
            proxy, seen = start_list_proxy(fixture_port, 500 if args.plant_fail else None)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: list-shaped creates under /edge/v4 at {origin}"
                  + (" (every create answers 500)" if args.plant_fail else ""))
            engagement = operator / "engagement.toml"
            engagement.write_text(engagement_for([("ledgers", None)]))
            leads = [("bob reads alice's ledger", "web-authz/private-object-read", "ledgers",
                      ["other=bob"])]
            pinned_resources = ["ledgers"]
            registry_file = operator / "registry.toml"
            registry_file.write_text(LIST_REGISTRY)
        elif variant == "upsert":
            proxy, seen, upsert_creates = start_upsert_proxy(fixture_port)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: name-upserting creates under /edge/v5 at {origin}"
                  + (" (the entry names every plant n-fixed)" if args.no_nonce else ""))
            engagement = operator / "engagement.toml"
            engagement.write_text(engagement_for([("badges", None)]))
            leads = [("bob reads alice's badge", "web-authz/private-object-read", "badges",
                      ["other=bob"])]
            pinned_resources = ["badges"]
            registry_file = operator / "registry.toml"
            entries = UPSERT_REGISTRY
            if args.no_nonce:
                entries = entries.replace("n-{nonce}", "n-fixed")
            registry_file.write_text(entries)
        elif variant == "round2":
            proxy, seen, violations, round2_tokens, round2_kinds = start_round2_proxy(fixture_port)
            port = proxy.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            print(f"proxy: round-2 vocabulary under /api/v2 at {origin}")
            for path in ("/app/api/me", "/api/v2/me:self/?expand=roles"):
                try:
                    urllib.request.urlopen(f"{origin}{path}", timeout=10)
                    fail(f"the proxy answered {path} anonymously")
                except urllib.error.HTTPError as error:
                    if error.code not in (401, 404):
                        fail(f"the proxy answered {error.code} for {path}")
            seen.clear()
            engagement = operator / "engagement.toml"
            engagement.write_text(round2_engagement())
            leads = [
                ("bob reads alice's doc", "web-authz/private-object-read", "docs", ["other=bob"]),
                ("bob changes alice's sheet", "web-authz/state-change", "sheets", ["other=bob"]),
                ("bob changes alice's sheet by audit", "web-authz/state-change", "audit",
                 ["other=bob"]),
            ]
            pinned_resources = ["broken", "docs", "sheets"]
            registry_file = operator / "registry.toml"
            registry_file.write_text(ROUND2_REGISTRY)
        if args.isolated:
            engagement = operator / "engagement.toml"
            engagement.write_text(isolated_engagement())
        if args.outbound:
            engagement = operator / "engagement.toml"
            engagement.write_text(outbound_engagement())
        if registry_file is not None:
            registry_file.chmod(0o600)

        credentials = {}
        extra_sources = {}
        extra_secrets = []
        for session, password in ACCOUNTS.items():
            if args.no_exploration and not session.endswith("_verify"):
                continue
            source = operator / "creds" / session
            user = "alice-verify" if args.same_subject and session == "bob_verify" \
                else session.replace("_", "-")
            password = ACCOUNTS["alice_verify"] if args.same_subject and session == "bob_verify" \
                else password
            token = login(fixture_origin, user, password)
            source.write_text(token + "\n")
            source.chmod(0o600)
            credentials[session] = source
            if variant == "round2":
                round2_tokens[token] = session
                csrf, org = round2_derived(token)
                parts = {}
                for suffix, value in (("csrf", csrf), ("org", org)):
                    part = operator / "creds" / f"{session}.{suffix}"
                    part.write_text(value + "\n")
                    part.chmod(0o600)
                    parts[suffix] = part
                extra_sources[session] = parts
                extra_secrets += [csrf, org, org.split(" ", 1)[1]]
        secrets = [source.read_text().strip() for source in credentials.values()] + extra_secrets

        oob_server = None
        oob_ports = []
        if args.oob:
            oob_table, oob_secret, oob_server, oob_http = start_oob(args.teapot.resolve(), operator)
            secrets.append(oob_secret)
            oob_ports.append(int(oob_server.rsplit(":", 1)[1]))
            if args.outbound:
                oob_ports.append(oob_http)
                oob_table.append('excluded_sources = ["127.0.0.1"]')
        passfile = operator / "pass.toml"
        write_pass(passfile, port, oob_ports)
        checked = json.loads(subprocess.run(
            [str(hallpass), "--format", "json", "check", str(passfile)],
            capture_output=True, text=True, check=True).stdout)
        if checked.get("result") != "ok" or checked.get("problems"):
            fail(f"hallpass check refused the pass: {checked.get('problems')}")
        pass_digest = checked["digest"]
        print(f"hallpass check: ok, pass {checked['pass_id']} {pass_digest}")

        explore = None
        if args.isolated:
            explore_argv, explore_table = prepare_exploration(base, args.teapot.resolve())
            explore = {"argv": explore_argv, "proxy": None, "secrets": [],
                       "project": base / "x" / "p"}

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
            if variant == "round2":
                parts = extra_sources[session]
                lines += ["", f"[credentials.{session}]", 'header = "Authorization"',
                          'scheme = "bearer"', f'source = "{source}"',
                          f'also = [{{ cookie = "csrf", source = "{parts["csrf"]}" }}, '
                          f'{{ header = "X-Org-Key", source = "{parts["org"]}" }}]']
            elif variant == "header":
                lines += ["", f"[credentials.{session}]", 'header = "Authorization"',
                          'scheme = "Bearer"', f'source = "{source}"']
            else:
                lines += ["", f"[credentials.{session}]", 'cookie = "scourge_session"',
                          f'source = "{source}"']
                if args.csrf_cookie:
                    # A header gives the session an origin: Teapot learns CSRF
                    # tokens only from answers to a session's origins.
                    client = Path(f"{source}.client")
                    client.write_text(f"client-{session}\n")
                    client.chmod(0o600)
                    lines.append(f'also = [{{ header = "X-Client-Id", source = "{client}" }}]')
        if registry_file is not None:
            lines += ["", "[registry]", f'file = "{registry_file}"']
        if args.outbound:
            lines += OUTBOUND_REGISTRY
        if explore is not None:
            lines += explore_table
        if oob_server is not None:
            lines += oob_table
        runtime.write_text("\n".join(lines) + "\n")
        runtime.chmod(0o600)

        _, bound = scourge(scourge_bin, "init", workspace, "--engagement", engagement,
                           "--runtime", runtime)
        engine_stop = bound["host_steps"][0]["argv"]
        swap.update(engine_stop=engine_stop, origin=origin,
                    source=credentials.get("alice_verify"))
        if f'sha256:{bound["verifier_runtime"]["pass_sha256"]}' != pass_digest:
            fail("scourge bound a pass digest other than the one Hallpass checked")
        show("scourge init --runtime", bound)
        if pinned_resources is not None:
            pinned = (bound["verifier_runtime"].get("registry") or {})
            if sorted(pinned.get("resources") or []) != pinned_resources \
                    or not pinned.get("digest"):
                fail(f"the binding did not pin the operator registry: {pinned}")
            print(f"binding pins operator registry {pinned['digest']}")
        text = json.dumps(bound)
        for secret in secrets:
            if secret in text:
                fail("a credential value appeared in the init response")

        _, status = scourge(scourge_bin, "--workspace", workspace, "status", "--details", "setup")
        print(f"--- status --details setup: result={status.get('result')} "
              f"blockers={json.dumps(status.get('blockers'))}")
        if oob_server is not None:
            if bound["verifier_runtime"].get("oob_server") != oob_server:
                fail(f"init --runtime did not bind the oob server: {bound['verifier_runtime']}")
            check_oob(engine_stop[:-2], oob_server)

        if args.isolated:
            if bound["verifier_runtime"].get("custody") != "isolated" \
                    or bound["verifier_runtime"].get("target_isolation") != "separate_principals":
                fail(f"init --runtime did not bind isolated custody: {bound['verifier_runtime']}")
            if os.path.realpath(bound["verifier_runtime"].get("exploration_project") or "") \
                    != os.path.realpath(explore["project"]):
                fail(f"init --runtime did not bind the exploration project: "
                     f"{bound['verifier_runtime']}")
            explore["verifier_argv"] = engine_stop[:-2]
            explore["argv"], explore["proxy"] = start_exploration(
                explore["argv"], passfile, operator / "home")
            lead_id, finding, verdict, explored_lead, imported_lead = isolated_flow(
                scourge_bin, workspace, base,
                {"lead": leads[0], "proxy": explore["proxy"],
                 "origin": fixture_origin, "explore": explore,
                 "secret": (operator / "admin-secret").read_text().strip()})
            scan_for_secrets(secrets + explore["secrets"], [workspace, base / "state"])
            print(f"operator-runtime-check: OK (isolated): {lead_id} {finding.get('status')} "
                  f"through the broker in the qualified worker boundary, custody isolated, "
                  f"target_isolation separate_principals; third-party report lists it verified; "
                  f"exploration-project hints {explored_lead} (--flow) and {imported_lead} "
                  f"(--from teapot:finding)")
            return

        if args.outbound:
            lead_id = outbound_flow(scourge_bin, workspace, fixture_origin,
                                    (operator / "admin-secret").read_text().strip())
            scan_for_secrets(secrets, [workspace, base / "state"])
            print(f"operator-runtime-check: OK (outbound): {lead_id} verified through the "
                  f"Teapot collector with the fixture's fetch armed, false once fixed")
            return

        if args.record_cap:
            check_record_cap(scourge_bin, workspace, leads, seen, args.investigation.resolve(),
                             operator / "home" / "evidence-root" / "workspace")
            scan_for_secrets(secrets, [workspace, base / "state"])
            print("operator-runtime-check: OK (record-cap): plans name their records; each "
                  "10-round intermittent run published 4 linked records and reported k of 10; "
                  "a keyed resubmission replayed with no request")
            return

        verified = []
        for text_, claim_class, property_name, slots in leads:
            slot_args = [arg for slot in slots for arg in ("--slot", slot)]
            _, lead = scourge(scourge_bin, "--workspace", workspace, "lead", "add", text_,
                              "--class", claim_class, "--property", property_name, *slot_args)
            lead_id = lead["lead"]["id"]
            show("lead add", lead)
            _, plan = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id, "--plan")
            show("verify --plan", plan)
            found = find_key(plan, "operator_registry_digest")
            if pinned_resources is not None:
                if found != pinned["digest"]:
                    fail(f"verify --plan shows operator registry digest {found!r}, binding "
                         f"pins {pinned['digest']}")
                print(f"verify --plan shows operator registry {found}")
            elif found is not None:
                fail(f"verify --plan shows an operator registry digest {found!r} for "
                     f"built-in entries")
            code, verdict = scourge(scourge_bin, "--workspace", workspace, "verify", lead_id,
                                    expect_ok=False)
            show("verify", verdict)
            if args.session_replaced:
                check_session_replaced(verdict)
                scan_for_secrets(secrets, [workspace, base / "state"])
                print("operator-runtime-check: OK (session-replaced): a verifier session "
                      "replaced mid-run is refused as session_replaced")
                return
            if args.same_subject:
                check_invalid_reasons(scourge_bin, workspace, lead_id, verdict, "SAME_SUBJECT")
                scan_for_secrets(secrets, [workspace, base / "state"])
                print("operator-runtime-check: OK (same-subject): invalid result names SAME_SUBJECT")
                return
            if args.plant_fail:
                check_plant_failure(scourge_bin, workspace, lead_id, verdict, code, seen)
                scan_for_secrets(secrets, [workspace, base / "state"])
                print("operator-runtime-check: OK (plant-fail): a 500 plant names the status "
                      "and is not IDENTITY_UNESTABLISHED")
                return
            if variant == "upsert":
                check_upsert(scourge_bin, workspace, verdict, code, upsert_creates,
                             not args.no_nonce)
                if args.no_nonce:
                    scan_for_secrets(secrets, [workspace, base / "state"])
                    print("operator-runtime-check: OK (upsert-name --no-nonce): two plants under "
                          "one name land on one object and verify is invalid with "
                          "OBSERVER_INVALID")
                    return
            finding = verdict.get("finding") or {}
            if code != 0 or verdict.get("result") not in ("verified", "true", "false", "invalid") \
                    or (verdict.get("run") or {}).get("oracle_result") not in ("true", "false"):
                fail(f"verify of {claim_class} reached no verdict (exit {code})")
            if (verdict["run"]["oracle_result"], finding.get("status")) != ("true", "verified"):
                fail(f"verify did not confirm the known cross-user flaw for {claim_class}")
            scourge(scourge_bin, "--workspace", workspace, "show", lead_id, "--depth", "full")
            verified.append((lead_id, claim_class, finding, verdict))
        lead_id, _, finding, verdict = verified[0]

        if args.csrf_cookie:
            check_csrf_tracked(engine_stop)
        if args.retest_alt:
            retest_alternate_route(scourge_bin, workspace, fixture_origin,
                                   (operator / "admin-secret").read_text().strip(), lead_id, seen)
        if variant == "routed":
            hits = {(method, path.rsplit("/", 1)[0] if path.count("/") > 3 else path)
                    for method, path, refused in seen if refused is None}
            print("proxy served (method, route):", sorted(hits))
            needed = {("GET", "/edge/v2/whoami"), ("POST", "/edge/v2/purchases"),
                      ("GET", "/edge/v2/purchases"), ("DELETE", "/edge/v2/purchases")}
            if not needed <= hits:
                fail(f"the verifier did not use the operator routes: missing {needed - hits}")
            if any(not path.startswith("/edge/v2/") for _, path, _ in seen[1:]):
                fail("traffic reached a route outside the operator-declared layout")
        elif variant == "header":
            if violations:
                fail(f"the verifier sent cookies to a header-only API: {violations[:3]}")
            routes = {(method, re.sub(r"/workspaces/[^/]+/", "/workspaces/{slug}/", path))
                      for method, path, _ in seen}
            print("proxy served (method, route):", sorted(routes))
            needed = {("GET", "/api/v1/me"), ("POST", "/api/v1/workspaces"),
                      ("GET", "/api/v1/workspaces/{slug}/notes/"),
                      ("DELETE", "/api/v1/workspaces/{slug}/notes/"),
                      ("PUT", "/api/v1/workspaces/{slug}/notes/edit")}
            if not needed <= routes:
                fail(f"the verifier did not use the operator routes: missing {needed - routes}")
            authed = sum(1 for _, _, has_header in seen if has_header)
            anonymous = sum(1 for _, _, has_header in seen if not has_header)
            if authed == 0 or anonymous == 0:
                fail(f"expected authenticated and anonymous traffic, saw {authed}/{anonymous}")
            print(f"proxy: {authed} requests carried Authorization, {anonymous} anonymous, "
                  f"0 carried Cookie")
        elif variant == "put":
            routes = {(method, re.sub(r"/(tickets|parcels)/[^/.]+", r"/\1/{id}", path))
                      for method, path, _ in seen}
            print("proxy served (method, route):", sorted(routes))
            needed = {("PUT", "/edge/v3/tickets"), ("PUT", "/edge/v3/parcels"),
                      ("GET", "/edge/v3/tickets/{id}.json"), ("GET", "/edge/v3/parcels/{id}"),
                      ("DELETE", "/edge/v3/tickets/{id}"), ("DELETE", "/edge/v3/parcels/{id}")}
            if not needed <= routes:
                fail(f"the verifier did not use the operator routes: missing {needed - routes}")
            if ("GET", "/edge/v3/tickets/{id}") in routes or ("POST", "/edge/v3/tickets") in routes:
                fail("the verifier used a route the entry did not declare")
        elif variant == "list":
            routes = {(method, re.sub(r"/orders/[^/]+$", "/orders/{id}", path))
                      for method, path, _ in seen}
            print("proxy served (method, route):", sorted(routes))
            needed = {("POST", "/edge/v4/orders"), ("GET", "/edge/v4/whoami"),
                      ("GET", "/edge/v4/orders/{id}"), ("DELETE", "/edge/v4/orders/{id}")}
            if not needed <= routes:
                fail(f"the verifier did not use the operator routes: missing {needed - routes}")
        elif variant == "upsert":
            routes = {(method, re.sub(r"/items/[^/]+$", "/items/{id}", path))
                      for method, path, _ in seen}
            print("proxy served (method, route):", sorted(routes))
            needed = {("POST", "/edge/v5/items"), ("GET", "/edge/v5/whoami"),
                      ("GET", "/edge/v5/items/{id}"), ("DELETE", "/edge/v5/items/{id}")}
            if not needed <= routes:
                fail(f"the verifier did not use the operator routes: missing {needed - routes}")
            # The engagement check plants once more, under a nonce of its own.
            # It checks every property of the example engagement, and the
            # proxy serves only badges, so only that stanza must be usable.
            before = len(upsert_creates)
            _, checked = scourge(scourge_bin, "--workspace", workspace, "engagement", "check",
                                 expect_ok=False)
            check = checked.get("check") or {}
            fresh = upsert_creates[before:]
            unusable = json.dumps(check.get("unusable"))
            if not check or "property.badges" in unusable or len(fresh) != 1 \
                    or not fresh[0][1] \
                    or fresh[0][0] in {name for name, _ in upsert_creates[:before]} \
                    or not re.fullmatch(r"n-[0-9a-f]{32}", fresh[0][0]):
                fail(f"engagement check did not plant badges under a fresh nonce: {fresh} "
                     f"{json.dumps(checked)[:600]}")
            print(f"engagement check: property.badges usable, planted {fresh[0][0]} "
                  f"(a new object)")
        elif variant == "round2":
            def normal(path):
                path = re.sub(r"spaces%2F[A-Za-z0-9_-]+", "spaces%2F{uid}", path)
                return re.sub(r"/t1/[A-Za-z0-9_-]+", "/t1/{uid}", path)
            routes = {(method, normal(path)) for method, path, _ in seen}
            print("proxy served (method, route):", sorted(routes))
            needed = {
                ("GET", "/api/v2/me:self/?expand=roles"),
                ("DELETE", "/api/v2/spaces%2F{uid}/doc"), ("GET", "/api/v2/spaces%2F{uid}/doc"),
                ("DELETE", "/api/v2/teams/t1/{uid}/sheet"), ("GET", "/api/v2/teams/t1/{uid}/sheet"),
                ("PUT", "/api/v2/boxes/alice-box/sheets/t1/{uid}"),
                ("PUT", "/api/v2/boxes/bob-box/sheets/t1/{uid}"),
                ("PATCH", "/api/v2/audit/t1/{uid}"),
            }
            if not needed <= routes:
                fail(f"the verifier did not use the round-2 routes: missing {sorted(needed - routes)}")
            if not (any(m == "POST" and p == "/api/v2/items" for m, p, _ in seen)
                    and round2_kinds.get("doc") and round2_kinds.get("sheet")):
                fail(f"the shared create collection did not serve both kinds: {round2_kinds}")
            if violations:
                fail(f"the proxy saw a broken request shape: {violations[:3]}")
            anonymous = sum(1 for _, _, has_header in seen if not has_header)
            if anonymous == 0:
                fail("expected anonymous traffic too")
            print(f"proxy: {len(seen)} requests, kinds {round2_kinds}, no shape violations")
            check_owed_cleanup(scourge_bin, workspace, seen, violations)
        # Teapot's session store and Investigation's retained originals hold
        # the credential by design, under operator authority and outside the
        # workspace: a bundle redacts them on export. Everything Scourge
        # prints, and everything it keeps in the workspace and its own state,
        # must not hold one.
        scan_for_secrets(secrets, [workspace, base / "state"])
        print(f"operator-runtime-check: OK ({variant}): {lead_id} {finding.get('status')} "
              f"(oracle {verdict['run']['oracle_result']}, custody {finding.get('custody')}, "
              f"target_isolation {finding.get('target_isolation')}), "
              f"{len(verified)} lead(s) verified")
    finally:
        if engine_stop:
            subprocess.run(engine_stop, capture_output=True, timeout=60, check=False)
        for stop in EXPLORATION_STOPS:
            subprocess.run(stop, capture_output=True, timeout=60, check=False)
        for serving in OOB_SERVES:
            if serving.poll() is None:
                os.killpg(serving.pid, signal.SIGTERM)
                serving.wait(timeout=10)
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
