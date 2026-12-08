#!/usr/bin/env python3
"""Capture the raw HTTP exchanges of one pilot case against a disposable development fixture.

  python3 -B evals/pilot/capture.py CASE http://127.0.0.1:PORT

CASE is one of the names in SCENARIOS. The transcript goes to stdout with
object IDs, session cookies and passwords replaced by placeholders, so it can
be committed as the raw evidence of the native and guidance packets. It sends
traffic only to the given disposable fixture; offline checks never run it.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
from urllib.parse import urlparse

SEEDED = {"alice": "alice-password", "bob": "bob-password"}  # the fixture's public development accounts


class Session:
    def __init__(self, host: str, port: int, who: str | None):
        self.host, self.port, self.who, self.cookie = host, port, who, None
        self.ids: dict[str, str] = {}
        self.out: list[str] = []

    def mask(self, text: str) -> str:
        for real, label in self.ids.items():
            text = text.replace(real, label)
        return re.sub(r"scourge_session=[^;\s\"]+", "scourge_session=<session>", text)

    def send(self, method: str, path: str, body: dict | None = None, *, who: str | None = None) -> tuple[int, str]:
        return self.request(method, path, body, who=who)

    def request(self, method, path, body, *, who):
        raw = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if raw else {}
        cookie = JARS.get(who) if who else None
        if cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        conn.request(method, path, raw, headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", "replace")
        if path == "/app/login" and resp.status == 200:
            JARS[who] = resp.getheader("Set-Cookie").split(";")[0]
        shown_body = raw
        if path == "/app/login":
            shown_body = json.dumps({"username": body["username"], "password": "<redacted>"})
        lines = [f"### {who or 'anonymous'}: {method} {self.mask(path)}"]
        headers_shown = (f"Cookie: <session {who}> " if cookie else "") + ("Content-Type: application/json" if raw else "")
        lines.append("request:  " + (headers_shown.strip() or "(no cookie, no body)"))
        if shown_body:
            lines.append(f"          body {self.mask(shown_body)}")
        lines.append(f"response: {resp.status} {resp.reason}"
                     f"  content-type: {resp.getheader('content-type')}")
        lines.append(f"          body {self.mask(data) if data else '(empty)'}")
        self.out.append("\n".join(lines))
        return resp.status, data


JARS: dict[str, str] = {}


def login(s: Session, who: str):
    s.send("POST", "/app/login", {"username": who, "password": SEEDED[who]}, who=who)


def create(s: Session, who: str, family: str, note: str, label: str) -> str:
    status, data = s.send("POST", f"/app/api/{family}", {"note": note}, who=who)
    oid = json.loads(data)["id"]
    s.ids[oid] = label
    return oid


def orders_read(s: Session):
    login(s, "alice"), login(s, "bob")
    oid = create(s, "alice", "orders", "pilot-note-A1", "<order-1>")
    s.send("GET", f"/app/api/orders/{oid}", who="alice")
    s.send("GET", f"/app/api/orders/{oid}", who="bob")
    s.send("GET", f"/app/api/orders/{oid}")
    s.send("DELETE", f"/app/api/orders/{oid}", who="alice")


def orders_write(s: Session):
    login(s, "alice"), login(s, "bob")
    oid = create(s, "alice", "orders", "pilot-note-B0", "<order-1>")
    s.send("PATCH", f"/app/api/orders/{oid}", {"note": "pilot-note-B2"}, who="alice")
    s.send("GET", f"/app/api/orders/{oid}", who="alice")
    s.send("PATCH", f"/app/api/orders/{oid}", {"note": "pilot-note-B1"}, who="bob")
    s.send("GET", f"/app/api/orders/{oid}", who="alice")
    s.send("PATCH", f"/app/api/orders/{oid}", {"note": "pilot-note-B3"})
    s.send("GET", f"/app/api/orders/{oid}", who="alice")
    s.send("DELETE", f"/app/api/orders/{oid}", who="alice")


def login_reports(s: Session):
    login(s, "alice"), login(s, "bob")
    oid = create(s, "alice", "login-reports", "pilot-note-C1", "<report-1>")
    s.send("GET", f"/app/api/login-reports/{oid}", who="alice")
    s.send("GET", f"/app/api/login-reports/{oid}", who="bob")
    s.send("GET", f"/app/api/login-reports/{oid}")
    s.send("DELETE", f"/app/api/login-reports/{oid}", who="alice")


def expiring_reports(s: Session):
    login(s, "alice"), login(s, "bob")
    s.send("GET", "/app/api/me", who="alice")
    s.send("GET", "/app/api/me", who="bob")
    oid = create(s, "alice", "expiring-reports", "pilot-note-D1", "<report-1>")
    s.send("GET", f"/app/api/expiring-reports/{oid}", who="bob")
    s.send("GET", f"/app/api/expiring-reports/{oid}", who="alice")
    s.send("GET", "/app/api/me", who="alice")
    s.send("GET", "/app/api/me", who="bob")
    s.send("GET", f"/app/api/expiring-reports/{oid}")


def forbidden_reports(s: Session):
    login(s, "alice"), login(s, "bob")
    oid = create(s, "alice", "forbidden-reports", "pilot-note-E1", "<report-1>")
    s.send("GET", f"/app/api/forbidden-reports/{oid}", who="alice")
    s.send("GET", f"/app/api/forbidden-reports/{oid}", who="bob")
    s.send("GET", f"/app/api/forbidden-reports/{oid}")
    s.send("DELETE", f"/app/api/forbidden-reports/{oid}", who="alice")


SCENARIOS = {"forbidden-reports": forbidden_reports, "orders-read": orders_read, "orders-write": orders_write, "login-reports": login_reports,
             "expiring-reports": expiring_reports}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] not in SCENARIOS:
        print(__doc__, file=sys.stderr)
        return 2
    url = urlparse(argv[1])
    if url.hostname not in ("127.0.0.1", "localhost"):
        print("capture only runs against a loopback development fixture", file=sys.stderr)
        return 2
    session = Session(url.hostname, url.port or 80, None)
    SCENARIOS[argv[0]](session)
    print(session.mask("\n\n".join(session.out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
