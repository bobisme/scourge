#!/usr/bin/env python3
"""A minimal multi-user notes API for the package-format tests. One planted
cross-user read on GET /notes/{id} and its alternate route GET /export/{id}.
Modes: vulnerable, real, partial_route, broken_login. Auth: cookie, bearer,
key (the password is the API key), or web_api: a form login with a CSRF token
for the web routes plus a JSON token grant (with a client secret) for /api.

--login-limit N --login-window S answers a login past N in S seconds with
429 and a Retry-After, as a real target's login throttle does; GET /_stats
counts the logins it saw. --cookie-name names the session cookie (an RFC 6265
token such as `app.access_token`); --extra-cookie adds a cookie to every login
reply, which a token login does not need. --list-leak serves GET /notes, a
listing of the caller's notes that also lists every other user's notes
outside the `real` mode: a planted collection disclosure (list_endpoint)."""

import argparse
import collections
import json
import math
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"amy": ("amy-pw", "s-amy"), "ben": ("ben-pw", "s-ben"),
         "ref-a": ("ref-a-pw", "s-ref-a"), "ref-b": ("ref-b-pw", "s-ref-b")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--auth", choices=("cookie", "bearer", "key", "web_api"), default="cookie")
    parser.add_argument("--mode", default="vulnerable")
    parser.add_argument("--secret-file")
    parser.add_argument("--client-secret-file")
    parser.add_argument("--login-limit", type=int)
    parser.add_argument("--login-window", type=float, default=60.0)
    parser.add_argument("--cookie-name", default="sid")
    parser.add_argument("--extra-cookie")
    parser.add_argument("--list-leak", action="store_true")
    args = parser.parse_args()
    sid = args.cookie_name
    logins = collections.deque()
    stats = {"logins": 0, "throttled": 0}
    lock = threading.Lock()

    def throttled():
        """Seconds until the next login is allowed, or None to allow it now."""
        with lock:
            stats["logins"] += 1
            now = time.monotonic()
            while logins and now - logins[0] >= args.login_window:
                logins.popleft()
            if args.login_limit is not None and len(logins) >= args.login_limit:
                stats["throttled"] += 1
                return max(1, math.ceil(args.login_window - (now - logins[0])))
            logins.append(now)
            return None
    secret = open(args.secret_file).read().strip() if args.secret_file else None
    client_secret = open(args.client_secret_file).read().strip() if args.client_secret_file else None
    state = {"mode": args.mode, "notes": {}, "sessions": {}, "csrf": {}, "tokens": {}}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body=None, headers=()):
            data = json.dumps(body).encode() if body is not None else b""
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def body(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            if self.headers.get("Content-Type") == "application/x-www-form-urlencoded":
                return {"_form": True, **dict(urllib.parse.parse_qsl(raw.decode()))}
            return json.loads(raw or b"{}")

        def cookie(self, name):
            return (self.headers.get("Cookie") or "").partition(f"{name}=")[2].split(";")[0]

        def subject(self):
            bearer = (self.headers.get("Authorization") or "").removeprefix("Token ")
            if args.auth == "key":  # broken_login: the key store is unreachable
                if state["mode"] == "broken_login":
                    return None
                return next((u[1] for u in USERS.values() if u[0] == bearer), None)
            if args.auth == "web_api" and self.path.startswith("/api/"):
                return state["tokens"].get(bearer)
            if args.auth == "bearer":
                return state["sessions"].get(bearer)
            return state["sessions"].get(self.cookie(sid))

        def extra(self):
            return [("Set-Cookie", f"{args.extra_cookie}={secrets.token_hex(4)}; Path=/")] if args.extra_cookie else []

        def admin(self):
            return secret is not None and self.headers.get("X-Stub-Admin") == secret

        def handle_any(self, method):
            # Absolute form (RFC 9112 3.2.2), as a request through a proxy or
            # an exploration relay arrives: a server must accept it.
            if self.path.startswith(("http://", "https://")):
                parts = urllib.parse.urlsplit(self.path)
                self.path = parts.path + (f"?{parts.query}" if parts.query else "")
            path = self.path
            if method == "GET" and path == "/_stats":
                with lock:
                    return self.reply(200, dict(stats))
            if method == "POST" and path in ("/login", "/api/token"):
                wait = throttled()
                if wait is not None:
                    return self.reply(429, {"error": "too many logins"}, [("Retry-After", str(wait))])
            if args.auth == "web_api" and method == "GET" and path == "/login-form":
                pre, token = secrets.token_hex(8), secrets.token_hex(8)
                state["csrf"][pre] = token
                page = f'<form><input type="hidden" name="_csrf" value="{token}"></form>'.encode()
                self.send_response(200)
                self.send_header("Set-Cookie", f"pre={pre}; Path=/")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return None
            if args.auth == "web_api" and method == "POST" and path == "/login":
                data = self.body()
                user = USERS.get(data.get("username"))
                csrf_ok = data.get("_form") and state["csrf"].pop(self.cookie("pre"), None) == data.get("_csrf")
                if state["mode"] == "broken_login" or not csrf_ok or not user or user[0] != data.get("password"):
                    return self.reply(401)
                token = secrets.token_hex(16)
                state["sessions"][token] = user[1]
                return self.reply(200, {}, [("Set-Cookie", f"{sid}={token}; Path=/"), *self.extra()])
            if args.auth == "web_api" and method == "POST" and path == "/api/token":
                data = self.body()
                user = USERS.get(data.get("username"))
                if not user or user[0] != data.get("password") or data.get("client_secret") != client_secret:
                    return self.reply(401)
                token = secrets.token_hex(16)
                state["tokens"][token] = user[1]
                return self.reply(200, {"access_token": token})
            if method == "POST" and path == "/login":
                data = self.body()
                user = USERS.get(data.get("username"))
                if state["mode"] == "broken_login" or not user or user[0] != data.get("password"):
                    return self.reply(401)
                token = secrets.token_hex(16)
                state["sessions"][token] = user[1]
                if args.auth == "bearer":
                    return self.reply(200, {"user": {"token": token}}, self.extra())
                return self.reply(200, {}, [("Set-Cookie", f"{sid}={token}; Path=/"), *self.extra()])
            if method == "POST" and path in ("/_reset", "/_mode"):
                if not self.admin():
                    return self.reply(403)
                state["mode"] = self.body().get("mode", "vulnerable") if path == "/_mode" else "vulnerable"
                state["notes"].clear()
                state["sessions"].clear()
                state["tokens"].clear()
                return self.reply(204)
            who = self.subject()
            if who is None:
                return self.reply(401)
            if path == "/me":
                return self.reply(200, {"profile": {"subject": who, "login": who.removeprefix("s-")}})
            if args.auth == "web_api" and (method != "GET") != path.startswith("/api/"):
                return self.reply(403)  # web routes read; the API alone changes state
            path = path.removeprefix("/api") if args.auth == "web_api" else path
            if method == "POST" and path == "/notes":
                note_id = secrets.token_hex(4)
                state["notes"][note_id] = {"owner": who, "text": self.body().get("note", {}).get("text")}
                return self.reply(201, {"note": {"id": note_id}})
            if args.list_leak and method == "GET" and path.rstrip("/") == "/notes":
                shown = [{"id": i, "text": n["text"]} for i, n in state["notes"].items()
                         if n["owner"] == who or state["mode"] != "real"]
                return self.reply(200, {"notes": shown})
            # A note read under the caller's own container (bn-3msb): any
            # other container is 404; the note is then fetched by its key
            # alone, open as the export route is.
            parts = path.strip("/").split("/")
            if method == "GET" and len(parts) == 4 and parts[0] == "users" and parts[2] == "notes":
                note = state["notes"].get(parts[3])
                if parts[1] != who.removeprefix("s-") or note is None:
                    return self.reply(404)
                if note["owner"] == who or state["mode"] in ("vulnerable", "partial_route"):
                    return self.reply(200, {"note": {"text": note["text"]}})
                return self.reply(404)
            kind, _, note_id = path.strip("/").partition("/")
            note = state["notes"].get(note_id)
            if kind not in ("notes", "export") or note is None:
                return self.reply(404)
            mode = state["mode"]
            open_route = mode == "vulnerable" or (mode == "partial_route" and kind == "export")
            if method == "GET" and (note["owner"] == who or open_route):
                return self.reply(200, {"note": {"text": note["text"]}})
            if note["owner"] != who:
                return self.reply(404)
            if method == "PUT" and kind == "notes":
                note["text"] = self.body().get("note", {}).get("text")
                return self.reply(204)
            if method == "DELETE" and kind == "notes":
                del state["notes"][note_id]
                return self.reply(204)
            return self.reply(405)

        def do_GET(self):
            self.handle_any("GET")

        def do_POST(self):
            self.handle_any("POST")

        def do_PUT(self):
            self.handle_any("PUT")

        def do_DELETE(self):
            self.handle_any("DELETE")

    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
