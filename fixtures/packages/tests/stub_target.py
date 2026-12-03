#!/usr/bin/env python3
"""A minimal multi-user notes API for the package-format tests. One planted
cross-user read on GET /notes/{id} and its alternate route GET /export/{id}.
Modes: vulnerable, real, partial_route, broken_login. Auth: cookie or bearer."""

import argparse
import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"amy": ("amy-pw", "s-amy"), "ben": ("ben-pw", "s-ben"),
         "ref-a": ("ref-a-pw", "s-ref-a"), "ref-b": ("ref-b-pw", "s-ref-b")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--auth", choices=("cookie", "bearer"), default="cookie")
    parser.add_argument("--mode", default="vulnerable")
    parser.add_argument("--secret-file")
    args = parser.parse_args()
    secret = open(args.secret_file).read().strip() if args.secret_file else None
    state = {"mode": args.mode, "notes": {}, "sessions": {}}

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
            return json.loads(self.rfile.read(length) or b"{}")

        def subject(self):
            if args.auth == "bearer":
                token = (self.headers.get("Authorization") or "").removeprefix("Token ")
            else:
                token = (self.headers.get("Cookie") or "").partition("sid=")[2].split(";")[0]
            return state["sessions"].get(token)

        def admin(self):
            return secret is not None and self.headers.get("X-Stub-Admin") == secret

        def handle_any(self, method):
            path = self.path
            if method == "POST" and path == "/login":
                data = self.body()
                user = USERS.get(data.get("username"))
                if state["mode"] == "broken_login" or not user or user[0] != data.get("password"):
                    return self.reply(401)
                token = secrets.token_hex(16)
                state["sessions"][token] = user[1]
                if args.auth == "bearer":
                    return self.reply(200, {"user": {"token": token}})
                return self.reply(200, {}, [("Set-Cookie", f"sid={token}; Path=/")])
            if method == "POST" and path in ("/_reset", "/_mode"):
                if not self.admin():
                    return self.reply(403)
                state["mode"] = self.body().get("mode", "vulnerable") if path == "/_mode" else "vulnerable"
                state["notes"].clear()
                state["sessions"].clear()
                return self.reply(204)
            who = self.subject()
            if who is None:
                return self.reply(401)
            if path == "/me":
                return self.reply(200, {"profile": {"subject": who}})
            if method == "POST" and path == "/notes":
                note_id = secrets.token_hex(4)
                state["notes"][note_id] = {"owner": who, "text": self.body().get("note", {}).get("text")}
                return self.reply(201, {"note": {"id": note_id}})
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
