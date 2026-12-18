"""The Tier 1 exploration proxy: a minimal HTTP forward proxy on loopback.

In production `scourge serve --relay` copies the worker's Unix socket to the
exploration project's HTTP proxy, and the worker sends proxy-style requests
(`curl --unix-socket RELAY --request-target URL URL`, absolute form). Tier 1
binds no exploration project, so without this module the relay would hand
those bytes straight to the packaged target, and an origin server that does
not route absolute-form targets answers 404 or 500 before any lead exists.

`ExplorationProxy` is the bound proxy. It listens on 127.0.0.1 only (the
relay's `check_target` refuses anything else), accepts absolute-form requests
for exactly one authority (the target), rewrites each to origin form with
that authority as Host, forwards it to the target and streams the reply back.
Any other authority, CONNECT, or an origin-form request is refused with a
status line and never reaches the network. Request bodies (Content-Length or
chunked) and replies are streamed, not buffered. Each exchange runs on its own
upstream connection with `Connection: close`, and the reply tells the client
to close, so a connection carries one request.
"""

from __future__ import annotations

import http.client
import http.server
import socket
import socketserver
import threading
from urllib.parse import urlsplit

CHUNK = 65536
TIMEOUT = 30
# Headers that describe the client-to-proxy hop; the proxy sets its own.
HOP_BY_HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te",
              "trailer", "upgrade", "expect", "host"}


class ExplorationProxy:
    """A loopback forward proxy to one target authority (HOST:PORT)."""

    def __init__(self, target: str):
        self.target = target.lower()
        host, port = target.rsplit(":", 1)
        self.upstream = (host, int(port))
        self.requests: list[str] = []
        self.refused: list[str] = []
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = TIMEOUT

            def log_message(self, *args):
                pass

            def handle_one_request(self):
                proxy.exchange(self)
                self.close_connection = True

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.authority = f"127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def refuse(self, h, status: int, why: str) -> None:
        self.refused.append(f"{status} {why}")
        body = f"exploration proxy: {why}\n".encode()
        h.wfile.write(f"HTTP/1.1 {status} Refused\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
                      f"Connection: close\r\n\r\n".encode() + body)

    def exchange(self, h) -> None:
        try:
            line = h.rfile.readline(65537).decode("latin-1").rstrip("\r\n")
            parts = line.split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                return self.refuse(h, 400, "malformed request line")
            method, url, version = parts
            h.requestline, h.command, h.path, h.request_version = line, method, url, version
            h.headers = http.client.parse_headers(h.rfile)
            if method.upper() == "CONNECT":
                return self.refuse(h, 405, "CONNECT is not supported")
            split = urlsplit(url)
            if split.scheme != "http" or not split.netloc:
                return self.refuse(h, 400, "only absolute-form http:// targets are accepted")
            if split.netloc.lower() != self.target:
                return self.refuse(h, 403, f"authority {split.netloc} is not the target")
            path = (split.path or "/") + (f"?{split.query}" if split.query else "")
            self.requests.append(f"{method} {url}")
            self.forward(h, method, path)
        except (OSError, ValueError):
            return

    def forward(self, h, method: str, path: str) -> None:
        try:
            up = socket.create_connection(self.upstream, timeout=TIMEOUT)
        except OSError:
            return self.refuse(h, 502, "the target did not accept a connection")
        with up:
            head = [f"{method} {path} HTTP/1.1", f"Host: {self.target}"]
            for name, value in h.headers.items():
                if name.lower() not in HOP_BY_HOP:
                    head.append(f"{name}: {value}")
            head.append("Connection: close")
            up.sendall(("\r\n".join(head) + "\r\n\r\n").encode("latin-1"))
            chunked = "chunked" in (h.headers.get("Transfer-Encoding") or "").lower()
            length = int(h.headers.get("Content-Length") or 0)
            if chunked:
                self.copy_chunked(h.rfile, up)
            elif length:
                self.copy_exact(h.rfile, up, length)
            while data := up.recv(CHUNK):
                h.wfile.write(data)
                h.wfile.flush()

    @staticmethod
    def copy_exact(src, dst, length: int) -> None:
        while length > 0:
            data = src.read(min(CHUNK, length))
            if not data:
                raise OSError("short request body")
            dst.sendall(data)
            length -= len(data)

    @classmethod
    def copy_chunked(cls, src, dst) -> None:
        while True:
            size_line = src.readline(65537)
            dst.sendall(size_line)
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while (trailer := src.readline(65537)) not in (b"\r\n", b"\n", b""):
                    dst.sendall(trailer)
                dst.sendall(b"\r\n")
                return
            cls.copy_exact(src, dst, size + 2)  # the chunk and its CRLF

