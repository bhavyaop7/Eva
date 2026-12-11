"""Tiny lab HTTP server for tests. Counts hits per path and keeps received headers.

Run standalone (used inside the sandbox test containers):
    python labserver.py <port> <name>
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Fixed fake secrets the lab hands out; tests check none of them reach disk.
SERVER_COOKIE = "srvcookie-7f3a9b2c4d5e6f708192"
LAB_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2aWN0aW0iLCJyb2xlIjoidXNlciJ9.c2lnbmF0dXJlLXZhbHVlLWZvci10ZXN0"
LAB_API_KEY = "sk-labkey-0123456789abcdefghij"


class Lab:
    def __init__(self, name: str = "lab", host: str = "127.0.0.1", port: int = 0) -> None:
        self.name = name
        self.hits: dict[str, int] = {}
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        lab = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _record(self):
                body = b""
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    body = self.rfile.read(n)
                path = self.path.split("?", 1)[0]
                if path != "/hits":
                    with lab._lock:
                        lab.hits[path] = lab.hits.get(path, 0) + 1
                        lab.requests.append({"method": self.command, "path": self.path,
                                             "headers": dict(self.headers.items()), "body": body.decode("utf-8", "replace")})
                return path

            def _send(self, code, body: bytes, ctype="text/plain", extra=()):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _handle(self):
                path = self._record()
                if path == "/hits":
                    with lab._lock:
                        total = sum(lab.hits.values())
                    return self._send(200, json.dumps({"name": lab.name, "total": total}).encode(), "application/json")
                if path == "/secret":
                    payload = {
                        "user": "victim",
                        "access_token": LAB_JWT,
                        "api_key": LAB_API_KEY,
                        "echo_authorization": self.headers.get("Authorization", ""),
                        "echo_cookie": self.headers.get("Cookie", ""),
                        "note": "public text stays",
                    }
                    return self._send(200, json.dumps(payload).encode(), "application/json",
                                      [("Set-Cookie", f"sid={SERVER_COOKIE}; Path=/; HttpOnly")])
                if path == "/redirect-out":
                    return self._send(302, b"", extra=[("Location", "http://outside.invalid/landing")])
                if path == "/redirect-in":
                    return self._send(302, b"", extra=[("Location", "/ok")])
                if path == "/binary":
                    return self._send(200, bytes(range(256)) * 4, "application/octet-stream")
                if path == "/big":
                    return self._send(200, b"A" * 10000)
                return self._send(200, f"ok from {lab.name} {path}".encode())

            do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _handle

        self.server = ThreadingHTTPServer((host, port), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "Lab":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def total_hits(self) -> int:
        with self._lock:
            return sum(self.hits.values())


if __name__ == "__main__":
    port = int(sys.argv[1])
    name = sys.argv[2] if len(sys.argv) > 2 else "lab"
    lab = Lab(name, "0.0.0.0", port)
    print(f"{name} listening on {port}", flush=True)
    lab.server.serve_forever()
