"""A stand-in for Chrome, for tests only: it speaks enough of the DevTools
Protocol over a real local WebSocket for EVA's driver (eva/browser/cdp.py and
tool.py) to be tested where no Chrome can be installed.

It does not run JavaScript or render pages. What it does, like Chrome:
  * writes DevToolsActivePort in --user-data-dir and serves the browser
    WebSocket there, refusing a connection that sends an Origin header;
  * Page.navigate and page fetch() calls pause the request (Fetch.requestPaused)
    and wait for EVA to fulfil or fail it; redirects are followed; Set-Cookie
    from a fulfilled response goes into its cookie jar, which
    Network.getCookies returns (Chrome adds cookies only after the pause);
  * after Page.enable it reports an iframe (Target.attachedToTarget) so the
    test can see EVA hold the iframe in too.

Every command it receives is written as a JSON line to FAKE_CHROME_LOG, after a
first line with its command-line arguments.
"""

import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
from urllib.parse import urljoin, urlsplit

LOG = os.environ.get("FAKE_CHROME_LOG")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36"


def log(obj):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.lock = threading.Lock()

    def exact(self, n):
        while len(self.buf) < n:
            c = self.sock.recv(65536)
            if not c:
                raise ConnectionError
            self.buf += c
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        parts = []
        while True:
            b1, b2 = self.exact(2)
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self.exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self.exact(8))[0]
            if not b2 & 0x80:
                raise ConnectionError("client frames must be masked")
            mask = self.exact(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.exact(n)))
            op = b1 & 0x0F
            if op == 0x8:
                raise ConnectionError
            if op in (0x9, 0xA):
                continue
            parts.append(data)
            if b1 & 0x80:
                return json.loads(b"".join(parts))

    def send(self, obj):
        data = json.dumps(obj).encode()
        n = len(data)
        head = b"\x81" + (bytes([n]) if n < 126 else (b"\x7e" + struct.pack("!H", n) if n < 65536
                                                         else b"\x7f" + struct.pack("!Q", n)))
        with self.lock:
            self.sock.sendall(head + data)


class Browser:
    def __init__(self, conn):
        self.c = conn
        self.ua = UA
        self.jar = {}  # hostname -> {name: value}
        self.html = ""
        self.url = "about:blank"
        self.waiting = {}  # requestId -> callback(kind, params)
        self.n = 0

    def event(self, method, params, sid=None):
        msg = {"method": method, "params": params}
        if sid:
            msg["sessionId"] = sid
        self.c.send(msg)

    def reply(self, mid, result=None, sid=None, error=None):
        msg = {"id": mid}
        if error:
            msg["error"] = {"code": -32000, "message": error}
        else:
            msg["result"] = result or {}
        if sid:
            msg["sessionId"] = sid
        self.c.send(msg)

    def pause(self, url, method, body, rtype, done):
        self.n += 1
        rid = f"r{self.n}"
        req = {"url": url, "method": method, "headers": {"User-Agent": self.ua, "Accept": "*/*"}}
        if body is not None:
            req["hasPostData"] = True
            req["postDataEntries"] = [{"bytes": base64.b64encode(body.encode()).decode()}]
            req["headers"]["Content-Type"] = "application/json"
        self.waiting[rid] = (url, method, body, rtype, done)
        self.event("Fetch.requestPaused", {"requestId": rid, "request": req, "resourceType": rtype,
                                           "frameId": "F1"}, "S1")

    def fulfilled(self, p):
        url, method, body, rtype, done = self.waiting.pop(p["requestId"])
        host = urlsplit(url).hostname  # cookies are not tied to a port, as in Chrome
        status = p["responseCode"]
        hdrs = p.get("responseHeaders") or []
        for h in hdrs:
            if h["name"].lower() == "set-cookie":
                k, _, v = h["value"].split(";")[0].partition("=")
                self.jar.setdefault(host, {})[k.strip()] = v.strip()
        loc = next((h["value"] for h in hdrs if h["name"].lower() == "location"), None)
        if 300 <= status < 400 and loc:
            self.pause(urljoin(url, loc), "GET", None, rtype, done)
            return
        done("ok", {"status": status, "body": base64.b64decode(p.get("body") or ""), "url": url, "headers": hdrs})

    def handle(self, m):
        mid, method, p, sid = m["id"], m["method"], m.get("params") or {}, m.get("sessionId")
        log({"method": method, "session": sid, "params": p})
        if method == "Browser.getVersion":
            return self.reply(mid, {"userAgent": UA, "product": "Chrome/140.0.0.0"})
        if method == "Browser.close":
            self.reply(mid)
            os._exit(0)
        if method == "Target.createTarget":
            return self.reply(mid, {"targetId": "T1"})
        if method == "Target.attachToTarget":
            return self.reply(mid, {"sessionId": "S1"})
        if method == "Emulation.setUserAgentOverride":
            self.ua = p["userAgent"]
            return self.reply(mid, sid=sid)
        if method == "Page.getFrameTree":
            return self.reply(mid, {"frameTree": {"frame": {"id": "F1", "url": self.url}}}, sid)
        if method == "Page.enable":
            self.reply(mid, sid=sid)
            return self.event("Target.attachedToTarget", {"sessionId": "S2", "targetInfo": {"type": "iframe"},
                                                          "waitingForDebugger": True}, "S1")
        if method == "Network.getCookies":
            out = []
            for u in p.get("urls") or []:
                for k, v in self.jar.get(urlsplit(u).hostname, {}).items():
                    if {"name": k, "value": v} not in out:
                        out.append({"name": k, "value": v})
            return self.reply(mid, {"cookies": out}, sid)
        if method == "Fetch.fulfillRequest":
            self.reply(mid, sid=sid)
            return self.fulfilled(p)
        if method == "Fetch.failRequest":
            self.reply(mid, sid=sid)
            url, _, _, _, done = self.waiting.pop(p["requestId"])
            return done("failed", {"url": url})
        if method == "Page.navigate":
            self.event("Page.frameStartedLoading", {"frameId": "F1"}, sid)

            def done(kind, r):
                if kind == "failed":
                    self.reply(mid, {"frameId": "F1", "errorText": "net::ERR_BLOCKED_BY_CLIENT"}, sid)
                else:
                    self.url, self.html = r["url"], r["body"].decode("utf-8", "replace")
                    self.reply(mid, {"frameId": "F1", "loaderId": "L1"}, sid)
                    self.event("Page.domContentEventFired", {"timestamp": 1}, sid)
                    self.event("Page.loadEventFired", {"timestamp": 1}, sid)
                self.event("Page.frameStoppedLoading", {"frameId": "F1"}, sid)
            return self.pause(p["url"], "GET", None, "Document", done)
        if method == "Runtime.evaluate":
            return self.evaluate(mid, p["expression"], sid)
        return self.reply(mid, sid=sid)

    def evaluate(self, mid, expr, sid):
        val = lambda v: self.reply(mid, {"result": {"type": "object", "value": v}}, sid)  # noqa: E731
        if expr == "BIG":
            return val("x" * 200000)
        if "throw" in expr:
            return self.reply(mid, {"result": {}, "exceptionDetails": {"text": "Uncaught",
                                                                      "exception": {"description": "Error: boom"}}},
                              sid)
        args = []
        m = re.search(r"\)\(\.\.\.(\[.*\])\)$", expr, re.S)
        if m:
            args = json.loads(m.group(1))
        if "fetch(" in expr and args:
            url = urljoin(self.url, args[0])
            method = "POST" if "method: 'POST'" in expr else "GET"
            body = args[1] if len(args) > 1 else None

            def done(kind, r):
                if kind == "failed":
                    self.reply(mid, {"result": {}, "exceptionDetails": {
                        "text": "Uncaught", "exception": {"description": "TypeError: Failed to fetch"}}}, sid)
                else:
                    val(r["status"])
            return self.pause(url, method, body, "Fetch", done)
        if "document.forms).slice" in expr:
            t = re.search(r"<title>(.*?)</title>", self.html, re.S)
            text = re.sub(r"<[^>]+>", " ", self.html)
            return val({"url": self.url, "title": t.group(1) if t else "", "text": text, "forms": [],
                        "links": [], "buttons": [], "captcha": "g-recaptcha" in self.html})
        if "getBoundingClientRect" in expr:
            return val({"x": 10, "y": 10})
        return val("input")


def main():
    args = sys.argv[1:]
    log({"argv": args})
    prof = next(a.split("=", 1)[1] for a in args if a.startswith("--user-data-dir="))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    with open(os.path.join(prof, "DevToolsActivePort"), "w") as f:
        f.write(f"{port}\n/devtools/browser/fake-1\n")
    while True:
        s, _ = srv.accept()
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(4096)
        lines = head.decode("latin-1").split("\r\n")
        hdr = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        if "origin" in hdr or not lines[0].startswith("GET /devtools/browser/fake-1 "):
            s.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            s.close()
            continue
        acc = base64.b64encode(hashlib.sha1((hdr["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                                            .encode()).digest()).decode()
        s.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Accept: {acc}\r\n\r\n").encode())
        conn = Conn(s)
        b = Browser(conn)
        try:
            while True:
                b.handle(conn.recv())
        except (ConnectionError, OSError):
            os._exit(0)


if __name__ == "__main__":
    main()
