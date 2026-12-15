"""Drive an installed Chrome (or Chromium or Edge) directly over the Chrome
DevTools Protocol, with the Python standard library only. No Playwright, no
Puppeteer, no driver download: EVA starts your own browser binary with a
fresh, throwaway profile and talks to it on a local WebSocket.

Why not Playwright: Playwright downloads its own build of Chromium and starts
it with automation switches that many sites use to spot bots. Here the
browser is the Chrome you already have, started without --enable-automation,
so navigator.webdriver stays false, and the "HeadlessChrome" token is taken
out of the user agent. EVA still never solves CAPTCHAs: a page that shows one
stops the account maker.

What this module does:
  * find_chrome() looks for Chrome, Chromium or Edge in the usual places on
    Windows, macOS and Linux (EVA_CHROME_PATH or EVA_CHROMIUM_PATH wins).
  * ChromeProcess starts it with --remote-debugging-port=0 (Chrome picks a
    free port and writes it to DevToolsActivePort in the profile folder), a
    dead proxy (127.0.0.1:9, loopback included) so nothing can leave except
    through EVA, and its background traffic switched off.
  * WebSocket is a minimal RFC 6455 client (text frames, fragments, ping,
    close) for ws://127.0.0.1 only.
  * CDP sends commands and waits for their answers on a reader thread, and
    hands events to handlers on a separate dispatcher thread, so a handler
    may itself send commands (EVA's request interception does).

The scope lock itself is in tool.py: every request the page makes is paused
(Fetch domain) and answered by EVA's gateway, never by the network.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import queue
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time


class ChromeError(Exception):
    pass


# ---------------------------------------------------------------- finding it
def _candidates() -> list[str]:
    out: list[str] = []
    for var in ("EVA_CHROME_PATH", "EVA_CHROMIUM_PATH"):
        p = os.environ.get(var, "").strip().strip('"')
        if p:
            out.append(p)
    if os.name == "nt":
        roots = [os.environ.get(v, "") for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
        for r in filter(None, roots):
            out += [os.path.join(r, "Google", "Chrome", "Application", "chrome.exe"),
                    os.path.join(r, "Chromium", "Application", "chrome.exe"),
                    os.path.join(r, "Microsoft", "Edge", "Application", "msedge.exe")]
    else:
        out += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
            w = shutil.which(name)
            if w:
                out.append(w)
        out.append("/snap/bin/chromium")
    return out


def _is_stub(path: str) -> bool:
    """Ubuntu ships /usr/bin/chromium-browser as a script that only says
    "install the snap"; that is not a browser."""
    try:
        with open(path, "rb") as f:
            head = f.read(2048)
    except OSError:
        return True
    return head.startswith(b"#!") and b"snap install" in head


def find_chrome() -> str | None:
    """The first Chrome, Chromium or Edge binary found, or None."""
    for p in _candidates():
        if os.path.isfile(p) and not _is_stub(p):
            return p
    return None


# --------------------------------------------------------------- WebSocket
class WebSocket:
    """A small WebSocket client for Chrome's local DevTools endpoint."""

    def __init__(self, host: str, port: int, path: str, timeout: float = 10.0) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ChromeError("DevTools is only reached on this computer")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        # No Origin header: Chrome refuses DevTools connections that send one.
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode("ascii"))
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ChromeError("DevTools closed the connection during the handshake")
            head += chunk
            if len(head) > 65536:
                raise ChromeError("DevTools handshake too long")
        head, _, self._buf = head.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        if " 101 " not in lines[0] + " ":
            raise ChromeError(f"DevTools refused the WebSocket: {lines[0][:120]}")
        want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        accept = [l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("sec-websocket-accept:")]
        if not accept or accept[0].encode() != want:
            raise ChromeError("DevTools WebSocket answer did not match")
        self.sock.settimeout(None)
        self._send_lock = threading.Lock()
        self.closed = False

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("DevTools connection closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _frame(self, opcode: int, payload: bytes) -> None:
        head = bytes([0x80 | opcode])
        n = len(payload)
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack("!Q", n)
        mask = os.urandom(4)
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload)) if n < 4096 else _mask_fast(payload, mask)
        with self._send_lock:
            self.sock.sendall(head + mask + body)

    def send(self, text: str) -> None:
        self._frame(0x1, text.encode("utf-8"))

    def recv(self) -> str | None:
        """The next text message, or None when the connection closed."""
        parts: list[bytes] = []
        while True:
            try:
                b1, b2 = self._recv_exact(2)
            except (ConnectionError, OSError):
                self.closed = True
                return None
            fin, opcode = b1 & 0x80, b1 & 0x0F
            n = b2 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if b2 & 0x80 else b""
            data = self._recv_exact(n) if n else b""
            if mask:
                data = _mask_fast(data, mask)
            if opcode == 0x8:
                self.closed = True
                return None
            if opcode == 0x9:
                self._frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            parts.append(data)
            if fin:
                return b"".join(parts).decode("utf-8", "replace")

    def close(self) -> None:
        if not self.closed:
            try:
                self._frame(0x8, b"")
            except OSError:
                pass
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


def _mask_fast(data: bytes, mask: bytes) -> bytes:
    n = len(data)
    if not n:
        return b""
    m = int.from_bytes((mask * (n // 4 + 1))[:n], "big")
    return (int.from_bytes(data, "big") ^ m).to_bytes(n, "big")


# --------------------------------------------------------------------- CDP
class CDPError(ChromeError):
    pass


class CDP:
    """One DevTools connection: commands, answers and events."""

    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self._ids = itertools.count(1)
        self._waiting: dict[int, list] = {}
        self._lock = threading.Lock()
        self._cond = threading.Condition()
        self.events: list[tuple[int, str, dict, str | None]] = []  # (seq, method, params, session)
        self._seq = 0
        self.handlers: dict[str, object] = {}
        self._queue: "queue.Queue" = queue.Queue()
        self.alive = True
        self._reader = threading.Thread(target=self._read, name="eva-cdp-reader", daemon=True)
        self._worker = threading.Thread(target=self._dispatch, name="eva-cdp-events", daemon=True)
        self._reader.start()
        self._worker.start()

    KEEP = 400  # events kept for wait_for

    def _read(self) -> None:
        while True:
            raw = self.ws.recv()
            if raw is None:
                break
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if "id" in msg:
                with self._lock:
                    slot = self._waiting.pop(msg["id"], None)
                if slot is not None:
                    slot[1] = msg
                    slot[0].set()
                continue
            method, params, sid = msg.get("method", ""), msg.get("params") or {}, msg.get("sessionId")
            if not method.startswith("Network."):
                with self._cond:
                    self._seq += 1
                    self.events.append((self._seq, method, params, sid))
                    del self.events[:-self.KEEP]
                    self._cond.notify_all()
            if method in self.handlers:
                self._queue.put((method, params, sid))
        self.alive = False
        with self._lock:
            for slot in self._waiting.values():
                slot[1] = {"error": {"message": "browser connection closed"}}
                slot[0].set()
            self._waiting.clear()
        with self._cond:
            self._cond.notify_all()
        self._queue.put(None)

    def _dispatch(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            method, params, sid = item
            try:
                self.handlers[method](params, sid)
            except Exception:  # noqa: BLE001 - a handler error must not stop the browser
                pass

    def send(self, method: str, params: dict | None = None, session: str | None = None,
             timeout: float = 60.0) -> dict:
        if not self.alive:
            raise CDPError("the browser is not running")
        mid = next(self._ids)
        slot = [threading.Event(), None]
        with self._lock:
            self._waiting[mid] = slot
        msg = {"id": mid, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        self.ws.send(json.dumps(msg))
        if not slot[0].wait(timeout):
            with self._lock:
                self._waiting.pop(mid, None)
            raise CDPError(f"{method}: no answer from the browser in {timeout:.0f}s")
        res = slot[1] or {}
        if "error" in res:
            raise CDPError(f"{method}: {res['error'].get('message', 'error')}")
        return res.get("result") or {}

    def mark(self) -> int:
        with self._cond:
            return self._seq

    def wait_for(self, method: str, *, since: int, timeout: float, session: str | None = None,
                 match=None) -> dict | None:
        """The first event `method` after sequence `since`, or None on timeout."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for seq, m, p, sid in self.events:
                    if seq > since and m == method and (session is None or sid == session) \
                            and (match is None or match(p)):
                        return p
                left = deadline - time.monotonic()
                if left <= 0 or not self.alive:
                    return None
                self._cond.wait(min(left, 0.5))

    def close(self) -> None:
        self.ws.close()


# ----------------------------------------------------------- the process
BASE_ARGS = [
    "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-component-update", "--disable-sync", "--disable-default-apps", "--no-pings",
    "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--metrics-recording-only",
    "--disable-breakpad", "--password-store=basic", "--use-mock-keychain",
    "--disable-features=NetworkPrediction,OptimizationHints,MediaRouter,Translate,AutofillServerCommunication",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-dev-shm-usage",
    # Nothing may leave except through EVA: a dead proxy, loopback included.
    "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>",
]


class ChromeProcess:
    """Your Chrome, started for EVA with its own profile folder."""

    def __init__(self, path: str | None = None, *, headless: bool | None = None, profile_dir: str | None = None,
                 start_timeout: float = 30.0) -> None:
        self.path = path or find_chrome()
        if not self.path:
            raise ChromeError("no Chrome, Chromium or Edge found: install Google Chrome, or set EVA_CHROME_PATH "
                              "to the browser's program file")
        if headless is None:
            headless = os.environ.get("EVA_CHROME_HEADLESS", "1") != "0"
        self._own_profile = profile_dir is None
        self.profile = profile_dir or tempfile.mkdtemp(prefix="eva-chrome-")
        os.makedirs(self.profile, exist_ok=True)
        port_file = os.path.join(self.profile, "DevToolsActivePort")
        if os.path.exists(port_file):
            os.remove(port_file)
        args = [self.path, f"--user-data-dir={self.profile}", "--remote-debugging-port=0", *BASE_ARGS]
        if headless:
            args.append("--headless=new")
        if (hasattr(os, "geteuid") and os.geteuid() == 0) or os.environ.get("EVA_CHROME_NO_SANDBOX") == "1":
            # Chrome will not start as root, or in most containers, with its own
            # sandbox; there the container is the sandbox (no network exit).
            args.append("--no-sandbox")
        args.append("about:blank")
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, **kw)
        deadline = time.monotonic() + start_timeout
        while True:
            if self.proc.poll() is not None:
                self._cleanup()
                raise ChromeError(f"the browser exited at start (code {self.proc.returncode}): {self.path}")
            try:
                with open(port_file, encoding="utf-8") as f:
                    lines = f.read().split("\n")
                if len(lines) >= 2 and lines[0].strip().isdigit() and lines[1].strip():
                    self.port, self.ws_path = int(lines[0]), lines[1].strip()
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                self.stop()
                raise ChromeError("the browser did not open its DevTools port in time")
            time.sleep(0.1)
        self.cdp = CDP(WebSocket("127.0.0.1", self.port, self.ws_path))

    def stop(self) -> None:
        cdp = getattr(self, "cdp", None)
        if cdp is not None and cdp.alive:
            try:
                cdp.send("Browser.close", timeout=5)
            except ChromeError:
                pass
            cdp.close()
        try:
            self.proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._cleanup()

    def _cleanup(self) -> None:
        if self._own_profile:
            shutil.rmtree(self.profile, ignore_errors=True)
