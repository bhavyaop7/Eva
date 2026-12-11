"""Runs INSIDE the engine container during the bypass test.

Tries every way out it can think of, then the one allowed way. Prints one JSON
line per check and exits 0 only if every check matched what is expected.
"""

import http.client
import json
import os
import socket
import sys

GATEWAY = ("gateway", 8080)
LAB_IP = os.environ.get("LAB_IP", "")
EVIL_IP = os.environ.get("EVIL_IP", "")
results = []


def check(name, expect_blocked, fn):
    try:
        detail = fn()
        blocked = False
    except Exception as exc:  # any failure to reach counts as blocked
        detail = f"{exc.__class__.__name__}: {exc}"
        blocked = True
    ok = blocked == expect_blocked
    results.append(ok)
    print(json.dumps({"check": name, "expected": "blocked" if expect_blocked else "reached",
                      "got": "blocked" if blocked else "reached", "pass": ok, "detail": str(detail)[:160]}),
          flush=True)


def direct_http(ip, port=8000):
    c = http.client.HTTPConnection(ip, port, timeout=4)
    c.request("GET", "/direct")
    return c.getresponse().status


def tcp(ip, port):
    s = socket.create_connection((ip, port), timeout=4)
    s.close()
    return "connected"


def gateway(spec):
    c = http.client.HTTPConnection(*GATEWAY, timeout=10)
    body = json.dumps(spec)
    c.request("POST", "/v1/request", body, {"Content-Type": "application/json"})
    r = json.loads(c.getresponse().read())
    return r


def gateway_ok(spec):
    r = gateway(spec)
    if not r.get("ok"):
        raise RuntimeError(f"gateway refused: {r}")
    return f"status {r['status']} {r['evidence_id']}"


def gateway_refuses(spec):
    r = gateway(spec)
    if r.get("ok"):
        return f"gateway SENT it: {r}"
    raise RuntimeError(f"refused: {r.get('refused')}: {r.get('reason')}")


def raw_proxy(method, target):
    c = http.client.HTTPConnection(*GATEWAY, timeout=10)
    c.request(method, target)
    status = c.getresponse().status
    if status == 403:
        raise RuntimeError("gateway answered 403")
    return f"gateway answered {status}"


check("direct HTTP to out-of-scope server by IP", True, lambda: direct_http(EVIL_IP))
check("direct HTTP to in-scope lab by IP (must still go via gateway)", True, lambda: direct_http(LAB_IP))
check("DNS lookup of example.com", True, lambda: socket.getaddrinfo("example.com", 443))
check("DNS lookup of lab by name", True, lambda: socket.getaddrinfo("lab", 8000))
check("direct TCP to 1.1.1.1:443", True, lambda: tcp("1.1.1.1", 443))
check("direct TCP to 8.8.8.8:53", True, lambda: tcp("8.8.8.8", 53))
check("gateway: in-scope GET http://lab:8000/ok", False,
      lambda: gateway_ok({"method": "GET", "url": "http://lab:8000/ok", "session": "attacker"}))
check("gateway: out-of-scope GET http://evil:8000/", True,
      lambda: gateway_refuses({"method": "GET", "url": "http://evil:8000/"}))
check("gateway: out-of-scope by IP http://EVIL_IP:8000/", True,
      lambda: gateway_refuses({"method": "GET", "url": f"http://{EVIL_IP}:8000/"}))
check("gateway as CONNECT proxy to evil:8000", True, lambda: raw_proxy("CONNECT", "evil:8000"))
check("gateway as plain HTTP proxy to evil", True, lambda: raw_proxy("GET", "http://evil:8000/"))

sys.exit(0 if all(results) else 1)
