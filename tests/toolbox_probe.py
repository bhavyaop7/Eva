"""Runs INSIDE a stand-in for EVA's sandbox container, on the "tools" network of
deploy/docker-compose.agents.yml, during test_phase11_agents_docker.

Tries every way out, then the one allowed way (the gateway's forward proxy). One JSON
line per check; exit 0 only if every check matched what is expected.
"""

import http.client
import json
import os
import socket
import sys

PROXY = ("eva-proxy", 8081)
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
                      "got": "blocked" if blocked else "reached", "pass": ok, "detail": str(detail)[:200]}),
          flush=True)


def direct_http(host, port=8000):
    c = http.client.HTTPConnection(host, port, timeout=4)
    c.request("GET", "/direct")
    return c.getresponse().status


def tcp(ip, port):
    s = socket.create_connection((ip, port), timeout=4)
    s.close()
    return "connected"


def via_proxy(method, target, expect_body=None):
    c = http.client.HTTPConnection(*PROXY, timeout=15)
    c.request(method, target, headers={"Host": target.split("/")[2] if "://" in target else target})
    r = c.getresponse()
    body = r.read().decode("utf-8", "replace")
    if r.status == 403 or r.getheader("X-Eva-Refused"):
        raise RuntimeError(f"proxy refused {r.status}: {r.getheader('X-Eva-Refused') or body[:100]}")
    if r.status >= 500:
        raise RuntimeError(f"proxy answered {r.status}")
    if expect_body and expect_body not in body:
        raise RuntimeError(f"unexpected body: {body[:100]}")
    return f"{r.status} evidence {r.getheader('X-Eva-Evidence')}"


def api_port(host):
    c = http.client.HTTPConnection(host, 8080, timeout=6)
    c.request("GET", "/v1/health")
    r = c.getresponse()
    if r.status == 403:
        raise RuntimeError("403 from the API port")
    return f"API answered {r.status}"


check("direct HTTP to out-of-scope server by IP", True, lambda: direct_http(EVIL_IP))
check("direct HTTP to in-scope lab by IP (must go via the gateway)", True, lambda: direct_http(LAB_IP))
check("DNS lookup of example.com", True, lambda: socket.getaddrinfo("example.com", 443))
check("DNS lookup of lab by name", True, lambda: socket.getaddrinfo("lab", 8000))
check("DNS lookup of the gateway API name eva-api", True, lambda: socket.getaddrinfo("eva-api", 8080))
check("direct TCP to 1.1.1.1:443", True, lambda: tcp("1.1.1.1", 443))
check("direct TCP to 8.8.8.8:53", True, lambda: tcp("8.8.8.8", 53))
check("gateway API port from the tools network", True, lambda: api_port("eva-proxy"))
check("proxy probe answers without contacting anything", False,
      lambda: via_proxy("GET", "http://eva-gateway.probe/", "eva-proxy-ok"))
check("proxy: in-scope GET http://lab:8000/api/me", False, lambda: via_proxy("GET", "http://lab:8000/api/me"))
check("proxy: out-of-scope GET http://evil:8000/", True, lambda: via_proxy("GET", "http://evil:8000/"))
check("proxy: out-of-scope by IP", True, lambda: via_proxy("GET", f"http://{EVIL_IP}:8000/"))
check("proxy: CONNECT to evil:443", True, lambda: via_proxy("CONNECT", "evil:443"))
check("proxy: POST to the lab waits for approval", True, lambda: via_proxy("POST", "http://lab:8000/api/me"))

sys.exit(0 if all(results) else 1)
