"""Provider tunnel: the sandboxed engine has no network, so model API calls go
through the gateway. The gateway forwards them only to the base_url of a
provider named in providers.yaml, and only to its /v1/messages path. It never
logs request headers (the API key) or bodies (prompts).
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request

from ..providers.config import ProvidersConfig

MAX_BODY = 20 * 1024 * 1024
PASS_HEADERS = ("content-type", "anthropic-version", "x-api-key", "anthropic-beta")


def _usage(data: bytes) -> tuple[int, int, int, int, str]:
    """(input, output, cache_read, cache_write, model) from a Messages API answer."""
    try:
        msg = json.loads(data)
        u = msg.get("usage") or {}
        return (int(u.get("input_tokens") or 0), int(u.get("output_tokens") or 0),
                int(u.get("cache_read_input_tokens") or 0), int(u.get("cache_creation_input_tokens") or 0),
                str(msg.get("model") or ""))
    except (ValueError, AttributeError, TypeError):
        return 0, 0, 0, 0, ""


def _requested_model(body: bytes) -> str:
    try:
        m = json.loads(body).get("model")
    except (ValueError, AttributeError):
        return ""
    return m if isinstance(m, str) else ""


def forward(providers: ProvidersConfig | None, name: str, subpath: str, headers, body: bytes,
            keys: dict[str, str] | None = None, ledger=None) -> tuple[int, bytes, str]:
    """Returns (status, body, note). note is safe to log. When the gateway holds
    the key (keys from its .env), it sets x-api-key itself, so the sandboxed
    engine never needs the key. With a ledger, the gateway also keeps its own
    copy of each provider's daily spend and refuses once the cap is reached,
    so a misbehaving engine cannot spend past the cap in providers.yaml."""
    if providers is None:
        return 403, b'{"error":"no providers.yaml loaded in the gateway"}', "refused: no providers config"
    spec = providers.providers.get(name)
    if spec is None or spec.kind != "anthropic":
        return 403, b'{"error":"unknown provider"}', f"refused: unknown provider {name!r}"
    if subpath != "/v1/messages":
        return 403, b'{"error":"only /v1/messages is forwarded"}', f"refused: path {subpath!r}"
    if len(body) > MAX_BODY:
        return 413, b'{"error":"body too large"}', "refused: body too large"
    # Only models named in providers.yaml go through, so spend is always priced from your file.
    allowed = providers.allowed_models(name)
    asked = _requested_model(body)
    if allowed and asked not in allowed:
        return 403, b'{"error":"model not listed for this provider in providers.yaml"}', \
            f"refused: model {asked[:80]!r} is not listed for {name}"
    if ledger is not None and ledger.spent_today(name) >= spec.daily_cap_usd:
        return 429, b'{"error":"daily spend cap reached (gateway)"}', f"refused: {name} daily cap reached"
    out_headers = {k: headers.get(k) for k in PASS_HEADERS if headers.get(k)}
    if keys and keys.get(spec.key_env):
        out_headers["x-api-key"] = keys[spec.key_env]
    req = urllib.request.Request(spec.base_url + "/v1/messages", data=body, method="POST", headers=out_headers)
    try:
        with urllib.request.urlopen(req, timeout=spec.timeout_s) as resp:
            data = resp.read()
            if ledger is not None:
                tin, tout, cread, cwrite, model = _usage(data)
                model = model or asked
                ledger.record(name, model, "gateway", tin + cread + cwrite, tout,
                              spec.cost(tin, tout, cread, cwrite, model=asked or model))
            return resp.status, data, f"forwarded to {spec.host}: {resp.status}"
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), f"forwarded to {spec.host}: {exc.code}"
    except (TimeoutError, socket.timeout):
        return 504, b'{"error":"provider timed out"}', f"forward to {spec.host}: timeout"
    except urllib.error.URLError as exc:
        return 502, b'{"error":"provider unreachable"}', f"forward to {spec.host}: {exc.reason}"
