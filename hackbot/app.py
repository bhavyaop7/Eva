"""Builds what a hunt needs from the repo folder: scope, providers, keys,
egress and router. Shared by the command line and the terminal UI.

Two ways to run:
  sandbox  - the engine runs in the engine container; its only way out is the
             gateway container (HACKBOT_GATEWAY or --gateway). Keys stay in
             the gateway. This is how a real program is hunted.
  local lab - the gateway runs inside this process. Allowed only for a target
             on this machine with allow_private_addresses: true (your labs).
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

from .core.redact import Redactor
from .engine.egress import HttpEgress, InProcessEgress
from .hunt.orchestrator import HuntContext
from .providers.config import DEMO_ONLY, ProviderConfigError, ProvidersConfig, load_providers, parse_providers
from .providers.envfile import read_env
from .providers.router import Router
from .providers.spend import SpendLedger
from .scope.gateway import Gateway
from .scope.model import Scope, load_scope


class AppError(Exception):
    pass


@dataclass
class Runtime:
    root: str
    program: str
    program_dir: str
    scope: Scope
    target: str
    mode: str  # "sandbox" or "local-lab"
    providers_note: str
    ctx: HuntContext
    gateway: Gateway | None = None

    def close(self) -> None:
        if self.gateway:
            self.gateway.close()
        self.ctx.router.ledger.close()


def default_target(scope: Scope) -> str:
    h = scope.hosts[0]
    if h.pattern.startswith("*."):
        raise AppError("the first host in scope.yaml is a wildcard; pass --target")
    if h.port in (None, 443):
        return f"https://{h.pattern}"
    return f"http://{h.pattern}:{h.port}"


def _is_local(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    try:
        return all(ipaddress.ip_address(ai[4][0]).is_loopback for ai in socket.getaddrinfo(host, None))
    except (OSError, ValueError):
        return False


def load_provider_config(root: str, gateway_url: str | None) -> tuple[ProvidersConfig, dict, str]:
    if gateway_url:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                gateway_url.rstrip("/") + "/v1/providers", timeout=10) as r:
            raw = json.loads(r.read()).get("providers")
        if not raw:
            return parse_providers(DEMO_ONLY), {}, "gateway has no providers.yaml: using the offline Demo provider"
        return parse_providers(raw), {}, "providers from the gateway; keys stay in the gateway"
    path = os.path.join(root, "providers.yaml")
    if not os.path.exists(path):
        return parse_providers(DEMO_ONLY), {}, "no providers.yaml: using the offline Demo provider"
    env_path = os.path.join(root, ".env")
    env = read_env(env_path) if os.path.exists(env_path) else {}
    return load_providers(path), env, "providers.yaml and .env from " + root


def load_gateway_providers(root: str) -> tuple[ProvidersConfig | None, dict | None, dict]:
    """For the gateway process: config for the tunnel and the keys it injects."""
    import yaml
    path = os.path.join(root, "providers.yaml")
    if not os.path.exists(path):
        return None, None, {}
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    cfg = parse_providers(raw)
    env_path = os.path.join(root, ".env")
    env = read_env(env_path) if os.path.exists(env_path) else {}
    keys = {s.key_env: env[s.key_env] for s in cfg.providers.values() if s.key_env and env.get(s.key_env)}
    return cfg, raw, keys


def build(root: str, program: str, *, target: str | None = None, gateway_url: str | None = None,
          local_lab: bool = False) -> Runtime:
    root = os.path.abspath(root)
    pdir = os.path.join(root, "programs", program)
    scope = load_scope(os.path.join(pdir, "scope.yaml"))
    target = (target or default_target(scope)).rstrip("/")
    gateway_url = gateway_url or os.environ.get("HACKBOT_GATEWAY")
    try:
        cfg, env, note = load_provider_config(root, gateway_url)
    except (ProviderConfigError, OSError) as exc:
        raise AppError(f"providers: {exc}") from exc
    if not gateway_url:
        if not local_lab:
            raise AppError("hunts on a program run in the sandbox: start the gateway and engine containers "
                           "(scripts\\hunt.ps1), or pass --local-lab for a lab on this machine")
        if not (scope.allow_private_addresses and _is_local(target)):
            raise AppError("--local-lab only works for a target on this machine with "
                           "allow_private_addresses: true in scope.yaml")
    ledger_dir = pdir if gateway_url else root
    ledger = SpendLedger(os.path.join(ledger_dir, "spend.db"))
    gw = None
    if gateway_url:
        redactor = Redactor()
        egress = HttpEgress(gateway_url)
        mode = "sandbox"
        router = Router(cfg, {}, ledger, redactor, tunnel=gateway_url)
    else:
        gw = Gateway(scope, pdir)
        redactor = gw.redactor
        egress = InProcessEgress(gw)
        mode = "local-lab"
        router = Router(cfg, env, ledger, redactor)
    ctx = HuntContext(pdir, scope, egress, router, target, redactor)
    return Runtime(root, program, pdir, scope, target, mode, note, ctx, gw)


def provider_lines(root: str, gateway_url: str | None = None) -> list[str]:
    """What /providers and `hackbot providers` show. Never shows a key, only
    whether it is set."""
    cfg, env, note = load_provider_config(root, gateway_url)
    lines = [note]
    ledger = SpendLedger(os.path.join(root, "spend.db"))
    try:
        for name, sp in cfg.providers.items():
            if sp.kind == "demo":
                lines.append(f"  {name}: offline Demo provider (scripted, no key, no network)")
                continue
            key = "held by the gateway" if gateway_url else ("set" if env.get(sp.key_env) else "NOT SET")
            lines.append(f"  {name}: {sp.base_url}  key {sp.key_env}: {key}  price ${sp.price_in_per_mtok}/"
                         f"${sp.price_out_per_mtok} per MTok  spent today ${ledger.spent_today(name):.4f}"
                         f" of ${sp.daily_cap_usd:.2f}")
        for role, chain in cfg.roles.items():
            lines.append(f"  {role}: " + " -> ".join(c.provider + (f" ({c.model})" if c.model else "")
                                                     for c in chain))
    finally:
        ledger.close()
    return lines
