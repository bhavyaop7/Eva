"""Eva addition (not in upstream Strix): connect the sandbox to the Eva gateway.

The sandbox sits on an internal Docker network (see docker_client._eva_lock_network),
so nothing in it can reach a target except through the Eva gateway's forward proxy,
which checks every request against scope.yaml, asks you before state-changing ones
and records each one as evidence.

After Caido starts, this module:
1. installs the gateway's CA certificate in the sandbox (system store and the
   browser's NSS store), so tools accept the gateway's TLS inspection;
2. sets Caido's upstream proxy to the gateway, so tools -> Caido -> gateway, and
   Strix's proxy tools keep their request history;
3. checks the chain with a probe that the gateway answers itself without contacting
   anything (http://eva-gateway.probe/);
4. if Caido would not take the upstream setting, points the sandbox's proxy settings
   straight at the gateway instead (Strix's Caido history then stays empty, but the
   gateway's evidence store has every request), and checks again;
5. stops the scan if the sandbox still cannot reach the gateway.

None of this can open a way out: with or without it, the network has no other exit.
It is what makes the tools work through the one exit there is.
"""

from __future__ import annotations

import base64
import logging
import os
import shlex
from typing import Any

logger = logging.getLogger(__name__)

PROBE_URL = "http://eva-gateway.probe/"
PROBE_BODY = "eva-proxy-ok"
_ENV_PROXY = "EVA_GATEWAY_PROXY"  # host:port of the gateway's proxy listener, on the tools network
_ENV_CA = "EVA_SANDBOX_CA"  # path (on the runner) of the gateway's public CA certificate

_UPSTREAM_MUTATION = """
mutation EvaUpstream($input: CreateUpstreamProxyHttpInput!) {
  createUpstreamProxyHttp(input: $input) { proxy { id } }
}
"""


class GatewayUnreachable(RuntimeError):
    pass


def enabled() -> bool:
    return bool(os.environ.get(_ENV_PROXY, "").strip())


def gateway_proxy() -> tuple[str, int]:
    host, _, port = os.environ[_ENV_PROXY].strip().rpartition(":")
    return host, int(port)


async def _sh(session: Any, script: str, timeout: int = 60) -> tuple[bool, str]:
    result = await session.exec("bash", "-c", script, timeout=timeout)
    out = result.stdout.decode("utf-8", "replace") if isinstance(result.stdout, bytes) else str(result.stdout)
    return bool(result.ok()), out


async def install_ca(session: Any) -> None:
    path = os.environ.get(_ENV_CA, "")
    if not path or not os.path.exists(path):
        raise GatewayUnreachable(f"{_ENV_CA} does not point to the gateway's CA certificate")
    with open(path, "rb") as fh:
        pem = fh.read()
    if b"BEGIN CERTIFICATE" not in pem or b"PRIVATE KEY" in pem:
        raise GatewayUnreachable("the gateway CA file must hold a certificate and no private key")
    b64 = base64.b64encode(pem).decode("ascii")
    script = (
        f"echo {b64} | base64 -d | sudo tee /usr/local/share/ca-certificates/eva-gateway.crt >/dev/null"
        " && sudo update-ca-certificates >/dev/null 2>&1;"
        " if command -v certutil >/dev/null; then mkdir -p $HOME/.pki/nssdb;"
        " certutil -d sql:$HOME/.pki/nssdb -N --empty-password 2>/dev/null || true;"
        " certutil -d sql:$HOME/.pki/nssdb -A -t 'C,,' -n eva-gateway"
        " -i /usr/local/share/ca-certificates/eva-gateway.crt; fi; true"
    )
    ok, out = await _sh(session, script)
    if not ok:
        raise GatewayUnreachable(f"could not install the gateway CA in the sandbox: {out[-300:]}")


async def probe(session: Any) -> bool:
    ok, out = await _sh(session, f". /etc/profile.d/proxy.sh 2>/dev/null; curl -s -m 15 {PROBE_URL}", timeout=30)
    return ok and PROBE_BODY in out


async def set_caido_upstream(client: Any) -> bool:
    host, port = gateway_proxy()
    variables = {"input": {"allowlist": ["*"], "denylist": [], "enabled": True,
                           "connection": {"host": host, "port": port, "isTLS": False}}}
    try:
        await client.graphql.mutation(_UPSTREAM_MUTATION, variables)
        return True
    except Exception as exc:  # the schema differs between Caido versions
        logger.warning("Eva: Caido did not take the upstream proxy setting: %s", exc)
        return False


async def point_env_at_gateway(session: Any) -> None:
    host, port = gateway_proxy()
    url = shlex.quote(f"http://{host}:{port}")
    script = (
        "for f in /etc/profile.d/proxy.sh /etc/environment /etc/wgetrc; do"
        f" [ -f $f ] && sudo sed -i -E 's#http://127\\.0\\.0\\.1:48080#'{url}'#g' $f; done; true"
    )
    await _sh(session, script)


async def prepare(session: Any, caido_client: Any | None) -> str:
    """Returns 'caido' (tools -> Caido -> gateway) or 'direct' (tools -> gateway)."""
    await install_ca(session)
    if caido_client is not None and await set_caido_upstream(caido_client) and await probe(session):
        logger.info("Eva: sandbox traffic goes tools -> Caido -> Eva gateway")
        return "caido"
    await point_env_at_gateway(session)
    if await probe(session):
        logger.warning("Eva: sandbox traffic goes straight to the Eva gateway (Caido history stays empty)")
        return "direct"
    raise GatewayUnreachable("the sandbox cannot reach the Eva gateway; stopping the scan")
