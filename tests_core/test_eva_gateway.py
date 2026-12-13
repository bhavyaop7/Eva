"""Eva addition: tests for eva_core/runtime/eva_gateway.py with a fake sandbox session."""

import asyncio
import types

import pytest

from eva_core.runtime import eva_gateway as eg

PEM = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"


class FakeSession:
    def __init__(self, probe_ok_after: str):
        self.scripts: list[str] = []
        self.probe_ok_after = probe_ok_after  # "caido", "env" or "never"
        self.env_rewritten = False
        self.upstream_set = False

    async def exec(self, *cmd, timeout=None):
        script = cmd[-1]
        self.scripts.append(script)
        if "sed -i" in script:
            self.env_rewritten = True
        out = b""
        if eg.PROBE_URL in script:
            ok = (self.probe_ok_after == "caido" and self.upstream_set) or \
                 (self.probe_ok_after == "env" and self.env_rewritten)
            out = eg.PROBE_BODY.encode() if ok else b""
        return types.SimpleNamespace(ok=lambda: True, stdout=out, stderr=b"")


class FakeCaido:
    def __init__(self, session, accepts=True):
        self.session, self.accepts, self.calls = session, accepts, []
        self.graphql = self

    async def mutation(self, doc, variables):
        self.calls.append(variables)
        if not self.accepts:
            raise RuntimeError("Unknown type CreateUpstreamProxyHttpInput")
        self.session.upstream_set = True
        return {}


@pytest.fixture
def env(monkeypatch, tmp_path):
    ca = tmp_path / "eva-ca.crt"
    ca.write_bytes(PEM)
    monkeypatch.setenv("EVA_GATEWAY_PROXY", "eva-proxy:8081")
    monkeypatch.setenv("EVA_SANDBOX_CA", str(ca))
    return ca


def test_caido_chain_preferred(env):
    s = FakeSession("caido")
    c = FakeCaido(s)
    assert asyncio.run(eg.prepare(s, c)) == "caido"
    assert c.calls[0]["input"]["connection"] == {"host": "eva-proxy", "port": 8081, "isTLS": False}
    assert "update-ca-certificates" in s.scripts[0]
    assert not s.env_rewritten


def test_falls_back_to_direct_when_caido_refuses(env):
    s = FakeSession("env")
    assert asyncio.run(eg.prepare(s, FakeCaido(s, accepts=False))) == "direct"
    assert s.env_rewritten
    assert any("eva-proxy:8081" in x for x in s.scripts)


def test_stops_scan_when_gateway_unreachable(env):
    s = FakeSession("never")
    with pytest.raises(eg.GatewayUnreachable):
        asyncio.run(eg.prepare(s, FakeCaido(s)))


def test_refuses_a_ca_file_with_a_private_key(env):
    env.write_bytes(PEM + b"-----BEGIN PRIVATE KEY-----\nx\n")
    with pytest.raises(eg.GatewayUnreachable):
        asyncio.run(eg.prepare(FakeSession("caido"), None))


def test_disabled_without_env(monkeypatch):
    monkeypatch.delenv("EVA_GATEWAY_PROXY", raising=False)
    assert eg.enabled() is False
