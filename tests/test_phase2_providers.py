"""Phase 2: providers.yaml, .env, per-role models, outage-only failover,
refusal logging, spend caps, key masking, provider tunnel, Demo provider."""

import json
import logging
import os
import tempfile
import unittest
import urllib.error
import urllib.request

import yaml

import helpers  # noqa: F401  (puts the repo on sys.path)
from fakellm import FakeLLM
from eva.core.log import get_logger
from eva.core.redact import Redactor
from eva.providers.client import ProviderError
from eva.providers.config import DEMO_ONLY, EXAMPLE, ProviderConfigError, parse_providers
from eva.providers.envfile import read_env
from eva.providers.router import AllProvidersDown, Refused, Router
from eva.providers.spend import SpendCapReached, SpendLedger
from eva.scope.gateway import Gateway, make_server
from eva.scope.model import parse_scope

KEY_A = "sk-ant-api03-FAKEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
KEY_B = "sk-deepseekfake0123456789abcdef0123"


def config(url_a, url_b, cap=5.0, b_price=1.0):
    return parse_providers({
        "providers": {
            "a": {"base_url": url_a, "key_env": "KEY_A", "price_in_per_mtok": 4, "price_out_per_mtok": 20,
                  "daily_cap_usd": cap, "timeout_s": 1},
            "b": {"base_url": url_b, "key_env": "KEY_B", "price_in_per_mtok": b_price, "price_out_per_mtok": b_price,
                  "daily_cap_usd": 5, "timeout_s": 1},
            "demo": {"kind": "demo"},
        },
        "roles": {"hunter": [{"provider": "a", "model": "model-a"}, {"provider": "b", "model": "model-b"}],
                  "triager": [{"provider": "a", "model": "model-a"}, {"provider": "b", "model": "model-b"}],
                  "planner": [{"provider": "demo"}]},
    })


class Base(unittest.TestCase):
    def setUp(self):
        self.a = FakeLLM("ok")
        self.b = FakeLLM("ok")
        self.dir = tempfile.mkdtemp()
        self.ledger = SpendLedger(os.path.join(self.dir, "spend.db"))
        self.logpath = os.path.join(self.dir, "providers.log")
        self.red = Redactor()
        self.log = get_logger(f"t.{id(self)}", self.red, self.logpath)
        self.router = Router(config(self.a.url, self.b.url), {"KEY_A": KEY_A, "KEY_B": KEY_B},
                             self.ledger, self.red, log=self.log)

    def tearDown(self):
        self.a.close()
        self.b.close()
        for h in list(self.log.handlers):
            h.close()
            self.log.removeHandler(h)
        self.ledger.close()

    def ask(self, role="hunter", **kw):
        return self.router.call(role, system="sys", messages=[{"role": "user", "content": "hi"}], **kw)


class Config(unittest.TestCase):
    def test_example_loads_and_unpriced_provider_refused(self):
        cfg = parse_providers(yaml.safe_load(EXAMPLE))  # loads with only an Anthropic key
        self.assertEqual([c.model for c in cfg.roles["hunter_effort"]],
                         ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"])
        with self.assertRaises(ProviderConfigError) as cm:
            parse_providers({"providers": {"x": {"base_url": "https://x.example", "key_env": "K",
                                                 "price_in_per_mtok": None, "price_out_per_mtok": 1,
                                                 "daily_cap_usd": 1}}})
        self.assertIn("price", str(cm.exception))

    def test_demo_only_config_loads(self):
        cfg = parse_providers(DEMO_ONLY)
        self.assertEqual(cfg.chain("hunter")[0].provider, "demo")

    def test_rejects_plain_http_and_keys_in_yaml(self):
        with self.assertRaises(ProviderConfigError):
            config("http://api.example.com", "https://b.example.com")
        with self.assertRaises(ProviderConfigError):
            parse_providers({"providers": {"x": {"base_url": "https://x", "key_env": "K", "api_key": "sk-1",
                                                 "price_in_per_mtok": 1, "price_out_per_mtok": 1,
                                                 "daily_cap_usd": 1}}})

    def test_env_file(self):
        p = os.path.join(tempfile.mkdtemp(), ".env")
        with open(p, "w") as fh:
            fh.write("# comment\nKEY_A='abc'\nexport KEY_B=\"def\"\n\nKEY_C=ghi\n")
        self.assertEqual(read_env(p), {"KEY_A": "abc", "KEY_B": "def", "KEY_C": "ghi"})


class Failover(Base):
    def test_success_uses_primary_and_records_cost(self):
        r = self.ask()
        self.assertEqual((r.provider, r.model), ("a", "model-a"))
        self.assertAlmostEqual(r.cost_usd, (1000 * 4 + 500 * 20) / 1e6)
        self.assertEqual(len(self.b.requests), 0)
        self.assertAlmostEqual(self.ledger.today()["a"], r.cost_usd)
        sent = self.a.requests[0]
        self.assertEqual(sent["path"], "/v1/messages")
        self.assertEqual(sent["headers"].get("x-api-key"), KEY_A)
        self.assertEqual(sent["body"]["model"], "model-a")
        self.assertNotIn("mcp_servers", sent["body"])
        self.assertNotIn("cache_control", json.dumps(sent["body"]))

    def test_5xx_fails_over_to_next_listed(self):
        for mode in ("500", "529"):
            with self.subTest(mode=mode):
                self.a.mode = mode
                r = self.ask()
                self.assertEqual(r.provider, "b")
                self.assertEqual(len(r.failovers), 1)
        self.assertEqual(len(self.ledger.events("outage")), 2)

    def test_timeout_fails_over(self):
        self.a.mode = "timeout"
        r = self.ask()
        self.assertEqual(r.provider, "b")
        print(f"\n    timeout failover: {r.failovers}")

    def test_client_errors_do_not_fail_over(self):
        for mode in ("400", "401", "429"):
            with self.subTest(mode=mode):
                self.a.mode = mode
                before = len(self.b.requests)
                with self.assertRaises(ProviderError):
                    self.ask()
                self.assertEqual(len(self.b.requests), before)

    def test_all_down(self):
        self.a.mode = self.b.mode = "500"
        with self.assertRaises(AllProvidersDown):
            self.ask()


class Refusals(Base):
    def test_refusal_logged_surfaced_never_routed_around(self):
        self.a.mode = "refusal"
        with self.assertRaises(Refused) as cm:
            self.ask()
        self.assertEqual(len(self.b.requests), 0, "a refusal must never go to another provider")
        self.assertIn("cyber", cm.exception.detail)
        ev = self.ledger.events("refusal")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["provider"], "a")
        with open(self.logpath) as fh:
            self.assertIn("refusal from a", fh.read())


class SpendCaps(Base):
    def test_cap_stops_before_calling(self):
        self.ledger.record("a", "model-a", "hunter", 0, 0, 4.99)
        with self.assertRaises(SpendCapReached):
            self.ask()
        self.assertEqual(len(self.a.requests), 0)
        self.assertEqual(len(self.b.requests), 0, "a cap is not an outage; no failover")
        self.assertEqual(len(self.ledger.events("spend_cap")), 1)

    def test_cap_counts_worst_case_output(self):
        # 16000 max output tokens at $20/MTok is $0.32, so a $0.30 cap refuses even when nothing is spent.
        self.router.config.providers["a"].daily_cap_usd = 0.30
        with self.assertRaises(SpendCapReached):
            self.ask()


class KeyMasking(Base):
    def test_keys_never_reach_logs_or_ledger(self):
        self.a.mode = "401"
        with self.assertRaises(ProviderError):
            self.ask()
        self.log.info("debug dump %s %s", KEY_A, KEY_B)
        self.a.mode = "ok"
        self.ask()
        blob = b""
        for f in os.listdir(self.dir):
            with open(os.path.join(self.dir, f), "rb") as fh:
                blob += fh.read()
        for key in (KEY_A, KEY_B):
            self.assertNotIn(key.encode(), blob)

    def test_missing_key_is_an_error_not_an_outage(self):
        router = Router(self.router.config, {}, self.ledger, self.red, log=self.log)
        with self.assertRaises(ProviderError) as cm:
            router.call("hunter", system="s", messages=[{"role": "user", "content": "x"}])
        self.assertIn("KEY_A is not set", str(cm.exception))
        self.assertEqual(len(self.b.requests), 0)


class Triager(Base):
    def test_triager_prefers_a_provider_different_from_hunter(self):
        r = self.ask("triager", avoid_provider="a")
        self.assertEqual(r.provider, "b")


class Demo(unittest.TestCase):
    def test_demo_runs_offline_without_keys(self):
        d = tempfile.mkdtemp()
        ledger = SpendLedger(os.path.join(d, "s.db"))
        self.addCleanup(ledger.close)
        router = Router(parse_providers(DEMO_ONLY), {}, ledger)
        r = router.call("planner", system="s", messages=[{"role": "user", "content": "hello"}])
        self.assertEqual(r.provider, "demo")
        self.assertEqual(r.cost_usd, 0.0)
        self.assertIn("Demo provider", r.content[0]["text"])


class Tunnel(unittest.TestCase):
    def setUp(self):
        self.llm = FakeLLM("ok")
        scope = parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"]))
        self.pdir = helpers.make_program(helpers.base_scope(hosts=["127.0.0.1:1"]))
        self.gw = Gateway(scope, self.pdir, providers=config(self.llm.url, "https://b.example.com"))
        self.srv = make_server(self.gw)
        import threading
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.llm.close()

    def post(self, path, model="model-a"):
        body = json.dumps({"model": model, "messages": []}).encode()
        req = urllib.request.Request(self.base + path, data=body, method="POST",
                                     headers={"content-type": "application/json", "x-api-key": KEY_A})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_tunnel_forwards_only_to_configured_provider(self):
        self.assertEqual(self.post("/v1/provider/a/v1/messages"), 200)
        self.assertEqual(self.llm.requests[0]["headers"].get("x-api-key"), KEY_A)
        self.assertEqual(self.post("/v1/provider/evil/v1/messages"), 403)
        self.assertEqual(self.post("/v1/provider/a/v1/files"), 403)
        # a model providers.yaml does not name is refused, so all spend is priced from your file
        self.assertEqual(self.post("/v1/provider/a/v1/messages", model="claude-mythos-5-2"), 403)
        self.assertEqual(len(self.llm.requests), 1)
        with open(os.path.join(self.pdir, "logs", "gateway.log")) as fh:
            log = fh.read()
        self.assertNotIn(KEY_A, log)
        self.assertIn("forwarded to 127.0.0.1: 200", log)


class GatewayHeldKeys(unittest.TestCase):
    """The sandboxed engine has no key: the gateway injects it and keeps its own spend ledger."""

    def start(self, cap):
        self.llm = FakeLLM("ok")
        scope = parse_scope(helpers.base_scope(hosts=["127.0.0.1:1"]))
        self.pdir = helpers.make_program(helpers.base_scope(hosts=["127.0.0.1:1"]))
        cfg = config(self.llm.url, "https://b.example.com", cap=cap)
        raw = {"providers": {"a": {"base_url": self.llm.url, "key_env": "KEY_A"}}}
        self.gw = Gateway(scope, self.pdir, providers=cfg, providers_raw=raw, keys={"KEY_A": "sk-held-in-gateway-91"})
        self.srv = make_server(self.gw)
        import threading
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.addCleanup(self.stop)

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.llm.close()

    def post(self):
        req = urllib.request.Request(self.base + "/v1/provider/a/v1/messages", data=b'{"model":"model-a","messages":[]}',
                                     method="POST", headers={"content-type": "application/json",
                                                             "x-api-key": "held-by-gateway"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_gateway_injects_the_key_and_never_hands_it_out(self):
        self.start(cap=5.0)
        self.assertEqual(self.post(), 200)
        print(f"\n    provider saw x-api-key: {self.llm.requests[0]['headers'].get('x-api-key')}")
        self.assertEqual(self.llm.requests[0]["headers"].get("x-api-key"), "sk-held-in-gateway-91")
        with urllib.request.urlopen(self.base + "/v1/providers", timeout=5) as r:
            served = r.read().decode()
        print(f"    GET /v1/providers served to the engine: {served}")
        self.assertNotIn("sk-held-in-gateway-91", served)
        with open(os.path.join(self.pdir, "logs", "gateway.log")) as fh:
            self.assertNotIn("sk-held-in-gateway-91", fh.read())

    def test_gateway_spend_backstop_refuses_past_the_cap(self):
        # each fake call reports 1000 in / 500 out tokens = $0.014 at $4/$20; cap $0.02
        self.start(cap=0.02)
        codes = [self.post() for _ in range(3)]
        print(f"\n    statuses with a $0.02 cap: {codes}; calls that reached the provider: {len(self.llm.requests)};"
              f" gateway ledger: ${self.gw.spend.spent_today('a'):.3f}")
        self.assertEqual(codes, [200, 200, 429])
        self.assertEqual(len(self.llm.requests), 2)


if __name__ == "__main__":
    unittest.main()
