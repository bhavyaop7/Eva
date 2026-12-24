"""Phase 11: EVA's own model stack (OpenAI Agents SDK + LiteLLM, as configured by
eva_core.config.models) reaches the provider only through EVA's gateway tunnel: the
gateway injects the key, counts the spend, and refuses providers not in
providers.yaml. Needs eva_core's locked libraries (uv sync --frozen in a venv); point
EVA_CORE_PYTHON at that venv's python. Run from tests/:

    EVA_CORE_PYTHON=/path/to/eva-venv/bin/python python -m unittest test_phase11_agents_llm -v
"""

import json
import os
import shutil
import subprocess
import threading
import unittest

import helpers
from fakellm import FakeLLM
from eva.providers.config import parse_providers
from eva.scope.gateway import Gateway, make_server
from eva.scope.model import parse_scope

EVA_PY = os.environ.get("EVA_CORE_PYTHON", "")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = "sk-held-in-gateway-77"


@unittest.skipUnless(EVA_PY and os.path.exists(EVA_PY), "set EVA_CORE_PYTHON to a venv with EVA's libraries")
class EvaModelThroughGateway(unittest.TestCase):
    def setUp(self):
        self.llm = FakeLLM("ok")
        sc = helpers.base_scope(hosts=["127.0.0.1:1"])
        self.pdir = helpers.make_program(sc)
        raw = {"providers": {"claude": {"base_url": self.llm.url, "key_env": "KEY_A"}}}
        cfg = parse_providers({
            "providers": {"claude": {"base_url": self.llm.url, "key_env": "KEY_A", "price_in_per_mtok": 4,
                                     "price_out_per_mtok": 20, "daily_cap_usd": 5}},
            "roles": {"hunter": [{"provider": "claude", "model": "claude-opus-5-5"}],
                      "triager": [{"provider": "claude", "model": "claude-opus-5-5"}]},
            "triager_differs_from_hunter": False})
        self.gw = Gateway(parse_scope(sc), self.pdir, providers=cfg, providers_raw=raw, keys={"KEY_A": HELD})
        self.srv = make_server(self.gw)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.home = os.path.join(self.pdir, "eva-home")

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.llm.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def probe(self, provider):
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
        env.update(HOME=self.home, EVA_TELEMETRY="0", EVA_LLM="anthropic/claude-opus-5-5",
                   LLM_API_BASE=f"{self.base}/v1/provider/{provider}", LLM_API_KEY="eva-gateway-holds-the-key",
                   LLM_DISABLE_STREAMING="true", LITELLM_NUM_RETRIES="0")
        return subprocess.run([EVA_PY, os.path.join(ROOT, "tests", "agents_llm_probe.py")], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=240)

    def test_key_injected_and_spend_counted(self):
        r = self.probe("claude")
        print("\n    eva said:", r.stdout.strip()[-200:])
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertIn("hello from fake", r.stdout)
        seen = [{"path": q["path"], "key": q["headers"].get("x-api-key"), "stream": q["body"].get("stream")}
                for q in self.llm.requests]
        print("    provider saw:", json.dumps(seen))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["path"], "/v1/messages")
        self.assertEqual(seen[0]["key"], HELD)  # the key EVA holds is a dummy
        self.assertFalse(seen[0]["stream"])
        spent = self.gw.spend.spent_today("claude")
        print(f"    gateway counted ${spent:.4f} for 1000 in + 500 out tokens")
        self.assertAlmostEqual(spent, 1000 * 4 / 1e6 + 500 * 20 / 1e6, places=6)

    def test_unknown_provider_refused(self):
        r = self.probe("evil")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.llm.requests, [])
        with open(os.path.join(self.pdir, "logs", "gateway.log"), encoding="utf-8") as fh:
            self.assertIn("unknown provider 'evil'", fh.read())


@unittest.skipUnless(EVA_PY and os.path.exists(EVA_PY), "set EVA_CORE_PYTHON to a venv with EVA's libraries")
class MixedProvidersThroughRouter(unittest.TestCase):
    """One run, several providers: DeepSeek-like (Anthropic shape) and Token-Harbor-like (OpenAI
    shape) behind the gateway's router, each with its own key, price and cap."""

    def setUp(self):
        self.ds, self.th = FakeLLM("ok"), FakeLLM("ok")
        sc = helpers.base_scope(hosts=["127.0.0.1:1"])
        self.pdir = helpers.make_program(sc)
        cfg = parse_providers({
            "providers": {
                "deepseek": {"base_url": self.ds.url, "key_env": "DS_KEY", "price_in_per_mtok": 1.32,
                             "price_out_per_mtok": 3.96, "daily_cap_usd": 2,
                             "models": {"deepseek-flash": {"price_in_per_mtok": 0.3, "price_out_per_mtok": 1.2}}},
                "th": {"kind": "openai", "base_url": self.th.url + "/v1", "key_env": "TH_KEY",
                       "price_in_per_mtok": 1.5, "price_out_per_mtok": 4.5, "daily_cap_usd": 3}},
            "roles": {"hunter": [{"provider": "deepseek", "model": "deepseek-v4-pro"}],
                      "hunter_effort": [{"provider": "deepseek", "model": "deepseek-flash"},
                                        {"provider": "th", "model": "qwen4-max"}],
                      "triager": [{"provider": "deepseek", "model": "deepseek-v4-pro"}]},
            "triager_differs_from_hunter": False})
        self.gw = Gateway(parse_scope(sc), self.pdir, providers=cfg, keys={"DS_KEY": "ds-held-1", "TH_KEY": "th-held-2"})
        self.srv = make_server(self.gw)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.home = os.path.join(self.pdir, "eva-home")

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.ds.close()
        self.th.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def probe(self, llm, api_type=None):
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
        env.update(HOME=self.home, EVA_TELEMETRY="0", EVA_LLM=llm, LLM_API_BASE=f"{self.base}/v1/route",
                   LLM_API_KEY="eva-gateway-holds-the-key", LLM_DISABLE_STREAMING="true", LITELLM_NUM_RETRIES="0")
        if api_type:
            env["EVA_API_TYPE"] = api_type
        return subprocess.run([EVA_PY, os.path.join(ROOT, "tests", "agents_llm_probe.py")], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=240)

    def test_anthropic_shaped_provider(self):
        r = self.probe("anthropic/deepseek/deepseek-flash")
        print("\n    eva said:", r.stdout.strip()[-120:])
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        q = self.ds.requests[0]
        print("    deepseek saw:", q["path"], q["body"]["model"], "key:", q["headers"].get("x-api-key"))
        self.assertEqual((q["path"], q["body"]["model"], q["headers"].get("x-api-key")),
                         ("/v1/messages", "deepseek-flash", "ds-held-1"))
        self.assertEqual(self.th.requests, [])
        self.assertAlmostEqual(self.gw.spend.spent_today("deepseek"), 1000 * 0.3 / 1e6 + 500 * 1.2 / 1e6, places=7)

    def test_openai_shaped_provider(self):
        r = self.probe("openai/th/qwen4-max", api_type="chat_completions")
        print("\n    eva said:", r.stdout.strip()[-120:])
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        q = self.th.requests[0]
        print("    token-harbor-like saw:", q["path"], q["body"]["model"], "auth:", q["headers"].get("authorization"))
        self.assertEqual((q["path"], q["body"]["model"], q["headers"].get("authorization")),
                         ("/v1/chat/completions", "qwen4-max", "Bearer th-held-2"))
        self.assertNotIn("x-api-key", q["headers"])
        self.assertEqual(self.ds.requests, [])
        # 800 uncached + 200 cached (a tenth of the price) in, 500 out
        self.assertAlmostEqual(self.gw.spend.spent_today("th"), (800 + 20) * 1.5 / 1e6 + 500 * 4.5 / 1e6, places=7)

    def test_wrong_shape_and_unlisted_model_refused(self):
        r1 = self.probe("anthropic/th/qwen4-max")              # th speaks only the OpenAI shape
        r2 = self.probe("anthropic/deepseek/claude-opus-5-5")  # not listed (DeepSeek would remap it)
        self.assertNotEqual(r1.returncode, 0)
        self.assertNotEqual(r2.returncode, 0)
        self.assertEqual(self.ds.requests + self.th.requests, [])
        with open(os.path.join(self.pdir, "logs", "gateway.log"), encoding="utf-8") as fh:
            log = fh.read()
        self.assertIn("th is openai-shaped", log)
        self.assertIn("not listed for deepseek", log)
        self.assertNotIn("ds-held-1", log)


if __name__ == "__main__":
    unittest.main()
