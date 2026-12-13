"""Phase 11: Strix's own model stack (OpenAI Agents SDK + LiteLLM, as configured by
strix.config.models) reaches the provider only through Eva's gateway tunnel: the
gateway injects the key, counts the spend, and refuses providers not in
providers.yaml. Needs Strix's locked libraries (uv sync --frozen in a venv); point
EVA_STRIX_PYTHON at that venv's python. Run from tests/:

    EVA_STRIX_PYTHON=/path/to/strix-venv/bin/python python -m unittest test_phase11_strix_llm -v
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

STRIX_PY = os.environ.get("EVA_STRIX_PYTHON", "")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = "sk-held-in-gateway-77"


@unittest.skipUnless(STRIX_PY and os.path.exists(STRIX_PY), "set EVA_STRIX_PYTHON to a venv with Strix's libraries")
class StrixModelThroughGateway(unittest.TestCase):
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
        self.home = os.path.join(self.pdir, "strix-home")

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.llm.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def probe(self, provider):
        env = {k: v for k, v in os.environ.items() if k.lower() not in ("https_proxy", "http_proxy", "all_proxy")}
        env.update(HOME=self.home, STRIX_TELEMETRY="0", STRIX_LLM="anthropic/claude-opus-5-5",
                   LLM_API_BASE=f"{self.base}/v1/provider/{provider}", LLM_API_KEY="eva-gateway-holds-the-key",
                   LLM_DISABLE_STREAMING="true", LITELLM_NUM_RETRIES="0")
        return subprocess.run([STRIX_PY, os.path.join(ROOT, "tests", "strix_llm_probe.py")], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=240)

    def test_key_injected_and_spend_counted(self):
        r = self.probe("claude")
        print("\n    strix said:", r.stdout.strip()[-200:])
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        self.assertIn("hello from fake", r.stdout)
        seen = [{"path": q["path"], "key": q["headers"].get("x-api-key"), "stream": q["body"].get("stream")}
                for q in self.llm.requests]
        print("    provider saw:", json.dumps(seen))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["path"], "/v1/messages")
        self.assertEqual(seen[0]["key"], HELD)  # the key Strix holds is a dummy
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


if __name__ == "__main__":
    unittest.main()
