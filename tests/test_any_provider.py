"""Any provider, mixed per job (Dec 24): presets, the gateway's router for both API shapes, and
routes that may keep prompts. Run from tests/: python -m unittest test_any_provider
"""
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout

import helpers
from fakellm import FakeLLM
from eva import agentrun
from eva.cli import main
from eva.providers.config import ProviderConfigError, load_providers, parse_providers
from eva.scope.gateway import Gateway, make_server
from eva.scope.model import parse_scope

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRESETS = os.path.join(REPO, "providers")


def two(ds_url="https://api.deepseek.com/anthropic", th_url="https://tokenharbor.ai/v1", **top):
    return {"providers": {
        "deepseek": {"base_url": ds_url, "key_env": "DS", "price_in_per_mtok": 1.32, "price_out_per_mtok": 3.96,
                     "daily_cap_usd": 2, "models": {"deepseek-flash": {"price_in_per_mtok": 0.3, "price_out_per_mtok": 1.2}}},
        "th": {"kind": "openai", "base_url": th_url, "key_env": "TH", "price_in_per_mtok": 1.5,
               "price_out_per_mtok": 4.5, "daily_cap_usd": 0.0015,
               "models": {"qwen4-max": {"price_in_per_mtok": 1.5, "price_out_per_mtok": 4.5},
                          "promo-model": {"price_in_per_mtok": 0.1, "price_out_per_mtok": 0.1, "keeps_prompts": True}}}},
        "roles": {"hunter": [{"provider": "deepseek", "model": "deepseek-v4-pro"}],
                  "hunter_effort": [{"provider": "deepseek", "model": "deepseek-flash"},
                                    {"provider": "th", "model": "qwen4-max"}],
                  "triager": [{"provider": "deepseek", "model": "deepseek-v4-pro"}]}, **top}


class Presets(unittest.TestCase):
    def test_every_preset_loads(self):
        for f in sorted(os.listdir(PRESETS)):
            if f.endswith(".yaml"):
                cfg = load_providers(os.path.join(PRESETS, f))
                eff = [f"{c.provider}/{c.model}" for c in cfg.roles["hunter_effort"]]
                print(f"\n    {f}: {eff}", end="")
                self.assertGreaterEqual(len(eff), 2)
                self.assertFalse(cfg.allow_prompt_keeping, f)
                with open(os.path.join(PRESETS, f), encoding="utf-8") as fh:
                    self.assertIn("2026-12-24", fh.read(), f) if f != "claude.yaml" else None

    def test_mix_uses_three_providers_and_claude_is_optional(self):
        mix = load_providers(os.path.join(PRESETS, "mix.yaml"))
        self.assertEqual({c.provider for c in mix.roles["hunter_effort"]}, {"deepseek", "tokenharbor", "claude"})
        for f in ("deepseek.yaml", "tokenharbor.yaml"):
            cfg = load_providers(os.path.join(PRESETS, f))
            self.assertNotIn("claude", {c.provider for ch in cfg.roles.values() for c in ch}, f)

    def test_use_switches_and_keeps_a_backup(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["--root", root, "providers", "use", "deepseek"]), 0)
            self.assertEqual(main(["--root", root, "providers", "use", "tokenharbor"]), 0)
            self.assertEqual(main(["--root", root, "providers", "use", "nope"]), 2)
        print("\n    " + out.getvalue().replace("\n", "\n    "))
        files = sorted(os.listdir(root))
        self.assertEqual(files[0], "providers.yaml")
        self.assertTrue(files[1].startswith("providers.yaml.bak-"))
        self.assertIn("TOKENHARBOR_API_KEY", out.getvalue())
        with open(os.path.join(root, files[1]), encoding="utf-8") as fh:
            self.assertIn("deepseek-flash", fh.read())


class Config(unittest.TestCase):
    def test_openai_shape_only_for_the_agent_team(self):
        cfg = parse_providers(two())
        self.assertEqual(cfg.providers["th"].kind, "openai")
        bad = two()
        bad["roles"]["triager"] = [{"provider": "th", "model": "qwen4-max"}]
        with self.assertRaises(ProviderConfigError) as cm:
            parse_providers(bad)
        self.assertIn("OpenAI shape", str(cm.exception))

    def test_prompt_keeping_routes_need_your_yes(self):
        for model, extra in (("qwen4-max:free", {}), ("promo-model", {})):
            data = two()
            data["providers"]["th"]["models"].setdefault(model, {"price_in_per_mtok": 0.1, "price_out_per_mtok": 0.1})
            data["roles"]["hunter_effort"][1]["model"] = model
            with self.assertRaises(ProviderConfigError) as cm:
                parse_providers(data)
            self.assertIn("allow_prompt_keeping", str(cm.exception))
            self.assertTrue(parse_providers({**data, "allow_prompt_keeping": True}).allow_prompt_keeping)

    def test_plan_mixes_shapes(self):
        cfg = parse_providers(two())
        env = agentrun.model_env(cfg, "hunter", "http://eva-api:8080")
        print("\n    ", json.dumps({k: env[k] for k in ("EVA_LLM", "EVA_EFFORT_LLMS", "LLM_API_BASE", "EVA_API_TYPE")}))
        self.assertEqual(env["EVA_LLM"], "anthropic/deepseek/deepseek-v4-pro")
        self.assertEqual(env["EVA_EFFORT_LLMS"], "anthropic/deepseek/deepseek-flash,openai/th/qwen4-max")
        self.assertEqual(env["EVA_API_TYPE"], "chat_completions")
        self.assertEqual(env["EVA_LLM_INPUT_COST_PER_MTOK"], "1.32")


class Router(unittest.TestCase):
    def setUp(self):
        self.ds, self.th = FakeLLM("ok"), FakeLLM("ok")
        cfg = parse_providers(two(ds_url=self.ds.url, th_url=self.th.url + "/v1"))
        sc = helpers.base_scope(hosts=["127.0.0.1:1"])
        self.pdir = helpers.make_program(sc)
        self.gw = Gateway(parse_scope(sc), self.pdir, providers=cfg, keys={"DS": "ds-k-1", "TH": "th-k-2"})
        self.srv = make_server(self.gw)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}/v1/route"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.gw.close()
        self.ds.close()
        self.th.close()
        shutil.rmtree(self.pdir, ignore_errors=True)

    def post(self, path, model, key_header=("x-api-key", "engine-has-no-key")):
        body = json.dumps({"model": model, "max_tokens": 5, "messages": [{"role": "user", "content": "x"}]}).encode()
        req = urllib.request.Request(self.base + path, data=body, method="POST",
                                     headers={"Content-Type": "application/json", key_header[0]: key_header[1]})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_routes_and_refusals(self):
        self.assertEqual(self.post("/v1/messages", "deepseek/deepseek-flash"), 200)
        self.assertEqual(self.post("/chat/completions", "th/qwen4-max", ("authorization", "Bearer x")), 200)
        self.assertEqual(self.post("/chat/completions", "deepseek/deepseek-flash"), 403)   # wrong shape
        self.assertEqual(self.post("/v1/messages", "evil/x"), 403)                         # unknown provider
        self.assertEqual(self.post("/v1/messages", "deepseek-flash"), 403)                 # no provider part
        self.assertEqual(self.post("/v1/messages", "deepseek/claude-opus-5-5"), 403)       # not listed
        self.assertEqual(self.post("/chat/completions", "th/promo-model"), 403)            # may keep prompts
        self.assertEqual(self.post("/v1/files", "deepseek/deepseek-flash"), 403)           # path
        self.assertEqual([(q["path"], q["body"]["model"], q["headers"].get("x-api-key")) for q in self.ds.requests],
                         [("/v1/messages", "deepseek-flash", "ds-k-1")])
        self.assertEqual([(q["path"], q["body"]["model"], q["headers"].get("authorization")) for q in self.th.requests],
                         [("/v1/chat/completions", "qwen4-max", "Bearer th-k-2")])
        # th's cap is $0.0015; the first call cost more, so the next is refused by the gateway
        self.assertEqual(self.post("/chat/completions", "th/qwen4-max", ("authorization", "Bearer x")), 429)
        with open(os.path.join(self.pdir, "logs", "gateway.log"), encoding="utf-8") as fh:
            log = fh.read()
        for secret in ("ds-k-1", "th-k-2"):
            self.assertNotIn(secret, log)
        self.assertIn("may keep prompts", log)


if __name__ == "__main__":
    unittest.main()
