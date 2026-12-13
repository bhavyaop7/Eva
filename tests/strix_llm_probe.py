"""Run with Strix's Python, cwd = Eva repo root, so `import strix` is the vendored copy. Used by test_phase11_strix_llm."""
import asyncio, json, os, sys
sys.path.insert(0, os.getcwd())
from strix.config import load_settings
from strix.config.models import StrixProvider, configure_sdk_model_defaults
from agents import Agent, RunConfig, Runner

settings = load_settings()
configure_sdk_model_defaults(settings)
agent = Agent(name="probe", instructions="Say hello.", model=settings.llm.model)
res = asyncio.run(Runner.run(agent, "hi", run_config=RunConfig(model_provider=StrixProvider())))
print(json.dumps({"final": str(res.final_output)}))
