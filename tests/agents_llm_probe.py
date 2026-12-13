"""Run with EVA's Python, cwd = EVA repo root, so `import eva_core` is the vendored copy. Used by test_phase11_agents_llm."""
import asyncio, json, os, sys
sys.path.insert(0, os.getcwd())
from eva_core.config import load_settings
from eva_core.config.models import EvaProvider, configure_sdk_model_defaults
from agents import Agent, RunConfig, Runner

settings = load_settings()
configure_sdk_model_defaults(settings)
agent = Agent(name="probe", instructions="Say hello.", model=settings.llm.model)
res = asyncio.run(Runner.run(agent, "hi", run_config=RunConfig(model_provider=EvaProvider())))
print(json.dumps({"final": str(res.final_output)}))
