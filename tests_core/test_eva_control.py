"""Eva addition: tests for eva_core/interface/control.py with the real AgentCoordinator."""

import asyncio
import json
import os

from eva_core.core.agents import AgentCoordinator
from eva_core.interface import control


def _cmds(folder, *cmds):
    with open(os.path.join(folder, "control.jsonl"), "a", encoding="utf-8") as fh:
        for c in cmds:
            fh.write((c if isinstance(c, str) else json.dumps(c)) + "\n")


def _log(folder):
    p = os.path.join(folder, "control-log.jsonl")
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


async def _graph():
    co = AgentCoordinator()
    await co.register("agent_root", "Root Agent", None)
    await co.register("agent_idor", "IDOR hunter", "agent_root")
    await co.register("agent_xss", "XSS hunter", "agent_root")
    await co.mark_running("agent_root")
    await co.mark_running("agent_idor")
    await co.mark_running("agent_xss")
    return co


def test_commands_reach_the_coordinator(tmp_path):
    folder = str(tmp_path / "control")

    async def main():
        co = await _graph()
        os.makedirs(folder)
        _cmds(folder, {"id": "old", "op": "stop"})  # written before the scan: never replayed
        task = asyncio.create_task(control.watch(co, folder, poll=0.02))
        await asyncio.sleep(0.1)
        _cmds(folder,
              {"id": "1", "op": "say", "text": "Focus on /api/v2/export first"},
              {"id": "2", "op": "say", "agent": "IDOR hunter", "text": "use the victim's invoice ids"},
              {"id": "3", "op": "pause"},
              {"id": "4", "op": "resume"},
              {"id": "5", "op": "say", "agent": "nobody", "text": "x"},
              {"id": "6", "op": "drop_tables"},
              "not json",
              {"id": "7", "op": "say", "text": "   "},
              {"id": "8", "op": "stop", "agent": "agent_xss"})
        for _ in range(100):
            if len(_log(folder)) >= 9:
                break
            await asyncio.sleep(0.02)
        live = json.load(open(os.path.join(folder, "live.json"), encoding="utf-8"))
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return co, live

    co, live = asyncio.run(main())
    log = {r["id"]: r for r in _log(folder)}
    assert "old" not in log
    assert log["1"]["ok"] and "Root Agent" in log["1"]["detail"]
    assert log["2"]["ok"] and "IDOR hunter" in log["2"]["detail"]
    assert co.runtimes["agent_root"].mailbox[-1]["content"] == "Focus on /api/v2/export first"
    assert co.runtimes["agent_idor"].mailbox[-1] == {
        "from": "user", "content": "use the victim's invoice ids", "type": "instruction"}
    assert log["3"]["ok"] and log["4"]["ok"]
    assert not co.operator_paused
    assert not log["5"]["ok"] and "no such agent" in log["5"]["detail"]
    assert not log["6"]["ok"]
    assert any(r["id"] is None and not r["ok"] for r in _log(folder))
    assert not log["7"]["ok"]
    assert log["8"]["ok"] and co.statuses["agent_xss"] == "stopped"
    assert co.statuses["agent_idor"] != "stopped"
    names = {a["name"]: a for a in live["agents"]}
    assert live["root"] == "agent_root" and names["IDOR hunter"]["parent"] == "agent_root"
    final = json.load(open(os.path.join(folder, "live.json"), encoding="utf-8"))
    assert final.get("ended")


def test_pause_holds_until_resume(tmp_path):
    folder = str(tmp_path / "control")

    async def main():
        co = await _graph()
        ok, _ = await control.apply(co, {"op": "pause"})
        paused = co.operator_paused
        ok2, _ = await control.apply(co, {"op": "resume"})
        return ok and ok2, paused, co.operator_paused

    both, paused, after = asyncio.run(main())
    assert both and paused and not after
    assert not os.path.exists(folder)


def test_no_control_dir_means_no_watcher(monkeypatch):
    monkeypatch.delenv("EVA_CONTROL_DIR", raising=False)
    assert control.control_dir() is None
    monkeypatch.setenv("EVA_CONTROL_DIR", "/x/control")
    assert control.control_dir() == "/x/control"
