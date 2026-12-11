# hackbot

A bug bounty harness for programs that have confirmed you may test them, and for local labs.
Deterministic code owns scope, evidence, budgets and pass/fail. Model agents (from Phase 2 on)
only decide where to look and what a result means. A human reviews and submits everything;
hackbot never submits.

Status: **Phase 1 of 7.** What exists today is the workspace, `scope.yaml`, the egress gateway
(scope gate, per-host rate limit, redirect policy), `evidence.db` with redaction on write, the step
counter, and the sandbox that makes the gateway the only network exit. There is no agent, no
model provider and no terminal UI yet. See `VERIFICATION.md` for what is tested and what is not.

## Windows setup

1. **Python 3.12 or newer** from python.org (tick "Add python.exe to PATH"; the `py` launcher is used).
2. **Docker Desktop** (needed for the sandbox and the bypass test):
   1. Open PowerShell as Administrator and run `wsl --install`, then restart Windows.
   2. Download Docker Desktop for Windows from docker.com and run the installer.
      Keep "Use WSL 2 instead of Hyper-V" ticked.
   3. Start Docker Desktop once and accept its terms yourself.
   4. In a new PowerShell window, `docker version` should show both Client and Server.
3. From the repo folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
powershell -ExecutionPolicy Bypass -File scripts\test.ps1
```

`test.ps1` runs the PowerShell parser check and every test, and saves the raw output to
`test-output-windows.txt`. Without Docker the bypass test is reported as skipped, not passed.

## A program

```powershell
.\.venv\Scripts\python.exe -m hackbot init my-lab
notepad programs\my-lab\scope.yaml
.\.venv\Scripts\python.exe -m hackbot check-scope my-lab
powershell -ExecutionPolicy Bypass -File scripts\gateway.ps1 -Program my-lab
```

The `scope.yaml` template refuses to load until you set `automation_allowed: true` and
`ai_testing_allowed: true`, which you should only do when the program's rules allow it.

Sessions: log in yourself with your own two test accounts and save the headers as
`programs\<name>\sessions\attacker.json` and `victim.json`, for example
`{"headers": {"Authorization": "Bearer ...", "Cookie": "sid=..."}}`. The `sessions` folder is
gitignored and its values are masked in evidence and logs. The session health check before
every hunt arrives with the hunter in Phase 4.

Keys: model API keys go in `.env` from Phase 2 on (`.env.example` will be committed, `.env` is
gitignored). Never paste a key into a chat.

## Layout

```
hackbot/core       redaction, redacting logger, step counter
hackbot/scope      scope.yaml model, scope gate, rate limiter, egress gateway
hackbot/evidence   evidence.db (SQLite), IDs ev_000001...
hackbot/sessions   session headers by label
sandbox/           Dockerfile and compose file (gateway + engine networks)
scripts/           Windows PowerShell scripts (ASCII only, parser-checked)
tests/             unittest suites, lab server, sandbox probe
programs/          one folder per program (gitignored runtime data)
```
