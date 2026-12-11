# hackbot

A bug bounty harness for programs that have confirmed you may test them, and for local labs.
Deterministic code owns scope, evidence, budgets and pass/fail. Model agents only decide where to
look and what a result means. A human (you) reviews and submits everything; hackbot never submits.

Status: **Phases 1 to 7 built.** What runs with no API key today is the whole pipeline on the
offline Demo provider (scripted agents). Real providers (Claude, DeepSeek, GLM) are wired in but
have not been called with a real key yet. See `VERIFICATION.md` for exactly what is tested and what
is not, especially on Windows.

```
you -- terminal UI / command line
          |
   engine container (no network): hunter, validator (code), cold triager, gates, memory
          | only exit
   gateway container: scope gate, rate limit, required headers, sessions, evidence (redacted),
          |           provider tunnel (holds the keys, keeps its own spend ledger)
   target / model provider
```

## Windows setup

1. **Python 3.12 or newer** from python.org (tick "Add python.exe to PATH"; the `py` launcher is used).
2. **Docker Desktop** (needed for the sandbox, real hunts and the sandbox tests):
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
`test-output-windows.txt`. Without Docker the sandbox tests are reported as skipped, not passed.
Use Windows Terminal for the UI; the old console host draws Textual apps poorly.

## Try it first: the eval (local labs only)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind lab              # no Docker needed
powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind lab -Sandbox     # full sandbox path
powershell -ExecutionPolicy Bypass -File scripts\eval.ps1 -Kind juiceshop        # OWASP Juice Shop container
```

Each prints true positives, false positives, missed bugs, steps, tokens and cost. With the Demo
provider the hunter and triager are scripts, so these numbers measure the harness, not a model.
Put real providers in `providers.yaml` and run it again to measure a model.

## The terminal UI

```powershell
powershell -ExecutionPolicy Bypass -File scripts\hackbot.ps1 -Program eval-idor-lab -LocalLab   # a lab
powershell -ExecutionPolicy Bypass -File scripts\hackbot.ps1 -Program my-program -Sandbox       # a real program
```

(For `-LocalLab` on the seeded lab, first run `python -m hackbot.eval.idor_lab` in another window
and `python -m hackbot --root . eval lab --url http://127.0.0.1:8088 --out .` once to create the
program folder.)

A chat-style screen: the run streams into the log, you type at the bottom, the status line shows
the mode, budget use and cost. `shift+tab` switches **PLAN** (shows what `/hunt` would do; nothing is
sent) and **HUNT**. It starts in PLAN. Plain text you type is a note for the hunter's next brief.
Up and down arrows recall earlier input.

| command | what it does |
|---|---|
| `/program [name]` | pick a program, or list them |
| `/scope` | the program's rules |
| `/session` | check both test logins are alive |
| `/hunt` | PLAN: the plan. HUNT: session check, recon, hunter, validator, triager, gates |
| `/pause` `/resume` `/stop` | control a running hunt; nothing new goes out while paused |
| `/hypotheses` | hypothesis, expected signal, what would disprove it |
| `/evidence <id or text>` | one evidence record, or a search |
| `/replay <cand_id>` | run the code validator again (safe methods only) |
| `/review [cand_id]` | report drafts waiting for you |
| `/findings` `/cost` `/budget` | status, false-positive rate, duplicates, cost per confirmed finding |
| `/providers` `/memory` `/notes` `/export` `/target` | |

## A real program

```powershell
.\.venv\Scripts\python.exe -m hackbot init my-program
notepad programs\my-program\scope.yaml        # copy the program's rules; set session_health
notepad programs\my-program\accounts.yaml     # object ids your victim account owns (no tokens)
.\.venv\Scripts\python.exe -m hackbot check-scope my-program
.\.venv\Scripts\python.exe -m hackbot session my-program attacker   # hidden input
.\.venv\Scripts\python.exe -m hackbot session my-program victim
powershell -ExecutionPolicy Bypass -File scripts\hunt.ps1 -Program my-program
.\.venv\Scripts\python.exe -m hackbot review my-program
```

- `scope.yaml` refuses to load until `automation_allowed: true` and `ai_testing_allowed: true`,
  which you set only when the program's rules allow it. It also carries hosts, paths, methods,
  per-host rate limits, required headers, redirect and third-party policy, report channel, rewards,
  the session health check and the run budget.
- Sessions: you log in yourself with two test accounts you own. `hackbot session` reads the headers
  with hidden input. They live only in `sessions\` (gitignored), only the gateway reads them, and
  their values are masked in evidence, logs, events and memory. A dead login stops the hunt with
  "re-login needed" before any model call.
- Keys: copy `.env.example` to `.env` and `providers.example.yaml` to `providers.yaml`, then fill
  them in yourself. Never paste a key into a chat. In the sandbox only the gateway reads them.
- Failover happens only on an outage (5xx or timeout), only to a provider you listed for that role.
  A refusal is logged and shown to you, never routed to another provider.
- Unsafe methods (POST, PUT, PATCH, DELETE) are never sent by the hunter or the validator; a
  candidate whose proof needs one is marked `needs_approval` for you.
- Report drafts follow `programs\<name>\report_template.md` if you add one (your format), else the
  default template. Each draft leaves the impact for you to write.

## Command line

```
python -m hackbot                      terminal UI
python -m hackbot init | check-scope | session | gateway | recon | hunt <program>
python -m hackbot review | findings | hypotheses | measures | memory <program>
python -m hackbot evidence <program> get <id> | search <text>
python -m hackbot providers
python -m hackbot eval lab | juiceshop --url http://127.0.0.1:3000
```

## Layout

```
hackbot/core       redaction, redacting logger, step counter, event bus
hackbot/scope      scope.yaml model, scope gate, rate limiter, egress gateway, provider tunnel
hackbot/evidence   evidence.db (SQLite), IDs ev_000001...
hackbot/sessions   session headers by label
hackbot/providers  providers.yaml, .env, Messages API client, router, spend caps, Demo provider
hackbot/recon      deterministic recon through the gateway
hackbot/agents     agent loop, hunter (access control) and triager, each with its own page
hackbot/hunt       orchestrator, hypothesis registry, validator, gates, memory, budgets, measures
hackbot/review     default report template
hackbot/eval       seeded IDOR lab and the Phase 7 eval
hackbot/ui         Textual terminal UI
sandbox/           Dockerfile, compose (gateway + engine), lab.yml for the sandbox eval
scripts/           Windows PowerShell scripts (ASCII only, parser-checked)
tests/             unittest suites
```
