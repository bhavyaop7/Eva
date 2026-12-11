# Eva

A bug bounty harness for programs that have confirmed you may test them, and for local labs.
Deterministic code owns scope, evidence, budgets and pass/fail. Model agents only decide where to
look and what a result means. A human (you) reviews and submits everything; Eva never submits.

Status: **Phases 1 to 8 built.** Phase 8 added the one-command scan, three hunters, coverage,
a run report, a read-only browser viewer, an identity diff and HAR export. What runs with no API key today is the whole pipeline on the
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

## Try it first: one command on the seeded lab

```powershell
powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Lab                      # terminal UI, deep mode
powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Lab -Mode quick -Headless # plain text + exit code
.\.venv\Scripts\python.exe -m eva view eval-idor-lab                              # browse the report
```

`-Lab` starts the seeded lab on this machine (no Docker) and scans it: session check, recon,
hunters, code validator, cold triager, gates, then `report.md` and `report.html` in
`programs\eval-idor-lab\runs\<run>\`. With the Demo provider it finds all five seeded bugs and
rejects the five traps.

| mode | hunters | share of the scope.yaml budget |
|---|---|---|
| `quick` | access control (IDOR, BOLA, BFLA) | about a third |
| `standard` | access control, exposure (private data without a login), reflection (reflected XSS) | about two thirds |
| `deep` | the same three | all of it |

A mode only picks hunters and a share of the budget; `scope.yaml` stays the ceiling. Hunters run
one after another and split the run's model calls. `-Headless` exit codes: 0 finished with nothing
promoted, 1 findings waiting for your review, 2 refused before starting, 3 the run did not finish.
`-Instruction "text"` adds a note to each hunter's brief; it cannot change scope, budgets or gates.

`eva view` serves a read-only page on 127.0.0.1 only. It prints one link with a random token;
without it every page answers 403. It only answers GET and sends nothing anywhere.

## The eval (local labs only)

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
powershell -ExecutionPolicy Bypass -File scripts\eva.ps1 -Program eval-idor-lab -LocalLab   # a lab
powershell -ExecutionPolicy Bypass -File scripts\eva.ps1 -Program my-program -Sandbox       # a real program
```

(For `-LocalLab` on the seeded lab, first run `python -m eva.eval.idor_lab` in another window
and `python -m eva --root . eval lab --url http://127.0.0.1:8088 --out .` once to create the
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
| `/mode [quick\|standard\|deep\|default]` | which hunters run and their share of the budget |
| `/agents` `/coverage` `/report` | the hunters, what the last run looked at, where its report is |
| `/providers` `/memory` `/notes` `/export` `/target` | |

## A real program

```powershell
.\.venv\Scripts\python.exe -m eva init my-program
notepad programs\my-program\scope.yaml        # copy the program's rules; set session_health
notepad programs\my-program\accounts.yaml     # object ids your victim account owns (no tokens)
.\.venv\Scripts\python.exe -m eva check-scope my-program
.\.venv\Scripts\python.exe -m eva session my-program attacker   # hidden input
.\.venv\Scripts\python.exe -m eva session my-program victim
powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Program my-program -Mode standard
.\.venv\Scripts\python.exe -m eva review my-program
.\.venv\Scripts\python.exe -m eva view my-program
```

- `scope.yaml` refuses to load until `automation_allowed: true` and `ai_testing_allowed: true`,
  which you set only when the program's rules allow it. It also carries hosts, paths, methods,
  per-host rate limits, required headers, redirect and third-party policy, report channel, rewards,
  the session health check and the run budget.
- Sessions: you log in yourself with two test accounts you own. `eva session` reads the headers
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
python -m eva                      terminal UI
python -m eva init | check-scope | session | gateway | recon | hunt <program>
python -m eva scan [program] [--target URL] [--mode quick|standard|deep] [-n] [--instruction TEXT]
python -m eva scan --lab [--mode deep] [-n]
python -m eva report <program> [--run RUN_ID]
python -m eva view <program>
python -m eva review | findings | hypotheses | measures | memory <program>
python -m eva evidence <program> get <id> | search <text> | diff <id> <id> | har [--run RUN_ID] [--out F]
python -m eva providers
python -m eva eval lab [--mode M] | juiceshop --url http://127.0.0.1:3000
```

`eva scan --target URL` with no program uses the one program whose `scope.yaml` allows that
host, and refuses if none or several do. It never writes a scope for you.
`evidence diff` compares two evidence records (status, content type, which JSON fields differ);
it gives no verdict. `evidence har` exports evidence as a HAR file for Burp or your browser's
dev tools; bodies and headers are the stored, already-masked copies.

```
```

## Layout

```
eva/core       redaction, redacting logger, step counter, event bus
eva/scope      scope.yaml model, scope gate, rate limiter, egress gateway, provider tunnel
eva/evidence   evidence.db (SQLite), IDs ev_000001..., identity diff, HAR export
eva/sessions   session headers by label
eva/providers  providers.yaml, .env, Messages API client, router, spend caps, Demo provider
eva/recon      deterministic recon through the gateway
eva/agents     agent loop, hunters (access control, exposure, reflection) and triager, each with its
               own page; registry of hunters and scan modes; skills/ (short pages a hunter can load)
eva/hunt       orchestrator, hypothesis registry, coverage, validator, gates, memory, budgets,
               measures, run report
eva/review     default report template
eva/eval       seeded IDOR lab and the Phase 7 eval
eva/ui         Textual terminal UI, read-only browser viewer
eva/scan.py    eva scan: program lookup, headless run, exit codes
sandbox/           Dockerfile, compose (gateway + engine), lab.yml for the sandbox eval
scripts/           Windows PowerShell scripts (ASCII only, parser-checked)
tests/             unittest suites
```
