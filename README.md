# EVA

A bug bounty harness for programs that have confirmed you may test them, and for local labs.
Deterministic code owns scope, evidence, budgets and pass/fail. Model agents only decide where to
look and what a result means. A human (you) reviews and submits everything; EVA never submits.

Status: **Phases 1 to 13 built.** EVA's agent team (`eva_core/`) runs its agents, browser,
terminal, Python and proxy tools in a sandbox whose only way out is EVA's scope gateway. Around it
EVA keeps scope, approvals, the go step, test accounts, evidence, validators, cold review and
memory. The code-first hunters still run with `--engine classic`. Phase 13 added a web dashboard
and the measuring described below. Real providers (Claude, DeepSeek, GLM) are wired in but have
not been called with a real key yet, and no real agent scan against a live program has run yet
(see `VERIFICATION.md`).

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
`programs\eval-idor-lab\runs\<run>\`. With the Demo provider in `deep` mode it finds all nine seeded bugs and
rejects every trap.

| mode | hunters | share of the scope.yaml budget |
|---|---|---|
| `quick` | access control (IDOR, BOLA, BFLA) | about a third |
| `standard` | access control, exposure (private data without a login), reflection (reflected XSS) | about two thirds |
| `deep` | those three plus open redirect, CORS and injection (SSTI, boolean SQL injection) | all of it |

A mode only picks hunters and a share of the budget; `scope.yaml` stays the ceiling. If the
program does not accept some bug classes, list them under `excluded_bug_classes:` in `scope.yaml`
(for example `[open_redirect, cors]`): hunters for only those classes are skipped and no
candidate of an excluded class is accepted. Hunters run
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

## Set up a real program on Windows

Labs are only the test suite. A real program goes like this, from the repo folder in PowerShell.

1. **Read the program's policy** and check it allows automated and AI-assisted testing. If it
   does not, stop here: EVA refuses to start without both.
2. **Make the program folder and fill in scope.yaml.** `examples\program-scope.example.yaml` is a
   full, commented example (made-up hosts).

```powershell
.\.venv\Scripts\python.exe -m eva init my-program
notepad programs\my-program\scope.yaml
.\.venv\Scripts\python.exe -m eva check-scope my-program
```

   What goes in scope.yaml, all enforced in code by the gateway:
   - `hosts` and `paths` (in scope), `out_of_scope` (checked first: it beats any wildcard),
     `third_party` (SSO, CDN, storage: `deny` or `read`).
   - `methods`, `rate_limit` (per host), `user_agent` and `required_headers` the program asks for.
   - `rules`: the program's rules in your words, shown to every agent.
   - `test_accounts`: `create_allowed: false` unless the program allows sign-ups. With it on,
     EVA makes at most `max_accounts`, logs each in the evidence store (`eva accounts my-program`)
     and keeps passwords and tokens in `sessions\` only. Email is either your platform alias
     (`yourhandle+{tag}@wearehackerone.com` or the Bugcrowd one, read from your inbox over IMAP
     with the login in `.env`) or a mail.tm-style temp-mail API, whichever the rules allow.
   - `approval`: how long a request waits for you, and `auto_approve` rules for a POST/PUT/PATCH
     path with a use limit. DELETE is never auto-approved.
   - `session_health`: a page only a logged-in user sees; checked before every hunt.
3. **Log in your two test accounts** (attacker and victim), or let EVA make them if the program
   allows it. Manual login: copy the session header from your browser's dev tools.

```powershell
.\.venv\Scripts\python.exe -m eva session my-program attacker   # hidden input
.\.venv\Scripts\python.exe -m eva session my-program victim
```

4. **Pass the lab eval once** (`scripts\eval.ps1`). The go step refuses until it has passed.
5. **Prepare and give your go.** This prints what the run will touch and sends nothing, then asks
   you to type the program name. The go is tied to this exact scope.yaml; edit the file and you
   must give it again. Without a go the gateway refuses every public address.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\golive.ps1 -Program my-program
```

6. **Run the scan in the sandbox, and keep a second window for approvals.** Every POST, PUT,
   PATCH and DELETE (sign-ups, logins, form posts, GraphQL) waits until you type yes for that
   exact request; a changed body needs a new yes, and each yes is good once.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\scan.ps1 -Program my-program -Mode standard
powershell -ExecutionPolicy Bypass -File scripts\approve.ps1 -Program my-program   # second window
.\.venv\Scripts\python.exe -m eva review my-program
.\.venv\Scripts\python.exe -m eva view my-program
```

7. **Optional: build the knowledge base** (needs Git for Windows). It is reference only, never
   evidence. See "Knowledge base" below.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\kb.ps1 -Import
```

Other rules that still hold:
- Sessions and test-account secrets live only in `sessions\` (gitignored), only the gateway reads
  them, and their values are masked in evidence, logs, events and memory. Agents and the browser
  see placeholders (`EVASECRET_...`); the gateway puts the real value back only on in-scope hosts.
- Keys: copy `.env.example` to `.env` and `providers.example.yaml` to `providers.yaml`, then fill
  them in yourself. Never paste a key into a chat. In the sandbox only the gateway reads them.
- Failover happens only on an outage (5xx or timeout), only to a provider you listed for that role.
  A refusal is logged and shown to you, never routed to another provider.
- Report drafts follow `programs\<name>\report_template.md` if you add one, else the default
  template. Each draft leaves the impact for you to write. EVA never submits.

## The agent team

`eva run <program>` runs EVA's agent team against one program, inside EVA's gates:

- The agents' sandbox container sits on an internal Docker network whose only exit is the
  gateway's forward proxy (`eva gateway <program> --proxy-port 8081`). Every request, browser
  traffic included, is scope-checked, rate limited, logged as evidence and, for
  POST/PUT/PATCH/DELETE, held for your approval (`eva approve <program>` or the dashboard). HTTPS
  is opened with a CA the gateway makes for that program only, so EVA sees and logs it.
- The agents get a brief written from your `scope.yaml` (rules, out of scope, excluded classes,
  approvals, sessions, test accounts) plus your skill pages and EVA's proof standard.
- When the agents finish, `eva import-findings <program>` (run for you) re-checks their findings
  with EVA's validators where a validator covers the class, and files them under `review/` or
  `unproven/`. You review and submit; EVA never submits.
- Your logins (`eva session`) are used through the header `X-Eva-Session: <label>`; the agents
  never see the real tokens.
- Test accounts: where `scope.yaml` allows account creation, the agents ask the gateway at
  `http://eva-gateway.accounts/` for a temp-mail account. The password, codes and mail links come
  back as placeholders that only work through the gateway, the cap in
  `test_accounts.max_accounts` holds, and each account is logged in `evidence.db`.
- Your skill zip: `eva skills "skills newhackbot.zip"` turns the zip's skill pages into agent
  skills (122 pages with your current zip); `eva skills` with no zip lists what the agents load.
- Agent options go after `--`, for example `eva run <program> -- --scan-mode deep`.
  `--plan-only` prints the plan and starts nothing.
- Telemetry and self-update are off.

## Browser

The engine image includes Playwright's Chromium (build with `EVA_BROWSER=0` to leave it out).
Every request the page makes, scripts and XHR included, is handed to the scope gateway, which
applies the same scope, rate limit, approval and evidence rules as `http_request`. Service workers,
WebSockets, downloads, images, fonts and media are blocked. The account-setup agent uses it for
sign-up and login; hunters use it to read logged-in pages.

## Run it nonstop on a Linux VPS

`deploy/eva-vps.sh up <program>` starts one program as three containers: the gateway, the agent
runner (or the code-first hunters with `EVA_ENGINE=classic`) and the agents' sandbox, which the runner
starts on the program's internal network. The service restarts after a crash, waits instead of
retrying when only you can fix something (no go, re-login needed, a refusal, a spend cap),
stops cleanly, removes leftover sandboxes, caps logs, memory, CPU and processes, and reports
health (`deploy/eva-vps.sh status <program>`). `deploy/eva@.service` runs it under systemd.
Steps and VPS size: `deploy/VPS.md`.
Before each run it removes old agent run folders (keeps the newest `EVA_KEEP_RUNS`, 10 by
default) and waits instead of starting a scan when free disk drops under `EVA_MIN_FREE_GB` (5 by
default). `deploy/eva-vps.sh prune` clears unused Docker images and build cache; run it weekly
from cron (see `deploy/VPS.md`, Disk).

## Knowledge base

`eva kb import` clones the sources below at pinned commits, checks each licence file, and builds
`kb\index.db` (SQLite full-text search, about 80 MB). It runs on your machine and is never
committed (`kb/` is gitignored). The agents reach it through the gateway at
`http://eva-gateway.kb/` (see "RAG" in the Phase 14 section). Everything in it is marked
reference only and untrusted, and never goes into memory or evidence.

| Source | Licence | Default | What (entries in a full build on 2026-12-15) |
|---|---|---|---|
| Devox knowledge base (fatkz/devox) | MIT (the extractions) | yes | 28,233: 15,052 HackerOne report summaries (root cause, preconditions, how it was found, proof, when it is not a bug) and 13,068 GitHub advisories (CC BY 4.0), 112 WSTG notes |
| reddelexc/hackerone-reports | none: facts only | yes (`--licensed-only` leaves it out) | 15,316 disclosed HackerOne reports: title, program, weakness, upvotes and link |
| OWASP Cheat Sheet Series | CC BY-SA 4.0 | yes | 2,367 guidance sections, attribution kept |
| OWASP Web Security Testing Guide | CC BY-SA 4.0 | yes | 1,139 sections of chapters 5 to 17 |
| PayloadsAllTheThings | MIT | yes | 998 payload and filter/WAF bypass sections |
| EVA agent skill pages | Apache-2.0 | yes | 1,185 sections |
| Awesome bug bounty writeups, bug-bounty-reference | none: facts only | yes (`--licensed-only` leaves them out) | 801 writeup titles, authors and links, by bug class |
| your own skill zip | yours | `--skills-zip PATH` | the `.md` pages of your zip, read from the zip itself |

Total 50,039 entries: 30,368 reports, 13,068 advisories, 3,619 guidance, 1,343 technique,
840 payload and 801 writeup entries. Disclosed reports and writeups per bug class include XSS
5,740, auth and session 4,897, information disclosure 2,964, broken function-level access 1,851,
command injection and RCE 1,455, business logic 1,273, CSRF 1,194, IDOR/BOLA 915, SSRF 807,
SQL injection 793, account takeover 766, open redirect 744, path traversal 637, request
smuggling 425, OAuth 409, WAF bypass 404, DOM XSS 356, 2FA/MFA bypass 302, race conditions 221,
GraphQL 200 (`eva kb stats` shows your build).

What is not in it, and why:

- The full text of HackerOne reports. HackerOne's terms do not give an open licence, so EVA keeps
  facts and the link from the report index, and Devox's own summaries (MIT) of those reports.
  Devox marks the summaries "local reference only": the build happens on your machine, the
  index is never committed or shared, and each entry says so.
- Devox's database is a Git LFS file. `eva kb import` downloads it once from
  media.githubusercontent.com at the pinned commit and refuses it unless its SHA-256 matches the
  pinned one. 433 of its 28,666 extractions have nothing stated or no https link and are left out.
- "Training" here means retrieval, skills and memory. EVA does not fine-tune a model: the agents
  look reports up while they work and learn from the summaries in their context.

Your own skill pack: `eva kb import --only user_skills --skills-zip "skills newhackbot.zip"` (or
`scripts\kb.ps1 -SkillsZip PATH`). Only `.md` pages are read, straight from the zip and one zip
level inside it; nothing is extracted and no script in it is run.

## Command line

```
python -m eva                      terminal UI
python -m eva dashboard [--read-only] [--link]   web dashboard on 127.0.0.1:8765
python -m eva init | check-scope | session | gateway | recon | hunt <program>
python -m eva scan [program] [--target URL] [--mode quick|standard|deep] [-n] [--instruction TEXT]
python -m eva scan --lab [--mode deep] [-n]
python -m eva report <program> [--run RUN_ID]
python -m eva view <program>
python -m eva review | findings | hypotheses | memory <program>
python -m eva measures <program> [--run RUN_ID] [--agents]
python -m eva evidence <program> get <id> | search <text> | diff <id> <id> | har [--run RUN_ID] [--out F]
python -m eva approve <program> [--list | --watch]
python -m eva prepare | go | accounts <program>
python -m eva kb import [--licensed-only] | search TEXT [--class C] [--tech T] | show ID | stats | sources
python -m eva providers
python -m eva run <program> [--plan-only] [--gateway URL] [-- AGENT OPTIONS]
python -m eva import-findings <program>
python -m eva skills [SKILLS_ZIP]
python -m eva serve <program> --engine agents|classic --every 24h | health <program>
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
eva/scope      scope.yaml model, scope gate, rate limiter, egress gateway, provider tunnel,
               approvals, go step, secret vault
eva/evidence   evidence.db (SQLite), IDs ev_000001..., identity diff, HAR export
eva/sessions   session headers by label
eva/providers  providers.yaml, .env, Messages API client, router, spend caps, Demo provider
eva/recon      deterministic recon through the gateway
eva/agents     agent loop, hunters (access control, exposure, reflection, redirect, cors,
               injection) and triager, each with its
               own page; registry of hunters and scan modes; skills/ (short pages a hunter can load)
eva/hunt       orchestrator, hypothesis registry, coverage, validator, gates, memory, budgets,
               measures, run report
eva/review     default report template
eva/eval       seeded IDOR lab, auth lab (sign-up and mail) and the Phase 7 eval
eva/browser    Playwright browser whose every request goes through the gateway
eva/mail       temp-mail and IMAP alias mailboxes, mail digest, test-account book
eva/kb         reference knowledge base: pinned sources, licence checks, importer, RAG retrieval
eva/user_skills  your 122 skills, shipped (pages for the agents and full texts)
eva/agent_skills EVA's own skill pages (eva/...)
eva/playbook   the hunter playbook every agent loads
eva/ui         Textual terminal UI, read-only browser viewer, web dashboard
eva/scan.py    eva scan: program lookup, headless run, exit codes
eva/agentrun.py, agentserve.py, agentskills.py, agentfindings.py, agentmeasure.py
               the agent team: brief, run, service, skills, finding import, measuring
eva/ui/dashboard.py  the web dashboard
eva_core/      the agent team itself (agents, tools, browser, sandbox runtime)
third_party/eva_core/  licence, attribution notice and lock file for eva_core
deploy/       VPS service: compose files, eva-vps.sh, systemd units, VPS.md
sandbox/           Dockerfile, compose (gateway + engine), lab.yml for the sandbox eval
examples/          program-scope.example.yaml
scripts/           Windows PowerShell scripts (ASCII only, parser-checked)
tests/             unittest suites
```

## Phase 12: upgrades for finding real bugs and staying up

- **The agents can search the knowledge base.** Inside the sandbox, `http://eva-gateway.kb/`
  answers through EVA's proxy: `/search?q=&class=&tech=&source=&limit=` and `/entry/<id>`. It is
  read only (anything but GET gets 405), reads the same `kb/index.db` you built with
  `eva kb import`, and every answer is marked reference only and untrusted. EVA's brief tells
  the agents it is there. The VPS gateway mounts `kb/` read only (`EVA_KB_DIR` to move it).
- **Path traversal / file read validator.** An agent finding or a hunter finding titled path traversal, LFI or
  arbitrary file read is now re-checked in code before it reaches review. With GET only, it asks
  for `etc/passwd` (or `windows/win.ini`) in three styles, needs the real file shape (`root:x:0:0:`
  lines or ini sections) that the normal file does not have, then checks a version written
  differently (`etc/./passwd`) also works and a made-up file at the same depth does not. A page
  that always shows sample passwd text, or strips the path, is rejected. Tested against a new lab
  bug and three lab traps.
- **Temp mail falls back to a second service.** `email: {mode: temp_mail, temp_mail_fallback:
  [https://api.mail.gw]}` in scope.yaml: when the first service is down, the next one makes the
  inbox, and the account remembers which service its inbox lives on. Up to three fallbacks, https
  only. All the account gates stay: sign-up must be allowed by the program, per-program cap,
  evidence log.
- **Disk guard on the VPS.** Old agent runs are removed, scans wait when the disk is nearly full,
  and `eva-vps.sh status` shows free disk.

## Phase 13: web dashboard, EVA naming, and a factory that measures itself

### Web dashboard

`eva dashboard` is one page for every program in the folder: each program's service and why it
waits, the go step, the scope in short, runs with a live event feed, agent runs, findings with
their validator verdict and evidence, report drafts waiting for you, test accounts, requests the
gateway refused, model spend against your caps, free disk and the service log.

The one thing it changes is a request the gateway holds for your approval: approve or deny it
there, exactly as `eva approve` does (`--read-only` turns that off). It never starts a run, gives a
go, edits scope, sends anything to a target or a provider, or submits anything.

It listens on 127.0.0.1 only and needs a token (a random one in `.dashboard/token`, mode 600, or
`EVA_DASHBOARD_TOKEN`). On the VPS:

```
sudo deploy/eva-vps.sh dashboard-install     # once: systemd service on 127.0.0.1:8765
deploy/eva-vps.sh dashboard-link             # prints the sign-in link (keep it private)
ssh -N -L 8765:127.0.0.1:8765 you@your-vps   # on your PC, then open the link
```

### Naming

Everything you see says EVA: the commands (`eva run`, `eva skills`, `eva import-findings`,
`--engine agents|classic`), the terminal UI, the dashboard, the logs, the run folders
(`eva_runs/`) and the environment variables (`EVA_*`).

### Practices from running agents at scale

| Practice | In EVA |
|---|---|
| Memory learns only from evidence and can die | Every memory line points to a saved run and a validator verdict with a control. A line now carries its endpoint and bug class, and dies in code when a later run contradicts it: a "this works" line dies when the same endpoint and class come back not confirmed, a "dead end" line dies when they come back confirmed. Ended lines stay in `hunt.db` for the record. |
| The factory measures itself after every run | Every step is counted as target, analysis or paperwork. `eva measures <program>` and the eval show the share that touched the target, model calls, tokens read and the top tools. `eva measures <program> --agents` does the same for an agent-team run. |
| Cost is steps times context | Tool output is cut at `EVA_TOOL_OUTPUT_MAX` characters (12,000) with a note to ask a narrower question. Old tool results are swapped for a one-line stub once there are 8, keeping the newest 4 (`EVA_KEEP_TOOL_RESULTS`); a result the model has not read yet is never cut. Prompt caching is on for Anthropic (`prompt_cache:` in `providers.yaml`), and cache reads and writes are billed at their real rates. |
| A role is a page, and readers stay cold | The triager and a new component-owner reader each have their own page and share nothing with the hunter. The owner judges "bug or intended". A finding is then replayed from a second account (`attacker2` if you have that session) before it is promoted. Set a different model for the owner with an `owner:` role in `providers.yaml`. |
| Code owns no-judgment work | Scope, evidence, pausing, counting, memory death and the promote decision are code. Where to look and what a result means is the model. |

A promoted finding's draft now says, for example: "validator confirmed with controls; triager
says report; replay agrees; owner says bug". If the replay disagrees or the owner is unsure, it
waits for you instead.

### Token use, measured

Lab eval, deep mode, Demo provider (tokens are estimated from message size, so this measures the
harness, not a model):

| | before (no limits) | after (Phase 13 limits) |
|---|---|---|
| bugs found / false alarms / missed | 9 / 0 / 0 | 9 / 0 / 0 |
| steps (share at the target) | 523 (35.9%) | 523 (35.9%) |
| model calls | 155 | 155 |
| tokens read as context | 853,358 | 680,738 (20% less) |
| average / largest context per call | 5,506 / 17,685 | 4,392 / 13,236 |
| share of reading that was re-reading | 98.1% | 97.6% |

Prompt caching does not show here, because the Demo provider has no cache. With Claude, the
repeated part of each call is billed at a tenth of the input price once cached. The agent team
also has its own caching, context compaction and output caps.

## Phase 14: your skills built in, a hunter playbook, RAG over 50,000 entries

### Your skills ship with EVA

The 122 bug bounty and pentest skills from your skills repo (`skills newhackbot.zip`) are now
part of EVA in `eva/user_skills/`, so a fresh install has them with no import step. 53 long
pages are cut at 24,000 characters for the prompt, and their full text goes into the sandbox
at `/workspace/eva-skills/<name>.md`. `eva skills <zip>` still works and, when you run it, your
import in `kb/` replaces the shipped copy.

Every run upgrades them (`programs/<p>/agents/skills-run/`, rebuilt each run, never edited by
hand): each page gets an "EVA additions" part with its bug classes (119 of 122 pages matched
one), the EVA pages to load with it, the proof it needs, and the most upvoted disclosed reports
for those classes from your knowledge base, by kb id so the agent can read them.

Six new EVA skill pages fill the gaps for a P1 harness: `eva/auth_matrix` (unauth, attacker,
victim; 2FA, reset, session, OAuth), `eva/cross_tenant_bola`, `eva/mass_assignment` (writes
need approval), `eva/dom_xss_proof` (a harmless marker run in the sandbox browser),
`eva/waf_403_bypass` (only the target's own WAF or 403, never EVA's gateway) and
`eva/js_batch_mining`.

### The hunter playbook

`eva/playbook/hunter.md` is EVA's default prompt for every agent, loaded in the cached part of
each agent's prompt with `eva/proof_standard`: start from where earlier runs stopped, map the
surface and mine every JS file, unauthenticated then two accounts, the P1 classes in order
(access control, auth and 2FA, business logic, DOM XSS, injection and SSRF, mass assignment),
read responses against a baseline, get past the target's own filters, chain, validate like a
triager, report with proof, leave notes, check what was missed. It keeps EVA's rules: the gateway
enforces scope, state-changing requests wait for your approval, a refusal is final. Your two
example prompts were design input only; nothing from them was copied.

To change it for one program, copy it to `programs/<p>/playbook.md` and edit; that program's
runs use yours. Storage limits are settings, not prompt rules (below).

### Where earlier runs stopped

Each run's brief now ends with what earlier runs left in `hunt.db`: findings already raised
(not to be reported again), memory lines still in force, and surface already covered. It is
capped at 8,000 characters and marked as unverified notes.

### RAG for the agents (ideas from Devox)

Devox (fatkz/devox, MIT) showed that a harness grounds its findings better when agents look up
past reports in small cards first and read only the ones that fit. EVA now works that way:

- `GET /search?q=&class=&tech=&kind=` gives up to 8 short cards (about 280 characters each),
  ranked by full-text score plus bug class, tech and title match, with at most two chunks of one
  document and one card per report URL. Bug class names take aliases (`bola`, `lfi`, `rce`,
  `2fa`, `cross_tenant`, ...).
- `GET /read/<id>?focus=WORDS` gives one entry (4,000 characters at most) around those words.
- `GET /top?class=` gives the most upvoted disclosed reports for a class.
- The same lookup twice returns the ids already given; lookups per gateway are capped
  (`EVA_KB_MAX_CALLS` 600, `EVA_KB_MAX_BYTES` 3,000,000). Every lookup is logged in
  `programs/<p>/agents/kb-log.jsonl`.
- `eva measures <p> --agents` now has a `kb` part, like Devox's grounding measure: lookups,
  entries read, reports that name a kb id, and how many of those ids were read first.

No embeddings model or new dependency: SQLite FTS5 with BM25 and EVA's bug-class taxonomy, which
gained `dom_xss` and `mfa_bypass` and synonyms per class.

### Scopes from the dashboard

The dashboard can now add a program (`Add a program`) and edit a program's scope (`Edit scope`).
Saving checks the file the same way `eva prepare` does (it must allow automation and AI testing,
and name the same program), keeps the old copy in `scope-history/`, and writes atomically. A go
belongs to one scope.yaml, so after an edit runs wait until you read `eva prepare` and give
`eva go` again in a terminal; the dashboard never gives a go or starts a run. `--read-only`
turns the editor off.

### Disk guards for several drives

`EVA_DISK_GUARDS="C:\=3;D:\=2;E:\=2"` (path=GB, separated by `;`) adds drives to watch beside
`EVA_MIN_FREE_GB`. When one is low EVA removes its own older run folders (keeping the newest)
and checks again; if still low, scans wait and the service says which drive. It deletes nothing
else. A drive that does not exist is skipped.

## Licence

EVA's agent team (`eva_core/`) is built on Strix 1.8.1 (Apache-2.0). That licence requires the
`LICENSE` file, `third_party/eva_core/NOTICE.md` (credit and the list of changed files) and this
line to stay.
