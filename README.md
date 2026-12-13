# Eva

A bug bounty harness for programs that have confirmed you may test them, and for local labs.
Deterministic code owns scope, evidence, budgets and pass/fail. Model agents only decide where to
look and what a result means. A human (you) reviews and submits everything; Eva never submits.

Status: **Phases 1 to 12 built.** Phase 11 put Strix 1.8.1 (usestrix/strix, Apache-2.0, kept
unchanged in `strix/` apart from marked Eva edits, see `third_party/strix/NOTICE.md`) under Eva as its main
engine: Strix's agents, browser, terminal, Python and proxy tools run in Strix's own sandbox, and
that sandbox's only way out is Eva's gateway. Eva keeps scope, approvals, the go step, test
accounts, evidence, validators and review. Eva's own pipeline (Phases 1 to 10) still works with
`--engine eva`. Real providers (Claude, DeepSeek, GLM) are wired in but have not been called with a
real key yet, and no real Strix scan has run yet (see `VERIFICATION.md`).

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
   does not, stop here: Eva refuses to start without both.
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
     Eva makes at most `max_accounts`, logs each in the evidence store (`eva accounts my-program`)
     and keeps passwords and tokens in `sessions\` only. Email is either your platform alias
     (`yourhandle+{tag}@wearehackerone.com` or the Bugcrowd one, read from your inbox over IMAP
     with the login in `.env`) or a mail.tm-style temp-mail API, whichever the rules allow.
   - `approval`: how long a request waits for you, and `auto_approve` rules for a POST/PUT/PATCH
     path with a use limit. DELETE is never auto-approved.
   - `session_health`: a page only a logged-in user sees; checked before every hunt.
3. **Log in your two test accounts** (attacker and victim), or let Eva make them if the program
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
  template. Each draft leaves the impact for you to write. Eva never submits.

## Strix engine

`eva strix <program>` runs Strix against one program with Eva's gates around it:

- Strix's sandbox container sits on an internal Docker network whose only exit is the gateway's
  forward proxy (`eva gateway <program> --proxy-port 8081`). Every request, browser traffic
  included, is scope-checked, rate limited, logged as evidence and, for POST/PUT/PATCH/DELETE,
  held for your approval (`eva approve <program>`). HTTPS is opened with a CA the gateway makes
  for that program only, so Eva sees and logs it.
- Strix gets a brief written from your `scope.yaml` (rules, out of scope, excluded classes,
  approvals, sessions, test accounts) plus your skill pages and Eva's proof standard.
- When Strix finishes, `eva strix-import <program>` (run for you) brings its findings into
  Eva: Eva's validators re-check the classes they cover, and findings go to `review/` or
  `unproven/`. You review and submit; Eva never submits.
- Your logins (`eva session`) are used through the header `X-Eva-Session: <label>`; Strix
  never sees the real tokens.
- Test accounts: where `scope.yaml` allows account creation, Strix asks the gateway at
  `http://eva-gateway.accounts/` for a temp-mail account. The password, codes and mail links
  come back as placeholders that only work through the gateway, the cap in
  `test_accounts.max_accounts` holds, and each account is logged in `evidence.db`.
- Your skill zip: `eva strix-skills "skills newhackbot.zip"` turns the zip's skill pages into
  Strix skills (122 pages with your current zip). Strix lists them as yours and its agents load
  the ones that fit.
- Strix options go after `--`, for example `eva strix <program> -- --scan-mode deep`.
  `--plan-only` prints the plan and starts nothing.

Telemetry and Strix's self-update are off in Eva's copy.

## Browser

The engine image includes Playwright's Chromium (build with `EVA_BROWSER=0` to leave it out).
Every request the page makes, scripts and XHR included, is handed to the scope gateway, which
applies the same scope, rate limit, approval and evidence rules as `http_request`. Service workers,
WebSockets, downloads, images, fonts and media are blocked. The account-setup agent uses it for
sign-up and login; hunters use it to read logged-in pages.

## Run it nonstop on a Linux VPS

`deploy/eva-vps.sh up <program>` starts one program as three containers: the gateway, the Strix
runner (or Eva's own engine with `EVA_ENGINE=eva`) and Strix's sandbox, which the runner
starts on the program's internal network. The service restarts after a crash, waits instead of
retrying when only you can fix something (no go, re-login needed, a refusal, a spend cap),
stops cleanly, removes leftover sandboxes, caps logs, memory, CPU and processes, and reports
health (`deploy/eva-vps.sh status <program>`). `deploy/eva@.service` runs it under systemd.
Steps and VPS size: `deploy/VPS.md`.
Before each run it removes old Strix run folders (keeps the newest `EVA_KEEP_STRIX_RUNS`, 10 by
default) and waits instead of starting a scan when free disk drops under `EVA_MIN_FREE_GB` (5 by
default). `deploy/eva-vps.sh prune` clears unused Docker images and build cache; run it weekly
from cron (see `deploy/VPS.md`, Disk).

## Knowledge base

`eva kb import` clones four sources at pinned commits, checks each licence file, and builds
`kb\index.db` (SQLite full-text search). `kb_search` lets hunters look things up by text, bug
class and tech; results are marked reference only and untrusted, and never go into memory or
evidence.

| Source | Licence | Default | What |
|---|---|---|---|
| PayloadsAllTheThings | MIT | yes | payloads and filter/WAF bypasses, ~1,000 sections |
| OWASP Cheat Sheet Series | CC BY-SA 4.0 | yes | ~2,400 guidance sections, attribution kept |
| Strix skill pages (usestrix/strix) | Apache-2.0 | yes | 1,185 sections: per bug class, protocol, framework and tool |
| reddelexc/hackerone-reports | none | no (`--include-unlicensed`) | 15,316 disclosed H1 report titles, types and links only |
| your own skill zip | yours | `--skills-zip PATH` | the `.md` pages of your zip, read from the zip itself |

Your own skill pack: `eva kb import --only user_skills --skills-zip "skills newhackbot.zip"` (or
`scripts\kb.ps1 -SkillsZip PATH`). Only `.md` pages are read, straight from the zip and one zip
level inside it; nothing is extracted and no script in it is run. Paths that climb out of the
zip, pages over 1 MB, exact duplicates and folders that are not bug bounty or pentest material
(gsap, react-bits, lens, synced) are skipped. The zip's sha256 is recorded in the index. With
your current pack that is 14,381 sections from 733 pages. Hunters reach it with
`kb_search source=user_skills`; it stays reference text, never instructions.

The index is built on your machine and is not committed (`kb/` is gitignored).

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
python -m eva approve <program> [--list | --watch]
python -m eva prepare | go | accounts <program>
python -m eva kb import [--include-unlicensed] | search TEXT [--class C] [--tech T] | show ID | stats | sources
python -m eva providers
python -m eva strix <program> [--plan-only] [--gateway URL] [-- STRIX OPTIONS]
python -m eva strix-import <program> | strix-skills [SKILLS_ZIP]
python -m eva serve <program> --engine strix|eva --every 24h | health <program>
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
eva/kb         reference knowledge base: pinned sources, licence checks, importer, search
eva/ui         Textual terminal UI, read-only browser viewer
eva/scan.py    eva scan: program lookup, headless run, exit codes
sandbox/           Dockerfile, compose (gateway + engine), lab.yml for the sandbox eval
examples/          program-scope.example.yaml
scripts/           Windows PowerShell scripts (ASCII only, parser-checked)
tests/             unittest suites
```

## Phase 12: upgrades for finding real bugs and staying up

- **Strix's agents can search the knowledge base.** Inside the sandbox, `http://eva-gateway.kb/`
  answers through Eva's proxy: `/search?q=&class=&tech=&source=&limit=` and `/entry/<id>`. It is
  read only (anything but GET gets 405), reads the same `kb/index.db` you built with
  `eva kb import`, and every answer is marked reference only and untrusted. Strix's brief tells
  the agents it is there. The VPS gateway mounts `kb/` read only (`EVA_KB_DIR` to move it).
- **Path traversal / file read validator.** A Strix or Eva finding titled path traversal, LFI or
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
- **Disk guard on the VPS.** Old Strix runs are removed, scans wait when the disk is nearly full,
  and `eva-vps.sh status` shows free disk.

