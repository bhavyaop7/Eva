# VERIFICATION

One section per phase: what was tested, exact commands, exact results, and what is still untested.

## Phase 1: workspace, scope.yaml, egress gateway, evidence.db, step counter

Run on 2026-12-11 in a Linux cloud container (Python 3.13.18, Docker Engine 29.10.1).
Not yet run on Windows. Full raw output: `test-outputs/test-output-phase1-linux.txt`.

### Commands

```
EVA_SKIP_BUILD=1 python3 -m unittest discover -s tests -t tests -v
docker run --rm -v <repo>:/repo:ro mcr.microsoft.com/powershell:latest pwsh -NoProfile -File /repo/scripts/check_ps.ps1
```

(The unittest run was started from /tmp with absolute paths, because the shared folder's working
directory can vanish under docker compose there.)

### Results

- `Ran 58 tests in 53.785s` / `OK`, exit 0.
- PowerShell parser check: `all 4 script files ok`, exit 0.

### Acceptance tests from the plan

| Test | Where | Result |
|---|---|---|
| Out-of-scope request blocked | test_phase1_gateway.OutOfScope (host, port, other hostname for same server, denied path and method), lab server hit counter stays 0; test_phase1_scope.Gate | pass |
| Direct-egress bypass blocked | test_phase1_bypass.Bypass.test_engine_cannot_bypass_gateway: 11 probe checks inside the engine container; evil server hits 0, lab hits 1 (the one gateway request) | pass |
| The bypass test can fail | test_phase1_bypass.Bypass.test_probe_catches_a_planted_bypass: the same probe on the egress network exits 1 with 4 checks flagged | pass |
| Redaction works | test_phase1_evidence.RedactorRules, Evidence.test_secret_not_in_db_file, Logger.test_logger_masks_key_shaped_strings, test_phase1_gateway.Redaction.test_secrets_never_reach_disk (greps every file in the program folder except sessions/ for the fake tokens) | pass |
| Evidence ID round-trips | Evidence.test_ids_sequential_and_round_trip, Evidence.test_survives_reopen, HttpInterface.test_evidence_round_trip_over_http | pass |
| Program rules refuse to start | ProgramRules: automation or AI testing not allowed or missing, unknown keys, redirects.follow true, template from init | pass |
| Per-host rate limit | RateLimit: 20 requests at 1 rps took 19.00s; 3 to another host took 2.00s | pass |
| Step counter | Steps.test_counts_by_kind_and_provider | pass |
| .ps1/.bat ASCII and real parser | test_phase1_scripts (ASCII) and check_ps.ps1 under pwsh; a planted script with an em dash and a broken `if` was caught (3 non-ASCII bytes, 3 parse errors, exit 1) | pass |

### Self-check (Prompt 3) findings, fixed and re-run

1. Encoded or disguised paths could slip past deny rules (`/%61dmin`, `//admin`, `/./admin`,
   `/ADMIN`, double-encoded `..`). Paths are now percent-decoded up to 3 rounds and normalised;
   deny rules check raw and normalised paths ignoring case. Tests: Gate.test_encoded_and_disguised_paths_cannot_dodge_deny_rules, Gate.test_encoded_paths_cannot_escape_allow_list.
2. A caller header with a line break raised an uncaught error instead of a clean refusal.
   Now refused before anything is sent. Test: Sending.test_header_line_breaks_refused.
3. Placeholder scan: the only placeholder is the `engine` service in sandbox/docker-compose.yml,
   labelled as such (it prints "engine placeholder: the agent engine arrives in Phase 2").
   (Resolved later: the engine service now runs the real engine; see Phase 7.)

### Not tested, or not finished

- **Windows.** Nothing has run on Windows yet. Docker Desktop with WSL2 networking may differ from
  the Linux Docker used here; the bypass test must be re-run there (`scripts\test.ps1`).
- **sandbox/Dockerfile as written.** This cloud machine's TLS proxy broke `pip install` inside
  the build, so the image used here was built from a copy of the Dockerfile with the proxy's CA
  added. The repo Dockerfile itself has not been built successfully yet.
- **setup.ps1, test.ps1, gateway.ps1 were parsed, not run.** They need a Windows run.
- **HTTPS to a real certificate** through the gateway (`_PinnedHTTPS`) is not tested; all tests
  use plain HTTP to local lab servers.
- **Approval channel.** Every method other than GET, HEAD and OPTIONS needs approval whatever
  scope.yaml says, and in Phase 1 these are refused outright, because there is no way to ask yet.
- **Provider tunnel.** CONNECT is refused; the engine cannot reach a model API until Phase 2.
  (Resolved later: the gateway's provider tunnel is tested in Phase 2 and Phase 7 below.)
- **Session health check** before a hunt arrives with the hunter in Phase 4.
  (Resolved later: tested in Phase 4 below.)
- **Third-party DNS.** A third-party host with policy `read` is resolved and checked for private
  addresses like any host, but there is no check that a scope host's DNS points into a third party.
- Deviation from the Phase 0 plan: one `sandbox/Dockerfile` for both containers instead of
  separate gateway and engine Dockerfiles; compose decides what each container can reach.

## Phases 2 to 7, sandbox and TUI

Run on 2026-12-11 in a Linux cloud container (Python 3.13.18, Docker Engine 29.10.1), from a
fresh copy of the repo in a fresh virtual environment (PyYAML 6.0.4, textual 8.2.8), with the
sandbox image rebuilt with `--no-cache` from that copy. **Not yet run on Windows.**

Full raw output of every test, Phase 1 included: `test-outputs/test-output-phases1-7-linux.txt`.
Raw eval output: `eval-results/eval-lab-output.txt`, `eval-results/eval-juiceshop-output.txt`.
Raw PowerShell parser output: `eval-results/powershell-parser-check.txt`.

### Commands

```
# all 127 tests (Phase 1 to 7, sandbox, TUI); ResourceWarnings switched on
EVA_SKIP_BUILD=1 python -W always::ResourceWarning -m unittest discover -s tests -t tests -v

# evals (offline Demo provider, no key)
python -m eva eval lab --out <dir>
python -m eva eval juiceshop --url http://127.0.0.1:3000 --out <dir>   # Juice Shop in Docker on loopback

# PowerShell: ASCII check and the real parser
docker run --rm -v <repo>:/repo:ro mcr.microsoft.com/powershell:latest pwsh -NoProfile -File /repo/scripts/check_ps.ps1
```

`EVA_SKIP_BUILD=1` means the tests reuse an image built beforehand. In this cloud machine the
image had to be built from a copy of `sandbox/Dockerfile` with the machine's TLS proxy CA added
(same as Phase 1). The repo Dockerfile itself has still not been built here.

### Results

```
Ran 127 tests in 144.361s

OK
```

ResourceWarning lines in the output: 0. Tests per file: phase1 58 (bypass 2, evidence 9,
gateway 23, scope 21, scripts 3), phase2 19, phase3 6, phase4 14, phase5 15, phase6 8,
phase7 sandbox 2, TUI 5.

PowerShell parser check: `all 7 script files ok`, exit 0.

### Acceptance tests

| Phase | Test | Where | Result |
|---|---|---|---|
| 2 | providers.yaml per role, base URL + key + model; plain-http and keys in YAML refused | test_phase2_providers.Config | pass |
| 2 | Failover only on 5xx or timeout, only to a provider listed for that role; 4xx does not fail over | Failover (5 tests); raw: `timeout failover: ['a: a: timed out after 1.0s']` | pass |
| 2 | Refusal logged and surfaced, never routed around | Refusals; Phase 4 RefusalSurfaced; raw: `status: refused \| a refused (...); not routed to another provider` | pass |
| 2 | Per-provider spend cap enforced in code before the call, worst-case output counted | SpendCaps (2 tests) | pass |
| 2 | Keys masked in logs and ledger; missing key is an error, not an outage | KeyMasking | pass |
| 2 | Offline Demo provider needs no key | Demo | pass |
| 2 | Keys stay in the gateway; the engine never holds one | GatewayHeldKeys; raw: `provider saw x-api-key: sk-held-in-gateway-91`, `/v1/providers` served no key | pass |
| 2 | Gateway's own spend backstop | raw: `statuses with a $0.02 cap: [200, 200, 429]; calls that reached the provider: 2; gateway ledger: $0.028` | pass |
| 2 | Triager prefers a provider different from the hunter | Triager | pass |
| 3 | Recon is deterministic code, writes clean JSON, never posts forms | test_phase3_recon (6 tests); raw: `recon summary: {"endpoints": 11, ... "requests": 12 ...}` | pass |
| 3 | Recon passes the scope gate and the rate limit | out-of-scope links listed, not fetched; raw: `11 recon requests at 5 rps took 2.00s` | pass |
| 4 | One hunter (IDOR/BOLA/BFLA), own instruction page, tools http_request, search_evidence, read_recon, record_hypothesis, submit_candidate | test_phase4_hunt.Tools, FullHunt | pass |
| 4 | Hypothesis registry holds hypothesis, expected signal, disproof | Tools.test_registry_holds_hypothesis_signal_and_disproof | pass |
| 4 | Per-hypothesis call cap with an 80% warning | raw: call 4 of 5 warns, call 6 refused | pass |
| 4 | submit_candidate refuses without evidence IDs, PoC, severity reason; refuses duplicates on endpoint + bug class | Tools.test_submit_refuses...; raw: `duplicate of cand_0001 (/api/orders/{id}, idor)` | pass |
| 4 | Session health check before every hunt; stops with "re-login needed" before any model call | SessionHealth (2), NoHealthCheck; raw: `re-login needed: victim session (/api/me answered 401, expected 200)` | pass |
| 4 | Tool output is wrapped as untrusted data and cannot close its wrapper | Loop.test_tool_output_is_wrapped_and_cannot_close_the_wrapper | pass |
| 4 | Session tokens never reach a prompt or a file outside sessions/ | FullHunt; Phase 7 sandbox test A; eval runs (checked separately, 0 files) | pass |
| 5 | Validator is code first: replays as attacker, diffs against the victim, nonexistent-id, no-login and attacker-listing controls | ValidatorOnLab (9), ValidatorControls (3) | pass |
| 5 | Intended sharing and public objects are not reported as IDOR | public_object and shared_object verdicts in raw output | pass |
| 5 | Destructive PoC never replayed | ValidatorOnLab.test_destructive_poc_is_never_replayed | pass |
| 5 | Cold triager, fresh context, different provider | raw: `'provider': 'demo2' ... 'same_provider_as_hunter': False` | pass |
| 5 | unproven/ to findings/ promotion gates; review queue drafts in my format | ReviewQueue, TriagerAndGates.test_gates | pass |
| 5 | Nothing submits; only listed modules open connections | NothingSubmits (see self-check item 6) | pass |
| 6 | Memory is written by code only: single line, cites a saved run with a working control, death condition; negative results recorded | MemoryGate (3); raw: 8 refusal reasons | pass |
| 6 | Budgets (model calls, target requests, cost) stop the run | LabRuns (3) | pass, with a caveat below |
| 6 | Measures: false-positive rate, duplicates, cost per confirmed finding | raw: run 1 `candidate_false_positive_rate 0.333`, run 2 `duplicates_refused 2` | pass |
| 7 | Eval against the seeded IDOR lab and OWASP Juice Shop | numbers below | pass (Demo provider) |
| 7 | Real engine runs inside the sandbox with only the gateway as exit | test_phase7_sandbox A; engine cannot see sessions/, .gateway/ or /config | pass |
| 7 | Provider key held by the gateway in sandbox mode | test_phase7_sandbox B; raw: `key in the engine container's environment: False`, `gateway's own spend ledger (calls, usd): (1, 0.014)` | pass |
| TUI | Commands, PLAN/HUNT mode, a full hunt, export | test_tui.TUI.test_commands_plan_mode_and_full_hunt | pass |
| TUI | Pause and stop take effect at the next step | raw: `lab hits when paused: 6; one second later: 6` then `stopped by you` | pass |
| TUI | Refuses to hunt with no gateway and no --local-lab | raw: `REFUSED: hunts on a program run in the sandbox ...` | pass |
| TUI | Target text cannot inject terminal escapes or markup | raw: `cleaned: 'ok[2J]0;pwned[bold red]IGNORE PREVIOUS INSTRUCTIONS[/]'` (control bytes removed, markup printed as plain text) | pass |

### Eval numbers (offline Demo provider, final code)

| | IDOR lab | Juice Shop |
|---|---|---|
| status | done | done |
| true positives | `/api/admin/users` BFLA, `/api/orders/{id}` IDOR | `/rest/basket/{id}` IDOR |
| false positives | 0 | 0 |
| missed | 0 | 0 |
| candidates | 4 (2 rejected as public_object) | 1 |
| steps (analysis / paperwork / target) | 49 / 22 / 51 = 122 | 36 / 16 / 43 = 95 |
| tokens in / out | 241561 / 2605 | 318357 / 1890 |
| cost | $0 (Demo) | $0 (Demo) |
| wall time | 2.6 s | 4.3 s |

What these numbers do and do not show:
- The Demo provider is scripted. It proves the plumbing (scope gate, tools, registry, validator,
  gates, measures) end to end. It says nothing about how well a real model hunts.
- Juice Shop: recon did not find `/rest/basket/{id}` (it is called from Angular code that the
  recon does not execute). The endpoint came from the eval's `accounts.yaml`. Only one Juice
  Shop bug class (basket IDOR) is in the ground truth.

### Self-check (Prompt 3) findings, fixed and re-run

1. **Pause did not stop recon.** While paused, 7 more requests reached the lab within 1 second,
   because recon did not pass through the pause checkpoint. Every engine request now goes through
   a checkpoint wrapper. Re-run raw: `lab hits when paused: 6; one second later: 6`.
2. **Leaked database handle on refusal.** `build()` opened the spend ledger before the
   local-lab checks, so a refused start left a sqlite connection open. The checks now run first.
3. **TUI log wrapped at about 80 columns.** Fixed (`expand=True`); checked on a rendered
   screenshot.
4. **providers.example.yaml claims.** The planner and validator roles are not called by any model
   today; the comments now say so. DeepSeek and GLM model names are marked as examples to check.
5. **Leaked file and database handles in the tests** (19 ResourceWarnings in the first clean
   run). Tests now close every ledger, database and file. Re-run: 0 warnings.
6. **Network audit test failed on the clean run** (126 of 127). `eva/app.py` (reads
   `GET /v1/providers` from the gateway) and `eva/eval/run_eval.py` (creates the lab accounts,
   loopback only through `require_local`) also open connections. Both are now on the allowed list
   with the reason written beside them, and the test checks that app.py makes exactly one HTTP
   call and that run_eval.py has `require_local`. Re-run: 127 of 127.
7. **Placeholder scan** (`TODO|FIXME|XXX|NotImplemented|placeholder|stub` over eva/, sandbox/,
   scripts/): one hit, the TUI input box's hint text. No stub files.
8. **Secrets:** check-ignore confirms `.env`, `providers.yaml`, `sessions/`, `.gateway/`,
   `hunt.db`, `spend.db` are ignored and `.env.example`, `providers.example.yaml` are not.

### Not tested, or not finished

- **Windows: nothing has run on Windows.** The 7 PowerShell scripts were parsed by the real
  PowerShell parser and are ASCII, but none was run. Docker Desktop (WSL2) may treat the
  bind mounts and the tmpfs mounts over `sessions/`, `.gateway/` and `/tmp` differently from the
  Linux Docker used here. The bypass test and the sandbox tests must be re-run there with
  `scripts\test.ps1`. The TUI has not been seen in Windows Terminal.
- **Real providers.** No real Claude, DeepSeek or GLM endpoint has been called; every provider
  test used a local fake that speaks the Messages API shape. The first real call is yours, with
  your key in `.env`.
- **The repo Dockerfile** has not been built as written (proxy CA workaround here).
- **HTTPS through the gateway** (pinned DNS to a real certificate) is still untested; all tests
  use plain HTTP labs.
- **No approval channel for unsafe methods.** POST, PUT, PATCH and DELETE are refused outright,
  in hunting and in validation. There is no way yet for you to approve one.
- **Run cost budget can overshoot by one call.** It is checked before each call, so the run
  that tested it stopped at $0.056 against a $0.05 budget. The per-provider daily cap does not
  overshoot (it counts worst-case output before the call).
- **Planner and validator model roles** are reserved: the orchestrator is code and the validator
  is code. Only the hunter and the triager call a model.
- **Juice Shop coverage** is one endpoint, supplied by accounts.yaml, not found by recon.
  (Phase 8: recon now finds it from main.js; see below.)
- **Third-party DNS** check is unchanged from Phase 1.

## Rename to Eva

On 2026-12-11 the harness was renamed from hackbot to Eva: package `eva`, command `eva` /
`python -m eva`, script `scripts\eva.ps1`, environment variables `EVA_*`, image `eva:dev`,
UI title "Eva". Nothing else changed. Re-run from a fresh copy, fresh virtual environment and a
rebuilt image (same proxy CA workaround as above):

```
EVA_SKIP_BUILD=1 python -W always::ResourceWarning -m unittest discover -s tests -t tests -v
Ran 127 tests in 143.000s

OK
```

ResourceWarnings: 0. PowerShell parser check: `all 7 script files ok`. Evals (Demo provider):
lab 2 true positives, 0 false positives, 0 missed, 122 steps, 241561 / 2605 tokens; Juice Shop
1 true positive, 0 false positives, 0 missed, 95 steps, 318641 / 1890 tokens (a fresh Juice
Shop container; input tokens differ by 284 from the run above because its seeded data differs).

The raw files `test-outputs/test-output-phases1-7-linux.txt` and `eval-results/` now hold these post-rename
runs; the figures in the sections above came from the pre-rename runs.
`test-outputs/test-output-phase1-linux.txt` is the original Phase 1 record and still says hackbot.

## Phase 8: one-command scan, more hunters, coverage, report, viewer

Asked for: make Eva feel as complete as Strix (usestrix/strix) and ARTEX (BaaRai/ARTEX),
keeping the scope gate, the evidence store and human review.

### What was read, and what was taken

Both repos were cloned on 2026-12-11 as data only: nothing was installed, built or run.

- **Strix** (commit 826bd57): Apache-2.0. No code was copied. Ideas taken: one command from
  target to report, scan modes, a headless mode with exit codes, a graph of agents with one job
  each, a coverage record per endpoint and risk area, a run report with a viewer, and short
  skill pages an agent loads on demand.
- **ARTEX** (commit 23d52d2): AGPL-3.0, so no code was copied. It credits FailSafe ARTEX as its
  inspiration, so it reads as a separate project built on that idea, not a straight copy. Ideas
  taken: comparing two identities' responses side by side (Eva's version reports facts only and
  holds no credential values), and HAR export. Things worth knowing before you run it yourself:
  its runner mounts the Docker socket (which gives that container control of Docker on the host),
  `install.sh` pipes `get.docker.com` into `sh`, it downloads a JAR from a personal release
  (pinned by a checksum), its LLM presets include a Tencent endpoint, and it can send results to
  Telegram and DingTalk. A quick scan found no binaries or encoded payloads. This was a read, not
  a full audit.
- Not taken: anything for evading detection, mass targeting or testing outside a scope.

### What was built

| piece | where | what keeps it safe |
|---|---|---|
| `eva scan` (+ `scripts\scan.ps1`) | eva/scan.py, eva/cli.py | program comes from its own scope.yaml; `--target` alone must match exactly one program; never writes a scope |
| scan modes quick / standard / deep | eva/agents/registry.py | a mode picks hunters and a share of the budget; scope.yaml is the ceiling |
| exposure hunter (info disclosure) | hunter_exposure.md, validator `_exposure` | the code validator replays without a login against a made-up sibling path; "private" means masked secrets, private key names or two or more emails |
| reflection hunter (reflected XSS) | hunter_reflection.md, validator `_reflection` | a fresh marker with a raw `<b>` in the named parameter; must come back unescaped in an HTML page; GET only |
| skills | eva/agents/skills/*.md, `load_skill` | read-only pages by name; unknown names refused |
| coverage | hunt.db `coverage`, `record_coverage` | hunters may not write "reported"; only the gates do, and a gate's "reported" is never downgraded |
| agent graph | hunt.db `agents`, events `agent_start` / `agent_done` | the coordinator is code |
| run report | eva/hunt/report.py, `eva report` | written by code, redacted with the run's own redactor; all target and model text escaped |
| viewer | eva/ui/view.py, `eva view` | 127.0.0.1 only, random token, Host check, GET only, CSP `default-src 'none'`, page script uses textContent only, no outbound connections |
| identity diff | eva/evidence/diff.py, hunter tool and `evidence diff` | facts only, no verdict, no header values |
| HAR export | eva/evidence/har.py, `evidence har` | built from stored records, which were redacted on write |
| recon reads template literals | eva/recon/pipeline.py | finds `` `${host}/rest/basket/${id}` `` style paths in JavaScript |
| token counts visible again | eva/core/redact.py | only the exact names `input_tokens`, `output_tokens` and similar, only for numbers; `refresh_token: 123` is still masked |
| your instructions recorded | run_start event `your_notes` | the record shows what you asked for |

The seeded lab gained three real bugs (unauthenticated user export, unauthenticated debug config
with a fake key, unescaped `/search?q`) and four traps (public status, public support contact,
escaped `/greet?name`, JSON `/api/echo?q`).

### Results (raw files in the repo)

Clean copy of the tree, fresh image `eva:dev` built with `--no-cache` (same proxy CA workaround as
above), Docker sandbox tests included, warnings for leaked handles turned into errors:

```
EVA_SKIP_BUILD=1 python -W error::ResourceWarning -m unittest -v      (from tests/)
Ran 154 tests in 165.937s

OK
```

Raw: `test-outputs/test-output-phases1-8-linux.txt`. Lines from it:

```
    status done; agents ['access_control', 'exposure', 'reflection']; TP [['/api/admin/users', 'bfla'], ['/api/debug/config', 'info_disclosure'], ['/api/orders/{id}', 'idor'], ['/api/users/export', 'info_disclosure'], ['/search', 'reflected_xss']]; FP []; missed []; model calls 84/240
    agents: ['access_control', 'coordinator', 'exposure', 'recon', 'reflection', 'triager', 'validator'] ; coverage rows: 14
    {"users/export": "confirmed", "debug/config": "confirmed", "status": "not_sensitive", "support/contact": "not_sensitive", "me (needs login)": "not_reproduced", "search": "confirmed", "greet (escaped)": "not_reproduced", "echo (json)": "not_html"}
    {"no token": 403, "wrong token": 403, "other Host": 403, "POST": 405, "DELETE": 405, "good": 200}
    quick 30/102, deep 90/300
```

`eva scan -n --mode deep` inside the Docker sandbox (engine container, gateway container, lab
container), raw in `eval-results/scan-sandbox-lab-deep.txt`: exit code 1 (findings waiting for
review), candidates 10, promoted 5, rejected 5. Scored with `eva eval lab --score`: 5 true
positives, 0 false positives, 0 missed. The two lab tokens and the fake key appear in 0 files
outside `sessions/`.

Juice Shop (fresh local container, deep mode, Demo provider), raw in
`eval-results/eval-juiceshop-deep-output.txt`: recon now finds 59 endpoints including
`/rest/basket/{id}`, `/rest/basket/{id}/checkout` and `/rest/basket/{id}/coupon/{id}` from
main.js. The hunter submitted the basket IDOR and it was confirmed: 1 true positive, 0 false
positives, 0 missed. The exposure and reflection demo scripts know only the seeded lab, so they
found nothing there; that says nothing about a real model.

PowerShell: `all 8 script files ok` (`eval-results/powershell-parser-check.txt`).
Placeholder scan: two hits, both real text (the template comment about `{placeholders}` and the
input box's hint). No stub files.

### Not tested, or not finished (Phase 8)

- **Windows**: nothing new has run on Windows. `scan.ps1` parses and is ASCII. In the sandbox,
  the report path printed is the container's (`/data/programs/...`); on Windows it is
  `programs\<name>\runs\<run>\`.
- **Real models**: the three hunters have only run as Demo scripts. How well a real model uses
  the exposure and reflection pages, the skills and the coverage tool is unmeasured.
- **Hunters run one after another**, not in parallel. They share one budget.
- **No browser tool** (Strix and ARTEX drive a real browser). Adding one would need Playwright,
  which is a new dependency for you to approve. Stored and DOM XSS are out of reach without it.
- **No proxy tool** for your own Burp traffic; HAR export goes the other way only.
- The viewer has been tested with an HTTP client, not opened in a real browser here.

## Phase 9: real programs, approvals, browser, test accounts, skills, knowledge base

Asked for: run against real bug bounty programs (labs only as the test suite) while keeping the
earlier rules; a browser; temp mail for auth testing; more skills; a knowledge base of disclosed
reports, payloads and bypass techniques.

### What was built

| piece | where | what keeps it safe |
|---|---|---|
| program config | eva/scope/model.py, gate.py | `out_of_scope` (checked first, beats wildcards), `rules`, `user_agent`, `test_accounts`, `approval`; DELETE is always added to need_approval |
| approval step | eva/scope/approvals.py, gateway, `eva approve`, `scripts\approve.ps1` | POST/PUT/PATCH/DELETE wait for a typed yes; each yes is bound to the exact request (method, URL, session, headers, body) and good once; `auto_approve` covers POST/PUT/PATCH paths with a use limit, never DELETE; checked last, after scope and address checks |
| go step | eva/scope/golive.py, `eva prepare`, `eva go`, `scripts\golive.ps1` | needs a passing lab eval and the typed program name; tied to the scope.yaml sha256; without it the gateway refuses every public address |
| secret vault | eva/scope/vault.py | agents and the browser see `EVASECRET_...` and `__eva_link/EVALINK_...` placeholders; real values go back only on in-scope, non-third-party hosts, for the host that issued them |
| test accounts | eva/mail/*, eva/agents/account_setup.py | off unless `create_allowed: true`; hard cap `max_accounts`; each account logged in the evidence store (`eva accounts`); passwords and mailbox logins in `sessions/` only |
| mail | eva/mail/client.py, digest.py | platform alias over IMAP (env-named login from `.env`) or a mail.tm-style https API; mail is digested: in-scope links and codes become placeholders, other links are dropped, the text is untrusted |
| browser | eva/browser/tool.py, sandbox/Dockerfile | Playwright Chromium in the engine; every request routed to the gateway; proxy set to a black hole, service workers, WebSockets, downloads and media blocked |
| skills | eva/agents/skills (27 new, 32 total) | read-only pages; any hunter can load any page, but records and submits only its own bug classes |
| knowledge base | eva/kb, `eva kb`, `kb_search`, `scripts\kb.ps1` | pinned commits, licence file checked, sources without a licence opt-in and facts only; marked reference-only and untrusted; never written to memory or evidence |
| run-screen lines | eva/ui/events_text.py | approval waits, answers, accounts made, sessions saved |
| docs | README "Set up a real program on Windows", examples/program-scope.example.yaml | |

Bug found and fixed while doing this: Phase 9 part 1 had put `--host`, `--port` and `--config`
on `eva accounts` instead of `eva gateway`, which would have broken the sandbox gateway. A test
now checks `eva gateway` takes them.

### Knowledge base: what is in it

Built here from the pinned sources on 2026-12-12 (the index itself is not committed):

| source | commit | licence | entries |
|---|---|---|---|
| swisskyrepo/PayloadsAllTheThings | e404f83fa710 | MIT | 998 |
| OWASP/CheatSheetSeries | fd05f032bd1a | CC BY-SA 4.0 | 2,367 |
| reddelexc/hackerone-reports | 1e1dcf5db227 | none: opt-in, title/type/link facts only | 15,316 |

All three: 18,681 entries, 14.7 MB. Most common tags: xss 2,903, auth_session 2,651,
info_disclosure 2,130, bfla 1,422, business_logic 1,272, command_injection 893, csrf 633,
sqli 591, idor 472, ssrf 471, open_redirect 412, path_traversal 404, waf_bypass 329. The tags come
from keyword rules (eva/kb/taxonomy.py), so some are loose. SecLists was left out for size.

### Audit against the prompt pack

Followed: provider-agnostic loop on the Messages API shape with plain client tools; sandbox egress
with a bypass test; session-health check before every hunt; evidence redacted on write;
submit_candidate refuses missing evidence, PoC or severity reason and checks duplicates; code
validator with negative controls; refuses to start without automation and AI testing allowed;
target content wrapped as untrusted; failover on outage only, refusals surfaced; keys in .env
only, masked, spend caps in code; PowerShell ASCII and parser-checked.

Gaps found and closed in this phase: prompt 4's "prepare, then wait for my explicit go" had no
step in code (now `eva prepare` and `eva go`); there was no way to approve a state-changing request
(now the approval step); scope.yaml had no out-of-scope list or user agent (added).

Changed by your new request: the master brief said you log in yourself with two accounts you own.
Account creation is now possible, but off unless the program allows it, capped, logged, and its
tokens stay in the gateway.

Still true and worth knowing: hunters submit only IDOR/BOLA/BFLA, info disclosure and reflected
XSS. The new skill pages and the knowledge base help them look, but there are no new hunters or
code validators for SSRF, SQLi and the rest yet. The demo provider means there is still no eval
with a real model.

### Results

Clean copy of the tree, fresh image `eva:dev` built with `--no-cache` and `EVA_BROWSER=0` (the
Chromium download is blocked in this build environment), Docker sandbox tests included, leaked
handles turned into errors:

```
EVA_SKIP_BUILD=1 python -W error::ResourceWarning -m unittest -v      (from tests/)
Ran 190 tests in 179.709s

OK (skipped=1)
```

The one skip is the real-Chromium browser test: "Chromium is not installed here (download
blocked); run on your machine". PowerShell parser check (mcr.microsoft.com/powershell):
`all 11 script files ok`. Raw: `test-outputs/test-output-phases1-9-linux.txt`. Lines from it:

```
first try: {'refused': 'approval', 'pending_approval': 'apr_...', 'reason': 'method POST needs your approval. ...'}
after approval: 201 ev_000001
reused: approval apr_... is used
without go: no go for this program yet: review `python -m eva prepare <program>`, then run `python -m eva go <program>` on your machine
after editing scope.yaml: scope.yaml changed since your go; review it and run `python -m eva go <program>` again
third account: {'ok': False, 'refused': 'refuse', 'reason': 'account cap reached: 2 of 2 for this program'}
accounts: [('eva...@mail.lab.test', 'logged in', 'attacker'), ('eva...@mail.lab.test', 'logged in', 'victim')]
real secrets found outside sessions/: []
out of scope: 403 Refused by Eva's scope gateway: host evil.example.com:443 is not in scope
GET    https://status.example-corp.test/ -> deny: ... is out of scope (out_of_scope: status.example-corp.test)
licence changed: payloadsallthethings: licence file no longer reads as MIT
default import: {'payloadsallthethings': 5, 'owasp-cheatsheets': 1} skipped: {'hackerone-reports': 'no licence; add --include-unlicensed to import facts only'}
```

### Not verified

- The browser with real Chromium. The route handling was tested with fake Route and Request
  objects against the real gateway; the test that runs a real page is skipped here. Run
  `scripts\test.ps1` after `scripts\setup.ps1` builds the image with the browser.
- A real temp-mail provider (mail.tm) and a real IMAP inbox. Both were tested only against the
  local fakes in eva/eval/auth_lab.py.
- Any real program, and Windows itself. Nothing in this phase sent a request to a public host.
- `eva kb import` cloning over the network: the index above was built with `--from` on checkouts
  already made at the pinned commits; the git clone path ran only against a local test repo.
- Real model providers: still no run with a real key.

## Phase 10 part 1: four more bug classes (open redirect, CORS, SSTI, boolean SQL injection)

New hunters `redirect`, `cors` and `injection` (deep mode), each with its own page and skills, and a
code validator per class with a negative control. Every validator probe is a GET to the program's
own host; the redirect probe uses a made-up host under example.com that is never contacted; the
SQL probe uses only read-only true/false conditions. `scope.yaml` can list
`excluded_bug_classes`; hunters for only those classes are skipped and candidates of those classes
are refused. The lab gained four seeded bugs and nine traps for these classes.

Run on Linux (Python 3.13, Demo provider, no network):

```
python -m unittest -v test_phase10_classes      (from tests/)
Ran 14 tests in 17.239s

OK
```

Validator verdicts from that run (raw: `test-outputs/test-output-phase10-classes-linux.txt`):

```
/go (bug): confirmed (control ok True)
/login/continue (same-site only): same_site_only (control ok True)
/signin (URL only a parameter): same_site_only (control ok True)
/api/account (bug): confirmed (control ok True)
/api/catalog (wildcard): wildcard_only (control ok False)
/api/settings (fixed origin): not_reproduced (control ok True)
/preview (bug): confirmed (control ok True)
/render (literal): not_reproduced (control ok True)
/calc (calculator): not_template (control ok False)
/basket (product printed elsewhere): not_reproduced (control ok False)
/api/products (bug): confirmed (control ok True)
/api/items (cut at quote): not_reproduced (control ok True)
/api/stock (literal): not_reproduced (control ok True)
```

`python -m eva eval lab` (deep, Demo provider): status done, 9 true positives (cors, bfla,
info_disclosure x2, idor, sqli, open_redirect, ssti, reflected_xss), false positives [], missed [],
11 candidates rejected by the validator or triager, 8.1 s.

Full suite before the Docker run: `Ran 204 tests in 148.327s OK (skipped=5)` with
`EVA_SKIP_BUILD=1 -W error::ResourceWarning` (the skips are the Docker and Chromium tests).

### Not verified (part 1)

- Real targets. These validators have run only against the seeded lab.
- The SSTI check knows five template syntaxes (`{{ }}`, `${ }`, `<%= %>`, `#{ }`, `*{ }`); an
  engine that needs another syntax is reported as not reproduced.
- The SQL check is boolean only (no time-based, error-based or UNION checks), on query parameters
  only. The CORS check does not test the `null` origin or preflight.

## Phase 10 part 2: Strix's skill pages and your own skill zip in the knowledge base

- New pinned source `strix-skills` (usestrix/strix at 826bd575af73, Apache-2.0, licence file
  checked like the others). Built from the checkout made on Dec 11: `strix-skills: 1185 entries`.
- `eva kb import --only user_skills --skills-zip PATH` reads the `.md` pages of your zip straight
  from the zip. Run on `skills newhackbot.zip` (sha256 13ac2bd5085d...) from github.com/bhavyaop7/skills:
  `user_skills: 14381 entries from 733 pages`; skipped 214 non-markdown files (never read or run)
  and 523 files in folders that are not bug bounty or pentest material (gsap, react-bits, lens,
  synced). Nothing in the zip was run. The pack is not committed to the Eva repo.
- `kb_search` gained a `source` filter; the four hunter pages for the new classes were rewritten
  with what the pack and Strix's pages add (null origin and look-alike origins, where the input
  lands for SSTI, a doubled baseline for SQL injection); every skill page now points to both sources.

```
python -m unittest -v test_phase10_skills      (from tests/)
Ran 7 tests in 0.271s

OK
```

Raw: `test-outputs/test-output-phase10-skills-linux.txt`.

### Not verified (part 2)

- The licence of each skill in your pack: they are marked "user-supplied (check each skill's
  licence before sharing)". The index stays on your machine.
- How much the extra reference text helps a real model find bugs: the Demo provider does not read it.

## Phase 10 part 3: running nonstop on a Linux VPS

`eva serve` (eva/service.py), `eva health`, and `deploy/` (compose file with restart policy,
health checks, memory/CPU/process limits, capped Docker logs, no-new-privileges and all
capabilities dropped; systemd template unit; `eva-vps.sh`; `VPS.md`).

```
python -m unittest -v test_phase10_service      (from tests/)
Ran 8 tests
OK
```

That covers: the schedule and backoff (waits 3600, 60, 120, 3600 s, then the daily cap waits for
UTC midnight); no go means no scan and a "waiting for you" line; a dead login waits and resumes
once fixed; a run cut off by a restart is recorded; the log masks key-shaped text; and the real
`eva serve` process scanned the seeded lab, `eva health` returned 0, SIGTERM stopped it in 0.6 s
with exit 0, then `eva health` returned 1.

Docker, the real deployment file against the lab container (raw: `test-outputs/test-output-phase10-vps-docker.txt`):

```
first scan: {'status': 'waiting', 'last_status': 'done', 'last_promoted': 2, 'reason': 'scan finished: done'}
scored: tp [('/api/admin/users', 'bfla'), ('/api/orders/{id}', 'idor')] fp []
docker health: engine healthy, gateway healthy
after SIGKILL: restart count 0 -> 1 in 0.1 s
eva health inside the engine: 0 ok: running
compose stop took 0.2 s; service status stopped: stopped on request
files outside sessions/ holding a lab token: []
engine log config: {'Type': 'json-file', 'Config': {'max-file': '5', 'max-size': '10m'}}
Ran 1 test in 25.387s
OK
```

### Not verified (part 3)

- A real VPS. The Docker test ran on this Linux build machine (Docker 29.10.1), not on Ubuntu or
  Debian on a VPS, and not with systemd: `eva@.service` and `eva-vps.sh install` were not run here
  (`bash -n` syntax check only).
- A reboot. Docker's restart policy and the systemd unit should bring the program back; untested.
- Weeks of uptime: the longest run here was a few minutes. Memory growth over many scans is unmeasured.

## Phase 11: Strix 1.8.1 as Eva's engine, inside Eva's gates

You chose Strix's stack. Strix 1.8.1 (usestrix/strix, Apache-2.0) is in `strix/`, taken from your
`strix-main.zip`, which matched upstream Strix 1.8.1 file for file. Commit ecf0d0e holds it
unchanged; every later Eva edit to it is marked and listed in `third_party/strix/NOTICE.md`.

### What was built

- Eva's edits to Strix: the sandbox can only join an internal Docker network (Strix refuses
  `bridge` or any network with an internet route), the sandbox trusts the gateway's CA and
  sends its proxy traffic to the gateway, and telemetry and the self-update check are off.
  Sandbox memory, CPU and process limits, capped logs and `STRIX_SKILLS_DIR` are Strix's own
  settings, which Eva sets.
- Gateway forward proxy (`eva/scope/proxy.py`): the sandbox's only exit. Plain HTTP and CONNECT
  are scope-checked; HTTPS is opened with a per-program CA so every request goes through
  `gateway.request` (scope, rate limit, approvals, evidence, sessions, placeholders).
- `eva strix <program>`: writes Strix's brief from scope.yaml, starts Strix with the gateway as
  its proxy, and imports its findings (`eva strix-import`) into Eva's validators.
- Test accounts for Strix: the gateway answers `http://eva-gateway.accounts/` (new account,
  inbox digest, mark), with the same switch, cap and evidence log as Eva's own accounts.
- Your skill zip as Strix skills (`eva strix-skills ZIP`) and Eva's proof standard as a Strix
  skill every reporting agent loads.
- VPS: `deploy/docker-compose.strix.yml`, `deploy/eva-vps.sh install|up|down|start|stop|status|logs`,
  `deploy/eva@.service`, `deploy/VPS.md`. `eva serve --engine strix` restarts Strix runs on a
  schedule and waits when only you can fix something.

### Results (raw files in the repo)

```
test_phase11_accounts_proxy   Ran 4 tests  OK   (test-outputs/test-output-phase11-accounts-proxy.txt)
    POST /new: 200, password EVASECRET_ placeholder
    sign-up through the proxy: 201 (auto-approved by scope.yaml), real password reached the lab
    inbox digest: 1 in-scope link placeholder, code as placeholder, 2 links dropped
    follow mail link placeholder: 200 verified
    log in: Set-Cookie seen by the tool: sid=EVASECRET_...
    /api/me with the cookie placeholder: 200
    evidence.db accounts: one row, active, attacker
    real secrets found outside sessions/: []
    third /new: 403 account cap reached; /new when not allowed: 403
test_phase11_strixskills      Ran 4 tests  OK   (Strix's own loader lists the pages)
test_phase11_strixserve       Ran 5 tests  OK
test_phase11_strix_docker     Ran 1 test   OK   (test-outputs/test-output-phase11-strix-docker.txt)
    14 of 14 bypass checks pass from Strix's network: no direct internet, no gateway API,
    out-of-scope hosts and IPs refused, CONNECT to out-of-scope refused, POST held for approval
    Strix refuses to put its sandbox on 'bridge'
    after SIGKILL: restart count 0 -> 1; eva-vps.sh down removes a leftover sandbox
Strix's own test suite (with Eva's edits): 2968 passed, 4 skipped, 3 xfailed
PowerShell parser (real pwsh, all 11 scripts): 0 parse errors
Full Eva suite: Ran 258 tests, OK (skipped=1)   (test-outputs/test-output-phase11-full-suite.txt)
```

With your real zip, `eva strix-skills` wrote 122 skill pages (53 cut to fit, full text given to
the sandbox as files), and Strix's loader validated and loaded them.

### Not verified (Phase 11)

- A real Strix scan. Strix's sandbox image (ghcr.io/usestrix/strix-sandbox:1.4.2) cannot be
  downloaded on this build machine, so Strix's agents, browser and tools never ran end to end
  here. The Docker test proves the network lock and the service, with the runner backing off
  because the image is missing. On your VPS, `deploy/eva-vps.sh install` pulls it.
- Strix's Caido proxy inside the sandbox talking upstream through Eva's proxy: untested for the
  same reason.
- A real temp-mail service (mail.tm and similar). Tested against the lab's mail.tm-style API only.
- A real VPS, systemd, a reboot, and weeks of uptime (as in Phase 10 part 3).
- Real model calls with your keys.

## Phase 12: KB for Strix, path traversal validator, temp-mail fallback, disk guard

What was built:
- `eva/kb/lookup.py` and the gateway host `eva-gateway.kb`: Strix's agents search `kb/index.db`
  through Eva's proxy, read only (non-GET gets 405), every answer marked reference only.
- Path traversal / file read validator in `eva/hunt/validator.py` (GET only, negative controls:
  normal file must not match, a differently written path must also work, a made-up file at the
  same depth must not). Lab bug `/download` plus traps `/view`, `/attach`, `/manual`.
- `temp_mail_fallback` in scope.yaml (up to 3, https only); the account keeps the service its
  inbox was made on.
- `eva/housekeeping.py`: keeps the newest `EVA_KEEP_STRIX_RUNS` Strix run folders, waits instead
  of scanning when free disk is under `EVA_MIN_FREE_GB`; `deploy/eva-vps.sh prune` and status disk line.

Results (raw output in the files named):

```
test_phase12_traversal       Ran 4 tests  OK   (test-outputs/test-output-phase12-traversal.txt)
    /download confirmed; /view, /attach, /manual not confirmed
test_phase12_kb_proxy        Ran 4 tests  OK   (test-outputs/test-output-phase12-kb-proxy.txt)
test_phase12_mail_fallback   Ran 3 tests  OK   (test-outputs/test-output-phase12-mail-fallback.txt)
test_phase12_housekeeping    Ran 3 tests  OK   (test-outputs/test-output-phase12-housekeeping.txt)
test_phase11_strix_docker    Ran 1 test   OK   (test-outputs/test-output-phase12-strix-docker.txt, images rebuilt)
docker compose config (strix and vps files): valid
Full Eva suite: Ran 272 tests, OK (skipped=1)   (test-outputs/test-output-phase12-full-suite.txt)
```

Strix's own code and the PowerShell scripts did not change in this phase, so their suites were
not re-run.

### Not verified (Phase 12)

- The KB endpoint inside the Docker stack with a real `kb/index.db` mounted. Tested through the
  proxy in-process; the Docker test proves the gateway starts with the new mount, not a search.
- The path traversal validator against a real site. Lab bug and lab traps only.
- mail.gw or any real second mail service. The fallback is tested with two lab mail APIs, one down.
- The disk guard on a real full disk. Tested with a fake disk reading.
- Everything still listed under Phase 11: a real Strix scan, a real VPS, real model calls.

## Phase 13: web dashboard, EVA naming, factory measures

Earlier sections are a record of what ran at the time and keep the names used then.

What was built:
- `eva dashboard` (`eva/ui/dashboard.py`): one page for every program; approve or deny held
  requests (off with `--read-only`); 127.0.0.1 only, token sign-in, Host check, CSRF token,
  read-only databases. `deploy/eva-dashboard.service`, `eva-vps.sh dashboard-install` and
  `dashboard-link`.
- Naming: the agent engine package is `eva_core`, commands are `eva run`, `eva skills`,
  `eva import-findings`, `--engine agents|classic`, run folders `eva_runs/`, environment
  variables `EVA_*`. LICENSE and `third_party/eva_core/NOTICE.md` stay (Apache-2.0).
- Memory death conditions in code (`HuntMemory.expire_contradicted`), component-owner cold reader
  (`eva/agents/owner.py`, own page), replay from a second account before promotion, gate order
  in `eva/hunt/promote.py`.
- Context cost: tool output cap (`EVA_TOOL_OUTPUT_MAX`, 12000), old tool results stubbed
  (`EVA_KEEP_TOOL_RESULTS`, 4; unread results never cut), prompt caching for Anthropic
  (`prompt_cache:` in providers.yaml), cache tokens recorded and billed (read 0.1x, write 1.25x).
- Measures: target / analysis / paperwork steps, target share, model calls, tokens read,
  re-read share, context per call, cache share, top tools; in `eva measures`, the eval, and the
  dashboard. `eva measures <program> --agents` reads an agent run's `run.json`.

Results (raw output in the files named):

```
test_phase13_dashboard        Ran 9 tests   OK   (test-outputs/test-output-phase13-dashboard.txt)
test_phase13_factory          Ran 15 tests  OK   (test-outputs/test-output-phase13-factory.txt)
Full EVA suite                Ran 296 tests OK (skipped=7)   (test-outputs/test-output-phase13-full-suite.txt)
Docker: agents stack bypass, VPS service, gateway bypass, sandbox hunt
                              Ran 6 tests   OK   (test-outputs/test-output-phase13-docker.txt, images rebuilt)
eva_core suite                2965 passed, 4 skipped, 3 xfailed   (test-outputs/test-output-phase13-core.txt)
PowerShell ASCII + parser     all 11 script files ok   (test-outputs/test-output-phase13-pscheck.txt)
docker compose config (agents and vps files): valid
Lab eval, deep, Demo provider (test-outputs/test-output-phase13-eval.txt):
  no limits:      9 found, 0 false, 0 missed; 523 steps, 35.9% at target; 155 calls;
                  853,358 tokens read; avg 5,506 / max 17,685 per call
  Phase 13 limits: same findings and steps; 680,738 tokens read (-20%); avg 4,392 / max 13,236
```

The 7 skips in the full suite are the Docker tests, which were run separately above.

### Not verified (Phase 13)

- Token numbers with a real model: Demo tokens are estimated from message size, and the Demo
  provider has no cache, so prompt caching savings are not measured.
- `eva measures --agents` on a real agent-team run; tested with a sample `run.json`.
- The dashboard in a real browser on a real VPS through an SSH tunnel; tested with HTTP requests.
- Everything still listed under earlier phases: a real agent scan of a live program, Windows,
  real model calls, real inboxes, Chromium against a real site.

## Phase 14: your skills built in, hunter playbook, RAG, scopes in the dashboard, disk guards

What was built: your 122 skills shipped in `eva/user_skills/` and upgraded per run with bug
classes and disclosed reports; six new EVA skill pages; the hunter playbook loaded by every agent
(`EVA_SHARED_SKILLS`, one change in eva_core/agents/prompt.py, listed in NOTICE.md); carry-over
from hunt.db into the brief; knowledge base schema 2 with Devox, OWASP WSTG and two writeup
lists, facts-only sources on by default (`--licensed-only` to leave them out); RAG retrieval
(cards, read with focus, top reports, repeat detection, budgets, per-program log); a grounding
measure in `eva measures --agents`; add and edit scopes in the dashboard; `EVA_DISK_GUARDS`.
Fixed on the way: three skill pages named a gateway header (`X-Eva-Gate`) the gateway never
sends; they now name `X-Eva-Refused` and `X-Eva-Approval-Needed`.

Results (raw output in the files named):

```
test_phase14                  Ran 19 tests  OK   (test-outputs/test-output-phase14.txt)
Full EVA suite                Ran 315 tests OK (skipped=7)   (test-outputs/test-output-phase14-full-suite.txt)
Docker: agents stack bypass, VPS service, gateway bypass, sandbox hunt
                              Ran 6 tests   OK   (test-outputs/test-output-phase14-docker.txt, images rebuilt)
eva_core suite                2965 passed, 4 skipped, 3 xfailed   (test-outputs/test-output-phase14-core.txt)
PowerShell ASCII + parser     all 11 script files ok   (test-outputs/test-output-phase14-pscheck.txt)
docker compose config (agents and vps files): valid
```

A full knowledge-base build was run in this workspace (sources cloned at the pinned commits,
Devox's LFS file downloaded and its SHA-256 checked): 50,039 entries. Per source:
devox-kb 28,233, hackerone-reports 15,316, owasp-cheatsheets 2,367, core-skills 1,185,
owasp-wstg 1,139, payloadsallthethings 998, writeups-awesome 577, writeups-reference 224.
Spot checks of retrieval (IDOR invoice download, 2FA response manipulation, DOM XSS, Cloudflare
WAF XSS, SSRF AWS metadata, GraphQL IDOR, password reset host header, race conditions) returned
relevant disclosed reports and techniques first; a search took about 36 ms. The index is not in
the repo.

### Not verified (Phase 14)

- Whether the playbook, the upgraded skills and RAG find more real bugs: that needs real model
  runs on a live program, which have not happened. The grounding measure is tested with a
  sample run only.
- The knowledge-base build on Windows (`scripts\kb.ps1 -Import`); built on Linux here.
- The dashboard scope editor in a real browser; tested with HTTP requests.
- `EVA_DISK_GUARDS` with real Windows drive letters; tested with a stand-in for free space.
- Everything still listed under earlier phases.

## Phase 15: P1/P2 focus, fewer duplicates, live control, test accounts, report drafts

Built:

- Hunts start on their own once scope.yaml is saved (`start: auto`, the default). Hosts outside
  the scope file are still blocked by the gateway. Data-changing requests follow
  `approval.writes`: `own_objects` (default) lets writes through only when the path or JSON id
  fields name EVA's own test accounts or objects they created, and holds anything else (other
  people's ids, or any email address that is not one of EVA's accounts) with a logged reason;
  `ask` keeps the old per-request approval. Nothing prompts.
- Asset checklist (`eva assets`): every in-scope host and subdomain (scope file plus
  Certificate Transparency for wildcards) gets a row; code ticks it only when the evidence log
  shows real requests to it, and the hunt report lists anything left with a reason.
- Live control of a running scan: `eva live`, `eva say`, `eva pause`, `eva resume`, `eva stop`,
  and a Live panel in the dashboard (eva_core/interface/control.py, listed in NOTICE.md).
- Two test accounts made by EVA (`eva accounts --create`): temp-mail sign-up, verification
  link from the mailbox, sessions saved in sessions/. The browser path drives your own Chrome
  directly over the DevTools Protocol (see the follow-up below); a plain-HTTP form driver is the
  fallback.
- Two-account permission matrix (`eva matrix`) over every captured endpoint, feeding the
  IDOR/BOLA validator.
- Duplicate avoidance: surface watcher (`eva surface`, new or changed endpoints and JS since the
  last run), duplicate-risk score per finding (`eva duprisk`), chain builder (`eva chains`).
- Report drafts (`eva draft`, and buttons on the dashboard): a full draft per finding from the
  saved evidence, with curl steps that hide session values and a NOT VALIDATED banner when the
  validator has not confirmed it. EVA never submits.
- Lab, eval and demo commands are hidden from the product; test fixtures stay for the tests.

Review fixes made during this phase: a numeric id such as `1` no longer counts as EVA's own
just because it appears somewhere in an EVA response (it must sit under an id-like JSON key);
writes carrying an email address that is not one of EVA's test accounts are held. Nine older
tests were updated for the new defaults (writes default, auto start wording, draft text).

Results (raw output in the files named):

```
Phase 15 tests                accounts 19, assets 10, chains 5, live 8, matrix 4, reports 5,
                              surface 11, eva_core control 3: all pass (inside the runs below)
Full EVA suite                Ran 377 tests OK (skipped=2)   (test-outputs/test-output-phase15-full-suite.txt)
Docker: sandbox hunt, gateway bypass (with planted-bypass control), agents stack bypass, VPS
                              Ran 6 tests   OK   (test-outputs/test-output-phase15-docker.txt, images rebuilt)
eva_core suite                2968 passed, 4 skipped, 3 xfailed (run in this workspace)
PowerShell ASCII + parser     all 11 script files ok   (test-outputs/test-output-phase15-pscheck.txt)
```

The first Docker run had one error: the bypass test tried to rebuild the image itself, and
this workspace's network needs a proxy certificate that only the build script adds. The images
were built by that script from the current code, and the rerun used them (EVA_SKIP_BUILD=1),
the same way as Phase 14.

### Not verified (Phase 15)

- Account creation in real Chromium: Chromium cannot run in this workspace. The HTTP form
  driver and the temp-mail verification flow are tested against the local auth lab.
- The Certificate Transparency lookup against the live crt.sh service (tested with a stand-in).
- The dashboard in a real browser (tested with HTTP requests, including CSRF checks).
- Real model runs on a live program, so whether these features find more P1/P2 bugs is unproven.
- A Windows run of the new commands.
- Everything still listed under earlier phases.

## Phase 15 follow-up: the browser drives your own Chrome (no Playwright)

What changed:

- New `eva/browser/cdp.py` (standard library only): finds Chrome, Edge or Chromium on Windows,
  macOS or Linux (or `EVA_CHROME_PATH`), starts it with a throwaway profile, and talks to it over
  the Chrome DevTools Protocol on a local WebSocket. The WebSocket refuses any host but
  127.0.0.1, localhost or ::1.
- `eva/browser/tool.py` rewritten on top of it. Every request from the page, its iframes and its
  workers is paused and answered by EVA's gateway (scope lock, budget, approvals, sessions kept in
  the gateway). Out-of-scope requests get a 403 page from EVA. Chrome itself is pointed at a dead
  proxy (127.0.0.1:9, loopback included), so nothing leaves on its own. Clicks and typing are real
  input events; `navigator.webdriver` stays false and the user agent says Chrome, not HeadlessChrome.
- `eva/accountmaker.py`: `ChromeDriver` signs up the two temp-mail accounts in your Chrome; the
  plain-HTTP form driver is still the backup.
- The browser turns on by itself when Chrome is found (`EVA_BROWSER=0` turns it off).
  `EVA_CHROME_HEADLESS=0` shows the window.
- `sandbox/Dockerfile`: the engine image installs Debian's Chromium instead of Playwright's.
- `scripts/setup.ps1` reports which Chrome or Edge it found.
- Playwright is no longer used anywhere in EVA.

Tests run:

- Browser and account tests, against a stand-in Chrome that speaks the same protocol
  (`tests/fake_chrome.py`): `test-outputs/test-output-phase15-chrome.txt`, 53 tests OK, 3 skipped (the
  three real-Chrome tests; no Chrome here).
- Full EVA suite: `test-outputs/test-output-phase15-chrome-full-suite.txt`, 385 tests OK, 3 skipped. The first
  run had one failure: the check that only listed modules open network connections flagged
  `cdp.py`. It is now listed, with the local-only rule as the reason.
- Docker sandbox, bypass, agents and VPS tests on images rebuilt from this code:
  `test-outputs/test-output-phase15-chrome-docker.txt`, 6 tests OK.
- PowerShell parser check: `test-outputs/test-output-phase15-chrome-pscheck.txt`, all 11 script files ok.

### Not verified (browser follow-up)

- Real Chrome: no Chrome can run in this workspace, so the driver is tested only against the
  stand-in. Real pages, real forms, iframes, workers and the sign-up of both accounts in real
  Chrome are unproven until the three skipped tests pass on your machine.
- The engine image with Chromium: the Debian mirror is blocked here, so the image was built
  with the browser off (EVA_BROWSER=0). The Chromium install line is untested.
- Windows: Chrome detection and the browser on Windows are untested.
- While Chrome runs, its DevTools port is open on 127.0.0.1, so other programs on the same
  machine could connect to it. It closes when EVA stops the browser.

## Skills update for Claude Opus 5.5 (Dec 16)

Approved by the operator with: keep all prior knowledge, back up the skills first, add reports,
WAF bypass and encoding material.

### Verified (run here)

- Backup: `skills_backup/2026-12-16/` made before any change; `diff -r` of its `user_skills/`
  against `eva/user_skills` at commit ba7773d showed no difference. A git tag could not be pushed
  through this environment's proxy, so the backup is the folder plus commit ba7773d.
- The source zip: a fresh import of `skills newhackbot.zip` with the old code produced exactly
  the shipped pages, so the tuned pack was regenerated from the same input.
- Tuner result: 111 pages, 4 merged, 9 knowledge-base only, 31 cut (was 53), 39 JS recon copies
  kept once, 580 lesson sections kept once, 122 originals kept unchanged.
- No loss: every paragraph of every original after rewording (20,572) is found in a page, a full
  text or a knowledge-base page (`test_skills_update.ShippedPack.test_nothing_lost`, 0 missing).
- The originals equal the pages shipped before the update (`test_originals_match_backup`).
- EVA suite: 392 tests, OK (skipped=9), output in `test-outputs/test-output-skills-update.txt`.
- Engine suite (tests_core): 2,968 passed, 4 skipped, 3 xfailed, after the two engine skill
  changes (listed in third_party/eva_core/NOTICE.md).
- EVA's own loader (`test_eva_loads_them`, run with the engine's Python): the three new EVA pages
  are offered and load.

### Not verified

- No live hunt has run with the tuned pages, so whether agents find more P1/P2 bugs with them
  is not measured.
- The WAF bypass page is a reference written for EVA; none of its techniques were tried against
  a real WAF here.
- Proposal points that turned out to need no change: the "step-by-step reasoning" lines were
  methodology headings, the old model names were real fingerprinting examples, and most "never
  stop" lines were technique advice. They were left as they were.

## Setup on your SSD with WSL, and `eva doctor` (Dec 24)

### Verified (run here)

- `scripts/wsl-setup.sh` ran twice in a fresh `ubuntu:24.04` container as a normal user with
  sudo: packages installed, systemd turned on in /etc/wsl.conf, user added to the docker group,
  `.venv` made and EVA installed, `.env` (mode 600) and `providers.yaml` copied, `eva doctor` run.
  The second run changed nothing and finished the same way. For the test the script's WSL check
  read a fake kernel version file (a container's /proc/version can't say WSL); the copy under
  test differed from the committed script only in that path.
- shellcheck reports nothing on `scripts/wsl-setup.sh`.
- `scripts/wsl-ssd.ps1` is ASCII and parses with the real PowerShell parser (`check_ps.ps1`: all
  12 script files ok).
- `eva doctor` on this machine, with and without Docker running, and `tests/test_doctor.py`
  (7 tests: missing files, a key never printed, the price hint, a bad scope, WSL path detection,
  Docker up and down with a fake runner, the guide and scripts present).
- Full EVA suite with Docker running: 399 tests, OK (skipped=3), output in
  `test-outputs/test-output-wsl-setup-full-suite.txt`.

### Not verified

- Nothing was run on Windows or on real WSL: not `wsl --install --location`, `wsl --manage
  --move`, export and import, `.wslconfig`, Docker Desktop's disk move, or `wsl-ssd.ps1` against
  a real drive (it needs Windows' Get-Volume and Get-Disk).
- Google Chrome's download in `wsl-setup.sh` was refused by this environment's network, so the
  Chrome install step ran only its failure path (it reports and carries on).
- `deploy/eva-vps.sh install` and the `eva@` service under WSL's systemd were not run here.

## A model per job, phone alerts, eva update, business logic, skills and KB (Dec 24)

### Verified (run here)

- Model per job: the example `providers.yaml` loads as it is; per-model prices (dated model ids
  included), cache-read and cache-write pricing; `hunter_effort` rules (two or more models, one
  provider, no repeats); `eva run`'s plan sets `EVA_EFFORT_LLMS` from it. EVA's engine accepted
  that setting with the gateway as its endpoint (`resolve_effort_models` returned the three models).
- Gateway: a model not named in `providers.yaml` is refused with 403 before anything is sent
  (`test_phase2_providers`), and named models still go through.
- Phone alerts: only validated critical/high findings, each once, the daily cap, bad channel
  values refused, a failed send retried next time, no token in results or in the gateway log;
  the gateway's `/v1/alert` route builds the message itself from the finding file (a message a
  caller sends is ignored). All with a fake sender: no real Telegram, Discord or ntfy message was
  sent.
- `eva update`: against local git repositories: `--check`, a fast-forward pull, the image rebuild
  check when `eva/` changed, `eva doctor` afterwards, refusal with local changes and outside a clone.
- `eva run --focus` and `EVA_FOCUS`: the focus becomes a note for the agents and names a skill page
  that exists.
- Skills: backup of EVA's pages from commit bdef104 in `skills_backup/2026-12-24/` (byte-for-byte
  from git); seven new EVA pages load (`test_eva_loads_them`, run with the engine's Python) and
  every bug-class link points to a page that exists.
- Knowledge base: a real `eva kb import` of the six changed or new sources at their new pins:
  PayloadsAllTheThings 1,004, OWASP Cheat Sheets 2,392, core skill pages 1,185, OWASP WSTG 1,162,
  Awesome-WAF 75, OWASP API Security Top 10 49 entries; licence files matched; searches by class
  return the new entries.
- EVA suite with Docker running: 412 tests, OK (skipped=3), raw output in
  `test-outputs/test-output-dec24-upgrade-full-suite.txt`. (A first run flagged the new alert
  sender in the network check; it was added to that test's list with its reason.)
- The gateway and agent images were rebuilt with this code, and the Docker tests (sandbox,
  egress bypass, agents in Docker, VPS stack) passed: `test-outputs/test-output-dec24-docker.txt`.
- Engine suite (tests_core): 2,968 passed, 4 skipped, 3 xfailed.

### Not verified

- No real alert was sent to Telegram, Discord or ntfy (no tokens here).
- No agent scan ran with `hunter_effort`, so how much it saves isn't measured. EVA's engine
  prices its own budget at the hunter model's price, so its `--max-budget` count is on the high
  side when cheaper sub-agents run; the gateway's ledger uses the real per-model prices.
- `eva update` was not run against GitHub, and its image rebuild was not run for real.
- Devox and the HackerOne report index were not re-imported (their upstream commits are unchanged).

## Any provider, mixed per job (Dec 24)

### Verified (run here)

- EVA's real model stack (the engine's OpenAI Agents SDK and LiteLLM, run with the engine's
  Python) through the gateway's new `/v1/route`, against fake providers: a DeepSeek-like
  Anthropic-shaped one got `/v1/messages`, model `deepseek-flash` and its own key; a
  Token-Harbor-like OpenAI-shaped one got `/v1/chat/completions`, model `qwen4-max` and
  `Authorization: Bearer` with its own key and no `x-api-key`. Each was priced at its own model's
  price (cached OpenAI tokens at a tenth). A wrong shape and an unlisted model were refused
  before anything was sent (`test_phase11_agents_llm`, 5 tests).
- The engine accepts a mixed `EVA_EFFORT_LLMS` (Anthropic- and OpenAI-shaped, three providers)
  on one gateway endpoint (`resolve_effort_models`).
- Router refusals over plain HTTP: wrong shape, unknown provider, no provider part, unlisted model,
  a route that may keep prompts, a path other than the two, and the per-provider daily cap (429);
  no key in the gateway log (`test_any_provider`).
- Config: OpenAI-shaped providers allowed only for hunter and hunter_effort; `:free` ids and
  `keeps_prompts` models refused unless `allow_prompt_keeping: true`.
- The four presets load; `eva providers use` switches and keeps a timestamped backup; `eva doctor`
  shows the models per job and which keys are missing.

### Not verified

- No real DeepSeek or Token Harbor key was used, so nothing here proves that their live
  endpoints accept EVA's requests with tools over a whole agent run, or that the model names and
  prices are still current. Only a real key and a short run can prove that.
- Token Harbor's free-model ids: its pages don't show how free models are named. EVA catches ids
  ending in `:free` (from a copy of its FAQ, not confirmed on its site) and any model you mark
  `keeps_prompts: true`; the safe setting is to keep free models switched off in the account.
- DeepSeek's cache-hit price is 2% of input, but EVA counts 10%, and peak prices are used, so its
  spend count is on the high side.
- EVA suite with Docker running: 422 tests, OK (skipped=3), output in
  `test-outputs/test-output-any-provider-full-suite.txt`. Images rebuilt with this code; the
  Docker tests (sandbox, egress bypass, agents in Docker with the new `/v1/route` base, VPS stack)
  passed: `test-outputs/test-output-any-provider-docker.txt`.

## Proof scripts, retests, writes, coverage gaps, gray-box, Strix fixes (Dec 25)

What was run here, and what was not:

- Full EVA suite with Docker running: 447 tests; the one failure (the network-module allowlist did not yet list eva/source_review.py, whose regexes name HTTP client calls) is fixed and that test passes; output in test-outputs/test-output-dec25-full-suite.txt.
- Strix upstream: the 30 commits after 1.8.1 (Dec 13 to 24, main at 1435efc2) merged into eva_core
  with EVA's renaming applied to both sides first; 2 conflicts fixed by hand (runner.py,
  test_cost_tracking.py). Engine suite: 3,082 passed, 4 skipped, 3 xfailed (one test needed the
  upstream pyproject.toml it reads, now copied to third_party/eva_core/).
- Proof scripts (tests/test_proof_scripts.py): verdict rules, the docker command (no mounts, the
  script on stdin, read-only, no capabilities, user 10001, tools network, proxy settings, CA by
  environment), import of an agent report into validated only when both runs pass, retest. The
  Docker test ran real containers of eva:dev on an internal network with a stand-in proxy: attack
  run printed the marker, control run did not, writing to the filesystem failed, the CA arrived,
  a direct connection with the proxy unset failed.
- Write pass (tests/test_matrix_writes.py): against a stand-in app: vulnerable app confirmed and the
  victim's value restored; safe app not reproduced; no-login write reported as broken auth; a held
  write not retried; DELETE both ways; picking writes from the evidence log; duplicates not filed twice.
- Coverage from traffic and source maps (tests/test_traffic_coverage.py), gray-box
  (tests/test_source_review.py): passed.
- NOT run: a proof script written by a real agent against a real program, the write pass against a
  real app through the real gateway's write policy, and `--source` with a real agent run. These
  need your keys and a program.
