# VERIFICATION

One section per phase: what was tested, exact commands, exact results, and what is still untested.

## Phase 1: workspace, scope.yaml, egress gateway, evidence.db, step counter

Run on 2026-12-11 in a Linux cloud container (Python 3.13.18, Docker Engine 29.10.1).
Not yet run on Windows. Full raw output: `test-output-phase1-linux.txt`.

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

Full raw output of every test, Phase 1 included: `test-output-phases1-7-linux.txt`.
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

The raw files `test-output-phases1-7-linux.txt` and `eval-results/` now hold these post-rename
runs; the figures in the sections above came from the pre-rename runs.
`test-output-phase1-linux.txt` is the original Phase 1 record and still says hackbot.
