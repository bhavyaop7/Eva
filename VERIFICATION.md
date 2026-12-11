# VERIFICATION

One section per phase: what was tested, exact commands, exact results, and what is still untested.

## Phase 1: workspace, scope.yaml, egress gateway, evidence.db, step counter

Run on 2026-12-11 in a Linux cloud container (Python 3.13.18, Docker Engine 29.10.1).
Not yet run on Windows. Full raw output: `test-output-phase1-linux.txt`.

### Commands

```
HACKBOT_SKIP_BUILD=1 python3 -m unittest discover -s tests -t tests -v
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
- **Session health check** before a hunt arrives with the hunter in Phase 4.
- **Third-party DNS.** A third-party host with policy `read` is resolved and checked for private
  addresses like any host, but there is no check that a scope host's DNS points into a third party.
- Deviation from the Phase 0 plan: one `sandbox/Dockerfile` for both containers instead of
  separate gateway and engine Dockerfiles; compose decides what each container can reach.
