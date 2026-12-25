# Third-party notice: the base of EVA's agent team

EVA's agent team (the eva_core/ package) is built on Strix (https://github.com/usestrix/strix),
Copyright the Strix authors, licensed under the Apache License 2.0 (third_party/eva_core/LICENSE,
also eva_core/LICENSE). This notice and the licence must stay with the code.

- Source: Strix 1.8.1, upstream commit 0ac7e0ee646a00a29edbd771ef265141e39dc207.
- Updated Dec 25, 2026 to upstream main at commit 1435efc2 (the 30 upstream commits from Dec 13
  to Dec 24 after 1.8.1; no newer release exists), merged with EVA's changes below. pyproject.upstream.toml
  and uv.lock are that commit's, unchanged.
  The copy you supplied (strix-main.zip in bhavyaop7/skills) was compared file by file
  with that commit and is identical.
- Where it is: eva_core/ (the package, upstream "strix/"), tests_core/ (its tests, upstream
  "tests/"), sandbox/eva-sandbox/ (its sandbox image files, upstream "containers/"),
  third_party/eva_core/uv.lock and pyproject.upstream.toml (its pinned dependencies, unchanged).
- The first commit that adds these files adds them unchanged. Every change EVA makes
  to them comes in later commits and is listed below, as section 4(b) of the licence asks.

## Changes EVA makes to the upstream files

(kept up to date by each commit that changes a file under eva_core/; each changed line is marked "Eva change".
Paths below are the current ones; the upstream path has eva_core/ in place of eva_core/.)

- eva_core/runtime/docker_client.py: a sandbox starts only on the internal Docker network named by
  EVA_DOCKER_SANDBOX_NETWORK, with no published ports, no host network and no extra hosts. There is
  no switch to turn this off (SandboxNetworkLockError otherwise).
- eva_core/runtime/eva_gateway.py (new file): installs the gateway's CA in the sandbox, points Caido's
  upstream proxy (or the pass-through relay) at the gateway, and checks the gateway answers before the
  scan starts.
- eva_core/runtime/session_manager.py: calls eva_gateway.prepare after the proxy bootstrap.
- eva_core/core/runner.py: proxy_upstream defaults to EVA_GATEWAY_PROXY.
- eva_core/interface/update_check.py: the update check and self-update are always off.
- eva_core/config/settings.py: telemetry defaults to off.
- eva_core/telemetry/posthog.py, eva_core/telemetry/scarf.py: telemetry is never sent, whatever the settings.
- tests_eva_core/: tests for the above; four update-check tests are skipped with the reason.
- The whole package is renamed for EVA (commit "EVA-only naming"): the package strix -> eva_core, the
  tests tests -> tests_core, every user-facing name, message and environment variable STRIX_* ->
  EVA_* (except the ones the upstream sandbox image itself reads: STRIX_HOST_UID, STRIX_HOST_GID,
  STRIX_DISABLE_PROXY, STRIX_CAIDO_URL, STRIX_CAIDO_ALLOWED_DOMAINS), the runs folder strix_runs ->
  eva_runs, ~/.strix -> ~/.eva, the terminal UI binary strix-tui -> eva-tui.
- eva_core/runtime/docker_client.py: the sandbox image is called eva-sandbox:<tag> locally; a missing
  one is pulled from ghcr.io/usestrix/strix-sandbox:<tag> and tagged.
- eva_core/config/settings.py: the default sandbox image is eva-sandbox:1.4.2.
- eva_core/interface/main.py, cli_args.py: the hosted-platform commands (cloud) and the web run viewer
  (view) are off; the end-of-scan footer has no upstream links or offers.
- eva_core/interface/viewer/frontend/ and static/ removed (the web viewer; EVA's is `eva dashboard`).
- eva_core/interface/auth_cli.py, tui/internal/app/view.go: no upstream links on the sign-in page and
  the splash screen.
- tests_core/: test_install_script.py and the PyInstaller spec test removed (they test the upstream
  installer and build files, which EVA does not ship); imports of tests.* read tests_core.*.
- tests_core/test_cloud_cli_runtime.py: the root-help test now checks that `eva cloud` is not listed.
- eva_core/agents/prompt.py: every agent also loads the operator's shared skills named in
  EVA_SHARED_SKILLS (EVA sets them to its hunter playbook and proof standard), in the cached prefix.
- eva_core/interface/control.py (new file): live control of a running scan from outside the process.
  With EVA_CONTROL_DIR set, it reads commands appended to control.jsonl (say, pause, resume, stop),
  answers each in control-log.jsonl and writes live.json (agents and their status).
- eva_core/interface/cli.py, eva_core/interface/tui/runtime.py: start and stop that watcher with the scan.
- eva_core/skills/__init__.py: the packaged pages reconnaissance/internal_network and
  technologies/active_directory are not offered to hunts (bug bounty scopes are public-facing); the
  files are unchanged and stay searchable in the knowledge base.
- eva_core/skills/vulnerabilities/weak_password_detection.md: a note at the top limits the page to
  default credentials, password policy and rate limits on EVA's own test accounts; the rest is unchanged.
