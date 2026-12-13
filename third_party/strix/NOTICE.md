# Strix in Eva

Eva is built on Strix (https://github.com/usestrix/strix), Copyright the Strix authors,
licensed under the Apache License 2.0 (third_party/strix/LICENSE, also strix/LICENSE).

- Source: Strix 1.8.1, upstream commit 0ac7e0ee646a00a29edbd771ef265141e39dc207.
  The copy you supplied (strix-main.zip in bhavyaop7/skills) was compared file by file
  with that commit and is identical.
- Where it is: strix/ (the package), tests_strix/ (its tests), sandbox/strix/ (its
  sandbox image files), third_party/strix/uv.lock and pyproject.upstream.toml (its
  pinned dependencies).
- The first commit that adds these files adds them unchanged. Every change Eva makes
  to Strix's files comes in later commits and is listed below, as section 4(b) of
  the licence asks.

## Changes Eva makes to Strix's files

(kept up to date by each commit that changes a file under strix/; each changed line is marked "Eva change")

- strix/runtime/docker_client.py: a sandbox starts only on the internal Docker network named by
  STRIX_DOCKER_SANDBOX_NETWORK, with no published ports, no host network and no extra hosts. There is
  no switch to turn this off (SandboxNetworkLockError otherwise).
- strix/runtime/eva_gateway.py (new file): installs the gateway's CA in the sandbox, points Caido's
  upstream proxy (or the pass-through relay) at the gateway, and checks the gateway answers before the
  scan starts.
- strix/runtime/session_manager.py: calls eva_gateway.prepare after the proxy bootstrap.
- strix/core/runner.py: proxy_upstream defaults to EVA_GATEWAY_PROXY.
- strix/interface/update_check.py: the update check and self-update are always off.
- strix/config/settings.py: telemetry defaults to off.
- strix/telemetry/posthog.py, strix/telemetry/scarf.py: telemetry is never sent, whatever the settings.
- tests_strix/: tests for the above; four update-check tests are skipped with the reason.
