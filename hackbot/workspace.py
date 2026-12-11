"""Program workspace: one folder per program under programs/."""

from __future__ import annotations

import os
import re

SUBDIRS = ("recon", "sessions", "unproven", "findings", "review", "runs", "logs")

NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

SCOPE_TEMPLATE = """\
# scope.yaml for {name}
# Copy the program's rules here. The harness refuses to start until both
# automation_allowed and ai_testing_allowed are true, so check the program's
# policy on automated and AI-assisted testing before changing them.

program: {name}
automation_allowed: false
ai_testing_allowed: false
report_channel: "fill in: platform and program page"
rewards: {{critical: 0, high: 0, medium: 0, low: 0}}

# Labs on your own machine need this; live programs should leave it false.
allow_private_addresses: false

# Exact hosts, host:port, or *.example.com (subdomains only).
# A host without a port allows 80 and 443 only.
hosts:
  - "app.example.com"
  # - host: "api.example.com"
  #   paths: {{allow: ["/v2/*"], deny: ["/v2/admin*"]}}

paths:
  allow: ["/*"]
  deny: []

methods:
  allowed: [GET, HEAD, OPTIONS]
  # Anything outside GET/HEAD/OPTIONS always needs your approval.
  need_approval: [POST, PUT, PATCH, DELETE]

rate_limit:
  default_rps: 1
  per_host: {{}}

required_headers: {{}}
  # X-Bug-Bounty: "your-handle"

redirects:
  follow: false

# SSO, storage and CDN hosts the app uses but the program does not own.
# policy deny: never requested. policy read: GET/HEAD only.
third_party: []
  # - host: "*.s3.amazonaws.com"
  #   policy: deny

on_violation: halt
"""

GITIGNORE = """\
# secrets and target data never go to git
.env
programs/*/sessions/
programs/*/evidence.db
programs/*/evidence.db-*
programs/*/runs/
programs/*/logs/
programs/*/recon/
programs/*/unproven/
programs/*/findings/
programs/*/review/
__pycache__/
*.pyc
"""


def init_program(root: str, name: str) -> str:
    if not NAME.match(name):
        raise ValueError("program name: lowercase letters, digits, - and _ only")
    path = os.path.join(root, "programs", name)
    os.makedirs(path, exist_ok=True)
    for sub in SUBDIRS:
        os.makedirs(os.path.join(path, sub), exist_ok=True)
    scope = os.path.join(path, "scope.yaml")
    if not os.path.exists(scope):
        with open(scope, "w", encoding="utf-8") as fh:
            fh.write(SCOPE_TEMPLATE.format(name=name))
    mem = os.path.join(path, "memory.md")
    if not os.path.exists(mem):
        with open(mem, "w", encoding="utf-8") as fh:
            fh.write("# memory for " + name + "\n")
    return path
