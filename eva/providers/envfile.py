"""Read .env without printing it. Keys live only in .env (you fill it in).

Lines are KEY=VALUE; blank lines and lines starting with # are skipped; a
value may be wrapped in single or double quotes. Nothing here logs values.
"""

from __future__ import annotations

import os
import re

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


class EnvError(Exception):
    pass


def read_env(path: str) -> dict[str, str]:
    if not os.path.exists(path):
        return {}
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = _LINE.match(line)
            if not m:
                raise EnvError(f".env line {n} is not KEY=VALUE (value not shown)")
            key, val = m.group(1), m.group(2)
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                val = val[1:-1]
            out[key] = val
    return out


ENV_EXAMPLE = """\
# Copy this file to .env and fill in only the keys you use.
# .env is gitignored. Never paste a key into a chat.
ANTHROPIC_API_KEY=
DEEPSEEK_API_KEY=
TOKENHARBOR_API_KEY=
ZAI_API_KEY=
"""
