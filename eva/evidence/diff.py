"""diff_identity: compare two recorded exchanges without judging them.

It reports what differs between two evidence records (status, content type,
body, JSON fields) and whether the two were sent with the same session label.
It never reads or returns credential values: evidence is redacted on write,
and only the session label is compared. It gives no verdict; the validator
and the gates decide what a difference means.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

MAX_FIELDS = 50


def _ctype(rec: dict) -> str:
    for k, v in rec.get("resp_headers") or []:
        if k.lower() == "content-type":
            return v
    return ""


def _json(body):
    try:
        return json.loads(body or "")
    except ValueError:
        return None


def _flatten(obj, prefix: str = "", out: dict | None = None, depth: int = 0) -> dict:
    out = {} if out is None else out
    if depth > 8 or len(out) > 2000:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}.{k}" if prefix else str(k), out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            _flatten(v, f"{prefix}[{i}]", out, depth + 1)
    else:
        out[prefix or "$"] = obj
    return out


def diff_identity(a: dict, b: dict) -> dict:
    """a and b are evidence records as EvidenceStore.get returns them."""
    out = {
        "a": {"evidence_id": a.get("id"), "method": a.get("method"), "path": urlsplit(a.get("url") or "").path,
              "session": a.get("session") or "none", "status": a.get("status"), "content_type": _ctype(a)},
        "b": {"evidence_id": b.get("id"), "method": b.get("method"), "path": urlsplit(b.get("url") or "").path,
              "session": b.get("session") or "none", "status": b.get("status"), "content_type": _ctype(b)},
    }
    out["same_session"] = out["a"]["session"] == out["b"]["session"]
    out["same_path"] = out["a"]["path"] == out["b"]["path"]
    out["same_status"] = a.get("status") == b.get("status")
    ba, bb = a.get("resp_body"), b.get("resp_body")
    ja, jb = _json(ba), _json(bb)
    if ja is not None and jb is not None:
        out["body_equal"] = ja == jb
        fa, fb = _flatten(ja), _flatten(jb)
        changed = sorted(k for k in set(fa) & set(fb) if fa[k] != fb[k])
        only_a = sorted(set(fa) - set(fb))
        only_b = sorted(set(fb) - set(fa))
        out["json"] = {"changed_fields": changed[:MAX_FIELDS], "only_in_a": only_a[:MAX_FIELDS],
                       "only_in_b": only_b[:MAX_FIELDS], "fields_a": len(fa), "fields_b": len(fb),
                       "truncated": max(len(changed), len(only_a), len(only_b)) > MAX_FIELDS}
    else:
        out["body_equal"] = (ba or "").strip() == (bb or "").strip()
        out["length_a"], out["length_b"] = len(ba or ""), len(bb or "")
    out["note"] = "facts only; the validator and the gates decide what a difference means"
    return out
