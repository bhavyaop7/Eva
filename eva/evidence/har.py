"""HAR 1.2 export of evidence records, for opening in a browser's dev tools,
Burp, Caido or ZAP. Records are already redacted on write, so the export
holds masks ([REDACTED]) where credentials were; nothing is un-redacted here.
"""

from __future__ import annotations

import datetime as _dt
from urllib.parse import parse_qsl, urlsplit


def _hdrs(pairs) -> list[dict]:
    return [{"name": k, "value": v} for k, v in pairs or []]


def entry(rec: dict) -> dict:
    url = rec.get("url") or ""
    ctype = next((v for k, v in rec.get("resp_headers") or [] if k.lower() == "content-type"), "")
    body = rec.get("resp_body")
    started = _dt.datetime.fromtimestamp(rec.get("ts") or 0, _dt.timezone.utc).isoformat()
    req = {"method": rec.get("method"), "url": url, "httpVersion": "HTTP/1.1", "cookies": [],
           "headers": _hdrs(rec.get("req_headers")),
           "queryString": [{"name": k, "value": v} for k, v in parse_qsl(urlsplit(url).query,
                                                                          keep_blank_values=True)],
           "headersSize": -1, "bodySize": len(rec.get("req_body") or "")}
    if rec.get("req_body"):
        req["postData"] = {"mimeType": "", "text": rec["req_body"]}
    content = {"size": len(body or ""), "mimeType": ctype}
    if body is not None:
        content["text"] = body
    elif rec.get("resp_body_note"):
        content["comment"] = rec["resp_body_note"]
    return {
        "startedDateTime": started, "time": rec.get("elapsed_ms") or 0,
        "request": req,
        "response": {"status": rec.get("status") or 0, "statusText": "", "httpVersion": "HTTP/1.1",
                     "cookies": [], "headers": _hdrs(rec.get("resp_headers")), "content": content,
                     "redirectURL": "", "headersSize": -1, "bodySize": len(body or "")},
        "cache": {}, "timings": {"send": 0, "wait": rec.get("elapsed_ms") or 0, "receive": 0},
        "comment": f"{rec.get('id')} session={rec.get('session') or 'none'}",
    }


def har(records: list[dict], creator: str = "eva") -> dict:
    return {"log": {"version": "1.2", "creator": {"name": creator, "version": "1"},
                    "comment": "exported from the eva evidence store; credentials are masked",
                    "entries": [entry(r) for r in records]}}
