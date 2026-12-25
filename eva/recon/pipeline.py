"""Deterministic recon. No model involved.

Every request goes through the gateway, so the scope gate and the per-host
rate limit apply to recon exactly as to hunting. Links that leave scope are
listed in out_of_scope.json and never requested. Output is clean JSON files in
the program's recon/ folder; each item cites the evidence IDs it came from.

Target content is untrusted. Recon only parses it with fixed rules; nothing
in it is ever treated as an instruction.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from ..scope.gate import decide
from ..scope.model import Scope

COMMON_PATHS = ("/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/api-docs",
                "/v2/api-docs", "/.well-known/security.txt")
JS_PATH = re.compile(r"""["'`](/(?:[A-Za-z0-9_\-.~]+/?)*[A-Za-z0-9_\-.~]*(?:\$\{[^}]+\})?)["'`]""")
# Template literals with a host prefix and id slots:
#   `${this.hostServer}/rest/basket/${t}/checkout`  ->  /rest/basket/{id}/checkout
JS_TEMPLATE = re.compile(r"`(?:\$\{[^}`]{1,80}\})?(/(?:[A-Za-z0-9_\-.~/]|\$\{[^}`]{1,80}\})*)`")
_SLOT = re.compile(r"\$\{[^}`]{1,80}\}")
API_HINT = re.compile(r"^/(api|rest|v\d+|graphql|auth|admin|user|account)", re.I)
SOURCE_MAP = re.compile(r"[#@]\s*sourceMappingURL=(\S+)")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def template(path: str) -> str:
    """/api/orders/102 -> /api/orders/{id}; uuids -> {uuid}; long hex -> {hex}."""
    out = []
    for seg in path.split("/"):
        if seg.isdigit():
            out.append("{id}")
        elif UUID.match(seg):
            out.append("{uuid}")
        elif len(seg) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", seg):
            out.append("{hex}")
        elif seg.startswith("${"):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out)


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.inline_js: list[str] = []
        self._form: dict | None = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link", "area") and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").upper(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None and a.get("name"):
            field_ = {"name": a["name"], "type": a.get("type", tag)}
            if a.get("value"):
                field_["value"] = str(a["value"])[:200]  # the form's default value (target content: data only)
            self._form["inputs"].append(field_)
        elif tag in ("iframe", "frame") and a.get("src"):
            self.links.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline_js.append(data)


def _clean(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


def _js_paths(js: str) -> list[str]:
    """Paths named in JavaScript: plain string literals, string + id
    concatenations ("/api/x/" + id) and template literals, with or without a
    host prefix (`${host}/api/x/${id}/y`). Each ${...} slot becomes {id}."""
    found = set()

    def keep(p: str) -> None:
        if len(p) < 2 or p.startswith("//") or " " in p:
            return
        if re.search(r"\.(png|jpe?g|gif|svg|css|woff2?|ico|map)$", p, re.I):
            return
        p = _SLOT.sub("{id}", p)
        p = re.sub(r"/{2,}", "/", p)
        if p.endswith("/") and len(p) > 1:
            p = p.rstrip("/") + "/{id}"  # "/api/x/" + id
        if p in ("/", "/{id}"):
            return
        found.add(p)

    for m in JS_PATH.finditer(js):
        keep(m.group(1))
    for m in JS_TEMPLATE.finditer(js):
        keep(m.group(1))
    return sorted(found)


def run_recon(egress, scope: Scope, out_dir: str, seeds: list[str], *, session: str | None = None,
              max_pages: int = 60, events=None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    queue: deque[str] = deque()
    seen: set[str] = set()
    out_of_scope: dict[str, str] = {}
    pages, js_files, forms, source_maps = [], [], [], []
    endpoints: dict[str, dict] = {}
    refusals: list[dict] = []
    requests_made = 0
    body_hashes: set[str] = set()
    duplicate_bodies = 0

    def add_endpoint(path: str, source: str, eid: str | None, method: str = "GET", status=None):
        t = template(path)
        e = endpoints.setdefault(t, {"endpoint": t, "methods": [], "examples": [], "sources": [],
                                     "evidence_ids": [], "status_seen": []})
        if method not in e["methods"]:
            e["methods"].append(method)
        if path != t and path not in e["examples"] and len(e["examples"]) < 5:
            e["examples"].append(path)
        if source not in e["sources"]:
            e["sources"].append(source)
        if eid and eid not in e["evidence_ids"]:
            e["evidence_ids"].append(eid)
        if status is not None and status not in e["status_seen"]:
            e["status_seen"].append(status)

    def enqueue(url: str, why: str):
        url = _clean(url)
        if url in seen:
            return
        seen.add(url)
        d = decide(scope, "GET", url)
        if not d.allowed:
            out_of_scope[url] = f"{d.verdict}: {d.reason} (found via {why})"
            return
        queue.append(url)

    origins = set()
    for s in seeds:
        enqueue(s, "seed")
        p = urlsplit(s)
        origins.add(f"{p.scheme}://{p.netloc}")
    for o in sorted(origins):
        for cp in COMMON_PATHS:
            enqueue(o + cp, "common path")

    while queue and requests_made < max_pages:
        url = queue.popleft()
        r = egress.request({"method": "GET", "url": url, "session": session})
        requests_made += 1
        if not r.get("ok"):
            refusals.append({"url": url, "result": r.get("refused") or "error",
                             "reason": r.get("reason") or r.get("error")})
            continue
        eid = r["evidence_id"]
        status = r["status"]
        full = egress.evidence(eid) or {}
        body = full.get("resp_body") or ""
        ctype = next((v for k, v in r.get("headers", []) if k.lower() == "content-type"), "")
        path = urlsplit(url).path or "/"
        if events:
            events.emit("recon_fetch", url=url, status=status, evidence_id=eid)
        if r.get("redirect"):
            loc = r["redirect"]["location"]
            if r["redirect"]["in_scope"]:
                enqueue(loc, f"redirect from {url}")
            else:
                out_of_scope[_clean(loc)] = f"redirect target out of scope (from {url})"
        if status == 404 and path in COMMON_PATHS:
            continue
        # Single-page apps answer every path with the same page; relative links
        # on it then resolve deeper and deeper. A body seen before is not parsed again.
        digest = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
        if ("html" in ctype or "javascript" in ctype) and digest in body_hashes:
            duplicate_bodies += 1
            continue
        body_hashes.add(digest)
        if API_HINT.match(path) or "json" in ctype:
            add_endpoint(path, "fetched", eid, status=status)
        if "html" in ctype:
            parser = _Links()
            try:
                parser.feed(body)
            except Exception:  # noqa: BLE001 - malformed HTML is normal; keep what parsed
                pass
            pages.append({"url": url, "status": status, "evidence_id": eid,
                          "links": len(parser.links), "forms": len(parser.forms)})
            for href in parser.links:
                if href.startswith(("mailto:", "javascript:", "tel:", "#")):
                    continue
                enqueue(urljoin(url, href), f"link on {url}")
            for src in parser.scripts:
                enqueue(urljoin(url, src), f"script on {url}")
            for f in parser.forms:
                action = urljoin(url, f["action"] or url)
                forms.append({"page": url, "action": _clean(action), "method": f["method"],
                              "inputs": f["inputs"], "evidence_id": eid})
                if decide(scope, f["method"], action).verdict != "deny":
                    add_endpoint(urlsplit(action).path, f"form on {url}", eid, method=f["method"])
            for js in parser.inline_js:
                for p in _js_paths(js):
                    add_endpoint(p, f"inline script on {url}", eid)
        elif path.endswith(".map") and status == 200 and body.lstrip().startswith("{"):
            # A source map: the original (unminified) source files, often with routes and
            # internal names the bundle hides. Read for paths only; never run.
            try:
                sm = json.loads(body)
            except ValueError:
                sm = None
            if isinstance(sm, dict) and isinstance(sm.get("sources"), list):
                contents = [c for c in (sm.get("sourcesContent") or []) if isinstance(c, str)]
                paths = sorted({p for c in contents for p in _js_paths(c)})
                source_maps.append({"url": url, "evidence_id": eid, "sources": len(sm["sources"]),
                                    "with_source_text": len(contents), "paths_found": len(paths),
                                    "sample_sources": [str(x)[:120] for x in sm["sources"][:15]]})
                for p in paths:
                    if API_HINT.match(p):
                        add_endpoint(p, f"source map {path}", eid)
        elif "javascript" in ctype or path.endswith(".js"):
            paths = _js_paths(body)
            js_files.append({"url": url, "evidence_id": eid, "paths_found": len(paths)})
            for p in paths:
                if API_HINT.match(p):
                    add_endpoint(p, f"js {path}", eid)
            m = SOURCE_MAP.search(body[-4000:])
            if m and not m.group(1).startswith("data:"):
                enqueue(urljoin(url, m.group(1)), f"source map of {url}")
        elif path == "/robots.txt" and status == 200:
            for line in body.splitlines():
                if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
                    val = line.split(":", 1)[1].strip()
                    if val.startswith("/"):
                        add_endpoint(val.rstrip("*") or "/", "robots.txt", eid)
        elif "json" in ctype and status == 200:
            try:
                doc = json.loads(body)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
                for p, ops in doc["paths"].items():
                    for m in (ops or {}):
                        if m.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                            add_endpoint(re.sub(r"\{[^}]+\}", "{id}", p), "openapi", eid, method=m.upper())

    # Endpoints with an id slot: also note the collection endpoint they belong to.
    for t in list(endpoints):
        if t.endswith("/{id}"):
            endpoints[t]["collection"] = t[: -len("/{id}")]
            endpoints[t]["has_object_id"] = True
        else:
            endpoints[t]["has_object_id"] = False

    result = {
        "pages.json": sorted(pages, key=lambda x: x["url"]),
        "endpoints.json": sorted(endpoints.values(), key=lambda x: x["endpoint"]),
        "forms.json": forms,
        "js_files.json": js_files,
        "source_maps.json": source_maps,
        "out_of_scope.json": [{"url": u, "reason": why} for u, why in sorted(out_of_scope.items())],
        "refusals.json": refusals,
    }
    summary = {"requests": requests_made, "pages": len(pages), "endpoints": len(endpoints),
               "object_id_endpoints": sum(1 for e in endpoints.values() if e["has_object_id"]),
               "forms": len(forms), "js_files": len(js_files), "source_maps": len(source_maps), "out_of_scope_skipped": len(out_of_scope),
               "refused_by_gateway": len(refusals), "repeated_bodies_skipped": duplicate_bodies,
               "stopped_at_page_cap": bool(queue)}
    result["summary.json"] = summary
    for name, data in result.items():
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
    return summary
