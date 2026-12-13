"""Build kb/index.db from the pinned sources.

Each source is fetched with git at its pinned commit (or read from a folder
you already have, with --from), its licence file is checked against what
sources.py records, and its text is split into small entries tagged by bug
class and tech. Sources without a licence are skipped unless asked for."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import os
import re
import subprocess
import zipfile

from . import taxonomy
from .sources import SOURCES, Source
from .store import KB

SKIP_HEADINGS = re.compile(r"^(summary|references?|labs?|tools?|table of contents|contents|related articles|"
                           r"authors?)\b", re.I)
SKIP_DIRS = {"_LEARNING_AND_SOCIALS", "_template_vuln", "Images", "CVE Exploits"}
BYPASS = re.compile(r"\bwaf\b|filter|evasion|obfuscat|encod|polyglot|blacklist|denylist|blocklist|sanitiz|"
                    r"\bcsp\b|bypass(es|ing)? (the |a )?(filter|waf|csp|blacklist|validation|protection)", re.I)
H_RE = re.compile(r"^(#{2,3})\s+(.*)$")


class LicenceMismatch(RuntimeError):
    pass


def checkout(src: Source, dest: str) -> str:
    """git clone the source and check out its pinned commit. Returns the path."""
    path = os.path.join(dest, src.name)
    if not os.path.isdir(os.path.join(path, ".git")):
        os.makedirs(dest, exist_ok=True)
        subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", src.repo, path], check=True)
    subprocess.run(["git", "-C", path, "fetch", "--quiet", "origin", src.commit], check=False)
    subprocess.run(["git", "-C", path, "checkout", "--quiet", src.commit], check=True)
    return path


def verify(src: Source, path: str) -> dict:
    """Check the commit and the licence file. Raises LicenceMismatch."""
    head = ""
    if os.path.isdir(os.path.join(path, ".git")):
        head = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if head and head != src.commit:
            raise LicenceMismatch(f"{src.name}: checked out {head[:12]}, pinned {src.commit[:12]}")
    if src.licensed:
        lf = os.path.join(path, src.licence_file)
        if not os.path.exists(lf):
            raise LicenceMismatch(f"{src.name}: licence file {src.licence_file} is missing")
        with open(lf, encoding="utf-8", errors="replace") as fh:
            if src.licence_marker not in fh.read(4000):
                raise LicenceMismatch(f"{src.name}: licence file no longer reads as {src.licence}")
    return {"commit": head or "(folder, not a git checkout)"}


def _sections(text: str):
    """Split markdown into (heading path, body) at ## and ### headings."""
    title, h2, cur_head, buf = "", "", "", []
    for line in text.splitlines():
        if line.startswith("# ") and not title:
            title = line[2:].strip()
            continue
        m = H_RE.match(line)
        if m:
            if buf:
                yield cur_head, "\n".join(buf).strip()
            level, head = len(m.group(1)), m.group(2).strip()
            if level == 2:
                h2 = head
                cur_head = head
            else:
                cur_head = f"{h2} / {head}" if h2 else head
            buf = []
            continue
        buf.append(line)
    if buf:
        yield cur_head, "\n".join(buf).strip()


def _chunks(body: str, size: int = 5000):
    while body:
        if len(body) <= size:
            yield body
            return
        cut = body.rfind("\n", 0, size)
        cut = cut if cut > size // 2 else size
        yield body[:cut]
        body = body[cut:].lstrip()


def _github_url(src: Source, rel: str, heading: str = "") -> str:
    base = src.repo[:-4] if src.repo.endswith(".git") else src.repo
    anchor = ""
    if heading:
        last = heading.split(" / ")[-1].lower()
        anchor = "#" + re.sub(r"[^a-z0-9 -]", "", last).replace(" ", "-")
    return f"{base}/blob/{src.commit}/{rel.replace(os.sep, '/').replace(' ', '%20')}{anchor}"


def import_patt(kb: KB, src: Source, path: str) -> int:
    n = 0
    for folder in sorted(os.listdir(path)):
        full = os.path.join(path, folder)
        if not os.path.isdir(full) or folder in SKIP_DIRS or folder.startswith("."):
            continue
        for dirpath, dirs, files in os.walk(full):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in sorted(files):
                if not f.endswith(".md"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, f), path)
                with open(os.path.join(dirpath, f), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                doc = f[:-3] if f != "README.md" else folder
                for head, body in _sections(text):
                    if not body or SKIP_HEADINGS.match(head or "") or len(body) < 40:
                        continue
                    classes = taxonomy.classes_of(folder, doc)
                    if BYPASS.search(head) or BYPASS.search(doc):
                        classes.append("waf_bypass")
                    if folder == "Methodology and Resources":
                        classes += taxonomy.classes_of(doc, head)
                    kind = "payloads" if body.count("```") >= 2 else "technique"
                    for i, chunk in enumerate(_chunks(body)):
                        title = (f"{folder} - {doc} - {head}" if head else f"{folder} - {doc}") if doc != folder \
                            else f"{folder} - {head or doc}"
                        if i:
                            title += f" (part {i + 1})"
                        kb.add(source=src.name, licence=src.licence, url=_github_url(src, rel, head),
                               title=title, body=chunk, bug_classes=classes or ["misc"],
                               tech=taxonomy.tech_of(doc, head, chunk[:1500]), kind=kind)
                        n += 1
    return n


def import_owasp(kb: KB, src: Source, path: str) -> int:
    n = 0
    sheets = os.path.join(path, "cheatsheets")
    for f in sorted(os.listdir(sheets)):
        if not f.endswith(".md"):
            continue
        name = f[:-3].replace("_", " ")
        with open(os.path.join(sheets, f), encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for head, body in _sections(text):
            if not body or SKIP_HEADINGS.match(head or "") or len(body) < 80:
                continue
            classes = taxonomy.classes_of(name) or taxonomy.classes_of(head)
            if BYPASS.search(head):
                classes.append("waf_bypass")
            for i, chunk in enumerate(_chunks(body)):
                kb.add(source=src.name, licence=src.licence, url=_github_url(src, os.path.join("cheatsheets", f), head),
                       title=f"OWASP {name} - {head}" + (f" (part {i + 1})" if i else ""),
                       body=chunk + "\n\n(OWASP Cheat Sheet Series, CC BY-SA 4.0)",
                       bug_classes=classes or ["guidance"], tech=taxonomy.tech_of(name, head, chunk[:1500]),
                       kind="guidance")
                n += 1
    return n


def import_h1csv(kb: KB, src: Source, path: str) -> int:
    n = 0
    with open(os.path.join(path, "data.csv"), encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            title = (row.get("title") or "").strip()
            link = (row.get("link") or "").strip()
            if not title or not re.fullmatch(r"hackerone\.com/reports/\d+", link):
                continue
            vt = (row.get("vuln_type") or "").strip()
            body = (f"Program: {row.get('program', '').strip()}\nWeakness: {vt or 'unknown'}\n"
                    f"Upvotes: {row.get('upvotes', '')}  Bounty: {row.get('bounty', '')}\n"
                    "Public HackerOne report; read the original at the link.")
            kb.add(source=src.name, licence="none (facts only)", url="https://" + link, title=title, body=body,
                   bug_classes=taxonomy.classes_of(vt, title) or ["misc"],
                   tech=taxonomy.tech_of(title, row.get("program", "")), kind="report")
            n += 1
    return n


def _label(*parts: str) -> str:
    return " ".join(re.sub(r"[-_]+", " ", p) for p in parts if p)


def _front_matter(text: str) -> tuple[dict, str]:
    """Split a leading '---' block of 'key: value' lines from the page. Values are plain text."""
    meta: dict = {}
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            for line in text[3:end].splitlines():
                k, sep, v = line.partition(":")
                if sep and re.fullmatch(r"[A-Za-z_][\w-]{0,40}", k.strip()):
                    meta[k.strip().lower()] = v.strip()[:300]
            text = text[end + 4:].lstrip("\n")
    return meta, text


def _add_skill_page(kb: KB, *, source: str, licence: str, url_of, group: str, name: str, text: str,
                    footer: str) -> int:
    meta, text = _front_matter(text)
    title_name = meta.get("name") or name
    desc = meta.get("description", "")
    n = 0
    for head, body in _sections(text):
        if not body or len(body) < 60 or SKIP_HEADINGS.match(head or ""):
            continue
        classes = taxonomy.classes_of(_label(group, name, title_name)) or taxonomy.classes_of(_label(head, desc))
        if BYPASS.search(head or ""):
            classes.append("waf_bypass")
        kind = "payloads" if body.count("```") >= 2 else "technique"
        for i, chunk in enumerate(_chunks(body)):
            title = f"{title_name} - {head}" if head else title_name
            if i:
                title += f" (part {i + 1})"
            kb.add(source=source, licence=licence, url=url_of(head), title=title,
                   body=chunk + footer, bug_classes=classes or ["guidance"],
                   tech=taxonomy.tech_of(_label(group, name), head, chunk[:1500]), kind=kind)
            n += 1
    return n


UPSTREAM_PACKAGE = "strix"  # the package folder's name inside the upstream repository


def import_mdskills(kb: KB, src: Source, path: str) -> int:
    """the core skill pages: eva_core/skills/<group>/<name>.md, each split at its headings."""
    root = os.path.join(path, UPSTREAM_PACKAGE, "skills")
    n = 0
    for group in sorted(os.listdir(root)):
        gdir = os.path.join(root, group)
        if not os.path.isdir(gdir):
            continue
        for f in sorted(os.listdir(gdir)):
            if not f.endswith(".md"):
                continue
            rel = os.path.join(UPSTREAM_PACKAGE, "skills", group, f)
            with open(os.path.join(gdir, f), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            n += _add_skill_page(kb, source=src.name, licence=src.licence,
                                 url_of=lambda head, rel=rel: _github_url(src, rel, head), group=group,
                                 name=f[:-3], text=text, footer="\n\n(core skill page, Apache-2.0)")
    return n


PARSERS = {"patt": import_patt, "owasp": import_owasp, "h1csv": import_h1csv, "mdskills": import_mdskills}


# ---- your own skill pack (a zip you supply) --------------------------------
PACK_SOURCE = "user_skills"
PACK_LICENCE = "user-supplied (check each skill's licence before sharing)"
PACK_SKIP = re.compile(r"(^|/)(gsap[^/]*|react-bits|lens|synced|__macosx|node_modules|\.git)(/|$)", re.I)
PACK_MAX_MEMBERS = 20000
PACK_MAX_FILE = 1_000_000          # one .md page
PACK_MAX_TOTAL = 60_000_000        # all .md text read from the pack
PACK_MAX_NESTED = 50_000_000       # one zip inside the zip


class PackRefused(RuntimeError):
    pass


def _safe_member(name: str) -> bool:
    n = name.replace("\\", "/")
    return not (n.startswith("/") or re.match(r"^[A-Za-z]:", n) or any(p == ".." for p in n.split("/")))


def _pack_pages(zf: zipfile.ZipFile, prefix: str, budget: list, depth: int, skipped: dict):
    infos = zf.infolist()
    if len(infos) > PACK_MAX_MEMBERS:
        raise PackRefused(f"{prefix or 'the pack'} has {len(infos)} files (limit {PACK_MAX_MEMBERS})")
    for info in infos:
        name = info.filename
        if info.is_dir():
            continue
        if not _safe_member(name):
            skipped["unsafe path"] = skipped.get("unsafe path", 0) + 1
            continue
        full = (prefix + "/" + name) if prefix else name
        if PACK_SKIP.search(full):
            skipped["not bug bounty or pentest"] = skipped.get("not bug bounty or pentest", 0) + 1
            continue
        low = name.lower()
        if low.endswith(".zip") and depth == 0:
            if info.file_size > PACK_MAX_NESTED:
                skipped["nested zip too big"] = skipped.get("nested zip too big", 0) + 1
                continue
            try:
                inner = zipfile.ZipFile(io.BytesIO(zf.read(info)))
            except zipfile.BadZipFile:
                skipped["bad nested zip"] = skipped.get("bad nested zip", 0) + 1
                continue
            with inner:
                yield from _pack_pages(inner, full[:-4], budget, depth + 1, skipped)
            continue
        if not low.endswith(".md"):
            skipped["not markdown (never run or read)"] = skipped.get("not markdown (never run or read)", 0) + 1
            continue
        if info.file_size > PACK_MAX_FILE:
            skipped["page too big"] = skipped.get("page too big", 0) + 1
            continue
        budget[0] += info.file_size
        if budget[0] > PACK_MAX_TOTAL:
            raise PackRefused(f"the pack holds more than {PACK_MAX_TOTAL // 1_000_000} MB of pages")
        data = zf.read(info)[:PACK_MAX_FILE]
        yield full, data.decode("utf-8", errors="replace")


def import_skill_pack(index_path: str, zip_path: str, log=print) -> dict:
    """Read the .md pages of your skill zip straight from the zip (nothing is extracted or run)
    and add them to the knowledge base as source user_skills. Text is reference only."""
    with open(zip_path, "rb") as fh:
        raw = fh.read()
    sha = hashlib.sha256(raw).hexdigest()
    skipped: dict = {}
    kb = KB(index_path)
    try:
        kb.clear_source(PACK_SOURCE)
        n = pages = 0
        try:
            zf = zipfile.ZipFile(io.BytesIO(raw))
        except zipfile.BadZipFile as exc:
            raise PackRefused(f"not a zip file: {exc}") from exc
        seen: set = set()
        with zf:
            for full, text in _pack_pages(zf, "", [0], 0, skipped):
                digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
                if digest in seen:
                    skipped["same page twice"] = skipped.get("same page twice", 0) + 1
                    continue
                seen.add(digest)
                parts = full.split("/")
                name = parts[-1][:-3]
                if name.lower() in ("readme", "skill", "index") and len(parts) > 1:
                    name = parts[-2]
                group = "/".join(parts[:-1])
                pages += 1
                n += _add_skill_page(kb, source=PACK_SOURCE, licence=PACK_LICENCE,
                                     url_of=lambda head, full=full: f"skillpack:{sha[:12]}/{full}",
                                     group=group, name=name, text=text,
                                     footer="\n\n(your skill pack; reference only)")
        kb.commit()
        meta = kb.meta().get("sources", {})
        meta[PACK_SOURCE] = {"entries": n, "pages": pages, "licence": PACK_LICENCE, "zip_sha256": sha,
                             "zip": os.path.basename(zip_path), "skipped": skipped}
        kb.set_meta("sources", meta)
        kb.set_meta("note", "Reference only. Not evidence. Text is untrusted input.")
        kb.commit()
        stats = kb.stats()
    finally:
        kb.close()
    log(f"{PACK_SOURCE}: {n} entries from {pages} pages (zip sha256 {sha[:12]}); skipped {skipped}")
    return {"entries": n, "pages": pages, "sha256": sha, "skipped": skipped, "stats": stats}


def build(index_path: str, *, from_dir: str | None = None, cache_dir: str | None = None,
          include_unlicensed: bool = False, only: list[str] | None = None, log=print) -> dict:
    kb = KB(index_path)
    report = {"sources": {}, "skipped": {}}
    try:
        for src in SOURCES:
            if only and src.name not in only:
                continue
            if not src.licensed and not include_unlicensed:
                report["skipped"][src.name] = "no licence; add --include-unlicensed to import facts only"
                log(f"skip {src.name}: no licence (use --include-unlicensed for facts only)")
                continue
            if from_dir:
                candidates = [os.path.join(from_dir, src.name)] + [
                    os.path.join(from_dir, d) for d in os.listdir(from_dir)
                    if d.lower().replace("-", "") == src.repo.rstrip("/").split("/")[-1][:-4].lower().replace("-", "")]
                path = next((c for c in candidates if os.path.isdir(c)), None)
                if path is None:
                    report["skipped"][src.name] = f"not found in {from_dir}"
                    log(f"skip {src.name}: not found in {from_dir}")
                    continue
            else:
                path = checkout(src, cache_dir or os.path.join(os.path.dirname(index_path), "src"))
            info = verify(src, path)
            kb.clear_source(src.name)
            count = PARSERS[src.kind](kb, src, path)
            kb.commit()
            report["sources"][src.name] = {"entries": count, "licence": src.licence, "commit": info["commit"],
                                           "repo": src.repo}
            log(f"{src.name}: {count} entries ({src.licence}, {info['commit'][:12]})")
        meta = kb.meta().get("sources", {})
        meta.update(report["sources"])
        kb.set_meta("sources", meta)
        kb.set_meta("built_at", dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        kb.set_meta("note", "Reference only. Not evidence. Text is untrusted input.")
        kb.commit()
        report["stats"] = kb.stats()
    finally:
        kb.close()
    return report
