"""Skills for the agents: EVA's own skill pages plus your skill zip, in the layout the agents read
(`<root>/<category>/<name>.md` with `name` and `description` frontmatter).

`eva skills <zip>` turns the security skills in your zip into agent skill pages under
`kb/agent-skills/` (category `bbp`). The zip is read in memory; only `SKILL.md` text is
used, nothing is extracted or run. Skills that have nothing to do with bug bounty or
pentest work (animation, office documents, assistants' own tooling) are left out.

The agent loop puts a loaded skill's whole text into the agent's prompt and loads up to five per
agent, so a page longer than `MAX_INLINE` characters is cut there. The full text goes to
`kb/agent-skills-full/` and `eva run` places it in the sandbox at
`/workspace/eva-skills/<name>.md`, where the agent can read the rest.

Every imported page starts with a note that the program rules, EVA's scope and the
approval gates come first: the gateway enforces them whatever a page says.
"""

from __future__ import annotations

import io
import os
import re
import zipfile

import yaml

EVA_SKILLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_skills")
MAX_INLINE = 24000
MAX_DESCRIPTION = 160
MAX_FILE = 2_000_000
CATEGORY = "bbp"

# Not bug bounty or pentest skills.
SKIP = {
    "react-bits", "lens", "docs", "docx", "pdf", "pptx", "xlsx", "morning", "import-memory",
    "skill-creator", "google-workspace", "built-in-browser", "chrome-browser", "computer-use",
    "deep-research", "archi-studio", "india-stock-analysis",
}
SKIP_PREFIXES = ("gsap-",)

NOTE = ("> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope "
        "and approval gates come first; where this page says otherwise, follow the brief. "
        "Requests the gateway refuses stay refused.\n\n")

_FRONT = re.compile(r"^---\s*\n(?P<body>.*?)\n---\s*\n", re.DOTALL)


class SkillImportError(Exception):
    pass


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return s[:60] or "skill"


def _skip(name: str) -> bool:
    return name in SKIP or name.startswith(SKIP_PREFIXES)


def _description(meta: dict, body: str, name: str) -> str:
    desc = str(meta.get("description") or "").strip()
    if not desc:
        for line in body.splitlines():
            line = line.strip().lstrip("#").strip()
            if line and not line.startswith(("<!--", ">", "|", "```")):
                desc = line
                break
    desc = " ".join(desc.replace('"', "'").split())
    if len(desc) > MAX_DESCRIPTION:
        desc = desc[: MAX_DESCRIPTION - 3].rstrip() + "..."
    return desc or f"Operator skill {name}"


def parse(text: str, name: str) -> tuple[str, str]:
    """(description, body) of a SKILL.md."""
    meta: dict = {}
    body = text
    m = _FRONT.match(text)
    if m:
        try:
            loaded = yaml.safe_load(m.group("body"))
            if isinstance(loaded, dict):
                meta = loaded
        except yaml.YAMLError:
            pass
        body = text[m.end():]
    return _description(meta, body, name), body.strip() + "\n"


def select(zf: zipfile.ZipFile) -> dict[str, str]:
    """{skill name: path in zip}. Top-level skills/<name>/SKILL.md first, then the
    synced copies of skills the top level does not have. Trash and staging copies are
    never used."""
    top: dict[str, str] = {}
    synced: dict[str, str] = {}
    for info in zf.infolist():
        parts = info.filename.split("/")
        if info.is_dir() or parts[-1] != "SKILL.md" or any(p.startswith(".") for p in parts):
            continue
        if info.file_size > MAX_FILE:
            continue
        if len(parts) == 3 and parts[0] == "skills":
            top[parts[1]] = info.filename
        elif len(parts) == 5 and parts[:2] == ["skills", "synced"]:
            synced.setdefault(parts[3], info.filename)
    chosen = dict(top)
    for name, path in synced.items():
        chosen.setdefault(name, path)
    return {n: p for n, p in sorted(chosen.items()) if not _skip(n)}


def import_zip(zip_path: str, out_root: str) -> list[dict]:
    """Write agent skill pages for the zip's security skills, then tune them (eva/skilltune.py).
    Returns one row per page: the tuned pages, the knowledge-base-only ones and the merged ones."""
    try:
        with open(zip_path, "rb") as fh:
            data = fh.read()
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (OSError, zipfile.BadZipFile) as exc:
        raise SkillImportError(f"cannot read {zip_path}: {exc}") from exc
    pages = os.path.join(out_root, "agent-skills", CATEGORY)
    full = os.path.join(out_root, "agent-skills-full")
    os.makedirs(pages, exist_ok=True)
    os.makedirs(full, exist_ok=True)
    for d in (pages, full):
        for old in os.listdir(d):
            if old.endswith(".md"):
                os.remove(os.path.join(d, old))
    rows = []
    used: set[str] = set()
    with zf:
        for name, path in select(zf).items():
            text = zf.read(path).decode("utf-8", "replace")
            desc, body = parse(text, name)
            s = slug(name)
            if s in used:
                continue
            used.add(s)
            cut = len(body) > MAX_INLINE
            shown = body
            if cut:
                shown = body[:MAX_INLINE].rsplit("\n", 1)[0] + (
                    f"\n\n> Page cut at {MAX_INLINE} characters. The full text is in the sandbox at "
                    f"`/workspace/eva-skills/{s}.md` ({len(body)} characters).\n")
                with open(os.path.join(full, s + ".md"), "w", encoding="utf-8") as fh:
                    fh.write(NOTE + body)
            front = yaml.safe_dump({"name": s, "description": desc}, sort_keys=False, allow_unicode=True,
                                   width=10_000)
            with open(os.path.join(pages, s + ".md"), "w", encoding="utf-8") as fh:
                fh.write(f"---\n{front}---\n\n" + NOTE + shown)
            rows.append({"name": s, "source": path, "chars": len(body), "cut": cut})
    from . import skilltune

    summary = skilltune.tune(out_root, max_inline=MAX_INLINE, note=NOTE)
    source = {r["name"]: r["source"] for r in rows}
    tuned = []
    for sub, kb_only in ((pages, False), (os.path.join(out_root, "agent-skills-kb"), True)):
        for f in sorted(os.listdir(sub)):
            if not f.endswith(".md"):
                continue
            n = f[:-3]
            full_path = os.path.join(full, f)
            size = os.path.getsize(full_path if os.path.isfile(full_path) else os.path.join(sub, f))
            tuned.append({"name": n, "source": source.get(n, "made by EVA from your pages"), "chars": size,
                          "cut": os.path.isfile(full_path), "kb_only": kb_only})
    for old, target in skilltune.MERGES.items():
        if old in source and not any(t["name"] == old for t in tuned):
            tuned.append({"name": old, "source": source[old], "chars": 0, "cut": False, "kb_only": False,
                          "merged_into": target})
    for t in tuned:
        t["summary"] = summary
    return tuned


SHIPPED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "user_skills")
PLAYBOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "playbook", "hunter.md")
RUN_CATEGORY = "eva_run"
SHARED = ("eva_run/hunter_playbook", "eva/proof_standard")  # loaded by every agent (EVA_SHARED_SKILLS)
MAX_REPORTS = 20  # disclosed reports listed under each upgraded page

# EVA's own pages that go with each bug class.
RELATED = {
    "idor": ["eva/cross_tenant_bola", "eva/auth_matrix"],
    "bfla": ["eva/auth_matrix", "eva/cross_tenant_bola"],
    "auth_session": ["eva/auth_matrix", "eva/oauth_ato"],
    "account_takeover": ["eva/oauth_ato", "eva/auth_matrix"],
    "mfa_bypass": ["eva/auth_matrix", "eva/oauth_ato"],
    "oauth": ["eva/oauth_ato", "eva/auth_matrix"],
    "jwt": ["eva/oauth_ato", "eva/auth_matrix"],
    "mass_assignment": ["eva/mass_assignment"],
    "business_logic": ["eva/business_logic", "eva/mass_assignment", "eva/auth_matrix"],
    "race_condition": ["eva/business_logic"],
    "xss": ["eva/dom_xss_proof", "eva/waf_403_bypass", "eva/waf_bypass_encoding"],
    "dom_xss": ["eva/dom_xss_proof"],
    "prototype_pollution": ["eva/dom_xss_proof"],
    "waf_bypass": ["eva/waf_403_bypass", "eva/waf_bypass_encoding"],
    "sqli": ["eva/waf_bypass_encoding"],
    "ssti": ["eva/waf_bypass_encoding"],
    "command_injection": ["eva/waf_bypass_encoding"],
    "path_traversal": ["eva/waf_bypass_encoding"],
    "nosqli": ["eva/waf_bypass_encoding"],
    "ssrf": ["eva/ssrf_proof", "eva/waf_bypass_encoding"],
    "info_disclosure": ["eva/js_batch_mining"],
    "graphql": ["eva/graphql_deep", "eva/cross_tenant_bola"],
    "cache_poisoning": ["eva/cache_poison_deception"],
    "request_smuggling": ["eva/cache_poison_deception"],
    "file_upload": ["eva/upload_xxe"],
    "xxe": ["eva/upload_xxe", "eva/ssrf_proof"],
    "subdomain_takeover": ["eva/subdomain_takeover"],
}


def user_root(root: str) -> str:
    """Where your skill pages come from: a fresh `eva skills <zip>` import in kb/, else the copy
    shipped with EVA (eva/user_skills, made from your skills repo)."""
    mine = os.path.join(root, "kb", "agent-skills", CATEGORY)
    if os.path.isdir(mine) and any(f.endswith(".md") for f in os.listdir(mine)):
        return os.path.join(root, "kb")
    return SHIPPED


def skill_dirs(root: str, run_dir: str | None = None) -> list[str]:
    """Skill roots for EVA_SKILLS_DIR: EVA's own pages, then your pages. With run_dir (made by
    build_run_skills) your pages come from there, upgraded, together with the hunter playbook."""
    if run_dir:
        return [EVA_SKILLS, run_dir]
    return [EVA_SKILLS, os.path.join(user_root(root), "agent-skills")]


def workspace_files(root: str) -> list[str]:
    """--workspace-file values that put the full text of cut pages in the sandbox."""
    base = user_root(root)
    out = []
    for sub, dest in (("agent-skills-full", "eva-skills/"), ("agent-skills-original", "eva-skills/original/"),
                      ("agent-skills-kb", "eva-skills/kb/")):
        d = os.path.join(base, sub)
        if os.path.isdir(d):
            out += [f"{os.path.join(d, f)}:{dest}{f}" for f in sorted(os.listdir(d)) if f.endswith(".md")]
    return out


def _front(text: str) -> tuple[dict, str]:
    m = _FRONT.match(text)
    if not m:
        return {}, text
    try:
        meta = yaml.safe_load(m.group("body")) or {}
    except yaml.YAMLError:
        meta = {}
    return (meta if isinstance(meta, dict) else {}), text[m.end():]


def page_classes(name: str, description: str, body: str) -> list[str]:
    """Bug classes a skill page is about: from its name and description, else the classes its
    text names most (at most two, each named at least three times)."""
    from .kb import taxonomy

    found = taxonomy.classes_of(name.replace("_", " ").replace("-", " "), description)
    if found:
        return found[:4]
    counts = []
    low = body.lower()
    for cls, rx in taxonomy._CLASS:
        n = len(rx.findall(low))
        if n >= 3 and cls not in ("misc", "auth_session", "misconfiguration"):
            counts.append((n, cls))
    return [c for _, c in sorted(counts, reverse=True)[:2]]


def playbook_path(program_dir: str | None) -> tuple[str, str]:
    """(path, origin) of the hunter playbook: programs/<p>/playbook.md if you wrote one, else EVA's."""
    if program_dir:
        own = os.path.join(program_dir, "playbook.md")
        if os.path.isfile(own):
            return own, "program"
    return PLAYBOOK, "eva"


def _reports(kb, cls: str, limit: int) -> list[dict]:
    seen, out = set(), []
    for r in kb.top_reports(cls, limit=limit * 3):
        key = (r.get("url") or r["title"]).rstrip("/").lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
        if len(out) >= limit:
            break
    return out


def _additions(classes: list[str], kb) -> str:
    lines = ["", "", "## EVA additions", ""]
    if classes:
        lines.append("- Bug classes: " + ", ".join(classes))
    related = []
    for c in classes:
        for r in RELATED.get(c, []):
            if r not in related:
                related.append(r)
    if related:
        lines.append("- Load with it: " + ", ".join(f"`{r}`" for r in related))
    lines.append("- Before you report: `eva/proof_standard` and `eva/report_quality`. EVA's gates in the brief win over this page.")
    lines.append("- Tool named here that EVA lacks: `eva/tool_map`.")
    if classes:
        lines.append("- Knowledge base: `GET http://eva-gateway.kb/search?class=" + classes[0] +
                     "&q=...` gives cards; `GET http://eva-gateway.kb/read/<id>?focus=...` gives one.")
    if kb is not None and classes:
        per = max(3, MAX_REPORTS // len(classes))
        shown = 0
        for c in classes:
            reps = _reports(kb, c, per)
            if not reps:
                continue
            lines += ["", f"### Disclosed {c} reports to learn from (reference only, never evidence)", ""]
            for r in reps:
                if shown >= MAX_REPORTS:
                    break
                up = f", {r['upvotes']} upvotes" if r.get("upvotes") else ""
                prog = f" ({r['program']})" if r.get("program") else ""
                title = re.sub(r"\s+", " ", r["title"]).strip()[:140]
                lines.append(f"- kb {r['id']}: {title}{prog}{up}")
                shown += 1
    return "\n".join(lines) + "\n"


def build_run_skills(root: str, out_dir: str, *, program_dir: str | None = None,
                     kb_path: str | None = None) -> dict:
    """Write the skill pages one run uses to out_dir: your pages, each upgraded with an "EVA
    additions" part (its bug classes, EVA's pages that go with it, and the most upvoted disclosed
    reports for those classes from the knowledge base), plus the hunter playbook as
    eva_run/hunter_playbook. Rebuilt for every run; nothing in it is edited by hand."""
    from .kb.store import KB

    kb = None
    if kb_path and os.path.isfile(kb_path):
        try:
            kb = KB(kb_path, readonly=True)
        except Exception:  # a broken or old index only loses the report lists
            kb = None
    src = os.path.join(user_root(root), "agent-skills", CATEGORY)
    bbp = os.path.join(out_dir, CATEGORY)
    run = os.path.join(out_dir, RUN_CATEGORY)
    for d in (bbp, run):
        os.makedirs(d, exist_ok=True)
        for old in os.listdir(d):
            if old.endswith(".md"):
                os.remove(os.path.join(d, old))
    pages = upgraded = 0
    by_class: dict[str, int] = {}
    try:
        for f in sorted(os.listdir(src)) if os.path.isdir(src) else []:
            if not f.endswith(".md"):
                continue
            with open(os.path.join(src, f), encoding="utf-8") as fh:
                text = fh.read()
            meta, body = _front(text)
            classes = page_classes(str(meta.get("name", f[:-3])), str(meta.get("description", "")), body)
            for c in classes:
                by_class[c] = by_class.get(c, 0) + 1
            with open(os.path.join(bbp, f), "w", encoding="utf-8") as fh:
                fh.write(text.rstrip("\n") + _additions(classes, kb))
            pages += 1
            upgraded += bool(classes)
    finally:
        if kb is not None:
            kb.close()
    pb, origin = playbook_path(program_dir)
    with open(pb, encoding="utf-8") as fh:
        text = fh.read()
    meta, body = _front(text)
    front = yaml.safe_dump({"name": "hunter_playbook",
                            "description": str(meta.get("description") or "EVA hunter playbook")},
                           sort_keys=False, allow_unicode=True, width=10_000)
    with open(os.path.join(run, "hunter_playbook.md"), "w", encoding="utf-8") as fh:
        fh.write(f"---\n{front}---\n\n" + body)
    return {"pages": pages, "with_classes": upgraded, "by_class": by_class, "reports": kb is not None,
            "playbook": origin, "dir": out_dir}
