"""Tune your skill pages for the agents that read them (Claude Opus 5.5 and later).

`eva skills <zip>` imports your pack and then runs `tune()`, so a fresh import gets the same
changes as the pages shipped with EVA. Nothing is thrown away:

- every page's untouched text goes to agent-skills-original/ (in the sandbox at
  /workspace/eva-skills/original/<name>.md);
- the JS recon block that was copied into dozens of pages is kept once, as the page js_recon;
- the dated "lessons" sections copied between pages are kept once each, as field_lessons;
- four near-copies are merged into the page they repeat, keeping every paragraph that differs;
- red team pages that are not bug bounty work move to agent-skills-kb/: they stay in the sandbox
  and the knowledge base but are not offered to hunting agents.

Text changes are wording only: shouted rule words in capitals are written in plain case, emoji
become words or go, Claude Code paths and tool names get a pointer to what EVA has instead, and
descriptions say in one line what a page covers. Code blocks are never changed.
"""
from __future__ import annotations

import os
import re

import yaml

MERGES = {
    "sqli_hunter_agent": "hunt_sqli",
    "xss_hunter": "xss_hunter_final",
    "idor_claude": "idor_ato_hunter",
    "tommy_v1": "johnwick",
}
KB_ONLY = {
    "mid_engagement_ir_detection": "incident response during an engagement, not hunting",
    "redteam_report_template": "red team report layout, not a bug bounty report",
    "m365_entra_attack": "internal red team work against Microsoft 365",
    "okta_attack": "internal red team work against Okta",
    "apk_redteam_pipeline": "red team mobile pipeline",
    "ios_redteam_pipeline": "red team mobile pipeline",
    "reverse_engineer_anything": "binary reversing outside web program scope",
    "meme_coin_audit": "token trading checks, not a bug class",
    "bb_local_toolkit": "tools and paths on the operator's own computer",
}
SHARED_PAGES = ("js_recon", "field_lessons")

# Tools some pages name that EVA's sandbox image does not have. tool_map says what to use.
MISSING_TOOLS = ("burp", "turbo intruder", "sourcemapper", "webcrack", "unwebpack", "jsluice", "linkfinder",
                 "secretfinder", "gau", "waybackurls", "dnsx", "amass", "assetfinder", "dalfox",
                 "ysoserial", "phpggc", "smuggler", "playwright", "claude-in-chrome")

_POINTERS = ("> JS recon: ", "> Field lessons: ", "> Tools: this page names", "> Original text of this page")
_FENCE = re.compile(r"^\s*(```|~~~)")
_HEAD = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_GATE_TITLE = "MANDATORY JS RECON GATE"
_GATE_MARK = "MANDATORY-JS-RECON-DOCTRINE"
_GATE_H2 = re.compile(r"^(RULE \d|CAPABILITY MAP)", re.I)
_LESSON = re.compile(r"\b(lessons?|learnings?)\b|NEW SIGNALS|TARGET-AGNOSTIC", re.I)
_SHOUT = ("MUST NOT", "MUST", "NEVER", "ALWAYS", "CRITICAL", "IMPORTANT", "MANDATORY", "REQUIRED",
          "DO NOT", "DON'T", "NO EXCEPTIONS", "NO SKIP", "ONLY")
_SHOUT_RX = re.compile(r"(?<![A-Za-z0-9_`'-])(" + "|".join(re.escape(w) for w in _SHOUT) + r")(?![A-Za-z0-9_`'-])")
_EMOJI_WORDS = {"✅": "Yes", "✔": "Yes", "✓": "Yes", "❌": "No", "✗": "No",
                "✘": "No", "\U0001F6AB": "No", "⚠": "Caution"}
_EMOJI = re.compile("[\U0001F000-\U0001FAFF☀-➿⬀-⯿️‍]")
_PATHS = (
    (re.compile(r"~/\.claude/skills/([\w-]+)/SKILL\.md"), lambda m: f"skill page bbp/{_slug(m.group(1))}"),
    (re.compile(r"~/\.claude/skills/([\w-]+)/references/([\w./-]+)"),
     lambda m: f"(reference {m.group(2)} of {m.group(1)}, not shipped with EVA)"),
    (re.compile(r"~/\.claude/skills/([\w-]+)/?"), lambda m: f"skill page bbp/{_slug(m.group(1))}"),
)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")


def _front(text: str) -> tuple[dict, str]:
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m:
        return {}, text
    try:
        meta = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError:
        meta = {}
    return (meta if isinstance(meta, dict) else {}), text[m.end():]


def _write(path: str, name: str, desc: str, body: str) -> None:
    front = yaml.safe_dump({"name": name, "description": desc}, sort_keys=False, allow_unicode=True,
                           width=10_000)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"---\n{front}---\n\n" + body.strip("\n") + "\n")


# ---- splitting a page ---------------------------------------------------------------------

def split(body: str) -> tuple[str, list[str], list[tuple[str, str]]]:
    """(rest, gate blocks, lesson sections as (heading, text)). Code fences are respected."""
    lines = body.split("\n")
    rest: list[str] = []
    gates: list[list[str]] = []
    lessons: list[list[str]] = []
    state, level, fence = "rest", 0, False
    for i, line in enumerate(lines):
        if _FENCE.match(line):
            fence = not fence
        head = None if fence or _FENCE.match(line) else _HEAD.match(line)
        if not fence and _GATE_MARK in line and state != "gate":
            state = "gate"
            gates.append([])
        if head:
            lv, title = len(head.group(1)), head.group(2)
            if _GATE_TITLE in title:
                if state != "gate" or (gates and any(_GATE_TITLE in x for x in gates[-1])):
                    gates.append([])
                state = "gate"
            elif state == "gate" and (lv == 1 or (lv == 2 and not _GATE_H2.match(title))):
                state = "rest"
            if state != "gate":
                if lv <= 2 and _LESSON.search(title):
                    if state != "lesson" or lv <= level:
                        lessons.append([])
                    if state != "lesson":
                        level = lv
                    state = "lesson"
                elif state == "lesson" and lv <= level:
                    state = "rest"
        {"rest": rest, "gate": gates[-1] if gates else rest,
         "lesson": lessons[-1] if lessons else rest}[state].append(line)
    out = []
    for sec in lessons:
        head = sec[0].lstrip("#").strip() if sec else ""
        out.append((head, "\n".join(sec).strip("\n")))
    return "\n".join(rest), ["\n".join(g).strip("\n") for g in gates], out


def paragraphs(text: str) -> list[str]:
    """Blank-line separated blocks; a code fence stays one block."""
    out, cur, fence = [], [], False
    for line in text.split("\n"):
        if _FENCE.match(line):
            fence = not fence
        if not fence and not line.strip() and not _FENCE.match(line):
            if cur:
                out.append("\n".join(cur))
                cur = []
            continue
        cur.append(line)
    if cur:
        out.append("\n".join(cur))
    return out


def norm(p: str) -> str:
    p = _EMOJI.sub("", p)
    return re.sub(r"[^a-z0-9]+", " ", p.lower()).strip()


# ---- wording ------------------------------------------------------------------------------

def _calm(segment: str) -> str:
    def rep(m: re.Match) -> str:
        word = m.group(1)
        start = m.start()
        before = segment[:start].rstrip(" *_")
        first = not before or before[-1] in ".:!?#|>-(\n" or segment[:start].endswith("**")
        low = word.lower()
        return low[0].upper() + low[1:] if first else low
    # only words that are shouted, not acronyms such as API or JWT
    return _SHOUT_RX.sub(rep, segment)


def reword(text: str) -> str:
    """Wording changes outside code: plain case for shouted rule words, emoji to words, paths."""
    out, fence = [], False
    for line in text.split("\n"):
        if _FENCE.match(line):
            fence = not fence
            out.append(line)
            continue
        if fence:
            out.append(line)
            continue
        parts = re.split(r"(`[^`]*`)", line)
        for i in range(0, len(parts), 2):
            s = parts[i]
            for k, v in _EMOJI_WORDS.items():
                s = s.replace(k + "️", v).replace(k, v)
            s = _EMOJI.sub("", s)
            s = _calm(s)
            for rx, fn in _PATHS:
                s = rx.sub(fn, s)
            s = re.sub(r"\b(ask|tell) the user\b", r"\1 the operator", s)
            if i:
                s = re.sub(r"(?<=\S)  +", " ", s)
            else:
                lead = len(s) - len(s.lstrip(" "))
                s = s[:lead] + re.sub(r"(?<=\S)  +", " ", s[lead:])
            parts[i] = s
        for i in range(1, len(parts), 2):
            for rx, fn in _PATHS:
                parts[i] = rx.sub(fn, parts[i])
        out.append("".join(parts).rstrip() if line.strip() else line)
    return "\n".join(out)


def clean_description(desc: str, name: str) -> str:
    desc = re.sub(r"\s+", " ", desc or "").strip()
    sentences = re.split(r"(?<=[.!])\s+", desc)
    keep = [s for s in sentences if not re.search(
        r"\bALWAYS (activate|trigger|use)\b|\b(Trigger|Triggers|Use when|Use this skill when|Activate)\b", s)]
    desc = " ".join(keep) or (sentences[0] if sentences else "")
    desc = re.sub(r",?\s*(and |or )?\b(CTFs?|labs?)\b", "", desc)
    desc = _EMOJI.sub("", _calm(desc)).strip(" -")
    desc = re.sub(r"\s+", " ", desc)
    if len(desc) > 160:
        desc = desc[:160].rsplit(" ", 1)[0].rstrip(",;:") + "..."
    return desc or f"Bug bounty skill page: {name.replace('_', ' ')}."


def tools_named(text: str) -> list[str]:
    low = text.lower()
    return [t for t in MISSING_TOOLS if re.search(r"(?<![\w-])" + re.escape(t) + r"(?![\w-])", low)]


# ---- the whole pack -----------------------------------------------------------------------

def tune(out_root: str, *, max_inline: int, note: str) -> dict:
    """Rewrite out_root/agent-skills/bbp (as written by import_zip) in place. Returns counts."""
    pages_dir = os.path.join(out_root, "agent-skills", "bbp")
    full_dir = os.path.join(out_root, "agent-skills-full")
    orig_dir = os.path.join(out_root, "agent-skills-original")
    kb_dir = os.path.join(out_root, "agent-skills-kb")
    for d in (orig_dir, kb_dir, full_dir):
        os.makedirs(d, exist_ok=True)
        for old in os.listdir(d):
            if old.endswith(".md") and d != full_dir:
                os.remove(os.path.join(d, old))
    raw: dict[str, tuple[str, str]] = {}
    for f in sorted(os.listdir(pages_dir)):
        if not f.endswith(".md") or f[:-3] in SHARED_PAGES:
            continue
        name = f[:-3]
        full_path = os.path.join(full_dir, f)
        src = full_path if os.path.isfile(full_path) else os.path.join(pages_dir, f)
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        meta, body = _front(text)
        if body.startswith(note):
            body = body[len(note):]
        if not meta:  # full copies have no front matter: take the description from the page
            with open(os.path.join(pages_dir, f), encoding="utf-8") as fh:
                meta, _ = _front(fh.read())
        raw[name] = (str(meta.get("description", "")), body)
    for d in (pages_dir, full_dir):
        for old in os.listdir(d):
            if old.endswith(".md"):
                os.remove(os.path.join(d, old))

    tuned: dict[str, tuple[str, str]] = {}
    gate_versions: list[str] = []
    lesson_store: list[tuple[str, str, str]] = []  # (page, heading, text)
    for name, (desc, body) in raw.items():
        with open(os.path.join(orig_dir, name + ".md"), "w", encoding="utf-8") as fh:
            fh.write(body)
        rest, gates, lessons = split(body)
        gate_versions += gates
        for head, text in lessons:
            lesson_store.append((name, head, text))
        pointers = []
        if gates:
            pointers.append("> JS recon: the JS recon steps that were copied into this page are on the page "
                            "`bbp/js_recon` (load it when the target serves JavaScript).")
        if lessons:
            pointers.append(f"> Field lessons: {len(lessons)} lesson section(s) from earlier hunts that were "
                            "copied here are kept once each on `bbp/field_lessons`, and you can search them "
                            "in the knowledge base.")
        rest = reword(rest).strip("\n")
        tools = tools_named(rest)
        if tools:
            pointers.append("> Tools: this page names " + ", ".join(tools) +
                            ", which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.")
        pointers.append(f"> Original text of this page, unchanged: `/workspace/eva-skills/original/{name}.md`.")
        tuned[name] = (clean_description(desc, name), "\n".join(pointers) + "\n\n" + rest)

    merged = 0
    for old, target in MERGES.items():
        if old not in tuned or target not in tuned:
            continue
        tdesc, tbody = tuned[target]
        seen = {norm(p) for p in paragraphs(tbody)}
        extra = [p for p in paragraphs(tuned[old][1]) if norm(p) and norm(p) not in seen
                 and not p.startswith(_POINTERS)]
        if extra:
            tbody += f"\n\n## Merged from {old}\n\nThe parts of the old page {old} that were not already here.\n\n"
            tbody += "\n\n".join(extra)
        tuned[target] = (tdesc, tbody)
        del tuned[old]
        merged += 1

    kb_only = 0
    for name in list(tuned):
        if name in KB_ONLY:
            desc, body = tuned.pop(name)
            body = (f"> Knowledge base only: {KB_ONLY[name]}. Hunting agents are not offered this page; it "
                    "stays here and in the knowledge base for reference.\n\n" + body)
            _write(os.path.join(kb_dir, name + ".md"), name, desc, note + body)
            kb_only += 1

    if gate_versions:
        tuned["js_recon"] = ("JavaScript recon for any target that serves JS: find every bundle, chunk, "
                             "source map and inline script, read them, and turn what they reveal into tests.",
                             _js_recon(gate_versions))
    if lesson_store:
        tuned["field_lessons"] = ("Lessons from earlier hunts, kept once each: auth, gateways, tenants, "
                                  "identity flows, proof and severity. Search them by class or keyword.",
                                  _field_lessons(lesson_store))
    cut = 0
    for name, (desc, body) in tuned.items():
        shown = body
        if len(body) > max_inline:
            shown = body[:max_inline].rsplit("\n", 1)[0] + (
                f"\n\n> Page cut at {max_inline} characters. The full text is in the sandbox at "
                f"`/workspace/eva-skills/{name}.md` ({len(body)} characters).\n")
            with open(os.path.join(full_dir, name + ".md"), "w", encoding="utf-8") as fh:
                fh.write(note + body)
            cut += 1
        _write(os.path.join(pages_dir, name + ".md"), name, desc, note + shown)
    return {"pages": len(tuned), "merged": merged, "kb_only": kb_only, "cut": cut,
            "js_recon_copies": len(gate_versions), "lesson_sections": len(lesson_store),
            "originals": len(raw)}


def _js_recon(versions: list[str]) -> str:
    if not versions:
        return "No JS recon block was found in this skill pack."
    longest = max(versions, key=len)
    seen = {norm(p) for p in paragraphs(longest)}
    extra = []
    for v in versions:
        for p in paragraphs(v):
            k = norm(p)
            if k and k not in seen:
                seen.add(k)
                extra.append(p)
    body = ("# JS recon\n\nThis block was copied into many of the operator's pages. It is kept here once, "
            "with every variant's extra paragraphs at the end. EVA's scope lock still applies: only hosts in "
            "the program scope are fetched.\n\n" + reword(longest))
    if extra:
        body += "\n\n## Extra parts from other copies\n\n" + reword("\n\n".join(extra))
    return body


def _field_lessons(store: list[tuple[str, str, str]]) -> str:
    seen: set[str] = set()
    sections: list[str] = []
    for page, head, text in store:
        keep = []
        for p in paragraphs(text):
            k = norm(p)
            if not k or k in seen:
                continue
            seen.add(k)
            keep.append(p)
        if not keep:
            continue
        if _HEAD.match(keep[0]):
            keep[0] = re.sub(r"^#{1,6}\s+", "## ", keep[0])
        else:
            keep.insert(0, f"## {head}")
        keep.insert(1, f"_First seen on the page {page}._")
        sections.append("\n\n".join(keep))
    return ("# Field lessons\n\nLessons from earlier hunts that were copied between the operator's pages, "
            "each kept once, in the order first seen. Names like L-ONESHOT are the lesson ids used in "
            "the pages. Treat each as a lead to check on the current target, not a fact about it.\n\n"
            + reword("\n\n".join(sections)))
