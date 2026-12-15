"""The knowledge-base sources: where each comes from, the exact commit, and
its licence. A source is imported only if its licence file at that commit
still matches what is recorded here.

Nothing from these sources is ever committed to the EVA repo: `eva kb import`
builds kb/index.db on your own machine (kb/ is gitignored). Sources without an
open licence ("facts only") are imported as short facts: title, program, type,
upvotes and the link to the original, never the original text. `--licensed-only`
leaves them out.

The Devox knowledge base (fatkz/devox, MIT) is a SQLite file kept with Git LFS;
EVA downloads that one file at the pinned commit and checks its SHA-256. Its
advisory entries (GitHub Advisory Database, CC-BY-4.0) keep that licence; its
HackerOne entries are short structured summaries of public reports written by the
Devox author, used here as local reference with a link to the original report."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    name: str
    repo: str
    commit: str
    licence: str            # SPDX id, or "none"
    licence_file: str       # path inside the repo, "" when there is none
    licence_marker: str     # text that must appear in licence_file
    kind: str               # parser to use
    note: str = ""
    facts_only: bool = False  # no open licence for the text: keep short facts and the link
    lfs_path: str = ""      # a Git LFS file to download at the pinned commit
    lfs_sha256: str = ""

    @property
    def licensed(self) -> bool:
        return self.licence != "none"


SOURCES: tuple[Source, ...] = (
    Source("payloadsallthethings", "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
           "e404f83fa710db87a0972d6a404c3a66485fc97f", "MIT", "LICENSE",
           "Permission is hereby granted", "patt",
           "Payloads and bypass techniques per bug class; split by section."),
    Source("owasp-cheatsheets", "https://github.com/OWASP/CheatSheetSeries.git",
           "fd05f032bd1a200e0346c189caa67477e47f42b0", "CC-BY-SA-4.0", "LICENSE.md",
           "Attribution-ShareAlike 4.0 International", "owasp",
           "OWASP Cheat Sheet Series; each entry keeps its attribution and licence."),
    Source("core-skills", "https://github.com/usestrix/strix.git",
           "826bd575af73700d822b5cf33ebd58c8807aede5", "Apache-2.0", "LICENSE",
           "Apache License", "mdskills",
           "the core skill pages (eva_core/skills): testing guides per bug class, protocol, framework and "
           "tool. Apache-2.0; each entry links back to the page at the pinned commit."),
    Source("hackerone-reports", "https://github.com/reddelexc/hackerone-reports.git",
           "1e1dcf5db2274f7a419b59af6f74bdd3c9b2a193", "none", "", "", "h1csv",
           "Index of public HackerOne reports (program, title, link, type, upvotes, bounty). "
           "No licence in the repo: facts only, never vendored.", facts_only=True),
    Source("devox-kb", "https://github.com/fatkz/devox.git",
           "7bad7dea9e92ebaae0ea474b196ca19d0d529ff5", "MIT", "LICENSE", "Permission is hereby granted", "devox",
           "Devox's RAG knowledge base: structured extractions (root cause, preconditions, how it was found, "
           "proof, false-positive conditions, bypass) of disclosed HackerOne reports and GitHub advisories, plus "
           "OWASP WSTG/ASVS notes. One 155 MB SQLite file from Git LFS, checked by SHA-256.",
           lfs_path="harness/knowledge-stage2/vuln_knowledge_base_stage2.db",
           lfs_sha256="3245a6f6b9a4f496580ab5951c00ad06a167fdeb9991e42a8c796e1195d87896"),
    Source("owasp-wstg", "https://github.com/OWASP/wstg.git",
           "4560f01d4976ba891e567ad37bf5c89e169d98e9", "CC-BY-SA-4.0", "LICENSE",
           "Attribution-ShareAlike 4.0 International", "wstg",
           "OWASP Web Security Testing Guide: how to test each area, split by section."),
    Source("writeups-awesome", "https://github.com/devanshbatham/Awesome-Bugbounty-Writeups.git",
           "72010067cd49196f8f45b9137d1c0d06ad5ba915", "none", "", "", "mdlinks",
           "Index of public bug bounty writeups by bug class (title and link). No licence: facts only.",
           facts_only=True),
    Source("writeups-reference", "https://github.com/ngalongc/bug-bounty-reference.git",
           "6a562dd7c75b84f0c6da81b098473102e0d61d7d", "none", "", "", "mdlinks",
           "Index of public bug bounty writeups by bug class (title, author and link). No licence: facts only.",
           facts_only=True),
)


def by_name(name: str) -> Source | None:
    return next((s for s in SOURCES if s.name == name), None)
