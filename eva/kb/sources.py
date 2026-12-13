"""The knowledge-base sources: where each comes from, the exact commit, and
its licence. A source is imported only if its licence file at that commit
still matches what is recorded here. A source with no licence is never
vendored; it is imported only on request (--include-unlicensed), on the
hunter's own machine, and only as short facts (title, type, link)."""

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
           "No licence in the repo: opt-in only, facts only, never vendored."),
)


def by_name(name: str) -> Source | None:
    return next((s for s in SOURCES if s.name == name), None)
