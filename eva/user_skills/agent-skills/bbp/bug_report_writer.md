---
name: bug_report_writer
description: Generate a perfectly formatted, submission-ready bug bounty report in Markdown from raw findings (HTTP requests, screenshots, notes). Use whenever the user a...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Field lessons: 16 lesson section(s) from earlier hunts that were copied here are kept once each on `bbp/field_lessons`, and you can search them in the knowledge base.
> Original text of this page, unchanged: `/workspace/eva-skills/original/bug_report_writer.md`.

# Bug Bounty Report Writer

Turns a raw finding (requests, screenshots, notes, half-written draft) into a clean,
submission-ready Markdown report. Optimized for triager skim-speed: correct title
formula, copy-pasteable PoC, no fluff, no overclaiming.

## Workflow

1. **Gate the finding first.** Before writing anything, run it through
   `/mnt/skills/user/triage-validation/SKILL.md`'s 7-Question Gate and 4
   pre-submission gates. If it fails any gate, tell the operator which one and why,
   and don't produce a report for it (or downgrade severity per Q6 if that's
   the failure mode).
2. **Check for a chain.** If the raw severity looks low (open redirect, CORS
   wildcard, self-XSS, clickjacking, etc.), consult
   `/mnt/skills/user/bug-chaining/SKILL.md` — ask the operator if the chain step
   was actually completed and proven before writing the report as the
   higher-severity chained bug. Never write up a theoretical chain as if it
   were proven.
3. **Collect missing pieces.** If the user hasn't given you one of: exact
   endpoint, HTTP method, auth context (which account/session), reproduction
   steps, or evidence (screenshot/response body) — ask for it. Don't invent
   any of these.
4. **Score it.** Assign a CVSS 3.1 vector and score using the quick-reference
   table in triage-validation. State the vector explicitly so the user (and
   triager) can check your math.
5. **Fill the template below.** Use the exact section order and the title
   formula. Keep language factual and declarative — see Banned Phrases.
6. **Output as a Markdown file** (not inline chat) if it's a full report —
   this is a standalone artifact the user will paste into a submission form.
   Short single-paragraph clarifications can stay inline.

## Title Formula

```
[Vulnerability Class] in [Endpoint/Feature] allows [actor] to [concrete impact]
```

Examples:
- `IDOR in /api/v2/invoices/{id} allows any authenticated user to read other users' invoices`
- `Stored XSS in profile bio field allows account takeover via session cookie theft`

Never use vague titles like "Security Issue in API" or "XSS Vulnerability Found."

## Report Template

Every report uses these five sections, **fully detailed** — this is not a
skim-friendly summary format, each section should give the triager
everything they need without asking a follow-up question.

```markdown
# [Title using the formula above]

## Summary
What the bug is, where it lives, the root cause in plain terms, and what an
attacker walks away with. 3-5 sentences — enough for a triager to understand
the bug class and severity before reading further. No hedging language.

## Target Endpoint
- **URL/Endpoint:** exact URL or endpoint pattern
- **Method:** GET/POST/PUT/DELETE/etc.
- **Parameter(s):** exact param names and where they live (query, body, header, path)
- **Auth context:** which account/role/session is required to reach it
- **Environment:** production / staging (only if explicitly in scope)

## Steps to Reproduce (Detailed)
Fully numbered, copy-pasteable, no skipped steps. Assume the reader has
zero context on the target. Include:
- Starting state (fresh session, which account, logged in/out)
- What changes between requests (e.g. swapping user A's session for user B's)
- Expected vs. actual response at each step

**Every single step that involves a request MUST include a raw, ready-to-run
`curl` command** — not a prose description, not "send a request to X."
If a step can't be expressed as a curl command (e.g. a UI-only action like
uploading a file through a browser), state that explicitly and give the
exact UI path instead, but default to curl wherever the request can be
made directly.

Format per step:

```
### Step N: [short description]
\`\`\`bash
curl -X POST 'https://target.com/api/v2/endpoint' \
  -H 'Cookie: session=<victim_or_attacker_session>' \
  -H 'Content-Type: application/json' \
  -d '{"key":"value"}'
\`\`\`
**Expected:** [what a correctly-secured app would return]
**Actual:** [what the target actually returned — paste real response body/status]
```

1. ...
2. ...
3. ...

If the user hasn't supplied the actual curl commands or raw requests/responses,
ask for them rather than inventing plausible-looking ones — fabricated
requests make the report unreproducible and get it closed as N/A.

## Evidence
Raw request/response pairs, curl commands, and screenshot/video references,
inline or linked. Every claim in Impact must be backed by evidence shown
here. Must show actual impact (real data returned, real state change) — not
just a 200 status code or a generic success message.

## Impact
What the attacker can do that they couldn't before, spelled out concretely:
whose data, how much, what action, what it's worth. Cover:
- Direct impact (what this bug alone allows)
- Blast radius (single user vs. all users, single record vs. full table)
- Any chain this enables, only if already proven — not theorized
No "could potentially" — either it does or it doesn't; if something remains
unverified, say exactly what was and wasn't tested.

## Severity
**CVSS 3.1 Score:** X.X (Critical/High/Medium/Low)
**Vector:** AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_

Brief justification tying the vector to the Impact section above.

## Remediation
1-3 concrete sentences. Name the actual fix (e.g. "enforce object-level
authorization checking session user_id against the requested invoice's
owner_id server-side") — not generic advice like "sanitize input."

## References
Optional: CWE ID, OWASP category, similar public disclosures.
```

## Banned Phrases

Never use these — they read as unconfirmed/overclaimed and get reports
closed as Informative:

- "could potentially"
- "may allow"
- "it seems like"
- "this might be exploitable"
- "in theory"

If the bug is real, state it as real. If something genuinely wasn't
verified, say exactly what was tested and what wasn't — don't soften with
hedge words.

## Severity Calibration

Pull the CVSS vector and common-score table directly from
`/mnt/skills/user/triage-validation/SKILL.md` (CVSS 3.1 Quick Reference
section) rather than re-deriving from scratch each time — reuse those
worked examples as anchors for consistency across reports.

**Never compute the score by hand.** CVSS 3.1's base score is **additive**:
`BaseScore = RoundUp(min(Impact + Exploitability, 10))`, and for `S:C` the whole sum is
multiplied by 1.08. The widespread `Impact × Exploitability` form is wrong and produces
scores off by several points. Use the authoritative library:

```python
from cvss import CVSS3
CVSS3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N").scores()   # -> (8.1,)
```

If a number in an existing report disagrees with the library, **fix the report** — do not
assert the existing report is wrong until the library has confirmed it. An incorrect CVSS
derivation is a rejection reason.

## Precision Discipline (learned from rejections)

These four habits are the difference between a report that gets triaged and one that gets
closed as N/A. Apply them to every write-up.

1. **Run the negative control and report it.** If a bug only triggers through one of two
   input paths (URL param vs. form field, one API version vs. another, one client vs.
   another), test the other path and state in the report what it does. "The form path
   leaks nothing" is a *strengthening* sentence — it proves you scoped the claim
   honestly. Leaving it out makes the reviewer assume you didn't test it.
2. **Bound the impact to what you actually proved.** If the captured credential grants
   publish+subscribe only, say exactly that and show the read attempt that was refused.
   Do not write "full account access" when you only proved two operations — a triager who
   checks will mark the whole report as overclaimed.
3. **Cite the vendor's own prior report ID if you found one.** If the target's source
   references an earlier report (`See VUL-516`), add a short section explaining what the
   prior fix covered and what your finding adds. This pre-empts the #1 rejection reason
   for a re-reported class ("we fixed this already").
4. **Separate "the vendor published this on purpose" from "the vendor republished a
   customer's credential."** If the program excludes by-design credentials, say so
   explicitly and explain why your case is different — different credential, different
   root cause, different fix. Never let a triager draw that conclusion for you.
5. **Name the outstanding step; never blur it into the claim.** When the finding has a
   final step you did not complete — completing a credential-binding handshake, obtaining
   a signed assertion from a third-party RP your network cannot reach, a physical-interaction
   action — write a separate, explicitly-labelled paragraph: *"This step was not completed
   and is not claimed. It requires X; it was blocked by Y (with the exact error)."*
   Then keep the Impact section limited to what you actually demonstrated. A report whose
   headline impact is unproven gets closed in full, including the parts that were real.
   Put the proven impact first and the outstanding step last, clearly separated.
6. **Disclose the alternative CVSS when a program exclusion could move the score.**
   If part of your impact maps to a class the program lists as non-qualifying (DoS, user
   enumeration, info disclosure without PoC), say so and give the score for the
   defect-alone vector explicitly, e.g. *"the full demonstrated impact scores 7.3; scored on
   the missing-authorization defect alone, excluding the enumeration and denial-of-service
   consequences, the equivalent vector is 6.5. We flag the alternative so the score can be
   adjusted."* The triager can then re-score without feeling misled — and your precision
   on the rest of the report survives.
7. **Report the state change, not just the status code.** "I got a 200" is "technically
   possible" and gets downgraded. Find what the request WROTE and prove it from the victim's
   side — replay the victim's own legitimate identical request afterwards and show it is now
   refused, or show the foreign record appearing in the victim's view. That converts a status
   code into an integrity impact.
8. **Cite evidence by a path that cannot silently change under you.** Flat filenames
   (`resp1.json`) in a shared working directory can be truncated or overwritten by a parallel
   session — often *after* you sent the report. Write evidence to a per-run uniquely-named
   directory, assert every file is non-empty and self-consistent right before attaching it, and
   cite the **directory path plus a one-line file→step mapping table** in the Evidence section.
   When the evidence changes after delivery, send a **correction message with the new evidence
   attached** — never edit the report silently and let the chat copy and the file diverge.
9. **Do not put a rate-limit or environment artefact in the report as if it were a control.**
   If the target's gateway answers `403 Access Denied` after a burst of requests, that is a
   gateway limiter, not a security control, and a triager who reads it as "the header is required"
   or "the endpoint is protected" will test it, find it false, and close the report on that basis.
   Either omit it or state it as a reproduction caveat: *"if you receive `403 Access Denied`, the
   API gateway rate-limiter has tripped — wait ~60 s and retry."*

## Output

- Default to a `.md` file in the outputs directory, named after the bug
  (e.g. `idor-invoices-report.md`), then present it.
- If the user wants it pasted directly into HackerOne/Bugcrowc's markdown
  editor, inline is fine too — ask if unsure.


<!-- 2026-11 cross-cutting lessons (appended by a mobile-CIAM programme session) -->

---

## Template additions (appended 2026-11-05 — realtime + published-credential session)

### R-ACK — Add a "Relationship to previously acknowledged reports" appendix

Every report ends with an appendix of that name. Content, in order:

1. Where the catalogue came from, with the date and the entry count.
2. Each entry you checked, by exact title and researcher, with the verdict
   (**NEW / VARIANT / FIX-BYPASS / ALREADY PAID — do not submit**) and a one-line reason.
3. The precise novelty argument, if the verdict is NEW or VARIANT. Argue on root cause or
   blast radius — never on a higher CVSS score.
4. If the verdict is ALREADY PAID, state it plainly and recommend against submitting. A report
   you do not submit is a good outcome; a duplicate is a wasted review cycle.

### R-UNCLAIMED — Write a "what was NOT tested / not claimed" subsection

An explicit subsection, not a footnote. List every capability that was granted but not
executable (with the server's refusal quoted), every operation you did not attempt, and why.
The triager needs to know the boundary of your claim without having to infer it from an absence.
It converts "they probably could have done more" into "they tested exactly this and here is the
limit".

### R-WSSTEP — A WebSocket step must state the client it needs

`curl` opens a WebSocket and shows the server's frames, but does not deliver client frames to the
application. Any step that sends a frame needs a real WebSocket client. State this in the step,
and give the reader a complete, runnable snippet (a `python` heredoc using `websocket-client`
is ideal — it is copy-pasteable and needs no extra tooling beyond `pip install websocket-client`).
A triager who tries the frame step with curl will get silence and conclude the PoC is broken.

### R-LIVE — Every quoted response must be from a live run, and the PoC must be re-runnable

- Paste real response bodies, real status codes, real IDs. Never paraphrase and never invent a
  plausible-looking response.
- If a PoC depends on a rotating value (a short-lived credential, a nonce, a timestamp), the
  step must **fetch it first** and reuse it — never paste the value into the report as if it were
  stable. Include the fetch step.
- Re-run the whole chain end to end immediately before writing the report. A PoC that has
  silently rotted (a protocol version bump, a rotated key, an expired token) is worse than no
  PoC.
- Compute the CVSS vector with a real library (`pip install cvss` → `CVSS3(vector).base_score`),
  never by hand, and paste the verification line so the triager can re-check the arithmetic.

---

## Packaging the evidence (added 2026-11-08)

The report is the artefact a triager reads; the **archive** is the artefact a
programme actually stores. When you send both, the archive must be able to
prove it is complete - see the general lessons **`L-PACKAGESELFVERIFY`**,
**`L-CITATIONPROSE`**, **`L-REDACTPRECISE`**, **`L-IDPROV`** and
**`L-NONEMPTY`** in this skill's cross-cutting section for the full text.

The short version:

* **Generate the archive from the documents**, resolving the citations out of
  them, and **verify the archive you just wrote**: every member non-empty,
  every citation resolvable *inside* it, every identifier proven yours, no
  live secret.
* **Fail the build** rather than shipping something you cannot prove.
* **Redact your own secrets on the way in** - with a pattern precise enough
  that your own redaction tooling survives - and leave the on-disk originals
  working.
* **Generate the index from the same pass**, and state what is deliberately
  **not** in the package and why. A triager who cannot find something you
  promised will assume the package is incomplete.

---

## Generated numbers in the report set (added 2026-11-08)

Any number that appears in **more than one** of your artefacts - a member
count, a citation count, an archive size - goes stale as soon as one of them
is edited. Generate them, but **generate them safely**: see the general
lessons **`L-GENERATEDNUM`** and **`L-PACKAGELAYOUT`** in this skill's
cross-cutting section.

The rule that matters: **a tool that rewrites numbers must know which numbers
are its own.** Anchor the rewrite on the values you last wrote, keep the
historical values in your corpus as sentinels, and fail the run if a rewrite
would touch one. A generic "replace every `X.XX MB`" silently rewrites the
historical record of your own engagement, and it looks like it worked.

---

## T20 - the generated numbers are current, and the historical ones are intact (added 2026-11-08)

Before offering a report set, assert mechanically:

1. every **generated** count in every document matches the artefact it
   describes (the archive's real member count, its real citation count, its
   real size);
2. every **historical** value in every document is still the value it was
   (the size a directory had at the time, the member count a build once
   reached, the old CVSS score with its correction marker);
3. no document contains a leftover **format template** where a value belongs.

A generated count that is stale is the kind of drift that loses a triage: it
is the first line a reviewer reads, and it tells them the rest was not
checked either.

---

## The report set has to RENDER (added 2026-11-08)

A report set can be structurally perfect and still be unreadable. A markdown
table only renders as a table if it has a **header row**, a **separator row**,
and **contiguous data rows**; a blank line inside it, a row with the wrong
number of cells, or a row split across two lines ends the table and prints
the rest as literal text.

Every check in this skill reads the source. **Add one that reads the render**:
parse the delivered documents with a real markdown renderer and assert that no
row block renders as a paragraph, that every row's cell count matches its
header's, and that no non-row line sits between two rows. Self-test it with
one instance of each defect class - a gate that cannot fail is worse than no
gate.

The general lessons are **`L-RENDER`** and **`L-ANCHOR`** in this skill's
cross-cutting section. The second one is the one to remember when you write
the generator that builds your report set: anchor every edit on a **complete,
unique line**, let a prefix only *locate* a line, never append table rows
without a header, and make the generator refuse to run twice.

---

## T21 - the report set renders, and its generator cannot break it again (added 2026-11-08)

Before offering a report set, assert mechanically:

1. every delivered document **renders**: no headerless row block, no row whose
   cell count differs from its header's, no row split across two lines;
2. the check is **self-tested** - one instance of each defect class is fed to
   it and must be caught;
3. the script that builds the set **cannot re-run**: it carries a guard, and a
   duplicate row number would be caught by the row-number audit rather than by
   the eye.

A broken table does not fail a structural scan - it fails to BE a table, and
the reviewer is the one who finds out.

## Framing rules for multi-tenant findings (added 2026-11-09)

**Name the boundary the platform actually enforces — not the one you assumed.** Before
writing "cross-tenant", measure it: request the scoping id from every account and read
the matrix. Accounts created together are often sub-tenants of one company, and the
platform's real boundary may be the sub-tenant. Writing "cross-tenant" when the leak is
"cross-sub-tenant inside one company" gets a valid finding closed as
"same-organization behaviour".

**Anchor the claim on the platform's own behaviour.** The strongest evidence for a missing
authorization check is a sibling route that returns **403** for the same request while the
vulnerable route returns 200 with the object. Quote both.

**Split the impact by precondition.** A finding can have one impact that needs nothing but
an id (a disclosure, an existence oracle, a state mutation) and a second that needs a
one-time secret (a write that needs an upload id or nonce). Report them as separate
impact lines with their own preconditions, and do not let the unmet precondition on one
line weaken the other.

**Say "measured", not "assumed", about the negative results too.** A 4xx with an empty
body is not proof that the endpoint did nothing — it may have done the thing and found
nothing to return. If a previous cycle of your own notes claimed "no effect" from a 4xx,
re-test it with a positive control before repeating the claim in a report.
