---
name: bug_report_writer
description: Generate a perfectly formatted, submission-ready bug bounty report in Markdown from raw findings (HTTP requests, screenshots, notes). Use whenever the user a...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

# Bug Bounty Report Writer

Turns a raw finding (requests, screenshots, notes, half-written draft) into a clean,
submission-ready Markdown report. Optimized for triager skim-speed: correct title
formula, copy-pasteable PoC, no fluff, no overclaiming.

## Workflow

1. **Gate the finding first.** Before writing anything, run it through
   `/mnt/skills/user/triage-validation/SKILL.md`'s 7-Question Gate and 4
   pre-submission gates. If it fails any gate, tell the user which one and why,
   and don't produce a report for it (or downgrade severity per Q6 if that's
   the failure mode).
2. **Check for a chain.** If the raw severity looks low (open redirect, CORS
   wildcard, self-XSS, clickjacking, etc.), consult
   `/mnt/skills/user/bug-chaining/SKILL.md` — ask the user if the chain step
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

## Cross-cutting lessons — 2026-11 (CIAM / gateway auth-surface session)

**An empty-body `403` from an API gateway is an input-filter rejection, not an authentication verdict.** Gateways
run input filters that reject malformed header values (a non-numeric id, the literal string `None` from a failed
variable interpolation, a missing version header) with `403 Access Denied` and an empty body. That is a *filter*
rejection, not the origin's auth result. **Re-run the identical request on a brand-new cookie jar with a brand-new
throwaway account before drawing any conclusion from a 403.** A header you blamed for the 403 may be irrelevant —
the same request succeeded with it, without it, and with two different values of it.

**Never reuse one cookie jar across probes.** A shared `requests.Session` carries the previous principal's session
cookie, so the same request can flip between `200` / `401` / `403` depending only on what ran before it. One fresh
jar per probe. Attach a session deliberately, and only for the control probe that is *meant* to have one.

**Where the identity travels is a separate axis from what the identity is.** A server may read the subject id from a
raw HTTP header while the shipped client sends the same value as a query parameter (or the reverse). Test the value
in every plausible carrier — header, query, body, path — before concluding an endpoint is closed. Copying the
client's request shape is not the same as reproducing what the server actually reads.

**Then check the CLIENT's carrier too, and write both into the report.** A report that says "the server honours the
header" and leaves the client's shape unstated invites a reviewer to open the APK, find the client uses something
else, and discount the whole submission. Prove the client's carrier from the decompiled source (on Android, identify
the obfuscated Retrofit annotation: `@Header` carries member `allowUnsafeNonAsciiValues`, `@Query` carries
`encoded()`; the obfuscated `RequestFactory` dispatch order is upstream Retrofit's
`@Url→@Path→@Query→@QueryName→@QueryMap→@Header→@HeaderMap→@Field→@FieldMap→@Part→@PartMap→@Body`), then state
plainly which carrier the client uses. **If the two match, say so in the Impact section** — the exploit request is
then the app's own request with a different id in it, and "our client does it differently" is not available to the
vendor. If the two differ, say that too, and explain why the request still works.

**A carrier differential in the report needs four rows, not two.** "header → 200, query → 401" is dismissible. Add:
the query form against a subject that was already registered by the first row (**must fail at identity resolution,
never reach the "already exists" check**) and the header form against the *query-target* subject (**must succeed,
proving the rejected form had no side effect**). That pair is what makes the claim "the query string is not an
alternative transport" instead of "the query string failed once".

**One-shot server state creates false negatives.** If the resource is one-shot per identity, your own earlier probe
consumed the slot and the next identical request now fails. Re-verify every "blocked" result against a fresh,
reporter-created account.

**Prove the state change, not the `200`.** Show the victim's own identical request being refused afterwards
(`ALREADY_EXISTS` / `ERR_*_ALREADY_*`); that is what turns "I got a 200" into "I wrote state owned by another
principal", which is a real integrity impact and survives triage.

**Never let a blocked final step inflate the severity.** If the obvious next step of a chain (a vendor attestation,
a signature, an approval) cannot be completed from your network, say **"this step was not completed and is not
claimed"**, describe exactly what blocked it, and score the severity on what you actually proved. An overclaimed
chain gets the whole report closed — including the parts you genuinely did prove.

**Quote the target's own error vocabulary.** When the app ships an enum mapping opaque server codes
(a vendor-specific `ERR_IAM_1xx_xxx`) to its own journey-node names (`CustomerAlreadyRegistered`), quote it. It converts an
unexplained error string into a citation-grade statement of what the server was doing, and it is the fastest way to
name a failure precisely instead of guessing.

**For this skill specifically:** put the carrier matrix in the Evidence section (header vs query vs
body), show the fresh-jar control, and keep the "not claimed" paragraph verbatim — a triager who sees an honest
boundary keeps reading; one who sees an inflated chain stops there.

**If you correct a report after delivering it, re-deliver it and mark it as superseding.** Say which file it
replaces and what changed, in the message preamble. And when you fix a factual claim in a *shipped* artifact, fix
it in **every** artifact that carries the claim — the report, the findings register, the notes, the session
checklist — or the next session will read the stale one and re-derive the wrong version. A mechanical cross-verifier
script (cited-file-exists / no-orphan-files / no-stale-values-without-a-marker) makes this cheap to verify.

## General lessons (2026-11-04 - CIAM stateless-identity session)

General, target-agnostic rules distilled from a deep mobile-CIAM hunt. They apply to any programme; the identifiers in the lessons are placeholders.

### L-DELIVER - Know the delivery channel's limits before you send

Discord webhooks: message content **max 2000 characters** (`400 "Must be 2000 or fewer in
length."`) and **max 10 attachments** per message (`30015`). Split a long headline into paragraphs
of at most 1900 characters, post the attachments in separate messages, and check every response
code (`204` accepted, `200` ok). Never treat a `4xx` as sent - re-post the failed chunk and confirm
it.

### L-EVID - Keep the evidence in the project, not in a temp transcript

Raw output written to a task's temporary output file can vanish mid-session, leaving you citing a
file that no longer exists. Redirect every long-running probe's output straight into a project
log (`> name.log`), and keep a checker that asserts **every path cited in the report exists**
before you send it. A report citing a missing file gets closed as unreproducible, and the
reproduction steps go with it.

### L-REPORT - Severity follows the proven impact, and the impact follows the echo

Score the finding on what you demonstrated, not on what the flow *could* lead to. Cross-customer
binding proven with an echoed principal is a real customer-data impact. A chain that stops at a
vendor attestation or an approval you cannot complete: say **"this step was not completed and is
not claimed"**, describe exactly what blocked it, and score only the proven part. An overclaimed
chain gets the whole report closed - including the parts you genuinely did prove.

### L-ECHO - Assert on an echoed-principal field, never on the status code

A `200` proves the request was accepted, not *whose* data it acted on. Find a response field that
names the resolved principal - WebAuthn/FIDO2 `serverData` is the cleanest oracle, but an echoed
`customerId` / `userId` / `sub` claim works just as well - and assert on **its value** in every
test. A `200` whose echo shows the wrong customer is a full cross-customer read. A `200` with no
echo at all is not yet evidence of anything: it is a status code.

### L-STATS - A multi-step auth flow may be stateless and steerable: the target is a free parameter

Some CIAM flows never put the principal in server-side state. The client sends the subject in a
request header on *every* hop, and the flow handle (an `authId`, a session id, a continuation
token) carries **no subject at all**. Four symptoms, each individually sufficient to suspect it:

1. the flow handle decodes (base64url the middle segment of the JWT) to a payload with **no**
   `sub` / customer id / principal claim;
2. a continuation succeeds on a **brand-new cookie jar carrying no cookie at all** - there is no
   client session to lose, so there is no session to attack;
3. the flow **entry** does not need to name a target at all;
4. a continuation that names a *different* principal is accepted and the server binds the response
   to **that** principal.

Procedure: decode the handle; run the continuation on a fresh jar with no cookies; run
entry=A -> continue=B; and read back a response field that **echoes the resolved principal**
(L-ECHO). If the echo follows the header, the flow is steerable and the impact is cross-customer,
not merely "one request forgot to check a header".

Mandatory control: drop the identity from the continuation entirely. If it fails outright with a
specific error rather than falling back to the entry-time identity, the flow has **no entry-time
binding either** - so do not claim a session-fixation variant; the only binding is the header.
Report exactly what you proved and nothing beyond it.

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

## General lessons (2026-11-05 - vendor-RP-gated CIAM escalation session)

### L-ONESHOT - A second attempt failing does not mean the first one succeeded

When a flow is one-shot per principal (a registration slot, a nonce, a challenge, a
verification code), the *second* call legitimately fails with an "already used / already
registered / expired" style error - **even when the first call did nothing at all**. Reading
that second error as proof that the first call succeeded is the single easiest way to report
a takeover that never happened.

Before claiming a state change from a second-call error:
- re-read the first call's response and confirm it actually reported success;

> Page cut at 24000 characters. The full text is in the sandbox at `/workspace/eva-skills/bug_report_writer.md` (101888 characters).
