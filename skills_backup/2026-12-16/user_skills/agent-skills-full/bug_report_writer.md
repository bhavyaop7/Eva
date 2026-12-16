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
- confirm the state changed for a **principal you own** and that you can observe the change
  from a **fresh** session, a fresh cookie jar, and a fresh token;
- prove the same error does NOT appear after a deliberately failed first attempt (this is the
  control that separates "it worked" from "the slot is simply consumed by the attempt").

If the control fails, the second-call error proves only that the slot was spent, nothing more.

### L-SHAPE - "The same error for every id" is usually a broken request shape

A differential that returns one identical error for your own id, another tenant's id and a
non-existent id is very often **not** a negative result - it is a request that never parsed.
GraphQL input types with several non-null fields, REST endpoints with a required path
segment, and SDK payloads with a required envelope all produce exactly this signature.

Before reading a differential, resolve the **exact** input shape from the client itself
(Apollo/GraphQL generated model classes, Retrofit method signatures, OpenAPI schemas) and
replay with every required field present. Then re-run the three-way differential. Only a
differential taken with a shape the real client uses is evidence.

The same discipline applies in reverse: a finding that was parked on a bad shape should be
re-tested before it is closed.

### L-COOKIE - The session cookie is part of the credential

When a login is split across several HTTP calls (enrolment -> authorize -> token, or a
multi-leg SSO), each leg usually needs the **cookie set by the previous leg**. A probe that
builds a fresh HTTP client per request silently loses that cookie and fails in ways that look
like server-side policy: an OAuth code exchange that answers "missing parameter, code", a
journey that answers "login failure", a step that answers "invalid session".

Keep **one** cookie jar for the whole flow, log the `Set-Cookie` of every leg, and treat a
"missing parameter / login failure" on a later leg as a **client bug first**.

### L-RETRACTION - Withdraw an escalation with evidence, do not quietly keep the claim

When a report says "this chain would become <higher impact> if step N completed", push step N
to its end and then **say what happened**. If it fails, the report must carry the failure and
its reason, and the higher-impact claim must be withdrawn explicitly.

A report that documents its own failed escalation is markedly stronger than one that leaves
the claim open: it shows the finding was taken to its boundary, and it stops the triager from
spending the budget rediscovering the same wall. Rewrite the "outstanding step" paragraph
rather than appending a footnote, and correct any **stated reason** that turned out to be
wrong - a wrong reason is more damaging than a missing one.

### L-UAF - A UAF/FIDO final challenge is a structured object, not the raw challenge

When synthesising a FIDO/UAF registration or authentication response, the "final challenge"
(`fcParams`) that the server hashes is usually **not** the challenge string the server issued.
In the common implementation it is a serialised object - base64url of a small JSON document
carrying the app id, the challenge, a channel-binding object and a facet id - and the
`FINAL_CHALLENGE_HASH` in the key-registration data is the hash of **that encoded string**.
Send the raw challenge and the hash silently mismatches.

Watch the failure signature: a wrong final challenge is usually rejected **at parse time**,
with the same error as a garbage payload. If your "well-formed but rejected" payload returns
exactly the same error as an empty string, the payload is not reaching the validator - the
envelope is wrong, not the signature.

Also derive the facet/app id the way the client does. When the registration request carries
no app id, mobile SDKs commonly fall back to a **signing-certificate hash**
(`android:apk-key-hash:` + base64(SHA1(signing cert))), which means a synthetic response
must reproduce the app's real signing certificate or it will never validate. That hash is
recoverable from the app package (its signing certificate) - if you pruned the package,
keep the certificate fingerprint next time.

### L-VENDOR - When a vendor service validates the payload, the bank is relaying a verdict

In mobile-CIAM and identity programmes the attestation is frequently validated by a **vendor
Relying Party** that the bank's own authentication server calls server-side and whose verdict
it relays back. Two consequences for reporting:

- The bank's endpoint rejecting your payload may be the **vendor's** rejection, not a defect
  in the bank's code. Read the server's *code* carefully: a different error code for a
  well-formed payload than for a malformed one usually means "parsed, then rejected upstream".
- The vendor host is **third-party** and out of scope. Observe its verdict only through the
  in-scope endpoint; never send crafted payloads to the vendor service itself.

When this is the case the honest finding is "the missing authorization is real, the escalation
terminates at a vendor control", and the impact section must say exactly that.

### L-STEER - Sweep identity steering across every entry point of the identity provider

A missing authorization on one authentication journey does not mean the rest of the identity
provider is loose - and the inverse is also true. A client-supplied identity header that one
journey honours is worth testing everywhere the same identity can be supplied:

- the **token endpoint / authorization endpoint**: `login_hint`, `username`, `id_token_hint`,
  `prompt`, `acr_values`, a wider `scope`, a different `response_type`, dropping PKCE, and
  dropping the anti-CSRF parameter;
- the **authentication endpoint's index selectors**: `authIndexType` = `service`, `user`,
  `resource`, `policy`, `scripted`, and the bare endpoint with no index at all;
- the **session-establishment endpoint**: does the enrolment/registration leg honour the same
  identity header as the challenge leg?
- the **resource API**: does the API gateway honour the header the way the identity server
  does, or only the identity server?

Two checks make the result meaningful: decode the issued token and confirm the **subject and
the customer/resource id claim** (a "successful" login can still issue an anonymous or
unbound principal), and confirm the target used in the test is one you created.

A negative sweep is worth writing down: "no identity-steering vector exists on the identity
provider" is a real result that stops the next session from repeating it.

---

## General lessons (2026-11-05 - evening session: CIAM journey boundaries, operation-set replay, closing a SQLi ladder)

### L-STATEGATE - a request flag can switch a branch between "fresh" and "continue"

Some branches are gated on **state**, not on identity. A request flag (a "forgot",
"resume", "continue", "existing" header/parameter) selects the path that requires the
principal to *already* hold a pending record; the same request **without** the flag starts
a fresh flow for any principal. The consequence for testing is that a matrix run against
one principal is self-invalidating: row N changes the precondition for row N+1, and a
later row that "fails" may only be failing because it inherited a precondition.

Rules:
* one **fresh synthetic principal per matrix row**, always;
* a 401 "login failure" on a branch that demonstrably honours an identity header means
  **"state precondition not met"**, not "identity check failed" - test the same row
  without the flag before drawing any conclusion;
* when the state gate is discovered, **re-run the headline PoC without the flag**: the
  cleanest reproduction is the one with no prior-state dependency at all;
* capture the **boundary matrix** (flag x header x value-exists) in the report, not just
  the success case - the boundary is what the vendor re-tests.

### L-CODEBOOK - the client ships the server's error-code table

Mobile and SPA clients usually ship an enum that maps backend error codes to the
server-side component names (`ERR_IAM_1xx_00x` -> `CustomerAlreadyRegistered`,
`ERR_IAM_1xx_00y` -> an "update the registration challenge" component name). Reading that enum from the
decompiled app is free, and it converts a pile of opaque codes into a map. Two uses:
* each code you can now name tells you **which server component produced it** - a
  challenge-fetch code, an update code and a customer-state code are three different
  layers, and they tell you how far your request travelled;
* a code that is **absent from the client enum** is a code the legitimate client never
  produces - your request shape is anomalous, and that absence is itself evidence.

Server-side exception messages leaking through the same field (a null dereference naming
the API the framework called) are a **mechanism oracle**: they tell you which framework
call your input reached. Cite them as root-cause evidence, not as a separate finding -
stack-trace disclosure is usually excluded by most programmes.

### L-NOCRASH - a matrix variant that crashed produced no verdict

In a payload / shape matrix, a variant that died client-side (a missing constant, a bad
import, an exception in the builder) **has no result**. It must be recorded as *not
executed*, never as "the same as the others". Those crashed rows are frequently the
interesting ones - the shapes that carry the certificate chain, the second attestation
type, the alternate algorithm. Re-run every crashed variant after the fix, on a fresh
principal, and only then summarise the matrix.

### L-IDENTITYHDR - in a CIAM journey the subject is often a request header

In ForgeRock/Keycloak-style CIAM journeys the caller's identity is frequently **not in
the body at all**. Read the client's HTTP interface: the subject may be a per-request
**header** (`username`, `customer-id`, `idToken`, `transaction-id`) rather than a JSON
field, and the *branch* may be selected by another header. If a request that names a
principal returns an artefact **bound to that principal** (an id, a challenge, a
certificate request, a token), the branch is missing authorization - no further proof is
needed.

Always run the **transport differential** as well: send the same value as a header, then
as a query parameter, then in the body. A negative in one position and a positive in
another proves which input the server actually honours, and it is a cheap, hard-to-refute
piece of evidence.

### L-INERT - "the second identity field is inert" needs both halves proven

When a request carries two identity-ish fields and only one is honoured, the claim
"the other is inert" has two halves and both must be shown:
* the **honoured** field demonstrably binds the result (the artefact names it); and
* the **ignored** field has no effect across all of {same value, a different principal, a
  third principal, garbage, absent, in the wrong position, both at once}.

Then separate the two questions people conflate: is the ignored field **ignored**, or is
it **validated but not compared**? A field that must *exist* but is never *compared* is a
different (and stronger) statement than a field that is not read at all. Report the
distinction - it tells the vendor exactly which check to add.

### L-OPSREPLAY - replay the client's own operation set to enumerate an API

When an API's shape is only known from the client (a mobile app, a thick client, an
internal dashboard), the most complete surface map you can get is **the client's own
operation set**. Extract every operation document (GraphQL/Apollo documents, REST specs,
protobuf definitions) from the shipped artefact and replay each one against the target
with no credentials. This is the complete survey of what the backend can answer, it needs
no guessing, and it produces a per-operation authorisation verdict that reads like a
coverage table in the report.

Practical notes: replay only read operations (never a mutation); supply type-aware
dummy values for required variables and record which operations failed on the variable
rather than on the authorisation; and cap any returned record to one, with personal
fields redacted to a type marker. The result is normally a clean split - public content
returns data, every customer-scoped operation refuses - which is exactly the negative
result the next session needs.

### L-CIAMTREE - a CIAM journey tree is a menu, and every branch must be walked

A CIAM authentication journey is a **tree of branches**, and the client picks the branch
with a header or a callback answer. The entry point usually returns a menu; each menu
entry leads to a different node with different preconditions. Testing only the branch
the client happens to use leaves the rest of the tree unexamined.

Walk it properly:
* entry with **no** identity header - record the menu;
* **every** menu index, and each journey name the client can request as a header;
* for each branch, with a real principal, a different principal, a non-existent
  principal, and **no** principal at all.

Two things to look for:
* a branch that returns a **principal-bound artefact** to an unauthenticated caller -
  that is missing authorization, and the artefact's binding field is the proof;
* a branch that returns `200` but **names no principal** - that is a *breadth*
  observation (the tree is open), not an impact. Say so precisely; over-claiming a
  branch that issues nothing is the fastest way to lose a triager.

Also read the **journey code of the client** to see which header each branch really
uses: an authentication branch usually takes **no** identity header (it uses the
session), while a registration branch that takes one is a candidate for the
missing-authorization finding.


---

# TARGET-AGNOSTIC LEARNINGS - 2026-11-05 (part 2)
General hunting lessons from a full API-surface session. Nothing here is
target-specific; apply them to the next target.

### L1 - Re-verify every finding immediately before filing, and withdraw rather than file what no longer reproduces

Backends get locked **during** a long session: an endpoint that answered 201 for a
low-privilege token can start answering 403 for everyone. A report filed from the earlier
observation will not reproduce, gets closed N/A, and **contaminates the credibility of every
other report you file in the same batch**.

Therefore:
* Re-run the **whole** reproduction (read, write, read-back, restore) as the **last** action of
  the session, and capture it to a fresh evidence file.
* If the behaviour is gone, **delete the report file** so it cannot be submitted by mistake,
  and write the withdrawal and its cause into the summary, the validation record and the notes
  - including what you *did* observe, so the next session knows the lead existed and why it
  died.
* A withdrawal you documented is a result. A report you quietly left in the folder is a
  liability.

### L2 - File the control-plane write you proved, not the downstream impact you assume

When you can write a security-relevant configuration but cannot reach the component that would
consume it (an execution endpoint, a worker, a downstream provider), file the **write** - with
its own CVSS - and state the unproven part explicitly rather than implying it.

Say what you *did* show: the write returns success, the value persists, a read-back returns it
verbatim, and the original was restored. Then say plainly what you did **not** show: that no
request reached a consumer, that no data was exfiltrated, that no downstream provider was
redirected. A reviewer who can tell the difference between the two will trust the parts you
did prove, including any severity you claim for them.

Pair it with the negative controls that make the write credible: sibling-tenant behaviour,
mass-assignment results, CORS, the set of fields that actually bind, and a namespace sweep
showing how many sibling routes *are* protected.

### L3 - Existence-oracle (403 vs 204) on a sequential object id is a real cross-customer primitive

On object-by-id routes, a **third** response state - one that is neither "your object" nor
"not found" - leaks existence across users. The classic triple is:
```
own object        -> 200 + full body
other user's      -> 403            <-- leaks that it EXISTS
non-existent      -> 204 / 404      <-- leaks that it does NOT
```
Test all three explicitly, every time, on every object-by-id route you touch.

Severity of this class depends on two things you must measure, not assume:
* **Is the id walkable?** If it is `PREFIX-<6-digit counter>`, the whole tenant's set is
  enumerable one request at a time and the exposure is unbounded and growing.
* **Does the same primitive exist for richer objects** (customers, invoices, files,
  subscriptions)? If yes, this is a directory/ledger leak, not a count leak.

**Boundary discipline:** the oracle must be proven to open up *only* for a valid principal.
Test with **no** Authorization header and with a garbage bearer - if all three cases return
403, the correct privilege level is `PR:L`, not `PR:N`. And prove the *contents* are never
returned: a foreign object must give an empty body, otherwise the finding is a much larger
IDOR and must be filed as one.

---

## General lessons (2026-11-06 - CIAM branch scope, realm enumeration, app-id boundaries)

### L-BRANCHSCOPE - walk EVERY branch of an auth tree before calling a finding "the auth flaw"

An authentication service is a **tree**, and the client picks a branch with a
header or a menu answer. A finding that is real on one branch says nothing
about the other branches, and a report that only exercises the branch the
client uses invites the vendor to reply "the other journeys are properly
gated" - which, if true, is the single most useful sentence in their reply
because it narrows the fix to one node.

Always walk the whole tree, and drive each branch in **the exact shape the
client uses**, with three arms:
* the client's own header set + a real principal;
* the same, with **no** principal at all;
* the same, with a **non-existent** principal id.

The third arm is what separates "this branch is properly gated" from "this
branch's 401 was about something else" (a missing state precondition, a
gateway filter). When a branch answers 200 but names no principal, record it
as a **breadth** observation - the tree is open - and say plainly that it
issues nothing, because over-claiming a branch that hands out no credential
is the fastest way to lose a triager.

The **result is a scope statement**, and it is worth more than another
instance of the same bug: "this defect is unique to branch X; branches Y and Z
all refuse" tells the vendor exactly which node to fix, and it tells the
triage desk that the tester did their homework.

### L-NOIDINBUNDLE - prove whether a client-supplied app id exists before blaming the missing package

Mobile security SDKs often key their registration to an **app identity** that
is derived from the installed package's signing certificate
(`android:apk-key-hash:` + base64 of the certificate digest). When a chain
dies at such a check, the instinctive conclusion is "we need the package".

Read the SDK's **initialisation bundle** in the client before accepting that.
If the client puts an explicit application id into the bundle, the id is in
the app's code and the chain is **not** blocked - it was never really blocked
and the next session wasted its time looking for a file that was already
needed. If the bundle carries only a licence and feature flags, then the id is
computed from the installed package and the conclusion is **definitive**, not
an assumption - and you can state that as a characterised boundary instead of
an open question.

Either way the test is cheap (read one method) and the answer changes what the
next session does.

### L-PKGID - a facet/app id computed from the signing certificate is a hard boundary

When a registration payload is rejected by a vendor relying party and the
payload carries an **app/facet id** computed from the installed package's
signing certificate, the chain is blocked on the package. This is worth
stating crisply in the report rather than leaving as "we could not complete
this step":

* say exactly which value is needed and how it is derived
  (`"android:apk-key-hash:" + base64(digest(signingCertificate))`);
* say where it lives (the package's signing block), and that it is not
  published on any in-scope host;
* and confirm by reading the client's SDK init that the app does **not** pass
  the id explicitly, so there is no shortcut.

That turns an unexplained failure into a **characterised boundary**: the
triager can see the chain was taken to its end and where it stops, and the
next session does not re-spend a day trying to derive a value that cannot be
derived.

Then keep the **proven** impact separate and score only that. A missing
authorization that hands out a principal-bound artefact is a real finding on
its own; a chain that would have become a takeover is not.

---

## General lessons (2026-11-06, late block - TTL bounds and client-side allowlists)

### L-TTLBOUND - "permanent" is an assertion; a TTL is a measurement

A one-shot server-side slot (a registration record, a claim, a nonce, an
invite) is often described in a report as making the denial **"permanent"**.
That word is a claim about a duration you did not measure, and it is the
easiest word in the whole report for a triager to disprove: they wait for the
slot to clear, it does not, or it does, and either way the report's credibility
goes with it.

Measure it instead, with a **lower bound**:

* re-issue the *exact* request that consumed the slot, against the *same*
  identity, at a later time;
* include a **fresh** identity as a control, created in the same run - without
  it you cannot tell "the slot is still consumed" from "the service changed
  behaviour";
* report the **bound you observed** - "still consumed 48 hours later, no
  expiry observed" - and not the word "permanent".

This costs one request and it converts the weakest sentence in an impact
section into the strongest one, because a measured bound cannot be argued
with. If the slot *does* clear, that is equally good news to have found before
submission rather than after.

Apply the same discipline to every temporal word: "permanently", "forever",
"irreversibly", "cannot be recovered".

### L-ALLOWLIST - a client-side allowlist is not a server-side control

Mobile and web clients routinely carry an allowlist in a **feature flag** or a
bundled configuration - a list of customer ids allowed to use a manual,
high-value path ("rebinding", "override", "manual input", "emergency
access"). The client checks the list before it lets the user type an id in.

That check is **client-side**. It stops the app's own UI, and it stops
nothing else.

To prove the server does not enforce the list, use an identity that **cannot
be on it**: create the identity **during the probe run**. A list that was
fetched from a configuration service before the identity existed cannot
contain it. If the server issues a customer-bound artefact for that fresh
identity, the allowlist is client-side only, and the server-side fix cannot be
"the app already limits who may do this".

State the residual honestly: a configuration service *could* push a new id at
runtime, but that is a configuration question, not a server-side control, and
the server must resolve and authorize the subject itself.

---

## General lessons (2026-11-06, second block - production parity, gateway filters, cached verdicts)

### L-PRODPARITY - a staging proof is not a production proof; test both

A defect proven against a staging, UAT or sandbox deployment is a defect in
**that deployment**. The production deployment is a separate system with its
separate configuration, its separate gateway rules and its separate customer
base, and it may differ in **both** directions: production may have the same
defect, or it may have a compensating control that staging lacks.

Before submitting, ask the question explicitly: *has this been tested against
production?* If the production surface has never been exercised at all, that
is the highest-value thing left in the engagement, and it is usually one
script and a few minutes.

Two disciplines make it safe:

* **Do not carry an assumption across.** Re-run the *same* proof against
  production rather than reasoning that production must behave the same.
  Production may answer a different status code for the same request, and the
  difference is itself the finding.
* **Do not name a real customer.** To prove an authorization defect you need
  an identity that exists, and on production you cannot borrow one. Create
  your own through the public signup flow, and then **state plainly in the
  report** that the target was a reporter-created synthetic account, that no
  real customer id was guessed, sequentialised or enumerated, and that the
  mechanism is identical to the one proven elsewhere.

The same discipline applies to every other surface, not just auth: if a
`sweep` was run against one host, it has not been run against its sibling.

### L-GWAFILTER - a gateway rule is a rule on the literal request, not on the behaviour

When an edge device blocks a request with `403` / "Access Denied" and an
empty body, it has filtered **the request it saw**. It has not necessarily
stopped the behaviour. Two ways the behaviour usually survives:

* **A different spelling of the same instruction.** A rule that matches a
  header *value* does not match a value in a query parameter, a differently
  cased value, or a value the server accepts under another route.
* **A different route to the same branch.** If the server exposes the same
  operation as a *menu entry* as well as through a header, filtering the
  header filters only the header. Always look for the second, less obvious
  path: the menu, the choice index, the default branch, the REST alias, the
  WebSocket upgrade.

The test that settles it: **make the request that the filter allows, and
read what the server actually did.** If the response is the operation you
wanted, the rule was incomplete. If it is something else - a menu, an empty
result, a different branch - the rule covered the only route.

Then say plainly which of the two you found, and never present a `200` from
the filter as proof that the *blocked* behaviour is reachable.

### L-CACHEBUST - the same request-id on different requests means a cached response

If several different requests come back with the **same** correlation id,
they were not evaluated separately - a cached response object was served to
each of them. A cached verdict is the worst possible basis for a conclusion,
because it says nothing about the request you just sent.

Before concluding anything from a gateway or CDN response:

* add a per-request cache-buster (a harmless unique query parameter) to every
  request and compare;
* keep the request id of every response and check whether it varies;
* if it does not vary, the response you are reading is a **cache entry**, and
  the rule that produced it may have been produced by an earlier request -
  possibly your own.

This also explains the "the same request behaves differently each time"
symptom that gets misfiled as a rate limiter. It may be neither a rate
limiter nor a policy - it may be a cached error page served by URL.

### L-CASEVAR - a value the filter rejects but the server ignores is not a bypass

Case variants are the classic first move against a case-sensitive filter, and
the classic first mistake in reporting one.

If `X-Foo: value` is blocked but `x-foo: value` is not, that proves the
**filter** is case-sensitive. It does **not** prove the behaviour is
reachable: the server may match the value case-sensitively too, in which case
the variant selects nothing and the response is a different branch entirely
(a menu, an empty result, the default node).

Settle it by reading the response. A menu listing the available operations
means the server ignored your value. A challenge, a token, a record, or any
artefact that names the thing you targeted means the behaviour is reachable
and the filter was incomplete.

A filter that can be walked around is a finding worth reporting on its own -
but only after you have proved the *behaviour* survives, not just the
*string*.

### L-UADENYLIST - a User-Agent gate is a denylist of signatures, not browser detection

Never write "a browser User-Agent is rejected" because a `User-Agent` string check that *looks*
like browser detection is almost always a **denylist of specific signatures**. Measured on one
target over 24 distinct headers:

* **Blocked:** the exact `Chrome/<1xx>.0.0.0` + `(KHTML, like Gecko)` + `Safari/537.36` family
  (including macOS Chrome, Edge and Opera, which embed a Chrome token, and Android Chrome when the
  `Mobile` token is absent), plus an empty or whitespace-only header.
* **Allowed (200):** Firefox, desktop Safari, iOS Safari, mobile Chrome, Samsung Internet, `curl`,
  `wget`, `python-requests`, `Go-http-client`, `Java`, `Dalvik`, `okhttp` - and near-misses like
  `Chrome/<v>.<v>` (two-part version), `Chromium/`, `Chrome/9.0.0.0`, `Edg/` without `Chrome/`.

**Why this is worth the measurement:** the two possible claims have opposite failure modes. Write
"browsers are blocked" and a reviewer reproducing with Chrome sees a 403 and closes the report as
N/A; write it and a reviewer with Firefox sees a 200 and concludes the report over-claimed. The
accurate claim - *"current desktop Chrome/Edge/Opera signatures are rejected; Firefox, Safari,
mobile browsers and plain curl are served"* - is **stronger**, because it shows the control
provides neither the mobile-only restriction it appears to intend, nor CSRF protection against a
browser (a browser's default header is one the gate accepts).

**Method that works:** build a matrix of at least 20 strings - the major browsers desktop *and*
mobile, their branded variants, the common HTTP clients, empty, whitespace, and **near-miss variants
that differ by a single token** (`Chrome/` vs `Chromium/`, 3-part vs 2-part version,
`Safari/537.36` vs `Safari/537.35`, `Mobile` present vs absent). Two repetitions each, then an
**8-repetition interleaved run** on the decisive route to prove determinism, then isolate the
discriminating token by single-field mutation. Always distinguish the two layers: an app-layer 403
with a JSON body and a constant `errorId` versus a lower-layer (nginx) HTML 403 for an empty
header.

### L-UASTABLE - the "the header is mandatory" instruction can be wrong

If a report tells the triager to set a specific header, **verify that header is actually
necessary**, and verify a browser header is actually refused. A reproduction note that says "send
`okhttp/4.9.3`" when Firefox works unchanged adds friction and invites the reviewer to think the
finding depends on the header. State the *precise* rule instead, and mention that the default
`curl` header already passes.

---

## General lessons (2026-11-06, third block - live routes, protocol-native probing, stale corpora)

### L-LIVEROUTE - on an allow-list gateway, the status code is the map

When an API gateway fronting an app answers `404` for everything you throw
at it, the paths you get `404` on are the paths that do not exist. A path
that answers **anything else** - `401`, `403`, `405`, `400` - is a route the
gateway *knows about*, and it has just told you so.

That difference is worth a lot:

* `404` -> the route does not exist.
* `401` -> the route exists and wants credentials.
* `403` -> the route exists, the credentials satisfied one policy, and a
  **second** policy rejected the request. (This is the interesting one: it
  means you have found the credential and the thing that is stopping you is a
  second, separate rule - which is often the rule worth attacking.)
* `405` -> the route exists, the method is wrong.

So when a sweep returns a wall of `404`s with a single outlier, **read the
outlier**. It is the whole lead.

And once you know a route is a socket, a stream or a different protocol,
probe it *as that protocol*, not as a URL. A plain `GET` to a WebSocket
route answers `400` and tells you nothing; a real RFC 6455 handshake (with
`Upgrade`, `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`) is
what the route is actually for.

### L-SEMANTICSPROBE - probe a service with ITS semantics, not with generic web paths

A generic web path sweep (`/.git/HEAD`, `/.env`, `/actuator/env`,
`/swagger.json`) against an S3 bucket answers **identically** whether the
bucket is locked down or wide open, because S3 answers "not this object" for
everything. The sweep returns a wall of `AccessDenied` and the tester
concludes "closed" - having learned nothing.

Probe the service with **its own API**:

* S3 - `?list-type=2` (and the `?prefix=` / `?delimiter=` forms) for listing,
  and the sub-resources `?acl`, `?policy`, `?cors`, `?website`, `?versioning`,
  `?location`, `?uploads`, `?logging`, `?notification`, `?lifecycle`,
  `?tagging`, `?requestPayment`, `?object-lock`, `?encryption`,
  `?publicAccessBlock` - `?policy` alone discloses the bucket policy, which
  names other buckets and the account.
* Also ask for the **objects that matter**: `index.html`, `robots.txt`,
  `sitemap.xml`, `.env`, `package.json`, and above all **`*.js.map` source
  maps** - a published source map is the entire original source, with real
  variable names and internal paths.
* The same rule for every other protocol: speak its dialect, not yours.

### L-STALECORPUS - your downloaded corpus may be from a build that no longer exists

A bundle scan is only as good as the bundle it scanned. Before you trust
your own results, check the corpus against the live deployment:

* re-read the **build id / version / etag** the site serves now and compare
  it with the one your corpus was captured from (a Next.js `buildId`, a
  `webpack` hash in the runtime, an `X-Amz-Version-Id`, a `Last-Modified`);
* if they differ, **re-scan**. A scan of a stale corpus is not a negative
  result about the live site, it is a statement about a file that is no
  longer served.

The same applies to an APK, an IPA, a container image and a mobile bundle -
and it is the difference between "I looked" and "I looked at what is
actually running".

### L-STATICEXPORT - a static export has a fixed path set, so there is nothing to reflect

When a site is a static export, its dynamic-looking routes
(`/blog/[slug]`, `/faq/[slug]`) are **not** dynamic: the set of paths was
fixed at build time from real content, and anything else answers `404`.

That closes the whole family of slug-reflection questions at once - no
reflection, no open redirect through the slug, no DOM XSS - and it is worth
establishing explicitly, because "the slug is reflected" is a claim a
reviewer will test, and the honest test is four payload shapes per route
family against the live site.

### L-ESCALATE - measure the escalation of a finding against a KNOWN-WORKING account

When a Medium finding *looks* like it could be a takeover, prove the escalation **empirically**
rather than arguing it. The trap: if the account you test against is already broken (locked,
password changed, unverified), every result looks like "no escalation" and you have proved
nothing.

The clean method:

1. **Baseline first** - log in with the account and confirm **201 + a JWT** *right now*.
2. Run the attack.
3. **Re-test the original credential** - if it still returns 201, the account was neither hijacked
   *nor* locked out.
4. **Test the attacker's credential** on the same account - if it returns 201, it is a takeover.
5. Only then state the escalation (or its absence).

Measured this way on one target: a finding that creates a login row for any email **without a
password** was confirmed inert - the victim's original password kept working (201) and the injected
password was rejected (403). That is a *measured* Medium, not an assumed Medium - and it is far
stronger to file than "we could not demonstrate takeover".

---

## General lessons (2026-11-07, fourth block - observer integrity, tenant boundaries, unadjudicated mutations)

### L-OBSERVER - a control that errored has NOT been observed

The most dangerous artefact in a bug-bounty report is a **control that
failed to print**. A probe that ends with `decode failed`, `KeyError`,
`NoneType has no attribute` or a stack trace has **not** produced a
verdict - it has produced a *silent gap* in the middle of a narrative that
reads as if it did.

The trap is that everything else in the run is usually fine. The verdicts
sit on a different code path, so the log looks healthy, and the one line
that failed is exactly the line nobody re-reads.

**The rule:** grep your own logs for `failed`, `error`, `Traceback`,
`None`, `?` and `<<` before you write a single sentence of conclusion. If a
control line is an error, **the control did not run** - go back and run it
again with the observer fixed, and let the evidence file show the value.

**And say so in the report.** A one-line honesty note - *"the probe's own
decoder raised here; the verdicts are on a different path and are
unaffected; the control was re-run separately and its log is attached"* -
costs nothing and protects every other claim in the document from being
discounted. A triager who finds an unexplained `decode failed` in an
evidence file and no note about it will reasonably assume the whole run is
sloppy.

A useful corollary: **an assertion that never fires is not a pass.** Write
the probe so that the success path *prints the value* and the failure path
*prints a different, unmistakable marker*. If both print nothing, you have
no result.

### L-TENANTBOUNDARY - a third-party broker's verdict is per-tenant, not per-vendor

When a backend hands work to a third-party broker - an identity provider,
an attesting relying party, a payment or risk vendor - that broker usually
serves **many tenants** from one deployment, and **each tenant has its own
policy**. A rejection you observed on tenant A says nothing about tenant B.

So a proof built on the broker's behaviour does not transfer across
environments when the broker's tenant changes. Check, before assuming a
staging proof covers production:

* the broker's host **and path prefix** - a `/dev/` prefix against a
  `/prod/` prefix is a different tenant;
* whether the request carries a tenant, realm, issuer or policy id that
  differs between the two;
* whether the app-identity or credential policy is per-tenant configuration
  (very often it is).

When it differs, **re-run the whole escalation on the other tenant**. Do not
carry the verdict across. Re-running is cheap; a wrong carry-over is a
report that says "verified in production" and is not.

### L-NOVAR - a mutation you cannot type-validate cannot be adjudicated for authorization

A GraphQL endpoint that answers every unauthorized mutation with a
**generic** error has told you about the *body*, not about the *credential*.
The request was rejected at validation, so the authorization decision was
never reached - the mutation is **unadjudicated**, not safe.

Split the mutation set by whether a **type-valid request can be built for
it at all**:

* a mutation whose arguments are **all optional or absent** can be sent
  with `{}` and no variables; that request is type-valid, so the server
  *must* reach an authorization decision. **Replay exactly those** - they
  are the entire adjudicable subset, and they are usually a small,
  hand-checkable handful.
* a mutation with a **required argument** cannot be asked the question
  without inventing a value, and the invented value is what creates or
  mutates state. **Leave those alone** and record them as *not adjudicated*.

Never let "the generic error came back for the other 147" be reported as
"the other 147 are protected". Say: *147 were not adjudicated, for a stated
reason*. That is a defensible sentence; the other one is not.

The same shape applies to any API with a typed body: if you cannot produce
a well-formed request, you cannot test the authorization on it.

### L-REFRESH - the wordlist is stale before the target is

An asset inventory built from a wordlist is only as current as the
wordlist. Before you treat "I probed every host" as coverage, **re-run the
enumeration** and diff it against what you have already tested.

On a mature programme the refresh is where new surface actually appears:
hosts that were never alive before, deployments that were stood up since
your last pass, and — commonly — a **new gateway product** fronting an
existing backend, which you would otherwise never think to probe because
you have never seen it before.

Two things make the refresh worth the time:

* keep the **never-probed** set as a first-class list and sweep it
  deliberately - "resolved but never probed" is the single most useful
  column in an inventory;
* a newly-discovered host is often the **shape** of a whole family (a
  `twilio.`, a `partner-onboarding.`, a `static-…`), so when one new name
  is live, look for its siblings.

### L-STATUSORIGIN - an edge status code is a routing answer, not an auth verdict

Intermediaries answer before the origin does, and their status codes are
about **routing and shape**, not about the credential:

* `404` - no route / no object.
* `401` - route exists, credential wanted.
* `403` - route exists, one policy passed and a **second** rejected.
* `405` - route exists, method wrong.
* `400` **with a body** - route exists and is complaining about the
  request; a `400` with an empty body on a host where everything else is
  `404` is a route that wants a different shape, not a dead route.
* `409` - the route exists and the resource is not in a servable state.
* `421 Misdirected Request` - the request was routed to a server that will
  not serve that host: a **Host-header or distribution split**, and a
  clean proof that the two deployments are separate distributions rather
  than one vhost.
* `200` **with an empty token** - the route exists and issued nothing;
  it is not a successful authentication.
* a **TCP connection that opens and then never completes the TLS
  handshake** - a **network filter**, not a request-level rule. There is no
  request to shape, so "bypassing the WAF" is the wrong frame entirely.

Read the body, not the code, before you decide what a status means. And
when a control distinguishes *filter* from *branch* - a value the filter
rejects but the server ignores, landing on a default chooser - **read the
returned menu**. A menu is not the branch.

---

## General lessons (2026-11-07, fifth block - app identity, pre-existing accounts, per-journey policies, auth levels)

### L-APPIDENTITY - an identity derived from a publicly distributable artefact is not a control

Mobile and desktop authenticators increasingly check that a request came from
*the app* rather than from a script. The check is usually an **app id** or
**facet id** derived from the application's own **signing certificate**
(e.g. a fixed prefix plus a hash of the DER certificate), sometimes with a
platform-specific prefix.

That value is **not a secret**. It is a pure function of an artefact the
attacker can simply download and install, and it identifies *which app*
produced a request - it cannot authenticate *who* produced it. A relying
party that treats it as an authentication factor has a check that every
user of the app passes for free.

**Two consequences for the hunt.**

1. When a chain stops at an app-identity rejection, **the artefact is
   usually already in your workspace** - an APK, an IPA, an installer, a
   CI build, a container image. Read the client SDK's derivation code first
   to prove exactly what the value is, then extract it. Do not assume it is
   unobtainable because a previous session could not obtain it.
2. When the value *is* unobtainable, it is usually only a **product
   identifier**, and the report should say so rather than claiming the chain
   is blocked.

**And the same logic applies to any "only the vendor app can do this"
claim**: if the check's inputs are all shipped to every user, it is a
product identifier. Ask what an attacker can compute from the artefact they
already downloaded.

### L-PREEXISTING - prove the takeover against an account that already existed

The strongest objection to any account-takeover proof is *"you took over an
account you had just created yourself"*. It is strong enough to close the
report on its own.

**Split the run across two processes.** The first creates one test account
and exits, writing only the account's id to a file. The second - holding no
cookie, no session, no token and no credential, and **creating nothing** -
reads that id and performs the takeover. If the takeover completes in the
second process, the account pre-existed the attack, and the objection has no
ground.

It costs one extra script invocation and it converts an argument into a
measurement. It also gives you the natural place to record the **boundary**
(the second attempt against the same account), because the boundary is a
property of the account's state and the state is now known to have been
consumed by the attack.

### L-AAIDPOLICY - the accepted authenticator set is per journey, and it is in the challenge

Attestation-based flows usually publish, in the challenge itself, the set of
**authenticator ids** the server will accept - often inside a `policy`
structure with `accepted` / `disallowed` lists, and often **different for
every journey** in the same tree. A device-registration journey and a
passcode-registration journey under the same authentication contract can
accept entirely disjoint sets.

**Read the accepted set out of the challenge and use one of those values.**
Hardcoding the constant you met in the first journey is the single most
common reason a later journey "fails on the payload": the payload is fine
and the identifier in it belongs to a different journey.

When a journey refuses a payload, **diff its challenge against the one that
works**, key by key: the policy, the header extension list, the operation
code, the version. The difference names the work that is actually missing -
in one observed case, the failing journey carried a different set of
authenticator ids **and** twice as many header extensions, which is what
identified it as a different kind of registration rather than a malformed one.

### L-AUTHLEVEL - an auth-level refusal is not an authorization verdict

When an API gateway sits in front of the origin, it enforces an
**authentication level** policy before the origin sees the request. A session
that authenticated successfully but at too low a level is refused with an
authorisation-shaped error (`INVALID_AUTH_TOKEN`, `insufficient_scope`,
`step-up required`, and so on), frequently with a `source` naming the
gateway.

**That refusal is a statement about the level, not about the object.** It
fires before any customer check, so it is **not** evidence that a
cross-tenant read failed - and equally, it is **not** evidence that the
object is protected. Two consequences:

* When testing an id-taking operation with a low-privilege session, a
  level refusal tells you nothing about authorization. You must raise the
  session's level first, or the operation is **unadjudicated**.
* When reporting a takeover, **measure and state what the stolen session
  does not reach.** "Profile data yes, financial operations no - the
  gateway refused on auth level before any customer check" is a sentence
  that makes the rest of the report trustworthy. A report that claims full
  account control without measuring the refusal is the one that gets
  closed.

### L-BOUNDARYMEASURE - measure what the credential does NOT reach

When you demonstrate access, the boundaries are part of the finding, not a
disclaimer bolted on afterwards. Measure them, in the same run:

* **which operations answer and which refuse** (and *why* they refuse);
* **what state the attack consumed** - re-run the victim's own identical
  request and show it is now refused;
* **whether the attack reaches an already-established account** or only
  fresh ones;
* **whether a neighbouring route works around the boundary** - and if it
  does not, say that too, with the measurement.

A negative measurement is worth as much as a positive one, and it is what
stops a reviewer from thinking you did not look. Two of the strongest
results in one session were negative: a second attempt against the same
account was refused (so the attack is bounded), and a neighbouring
migration route issued a token bound to the *caller* rather than to the
named principal (so that route is the same defect, not a second one).

### L-FALSEPREMISE - the blocker in your report can be a false premise

A report that says *"the chain stops because value X cannot be obtained"*
records a **statement about one session**, not a law. The next session may
find X sitting in a directory, in a build artefact, in a container layer, in
a package cache, or in a file the reporter downloaded weeks ago.

Before you write that sentence:

* search the workspace for the artefact the value is derived from - by name,
  by extension, by package id, by version string;
* check whether the *value* appears in any prior log, note or transcript;
* and if the value really is unobtainable, say **what it is** and **why it
  cannot authenticate anyone**, because "we could not compute it" is a
  statement about your tooling, not about the target.

When a report has shipped a claim like this and the premise turns out to be
wrong, **correct it in every artefact that carries it** - the report, the
findings register, the notes, the checklist - and mark the superseded
statement in place, with the revision that replaced it. Editing the report
silently leaves the next session reading a stale claim and re-deriving the
wrong conclusion.

## General lessons (2026-11-08, sixth block - the commands must do what the prose says, and the matrix must be read right)

### L-CLAIMMATCH - every command in the report must do what the report says it does

A report that asserts *"every request above carries the programme's mandated
`User-Agent` suffix"* while its 29 `curl` commands send no `User-Agent` at
all is a **report defect**, not a cosmetic one. A triager who copy-pastes the
command sends curl's default UA, gets a different-looking request in their
proxy, and discounts the whole reproduction.

The defence is mechanical, not editorial:

1. **Generate the copy-paste artefact from the report.** Write a small builder
   that reads the report, extracts every fenced block containing a `curl`, and
   writes (a) a Markdown list of the steps and (b) one runnable shell script.
   The copy then cannot drift from the report - and a step that sends no
   request is emitted **flagged**, never silently dropped.
2. **Assert the properties in your gate.** "Every curl block defines the UA and
   every curl carries the header" is a checkable assertion. Fold it into the
   same gate that already checks cited paths exist, the template order, the
   banned phrases and the CVSS vector - a gate that only runs at the end finds
   the defect too late to matter.
3. **Verify the shell syntax with a real `bash -n`.** On Windows, a Python
   `subprocess` call to `bash` cannot resolve the interpreter and reports
   **every** block as a syntax error - a false alarm that reads like a broken
   report. Write the blocks to `.sh` files and loop `bash -n` from Git Bash.
4. **Keep the working files in step order.** The steps share files in the
   working directory (`resp1.json` -> `payload.json` -> `step4_body.json`).
   Say so in the deliverable: *run them in order, from a clean directory*.

### L-ONESHOTMATRIX - a matrix of identical errors is one verdict plus noise, not N verdicts

When a challenge is one-shot per identity, the **second and later attempts are
never evaluated** - they fail a parse/consumption check and return the same
error as a malformed payload. A matrix that reports *"5 variants x
`401 invalid_challenge`"* has measured **one** verdict and four artefacts.

Two rules:

* **One fresh synthetic account per attempt.** If the matrix is N variants, it
  needs N accounts. Anything less and rows 2..N are noise.
* **Read the matrix for the odd row.** If four variants return
  `invalid_challenge` and one returns `200`, the *first* attempt carried the
  real verdict. Reading that matrix as "the payload is wrong" ships a
  materially false claim - and it is the kind that a triager cannot detect,
  because the report looks internally consistent.

Corollary for the report: if a matrix exists in the evidence, **state the
attempt order and say which attempt carried the verdict**. A reviewer cannot
reconstruct that from a table of statuses.

### L-EXTENSIONBUNDLE - a payload's "obviously required" part may be a subset of what is required

When a signed blob carries a bundle of extensions, building the *capture*
subset is the obvious first attempt and it fails with a generic error, because
the signed digest covers the **whole** bundle. The client appends device-state
extensions after the capture ones, in a fixed insertion order; a shorter bundle
produces a mismatched digest and the signature check fails.

Build the variant matrix **one field at a time**: correct-identifier +
full-bundle / correct-identifier + subset / wrong-identifier + full-bundle.
The arm that flips to `200` names the culprit, and the arm that stays `200`
with everything else changed tells you what the server does not check - which
is itself reportable.

The same discipline applies to any server-advertised identifier list: **the
list the server accepts is not the list the client can produce.** Cross-check
the accepted set against what the shipped client can actually construct, and
say so - it is a finding about the client's reach, not a guess about the
server.

### L-GENERATE - the deliverable is an output, not a document

The copy-paste artefact, the findings register, the checklist and the report
are four views of one set of claims. Maintaining them by hand guarantees they
disagree. Generate the mechanical ones (the command list, the evidence map)
from the source, and keep the gate pointed at every one of them so a
disagreement fails loudly instead of shipping.

---

## General lessons (2026-11-08, sixth block - packaging, citation resolution, secret redaction, identifier provenance)

### L-PACKAGESELFVERIFY - the archive must be able to prove it is complete

When you hand a programme an archive instead of a pile of attachments, the
archive *becomes* the artefact. Build it with a script that **resolves the
citations out of your own documents** - never from a hand-written file list,
which rots - copies in what those citations point at, and then **verifies the
archive it just wrote**:

1. every member is **non-empty**;
2. every citation resolves **inside the archive**, not merely on your disk -
   a reviewer who receives only the archive must be able to follow every path;
3. every identifier in the archive is one you can **prove** you created (see
   L-IDPROV);
4. no **live secret** is in any shipped file (see L-REDACTPRECISE).

The build must **fail** when it cannot prove those four things. An archive
that ships with "I think everything is in there" is worse than no archive:
it looks complete and is not. Re-run the build after **every** edit to the
documents - a copy that was correct when you wrote it is not correct after
the next paragraph.

Generate the archive's **index** from the same pass, so the index cannot
describe a different package than the one you built, and state plainly what
is deliberately **not** in it and why.

### L-CITATIONPROSE - a prose mention of a path is not a claim pointing at a file

Any scanner that reads path-shaped tokens out of your documents will
eventually read a **prose mention** as a citation: a sentence that says "the
scripts live under `evidence/`", a table that names a directory, or a note
that mentions a file **that does not exist**. Both failure modes are silent
unless you look for them:

* a **directory** token resolves to the whole tree, and the archive quietly
  grows by hundreds of files that **no claim points at** - which defeats the
  entire purpose of assembling a package out of claims;
* a **file** token that does not exist is either a **dangling citation** (the
  build fails, correctly) or, worse, it gets **silently dropped** and the
  reader is left with a claim pointing at nothing.

The rule: **expand a directory token only when it names a deliberate set**
(the directories you ship wholesale); treat any other directory token as
prose. And **never weaken a citation check to make a build pass** - a
genuinely broken citation must break the build. Fix the prose instead: write
the path so it does not read as a citation.

### L-REDACTPRECISE - redact secrets at package time, with a pattern precise enough to spare your own tooling

Your own working scripts often contain a live secret - a webhook, a token, an
API key - and the channel you used during the session is part of the
engagement record. Ship the script, not the secret.

* **Redact on the way into the archive**, and **leave the on-disk originals
  intact**. The originals still work; the shipped copies are what a third
  party sees.
* **Use a precise pattern** - the URL **plus** the token, not "does this blob
  contain the word `discord`". A naive substring test also matches **your own
  redactor's pattern source**, and you will ship a broken tool or, worse,
  ship the secret because your check silently stopped matching.
* **Strip the secret before any other scan runs.** A webhook **id** is often
  a long digit run and will be read as a customer id, a session id, or
  anything else that is digit-shaped. Clean the text first, then scan it.
* **Say what the channel was**, in the archive's own index: whose it was, what
  it was used for, and that nothing was sent to the target, to an employee,
  or anywhere public. A reader who finds a webhook in an evidence bundle needs
  that context immediately, not in a reply six emails later.

### L-IDPROV - prove that every identifier in your evidence is yours

Programmes that forbid touching real accounts expect you to **prove** that
every customer, order, invoice and account id in your evidence is one you
created. An assertion ("all ids are synthetic") is worth far less than a
proof, and a proof is mechanical:

* identify the **single mutation or endpoint** through which an id can enter
  your engagement - for a CIAM, the account-creation mutation - and say so
  explicitly;
* place every id on **several independent kinds of evidence**, so no single
  log carries the whole claim: the **response** that minted it; the
  **script** whose source creates it and whose output contains it; the
  **run** that printed it; a **registry** with a per-id provenance note; and
  the **deliberate non-existent controls** that prove a refusal is a missing
  subject rather than a missing permission;
* **fail the build** if any id cannot be placed.

**The per-run log is not the primary record - the session transcript is.** A
flat log filename is overwritten by the next run of the same script, so a
note that quotes it may quote the wrong run. That is not a rare accident: it
happened to four ids in one engagement, and the class of evidence that covers
it - "the run that printed this, as the transcript still holds it" - is what
closed the proof.

### L-NONEMPTY - "the file exists" is not "the file has content"

A file can be truncated to zero bytes and still pass every existence check.
Logs get truncated when a run is killed, when a pipeline is interrupted, and
when a redirect is opened before the producer writes. In an evidence bundle a
zero-byte file is worse than a missing one: it looks like evidence and is
empty.

* **Assert non-empty on every member** of the archive, not merely present;
* **restore from the authoritative dated copy** when a log is empty, and keep
  per-run directories so an authoritative copy exists;
* keep a repair script that re-fills the known-empty files from their dated
  originals, and run it as part of the build.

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

## General lessons (2026-11-08, seventh block - generated numbers, provenance of rewritten values, document layout)

### L-GENERATEDNUM - a tool that rewrites numbers must know which numbers are its own

Numbers that appear in more than one artefact (a member count, a citation
count, an archive size, a line count, a token total) go stale the moment any
of those artefacts is edited. The reflex is to make them **generated**: a
script reads the built artefact and rewrites every occurrence in every
document.

**Do not implement that with a generic pattern.** The obvious version -
"replace every `NNN members` and every `X.XX MB`" - is wrong, because your
corpus contains **numbers of its own**: a directory that was 5.61 MB, a
decompile pruned of 30.35 MB, a backup zip of 2.78 MB, a sentence recording
that a build once grew to 933 members. A generic pattern cannot tell a
*generated* number from a *historical fact* that happens to have the same
shape, so it rewrites both. In one engagement this silently corrupted the
historical record of five documents, and the corruption was invisible: the
numbers still looked plausible.

The rules that make generated numbers safe:

* **Anchor the rewrite on the values you last wrote**, kept in a small state
  file. The script can then only ever undo or redo **its own** writes. A
  number it has never written is a number it must not touch.
* **Anchor numeric matches on a digit boundary.** `3.07 MB` must not be found
  inside `13.07 MB`.
* **Escape every pattern before it reaches the regex engine.** `**452**
  members` is literal text; unescaped, `**` is a repeat operator and the
  pattern either fails to compile or means something else entirely.
* **Format the replacement, and check what you actually wrote.** An
  unformatted template string (a percent-s placeholder) written into a
  document is a bug that looks like content. Read the file back after the
  write.
* **Assert that the historical facts survive.** Keep a list of the corpus's
  historical values and **fail the run** if a rewrite would remove one. A
  guard that is never exercised is not a guard - write a test that runs the
  *old* generic behaviour and asserts it *does* break a sentinel, then runs
  the anchored behaviour and asserts it does not.

**When a generated rewrite has already gone wrong, recover from the artefact
you built before the damage.** If the archive, the report or the log was
produced before the tool misfired, it still holds the correct text - take the
damaged documents back out of it **verbatim** rather than reconstructing them
by hand, and keep the damaged copies as a backup. A hand-reconstructed
historical number is a guess wearing the costume of a fact.

**The general lesson is not about regexes: a generated number needs a recorded
provenance.** The same discipline that proves every customer id in your
evidence is yours applies to every number a tool writes into your documents.
If a reader cannot tell which numbers you generated and which you observed,
the generated ones are not evidence of anything.

### L-PACKAGELAYOUT - put every document in one place, and keep the working set out of it

When a programme receives an archive plus a set of documents, the documents
must be findable. Scatter them across the project root and the reviewer
finds three of five. Consolidate every document - the reports, the cover
sheet, the register, the checklist, the scope note, the generated index -
into **one folder**, and say in the cover sheet exactly where each one lives.

Three things follow from the move, and all three are worth doing on purpose:

* **Paths are what every check is built on.** Update the scripts that
  construct paths, and sweep every absolute path in every document and
  assert each one exists. A checker that resolves paths it no longer
  verifies is worse than no checker.
* **A move finds real defects in your own tooling.** A consistency checker
  that identified reports by a *heuristic* ("does it contain the word
  Summary?") started failing the moment a non-report moved into the same
  folder. Replace heuristics with **explicit lists**, and narrow checks
  deliberately - and say in the notes what you narrowed, so a reviewer can
  confirm the check did not get weaker.
* **Keep the archive itself out of the documents folder**, at the top of the
  project, so the one file to hand over cannot be mistaken for part of the
  working set.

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

## General lessons (2026-11-08, eighth block - the render, and the whole-line anchor)

### L-RENDER - a broken table does not fail a structural scan, it fails to BE a table

Every check you write about a document reads the **source**: the claim is
present, the cited path exists, the row has the right words, the number is the
number your script wrote. All of those can be true of a document that renders
as a wall of pipes.

**A markdown table is not a table because it contains pipes.** It is a table
because it has a header row, a separator row, and contiguous data rows under
them. Break any one of those and the renderer ends the table there and prints
everything after it as literal text. The words are still in the file. The
reviewer reads a paragraph of `| 42 | the thing | that happened |`.

Three defect classes, all silent in the source:

* **A blank line inside the table.** It ends the table. A blank line *between*
  two tables is correct and must survive - the difference is that the row below
  a blank line starts its own header, or does not.
* **A row with the wrong number of cells.** The renderer drops the extra ones.
  A row with too few loses its tail silently.
* **A row split across two physical lines.** The tail stops being cells and is
  printed as a stray paragraph.

So the rule is: **render what the reader gets, not just what the source
contains.** A scan of the source proves the text is present. It proves nothing
about whether the text is a table. Those are different questions and only one
of them is what a triager experiences. Six defects of this class survived four
independent audits of a delivered report set - every audit was green, and the
register a reviewer opens first was rendering as prose.

**The mechanical gate.** Parse the document with a real markdown renderer and
assert:

1. no block of rows renders as a paragraph (a headerless row block);
2. every row's cell count equals its header's (escape-aware: `\|` is not a
   separator, and an unescaped `|` inside a code span in a cell is itself a
   defect);
3. no non-row line sits between two rows (a split row).

Then **self-test the gate**: one instance of each defect class, plus clean
documents that must produce nothing. A gate that cannot fail is worse than no
gate, because it manufactures confidence.

### L-ANCHOR - a generator that edits a document must anchor on whole lines

The bug class that produces broken tables in the first place is the **prefix
anchor**:

```python
t.replace(anchor, anchor + block, 1)      # anchor is a PREFIX of a longer line
```

The insert lands in the **middle** of that line, and the tail of the line is
orphaned onto its own physical line. For a table row the tail stops being
cells. The text is still in the file, so every "the document contains the
claim" check keeps passing and the damage ships.

Three rules, and they are cheap:

* **Anchor on a complete, unique line.** A helper that *refuses* an anchor
  which is only a prefix of a longer line turns a careful habit into a
  guarantee.
* **A prefix may LOCATE a line; the insert happens at the line boundary.**
  Sometimes the only stable handle on a line is a prefix, because the line's
  own text is regenerated on every run. That is fine - locate by prefix, then
  insert at the boundary.
* **Never append table rows without a header.** Rows with no header above
  them render as literal text, and no source-level check notices.

And a rule about the generator itself: **make it one-shot.** A script that
appends rows will, if it is ever run twice, append them twice - and the second
copy is a perfectly well-formed table, so no scanner will complain. Put a
guard at the top that refuses to re-run, and keep the guard honest: the
duplicate is invisible to everything except the row-number audit.

Both lessons have the same shape: **the thing you are checking is not the
thing that is delivered.** The source is not the render. The generator's
intent is not the generator's output. Check the delivered artefact, and make
the check mechanical.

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

## Evidence discipline — the two lessons that keep a session's own machinery from eating its evidence (added 2026-11-09)

### L-HARVEST - a credential with a short lifetime is harvested, never pasted

Access tokens, id tokens, one-time authorization codes and session cookies expire in
minutes. A value pasted into a chat transcript, a note, a ticket or a command line is a
**dead value** the moment it is written down: the reviewer arrives hours later, pastes
it, and gets a 401 that looks like a broken exploit.

**Harvest it instead.** Ship an environment file that reads the values out of the files
the run itself wrote (`tokens.json`, `resp*.json`, the response headers), exports them
under the names the reproduction uses, and prints how long they have left. The reviewer's
first command becomes `source env.sh`, not "find the token in the transcript". If there is
no run to harvest from, the file says so and names the command that produces one.

Two rules make it work:

* **Name the credentials apart.** A run that produces a *taken* token and the *account's
  own* token must export them under different names (`ACCESS` vs `OWNER_ACCESS`). Two
  variables that look alike in a write-up are one confused reviewer and one wrong claim.
* **Offer the refresh.** The env file should carry a function that re-runs the chain and
  re-harvests, because the token will have expired by the time it is used.

Report the harvest mechanism as part of the reproduction, not as a convenience: "every
command below runs as-is against the environment this file sets" is a stronger sentence
than "replace `<token>` with your own".

### L-IMPORT - an import is not a run, and a duplicated module is N modules

**A module must never open an evidence file for writing at import time.** The pattern

    LOGF = open(r"...\evidence.log", "w", encoding="utf-8")

at module scope truncates the file the moment *anything* imports it. If a helper anywhere
in the project imports that module - and a payload builder three directories away does -
then running an unrelated command silently destroys the evidence, and nothing in the output
says so. It surfaces later as a 0-byte file in the archive, or worse, as an empty log that
still "exists" and passes an existence check.

Fix it at the source: open the log **lazily**, and truncate it in `main()` so a real run
still starts fresh while an import leaves the file untouched. Then prove the fix with the
action that used to break it - re-run the whole workflow, and check the log's size
afterwards. An import-based test proves less than the real run does.

**And when the module is duplicated, a fix applied to one copy fixes only that copy.**
Every dated evidence directory carries its own copy of the tooling so the bundle is
self-contained. The script a workflow actually imports is usually the copy **beside it**,
not the one at the project root - so a root-only fix looks complete, passes review, and the
log empties again an hour later. Before patching, find every copy:

    grep -rl "the offending line" _analysis/

patch the list, not the first hit, and make the patcher refuse to touch a file that is
already fixed so it can be re-run safely.
