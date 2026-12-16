---
name: cspt_hunter
description: Client-Side Path Traversal (CSPT) hunting for authorized bug bounty and pentests — turns a front-end fetch whose path is built from user input into one-click...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Tools: this page names burp, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/cspt_hunter.md`.

# CSPT Hunter — client-side path traversal → CSRF / ATO

**Core idea (Doyensec, CSPT2CSRF, 2024):** the SPA builds an API path from attacker input — `fetch('/api/v1/orders/' + id)` — and sends it with the victim's session and the app's own CSRF header. Put `../` in `id` and the same request, with the same method, headers and body, lands on a different endpoint. Because the browser treats it as a same-origin request the app made itself, SameSite and anti-CSRF tokens don't help.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +1 the sink is a GET with no chain (GET-only CSPT is usually rated Low)
- -1 the class itself is rarely filed: most hunters still don't look for CSPT
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- New SPA routes in the latest JS bundle: every new `:id` route param or `?id=` read by the front end is a fresh source
- Features that store user-controlled IDs other people load: shared links, invites, notifications, attachments, integrations

---

## No-hallucination guard
- Never state an endpoint, parameter, CVE or payload you have not seen in this target's own responses, files or traffic. If you inferred it, label it "candidate — unverified" and verify before it reaches a report.
- Every claim ties to a real request/response you can paste. No "could/may/potentially": prove it or kill it.
- Research facts below come from the sources listed at the end of this file. Versions and CVE ranges: re-check the vendor advisory before you cite them.

---

## Proof rules (hold on every program)
- Use your own two test accounts (A = attacker, B = victim) or accounts the program gives you. Never touch a real user's data to "prove it works".
- Minimal proof: one unauthorized record, a short prefix of a secret, a harmless marker (`id`, hostname) or an OOB DNS callback. Stop there.
- No persistence, no mass extraction, no destructive state changes on shared infrastructure. Filter/WAF bypass to reach and confirm the bug is fine; evading the defender's logging is not.
- If a step would affect other users (shared process state, a real company's workspace), stop and ask the program first.

---

## When to use
- A single-page app (React, Angular, Vue, Next client components) that calls a JSON API.
- Any value from the URL path, query, fragment, `postMessage`, local storage or the database that ends up in a request path.
- Programs where classic CSRF is dead (SameSite=Lax default, custom headers, tokens) — CSPT is how CSRF comes back.

## Kill chain
1. **Find sources** — every place the front end reads input that later lands in a request path:
   - route params (`/project/:id`), query (`?file=`), fragment (`#/item/…`), stored values (a username, a file ID, a webhook name shown to other users).
   - Fast way: put a unique marker like `cspt1337` into each param, load the page, and search Burp history for request **paths** containing it. The CSPT Burp extension (Doyensec) and DOM Invader do this at scale.
2. **Confirm traversal** — replace the marker with `..%2fcspt1337` and `../cspt1337`. If the outgoing request path becomes `/api/v1/cspt1337` (one segment gone), you control the path. Note which encodings survive (`%2f`, `%252f`, raw `/`); routers often decode once.
3. **Record the sink's fixed parts** — the method, headers (CSRF header, auth bearer), and body the front end sends. You inherit all of them and can't change them. List each source→sink pair separately: one page may send GET, another POST/PUT/DELETE.
4. **Find a target endpoint that does harm with that method and body** — read the API map (JS bundle routes, Swagger, GraphQL REST twins):
   - POST/PUT/PATCH/DELETE sink → admin actions, role changes, email change, API-key creation, delete, invite-accept, OAuth app approval.
   - Look for endpoints that ignore the body or accept an empty one, and endpoints whose ID is in the path (you control the path).
   - Use `?` or `#` at the end of your traversal to cut off any suffix the front end appends: `../../admin/users/7/promote?x=`.
5. **No direct harmful sink? Chain a GET gadget into a POST sink** (Doyensec's Mattermost example):
   - Primitive 1: a GET CSPT whose response the front end parses, and from which it takes an ID used in a later POST.
   - Gadget: make that GET land on JSON **you control** — usually a file you uploaded (`/api/files/<id>/download`) containing `{"id":"../../target/action"}`. Upload restrictions on JSON can often be bypassed (Doyensec, Jan 2025: polyglot/content-type tricks) — test what the download endpoint returns and with which Content-Type.
   - Primitive 2: the POST built from that ID now hits your chosen endpoint.
6. **Other escalations**
   - **CSPT → XSS:** the GET response is rendered as HTML/markdown, or the path reaches an open redirect / JSONP endpoint that returns script.
   - **CSPT → token leak:** the request carries an `Authorization` bearer; reroute it to an endpoint that reflects or logs it, or to an open redirect off-site (only if the client follows redirects with the header — confirm, many don't).
7. **Prove** with accounts A and B (see Proof rules): A builds the link, B opens it, show B's state changed (role, email, deleted test object). One action, then stop.

## Source → sink grep (when you have the bundle or source)
```
fetch\(\s*[`'"].*\$\{          axios\.(get|post|put|delete)\(\s*`[^`]*\$\{
useParams\(|\$route\.params|ActivatedRoute|searchParams\.get\(|location\.hash
encodeURIComponent missing on a value later concatenated into a path
```
A param that passes through `encodeURIComponent` turns `/` into `%2f`; test whether the backend or a proxy decodes `%2f` back to `/` anyway (many do).

## Severity guide
| Chain | Typical rating |
|---|---|
| GET CSPT to harmless endpoint | Low / N/A |
| GET CSPT → XSS on authed origin | High |
| 1-click POST/PUT/DELETE to a sensitive action (email change, role, key creation) | High |
| 0-click (fires on page load) or stored source shown to many users → ATO / admin action | Critical |

## Common mistakes
- Reporting "path changes" without a harmful target endpoint. Triage closes it as informative.
- Assuming you can change the method or body. You can't; pick a target that works with what the sink sends.
- Forgetting the front end may prepend a base path or append `.json` — cut it with `?`/`#`.
- Testing only on your own session. The report needs the victim-clicks-link proof.

## Playbooks (load on demand)
- `playbooks/source-mapping.md` — finding every source that lands in a request path, marker workflow, router decoding.
- `playbooks/cspt-to-csrf.md` — one-click state change, GET-gadget → POST chain, upload JSON gadgets.
- `playbooks/cspt-to-xss-and-leaks.md` — CSPT into HTML/markdown renderers, open redirects, JSONP, bearer token reroutes.

## References
- `references/cspt-knowledge.md` — how front-end path building works per framework and what you inherit from the sink.
- `references/waf-bypass.md` — traversal encodings, suffix cut-offs, and filters that block `../`.
- `references/disclosed-report-patterns.md` — real paid and CVE cases with retest steps.

## Gate files
- `kill-list.md` — what not to report. `escalation-gate.md` — run before writing.

## Templates
- `templates/report_template.md`

---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Does the rerouted request reach a **state-changing or sensitive** endpoint with the victim's session? (GET to a harmless endpoint = Low or N/A)
- Is the trigger one click or zero clicks on a link/page the victim plausibly opens? Note which.
- Did you show the effect on account B from a link made by account A — not on your own session?
- Is the method/body the app sends actually accepted by the target endpoint (not a 405/400)?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- Doyensec, "Exploiting Client-Side Path Traversal to Perform CSRF – Introducing CSPT2CSRF" (Jul 2024), whitepaper and OWASP AppSec Lisbon talk: Mattermost and Rocket.Chat chains, GET-gadget→POST method.
- Doyensec, "Bypassing File Upload Restrictions To Exploit CSPT" (Jan 2025) and "CSPT resources" (Mar 2025): CSPT→XSS / JSONP / open-redirect write-ups, Grafana CVE-2023-5123, CSPT Burp extension, DOMLogger++, DOM Invader, CSPT Playground lab.
