---
name: http_smuggling_hunter
description: HTTP request smuggling and desync hunting for authorized bug bounty and pentests — find front-end/back-end parsing disagreements, confirm them safely with yo...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Tools: this page names burp, smuggler, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/http_smuggling_hunter.md`.

# HTTP-SMUGGLING-HUNTER — desync, safely, to impact

**Core idea:** two HTTP parsers in a chain (CDN → load balancer → app) disagree on where a request ends. Bytes one side treats as body the other treats as the start of the next request. Whoever sends the next request on that connection gets your prefix. Kettle's 2025 research ("HTTP/1.1 must die") paid over $200k in two weeks from new desync variants, so this class is far from dead.

**Safety first:** a desync touches other users' requests on shared connections. Detect with timing and discrepancy probes, confirm with your own requests on your own connections, and stop the moment it's proven.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +2 a plain CL.TE/TE.CL that the default HTTP Request Smuggler scan finds on the main domain with no impact shown
- +2 the CDN vendor already patched this variant (check the vendor advisory date against the program's report history)
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- Hosts behind a different stack than the main site: legacy subdomains, IIS/Windows hosts, regional or acquired properties, API gateways
- Expect-based and 0.CL variants (2025) and Connection-header hop-by-hop tricks, which older scanners missed
- HTTP/2 front ends that downgrade to HTTP/1.1 back ends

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
Any target where more than one HTTP hop is likely: a CDN header (`cf-ray`, `x-akamai-*`, `x-amz-cf-id`, `via`, `x-served-by`), a load balancer cookie, or a reverse proxy banner that differs from the app's framework.

## The loop
1. **Map the chain** — list the front end (CDN/LB), any middle proxy and the back-end server per host. Different subdomains often have different chains. `playbooks/detection.md` §1.
2. **Detect** — HTTP Request Smuggler v3.0 (Burp) on each distinct chain, plus the manual timing and discrepancy probes in `playbooks/detection.md`. Prefer V-H/H-V discrepancy checks over timeouts; they're faster and quieter.
3. **Classify** — which variant (CL.TE, TE.CL, TE.TE, CL.0, 0.CL, H2.CL/H2.TE, Expect-based, client-side). `references/variants.md`.
4. **Confirm on your own connections** — send attack then a normal request yourself, low concurrency, repeat 3 times. A changed response to your own follow-up = confirmed.
5. **Escalate** — `playbooks/exploitation.md`: cache poisoning with a harmless marker, front-end access-control bypass, response queue poisoning observed only on your requests, client-side desync to XSS.
6. **Gate** — `escalation-gate.md`, `kill-list.md`, Triage below, `templates/report_template.md`.

## Hard rules
- No request capture of other users' traffic. Don't build "store the next request" attacks that collect real users' cookies or bodies. If the only impact path is capture, describe it and stop at proving your own request is affected.
- Low rate: single connection at a time, small bursts, stop after confirmation.
- Cache poisoning proofs use a cache-buster on a URL nobody else visits, or a harmless marker that expires fast. Never poison a shared popular URL.
- WAF/obfuscation of `Transfer-Encoding` or `Expect` to reach the bug is fine; it's the bug itself.

## Playbooks (load on demand)
- `playbooks/detection.md` — chain mapping, timing probes, discrepancy probes, safe confirmation, per-variant request templates.
- `playbooks/exploitation.md` — cache poisoning, access-control bypass, response queue poisoning, client-side desync, minimal proof per impact.

## References
- `references/variants.md` — each variant, what disagrees, and the request shape.
- `references/waf-bypass.md` — header obfuscations that create or reach the desync (TE/CL/Expect/Connection).
- `references/disclosed-report-patterns.md` — verified paid cases with root cause and retest steps.

## Templates
- `templates/report_template.md` — impact-first desync report.


---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Did you confirm with your own two requests on your own connections (a prefix you sent changed your own follow-up response), not just a timeout?
- Did you rule out a single-server quirk: the discrepancy needs two parsers, so name the front end and back end you believe disagree?
- Did you show impact (cache poisoning of a harmless marker, an access-control bypass on an internal path, or response queue poisoning observed on your own requests) — not "desync exists"?
- Did you keep traffic low and stop once confirmed, without capturing other users' requests?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- PortSwigger Research, James Kettle, "HTTP/1.1 must die: the desync endgame" (2025): 0.CL with early-response gadgets and double-desync, Expect-based variants (T-Mobile, GitLab, Netlify, Akamai CVE-2025-32094), Cloudflare internal H2 desync, V-H/H-V discrepancy detection, HTTP Request Smuggler v3.0, bounty totals.
- PortSwigger Research, "HTTP Desync Attacks" (2019), "HTTP/2: The Sequel is Always Worse" (2021), "Browser-Powered Desync Attacks" (2022, CL.0, client-side desync, pause-based).
- Tediosi and Mariani, Akamai `Connection: Content-Length` smuggling to cache poisoning (2022) and the per-program payouts they listed.
- PortSwigger Web Security Academy, request smuggling labs.
- tommy-v1 skill in your corpus, `request-smuggling.md` (hex-escape smuggling, Mail.ru, IBB Tomcat CSD cases).
