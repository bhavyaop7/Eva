---
name: prototype_pollution_hunter
description: Prototype pollution hunting, client side and server side, for authorized bug bounty and pentests. Finds the pollution source, then the gadget that turns it i...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Original text of this page, unchanged: `/workspace/eva-skills/original/prototype_pollution_hunter.md`.

# PROTOTYPE-POLLUTION-HUNTER — source, gadget, proof

**Core idea:** an app copies your keys into an object with a recursive merge, a path setter or a query parser. A `__proto__` or `constructor.prototype` key writes to `Object.prototype`, so every object inherits your property. Pollution alone is rarely paid. The bug that pays is pollution plus a **gadget**: code that reads a property it never set and passes it to a sink (`innerHTML`, `script.src`, `eval`, `spawn`, an auth check).

**How this skill reads "prototype smuggling":** getting a `__proto__` payload past a filter, WAF or sanitizer into a merge (the "smuggled" key), on either side. It is not HTTP request smuggling, which is http-smuggling-hunter. This skill replaces the older sspp-hunter: the server-side content is in `playbooks/server-side-pp.md`.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +2 pollution with no gadget (just `Object.prototype.x` set in the console). Most programs close it as informative
- +2 the gadget is a public, well-known library gadget on a page every scanner crawls (homepage, login)
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- Hash-routed SPAs that parse `location.hash` or `location.search` into objects (deparam, custom routers, analytics init)
- Authenticated pages and settings screens that load extra third-party scripts (tag managers, A/B testing, chat widgets) where a gadget lives
- New JSON endpoints that merge nested settings, preferences, layout, import or webhook config objects on a Node backend
- BFF/Node layers found through JS recon on other subdomains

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

## Which side are you on? (decide in 2 minutes)
| You see | Side | Playbook |
|---|---|---|
| URL/hash params turned into objects in JS (`deparam`, `qs.parse`, `$.extend(true, …)`, custom `set(obj, path, val)`) | Client | `playbooks/client-side-pp.md` |
| `?__proto__[x]=y` then `Object.prototype.x === 'y'` in devtools on a fresh load | Client | same |
| JSON body merged into config/user objects on Node (Express, Fastify, Nest, Next API routes) | Server | `playbooks/server-side-pp.md` |
| The filter strips `__proto__` and you need it through | Either | `references/waf-bypass.md` |

## The loop (both sides)
1. **Source** — find where your keys get merged. Client: DOM Invader "prototype pollution" mode, or `?__proto__[ppx7]=1`, `#__proto__[ppx7]=1`, `?constructor[prototype][ppx7]=1`, `?__proto__.ppx7=1`, then `Object.prototype.ppx7` in the console on that load. Server: safe probes only (`json spaces`, `status`, `exposedHeaders`, OPTIONS `head`).
2. **Bypass** if the key is filtered — `references/waf-bypass.md`.
3. **Gadget** — client: fingerprint loaded scripts and match `references/gadgets.md`; else trace sinks with DOM Invader "scan for gadgets". Server: properties the app reads for auth or options passed to `child_process`.
4. **Proof** — minimal and on your own account: `alert(document.domain)` on the target origin; one role flag flipped for account A; one OOB DNS hit.
5. **Gate** — `escalation-gate.md`, then `kill-list.md`, then Triage below, then `templates/report_template.md`.

## Hard rules
- Server-side pollution is process-wide and hits every user. Never send breaking properties (`isAdmin`, `toString`, `encoding`, `expect`, body overwrites) on production. Detection probes first; anything beyond them only with program permission.
- A reflected `__proto__` key in your own response is not pollution. Prove a side effect on a separate request or a clean page load.
- Client-side: the payload must arrive through something a victim does (a link, a stored value, a postMessage), not your console.

## Playbooks (load on demand)
- `playbooks/client-side-pp.md` — URL/hash/postMessage sources, DOM Invader workflow, gadget hunting, PP to DOM XSS and sanitizer bypass.
- `playbooks/server-side-pp.md` — safe black-box probes, pollution to auth bypass, child-process gadgets, library cases.

## References
- `references/gadgets.md` — verified client gadgets (analytics, tag managers, browser APIs) and server gadgets (spawn options, template engines).
- `references/waf-bypass.md` — getting `__proto__` past filters: syntaxes, encodings, non-recursive strips.
- `references/disclosed-report-patterns.md` — real cases with root cause and how to retest the pattern.

## Templates
- `templates/report_template.md` — impact-first report for a PP chain.


---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Did you prove the pollution on a clean page load or a separate request, not just a reflected key in your own response?
- Do you have a working gadget (XSS fires on the target origin, an auth decision flips for your test account, or an OOB callback from a child-process gadget)? No gadget = informative on most programs.
- Server side: did you use only the safe probes until the program allowed more, and note which property you set so the team can restart cleanly?
- Client side: does it fire for a victim from a link or stored value without them pasting anything?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- PortSwigger Research, Gareth Heyes, "Server-side prototype pollution: Black-box detection without the DoS" (2022).
- PortSwigger Research, "Widespread prototype pollution gadgets" (GA hitCallback, GTM sequence/event_callback, Adobe DTM, fetch body, defineProperty).
- PortSwigger Web Security Academy, client-side and server-side prototype pollution labs; DOM Invader docs.
- Sonar (Paul Gerste), "Remote Code Execution via Prototype Pollution in Blitz.js" — CVE-2022-23631, superjson < 1.8.1, Blitz < 0.45.3.
- Tenable, CVE-2019-7609 Kibana Timelion (Bentkowski) — fixed 5.6.15 / 6.6.1.
- ZDI-22-1590, Parse Server transformUpdate PP to RCE — CVE-2022-39396 (Shcherbakov, Staicu, Balliu); NVD CVE-2022-24760 (Parse Server < 4.10.7).
- GitLab advisory CVE-2021-20087 (jquery-deparam); BlackFan "client-side-prototype-pollution" gadget list on GitHub.
- infosecwriteups, "JavaScript prototype pollution: practice of finding and exploitation" (detection steps, Tesla toolbox and HackerOne Wistia cases).
