---
name: rsc_nextjs_internals
description: React Server Components / Next.js App Router / Vite framework-internals hunting for authorized bug bounty and pentests — fresh, high-impact n-days and design...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Original text of this page, unchanged: `/workspace/eva-skills/original/rsc_nextjs_internals.md`.

# RSC / Next.js / Vite internals

**Core idea:** modern apps expose framework endpoints the developer never designed as an API: every Server Action is a public POST endpoint, the RSC (Flight) protocol deserializes request bodies, and a dev server left on `--host` serves the filesystem. In December 2025 this surface produced a CVSS 10 pre-auth RCE (React2Shell, CVE-2025-55182) in default App Router apps, plus follow-up source-exposure and DoS bugs. Patch gaps here are P1s on any program that accepts recent CVEs.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +3 the CVE was published in the last few days and the asset is internet-facing: expect a crowd; many programs also exclude CVEs disclosed in the last 14–30 days — read the policy first
- -2 the vulnerable asset is one others don't scan (a forgotten subdomain, a staging host, a mobile API backend) found through your own recon
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- New Next.js/React Router/Waku deployments found via JS recon and CT logs; hosts that recently moved to App Router (look for `text/x-component` responses and `/_next/static/chunks/app/`)
- Developer-facing hosts: preview, staging, `dev.`, `vite.`, ports 5173/3000 — where dev servers and old versions linger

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

## 1. Fingerprint
- **App Router / RSC:** responses with `Content-Type: text/x-component`, requests carrying `RSC: 1`, `Next-Router-State-Tree`, `Next-Action` headers; `/_next/static/chunks/app/` paths; `self.__next_f.push` in HTML.
- **Version:** `/_next/static/<buildId>/_buildManifest.js`, chunk banners, `x-powered-by: Next.js`, `__NEXT_DATA__` (Pages Router), package names in source maps. Write down the exact version you saw.
- **Other RSC frameworks:** React Router (RSC mode), Waku, Parcel `@parcel/rsc`, `@vitejs/plugin-rsc`, RedwoodSDK — the React advisory says the list isn't exhaustive.
- **Vite dev server:** `/@vite/client`, `/@react-refresh`, `/node_modules/.vite/` reachable from the internet = dev server exposed.

## 2. Version → bug map (re-check the advisories before citing)
| Bug | Affected | Fixed | Impact |
|---|---|---|---|
| CVE-2025-55182 "React2Shell" (Dec 3, 2025) | `react-server-dom-webpack/parcel/turbopack` 19.0, 19.1.0, 19.1.1, 19.2.0 — and frameworks bundling them (Next.js App Router, React Router RSC, Waku, etc.). CVE-2025-66478 was the Next.js tracking ID, later rejected as a duplicate | React 19.0.1 / 19.1.2 / 19.2.1; Next.js per Vercel advisory | Pre-auth RCE via Flight deserialization; CISA KEV Dec 5, 2025 |
| CVE-2025-55183 (Dec 11, 2025) | Next.js 15.0.x–16.0.x App Router | 15.0.7, 15.1.11, 15.2.8, 15.3.8, 15.4.10, 15.5.9, 16.0.10 | A crafted request makes a Server Function return compiled source of other Server Functions — business logic and any **inlined** secrets |
| CVE-2025-55184 / CVE-2025-67779 | Next.js ≥ 13.3 App Router | 14.2.35 and the versions above (55184's first fix was incomplete) | DoS (infinite loop) — **do not test on production**; report by version only if the program accepts that |
| CVE-2024-34351 | Next.js ≥ 13.4 < 14.1.1, self-hosted, Server Actions | 14.1.1 | SSRF with full response read, triggered via a modified `Host` header on a Server Action that redirects |
| CVE-2025-30208 | Vite < 6.2.3 / 6.1.2 / 6.0.12 / 5.4.15 / 4.5.10, dev server exposed (`--host` / `server.host`) | those versions | `@fs` deny-list bypass with `?raw??` / `?import&raw??` → arbitrary file read |

## 3. Testing approach
- **n-day RCE (React2Shell):** confirm the version first. Use the original researcher's or vendor-referenced checker/PoC from the advisory trail, set to a **harmless marker only** (OOB DNS callback to your collaborator, or `id`). Never write files, open shells, or run a second command. Stop at the first callback and report.
- **Source exposure (CVE-2025-55183):** a small leak of server function code is enough. If it shows an inlined secret, redact it in the report and don't use it.
- **SSRF (CVE-2024-34351):** point the `Host` at your OOB host first; if the response is read back, fetch one harmless internal-looking URL the program allows (or just your own server) — don't pull cloud credentials.
- **Vite file read:** read one non-secret file (`/etc/hostname`, the project's `package.json`) to prove it. Don't read `.env` contents into the report; say the path is readable.

## 4. Design flaws that aren't CVEs (often less duped)
- **Server Actions are public endpoints.** Each has an ID (`Next-Action: <hash>`); the ID appears in the client bundle and in requests. Replay an action captured as account A, but logged out or as account B: if it runs, the action lacks its own auth check (developers often rely on the page being protected). Try changing the arguments' object IDs → IDOR through a server action.
- **Action IDs for admin-only features** sometimes ship in shared chunks. Grep chunks for server-reference patterns (e.g. `createServerReference` with a hash — verify the exact form in this target's bundle), map which UI they belong to, and replay as a low-privilege user (one benign call).
- **Inlined secrets** in server-only code that the bundler placed in client chunks — check source maps.

## Severity guide
| Proof | Typical rating |
|---|---|
| Pre-auth RCE marker (React2Shell) | Critical |
| Vite arbitrary file read on a production-facing host | High–Critical |
| SSRF with response read (CVE-2024-34351) | High–Critical |
| Server action without auth that changes another user's data | High |
| Server function source exposure, no secrets | Low–Medium |

## Common mistakes
- Reporting "Next.js version X is vulnerable" with no behavior shown, on a host where the vulnerable feature (App Router, Server Actions, self-hosting) isn't used.
- Sending DoS payloads to "confirm". Never.
- Filing a fresh CVE on a program whose policy excludes recent CVEs — instant N/A.

## Playbooks (load on demand)
- `playbooks/fingerprint-and-version.md` — App Router / RSC / Vite detection and exact version extraction.
- `playbooks/server-actions.md` — server actions as public endpoints: auth gaps, IDOR, hidden admin actions.
- `playbooks/n-day-checks.md` — React2Shell, source exposure, Server Actions SSRF, Vite file read, with safe proofs.

## References
- `references/rsc-knowledge.md` — how Flight, server actions and the router headers work.
- `references/waf-bypass.md` — reaching RSC endpoints and Vite paths past edge rules.
- `references/disclosed-report-patterns.md` — the CVEs and research with fixed versions.

## Gate files
- `kill-list.md`, `escalation-gate.md`

## Templates
- `templates/report_template.md`

---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Is the asset in scope and does the program accept this CVE's age? (Check the policy's n-day / recent-CVE clause.)
- Is the version proven vulnerable by behavior or by a version string you actually saw (build manifest, `x-powered-by`, chunk banner) — not assumed?
- For RCE: is the proof a single harmless marker (OOB DNS callback or `id` output), with nothing written or left running?
- For server-action bugs: did you show the action runs for a user who shouldn't be able to run it, with one benign call?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- Rapid7 ETR, "React2Shell (CVE-2025-55182)" (Dec 4, 2025): affected/fixed React packages, downstream frameworks, CVE-2025-66478 duplicate, CISA KEV.
- Next.js, "Security Update: December 11, 2025": CVE-2025-55183, CVE-2025-55184, CVE-2025-67779 and fixed versions. React blog, same date.
- GitHub advisory GHSA-fr5h-rqp8-mj6g / NVD CVE-2024-34351 and the Assetnote research advisory: Server Actions SSRF, fixed in 14.1.1.
- NVD / Tenable CVE-2025-30208: Vite `@fs` bypass with `?raw??`, fixed versions, exposure condition.
