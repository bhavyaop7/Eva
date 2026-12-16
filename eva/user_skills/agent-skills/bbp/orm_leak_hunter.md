---
name: orm_leak_hunter
description: ORM leak hunting for authorized bug bounty and pentests — user-controlled filter keys or operator objects passed into an ORM let you filter on fields you wer...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Original text of this page, unchanged: `/workspace/eva-skills/original/orm_leak_hunter.md`.

# ORM Leak Hunter

**Core idea (elttam, 2024–2025):** the app is safe from SQL injection but passes the *shape* of the query to the ORM — field names, relation paths, operators — straight from the request. You filter a list you can see on a field you can't see (`author.password startsWith "pbkdf2_sha256$6"`), and whether rows come back is a yes/no oracle. Through relations you reach other users' secrets. Disclosed cases led to admin takeover via reset-token leaks (Strapi CVE-2023-22894).

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +1 the same product (Strapi, Directus, Harbor, Label Studio, Payload, Ghost) with a known ORM-leak CVE and you're only re-running it
- -1 SQLi scanners never flag this; sqlmap-only hunters miss it entirely
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- New list/search/export/report endpoints and admin "advanced filter" UIs; any new `filter`, `where`, `q`, `search`, `$filter` parameter in the JS bundle
- Internal-looking APIs that mirror the ORM (`/api/<model>?filter=…`, auto-generated REST from Prisma/Strapi/Directus/Hasura-style backends)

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

## Fingerprint (what ORM, what syntax)
| Signal | Likely ORM / syntax | Probe |
|---|---|---|
| Django/DRF errors, `?field__icontains=` already in use | Django | `?username__startswith=a` |
| Node, `?filter[a][b]=` or JSON `where` objects, Prisma error text (`Invalid prisma.*.findMany() invocation`) | Prisma | `filter[email][startsWith]=a` |
| Rails, `q[name_cont]=` | Ransack | add `q[<field>_start]=` on a hidden field |
| Go, Harbor-style `q=field=~value` | Beego | `q=email__password__startswith=x` |
| `$filter=`, `$expand=`, `$metadata` | OData | read `$metadata`, then `$expand` relations |
| Strapi `filters[...][$startsWith]`, Directus `filter[...][_starts_with]` | CMS query languages | product docs, then hidden fields |
First check whether the endpoint accepts a field you didn't send it before: add a known-hidden field with an impossible value and see if results disappear (filter applied) or the request errors naming the field (also useful: a schema leak).

## Kill chain
1. **Find filterable list endpoints** you can call as a low-privilege or unauthenticated user.
2. **Confirm field injection** — filter on a visible field with an operator you weren't offered (`__startswith`, `[startsWith]`, `$startsWith`). Results change = operators are yours.
3. **Pick a sensitive target field** on the model or a related model: `password`, `reset_token`/`resetToken`, `api_key`, `tfa_secret`, `token`, `salt`, `is_staff`, private flags.
4. **Traverse relations** to reach it from what you can list:
   - Django: `created_by__user__password__startswith=pbkdf2`
   - Prisma (qs): `filter[createdBy][resetToken][startsWith]=06`
   - Many-to-many loops reach *other* users: Django `created_by__departments__employees__user__password__startswith=…`; built-in `groups`/`user_permissions` relations do the same.
   - Loop back to bypass a server-side restriction (`is_secret=False`, `published=true`): the extra join applies the restriction to a different row alias than the one you test.
5. **Choose the oracle**
   - **Rows / response length** — default.
   - **Error-based (MySQL + Django `__regex`)** — a catastrophic-backtracking tail exceeds MySQL's `regexp_time_limit` only when the prefix matches → 500 vs 200.
   - **Time-based (Prisma/PostgreSQL)** — tiny planner difference; needs many trials and statistics (elttam's `plormber` automates it). Last resort: noisy and slow.
   - **Collation compare (OData/MSSQL)** — `gt`/`lt` on the hidden field when string functions are off.
6. **Minimal proof** — on your own account B, leak the first 6–8 characters of B's reset token or hash and show they match what you know. Then show the same query shape reaches another user's row (row count / a user ID), without extracting their secret. Stop.

## Escalation ladder
- Hidden boolean/role field filterable → enumerate admins (`is_staff=true`) → P3 alone.
- Hash prefix leak → full-hash leak is possible → offline cracking risk → P2.
- **Reset token / API key / TOTP seed leak** → account takeover of any user, including admins → **P1**. Prove on account B only.
- Cross-tenant relation reachable → multiply severity by tenants affected.

## Safety
- Many-to-many loops can create huge joins; elttam notes they can strain or crash the database. Keep loops shallow, add `limit`/page size 1, and throttle.
- Never brute-force a real user's full secret. A prefix on your own account plus reachability proof is enough for triage.

## Common mistakes
- Calling it SQLi. It isn't; reports that say so get bounced. Name it "ORM leak / relational filter injection".
- Leaking a field that's already public in the UI.
- Forgetting tokens rotate: a reset-token leak needs a fresh token (trigger reset on account B first, then leak it).

## Playbooks (load on demand)
- `playbooks/django-drf.md` — `filter(**request.data)`, lookups, relation traversal, MySQL regex error oracle.
- `playbooks/prisma-node.md` — `where`/`include`/`select` from input, qs nested filters, time oracle.
- `playbooks/cms-and-query-languages.md` — Strapi, Directus, Ransack, Beego/Harbor, OData, dynamic LINQ.

## References
- `references/orm-operators.md` — operator cheat sheet per ORM and the sensitive fields to aim at.
- `references/waf-bypass.md` — getting operators and relation paths past filters.
- `references/disclosed-report-patterns.md` — CVEs and their root causes.

## Gate files
- `kill-list.md`, `escalation-gate.md`

## Templates
- `templates/report_template.md`

---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Is the oracle real? Show the same request returning rows for a correct prefix and none for a wrong one, three times each.
- Did you leak only a **short prefix** of a secret on **your own** account B (hash or reset token)? Never complete a real user's secret.
- Is the leaked field actually sensitive (hash, reset token, API key, TOTP seed, private field) — not a field already visible elsewhere?
- Does the reachable relation cross a boundary (other users, other tenants, unpublished/secret rows)?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- elttam, "plORMbing your Django ORM" (2024): `filter(**request.data)`, relational and many-to-many traversal, MySQL regex error oracle; Strapi CVE-2023-22894, Label Studio CVE-2023-47117, Ghost CVE-2023-31133, Payload CVE-2023-30843.
- elttam, "plORMbing your Prisma ORM" (2024): `where`/`include`/`select` from input, qs `filter[createdBy][resetToken][startsWith]`, time-based oracle, `plormber` tool.
- elttam, "Leaking more than you joined for" (2025): Beego/Harbor CVE-2025-30086, OData `$expand`/`$filter`, dynamic LINQ, Sequelize middleware, Directus CVE-2025-64748, Strapi CVE-2023-34235.
