---
name: parser_differential_hunter
description: Proxy / server parser-differential hunting for authorized bug bounty and pentests — when the component that enforces access (CDN, WAF, reverse proxy, Apache...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Original text of this page, unchanged: `/workspace/eva-skills/original/parser_differential_hunter.md`.

# Parser Differential Hunter

**Core idea:** an access rule is only as good as its agreement with the thing behind it. Find which layer says no, learn how each layer decodes and splits the path, then send the one request the guard reads as harmless and the backend reads as the protected resource. Orange Tsai's Apache "Confusion Attacks" (Black Hat USA 2024) turned this into ACL bypass, source disclosure and RCE across default Apache setups.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +2 you only ran the 403-bypass spray list (`/%2e/admin`, `..;/`) and got a hit: others ran it too
- -1 you identified *which* layer disagrees and why (the root cause is rarely filed)
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- New hosts behind a different proxy than the main site (acquisitions, regional sites, staging), and newly added path-based routing (`/api/v2` to a new backend)
- Apache/nginx boxes running packaged apps under `/usr/share`, legacy PHP admin pages, Tomcat/Spring Boot services fronted by nginx or a CDN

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

## 1. Fingerprint the layers (who says no?)
- Compare a 403 body/headers with the site's normal 404 and with a WAF block page. `server`, `via`, `x-cache`, `cf-ray`, `x-amz-cf-id`, error-page HTML tell you whether the CDN, proxy, or app answered.
- Send `GET /admin` and `GET /admin` with an invalid `Host`, an `OPTIONS`, and a `TRACE` (if allowed): differing error styles = different layers.
- Stack guess, then confirm: Apache (`Server: Apache`, `.htaccess` behaviors), nginx (default 404 page), Tomcat/Spring (`;jsessionid` handling, Whitelabel error), Node/Next (`x-powered-by`, `_next`).

## 2. Build a differential matrix
Send each probe to a path you know is **allowed** and to the **blocked** one, and record status + length. A probe that changes the blocked result but keeps the allowed one working points to a parsing difference, not a broken request.
| Probe | Tests |
|---|---|
| `/admin%2f`, `/admin%252f`, `/%2e%2e/admin` | Who decodes, how many times |
| `/admin;x`, `/x/..;/admin` | `;` path parameters (Tomcat/Spring/Jetty strip them, proxies don't) |
| `/admin%3fx.php`, `/admin.php%3Fx.jpg` | `?` truncation after decoding (Apache mod_rewrite) |
| `/static../`, `/static..%2f` | nginx `alias` without trailing slash |
| `/ADMIN`, `/admin/`, `//admin`, `/admin%20` | case, slash merge, trailing chars |
| `/admin%00`, `/admin%0a` | null/CRLF handling between layers |
Change one thing at a time. Keep a log; the matrix *is* your report's root-cause section.

## 3. Stack primitives
**Apache (2.4 before 2.4.60 — check backports)** — from DEVCORE's research:
- *Filename confusion:* `mod_rewrite` treats the rewritten target as a URL and cuts at `?`. An encoded `%3F` truncates the file path a rule builds (CVE-2024-38474). Use it to reach a different file than the rule intended, or to make an uploaded benign file pick up the `.php` handler.
- *`<Files>` ACL bypass on PHP-FPM:* `<Files "admin.php">` compares the raw filename, but `mod_proxy_fcgi` passes the path with the query part, so `/admin.php%3Fooo.php` escapes the `<Files>` match while PHP-FPM still runs `admin.php`. Targets: admin panels, `phpinfo.php`, Adminer, single protected scripts.
- *DocumentRoot confusion (CVE-2024-38475):* rewrite rules in server/vhost scope are tried with and without DocumentRoot → read files outside the web root; on Debian/Ubuntu defaults `/usr/share` is readable (packaged apps, docs, symlinks that reach `/etc` with `FollowSymLinks`). Also **source disclosure**: a `.php` or CGI file served from a location where its handler isn't set comes back as plain text.
- *Handler confusion (CVE-2024-38476):* `Content-Type` doubles as the handler name; if backend output or CRLF injection in a CGI script sets it, internal redirects can invoke `server-status`, `mod_proxy` (SSRF), or PHP on an image.
**nginx**
- `location /static { alias /var/www/static/; }` (no slash on the location) → `/static../app/config.py` reads one level up. Look for asset paths whose files you can name.
- `merge_slashes` and decoding differences when nginx proxies to an app that decodes again.
**Java (Tomcat / Spring / Jetty) behind a proxy**
- `;`-parameters are stripped by the servlet container but kept by the proxy: `/public/..;/admin`, `/admin;.css`. Spring Security path matchers vs the dispatcher have disagreed before — confirm with the version.
**Windows + PHP-CGI (CVE-2024-4577)**
- Best-fit character mapping on some Windows code pages turns a soft hyphen into `-`, re-enabling PHP-CGI argument injection → RCE. Only Windows + PHP in CGI mode; confirm with the vendor advisory and use a harmless marker.
**Next.js middleware** — `x-middleware-subrequest` bypass is already covered in your corpus (web2-vuln-classes / js-recon-agent); use it there.

## 4. Proof and escalation
- ACL bypass → show the protected page's title or one field, unauthenticated. Don't use admin functions.
- File read / source disclosure → read one non-secret file to prove it (`/etc/hostname`, the app's own `index.php` source). If you hit a config with secrets, redact them in the report and stop.
- Secret from source → RCE path (e.g., framework secret key → signed-cookie deserialization) exists only with program permission; prove with a harmless marker or stop at the secret and let triage rate it.

## Common mistakes
- Spraying bypass strings without a baseline: a 200 that's actually the SPA's index.html for every path is not a bypass. Compare body hashes.
- Assuming the version from `Server:` alone. Distros backport fixes; test the primitive.
- Reporting the CDN's normalization as the bug when the backend has its own auth check that still holds.

## Playbooks (load on demand)
- `playbooks/apache-confusion.md` — filename, DocumentRoot and handler confusion, `<Files>` bypass on PHP-FPM.
- `playbooks/nginx-and-proxies.md` — alias off-by-slash, decode/normalize mismatches between proxy and app.
- `playbooks/java-and-windows.md` — `;` path params on Tomcat/Spring/Jetty, PHP-CGI on Windows (CVE-2024-4577).

## References
- `references/differential-matrix.md` — the full probe matrix with what each result means.
- `references/waf-bypass.md` — path encodings that reach the back end past a front-end rule.
- `references/disclosed-report-patterns.md` — research cases and CVEs with retest steps.

## Gate files
- `kill-list.md`, `escalation-gate.md`

## Templates
- `templates/report_template.md`

---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Does the bypass reach something the program protects (admin function, internal file, source, config secret) — shown with one response, not browsed?
- Can you name the two layers and the decoding difference? Triage accepts root cause faster than "this weird URL works".
- Did you re-test without your session cookies? An authenticated-only "bypass" of an auth gate may be intended.
- Is the target version still in the vulnerable range per the vendor advisory (distros backport fixes)?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- DEVCORE / Orange Tsai, "Confusion Attacks: Exploiting Hidden Semantic Ambiguity in Apache HTTP Server" (Black Hat USA 2024; blog Aug 2024): filename / DocumentRoot / handler confusion, CVE-2024-38472…38477, CVE-2024-39573, fixed in 2.4.60.
- Orange Tsai, "Breaking Parser Logic" (Black Hat USA 2018): nginx alias off-by-slash, `..;/` on Tomcat.
- CVE-2024-4577 advisories (PHP, Rapid7, Qualys, Jun 2024): PHP-CGI argument injection on Windows via best-fit mapping.
