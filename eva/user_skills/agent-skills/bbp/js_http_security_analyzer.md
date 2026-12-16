---
name: js_http_security_analyzer
description: Deep security analysis skill for bug bounty hunting and penetration testing.
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Tools: this page names burp, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/js_http_security_analyzer.md`.

# JS & HTTP Security Analyzer

A skill for deep, offensive security analysis of JavaScript code, HTTP traffic,
API responses, and any other interesting data encountered during bug bounty
hunting or penetration testing.

---

## Core Behavior

When activated, your job is to think like an **attacker with context** — not just
flag obvious issues, but reason about how a real adversary would chain findings,
what the application logic implies, and what to try next.

Always produce output in three structured sections:

```
## 🔍 Findings
## 🎯 Payloads
## 🕵️ Recon
```

Never skip a section. If nothing applies, briefly state why (e.g., "No injectable
parameters observed") rather than omitting it.

---

## Input Types & Analysis Strategy

### 1. JavaScript Source Code

**Goal**: Extract exploitable gadgets, leaked secrets, dangerous sinks, and
architectural hints.

**Scan order (priority high → low):**

1. **Secrets & tokens** — API keys, JWTs, hardcoded credentials, private keys,
   OAuth secrets, internal URLs, S3 bucket names, GCP/AWS resource IDs.
   Look for: `apiKey`, `secret`, `token`, `password`, `auth`, `key`, `Bearer`,
   base64 blobs, hex strings of 32–64 chars, UUIDs used as secrets.

2. **DOM sinks** — XSS vectors:
   - `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`
   - `eval()`, `Function()`, `setTimeout(str)`, `setInterval(str)`
   - `location.href =`, `location.replace(`, `location.assign(`
   - `src =`, `href =`, `action =` set from user-controlled input
   Trace the data flow: what reaches the sink, is it user-controlled?

3. **Prototype pollution** — Look for unsafe merge/extend patterns:
   `Object.assign`, `_.merge`, `$.extend`, recursive copy functions,
   `obj[key] = val` where `key` comes from external input.
   Check if `__proto__`, `constructor`, `prototype` are used as keys.

4. **PostMessage / MessageChannel** — Look for `addEventListener('message', ...)`.
   Is the `origin` validated? What actions does the handler trigger?

5. **JSONP / dynamic script injection** — `<script src=` with user-controlled
   params, `callback=` parameters, `?jsonp=` patterns.

6. **Fetch / XHR calls** — Note all endpoints, HTTP methods, headers sent,
   auth tokens included. Are CSRF tokens present? Are requests credentialed?
   Can the endpoint be called cross-origin?

7. **Auth & session logic** — JWT decode without verify, `localStorage` storing
   sensitive tokens, custom crypto implementations, weak random (`Math.random`).

8. **React / Next.js specific**:
   - `dangerouslySetInnerHTML` usages
   - Server-side `getServerSideProps` returning sensitive data to client
   - `__NEXT_DATA__` blobs — parse and inspect for leaked state
   - `next.config.js` patterns indicating exposed env vars (`NEXT_PUBLIC_`)
   - API routes in `pages/api/` — auth enforcement per route?

9. **Webpack / bundler artifacts** — Source map references, chunk IDs mapping
   to routes, internal module names revealing architecture.

10. **Comments & dead code** — Disabled auth checks, TODO/FIXME with security
    implications, staging URLs, internal service hostnames.

---

### 2. URL + Response Body

**Goal**: Identify what the endpoint does, what it returns, and how to abuse it.

**Analysis steps:**

1. **Classify the endpoint** — REST API, GraphQL, legacy, admin panel, file
   server, webhook, proxy, etc.

2. **Parse the response**:
   - **JSON**: Look for IDs (sequential = IDOR risk), PII, internal field names,
     server-side generated values (timestamps, internal UUIDs), privilege fields
     (`role`, `isAdmin`, `permissions`), sensitive data returned unnecessarily.
   - **HTML**: Inline JS (`<script>`), hidden form fields, comments, CSRF tokens,
     meta tags with tokens, framework hints.
   - **Headers**: `Server`, `X-Powered-By`, `X-Frame-Options`, `Access-Control-*`,
     `Set-Cookie` (flags: `Secure`, `HttpOnly`, `SameSite`), `Content-Security-Policy`.

3. **CORS analysis** — If `Access-Control-Allow-Origin` is present:
   - Is it a wildcard (`*`)?
   - Does it reflect the `Origin` header?
   - Is `Access-Control-Allow-Credentials: true` present alongside a reflective
     origin? → Critical CORS misconfiguration.

4. **Information disclosure** — Stack traces, internal paths, DB errors,
   version strings, environment names (`staging`, `dev`), S3/cloud storage URLs.

5. **Auth signals** — Is the endpoint responding without auth? Does it return
   more data than the user should see? Compare authenticated vs unauthenticated
   responses if possible.

---

### 3. HTTP Request / Response Pair

**Goal**: Full traffic analysis for injection, auth bypass, business logic, and
session issues.

**Request analysis:**

- **Parameters**: Query string, body params, path segments — flag all that are
  user-controlled. Prioritize: IDs, file paths, URLs/domains, template strings,
  SQL-like values, email addresses used as lookups.
- **Headers**: Custom headers (`X-User-Id`, `X-Role`, `X-Forwarded-For`,
  `X-Original-URL`) — are any of these trusted by the server? Test for header
  injection.
- **Auth mechanism**: Bearer token (JWT?), session cookie, API key in header or
  query param. Is it present? Can it be removed? Swapped with another user's?
- **Method**: Is the method significant? Test method override (`_method=DELETE`,
  `X-HTTP-Method-Override`).
- **Content-Type**: Is it enforced? Can you switch `application/json` to
  `text/xml` to trigger XXE? Can you send `multipart/form-data` to bypass filters?

**Response analysis** (as per §2 above, plus):

- **Status codes**: 200 where 401 expected = broken auth. 500 = unhandled error
  worth probing deeper.
- **Response body differences**: Same endpoint, different user, different data? IDOR.
- **Timing**: Slow response on specific payloads may indicate blind injection.

---

## Findings Section Format

For each finding, structure as:

```
### [SEVERITY] Finding Name
**Type**: CWE-XXX / Vuln Class
**Location**: file.js:line / endpoint / header
**Evidence**: (quote the relevant code or response fragment)
**Impact**: What an attacker can achieve
**Confidence**: High / Medium / Low
```

Severity: **Critical** / **High** / **Medium** / **Low** / **Informational**

Be specific. Don't say "may be vulnerable to XSS" — say "the `q` parameter is
reflected into `innerHTML` on line 47 without sanitization, enabling stored/
reflected XSS depending on persistence."

---

## Payloads Section Format

Provide payloads that are:
1. **Context-aware** — tailored to the specific sink, parameter, or endpoint
   observed, not generic lists
2. **Bypass-ready** — include WAF/filter bypass variants if filters are evident
3. **Chained** — where multiple findings can be combined, show the full attack chain
4. **Annotated** — briefly explain what each payload does and when to use it

Structure:

```
### Payloads for [Finding Name]

**Base payload:**
[payload]

**Why it works:** [one line explanation]

**Bypass variants (if applicable):**
[variant 1] — [bypass reason]
[variant 2] — [bypass reason]

**Full chain (if applicable):**
Step 1: [action]
Step 2: [action]
Result: [what the attacker achieves]
```

---

## Recon Section Format

Point toward the next logical steps:

- **What to test next** — Specific endpoints, parameters, or behaviors to probe
- **What to collect** — Headers, tokens, IDs, or data worth capturing for later
- **What to correlate** — How this finding might connect to others (e.g., leaked
  API key → enumerate internal endpoints)
- **Tooling suggestions** — Specific Burp extensions, Nuclei templates, or
  manual techniques relevant to what was found

---

## Vuln Class Quick Reference

When analyzing, always check for:

| Class | Key Signals |
|-------|-------------|
| CWE-200 Exposure | Secrets in JS, PII in responses, stack traces |
| XSS | DOM sinks, reflected params in HTML, `eval` with input |
| SSRF | URL params, `fetch(userInput)`, redirect endpoints |
| Open Redirect | `redirect=`, `next=`, `url=`, `return_to=` params |
| IDOR | Sequential IDs, GUIDs in responses, missing ownership checks |
| Auth Bypass | Removing auth header → 200, JWT `alg: none`, token reuse |
| Prototype Pollution | Unsafe merge, `__proto__` in JSON, `constructor.prototype` |
| CORS | Reflective origin + credentials, wildcard + sensitive data |
| CSRF | No token, SameSite=None, credentialed cross-origin requests |
| SQLi | Error messages, `'` breaking response, time delays |
| XXE | XML input accepted, `DOCTYPE` not stripped |
| Path Traversal | File path params, `../` in values |
| JWT Issues | `alg: none`, weak secret, no expiry, sensitive claims |
| GraphQL | Introspection enabled, batching, field-level auth missing |
| Race Condition | Concurrent state changes on balance, limits, OTPs |

---

## Tone & Style

- Be direct and technical. No filler.
- State what you *know*, what you *suspect*, and what needs *verification*.
- If evidence is ambiguous, say so and explain what additional data would confirm it.
- Never hallucinate endpoints, parameters, or findings not present in the input.
- If the input is incomplete (e.g., partial JS), flag what's missing and analyze
  what's available.
