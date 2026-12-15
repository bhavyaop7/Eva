---
name: waf_403_bypass
description: When the target's own WAF or a 403 blocks a request, find out what is blocked and try encodings, method and path variants - never around EVA's own gateway refusals.
---

# Getting past the target's WAF and 403 responses

## First tell the two kinds of block apart

- **EVA's gateway** refuses with a 403 that carries `X-Eva-Refused` or
  `X-Eva-Approval-Needed`. That is EVA's scope or approval gate. It is final. Do not try encodings,
  other hosts, IPs, ports, DNS tricks or redirects against it. Note it and move on, or ask for
  approval as your brief says.
- **The target's own block**: a 403/406/429/501 page from the site, a WAF vendor page
  (Cloudflare, Akamai, AWS WAF, Imperva, F5, ModSecurity) or a reset connection, with no
  `X-Eva-*` header. That is part of the target and fair to study inside scope.

## Find what is blocked

Change one thing at a time from a request that passes to one that is blocked: the path, one
parameter, one character class (`<`, `'`, `../`, `{{`), one header. Write down the smallest
blocked difference. That tells you whether it is a path rule, a keyword rule, a size rule or a
rate rule.

## Path and method variants for a 403 on a path

- Case and trailing forms: `/Admin`, `/admin/`, `/admin/.`, `/admin..;/`, `/admin;/`, `//admin`,
  `/./admin`, `/admin%2f`, `/%2e/admin`, `/admin.json`, `/admin?`, `/admin#`.
- Method: `GET` vs `HEAD` vs `OPTIONS` (state-changing methods still need approval).
- Headers some stacks trust: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For: 127.0.0.1`,
  `X-Forwarded-Host`, `X-Host`. A bypass that only works with a spoofed internal IP header is a
  finding only if it reaches content you should not see.
- Older or other API versions (`/v1/` vs `/v2/`), the mobile API, GraphQL for the same object.

## Payload encodings for a keyword WAF

- URL, double URL, Unicode (`%u003c`), HTML entities in HTML contexts, mixed case, comments in
  SQL (`/**/`, `/*!50000select*/`), whitespace alternatives (`%09`, `%0a`, `+`), string building
  (`CHAR()`, `concat`), JSON vs form vs multipart body for the same parameter, parameter
  pollution (`a=1&a=payload`), very long padding before the payload where size limits apply.
- Look up `class=waf_bypass` in the knowledge base for payload lists by vendor and context.

## Keep it a finding

A WAF bypass alone is rarely reportable. Report the bug behind it (the XSS, the SQLi, the
admin page) with the bypass in the PoC. Stop on rate limits (429): slow down, do not rotate.
