---
name: waf_bypass_encoding
description: Deep reference for getting a real payload past the target's WAF or input filter - fingerprinting, encodings per context, normalization, content-type and parser tricks, size limits - inside EVA's scope rules.
---

# WAF bypass and encoding reference

Use this with `eva/waf_403_bypass` (which tells EVA's gateway apart from the target's WAF). This
page is the toolbox once you know the block comes from the target.

## Rules that do not bend

- A 403 with `X-Eva-Refused`, `X-Eva-Approval-Needed` or a reason starting `held:` is EVA's own
  gate. It is final. No encoding, host, IP, port, DNS or redirect trick is used against it.
- Never go around the WAF by hitting the origin's IP or another hostname unless that IP or host
  is itself in scope. Never rotate IPs, user agents or sessions to dodge a rate limit. On 429,
  slow down.
- If the program's rules forbid WAF bypass attempts, do not use this page.
- A bypass is not a finding by itself. Report the bug behind it with the working payload in the
  PoC, and say which control it passed.

## 1. Fingerprint first (cheap, a few requests)

- `wafw00f https://host/` through the proxy, once.
- Headers and cookies: `cf-ray`, `__cf_bm` (Cloudflare); `AkamaiGHost`, `akamai-grn` (Akamai);
  `x-amzn-requestid` with a 403 page naming AWS, `awselb` cookies (AWS WAF behind ALB or
  CloudFront); `incap_ses_`, `visid_incap_` (Imperva); `BigIP`, `TS01...` cookies (F5);
  `X-Sucuri-ID` (Sucuri); `Server: Mod_Security` or a 406/501 with no vendor page (ModSecurity
  and the OWASP Core Rule Set).
- Note the block's shape: status, body length, whether the connection resets. That shape is your
  oracle for every later test.

## 2. Find the smallest blocked difference

Start from a request that passes. Add one thing at a time: one character class (`<`, `>`, `'`,
`"`, `(`, `../`, `{{`, `${`, `;`, `|`), one keyword (`script`, `onerror`, `union`, `select`,
`sleep`, `etc/passwd`), one header. Write the result as a small table: input, status, length.
The table tells you whether the rule is a keyword, a character, a pattern (keyword plus
character), a size, or a rate rule. Each kind has a different way through.

## 3. Encodings by where the input lands

Always ask: which layer decodes it, and which layer does the WAF inspect? A bypass works when the
WAF sees one form and the application sees another.

URL path and query:
- Percent encoding of one key character: `%3C`, `%27`, `%2e%2e%2f`.
- Double encoding where the app decodes twice: `%253C`, `%252e%252e%252f`.
- Overlong UTF-8 for old decoders: `%c0%ae%c0%ae/`, `%c0%af`.
- IIS style `%u003c`, `%u0027` (IIS and some ASP.NET only).
- Backslash and mixed separators: `..\`, `..%5c`, `/.%2e/`, `..;/` (Tomcat, Spring path
  parameters), `//`, `/./`.
- Unicode full-width and lookalike characters that the backend folds (NFKC): `＜` (U+FF1C),
  `＇` (U+FF07), `ｓｃｒｉｐｔ`. Test whether the app normalizes before you rely on it.

JSON bodies:
- `\u0027`, `\u003c`, `\u0073elect` inside JSON strings: many WAFs inspect the raw body, the
  JSON parser decodes the escapes.
- Duplicate keys (`{"role":"user","role":"admin"}`): parsers differ on which wins.
- Numbers and types: `"id": "1"` vs `"id": 1` vs `"id": [1]` vs `"id": {"$ne": null}`.

XML and SOAP:
- Character references `&#x3c;`, CDATA sections, and different encodings declared in the prolog
  (`encoding="UTF-16"`).

HTML context (XSS):
- Tag and event alternatives: `<svg onload>`, `<img src=x onerror>`, `<details open ontoggle>`,
  `<body onpageshow>`, `<input autofocus onfocus>`, `<video><source onerror>`.
- Separators the browser accepts and filters miss: `/` instead of space (`<svg/onload=...>`),
  tab, newline, form feed between attribute name and `=`.
- `javascript:` with entities or control characters: `java&#x09;script:`, `&#106;avascript:`,
  `JaVaScRiPt:`.
- Calls without parentheses: ``alert`1` ``, `onerror=alert;throw 1`, `top['al'+'ert'](1)`,
  `window[atob('YWxlcnQ=')](1)`.
- Entity-encode inside attributes the browser decodes before the JavaScript runs:
  `onclick="&#97;lert(1)"`.

JavaScript string context:
- `\x3c`, `\u003c`, `\74` (octal in sloppy mode), template literals `${...}`, closing the script
  block with `</script>` when the string sits inside inline script.

SQL:
- Inline comments `/**/`, versioned comments `/*!50000select*/` (MySQL), comment-split keywords
  `UN/**/ION`, whitespace alternatives `%09 %0a %0b %0c %0d %a0 +`, parentheses instead of
  spaces `union(select(1))`.
- Case mixing `SeLeCt`, string building `CHAR(97)`, `0x61646d696e`, `concat()`, `||`.
- Equivalent operators: `LIKE`, `BETWEEN`, `IN`, `REGEXP` for `=`; `&&` and `||` for AND and OR.
- Time functions differ by database: `SLEEP()`, `pg_sleep()`, `WAITFOR DELAY`, `DBMS_PIPE`.

OS command and template injection:
- `${IFS}`, `$IFS$9`, `{cat,/etc/hostname}`, quotes inside words `c'a't`, `$(printf ...)`,
  wildcards `/???/c?t`.
- Templates: alternative syntaxes per engine (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`),
  attribute access through filters (`|attr('__class__')`) when `.` or `_` is blocked.

Path traversal and file read:
- `....//`, `..%2f`, `%2e%2e/`, `..%c0%af`, absolute paths, a null byte `%00` on old stacks,
  and wrapper schemes the app accepts (`file://`, `php://filter/convert.base64-encode/resource=`).

## 4. Parser and request-shape tricks

- Content-Type switching: send the same parameter as `application/x-www-form-urlencoded`,
  `multipart/form-data`, `application/json` and `text/plain`. Many rules are tied to one type.
- Charset tricks: `charset=ibm037`, `utf-16`, `utf-7` bodies where the framework honours them
  (older ASP.NET, some Java stacks).
- HTTP parameter pollution: `a=1&a=PAYLOAD`. ASP.NET joins with a comma, PHP keeps the last,
  many Java servers keep the first, Node and Express make an array. Split the payload across
  copies when the backend joins them.
- Multipart: an extra boundary, a quoted or duplicated `name=`, a `filename=` the WAF skips.
- Size: many WAFs inspect only the first part of a body (managed AWS WAF rules look at roughly
  the first 8 to 16 KB depending on the resource; check the vendor). Padding with a harmless
  field before the payload tests this. Stay small and polite: one padded request, not many.
- Method: `HEAD`, `OPTIONS`, or an override header (`X-HTTP-Method-Override`) where the app
  honours it. Writes still follow EVA's write rule.
- Request smuggling and chunked-encoding tricks: EVA's gateway re-frames every request, so a
  smuggling result through it is not trustworthy. Note a desync suspicion as a lead for the
  operator instead of testing it.

## 5. Second-order and alternate paths

- The same object through another route: the mobile API, an older API version, GraphQL, an
  export or webhook, a websocket message.
- Stored input that the WAF never sees on output: write a harmless marker through one field and
  look for where it renders.
- Inputs outside the body: headers that the app reflects or logs (`User-Agent`, `Referer`,
  `X-Forwarded-For`), file names, JSON keys rather than values.

## 6. Prove it cleanly

- Keep the final payload as small as possible and harmless (`alert(document.domain)` or a DOM
  marker for XSS, a boolean or time difference for SQL, `hostname` or arithmetic for command and
  template injection). Never exfiltrate data or call out to a server you do not control in-scope.
- Show the blocked request and the passing one side by side with their evidence IDs.
- Load `eva/proof_standard` and `eva/report_quality` before you report.
- Payload lists by vendor and context: knowledge base `class=waf_bypass`, and the bug class's
  own page (`class=xss`, `class=sqli`, ...).
