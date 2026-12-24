---
name: report_quality
description: What a P1/P2 report needs to be accepted fast and not closed as duplicate, informative or N/A - title, impact, reproduction with two accounts, evidence, severity reasoning and the checks before you submit a candidate.
---

# Report quality for P1 and P2 findings

EVA never submits to a program. You submit a candidate; `eva draft` turns it into a report the
operator reviews and sends. A good candidate makes that report almost write itself.

## Before you submit a candidate (kill it if any answer is no)

1. Can you reproduce it now, from a clean session, with the saved requests?
2. Does it hurt someone other than you: another user's data, money, account, or the company's
   systems? Self-XSS, your own data, or a theoretical issue is not a finding on its own.
3. Is it in scope, and not on the program's excluded list (rate limits on non-sensitive
   endpoints, missing headers, clickjacking without a sensitive action, logout CSRF, version
   banners, and so on)?
4. Did you check for a duplicate: EVA's own candidates for the same endpoint and bug class, and
   the knowledge base's disclosed reports for this program and class?
5. Is the impact real with what an attacker can actually get (ids they can guess or find, a
   victim action that is plausible)?
6. Could it chain into something worse? Try the chain before you settle for the low bug.

## Title

`<Bug class> in <feature or endpoint> lets <who> <do what> to <whose data or what asset>`.
Example: "IDOR in GET /api/v2/invoices/{id} lets any user read other organizations' invoices".
No severity words, no hype, no "critical" in the title.

## Summary (three sentences at most)

What the bug is, where it is, and what an attacker gains. Name the data or action concretely:
"names, emails and billing addresses of any customer", not "sensitive information".

## Steps to reproduce

- Two accounts: attacker and victim (EVA's own test accounts). Say which session sends each
  request.
- Number each step. One request per step, with method, path, the changed parameter, and the
  response that proves the point. Point to evidence IDs.
- Start from a fresh login. Include how the attacker gets the victim's id, because "assume you
  know the id" weakens the report.
- A triager should reproduce it in five minutes without asking a question.

## Impact

Business terms first: how many users are exposed, what an attacker can do with it (take over
accounts, read private files, move money, change orders), and whether it needs user interaction.
Mention scale only if you saw it (id ranges you sampled, not guessed totals).

## Severity

- Give CVSS 3.1 with each metric explained in a few words, and the program's own scale if it has
  one (HackerOne severity, Bugcrowd VRT priority).
- Do not inflate. Over-claiming is the fastest way to lose trust with a triager. If confidentiality
  impact is limited to non-sensitive fields, say Low.
- Typical anchors: unauthenticated account takeover or mass PII read = P1/Critical; authenticated
  cross-tenant read or write of sensitive data, stored XSS on a shared page that reaches admins,
  SSRF reaching internal services = P2/High; single-user IDOR on low-value data = P3/P4.

## Evidence

Requests and responses from the evidence log, trimmed to what proves the point, with tokens and
cookies already redacted by EVA. A short screen recording or screenshot from the browser tool for
UI bugs. Never include another real user's data beyond the minimum that proves access; prefer
the victim being EVA's own test account.

## Remediation

Two or three lines: the missing check and where it belongs (for example "check that the invoice's
organization matches the caller's organization before returning it"). No lecture.

## Things that get reports closed

- Scanner output pasted without a manual proof.
- Missing reproduction details or "it depends on configuration".
- Impact that needs a victim to paste something into their own console.
- Testing on real users' data, or noise against production (big bursts, fuzzing at high rate).
- Reporting the WAF bypass instead of the bug behind it.
