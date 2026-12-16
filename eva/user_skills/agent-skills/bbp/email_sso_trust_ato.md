---
name: email_sso_trust_ato
description: Identity-trust account takeover hunting for authorized bug bounty and pentests — where an app trusts an email address, an email domain or an SSO claim it nev...
---

> Operator's skill page, imported by Eva. The program rules in your brief, EVA's scope and approval gates come first; where this page says otherwise, follow the brief. Requests the gateway refuses stay refused.

> Tools: this page names burp, which EVA's sandbox doesn't have; `eva/tool_map` says what to use instead.
> Original text of this page, unchanged: `/workspace/eva-skills/original/email_sso_trust_ato.md`.

# Email / SSO Trust ATO

**Core idea:** many apps decide *who you are* or *which org you belong to* from a string — the email address, its domain, or an IdP's `email` claim — instead of an immutable, verified identifier. When two components read that string differently, or the app trusts a claim the IdP never verified, you become someone else or join an org you don't belong to. These are P1/P2 because the result is account takeover or tenant access with no victim interaction.

## Dupe Radar — score before you write (0–10; higher = more likely a duplicate)
Run this before the report writer. Add the points; 6+ means very likely a dupe — downgrade or drop.
- +3 same endpoint + bug class already in the program's disclosed / hacktivity reports
- +3 on the program's known-issues, out-of-scope or accepted-risk list, or marked intended in its changelog/docs
- +2 a public writeup, CVE or blog shows this exact bug on this target
- +1 a scanner (nuclei default template) found it and you added nothing
- +2 the target fixed the same vector after a public talk (re-test the patch instead of re-filing)
- -1 needs a second component (mailer + parser, IdP + app) to disagree: few hunters test both sides
- -2 reached through a new feature, a recent change, a second role, or a mobile/newer API path
- -3 chained into impact nobody has reported
Write the score and the one reason that moved it most into the report notes, then decide.

---

## Fresh surface first — where dupes are thin
First-hour surface (login, homepage, obvious params) is where everyone already reported. Spend time here instead:
- Recently shipped/changed features: changelog, release notes, new routes and feature flags in JS bundles, dated API versions
- Authenticated and multi-role flows: run each action as every role, and one user against another user's object
- Mobile app and `/api/v{n}` variants — older/newer versions often skip a check the web UI enforces
- Newly added SSO providers, "Sign in with X" buttons, SCIM/JIT provisioning, and enterprise "verified domain" features
- Invite, workspace auto-join and support-portal registration flows; any page that says "people with your domain can join"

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

## 1. Draw the trust map first (15 minutes)
For each way an identity enters the app, write down:
| Entry | What the app keys on | Who verified it | Mutable by the user? |
|---|---|---|---|
| Email signup | email string | app (verification mail) | — |
| Social / OIDC login | `sub`? `email`? `preferred_username`? | IdP — check `email_verified` | email often yes |
| Enterprise SSO / SAML | NameID? email attribute? | customer IdP | depends on IdP |
| Domain auto-join / JIT | email **domain** | app's parser | — |
| Account linking | email match between providers | — | — |
Every row keyed on something mutable or loosely parsed is a candidate.

## 2. Email-parser discrepancies (PortSwigger, "Splitting the email atom", 2024)
Goal: the **app** sees `…@victim-company.com`, the **mailer** delivers the verification mail to your inbox.
- Set up an OOB SMTP catcher you control (Burp Collaborator or your own domain) and watch the `RCPT TO` it receives.
- Probe in this order, one change at a time, and keep the one that splits:
  1. Encoded-word: `=?utf-8?q?<probe>=40<your-oob-domain>=3e?=@victim-company.com` (Q-encoding; `=40` is `@`, `=3e` is `>`), then the `?b?` base64 form. Confirm decoding first with a harmless token.
  2. Charset tricks the article found in some parsers: UTF-7, nested encodings.
  3. Quoted local-part and comments: `"probe@oob"@victim-company.com`, `probe(comment)@…`.
  4. Legacy routing the MTA may honor: `probe%oob-domain@victim-company.com`, `oob-domain!probe@victim-company.com`.
  5. Unicode overflow (code points > 255 reduced mod 256 to `@`) and malformed punycode `xn--` labels.
- What it gets you: verify an address on a domain you don't own → domain-gated signup, "verified domain" SSO, or a third party that trusts this app as an IdP (the research's GitHub → Cloudflare Zero Trust case).
- Historical, fixed: GitHub, Zendesk, GitLab, Joomla (CVE-2024-21725) per the article. Re-test patches on targets that use the same libraries, don't re-file the originals.

## 3. Trusting an unverified or mutable email claim (nOAuth class)
- **nOAuth (Descope, 2023):** apps using "Log in with Microsoft" keyed accounts on the `email` claim, which Azure AD let tenant admins set to any value without verification. Attacker sets their own test user's email to the victim's address → logs in as the victim.
- Test pattern, entirely with your own accounts:
  1. Create account B in the app with `b@yourdomain`.
  2. In an IdP you control (your Entra tenant, a test Okta/Auth0, a GitHub/GitLab account with an unverified secondary email), give attacker identity A the email `b@yourdomain` **without verifying it**.
  3. Log in to the app with A via that IdP. If you land in B's account, the app trusts an unverified/mutable claim.
- Also check: the app reads `email` but ignores `email_verified:false`; links a new social login to an existing account by email match with no password/2FA prompt; uses `preferred_username` or `upn` as the key.

## 4. Multi-tenant SSO apps that accept any tenant (Eye Security, 2025)
- Signal: login redirects to `login.microsoftonline.com/<tenant-id>/…` for a company-internal app.
- Swap the tenant segment for `/common` or `/organizations` (Burp match-and-replace) and sign in with a work account from **your own** Entra tenant.
- If the app lets you in, it isn't checking the token's `tid`/`iss` against its own tenant. In the research this exposed 22 internal Microsoft apps (17 paid).
- Prove with one screen that shows you're inside (a dashboard title, your own user record). Don't browse internal data, don't trigger actions.
- Same idea elsewhere: Google Workspace apps that accept any Google account, Auth0/Okta orgs with an open connection, Cognito user pools with self-signup left on.

## 5. Domain auto-join, JIT provisioning, ticket trick
- **Auto-join by domain:** any way to get *some* verified address `@victim-company.com` (sections 2 and 3, or a public inbox on that domain) joins you to their workspace.
- **Ticket trick (Inti De Ceukelaire, 2017, still pays):** the company's support desk creates a ticket from any inbound mail and emails replies from `support@company.com` or a per-ticket address on the company domain. Register on a third-party service (chat, wiki) with that address; the verification mail lands in the ticket you can read. Prove by showing the verification arrived in your ticket view; don't join their real workspace beyond the landing page.
- **Unicode case collisions:** password reset or signup compares `lower()`/`upper()` of addresses; a mapping like dotless `ı` can make `victım@` collide with `victim@` and route the reset to the attacker's address (GitHub fixed such a case in 2019). Test only between your own two addresses.

## Severity guide
| Result | Typical rating |
|---|---|
| Login as another user (nOAuth / linking / collision) | Critical |
| Join a domain-gated org or internal multi-tenant app | High–Critical (by data reachable) |
| Verify an arbitrary domain address but nothing trusts it yet | Medium — keep hunting for a consumer of that trust |

## Common mistakes
- Testing against a real company's domain and joining their real workspace. Use the program's test org or stop at the landing page and ask.
- Reporting "app accepts weird email syntax" with no delivery split. Triage needs the SMTP proof.
- Missing that the *consumer* of the identity (a partner app, an internal tool) is the impact, not the parser.

## Playbooks (load on demand)
- `playbooks/email-parser-split.md` — OOB SMTP setup and the probe ladder for encoded-word, quoted, routing and unicode splits.
- `playbooks/oauth-oidc-claim-trust.md` — nOAuth-style claim trust, account linking, `email_verified` handling, multi-tenant `/common` checks.
- `playbooks/domain-trust-and-support-desk.md` — domain auto-join, JIT provisioning, ticket trick, unicode case collisions.

## References
- `references/identity-knowledge.md` — which claim is safe to key on per IdP, and why.
- `references/waf-bypass.md` — getting odd addresses past signup validation and WAFs.
- `references/disclosed-report-patterns.md` — real cases with retest steps.

## Gate files
- `kill-list.md`, `escalation-gate.md`

## Templates
- `templates/report_template.md`

---

## Triage before report
Run triage-validation's 7-Question Gate, then this class check. Any "no" = kill or keep hunting.
- Did you prove it with **your own** domains, tenants and accounts (OOB collaborator domain, your own Entra/Google tenant)?
- Does the bypass grant something real: login as account B, membership of a domain-gated org, or an app's internal data — shown with one screen/record, not explored?
- For parser tricks: do you have the SMTP evidence (the RCPT TO your OOB server received) next to the app's view of the address?
- Is it the app's flaw, not the IdP's documented behavior the program lists as out of scope?
Then write it with bug-report-writer, impact formula: **[role] can [action] on [asset] of [victim] → [consequence]**, using only the object you proved.

---

## Sources (checked Dec 2026)
- PortSwigger Research, Gareth Heyes, "Splitting the email atom: exploiting parsers to bypass access controls" (Black Hat USA / DEF CON 32, 2024): encoded-word, UTF-7, unicode overflow, punycode, source routes; GitHub, Zendesk, GitLab, Joomla CVE-2024-21725.
- Descope, "nOAuth" (Jun 2023), and MSRC advisory on mutable email claims in Azure AD apps.
- Eye Security, "Consent & Compromise" (2025): 22 internal Microsoft multi-tenant apps reached via `/common`, `tid`/`iss` not validated.
- Inti De Ceukelaire, "Ticket Trick" (2017).
