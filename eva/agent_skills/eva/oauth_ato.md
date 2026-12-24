---
name: oauth_ato
description: Account takeover through OAuth, OpenID Connect, SAML and social login - redirect_uri, state, token leaks, pre-account takeover, email trust - tested with EVA's two accounts only.
---

# OAuth, SSO and account takeover

Login flows are where one bug gives full account takeover (P1). Test with the attacker and
victim accounts EVA owns; "victim" always means EVA's own test account.

## Map the flow first (reads)

Write down for each provider: the authorize URL and its parameters (`client_id`,
`redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code_challenge`), the callback
path, where the code or token lands (query, fragment, form post), what the app does with the
email it gets back, and how an existing account is linked.

## Tests

redirect_uri and token leaks:
- Change `redirect_uri`: another path on the same host, a subdomain, a trailing dot or `@`,
  `..%2f`, a different port, an open redirect on the allowed host. If the code or token goes
  somewhere the attacker can read (an open redirect, a page with third-party scripts or a
  `Referer` to another host), it is takeover.
- `response_type=token` or `code token` where the app expects `code` (implicit flow tokens in the
  fragment leak through redirects and `Referer`).

state and CSRF in login:
- Remove `state`, reuse one, or swap the attacker's into the victim's flow. Login CSRF that links
  the attacker's social account to the victim's EVA account is account takeover.

Email trust and pre-account takeover:
- Sign up with email and password using the victim's address without verifying it, then log in
  with the social provider as the victim: does the app merge into the attacker's account?
- A provider that returns an unverified email (or an email the attacker can set) and the app
  trusts it to log into an existing account.
- Changing the email on the attacker's provider account to the victim's.

Tokens and sessions:
- ID token checks: `aud` from another client, `alg: none`, expired tokens, `nonce` ignored. Load
  `bbp` JWT pages and `class=jwt` in the knowledge base.
- PKCE: drop `code_verifier`, or replay a code; codes that work twice.
- SAML: signature removed, signature wrapping, a response for one user replayed for another,
  `NameID` changed. Keep to the attacker and victim accounts.

Password reset and 2FA (same family):
- Reset tokens in the response, in `Referer`, guessable, reusable, not tied to the account;
  `Host` header poisoning of the reset link; 2FA skippable by calling the step after it.
  `eva/auth_matrix` has the matrix.

## Proof

Show the victim account (EVA's) taken over: the attacker's session reading the victim's
profile, with the steps from a clean start. Never test against a real person's account.
Load `eva/proof_standard` and `eva/report_quality`.
