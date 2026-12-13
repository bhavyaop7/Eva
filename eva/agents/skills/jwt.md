# Skill: JWT weaknesses

- Tokens with three base64url parts. Read the header (alg, kid, jku, x5u)
  and claims (sub, role, exp, aud).
- Checks: alg none, signature not verified (change a claim, keep the
  signature), weak HMAC secret (offline only, never against the site), kid
  path or SQL tricks, jku or x5u pointing to your host (needs program okay),
  RS256 to HS256 confusion, expired tokens still accepted.
- Use only your own test accounts' tokens. A forged token that reaches
  another user's data is the proof; stop there.
- KB: kb_search bug_class=jwt.
- Deeper guides: kb_search bug_class=jwt source=strix-skills; your
  operator's own pack: kb_search bug_class=jwt source=user_skills.
