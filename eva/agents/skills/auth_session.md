# Skill: Authentication and session handling

- Login, logout, session cookies, password change, remember-me, 2FA,
  rate limits on login and codes.
- Checks: session not invalidated on logout or password change, session
  fixation, predictable tokens, 2FA step skippable by going straight to the
  next page, codes without attempt limits (count tries, stay under the
  program's rate limit; never brute force for real).
- Use only the attacker and victim accounts you own or Eva made under the
  program's account rules.
- KB: kb_search bug_class=auth_session.
- Deeper guides: kb_search bug_class=auth_session source=strix-skills; your
  operator's own pack: kb_search bug_class=auth_session source=user_skills.
