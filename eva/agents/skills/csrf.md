# Skill: CSRF (cross-site request forgery)

- A state-changing request works from another site: no token, a token that
  is not checked, or a token not tied to the session.
- Check: SameSite on the session cookie, a CSRF token in the form or header,
  whether removing or swapping it (with your other test account's token)
  still succeeds, and whether a GET can change state.
- These are POST/PUT/DELETE requests: each waits for your approval in
  `eva approve`. Test only on your own accounts.
- Not a finding: logout CSRF, actions with no impact, or cookies marked
  SameSite=Lax/Strict with no GET path that changes state.
- KB: kb_search bug_class=csrf.
- Deeper guides: kb_search bug_class=csrf source=strix-skills; your
  operator's own pack: kb_search bug_class=csrf source=user_skills.
