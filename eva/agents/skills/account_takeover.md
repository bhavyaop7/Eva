# Skill: Account takeover

- Paths: password reset (token in URL or response, host header poisoning,
  token not tied to the account), email change without re-auth, OAuth
  linking, 2FA bypass, response manipulation.
- Test from your attacker account against your victim account only. The
  proof is control of the victim test account; never touch a real user.
- Host-header tricks change where reset links point: use a host you own and
  that the program allows, or stop at showing the header is reflected.
- KB: kb_search bug_class=account_takeover.
- Deeper guides: kb_search bug_class=account_takeover source=strix-skills; your
  operator's own pack: kb_search bug_class=account_takeover source=user_skills.
