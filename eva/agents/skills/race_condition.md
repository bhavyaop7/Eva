# Skill: Race conditions

- Limits checked then used in two steps: coupons, gift cards, votes,
  invites, balance moves, one-time tokens.
- Test only on your own accounts with small values. Parallel POSTs on your
  own accounts' objects go through by default, so plan the burst (a few
  requests, not hundreds). Under `approval.writes: ask`, add one auto_approve
  rule (max_uses) in scope.yaml for that one path instead of asking per call.
- Stay inside the program's rate limit. Never race payments with real money.
- KB: kb_search bug_class=race_condition.
- Deeper guides: kb_search bug_class=race_condition source=core-skills; your
  operator's own pack: kb_search bug_class=race_condition source=user_skills.
