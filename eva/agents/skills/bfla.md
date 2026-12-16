# Skill: BFLA (broken function level authorization)

- A BFLA is a normal user calling a function meant for a higher role, like
  an admin listing or an admin report.
- Look for /admin, /internal, /manage, /staff, role names and "all" or
  "export" in paths and in the JavaScript.
- Signal: the attacker (a normal user) gets 2xx with the admin data, while
  the same request without a login is refused.
- Not a BFLA: the function is open to everyone (then it is a different
  question), or it answers 2xx with an empty or generic body.
- Prove with reads (the proof replays as GET, HEAD or OPTIONS). An admin
  write on an object your accounts don't own is held by the gateway: note
  it as a lead for the operator instead.
- Deeper guides: kb_search bug_class=bfla source=core-skills; your
  operator's own pack: kb_search bug_class=bfla source=user_skills.
