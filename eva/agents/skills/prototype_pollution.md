# Skill: Prototype pollution

- JavaScript merges user input into objects: __proto__, constructor.prototype
  in JSON bodies or query strings (?__proto__[x]=y).
- Client side: a polluted property changes page behaviour (check with the
  browser tool). Server side: a harmless property change shows in a later
  response (status, JSON spacing, a reflected default).
- Never pollute properties that can crash a shared server process.
- KB: kb_search bug_class=prototype_pollution tech=node.
- Deeper guides: kb_search bug_class=prototype_pollution source=strix-skills; your
  operator's own pack: kb_search bug_class=prototype_pollution source=user_skills.
