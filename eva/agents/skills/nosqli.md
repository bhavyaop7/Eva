# Skill: NoSQL injection

- JSON or query operators reach the database: {"$ne": null}, {"$gt": ""},
  user[$ne]=x in form data.
- Signal: an operator changes which records match (a login that accepts any
  password, a filter that returns more than it should), confirmed with a
  false control.
- Not a finding: the server rejects or strips the operator, or the result
  is the same with and without it.
- KB: kb_search bug_class=nosqli tech=mongodb.
- Deeper guides: kb_search bug_class=nosqli source=strix-skills; your
  operator's own pack: kb_search bug_class=nosqli source=user_skills.
