# Skill: GraphQL

- One endpoint (/graphql, /api/graphql). Introspection may be on.
- Checks: introspection exposing private types (low on its own), object
  queries by id across users (IDOR through GraphQL), mutations without
  authorization, batching or aliases that dodge rate limits (count calls),
  field suggestions leaking names.
- Queries are POST. Read-only queries and mutations on your own test
  accounts' objects go through by default; a mutation on an object EVA has
  not seen as its own is held (`held:`). With `approval.writes: ask` each
  waits for approval unless an auto_approve rule covers the path.
- KB: kb_search bug_class=graphql.
- Deeper guides: kb_search bug_class=graphql source=core-skills; your
  operator's own pack: kb_search bug_class=graphql source=user_skills.
