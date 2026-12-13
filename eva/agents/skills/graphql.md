# Skill: GraphQL

- One endpoint (/graphql, /api/graphql). Introspection may be on.
- Checks: introspection exposing private types (low on its own), object
  queries by id across users (IDOR through GraphQL), mutations without
  authorization, batching or aliases that dodge rate limits (count calls),
  field suggestions leaking names.
- Queries are POST: each waits for approval unless scope.yaml has an
  auto_approve rule for that path.
- KB: kb_search bug_class=graphql.
- Deeper guides: kb_search bug_class=graphql source=strix-skills; your
  operator's own pack: kb_search bug_class=graphql source=user_skills.
