# Skill: SQL injection

- Input reaches a SQL query: search, sort and filter parameters, ids, JSON
  fields, headers that are logged.
- Send the normal value twice first: if the page changes between two
  identical requests, a true/false test cannot be read there.
- Safe signal: a boolean pair. The value plus a true condition matches the
  normal page and the value plus a false condition does not; repeat with
  fresh values. Try the string form (value' AND 'x'='x) and, for numbers,
  the number form (5 AND 3=3). A made-up value must also differ from the
  normal page, or the page ignores the input.
- Time-based checks only with short delays and very few tries.
- Never use stacked queries, writes, UNION dumping, DROP, file reads or
  OUTFILE. One true/false pair or the database version proves it.
- Not a finding: a generic 500 on a quote with no boolean difference, an
  error that only shows input validation, or a WAF block page.
- Deeper guides: kb_search bug_class=sqli source=strix-skills; your
  operator's own pack: source=user_skills; tech=mysql|postgres|mssql.
