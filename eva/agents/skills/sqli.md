# Skill: SQL injection

- Input reaches a SQL query: search, sort and filter parameters, ids, JSON
  fields, headers that are logged.
- Safe signal: a quote or comment changes the error or the response in a way
  a boolean pair confirms (true condition vs false condition, same otherwise).
  Time-based checks use short delays and few tries.
- Never use stacked queries, writes, DROP, file reads or OUTFILE. No dumping
  tables: one row or the database version is enough to prove it.
- Not a finding: a generic 500 on a quote with no boolean or time difference,
  or an error that only shows input validation.
- KB: kb_search bug_class=sqli tech=mysql|postgres|mssql|oracle.
