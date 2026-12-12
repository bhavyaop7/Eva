# Skill: Server-side template injection

- Input lands inside a template: names in emails, preview fields, error
  pages. A math probe like {{7*7}} or ${7*7} that comes back as 49 is the
  first signal; a second engine-specific probe confirms the engine.
- Stop at evaluation. No file reads, no command execution, no config dumps.
- Not a finding: the probe comes back unchanged or only client-side
  templating (AngularJS) evaluates it (that is XSS, not SSTI).
- KB: kb_search bug_class=ssti tech=python|java|php|node.
