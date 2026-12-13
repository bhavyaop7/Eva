# Skill: Command injection

- Input reaches a shell: file converters, ping or traceroute tools, git or
  image helpers.
- Signal: a short, harmless timing difference (sleep 3 vs sleep 0) repeated
  a few times, or output of a harmless command like id where it is echoed.
- Never run anything that changes the system, reads secrets or calls out.
- KB: kb_search bug_class=command_injection, bug_class=waf_bypass.
- Deeper guides: kb_search bug_class=command_injection source=strix-skills; your
  operator's own pack: kb_search bug_class=command_injection source=user_skills.
