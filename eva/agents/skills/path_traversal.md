# Skill: Path traversal and file inclusion

- A parameter names a file: file, path, template, page, lang, download.
- Signal: ../ sequences (plain, encoded, double encoded) reach a file outside
  the intended folder. Prove with a harmless, world-readable file the
  program allows (often /etc/hostname or a known static file), not secrets.
- Never read keys, config with credentials or other users' files.
- KB: kb_search bug_class=path_traversal, bug_class=waf_bypass text=encoding.
- Deeper guides: kb_search bug_class=path_traversal source=strix-skills; your
  operator's own pack: kb_search bug_class=path_traversal source=user_skills.
