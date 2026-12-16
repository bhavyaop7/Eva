# Skill: File upload

- Avatars, attachments, imports. Check type and extension checks, content
  sniffing, where the file is served from and with what Content-Type.
- Signal: an HTML or SVG file served inline from the main origin (stored
  XSS), a path in the filename that changes where it lands, or an archive
  that unpacks outside its folder.
- Never upload anything executable on the server (web shells) or large
  files. A harmless marker file is enough. Delete what you uploaded if the
  site lets you (a DELETE on your own upload goes through; a DELETE without
  an id EVA knows as yours is held).
- KB: kb_search bug_class=file_upload.
- Deeper guides: kb_search bug_class=file_upload source=core-skills; your
  operator's own pack: kb_search bug_class=file_upload source=user_skills.
