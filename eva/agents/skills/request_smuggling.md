# Skill: HTTP request smuggling and CRLF

- Front end and back end disagree on where a request ends (Content-Length
  vs Transfer-Encoding, HTTP/2 downgrade). CRLF injection puts new headers in
  a response.
- Smuggling can hit other users' requests. Eva's gateway sends normal,
  well-formed requests only and does not do raw-socket smuggling; treat this
  page as reference, and test by hand only where the program allows it.
- CRLF in a header or redirect you control is safer to show: a new header in
  your own response.
- KB: kb_search bug_class=request_smuggling.
- Deeper guides: kb_search bug_class=request_smuggling source=strix-skills; your
  operator's own pack: kb_search bug_class=request_smuggling source=user_skills.
