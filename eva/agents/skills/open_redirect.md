# Skill: Open redirect

- A parameter sends the browser to any URL: next, return, redirect, url,
  continue, goto, dest, RelayState, OAuth redirect_uri.
- Signal: a 30x Location or a meta or JavaScript redirect to a host you
  name, which the site does not own. Use an example domain (example.com),
  not a real third party.
- Many programs rate a bare open redirect as low or out of scope; it matters
  most when it leaks a token (OAuth code in the URL) or chains to SSRF.
- Not a finding: a redirect only to the site's own hosts, or one that shows
  a "you are leaving" page.
- KB: kb_search bug_class=open_redirect text="filter bypass".
