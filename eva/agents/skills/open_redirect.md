# Skill: Open redirect

- A parameter sends the browser to any URL: next, return, returnTo,
  redirect, redirect_uri, url, continue, goto, dest, target, RelayState.
- Signal: a 30x Location, a Refresh header, a meta refresh or a JavaScript
  redirect to a host you name that the site does not own. Use a made-up host
  under example.com, never a real third party.
- Look-alike tricks when only the own site is allowed: //host, /\host,
  https:host, host@site, site.host, an encoded slash, a backslash, or the
  own domain as a prefix (site.com.example.com). Try a few, not a list.
- Check where it lands, not what the URL contains: a redirect to the own
  login page that only carries your URL as a parameter is not a finding.
- Severity: many programs rate a bare open redirect low or out of scope
  (check excluded classes in the program rules). It matters most when it
  leaks a token (OAuth code or access token in the URL to your host) or
  turns a trusted link into phishing on a login flow.
- Not a finding: a redirect only to the site's own hosts, a "you are
  leaving" page, or a redirect only after an extra click.
- Deeper guides: kb_search bug_class=open_redirect source=strix-skills;
  your operator's own pack: source=user_skills (chains with OAuth).
