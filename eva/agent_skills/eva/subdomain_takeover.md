---
name: subdomain_takeover
description: Find dangling DNS records on in-scope hosts and prove a subdomain takeover is possible from fingerprints alone, without claiming the resource unless the program's rules say you may.
---

# Subdomain takeover

## Find candidates (in-scope hosts only)

- Hosts from scope.yaml, from `eva assets <program> --discover` (certificate logs for each
  wildcard) and from JS and redirects.
- For each, the DNS answer: a CNAME to a cloud or SaaS service (S3, CloudFront, Azure App
  Service, Heroku, GitHub Pages, Fastly, Shopify, Zendesk, Netlify, Vercel and similar) and the
  HTTP answer.

## Fingerprint, don't claim

- A service's "no such bucket", "there isn't a GitHub Pages site here", "404 Web Site not found"
  or NXDOMAIN on the CNAME target, together with the CNAME, is the evidence.
- Check the service's current behaviour: several providers now verify ownership, so a fingerprint
  alone may not be exploitable. The knowledge base and your skill pages list which ones are.
- Claiming the resource (creating the bucket, app or site) is a write on a third-party service
  and puts content on the program's domain. Do it only if the program's rules explicitly allow it,
  and then serve a harmless page with a random string, nothing else. Otherwise report from the
  fingerprint and say you did not claim it.

## Not a finding on its own

- A CNAME to a service that answers normally.
- NXDOMAIN on a name with no CNAME (nothing to take over).
- Hosts outside scope.yaml, even if they belong to the same company.

Load `eva/proof_standard` and `eva/report_quality`.
