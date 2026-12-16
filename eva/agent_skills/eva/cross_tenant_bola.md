---
name: cross_tenant_bola
description: Test object and function level authorization across tenants or organisations with two accounts you own - baseline, swap, and proof that the other tenant's private data came back.
---

# Cross-tenant BOLA and access control

Multi-tenant apps (workspaces, organisations, teams, stores) fail when an object id from tenant B
is accepted in tenant A's session. Test it only with the operator's own accounts.

## Set up

- Two accounts in two different tenants: `X-Eva-Session: attacker` and `X-Eva-Session: victim`
  (or two temp-mail accounts made through the gateway, as your brief allows). If the program
  allows only one, test roles inside one tenant instead.
- As the victim, create or find private objects: invoices, projects, files, members, API keys,
  webhooks, exports. Write their ids and the tenant id to `/workspace/tenants.md`.

## Test matrix

For every endpoint that takes an id (path, query, body, GraphQL argument, header like
`X-Org-Id` / `X-Tenant`):

1. Baseline: the victim reads its own object (expected 200 with private fields).
2. Swap: the attacker requests the same object id, keeping the attacker's tenant context.
3. Swap context: the attacker sends the victim's tenant id in the header, path or body.
4. Negative control: a made-up id of the same shape (expected 404/403).
5. Listing and search: does `?org=`, `?tenant=` or a filter return the other tenant's rows?
6. Indirect: export, report, PDF, webhook test, invite or share endpoints that take an id.

Ids that look random still leak through invites, URLs in emails, websocket messages, JS state and
other endpoints. Look for them before you call an id unguessable.

## Function level (BFLA)

Call admin or owner functions that the attacker's role does not show in the UI: member role
changes, billing views, audit logs, settings reads. Reads are fine to test. Changing calls go
through only on objects EVA's own accounts own; anything else is held (`held:`), so note it.

## Proof

Show the victim's baseline response and the attacker's response with the same private fields,
plus the negative control. Empty 200 responses, public objects and objects both accounts can see
are not findings.
