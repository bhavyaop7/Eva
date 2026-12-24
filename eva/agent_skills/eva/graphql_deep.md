---
name: graphql_deep
description: Go deep on GraphQL APIs - schema without introspection, per-resolver authorization, node and id lookups, mutations, batching and aliases - with the two test accounts.
---

# GraphQL in depth

GraphQL bugs are mostly access control: one endpoint, many resolvers, and authorization is often
checked on some and forgotten on others. Pair this with `eva/cross_tenant_bola`.

## Get the schema

- Introspection (`{__schema{types{name fields{name}}}}`). If it is off, rebuild the schema from
  the JavaScript bundles (persisted queries, `gql` tags, `.graphql` files), from error messages
  and from field suggestions ("Did you mean ...?"), one field at a time.
- Persisted query hashes in JS name the operations the app uses; try them with other variables.
- Note every query and mutation that takes an `id`, a `userId`, an `orgId`, an email or a slug.

## Authorization per resolver

- For each object type, read it as the victim (baseline), then as the attacker, then with no
  session. A field the attacker gets that belongs to the victim is the finding.
- `node(id:)` and `nodes(ids:)` with global ids (often base64 of `Type:123`): decode, change the
  type or number, re-encode.
- Nested paths: a field that is protected at the top level but reachable through a relation
  (`me { team { members { email } } }`, `invoice { customer { paymentMethods } }`).
- Mutations: the same id swap on update and delete (writes go through only on EVA's own objects;
  others are held, so note them).
- Fields the UI never asks for: `role`, `isAdmin`, `internalNotes`, `apiKey`, `resetToken`.

## Limits and batching

- Aliases (`a1: login(...) a2: login(...)`) and arrays of operations bypass per-request rate
  limits on login, OTP and coupon checks. Count how many run; keep it small (about 20) and only on
  EVA's accounts.
- Deep or wide queries that are expensive are a denial-of-service class; most programs exclude
  DoS, so note it, don't prove it.

## Proof

Show the query, the victim baseline, and the attacker's response with the victim's data, with
evidence ids. Load `eva/proof_standard` and `eva/report_quality`.
