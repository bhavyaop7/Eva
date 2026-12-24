---
name: mass_assignment
description: Find fields the server accepts but should not let you set (role, owner, price, verified, tenant) by comparing what the API returns with what it accepts - writes only on EVA's own test accounts' objects.
---

# Mass assignment and hidden fields

## Find candidate fields

- Read the full JSON the API returns for your own objects: `role`, `isAdmin`, `is_staff`,
  `verified`, `email_verified`, `plan`, `credits`, `balance`, `price`, `discount`, `owner_id`,
  `org_id`, `tenant_id`, `permissions`, `status`, `approved`.
- Read the JS (`eva/js_batch_mining`) for fields the admin UI sends.
- GraphQL: input types in the schema, if introspection is open, list every settable field.

## Test

Each test is a write on your own object. It goes through by default; on an object EVA does not
know as its own it is held (`held:`). Under `approval.writes: ask` it waits for approval, so say
which field and why in `X-Eva-Why`.
Use your own objects only.

1. Baseline update with the normal fields.
2. The same request plus one extra field (`"role":"admin"`), also as nested (`user[role]=admin`,
   `{"user":{"role":"admin"}}`) and in another content type (JSON vs form).
3. Read the object back. A field counts only if the stored value changed and the change has an
   effect (the new role can call an admin read endpoint, the price on the order changed).

## Proof

Before and after reads of the same object, the request that changed it, and the effect. A
field echoed in the response but not stored is not a finding.
