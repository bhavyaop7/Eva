---
name: js_batch_mining
description: Read every in-scope JavaScript file completely, in batches with a checklist file, and turn it into endpoints, parameters, roles, secrets and client-side sinks - without running out of context.
---

# Mining JavaScript in batches

Single-page apps hide most of their API in bundles. Read all of it, but never paste a whole bundle
into your context: work in batches and write what you learn to files in `/workspace`.

## 1. Inventory first

- Collect every script URL from the HTML pages, `<script src>`, `import()` chunks, `webpack`
  chunk maps (`__webpack_require__.u`, `chunk.[hash].js` lists), `manifest.json`,
  `asset-manifest.json`, `build-manifest.json`, `_next/static/`, `sourceMappingURL` comments and
  service workers. Fetch only in-scope hosts; a CDN host that is not in scope is noted, not fetched.
- Write `/workspace/js/checklist.md`: one line per file with URL, size, status
  (`todo` / `done` / `skipped: reason`). Download each file to `/workspace/js/raw/` once.
- If a `.map` file is served, download it: original source paths and comments are worth more
  than the minified bundle.

## 2. Read in batches

- Beautify first (`js-beautify` or `npx prettier --parser babel`, or Python `jsbeautifier`).
- Process files in batches of roughly 300 KB of beautified text. For each batch run greps and
  small Python scripts that print only matches with 2 lines of context, never the whole file.
- After every batch, append results to `/workspace/js/findings.md` and mark the files `done`
  in the checklist. If your context is getting long, rely on the files, not memory.
- Continue until every line of the checklist is `done` or `skipped` with a reason. A run that
  stops early writes where it stopped, so the next run resumes from the checklist.

## 3. What to extract

| Look for | Patterns |
|---|---|
| API routes | `fetch(`, `axios.`, `.get("/`, `.post("/`, `baseURL`, `/api/`, `/v1/`, `/graphql`, template strings with `${id}` |
| Parameters and shapes | object literals sent as bodies, `FormData.append`, query builders, GraphQL operation names and fields |
| Roles and features | `isAdmin`, `role ===`, `permissions`, `featureFlag`, hidden routes in the router config |
| Secrets and keys | `apiKey`, `secret`, `token`, `AKIA`, `AIza`, `sk_live`, private keys, internal hostnames |
| Client-side sinks | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function(`, `setTimeout(string`, `location =`, `postMessage` listeners without origin check, `dangerouslySetInnerHTML`, jQuery `.html(` |
| Sources | `location.hash`, `location.search`, `URLSearchParams`, `document.referrer`, `window.name`, `message` events, `localStorage` |

## 4. Turn it into tests

- Every route goes into `/workspace/surface.md` with method, parameters, and which role the code
  suggests may call it. Routes the UI never calls for your role are the first access-control tests.
- A key is only a finding when a safe, read-only request proves it is live and grants access it
  should not. Never use a key to change anything.
- Each source-to-sink path becomes a DOM XSS candidate: load `eva/dom_xss_proof` to prove it.
