---
name: dom_xss_proof
description: Prove DOM-based XSS by running the page in the sandbox browser - a unique marker that reaches a sink and executes - not just a source-to-sink reading of the code.
---

# Proving DOM XSS with browser execution

Static reading finds candidates. A real DOM XSS is a page that executes your marker in the
browser.

## From candidate to proof

1. From the JS (`eva/js_batch_mining`), take one source-to-sink path: for example
   `location.hash` -> `innerHTML`, `message` event -> `eval`, `URLSearchParams` -> `href`.
2. Pick a unique marker, e.g. `eva` plus 8 random hex characters. Use a harmless payload that
   records execution, not one that sends data anywhere:
   `<img src=x onerror="document.title='EVA-MARKER'">` or `javascript:document.title='EVA-MARKER'`
   for URL sinks. Never load scripts from outside, never read cookies or storage, never send
   requests to hosts out of scope.
3. Open the page in the sandbox browser (agent-browser through the gateway proxy) with the payload
   in the source (`#`, query, `postMessage` from a page you control in `/workspace`).
4. Check execution: `document.title`, a console message, or a DOM attribute the payload set.
   Take a screenshot.
5. Try the context breakers the sink needs: closing the attribute, `</script>`, template literals,
   `javascript:` in `href`, sanitizer bypasses (DOMPurify version, mXSS) - look up
   `class=xss tech=dompurify` in the knowledge base.

## Proof to report

The exact URL or message, the browser that executed it, the evidence of execution
(title/console/screenshot), and the code path (file and line of the source and sink). A payload
that shows in the DOM but does not execute is not DOM XSS. Self-XSS (only the victim can trigger
it by pasting) is not reportable alone.
