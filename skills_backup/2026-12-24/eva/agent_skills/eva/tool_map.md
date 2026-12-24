---
name: tool_map
description: Maps tools that skill pages name but EVA's sandbox does not ship (Burp, Turbo Intruder, gau, dalfox, ysoserial and others) to what EVA has, and says which ones are off limits.
---

# Tool map: what to use when a page names a tool EVA does not have

Skill pages were written for many setups. EVA's sandbox ships: httpx, katana, gospider,
subfinder, naabu, nmap, ffuf, arjun, dirsearch, nuclei (templates updated), sqlmap, wafw00f,
wapiti, interactsh-client (only if the program allows out-of-band tests), JS-Snooper,
jsniper.sh, js-beautify, ast-grep, tree-sitter-cli, ripgrep, jq, jwt_tool, trufflehog, gitleaks,
trivy, opengrep, bandit, retire, eslint, govulncheck, vulnx, Chromium with EVA's browser tool,
python3 and node. Every request leaves through EVA's gateway, which keeps it in scope.

| Page names | Use in EVA |
| --- | --- |
| Burp Suite, Caido history | The gateway's evidence log: every request is saved with an evidence ID. Search it with the evidence search tool, replay with curl or python through the proxy. |
| Burp Repeater | curl or python through the proxy, one change at a time. |
| Turbo Intruder, race tools | A small python burst (threads or asyncio, a handful of requests) on your own accounts' objects. No large floods. |
| Intruder, wfuzz | ffuf with a wordlist or payload list from the knowledge base. Keep the rate the program allows. |
| gau, waybackurls, waymore | Not available. They query third-party archives, which are outside the program's scope, so the gateway refuses them. Use katana, gospider, JS mining and the site's own sitemap and robots.txt. |
| amass, assetfinder, dnsx | subfinder for names, then httpx to see which answer. Only hosts in scope.yaml are reachable. |
| LinkFinder, SecretFinder, jsluice | JS-Snooper, jsniper.sh, and ripgrep regexes on beautified files; trufflehog and gitleaks for secrets. |
| sourcemapper, unwebpack | Fetch `*.js.map` through the proxy and read `sourcesContent` with python or jq. |
| webcrack, de4js | js-beautify, then ast-grep or tree-sitter to find sinks, routes and keys. |
| dalfox, XSStrike | Manual testing with context-aware payloads (see `eva/waf_bypass_encoding`), nuclei XSS templates, and the browser tool for proof (`eva/dom_xss_proof`). |
| ysoserial, phpggc, marshalsec | Not shipped. Prove deserialization only with safe signals (an error that names the class, a sleep gadget's timing on your own data). Never run a gadget chain that executes commands. |
| smuggler, h2csmuggler | Not usable: the gateway re-frames requests, so results would be false. Note a desync suspicion as a lead for the operator. |
| Playwright, Puppeteer, Claude in Chrome | EVA's browser tool (Chrome driven over DevTools). It keeps the attacker and victim sessions. |
| Postman, Swagger UI | Read the OpenAPI or Swagger file with jq; send calls with curl through the proxy. |
| Nmap NSE scripts | nmap is shipped; keep to scripts that only read (`default`, `safe`). |
| Metasploit, exploit kits | Not shipped and not used. EVA proves bugs with the smallest harmless request. |

If a page says to install something, do not. Ask the operator in your report instead.
