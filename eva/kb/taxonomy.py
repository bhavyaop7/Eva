"""Map free text (a folder name, a heading, a report's weakness type) to EVA's
bug-class names and to tech-stack tags. Plain keyword rules, no model."""

from __future__ import annotations

import re

# bug class -> patterns (matched case-insensitively against short labels)
CLASS_RULES: list[tuple[str, str]] = [
    ("sqli", r"\bsql\b|sqli|sql injection|bigquery|cassandra injection"),
    ("nosqli", r"nosql"),
    ("xss", r"\bxss\b|cross[- ]site scripting|script-related html|dom clobbering|css injection|html injection"),
    ("dom_xss", r"dom[- ]?based|\bdom xss|dom clobbering|postmessage|client[- ]side (template|xss)"),
    ("ssrf", r"ssrf|server[- ]side request forgery|dns rebinding"),
    ("ssti", r"ssti|template injection"),
    ("xxe", r"\bxxe\b|xml external|xslt|xpath"),
    ("command_injection", r"command injection|code injection|\brce\b|remote code|os command|server side include"),
    ("path_traversal", r"path traversal|directory traversal|file inclusion|\blfi\b|\brfi\b|zip slip"),
    ("file_upload", r"upload"),
    ("open_redirect", r"open redirect|url redirection|tabnabbing"),
    ("csrf", r"\bcsrf\b|cross-site request forgery"),
    ("cors", r"\bcors\b"),
    ("clickjacking", r"clickjacking|ui redressing"),
    ("jwt", r"\bjwt\b|json web token"),
    ("oauth", r"oauth|\bsaml\b|\bsso\b|openid"),
    ("auth_session", r"authenticat|session|password|credential|brute force|rate limit|2fa|mfa|login"),
    ("account_takeover", r"account takeover|\bato\b|password reset"),
    ("mfa_bypass", r"\b2fa\b|\bmfa\b|two[- ]factor|multi[- ]factor|\botp\b|one[- ]time (code|password)"),
    ("idor", r"idor|insecure direct object|\bbola\b|object level authori[sz]ation"),
    ("bfla", r"privilege escalation|bfla|function level|improper authorization|incorrect authorization|"
             r"access control|missing authorization"),
    ("mass_assignment", r"mass assignment|external variable|assumed-immutable|object property level"),
    ("graphql", r"graphql"),
    ("race_condition", r"race condition|toctou|concurren"),
    ("business_logic", r"business logic|secure design|type juggling|sensitive business flows?"),
    ("cache_poisoning", r"cache poisoning|cache deception|web cache"),
    ("request_smuggling", r"smuggling|response splitting|crlf|desync"),
    ("subdomain_takeover", r"subdomain takeover|virtual host"),
    ("prototype_pollution", r"prototype pollution"),
    ("deserialization", r"deserializ|java rmi"),
    ("info_disclosure", r"information disclosure|information exposure|sensitive information|api key|"
                        r"source code management|directory listing|debug|error message|privacy"),
    ("waf_bypass", r"\bwaf\b|filter bypass|bypass(es|ing)? (the )?(waf|filter)|evasion|obfuscat|encoding"),
    ("prompt_injection", r"prompt injection|\bllm\b|ai agent"),
    ("dos", r"denial of service|resource consumption|regular expression|redos|without limits"),
    ("crypto", r"cryptograph|randomness|certificate validation|cleartext"),
    ("misconfiguration", r"misconfigur|reverse proxy|management interface|dependency confusion"),
    ("memory_safety", r"buffer|overflow|use after free|double free|out-of-bounds|null pointer|memory corruption|"
                      r"integer overflow|underflow"),
]

TECH_RULES: list[tuple[str, str]] = [
    ("php", r"\bphp\b|laravel|symfony|wordpress|drupal"),
    ("java", r"\bjava\b|spring|tomcat|struts|jsp\b|jackson"),
    ("dotnet", r"asp\.net|\.net\b|\biis\b|c#"),
    ("node", r"node\.?js|express\b|npm\b|javascript"),
    ("python", r"python|django|flask|jinja"),
    ("ruby", r"\bruby\b|rails"),
    ("go", r"\bgolang\b|\bgo\b templates?"),
    ("mysql", r"mysql|mariadb"),
    ("postgres", r"postgres"),
    ("mssql", r"mssql|sql server"),
    ("oracle", r"oracle"),
    ("sqlite", r"sqlite"),
    ("mongodb", r"mongo"),
    ("graphql", r"graphql"),
    ("aws", r"\baws\b|amazon|\bs3\b|ec2|lambda"),
    ("gcp", r"\bgcp\b|google cloud"),
    ("azure", r"azure"),
    ("kubernetes", r"kubernetes|k8s"),
    ("docker", r"docker"),
    ("nginx", r"nginx"),
    ("apache", r"apache"),
    ("cloudflare", r"cloudflare"),
    ("akamai", r"akamai"),
    ("wordpress", r"wordpress"),
    ("saml", r"\bsaml\b"),
    ("jwt", r"\bjwt\b"),
    ("websocket", r"websocket"),
    ("android", r"android"),
    ("ios", r"\bios\b"),
]

_CLASS = [(n, re.compile(p, re.I)) for n, p in CLASS_RULES]
_TECH = [(n, re.compile(p, re.I)) for n, p in TECH_RULES]

BUG_CLASSES = [n for n, _ in CLASS_RULES]
TECH_TAGS = [n for n, _ in TECH_RULES]


def classes_of(*labels: str) -> list[str]:
    text = " | ".join(x for x in labels if x)
    return [n for n, rx in _CLASS if rx.search(text)]


def tech_of(*texts: str) -> list[str]:
    text = " | ".join(x for x in texts if x)
    return [n for n, rx in _TECH if rx.search(text)]


# Words a hunter may use for a class or tech; indexed in the `tags` column and used to widen queries.
SYNONYMS: dict[str, str] = {
    "sqli": "sql injection sqli database query union blind",
    "nosqli": "nosql injection mongodb operator",
    "xss": "xss cross site scripting script injection html injection",
    "dom_xss": "dom xss dom based client side sink source postmessage innerhtml",
    "ssrf": "ssrf server side request forgery internal metadata",
    "ssti": "ssti server side template injection",
    "xxe": "xxe xml external entity",
    "command_injection": "rce remote code execution command injection os command code injection",
    "path_traversal": "path traversal directory traversal lfi rfi local file inclusion file read",
    "file_upload": "file upload unrestricted upload",
    "open_redirect": "open redirect url redirection",
    "csrf": "csrf cross site request forgery",
    "cors": "cors cross origin resource sharing",
    "clickjacking": "clickjacking ui redressing framing",
    "jwt": "jwt json web token",
    "oauth": "oauth saml sso openid",
    "auth_session": "authentication auth bypass login session password",
    "account_takeover": "account takeover ato password reset",
    "mfa_bypass": "2fa mfa two factor otp bypass",
    "idor": "idor bola insecure direct object reference broken object level authorization",
    "bfla": "bfla broken access control privilege escalation authorization bac",
    "mass_assignment": "mass assignment parameter binding hidden field",
    "graphql": "graphql introspection",
    "race_condition": "race condition toctou concurrency",
    "business_logic": "business logic workflow price coupon",
    "cache_poisoning": "cache poisoning cache deception",
    "request_smuggling": "request smuggling desync crlf response splitting",
    "subdomain_takeover": "subdomain takeover dangling dns",
    "prototype_pollution": "prototype pollution",
    "deserialization": "deserialization insecure deserialization",
    "info_disclosure": "information disclosure exposure leak secret",
    "waf_bypass": "waf bypass filter evasion 403 bypass encoding",
    "prompt_injection": "prompt injection llm",
    "dos": "denial of service dos redos",
    "crypto": "cryptography weak crypto",
    "misconfiguration": "misconfiguration",
    "memory_safety": "memory corruption overflow",
}

# Short names hunters use for a class.
ALIASES: dict[str, str] = {
    "reflected_xss": "xss", "stored_xss": "xss", "blind_xss": "xss", "bola": "idor", "lfi": "path_traversal",
    "rfi": "path_traversal", "rce": "command_injection", "2fa": "mfa_bypass", "mfa": "mfa_bypass",
    "ato": "account_takeover", "bac": "bfla", "access_control": "bfla", "sql_injection": "sqli",
    "403_bypass": "waf_bypass", "waf": "waf_bypass", "cross_tenant": "idor", "cross_tenant_bola": "idor",
    "auth_bypass": "auth_session", "domxss": "dom_xss",
}


def canonical(name: str | None) -> str | None:
    if not name:
        return None
    n = re.sub(r"[^a-z0-9_]+", "_", name.strip().lower()).strip("_")
    return ALIASES.get(n, n)


def tag_text(classes, techs) -> str:
    words: list[str] = []
    for c in classes or []:
        words.append(c.replace("_", " "))
        words.append(SYNONYMS.get(c, ""))
    for t in techs or []:
        words.append(t)
    return " ".join(w for w in words if w)
