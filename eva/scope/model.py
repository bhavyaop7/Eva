"""Scope rules loaded from a program's scope.yaml.

The loader is strict: unknown keys are errors, and a program whose rules do not
say automation and AI testing are allowed refuses to load.
"""

from __future__ import annotations

import fnmatch
import re
from urllib.parse import unquote
from dataclasses import dataclass, field

import yaml


class ScopeError(Exception):
    """scope.yaml is missing, invalid, or forbids automated/AI testing."""


ALL_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_TOP_KEYS = {
    "program",
    "automation_allowed",
    "ai_testing_allowed",
    "report_channel",
    "rewards",
    "allow_private_addresses",
    "hosts",
    "paths",
    "methods",
    "rate_limit",
    "required_headers",
    "redirects",
    "third_party",
    "on_violation",
    "notes",
    "session_health",
    "budget",
    "out_of_scope",
    "user_agent",
    "rules",
    "test_accounts",
    "approval",
    "excluded_bug_classes",
    "start",
}

MAIL_MODES = ("none", "platform_alias", "temp_mail", "lab")


@dataclass
class PathRules:
    allow: list[str] = field(default_factory=lambda: ["/*"])
    deny: list[str] = field(default_factory=list)

    def permits(self, path: str) -> tuple[bool, str]:
        """Deny rules are checked on the raw path and on the decoded, normalised
        path, ignoring case, so /%61dmin, //admin, /./admin and /ADMIN cannot
        slip past a /admin* deny rule. Allow rules use the normalised path."""
        norm, err = normalize_path(path)
        if err:
            return False, err
        for pat in self.deny:
            for candidate in (path, norm):
                if fnmatch.fnmatchcase(candidate.lower(), pat.lower()):
                    return False, f"path {path} matches deny rule {pat}"
        for pat in self.allow:
            if fnmatch.fnmatchcase(norm, pat):
                return True, f"path matches {pat}"
        return False, f"path {path} matches no allow rule"


def normalize_path(path: str) -> tuple[str, str]:
    """Percent-decode (up to 3 rounds, to catch double encoding), drop empty and
    '.' segments. Returns (normalised, error). Traversal, backslashes and
    control characters are errors."""
    decoded = path
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if "\\" in decoded:
        return "", "path contains a backslash; not allowed"
    if any(ord(c) < 32 or ord(c) == 127 for c in decoded):
        return "", "path contains control characters; not allowed"
    segments = decoded.split("/")
    if ".." in segments:
        return "", "path traversal sequences are not allowed"
    kept = [seg for seg in segments if seg not in ("", ".")]
    norm = "/" + "/".join(kept)
    if decoded.endswith("/") and norm != "/":
        norm += "/"
    return norm, ""


@dataclass
class HostRule:
    pattern: str  # exact host or *.example.com (subdomains only)
    port: int | None  # None means 80 and 443
    paths: PathRules | None = None

    def matches(self, host: str, port: int) -> bool:
        host = host.lower().rstrip(".")
        pat = self.pattern.lower().rstrip(".")
        if self.port is None:
            if port not in (80, 443):
                return False
        elif port != self.port:
            return False
        if pat.startswith("*."):
            suffix = pat[1:]  # ".example.com"
            return host.endswith(suffix) and len(host) > len(suffix)
        return host == pat


@dataclass
class ThirdPartyRule:
    host: HostRule
    policy: str  # "deny" or "read"


@dataclass
class SessionHealth:
    """A page that only a logged-in user sees, checked for every session
    before a hunt. A dead login stops the hunt with "re-login needed"."""
    path: str
    expect_status: int = 200
    must_contain: str = ""


@dataclass
class Budget:
    """Per-run limits, enforced in code."""
    max_model_calls: int = 60
    max_target_requests: int = 200
    max_cost_usd: float = 2.0
    calls_per_hypothesis: int = 12


@dataclass
class OutOfScope:
    """An asset the program excludes. Checked before the in-scope hosts, so a
    wildcard in hosts cannot pull it back in. With paths, only those paths are
    excluded on that host."""
    host: HostRule
    paths: list[str] = field(default_factory=list)

    def matches(self, host: str, port: int, path: str) -> bool:
        if not self.host.matches(host, port):
            return False
        if not self.paths:
            return True
        norm, _ = normalize_path(path)
        return any(fnmatch.fnmatchcase(c.lower(), p.lower()) for p in self.paths for c in (path, norm))


@dataclass
class MailConfig:
    mode: str = "none"
    alias: str = ""  # platform_alias: e.g. yourhandle+{tag}@wearehackerone.com
    imap_host: str = ""
    imap_port: int = 993
    imap_user_env: str = "EVA_IMAP_USER"
    imap_password_env: str = "EVA_IMAP_PASSWORD"
    imap_folder: str = "INBOX"
    temp_mail_api: str = ""  # temp_mail / lab: base URL of a mail.tm-style API
    # temp_mail / lab: more mail.tm-style APIs, tried in order when making an inbox fails
    temp_mail_fallback: list = field(default_factory=list)


@dataclass
class TestAccounts:
    """Whether EVA may create test accounts on this program, and how many.
    Off unless the program's rules allow account creation."""
    create_allowed: bool = False
    max_accounts: int = 2
    signup_path: str = ""
    login_path: str = ""
    verify_path: str = ""   # optional: where a verification code is posted
    accept_terms: bool = False  # tick a sign-up form's terms box (only if you say the program allows it)
    email: MailConfig = field(default_factory=MailConfig)


@dataclass
class AutoApprove:
    method: str
    path: str
    max_uses: int


@dataclass
class ApprovalPolicy:
    timeout_seconds: int = 600
    auto_approve: list[AutoApprove] = field(default_factory=list)
    # own_objects: data-changing requests go without asking when they act on EVA's own
    # test accounts and objects; anything else is held (skipped and logged, never prompted).
    # ask: every data-changing request waits for your approval (the old behaviour).
    writes: str = "own_objects"


@dataclass
class Scope:
    program: str
    report_channel: str
    rewards: dict
    allow_private_addresses: bool
    hosts: list[HostRule]
    paths: PathRules
    allowed_methods: set[str]
    need_approval: set[str]
    default_rps: float
    per_host_rps: dict[str, float]
    required_headers: dict[str, str]
    follow_redirects: bool
    third_party: list[ThirdPartyRule]
    on_violation: str  # "halt" or "log"
    notes: str = ""
    session_health: "SessionHealth | None" = None
    budget: "Budget" = None  # type: ignore[assignment]
    out_of_scope: list[OutOfScope] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    test_accounts: TestAccounts = field(default_factory=TestAccounts)
    approval: ApprovalPolicy = field(default_factory=ApprovalPolicy)
    excluded_bug_classes: tuple[str, ...] = ()
    # auto: scope.yaml itself is your go, so a hunt starts as soon as you start it.
    # go: requests to public hosts also wait for `eva go <program>`.
    start: str = "auto"

    def excluded(self, host: str, port: int, path: str) -> "OutOfScope | None":
        return next((o for o in self.out_of_scope if o.matches(host, port, path)), None)

    def rps_for(self, hostport: str) -> float:
        return self.per_host_rps.get(hostport, self.default_rps)


def _parse_hostport(text: str) -> tuple[str, int | None]:
    text = str(text).strip()
    if not text:
        raise ScopeError("empty host entry")
    if "://" in text or "/" in text:
        raise ScopeError(f"host entry must be a host or host:port, not a URL: {text!r}")
    if text.count(":") == 1:
        h, p = text.split(":")
        try:
            return h, int(p)
        except ValueError as exc:
            raise ScopeError(f"bad port in {text!r}") from exc
    return text, None


def _paths(obj, where: str) -> PathRules:
    if obj is None:
        return PathRules()
    if not isinstance(obj, dict) or set(obj) - {"allow", "deny"}:
        raise ScopeError(f"{where}: paths must be a mapping with allow/deny lists")
    allow = obj.get("allow", ["/*"])
    deny = obj.get("deny", [])
    for lst in (allow, deny):
        if not isinstance(lst, list) or not all(isinstance(x, str) and x.startswith("/") for x in lst):
            raise ScopeError(f"{where}: path rules must be lists of patterns starting with /")
    return PathRules(allow=list(allow), deny=list(deny))


def _host_rule(entry, where: str) -> HostRule:
    if isinstance(entry, str):
        h, p = _parse_hostport(entry)
        return HostRule(h, p)
    if isinstance(entry, dict):
        extra = set(entry) - {"host", "paths"}
        if extra or "host" not in entry:
            raise ScopeError(f"{where}: host entries take 'host' and optional 'paths'")
        h, p = _parse_hostport(entry["host"])
        return HostRule(h, p, _paths(entry.get("paths"), where) if "paths" in entry else None)
    raise ScopeError(f"{where}: bad host entry {entry!r}")


def parse_scope(data: dict) -> Scope:
    if not isinstance(data, dict):
        raise ScopeError("scope.yaml must be a mapping")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ScopeError(f"unknown keys in scope.yaml: {sorted(unknown)}")

    for key in ("automation_allowed", "ai_testing_allowed"):
        if key not in data:
            raise ScopeError(f"{key} is missing; the harness will not start without it")
        if data[key] is not True:
            raise ScopeError(f"{key} is not true for this program; the harness refuses to start")

    for key in ("program", "report_channel", "hosts"):
        if key not in data:
            raise ScopeError(f"{key} is required")

    hosts = data["hosts"]
    if not isinstance(hosts, list) or not hosts:
        raise ScopeError("hosts must be a non-empty list")
    host_rules = [_host_rule(h, "hosts") for h in hosts]

    methods = data.get("methods", {}) or {}
    if set(methods) - {"allowed", "need_approval"}:
        raise ScopeError("methods takes 'allowed' and 'need_approval'")
    allowed = {m.upper() for m in methods.get("allowed", sorted(SAFE_METHODS))}
    need = {m.upper() for m in methods.get("need_approval", ["POST", "PUT", "PATCH", "DELETE"])}
    bad = (allowed | need) - ALL_METHODS
    if bad:
        raise ScopeError(f"unknown methods: {sorted(bad)}")
    # Destructive methods always need approval, whatever the file says.
    need |= (allowed - SAFE_METHODS)

    rl = data.get("rate_limit", {}) or {}
    if set(rl) - {"default_rps", "per_host"}:
        raise ScopeError("rate_limit takes 'default_rps' and 'per_host'")
    default_rps = float(rl.get("default_rps", 1))
    per_host = {str(k): float(v) for k, v in (rl.get("per_host") or {}).items()}
    for v in [default_rps, *per_host.values()]:
        if v <= 0 or v > 50:
            raise ScopeError("rate limits must be between 0 and 50 requests per second")

    req_headers = data.get("required_headers", {}) or {}
    if not isinstance(req_headers, dict):
        raise ScopeError("required_headers must be a mapping")

    redirects = data.get("redirects", {}) or {}
    if set(redirects) - {"follow"}:
        raise ScopeError("redirects takes 'follow'")
    if redirects.get("follow", False):
        raise ScopeError("redirects.follow: true is not supported; redirects are recorded, never followed")

    third = []
    for entry in data.get("third_party", []) or []:
        if not isinstance(entry, dict) or set(entry) - {"host", "policy"} or "host" not in entry:
            raise ScopeError("third_party entries take 'host' and 'policy'")
        policy = entry.get("policy", "deny")
        if policy not in ("deny", "read"):
            raise ScopeError("third_party policy must be 'deny' or 'read'")
        h, p = _parse_hostport(entry["host"])
        third.append(ThirdPartyRule(HostRule(h, p), policy))

    on_violation = data.get("on_violation", "halt")
    if on_violation not in ("halt", "log"):
        raise ScopeError("on_violation must be 'halt' or 'log'")

    sh = data.get("session_health")
    health = None
    if sh is not None:
        if not isinstance(sh, dict) or set(sh) - {"path", "expect_status", "must_contain"} or "path" not in sh:
            raise ScopeError("session_health takes 'path', optional 'expect_status' and 'must_contain'")
        if not str(sh["path"]).startswith("/"):
            raise ScopeError("session_health.path must start with /")
        health = SessionHealth(str(sh["path"]), int(sh.get("expect_status", 200)), str(sh.get("must_contain", "")))

    bd = data.get("budget") or {}
    if not isinstance(bd, dict) or set(bd) - {"max_model_calls", "max_target_requests", "max_cost_usd",
                                              "calls_per_hypothesis"}:
        raise ScopeError("budget takes max_model_calls, max_target_requests, max_cost_usd, calls_per_hypothesis")
    budget = Budget(int(bd.get("max_model_calls", 60)), int(bd.get("max_target_requests", 200)),
                    float(bd.get("max_cost_usd", 2.0)), int(bd.get("calls_per_hypothesis", 12)))
    if min(budget.max_model_calls, budget.max_target_requests, budget.calls_per_hypothesis) < 1 \
            or budget.max_cost_usd < 0:
        raise ScopeError("budget values must be positive")

    oos = []
    for entry in data.get("out_of_scope", []) or []:
        if isinstance(entry, str):
            h, p = _parse_hostport(entry)
            oos.append(OutOfScope(HostRule(h, p)))
        elif isinstance(entry, dict) and "host" in entry and not set(entry) - {"host", "paths"}:
            h, p = _parse_hostport(entry["host"])
            paths = entry.get("paths") or []
            if not isinstance(paths, list) or not all(isinstance(x, str) and x.startswith("/") for x in paths):
                raise ScopeError("out_of_scope paths must be a list of patterns starting with /")
            oos.append(OutOfScope(HostRule(h, p), list(paths)))
        else:
            raise ScopeError(f"out_of_scope entries are a host, or 'host' with optional 'paths': {entry!r}")

    ua = data.get("user_agent")
    if ua is not None:
        ua = str(ua)
        if not ua.strip() or any(c in ua for c in "\r\n\0"):
            raise ScopeError("user_agent must be one line of text")
        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers = {**req_headers, "User-Agent": ua}

    rules = data.get("rules") or []
    if not isinstance(rules, list) or not all(isinstance(r, str) for r in rules):
        raise ScopeError("rules must be a list of strings (the program's rules, in your words)")

    xb = data.get("excluded_bug_classes") or []
    if not isinstance(xb, list) or not all(isinstance(x, str) and re.fullmatch(r"[a-z_]{2,40}", x) for x in xb):
        raise ScopeError("excluded_bug_classes must be a list of bug class names such as open_redirect, cors")

    accounts = _test_accounts(data.get("test_accounts"))
    approval = _approval(data.get("approval"))
    start = str(data.get("start", "auto"))
    if start not in ("auto", "go"):
        raise ScopeError("start must be auto (scope.yaml is your go) or go (wait for eva go)")

    return Scope(
        program=str(data["program"]),
        report_channel=str(data["report_channel"]),
        rewards=dict(data.get("rewards") or {}),
        allow_private_addresses=bool(data.get("allow_private_addresses", False)),
        hosts=host_rules,
        paths=_paths(data.get("paths"), "paths"),
        allowed_methods=allowed,
        need_approval=need,
        default_rps=default_rps,
        per_host_rps=per_host,
        required_headers={str(k): str(v) for k, v in req_headers.items()},
        follow_redirects=False,
        third_party=third,
        on_violation=on_violation,
        notes=str(data.get("notes", "")),
        session_health=health,
        budget=budget,
        out_of_scope=oos,
        rules=[r.strip()[:500] for r in rules if r.strip()][:50],
        test_accounts=accounts,
        excluded_bug_classes=tuple(sorted(set(xb))),
        approval=approval,
        start=start,
    )


def _test_accounts(obj) -> TestAccounts:
    if obj is None:
        return TestAccounts()
    keys = {"create_allowed", "max_accounts", "signup_path", "login_path", "verify_path", "accept_terms", "email"}
    if not isinstance(obj, dict) or set(obj) - keys:
        raise ScopeError(f"test_accounts takes {sorted(keys)}")
    if "create_allowed" in obj and not isinstance(obj["create_allowed"], bool):
        raise ScopeError("test_accounts.create_allowed must be true or false")
    ta = TestAccounts(create_allowed=bool(obj.get("create_allowed", False)),
                      max_accounts=int(obj.get("max_accounts", 2)),
                      signup_path=str(obj.get("signup_path") or ""), login_path=str(obj.get("login_path") or ""),
                      verify_path=str(obj.get("verify_path") or ""),
                      accept_terms=obj.get("accept_terms", False) is True)
    if not 1 <= ta.max_accounts <= 10:
        raise ScopeError("test_accounts.max_accounts must be between 1 and 10")
    for k in ("signup_path", "login_path", "verify_path"):
        v = getattr(ta, k)
        if v and not v.startswith("/"):
            raise ScopeError(f"test_accounts.{k} must start with /")
    em = obj.get("email") or {}
    ekeys = {"mode", "alias", "imap_host", "imap_port", "imap_user_env", "imap_password_env", "imap_folder",
             "temp_mail_api", "temp_mail_fallback"}
    if not isinstance(em, dict) or set(em) - ekeys:
        raise ScopeError(f"test_accounts.email takes {sorted(ekeys)}")
    mc = MailConfig(mode=str(em.get("mode", "none")), alias=str(em.get("alias") or ""),
                    imap_host=str(em.get("imap_host") or ""), imap_port=int(em.get("imap_port", 993)),
                    imap_user_env=str(em.get("imap_user_env") or "EVA_IMAP_USER"),
                    imap_password_env=str(em.get("imap_password_env") or "EVA_IMAP_PASSWORD"),
                    imap_folder=str(em.get("imap_folder") or "INBOX"),
                    temp_mail_api=str(em.get("temp_mail_api") or "").rstrip("/"))
    fb = em.get("temp_mail_fallback") or []
    if isinstance(fb, str):
        fb = [fb]
    if not isinstance(fb, list) or len(fb) > 3 or not all(isinstance(x, str) for x in fb):
        raise ScopeError("test_accounts.email.temp_mail_fallback is a list of up to 3 base URLs")
    mc.temp_mail_fallback = [x.rstrip("/") for x in fb]
    if mc.mode not in MAIL_MODES:
        raise ScopeError(f"test_accounts.email.mode must be one of {list(MAIL_MODES)}")
    if mc.mode == "platform_alias":
        if mc.alias.count("{tag}") != 1 or "@" not in mc.alias or any(c in mc.alias for c in " \r\n"):
            raise ScopeError("platform_alias needs alias with one {tag}, e.g. yourhandle+{tag}@wearehackerone.com")
        if not mc.imap_host:
            raise ScopeError("platform_alias needs imap_host: EVA reads the verification mail from your inbox "
                             "over IMAP (only mail sent to that exact alias)")
    if mc.mode in ("temp_mail", "lab"):
        if not mc.temp_mail_api.startswith(("https://", "http://")):
            raise ScopeError("temp_mail needs temp_mail_api, the base URL of a mail.tm-style API")
        if mc.mode == "temp_mail" and not mc.temp_mail_api.startswith("https://"):
            raise ScopeError("temp_mail_api must be https (lab mode may use http on this machine)")
        for x in mc.temp_mail_fallback:
            if not x.startswith("https://" if mc.mode == "temp_mail" else ("https://", "http://")):
                raise ScopeError("temp_mail_fallback entries must be https base URLs")
    if ta.create_allowed and mc.mode == "none":
        raise ScopeError("test_accounts.create_allowed is true but email.mode is none; pick platform_alias or "
                         "temp_mail, whichever the program's rules allow")
    ta.email = mc
    return ta


def _approval(obj) -> ApprovalPolicy:
    if obj is None:
        return ApprovalPolicy()
    if not isinstance(obj, dict) or set(obj) - {"timeout_seconds", "auto_approve", "writes"}:
        raise ScopeError("approval takes timeout_seconds, auto_approve and writes")
    pol = ApprovalPolicy(timeout_seconds=int(obj.get("timeout_seconds", 600)),
                         writes=str(obj.get("writes", "own_objects")))
    if pol.writes not in ("own_objects", "ask"):
        raise ScopeError("approval.writes must be own_objects (no prompts; EVA's own accounts only) or ask")
    if not 10 <= pol.timeout_seconds <= 3600:
        raise ScopeError("approval.timeout_seconds must be between 10 and 3600")
    for e in obj.get("auto_approve") or []:
        if not isinstance(e, dict) or set(e) - {"method", "path", "max_uses"} or not {"method", "path"} <= set(e):
            raise ScopeError("auto_approve entries take method, path and optional max_uses")
        m = str(e["method"]).upper()
        if m == "DELETE":
            raise ScopeError("DELETE is never auto-approved; it always asks you, one request at a time")
        if m not in ("POST", "PUT", "PATCH"):
            raise ScopeError("auto_approve covers POST, PUT or PATCH only")
        if not str(e["path"]).startswith("/") or "*" in str(e["path"])[:-1]:
            raise ScopeError("auto_approve path must start with / and may only end in *")
        n = int(e.get("max_uses", 5))
        if not 1 <= n <= 100:
            raise ScopeError("auto_approve max_uses must be between 1 and 100")
        pol.auto_approve.append(AutoApprove(m, str(e["path"]), n))
    return pol


def load_scope(path: str) -> Scope:
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except FileNotFoundError as exc:
        raise ScopeError(f"scope file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ScopeError(f"scope.yaml is not valid YAML: {exc}") from exc
    return parse_scope(data)
