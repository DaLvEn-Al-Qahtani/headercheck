"""HTTP security header checks.

Every check takes a :class:`Headers` object (plus context) and returns a list of
:class:`Finding` objects. Checks never do network I/O, so they are easy to test.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

SEVERITY_ORDER = ["high", "medium", "low", "info", "pass"]
SEVERITY_WEIGHTS = {"high": 20, "medium": 10, "low": 5, "info": 0, "pass": 0}


@dataclass
class Finding:
    check: str
    severity: str  # high | medium | low | info | pass
    title: str
    detail: str = ""
    recommendation: str = ""


class Headers:
    """Case-insensitive, multi-value HTTP header store."""

    def __init__(self, items: Iterable[Tuple[str, str]]):
        self._items = [(k.strip().lower(), v.strip()) for k, v in items]

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        name = name.lower()
        for key, value in self._items:
            if key == name:
                return value
        return default

    def get_all(self, name: str) -> List[str]:
        name = name.lower()
        return [value for key, value in self._items if key == name]

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None

    def items(self) -> List[Tuple[str, str]]:
        return list(self._items)


# --------------------------------------------------------------------------- #
# Strict-Transport-Security
# --------------------------------------------------------------------------- #
HSTS_MIN_RECOMMENDED = 31536000  # 1 year
HSTS_MIN_ACCEPTABLE = 15768000  # 6 months


def check_transport(headers: Headers, is_https: bool) -> List[Finding]:
    if not is_https:
        return [Finding(
            "transport", "high", "Site is served over plain HTTP",
            "Traffic can be read and modified by anyone on the network path.",
            "Serve the site over HTTPS and redirect all HTTP requests to HTTPS.",
        )]

    value = headers.get("Strict-Transport-Security")
    if value is None:
        return [Finding(
            "hsts", "high", "Strict-Transport-Security is missing",
            "Browsers may still connect over HTTP, allowing SSL-stripping attacks.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )]

    directives = [d.strip().lower() for d in value.split(";") if d.strip()]
    max_age = None
    for d in directives:
        m = re.fullmatch(r'max-age\s*=\s*"?(\d+)"?', d)
        if m:
            max_age = int(m.group(1))
    if max_age is None or max_age == 0:
        return [Finding(
            "hsts", "high", "Strict-Transport-Security has no usable max-age",
            f"Header value: {value}",
            "Set max-age to at least 31536000 (1 year).",
        )]

    findings: List[Finding] = []
    if max_age < HSTS_MIN_ACCEPTABLE:
        findings.append(Finding(
            "hsts", "medium", "HSTS max-age is very short",
            f"max-age={max_age} seconds (under 6 months).",
            "Raise max-age to at least 31536000 (1 year).",
        ))
    elif max_age < HSTS_MIN_RECOMMENDED:
        findings.append(Finding(
            "hsts", "low", "HSTS max-age is below one year",
            f"max-age={max_age} seconds.",
            "Raise max-age to 31536000 (1 year) or more.",
        ))
    else:
        findings.append(Finding("hsts", "pass", "Strict-Transport-Security is set", value))

    if "includesubdomains" not in directives:
        findings.append(Finding(
            "hsts", "info", "HSTS does not cover subdomains",
            "includeSubDomains is not set.",
            "Add includeSubDomains once every subdomain supports HTTPS.",
        ))
    return findings


# --------------------------------------------------------------------------- #
# Content-Security-Policy
# --------------------------------------------------------------------------- #
def parse_csp(values: Iterable[str]) -> Dict[str, List[str]]:
    """Parse one or more CSP header values into {directive: [sources]}.

    Directive names and source keywords are lower-cased. If a directive is
    repeated, the first occurrence wins (as browsers do within one policy).
    """
    policy: Dict[str, List[str]] = {}
    for value in values:
        for part in value.split(";"):
            tokens = part.strip().split()
            if not tokens:
                continue
            name = tokens[0].lower()
            if name not in policy:
                policy[name] = [t.lower() for t in tokens[1:]]
    return policy


_NONCE_OR_HASH = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
_BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


def _has_nonce_or_hash(sources: List[str]) -> bool:
    return any(s.startswith(_NONCE_OR_HASH) for s in sources)


def check_csp(headers: Headers) -> List[Finding]:
    values = headers.get_all("Content-Security-Policy")
    if not values:
        if headers.get_all("Content-Security-Policy-Report-Only"):
            return [Finding(
                "csp", "medium", "Content-Security-Policy is report-only",
                "A Report-Only policy is monitored but never enforced.",
                "Move the policy to the enforcing Content-Security-Policy header once it is tuned.",
            )]
        return [Finding(
            "csp", "high", "Content-Security-Policy is missing",
            "Without a CSP, any injected script (XSS) runs with full page privileges.",
            "Start with: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'",
        )]

    policy = parse_csp(values)
    findings: List[Finding] = []

    script_sources = policy.get("script-src", policy.get("default-src"))
    if script_sources is None:
        findings.append(Finding(
            "csp", "medium", "CSP does not restrict scripts",
            "Neither script-src nor default-src is defined.",
            "Add a script-src (or default-src) directive.",
        ))
    else:
        strict_dynamic = "'strict-dynamic'" in script_sources
        nonce_or_hash = _has_nonce_or_hash(script_sources)
        if "'unsafe-inline'" in script_sources and not nonce_or_hash:
            findings.append(Finding(
                "csp", "medium", "CSP allows inline scripts ('unsafe-inline')",
                "Inline scripts are the most common XSS payload; this largely disables CSP's XSS protection.",
                "Replace 'unsafe-inline' with nonces or hashes for the scripts you need.",
            ))
        if "'unsafe-eval'" in script_sources:
            findings.append(Finding(
                "csp", "medium", "CSP allows eval() ('unsafe-eval')",
                "String-to-code functions such as eval() and new Function() are permitted.",
                "Remove 'unsafe-eval' and refactor code that relies on eval().",
            ))
        broad = sorted(_BROAD_SOURCES.intersection(script_sources))
        if broad and not strict_dynamic:
            findings.append(Finding(
                "csp", "medium", "CSP allows scripts from overly broad sources",
                "script sources include: " + " ".join(broad),
                "List specific origins, or use nonces with 'strict-dynamic'.",
            ))

    object_sources = policy.get("object-src", policy.get("default-src"))
    if object_sources != ["'none'"]:
        findings.append(Finding(
            "csp", "low", "CSP does not block plugins (object-src)",
            "object-src is not 'none' (directly or through default-src).",
            "Add: object-src 'none'",
        ))
    if "base-uri" not in policy:
        findings.append(Finding(
            "csp", "low", "CSP does not restrict <base> (base-uri)",
            "An injected <base> tag can redirect relative script URLs.",
            "Add: base-uri 'none' (or 'self').",
        ))

    if not any(f.severity in ("high", "medium") for f in findings):
        findings.insert(0, Finding("csp", "pass", "Content-Security-Policy is set", "; ".join(values)))
    return findings


# --------------------------------------------------------------------------- #
# Clickjacking: frame-ancestors / X-Frame-Options
# --------------------------------------------------------------------------- #
def check_framing(headers: Headers) -> List[Finding]:
    policy = parse_csp(headers.get_all("Content-Security-Policy"))
    if "frame-ancestors" in policy:
        return [Finding("framing", "pass", "Framing is controlled by CSP frame-ancestors",
                        "frame-ancestors " + " ".join(policy["frame-ancestors"]))]

    xfo = headers.get("X-Frame-Options")
    if xfo is None:
        return [Finding(
            "framing", "medium", "Page can be framed by any site (clickjacking)",
            "Neither CSP frame-ancestors nor X-Frame-Options is set.",
            "Add CSP frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).",
        )]
    upper = xfo.strip().upper()
    if upper in ("DENY", "SAMEORIGIN"):
        return [Finding("framing", "pass", "X-Frame-Options is set", xfo)]
    return [Finding(
        "framing", "low", "X-Frame-Options has an unsupported value",
        f"Value: {xfo} (ALLOW-FROM is ignored by modern browsers).",
        "Use CSP frame-ancestors to allow specific origins.",
    )]


# --------------------------------------------------------------------------- #
# Simple headers
# --------------------------------------------------------------------------- #
def check_content_type_options(headers: Headers) -> List[Finding]:
    value = headers.get("X-Content-Type-Options")
    if value and value.strip().lower() == "nosniff":
        return [Finding("nosniff", "pass", "X-Content-Type-Options is nosniff")]
    return [Finding(
        "nosniff", "low", "X-Content-Type-Options is missing or invalid",
        "Browsers may MIME-sniff responses into executable content.",
        "Add: X-Content-Type-Options: nosniff",
    )]


_LEAKY_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}


def check_referrer_policy(headers: Headers) -> List[Finding]:
    value = headers.get("Referrer-Policy")
    if value is None:
        return [Finding(
            "referrer", "low", "Referrer-Policy is missing",
            "The browser default applies, which may differ between browsers.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin",
        )]
    # The last recognised token wins; we approximate by checking the last one.
    last = [t.strip().lower() for t in value.split(",") if t.strip()][-1:]
    if last and last[0] in _LEAKY_REFERRER:
        return [Finding(
            "referrer", "medium", "Referrer-Policy leaks full URLs",
            f"Value: {value}",
            "Use strict-origin-when-cross-origin or no-referrer.",
        )]
    return [Finding("referrer", "pass", "Referrer-Policy is set", value)]


def check_permissions_policy(headers: Headers) -> List[Finding]:
    if headers.get("Permissions-Policy") is not None:
        return [Finding("permissions", "pass", "Permissions-Policy is set")]
    if headers.get("Feature-Policy") is not None:
        return [Finding(
            "permissions", "low", "Only the deprecated Feature-Policy header is set",
            "Feature-Policy was replaced by Permissions-Policy.",
            "Migrate to Permissions-Policy, e.g. camera=(), microphone=(), geolocation=()",
        )]
    return [Finding(
        "permissions", "low", "Permissions-Policy is missing",
        "Embedded content may request powerful browser features.",
        "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    )]


def check_cross_origin_isolation(headers: Headers) -> List[Finding]:
    findings = []
    if headers.get("Cross-Origin-Opener-Policy") is None:
        findings.append(Finding(
            "coop", "info", "Cross-Origin-Opener-Policy is not set",
            "Cross-origin windows can keep a reference to this page (XS-Leaks).",
            "Consider: Cross-Origin-Opener-Policy: same-origin",
        ))
    else:
        findings.append(Finding("coop", "pass", "Cross-Origin-Opener-Policy is set",
                                headers.get("Cross-Origin-Opener-Policy") or ""))
    return findings


def check_xss_protection(headers: Headers) -> List[Finding]:
    value = headers.get("X-XSS-Protection")
    if value is None or value.strip().startswith("0"):
        return []
    return [Finding(
        "x-xss-protection", "low", "Legacy X-XSS-Protection filter is enabled",
        f"Value: {value}. The old XSS auditor could itself be abused and is removed from modern browsers.",
        "Remove the header or set it to 0, and rely on CSP instead.",
    )]


_VERSION_RE = re.compile(r"\d+\.\d+")


def check_information_disclosure(headers: Headers) -> List[Finding]:
    findings = []
    server = headers.get("Server")
    if server and _VERSION_RE.search(server):
        findings.append(Finding(
            "disclosure", "low", "Server header reveals a software version",
            f"Server: {server}",
            "Hide version numbers (e.g. nginx: server_tokens off; Apache: ServerTokens Prod).",
        ))
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        value = headers.get(name)
        if value:
            findings.append(Finding(
                "disclosure", "low", f"{name} header reveals the technology stack",
                f"{name}: {value}",
                f"Remove the {name} header.",
            ))
    return findings


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #
def _parse_set_cookie(value: str) -> Tuple[str, Dict[str, str]]:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attrs: Dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip().lower()
    return name, attrs


def check_cookies(headers: Headers, is_https: bool) -> List[Finding]:
    findings = []
    for raw in headers.get_all("Set-Cookie"):
        name, attrs = _parse_set_cookie(raw)
        problems = []
        severity = "low"
        if is_https and "secure" not in attrs:
            problems.append("missing Secure")
            severity = "medium"
        if "httponly" not in attrs:
            problems.append("missing HttpOnly")
        samesite = attrs.get("samesite")
        if samesite is None:
            problems.append("missing SameSite")
        elif samesite == "none" and "secure" not in attrs:
            problems.append("SameSite=None without Secure (rejected by browsers)")
            severity = "medium"
        if problems:
            findings.append(Finding(
                "cookies", severity, f"Cookie '{name}' has weak attributes",
                ", ".join(problems),
                "Set Secure; HttpOnly; SameSite=Lax (or Strict) unless the cookie must be read by JavaScript.",
            ))
    return findings


# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #
def check_cors(headers: Headers) -> List[Finding]:
    origin = headers.get("Access-Control-Allow-Origin")
    if origin is None:
        return []
    credentials = (headers.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    if credentials and origin.strip() in ("*", "null"):
        return [Finding(
            "cors", "high", "CORS allows credentials for any origin",
            f"Access-Control-Allow-Origin: {origin} with Allow-Credentials: true",
            "Only reflect origins from an explicit allowlist when credentials are allowed.",
        )]
    if origin.strip() == "*":
        return [Finding(
            "cors", "info", "CORS allows any origin to read responses",
            "Access-Control-Allow-Origin: *",
            "Fine for public data; restrict it if responses contain anything private.",
        )]
    return []


def run_all_checks(headers: Headers, is_https: bool) -> List[Finding]:
    findings: List[Finding] = []
    findings += check_transport(headers, is_https)
    findings += check_csp(headers)
    findings += check_framing(headers)
    findings += check_content_type_options(headers)
    findings += check_referrer_policy(headers)
    findings += check_permissions_policy(headers)
    findings += check_cross_origin_isolation(headers)
    findings += check_xss_protection(headers)
    findings += check_information_disclosure(headers)
    findings += check_cookies(headers, is_https)
    findings += check_cors(headers)
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return findings
