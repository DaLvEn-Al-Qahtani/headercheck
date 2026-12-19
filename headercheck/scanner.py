"""Fetching headers, scoring and building reports."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import List, Optional
from urllib.parse import urlparse

from . import __version__
from .checks import SEVERITY_WEIGHTS, Finding, Headers, run_all_checks

USER_AGENT = f"headercheck/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/headercheck)"


@dataclass
class Report:
    url: str
    status: Optional[int]
    score: int
    grade: str
    findings: List[Finding] = field(default_factory=list)
    headers: List[tuple] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["headers"] = [{"name": k, "value": v} for k, v in self.headers]
        return data


def compute_score(findings: List[Finding]) -> int:
    penalty = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    return max(0, 100 - penalty)


def grade_for(score: int) -> str:
    if score >= 100:
        return "A+"
    for limit, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= limit:
            return letter
    return "F"


def analyze(headers: Headers, url: str, status: Optional[int] = None) -> Report:
    is_https = urlparse(url).scheme.lower() == "https"
    findings = run_all_checks(headers, is_https)
    score = compute_score(findings)
    return Report(url, status, score, grade_for(score), findings, headers.items())


def normalize_url(target: str) -> str:
    if "://" not in target:
        target = "https://" + target
    return target


def _ssl_context() -> ssl.SSLContext:
    """Prefer the OS certificate verifier (via the optional ``truststore``
    package), which fixes missing-intermediate errors common on Windows."""
    try:
        import truststore  # type: ignore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return ssl.create_default_context()


def fetch(url: str, timeout: float = 10.0, insecure: bool = False):
    """GET ``url`` (following redirects) and return (final_url, status, Headers)."""
    context = _ssl_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        # 4xx/5xx responses still carry headers worth checking.
        response = err
    with response:
        return response.geturl(), response.status, Headers(response.headers.items())


def scan_url(target: str, timeout: float = 10.0, insecure: bool = False) -> Report:
    final_url, status, headers = fetch(normalize_url(target), timeout, insecure)
    return analyze(headers, final_url, status)


def parse_raw_headers(text: str) -> Headers:
    """Parse raw headers such as ``curl -sI`` output.

    When several responses are present (``curl -sIL``), only the last one is used.
    """
    items: List[tuple] = []
    for line in text.splitlines():
        line = line.rstrip("\r")
        if line.upper().startswith("HTTP/"):
            items = []  # a new response starts
            continue
        if ":" not in line or line.startswith((" ", "\t")):
            continue
        name, _, value = line.partition(":")
        items.append((name, value))
    return Headers(items)
