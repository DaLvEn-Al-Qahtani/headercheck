"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .scanner import Report, analyze, parse_raw_headers, scan_url

COLORS = {
    "high": "\033[1;31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "pass": "\033[32m",
}
GRADE_COLORS = {"A+": "\033[1;32m", "A": "\033[32m", "B": "\033[32m", "C": "\033[33m",
                "D": "\033[33m", "F": "\033[1;31m"}
RESET = "\033[0m"


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{RESET}" if enabled else text


def render_text(report: Report, color: bool, show_passed: bool = True) -> str:
    status = f" ({report.status})" if report.status else ""
    grade = _paint(f"Grade {report.grade}", GRADE_COLORS.get(report.grade, ""), color)
    lines = [f"{report.url}{status}", f"  {grade}   Score {report.score}/100", ""]
    for f in report.findings:
        if f.severity == "pass" and not show_passed:
            continue
        tag = _paint(f"[{f.severity.upper():6}]", COLORS[f.severity], color)
        lines.append(f"  {tag} {f.title}")
        if f.detail and f.severity != "pass":
            lines.append(f"           {f.detail}")
        if f.recommendation:
            lines.append(f"           -> {f.recommendation}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headercheck",
        description="Audit the HTTP security headers of websites you own or are authorised to test.",
    )
    parser.add_argument("targets", nargs="*", help="URLs or hostnames (https:// is assumed)")
    parser.add_argument("--raw", metavar="FILE", action="append", default=[],
                        help="analyse saved headers (e.g. output of `curl -sI`); '-' reads stdin")
    parser.add_argument("--http", action="store_true",
                        help="treat --raw input as served over plain HTTP (default: HTTPS)")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds")
    parser.add_argument("-k", "--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--hide-passed", action="store_true", help="only show problems")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--fail-under", type=int, metavar="SCORE",
                        help="exit with code 2 if any score is below SCORE (useful in CI)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.targets and not args.raw:
        parser.error("give at least one URL or --raw FILE")

    color = not args.no_color and not args.json and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if color and os.name == "nt":
        os.system("")  # enables ANSI escape sequences in the Windows console

    reports: List[Report] = []
    errors = 0

    for path in args.raw:
        if path == "-":
            text = sys.stdin.read()
            label = "stdin"
        else:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            label = path
        scheme = "http" if args.http else "https"
        report = analyze(parse_raw_headers(text), f"{scheme}://{label}")
        reports.append(report)

    for target in args.targets:
        try:
            reports.append(scan_url(target, args.timeout, args.insecure))
        except Exception as exc:  # network errors, bad URLs, TLS failures...
            errors += 1
            print(f"error: {target}: {exc}", file=sys.stderr)
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                print("hint: run `pip install truststore` to use your OS certificate store, "
                      "or -k to skip verification", file=sys.stderr)

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("\n\n".join(render_text(r, color, not args.hide_passed) for r in reports))

    if args.fail_under is not None and any(r.score < args.fail_under for r in reports):
        return 2
    return 1 if errors else 0
