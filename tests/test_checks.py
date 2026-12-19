import io
import json
import unittest
from contextlib import redirect_stdout

from headercheck.checks import Headers, check_cookies, check_cors, check_csp, check_transport, parse_csp
from headercheck.cli import main
from headercheck.scanner import analyze, grade_for, parse_raw_headers

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("Content-Security-Policy",
     "default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; "
     "base-uri 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
]


def severities(findings):
    return [f.severity for f in findings]


class HeadersTest(unittest.TestCase):
    def test_case_insensitive_and_multi_value(self):
        h = Headers([("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("X-Test", "x")])
        self.assertEqual(h.get("x-test"), "x")
        self.assertEqual(h.get_all("SET-COOKIE"), ["a=1", "b=2"])
        self.assertNotIn("missing", h)


class ReportTest(unittest.TestCase):
    def test_good_site_gets_a_plus(self):
        report = analyze(Headers(GOOD_HEADERS), "https://example.com")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertTrue(all(f.severity in ("pass", "info") for f in report.findings))

    def test_bare_site_fails(self):
        report = analyze(Headers([]), "https://example.com")
        self.assertEqual(report.grade, "F")
        self.assertIn("high", severities(report.findings))

    def test_findings_sorted_by_severity(self):
        report = analyze(Headers([]), "https://example.com")
        order = ["high", "medium", "low", "info", "pass"]
        idx = [order.index(s) for s in severities(report.findings)]
        self.assertEqual(idx, sorted(idx))

    def test_grades(self):
        self.assertEqual(grade_for(100), "A+")
        self.assertEqual(grade_for(95), "A")
        self.assertEqual(grade_for(80), "B")
        self.assertEqual(grade_for(10), "F")


class TransportTest(unittest.TestCase):
    def test_plain_http_is_high(self):
        self.assertEqual(severities(check_transport(Headers([]), is_https=False)), ["high"])

    def test_short_hsts(self):
        f = check_transport(Headers([("Strict-Transport-Security", "max-age=3600")]), True)
        self.assertIn("medium", severities(f))

    def test_hsts_zero_is_high(self):
        f = check_transport(Headers([("Strict-Transport-Security", "max-age=0")]), True)
        self.assertEqual(severities(f), ["high"])


class CspTest(unittest.TestCase):
    def test_parse(self):
        p = parse_csp(["default-src 'self'; Script-Src 'self' https://cdn.example; ;"])
        self.assertEqual(p["script-src"], ["'self'", "https://cdn.example"])
        self.assertEqual(p["default-src"], ["'self'"])

    def test_first_directive_wins(self):
        p = parse_csp(["script-src 'self'; script-src *"])
        self.assertEqual(p["script-src"], ["'self'"])

    def test_unsafe_inline_flagged(self):
        f = check_csp(Headers([("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")]))
        self.assertTrue(any("unsafe-inline" in x.title for x in f))

    def test_unsafe_inline_ignored_with_nonce(self):
        f = check_csp(Headers([("Content-Security-Policy",
                                "script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'")]))
        self.assertFalse(any("unsafe-inline" in x.title for x in f))

    def test_wildcard_flagged(self):
        f = check_csp(Headers([("Content-Security-Policy", "script-src *")]))
        self.assertTrue(any("broad" in x.title for x in f))

    def test_report_only(self):
        f = check_csp(Headers([("Content-Security-Policy-Report-Only", "default-src 'self'")]))
        self.assertEqual(severities(f), ["medium"])


class CookieTest(unittest.TestCase):
    def test_insecure_cookie(self):
        f = check_cookies(Headers([("Set-Cookie", "id=1; Path=/")]), is_https=True)
        self.assertEqual(f[0].severity, "medium")
        self.assertIn("missing Secure", f[0].detail)

    def test_samesite_none_without_secure(self):
        f = check_cookies(Headers([("Set-Cookie", "id=1; HttpOnly; SameSite=None")]), is_https=False)
        self.assertEqual(f[0].severity, "medium")

    def test_good_cookie(self):
        f = check_cookies(Headers([("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Strict")]), True)
        self.assertEqual(f, [])


class CorsTest(unittest.TestCase):
    def test_wildcard_with_credentials(self):
        f = check_cors(Headers([("Access-Control-Allow-Origin", "*"),
                                ("Access-Control-Allow-Credentials", "true")]))
        self.assertEqual(severities(f), ["high"])


class RawParsingTest(unittest.TestCase):
    def test_uses_last_response(self):
        raw = ("HTTP/1.1 301 Moved Permanently\r\nLocation: https://x\r\nServer: old\r\n\r\n"
               "HTTP/2 200\r\nserver: nginx\r\nx-content-type-options: nosniff\r\n")
        h = parse_raw_headers(raw)
        self.assertEqual(h.get("Server"), "nginx")
        self.assertIsNone(h.get("Location"))


class CliTest(unittest.TestCase):
    def test_raw_json(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("HTTP/2 200\nx-powered-by: PHP/8.1.2\n")
            path = fh.name
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["--raw", path, "--json", "--fail-under", "50"])
            data = json.loads(out.getvalue())
            self.assertEqual(code, 2)
            self.assertEqual(data[0]["grade"], "F")
            self.assertTrue(any(f["check"] == "disclosure" for f in data[0]["findings"]))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
