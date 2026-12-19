# headercheck

![tests](https://github.com/DaLvEn-Al-Qahtani/headercheck/actions/workflows/tests.yml/badge.svg)

A fast, dependency-free CLI that audits a website's **HTTP security headers**, explains every problem it finds, tells you exactly how to fix it, and gives the site a grade from **A+** to **F**.

> Only scan websites you own or are authorised to test. headercheck sends one ordinary `GET` request per target.

## Features

| Check | What it looks for |
|---|---|
| **Transport / HSTS** | Plain HTTP, missing `Strict-Transport-Security`, short `max-age`, missing `includeSubDomains` |
| **Content-Security-Policy** | Missing or report-only CSP, `'unsafe-inline'` (unless nonces/hashes are used), `'unsafe-eval'`, wildcard / `https:` / `data:` script sources, missing `object-src 'none'` and `base-uri` |
| **Clickjacking** | CSP `frame-ancestors` or `X-Frame-Options`; flags obsolete `ALLOW-FROM` |
| **MIME sniffing** | `X-Content-Type-Options: nosniff` |
| **Referrer-Policy** | Missing, or leaky values such as `unsafe-url` |
| **Permissions-Policy** | Missing, or only the deprecated `Feature-Policy` |
| **Cross-Origin-Opener-Policy** | Isolation against XS-Leaks (informational) |
| **Legacy headers** | `X-XSS-Protection: 1` (the removed XSS auditor) |
| **Information disclosure** | Version numbers in `Server`, `X-Powered-By`, `X-AspNet-Version` |
| **Cookies** | Missing `Secure`, `HttpOnly`, `SameSite`; `SameSite=None` without `Secure` |
| **CORS** | `Access-Control-Allow-Origin: *` combined with credentials |

Scoring: every finding deducts points (high 20, medium 10, low 5, info 0) from 100.
`100 = A+`, `≥90 A`, `≥80 B`, `≥70 C`, `≥60 D`, otherwise `F`.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/headercheck
# optional, recommended on Windows: use the OS certificate store
pip install "headercheck[truststore] @ git+https://github.com/DaLvEn-Al-Qahtani/headercheck"
```

Or run it straight from a clone with `python -m headercheck`. Requires Python 3.10+ and nothing else.

## Usage

```bash
headercheck example.com
headercheck https://mysite.com https://api.mysite.com --hide-passed
headercheck mysite.com --json > report.json
```

Example output:

```
https://example.com (200)
  Grade F   Score 35/100

  [HIGH  ] Strict-Transport-Security is missing
           Browsers may still connect over HTTP, allowing SSL-stripping attacks.
           -> Add: Strict-Transport-Security: max-age=31536000; includeSubDomains
  [HIGH  ] Content-Security-Policy is missing
           Without a CSP, any injected script (XSS) runs with full page privileges.
           -> Start with: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'
  [MEDIUM] Page can be framed by any site (clickjacking)
  ...
```

### Offline analysis

Analyse headers you already captured, for example from an internal site:

```bash
curl -sIL https://intranet.local > headers.txt
headercheck --raw headers.txt
curl -sI https://mysite.com | headercheck --raw -
```

### Use it in CI

`--fail-under SCORE` exits with code `2` when any target scores below the threshold, so a pipeline can block deployments that drop security headers:

```yaml
- run: pip install git+https://github.com/DaLvEn-Al-Qahtani/headercheck
- run: headercheck https://staging.mysite.com --fail-under 80
```

### Options

| Option | Description |
|---|---|
| `--json` | Machine-readable output |
| `--hide-passed` | Show only problems |
| `--raw FILE` | Analyse saved headers (`-` for stdin) |
| `--http` | Treat `--raw` input as plain HTTP |
| `--fail-under SCORE` | Exit code 2 if any score is below `SCORE` |
| `--timeout SECONDS` | Request timeout (default 10) |
| `-k, --insecure` | Skip TLS certificate verification |
| `--no-color` | Disable colours (also honours `NO_COLOR`) |

Exit codes: `0` OK, `1` a target could not be fetched, `2` a score was below `--fail-under`.

## Development

```bash
python -m unittest discover -s tests -v
```

---

## بالعربي

**headercheck** أداة سطر أوامر تفحص **الترويسات الأمنية (Security Headers)** لأي موقع، وتشرح كل مشكلة وطريقة حلها، وتعطي الموقع تقييم من **A+** إلى **F**.

- تفحص HSTS وCSP والحماية من Clickjacking وإعدادات الكوكيز وCORS وتسريب أرقام الإصدارات، وغيرها.
- ما تحتاج أي مكتبات خارجية، بس Python 3.10 أو أحدث.
- تقدر تحلل ترويسات محفوظة بدون اتصال (`--raw`)، وتستخدمها في CI عشان توقف النشر إذا نزل التقييم (`--fail-under`).

```bash
python -m headercheck example.com
```

> استخدمها فقط على مواقعك أو المواقع المصرّح لك باختبارها.

## License

MIT
