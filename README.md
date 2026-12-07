# govguard-session-engine

> Resilient reverse-engineering and diagnostics toolkit for quirky Indian gov-tech portals (`eCourts`, `GST`, tribunals): **403/WAF vs. code-bug triage**, **`curl_cffi` Chrome TLS impersonation**, **pluggable CAPTCHA pipeline**, **SPA JS route extraction**, and **honest `PyMuPDF` court-order parsing**.

[![CI](https://github.com/Guneev15/govguard-session-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Guneev15/govguard-session-engine/actions/workflows/ci.yml)

---

## Problem Statement

When reverse-engineering Indian government portals, a script that replays an XHR call from Chrome DevTools often fails with `403 Forbidden`, `401 Session Expired`, or unreadable CAPTCHAs. Engineers waste hours tweaking headers when the real problem is an **IP/WAF reputation block**—or blame the network when the real bug is a **missing `Origin`/`Referer` header** or **Python `requests` TLS JA3 mismatch**.

`govguard-session-engine` provides structured diagnostics, browser-impersonated session management, frontend SPA bundle inspection, CAPTCHA preprocessing, and strict PDF parsing in one clean Python package.

---

## Architecture

```mermaid
flowchart LR
    Session["ResilientPortalSession\n(curl_cffi Chrome TLS + Referer hygiene)"] -->|HTTP 401/403/429| Triage["diagnose_http_failure()\nCode Bug vs. TLS vs. WAF/IP"]
    Triage -->|Session/CSRF expired| Refresh["Bounded Token Refresh Hook\n(Idempotent calls only)"]
    Triage -->|fix_is_different_ip=True| Alert["Stop retrying; rotate egress IP"]
    SPA["Minified SPA JS Bundle"] --> Inspector["inspect_spa_bundle()\nRoutes + X-* Headers + Crypto hints"]
    RawPNG["Portal CAPTCHA PNG"] --> Captcha["CaptchaPipeline\nPillow denoise + Pluggable OCR/HTTP solver"]
    PDF["Court Order PDF / Base64"] --> PdfParser["parse_court_order_pdf()\nPyMuPDF (returns None if unparsed)"]
```

---

## Key Capabilities

1. **403 / WAF vs. Code-Bug Diagnostics (`diagnostics.py`)**:
   - Classifies failures into `CODE_HEADER_OR_CSRF_BUG`, `TLS_FINGERPRINT_MISMATCH`, `IP_REPUTATION_OR_WAF_BLOCK` (`fix_is_different_ip=True`), `SESSION_OR_TOKEN_EXPIRED`, or `CAPTCHA_CHALLENGE_REQUIRED`.
   - Explicitly flags when **changing egress IP** is the fix instead of writing more code.
2. **Chrome TLS-Impersonated Session Engine (`session_engine.py`)**:
   - Uses `curl_cffi` (`impersonate="chrome"`) with automatic `Origin`/`Referer` propagation, rotating anti-bot token refresh hooks on `401`/CSRF expiry for idempotent calls, and **never** blindly retries WAF IP blocks or mutating requests.
3. **Pluggable CAPTCHA Solver Pipeline (`captcha.py`)**:
   - Pillow grayscale denoising & thresholding (`preprocess_captcha_image`) + pluggable backends (`DdddocrSolverBackend`, `HttpSolverServiceBackend`, `CallableSolverBackend`) with confidence thresholds and bounded retry budgets.
4. **SPA Bundle Route & Crypto Inspector (`spa_inspector.py`)**:
   - Scans minified Angular/React/Vue frontend JS chunks to extract hidden `/api/*` or `/services/*` endpoints, custom `X-*` headers, and client-side crypto/anti-bot signals (`CryptoJS.AES`, `JSEncrypt`, `turnstile`, `grecaptcha`).
5. **Honest `PyMuPDF` Court-Order Parser (`pdf_parser.py`)**:
   - Extracts CNR numbers, case numbers, order dates, hearing dates, and dispositions from binary or base64 PDFs while leaving unparsed fields `None` and flagging 0-text scanned PDFs as requiring OCR.

---

## Repository Structure

```text
govguard-session-engine/
├── .github/workflows/ci.yml        # Ruff lint + pytest across Python 3.10, 3.11, 3.12
├── examples/demo.py                # Self-contained demo of triage, CAPTCHA, SPA & PDF tools
├── src/govguard/
│   ├── diagnostics.py              # 403/WAF vs code-bug classifier
│   ├── session_engine.py           # curl_cffi Chrome TLS session + bounded token refresh
│   ├── captcha.py                  # Pillow preprocessing + pluggable ddddocr/HTTP solver pipeline
│   ├── spa_inspector.py            # Minified SPA JS route, header & crypto/anti-bot extractor
│   ├── pdf_parser.py               # PyMuPDF court-order parser (zero field fabrication)
│   └── cli.py                      # `govguard inspect-spa` and `govguard parse-pdf`
└── tests/
    ├── test_diagnostics_and_session.py
    └── test_captcha_spa_pdf.py
```

---

## Quickstart & Testing

```bash
pip install -e ".[dev]"

# Run the live demo (403/WAF triage, CAPTCHA pipeline, SPA extractor, PyMuPDF parser)
python examples/demo.py

# CLI tools
govguard inspect-spa path/to/main.chunk.js
govguard parse-pdf path/to/court_order.pdf

# Run tests and linter
pytest -v --cov=govguard
ruff check src tests
```
