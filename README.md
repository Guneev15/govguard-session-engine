# govguard-session-engine

Resilient reverse-engineering and diagnostics toolkit for quirky Indian gov-tech portals (eCourts, GST, tribunals):

1. **403 / WAF vs. Code-Bug Diagnostics (`diagnose_http_failure`)**:
   - Answers *"why did this request work in Chrome DevTools but return 403 from Python?"*
   - Distinguishes missing `Origin`/`Referer`/CSRF/User-Agent bugs (`CODE_HEADER_OR_CSRF_BUG`) and Python `requests` JA3/TLS rejections (`TLS_FINGERPRINT_MISMATCH`) from Cloudflare/Akamai IP reputation blocks (`IP_REPUTATION_OR_WAF_BLOCK`, `fix_is_different_ip=True`) so engineers know **when the fix is a different egress IP rather than more code**.
2. **Chrome TLS-Impersonated Session Engine (`ResilientPortalSession`)**:
   - Built on `curl_cffi` (`impersonate="chrome"`) with automatic `Origin`/`Referer` propagation, rotating anti-bot token refresh hooks on `401`/CSRF expiry for idempotent calls, and zero blind retries on WAF IP blocks or mutations.
3. **Pluggable CAPTCHA Pipeline (`CaptchaPipeline`)**:
   - Pillow image denoising & thresholding + pluggable backends (`DdddocrSolverBackend`, `HttpSolverServiceBackend`, `CallableSolverBackend`) with confidence thresholding and bounded retry budgets.
4. **SPA Bundle Route & Crypto Inspector (`inspect_spa_bundle`)**:
   - Scans minified Angular/React/Vue frontend JS bundles to surface hidden `/api/*` or `/services/*` routes, required `X-*` custom headers, and client-side encryption (`CryptoJS.AES`, `JSEncrypt`) or anti-bot widgets (`turnstile`, `grecaptcha`).
5. **Honest `PyMuPDF` Court-Order Parser (`parse_court_order_pdf`)**:
   - Extracts CNR numbers, case numbers, dates, and dispositions from binary or base64 PDFs while leaving unparsed fields `None` and flagging 0-text scanned PDFs for OCR.

## Running Tests

```bash
pip install -e ".[dev]"
pytest -v
ruff check src tests
```
