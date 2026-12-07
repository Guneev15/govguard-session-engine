"""Self-contained live demo for govguard-session-engine."""

from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pymupdf as fitz
from PIL import Image, ImageDraw

from govguard import (
    CallableSolverBackend,
    CaptchaPipeline,
    CaptchaResult,
    diagnose_http_failure,
    inspect_spa_bundle,
    parse_court_order_pdf,
)


def main() -> None:
    # 1. 403 / WAF vs Code-Bug Triage
    code_diag = diagnose_http_failure(
        status_code=403,
        request_headers={"User-Agent": "python-requests/2.32.3"},
        response_headers={},
        response_body="Forbidden",
        transport_used="requests",
    )
    waf_diag = diagnose_http_failure(
        status_code=403,
        request_headers={
            "User-Agent": "Mozilla/5.0 Chrome/130.0",
            "Origin": "https://portal.gov.in",
            "Referer": "https://portal.gov.in/",
        },
        response_headers={"cf-ray": "8f12-BOM", "cf-mitigated": "challenge"},
        response_body="Attention Required! | Cloudflare",
        transport_used="curl_cffi",
    )
    print("Diagnosis 1 (Code bug):", code_diag.model_dump_json(indent=2))
    print("Diagnosis 2 (WAF/IP block):", waf_diag.model_dump_json(indent=2))

    # 2. Captcha Preprocessing + Retry Pipeline
    def make_png() -> bytes:
        im = Image.new("RGB", (100, 36), (240, 240, 240))
        ImageDraw.Draw(im).text((12, 10), "K7M2", (15, 15, 15))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return buf.getvalue()

    cap = CaptchaPipeline(
        CallableSolverBackend(lambda _: CaptchaResult(text="K7M2", confidence=0.95, backend="demo"))
    ).solve_with_retry(make_png)
    print("Captcha Pipeline:", cap.model_dump_json(indent=2))

    # 3. SPA JS Bundle Route & Crypto Extractor
    spa_js = (
        'const API_BASE="https://efiling.ecourts.gov.in"; '
        'fetch("/services/api/auth/otp",{headers:{"X-CSRF-Token":t}}); '
        'if(window.turnstile){}'
    )
    print("SPA Inspection:", inspect_spa_bundle(spa_js).model_dump_json(indent=2))

    # 4. PyMuPDF Court Order Metadata Extractor
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72),
        "HIGH COURT OF DELHI\nW.P.(C) 4120/2026 | CNR: DLHC010012342026\n"
        "Order Date: 07-12-2026\nNext Date of Hearing: 18-01-2027\nDisposition: Adjourned\n",
    )
    pdf_bytes = doc.tobytes()
    doc.close()
    print("Court Order PDF Metadata:", parse_court_order_pdf(pdf_bytes).model_dump_json(indent=2))


if __name__ == "__main__":
    main()
