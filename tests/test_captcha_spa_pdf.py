"""Tests for CAPTCHA preprocessing/retry pipeline, SPA JS route extraction, PyMuPDF parser, and CLI."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import pymupdf as fitz
import pytest
from PIL import Image, ImageDraw

from govguard.captcha import (
    CallableSolverBackend,
    CaptchaPipeline,
    CaptchaResult,
    preprocess_captcha_image,
)
from govguard.cli import main
from govguard.pdf_parser import parse_court_order_pdf
from govguard.spa_inspector import inspect_spa_bundle


def _make_noisy_captcha_png() -> bytes:
    img = Image.new("RGB", (120, 40), color=(235, 235, 235))
    draw = ImageDraw.Draw(img)
    draw.line([(0, 20), (120, 22)], fill=(180, 180, 180), width=1)
    draw.text((15, 12), "X9P4", fill=(20, 20, 20))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_captcha_preprocessing_and_confidence_retry_budget() -> None:
    raw = _make_noisy_captcha_png()
    cleaned = preprocess_captcha_image(raw, threshold=140)
    with Image.open(io.BytesIO(cleaned)) as out_img:
        assert out_img.mode == "L"
        assert out_img.size == (120, 40)

    attempts = {"n": 0}

    def solver_fn(_png: bytes) -> CaptchaResult:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return CaptchaResult(text="X9P?", confidence=0.45, backend="test")
        return CaptchaResult(text="X9P4", confidence=0.92, backend="test")

    pipeline = CaptchaPipeline(
        CallableSolverBackend(solver_fn),
        min_confidence=0.75,
        max_attempts=3,
    )
    res = pipeline.solve_with_retry(_make_noisy_captcha_png)
    assert res.text == "X9P4"
    assert attempts["n"] == 2

    # Exhausting retry budget raises cleanly
    failing_pipeline = CaptchaPipeline(
        CallableSolverBackend(lambda _: CaptchaResult(text="", confidence=0.1, backend="test")),
        min_confidence=0.8,
        max_attempts=2,
    )
    with pytest.raises(RuntimeError, match="exhausted 2 attempts"):
        failing_pipeline.solve_with_retry(_make_noisy_captcha_png)


def test_spa_inspector_extracts_routes_headers_and_crypto_signals() -> None:
    minified_js = """
    const API_BASE="https://efiling.tribunal.gov.in";
    fetch("/services/api/auth/otp",{headers:{"X-CSRF-Token":t,"X-App-Key":k}});
    axios.post("/api/v2/cases/search", CryptoJS.AES.encrypt(p, key));
    if(window.turnstile){renderChallenge();}
    """
    report = inspect_spa_bundle(minified_js)
    assert "https://efiling.tribunal.gov.in" in report.base_urls
    assert "/services/api/auth/otp" in report.discovered_paths
    assert "/api/v2/cases/search" in report.discovered_paths
    assert "X-CSRF-Token" in report.custom_headers
    assert "X-App-Key" in report.custom_headers
    assert any("CryptoJS.AES" in s for s in report.client_crypto_and_antibot_signals)
    assert any("Turnstile" in s for s in report.client_crypto_and_antibot_signals)


def test_pymupdf_court_order_parser_extracts_fields_and_flags_scanned_pdfs(tmp_path: Path) -> None:
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72),
        "HIGH COURT OF DELHI\n"
        "W.P.(C) 4120/2026 | CNR: DLHC010012342026\n"
        "Order Date: 07-12-2026\n"
        "Next Date of Hearing: 18-01-2027\n"
        "Disposition: Adjourned\n",
    )
    pdf_bytes = doc.tobytes()
    doc.close()

    meta = parse_court_order_pdf(base64_pdf=base64.b64encode(pdf_bytes).decode("ascii"))
    assert meta.page_count == 1
    assert meta.cnr == "DLHC010012342026"
    assert meta.case_number == "W.P.(C) 4120/2026"
    assert meta.order_date == "07-12-2026"
    assert meta.next_hearing_date == "18-01-2027"
    assert meta.disposition == "Adjourned"
    assert meta.is_scanned_image_only is False

    # Blank/scanned PDF must NOT invent fields — leaves them None and emits warning
    blank_doc = fitz.open()
    blank_doc.new_page()
    blank_bytes = blank_doc.tobytes()
    blank_doc.close()
    blank_meta = parse_court_order_pdf(blank_bytes)
    assert blank_meta.is_scanned_image_only is True
    assert blank_meta.cnr is None
    assert blank_meta.next_hearing_date is None
    assert blank_meta.warnings

    # CLI smoke test
    pdf_file = tmp_path / "order.pdf"
    pdf_file.write_bytes(pdf_bytes)
    assert main(["parse-pdf", str(pdf_file)]) == 0
