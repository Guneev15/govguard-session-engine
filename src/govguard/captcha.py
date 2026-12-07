"""Pluggable gov-portal CAPTCHA preprocessing and solver pipeline (ddddocr / HTTP solver / callback)."""

from __future__ import annotations

import base64
import io
from collections.abc import Callable
from typing import Protocol

import requests
from PIL import Image, ImageFilter, ImageOps
from pydantic import BaseModel


class CaptchaResult(BaseModel):
    """Structured result from a CAPTCHA solver backend."""

    text: str
    confidence: float
    backend: str


class CaptchaBackend(Protocol):
    """Protocol implemented by OCR and external solver backends."""

    name: str

    def solve(self, png_bytes: bytes) -> CaptchaResult:
        """Attempt to solve preprocessed CAPTCHA image bytes."""


def preprocess_captcha_image(raw_bytes: bytes, *, threshold: int = 140) -> bytes:
    """Convert noisy portal CAPTCHAs to clean high-contrast grayscale PNGs using Pillow."""
    with Image.open(io.BytesIO(raw_bytes)) as img:
        gray = ImageOps.grayscale(img)
        denoised = gray.filter(ImageFilter.MedianFilter(size=3))
        binary = denoised.point(lambda p: 255 if p > threshold else 0, mode="1").convert("L")
        buf = io.BytesIO()
        binary.save(buf, format="PNG")
        return buf.getvalue()


class DdddocrSolverBackend:
    """Adapter for `ddddocr` when installed (`pip install govguard-session-engine[ocr]`)."""

    name = "ddddocr"

    def __init__(self) -> None:
        try:
            import ddddocr  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "ddddocr is not installed. Install with `pip install 'govguard-session-engine[ocr]'` "
                "or use HttpSolverServiceBackend."
            ) from exc
        self._ocr = ddddocr.DdddOcr(show_ad=False)

    def solve(self, png_bytes: bytes) -> CaptchaResult:
        text = str(self._ocr.classification(png_bytes)).strip()
        return CaptchaResult(text=text, confidence=0.85 if text else 0.0, backend=self.name)


class HttpSolverServiceBackend:
    """Calls a remote CAPTCHA solver HTTP API using base64-encoded PNG bytes."""

    name = "http_solver_service"

    def __init__(
        self,
        endpoint_url: str,
        api_key: str,
        *,
        timeout_seconds: float = 10.0,
        session: requests.Session | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.session = session or requests.Session()

    def solve(self, png_bytes: bytes) -> CaptchaResult:
        b64 = base64.b64encode(png_bytes).decode("ascii")
        resp = self.session.post(
            self.endpoint_url,
            json={"image_base64": b64},
            headers={"X-API-Key": self.api_key},
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        data = resp.json()
        return CaptchaResult(
            text=str(data.get("text", "")).strip(),
            confidence=float(data.get("confidence", 0.0)),
            backend=self.name,
        )


class CallableSolverBackend:
    """Wraps a deterministic test callable or human-in-the-loop prompt."""

    name = "callable"

    def __init__(self, fn: Callable[[bytes], CaptchaResult]) -> None:
        self._fn = fn

    def solve(self, png_bytes: bytes) -> CaptchaResult:
        return self._fn(png_bytes)


class CaptchaPipeline:
    """Preprocesses CAPTCHA images and enforces confidence threshold + bounded retry budget."""

    def __init__(
        self,
        backend: CaptchaBackend,
        *,
        min_confidence: float = 0.7,
        max_attempts: int = 3,
        preprocess: bool = True,
    ) -> None:
        self.backend = backend
        self.min_confidence = min_confidence
        self.max_attempts = max_attempts
        self.preprocess = preprocess

    def solve_with_retry(self, fetch_captcha_fn: Callable[[], bytes]) -> CaptchaResult:
        last_error = "No attempts made"
        for attempt in range(1, self.max_attempts + 1):
            raw_bytes = fetch_captcha_fn()
            img_bytes = preprocess_captcha_image(raw_bytes) if self.preprocess else raw_bytes
            result = self.backend.solve(img_bytes)
            if result.text and result.confidence >= self.min_confidence:
                return result
            last_error = (
                f"Attempt {attempt}: low confidence ({result.confidence:.2f} < {self.min_confidence:.2f}) "
                f"or empty OCR output"
            )
        raise RuntimeError(f"CAPTCHA pipeline exhausted {self.max_attempts} attempts: {last_error}")
