"""Frontend SPA JavaScript bundle analyzer for discovering hidden XHR endpoints and custom headers."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

_ENDPOINT_RE = re.compile(
    r"""["'`](\/(?:api|services|efiling|ecourtindia_v6|portal|auth|v\d+)\/[A-Za-z0-9_\/\-\.\?\=\&\{\}]+)["'`]"""
)
_FETCH_BASE_RE = re.compile(
    r"""(?:baseURL|API_BASE|apiUrl)\s*[:=]\s*["'`](https?:\/\/[^"'`\s]+)["'`]"""
)
_CUSTOM_HEADER_RE = re.compile(r"""["'`](X-[A-Za-z0-9\-]+|Authorization)["'`]""")
_CRYPTO_SIGNALS = (
    ("CryptoJS.AES", "Client-side AES payload encryption detected (CryptoJS.AES)"),
    ("JSEncrypt", "Client-side RSA key encryption detected (JSEncrypt)"),
    ("subtle.digest", "WebCrypto SHA digest/signing detected (crypto.subtle)"),
    ("grecaptcha", "Google reCAPTCHA widget integration detected"),
    ("turnstile", "Cloudflare Turnstile challenge integration detected"),
)


class SpaInspectionReport(BaseModel):
    """Discovered API routes, custom headers, and client-side crypto/anti-bot signals from JS chunks."""

    base_urls: list[str] = Field(default_factory=list)
    discovered_paths: list[str] = Field(default_factory=list)
    custom_headers: list[str] = Field(default_factory=list)
    client_crypto_and_antibot_signals: list[str] = Field(default_factory=list)


def inspect_spa_bundle(js_source: str) -> SpaInspectionReport:
    """Scan minified SPA JS source code to surface hidden API routes, headers, and encryption hooks."""
    base_urls = sorted(set(_FETCH_BASE_RE.findall(js_source)))
    paths = sorted(set(_ENDPOINT_RE.findall(js_source)))
    headers = sorted(set(_CUSTOM_HEADER_RE.findall(js_source)))
    signals = [desc for marker, desc in _CRYPTO_SIGNALS if marker in js_source]

    return SpaInspectionReport(
        base_urls=base_urls,
        discovered_paths=paths,
        custom_headers=headers,
        client_crypto_and_antibot_signals=signals,
    )
