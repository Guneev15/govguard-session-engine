"""Diagnose 403/429 failures: distinguish missing headers/CSRF code bugs from TLS or WAF/IP blocks."""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum

from pydantic import BaseModel, Field


class BlockRootCause(str, Enum):
    """Actionable classification telling the engineer whether to fix code, TLS, or egress IP."""

    CODE_HEADER_OR_CSRF_BUG = "code_header_or_csrf_bug"
    TLS_FINGERPRINT_MISMATCH = "tls_fingerprint_mismatch"
    IP_REPUTATION_OR_WAF_BLOCK = "ip_reputation_or_waf_block"
    SESSION_OR_TOKEN_EXPIRED = "session_or_token_expired"
    CAPTCHA_CHALLENGE_REQUIRED = "captcha_challenge_required"
    UNKNOWN = "unknown"


class BlockDiagnosis(BaseModel):
    """Structured triage report for a failed portal HTTP call."""

    status_code: int
    root_cause: BlockRootCause
    fix_is_different_ip: bool
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


def diagnose_http_failure(
    *,
    status_code: int,
    request_headers: Mapping[str, str],
    response_headers: Mapping[str, str],
    response_body: str,
    transport_used: str = "requests",
) -> BlockDiagnosis:
    """Classify why a request that worked in Chrome failed from Python."""
    req_h = {k.lower(): v for k, v in request_headers.items()}
    resp_h = {k.lower(): v for k, v in response_headers.items()}
    body_lower = response_body.lower()
    evidence: list[str] = []
    actions: list[str] = []

    # 1. Explicit code-level hygiene checks (often causes 403 before WAF even triggers)
    ua = req_h.get("user-agent", "")
    if not ua or "python-requests" in ua.lower() or "python-urllib" in ua.lower():
        evidence.append(f"Default Python User-Agent detected: '{ua or '<empty>'}'")
        actions.append("Replay the browser User-Agent and Sec-Fetch-* headers.")

    if "referer" not in req_h and "origin" not in req_h:
        evidence.append("Request lacks both Origin and Referer headers.")
        actions.append("Add Origin and Referer matching the portal page that initiated the XHR.")

    if "csrf" in body_lower or "xsrf" in body_lower or "invalid token" in body_lower:
        evidence.append("Response body references CSRF/XSRF/token validation failure.")
        actions.append("Extract fresh CSRF token from preceding HTML/cookie/header before posting.")
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.CODE_HEADER_OR_CSRF_BUG,
            fix_is_different_ip=False,
            evidence=evidence,
            recommended_actions=actions,
        )

    # 2. Cloudflare / Akamai / WAF IP-level or challenge-level signals
    waf_markers = [
        ("cf-mitigated", "Cloudflare mitigation challenge header present"),
        ("cf-ray", "Response served through Cloudflare edge"),
        ("x-akamai-transformed", "Akamai edge header present"),
        ("x-sucuri-id", "Sucuri WAF header present"),
    ]
    waf_hit = False
    for header_key, note in waf_markers:
        if header_key in resp_h:
            evidence.append(f"{note} ({header_key}={resp_h[header_key]})")
            waf_hit = True

    if any(
        sig in body_lower
        for sig in (
            "attention required! | cloudflare",
            "access denied",
            "akamai",
            "reference #",
            "your ip has been blocked",
            "rate limit exceeded",
        )
    ):
        evidence.append("Response body contains WAF/IP-block or rate-limit signature.")
        waf_hit = True

    if status_code == 429 or (status_code == 403 and waf_hit and not actions):
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.IP_REPUTATION_OR_WAF_BLOCK,
            fix_is_different_ip=True,
            evidence=evidence,
            recommended_actions=[
                "Route traffic through a clean residential/Indian static egress IP or backoff pool; more header tweaks alone will not bypass an IP reputation block."
            ],
        )

    # 3. TLS / JA3 fingerprint mismatch when using standard requests instead of curl_cffi
    if status_code == 403 and transport_used == "requests" and not evidence:
        evidence.append(
            "Headers look browser-like but standard Python requests/urllib3 TLS fingerprint was rejected."
        )
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.TLS_FINGERPRINT_MISMATCH,
            fix_is_different_ip=False,
            evidence=evidence,
            recommended_actions=[
                "Switch transport to curl_cffi with Chrome TLS/HTTP2 impersonation (impersonate='chrome')."
            ],
        )

    if status_code == 403 and evidence:
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.CODE_HEADER_OR_CSRF_BUG,
            fix_is_different_ip=False,
            evidence=evidence,
            recommended_actions=actions,
        )

    if status_code == 401 or "session expired" in body_lower:
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.SESSION_OR_TOKEN_EXPIRED,
            fix_is_different_ip=False,
            evidence=["Portal returned 401 / session expired."],
            recommended_actions=[
                "Trigger session re-authentication hook and refresh cookies/bearer."
            ],
        )

    if "captcha" in body_lower:
        return BlockDiagnosis(
            status_code=status_code,
            root_cause=BlockRootCause.CAPTCHA_CHALLENGE_REQUIRED,
            fix_is_different_ip=False,
            evidence=["Response demands CAPTCHA verification."],
            recommended_actions=[
                "Fetch fresh CAPTCHA challenge and run CaptchaPipeline before retry."
            ],
        )

    return BlockDiagnosis(
        status_code=status_code,
        root_cause=BlockRootCause.UNKNOWN,
        fix_is_different_ip=False,
        evidence=evidence or [f"Unhandled HTTP {status_code}."],
        recommended_actions=actions
        or ["Capture failing vs working HAR side-by-side to diff headers."],
    )
