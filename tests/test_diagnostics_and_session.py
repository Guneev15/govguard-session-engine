"""Tests for 403/WAF vs code-bug diagnostics and ResilientPortalSession token rotation."""

from __future__ import annotations

import secrets
from typing import Any

import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from govguard.diagnostics import BlockRootCause, diagnose_http_failure
from govguard.session_engine import PortalBlockError, ResilientPortalSession


class _FastApiSessionAdapter:
    def __init__(self, client: TestClient) -> None:
        self._client = client

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        kwargs.pop("timeout", None)
        return self._client.request(method, url, **kwargs)


def test_classifies_missing_headers_csrf_tls_and_waf_ip_blocks() -> None:
    # 1. Code bug: default python-requests UA + missing Origin/Referer
    d1 = diagnose_http_failure(
        status_code=403,
        request_headers={"User-Agent": "python-requests/2.32.3"},
        response_headers={},
        response_body="Forbidden",
        transport_used="requests",
    )
    assert d1.root_cause == BlockRootCause.CODE_HEADER_OR_CSRF_BUG
    assert d1.fix_is_different_ip is False

    # 2. TLS JA3 mismatch when browser headers are present but requests transport used
    d2 = diagnose_http_failure(
        status_code=403,
        request_headers={
            "User-Agent": "Mozilla/5.0 Chrome/130.0",
            "Origin": "https://portal.gov.in",
            "Referer": "https://portal.gov.in/login",
        },
        response_headers={},
        response_body="Access forbidden",
        transport_used="requests",
    )
    assert d2.root_cause == BlockRootCause.TLS_FINGERPRINT_MISMATCH
    assert d2.fix_is_different_ip is False

    # 3. IP/WAF block: Cloudflare/Akamai mitigation with browser-like headers -> fix is different IP!
    d3 = diagnose_http_failure(
        status_code=403,
        request_headers={
            "User-Agent": "Mozilla/5.0 Chrome/130.0",
            "Origin": "https://portal.gov.in",
            "Referer": "https://portal.gov.in/login",
        },
        response_headers={"cf-ray": "8f123abc-BOM", "cf-mitigated": "challenge"},
        response_body="Attention Required! | Cloudflare",
        transport_used="curl_cffi",
    )
    assert d3.root_cause == BlockRootCause.IP_REPUTATION_OR_WAF_BLOCK
    assert d3.fix_is_different_ip is True


def test_resilient_session_refreshes_expired_token_but_never_retries_waf_block() -> None:
    app = FastAPI()
    current_token = {"val": "valid_server_token"}

    @app.get("/token")
    def issue_token() -> dict[str, str]:
        fresh = f"tok_{secrets.token_hex(6)}"
        current_token["val"] = fresh
        return {"token": fresh}

    @app.get("/cases")
    def get_cases(x_anti_bot_token: str | None = Header(default=None)) -> dict[str, str]:
        if x_anti_bot_token != current_token["val"]:
            raise HTTPException(status_code=401, detail="Session expired")
        return {"case": "WP/123/2026"}

    @app.get("/waf-blocked")
    def waf_blocked() -> Any:
        raise HTTPException(
            status_code=403,
            detail="Your IP has been blocked",
            headers={"cf-ray": "abc123", "cf-mitigated": "challenge"},
        )

    refresh_calls = {"count": 0}

    def refresh_hook(sess: ResilientPortalSession) -> None:
        refresh_calls["count"] += 1
        tok_resp = sess.session.request("GET", f"{sess.base_url}/token")
        sess.dynamic_headers["X-Anti-Bot-Token"] = tok_resp.json()["token"]

    session = ResilientPortalSession(
        "https://portal.test",
        session=_FastApiSessionAdapter(TestClient(app, base_url="https://portal.test")),
        token_refresh_hook=refresh_hook,
    )
    session.dynamic_headers["X-Anti-Bot-Token"] = "stale_token"

    resp = session.request("GET", "/cases")
    assert resp.json()["case"] == "WP/123/2026"
    assert refresh_calls["count"] == 1

    # WAF IP block must raise PortalBlockError immediately without spinning refresh hook
    with pytest.raises(PortalBlockError) as exc_info:
        session.request("GET", "/waf-blocked")
    assert exc_info.value.diagnosis.fix_is_different_ip is True
    assert refresh_calls["count"] == 1
