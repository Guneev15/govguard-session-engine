"""Resilient HTTP session engine supporting Chrome TLS impersonation (`curl_cffi`) and anti-bot rotation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from curl_cffi import requests as curl_requests

from govguard.diagnostics import BlockDiagnosis, BlockRootCause, diagnose_http_failure


class PortalBlockError(RuntimeError):
    """Raised when a portal blocks a request, carrying a structured `BlockDiagnosis`."""

    def __init__(self, diagnosis: BlockDiagnosis) -> None:
        super().__init__(
            f"HTTP {diagnosis.status_code} ({diagnosis.root_cause.value}); "
            f"fix_is_different_ip={diagnosis.fix_is_different_ip}; "
            f"actions={'; '.join(diagnosis.recommended_actions)}"
        )
        self.diagnosis = diagnosis


class ResilientPortalSession:
    """HTTP session wrapper with Chrome TLS impersonation, Referer hygiene, and rotating token refresh."""

    def __init__(
        self,
        base_url: str,
        *,
        impersonate: str = "chrome",
        timeout_seconds: float = 15.0,
        session: Any | None = None,
        transport_name: str = "curl_cffi",
        token_refresh_hook: Callable[[ResilientPortalSession], None] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport_name = transport_name
        self.token_refresh_hook = token_refresh_hook
        if session is not None:
            self.session = session
        else:
            self.session = curl_requests.Session(impersonate=impersonate)
        self.last_url: str | None = None
        self.dynamic_headers: dict[str, str] = {}

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        is_idempotent: bool = True,
        max_auth_retries: int = 1,
        **kwargs: Any,
    ) -> Any:
        """Execute HTTP request with Referer hygiene, 401 token refresh, and 403/429 triage."""
        url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else f"{self.base_url}/{path_or_url.lstrip('/')}"
        )
        headers = {**self.dynamic_headers, **(kwargs.pop("headers", {}) or {})}
        headers.setdefault("Origin", self.base_url)
        if self.last_url:
            headers.setdefault("Referer", self.last_url)
        headers.setdefault(
            "User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0"
        )

        attempts = 0
        while True:
            attempts += 1
            resp = self.session.request(
                method.upper(),
                url,
                headers=headers,
                timeout=self.timeout_seconds,
                **kwargs,
            )
            if resp.status_code < 400:
                if method.upper() == "GET":
                    self.last_url = url
                return resp

            diagnosis = diagnose_http_failure(
                status_code=resp.status_code,
                request_headers=headers,
                response_headers=dict(resp.headers),
                response_body=getattr(resp, "text", ""),
                transport_used=self.transport_name,
            )

            # Only auto-refresh on expired session / CSRF for idempotent calls; NEVER retry IP blocks or unconfirmed mutations
            can_refresh = (
                attempts <= max_auth_retries
                and is_idempotent
                and self.token_refresh_hook is not None
                and diagnosis.root_cause
                in {
                    BlockRootCause.SESSION_OR_TOKEN_EXPIRED,
                    BlockRootCause.CODE_HEADER_OR_CSRF_BUG,
                }
            )
            if can_refresh:
                self.token_refresh_hook(self)
                headers.update(self.dynamic_headers)
                continue

            raise PortalBlockError(diagnosis)
