"""govguard: Resilient gov-portal session, 403/WAF triage, captcha, SPA, and PDF parsing toolkit."""

from govguard.captcha import (
    CallableSolverBackend,
    CaptchaPipeline,
    CaptchaResult,
    DdddocrSolverBackend,
    HttpSolverServiceBackend,
    preprocess_captcha_image,
)
from govguard.diagnostics import BlockDiagnosis, BlockRootCause, diagnose_http_failure
from govguard.pdf_parser import CourtOrderMetadata, parse_court_order_pdf
from govguard.session_engine import ResilientPortalSession
from govguard.spa_inspector import SpaInspectionReport, inspect_spa_bundle

__all__ = [
    "BlockDiagnosis",
    "BlockRootCause",
    "CallableSolverBackend",
    "CaptchaPipeline",
    "CaptchaResult",
    "CourtOrderMetadata",
    "DdddocrSolverBackend",
    "HttpSolverServiceBackend",
    "ResilientPortalSession",
    "SpaInspectionReport",
    "diagnose_http_failure",
    "inspect_spa_bundle",
    "parse_court_order_pdf",
    "preprocess_captcha_image",
]
