"""PyMuPDF court-order parser that strictly leaves missing fields `None` instead of guessing."""

from __future__ import annotations

import base64
import re

import pymupdf as fitz
from pydantic import BaseModel, Field

_CNR_RE = re.compile(r"\b([A-Z]{4}\d{12})\b")
_CASE_NO_RE = re.compile(
    r"\b((?:W\.P\.\(C\)|ARB\.P\.|C\.P\.\(IB\)|ITA|CA|CRL\.A\.)\s*(?:No\.?\s*)?\d+\/\d{4})\b",
    re.IGNORECASE,
)
_DATE_RE = re.compile(r"\b(\d{2}[-/]\d{2}[-/]\d{4})\b")
_NEXT_DATE_RE = re.compile(
    r"(?:next\s+(?:date\s+of\s+)?hearing|listed\s+on|adjourned\s+to)\s*[:\-]?\s*(\d{2}[-/]\d{2}[-/]\d{4})",
    re.IGNORECASE,
)
_DISPOSITION_RE = re.compile(
    r"\b(Dismissed|Allowed|Disposed\s+of|Adjourned|Reserved)\b", re.IGNORECASE
)


class CourtOrderMetadata(BaseModel):
    """Structured metadata extracted from a court/tribunal order PDF."""

    page_count: int
    cnr: str | None = None
    case_number: str | None = None
    order_date: str | None = None
    next_hearing_date: str | None = None
    disposition: str | None = None
    is_scanned_image_only: bool = False
    warnings: list[str] = Field(default_factory=list)
    text_excerpt: str = ""


def parse_court_order_pdf(
    pdf_bytes: bytes | None = None, *, base64_pdf: str | None = None
) -> CourtOrderMetadata:
    """Parse raw or base64-encoded PDF bytes via PyMuPDF without inventing missing fields."""
    if pdf_bytes is None:
        if not base64_pdf:
            raise ValueError("Provide either `pdf_bytes` or `base64_pdf`.")
        pdf_bytes = base64.b64decode(base64_pdf)

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        pages_text = [page.get_text("text") for page in doc]
        full_text = "\n".join(pages_text).strip()
        warnings: list[str] = []
        is_scanned = len(full_text) == 0
        if is_scanned:
            warnings.append(
                "PDF contains 0 extractable text characters; likely a scanned image requiring OCR."
            )

        cnr_m = _CNR_RE.search(full_text)
        case_m = _CASE_NO_RE.search(full_text)
        date_m = _DATE_RE.search(full_text)
        next_m = _NEXT_DATE_RE.search(full_text)
        disp_m = _DISPOSITION_RE.search(full_text)

        return CourtOrderMetadata(
            page_count=doc.page_count,
            cnr=cnr_m.group(1) if cnr_m else None,
            case_number=case_m.group(1) if case_m else None,
            order_date=date_m.group(1) if date_m else None,
            next_hearing_date=next_m.group(1) if next_m else None,
            disposition=disp_m.group(1) if disp_m else None,
            is_scanned_image_only=is_scanned,
            warnings=warnings,
            text_excerpt=full_text[:300],
        )
    finally:
        doc.close()
