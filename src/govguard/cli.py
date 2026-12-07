"""CLI entrypoint for `govguard` (SPA bundle inspection & PDF court-order extraction)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from govguard.pdf_parser import parse_court_order_pdf
from govguard.spa_inspector import inspect_spa_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="govguard", description="Gov-portal reverse-engineering diagnostics CLI."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    spa_cmd = sub.add_parser(
        "inspect-spa", help="Extract API routes and crypto hints from a JS bundle."
    )
    spa_cmd.add_argument("js_path", type=Path)

    pdf_cmd = sub.add_parser(
        "parse-pdf", help="Extract court-order metadata from a PDF via PyMuPDF."
    )
    pdf_cmd.add_argument("pdf_path", type=Path)

    args = parser.parse_args(argv)
    if args.command == "inspect-spa":
        report = inspect_spa_bundle(args.js_path.read_text(encoding="utf-8"))
        print(report.model_dump_json(indent=2))
        return 0
    if args.command == "parse-pdf":
        meta = parse_court_order_pdf(args.pdf_path.read_bytes())
        print(meta.model_dump_json(indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
