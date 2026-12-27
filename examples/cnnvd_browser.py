from __future__ import annotations

import argparse
import os
from pathlib import Path
import re

import httpx

from vuln_aggregator.cnnvd_auth import browser_headers, login_with_fallback
from vuln_aggregator.cnnvd_download import fetch_detail_xml


def run(detail_id: str, destination: Path, email: str | None, timeout: int,
        auto_slider: bool = True, slider_attempts: int = 3,
        manual: bool = False, manual_fallback: bool = True) -> dict:
    if not re.fullmatch(r"\d{1,20}", detail_id):
        raise ValueError("CNNVD detail ID must be numeric")
    if destination.exists():
        raise FileExistsError(destination)
    headers = browser_headers(f"/frontend/detail?vulId={detail_id}")
    headers["Accept"] = "*/*"
    with httpx.Client(timeout=30, follow_redirects=False, headers=headers) as client:
        token = login_with_fallback(
            client,
            email=email,
            force_manual=manual or not auto_slider,
            manual_fallback=manual_fallback,
            manual_timeout=timeout,
            captcha_attempts=slider_attempts,
        )
        return fetch_detail_xml(detail_id, destination, token=token, client=client)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CNNVD detail download with headless login and manual slider fallback")
    parser.add_argument("detail_id", help="numeric vulId from the CNNVD detail page")
    parser.add_argument("--out", required=True, type=Path, help="new XML file path")
    parser.add_argument("--email", default=os.getenv("CNNVD_EMAIL"), help="CNNVD login email")
    parser.add_argument("--timeout", type=int, default=300,
                        help="seconds allowed for the visible manual-login fallback")
    parser.add_argument("--manual", action="store_true",
                        help="open visible Chrome immediately instead of trying headless login")
    parser.add_argument("--no-manual-fallback", action="store_true",
                        help="fail instead of opening visible Chrome when automatic login fails")
    parser.add_argument("--auto-slider", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--slider-attempts", type=int, default=3,
                        help="automatic slider attempts before manual fallback (default: 3)")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if args.slider_attempts < 1:
        parser.error("--slider-attempts must be positive")
    result = run(args.detail_id, args.out, args.email, args.timeout,
                 slider_attempts=args.slider_attempts, manual=args.manual,
                 manual_fallback=not args.no_manual_fallback)
    print(f"下载完成：{result['path']}；{result['records']} 条；SHA-256 {result['sha256']}")


if __name__ == "__main__":
    main()
