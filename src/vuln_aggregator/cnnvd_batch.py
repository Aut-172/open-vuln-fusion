from __future__ import annotations

import os
from pathlib import Path
import re
import time

import httpx

from .cnnvd_auth import login_with_fallback
from .cnnvd_download import BASE_URL, CnnvdAuthError, fetch_detail_xml


MAX_BATCH_IDS = 100
DEFAULT_BATCH_LIMIT = 50
DEFAULT_BATCH_DELAY_SECONDS = 1.0
MIN_BATCH_DELAY_SECONDS = 0.5
MAX_CONSECUTIVE_FAILURES = 3
MAX_IDS_FILE_BYTES = 1_000_000
_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)


def read_detail_ids(path: str | Path, limit: int = DEFAULT_BATCH_LIMIT) -> list[str]:
    """Read a bounded, explicit list of numeric CNNVD vulId values.

    Blank lines and comments beginning with ``#`` are ignored. IDs may be
    separated by whitespace, commas, or semicolons. Duplicates are removed
    while preserving their first-seen order.
    """
    if not 1 <= limit <= MAX_BATCH_IDS:
        raise ValueError(f"limit must be between 1 and {MAX_BATCH_IDS}")
    path = Path(path)
    raw = path.read_bytes()
    if len(raw) > MAX_IDS_FILE_BYTES:
        raise ValueError("ID file exceeds the 1 MiB size limit")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("ID file must be UTF-8 text") from exc
    ids: list[str] = []
    seen: set[str] = set()
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0]
        for token in re.split(r"[\s,;]+", line.strip()):
            if not token:
                continue
            if not re.fullmatch(r"\d{1,20}", token):
                raise ValueError(
                    f"invalid CNNVD detail ID on line {line_number}: {token!r}")
            if token not in seen:
                ids.append(token)
                seen.add(token)
    if not ids:
        raise ValueError("ID file does not contain any CNNVD detail IDs")
    if len(ids) > limit:
        raise ValueError(
            f"ID file contains {len(ids)} unique IDs, above the limit of {limit}; "
            "split the file or raise --limit up to 100")
    return ids


def batch_download(ids_file: str | Path, out_dir: str | Path, email: str | None = None,
                   token: str | None = None, limit: int = DEFAULT_BATCH_LIMIT,
                   delay: float = DEFAULT_BATCH_DELAY_SECONDS,
                   manual_fallback: bool = True, manual_timeout: int = 300) -> dict:
    """Download one explicit, bounded list of CNNVD detail XML files.

    The batch makes at most one login, reuses the session, skips files that
    already exist, and never overwrites them. Authentication errors stop the
    run immediately; other per-ID errors are recorded and the run continues,
    unless three consecutive attempts fail.
    """
    if not MIN_BATCH_DELAY_SECONDS <= delay <= 60:
        raise ValueError(
            f"delay must be between {MIN_BATCH_DELAY_SECONDS} and 60 seconds")
    ids = read_detail_ids(ids_file, limit)
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    token = token or os.getenv("CNNVD_TOKEN")

    results: list[dict] = []
    downloaded = 0
    skipped = 0
    failed = 0
    stopped_reason: str | None = None
    consecutive_failures = 0
    needs_download = any(not (out_dir / f"cnnvd-{detail_id}.xml").exists()
                         for detail_id in ids)
    with httpx.Client(
        timeout=30,
        follow_redirects=False,
        headers={
            "User-Agent": _BROWSER_USER_AGENT,
            "Origin": BASE_URL,
            "Referer": f"{BASE_URL}/",
        },
    ) as client:
        if not token and needs_download:
            token = login_with_fallback(
                client, email=email, manual_fallback=manual_fallback,
                manual_timeout=manual_timeout)
        for detail_id in ids:
            destination = out_dir / f"cnnvd-{detail_id}.xml"
            if destination.exists():
                skipped += 1
                results.append({"detail_id": detail_id, "status": "skipped",
                                "path": str(destination)})
                consecutive_failures = 0
                continue
            try:
                result = fetch_detail_xml(detail_id, destination, token=token, client=client)
            except FileExistsError:
                skipped += 1
                results.append({"detail_id": detail_id, "status": "skipped",
                                "path": str(destination)})
                consecutive_failures = 0
                continue
            except CnnvdAuthError as exc:
                failed += 1
                stopped_reason = "authentication or permission error"
                results.append({"detail_id": detail_id, "status": "failed",
                                "error": str(exc)})
                break
            except Exception as exc:
                failed += 1
                consecutive_failures += 1
                results.append({"detail_id": detail_id, "status": "failed",
                                "error": f"{type(exc).__name__}: {exc}"})
                if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                    stopped_reason = "three consecutive failures"
                    break
                time.sleep(delay)
                continue
            else:
                downloaded += 1
                consecutive_failures = 0
                results.append({"detail_id": detail_id, "status": "downloaded", **result})
            time.sleep(delay)

    not_attempted_ids = ids[len(results):]
    return {
        "ids_file": str(Path(ids_file).resolve()),
        "out_dir": str(out_dir.resolve()),
        "requested": len(ids),
        "downloaded": downloaded,
        "skipped_existing": skipped,
        "failed": failed,
        "not_attempted": len(not_attempted_ids),
        "not_attempted_ids": not_attempted_ids,
        "stopped_reason": stopped_reason,
        "results": results,
    }
