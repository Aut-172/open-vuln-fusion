from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import string
import tempfile
import time
from urllib.parse import urljoin, urlsplit

import httpx

from .cnnvd_auth import browser_headers, login_with_fallback
from .cnnvd_download import APP_ID, AUTH_ERROR_CODES, BASE_URL, CnnvdAuthError


PACKAGE_LIST_PATH = "/cnnvdweb/homePage/getXmlVulDownloadList"
PACKAGE_DOWNLOAD_PATH = "/cnnvdweb/homePage/downloadXmlVulPackage"
LIST_PAGE_SIZE = 100
MAX_LIST_PAGES = 20
MAX_PACKAGES_PER_RUN = 64
MAX_TOTAL_PACKAGE_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_PACKAGE_DELAY_SECONDS = 1.0
MIN_PACKAGE_DELAY_SECONDS = 0.5
MAX_CONSECUTIVE_FAILURES = 3
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.tar\.gz$", re.IGNORECASE)
_PACKAGE_ID = re.compile(r"^[0-9a-fA-F]{32}$")
_NONCE_ALPHABET = string.ascii_letters + string.digits


def _json_object(response: httpx.Response, operation: str) -> dict:
    if response.status_code != 200:
        raise RuntimeError(f"CNNVD {operation} HTTP {response.status_code}")
    try:
        result = response.json()
    except ValueError as exc:
        raise RuntimeError(f"CNNVD {operation} returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"CNNVD {operation} returned an unexpected response")
    return result


def _success_data(result: dict, operation: str):
    if result.get("code") != 200 or not result.get("data"):
        message = (f"CNNVD {operation} rejected the request: code={result.get('code')}, "
                   f"message={result.get('message')}")
        if result.get("code") in AUTH_ERROR_CODES:
            raise CnnvdAuthError(message)
        raise RuntimeError(message)
    return result["data"]


def _signed_post(client: httpx.Client, path: str, payload: dict,
                 token: str | None = None) -> dict:
    timestamp = str(int(time.time() * 1000))
    nonce = "".join(secrets.choice(_NONCE_ALPHABET) for _ in range(32))
    headers = browser_headers("/frontend/dataDownLoad")
    signature_headers = {
        "X-Appid": APP_ID,
        "X-Timestamp": timestamp,
        "X-Nonce": nonce,
    }
    sign_response = client.post(
        f"{BASE_URL}/cnnvdweb/tourist/sign",
        json={"signStr": f"POST{path}{timestamp}{nonce}"},
        headers={**headers, **signature_headers},
    )
    signature = _success_data(
        _json_object(sign_response, "package list sign"), "package list sign")
    if not isinstance(signature, str):
        raise ValueError("CNNVD package list sign response is invalid")
    request_headers = {**headers, **signature_headers, "X-Sign": signature}
    if token:
        request_headers["token"] = token
    response = client.post(f"{BASE_URL}{path}", json=payload, headers=request_headers)
    return _json_object(response, "package list")


def list_cnnvd_packages(client: httpx.Client | None = None,
                        token: str | None = None) -> list[dict]:
    """Return packages for the signed-in account (or the public set if anonymous)."""
    owns_client = client is None
    if owns_client:
        client = httpx.Client(timeout=60, follow_redirects=False)
    try:
        packages: list[dict] = []
        for page in range(1, MAX_LIST_PAGES + 1):
            result = _signed_post(client, PACKAGE_LIST_PATH,
                                  {"page": page, "pageSize": LIST_PAGE_SIZE},
                                  token=token)
            data = _success_data(result, "package list")
            if not isinstance(data, dict):
                raise RuntimeError("CNNVD package list response has an unexpected shape")
            records = data.get("records")
            if not isinstance(records, list):
                raise RuntimeError("CNNVD package list response has no records")
            packages.extend(record for record in records if isinstance(record, dict))
            total = data.get("total")
            try:
                total = int(total) if total is not None else None
            except (TypeError, ValueError):
                total = None
            if not records or len(records) < LIST_PAGE_SIZE:
                break
            if total is not None and len(packages) >= total:
                break
        else:
            raise RuntimeError("CNNVD package list exceeded the page limit")
        return packages
    finally:
        if owns_client:
            client.close()


def _package_year(package: dict) -> int | None:
    value = package.get("year")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def select_yearly_packages(packages: list[dict], years: list[int] | None = None,
                           all_years: bool = False) -> list[dict]:
    """Select annual packages, newest year first.

    The default is the latest available annual package (currently the current
    year). ``all_years`` selects every annual package; ``years`` restricts to
    explicit years. Monthly and daily packages are increments and are not
    selected here. If several annual packages exist for one year, the one with
    the latest updateTime wins.
    """
    if all_years and years:
        raise ValueError("cannot combine all_years with explicit years")
    annual: dict[int, dict] = {}
    for package in packages:
        if package.get("frequencyType") != "yearly":
            continue
        year = _package_year(package)
        if year is None:
            continue
        existing = annual.get(year)
        if existing is None or str(package.get("updateTime", "")) > str(existing.get("updateTime", "")):
            annual[year] = package
    if not annual:
        raise ValueError("CNNVD package list contains no yearly packages")
    if all_years:
        selected = [annual[year] for year in sorted(annual, reverse=True)]
    elif years:
        requested = sorted(set(int(year) for year in years), reverse=True)
        missing = [str(year) for year in requested if year not in annual]
        if missing:
            raise ValueError(f"no yearly CNNVD package found for year(s): {', '.join(missing)}")
        selected = [annual[year] for year in requested]
    else:
        selected = [annual[max(annual)]]
    if len(selected) > MAX_PACKAGES_PER_RUN:
        raise ValueError(
            f"selected {len(selected)} packages, above the limit of {MAX_PACKAGES_PER_RUN}")
    return selected


def parse_year_selection(value: str | None) -> tuple[bool, list[int]]:
    """Parse ``all``, a year, a range, or a comma list of years."""
    if value is None or not value.strip():
        return False, []
    text = value.strip().lower()
    if text == "all":
        return True, []
    years: set[int] = set()
    for token in re.split(r"[,\s]+", text):
        if not token:
            continue
        match = re.fullmatch(r"(\d{4})(?:-(\d{4}))?", token)
        if not match:
            raise ValueError(f"invalid year selection: {token!r}")
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) else start
        if start > end:
            raise ValueError(f"invalid year range: {token!r}")
        years.update(range(start, end + 1))
    if not years:
        raise ValueError("year selection is empty")
    return False, sorted(years)


def _package_name(package: dict) -> str:
    name = package.get("packageName")
    if not isinstance(name, str) or not _PACKAGE_NAME.fullmatch(name):
        raise ValueError("CNNVD package has an invalid packageName")
    return name


def _package_id(package: dict) -> str:
    package_id = package.get("id")
    if not isinstance(package_id, str) or not _PACKAGE_ID.fullmatch(package_id):
        raise ValueError("CNNVD package has an invalid id")
    return package_id


def _package_size(package: dict) -> int:
    value = package.get("packageSize")
    try:
        size = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("CNNVD package has an invalid packageSize") from exc
    if size < 0:
        raise ValueError("CNNVD package has an invalid packageSize")
    return size


def _package_download_url(client: httpx.Client, package_id: str, token: str) -> str:
    response = client.get(
        f"{BASE_URL}{PACKAGE_DOWNLOAD_PATH}",
        params={"packageId": package_id},
        headers={**browser_headers("/frontend/dataDownLoad"), "token": token},
    )
    result = _json_object(response, "package download")
    data = _success_data(result, "package download")
    if not isinstance(data, str) or not data.strip():
        raise ValueError("CNNVD package download response has no URL")
    url = urljoin(f"{BASE_URL}/", data.strip())
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if (parsed.scheme != "https" or parsed.username or parsed.password
            or not (host == "cnnvd.org.cn" or host.endswith(".cnnvd.org.cn"))):
        raise ValueError("CNNVD package URL is not on an official HTTPS host")
    return url


def _download_package(client: httpx.Client, package: dict, destination: Path,
                      token: str, refresh: bool) -> dict:
    package_id = _package_id(package)
    package_name = _package_name(package)
    expected_size = _package_size(package)
    if destination.exists() and not refresh:
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    url = _package_download_url(client, package_id, token)
    handle, stage_name = tempfile.mkstemp(
        prefix=".cnnvd-package-", suffix=".part", dir=destination.parent)
    stage = Path(stage_name)
    try:
        size = 0
        digest = hashlib.sha256()
        with os.fdopen(handle, "wb") as output:
            with client.stream("GET", url, headers={"Accept": "*/*",
                                                     "Accept-Encoding": "identity"}) as response:
                if response.status_code != 200:
                    raise RuntimeError(f"CNNVD package download HTTP {response.status_code}")
                header_size = response.headers.get("content-length")
                if header_size is not None:
                    try:
                        if int(header_size) != expected_size:
                            raise RuntimeError("CNNVD package Content-Length does not match metadata")
                    except ValueError:
                        pass
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > expected_size:
                        raise RuntimeError("CNNVD package exceeds its advertised size")
                    output.write(chunk)
                    digest.update(chunk)
            output.flush()
            os.fsync(output.fileno())
        if size != expected_size:
            raise RuntimeError(
                f"CNNVD package size mismatch: received {size}, expected {expected_size}")
        if destination.exists() and not refresh:
            raise FileExistsError(destination)
        os.replace(stage, destination)
        return {
            "package_id": package_id,
            "packageName": package_name,
            "path": str(destination),
            "sha256": digest.hexdigest(),
            "size": size,
        }
    finally:
        stage.unlink(missing_ok=True)


def download_packages(packages: list[dict], out_dir: str | Path,
                      email: str | None = None, token: str | None = None,
                      refresh: bool = False,
                      delay: float = DEFAULT_PACKAGE_DELAY_SECONDS,
                      manual_fallback: bool = True,
                      manual_timeout: int = 300,
                      client: httpx.Client | None = None) -> dict:
    """Download official package files selected by the caller.

    Existing package files are skipped unless ``refresh`` is true. A single
    login session is reused; automatic login is attempted first and visible
    Chrome is opened only if the slider cannot be solved automatically.
    """
    if not MIN_PACKAGE_DELAY_SECONDS <= delay <= 60:
        raise ValueError(
            f"delay must be between {MIN_PACKAGE_DELAY_SECONDS} and 60 seconds")
    if not packages:
        raise ValueError("no CNNVD packages selected")
    if len(packages) > MAX_PACKAGES_PER_RUN:
        raise ValueError(
            f"selected {len(packages)} packages, above the limit of {MAX_PACKAGES_PER_RUN}")
    total_selected = sum(_package_size(package) for package in packages)
    if total_selected > MAX_TOTAL_PACKAGE_BYTES:
        raise ValueError("selected CNNVD packages exceed the 1 GiB total size limit")
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    token = token or os.getenv("CNNVD_TOKEN")
    needs_download = any(
        refresh or not (out_dir / _package_name(package)).exists()
        for package in packages
    )
    results: list[dict] = []
    downloaded = 0
    skipped = 0
    failed = 0
    consecutive_failures = 0
    stopped_reason: str | None = None
    total_downloaded = 0
    owns_client = client is None
    if client is None:
        client = httpx.Client(
            timeout=httpx.Timeout(300, connect=30),
            follow_redirects=True,
            headers={**browser_headers("/frontend/dataDownLoad")},
        )
    try:
        if needs_download and not token:
            token = login_with_fallback(
                client, email=email, manual_fallback=manual_fallback,
                manual_timeout=manual_timeout)
        for package in packages:
            package_id = _package_id(package)
            package_name = _package_name(package)
            destination = out_dir / package_name
            if destination.exists() and not refresh:
                skipped += 1
                results.append({"package_id": package_id, "packageName": package_name,
                                "status": "skipped", "path": str(destination)})
                consecutive_failures = 0
                continue
            try:
                result = _download_package(client, package, destination, token, refresh)
            except CnnvdAuthError as exc:
                failed += 1
                stopped_reason = "authentication or permission error"
                results.append({"package_id": package_id, "packageName": package_name,
                                "status": "failed", "error": str(exc)})
                break
            except Exception as exc:
                failed += 1
                consecutive_failures += 1
                results.append({"package_id": package_id, "packageName": package_name,
                                "status": "failed", "error": f"{type(exc).__name__}: {exc}"})
                if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                    stopped_reason = "three consecutive failures"
                    break
                time.sleep(delay)
                continue
            else:
                downloaded += 1
                total_downloaded += result["size"]
                consecutive_failures = 0
                results.append({"package_id": package_id, "packageName": package_name,
                                "status": "downloaded", **result})
            time.sleep(delay)
    finally:
        if owns_client:
            client.close()
    not_attempted = [package.get("id") for package in packages[len(results):]]
    return {
        "out_dir": str(out_dir),
        "requested": len(packages),
        "downloaded": downloaded,
        "skipped_existing": skipped,
        "failed": failed,
        "not_attempted": len(not_attempted),
        "not_attempted_ids": not_attempted,
        "downloaded_bytes": total_downloaded,
        "stopped_reason": stopped_reason,
        "results": results,
    }
