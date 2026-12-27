from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import secrets
import tempfile
import time
from urllib.parse import urlsplit

import httpx

from .connectors.cnnvd import CnnvdConnector, MAX_XML_BYTES


BASE_URL = "https://www.cnnvd.org.cn"
APP_ID = "6i8417579268034679HXvp0Kb6r1C2A9"
AUTH_ERROR_CODES = frozenset({401, 5101, 5105, 5107})


class CnnvdAuthError(RuntimeError):
    """The CNNVD session is invalid, denied, or lacks the needed permission."""


def _response_data(response: httpx.Response, operation: str):
    if response.status_code != 200:
        raise RuntimeError(f"CNNVD {operation} HTTP {response.status_code}")
    try:
        result = response.json()
    except ValueError as exc:
        raise RuntimeError(f"CNNVD {operation} returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"CNNVD {operation} returned an unexpected response")
    if result.get("code") != 200 or not result.get("data"):
        message = (f"CNNVD {operation} rejected the request: code={result.get('code')}, "
                   f"message={result.get('message')}")
        if result.get("code") in AUTH_ERROR_CODES:
            raise CnnvdAuthError(message)
        raise RuntimeError(message)
    return result["data"]


def fetch_detail_xml(detail_id: str, destination: str | Path, token: str | None = None,
                     client: httpx.Client | None = None) -> dict:
    if not re.fullmatch(r"\d{1,20}", detail_id):
        raise ValueError("CNNVD detail ID must be numeric")
    token = token or os.getenv("CNNVD_TOKEN")
    if not token:
        raise ValueError("CNNVD_TOKEN is required; log in through the official website first")
    destination = Path(destination).resolve()
    if destination.exists():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    owns_client = client is None
    client = client or httpx.Client(timeout=30, follow_redirects=False)
    try:
        timestamp = str(int(time.time() * 1000))
        nonce = "".join(secrets.choice(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(32))
        headers = {"X-Appid": APP_ID, "X-Timestamp": timestamp, "X-Nonce": nonce, "token": token}
        path = f"/cnnvdweb/homePage/createdXml/{detail_id}"
        sign = _response_data(client.post(f"{BASE_URL}/cnnvdweb/tourist/sign",
                                          json={"signStr": f"POST{path}{timestamp}{nonce}"},
                                          headers=headers), "sign")
        if not isinstance(sign, str):
            raise ValueError("CNNVD sign response has an invalid signature")
        payload = _response_data(client.post(f"{BASE_URL}{path}", headers={**headers, "X-Sign": sign}),
                                 "createdXml")
        if not isinstance(payload, dict) or not isinstance(payload.get("url"), str):
            raise ValueError("CNNVD createdXml response has no download URL")
        url = payload["url"]
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != "www.cnnvd.org.cn" or not parsed.path.startswith("/cnnvd-vul-xml/"):
            raise ValueError("CNNVD download URL is not on the expected official host and path")
        handle, stage_name = tempfile.mkstemp(prefix=".cnnvd-", suffix=".xml", dir=destination.parent)
        stage = Path(stage_name)
        try:
            with os.fdopen(handle, "wb") as output, client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise RuntimeError(f"CNNVD XML download HTTP {response.status_code}")
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > MAX_XML_BYTES:
                        raise ValueError("CNNVD XML exceeds the size limit")
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            raw = stage.read_bytes()
            records = list(CnnvdConnector().records_from_xml(raw))
            if destination.exists():
                raise FileExistsError(destination)
            os.replace(stage, destination)
            return {"path": str(destination), "sha256": hashlib.sha256(raw).hexdigest(), "records": len(records),
                    "record_ids": [record.envelope.record_id for record in records]}
        finally:
            stage.unlink(missing_ok=True)
    except httpx.HTTPError:
        raise RuntimeError("CNNVD request failed; check the session and network") from None
    finally:
        if owns_client:
            client.close()
