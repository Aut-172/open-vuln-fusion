from __future__ import annotations

from dataclasses import dataclass
import random
import time
from typing import Any, BinaryIO, Iterator

import httpx

from ..config import Settings
from ..schema import SourceRecordEnvelope


class ConnectorError(RuntimeError):
    pass


@dataclass
class FetchedRecord:
    envelope: SourceRecordEnvelope
    raw_bytes: bytes
    content_type: str = "application/json"


class HttpClient:
    def __init__(self, settings: Settings | None = None, client: httpx.Client | None = None) -> None:
        self.settings = settings or Settings.from_env()
        self.client = client or httpx.Client(timeout=self.settings.request_timeout, follow_redirects=True)

    def close(self) -> None:
        self.client.close()

    def get_bytes(self, url: str, headers: dict[str, str] | None = None, params: dict[str, Any] | None = None) -> bytes:
        return self._request("GET", url, headers=headers, params=params).content

    def download_file(self, url: str, destination: BinaryIO) -> None:
        for attempt in range(self.settings.max_retries + 1):
            destination.seek(0)
            destination.truncate()
            try:
                with self.client.stream("GET", url, timeout=self.settings.request_timeout) as response:
                    exhausted = response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0"
                    if response.status_code == 429 or response.status_code >= 500 or exhausted:
                        if attempt >= self.settings.max_retries:
                            response.raise_for_status()
                        if exhausted and response.headers.get("X-RateLimit-Reset"):
                            delay = max(1.0, float(response.headers["X-RateLimit-Reset"]) - time.time() + 1.0)
                        else:
                            retry_after = response.headers.get("Retry-After")
                            delay = float(retry_after) if retry_after and retry_after.isdigit() else min(30.0, 2**attempt + random.random())
                        time.sleep(delay)
                        continue
                    response.raise_for_status()
                    for chunk in response.iter_bytes():
                        destination.write(chunk)
                destination.seek(0)
                return
            except (httpx.HTTPError, OSError) as exc:
                if attempt >= self.settings.max_retries:
                    raise ConnectorError(f"request failed: GET {url}") from exc
                time.sleep(min(30.0, 2**attempt + random.random()))

    def get_json(self, url: str, headers: dict[str, str] | None = None, params: dict[str, Any] | None = None) -> Any:
        response = self._request("GET", url, headers=headers, params=params)
        try:
            return response.json()
        except ValueError as exc:
            raise ConnectorError(f"invalid JSON from {url}") from exc

    def get_json_with_headers(self, url: str, headers: dict[str, str] | None = None,
                              params: dict[str, Any] | None = None) -> tuple[Any, dict[str, str]]:
        response = self._request("GET", url, headers=headers, params=params)
        try:
            return response.json(), dict(response.headers)
        except ValueError as exc:
            raise ConnectorError(f"invalid JSON from {url}") from exc

    def post_json(self, url: str, json_body: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
        response = self._request("POST", url, headers=headers, json=json_body)
        try:
            return response.json()
        except ValueError as exc:
            raise ConnectorError(f"invalid JSON from {url}") from exc

    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        last_error: Exception | None = None
        for attempt in range(self.settings.max_retries + 1):
            try:
                response = self.client.request(method, url, **kwargs)
                exhausted = response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0"
                if response.status_code == 429 or response.status_code >= 500 or exhausted:
                    if attempt >= self.settings.max_retries:
                        response.raise_for_status()
                    if exhausted and response.headers.get("X-RateLimit-Reset"):
                        delay = max(1.0, float(response.headers["X-RateLimit-Reset"]) - time.time() + 1.0)
                    else:
                        retry_after = response.headers.get("Retry-After")
                        delay = float(retry_after) if retry_after and retry_after.isdigit() else min(30.0, 2**attempt + random.random())
                    time.sleep(delay)
                    continue
                response.raise_for_status()
                return response
            except (httpx.HTTPError, OSError) as exc:
                last_error = exc
                if attempt >= self.settings.max_retries:
                    raise ConnectorError(f"request failed: {method} {url}") from exc
                time.sleep(min(30.0, 2**attempt + random.random()))
        raise ConnectorError(f"request failed: {method} {url}") from last_error


class Connector:
    source: str

    def records(self) -> Iterator[FetchedRecord]:
        raise NotImplementedError

