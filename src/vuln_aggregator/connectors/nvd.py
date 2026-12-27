from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Iterator

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import envelope_from_payload


class NvdConnector(Connector):
    source = "nvd"
    api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, client: HttpClient | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or Settings.from_env()
        self.http = client or HttpClient(self.settings)

    @staticmethod
    def parse_page(payload: dict) -> list[FetchedRecord]:
        records: list[FetchedRecord] = []
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", item)
            raw = json.dumps(cve, ensure_ascii=False, sort_keys=True).encode("utf-8")
            records.append(FetchedRecord(envelope_from_payload("nvd", cve, parser_version="nvd-2.0"), raw))
        return records

    def pages(self, start: datetime | None = None, end: datetime | None = None, page_size: int = 2000) -> Iterator[FetchedRecord]:
        if start is not None and end is not None:
            start = start.astimezone(timezone.utc)
            end = end.astimezone(timezone.utc)
            if start > end:
                raise ValueError("NVD modified date range starts after it ends")
            window = timedelta(days=119)
            while end - start > window:
                yield from self._pages_once(start, start + window, page_size)
                start += window
        yield from self._pages_once(start, end, page_size)

    def _pages_once(self, start: datetime | None, end: datetime | None, page_size: int) -> Iterator[FetchedRecord]:
        params: dict[str, str | int] = {"startIndex": 0, "resultsPerPage": page_size}
        if start:
            params["lastModStartDate"] = start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if end:
            params["lastModEndDate"] = end.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        while True:
            page = self.http.get_json(self.api_url, headers=self._headers(), params=params)
            records = self.parse_page(page)
            yield from records
            total = int(page.get("totalResults", 0))
            params["startIndex"] = int(params["startIndex"]) + len(records)
            if not records or int(params["startIndex"]) >= total:
                break

    def _headers(self) -> dict[str, str]:
        return {"apiKey": self.settings.nvd_api_key} if self.settings.nvd_api_key else {}

