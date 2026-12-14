from __future__ import annotations

import json
from typing import Iterator

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import envelope_from_payload


class CisaKevConnector(Connector):
    source = "cisa"
    catalog_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, client: HttpClient | None = None, settings: Settings | None = None) -> None:
        self.http = client or HttpClient(settings)
        self.last_raw: bytes | None = None

    @staticmethod
    def parse_catalog(payload: dict) -> list[FetchedRecord]:
        items = payload.get("vulnerabilities")
        if not isinstance(items, list) or not items:
            raise ValueError("CISA KEV catalog has no vulnerabilities")
        if payload.get("count") is not None and int(payload["count"]) != len(items):
            raise ValueError("CISA KEV catalog count does not match vulnerabilities")
        catalog_meta = {key: payload.get(key) for key in ("title", "catalogVersion", "dateReleased", "count")}
        records: list[FetchedRecord] = []
        for item in payload.get("vulnerabilities", []):
            normalized = dict(item)
            normalized["_catalog"] = catalog_meta
            raw = json.dumps(normalized, ensure_ascii=False, sort_keys=True).encode("utf-8")
            records.append(FetchedRecord(envelope_from_payload("cisa", normalized, parser_version="cisa-kev"), raw))
        return records

    def records(self) -> Iterator[FetchedRecord]:
        raw = self.http.get_bytes(self.catalog_url)
        self.last_raw = raw
        yield from self.parse_catalog(json.loads(raw))

