from __future__ import annotations

from io import BytesIO
import json
from typing import Iterator
from zipfile import ZipFile

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import SourceRecordEnvelope, envelope_from_payload


class OsvConnector(Connector):
    source = "osv"
    all_zip_url = "https://osv-vulnerabilities.storage.googleapis.com/all.zip"
    modified_ids_url = "https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv"
    api_url = "https://api.osv.dev/v1/vulns"

    def __init__(self, client: HttpClient | None = None, settings: Settings | None = None) -> None:
        self.http = client or HttpClient(settings)

    @staticmethod
    def parse_record(payload: dict) -> SourceRecordEnvelope:
        return envelope_from_payload("osv", payload, parser_version="osv-v1")

    def fetch_vulnerability(self, record_id: str) -> FetchedRecord:
        url = f"{self.api_url}/{record_id}"
        raw = self.http.get_bytes(url, headers={"Accept": "application/json"})
        return FetchedRecord(self.parse_record(json.loads(raw)), raw)

    def records_from_zip(self, raw_zip: bytes) -> Iterator[FetchedRecord]:
        with ZipFile(BytesIO(raw_zip)) as archive:
            for name in archive.namelist():
                if not name.endswith(".json"):
                    continue
                raw = archive.read(name)
                try:
                    payload = json.loads(raw)
                    envelope = self.parse_record(payload)
                    yield FetchedRecord(envelope, raw)
                except Exception as exc:
                    raise ValueError(f"invalid OSV record {name}: {exc}") from exc

    def all_records(self) -> Iterator[FetchedRecord]:
        yield from self.records_from_zip(self.http.get_bytes(self.all_zip_url))

    def modified_records(self) -> Iterator[FetchedRecord]:
        raw = self.http.get_bytes(self.modified_ids_url)
        for line in raw.decode("utf-8").splitlines():
            record_id = line.strip().split(",")[0]
            if record_id and record_id.lower() != "id":
                yield self.fetch_vulnerability(record_id)

