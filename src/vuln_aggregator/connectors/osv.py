from __future__ import annotations

from io import BytesIO
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO, Iterator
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

    def records_from_zip(self, raw_zip: bytes | BinaryIO) -> Iterator[FetchedRecord]:
        with ZipFile(BytesIO(raw_zip) if isinstance(raw_zip, bytes) else raw_zip) as archive:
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
        with TemporaryFile() as archive:
            self.http.download_file(self.all_zip_url, archive)
            yield from self.records_from_zip(archive)

    def records_from_path(self, path: str | Path) -> Iterator[FetchedRecord]:
        with Path(path).open("rb") as archive:
            yield from self.records_from_zip(archive)

    @staticmethod
    def modified_ids(lines: Iterator[str], since: datetime | None = None) -> Iterator[str]:
        """The public CSV is newest-first: timestamp, ID (not ID, timestamp)."""
        threshold = since.astimezone(timezone.utc) if since else None
        seen: set[str] = set()
        for row in csv.reader(lines):
            if len(row) < 2:
                raise ValueError("malformed OSV modified_id.csv row")
            try:
                modified = datetime.fromisoformat(row[0].replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("invalid OSV modified_id.csv timestamp") from exc
            if threshold and modified <= threshold:
                break
            record_id = row[1].strip()
            if record_id and record_id not in seen:
                seen.add(record_id)
                yield record_id

    def modified_records(self, since: datetime | None = None) -> Iterator[FetchedRecord]:
        with self.http.client.stream("GET", self.modified_ids_url, timeout=self.http.settings.request_timeout) as response:
            response.raise_for_status()
            for record_id in self.modified_ids(response.iter_lines(), since):
                yield self.fetch_vulnerability(record_id)

