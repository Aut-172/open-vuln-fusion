from __future__ import annotations

from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import hashlib
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import httpx

from vuln_aggregator.connectors.osv import OsvConnector
from vuln_aggregator.connectors.nvd import NvdConnector
from vuln_aggregator.connectors.cisa import CisaKevConnector
from vuln_aggregator.connectors.base import FetchedRecord, HttpClient
from vuln_aggregator.cli import main
from vuln_aggregator.db import Database
from vuln_aggregator.schema import envelope_from_payload
from vuln_aggregator.service import _cisa_reconciled_records, ingest_record, sync_records


class IncrementalQualityTests(unittest.TestCase):
    def test_nvd_long_outage_is_split_into_bounded_windows(self) -> None:
        connector = NvdConnector()
        requests = []
        def get_json(_url, headers, params):
            requests.append(dict(params))
            return {"totalResults": 0, "vulnerabilities": []}
        connector.http.get_json = get_json
        start = datetime(2025, 1, 1, tzinfo=timezone.utc)
        try:
            self.assertEqual(list(connector.pages(start=start, end=start + timedelta(days=250))), [])
            self.assertEqual(len(requests), 3)
            for previous, following in zip(requests, requests[1:]):
                self.assertEqual(previous["lastModEndDate"], following["lastModStartDate"])
            for request in requests:
                begin = datetime.fromisoformat(request["lastModStartDate"].replace("Z", "+00:00"))
                end = datetime.fromisoformat(request["lastModEndDate"].replace("Z", "+00:00"))
                self.assertLessEqual(end - begin, timedelta(days=119))
                self.assertEqual(request["startIndex"], 0)
            with self.assertRaisesRegex(ValueError, "starts after"):
                list(connector.pages(start=start + timedelta(days=1), end=start))
        finally:
            connector.http.close()

    def test_osv_full_sync_from_local_official_zip(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "all.zip"
            with ZipFile(archive, "w") as output:
                output.writestr("OSV-2026-3.json", json.dumps({"id": "OSV-2026-3"}))
                output.writestr("OSV-2026-4.json", json.dumps({"id": "OSV-2026-4"}))
            database_path = root / "db.sqlite"
            raw_root = root / "raw"
            with patch("builtins.print") as printed:
                self.assertEqual(main(["--db", str(database_path), "--raw-dir", str(raw_root),
                                       "sync", "--source", "osv", "--archive", str(archive)]), 0)
            self.assertEqual(json.loads(printed.call_args[0][0])["created"], 2)
            db = Database(database_path, raw_root)
            self.assertIsNotNone(db.cursor("osv"))
            self.assertEqual(len(db.revisions("osv", "OSV-2026-3")), 1)

    def test_interrupted_sync_records_failure_without_advancing_cursor(self) -> None:
        def interrupted_records():
            yield FetchedRecord(envelope_from_payload("osv", {"id": "OSV-2026-2"}), b'{"id":"OSV-2026-2"}')
            raise KeyboardInterrupt()

        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            connector = OsvConnector()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    sync_records(db, connector, interrupted_records(), cursor_value="2026-12-14T12:00:00Z")
            finally:
                connector.http.close()
            with db.connect() as connection:
                row = connection.execute("SELECT status, fetched_count, error FROM sync_runs").fetchone()
            self.assertEqual((row["status"], row["fetched_count"], row["error"]), ("failed", 1, "KeyboardInterrupt"))
            self.assertIsNone(db.cursor("osv"))

    def test_download_resumes_after_partial_response(self) -> None:
        content = b"PK" + b"archive-content" * 10
        attempts = []

        class InterruptedStream(httpx.SyncByteStream):
            def __iter__(self):
                yield content[:10]
                raise httpx.ReadError("interrupted")

        def handler(request):
            attempts.append(request)
            if len(attempts) == 1:
                return httpx.Response(200, headers={"Content-Length": str(len(content)), "ETag": '"snapshot"'},
                                      stream=InterruptedStream())
            self.assertEqual(request.headers["Range"], "bytes=10-")
            self.assertEqual(request.headers["If-Range"], '"snapshot"')
            return httpx.Response(206, headers={"Content-Range": f"bytes 10-{len(content) - 1}/{len(content)}"},
                                  content=content[10:])

        client = HttpClient(client=httpx.Client(transport=httpx.MockTransport(handler)))
        try:
            destination = BytesIO()
            with patch("vuln_aggregator.connectors.base.time.sleep"):
                client.download_file("https://example.org/all.zip", destination)
        finally:
            client.close()
        self.assertEqual(len(attempts), 2)
        self.assertEqual(destination.read(), content)

    def test_osv_full_download_streams_zip_and_retries(self) -> None:
        archive = BytesIO()
        with ZipFile(archive, "w") as output:
            output.writestr("OSV-2026-1.json", json.dumps({"id": "OSV-2026-1"}))
            output.writestr("README.txt", "not a record")
        attempts = []

        def handler(request):
            attempts.append(request)
            if len(attempts) == 1:
                return httpx.Response(503)
            return httpx.Response(200, content=archive.getvalue())

        connector = OsvConnector(client=HttpClient(client=httpx.Client(transport=httpx.MockTransport(handler))))
        connector.http.get_bytes = lambda url: self.fail("full download must not load the ZIP into memory")
        try:
            with patch("vuln_aggregator.connectors.base.time.sleep"):
                records = list(connector.all_records())
        finally:
            connector.http.close()
        self.assertEqual(len(attempts), 2)
        self.assertEqual([record.envelope.record_id for record in records], ["OSV-2026-1"])

    def test_osv_modified_csv_is_timestamp_first_and_stops_at_cursor(self) -> None:
        lines = [
            "2026-12-14T02:00:00.000Z,OSV-new",
            "2026-12-14T01:00:00.000Z,OSV-old",
        ]
        since = datetime(2026, 12, 13, 23, tzinfo=timezone.utc)
        self.assertEqual(list(OsvConnector.modified_ids(iter(lines), since)), ["OSV-new", "OSV-old"])
        since = datetime(2026, 12, 14, 1, 30, tzinfo=timezone.utc)
        self.assertEqual(list(OsvConnector.modified_ids(iter(lines), since)), ["OSV-new"])

    def test_nvd_nested_metrics_are_preserved(self) -> None:
        payload = {"vulnerabilities": [{"cve": {"id": "CVE-2026-1000", "metrics": {
            "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                "version": "3.1", "baseScore": 9.8, "vectorString": "CVSS:3.1/X", "baseSeverity": "CRITICAL"}}]
        }}}]}
        record, = NvdConnector.parse_page(payload)
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            ingest_record(db, record)
            with db.connect() as connection:
                row = connection.execute("SELECT scheme, score, vector, severity FROM severity_assessments").fetchone()
            self.assertEqual((row["scheme"], row["score"], row["vector"], row["severity"]), ("3.1", 9.8, "CVSS:3.1/X", "CRITICAL"))

    def test_nvd_weakness_description_list(self) -> None:
        payload = {"id": "CVE-2024-3094", "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                    "description": [{"lang": "en", "value": "CWE-506"}]}]}
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            ingest_record(db, FetchedRecord(envelope_from_payload("nvd", payload), json.dumps(payload).encode()))
            with db.connect() as connection:
                weakness = connection.execute("SELECT weakness_id FROM weakness_assertions").fetchone()[0]
            self.assertEqual(weakness, "CWE-506")

    def test_cisa_sync_retains_exact_catalog_snapshot(self) -> None:
        catalog = {"catalogVersion": "1", "dateReleased": "2026-12-14", "count": 1,
                   "vulnerabilities": [{"cveID": "CVE-2026-3000"}]}
        raw = json.dumps(catalog, ensure_ascii=False, indent=2).encode("utf-8")
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            connector = CisaKevConnector()
            connector.http.get_bytes = lambda url: raw
            from vuln_aggregator.service import sync_records
            try:
                result = sync_records(db, connector, connector.records(), cursor_value="2026-12-14T12:00:00Z")
            finally:
                connector.http.close()
            self.assertEqual(result["status"], "succeeded")
            with db.connect() as connection:
                row = connection.execute("SELECT path, sync_run_id FROM raw_artifacts WHERE sha256=?",
                                         (hashlib.sha256(raw).hexdigest(),)).fetchone()
            self.assertEqual(Path(row["path"]).read_bytes(), raw)
            self.assertEqual(row["sync_run_id"], result["run_id"])

    def test_cisa_catalog_removal_creates_withdrawn_revision(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            first = {"title": "KEV", "catalogVersion": "1", "dateReleased": "2026-12-13", "count": 1,
                     "vulnerabilities": [{"cveID": "CVE-2026-2000", "product": "demo"}]}
            record = CisaKevConnector.parse_catalog(first)[0]
            ingest_record(db, record)
            second = {"title": "KEV", "catalogVersion": "2", "dateReleased": "2026-12-14", "count": 1,
                      "vulnerabilities": [{"cveID": "CVE-2026-2001", "product": "other"}]}
            records = list(_cisa_reconciled_records(db, iter(CisaKevConnector.parse_catalog(second))))
            removed = next(item for item in records if item.envelope.record_id == "CVE-2026-2000")
            self.assertTrue(removed.envelope.withdrawn)
            result = ingest_record(db, removed)
            self.assertEqual(result["status"], "updated")
            self.assertTrue(db.current_revision(result["source_record_id"])["withdrawn"])


if __name__ == "__main__":
    unittest.main()

