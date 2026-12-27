from __future__ import annotations

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import tarfile
import unittest
from zipfile import ZipFile

import httpx

from vuln_aggregator.cnnvd_download import fetch_detail_xml
from vuln_aggregator.connectors.cnnvd import CnnvdConnector, CnnvdMappingRequired
from vuln_aggregator.db import Database
from vuln_aggregator.service import ingest_record, parse_file_records, show_identifier


FIXTURE = Path(__file__).with_name("cnnvd_fixture.xml")


class CnnvdXmlTests(unittest.TestCase):
    def test_official_detail_download_uses_session_and_validates_xml(self) -> None:
        requests = []

        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path.endswith("/tourist/sign"):
                self.assertIn(b"POST/cnnvdweb/homePage/createdXml/800238065", request.content)
                self.assertEqual(request.headers["token"], "test-session")
                return httpx.Response(200, json={"code": 200, "data": "signed"})
            if request.url.path.endswith("/homePage/createdXml/800238065"):
                self.assertEqual(request.headers["X-Sign"], "signed")
                return httpx.Response(200, json={"code": 200, "data": {
                    "url": "https://www.cnnvd.org.cn/cnnvd-vul-xml/u1/example.xml?signature=example"}})
            return httpx.Response(200, content=FIXTURE.read_bytes())

        with TemporaryDirectory() as directory, httpx.Client(transport=httpx.MockTransport(respond)) as client:
            destination = Path(directory) / "official.xml"
            result = fetch_detail_xml("800238065", destination, token="test-session", client=client)
            self.assertEqual(result["record_ids"], ["CNNVD-202509-2288"])
            self.assertEqual(destination.read_bytes(), FIXTURE.read_bytes())
            self.assertEqual(len(requests), 3)
            with self.assertRaises(FileExistsError):
                fetch_detail_xml("800238065", destination, token="test-session", client=client)

    def test_detail_download_rejects_external_urls_and_invalid_xml(self) -> None:
        download_url = "https://example.org/secret.xml"

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/tourist/sign"):
                return httpx.Response(200, json={"code": 200, "data": "signed"})
            if request.url.path.endswith("/homePage/createdXml/123"):
                return httpx.Response(200, json={"code": 200, "data": {
                    "url": download_url}})
            return httpx.Response(200, content=b"<foreign/>")

        with TemporaryDirectory() as directory, httpx.Client(transport=httpx.MockTransport(respond)) as client:
            destination = Path(directory) / "official.xml"
            with self.assertRaisesRegex(ValueError, "expected official host"):
                fetch_detail_xml("123", destination, token="test-session", client=client)
            self.assertFalse(destination.exists())
            with self.assertRaisesRegex(ValueError, "numeric"):
                fetch_detail_xml("../123", destination, token="test-session", client=client)
            download_url = "https://www.cnnvd.org.cn/cnnvd-vul-xml/u1/invalid.xml"
            with self.assertRaises(CnnvdMappingRequired):
                fetch_detail_xml("123", destination, token="test-session", client=client)
            self.assertFalse(destination.exists())

    def test_official_xml_fields_are_retained(self) -> None:
        record, = CnnvdConnector().records_from_xml(FIXTURE.read_bytes())
        self.assertEqual(record.envelope.record_id, "CNNVD-202509-2288")
        self.assertEqual(record.envelope.source_modified_at, "2025-09-18")
        self.assertEqual(record.envelope.payload["cve_id"], "CVE-2025-43346")
        self.assertEqual(record.envelope.payload["cvss"][0]["score"], "5.5")
        self.assertEqual(record.envelope.payload["severity"][0]["technical"], "中危")
        self.assertEqual(len(record.envelope.payload["references"]), 2)
        self.assertIn("PAV:1.0:o:apple:tvos:", record.envelope.payload["pav_uris"][0])
        self.assertEqual(record.content_type, "application/xml")

    def test_zip_import_and_traceable_aggregation(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cnnvd.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("cnnvd.xml", FIXTURE.read_bytes())
            record, = parse_file_records("cnnvd", path)
            db = Database(Path(directory) / "data.db", Path(directory) / "raw")
            result = ingest_record(db, record)
            self.assertEqual(result["status"], "created")
            self.assertEqual(ingest_record(db, record)["status"], "observed")
            view, = show_identifier(db, "CVE-2025-43346")
            self.assertEqual(len(view["sources"]), 1)
            self.assertEqual(view["sources"][0]["source"], "cnnvd")
            with db.connect() as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM severity_assessments").fetchone()[0], 2)
                self.assertEqual(connection.execute("SELECT count(*) FROM affected_assertions").fetchone()[0], 1)

    def test_official_tar_gz_package_layout_is_supported(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "vuln_2026_without_pav_u1.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                for name, data in (("package/CNNVD-202509-2288.xml", FIXTURE.read_bytes()),
                                   ("package/readme.txt", b"not XML")):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, BytesIO(data))
            record, = parse_file_records("cnnvd", path)
            self.assertEqual(record.envelope.payload["cnnvd_id"], "CNNVD-202509-2288")

    def test_legacy_short_cnnvd_sequence_is_accepted(self) -> None:
        raw = FIXTURE.read_text(encoding="utf-8").replace(
            "CNNVD-202509-2288", "CNNVD-199901-001")
        record, = CnnvdConnector().records_from_xml(raw.encode("utf-8"))
        self.assertEqual(record.envelope.record_id, "CNNVD-199901-001")

    def test_document_publication_date_does_not_create_revision(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "data.db", Path(directory) / "raw")
            original = FIXTURE.read_bytes()
            changed = original.replace(b"2025-10-01", b"2025-10-02")
            first, = CnnvdConnector().records_from_xml(original)
            second, = CnnvdConnector().records_from_xml(changed)
            self.assertEqual(ingest_record(db, first)["status"], "created")
            self.assertEqual(ingest_record(db, second)["status"], "observed")
            self.assertEqual(len(db.revisions("cnnvd", first.envelope.record_id)), 1)

    def test_rejects_foreign_layout_entities_and_missing_identifier(self) -> None:
        connector = CnnvdConnector()
        with self.assertRaises(CnnvdMappingRequired):
            list(connector.records_from_xml(b"<foreign/>"))
        with self.assertRaises(ValueError):
            list(connector.records_from_xml(b'<!DOCTYPE cnnvd [<!ENTITY x "boom">]><cnnvd><cnnvd_items/></cnnvd>'))
        with self.assertRaises(ValueError):
            list(connector.records_from_xml(b"<cnnvd><cnnvd_items/></cnnvd>"))


if __name__ == "__main__":
    unittest.main()

