from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from vuln_aggregator.connectors.base import FetchedRecord
from vuln_aggregator.connectors.cisa import CisaKevConnector
from vuln_aggregator.connectors.cnnvd import CnnvdConnector, CnnvdMappingRequired
from vuln_aggregator.connectors.github import GitHubAdvisoryConnector
from vuln_aggregator.connectors.nvd import NvdConnector
from vuln_aggregator.connectors.osv import OsvConnector
from vuln_aggregator.db import Database
from vuln_aggregator.matching import build_resolved_view, find_vulnerabilities
from vuln_aggregator.schema import envelope_from_payload
from vuln_aggregator.service import ingest_record, sync_records
from vuln_aggregator.scheduler import ScheduleState, run_due


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.db = Database(root / "vulns.db", root / "raw")
        self.db.initialize()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def ingest(self, source: str, payload: dict) -> dict:
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
        return ingest_record(self.db, FetchedRecord(envelope_from_payload(source, payload), raw))

    def test_raw_file_is_immutable_and_existing_bytes_are_verified(self) -> None:
        raw = b'{"id":"OSV-2026-raw"}'
        artifact_id, digest, path = self.db.save_raw("osv", raw, "application/json")
        self.assertEqual(self.db.save_raw("osv", raw, "application/json"), (artifact_id, digest, path))
        self.assertEqual(list(Path(path).parent.glob(".raw-*")), [])
        Path(path).write_bytes(b"truncated")
        with self.assertRaisesRegex(OSError, "SHA-256 mismatch"):
            self.db.save_raw("osv", raw, "application/json")
        self.assertEqual(Path(path).read_bytes(), b"truncated")

    def test_untracked_partial_raw_file_is_not_overwritten(self) -> None:
        import hashlib

        raw = b'{"id":"OSV-2026-partial"}'
        digest = hashlib.sha256(raw).hexdigest()
        target = self.db.raw_root / "osv" / f"{digest}.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"incomplete")
        with self.assertRaisesRegex(OSError, "SHA-256 mismatch"):
            self.db.save_raw("osv", raw, "application/json")
        with self.db.connect() as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM raw_artifacts").fetchone()[0], 0)

    def test_duplicate_osv_is_one_revision(self) -> None:
        payload = {"id": "OSV-2024-1", "aliases": ["CVE-2024-0001"], "summary": "demo"}
        first = self.ingest("osv", payload)
        second = self.ingest("osv", payload)
        self.assertEqual(first["status"], "created")
        self.assertEqual(second["status"], "observed")
        self.assertEqual(len(self.db.revisions("osv", "OSV-2024-1")), 1)

    def test_changed_osv_preserves_old_revision(self) -> None:
        self.ingest("osv", {"id": "OSV-2024-2", "summary": "old"})
        self.ingest("osv", {"id": "OSV-2024-2", "summary": "new"})
        revisions = self.db.revisions("osv", "OSV-2024-2")
        self.assertEqual([row["revision_number"] for row in revisions], [1, 2])
        self.assertIn('"old"', revisions[0]["normalized_json"])

    def test_normalized_hash_ignores_json_key_order(self) -> None:
        self.ingest("osv", {"id": "OSV-2024-3", "summary": "same", "aliases": ["CVE-2024-3"]})
        self.ingest("osv", {"aliases": ["CVE-2024-3"], "summary": "same", "id": "OSV-2024-3"})
        self.assertEqual(len(self.db.revisions("osv", "OSV-2024-3")), 1)

    def test_nvd_and_github_same_cve_share_vulnerability(self) -> None:
        nvd = {"id": "CVE-2024-0010", "descriptions": [{"lang": "en", "value": "nvd"}], "cvss": {"version": "3.1", "baseScore": 9.8}}
        github = {"ghsa_id": "GHSA-abcd-efgh-ijkl", "cve_id": "CVE-2024-0010", "summary": "github", "cvss": {"version": "3.1", "score": 9.1}}
        first = self.ingest("nvd", nvd)
        second = self.ingest("github", github)
        self.assertEqual(first["vulnerability_id"], second["vulnerability_id"])
        self.assertEqual(len(find_vulnerabilities(self.db, "CVE-2024-0010")), 2)

    def test_late_identifier_reconciles_previously_separate_vulnerabilities(self) -> None:
        first = self.ingest("osv", {"id": "OSV-2024-16", "aliases": ["CVE-2024-0016"]})
        second = self.ingest("github", {"ghsa_id": "GHSA-abcd-efgh-uvwx", "summary": "pending mapping"})
        self.assertNotEqual(first["vulnerability_id"], second["vulnerability_id"])
        merged = self.ingest("github", {"ghsa_id": "GHSA-abcd-efgh-uvwx", "cve_id": "CVE-2024-0016", "summary": "mapped"})
        self.assertEqual(merged["vulnerability_id"], first["vulnerability_id"])
        view = build_resolved_view(self.db, first["vulnerability_id"])
        self.assertEqual({item["record_id"] for item in view["sources"]}, {"OSV-2024-16", "GHSA-abcd-efgh-uvwx"})

    def test_package_overlap_is_not_auto_merged(self) -> None:
        one = self.ingest("osv", {"id": "OSV-2024-4", "affected": [{"package": {"name": "demo"}, "ranges": [{"events": [{"introduced": "0"}]}]}]})
        two = self.ingest("osv", {"id": "OSV-2024-5", "affected": [{"package": {"name": "demo"}, "ranges": [{"events": [{"introduced": "1"}]}]}]})
        self.assertNotEqual(one["vulnerability_id"], two["vulnerability_id"])
        with self.db.connect() as connection:
            row = connection.execute("SELECT decision, rule_code FROM merge_decisions WHERE left_record_id=? OR right_record_id=?", (two["source_record_id"], two["source_record_id"])).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["decision"], "candidate")

    def test_osv_relations_are_not_merge(self) -> None:
        one = self.ingest("osv", {"id": "OSV-2024-6", "upstream": ["CVE-2024-0007"], "related": ["CVE-2024-0008"]})
        self.assertEqual(len(self.db.revisions("osv", "OSV-2024-6")), 1)
        with self.db.connect() as connection:
            rows = connection.execute("SELECT relation_type FROM source_relations WHERE source_record_id=? ORDER BY relation_type", (one["source_record_id"],)).fetchall()
        self.assertEqual([row["relation_type"] for row in rows], ["related", "upstream"])
        self.assertEqual(find_vulnerabilities(self.db, "CVE-2024-0007"), [])

    def test_cvss_assessments_are_preserved_per_revision(self) -> None:
        self.ingest("nvd", {"id": "CVE-2024-0011", "cvss": {"version": "3.1", "baseScore": 9.8}})
        self.ingest("github", {"ghsa_id": "GHSA-abcd-efgh-mnop", "cve_id": "CVE-2024-0011", "cvss": {"version": "3.1", "score": 9.1}})
        with self.db.connect() as connection:
            rows = connection.execute("SELECT score FROM severity_assessments ORDER BY score").fetchall()
        self.assertEqual([row["score"] for row in rows], [9.1, 9.8])

    def test_github_cvss_list_is_preserved(self) -> None:
        self.ingest("github", {"ghsa_id": "GHSA-abcd-efgh-qrst", "cvss": [{"version": "3.1", "score": 8.8}, {"version": "4.0", "score": 7.5}]})
        with self.db.connect() as connection:
            rows = connection.execute("SELECT score FROM severity_assessments ORDER BY score").fetchall()
        self.assertEqual([row["score"] for row in rows], [7.5, 8.8])

    def test_cisa_change_creates_revision(self) -> None:
        first = {"cveID": "CVE-2024-0012", "requiredAction": "patch", "dateReleased": "2024-01-01"}
        second = {"cveID": "CVE-2024-0012", "requiredAction": "isolate", "dateReleased": "2024-01-01"}
        self.ingest("cisa", first)
        self.ingest("cisa", second)
        self.assertEqual(len(self.db.revisions("cisa", "CVE-2024-0012")), 2)

    def test_failed_sync_does_not_advance_cursor(self) -> None:
        run_id = self.db.start_sync("osv", cursor_start="old", cursor_end="new")
        self.db.finish_sync(run_id, False, error="network")
        self.assertIsNone(self.db.cursor("osv"))

    def test_schedule_marks_cnnvd_blocked_without_fake_connector(self) -> None:
        state = ScheduleState.empty()
        results = run_due(self.db, state, now=None, sync=lambda db, source: {"status": "succeeded"})
        cnnvd = next(item for item in results if item["source"] == "cnnvd")
        self.assertEqual(cnnvd["status"], "blocked")

    def test_cisa_catalog_metadata_change_does_not_duplicate_record(self) -> None:
        self.ingest("cisa", {"cveID": "CVE-2024-0015", "requiredAction": "patch", "_catalog": {"catalogVersion": "1"}})
        self.ingest("cisa", {"cveID": "CVE-2024-0015", "requiredAction": "patch", "_catalog": {"catalogVersion": "2"}})
        self.assertEqual(len(self.db.revisions("cisa", "CVE-2024-0015")), 1)

    def test_quarantine_is_recorded(self) -> None:
        record_id = self.db.quarantine("cnnvd", None, "missing official mapping", {"raw": True})
        with self.db.connect() as connection:
            row = connection.execute("SELECT reason FROM quarantined_records WHERE id=?", (record_id,)).fetchone()
        self.assertEqual(row["reason"], "missing official mapping")

    def test_resolved_view_contains_provenance(self) -> None:
        result = self.ingest("osv", {"id": "OSV-2024-13", "aliases": ["CVE-2024-0013"], "summary": "traceable"})
        view = build_resolved_view(self.db, result["vulnerability_id"])
        source = view["sources"][0]
        self.assertEqual(source["revision_number"], 1)
        self.assertTrue(source["raw_artifact_id"])
        self.assertIn("CVE-2024-0013", view["identifiers"])

    def test_affected_ranges_and_version_events_are_preserved(self) -> None:
        self.ingest("osv", {"id": "OSV-2024-14", "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}]})
        with self.db.connect() as connection:
            affected = connection.execute("SELECT package_ecosystem, package_name, fixed_version FROM affected_assertions").fetchone()
            event = connection.execute("SELECT event_type, version FROM version_events WHERE event_type='introduced'").fetchone()
        self.assertEqual((affected["package_ecosystem"], affected["package_name"], affected["fixed_version"]), ("PyPI", "demo", "2.0"))
        self.assertEqual((event["event_type"], event["version"]), ("introduced", "0"))

    def test_connector_parsers(self) -> None:
        self.assertEqual(OsvConnector.parse_record({"id": "OSV-1"}).record_id, "OSV-1")
        self.assertEqual(NvdConnector.parse_page({"vulnerabilities": [{"cve": {"id": "CVE-2024-1"}}]})[0].envelope.record_id, "CVE-2024-1")
        self.assertEqual(GitHubAdvisoryConnector.parse_advisory({"ghsaId": "GHSA-abcd-efgh-ijkl"}).envelope.record_id, "GHSA-abcd-efgh-ijkl")
        normalized = GitHubAdvisoryConnector.normalize_advisory({"ghsaId": "GHSA-abcd-efgh-ijkl", "cvssSeverities": {"cvssV3": {"score": 8.8}}})
        self.assertEqual(normalized["cvss"][0]["score"], 8.8)
        self.assertEqual(CisaKevConnector.parse_catalog({"vulnerabilities": [{"cveID": "CVE-2024-2"}]} )[0].envelope.record_id, "CVE-2024-2")
        with self.assertRaises(CnnvdMappingRequired):
            list(CnnvdConnector().records_from_xml(b"<root/>"))


if __name__ == "__main__":
    unittest.main()

