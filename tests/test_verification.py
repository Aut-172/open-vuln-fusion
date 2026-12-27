from __future__ import annotations

from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import urlopen
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import sqlite3
import subprocess
import sys
import httpx
import unittest

from vuln_aggregator.api import create_handler
from vuln_aggregator.cli import main
from vuln_aggregator.connectors.base import Connector, FetchedRecord, HttpClient
from vuln_aggregator.connectors.github import GitHubAdvisoryConnector
from vuln_aggregator.db import Database
from vuln_aggregator.matching import build_resolved_view, find_vulnerabilities
from vuln_aggregator.schema import envelope_from_payload
from vuln_aggregator.service import ingest_record, sync_records
from vuln_aggregator.scheduler import ScheduleState, run_weekly_check


class VerificationTests(unittest.TestCase):
    def test_offline_demo_is_repeatable(self) -> None:
        script = Path(__file__).resolve().parents[1] / "examples" / "demo.py"
        with TemporaryDirectory() as directory:
            command = [sys.executable, str(script), "--db", str(Path(directory) / "demo.db"),
                       "--raw-dir", str(Path(directory) / "raw")]
            for _ in range(2):
                result = subprocess.run(command, check=True, capture_output=True, text=True)
                report = json.loads(result.stdout)
                self.assertEqual(report["sources"], ["cisa", "github", "nvd", "osv"])
                self.assertEqual(report["osv_revisions"], 2)
                self.assertEqual(report["soft_candidates"], 1)

    def test_cli_status_reports_counts_and_latest_run(self) -> None:
        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "db.sqlite"
            raw_root = Path(directory) / "raw"
            db = Database(database_path, raw_root)
            payload = {"id": "OSV-2026-status"}
            ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            db.quarantine("osv", "invalid", "invalid source record", payload)
            run_id = db.start_sync("osv")
            db.finish_sync(run_id, True, {"fetched": 1}, cursor_value="2026-12-14T12:00:00Z")
            with patch("builtins.print") as printed:
                self.assertEqual(main(["--db", str(database_path), "--raw-dir", str(raw_root), "status"]), 0)
            sources = json.loads(printed.call_args[0][0])["sources"]
            osv = next(source for source in sources if source["source"] == "osv")
            self.assertEqual((osv["records"], osv["quarantined"], osv["cursor"]),
                             (1, 1, "2026-12-14T12:00:00Z"))
            self.assertEqual(osv["latest_run"]["status"], "succeeded")
            with patch.object(Database, "initialize", side_effect=AssertionError("status must not initialize")):
                with patch("builtins.print"):
                    self.assertEqual(main(["--db", str(database_path), "status"]), 0)
            with db.connect() as writer:
                writer.execute("BEGIN IMMEDIATE")
                with patch("builtins.print"):
                    self.assertEqual(main(["--db", str(database_path), "status"]), 0)
            with self.assertRaises(sqlite3.OperationalError):
                main(["--db", str(Path(directory) / "missing.db"), "status"])
            self.assertFalse((Path(directory) / "missing.db").exists())

    def test_quarantined_record_never_advances_cursor(self) -> None:
        class Source(Connector):
            source = "osv"

        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            valid = {"id": "OSV-valid"}
            invalid = {"id": "OSV-invalid", "references": [{"url": {"invalid": "object"}}]}
            records = [FetchedRecord(envelope_from_payload("osv", item), json.dumps(item).encode()) for item in (valid, invalid)]
            result = sync_records(db, Source(), records, cursor_value="2026-12-14T01:00:00Z")
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["quarantined"], 1)
            self.assertIsNone(db.cursor("osv"))
            with db.connect() as connection:
                self.assertEqual(connection.execute("SELECT status FROM sync_runs").fetchone()[0], "failed")

    def test_database_failure_is_not_quarantined(self) -> None:
        class Source(Connector):
            source = "osv"

        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            payload = {"id": "OSV-database-failure"}
            record = FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode())
            with patch("vuln_aggregator.service.ingest_record", side_effect=sqlite3.OperationalError("database is locked")):
                with self.assertRaisesRegex(sqlite3.OperationalError, "database is locked"):
                    sync_records(db, Source(), [record], cursor_value="2026-12-14T01:00:00Z")
            self.assertIsNone(db.cursor("osv"))
            with db.connect() as connection:
                run = connection.execute("SELECT status, error, quarantined_count FROM sync_runs").fetchone()
                self.assertEqual((run["status"], run["error"], run["quarantined_count"]),
                                 ("failed", "database is locked", 0))
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM quarantined_records").fetchone()[0], 0)

    def test_raw_file_failure_is_not_quarantined(self) -> None:
        class Source(Connector):
            source = "osv"

        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            payload = {"id": "OSV-2026-raw-failure"}
            record = FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode())
            with patch.object(db, "save_raw", side_effect=PermissionError("file blocked")):
                with self.assertRaisesRegex(PermissionError, "file blocked"):
                    sync_records(db, Source(), [record], cursor_value="2026-12-14T01:00:00Z")
            with db.connect() as connection:
                self.assertEqual(connection.execute("SELECT status FROM sync_runs").fetchone()[0], "failed")
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM quarantined_records").fetchone()[0], 0)
            self.assertIsNone(db.cursor("osv"))

    def test_osv_relations_follow_current_revision_without_duplicates(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(payload):
                return ingest_record(db, FetchedRecord(
                    envelope_from_payload("osv", payload), json.dumps(payload).encode()
                ))
            original = {"id": "OSV-2026-relations", "upstream": ["OSV-old"], "related": ["CVE-2026-1234"]}
            first = ingest(original)
            ingest(original)
            with db.connect() as connection:
                self.assertEqual(connection.execute(
                    "SELECT COUNT(*) FROM source_relations WHERE source_record_id=?", (first["source_record_id"],)
                ).fetchone()[0], 2)
            ingest({"id": "OSV-2026-relations", "related": ["CVE-2026-5678"]})
            with db.connect() as connection:
                relations = list(connection.execute(
                    "SELECT relation_type, related_record_id FROM source_relations WHERE source_record_id=?",
                    (first["source_record_id"],),
                ))
            self.assertEqual([(row[0], row[1]) for row in relations], [("related", "CVE-2026-5678")])
            self.assertEqual(len(db.revisions("osv", "OSV-2026-relations")), 2)

    def test_old_revision_identifier_is_not_current_match(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            for item in ({"id": "OSV-2026-a", "aliases": ["CVE-2026-1234"]}, {"id": "OSV-2026-a"}):
                ingest_record(db, FetchedRecord(envelope_from_payload("osv", item), json.dumps(item).encode()))
            self.assertEqual(find_vulnerabilities(db, "CVE-2026-1234"), [])
            self.assertEqual(find_vulnerabilities(db, "OSV-2026-A")[0]["source"], "osv")

    def test_merge_does_not_duplicate_sources(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(source, item):
                return ingest_record(db, FetchedRecord(envelope_from_payload(source, item), json.dumps(item).encode()))
            first = ingest("osv", {"id": "OSV-2026-1", "aliases": ["CVE-2026-1111"]})
            second = ingest("github", {"ghsa_id": "GHSA-abcd-efgh-ijkl"})
            ingest("github", {"ghsa_id": "GHSA-abcd-efgh-ijkl", "cve_id": "CVE-2026-1111"})
            view = build_resolved_view(db, first["vulnerability_id"])
            self.assertEqual(len(view["sources"]), 2)
            self.assertEqual(len({item["record_id"] for item in view["sources"]}), 2)
            self.assertEqual(len({row["vulnerability_id"] for row in find_vulnerabilities(db, "CVE-2026-1111")}), 1)

    def test_soft_candidates_use_current_indexed_packages(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(item):
                return ingest_record(db, FetchedRecord(envelope_from_payload("osv", item), json.dumps(item).encode()))
            ingest({"id": "OSV-2026-10", "affected": [{"package": {"name": "demo"}}]})
            ingest({"id": "OSV-2026-10", "affected": [{"package": {"name": "other"}}]})
            latest = ingest({"id": "OSV-2026-11", "affected": [{"package": {"name": "DEMO"}}]})
            self.assertEqual(latest["soft_candidates"], [])
            with db.connect() as connection:
                plan = [row["detail"] for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT * FROM affected_assertions WHERE lower(package_name)=?", ("demo",))]
            self.assertTrue(any("idx_affected_name_lower" in detail for detail in plan))

    def test_candidate_generation_bounds_popular_packages_and_records_skips(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(record_id, ecosystem="PyPI"):
                payload = {"id": record_id, "affected": [{"package": {"ecosystem": ecosystem, "name": "demo"}}]}
                return ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            with patch("vuln_aggregator.matching.MAX_PACKAGE_MATCHES", 2):
                first = ingest("OSV-2026-limit-1")
                ingest("OSV-2026-limit-2")
                third = ingest("OSV-2026-limit-3")
                self.assertEqual(len(third["soft_candidates"]), 2)
                fourth = ingest("OSV-2026-limit-4")
                self.assertEqual(fourth["soft_candidates"], [])
                other = ingest("OSV-2026-limit-5", ecosystem="npm")
                self.assertEqual(other["soft_candidates"], [])
            with db.connect() as connection:
                skips = list(connection.execute(
                    "SELECT package_key, reason FROM candidate_generation_skips WHERE source_record_id=?",
                    (fourth["source_record_id"],),
                ))
                self.assertEqual(len(skips), 1)
                self.assertEqual(json.loads(skips[0]["package_key"]), ["pypi", "demo"])
                self.assertIn("more than 2", skips[0]["reason"])
                plan = [row["detail"] for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT * FROM affected_assertions "
                    "WHERE lower(package_ecosystem) IS ? AND lower(package_name)=?", ("pypi", "demo"),
                )]
                self.assertTrue(any("idx_affected_ecosystem_name_lower" in detail for detail in plan))
            with patch("builtins.print") as printed:
                self.assertEqual(main(["--db", str(db.path), "candidate-skips", fourth["source_record_id"]]), 0)
            self.assertEqual(len(json.loads(printed.call_args[0][0])), 1)
            self.assertNotEqual(first["vulnerability_id"], fourth["vulnerability_id"])

    def test_candidate_limit_per_record_records_unsearched_package(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(record_id, packages):
                payload = {"id": record_id, "affected": [{"package": {"name": name}} for name in packages]}
                return ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            for name in ("a", "b", "c"):
                ingest(f"OSV-2026-{name}", [name])
            with patch("vuln_aggregator.matching.MAX_CANDIDATES_PER_RECORD", 2):
                result = ingest("OSV-2026-all", ["a", "b", "c"])
            self.assertEqual(len(result["soft_candidates"]), 2)
            with db.connect() as connection:
                row = connection.execute(
                    "SELECT package_key, reason FROM candidate_generation_skips WHERE source_record_id=?",
                    (result["source_record_id"],),
                ).fetchone()
                self.assertEqual(json.loads(row["package_key"]), [None, "c"])
                self.assertIn("per-record", row["reason"])

    def test_v2_database_adds_bounded_candidate_schema(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "db.sqlite"
            db = Database(path, Path(directory) / "raw")
            db.initialize()
            with db.connect() as connection:
                connection.execute("DROP TABLE candidate_generation_skips")
                connection.execute("PRAGMA user_version=2")
            upgraded = Database(path, Path(directory) / "raw")
            upgraded.initialize()
            with upgraded.connect() as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
                self.assertIsNotNone(connection.execute(
                    "SELECT name FROM sqlite_master WHERE name='candidate_generation_skips'"
                ).fetchone())

    def test_removed_alias_splits_entity_and_readdition_merges_again(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            def ingest(source, item):
                return ingest_record(db, FetchedRecord(envelope_from_payload(source, item), json.dumps(item).encode()))
            first = ingest("osv", {"id": "OSV-2026-2", "aliases": ["CVE-2026-1234"]})
            github = ingest("github", {"ghsa_id": "GHSA-abcd-efgh-ijkl", "cve_id": "CVE-2026-1234"})
            self.assertEqual(first["vulnerability_id"], github["vulnerability_id"])
            changed = ingest("osv", {"id": "OSV-2026-2"})
            cve_vulnerability = find_vulnerabilities(db, "CVE-2026-1234")[0]["vulnerability_id"]
            self.assertNotEqual(changed["vulnerability_id"], cve_vulnerability)
            self.assertEqual(len(build_resolved_view(db, cve_vulnerability)["sources"]), 1)
            with db.connect() as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM merge_decisions WHERE decision='split'").fetchone()[0], 1)
            restored = ingest("osv", {"id": "OSV-2026-2", "aliases": ["CVE-2026-1234"]})
            self.assertEqual(restored["vulnerability_id"], cve_vulnerability)
            self.assertEqual(len(build_resolved_view(db, restored["vulnerability_id"])["sources"]), 2)

    def test_github_public_rest_response_and_incremental_cutoff(self) -> None:
        connector = GitHubAdvisoryConnector()
        calls = []
        def get_json_with_headers(url, headers=None, params=None):
            calls.append((url, params))
            return [{"ghsa_id": "GHSA-abcd-efgh-ijkl", "updated_at": "2026-12-14T12:00:00Z",
                     "cvss_severities": {"cvss_v4": {"score": 8.1, "vector_string": "CVSS:4.0/X"}},
                     "cwes": [{"cwe_id": "CWE-79"}],
                     "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "demo"}}]},
                    {"ghsa_id": "GHSA-qrst-uvwx-yzab", "updated_at": "2026-12-12T12:00:00Z"}], {}
        connector.http.get_json_with_headers = get_json_with_headers
        since = datetime(2026, 12, 13, tzinfo=timezone.utc)
        records = list(connector.reviewed_records(since))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].envelope.payload["cvss"][0]["score"], 8.1)
        self.assertEqual(records[0].envelope.payload["cwe"][0]["cwe_id"], "CWE-79")
        self.assertEqual(calls[0][1]["updated"], ">=2026-12-13")
        connector.http.close()

    def test_v1_migration_preserves_history_and_allows_revert(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "db.sqlite"
            db = Database(path, Path(directory) / "raw")
            for summary in ("initial", "changed"):
                payload = {"id": "OSV-2026-4", "summary": summary}
                ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            with db.connect() as connection:
                connection.execute("PRAGMA foreign_keys = OFF")
                connection.executescript("""
                    CREATE TABLE old_revisions (
                        id TEXT PRIMARY KEY,
                        source_record_id TEXT NOT NULL REFERENCES source_records(id),
                        revision_number INTEGER NOT NULL,
                        content_hash TEXT NOT NULL,
                        normalized_json TEXT NOT NULL,
                        source_modified_at TEXT,
                        retrieved_at TEXT NOT NULL,
                        parser_version TEXT NOT NULL,
                        raw_artifact_id TEXT NOT NULL REFERENCES raw_artifacts(id),
                        withdrawn INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(source_record_id, revision_number),
                        UNIQUE(source_record_id, content_hash)
                    );
                    INSERT INTO old_revisions SELECT * FROM source_record_revisions;
                    DROP TABLE source_record_revisions;
                    ALTER TABLE old_revisions RENAME TO source_record_revisions;
                    PRAGMA user_version = 1;
                """)
            upgraded = Database(path, Path(directory) / "raw")
            upgraded.initialize()
            payload = {"id": "OSV-2026-4", "summary": "initial"}
            ingest_record(upgraded, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            self.assertEqual(len(upgraded.revisions("osv", "OSV-2026-4")), 3)
            with upgraded.connect() as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 4)
                self.assertEqual(list(connection.execute("PRAGMA foreign_key_check")), [])
                self.assertEqual(connection.execute("SELECT count(*) FROM text_assertions").fetchone()[0], 3)

    def test_public_rate_limit_waits_until_reset(self) -> None:
        attempts = []
        def handler(request):
            attempts.append(request)
            if len(attempts) == 1:
                return httpx.Response(403, headers={"X-RateLimit-Remaining": "0",
                                                     "X-RateLimit-Reset": str(__import__("time").time() + 2)})
            return httpx.Response(200, json={"ok": True})
        client = HttpClient(client=httpx.Client(transport=httpx.MockTransport(handler)))
        try:
            with patch("vuln_aggregator.connectors.base.time.sleep") as sleep:
                response = client.get_json("https://api.github.com/advisories")
            self.assertTrue(response["ok"])
            self.assertEqual(len(attempts), 2)
            self.assertGreaterEqual(sleep.call_args[0][0], 1)
        finally:
            client.close()

    def test_github_cursor_pagination_not_page_number(self) -> None:
        connector = GitHubAdvisoryConnector()
        calls = []
        def get_json_with_headers(url, headers=None, params=None):
            calls.append(dict(params))
            if "after" not in params:
                return ([{"ghsa_id": "GHSA-abcd-efgh-ijkl", "updated_at": "2026-12-14T12:00:00Z"}],
                        {"link": '<https://api.github.com/advisories?after=cursor-1>; rel="next"'})
            return ([{"ghsa_id": "GHSA-qrst-uvwx-yzab", "updated_at": "2026-12-13T12:00:00Z"}], {})
        connector.http.get_json_with_headers = get_json_with_headers
        records = list(connector.reviewed_records())
        self.assertEqual([record.envelope.record_id for record in records],
                         ["GHSA-abcd-efgh-ijkl", "GHSA-qrst-uvwx-yzab"])
        self.assertEqual(calls[1]["after"], "cursor-1")
        self.assertNotIn("page", calls[1])
        connector.http.close()

    def test_weekly_full_check_retries_failures(self) -> None:
        state = ScheduleState.empty()
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.assertEqual(run_weekly_check(None, state, start, lambda db, source, full: {"status": "succeeded"}), [])
        calls = []
        def sync(db, source, full=False):
            calls.append((source, full))
            return {"status": "failed" if source == "osv" else "succeeded"}
        later = datetime(2026, 12, 9, tzinfo=timezone.utc)
        results = run_weekly_check(None, state, later, sync)
        self.assertEqual(len(results), 3)
        self.assertEqual(calls, [("nvd", True), ("osv", True), ("github", True)])
        calls.clear()
        run_weekly_check(None, state, later, sync)
        self.assertEqual(calls, [("osv", True)])

    def test_weekly_checkpoint_survives_restart_and_failure(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "db.sqlite"
            db = Database(path, Path(directory) / "raw")
            start = datetime(2026, 12, 1, tzinfo=timezone.utc)
            later = datetime(2026, 12, 9, tzinfo=timezone.utc)
            state = ScheduleState.from_database(db)
            self.assertEqual(run_weekly_check(db, state, start, lambda *_args, **_kwargs: self.fail("too early")), [])
            state = ScheduleState.from_database(Database(path, Path(directory) / "raw"))
            self.assertEqual(state.last_full_check["osv"], start)
            calls = []
            def sync(_db, source, full=False):
                calls.append(source)
                return {"status": "failed" if source == "osv" else "succeeded"}
            run_weekly_check(db, state, later, sync)
            self.assertEqual(calls, ["nvd", "osv", "github"])
            state = ScheduleState.from_database(db)
            self.assertEqual(state.last_full_check["osv"], start)
            self.assertEqual(state.last_full_check["nvd"], later)
            calls.clear()
            run_weekly_check(db, state, later, sync)
            self.assertEqual(calls, ["osv"])

    def test_scheduler_restores_last_successful_sync(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            run_id = db.start_sync("nvd")
            db.finish_sync(run_id, True)
            failed_id = db.start_sync("osv")
            db.finish_sync(failed_id, False)
            state = ScheduleState.from_database(db)
            self.assertIn("nvd", state.last_run)
            self.assertNotIn("osv", state.last_run)

    def test_read_only_api_serves_resolved_provenance(self) -> None:
        with TemporaryDirectory() as directory:
            db = Database(Path(directory) / "db.sqlite", Path(directory) / "raw")
            payload = {"id": "OSV-2026-12", "aliases": ["CVE-2026-0012"]}
            ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(db))
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with db.connect() as connection:
                    previous = connection.execute("SELECT computed_at, view_json FROM resolved_views").fetchone()
                with db.connect() as writer:
                    writer.execute("BEGIN IMMEDIATE")
                    with urlopen(f"http://127.0.0.1:{server.server_port}/vulnerabilities/CVE-2026-0012") as response:
                        views = json.load(response)
                    with urlopen(f"http://127.0.0.1:{server.server_port}/records/osv/OSV-2026-12/revisions") as response:
                        self.assertEqual(len(json.load(response)), 1)
                self.assertEqual(len(views), 1)
                self.assertEqual(views[0]["sources"][0]["record_id"], "OSV-2026-12")
                self.assertTrue(Path(views[0]["sources"][0]["raw_path"]).is_file())
                with db.connect() as connection:
                    current = connection.execute("SELECT computed_at, view_json FROM resolved_views").fetchone()
                self.assertEqual(tuple(previous), tuple(current))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_cli_cnnvd_offline_import_and_show(self) -> None:
        with TemporaryDirectory() as directory:
            args = ["--db", str(Path(directory) / "db.sqlite"), "--raw-dir", str(Path(directory) / "raw")]
            fixture = Path(__file__).with_name("cnnvd_fixture.xml")
            with patch("builtins.print") as printed:
                self.assertEqual(main([*args, "ingest-file", "--source", "cnnvd", "--file", str(fixture)]), 0)
                self.assertEqual(main([*args, "show", "CVE-2025-43346"]), 0)
            self.assertEqual(json.loads(printed.call_args[0][0])[0]["sources"][0]["source"], "cnnvd")


if __name__ == "__main__":
    unittest.main()

