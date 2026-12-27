from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vuln_aggregator.backup import create_backup, restore_backup, verify_backup
from vuln_aggregator.cli import main
from vuln_aggregator.db import Database
from vuln_aggregator.matching import build_resolved_view
from vuln_aggregator.schema import envelope_from_payload
from vuln_aggregator.service import FetchedRecord, ingest_record


class BackupTests(unittest.TestCase):
    def test_backup_restore_preserves_history_and_relocates_raw_files(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = Database(root / "original.db", root / "original-raw")
            for summary in ("before", "after"):
                payload = {"id": "OSV-2026-backup", "aliases": ["CVE-2026-1111"], "summary": summary}
                result = ingest_record(db, FetchedRecord(
                    envelope_from_payload("osv", payload), json.dumps(payload).encode()
                ))
            build_resolved_view(db, result["vulnerability_id"])
            bundle = root / "portable"
            manifest = create_backup(db, bundle)
            self.assertEqual(manifest["raw_count"], 2)
            self.assertEqual(verify_backup(bundle), manifest)
            destination = Database(root / "elsewhere" / "restored.db", root / "other-raw")
            self.assertEqual(restore_backup(bundle, destination), manifest)
            self.assertEqual(len(destination.revisions("osv", "OSV-2026-backup")), 2)
            with destination.connect() as connection:
                paths = list(connection.execute("SELECT path, sha256 FROM raw_artifacts"))
                self.assertEqual(connection.execute("SELECT count(*) FROM resolved_views").fetchone()[0], 0)
            self.assertEqual(len(paths), 2)
            for path, digest in paths:
                self.assertEqual(Path(path).parent, destination.raw_root.resolve())
                self.assertTrue(Path(path).is_file())
                self.assertEqual(Path(path).name, digest)
            view = build_resolved_view(destination, result["vulnerability_id"], persist=False)
            self.assertEqual(view["sources"][0]["payload"]["summary"], "after")
            self.assertEqual(view["sources"][0]["raw_path"], next(
                path for path, digest in paths if digest == view["sources"][0]["raw_sha256"]
            ))
            with self.assertRaises(FileExistsError):
                restore_backup(bundle, destination)

    def test_incomplete_or_corrupt_backup_is_not_published_or_restored(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db = Database(root / "original.db", root / "raw")
            payload = {"id": "OSV-2026-backup"}
            ingest_record(db, FetchedRecord(envelope_from_payload("osv", payload), json.dumps(payload).encode()))
            with db.connect() as connection:
                original = Path(connection.execute("SELECT path FROM raw_artifacts").fetchone()[0])
            original.unlink()
            with self.assertRaises(FileNotFoundError):
                create_backup(db, root / "missing")
            self.assertFalse((root / "missing").exists())
            original.write_bytes(json.dumps(payload).encode())
            bundle = root / "bundle"
            create_backup(db, bundle)
            artifact = next((bundle / "raw").iterdir())
            artifact.write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_backup(bundle)
            destination = Database(root / "restored.db", root / "restored-raw")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                restore_backup(bundle, destination)
            self.assertFalse(destination.path.exists())
            self.assertFalse(destination.raw_root.exists())

    def test_cli_backup_verification_does_not_initialize_missing_database(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(FileNotFoundError):
                main(["--db", str(root / "missing.db"), "backup", str(root / "bundle")])
            self.assertFalse((root / "missing.db").exists())
