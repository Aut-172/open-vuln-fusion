from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vuln_aggregator.cnnvd_batch import (
    MAX_BATCH_IDS,
    batch_download,
    read_detail_ids,
)
from vuln_aggregator.cnnvd_download import CnnvdAuthError


class CnnvdBatchTests(unittest.TestCase):
    def test_id_file_parses_comments_commas_whitespace_and_duplicates(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ids.txt"
            path.write_text(
                "# selected details\n800238065, 800161229\n\n"
                "800166315;800238065  # duplicate\n",
                encoding="utf-8",
            )
            self.assertEqual(
                read_detail_ids(path),
                ["800238065", "800161229", "800166315"],
            )

    def test_id_file_rejects_invalid_ids_and_oversized_lists(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ids.txt"
            path.write_text("800238065\nnot-an-id\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid CNNVD detail ID"):
                read_detail_ids(path)
            path.write_text(
                "\n".join(str(800000000 + number) for number in range(MAX_BATCH_IDS + 1)),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "above the limit"):
                read_detail_ids(path)

    def test_batch_skips_existing_and_continues_past_one_failure(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            ids_file = root / "ids.txt"
            ids_file.write_text("1\n2\n3\n", encoding="utf-8")
            out_dir = root / "out"
            out_dir.mkdir()
            (out_dir / "cnnvd-1.xml").write_text("already here", encoding="utf-8")

            calls = []

            def fake_fetch(detail_id, destination, token=None, client=None):
                calls.append(detail_id)
                if detail_id == "2":
                    raise RuntimeError("temporary failure")
                return {"path": str(destination), "sha256": "abc", "records": 1,
                        "record_ids": ["CNNVD-2026-1"]}

            with patch("vuln_aggregator.cnnvd_batch.fetch_detail_xml", side_effect=fake_fetch), \
                    patch("vuln_aggregator.cnnvd_batch.time.sleep"):
                result = batch_download(ids_file, out_dir, token="test-token", delay=0.5)

            self.assertEqual(calls, ["2", "3"])
            self.assertEqual(result["downloaded"], 1)
            self.assertEqual(result["skipped_existing"], 1)
            self.assertEqual(result["failed"], 1)
            self.assertEqual(result["not_attempted"], 0)
            self.assertIsNone(result["stopped_reason"])
            self.assertEqual(result["results"][0]["status"], "skipped")
            self.assertEqual(result["results"][1]["status"], "failed")
            self.assertEqual(result["results"][2]["status"], "downloaded")

    def test_batch_stops_on_authentication_error(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            ids_file = root / "ids.txt"
            ids_file.write_text("1\n2\n3\n", encoding="utf-8")
            with patch("vuln_aggregator.cnnvd_batch.fetch_detail_xml",
                       side_effect=CnnvdAuthError("session expired")) as fetch:
                result = batch_download(ids_file, root / "out", token="test-token")
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(result["failed"], 1)
            self.assertEqual(result["not_attempted"], 2)
            self.assertEqual(result["not_attempted_ids"], ["2", "3"])
            self.assertIn("authentication", result["stopped_reason"])

    def test_batch_logs_in_once_for_missing_files(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            ids_file = root / "ids.txt"
            ids_file.write_text("1\n2\n", encoding="utf-8")

            def fake_fetch(detail_id, destination, token=None, client=None):
                return {"path": str(destination), "sha256": "abc", "records": 1,
                        "record_ids": ["CNNVD-2026-1"]}

            with patch.dict(os.environ, {"CNNVD_TOKEN": ""}), \
                    patch("vuln_aggregator.cnnvd_batch.login_with_fallback",
                          return_value="test-token") as login, \
                    patch("vuln_aggregator.cnnvd_batch.fetch_detail_xml",
                          side_effect=fake_fetch), \
                    patch("vuln_aggregator.cnnvd_batch.time.sleep"):
                result = batch_download(ids_file, root / "out", email="test@example.com",
                                        delay=0.5)
            login.assert_called_once()
            self.assertEqual(result["downloaded"], 2)


if __name__ == "__main__":
    unittest.main()
