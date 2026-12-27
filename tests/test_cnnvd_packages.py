from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx

from vuln_aggregator.cnnvd_download import APP_ID, CnnvdAuthError
from vuln_aggregator.cnnvd_packages import (
    _download_package,
    list_cnnvd_packages,
    parse_year_selection,
    select_yearly_packages,
)


class CnnvdPackageTests(unittest.TestCase):
    def test_default_selects_latest_yearly_package(self) -> None:
        packages = [
            {"id": "1" * 32, "frequencyType": "yearly", "year": 2025,
             "packageName": "vuln_2025_without_pav_u1.tar.gz", "packageSize": 10,
             "updateTime": "2026-01-01"},
            {"id": "2" * 32, "frequencyType": "yearly", "year": 2026,
             "packageName": "vuln_2026_without_pav_u1.tar.gz", "packageSize": 20,
             "updateTime": "2026-01-01"},
            {"id": "3" * 32, "frequencyType": "yearly", "year": 2026,
             "packageName": "vuln_2026_newer_without_pav_u1.tar.gz", "packageSize": 21,
             "updateTime": "2026-12-28"},
            {"id": "4" * 32, "frequencyType": "monthly", "year": 2026, "month": 12,
             "packageName": "vuln_202612_without_pav_u1.tar.gz", "packageSize": 5},
            {"id": "5" * 32, "frequencyType": "daily", "year": 2026, "month": 12, "day": 24,
             "packageName": "vuln_20261224_without_pav_u1.tar.gz", "packageSize": 1},
        ]
        selected = select_yearly_packages(packages)
        self.assertEqual([package["year"] for package in selected], [2026])
        self.assertEqual(selected[0]["packageName"],
                         "vuln_2026_newer_without_pav_u1.tar.gz")
        self.assertEqual([package["year"] for package in select_yearly_packages(packages, [2025])], [2025])
        self.assertEqual([package["year"] for package in select_yearly_packages(packages, all_years=True)],
                         [2026, 2025])
        with self.assertRaisesRegex(ValueError, "no yearly CNNVD package"):
            select_yearly_packages(packages, [1999])

    def test_year_selection_parser_accepts_all_ranges_and_lists(self) -> None:
        self.assertEqual(parse_year_selection("all"), (True, []))
        self.assertEqual(parse_year_selection("2020-2022"), (False, [2020, 2021, 2022]))
        self.assertEqual(parse_year_selection("2020,2022 2024"), (False, [2020, 2022, 2024]))
        with self.assertRaisesRegex(ValueError, "invalid year"):
            parse_year_selection("not-a-year")
        with self.assertRaisesRegex(ValueError, "invalid year range"):
            parse_year_selection("2024-2020")

    def test_package_list_signs_and_reads_all_pages(self) -> None:
        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/tourist/sign"):
                self.assertEqual(request.headers["X-Appid"], APP_ID)
                return httpx.Response(200, json={"code": 200, "data": "signature"})
            if request.url.path.endswith("/getXmlVulDownloadList"):
                self.assertEqual(request.headers["X-Sign"], "signature")
                self.assertEqual(request.headers["token"], "test-token")
                page = json.loads(request.content)["page"]
                return httpx.Response(200, json={
                    "code": 200,
                    "data": {"total": 2,
                             "records": [{"id": f"{page}" * 32}]},
                })
            raise AssertionError(f"unexpected request {request.url}")

        with httpx.Client(transport=httpx.MockTransport(respond)) as client, \
                patch("vuln_aggregator.cnnvd_packages.LIST_PAGE_SIZE", 1):
            packages = list_cnnvd_packages(client, token="test-token")
        self.assertEqual(len(packages), 2)
        self.assertEqual([package["id"][0] for package in packages], ["1", "2"])

    def test_download_package_streams_to_atomic_file(self) -> None:
        data = b"official-package-bytes"
        package = {
            "id": "a" * 32,
            "packageName": "vuln_2026_without_pav_u1.tar.gz",
            "packageSize": len(data),
            "frequencyType": "yearly",
            "year": 2026,
            "updateTime": "2026-12-28",
        }

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/downloadXmlVulPackage"):
                self.assertEqual(request.url.params["packageId"], package["id"])
                self.assertEqual(request.headers["token"], "test-token")
                return httpx.Response(200, json={
                    "code": 200,
                    "data": "https://www.cnnvd.org.cn/cnnvd-vul-xml/u1/package.tar.gz",
                })
            if request.url.path == "/cnnvd-vul-xml/u1/package.tar.gz":
                self.assertNotIn("token", request.headers)
                return httpx.Response(200, content=data,
                                      headers={"Content-Length": str(len(data))})
            raise AssertionError(f"unexpected request {request.url}")

        with TemporaryDirectory() as directory, httpx.Client(
                transport=httpx.MockTransport(respond)) as client:
            destination = Path(directory) / package["packageName"]
            result = _download_package(client, package, destination, "test-token", False)
            self.assertEqual(destination.read_bytes(), data)
            self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(result["size"], len(data))
            self.assertFalse(any(path.name.endswith(".part") for path in Path(directory).iterdir()))

    def test_download_rejects_size_mismatch_and_permission_error(self) -> None:
        package = {
            "id": "b" * 32,
            "packageName": "vuln_2026_without_pav_u1.tar.gz",
            "packageSize": 100,
            "frequencyType": "yearly",
            "year": 2026,
        }

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/downloadXmlVulPackage"):
                return httpx.Response(200, json={
                    "code": 200,
                    "data": "https://www.cnnvd.org.cn/cnnvd-vul-xml/u1/package.tar.gz",
                })
            return httpx.Response(200, content=b"short")

        with TemporaryDirectory() as directory, httpx.Client(
                transport=httpx.MockTransport(respond)) as client:
            destination = Path(directory) / package["packageName"]
            with self.assertRaisesRegex(RuntimeError, "Content-Length|size mismatch"):
                _download_package(client, package, destination, "test-token", False)
            self.assertFalse(destination.exists())

        def denied(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={
                "code": 5101, "message": "下载权限不足", "data": None})

        with TemporaryDirectory() as directory, httpx.Client(
                transport=httpx.MockTransport(denied)) as client:
            with self.assertRaises(CnnvdAuthError):
                _download_package(client, package, Path(directory) / "out.tar.gz",
                                  "test-token", False)


if __name__ == "__main__":
    unittest.main()
