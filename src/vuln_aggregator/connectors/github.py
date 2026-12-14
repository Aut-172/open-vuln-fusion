from __future__ import annotations

import json
import re
from typing import Any, Iterator
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import envelope_from_payload


class GitHubAdvisoryConnector(Connector):
    source = "github"
    advisories_url = "https://api.github.com/advisories"

    def __init__(self, client: HttpClient | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or Settings.from_env()
        self.http = client or HttpClient(self.settings)

    @staticmethod
    def normalize_advisory(payload: dict[str, Any]) -> dict[str, Any]:
        if "ghsaId" in payload:
            cvss_severities = payload.get("cvssSeverities") or {}
            cvss_values = [value for value in (cvss_severities.get("cvssV3"), cvss_severities.get("cvssV4")) if value]
            vulnerabilities = payload.get("vulnerabilities", {}).get("nodes", [])
            cwes = payload.get("cwes", {}).get("nodes", [])
            return {
                "ghsa_id": payload.get("ghsaId"), "cve_id": payload.get("cveId"),
                "summary": payload.get("summary"), "description": payload.get("description"),
                "published_at": payload.get("publishedAt"), "updated_at": payload.get("updatedAt"),
                "withdrawn_at": payload.get("withdrawnAt"), "severity": payload.get("severity"),
                "identifiers": payload.get("identifiers", []), "references": payload.get("references", []),
                "vulnerabilities": vulnerabilities, "cvss": cvss_values or ([payload["cvss"]] if payload.get("cvss") else []),
                "cwe": cwes,
            }
        if "ghsa_id" in payload:
            normalized = dict(payload)
            cvss_severities = payload.get("cvss_severities") or {}
            normalized["cvss"] = [value for value in (cvss_severities.get("cvss_v3"), cvss_severities.get("cvss_v4")) if value]
            if not normalized["cvss"] and payload.get("cvss"):
                normalized["cvss"] = [payload["cvss"]]
            normalized["cwe"] = payload.get("cwes", [])
            return normalized
        return payload

    @classmethod
    def parse_advisory(cls, payload: dict[str, Any]) -> FetchedRecord:
        normalized = cls.normalize_advisory(payload)
        raw = json.dumps(normalized, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return FetchedRecord(envelope_from_payload("github", normalized, parser_version="github-graphql"), raw)

    def reviewed_records(self, since: datetime | None = None) -> Iterator[FetchedRecord]:
        cutoff = since.astimezone(timezone.utc) if since else None
        headers = {"Authorization": f"Bearer {self.settings.github_token}"} if self.settings.github_token else {}
        params: dict[str, Any] = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "desc"}
        if cutoff:
            params["updated"] = ">=" + cutoff.date().isoformat()
        cursors: set[str] = set()
        while True:
            response, response_headers = self.http.get_json_with_headers(self.advisories_url, headers=headers, params=params)
            if not isinstance(response, list):
                raise RuntimeError("GitHub advisories endpoint returned a non-list response")
            for node in response:
                updated = node.get("updated_at")
                if cutoff and updated and datetime.fromisoformat(updated.replace("Z", "+00:00")) <= cutoff:
                    return
                yield self.parse_advisory(node)
            match = re.search(r'<([^>]+)>;\s*rel="next"', response_headers.get("link", ""), re.I)
            if not match:
                break
            next_url = urlparse(match.group(1))
            if next_url.scheme != "https" or next_url.netloc != "api.github.com" or next_url.path != "/advisories":
                raise RuntimeError("unexpected GitHub advisory pagination URL")
            cursor = parse_qs(next_url.query).get("after", [None])[0]
            if not cursor or cursor in cursors:
                raise RuntimeError("invalid or repeated GitHub advisory pagination cursor")
            cursors.add(cursor)
            params["after"] = cursor
