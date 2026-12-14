from __future__ import annotations

import json
from typing import Any, Iterator
from datetime import datetime, timezone

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import envelope_from_payload


class GitHubAdvisoryConnector(Connector):
    source = "github"
    graphql_url = "https://api.github.com/graphql"
    advisories_url = "https://api.github.com/advisories"
    query = """
    query($cursor: String) {
      securityAdvisories(first: 100, after: $cursor, classifications: [GENERAL], orderBy: {field: UPDATED_AT, direction: DESC}) {
        nodes {
          ghsaId
          cveId
          summary
          description
          publishedAt
          updatedAt
          withdrawnAt
          severity
          identifiers { value }
          references { url }
          vulnerabilities(first: 100) { nodes { package { ecosystem name } vulnerableVersionRange firstPatchedVersion { identifier } } }
          cvssSeverities { cvssV3 { score vectorString } cvssV4 { score vectorString } }
          cwes(first: 20) { nodes { cweId name description } }
        }
        pageInfo { hasNextPage endCursor }
      }
    }
    """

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
        page = 1
        while True:
            params: dict[str, Any] = {"type": "reviewed", "per_page": 100, "sort": "updated", "direction": "desc", "page": page}
            if cutoff:
                params["updated"] = ">=" + cutoff.date().isoformat()
            response = self.http.get_json(self.advisories_url, headers=headers, params=params)
            if not isinstance(response, list):
                raise RuntimeError("GitHub advisories endpoint returned a non-list response")
            for node in response:
                updated = node.get("updated_at")
                if cutoff and updated and datetime.fromisoformat(updated.replace("Z", "+00:00")) <= cutoff:
                    return
                yield self.parse_advisory(node)
            if len(response) < 100:
                break
            page += 1

