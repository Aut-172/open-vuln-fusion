from __future__ import annotations

import json
from typing import Any, Iterator

from .base import Connector, FetchedRecord, HttpClient
from ..config import Settings
from ..schema import envelope_from_payload


class GitHubAdvisoryConnector(Connector):
    source = "github"
    graphql_url = "https://api.github.com/graphql"
    query = """
    query($cursor: String) {
      securityAdvisories(first: 100, after: $cursor, classifications: [GENERAL], orderBy: {field: UPDATED_AT, direction: ASC}) {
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
            return {
                "ghsa_id": payload.get("ghsaId"),
                "cve_id": payload.get("cveId"),
                "summary": payload.get("summary"),
                "description": payload.get("description"),
                "published_at": payload.get("publishedAt"),
                "updated_at": payload.get("updatedAt"),
                "withdrawn_at": payload.get("withdrawnAt"),
                "severity": payload.get("severity"),
                "identifiers": payload.get("identifiers", []),
                "references": payload.get("references", []),
                "vulnerabilities": payload.get("vulnerabilities", {}).get("nodes", []),
                "cvss": cvss_values or ([payload["cvss"]] if payload.get("cvss") else []),
                "cwe": payload.get("cwes", {}).get("nodes", []),
            }
        return payload

    @classmethod
    def parse_advisory(cls, payload: dict[str, Any]) -> FetchedRecord:
        normalized = cls.normalize_advisory(payload)
        raw = json.dumps(normalized, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return FetchedRecord(envelope_from_payload("github", normalized, parser_version="github-graphql"), raw)

    def reviewed_records(self) -> Iterator[FetchedRecord]:
        cursor = None
        headers = {"Authorization": f"Bearer {self.settings.github_token}"} if self.settings.github_token else {}
        while True:
            response = self.http.post_json(self.graphql_url, {"query": self.query, "variables": {"cursor": cursor}}, headers=headers)
            if response.get("errors"):
                raise RuntimeError(json.dumps(response["errors"], ensure_ascii=False))
            connection = response.get("data", {}).get("securityAdvisories", {})
            for node in connection.get("nodes", []):
                yield self.parse_advisory(node)
            page_info = connection.get("pageInfo", {})
            if not page_info.get("hasNextPage"):
                break
            cursor = page_info.get("endCursor")
            if not cursor:
                break

