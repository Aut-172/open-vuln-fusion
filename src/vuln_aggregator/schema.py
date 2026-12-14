from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, Field, field_validator


IDENTIFIER_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b", re.I)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def normalize_identifier(value: str) -> str:
    return value.strip().upper()


def extract_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(extract_text(item) for item in value)
    if isinstance(value, dict):
        return " ".join(extract_text(item) for item in value.values())
    return ""


def extract_identifiers(payload: dict[str, Any], source: str) -> set[str]:
    identifiers: set[str] = set()
    source = source.lower()
    if source == "osv":
        if payload.get("id"):
            identifiers.add(normalize_identifier(str(payload["id"])))
        identifiers.update(normalize_identifier(str(item)) for item in payload.get("aliases", []) if item)
    elif source == "nvd":
        cve = payload.get("cve", payload).get("id") if isinstance(payload.get("cve", payload), dict) else None
        if cve:
            identifiers.add(normalize_identifier(str(cve)))
    elif source == "github":
        for key in ("ghsa_id", "ghsaId", "cve_id", "cveId"):
            if payload.get(key):
                identifiers.add(normalize_identifier(str(payload[key])))
        for item in payload.get("identifiers", []) or []:
            value = item.get("value") if isinstance(item, dict) else item
            if value:
                identifiers.add(normalize_identifier(str(value)))
    elif source == "cisa":
        if payload.get("cveID"):
            identifiers.add(normalize_identifier(str(payload["cveID"])))
    elif source == "cnnvd":
        for key in ("id", "cnnvd_id", "cnnvdId", "cve", "cve_id"):
            if payload.get(key):
                identifiers.add(normalize_identifier(str(payload[key])))
    text = extract_text(payload)
    identifiers.update(normalize_identifier(match) for match in IDENTIFIER_RE.findall(text))
    return identifiers


class SourceRecordEnvelope(BaseModel):
    source: str
    record_id: str = Field(min_length=1)
    payload: dict[str, Any]
    source_modified_at: str | None = None
    withdrawn: bool = False
    parser_version: str = "1"

    @field_validator("source", "record_id")
    @classmethod
    def strip_required(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


def envelope_from_payload(source: str, payload: dict[str, Any], parser_version: str = "1") -> SourceRecordEnvelope:
    source = source.lower()
    record_id = ""
    modified = None
    withdrawn = False
    if source == "osv":
        record_id = str(payload.get("id", ""))
        modified = payload.get("modified")
        withdrawn = bool(payload.get("withdrawn"))
    elif source == "nvd":
        cve = payload.get("cve", payload)
        record_id = str(cve.get("id", "")) if isinstance(cve, dict) else ""
        modified = cve.get("lastModified") if isinstance(cve, dict) else None
        withdrawn = str(cve.get("vulnStatus", "")).lower() == "rejected" if isinstance(cve, dict) else False
    elif source == "github":
        record_id = str(payload.get("ghsa_id", payload.get("ghsaId", "")))
        modified = payload.get("updated_at", payload.get("updatedAt"))
        withdrawn = bool(payload.get("withdrawn_at", payload.get("withdrawnAt")))
    elif source == "cisa":
        record_id = str(payload.get("cveID", ""))
        modified = payload.get("dateReleased", payload.get("catalogVersion"))
    elif source == "cnnvd":
        record_id = str(payload.get("cnnvd_id", payload.get("id", "")))
        modified = payload.get("modified")
    return SourceRecordEnvelope(
        source=source,
        record_id=record_id,
        payload=payload,
        source_modified_at=modified,
        withdrawn=withdrawn,
        parser_version=parser_version,
    )

