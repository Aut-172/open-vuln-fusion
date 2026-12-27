from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

from .connectors.base import Connector, FetchedRecord
from .connectors.cisa import CisaKevConnector
from .connectors.cnnvd import CnnvdConnector
from .connectors.github import GitHubAdvisoryConnector
from .connectors.nvd import NvdConnector
from .connectors.osv import OsvConnector
from .db import Database
from .matching import assign_vulnerability, build_resolved_view, generate_hard_decisions, generate_soft_candidates
from .schema import SourceRecordEnvelope, envelope_from_payload, utc_now
from .config import Settings


def ingest_record(db: Database, record: FetchedRecord, sync_run_id: str | None = None) -> dict[str, Any]:
    result = db.ingest(record.envelope, record.raw_bytes, record.content_type, sync_run_id)
    vulnerability_id = assign_vulnerability(db, result["source_record_id"])
    result["vulnerability_id"] = vulnerability_id
    result["hard_decisions"] = generate_hard_decisions(db, result["source_record_id"])
    result["soft_candidates"] = generate_soft_candidates(db, result["source_record_id"])
    build_resolved_view(db, vulnerability_id)
    return result


def ingest_payload(db: Database, source: str, payload: dict[str, Any], raw_bytes: bytes | None = None,
                   sync_run_id: str | None = None) -> dict[str, Any]:
    try:
        envelope = envelope_from_payload(source, payload)
    except Exception as exc:
        quarantine_id = db.quarantine(source, None, f"schema validation failed: {exc}", payload, sync_run_id)
        return {"status": "quarantined", "quarantine_id": quarantine_id}
    return ingest_record(db, FetchedRecord(envelope, raw_bytes or json.dumps(payload, ensure_ascii=False).encode()), sync_run_id)


def sync_records(db: Database, connector: Connector, records: Iterable[FetchedRecord], cursor_value: str | None = None) -> dict[str, Any]:
    db.initialize()
    run_id = db.start_sync(connector.source, cursor_start=db.cursor(connector.source), cursor_end=cursor_value)
    stats = {"fetched": 0, "created": 0, "updated": 0, "quarantined": 0}
    try:
        try:
            for record in records:
                stats["fetched"] += 1
                try:
                    result = ingest_record(db, record, run_id)
                    if result["status"] == "created":
                        stats["created"] += 1
                    elif result["status"] == "updated":
                        stats["updated"] += 1
                except (sqlite3.OperationalError, OSError, MemoryError):
                    raise
                except Exception as exc:
                    db.quarantine(connector.source, record.envelope.record_id, str(exc), record.envelope.payload, run_id)
                    stats["quarantined"] += 1
        finally:
            snapshot = getattr(connector, "last_raw", None)
            if snapshot is not None:
                db.save_raw(connector.source, snapshot, "application/json", sync_run_id=run_id)
        if stats["quarantined"]:
            db.finish_sync(run_id, False, stats, error="one or more records quarantined")
            return {"run_id": run_id, "status": "failed", **stats}
        db.finish_sync(run_id, True, stats, cursor_value=cursor_value)
        return {"run_id": run_id, "status": "succeeded", **stats}
    except BaseException as exc:
        db.finish_sync(run_id, False, stats, error=str(exc) or type(exc).__name__)
        raise


def parse_file_records(source: str, path: str | Path) -> list[FetchedRecord]:
    path = Path(path)
    raw = path.read_bytes()
    lower_name = path.name.lower()
    if source.lower() == "cnnvd" and lower_name.endswith((".tar.gz", ".tgz")):
        from .connectors.cnnvd import CnnvdConnector
        return list(CnnvdConnector().records_from_tar_gz(raw))
    if source.lower() == "cnnvd" and path.suffix.lower() == ".zip":
        from .connectors.cnnvd import CnnvdConnector
        return list(CnnvdConnector().records_from_zip(raw))
    if path.suffix.lower() == ".xml":
        from .connectors.cnnvd import CnnvdConnector
        return list(CnnvdConnector().records_from_xml(raw))
    payload = json.loads(raw)
    if source == "nvd" and isinstance(payload, dict) and "vulnerabilities" in payload:
        return NvdConnector.parse_page(payload)
    if source == "cisa" and isinstance(payload, dict) and "vulnerabilities" in payload:
        return CisaKevConnector.parse_catalog(payload)
    if source == "github" and isinstance(payload, list):
        return [GitHubAdvisoryConnector.parse_advisory(item) for item in payload]
    if not isinstance(payload, dict):
        raise ValueError("input JSON must be an object or a supported source collection")
    return [FetchedRecord(envelope_from_payload(source, payload), raw)]


def _cursor_since(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _cisa_reconciled_records(db: Database, records: Iterable[FetchedRecord]) -> Iterable[FetchedRecord]:
    """Mark removals only after a complete, validated catalog has been consumed."""
    seen: set[str] = set()
    for record in records:
        seen.add(record.envelope.record_id)
        yield record
    if not seen:
        raise ValueError("empty CISA KEV catalog: refusing to mark records removed")
    with db.connect() as connection:
        missing = list(connection.execute(
            """SELECT s.record_key, r.normalized_json FROM source_records s
               JOIN source_record_revisions r ON r.id=s.current_revision_id
               WHERE s.source='cisa' AND r.withdrawn=0"""
        ))
    for row in missing:
        if row["record_key"] in seen:
            continue
        payload = json.loads(row["normalized_json"])
        payload["_catalog_removed"] = True
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        yield FetchedRecord(envelope_from_payload("cisa", payload, parser_version="cisa-kev-removal"), raw)


def sync_source(db: Database, source: str, full: bool = False, archive_path: str | Path | None = None) -> dict[str, Any]:
    db.initialize()
    source = source.lower()
    if archive_path is not None and source != "osv":
        raise ValueError("--archive is supported only for OSV")
    cursor_end = utc_now()
    if source == "osv":
        connector = OsvConnector()
        previous = db.cursor(source)
        since = _cursor_since(previous) - timedelta(minutes=10) if previous and not full else None
        records = connector.records_from_path(archive_path) if archive_path is not None else (
            connector.all_records() if full or not previous else connector.modified_records(since)
        )
    elif source == "nvd":
        connector = NvdConnector()
        now = datetime.now(timezone.utc)
        previous = db.cursor(source)
        try:
            start = datetime.fromisoformat(previous.replace("Z", "+00:00")) if previous else now - timedelta(hours=4)
        except ValueError:
            start = now - timedelta(hours=4)
        records = connector.pages() if full else connector.pages(start=start - timedelta(minutes=10), end=now)
    elif source == "github":
        connector = GitHubAdvisoryConnector()
        previous = db.cursor(source)
        since = _cursor_since(previous) - timedelta(minutes=10) if previous and not full else None
        records = connector.reviewed_records(since)
    elif source == "cisa":
        connector = CisaKevConnector()
        records = _cisa_reconciled_records(db, connector.records())
    elif source == "cnnvd":
        path = Settings.from_env().cnnvd_xml_path
        if not path or not path.exists():
            raise RuntimeError("CNNVD_XML_PATH is required for offline CNNVD synchronization")
        connector = CnnvdConnector()
        records = parse_file_records("cnnvd", path)
    else:
        raise ValueError(f"network sync is not implemented for source {source!r}")
    try:
        return sync_records(db, connector, records, cursor_value=cursor_end)
    finally:
        if hasattr(connector, "http"):
            connector.http.close()


def show_identifier(db: Database, identifier: str) -> list[dict[str, Any]]:
    from .matching import find_vulnerabilities
    ids = dict.fromkeys(row["vulnerability_id"] for row in find_vulnerabilities(db, identifier))
    return [build_resolved_view(db, vulnerability_id) for vulnerability_id in ids]

