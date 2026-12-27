from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from threading import Lock
from typing import Any, Iterator
from uuid import uuid4

from .schema import (
    SourceRecordEnvelope,
    canonical_json,
    extract_identifiers,
    extract_text,
    sha256_bytes,
    utc_now,
)


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS data_sources (
    name TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    base_url TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sync_runs (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL REFERENCES data_sources(name),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    cursor_start TEXT,
    cursor_end TEXT,
    fetched_count INTEGER NOT NULL DEFAULT 0,
    created_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    quarantined_count INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE TABLE IF NOT EXISTS sync_cursors (
    source TEXT PRIMARY KEY REFERENCES data_sources(name),
    cursor_value TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scheduler_checkpoints (
    source TEXT PRIMARY KEY REFERENCES data_sources(name),
    first_seen_at TEXT NOT NULL,
    last_full_check_at TEXT
);
CREATE TABLE IF NOT EXISTS raw_artifacts (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL REFERENCES data_sources(name),
    sha256 TEXT NOT NULL UNIQUE,
    path TEXT NOT NULL UNIQUE,
    content_type TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    source_modified_at TEXT,
    sync_run_id TEXT REFERENCES sync_runs(id)
);
CREATE TABLE IF NOT EXISTS source_records (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL REFERENCES data_sources(name),
    record_key TEXT NOT NULL,
    current_revision_id TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(source, record_key)
);
CREATE TABLE IF NOT EXISTS source_record_revisions (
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
    UNIQUE(source_record_id, revision_number)
);
CREATE TABLE IF NOT EXISTS source_fetch_observations (
    id TEXT PRIMARY KEY,
    source_record_id TEXT NOT NULL REFERENCES source_records(id),
    content_hash TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    sync_run_id TEXT REFERENCES sync_runs(id)
);
CREATE TABLE IF NOT EXISTS identifier_assertions (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    identifier TEXT NOT NULL,
    assertion_type TEXT NOT NULL,
    origin TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS text_assertions (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    field_name TEXT NOT NULL,
    language TEXT,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS severity_assessments (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    scheme TEXT,
    score REAL,
    vector TEXT,
    severity TEXT,
    source_field TEXT NOT NULL,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS affected_assertions (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    package_ecosystem TEXT,
    package_name TEXT,
    purl TEXT,
    range_text TEXT,
    fixed_version TEXT,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS version_events (
    id TEXT PRIMARY KEY,
    affected_assertion_id TEXT NOT NULL REFERENCES affected_assertions(id),
    event_type TEXT NOT NULL,
    version TEXT,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS weakness_assertions (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    weakness_id TEXT NOT NULL,
    source_field TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reference_assertions (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    url TEXT NOT NULL,
    reference_type TEXT,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS exploitation_evidence (
    id TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    evidence_type TEXT NOT NULL,
    value TEXT,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_relations (
    id TEXT PRIMARY KEY,
    source_record_id TEXT NOT NULL REFERENCES source_records(id),
    related_source TEXT NOT NULL,
    related_record_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    raw_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS record_vulnerability_assertions (
    id TEXT PRIMARY KEY,
    source_record_id TEXT NOT NULL REFERENCES source_records(id),
    vulnerability_id TEXT NOT NULL REFERENCES vulnerabilities(id),
    relation_type TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    explanation TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(source_record_id, vulnerability_id, rule_code)
);
CREATE TABLE IF NOT EXISTS merge_decisions (
    id TEXT PRIMARY KEY,
    left_record_id TEXT NOT NULL REFERENCES source_records(id),
    right_record_id TEXT NOT NULL REFERENCES source_records(id),
    decision TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    explanation TEXT NOT NULL,
    confidence REAL,
    created_at TEXT NOT NULL,
    UNIQUE(left_record_id, right_record_id, rule_code)
);
CREATE TABLE IF NOT EXISTS candidate_generation_skips (
    id TEXT PRIMARY KEY,
    source_record_id TEXT NOT NULL REFERENCES source_records(id),
    revision_id TEXT NOT NULL REFERENCES source_record_revisions(id),
    package_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(revision_id, package_key)
);
CREATE TABLE IF NOT EXISTS resolved_views (
    vulnerability_id TEXT PRIMARY KEY REFERENCES vulnerabilities(id),
    computed_at TEXT NOT NULL,
    view_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantined_records (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    record_key TEXT,
    raw_path TEXT,
    reason TEXT NOT NULL,
    payload_json TEXT,
    sync_run_id TEXT REFERENCES sync_runs(id),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_record_identifier ON identifier_assertions(identifier);
CREATE INDEX IF NOT EXISTS idx_revision_hash ON source_record_revisions(content_hash);
CREATE INDEX IF NOT EXISTS idx_revision_record ON source_record_revisions(source_record_id, revision_number);
CREATE INDEX IF NOT EXISTS idx_reference_url ON reference_assertions(url);
CREATE INDEX IF NOT EXISTS idx_affected_package ON affected_assertions(package_ecosystem, package_name);
CREATE INDEX IF NOT EXISTS idx_source_current_revision ON source_records(current_revision_id);
CREATE INDEX IF NOT EXISTS idx_affected_name_lower ON affected_assertions(lower(package_name));
CREATE INDEX IF NOT EXISTS idx_affected_ecosystem_name_lower ON affected_assertions(lower(package_ecosystem), lower(package_name));
CREATE INDEX IF NOT EXISTS idx_candidate_skip_record ON candidate_generation_skips(source_record_id);
CREATE INDEX IF NOT EXISTS idx_version_event_type ON version_events(event_type, version);
CREATE INDEX IF NOT EXISTS idx_merge_decision_pair ON merge_decisions(left_record_id, right_record_id);
"""


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> bool:
        try:
            return bool(super().__exit__(exc_type, exc_value, traceback))
        finally:
            self.close()


SOURCE_INFO = {
    "osv": ("OSV", "https://api.osv.dev/v1"),
    "nvd": ("NVD", "https://services.nvd.nist.gov/rest/json/cves/2.0"),
    "github": ("GitHub Advisory Database", "https://api.github.com/advisories"),
    "cisa": ("CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    "cnnvd": ("CNNVD", None),
}


def _verify_raw_file(path: Path, digest: str) -> None:
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
    if checksum.hexdigest() != digest:
        raise OSError(f"raw artifact SHA-256 mismatch: {path}")


class Database:
    def __init__(self, path: str | Path, raw_root: str | Path = "raw") -> None:
        self.path = Path(path)
        self.raw_root = Path(raw_root)
        self._init_lock = Lock()
        self._initialized = False

    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, factory=ClosingConnection)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def initialize(self) -> None:
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            with self.connect() as connection:
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                if version > 4:
                    raise RuntimeError(f"database schema version {version} is newer than supported version 4")
                connection.execute("PRAGMA journal_mode = WAL")
                connection.executescript(SCHEMA)
                if version < 2:
                    self._migrate_revisions_v2(connection)
                for name, (display_name, base_url) in SOURCE_INFO.items():
                    connection.execute(
                        "INSERT INTO data_sources(name, display_name, base_url) VALUES (?, ?, ?) "
                        "ON CONFLICT(name) DO UPDATE SET base_url=excluded.base_url",
                        (name, display_name, base_url),
                    )
                connection.execute("PRAGMA user_version = 4")
            self._initialized = True

    @staticmethod
    def _migrate_revisions_v2(connection: sqlite3.Connection) -> None:
        indexes = list(connection.execute("PRAGMA index_list(source_record_revisions)"))
        has_unique_hash = any(
            index[2] and [row[2] for row in connection.execute(f"PRAGMA index_info('{index[1]}')")]
            == ["source_record_id", "content_hash"] for index in indexes
        )
        if not has_unique_hash:
            return
        connection.execute("PRAGMA foreign_keys = OFF")
        try:
            connection.executescript("""
                BEGIN;
                CREATE TABLE source_record_revisions_v2 (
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
                    UNIQUE(source_record_id, revision_number)
                );
                INSERT INTO source_record_revisions_v2 SELECT * FROM source_record_revisions;
                DROP TABLE source_record_revisions;
                ALTER TABLE source_record_revisions_v2 RENAME TO source_record_revisions;
                CREATE INDEX idx_revision_hash ON source_record_revisions(content_hash);
                CREATE INDEX idx_revision_record ON source_record_revisions(source_record_id, revision_number);
                COMMIT;
            """)
            if list(connection.execute("PRAGMA foreign_key_check")):
                raise RuntimeError("revision migration violated foreign keys")
        finally:
            connection.execute("PRAGMA foreign_keys = ON")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def start_sync(self, source: str, cursor_start: str | None = None, cursor_end: str | None = None) -> str:
        self.initialize()
        run_id = str(uuid4())
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO sync_runs(id, source, started_at, status, cursor_start, cursor_end) VALUES (?, ?, ?, 'running', ?, ?)",
                (run_id, source, utc_now(), cursor_start, cursor_end),
            )
        return run_id

    def finish_sync(self, run_id: str, success: bool, stats: dict[str, int] | None = None, error: str | None = None,
                    cursor_value: str | None = None) -> None:
        stats = stats or {}
        status = "succeeded" if success else "failed"
        with self.transaction() as connection:
            connection.execute(
                """UPDATE sync_runs SET finished_at=?, status=?, fetched_count=?, created_count=?, updated_count=?,
                   quarantined_count=?, error=? WHERE id=?""",
                (utc_now(), status, stats.get("fetched", 0), stats.get("created", 0), stats.get("updated", 0),
                 stats.get("quarantined", 0), error, run_id),
            )
            if success and cursor_value is not None:
                source = connection.execute("SELECT source FROM sync_runs WHERE id=?", (run_id,)).fetchone()["source"]
                connection.execute(
                    "INSERT INTO sync_cursors(source, cursor_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(source) DO UPDATE SET cursor_value=excluded.cursor_value, updated_at=excluded.updated_at",
                    (source, cursor_value, utc_now()),
                )

    def save_raw(self, source: str, raw_bytes: bytes, content_type: str, source_modified_at: str | None = None,
                 sync_run_id: str | None = None) -> tuple[str, str, str]:
        digest = sha256_bytes(raw_bytes)
        with self.connect() as connection:
            existing = connection.execute("SELECT id, path FROM raw_artifacts WHERE sha256=?", (digest,)).fetchone()
        if existing:
            _verify_raw_file(Path(existing["path"]), digest)
            return existing["id"], digest, existing["path"]
        extension = "xml" if "xml" in content_type else "json"
        target = self.raw_root / source / f"{digest}.{extension}"
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            _verify_raw_file(target, digest)
        else:
            descriptor, filename = tempfile.mkstemp(prefix=".raw-", dir=target.parent)
            temporary = Path(filename)
            try:
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(raw_bytes)
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
        artifact_id = str(uuid4())
        with self.connect() as connection:
            existing = connection.execute("SELECT id, path FROM raw_artifacts WHERE sha256=?", (digest,)).fetchone()
            if existing:
                _verify_raw_file(Path(existing["path"]), digest)
                artifact_id = existing["id"]
                target = Path(existing["path"])
            else:
                connection.execute(
                    "INSERT INTO raw_artifacts(id, source, sha256, path, content_type, fetched_at, source_modified_at, sync_run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (artifact_id, source, digest, str(target), content_type, utc_now(), source_modified_at, sync_run_id),
                )
        return artifact_id, digest, str(target)

    def ingest(self, envelope: SourceRecordEnvelope, raw_bytes: bytes | None = None,
               content_type: str = "application/json", sync_run_id: str | None = None) -> dict[str, Any]:
        self.initialize()
        raw_bytes = raw_bytes if raw_bytes is not None else canonical_json(envelope.payload)
        artifact_id, _raw_digest, _ = self.save_raw(envelope.source, raw_bytes, content_type, envelope.source_modified_at, sync_run_id)
        hash_payload = dict(envelope.payload)
        if envelope.source == "cisa":
            hash_payload.pop("_catalog", None)
        if envelope.source == "cnnvd":
            hash_payload.pop("_document", None)
        content_hash = sha256_bytes(canonical_json(hash_payload))
        now = utc_now()
        with self.transaction() as connection:
            source_record = connection.execute(
                "SELECT * FROM source_records WHERE source=? AND record_key=?", (envelope.source, envelope.record_id)
            ).fetchone()
            if source_record is None:
                source_record_id = str(uuid4())
                connection.execute(
                    "INSERT INTO source_records(id, source, record_key, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
                    (source_record_id, envelope.source, envelope.record_id, now, now),
                )
                source_record = connection.execute("SELECT * FROM source_records WHERE id=?", (source_record_id,)).fetchone()
            else:
                source_record_id = source_record["id"]
                connection.execute("UPDATE source_records SET last_seen_at=? WHERE id=?", (now, source_record_id))
            current = connection.execute(
                "SELECT * FROM source_record_revisions WHERE source_record_id=? ORDER BY revision_number DESC LIMIT 1",
                (source_record_id,),
            ).fetchone()
            if current and current["content_hash"] == content_hash:
                connection.execute(
                    "INSERT INTO source_fetch_observations(id, source_record_id, content_hash, observed_at, sync_run_id) VALUES (?, ?, ?, ?, ?)",
                    (str(uuid4()), source_record_id, content_hash, now, sync_run_id),
                )
                return {"status": "observed", "source_record_id": source_record_id, "revision_id": current["id"], "created": False}
            revision_number = (current["revision_number"] if current else 0) + 1
            revision_id = str(uuid4())
            connection.execute(
                """INSERT INTO source_record_revisions(id, source_record_id, revision_number, content_hash, normalized_json,
                   source_modified_at, retrieved_at, parser_version, raw_artifact_id, withdrawn)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (revision_id, source_record_id, revision_number, content_hash, json.dumps(envelope.payload, ensure_ascii=False, sort_keys=True),
                 envelope.source_modified_at, now, envelope.parser_version, artifact_id, int(envelope.withdrawn)),
            )
            connection.execute("UPDATE source_records SET current_revision_id=? WHERE id=?", (revision_id, source_record_id))
            self._populate_assertions(connection, revision_id, envelope)
            connection.execute(
                "INSERT INTO source_fetch_observations(id, source_record_id, content_hash, observed_at, sync_run_id) VALUES (?, ?, ?, ?, ?)",
                (str(uuid4()), source_record_id, content_hash, now, sync_run_id),
            )
        return {"status": "created" if current is None else "updated", "source_record_id": source_record_id,
                "revision_id": revision_id, "created": current is None}

    def quarantine(self, source: str, record_key: str | None, reason: str, payload: Any,
                   sync_run_id: str | None = None, raw_path: str | None = None) -> str:
        identifier = str(uuid4())
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO quarantined_records(id, source, record_key, raw_path, reason, payload_json, sync_run_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (identifier, source, record_key, raw_path, reason, json.dumps(payload, ensure_ascii=False), sync_run_id, utc_now()),
            )
        return identifier

    def record_by_key(self, source: str, record_key: str) -> sqlite3.Row | None:
        with self.connect() as connection:
            return connection.execute("SELECT * FROM source_records WHERE source=? AND record_key=?", (source, record_key)).fetchone()

    def revisions(self, source: str, record_key: str) -> list[sqlite3.Row]:
        with self.connect() as connection:
            return list(connection.execute(
                "SELECT r.* FROM source_record_revisions r JOIN source_records s ON s.id=r.source_record_id WHERE s.source=? AND s.record_key=? ORDER BY r.revision_number",
                (source, record_key),
            ))

    def current_revision(self, source_record_id: str) -> sqlite3.Row:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT r.* FROM source_record_revisions r JOIN source_records s ON s.current_revision_id=r.id WHERE s.id=?",
                (source_record_id,),
            ).fetchone()
            if row is None:
                raise KeyError(source_record_id)
            return row

    def cursor(self, source: str) -> str | None:
        with self.connect() as connection:
            row = connection.execute("SELECT cursor_value FROM sync_cursors WHERE source=?", (source,)).fetchone()
            return row["cursor_value"] if row else None

    @staticmethod
    def _populate_assertions(connection: sqlite3.Connection, revision_id: str, envelope: SourceRecordEnvelope) -> None:
        payload = envelope.payload
        for identifier in sorted(extract_identifiers(payload, envelope.source)):
            assertion_type = "primary" if identifier == envelope.record_id.upper() else "alias"
            connection.execute(
                "INSERT INTO identifier_assertions(id, revision_id, identifier, assertion_type, origin) VALUES (?, ?, ?, ?, ?)",
                (str(uuid4()), revision_id, identifier, assertion_type, envelope.source),
            )
        text_fields = []
        for field in ("summary", "details", "description", "title", "shortDescription"):
            value = payload.get(field)
            if value:
                text_fields.append((field, extract_text(value), None))
        if envelope.source == "nvd":
            cve = payload.get("cve", payload)
            for item in cve.get("descriptions", []) if isinstance(cve, dict) else []:
                text_fields.append(("description", item.get("value", ""), item.get("lang")))
        for field_name, value, language in text_fields:
            if value:
                connection.execute(
                    "INSERT INTO text_assertions(id, revision_id, field_name, language, value) VALUES (?, ?, ?, ?, ?)",
                    (str(uuid4()), revision_id, field_name, language, value),
                )
        severity_values = list(payload.get("severity", [])) if isinstance(payload.get("severity"), list) else [payload.get("severity")]
        if payload.get("cvss"):
            cvss = payload["cvss"]
            cvss_values = cvss if isinstance(cvss, list) else [cvss]
            severity_values.extend({**item, "_source_field": "cvss"} if isinstance(item, dict) else item for item in cvss_values)
        if envelope.source == "nvd":
            for field_name, values in (payload.get("metrics") or {}).items():
                if not isinstance(values, list):
                    continue
                for assessment in values:
                    data = assessment.get("cvssData", {}) if isinstance(assessment, dict) else {}
                    if isinstance(data, dict):
                        severity_values.append({"type": data.get("version", field_name),
                                                "score": data.get("baseScore"),
                                                "vector": data.get("vectorString"),
                                                "severity": data.get("baseSeverity", assessment.get("baseSeverity")),
                                                "source": assessment.get("source"),
                                                "metric_type": assessment.get("type"), "_source_field": "nvd.metrics"})
        for severity in severity_values:
            if not isinstance(severity, dict):
                continue
            connection.execute(
                "INSERT INTO severity_assessments(id, revision_id, scheme, score, vector, severity, source_field, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid4()), revision_id, severity.get("type", severity.get("version")), severity.get("score", severity.get("baseScore")),
                 severity.get("vector", severity.get("vectorString")), severity.get("severity"), severity.get("_source_field", "severity"), json.dumps(severity, ensure_ascii=False)),
            )
        for affected in _extract_affected(payload, envelope.source):
            affected_id = str(uuid4())
            connection.execute(
                "INSERT INTO affected_assertions(id, revision_id, package_ecosystem, package_name, purl, range_text, fixed_version, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (affected_id, revision_id, affected.get("ecosystem"), affected.get("name"), affected.get("purl"), affected.get("range"), affected.get("fixed_version"), json.dumps(affected.get("raw", affected), ensure_ascii=False)),
            )
            for event in affected.get("events", []):
                connection.execute(
                    "INSERT INTO version_events(id, affected_assertion_id, event_type, version, raw_json) VALUES (?, ?, ?, ?, ?)",
                    (str(uuid4()), affected_id, event.get("type", "unknown"), event.get("version"), json.dumps(event, ensure_ascii=False)),
                )
        for reference in payload.get("references", []) or []:
            reference = reference if isinstance(reference, dict) else {"url": str(reference)}
            if reference.get("url"):
                connection.execute(
                    "INSERT INTO reference_assertions(id, revision_id, url, reference_type, raw_json) VALUES (?, ?, ?, ?, ?)",
                    (str(uuid4()), revision_id, reference["url"], reference.get("type"), json.dumps(reference, ensure_ascii=False)),
                )
        for weakness in payload.get("weaknesses", []) or payload.get("cwe", []) or []:
            if isinstance(weakness, dict):
                value = weakness.get("id") or weakness.get("value") or weakness.get("cweId")
                if not value:
                    descriptions = weakness.get("description", [])
                    value = ", ".join(description.get("value", "") for description in descriptions if isinstance(description, dict)) if isinstance(descriptions, list) else str(descriptions)
            else:
                value = str(weakness)
            if value:
                connection.execute(
                    "INSERT INTO weakness_assertions(id, revision_id, weakness_id, source_field) VALUES (?, ?, ?, ?)",
                    (str(uuid4()), revision_id, value, "weaknesses"),
                )
        if envelope.source == "cisa":
            for field in ("dateAdded", "requiredAction", "knownRansomwareCampaignUse"):
                if payload.get(field) is not None:
                    connection.execute(
                        "INSERT INTO exploitation_evidence(id, revision_id, evidence_type, value, raw_json) VALUES (?, ?, ?, ?, ?)",
                        (str(uuid4()), revision_id, field, str(payload[field]), json.dumps({field: payload[field]}, ensure_ascii=False)),
                    )


def _extract_affected(payload: dict[str, Any], source: str) -> list[dict[str, Any]]:
    affected: list[dict[str, Any]] = []
    if source == "osv":
        for item in payload.get("affected", []) or []:
            package = item.get("package", {}) if isinstance(item, dict) else {}
            ranges = item.get("ranges", []) if isinstance(item, dict) else []
            for range_item in ranges or [{}]:
                raw_events = range_item.get("events", []) if isinstance(range_item, dict) else []
                events = [{"type": event_type, "version": event.get(event_type)} for event in raw_events for event_type in ("introduced", "fixed", "last_affected", "limit") if event.get(event_type)]
                fixed = next((event.get("version") for event in events if event.get("type") == "fixed"), None)
                affected.append({"ecosystem": package.get("ecosystem"), "name": package.get("name"), "purl": package.get("purl"),
                                 "range": range_item.get("type"), "fixed_version": fixed, "events": events, "raw": item})
    elif source == "github":
        for item in payload.get("vulnerabilities", []) or []:
            package = item.get("package", {}) if isinstance(item, dict) else {}
            fixed = item.get("first_patched_version", item.get("firstPatchedVersion"))
            if isinstance(fixed, dict):
                fixed = fixed.get("identifier")
            affected.append({"ecosystem": package.get("ecosystem"), "name": package.get("name"),
                             "range": item.get("vulnerable_version_range", item.get("vulnerableVersionRange")),
                             "fixed_version": fixed, "events": [], "raw": item})
    elif source == "nvd":
        configurations = payload.get("configurations", []) if isinstance(payload, dict) else []
        for configuration in configurations or []:
            for node in configuration.get("nodes", []) if isinstance(configuration, dict) else []:
                for match in node.get("cpeMatch", []) if isinstance(node, dict) else []:
                    affected.append({"ecosystem": "cpe", "name": match.get("criteria"),
                                     "range": json.dumps({key: match.get(key) for key in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if match.get(key)}, ensure_ascii=False),
                                     "fixed_version": None, "events": [], "raw": match})
    elif source == "cisa":
        if payload.get("product") or payload.get("vendorProject"):
            affected.append({"ecosystem": "cisa", "name": f"{payload.get('vendorProject', '')}/{payload.get('product', '')}".strip("/"),
                             "range": None, "fixed_version": None, "events": [], "raw": payload})
    elif source == "cnnvd":
        if payload.get("vendor") or payload.get("product"):
            affected.append({"ecosystem": "cnnvd", "name": f"{payload.get('vendor', '')}/{payload.get('product', '')}".strip("/"),
                             "range": None, "fixed_version": None, "events": [], "raw": payload})
    return affected

