from __future__ import annotations

import json
import sqlite3
from typing import Any
from uuid import uuid4

from .db import Database
from .schema import extract_identifiers, normalize_identifier, utc_now


MAX_PACKAGE_MATCHES = 50
MAX_CANDIDATES_PER_RECORD = 100


def _record_vulnerability(connection: sqlite3.Connection, record_id: str) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT rva.*, v.status FROM record_vulnerability_assertions rva JOIN vulnerabilities v ON v.id=rva.vulnerability_id WHERE rva.source_record_id=? AND v.status='active' ORDER BY rva.created_at LIMIT 1",
        (record_id,),
    ).fetchone()


def _new_vulnerability(connection: sqlite3.Connection) -> str:
    vulnerability_id = str(uuid4())
    connection.execute("INSERT INTO vulnerabilities(id, created_at) VALUES (?, ?)", (vulnerability_id, utc_now()))
    return vulnerability_id


def link_record(db: Database, source_record_id: str, vulnerability_id: str, rule_code: str,
                explanation: str, relation_type: str = "member") -> None:
    with db.transaction() as connection:
        connection.execute(
            "INSERT OR IGNORE INTO record_vulnerability_assertions(id, source_record_id, vulnerability_id, relation_type, rule_code, explanation, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid4()), source_record_id, vulnerability_id, relation_type, rule_code, explanation, utc_now()),
        )


def assign_vulnerability(db: Database, source_record_id: str) -> str:
    """Assign a record to an existing hard-linked vulnerability or create one."""
    db.initialize()
    with db.transaction() as connection:
        existing = _record_vulnerability(connection, source_record_id)
        identifiers = [row["identifier"] for row in connection.execute(
            "SELECT DISTINCT ia.identifier FROM identifier_assertions ia JOIN source_record_revisions sr ON sr.id=ia.revision_id JOIN source_records s ON s.current_revision_id=sr.id WHERE s.id=?",
            (source_record_id,),
        )]
        candidate_ids = []
        if identifiers:
            placeholders = ",".join("?" for _ in identifiers)
            candidate_ids = [row["vulnerability_id"] for row in connection.execute(
                f"""SELECT DISTINCT rva.vulnerability_id FROM record_vulnerability_assertions rva
                    JOIN source_records other ON other.id=rva.source_record_id
                    JOIN identifier_assertions ia ON ia.revision_id=other.current_revision_id
                    JOIN vulnerabilities v ON v.id=rva.vulnerability_id AND v.status='active'
                    WHERE ia.identifier IN ({placeholders}) AND rva.source_record_id<>?""",
                [*identifiers, source_record_id],
            )]
        candidate_ids = sorted(set(candidate_ids))
        if existing and candidate_ids:
            vulnerability_id = candidate_ids[0]
            if existing["vulnerability_id"] != vulnerability_id:
                _merge_vulnerabilities(connection, vulnerability_id, existing["vulnerability_id"], source_record_id, identifiers)
        else:
            vulnerability_id = existing["vulnerability_id"] if existing else (candidate_ids[0] if candidate_ids else _new_vulnerability(connection))
            if not existing:
                rule_code = "EXACT_IDENTIFIER" if candidate_ids else "INITIAL_RECORD"
                explanation = "shared explicit identifier with an existing source record" if candidate_ids else "first source record for this vulnerability"
                connection.execute(
                    "INSERT INTO record_vulnerability_assertions(id, source_record_id, vulnerability_id, relation_type, rule_code, explanation, created_at) VALUES (?, ?, ?, 'member', ?, ?, ?)",
                    (str(uuid4()), source_record_id, vulnerability_id, rule_code, explanation, utc_now()),
                )
        for loser in candidate_ids:
            if loser != vulnerability_id:
                _merge_vulnerabilities(connection, vulnerability_id, loser, source_record_id, identifiers)
        vulnerability_id = _reconcile_entity(connection, vulnerability_id, source_record_id)
        _persist_osv_relations(connection, source_record_id)
        return vulnerability_id


def _merge_vulnerabilities(connection: sqlite3.Connection, winner_id: str, loser_id: str,
                            trigger_record_id: str, identifiers: list[str]) -> None:
    records = list(connection.execute(
        "SELECT source_record_id FROM record_vulnerability_assertions WHERE vulnerability_id=?",
        (loser_id,),
    ))
    explanation = f"incremental exact-identifier reconciliation: {', '.join(sorted(identifiers))}"
    for record in records:
        connection.execute(
            "INSERT OR IGNORE INTO record_vulnerability_assertions(id, source_record_id, vulnerability_id, relation_type, rule_code, explanation, created_at) VALUES (?, ?, ?, 'member', 'MERGED_VULNERABILITY', ?, ?)",
            (str(uuid4()), record["source_record_id"], winner_id, explanation, utc_now()),
        )
        connection.execute(
            "INSERT OR IGNORE INTO merge_decisions(id, left_record_id, right_record_id, decision, rule_code, explanation, confidence, created_at) VALUES (?, ?, ?, 'merged', 'EXACT_IDENTIFIER_RECONCILIATION', ?, 1.0, ?)",
            (str(uuid4()), trigger_record_id, record["source_record_id"], explanation, utc_now()),
        )
    connection.execute("DELETE FROM record_vulnerability_assertions WHERE vulnerability_id=?", (loser_id,))
    connection.execute("DELETE FROM resolved_views WHERE vulnerability_id=?", (loser_id,))
    connection.execute("UPDATE vulnerabilities SET status=? WHERE id=?", (f"merged_into:{winner_id}", loser_id))


def _reconcile_entity(connection: sqlite3.Connection, vulnerability_id: str, trigger_record_id: str) -> str:
    members = list(connection.execute(
        """SELECT s.id, s.first_seen_at, ia.identifier FROM record_vulnerability_assertions rva
           JOIN source_records s ON s.id=rva.source_record_id
           LEFT JOIN identifier_assertions ia ON ia.revision_id=s.current_revision_id
           WHERE rva.vulnerability_id=? ORDER BY s.first_seen_at, s.id""",
        (vulnerability_id,),
    ))
    ordered_ids = list(dict.fromkeys(row["id"] for row in members))
    if len(ordered_ids) <= 1:
        return vulnerability_id
    roots = {record_id: record_id for record_id in ordered_ids}

    def root(record_id: str) -> str:
        while roots[record_id] != record_id:
            record_id = roots[record_id]
        return record_id

    first_for_identifier: dict[str, str] = {}
    for row in members:
        identifier = row["identifier"]
        if not identifier:
            continue
        if identifier in first_for_identifier:
            roots[root(row["id"])] = root(first_for_identifier[identifier])
        else:
            first_for_identifier[identifier] = row["id"]
    groups: dict[str, list[str]] = {}
    for record_id in ordered_ids:
        groups.setdefault(root(record_id), []).append(record_id)
    if len(groups) == 1:
        return vulnerability_id
    kept = next(group for group in groups.values() if ordered_ids[0] in group)
    trigger_vulnerability = vulnerability_id
    for group in groups.values():
        if group is kept:
            continue
        new_id = _new_vulnerability(connection)
        for record_id in group:
            connection.execute("DELETE FROM record_vulnerability_assertions WHERE source_record_id=? AND vulnerability_id=?",
                               (record_id, vulnerability_id))
            connection.execute(
                """INSERT INTO record_vulnerability_assertions
                   (id, source_record_id, vulnerability_id, relation_type, rule_code, explanation, created_at)
                   VALUES (?, ?, ?, 'member', 'SPLIT_CURRENT_IDENTIFIERS', ?, ?)""",
                (str(uuid4()), record_id, new_id, "current revisions no longer share an explicit identifier", utc_now()),
            )
        connection.execute(
            """INSERT OR IGNORE INTO merge_decisions
               (id, left_record_id, right_record_id, decision, rule_code, explanation, confidence, created_at)
               VALUES (?, ?, ?, 'split', 'IDENTIFIER_REMOVED', ?, 1.0, ?)""",
            (str(uuid4()), group[0], kept[0], "current revisions no longer share an explicit identifier", utc_now()),
        )
        if trigger_record_id in group:
            trigger_vulnerability = new_id
    connection.execute("DELETE FROM resolved_views WHERE vulnerability_id=?", (vulnerability_id,))
    return trigger_vulnerability


def _persist_osv_relations(connection: sqlite3.Connection, source_record_id: str) -> None:
    row = connection.execute(
        "SELECT s.source, r.normalized_json FROM source_records s JOIN source_record_revisions r ON r.id=s.current_revision_id WHERE s.id=?",
        (source_record_id,),
    ).fetchone()
    if not row or row["source"] != "osv":
        return
    payload = json.loads(row["normalized_json"])
    desired: set[tuple[str, str]] = set()
    for relation_type in ("upstream", "related"):
        for related in payload.get(relation_type, []) or []:
            if isinstance(related, dict):
                related = related.get("id") or related.get("value")
            if not related:
                continue
            desired.add((relation_type, str(related)))
    existing = list(connection.execute(
        "SELECT relation_type, related_record_id FROM source_relations WHERE source_record_id=?",
        (source_record_id,),
    ))
    if len(existing) == len(desired) and {(row[0], row[1]) for row in existing} == desired:
        return
    connection.execute("DELETE FROM source_relations WHERE source_record_id=?", (source_record_id,))
    for relation_type, related in sorted(desired):
        connection.execute(
            "INSERT INTO source_relations(id, source_record_id, related_source, related_record_id, relation_type, raw_json) VALUES (?, ?, 'osv', ?, ?, ?)",
            (str(uuid4()), source_record_id, related, relation_type, json.dumps({relation_type: related})),
        )


def generate_hard_decisions(db: Database, source_record_id: str) -> list[dict[str, Any]]:
    db.initialize()
    decisions: list[dict[str, Any]] = []
    with db.transaction() as connection:
        identifiers = [row["identifier"] for row in connection.execute(
            "SELECT DISTINCT identifier FROM identifier_assertions WHERE revision_id=(SELECT current_revision_id FROM source_records WHERE id=?)",
            (source_record_id,),
        )]
        if not identifiers:
            return decisions
        placeholders = ",".join("?" for _ in identifiers)
        rows = connection.execute(
            f"""SELECT DISTINCT s.id, s.source, s.record_key, ia.identifier FROM source_records s
                JOIN source_record_revisions r ON r.id=s.current_revision_id
                JOIN identifier_assertions ia ON ia.revision_id=r.id
                WHERE ia.identifier IN ({placeholders}) AND s.id<>?""",
            [*identifiers, source_record_id],
        )
        for row in rows:
            explanation = f"explicit identifier {row['identifier']} is asserted by both source records"
            connection.execute(
                "INSERT OR IGNORE INTO merge_decisions(id, left_record_id, right_record_id, decision, rule_code, explanation, confidence, created_at) VALUES (?, ?, ?, 'hard_match', 'EXACT_IDENTIFIER', ?, 1.0, ?)",
                (str(uuid4()), source_record_id, row["id"], explanation, utc_now()),
            )
            decisions.append({"record_id": row["id"], "source": row["source"], "record_key": row["record_key"], "identifier": row["identifier"]})
    return decisions


def generate_soft_candidates(db: Database, source_record_id: str) -> list[dict[str, Any]]:
    """Create bounded review-only candidates without expanding popular packages pairwise."""
    db.initialize()
    candidates: list[dict[str, Any]] = []
    with db.transaction() as connection:
        revision = connection.execute("SELECT current_revision_id FROM source_records WHERE id=?", (source_record_id,)).fetchone()
        if revision is None:
            return candidates
        names = {(row["ecosystem"], row["name"]) for row in connection.execute(
            """SELECT DISTINCT lower(a.package_ecosystem) AS ecosystem, lower(a.package_name) AS name FROM source_records s
               JOIN affected_assertions a ON a.revision_id=s.current_revision_id
               WHERE s.id=? AND a.package_name IS NOT NULL""", (source_record_id,),
        )}
        overlaps: dict[str, dict[str, Any]] = {}
        for ecosystem, name in sorted(names, key=lambda item: (item[0] or "", item[1])):
            if len(overlaps) >= MAX_CANDIDATES_PER_RECORD:
                reason = f"per-record candidate limit of {MAX_CANDIDATES_PER_RECORD} reached"
            else:
                rows = list(connection.execute(
                    """SELECT DISTINCT s.id, s.source, s.record_key
                       FROM affected_assertions a JOIN source_records s ON s.current_revision_id=a.revision_id
                       WHERE lower(a.package_ecosystem) IS ? AND lower(a.package_name)=? AND s.id<>?
                       LIMIT ?""",
                    (ecosystem, name, source_record_id, MAX_PACKAGE_MATCHES + 1),
                ))
                reason = (f"package has more than {MAX_PACKAGE_MATCHES} current matching records"
                          if len(rows) > MAX_PACKAGE_MATCHES else "")
                if not reason and len(overlaps | {row["id"]: None for row in rows}) > MAX_CANDIDATES_PER_RECORD:
                    reason = f"per-record candidate limit of {MAX_CANDIDATES_PER_RECORD} reached"
                if not reason:
                    for row in rows:
                        entry = overlaps.setdefault(row["id"], {"source": row["source"], "record_key": row["record_key"], "names": set()})
                        entry["names"].add(name)
            if reason:
                connection.execute(
                    """INSERT OR IGNORE INTO candidate_generation_skips
                       (id, source_record_id, revision_id, package_key, reason, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (str(uuid4()), source_record_id, revision["current_revision_id"],
                     json.dumps([ecosystem, name], ensure_ascii=False), reason, utc_now()),
                )
        for record_id, entry in overlaps.items():
            explanation = f"package name overlap only: {', '.join(sorted(entry['names']))}; manual review required"
            connection.execute(
                "INSERT OR IGNORE INTO merge_decisions(id, left_record_id, right_record_id, decision, rule_code, explanation, confidence, created_at) VALUES (?, ?, ?, 'candidate', 'PACKAGE_NAME_OVERLAP', ?, 0.2, ?)",
                (str(uuid4()), source_record_id, record_id, explanation, utc_now()),
            )
            candidates.append({"record_id": record_id, "source": entry["source"], "record_key": entry["record_key"], "rule_code": "PACKAGE_NAME_OVERLAP"})
    return candidates


def build_resolved_view(db: Database, vulnerability_id: str, *, persist: bool = True) -> dict[str, Any]:
    db.initialize()
    with (db.transaction() if persist else db.connect()) as connection:
        records = list(connection.execute(
            """SELECT DISTINCT s.id, s.source, s.record_key, r.id AS revision_id, r.revision_number, r.normalized_json,
                      r.content_hash, r.raw_artifact_id, a.path AS raw_path, a.sha256 AS raw_sha256,
                      r.source_modified_at, r.withdrawn
               FROM source_records s JOIN source_record_revisions r ON r.id=s.current_revision_id
               JOIN raw_artifacts a ON a.id=r.raw_artifact_id
               JOIN record_vulnerability_assertions rva ON rva.source_record_id=s.id
               WHERE rva.vulnerability_id=? ORDER BY s.source, s.record_key""",
            (vulnerability_id,),
        ))
        sources: list[dict[str, Any]] = []
        for record in records:
            payload = json.loads(record["normalized_json"])
            evidence = {
                "source": record["source"],
                "record_id": record["record_key"],
                "revision_id": record["revision_id"],
                "revision_number": record["revision_number"],
                "content_hash": record["content_hash"],
                "raw_artifact_id": record["raw_artifact_id"],
                "raw_path": record["raw_path"],
                "raw_sha256": record["raw_sha256"],
                "source_modified_at": record["source_modified_at"],
                "withdrawn": bool(record["withdrawn"]),
                "payload": payload,
            }
            sources.append(evidence)
        view = {
            "vulnerability_id": vulnerability_id,
            "computed_at": utc_now(),
            "sources": sources,
            "identifiers": sorted({identifier for item in sources for identifier in extract_identifiers(item["payload"], item["source"])}),
        }
        if persist:
            connection.execute(
                "INSERT INTO resolved_views(vulnerability_id, computed_at, view_json) VALUES (?, ?, ?) ON CONFLICT(vulnerability_id) DO UPDATE SET computed_at=excluded.computed_at, view_json=excluded.view_json",
                (vulnerability_id, view["computed_at"], json.dumps(view, ensure_ascii=False, sort_keys=True)),
            )
        return view


def find_vulnerabilities(db: Database, identifier: str) -> list[dict[str, Any]]:
    identifier = normalize_identifier(identifier)
    with db.connect() as connection:
        rows = connection.execute(
            """SELECT DISTINCT v.id AS vulnerability_id, s.source, s.record_key, ia.identifier
               FROM identifier_assertions ia JOIN source_record_revisions r ON r.id=ia.revision_id
               JOIN source_records s ON s.current_revision_id=r.id
               JOIN record_vulnerability_assertions rva ON rva.source_record_id=s.id
               JOIN vulnerabilities v ON v.id=rva.vulnerability_id AND v.status='active'
               WHERE ia.identifier=? ORDER BY v.id, s.source""",
            (identifier,),
        )
        return [dict(row) for row in rows]

