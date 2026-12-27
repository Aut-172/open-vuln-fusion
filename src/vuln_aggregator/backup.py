from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile

from .db import Database


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("backup database failed integrity_check")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("backup database has broken foreign keys")


def create_backup(db: Database, destination: str | Path) -> dict:
    destination = Path(destination).resolve()
    if destination.exists():
        raise FileExistsError(destination)
    if not db.path.is_file():
        raise FileNotFoundError(db.path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".vuln-backup-", dir=destination.parent))
    try:
        snapshot = stage / "database.sqlite"
        with closing(sqlite3.connect(db.path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(snapshot)) as target:
                source.backup(target)
        with closing(sqlite3.connect(snapshot)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            rows = connection.execute("SELECT id, sha256, path FROM raw_artifacts").fetchall()
            for artifact_id, digest, stored_path in rows:
                if not _DIGEST.fullmatch(digest):
                    raise ValueError(f"invalid raw artifact digest: {artifact_id}")
                source_path = Path(stored_path)
                target_path = stage / "raw" / digest
                if not target_path.exists():
                    if not source_path.is_file():
                        raise FileNotFoundError(source_path)
                    target_path.parent.mkdir(exist_ok=True)
                    shutil.copyfile(source_path, target_path)
                    if _hash_file(target_path) != digest:
                        raise ValueError(f"raw artifact SHA-256 mismatch: {source_path}")
                connection.execute("UPDATE raw_artifacts SET path=? WHERE id=?", (f"raw/{digest}", artifact_id))
            if connection.execute("SELECT 1 FROM quarantined_records WHERE raw_path IS NOT NULL LIMIT 1").fetchone():
                raise ValueError("quarantine contains external raw paths; backup cannot relocate them")
            connection.execute("DELETE FROM resolved_views")
            connection.commit()
        _check_database(snapshot)
        manifest = {"format": 1, "database_sha256": _hash_file(snapshot), "raw_count": len(rows)}
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        verify_backup(stage)
        if destination.exists():
            raise FileExistsError(destination)
        os.replace(stage, destination)
        return manifest
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify_backup(bundle: str | Path) -> dict:
    bundle = Path(bundle).resolve()
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("format") != 1:
        raise ValueError("unsupported backup format")
    snapshot = bundle / "database.sqlite"
    if _hash_file(snapshot) != manifest.get("database_sha256"):
        raise ValueError("backup database SHA-256 mismatch")
    _check_database(snapshot)
    with closing(sqlite3.connect(snapshot)) as connection:
        rows = connection.execute("SELECT sha256, path FROM raw_artifacts").fetchall()
    if len(rows) != manifest.get("raw_count"):
        raise ValueError("backup raw artifact count mismatch")
    for digest, stored_path in rows:
        if not _DIGEST.fullmatch(digest) or stored_path != f"raw/{digest}":
            raise ValueError("backup contains an invalid raw artifact path")
        artifact = bundle / "raw" / digest
        if artifact.is_symlink() or _hash_file(artifact) != digest:
            raise ValueError(f"backup raw artifact SHA-256 mismatch: {digest}")
    return manifest


def restore_backup(bundle: str | Path, db: Database) -> dict:
    bundle = Path(bundle).resolve()
    manifest = verify_backup(bundle)
    database_path = db.path.resolve()
    raw_root = db.raw_root.resolve()
    if database_path.is_relative_to(raw_root) or raw_root.is_relative_to(bundle):
        raise ValueError("restore destinations must not overlap each other or the backup bundle")
    if database_path.exists() or raw_root.exists():
        raise FileExistsError("restore requires a new database path and raw directory")
    database_path.parent.mkdir(parents=True, exist_ok=True)
    raw_root.parent.mkdir(parents=True, exist_ok=True)
    database_fd, database_name = tempfile.mkstemp(prefix=".vuln-restore-", dir=database_path.parent)
    os.close(database_fd)
    database_stage = Path(database_name)
    raw_stage = Path(tempfile.mkdtemp(prefix=".vuln-raw-", dir=raw_root.parent))
    published_raw = False
    try:
        shutil.copyfile(bundle / "database.sqlite", database_stage)
        with closing(sqlite3.connect(database_stage)) as connection:
            rows = connection.execute("SELECT id, sha256 FROM raw_artifacts").fetchall()
            for artifact_id, digest in rows:
                source = bundle / "raw" / digest
                destination = raw_stage / digest
                if not destination.exists():
                    shutil.copyfile(source, destination)
                    if _hash_file(destination) != digest:
                        raise ValueError(f"raw artifact SHA-256 mismatch: {digest}")
                connection.execute("UPDATE raw_artifacts SET path=? WHERE id=?", (str(raw_root / digest), artifact_id))
            connection.execute("DELETE FROM resolved_views")
            connection.commit()
        _check_database(database_stage)
        if database_path.exists() or raw_root.exists():
            raise FileExistsError("restore destination was created concurrently")
        os.replace(raw_stage, raw_root)
        published_raw = True
        os.replace(database_stage, database_path)
        return manifest
    except BaseException:
        if published_raw and not database_path.exists():
            shutil.rmtree(raw_root)
        raise
    finally:
        database_stage.unlink(missing_ok=True)
        if raw_stage.exists():
            shutil.rmtree(raw_stage)
