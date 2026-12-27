from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .db import Database
from .service import ingest_record, parse_file_records, show_identifier, sync_source, sync_records


def _database(args: argparse.Namespace) -> Database:
    db = Database(args.db, args.raw_dir)
    db.initialize()
    return db


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vuln-aggregator", description="Traceable vulnerability data aggregation CLI")
    parser.add_argument("--db", default="data/vulns.db", help="SQLite database path")
    parser.add_argument("--raw-dir", default="raw", help="raw artifact directory")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="initialize database")
    subparsers.add_parser("status", help="show record counts, quarantines, cursors, and latest sync runs")

    ingest = subparsers.add_parser("ingest-file", help="ingest a JSON/XML snapshot")
    ingest.add_argument("--source", required=True, choices=["osv", "nvd", "github", "cisa", "cnnvd"])
    ingest.add_argument("--file", required=True)

    sync = subparsers.add_parser("sync", help="sync one official data source")
    sync.add_argument("--source", required=True, choices=["osv", "nvd", "github", "cisa", "cnnvd"])
    sync.add_argument("--full", action="store_true", help="use a full snapshot where supported")
    sync.add_argument("--archive", help="use a local official OSV all.zip snapshot")

    show = subparsers.add_parser("show", help="show resolved views by identifier")
    show.add_argument("identifier")

    export = subparsers.add_parser("export", help="export a resolved view as JSON")
    export.add_argument("identifier")
    export.add_argument("--out", required=True)

    serve = subparsers.add_parser("serve", help="serve the read-only JSON API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=8000, type=int)

    schedule = subparsers.add_parser("schedule", help="run periodic source synchronization")
    schedule.add_argument("--poll-seconds", default=60, type=int)

    candidates = subparsers.add_parser("candidates", help="show merge decisions for a record")
    candidates.add_argument("source_record_id")
    skips = subparsers.add_parser("candidate-skips", help="show package names omitted from pairwise candidate generation")
    skips.add_argument("source_record_id")
    backup = subparsers.add_parser("backup", help="create a verified portable database and raw-file bundle")
    backup.add_argument("destination")
    verify = subparsers.add_parser("verify-backup", help="verify a portable backup bundle")
    verify.add_argument("bundle")
    restore = subparsers.add_parser("restore", help="restore a backup to new database and raw paths")
    restore.add_argument("bundle")
    cnnvd_fetch = subparsers.add_parser("cnnvd-fetch", help="fetch one official detail XML using CNNVD_TOKEN")
    cnnvd_fetch.add_argument("detail_id", help="numeric vulId from the official detail page")
    cnnvd_fetch.add_argument("--out", required=True, help="new XML file path")
    cnnvd_batch = subparsers.add_parser(
        "cnnvd-batch", help="download an explicit list of official CNNVD detail XMLs (fallback)")
    cnnvd_batch.add_argument("--ids-file", required=True,
                             help="UTF-8 file with numeric CNNVD vulIds (one per line or comma/space separated)")
    cnnvd_batch.add_argument("--out-dir", required=True, help="directory for cnnvd-<id>.xml files")
    cnnvd_batch.add_argument("--email", help="CNNVD login email; defaults to CNNVD_EMAIL")
    cnnvd_batch.add_argument("--limit", type=int, default=50,
                             help="maximum unique IDs per run, 1-100 (default: 50)")
    cnnvd_batch.add_argument("--delay", type=float, default=1.0,
                             help="seconds between detail downloads, 0.5-60 (default: 1.0)")
    cnnvd_batch.add_argument("--no-manual-fallback", action="store_true",
                             help="fail instead of opening visible Chrome when the automatic slider fails")
    cnnvd_batch.add_argument("--manual-timeout", type=int, default=300,
                             help="seconds allowed for visible manual login (default: 300)")
    cnnvd_package = subparsers.add_parser(
        "cnnvd-package",
        help="download official CNNVD yearly data packages (default CNNVD acquisition route)")
    cnnvd_package.add_argument("--out-dir", default="data/cnnvd-packages",
                               help="destination directory (default: data/cnnvd-packages)")
    cnnvd_package.add_argument("--year", action="append", type=int,
                               help="explicit yearly package year; may be repeated")
    cnnvd_package.add_argument("--years",
                               help="yearly selection: all, 2026, 2020-2025, or comma list; default: current-year annual")
    cnnvd_package.add_argument("--list", action="store_true",
                               help="list the selected official packages using the authenticated account and exit")
    cnnvd_package.add_argument("--refresh", action="store_true",
                               help="replace package files that already exist")
    cnnvd_package.add_argument("--email", help="CNNVD login email; defaults to CNNVD_EMAIL")
    cnnvd_package.add_argument("--delay", type=float, default=1.0,
                               help="seconds between package downloads, 0.5-60 (default: 1.0)")
    cnnvd_package.add_argument("--no-manual-fallback", action="store_true",
                               help="fail instead of opening visible Chrome when the automatic slider fails")
    cnnvd_package.add_argument("--manual-timeout", type=int, default=300,
                               help="seconds allowed for visible manual login (default: 300)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "cnnvd-fetch":
        from .cnnvd_download import fetch_detail_xml
        print(json.dumps(fetch_detail_xml(args.detail_id, args.out), ensure_ascii=False, indent=2))
        return 0
    if args.command == "cnnvd-batch":
        from .cnnvd_batch import batch_download
        if args.manual_timeout < 1:
            parser.error("--manual-timeout must be positive")
        result = batch_download(
            args.ids_file,
            args.out_dir,
            email=args.email,
            limit=args.limit,
            delay=args.delay,
            manual_fallback=not args.no_manual_fallback,
            manual_timeout=args.manual_timeout,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.command == "cnnvd-package":
        import httpx
        from .cnnvd_auth import browser_headers, login_with_fallback
        from .cnnvd_packages import (download_packages, list_cnnvd_packages,
                                     parse_year_selection, select_yearly_packages)
        if args.manual_timeout < 1:
            parser.error("--manual-timeout must be positive")
        all_years, selected_years = parse_year_selection(args.years)
        explicit_years = set(args.year or []) | set(selected_years)
        if all_years and explicit_years:
            parser.error("--years all cannot be combined with --year or explicit --years values")
        with httpx.Client(
            timeout=httpx.Timeout(300, connect=30),
            follow_redirects=True,
            headers=browser_headers("/frontend/dataDownLoad"),
        ) as client:
            token = login_with_fallback(
                client,
                email=args.email,
                manual_fallback=not args.no_manual_fallback,
                manual_timeout=args.manual_timeout,
            )
            yearly = list_cnnvd_packages(client, token=token)
            if all_years:
                selected = select_yearly_packages(yearly, all_years=True)
            elif explicit_years:
                selected = select_yearly_packages(yearly, sorted(explicit_years))
            else:
                from datetime import date
                selected = select_yearly_packages(yearly, [date.today().year])
            if args.list:
                print(json.dumps({
                    "packages": selected,
                    "count": len(selected),
                    "total_bytes": sum(int(package.get("packageSize") or 0)
                                       for package in selected),
                }, ensure_ascii=False, indent=2))
                return 0
            result = download_packages(
                selected,
                args.out_dir,
                email=args.email,
                token=token,
                refresh=args.refresh,
                delay=args.delay,
                manual_fallback=not args.no_manual_fallback,
                manual_timeout=args.manual_timeout,
                client=client,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
    if args.command in ("backup", "verify-backup", "restore"):
        from .backup import create_backup, restore_backup, verify_backup
        if args.command == "verify-backup":
            result = verify_backup(args.bundle)
        elif args.command == "backup":
            result = create_backup(Database(args.db, args.raw_dir), args.destination)
        else:
            result = restore_backup(args.bundle, Database(args.db, args.raw_dir))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.command == "status":
        with closing(sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only = ON")
            sources = []
            for row in connection.execute("SELECT name FROM data_sources ORDER BY name"):
                source = row["name"]
                latest = connection.execute(
                    "SELECT id, status, started_at, finished_at, fetched_count, quarantined_count, error "
                    "FROM sync_runs WHERE source=? ORDER BY started_at DESC, id DESC LIMIT 1", (source,),
                ).fetchone()
                cursor = connection.execute("SELECT cursor_value FROM sync_cursors WHERE source=?", (source,)).fetchone()
                sources.append({
                    "source": source,
                    "records": connection.execute("SELECT COUNT(*) FROM source_records WHERE source=?", (source,)).fetchone()[0],
                    "quarantined": connection.execute("SELECT COUNT(*) FROM quarantined_records WHERE source=?", (source,)).fetchone()[0],
                    "cursor": cursor[0] if cursor else None,
                    "latest_run": dict(latest) if latest else None,
                })
        print(json.dumps({"sources": sources}, ensure_ascii=False, indent=2))
        return 0
    db = _database(args)
    if args.command == "init":
        print(json.dumps({"database": str(Path(args.db).resolve()), "raw_dir": str(Path(args.raw_dir).resolve()), "status": "initialized"}, ensure_ascii=False, indent=2))
        return 0
    if args.command == "ingest-file":
        try:
            records = parse_file_records(args.source, args.file)
        except Exception as exc:
            raw = Path(args.file).read_bytes()
            quarantine_id = db.quarantine(args.source, None, f"schema validation failed: {exc}", raw.decode("utf-8", errors="replace"))
            print(json.dumps({"status": "quarantined", "quarantine_id": quarantine_id}, ensure_ascii=False))
            return 0
        results = [ingest_record(db, record) for record in records]
        print(json.dumps({"count": len(results), "results": results}, ensure_ascii=False, indent=2, default=str))
        return 0
    if args.command == "sync":
        print(json.dumps(sync_source(db, args.source, args.full, args.archive), ensure_ascii=False, indent=2, default=str))
        return 0
    if args.command == "show":
        print(json.dumps(show_identifier(db, args.identifier), ensure_ascii=False, indent=2, default=str))
        return 0
    if args.command == "export":
        output = show_identifier(db, args.identifier)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(output, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        print(json.dumps({"out": str(Path(args.out).resolve()), "count": len(output)}, ensure_ascii=False))
        return 0
    if args.command == "serve":
        from .api import serve
        serve(db, args.host, args.port)
        return 0
    if args.command == "schedule":
        from .scheduler import run_forever
        run_forever(db, args.poll_seconds)
        return 0
    if args.command == "candidates":
        with db.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM merge_decisions WHERE left_record_id=? OR right_record_id=? ORDER BY created_at",
                (args.source_record_id, args.source_record_id),
            )
            print(json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2))
        return 0
    if args.command == "candidate-skips":
        with db.connect() as connection:
            rows = connection.execute(
                """SELECT package_key, reason, revision_id, created_at FROM candidate_generation_skips
                   WHERE source_record_id=? ORDER BY created_at, package_key""",
                (args.source_record_id,),
            )
            print(json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2))
        return 0
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    sys.exit(main())

