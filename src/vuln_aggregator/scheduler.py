from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import time
from typing import Callable

from .db import Database
from .service import sync_source
from .config import Settings


SOURCE_INTERVALS = {
    "nvd": timedelta(hours=2),
    "osv": timedelta(hours=4),
    "github": timedelta(hours=4),
    "cisa": timedelta(hours=6),
    "cnnvd": timedelta(days=1),
}


@dataclass
class ScheduleState:
    last_run: dict[str, datetime]
    last_full_check: dict[str, datetime]

    @classmethod
    def empty(cls) -> "ScheduleState":
        return cls(last_run={}, last_full_check={})

    @classmethod
    def from_database(cls, db: Database) -> "ScheduleState":
        db.initialize()
        with db.connect() as connection:
            rows = connection.execute(
                "SELECT source, MAX(finished_at) AS finished_at FROM sync_runs "
                "WHERE status='succeeded' GROUP BY source"
            )
            last_run = {row["source"]: datetime.fromisoformat(row["finished_at"]) for row in rows if row["finished_at"]}
            checks = connection.execute(
                "SELECT source, COALESCE(last_full_check_at, first_seen_at) AS checked_at FROM scheduler_checkpoints"
            )
            last_full_check = {row["source"]: datetime.fromisoformat(row["checked_at"]) for row in checks}
        return cls(last_run=last_run, last_full_check=last_full_check)

    def due_sources(self, now: datetime | None = None) -> list[str]:
        now = now or datetime.now(timezone.utc)
        return [source for source, interval in SOURCE_INTERVALS.items() if now - self.last_run.get(source, datetime.min.replace(tzinfo=timezone.utc)) >= interval]

    def mark_started(self, source: str, now: datetime | None = None) -> None:
        self.last_run[source] = now or datetime.now(timezone.utc)


def run_due(db: Database, state: ScheduleState, now: datetime | None = None,
            sync: Callable[[Database, str], dict] = sync_source) -> list[dict]:
    results: list[dict] = []
    for source in state.due_sources(now):
        if source == "cnnvd" and not Settings.from_env().cnnvd_xml_path:
            results.append({"source": source, "status": "blocked", "reason": "set CNNVD_XML_PATH to an official XML/ZIP snapshot"})
            state.mark_started(source, now)
            continue
        try:
            result = sync(db, source)
            results.append({"source": source, **result})
            if result.get("status") == "succeeded":
                state.mark_started(source, now)
        except Exception as exc:
            results.append({"source": source, "status": "failed", "error": str(exc)})
    return results


def run_weekly_check(db: Database, state: ScheduleState, now: datetime | None = None,
                     sync: Callable[..., dict] = sync_source) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    results: list[dict] = []
    for source in ("nvd", "osv", "github"):
        if source not in state.last_full_check:
            if db is not None:
                db.initialize()
                with db.connect() as connection:
                    connection.execute(
                        "INSERT OR IGNORE INTO scheduler_checkpoints(source, first_seen_at) VALUES (?, ?)",
                        (source, now.isoformat()),
                    )
                    row = connection.execute(
                        "SELECT COALESCE(last_full_check_at, first_seen_at) FROM scheduler_checkpoints WHERE source=?",
                        (source,),
                    ).fetchone()
                state.last_full_check[source] = datetime.fromisoformat(row[0])
            else:
                state.last_full_check[source] = now
        previous = state.last_full_check[source]
        if now - previous < timedelta(days=7):
            continue
        try:
            result = sync(db, source, full=True)
            if result.get("status") == "succeeded":
                if db is not None:
                    with db.connect() as connection:
                        connection.execute(
                            "UPDATE scheduler_checkpoints SET last_full_check_at=? WHERE source=?",
                            (now.isoformat(), source),
                        )
                state.last_full_check[source] = now
                state.mark_started(source, now)
            results.append({"source": source, "mode": "weekly_full", **result})
        except Exception as exc:
            results.append({"source": source, "mode": "weekly_full", "status": "failed", "error": str(exc)})
    return results


def run_forever(db: Database, poll_seconds: int = 60) -> None:
    state = ScheduleState.from_database(db)
    while True:
        results = run_weekly_check(db, state) + run_due(db, state)
        if results:
            print(json.dumps(results, ensure_ascii=False))
        time.sleep(poll_seconds)

