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
        previous = state.last_full_check.setdefault(source, now)
        if now - previous < timedelta(days=7):
            continue
        try:
            result = sync(db, source, full=True)
            results.append({"source": source, "mode": "weekly_full", **result})
            if result.get("status") == "succeeded":
                state.last_full_check[source] = now
                state.mark_started(source, now)
        except Exception as exc:
            results.append({"source": source, "mode": "weekly_full", "status": "failed", "error": str(exc)})
    return results


def run_forever(db: Database, poll_seconds: int = 60) -> None:
    state = ScheduleState.empty()
    while True:
        results = run_due(db, state) + run_weekly_check(db, state)
        if results:
            print(json.dumps(results, ensure_ascii=False))
        time.sleep(poll_seconds)

