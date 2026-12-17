"""SQLite store: cached answers, one row per (source, indicator), and a history of conclusions."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from .models import CONTEXT, HIT, MISS, Echo, Finding

SCHEMA = 3  # bump when Echo changes meaning; old rows are then dropped


class Cache:
    def __init__(self, path: Path | None, *, hit_days: float = 7, miss_days: float = 1) -> None:
        self.ttl = {HIT: hit_days * 86400, MISS: miss_days * 86400}
        self._lock = threading.Lock()
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path) if path else ":memory:", check_same_thread=False)
        if self._db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA:
            self._db.execute("DROP TABLE IF EXISTS echoes")
            self._db.execute(f"PRAGMA user_version = {SCHEMA}")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS echoes "
            "(source TEXT, hash TEXT, saved REAL, body TEXT, PRIMARY KEY (source, hash))"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS history "
            "(query TEXT, seen REAL, rating TEXT, score INTEGER, family TEXT, known_by TEXT)"
        )
        self._db.execute("CREATE INDEX IF NOT EXISTS history_query ON history (query, seen)")
        self._db.commit()

    def remember(self, finding: Finding) -> str:
        """Record a conclusion if it moved, and describe the move in words."""
        family = finding.families[0].name if finding.families else ""
        known_by = [e.source for e in finding.echoes if e.state == HIT and e.source not in CONTEXT]
        answered = {e.source for e in finding.echoes if e.state in (HIT, MISS)}
        with self._lock:
            before = self._db.execute(
                "SELECT seen, rating, score, family, known_by FROM history WHERE query=? ORDER BY seen DESC LIMIT 1",
                (finding.query,),
            ).fetchone()
            moves = []
            if before:
                _, rating, score, old_family, old_known = before
                fresh = [s for s in known_by if s not in old_known.split(",")]
                # A source that failed or was left out this time has not changed its mind.
                steady = set(filter(None, old_known.split(","))) <= answered
                if rating != finding.rating and (steady or finding.score > score):
                    moves.append(f"{rating} to {finding.rating}")
                elif abs(score - finding.score) >= 10 and (steady or finding.score > score):
                    moves.append(f"score {score} to {finding.score}")
                if fresh:
                    moves.append(f"now known to {', '.join(fresh)}")
                if family and family != old_family:
                    moves.append(f"family is now {family}")
                if not moves:
                    return ""
            self._db.execute(
                "INSERT INTO history VALUES (?,?,?,?,?,?)",
                (finding.query, time.time(), finding.rating, finding.score, family, ",".join(known_by)),
            )
            self._db.commit()
        if not before:
            return ""
        when = datetime.fromtimestamp(before[0], UTC).strftime("%Y-%m-%d")
        return f"{'; '.join(moves)} (since {when})"

    def history(self, query: str) -> list[tuple[float, str, int, str, str]]:
        with self._lock:
            return self._db.execute(
                "SELECT seen, rating, score, family, known_by FROM history WHERE query=? ORDER BY seen", (query,)
            ).fetchall()

    def get(self, source: str, value: str) -> Echo | None:
        with self._lock:
            row = self._db.execute(
                "SELECT saved, body FROM echoes WHERE source=? AND hash=?", (source, value)
            ).fetchone()
        if not row:
            return None
        echo = Echo.from_dict(json.loads(row[1]))
        if time.time() - row[0] > self.ttl.get(echo.state, 0):
            return None
        echo.cached = True
        return echo

    def put(self, value: str, echo: Echo) -> None:
        """Only real answers are worth keeping; errors should be retried."""
        if echo.state not in self.ttl:
            return
        with self._lock:
            self._db.execute(
                "REPLACE INTO echoes VALUES (?,?,?,?)", (echo.source, value, time.time(), json.dumps(echo.to_dict()))
            )
            self._db.commit()

    def stats(self) -> list[tuple[str, int]]:
        with self._lock:
            return self._db.execute("SELECT source, COUNT(*) FROM echoes GROUP BY source ORDER BY source").fetchall()

    def clear(self) -> int:
        with self._lock:
            count = self._db.execute("DELETE FROM echoes").rowcount
            self._db.commit()
        return count

    def close(self) -> None:
        with self._lock:
            self._db.close()
