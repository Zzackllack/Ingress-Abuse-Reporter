import sqlite3
from collections.abc import Iterable
from pathlib import Path

from .detection import MIN_HITS, MIN_INDICATORS, WINDOW_SECONDS, indicator_for
from .models import Candidate, Observation

DAY_SECONDS = 86_400
RETRY_LIMIT = 5


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, autocommit=False)
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS checkpoints (
                    source TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS observations (
                    source TEXT NOT NULL, event_id TEXT NOT NULL,
                    ip TEXT NOT NULL, indicator TEXT NOT NULL,
                    observed_at INTEGER NOT NULL, preview INTEGER NOT NULL,
                    PRIMARY KEY (source, event_id)
                );
                CREATE INDEX IF NOT EXISTS observations_ip_time
                    ON observations (ip, preview, observed_at);
                CREATE INDEX IF NOT EXISTS observations_time ON observations (observed_at);
                CREATE TABLE IF NOT EXISTS reports (
                    ip TEXT NOT NULL, preview INTEGER NOT NULL,
                    observed_at INTEGER NOT NULL, hits INTEGER NOT NULL, indicators TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL, finished INTEGER,
                    scenario TEXT,
                    PRIMARY KEY (ip, preview)
                );
                """)
            if not any(
                row["name"] == "scenario" for row in self.db.execute("PRAGMA table_info(reports)")
            ):
                self.db.execute("ALTER TABLE reports ADD COLUMN scenario TEXT")

    def close(self) -> None:
        self.db.close()

    def checkpoint(self, source: str) -> str | None:
        row = self.db.execute(
            "SELECT value FROM checkpoints WHERE source = ?", (source,)
        ).fetchone()
        return str(row["value"]) if row else None

    def save_checkpoint(self, source: str, checkpoint: str) -> None:
        with self.db:
            self._set_checkpoint(source, checkpoint)

    def _set_checkpoint(self, source: str, checkpoint: str) -> None:
        self.db.execute(
            "INSERT INTO checkpoints VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET value=excluded.value",
            (source, checkpoint),
        )

    def ingest(
        self,
        source: str,
        events: Iterable[tuple[str, Observation]],
        now: int,
        *,
        preview: bool,
        checkpoint: str | None = None,
    ) -> None:
        with self.db:
            for event_id, observation in events:
                observed_at = int(observation.timestamp.timestamp())
                if not now - WINDOW_SECONDS <= observed_at <= now + 30:
                    continue
                match = indicator_for(observation)
                if match is None:
                    continue
                ip, indicator = match
                inserted = self.db.execute(
                    "INSERT OR IGNORE INTO observations VALUES (?, ?, ?, ?, ?, ?)",
                    (source, event_id, ip, indicator, observed_at, preview),
                ).rowcount
                if inserted:
                    self._queue_if_sustained(ip, preview, now)
            if checkpoint is not None:
                self._set_checkpoint(source, checkpoint)

    def _queue_if_sustained(self, ip: str, preview: bool, now: int) -> None:
        rows = self.db.execute(
            """SELECT indicator, COUNT(*) AS hits, MAX(observed_at) AS latest
               FROM observations WHERE ip = ? AND preview = ? AND observed_at >= ?
               GROUP BY indicator ORDER BY indicator""",
            (ip, preview, now - WINDOW_SECONDS),
        ).fetchall()
        hits = sum(row["hits"] for row in rows)
        if len(rows) < MIN_INDICATORS or hits < MIN_HITS:
            return
        self._queue_candidate(
            Candidate(
                ip,
                max(row["latest"] for row in rows),
                hits,
                ", ".join(row["indicator"] for row in rows),
                preview,
                0,
            ),
            now,
        )

    def queue_alerts(self, candidates: Iterable[Candidate], now: int) -> int:
        with self.db:
            return sum(self._queue_candidate(candidate, now) for candidate in candidates)

    def _queue_candidate(self, candidate: Candidate, now: int) -> int:
        return self.db.execute(
            """INSERT INTO reports(ip, preview, observed_at, hits, indicators, due, scenario)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(ip, preview) DO UPDATE SET
                   observed_at=excluded.observed_at, hits=excluded.hits,
                   indicators=excluded.indicators, due=excluded.due, attempts=0, finished=NULL,
                   scenario=excluded.scenario
               WHERE reports.finished <= ?""",
            (
                candidate.ip,
                candidate.preview,
                candidate.observed_at,
                candidate.hits,
                candidate.indicators,
                now,
                candidate.scenario,
                now - DAY_SECONDS,
            ),
        ).rowcount

    def due(self, now: int, *, live: bool) -> list[Candidate]:
        with self.db:
            # Old queue rows must not escape after a prolonged outage.
            self.db.execute(
                "UPDATE reports SET finished = ? WHERE finished IS NULL AND observed_at < ?",
                (now, now - DAY_SECONDS),
            )
            self.db.execute("DELETE FROM observations WHERE observed_at < ?", (now - DAY_SECONDS,))
            self.db.execute("DELETE FROM reports WHERE finished < ?", (now - 2 * DAY_SECONDS,))
            rows = self.db.execute(
                """SELECT ip, observed_at, hits, indicators, preview, attempts, scenario FROM reports
                   WHERE due <= ? AND finished IS NULL AND (preview OR ?) ORDER BY due LIMIT 20""",
                (now, live),
            ).fetchall()
        return [Candidate(**dict(row)) for row in rows]

    def finish(self, candidate: Candidate, now: int) -> None:
        with self.db:
            self.db.execute(
                "UPDATE reports SET finished = ? WHERE ip = ? AND preview = ?",
                (now, candidate.ip, candidate.preview),
            )

    def retry(self, candidate: Candidate, now: int, delay: int) -> None:
        if candidate.attempts + 1 >= RETRY_LIMIT:
            self.finish(candidate, now)
            return
        with self.db:
            self.db.execute(
                """UPDATE reports SET attempts = attempts + 1, due = ?
                   WHERE ip = ? AND preview = ?""",
                (now + delay, candidate.ip, candidate.preview),
            )
