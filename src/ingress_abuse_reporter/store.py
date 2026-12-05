import json
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path
from threading import RLock

from .detection import MIN_HITS, MIN_INDICATORS, WINDOW_SECONDS, indicator_for
from .evidence import summarize_http
from .models import Candidate, Observation

DAY_SECONDS = 86_400
RETRY_LIMIT = 5
AUDIT_DAYS = 14
SUBMISSION_HOLD_SECONDS = 900


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = RLock()
        self.db = sqlite3.connect(path, autocommit=False, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock, self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS checkpoints (
                    source TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS observations (
                    source TEXT NOT NULL, event_id TEXT NOT NULL,
                    ip TEXT NOT NULL, indicator TEXT NOT NULL,
                    observed_at INTEGER NOT NULL, preview INTEGER NOT NULL,
                    method TEXT, status INTEGER,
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
                    categories TEXT NOT NULL DEFAULT '[21]',
                    http_details TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (ip, preview)
                );
                CREATE TABLE IF NOT EXISTS submission_days (
                    day INTEGER PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS crowdsec_alert_audit (
                    day INTEGER NOT NULL, scenario TEXT NOT NULL, outcome TEXT NOT NULL,
                    deliveries INTEGER NOT NULL,
                    PRIMARY KEY (day, scenario, outcome)
                );
                """)
            reports = {row["name"] for row in self.db.execute("PRAGMA table_info(reports)")}
            if "scenario" not in reports:
                self.db.execute("ALTER TABLE reports ADD COLUMN scenario TEXT")
            if "categories" not in reports:
                self.db.execute(
                    "ALTER TABLE reports ADD COLUMN categories TEXT NOT NULL DEFAULT '[21]'"
                )
            if "http_details" not in reports:
                self.db.execute(
                    "ALTER TABLE reports ADD COLUMN http_details TEXT NOT NULL DEFAULT ''"
                )
            observations = {
                row["name"] for row in self.db.execute("PRAGMA table_info(observations)")
            }
            if "method" not in observations:
                self.db.execute("ALTER TABLE observations ADD COLUMN method TEXT")
            if "status" not in observations:
                self.db.execute("ALTER TABLE observations ADD COLUMN status INTEGER")

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def checkpoint(self, source: str) -> str | None:
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT value FROM checkpoints WHERE source = ?", (source,)
            ).fetchone()
            return str(row["value"]) if row else None

    def save_checkpoint(self, source: str, checkpoint: str) -> None:
        with self.lock, self.db:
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
        with self.lock, self.db:
            for event_id, observation in events:
                observed_at = int(observation.timestamp.timestamp())
                if not now - WINDOW_SECONDS <= observed_at <= now + 30:
                    continue
                match = indicator_for(observation)
                if match is None:
                    continue
                ip, indicator = match
                inserted = self.db.execute(
                    """INSERT OR IGNORE INTO observations
                           (source, event_id, ip, indicator, observed_at, preview, method, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        source,
                        event_id,
                        ip,
                        indicator,
                        observed_at,
                        preview,
                        observation.method,
                        observation.status,
                    ),
                ).rowcount
                if inserted:
                    self._queue_if_sustained(ip, preview, now)
            if checkpoint is not None:
                self._set_checkpoint(source, checkpoint)

    def _queue_if_sustained(self, ip: str, preview: bool, now: int) -> None:
        window = (ip, preview, now - WINDOW_SECONDS)
        rows = self.db.execute(
            """SELECT indicator, COUNT(*) AS hits, MAX(observed_at) AS latest
               FROM observations WHERE ip = ? AND preview = ? AND observed_at >= ?
               GROUP BY indicator ORDER BY indicator""",
            window,
        ).fetchall()
        hits = sum(row["hits"] for row in rows)
        if len(rows) < MIN_INDICATORS or hits < MIN_HITS:
            return
        http_counts = self.db.execute(
            """SELECT method, status, COUNT(*) FROM observations
               WHERE ip = ? AND preview = ? AND observed_at >= ? GROUP BY method, status""",
            window,
        )
        self._queue_candidate(
            Candidate(
                ip,
                max(row["latest"] for row in rows),
                hits,
                ", ".join(row["indicator"] for row in rows),
                preview,
                0,
                http_details=summarize_http(http_counts),
            ),
            now,
        )

    def queue_alerts(
        self,
        candidates: Iterable[Candidate],
        now: int,
        *,
        outcomes: Mapping[tuple[str, str], int] | None = None,
    ) -> int:
        day = now // DAY_SECONDS
        with self.lock, self.db:
            queued = sum(self._queue_candidate(candidate, now) for candidate in candidates)
            if outcomes:
                self.db.executemany(
                    """INSERT INTO crowdsec_alert_audit VALUES (?, ?, ?, ?)
                       ON CONFLICT(day, scenario, outcome) DO UPDATE SET
                       deliveries = deliveries + excluded.deliveries""",
                    (
                        (day, scenario, outcome, count)
                        for (scenario, outcome), count in outcomes.items()
                    ),
                )
                self.db.execute(
                    "DELETE FROM crowdsec_alert_audit WHERE day < ?", (day - AUDIT_DAYS + 1,)
                )
            return queued

    @staticmethod
    def crowdsec_stats(path: Path, now: int) -> list[dict]:
        if not path.exists():
            return []
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        try:
            if (
                db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='crowdsec_alert_audit'"
                ).fetchone()
                is None
            ):
                return []
            rows = db.execute(
                """SELECT date(day * 86400, 'unixepoch') as utc_date, scenario, outcome, deliveries
                   FROM crowdsec_alert_audit WHERE day >= ? ORDER BY day DESC, scenario, outcome""",
                (now // DAY_SECONDS - AUDIT_DAYS + 1,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            db.close()

    def _queue_candidate(self, candidate: Candidate, now: int) -> int:
        return self.db.execute(
            """INSERT INTO reports
                   (ip, preview, observed_at, hits, indicators, due, scenario, categories, http_details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(ip, preview) DO UPDATE SET
                   observed_at=excluded.observed_at, hits=excluded.hits,
                   indicators=excluded.indicators, due=excluded.due, attempts=0, finished=NULL,
                   scenario=excluded.scenario, categories=excluded.categories,
                   http_details=excluded.http_details
               WHERE reports.finished <= ?""",
            (
                candidate.ip,
                candidate.preview,
                candidate.observed_at,
                candidate.hits,
                candidate.indicators,
                now,
                candidate.scenario,
                json.dumps(candidate.categories),
                candidate.http_details,
                now - DAY_SECONDS,
            ),
        ).rowcount

    def due(self, now: int, *, live: bool) -> list[Candidate]:
        with self.lock, self.db:
            # Old queue rows must not escape after a prolonged outage.
            self.db.execute(
                "UPDATE reports SET finished = ? WHERE finished IS NULL AND observed_at < ?",
                (now, now - DAY_SECONDS),
            )
            self.db.execute("DELETE FROM observations WHERE observed_at < ?", (now - DAY_SECONDS,))
            self.db.execute("DELETE FROM reports WHERE finished < ?", (now - 2 * DAY_SECONDS,))
            self.db.execute("DELETE FROM submission_days WHERE day < ?", (now // DAY_SECONDS - 2,))
            rows = self.db.execute(
                """SELECT ip, observed_at, hits, indicators, preview, attempts, scenario, categories,
                          http_details FROM reports
                   WHERE due <= ? AND finished IS NULL AND (preview OR ?) ORDER BY due LIMIT 20""",
                (now, live),
            ).fetchall()
        return [
            Candidate(**{**dict(row), "categories": tuple(json.loads(row["categories"]))})
            for row in rows
        ]

    def reserve_submission(
        self,
        now: int,
        daily_limit: int | None,
        *,
        candidate: Candidate | None = None,
    ) -> bool:
        """Reserve a UTC-day attempt before making the outbound request."""
        if daily_limit is not None and daily_limit < 0:
            raise ValueError("daily_limit must be non-negative or None")
        day = now // DAY_SECONDS
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO submission_days(day, attempts) VALUES (?, 0)", (day,)
            )
            changed = self.db.execute(
                """UPDATE submission_days SET attempts = attempts + 1
                   WHERE day = ? AND (? IS NULL OR attempts < ?)""",
                (day, daily_limit, daily_limit),
            ).rowcount
            if not changed:
                return False
            if candidate is not None:
                # A crash after a successful POST must not immediately resend it.
                self.db.execute(
                    "UPDATE reports SET due = ? WHERE ip = ? AND preview = 0 AND finished IS NULL",
                    (now + SUBMISSION_HOLD_SECONDS, candidate.ip),
                )
            return True

    def finish(self, candidate: Candidate, now: int) -> None:
        with self.lock, self.db:
            self.db.execute(
                "UPDATE reports SET finished = ? WHERE ip = ? AND preview = ?",
                (now, candidate.ip, candidate.preview),
            )

    def retry(self, candidate: Candidate, now: int, delay: int) -> None:
        if candidate.attempts + 1 >= RETRY_LIMIT:
            self.finish(candidate, now)
            return
        with self.lock, self.db:
            self.db.execute(
                """UPDATE reports SET attempts = attempts + 1, due = ?
                   WHERE ip = ? AND preview = ?""",
                (now + delay, candidate.ip, candidate.preview),
            )
