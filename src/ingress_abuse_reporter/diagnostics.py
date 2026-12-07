"""Read-only operator views over the reporter state.

Both the doctor and the report history open SQLite with ``mode=ro``. They never
create the state directory, migrate the schema, or take the worker lock, so they
are safe to run against a live deployment.
"""

import json
import sqlite3
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

from .live_scenarios import resolve_live_scenarios
from .store import DAY_SECONDS

PROVIDER_FAILURES = ("provider-reject", "provider-defer")
REPORT_REJECTIONS = (
    "provider-reject",
    "provider-defer",
    "report-retired",
    "budget-exhausted",
    "source-error",
)
SYNTHETIC_CHECKPOINTS = frozenset({"report-pause", "report-budget"})
# Push-based sources only update their row when a webhook arrives; silence is healthy.
PUSH_SOURCES = frozenset({"crowdsec"})
STALE_SOURCE_SECONDS = 900
STUCK_REPORT_SECONDS = 3600


def effective_policy(
    environ: Mapping[str, str],
    validate: Callable[[Mapping[str, str]], object] | None = None,
) -> tuple[dict[str, object], list[str]]:
    """Describe the policy this process would apply, without requiring a full setup."""
    mode = environ.get("REPORT_MODE", "dry-run")
    start = environ.get("TRAEFIK_START", "end")
    daily_limit_text = environ.get("REPORT_DAILY_LIMIT", "").strip()
    daily_limit = (
        int(daily_limit_text)
        if daily_limit_text
        and len(daily_limit_text) <= 9
        and daily_limit_text.isascii()
        and daily_limit_text.isdecimal()
        else None
    )
    raw_scenarios = environ.get("CROWDSEC_LIVE_SCENARIOS")
    problems: list[str] = []
    try:
        scenarios = sorted(resolve_live_scenarios(raw_scenarios))
    except ValueError as error:
        scenarios = []
        problems.append(str(error))

    sources = []
    traefik_log = environ.get("TRAEFIK_LOG", "")
    if traefik_log:
        sources.append(f"traefik:{traefik_log}")
    if environ.get("NETBIRD_URL", "").strip():
        sources.append("netbird")
    if environ.get("CROWDSEC_WEBHOOK_TOKEN", "").strip():
        sources.append("crowdsec")

    if validate is not None:
        try:
            validate(environ)
        except ValueError as error:
            problems.append(str(error))

    policy: dict[str, object] = {
        "mode": mode,
        "traefik_start": start,
        "daily_limit": daily_limit,
        "daily_limit_text": daily_limit_text or None,
        "sources": sources,
        "traefik_log": traefik_log or None,
        "netbird_configured": bool(environ.get("NETBIRD_URL", "").strip()),
        "crowdsec_configured": bool(environ.get("CROWDSEC_WEBHOOK_TOKEN", "").strip()),
        "crowdsec_machines": sorted(environ.get("CROWDSEC_MACHINES", "").split()),
        "abuseipdb_key_configured": bool(environ.get("ABUSEIPDB_API_KEY", "").strip()),
        "live_scenarios": {
            "source": raw_scenarios if raw_scenarios is not None else "default",
            "count": len(scenarios),
            "names": scenarios,
        },
    }
    return policy, _dedupe(problems)


def doctor_report(
    path: Path,
    environ: Mapping[str, str],
    now: int,
    *,
    validate: Callable[[Mapping[str, str]], object] | None = None,
) -> dict[str, object]:
    policy, problems = effective_policy(environ, validate)
    warnings = list(problems)
    report: dict[str, object] = {
        "generated_at": _iso(now),
        "database": {"path": str(path), "exists": path.exists(), "readable": False},
        "policy": policy,
        "sources": [],
        "rejections": {"crowdsec": [], "reports": []},
        "pending_reports": {"oldest": None, "counts": {"live": 0, "preview": 0}},
        "provider": {"last_acknowledgement": None, "last_failure": None},
        "budget": _budget(None, _int(policy.get("daily_limit")), {}, now),
        "pauses": {},
        "checkpoints": {},
        "warnings": warnings,
        "status": "ok",
    }

    traefik_log = policy.get("traefik_log")
    if isinstance(traefik_log, str) and not Path(traefik_log).exists():
        warnings.append(f"Traefik log not found at {traefik_log}")

    db = _open_readonly(path)
    if db is None:
        if not path.exists():
            warnings.append(f"state database not found at {path}")
        elif path.exists():
            warnings.append(f"state database at {path} could not be opened read-only")
        report["warnings"] = _dedupe(warnings)
        report["status"] = "attention" if warnings else "ok"
        return report

    try:
        tables = _table_names(db)
        checkpoints = _checkpoints(db, tables)
        report["database"] = {"path": str(path), "exists": True, "readable": True}
        report["checkpoints"] = checkpoints
        report["sources"] = _sources(db, tables, checkpoints)
        report["rejections"] = _rejections(db, tables, now)
        report["pending_reports"] = _pending(db, tables)
        report["provider"] = _provider(db, tables)
        used = _submission_attempts(db, tables, now)
        budget = _budget(used, _int(policy.get("daily_limit")), checkpoints, now)
        report["budget"] = budget
        report["pauses"] = {
            "report_pause_until": _iso(_epoch(checkpoints.get("report-pause"))),
            "report_budget": checkpoints.get("report-budget"),
        }
        warnings.extend(_runtime_warnings(report, policy, now))
    finally:
        db.close()

    report["warnings"] = _dedupe(warnings)
    report["status"] = "attention" if warnings else "ok"
    return report


def report_history(path: Path, now: int, limit: int = 20) -> dict[str, object]:
    """Recent queued reports with the reason they qualified and their last outcome."""
    limit = max(1, min(limit, 500))
    result: dict[str, object] = {
        "generated_at": _iso(now),
        "database": {"path": str(path), "exists": path.exists(), "readable": False},
        "reports": [],
        "events": [],
    }
    db = _open_readonly(path)
    if db is None:
        return result

    try:
        tables = _table_names(db)
        result["database"] = {"path": str(path), "exists": True, "readable": True}
        events = _event_rows(db, tables, limit * 5)
        latest_by_subject: dict[str, dict[str, object]] = {}
        for event in events:
            subject = event.get("subject")
            if isinstance(subject, str) and subject and subject not in latest_by_subject:
                latest_by_subject[subject] = event
        if "reports" in tables:
            columns = _column_names(db, "reports")
            rows = _rows(
                db,
                """SELECT * FROM reports
                   ORDER BY coalesce(finished, due) DESC, due DESC LIMIT ?""",
                (limit,),
            )
            for row in rows:
                entry = _report_entry(row, columns)
                entry["status"] = _report_status(entry)
                entry["reason"] = _report_reason(entry)
                subject = entry.get("ip")
                entry["last_event"] = (
                    latest_by_subject.get(subject) if isinstance(subject, str) else None
                )
                result["reports"].append(entry)
        result["events"] = events[:limit]
    finally:
        db.close()
    return result


def _open_readonly(path: Path) -> sqlite3.Connection | None:
    if not path.exists():
        return None
    db = None
    try:
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
        db.row_factory = sqlite3.Row
        db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        return db
    except sqlite3.Error:
        if db is not None:
            db.close()
        return None


def _table_names(db: sqlite3.Connection) -> set[str]:
    return {
        str(row["name"])
        for row in _rows(db, "SELECT name FROM sqlite_master WHERE type = 'table'")
    }


def _column_names(db: sqlite3.Connection, table: str) -> set[str]:
    return {str(row["name"]) for row in _rows(db, f"PRAGMA table_info({table})")}


def _rows(
    db: sqlite3.Connection, sql: str, parameters: tuple[object, ...] = ()
) -> list[sqlite3.Row]:
    try:
        return list(db.execute(sql, parameters).fetchall())
    except sqlite3.Error:
        # Older or partially written databases must not break a read-only view.
        return []


def _checkpoints(db: sqlite3.Connection, tables: set[str]) -> dict[str, str]:
    if "checkpoints" not in tables:
        return {}
    return {
        str(row["source"]): str(row["value"])
        for row in _rows(db, "SELECT source, value FROM checkpoints ORDER BY source")
    }


def _sources(
    db: sqlite3.Connection, tables: set[str], checkpoints: Mapping[str, str]
) -> list[dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    if "observations" in tables:
        for row in _rows(
            db,
            """SELECT source, MAX(observed_at) AS last_event
               FROM observations GROUP BY source ORDER BY source""",
        ):
            found[str(row["source"])] = {
                "source": str(row["source"]),
                "last_event_at": _iso(row["last_event"]),
                "last_accepted_at": None,
                "last_ingest_at": None,
                "last_error": None,
            }
    if "source_state" in tables:
        for row in _rows(
            db,
            """SELECT source, last_event_at, last_accepted_at, last_ingest_at, last_error
               FROM source_state ORDER BY source""",
        ):
            entry = found.setdefault(str(row["source"]), {"source": str(row["source"])})
            entry.update(
                {
                    "last_event_at": _iso(row["last_event_at"]),
                    "last_accepted_at": _iso(row["last_accepted_at"]),
                    "last_ingest_at": _iso(row["last_ingest_at"]),
                    "last_error": row["last_error"],
                }
            )
    for source, value in checkpoints.items():
        if source in SYNTHETIC_CHECKPOINTS:
            continue
        entry = found.setdefault(source, {"source": source})
        entry["checkpoint"] = value
    return [found[source] for source in sorted(found)]


def _rejections(
    db: sqlite3.Connection, tables: set[str], now: int
) -> dict[str, list[dict[str, object]]]:
    crowdsec: list[dict[str, object]] = []
    if "crowdsec_alert_audit" in tables:
        for row in _rows(
            db,
            """SELECT outcome, SUM(deliveries) AS deliveries, MAX(day) AS last_day
               FROM crowdsec_alert_audit WHERE day >= ?
               GROUP BY outcome ORDER BY deliveries DESC, outcome""",
            (now // DAY_SECONDS - 13,),
        ):
            crowdsec.append(
                {
                    "outcome": row["outcome"],
                    "deliveries": row["deliveries"],
                    "last_seen": _iso((row["last_day"] or 0) * DAY_SECONDS),
                }
            )
    reports: list[dict[str, object]] = []
    if "event_log" in tables:
        placeholders = ", ".join("?" for _ in REPORT_REJECTIONS)
        for row in _rows(
            db,
            f"""SELECT kind, COUNT(*) AS count, MAX(at) AS last_at FROM event_log
                WHERE kind IN ({placeholders}) GROUP BY kind ORDER BY count DESC, kind""",
            REPORT_REJECTIONS,
        ):
            reports.append(
                {
                    "kind": row["kind"],
                    "count": row["count"],
                    "last_seen": _iso(row["last_at"]),
                }
            )
    return {"crowdsec": crowdsec, "reports": reports}


def _pending(db: sqlite3.Connection, tables: set[str]) -> dict[str, object]:
    result: dict[str, object] = {"oldest": None, "counts": {"live": 0, "preview": 0}}
    if "reports" not in tables:
        return result
    counts = {"live": 0, "preview": 0}
    for row in _rows(
        db, "SELECT preview, COUNT(*) AS count FROM reports WHERE finished IS NULL GROUP BY preview"
    ):
        counts["preview" if row["preview"] else "live"] = row["count"]
    result["counts"] = counts
    columns = _column_names(db, "reports")
    oldest = _rows(
        db,
        "SELECT * FROM reports WHERE finished IS NULL ORDER BY due ASC LIMIT 1",
    )
    if oldest:
        result["oldest"] = _report_entry(oldest[0], columns)
    return result


def _provider(db: sqlite3.Connection, tables: set[str]) -> dict[str, object]:
    result: dict[str, object] = {"last_acknowledgement": None, "last_failure": None}
    if "event_log" not in tables:
        return result
    acknowledgement = _rows(
        db,
        "SELECT * FROM event_log WHERE kind = 'provider-ack' ORDER BY at DESC LIMIT 1",
    )
    if acknowledgement:
        result["last_acknowledgement"] = _event_entry(acknowledgement[0])
    placeholders = ", ".join("?" for _ in PROVIDER_FAILURES)
    failure = _rows(
        db,
        f"""SELECT * FROM event_log WHERE kind IN ({placeholders})
            ORDER BY at DESC LIMIT 1""",
        PROVIDER_FAILURES,
    )
    if failure:
        result["last_failure"] = _event_entry(failure[0])
    return result


def _submission_attempts(db: sqlite3.Connection, tables: set[str], now: int) -> int:
    if "submission_days" not in tables:
        return 0
    row = _rows(
        db, "SELECT attempts FROM submission_days WHERE day = ?", (now // DAY_SECONDS,)
    )
    return int(row[0]["attempts"]) if row else 0


def _budget(
    used: int | None,
    limit: int | None,
    checkpoints: Mapping[str, str],
    now: int,
) -> dict[str, object]:
    used = used or 0
    reset = (now // DAY_SECONDS + 1) * DAY_SECONDS
    paused_until = _epoch(checkpoints.get("report-pause"))
    limit_text, _, reset_text = checkpoints.get("report-budget", "").partition(":")
    if limit is not None and limit_text == str(limit) and reset_text.isdecimal():
        paused_until = max(paused_until or 0, int(reset_text))
    return {
        "limit": limit,
        "used_today": used,
        "remaining_today": None if limit is None else max(0, limit - used),
        "resets_at": _iso(reset),
        "paused_until": _iso(paused_until),
        "paused": bool(paused_until and paused_until > now),
    }


def _runtime_warnings(
    report: Mapping[str, object], policy: Mapping[str, object], now: int
) -> list[str]:
    warnings: list[str] = []
    budget = report.get("budget")
    if isinstance(budget, dict):
        remaining = budget.get("remaining_today")
        if remaining == 0:
            warnings.append(f"local submission budget is exhausted until {budget.get('resets_at')}")
        if budget.get("paused"):
            warnings.append(f"reporting is paused until {budget.get('paused_until')}")

    pending = report.get("pending_reports")
    oldest = pending.get("oldest") if isinstance(pending, dict) else None
    if isinstance(oldest, dict) and isinstance(oldest.get("due"), str):
        due = _parse_iso(oldest["due"])
        if due is not None and now - due > STUCK_REPORT_SECONDS:
            warnings.append(
                f"oldest pending report for {oldest.get('ip')} has waited since {oldest['due']}"
            )

    provider = report.get("provider")
    if isinstance(provider, dict):
        acknowledgement = provider.get("last_acknowledgement")
        failure = provider.get("last_failure")
        if isinstance(failure, dict) and isinstance(failure.get("at"), str):
            failure_at = _parse_iso(failure["at"]) or 0
            acknowledgement_at = (
                _parse_iso(acknowledgement["at"])
                if isinstance(acknowledgement, dict) and isinstance(acknowledgement.get("at"), str)
                else 0
            )
            if failure_at > acknowledgement_at:
                warnings.append(
                    f"most recent provider outcome is a failure: {failure.get('detail')}"
                )
        if policy.get("mode") == "live" and acknowledgement is None:
            warnings.append("live mode has no recorded provider acknowledgement")

    for source in report.get("sources") or []:
        if not isinstance(source, dict):
            continue
        last_error = source.get("last_error")
        if isinstance(last_error, str) and last_error:
            warnings.append(f"source {source.get('source')} last error: {last_error}")
        if source.get("source") in PUSH_SOURCES:
            # CrowdSec only touches its source row when a webhook arrives, so a
            # quiet deployment must not look like a dead poller.
            continue
        last_ingest = source.get("last_ingest_at")
        if isinstance(last_ingest, str):
            ingested_at = _parse_iso(last_ingest)
            if ingested_at is not None and now - ingested_at > STALE_SOURCE_SECONDS:
                warnings.append(f"source {source.get('source')} has not ingested events recently")
    return warnings


def _report_entry(row: sqlite3.Row, columns: set[str]) -> dict[str, object]:
    entry: dict[str, object] = {
        "ip": row["ip"],
        "preview": bool(row["preview"]),
        "observed_at": _iso(row["observed_at"]),
        "due": _iso(row["due"]),
        "attempts": row["attempts"],
        "hits": row["hits"],
        "indicators": row["indicators"],
    }
    if "finished" in columns:
        entry["finished_at"] = _iso(row["finished"])
    if "scenario" in columns:
        entry["scenario"] = row["scenario"]
    if "categories" in columns:
        entry["categories"] = _categories(row["categories"])
    if "http_details" in columns:
        entry["http_details"] = row["http_details"]
    return entry


def _report_status(entry: Mapping[str, object]) -> str:
    if entry.get("finished_at") is not None:
        status = "finished"
    elif entry.get("attempts"):
        status = "retrying"
    else:
        status = "pending"
    return f"preview-{status}" if entry.get("preview") else status


def _report_reason(entry: Mapping[str, object]) -> str:
    scenario = entry.get("scenario")
    hits = entry.get("hits")
    if isinstance(scenario, str) and scenario:
        reason = f"{scenario} matched with {hits} verified event(s)"
    else:
        reason = f"direct HTTP probe detection with {hits} rejected request(s)"
    indicators = entry.get("indicators")
    if isinstance(indicators, str) and indicators:
        reason += f"; indicators: {indicators}"
    details = entry.get("http_details")
    if isinstance(details, str) and details:
        reason += f"; {details}"
    return reason


def _event_rows(
    db: sqlite3.Connection, tables: set[str], limit: int
) -> list[dict[str, object]]:
    if "event_log" not in tables:
        return []
    return [
        _event_entry(row)
        for row in _rows(db, "SELECT * FROM event_log ORDER BY at DESC, id DESC LIMIT ?", (limit,))
    ]


def _event_entry(row: sqlite3.Row) -> dict[str, object]:
    return {
        "at": _iso(row["at"]),
        "kind": row["kind"],
        "subject": row["subject"],
        "detail": row["detail"],
    }


def _categories(value: object) -> list[int]:
    try:
        parsed = json.loads(str(value))
    except ValueError:
        return []
    return [item for item in parsed if type(item) is int] if isinstance(parsed, list) else []


def _epoch(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return int(value)
    return None


def _int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _iso(timestamp: object) -> str | None:
    epoch = _epoch(timestamp)
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(epoch, UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _parse_iso(value: str) -> int | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return int(parsed.timestamp()) if parsed.tzinfo is not None else None


def _dedupe(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))
