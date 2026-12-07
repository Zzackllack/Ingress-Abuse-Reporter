import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from ingress_abuse_reporter.__main__ import Settings
from ingress_abuse_reporter.diagnostics import doctor_report, effective_policy, report_history
from ingress_abuse_reporter.live_scenarios import GROUPS
from ingress_abuse_reporter.models import Candidate, Observation
from ingress_abuse_reporter.store import Store

NOW = 1_800_000_000
IP = "8.8.8.8"  # Local fixture only. Diagnostics never make outbound calls.
ENV = {
    "REPORT_MODE": "live",
    "ABUSEIPDB_API_KEY": "fixture-key",
    "REPORT_DAILY_LIMIT": "3",
    "TRAEFIK_LOG": "/nonexistent/access.log",
    "CROWDSEC_LIVE_SCENARIOS": "http",
}


def observations(paths=("/.env", "/.git/config", "/wp-config.php"), ip=IP):
    return [
        (str(index), Observation(ip, "GET", path, 404, datetime.fromtimestamp(NOW, UTC)))
        for index, path in enumerate(paths)
    ]


def seed(path: Path) -> Candidate:
    with closing(Store(path)) as store:
        # One probe stays below the report threshold but still records source activity.
        store.ingest("traefik:/var/log/access.log", observations(["/.env"]), NOW, preview=False)
        candidate = Candidate(
            IP,
            NOW,
            3,
            "Git metadata, environment file",
            False,
            0,
            "crowdsecurity/http-sensitive-files",
        )
        store.queue_alerts([candidate], NOW)
        assert store.reserve_submission(NOW, 3, candidate=candidate)
        store.record_event("provider-ack", NOW, IP, candidate.scenario)
        store.record_event("provider-reject", NOW + 10, "1.1.1.1", "AbuseIPDB HTTP 400")
        store.record_source_error("netbird", NOW, "NetBird API request failed")
        store.finish(candidate, NOW)
        return candidate


def test_doctor_reports_sources_pending_provider_and_budget(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    seed(path)

    report = doctor_report(path, ENV, NOW + 20)

    assert report["status"] == "attention"
    assert report["database"]["readable"] is True
    sources = {source["source"]: source for source in report["sources"]}
    assert sources["traefik:/var/log/access.log"]["last_event_at"] is not None
    assert sources["crowdsec"]["last_accepted_at"] is not None
    assert sources["netbird"]["last_error"] == "NetBird API request failed"
    assert report["provider"]["last_acknowledgement"]["subject"] == IP
    assert report["provider"]["last_failure"]["kind"] == "provider-reject"
    assert report["budget"]["used_today"] == 1
    assert report["budget"]["remaining_today"] == 2
    assert any("most recent provider outcome is a failure" in item for item in report["warnings"])
    assert any("Traefik log not found" in item for item in report["warnings"])
    pending = report["pending_reports"]
    assert pending["counts"] == {"live": 0, "preview": 0}
    assert pending["oldest"] is None


def test_doctor_shows_oldest_pending_report(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    with closing(Store(path)) as store:
        candidate = Candidate(IP, NOW, 3, "Git metadata", False, 0)
        store.queue_alerts([candidate], NOW)

    report = doctor_report(path, {}, NOW + 7200)

    oldest = report["pending_reports"]["oldest"]
    assert oldest["ip"] == IP
    assert oldest["due"] is not None
    assert report["pending_reports"]["counts"] == {"live": 1, "preview": 0}
    assert any("has waited since" in item for item in report["warnings"])


def test_doctor_is_read_only_and_does_not_create_missing_state(tmp_path: Path):
    missing = tmp_path / "missing.sqlite3"
    report = doctor_report(missing, {}, NOW)
    assert report["database"]["exists"] is False
    assert not missing.exists()

    path = tmp_path / "state.sqlite3"
    seed(path)
    with closing(sqlite3.connect(path)) as db:
        before_tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master")}
        before_events = db.execute("SELECT count(*) FROM event_log").fetchone()[0]
    doctor_report(path, ENV, NOW + 20)
    report_history(path, NOW + 20)
    with closing(sqlite3.connect(path)) as db:
        after_tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master")}
        after_events = db.execute("SELECT count(*) FROM event_log").fetchone()[0]
    assert after_tables == before_tables
    assert after_events == before_events


def test_doctor_tolerates_legacy_database_without_new_tables(tmp_path: Path):
    path = tmp_path / "legacy.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE reports (ip TEXT, preview INTEGER, observed_at INTEGER, hits INTEGER,
               indicators TEXT, attempts INTEGER, due INTEGER, finished INTEGER,
               PRIMARY KEY(ip, preview))"""
        )
        db.execute(
            "INSERT INTO reports VALUES (?, 0, ?, 3, 'Git metadata', 0, ?, NULL)",
            (IP, NOW, NOW),
        )

    report = doctor_report(path, {"REPORT_DAILY_LIMIT": "5"}, NOW)

    assert report["database"]["readable"] is True
    assert report["pending_reports"]["oldest"]["ip"] == IP
    assert report["budget"]["used_today"] == 0
    assert report["budget"]["remaining_today"] == 5
    assert report["provider"]["last_acknowledgement"] is None


def test_report_history_explains_qualification_and_last_event(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    seed(path)

    history = report_history(path, NOW + 20, 5)

    [entry] = history["reports"]
    assert entry["ip"] == IP
    assert entry["status"] == "finished"
    assert "crowdsecurity/http-sensitive-files matched" in entry["reason"]
    assert "indicators: Git metadata, environment file" in entry["reason"]
    assert entry["last_event"]["kind"] == "provider-ack"
    assert history["events"][0]["kind"] == "provider-reject"


def test_effective_policy_expands_groups_and_surfaces_configuration_problems():
    policy, problems = effective_policy({"CROWDSEC_LIVE_SCENARIOS": "http"})
    assert policy["live_scenarios"]["count"] == len(GROUPS["http"])
    assert problems == []

    policy, problems = effective_policy(
        {"CROWDSEC_LIVE_SCENARIOS": "unreviewed/scenario"}, validate=Settings.from_env
    )
    assert policy["live_scenarios"]["count"] == 0
    assert any("outside the verified report policy" in item for item in problems)


def test_effective_policy_keeps_the_conservative_default():
    policy, problems = effective_policy({})
    assert policy["live_scenarios"]["source"] == "default"
    assert policy["live_scenarios"]["count"] == 2
    assert policy["daily_limit"] is None
    assert problems == []


def test_settings_from_env_honors_the_passed_state_dir():
    settings = Settings.from_env({"STATE_DIR": "/tmp/custom-state", "TRAEFIK_LOG": "/tmp/a.log"})
    assert settings.state_dir == Path("/tmp/custom-state")


def test_doctor_does_not_call_a_quiet_push_source_stale(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    with closing(Store(path)) as store:
        store.queue_alerts([Candidate(IP, NOW, 3, "Git metadata", False, 0)], NOW)

    report = doctor_report(path, {}, NOW + 7200)

    assert not any(
        "crowdsec has not ingested events recently" in item for item in report["warnings"]
    )


def test_doctor_rejects_a_file_that_is_not_a_database(tmp_path: Path):
    path = tmp_path / "broken.sqlite3"
    path.write_bytes(b"this is not a sqlite database")

    report = doctor_report(path, {}, NOW)

    assert report["database"] == {"path": str(path), "exists": True, "readable": False}
    assert any("could not be opened read-only" in item for item in report["warnings"])


def test_budget_exhaustion_is_recorded_once_per_pass(tmp_path: Path):
    from unittest.mock import Mock

    from ingress_abuse_reporter.__main__ import process_reports

    path = tmp_path / "state.sqlite3"
    with closing(Store(path)) as store:
        store.queue_alerts(
            [
                Candidate("9.9.9.9", NOW, 3, "Git metadata", False, 0),
                Candidate("8.8.4.4", NOW, 3, "Git metadata", False, 0),
            ],
            NOW,
        )
        process_reports(store, Mock(), NOW, daily_limit=1)
        recorded = store.db.execute(
            "SELECT count(*) FROM event_log WHERE kind = 'budget-exhausted'"
        ).fetchone()[0]

    assert recorded == 1

