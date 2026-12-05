import json
import tempfile
import time
import unittest
from contextlib import closing
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

from ingress_abuse_reporter.__main__ import process_reports
from ingress_abuse_reporter.models import Candidate, Observation
from ingress_abuse_reporter.reporting import Reporter
from ingress_abuse_reporter.store import DAY_SECONDS, Store

NOW = 1_800_000_000
IP = "8.8.8.8"  # Local test data. Outbound calls are mocked.
PROBES = ["/.env?secret=hidden", "/nested/.git/config", "/wp-config.php"]


def observations(paths=PROBES, ip=IP, status=404):
    return [
        (str(index), Observation(ip, "GET", path, status, datetime.fromtimestamp(NOW, UTC)))
        for index, path in enumerate(paths)
    ]


class ReporterTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "state.sqlite3"
        self.store = self.enterContext(closing(Store(self.path)))

    def test_requires_multiple_indicators_and_ignores_duplicate_events(self):
        repeated = observations(["/.env"] * 3)
        self.store.ingest("traefik", repeated, NOW, preview=True)
        self.store.ingest("traefik", repeated, NOW, preview=True)
        self.store.ingest("traefik", [("next", observations()[1][1])], NOW, preview=True)
        [result] = self.store.due(NOW, live=False)
        self.assertEqual(result.hits, 4)
        self.assertEqual(result.indicators, "Git metadata, environment file")

    def test_ignores_ordinary_traffic_successes_and_special_addresses(self):
        self.store.ingest(
            "paths", observations(["/assets/a", "/robots.txt", "/login"]), NOW, preview=True
        )
        self.store.ingest("results", observations(status=200), NOW, preview=True)
        for ip in ["192.0.2.2", "100.100.0.1", "127.0.0.1", "224.0.0.1", "104.16.0.1"]:
            self.store.ingest(ip, observations(ip=ip), NOW, preview=True)
        self.assertEqual(self.store.due(NOW, live=False), [])

    def test_dry_runs_are_logged_without_a_submission(self):
        self.store.ingest("traefik", observations(), NOW, preview=True)
        reporter = Reporter("unused-in-tests")
        with patch.object(reporter.opener, "open") as send, self.assertLogs(level="INFO") as logs:
            process_reports(self.store, reporter, NOW)
        send.assert_not_called()
        self.assertIn("dry-run", logs.output[0])
        self.assertNotIn("secret=hidden", logs.output[0])

    def test_live_request_and_cooldown_survive_reopening_database(self):
        self.store.ingest("traefik", observations(), NOW, preview=False, checkpoint="cursor")
        reporter = Reporter("test-key")
        response = BytesIO(json.dumps({"data": {"ipAddress": IP}}).encode())
        with patch.object(reporter.opener, "open", return_value=response) as send:
            process_reports(self.store, reporter, NOW)
        request = send.call_args.args[0]
        fields = parse_qs(request.data.decode())
        self.assertEqual(fields["ip"], [IP])
        self.assertEqual(fields["categories"], ["21"])
        self.assertEqual(fields["timestamp"], ["2027-01-15T08:00:00+00:00"])
        self.assertEqual(
            fields["comment"][0],
            "Automated report by Ingress Abuse Reporter. "
            "HTTP access logs show 3 rejected requests probing for sensitive files within 10 minutes. "
            "Known targets: Git metadata, WordPress configuration, environment file. "
            "Observed methods: GET (3). Observed response codes: 404 (3). "
            "Most recent request at 2027-01-15 08:00:00 UTC.",
        )
        with closing(Store(self.path)) as reopened:
            self.assertEqual(reopened.checkpoint("traefik"), "cursor")
            shifted = [
                (
                    key + "new",
                    Observation(
                        item.ip,
                        item.method,
                        item.path,
                        item.status,
                        datetime.fromtimestamp(NOW + 100, UTC),
                    ),
                )
                for key, item in observations()
            ]
            reopened.ingest("traefik", shifted, NOW + 100, preview=False)
            self.assertEqual(reopened.due(NOW + 100, live=True), [])
            self.assertEqual(reopened.due(NOW + DAY_SECONDS, live=True), [])

    def test_categories_survive_queue_retry_and_database_reopen(self):
        candidate = Candidate(IP, NOW, 3, "Git metadata", False, 0, categories=(4, 21))
        self.store.queue_alerts([candidate], NOW)
        with closing(Store(self.path)) as reopened:
            [queued] = reopened.due(NOW, live=True)
            self.assertEqual(queued.categories, (4, 21))
            reopened.retry(queued, NOW, 1)
            [queued] = reopened.due(NOW + 1, live=True)
            self.assertEqual(queued.categories, (4, 21))
            reporter = Reporter("test-key")
            response = BytesIO(json.dumps({"data": {"ipAddress": IP}}).encode())
            with patch.object(reporter.opener, "open", return_value=response) as send:
                reporter.send(queued)
            fields = parse_qs(send.call_args.args[0].data.decode())
            self.assertEqual(fields["categories"], ["4,21"])

    def test_legacy_report_rows_migrate_to_web_app_attack_category(self):
        self.store.close()
        import sqlite3

        with sqlite3.connect(self.path) as db:
            db.execute("ALTER TABLE reports DROP COLUMN categories")
        self.store = self.enterContext(closing(Store(self.path)))
        self.store.queue_alerts([Candidate(IP, NOW, 3, "Git metadata", False, 0)], NOW)
        [queued] = self.store.due(NOW, live=True)
        self.assertEqual(queued.categories, (21,))

    def test_daily_submission_reservations_are_bounded_by_utc_day(self):
        limit = 2
        self.assertTrue(self.store.reserve_submission(NOW, limit))
        self.assertTrue(self.store.reserve_submission(NOW + 1, limit))
        self.assertFalse(self.store.reserve_submission(NOW + 2, limit))
        self.assertTrue(self.store.reserve_submission(NOW + DAY_SECONDS, limit))
        self.assertTrue(self.store.reserve_submission(NOW, None))

    def test_429_pause_is_durable_and_preview_is_independent(self):
        from email.message import Message
        from urllib.error import HTTPError

        self.store.ingest("traefik", observations(), NOW, preview=False)
        self.store.ingest("netbird", observations(), NOW, preview=True)
        headers = Message()
        headers["Retry-After"] = "1200"
        response = HTTPError("https://api.abuseipdb.com", 429, "limited", headers, None)
        reporter = Reporter("test-key")
        with patch.object(reporter.opener, "open", side_effect=response) as send:
            process_reports(self.store, reporter, NOW)
            process_reports(self.store, reporter, NOW + 1199)
        send.assert_called_once()
        self.assertEqual(self.store.checkpoint("report-pause"), str(NOW + 1200))
        self.assertEqual(self.store.due(NOW + 1200, live=True)[0].attempts, 1)

    def test_reporter_refuses_preview_candidate(self):
        with self.assertRaises(ValueError):
            Reporter("unused").send(Candidate(IP, NOW, 3, "Git metadata", True, 0))

    def test_reporter_rejects_invalid_categories(self):
        for categories in [(), (0,), (24,), (True,), (21, 21)]:
            with self.subTest(categories=categories), self.assertRaises(ValueError):
                Reporter("unused").send(
                    Candidate(IP, NOW, 3, "Git metadata", False, 0, categories=categories)
                )

    def test_rate_limit_uses_reset_header_when_retry_after_is_absent(self):
        from email.message import Message
        from urllib.error import HTTPError

        headers = Message()
        headers["X-RateLimit-Reset"] = str(int(time.time()) + 1800)
        error = HTTPError("https://api.abuseipdb.com", 429, "limited", headers, None)
        reporter = Reporter("test-key")
        from ingress_abuse_reporter.reporting import ReportError

        with (
            patch.object(reporter.opener, "open", side_effect=error),
            self.assertRaises(ReportError) as caught,
        ):
            reporter.send(Candidate(IP, NOW, 3, "Git metadata", False, 0))
        self.assertGreaterEqual(caught.exception.delay, 900)
        self.assertLessEqual(caught.exception.delay, 1800)
