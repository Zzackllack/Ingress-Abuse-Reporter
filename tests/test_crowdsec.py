import json
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from ingress_abuse_reporter.crowdsec import ALERT_PATH, CrowdSecServer, candidate_from_alert
from ingress_abuse_reporter.reporting import describe
from ingress_abuse_reporter.store import Store

NOW = 1_800_000_000
IP = "8.8.8.8"  # Test fixture only. Tests have no AbuseIPDB client.
MACHINES = frozenset({"edge-01"})
TOKEN = "fixture-token-used-only-on-loopback"


def alert(
    *,
    now=NOW,
    source=IP,
    peer="104.16.0.10:443",
    visitor=IP,
    protocol="HTTP/2.0",
    machine="edge-01",
    scenario="crowdsecurity/http-sensitive-files",
    simulated=False,
):
    return {
        "machine_id": machine,
        "scenario": scenario,
        "source": {"scope": "Ip", "ip": source},
        "stop_at": datetime.fromtimestamp(now, UTC).isoformat(),
        "simulated": simulated,
        "events": [
            {
                "meta": [
                    {"key": "ingress_client_addr", "value": peer},
                    {"key": "ingress_cf_connecting_ip", "value": visitor},
                    {"key": "ingress_request_protocol", "value": protocol},
                    {"key": "http_path", "value": "/.env?credential=fixture-only"},
                ]
            }
        ],
    }


def test_verified_cloudflare_evidence_and_sanitized_comment():
    candidate = candidate_from_alert(alert(), MACHINES, NOW, live=True)
    assert candidate is not None
    assert candidate.ip == IP
    assert candidate.hits == 1
    assert not candidate.preview
    assert "probing for sensitive files" in describe(candidate)
    assert "credential" not in describe(candidate)


def test_direct_visitor_ignores_forged_forwarded_header():
    assert candidate_from_alert(
        alert(peer=f"{IP}:443", visitor="1.1.1.1"), MACHINES, NOW, live=True
    )
    assert not candidate_from_alert(
        alert(peer=f"{IP}:443", visitor="1.1.1.1", source="1.1.1.1"),
        MACHINES,
        NOW,
        live=True,
    )


@pytest.mark.parametrize(
    "override",
    [
        {"machine": "blocklist-import"},
        {"scenario": "external/blocklist (all sources)"},
        {"scenario": "crowdsecurity/http-probing"},
        {"source": "104.16.0.10"},
        {"source": "192.0.2.1"},
        {"visitor": ""},
        {"protocol": "HTTP/3.0"},
        {"now": NOW - 601},
    ],
)
def test_unverified_alerts_are_discarded(override):
    assert candidate_from_alert(alert(**override), MACHINES, NOW, live=True) is None


def test_every_retained_event_must_have_matching_ip_and_tcp():
    mixed = alert()
    mixed["events"] += alert(protocol="HTTP/3.0")["events"]
    assert not candidate_from_alert(mixed, MACHINES, NOW, live=True)
    mixed["events"] = [{}]
    assert not candidate_from_alert(mixed, MACHINES, NOW, live=True)


def test_simulated_or_global_dry_run_alerts_are_preview_only():
    for payload, live in ((alert(simulated=True), True), (alert(), False)):
        candidate = candidate_from_alert(payload, MACHINES, NOW, live=live)
        assert candidate is not None and candidate.preview


def test_webhook_authentication_and_durable_deduplication(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    with (
        closing(Store(path)) as store,
        CrowdSecServer(("127.0.0.1", 0), TOKEN, MACHINES, store, live=False) as server,
    ):
        body = json.dumps([alert(now=int(time.time()))]).encode()
        for auth, expected_status, expected_queued in (
            ("incorrect", 401, None),
            (TOKEN, 200, 1),
            (TOKEN, 200, 0),
        ):
            outcome = []

            def send(auth, outcome):
                with closing(
                    HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                ) as connection:
                    connection.request(
                        "POST",
                        ALERT_PATH,
                        body,
                        {
                            "Authorization": f"Bearer {auth}",
                            "Content-Type": "application/json",
                        },
                    )
                    response = connection.getresponse()
                    outcome.extend([response.status, response.read()])

            client = Thread(target=send, args=(auth, outcome))
            client.start()
            server.handle_request()
            client.join(timeout=3)
            assert outcome[0] == expected_status
            if expected_queued is not None:
                assert json.loads(outcome[1]) == {"queued": expected_queued}
            candidates = store.due(int(time.time()), live=False)
            for candidate in candidates:
                store.finish(candidate, int(time.time()))
    with closing(Store(path)) as restored:
        assert restored.due(int(time.time()), live=False) == []
        assert (
            restored.db.execute(
                "SELECT count(*) FROM reports WHERE finished IS NOT NULL"
            ).fetchone()[0]
            == 1
        )


def test_v01_database_is_upgraded_in_place(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE reports (ip TEXT, preview INTEGER, observed_at INTEGER, hits INTEGER,
                   indicators TEXT, attempts INTEGER, due INTEGER, finished INTEGER,
                   PRIMARY KEY(ip, preview))""")
        db.execute(
            "INSERT INTO reports VALUES (?, 1, ?, 3, 'Git metadata', 0, ?, NULL)", (IP, NOW, NOW)
        )
    with closing(Store(path)) as store:
        [candidate] = store.due(NOW, live=False)
        assert candidate.scenario is None
        assert candidate.indicators == "Git metadata"
