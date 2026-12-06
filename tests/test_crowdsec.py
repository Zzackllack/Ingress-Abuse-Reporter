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
                    {"key": "http_path", "value": "/tenant-fixture/.env?credential=fixture-only"},
                    {"key": "http_verb", "value": "GET"},
                    {"key": "http_status", "value": "404"},
                ]
            }
        ],
    }


def ssh_alert(
    *,
    now=NOW,
    source=IP,
    machine="edge-01",
    scenario="crowdsecurity/ssh-bf",
    simulated=False,
    users=("deploy",),
    service="ssh",
    log_type="ssh_failed-auth",
    source_ip=None,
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
                    {"key": "service", "value": service},
                    {"key": "log_type", "value": log_type},
                    {"key": "source_ip", "value": source_ip or source},
                    {"key": "target_user", "value": user},
                    {"key": "machine", "value": "fixture-host"},
                ]
            }
            for user in users
        ],
    }


def with_ssh_revision(payload: dict, scenario: str = "crowdsecurity/ssh-bf") -> dict:
    from ingress_abuse_reporter.crowdsec_catalog import inventory

    data = inventory()
    item = data["scenario_versions"][data["scenario_ids"][scenario]]
    return {**payload, "scenario_version": item["version"], "scenario_hash": item["digest"]}


def test_verified_cloudflare_evidence_and_sanitized_comment():
    candidate = candidate_from_alert(alert(), MACHINES, NOW, live=True)
    assert candidate is not None
    assert candidate.ip == IP
    assert candidate.hits == 1
    assert not candidate.preview
    assert describe(candidate) == (
        "Automated report by Ingress Abuse Reporter. "
        "Detected probing for sensitive files in HTTP access logs. "
        "Evidence includes 1 verified HTTP request. Known targets: environment file. "
        "Observed methods: GET (1). Observed response codes: 404 (1). "
        "Alert ended at 2027-01-15 08:00:00 UTC."
    )


def test_optional_evidence_counts_only_valid_unambiguous_metadata():
    payload = alert()
    payload["events"] += alert()["events"] + alert()["events"]
    first, second, third = (event["meta"] for event in payload["events"])
    first.append({"key": "http_verb", "value": "POST"})
    second[-1]["value"] = "500 private-fixture"
    third[-2]["value"] = "invalid-method"
    candidate = candidate_from_alert(payload, MACHINES, NOW, live=True)
    assert candidate is not None
    assert candidate.hits == 3
    assert candidate.http_details == (
        "Known targets: environment file. Observed methods: GET (1). "
        "Observed response codes: 404 (2)."
    )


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
                assert "Observed methods: GET (1)." in describe(candidate)
                assert "Observed response codes: 404 (1)." in describe(candidate)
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
        assert candidate.http_details == ""


def test_all_traefik_cases_are_classified_with_distinct_observe_and_report_behavior():
    from ingress_abuse_reporter.crowdsec import assess_alert
    from ingress_abuse_reporter.crowdsec_catalog import inventory
    from ingress_abuse_reporter.crowdsec_rules import REPORT_RULES

    data = inventory()
    traefik = set(data["traefik_scenarios"])
    http_rules = {name for name, rule in REPORT_RULES.items() if rule.evidence == "traefik-http"}
    assert http_rules < traefik
    assert not {name for name, rule in REPORT_RULES.items() if rule.evidence == "sshd"} & traefik
    for name in traefik:
        result = assess_alert(alert(scenario=name), MACHINES, NOW, live=False)
        assert result.scenario == name
        assert (result.candidate is not None) == (name in REPORT_RULES)
        if result.candidate:
            assert result.candidate.preview
            assert result.candidate.categories == REPORT_RULES[name].categories


def test_new_sqli_rule_requires_opt_in_and_verified_runtime_revision():
    from ingress_abuse_reporter.crowdsec import assess_alert
    from ingress_abuse_reporter.crowdsec_catalog import inventory

    name = "crowdsecurity/http-sqli-probbing-detection"
    data = inventory()
    item = data["scenario_versions"][data["scenario_ids"][name]]
    payload = {
        **alert(scenario=name),
        "kind": "crowdsec",
        "scenario_version": item["version"],
        "scenario_hash": item["digest"],
    }
    default = assess_alert(payload, MACHINES, NOW, live=True)
    assert default.candidate is not None and default.candidate.preview
    opted_in = assess_alert(payload, MACHINES, NOW, live=True, live_scenarios=frozenset({name}))
    assert opted_in.candidate is not None and not opted_in.candidate.preview
    assert opted_in.candidate.categories == (16,)
    assert "a SQL injection pattern in HTTP request arguments" in describe(opted_in.candidate)
    assert "Known targets" not in describe(opted_in.candidate)
    payload["scenario_hash"] = "unexpected-digest"
    drifted = assess_alert(payload, MACHINES, NOW, live=True, live_scenarios=frozenset({name}))
    assert drifted.outcome == "revision-unverified"
    assert drifted.candidate is not None and drifted.candidate.preview


@pytest.mark.parametrize(
    "fields,expected",
    [
        ({"kind": "capi"}, "external-origin"),
        ({"kind": "cscli"}, "external-origin"),
        ({"decisions": [{"origin": "lists"}]}, "external-origin"),
        ({"kind": "waf"}, "other-detector"),
        ({"scenario": "crowdsecurity/ssh-generic-test"}, "observation-only"),
        ({"scenario": "crowdsecurity/ssh-refused-conn"}, "observation-only"),
        ({"scenario": "custom/unknown"}, "observation-only"),
    ],
)
def test_other_detectors_decisions_and_unknown_rules_are_audited(fields, expected):
    from ingress_abuse_reporter.crowdsec import assess_alert

    result = assess_alert({**alert(), **fields}, MACHINES, NOW, live=True)
    assert result.outcome == expected
    assert result.candidate is None


def test_ssh_bruteforce_reports_with_categories_18_and_22_without_accounts():
    from ingress_abuse_reporter.crowdsec import assess_alert

    name = "crowdsecurity/ssh-bf"
    payload = with_ssh_revision(ssh_alert(users=("alpha", "beta", "alpha")), name)
    default = assess_alert(payload, MACHINES, NOW, live=True)
    assert default.outcome == "preview"
    assert default.candidate is not None and default.candidate.preview

    result = assess_alert(payload, MACHINES, NOW, live=True, live_scenarios=frozenset({name}))
    assert result.outcome == "eligible"
    candidate = result.candidate
    assert candidate is not None and not candidate.preview
    assert candidate.categories == (18, 22)
    assert candidate.hits == 3

    comment = describe(candidate)
    assert "Detected SSH brute-force login attempts." in comment
    assert "3 verified failed SSH authentication events" in comment
    assert "2 distinct account names" in comment
    assert comment.count("failed SSH authentication") == 1
    for account in ("alpha", "beta"):
        assert account not in comment


@pytest.mark.parametrize(
    "override",
    [
        {"service": "http"},
        {"log_type": "ssh_success"},
        {"source_ip": "198.51.100.9"},
        {"users": ("",)},
    ],
)
def test_unverified_ssh_evidence_is_discarded(override):
    from ingress_abuse_reporter.crowdsec import assess_alert

    payload = with_ssh_revision(ssh_alert(**override))
    result = assess_alert(
        payload,
        MACHINES,
        NOW,
        live=True,
        live_scenarios=frozenset({"crowdsecurity/ssh-bf"}),
    )
    assert result.outcome == "unverified-evidence"
    assert result.candidate is None


def test_ssh_event_without_account_is_accepted_when_another_event_names_one():
    from ingress_abuse_reporter.crowdsec import assess_alert

    payload = with_ssh_revision(ssh_alert(users=("alpha", "beta", "gamma")))
    payload["events"][0]["meta"] = [
        item for item in payload["events"][0]["meta"] if item["key"] != "target_user"
    ]
    result = assess_alert(
        payload, MACHINES, NOW, live=True, live_scenarios=frozenset({"crowdsecurity/ssh-bf"})
    )
    assert result.outcome == "eligible"
    assert result.candidate is not None
    assert "2 distinct account names" in describe(result.candidate)


def test_duplicate_ssh_metadata_prevents_reporting():
    payload = ssh_alert()
    payload["events"][0]["meta"].append({"key": "source_ip", "value": IP})
    assert candidate_from_alert(with_ssh_revision(payload), MACHINES, NOW, live=True) is None


def test_generated_profile_keeps_ssh_out_of_the_break_profile():
    from ingress_abuse_reporter.crowdsec_catalog import render_profiles

    profiles = render_profiles(MACHINES)
    observe = profiles.split("---\n")[0]
    # SSH must not be matched by the break profile, or its alerts would skip
    # the default remediation profiles in profiles.yaml.
    assert "crowdsecurity/ssh-" not in observe
    assert "Alert.MachineID in" in profiles.split("---\n")[1]


def test_duplicate_evidence_metadata_prevents_reporting():
    data = alert()
    data["events"][0]["meta"].append({"key": "ingress_client_addr", "value": "1.1.1.1:443"})
    assert candidate_from_alert(data, MACHINES, NOW, live=True) is None


def test_audit_counts_persist_without_request_evidence(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    with closing(Store(path)) as store:
        assert (
            store.queue_alerts([], NOW, outcomes={("crowdsecurity/ssh-bf", "observation-only"): 2})
            == 0
        )
        assert (
            store.queue_alerts([], NOW, outcomes={("crowdsecurity/ssh-bf", "observation-only"): 1})
            == 0
        )
    assert Store.crowdsec_stats(path, NOW) == [
        {
            "utc_date": "2027-01-15",
            "scenario": "crowdsecurity/ssh-bf",
            "outcome": "observation-only",
            "deliveries": 3,
        }
    ]


def test_generated_pilot_profile_matches_documented_example():
    from ingress_abuse_reporter.crowdsec_catalog import render_profiles

    project = Path(__file__).resolve().parents[1]
    assert (
        project / "crowdsec/profiles/ingress-abuse-reporter.yaml"
    ).read_text() == render_profiles(MACHINES)


def test_abandoned_submission_is_held_across_worker_restart(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    candidate = candidate_from_alert(alert(), MACHINES, NOW, live=True)
    assert candidate is not None
    with closing(Store(path)) as store:
        store.queue_alerts([candidate], NOW)
        assert store.reserve_submission(NOW, 2, candidate=candidate)
    with closing(Store(path)) as restored:
        assert restored.due(NOW + 1, live=True) == []
        assert restored.due(NOW + 900, live=True) == [candidate]
        assert restored.reserve_submission(NOW, 2)
        assert not restored.reserve_submission(NOW, 2)


def test_reports_use_selected_live_categories_and_local_quota(tmp_path: Path):
    from unittest.mock import Mock

    from ingress_abuse_reporter.__main__ import process_reports
    from ingress_abuse_reporter.crowdsec import assess_alert
    from ingress_abuse_reporter.crowdsec_catalog import inventory

    rule = "crowdsecurity/http-sqli-probbing-detection"
    data = inventory()
    item = data["scenario_versions"][data["scenario_ids"][rule]]
    payload = {
        **alert(scenario=rule),
        "scenario_version": item["version"],
        "scenario_hash": item["digest"],
    }
    selection = frozenset({rule})
    approved = assess_alert(payload, MACHINES, NOW, live=True, live_scenarios=selection).candidate
    omitted = candidate_from_alert(
        alert(source="1.1.1.1", visitor="1.1.1.1"),
        MACHINES,
        NOW,
        live=True,
    )
    assert approved is not None and omitted is not None
    reporter = Mock()
    with closing(Store(tmp_path / "state.sqlite3")) as store:
        store.queue_alerts([approved, omitted], NOW)
        process_reports(store, reporter, NOW, daily_limit=1, live_scenarios=selection)
        reporter.send.assert_called_once_with(approved)
        assert approved.categories == (16,)
        assert store.db.execute("SELECT attempts FROM submission_days").fetchone()[0] == 1
