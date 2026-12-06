"""Accept selected CrowdSec alerts with independently verified Traefik evidence."""

import hmac
import json
import logging
import sqlite3
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import cast

from .crowdsec_catalog import audit_scenario, verified_revision
from .crowdsec_rules import REPORT_RULES, ReportRule
from .detection import WINDOW_SECONDS, probe_target, public_client_ip
from .evidence import summarize_http
from .models import Candidate
from .store import Store
from .traefik import is_tcp_http, verified_client

LOG = logging.getLogger(__name__)
ALERT_PATH = "/v1/crowdsec/alerts"
DEFAULT_LIVE_SCENARIOS = frozenset(
    {
        "crowdsecurity/http-sensitive-files",
        "crowdsecurity/http-path-traversal-probing",
    }
)
LOCALLY_OBSERVED_KINDS = {"", "crowdsec"}  # CrowdSec 1.7 omits kind.
EXTERNAL_DECISION_ORIGINS = {
    "capi",
    "papi",
    "lists",
    "console",
    "cscli",
    "cscli-import",
    "blocklist-import",
    "remediation_sync",
}
MAX_BODY_BYTES = 1024 * 1024
MAX_ALERTS = 256


@dataclass(frozen=True, slots=True)
class AlertAssessment:
    scenario: str
    outcome: str
    candidate: Candidate | None = None


def assess_alert(
    alert: object,
    machines: frozenset[str],
    now: int,
    *,
    live: bool,
    live_scenarios: frozenset[str] = DEFAULT_LIVE_SCENARIOS,
) -> AlertAssessment:
    if not isinstance(alert, dict):
        return AlertAssessment("invalid", "malformed")
    machine, scenario = alert.get("machine_id"), alert.get("scenario")
    if not isinstance(machine, str) or machine not in machines:
        return AlertAssessment("unapproved-machine", "unapproved-machine")
    if not isinstance(scenario, str) or not scenario or len(scenario) > 256:
        return AlertAssessment("invalid", "malformed")
    kind = alert.get("kind", "")
    if not isinstance(kind, str):
        return AlertAssessment("invalid", "malformed")
    key = audit_scenario(scenario, kind)
    if _has_external_origin(alert):
        return AlertAssessment(key, "external-origin")
    if kind not in LOCALLY_OBSERVED_KINDS:
        return AlertAssessment(key, "other-detector")

    rule = REPORT_RULES.get(scenario)
    if rule is None:
        return AlertAssessment(key, "observation-only")
    source = alert.get("source")
    if not isinstance(source, dict) or str(source.get("scope", "")).lower() != "ip":
        return AlertAssessment(key, "non-ip-scope")
    address, value = source.get("ip"), source.get("value")
    ip = public_client_ip(address) if isinstance(address, str) else None
    if (
        ip is None
        or value is not None
        and (not isinstance(value, str) or public_client_ip(value) != ip)
    ):
        return AlertAssessment(key, "unverified-source")
    observed_at = _parse_timestamp(alert.get("stop_at"))
    if observed_at is None:
        return AlertAssessment(key, "malformed")
    if not now - WINDOW_SECONDS <= observed_at <= now + 30:
        return AlertAssessment(key, "outside-time-window")

    events = alert.get("events")
    if not isinstance(events, list) or len(events) < rule.minimum_events:
        return AlertAssessment(key, "missing-evidence")
    # CrowdSec stores a capped sample of alert events. Verify every retained
    # request against the alert IP; the public comment gives that sample count.
    verify = _EVIDENCE_VERIFIERS[rule.evidence]
    verified = []
    for event in events:
        metadata = verify(event, ip)
        if metadata is None:
            return AlertAssessment(key, "unverified-evidence")
        verified.append(metadata)
    if rule.evidence == "sshd" and not _distinct_accounts(verified, alert.get("meta")):
        # Brute force without a single named account is not enough evidence.
        return AlertAssessment(key, "unverified-evidence")
    revision_ok = scenario in DEFAULT_LIVE_SCENARIOS or verified_revision(
        scenario, alert.get("scenario_version"), alert.get("scenario_hash")
    )
    preview = (
        not live
        or scenario not in live_scenarios
        or not revision_ok
        or alert.get("simulated") is not False
    )
    candidate = Candidate(
        ip,
        observed_at,
        len(events),
        rule.description,
        preview,
        0,
        scenario,
        rule.categories,
        _describe_evidence(verified, scenario, rule, alert.get("meta")),
    )
    if not revision_ok:
        return AlertAssessment(key, "revision-unverified", candidate)
    return AlertAssessment(key, "preview" if preview else "eligible", candidate)


def _parse_timestamp(timestamp: object) -> int | None:
    if not isinstance(timestamp, str):
        return None
    try:
        when = datetime.fromisoformat(timestamp)
        return int(when.timestamp()) if when.tzinfo is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _has_external_origin(alert: dict) -> bool:
    def external(origin: object) -> bool:
        return isinstance(origin, str) and origin.lower() in EXTERNAL_DECISION_ORIGINS

    if alert.get("kind") in {"capi", "papi", "cscli"} or external(alert.get("origin")):
        return True
    decisions = alert.get("decisions")
    return isinstance(decisions, list) and any(
        isinstance(decision, dict) and external(decision.get("origin")) for decision in decisions
    )


def candidate_from_alert(
    alert: object, machines: frozenset[str], now: int, *, live: bool
) -> Candidate | None:
    return assess_alert(alert, machines, now, live=live).candidate


def _verified_traefik_metadata(event: object, ip: str) -> dict[str, object] | None:
    if not isinstance(event, dict) or not isinstance(event.get("meta"), list):
        return None
    metadata = {}
    required_keys = ("ingress_client_addr", "ingress_cf_connecting_ip", "ingress_request_protocol")
    detail_keys = ("http_verb", "http_status", "http_path")
    for item in event["meta"]:
        if not isinstance(item, dict) or item.get("key") not in (*required_keys, *detail_keys):
            continue
        key = item["key"]
        if key in required_keys and key in metadata:
            return None
        metadata[key] = None if key in metadata else item.get("value")
    if not is_tcp_http(metadata.get("ingress_request_protocol")):
        return None
    client = verified_client(
        metadata.get("ingress_client_addr"), metadata.get("ingress_cf_connecting_ip")
    )
    return metadata if client is not None and public_client_ip(str(client)) == ip else None


def _verified_sshd_metadata(event: object, ip: str) -> dict[str, object] | None:
    """Accept an sshd journal event only when sshd attributed it to `ip`.

    sshd logs the kernel's peer address, so unlike Traefik there is no
    forwarded header an attacker can rewrite. The account name is required as
    corroboration but never leaves the process; see _describe_evidence.
    """
    if not isinstance(event, dict) or not isinstance(event.get("meta"), list):
        return None
    # Pre-auth events such as a closed connection can lack target_user, so the
    # account name is corroboration rather than a per-event requirement.
    watched_keys = ("log_type", "service", "source_ip", "target_user")
    required_keys = ("log_type", "service", "source_ip")
    metadata: dict[str, object] = {}
    for item in event["meta"]:
        if not isinstance(item, dict) or item.get("key") not in watched_keys:
            continue
        key = item["key"]
        if key in metadata:
            return None
        metadata[key] = item.get("value")
    if any(key not in metadata for key in required_keys):
        return None
    if metadata["service"] != "ssh" or metadata["log_type"] != "ssh_failed-auth":
        return None
    if metadata["source_ip"] != ip:
        return None
    user = metadata.get("target_user")
    if user is not None and (not isinstance(user, str) or len(user) > 128):
        return None
    return metadata


_EVIDENCE_VERIFIERS = {
    "traefik-http": _verified_traefik_metadata,
    "sshd": _verified_sshd_metadata,
}


def _distinct_accounts(events: list[dict[str, object]], alert_meta: object) -> int:
    """Count guessed account names without publishing any of them.

    CrowdSec caps the retained event sample, so the alert-level target_user
    meta is the better source when a scenario aggregated more failures.
    """
    accounts = {
        user
        for event in events
        if isinstance(user := event.get("target_user"), str) and user.strip()
    }
    if isinstance(alert_meta, list):
        for item in alert_meta:
            if not isinstance(item, dict) or item.get("key") != "target_user":
                continue
            value = item.get("value")
            try:
                names = json.loads(value) if isinstance(value, str) else value
            except ValueError:
                continue
            if isinstance(names, list):
                accounts |= {
                    name
                    for name in names[:64]
                    if isinstance(name, str) and name.strip() and len(name) <= 128
                }
    return len(accounts)


def _describe_evidence(
    events: list[dict[str, object]],
    scenario: str,
    rule: ReportRule,
    alert_meta: object = None,
) -> str:
    if rule.evidence == "sshd":
        # Usernames stay private: a guessed name can still be a real account.
        accounts = _distinct_accounts(events, alert_meta)
        count = len(events)
        event_word = "event" if count == 1 else "events"
        account_word = "account name" if accounts == 1 else "account names"
        return (
            f"Observed {count} verified failed SSH authentication {event_word} "
            f"against {accounts} distinct {account_word}."
        )
    details = summarize_http(
        (event.get("http_verb"), event.get("http_status"), 1) for event in events
    )
    if scenario == "crowdsecurity/http-sensitive-files":
        # Publish known target types. Paths can contain secrets even without a query string.
        targets = {target for event in events if (target := probe_target(event.get("http_path")))}
        if targets:
            return f"Known targets: {', '.join(sorted(targets))}. {details}".rstrip()
    return details


class CrowdSecServer(HTTPServer):
    timeout = 0.5

    def __init__(
        self,
        address: tuple[str, int],
        token: str,
        machines: frozenset[str],
        store: Store,
        *,
        live: bool,
        live_scenarios: frozenset[str] = DEFAULT_LIVE_SCENARIOS,
    ) -> None:
        self.expected_auth = f"Bearer {token}".encode()
        self.machines = machines
        self.store = store
        self.live = live
        self.live_scenarios = live_scenarios
        super().__init__(address, CrowdSecHandler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(3)
        return connection, address


class CrowdSecHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        server = cast(CrowdSecServer, self.server)
        if self.path != ALERT_PATH:
            self._reply(HTTPStatus.NOT_FOUND)
            return
        authorization = self.headers.get("Authorization", "").encode("utf-8")
        if not hmac.compare_digest(authorization, server.expected_auth):
            self._reply(HTTPStatus.UNAUTHORIZED)
            return
        if self.headers.get_content_type() != "application/json":
            self._reply(HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            self._reply(HTTPStatus.LENGTH_REQUIRED)
            return
        if len(lengths[0]) > 7 or int(lengths[0]) > MAX_BODY_BYTES:
            self._reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        try:
            length = int(lengths[0])
            body = self.rfile.read(length)
            if len(body) != length:
                self._reply(HTTPStatus.BAD_REQUEST)
                return
            alerts = json.loads(body)
        except (ValueError, RecursionError):
            self._reply(HTTPStatus.BAD_REQUEST)
            return
        if not isinstance(alerts, list):
            self._reply(HTTPStatus.BAD_REQUEST)
            return
        if len(alerts) > MAX_ALERTS:
            self._reply(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        now = int(time.time())
        results = [
            assess_alert(
                alert, server.machines, now, live=server.live, live_scenarios=server.live_scenarios
            )
            for alert in alerts
        ]
        candidates = [result.candidate for result in results if result.candidate is not None]
        outcomes = Counter((result.scenario, result.outcome) for result in results)
        try:
            queued = server.store.queue_alerts(candidates, now, outcomes=outcomes)
        except sqlite3.Error as error:
            LOG.warning("CrowdSec queue write failed: %s", type(error).__name__)
            self._reply(HTTPStatus.SERVICE_UNAVAILABLE)
            return
        self._reply(HTTPStatus.OK, queued)

    def _reply(self, status: HTTPStatus, queued: int | None = None) -> None:
        body = json.dumps({"queued": queued}).encode() if queued is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        # Avoid storing caller-controlled paths and header values in service logs.
        pass
