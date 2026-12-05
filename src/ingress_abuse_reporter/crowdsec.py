"""Accept selected CrowdSec alerts with independently verified Traefik evidence."""

import hmac
import json
import logging
import sqlite3
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import cast

from .detection import WINDOW_SECONDS, public_client_ip
from .models import Candidate
from .store import Store
from .traefik import is_tcp_http, verified_client

LOG = logging.getLogger(__name__)
ALERT_PATH = "/v1/crowdsec/alerts"
SCENARIOS = {
    "crowdsecurity/http-sensitive-files": "probing for sensitive files",
    "crowdsecurity/http-path-traversal-probing": "path traversal probing",
}
MAX_BODY_BYTES = 1024 * 1024


def candidate_from_alert(
    alert: object, machines: frozenset[str], now: int, *, live: bool
) -> Candidate | None:
    if not isinstance(alert, dict):
        return None
    machine, scenario = alert.get("machine_id"), alert.get("scenario")
    if not isinstance(machine, str) or machine not in machines:
        return None
    if not isinstance(scenario, str) or scenario not in SCENARIOS:
        return None
    source = alert.get("source")
    if not isinstance(source, dict) or str(source.get("scope", "")).lower() != "ip":
        return None
    address = source.get("ip")
    ip = public_client_ip(address) if isinstance(address, str) else None
    if ip is None:
        return None
    timestamp = alert.get("stop_at")
    if not isinstance(timestamp, str):
        return None
    try:
        when = datetime.fromisoformat(timestamp)
        if when.tzinfo is None:
            return None
        observed_at = int(when.timestamp())
    except (ValueError, OverflowError, OSError):
        return None
    if not now - WINDOW_SECONDS <= observed_at <= now + 30:
        return None

    events = alert.get("events")
    if not isinstance(events, list) or not events:
        return None
    # The stock parser can group traffic under a CDN edge. Verify each retained
    # event against the alert IP before allowing an AbuseIPDB submission.
    if not all(_matches_traefik_event(event, ip) for event in events):
        return None
    preview = not live or alert.get("simulated") is not False
    return Candidate(ip, observed_at, len(events), SCENARIOS[scenario], preview, 0, scenario)


def _matches_traefik_event(event: object, ip: str) -> bool:
    if not isinstance(event, dict) or not isinstance(event.get("meta"), list):
        return False
    metadata = {
        item["key"]: item.get("value")
        for item in event["meta"]
        if isinstance(item, dict) and isinstance(item.get("key"), str)
    }
    if not is_tcp_http(metadata.get("ingress_request_protocol")):
        return False
    client = verified_client(
        metadata.get("ingress_client_addr"), metadata.get("ingress_cf_connecting_ip")
    )
    return client is not None and public_client_ip(str(client)) == ip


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
    ) -> None:
        self.expected_auth = f"Bearer {token}".encode()
        self.machines = machines
        self.store = store
        self.live = live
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
        now = int(time.time())
        candidates = (
            candidate
            for alert in alerts
            if (candidate := candidate_from_alert(alert, server.machines, now, live=server.live))
            is not None
        )
        try:
            queued = server.store.queue_alerts(candidates, now)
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
