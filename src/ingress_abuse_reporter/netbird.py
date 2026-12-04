"""Read-only adapter for NetBird reverse proxy access logs."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import Observation

_MAX_BODY_BYTES = 2 * 1024 * 1024
_MAX_PAGES = 1000
_PAGE_SIZE = 100


class NetBirdError(RuntimeError):
    """A sanitized NetBird API or response error."""


class _NoRedirect(HTTPRedirectHandler):
    """Never forward the API token through a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NetBirdSource:
    """Fetch HTTP(S) reverse proxy observations from the NetBird API."""

    def __init__(self, base_url: str, token: str):
        parts = urlsplit(base_url)
        if parts.scheme != "https" or not parts.netloc:
            raise NetBirdError("NetBird base URL must use HTTPS")
        if parts.username is not None or parts.password is not None:
            raise NetBirdError("NetBird base URL must not include credentials")
        if not token:
            raise NetBirdError("NetBird token is required")
        self._base_url = urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))
        self._token = token
        self._opener = build_opener(_NoRedirect())

    def events(self, start: datetime, end: datetime) -> Iterator[tuple[str, Observation]]:
        """Yield well-formed access log records in the requested time window."""
        if start.tzinfo is None or end.tzinfo is None or start > end:
            raise NetBirdError("NetBird event window must be ordered and timezone-aware")
        start_utc = start.astimezone(UTC)
        end_utc = end.astimezone(UTC)
        page = 1
        total_pages: int | None = None
        while page <= (total_pages if total_pages is not None else _MAX_PAGES):
            payload = self._fetch_page(page, start_utc, end_utc)
            records, reported_pages = _extract_page(payload)
            if reported_pages is not None:
                total_pages = reported_pages
                if page == 1 and total_pages == 0 and not records:
                    return
                if total_pages < page or total_pages > _MAX_PAGES:
                    raise NetBirdError("NetBird returned invalid pagination metadata")
            for record in records:
                parsed = _parse_record(record)
                if parsed is None:
                    continue
                event_id, observation = parsed
                if start_utc <= observation.timestamp <= end_utc:
                    yield event_id, observation
            if total_pages is None and len(records) < _PAGE_SIZE:
                break
            page += 1
        if total_pages is None and page > _MAX_PAGES:
            raise NetBirdError("NetBird pagination exceeded the safety limit")

    def _fetch_page(self, page: int, start: datetime, end: datetime) -> object:
        query = urlencode(
            {
                "page": page,
                "page_size": _PAGE_SIZE,
                "start_date": start.isoformat().replace("+00:00", "Z"),
                "end_date": end.isoformat().replace("+00:00", "Z"),
            }
        )
        request = Request(
            f"{self._base_url}/api/events/proxy?{query}",
            headers={"Accept": "application/json", "Authorization": f"Token {self._token}"},
            method="GET",
        )
        try:
            with self._opener.open(request, timeout=15) as response:
                body = response.read(_MAX_BODY_BYTES + 1)
        except (HTTPError, URLError, OSError, TimeoutError):
            # Do not include urllib exception text: it can contain request URLs.
            raise NetBirdError("NetBird API request failed") from None
        if len(body) > _MAX_BODY_BYTES:
            raise NetBirdError("NetBird response exceeded the size limit")
        try:
            return json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise NetBirdError("NetBird returned invalid JSON") from None


def _extract_page(payload: object) -> tuple[list[object], int | None]:
    if isinstance(payload, list):
        return payload, None
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
        raise NetBirdError("NetBird response has an invalid shape")
    total_pages = payload.get("total_pages")
    if total_pages is not None and (
        not isinstance(total_pages, int) or isinstance(total_pages, bool)
    ):
        raise NetBirdError("NetBird returned invalid pagination metadata")
    return payload["data"], total_pages


def _parse_record(record: object) -> tuple[str, Observation] | None:
    if not isinstance(record, dict):
        return None
    event_id = record.get("id")
    ip = record.get("source_ip")
    method = record.get("method")
    path = record.get("path")
    protocol = record.get("protocol")
    status = record.get("status_code")
    timestamp = _parse_timestamp(record.get("timestamp"))
    if (
        not isinstance(event_id, (str, int))
        or isinstance(event_id, bool)
        or not str(event_id)
        or not isinstance(ip, str)
        or not isinstance(method, str)
        or not isinstance(path, str)
        or not isinstance(protocol, str)
        or protocol.lower() not in {"http", "https"}
        or not isinstance(status, int)
        or isinstance(status, bool)
        or not 100 <= status <= 599
        or timestamp is None
    ):
        return None
    return str(event_id), Observation(ip, method, path, status, timestamp)


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)
