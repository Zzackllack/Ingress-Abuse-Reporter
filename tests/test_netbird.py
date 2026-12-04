"""Fixture-based tests for the NetBird read-only API adapter."""

import json
from datetime import UTC, datetime
from io import BytesIO
from urllib.parse import parse_qs, urlsplit

import pytest

from ingress_abuse_reporter.netbird import NetBirdError, NetBirdSource


class _Response(BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


class _FixtureOpener:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        page = int(parse_qs(urlsplit(request.full_url).query)["page"][0])
        return _Response(json.dumps(self.pages[page - 1]).encode())


def _record(**overrides):
    record = {
        "id": "evt-1",
        "timestamp": "2026-12-05T10:00:00+02:00",
        "method": "GET",
        "path": "/login",
        "status_code": 401,
        "source_ip": "198.51.100.8",
        "protocol": "https",
    }
    record.update(overrides)
    return record


def _source(pages):
    source = NetBirdSource("https://netbird.example/management", "secret-token")
    opener = _FixtureOpener(pages)
    source._opener = opener
    return source, opener


def test_events_reads_paginated_proxy_log_shape_and_normalizes_timestamp():
    source, opener = _source(
        [
            {"data": [_record()], "page": 1, "page_size": 1, "total_pages": 2},
            {
                "data": [_record(id="evt-2", protocol="http")],
                "page": 2,
                "page_size": 1,
                "total_pages": 2,
            },
        ]
    )

    events = list(
        source.events(datetime(2026, 12, 5, 7, tzinfo=UTC), datetime(2026, 12, 5, 9, tzinfo=UTC))
    )

    assert [event_id for event_id, _ in events] == ["evt-1", "evt-2"]
    assert events[0][1].timestamp == datetime(2026, 12, 5, 8, tzinfo=UTC)
    assert len(opener.requests) == 2
    request, timeout = opener.requests[0]
    assert request.full_url.startswith("https://netbird.example/management/api/events/proxy?")
    assert request.get_header("Authorization") == "Token secret-token"
    assert parse_qs(urlsplit(request.full_url).query)["page_size"] == ["100"]
    assert timeout == 15


def test_events_skips_invalid_rows_unknown_protocol_and_out_of_window_records():
    source, _ = _source(
        [
            {
                "data": [
                    _record(),
                    _record(id="udp", protocol="h3"),
                    _record(id="missing-ip", source_ip=None),
                    _record(id="outside", timestamp="2026-12-06T10:00:00Z"),
                    "not an object",
                ],
                "total_pages": 1,
            }
        ]
    )

    events = list(
        source.events(datetime(2026, 12, 5, 7, tzinfo=UTC), datetime(2026, 12, 5, 9, tzinfo=UTC))
    )

    assert [event_id for event_id, _ in events] == ["evt-1"]


def test_events_accepts_bare_list_response():
    source, _ = _source([[_record()]])

    events = list(
        source.events(datetime(2026, 12, 5, 7, tzinfo=UTC), datetime(2026, 12, 5, 9, tzinfo=UTC))
    )

    assert len(events) == 1


def test_events_rejects_bad_window():
    source, _ = _source([])

    with pytest.raises(NetBirdError, match="timezone-aware"):
        list(source.events(datetime(2026, 12, 5), datetime(2026, 12, 6, tzinfo=UTC)))


def test_base_url_rejects_unsupported_schemes_and_embedded_credentials():
    with pytest.raises(NetBirdError):
        NetBirdSource("file:///tmp/netbird", "secret")
    with pytest.raises(NetBirdError, match="HTTPS"):
        NetBirdSource("http://netbird.example", "secret")
    with pytest.raises(NetBirdError):
        NetBirdSource("https://user:pass@netbird.example", "secret")


def test_request_failure_is_sanitized():
    source, _ = _source([])

    class _BrokenOpener:
        def open(self, request, timeout):
            raise OSError("secret-token at https://netbird.example/private")

    source._opener = _BrokenOpener()
    with pytest.raises(NetBirdError) as error:
        list(
            source.events(
                datetime(2026, 12, 5, 7, tzinfo=UTC), datetime(2026, 12, 5, 9, tzinfo=UTC)
            )
        )
    assert "secret-token" not in str(error.value)
    assert "netbird.example" not in str(error.value)


def test_empty_window_can_have_zero_pages():
    source, opener = _source([{"data": [], "total_pages": 0}])
    assert (
        list(
            source.events(
                datetime(2026, 12, 5, 7, tzinfo=UTC), datetime(2026, 12, 5, 9, tzinfo=UTC)
            )
        )
        == []
    )
    assert len(opener.requests) == 1
