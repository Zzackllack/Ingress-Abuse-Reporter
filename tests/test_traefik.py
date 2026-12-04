import json
from datetime import UTC, datetime
from pathlib import Path

from ingress_abuse_reporter.models import Observation
from ingress_abuse_reporter.traefik import is_cloudflare_address, read_batch


def row(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "ClientAddr": "203.0.113.8:53412",
        "ClientHost": "198.51.100.10",
        "RequestMethod": "GET",
        "RequestPath": "/robots.txt",
        "RequestProtocol": "HTTP/2.0",
        "DownstreamStatus": 404,
        "StartUTC": "2026-12-05T11:22:33Z",
        "request_X-Forwarded-For": "192.0.2.99",
    }
    value.update(overrides)
    return value


def append(path: Path, value: dict[str, object]) -> None:
    with path.open("ab") as stream:
        stream.write(json.dumps(value).encode() + b"\n")


def test_uses_peer_address_and_ignores_untrusted_forwarding_headers(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row())

    cursor, observations = read_batch(path, None, start_at_end=False)

    assert [observation for _, observation in observations] == [
        Observation(
            "203.0.113.8",
            "GET",
            "/robots.txt",
            404,
            datetime(2026, 12, 5, 11, 22, 33, tzinfo=UTC),
        ),
    ]
    assert json.loads(cursor)["offset"] == path.stat().st_size


def test_cloudflare_peer_requires_valid_origin_header(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row(ClientAddr="104.16.0.1:443", **{"request_X-Forwarded-For": "198.51.100.5"}))
    append(
        path,
        row(ClientAddr="104.16.0.1:443", **{"request_Cf-Connecting-Ip": "forged, 198.51.100.5"}),
    )
    append(path, row(ClientAddr="104.16.0.1:443", **{"request_Cf-Connecting-Ip": "not-an-ip"}))
    append(path, row(ClientAddr="104.16.0.1:443", **{"request_Cf-Connecting-Ip": "172.64.1.1"}))
    append(path, row(ClientAddr="104.16.0.1:443", **{"request_Cf-Connecting-Ip": "198.51.100.5"}))

    _, observations = read_batch(path, None, start_at_end=False)

    assert [observation.ip for _, observation in observations] == ["198.51.100.5"]


def test_parses_bracketed_ipv6_and_rejects_http3(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row(ClientAddr="[2001:db8::1]:443"))
    append(path, row(ClientAddr="[2001:db8::2]:443", RequestProtocol="HTTP/3.0"))

    _, observations = read_batch(path, None, start_at_end=False)

    assert [observation.ip for _, observation in observations] == ["2001:db8::1"]


def test_initial_cursor_skips_backlog_but_reads_new_lines_after_restart(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row(RequestPath="/old"))
    cursor, observations = read_batch(path, None, start_at_end=True)
    assert observations == []

    append(path, row(RequestPath="/new"))
    restarted_cursor, observations = read_batch(path, cursor, start_at_end=True)

    assert [item.path for _, item in observations] == ["/new"]
    assert json.loads(restarted_cursor)["offset"] > json.loads(cursor)["offset"]


def test_copytruncate_and_rename_rotation_advance_generation(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row(RequestPath="/before"))
    cursor, _ = read_batch(path, None, start_at_end=False)
    old_generation = json.loads(cursor)["generation"]

    path.write_text("")
    append(path, row(RequestPath="/after-truncate"))
    truncated_cursor, observations = read_batch(path, cursor, start_at_end=False)
    assert [item.path for _, item in observations] == ["/after-truncate"]
    assert json.loads(truncated_cursor)["generation"] == old_generation + 1

    rotated = tmp_path / "access.log.1"
    path.rename(rotated)
    append(path, row(RequestPath="/after-rename"))
    rotated_cursor, observations = read_batch(path, truncated_cursor, start_at_end=False)
    assert [item.path for _, item in observations] == ["/after-rename"]
    assert json.loads(rotated_cursor)["generation"] == old_generation + 2


def test_incomplete_line_waits_for_newline(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    path.write_bytes(json.dumps(row()).encode())
    cursor, observations = read_batch(path, None, start_at_end=False)
    assert observations == []

    with path.open("ab") as stream:
        stream.write(b"\n")
    _, observations = read_batch(path, cursor, start_at_end=False)
    assert len(observations) == 1


def test_oversized_line_is_skipped_without_blocking_following_rows(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    path.write_bytes(b"{" + b"x" * 70_000 + b"}\n")
    append(path, row(RequestPath="/after-oversized"))

    _, observations = read_batch(path, None, start_at_end=False)

    assert [item.path for _, item in observations] == ["/after-oversized"]


def test_cloudflare_ranges_include_ipv4_and_ipv6() -> None:
    from ipaddress import ip_address

    assert is_cloudflare_address(ip_address("104.16.0.1"))
    assert is_cloudflare_address(ip_address("2606:4700::1"))
    assert not is_cloudflare_address(ip_address("100.64.0.1"))


def test_distinct_lines_from_one_ip_have_stable_event_ids(tmp_path: Path) -> None:
    path = tmp_path / "access.log"
    append(path, row())
    append(path, row())
    _, first = read_batch(path, None, start_at_end=False)
    _, replay = read_batch(path, None, start_at_end=False)
    assert len({key for key, _ in first}) == 2
    assert first == replay
