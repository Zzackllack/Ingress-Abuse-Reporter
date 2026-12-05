"""Bounded, defensive reader for Traefik JSON access logs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from .models import Observation

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Keep these aligned with Cloudflare's published proxy ranges:
# https://api.cloudflare.com/client/v4/ips
_CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)

_MAX_BATCH_BYTES = 1_048_576
_MAX_BATCH_LINES = 1_000
_MAX_LINE_BYTES = 65_536
_FINGERPRINT_BYTES = 512


def is_cloudflare_address(address: IPAddress) -> bool:
    """Return whether an address is in Cloudflare's published proxy ranges."""
    return any(
        address.version == network.version and address in network
        for network in _CLOUDFLARE_NETWORKS
    )


def _fingerprint(stream: BinaryIO) -> str:
    """Fingerprint the beginning of a log to notice most copytruncate resets."""
    sample = stream.readline(_FINGERPRINT_BYTES)
    if sample and not sample.endswith(b"\n") and len(sample) < _FINGERPRINT_BYTES:
        # A growing partial first record has no stable sample; size regression still works.
        return "partial"
    return hashlib.blake2s(sample, digest_size=8).hexdigest()


def _read_cursor(cursor: str | None) -> dict[str, object] | None:
    if cursor is None:
        return None
    try:
        value = json.loads(cursor)
        if not isinstance(value, dict):
            return None
        dev, ino, offset = value.get("dev"), value.get("ino"), value.get("offset")
        generation, fingerprint = value.get("generation"), value.get("fingerprint")
        if (
            isinstance(dev, bool)
            or not isinstance(dev, int)
            or isinstance(ino, bool)
            or not isinstance(ino, int)
            or isinstance(offset, bool)
            or not isinstance(offset, int)
            or offset < 0
            or isinstance(generation, bool)
            or not isinstance(generation, int)
            or generation < 0
            or not isinstance(fingerprint, str)
        ):
            return None
        return value
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def _peer_ip(client_addr: object) -> IPAddress | None:
    if not isinstance(client_addr, str):
        return None
    value = client_addr.strip()
    try:
        # Traefik's ClientAddr is host:port. Brackets disambiguate IPv6.
        if value.startswith("["):
            end = value.find("]")
            if end < 0 or value[end + 1 :].startswith(":") is False:
                return None
            host, port = value[1:end], value[end + 2 :]
        else:
            host, separator, port = value.rpartition(":")
            if not separator or ":" in host:
                return None
        if not (port.isascii() and port.isdecimal() and len(port) <= 5 and 0 < int(port) <= 65535):
            return None
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _header_ip(value: object) -> IPAddress | None:
    if not isinstance(value, str):
        return None
    try:
        # Cloudflare header contains one address; lists and host:port forms are rejected.
        if value != value.strip() or "," in value:
            return None
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def verified_client(client_addr: object, cloudflare_header: object) -> IPAddress | None:
    peer = _peer_ip(client_addr)
    if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped is not None:
        peer = peer.ipv4_mapped
    if peer is None or not is_cloudflare_address(peer):
        return peer
    return _header_ip(cloudflare_header)


def is_tcp_http(protocol: object) -> bool:
    return protocol in ("HTTP/1.0", "HTTP/1.1", "HTTP/2.0")


def _observation(row: object) -> Observation | None:
    if not isinstance(row, dict) or not is_tcp_http(row.get("RequestProtocol")):
        return None
    client = verified_client(row.get("ClientAddr"), row.get("request_Cf-Connecting-Ip"))
    if client is None or is_cloudflare_address(client):
        return None
    method, path = row.get("RequestMethod"), row.get("RequestPath")
    status, timestamp = row.get("DownstreamStatus"), row.get("StartUTC")
    if not isinstance(method, str) or not method or not isinstance(path, str) or not path:
        return None
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        return None
    if not isinstance(timestamp, str):
        return None
    try:
        parsed_timestamp = datetime.fromisoformat(timestamp)
        if parsed_timestamp.tzinfo is None:
            return None
        parsed_timestamp = parsed_timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return Observation(str(client), method, path, status, parsed_timestamp)


def read_batch(
    path: Path, cursor: str | None, *, start_at_end: bool
) -> tuple[str, list[tuple[str, Observation]]]:
    """Read one bounded batch; return updated opaque cursor and parsed observations.

    An initial cursor starts at EOF when ``start_at_end`` is true, avoiding a
    report storm from old logs. Cursors follow the current path's inode; rename
    rotation switches to the new file and can miss the old file's unread tail.
    Copytruncate is detected by size regression or a changed prefix fingerprint.
    A same-size truncation whose first 512 bytes are identical cannot be detected.
    """
    previous = _read_cursor(cursor)
    generation = int(previous["generation"]) if previous else 0
    skipping = False
    entries: list[tuple[str, Observation]] = []
    with path.open("rb") as stream:
        stat = os.fstat(stream.fileno())
        fingerprint = _fingerprint(stream)
        if previous is None:
            offset = stat.st_size if start_at_end else 0
            if offset:
                stream.seek(offset - 1)
                skipping = stream.read(1) != b"\n"
        elif (
            previous["dev"] != stat.st_dev
            or previous["ino"] != stat.st_ino
            or stat.st_size < int(previous["offset"])
            or (previous["fingerprint"] != "partial" and fingerprint != previous["fingerprint"])
        ):
            offset = 0
            generation += 1
        else:
            offset = int(previous["offset"])
            skipping = previous.get("skipping") is True

        stream.seek(offset)
        consumed = 0
        for _ in range(_MAX_BATCH_LINES):
            if consumed >= _MAX_BATCH_BYTES:
                break
            start = stream.tell()
            raw = stream.readline(_MAX_LINE_BYTES + 1)
            if not raw:
                break
            consumed += len(raw)
            terminated = raw.endswith(b"\n")
            if skipping or len(raw) > _MAX_LINE_BYTES:
                skipping = not terminated
                continue
            if not terminated:
                # Wait until the writer finishes the entry.
                stream.seek(start)
                break
            try:
                row = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                continue
            observation = _observation(row)
            if observation is not None:
                event_id = f"{stat.st_dev}:{stat.st_ino}:{generation}:{start}"
                entries.append((event_id, observation))
        new_offset = stream.tell()

    return json.dumps(
        {
            "dev": stat.st_dev,
            "ino": stat.st_ino,
            "offset": new_offset,
            "generation": generation,
            "fingerprint": fingerprint,
            "skipping": skipping,
        },
        separators=(",", ":"),
        sort_keys=True,
    ), entries
