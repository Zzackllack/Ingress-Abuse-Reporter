import ipaddress
import re
from urllib.parse import unquote

from .models import Observation
from .traefik import is_cloudflare_address

WINDOW_SECONDS = 600
MIN_HITS = 3
MIN_INDICATORS = 2

# Restrict V1 to scanner probes for sensitive files. Login pages and ordinary 404s
# are too ambiguous for automatic third-party reporting.
PROBES = {
    "environment file": re.compile(r"/\.env(?:$|[./])"),
    "Git metadata": re.compile(r"/\.git/(?:head|config)(?:$|/)"),
    "WordPress configuration": re.compile(r"/wp-config\.php(?:$|[./~])"),
}


def indicator_for(observation: Observation) -> tuple[str, str] | None:
    if observation.method not in {"GET", "HEAD"} or not 400 <= observation.status < 500:
        return None
    ip = public_client_ip(observation.ip)
    if ip is None:
        return None
    target = probe_target(observation.path)
    return (ip, target) if target else None


def probe_target(path: object) -> str | None:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return None
    path = unquote(path.partition("?")[0]).lower()
    for indicator, pattern in PROBES.items():
        if pattern.search(path):
            return indicator
    return None


def public_client_ip(ip: str) -> str | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return None
        address = address.ipv4_mapped or address
    if not address.is_global or address.is_multicast or is_cloudflare_address(address):
        return None
    return str(address)
