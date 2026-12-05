from collections import Counter
from collections.abc import Iterable

HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}
)


def summarize_http(samples: Iterable[tuple[object, object, int]]) -> str:
    methods: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    for method, status, count in samples:
        if isinstance(method, str) and method in HTTP_METHODS:
            methods[method] += count
        if isinstance(status, str) and len(status) == 3 and status.isascii() and status.isdecimal():
            status = int(status)
        if type(status) is int and 100 <= status <= 599:
            statuses[status] += count
    details = []
    if methods:
        details.append(f"Observed methods: {_format_counts(methods)}.")
    if statuses:
        details.append(f"Observed response codes: {_format_counts(statuses)}.")
    return " ".join(details)


def _format_counts[T: (str, int)](counts: Counter[T]) -> str:
    # Cap the public detail and show when other values were present.
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    display = [f"{value} ({count})" for value, count in ordered[:5]]
    if len(ordered) > 5:
        display.append(f"other ({sum(count for _, count in ordered[5:])})")
    return ", ".join(display)
