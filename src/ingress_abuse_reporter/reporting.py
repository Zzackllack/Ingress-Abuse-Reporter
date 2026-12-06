import json
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .models import Candidate

REPORT_URL = "https://api.abuseipdb.com/api/v2/report"
REPORT_SIGNATURE = "Automated report by Ingress Abuse Reporter."


class ReportError(Exception):
    def __init__(self, message: str, *, delay: int | None = None, pause: bool = False) -> None:
        super().__init__(message)
        self.delay = delay
        self.pause = pause


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs) -> None:
        # Never forward the API key to a location supplied by an HTTP response.
        return None


def describe(candidate: Candidate) -> str:
    observed_at = datetime.fromtimestamp(candidate.observed_at, UTC).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )
    # Keep comments useful but prevent control characters or unexpectedly large data
    # from entering a report body if the local queue is edited or corrupted.
    indicators = "".join(char for char in candidate.indicators if char.isprintable())[:240]
    hits = max(0, candidate.hits)
    requests = "request" if hits == 1 else "requests"
    if candidate.scenario:
        if candidate.scenario.startswith("crowdsecurity/ssh-"):
            # The evidence summary already carries the verified event count.
            detection = f"Detected {indicators}."
        else:
            detection = (
                f"Detected {indicators} in HTTP access logs. "
                f"Evidence includes {hits} verified HTTP {requests}."
            )
        timing = f"Alert ended at {observed_at}."
    else:
        detection = (
            f"HTTP access logs show {hits} rejected {requests} probing for sensitive files "
            f"within 10 minutes. Known targets: {indicators}."
        )
        timing = f"Most recent request at {observed_at}."
    return " ".join(
        part for part in (REPORT_SIGNATURE, detection, candidate.http_details, timing) if part
    )


def _retry_after(value: str | None, reset: str | None = None) -> int:
    if value:
        try:
            seconds = int(value)
        except ValueError:
            try:
                seconds = int((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                seconds = 0
        return max(900, seconds)
    if reset:
        try:
            return max(900, int(reset) - int(datetime.now(UTC).timestamp()))
        except ValueError:
            pass
    return 3600


class Reporter:
    def __init__(self, key: str) -> None:
        self.key = key
        self.opener = build_opener(NoRedirect())

    def send(self, candidate: Candidate) -> None:
        if candidate.preview:
            raise ValueError("a preview candidate cannot be submitted")
        categories = candidate.categories
        if (
            not categories
            or len(categories) > 30
            or any(type(category) is not int or not 1 <= category <= 23 for category in categories)
            or len(set(categories)) != len(categories)
        ):
            raise ValueError("candidate categories must be unique AbuseIPDB category IDs 1–23")
        body = urlencode(
            {
                "ip": candidate.ip,
                "categories": ",".join(str(category) for category in categories),
                "comment": describe(candidate),
                "timestamp": datetime.fromtimestamp(candidate.observed_at, UTC).isoformat(
                    timespec="seconds"
                ),
            }
        ).encode()
        request = Request(
            REPORT_URL,
            data=body,
            headers={
                "Key": self.key,
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                body = response.read(65_537)
                if len(body) > 65_536:
                    raise ReportError("oversized AbuseIPDB response", delay=900)
                result = json.loads(body)
                data = result.get("data") if isinstance(result, dict) else None
                if not isinstance(data, dict) or data.get("ipAddress") != candidate.ip:
                    raise ReportError("unexpected AbuseIPDB response", delay=900)
        except HTTPError as error:
            status = error.code
            if status in {401, 403, 429}:
                delay = _retry_after(
                    error.headers.get("Retry-After"), error.headers.get("X-RateLimit-Reset")
                )
                raise ReportError(f"AbuseIPDB HTTP {status}", delay=delay, pause=True) from None
            delay = 900 * (2**candidate.attempts) if status >= 500 else None
            raise ReportError(f"AbuseIPDB HTTP {status}", delay=delay) from None
        except (URLError, OSError, UnicodeError, ValueError) as error:
            # A timeout may happen after AbuseIPDB accepted the report.
            raise ReportError(type(error).__name__, delay=900 * (2**candidate.attempts)) from None
