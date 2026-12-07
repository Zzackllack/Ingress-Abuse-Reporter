import argparse
import fcntl
import json
import logging
import os
import signal
import time
from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import batched
from pathlib import Path
from threading import Event, Thread

from .crowdsec import CrowdSecServer
from .crowdsec_catalog import policy_catalog, render_profiles
from .crowdsec_rules import REPORT_RULES
from .diagnostics import doctor_report, report_history
from .live_scenarios import DEFAULT_LIVE_SCENARIOS, resolve_live_scenarios
from .netbird import NetBirdError, NetBirdSource
from .reporting import Reporter, ReportError, describe
from .store import DAY_SECONDS, Store
from .traefik import read_batch

LOG = logging.getLogger("ingress-abuse-reporter")
POLL_SECONDS = 30
NETBIRD_LAG = timedelta(seconds=10)
NETBIRD_OVERLAP = timedelta(minutes=2)


@dataclass(frozen=True, slots=True)
class Settings:
    state_dir: Path
    traefik_log: Path | None
    traefik_start_at_end: bool
    netbird_url: str
    netbird_token: str
    live: bool
    abuseipdb_key: str
    crowdsec_token: str
    crowdsec_machines: frozenset[str]
    crowdsec_live_scenarios: frozenset[str]
    daily_limit: int | None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        environ = os.environ if environ is None else environ
        traefik_log = environ.get("TRAEFIK_LOG", "")
        netbird_url = environ.get("NETBIRD_URL", "").strip()
        netbird_token = environ.get("NETBIRD_TOKEN", "").strip()
        key = environ.get("ABUSEIPDB_API_KEY", "").strip()
        crowdsec_token = environ.get("CROWDSEC_WEBHOOK_TOKEN", "").strip()
        crowdsec_machines = frozenset(environ.get("CROWDSEC_MACHINES", "").split())
        live_scenarios = resolve_live_scenarios(environ.get("CROWDSEC_LIVE_SCENARIOS"))
        daily_limit_text = environ.get("REPORT_DAILY_LIMIT", "").strip()
        if daily_limit_text and (
            len(daily_limit_text) > 9
            or not daily_limit_text.isascii()
            or not daily_limit_text.isdecimal()
        ):
            raise ValueError("REPORT_DAILY_LIMIT must be a non-negative integer")
        daily_limit = int(daily_limit_text) if daily_limit_text else None
        mode = environ.get("REPORT_MODE", "dry-run")
        start = environ.get("TRAEFIK_START", "end")
        if mode not in {"dry-run", "live"}:
            raise ValueError("REPORT_MODE must be dry-run or live")
        if start not in {"end", "beginning"}:
            raise ValueError("TRAEFIK_START must be end or beginning")
        if bool(netbird_url) != bool(netbird_token):
            raise ValueError("NETBIRD_URL and NETBIRD_TOKEN must be supplied together")
        if crowdsec_token and (
            len(crowdsec_token) < 32
            or not crowdsec_token.isascii()
            or not crowdsec_token.isprintable()
            or any(char.isspace() for char in crowdsec_token)
        ):
            raise ValueError(
                "CROWDSEC_WEBHOOK_TOKEN needs at least 32 non-whitespace ASCII characters"
            )
        if bool(crowdsec_token) != bool(crowdsec_machines):
            raise ValueError(
                "CROWDSEC_WEBHOOK_TOKEN and CROWDSEC_MACHINES must be supplied together"
            )
        if crowdsec_token and traefik_log:
            raise ValueError("use either CrowdSec or direct Traefik detection for this worker")
        if not (traefik_log or netbird_url or crowdsec_token):
            raise ValueError("configure a Traefik log, NetBird API, or CrowdSec alerts")
        if mode == "live" and not key:
            raise ValueError("live reporting requires ABUSEIPDB_API_KEY")
        if mode == "live" and start != "end":
            raise ValueError("live reporting cannot start by replaying a Traefik file")
        return cls(
            Path(os.environ.get("STATE_DIR", "./data")),
            Path(traefik_log) if traefik_log else None,
            start == "end",
            netbird_url,
            netbird_token,
            mode == "live",
            key,
            crowdsec_token,
            crowdsec_machines,
            live_scenarios,
            daily_limit,
        )


def poll_netbird(source: NetBirdSource, store: Store, now: datetime) -> None:
    cutoff = now - NETBIRD_LAG
    checkpoint = store.checkpoint("netbird")
    if checkpoint is None:
        store.save_checkpoint("netbird", cutoff.isoformat())
        return
    previous = datetime.fromisoformat(checkpoint)
    if previous >= cutoff:
        return
    start = max(previous - NETBIRD_OVERLAP, cutoff - timedelta(minutes=10))
    # The API's HTTP protocol label does not attest that the transport was TCP.
    # Use these events for previews until that is independently established.
    for events in batched(source.events(start, cutoff), 100):
        store.ingest("netbird", events, int(now.timestamp()), preview=True)
    store.save_checkpoint("netbird", cutoff.isoformat())


def process_reports(
    store: Store,
    reporter: Reporter | None,
    now: int,
    *,
    daily_limit: int | None = None,
    live_scenarios: frozenset[str] = DEFAULT_LIVE_SCENARIOS,
) -> None:
    paused_until = int(store.checkpoint("report-pause") or "0")
    local_pause = store.checkpoint("report-budget") if daily_limit is not None else None
    limit, _, reset = (local_pause or "").partition(":")
    if limit == str(daily_limit) and reset.isdecimal():
        paused_until = max(paused_until, int(reset))
    for candidate in store.due(now, live=reporter is not None and now >= paused_until):
        if candidate.preview:
            LOG.info("dry-run %s %s", candidate.ip, describe(candidate))
            store.finish(candidate, now)
            continue
        if reporter is None or now < paused_until:
            continue
        if candidate.scenario is not None:
            rule = REPORT_RULES.get(candidate.scenario)
            if (
                candidate.scenario not in live_scenarios
                or rule is None
                or candidate.categories != rule.categories
            ):
                LOG.info(
                    "CrowdSec candidate retired after report policy change: %s", candidate.scenario
                )
                store.record_event(
                    "report-retired",
                    now,
                    candidate.ip,
                    f"{candidate.scenario} is no longer in the live report policy",
                )
                store.finish(candidate, now)
                continue
        attempt_time = max(now, int(time.time()))
        if not store.reserve_submission(attempt_time, daily_limit, candidate=candidate):
            paused_until = (attempt_time // DAY_SECONDS + 1) * DAY_SECONDS
            store.save_checkpoint("report-budget", f"{daily_limit}:{paused_until}")
            store.record_event(
                "budget-exhausted",
                attempt_time,
                "",
                f"local daily limit {daily_limit} reached; resets at {paused_until}",
            )
            LOG.info("local AbuseIPDB submission budget exhausted for the UTC day")
            continue
        try:
            reporter.send(candidate)
        except ReportError as error:
            LOG.warning("report deferred or rejected for %s: %s", candidate.ip, error)
            if error.delay is None:
                store.record_event("provider-reject", attempt_time, candidate.ip, str(error))
                store.finish(candidate, now)
                continue
            retry_detail = f"{error}; retry in {error.delay}s"
            if error.pause:
                retry_detail += " and pause other reports"
            store.record_event("provider-defer", attempt_time, candidate.ip, retry_detail)
            store.retry(candidate, now, error.delay)
            if error.pause:
                paused_until = now + error.delay
                store.save_checkpoint("report-pause", str(paused_until))
        else:
            LOG.info("reported %s", candidate.ip)
            store.record_event(
                "provider-ack",
                attempt_time,
                candidate.ip,
                candidate.scenario or "direct HTTP probe detection",
            )
            store.finish(candidate, now)


def serve(
    settings: Settings,
    store: Store,
    stop: Event,
    *,
    once: bool,
) -> None:
    reporter = Reporter(settings.abuseipdb_key) if settings.live else None
    netbird = (
        NetBirdSource(settings.netbird_url, settings.netbird_token)
        if settings.netbird_url
        else None
    )
    next_poll = 0.0
    file_missing = False
    LOG.info(
        "running in %s mode with %d live scenarios",
        "live" if settings.live else "dry-run",
        len(settings.crowdsec_live_scenarios),
    )
    while not stop.is_set():
        now = datetime.now(UTC)
        timestamp = int(now.timestamp())
        if settings.traefik_log:
            source = f"traefik:{settings.traefik_log}"
            try:
                cursor, events = read_batch(
                    settings.traefik_log,
                    store.checkpoint(source),
                    start_at_end=settings.traefik_start_at_end,
                )
                store.ingest(
                    source, events, timestamp, preview=not settings.live, checkpoint=cursor
                )
                file_missing = False
            except FileNotFoundError:
                if not file_missing:
                    LOG.warning("waiting for Traefik log at %s", settings.traefik_log)
                    file_missing = True
        if netbird and time.monotonic() >= next_poll:
            try:
                poll_netbird(netbird, store, now)
            except NetBirdError as error:
                LOG.warning("NetBird poll failed: %s", error)
                store.record_source_error("netbird", timestamp, str(error))
            next_poll = time.monotonic() + POLL_SECONDS
        process_reports(
            store,
            reporter,
            timestamp,
            daily_limit=settings.daily_limit,
            live_scenarios=settings.crowdsec_live_scenarios,
        )
        (settings.state_dir / "heartbeat").touch()
        if once:
            return
        stop.wait(2)


def main() -> int:
    parser = argparse.ArgumentParser(description="Watch HTTP ingress logs for sustained probing.")
    parser.add_argument("--once", action="store_true", help="process one batch and exit")
    parser.add_argument(
        "--history-limit",
        type=int,
        default=20,
        help="number of reports to show with --report-history (default: 20)",
    )
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument(
        "--crowdsec-catalog", action="store_true", help="print the pinned rule inventory as JSON"
    )
    actions.add_argument(
        "--crowdsec-stats", action="store_true", help="print retained alert delivery counts"
    )
    actions.add_argument(
        "--doctor",
        action="store_true",
        help="print read-only policy, source, provider and budget diagnostics",
    )
    actions.add_argument(
        "--report-history",
        action="store_true",
        help="print recent reports with their reason and last provider outcome",
    )
    actions.add_argument(
        "--render-crowdsec-profiles",
        action="store_true",
        help="print profiles for CROWDSEC_MACHINES",
    )
    actions.add_argument(
        "--live-scenarios",
        action="store_true",
        help="print the scenarios CROWDSEC_LIVE_SCENARIOS resolves to",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        if args.crowdsec_catalog:
            print(json.dumps(policy_catalog(), indent=2, sort_keys=True))
            return 0
        if args.crowdsec_stats:
            state_dir = Path(os.environ.get("STATE_DIR", "./data"))
            print(
                json.dumps(
                    Store.crowdsec_stats(state_dir / "reporter.sqlite3", int(time.time())), indent=2
                )
            )
            return 0
        if args.render_crowdsec_profiles:
            print(
                render_profiles(frozenset(os.environ.get("CROWDSEC_MACHINES", "").split())), end=""
            )
            return 0
        if args.live_scenarios:
            raw = os.environ.get("CROWDSEC_LIVE_SCENARIOS")
            expanded = resolve_live_scenarios(raw)
            print(
                json.dumps(
                    {
                        "source": raw if raw is not None else "default",
                        "count": len(expanded),
                        "scenarios": sorted(expanded),
                    },
                    indent=2,
                )
            )
            return 0
        if args.doctor or args.report_history:
            state_dir = Path(os.environ.get("STATE_DIR", "./data"))
            database = state_dir / "reporter.sqlite3"
            now = int(time.time())
            if args.doctor:
                output = doctor_report(database, os.environ, now, validate=Settings.from_env)
            else:
                output = report_history(database, now, args.history_limit)
            print(json.dumps(output, indent=2, sort_keys=True))
            return 0
        settings = Settings.from_env()
        if args.once and settings.crowdsec_token:
            raise ValueError("CrowdSec webhook mode requires a long-running worker")
        settings.state_dir.mkdir(parents=True, exist_ok=True)
        with (settings.state_dir / "worker.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("another reporter already owns this state directory") from None
            store = Store(settings.state_dir / "reporter.sqlite3")
            try:
                listener = (
                    CrowdSecServer(
                        ("0.0.0.0", 8081),
                        settings.crowdsec_token,
                        settings.crowdsec_machines,
                        store,
                        live=settings.live,
                        live_scenarios=settings.crowdsec_live_scenarios,
                    )
                    if settings.crowdsec_token
                    else nullcontext(None)
                )
                with listener as receiver:
                    thread = None
                    if receiver is not None:
                        thread = Thread(
                            target=receiver.serve_forever, kwargs={"poll_interval": 0.25}
                        )
                        thread.start()
                    try:
                        serve(settings, store, stop, once=args.once)
                    finally:
                        if thread is not None and receiver is not None:
                            receiver.shutdown()
                            thread.join()
            finally:
                store.close()
    except (ValueError, NetBirdError, OSError) as error:
        LOG.error("%s", error)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
