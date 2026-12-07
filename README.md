# Ingress Abuse Reporter

Read your own Traefik JSON access logs or consume verified CrowdSec alerts, identify repeated HTTP probes and SSH brute force, and optionally submit the observed source IP to AbuseIPDB. The worker runs on Python 3.13 with SQLite and the standard library. Direct log mode needs no listener. CrowdSec mode uses a webhook on a private Docker network.

## Run with Docker Compose

Every push to `main` publishes a Docker image for Linux AMD64 and ARM64 to the
[GitHub Container Registry](https://github.com/Zzackllack/Ingress-Abuse-Reporter/pkgs/container/ingress-abuse-reporter).
For Docker without Compose, pull it with `docker pull ghcr.io/zzackllack/ingress-abuse-reporter:main`.

1. Copy `.env.example` to `.env`. On a Coolify host, the expected source is `/data/coolify/proxy/access.log`. Set `TRAEFIK_LOG_DIR` if the directory differs. Mount the directory so the worker can follow replacement files. The container runs as UID/GID `10001` and needs read access to `access.log` plus traversal of the mounted directory. Preserve that access through rotation.
2. Start the dry run and review the reported evidence summaries.

   ```sh
   docker compose up -d --pull always
   docker compose logs -f reporter
   ```

3. Verify with a known request that your Traefik logs give the correct visitor IP. After reviewing dry-run candidates, set `ABUSEIPDB_API_KEY` and `REPORT_MODE=live` in `.env`, then run `docker compose up -d` again. The same SQLite volume keeps the cursor and report history across recreates. Dry-run candidates cannot become live submissions.

Run `docker compose up -d --pull always` again to update. To pin a build, set
`INGRESS_ABUSE_REPORTER_IMAGE` in `.env` to the full `:sha-<commit-sha>` image reference or its digest.

The initial run starts at the end of `access.log`. To inspect a recent copy offline, set `TRAEFIK_START=beginning` in dry-run mode and use a separate Compose project so it starts with a fresh volume. The detector considers requests up to ten minutes old. Test rotation in your environment. A copy-and-truncate rotation can discard requests written during the copy/truncate gap before the reader sees them.

## Use CrowdSec for detection

Run a local CrowdSec agent on each host to read its Traefik access log and sshd journal, and send alerts to a central CrowdSec API over a private network. The reporter classifies alerts against a pinned CrowdSec Hub inventory, keeps a local audit trail, and queues verified cases under an explicit live report policy. Traefik alerts are reported when the visitor attribution survives header checks; SSH brute force is reported from sshd's kernel-derived peer address, with category 18 and 22. See [the CrowdSec setup](crowdsec/README.md) and [the scenario policy](crowdsec/POLICY.md).

## Direct log detection and reporting

- A candidate needs at least three rejected GET/HEAD requests across at least two distinct probe types in ten minutes. The initial indicators are environment files, Git metadata, and WordPress configuration files. Ordinary login attempts, generic 4xx responses, and successful requests do not qualify on their own.
- Traefik source attribution uses `ClientAddr`. A Cloudflare visitor header is accepted only when the connection peer belongs to a published Cloudflare CIDR. Keep the CIDR snapshot in `traefik.py` current. Cloudflare edge addresses, non-public IPs, and HTTP/3 records are excluded.
- AbuseIPDB receives category 21, the observed IP, the latest observed timestamp, and a short summary of the matched probe types. Raw URLs, query strings, and headers are excluded. The worker waits at least 24 hours before reporting the same IP again, expires stale candidates, and backs off on API errors. Run one instance for the initial pilot so it has a single report history.
- For optional **NetBird previews**, set `NETBIRD_URL` to your management origin (`https://…`) and `NETBIRD_TOKEN` to a token with read access to service events. The worker polls `GET /api/events/proxy`, whose event IDs survive polling overlaps. Confirm that the event source IP matches a known visitor. NetBird's documented HTTP labels do not establish TCP transport, so these events produce dry-run summaries even with Traefik live reporting enabled.

See the [AbuseIPDB report API](https://docs.abuseipdb.com/#report-endpoint), [reporting policy](https://www.abuseipdb.com/reporting-policy), [Cloudflare CIDRs](https://www.cloudflare.com/ips/), and [NetBird event API](https://docs.netbird.io/api/resources/events#list-all-reverse-proxy-access-logs).

## Inspect a running deployment

Both commands open the SQLite state read-only, take no worker lock, and print
JSON. They are safe while the worker is running.

```sh
# Effective policy, source activity, rejection reasons, oldest pending report,
# last provider acknowledgement, and the remaining local budget.
STATE_DIR=./data uv run python -m ingress_abuse_reporter --doctor

# Recent reports with why each one qualified and its last provider outcome.
STATE_DIR=./data uv run python -m ingress_abuse_reporter --report-history --history-limit 20
```

Inside Compose, run them against the mounted state directory:

```sh
docker compose exec reporter python -m ingress_abuse_reporter --doctor
docker compose exec reporter python -m ingress_abuse_reporter --report-history
```

`--doctor` answers "why did nothing happen?" by showing which sources last
delivered events, which CrowdSec outcomes were rejected, whether the queue is
stuck, whether reporting is paused, and how much of the daily AbuseIPDB budget
is left. `--report-history` answers "why did this report go out?" by listing the
matched scenario or probe indicators, the evidence summary, and the last
acknowledgement or failure for each queued IP.

## Local verification

```sh
PYTHONPATH=src uv run pytest -q
docker compose config --quiet
```

To run a local build with Compose:

```sh
docker build -t ingress-abuse-reporter:local .
INGRESS_ABUSE_REPORTER_IMAGE=ingress-abuse-reporter:local docker compose up -d
```
