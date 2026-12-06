# CrowdSec setup

Run one reporter alongside your central CrowdSec API (LAPI). Each Traefik host runs a local CrowdSec agent that reads its access log and sends alerts to LAPI over a private network. Start with one Traefik host and the reporter in dry-run mode. The steps use `edge-01` as an example agent machine ID.

## On the central CrowdSec host

1. Set `CROWDSEC_NETWORK` to the private Docker network used by the central CrowdSec container and `CROWDSEC_MACHINES` to your enrolled agent's machine ID in the reporter's `.env`. Generate a random `CROWDSEC_WEBHOOK_TOKEN` with `openssl rand -hex 32`. Keep `REPORT_MODE=dry-run`.
2. Start the reporter with `docker compose -f compose.crowdsec.yaml up -d --pull always`. It listens at `http://ingress-abuse-reporter:8081/v1/crowdsec/alerts` on the shared Docker network.
3. Install the [HTTP notification](notifications/ingress-abuse-reporter.yaml) under `/etc/crowdsec/notifications/` in the central container. Set its Bearer token to the same value. Generate profiles for your enrolled agent using the command below and prepend the output to `/etc/crowdsec/profiles.yaml.local` as separate YAML documents. Validate with `crowdsec -t -no-cs` before restarting the central service. The [example profiles](profiles/ingress-abuse-reporter.yaml) show the expected output for `edge-01`.

The first profile observes the pinned Traefik cases and any other alert that retains Traefik parser evidence. It stops those alerts before the default ban profile. The second forwards other alerts from the approved machines for audit and lets the existing profiles process those alerts normally. Regenerate the profiles whenever `CROWDSEC_MACHINES` changes.

```sh
docker compose -f compose.crowdsec.yaml exec -T reporter \
  python -m ingress_abuse_reporter --render-crowdsec-profiles
```

## On each Traefik host

Install `crowdsecurity/traefik` on the local agent after the central profiles are loaded. The profiles cover the Traefik scenarios in this project's pinned Hub revision. Review new scenarios that omit Traefik event metadata before enabling them so the observation profile covers them.

```sh
sudo cscli collections install crowdsecurity/traefik
# SSH brute-force reporting. cscli setup usually adds this already.
sudo cscli collections install crowdsecurity/sshd
```

The sshd collection reads `journalctl -u ssh.service`. With `cscli setup` the
generated `acquis.d/setup.sshd.yaml` is enough; confirm it exists and that
`cscli metrics show acquisition` shows reads after an SSH login attempt.

Install [the acquisition file](acquis.d/traefik.yaml) in `/etc/crowdsec/acquis.d/` and [the IP parser](parsers/s02-enrich/ingress-abuse-traefik.yaml) in `/etc/crowdsec/parsers/s02-enrich/`. Adjust the acquisition path if Traefik logs to a different directory. Validate with `sudo crowdsec -t`, restart the local agent, and check `sudo cscli metrics show acquisition` for reads of the access log. Verify a known direct or Cloudflare request with `cscli explain`. If the central host also runs Traefik, enroll its local CrowdSec agent as well.

The parser accepts Cloudflare's visitor header only from a listed Cloudflare peer. The reporter checks those original fields and the protocol in every retained event. Keep the Cloudflare network lists in the parser and the reporter synchronized.

## Review and enable reporting

```sh
docker compose -f compose.crowdsec.yaml exec -T reporter \
  python -m ingress_abuse_reporter --crowdsec-stats
docker compose -f compose.crowdsec.yaml exec -T reporter \
  python -m ingress_abuse_reporter --crowdsec-catalog
```

The stats are 14 UTC days of delivery counts by scenario and outcome. Webhook retries can count again. The audit table stores only dates, scenario names, reasons, and counts. The catalog lists every public Hub item in the pinned snapshot, the 50 Traefik runtime names, and the 39 [reviewed report rules](POLICY.md): 33 HTTP and 6 SSH. Items outside those rules are observation-only. The public Hub inventory includes rule bundles, so bundled WAF subrules and private content are outside the item counts.

Live reporting requires `REPORT_MODE=live` and `ABUSEIPDB_API_KEY`. `CROWDSEC_LIVE_SCENARIOS` is a space-separated list; its tokens are:

| Token | Expands to |
| --- | --- |
| unset | the two original HTTP rules |
| empty string | nothing; every alert stays in preview |
| `all` | every reviewed rule in `REPORT_RULES` (39 today: 33 HTTP, 6 SSH) |
| `http` | the reviewed rules with Traefik HTTP evidence |
| `ssh` | the reviewed rules with sshd evidence |
| exact name | that one reviewed rule, e.g. `crowdsecurity/ssh-bf` |

Tokens combine, so `ssh crowdsecurity/http-sensitive-files` selects the six SSH rules plus that one HTTP rule. Selectors only ever expand inside the reviewed allowlist: a Hub scenario that is not in `REPORT_RULES` is rejected instead of silently reported. Print the effective selection before deploying:

```sh
docker compose -f compose.crowdsec.yaml exec -T reporter \
  python -m ingress_abuse_reporter --live-scenarios
```

Added rules still require a matching Hub version and digest. `revision-unverified` counts preview alerts whose installed rule has drifted or omitted revision evidence. Set `REPORT_DAILY_LIMIT` to cap this reporter's attempts per UTC day. An empty value follows AbuseIPDB's quota responses. Simulated alerts, NetBird events, and alerts without verified Traefik or sshd evidence stay out of public submissions.

To reproduce the inventory from the pinned Hub source, run `uv run python tools/update_crowdsec_catalog.py --checkout /path/to/crowdsec-hub`. The tool verifies the revision, index digest, and indexed files. Re-review scenario semantics and regenerate the profile when changing the pin.
