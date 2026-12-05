# CrowdSec setup

Run one reporter on the central CrowdSec host. On each Traefik host, the local CrowdSec agent reads the Traefik access file and sends alerts to the existing central CrowdSec API over a private network. Start with `edge-01`.

## On the central CrowdSec host

1. Set `CROWDSEC_NETWORK` in the reporter's `.env` to the private Docker network used by the central CrowdSec container. Set `CROWDSEC_MACHINES=edge-01` and generate a random `CROWDSEC_WEBHOOK_TOKEN`, for example with `openssl rand -hex 32`. Keep `REPORT_MODE=dry-run` for the pilot.
2. Run `docker compose -f compose.crowdsec.yaml up -d --build`. The receiver is reachable as `http://ingress-abuse-reporter:8081/v1/crowdsec/alerts` on the shared Docker network.
3. Put the [notification](notifications/ingress-abuse-reporter.yaml) under the central container's `/etc/crowdsec/notifications/` and set its Bearer token to the same value. Prepend the [pilot profile](profiles/ingress-abuse-reporter.yaml) via `/etc/crowdsec/profiles.yaml.local`. If that file exists, add the profile as a separate YAML document, scoped to the pilot machine. Validate the central configuration with `crowdsec -t -no-cs` before restarting the central service. The pilot profile stops those two scenarios before they reach the default ban profile.

## On the Traefik host

Install the stock Traefik parser and the two reporting scenarios on the **local agent**. Keep the pilot limited to these two rules so unrelated HTTP scenarios do not reach the central ban profile.

```sh
sudo cscli parsers install crowdsecurity/non-syslog crowdsecurity/traefik-logs crowdsecurity/http-logs
sudo cscli scenarios install crowdsecurity/http-sensitive-files crowdsecurity/http-path-traversal-probing
```

Install [the acquisition file](acquis.d/traefik.yaml) in `/etc/crowdsec/acquis.d/` and [the IP parser](parsers/s02-enrich/ingress-abuse-traefik.yaml) in `/etc/crowdsec/parsers/s02-enrich/`. Validate with `sudo crowdsec -t`, restart the local agent, and check `sudo cscli metrics show acquisition` for reads of `/data/coolify/proxy/access.log`. Verify a known direct or Cloudflare request with `cscli explain` before relying on its attribution.

The IP parser uses Traefik's socket peer. It accepts the Cloudflare visitor header only from a listed Cloudflare peer. The reporter checks those original fields and the protocol in every retained event again before queuing a report. Keep both Cloudflare network lists synchronized.

Check the reporter's dry-run logs and confirm that the parser selects the original client IP before adding another host. Add each new host to both the central profile and the space-separated `CROWDSEC_MACHINES` list. For the central CrowdSec host's own Traefik file, run a separate host agent enrolled in the existing central API.

Live reporting requires `REPORT_MODE=live` and `ABUSEIPDB_API_KEY`. The reporter keeps simulated alerts and NetBird API events in preview mode. CrowdSec reports use category 21 and a summary of the verified scenario and event count.
