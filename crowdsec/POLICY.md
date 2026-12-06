# CrowdSec abuse report policy

This allowlist applies to exact runtime scenario names supplied by the pinned
CrowdSec Hub revision `7f790e23f85e8d919d755d0ad6ef60a447d58006`. Every rule
declares an evidence family that must verify **every** retained event:

- `traefik-http` — the `crowdsecurity/traefik` collection. Requires the
  attributed original client IP and matching Traefik TCP evidence.
- `sshd` — the `crowdsecurity/sshd` collection. Requires the sshd journal
  entry to carry `service: ssh`, `log_type: ssh_failed-auth`, a `target_user`,
  and a `source_ip` equal to the alert IP.

`minimum_events` is the minimum number of retained events required in addition
to the scenario’s own threshold.

## Public report

The reporter submits the verified client IP, category IDs, the alert end time
in UTC, and a branded comment. Example for a sensitive-file alert (category 21).

> Automated report by Ingress Abuse Reporter. Detected probing for
> sensitive files in HTTP access logs. Evidence includes 1 verified HTTP
> request. Known targets: environment file. Observed methods: GET (1).
> Observed response codes: 404 (1). Alert ended at 2027-01-15 08:00:00 UTC.

The request count describes the events CrowdSec retained in the alert. Method
and response counts cover the entries with valid metadata. Sensitive-file
targets use fixed labels for known patterns. Comments contain the signature
description and these summaries. Hostnames, full paths, query strings, and
payloads stay private. The description stays valid even when the targeted
product is absent. AbuseIPDB derives reporter attribution from the API key's
account. The project name appears in the comment.

SSH reports use the same signature with category 18 and 22. Example for a
short-burst user-enumeration alert:

> Automated report by Ingress Abuse Reporter. Detected short-burst SSH
> brute-force attempts across multiple account names. Observed 4 verified
> failed SSH authentication events against 3 distinct account names. Alert
> ended at 2026-12-06 12:17:30 UTC.

Account names are counted, never published: a guessed name can still be a real
account. The alert-level `target_user` meta is used for the distinct count when
CrowdSec retained fewer events than it aggregated.

## Eligible for live reporting

HTTP entries use AbuseIPDB category 21 except SQL injection, which uses
category 16. SSH entries use category 18 (Brute-Force) and 22 (SSH). The exact
strings are CrowdSec YAML `name` values, which are the runtime alert names and
the keys used by `REPORT_RULES`. The two original HTTP scenarios are selected
by default in live mode. Each additional case, including every SSH case,
requires selection through `CROWDSEC_LIVE_SCENARIOS` (an exact name, or the
`all`, `http`, or `ssh` selector) and an alert whose scenario version and
digest match the pinned Hub index.

| Runtime scenario name | Category | Evidence rationale |
| --- | ---: | --- |
| `crowdsecurity/http-sensitive-files` | 21 | Request targets a known sensitive file or directory from the scenario's signature data. |
| `crowdsecurity/http-path-traversal-probing` | 21 | Request path matches the traversal signature data. |
| `crowdsecurity/http-sqli-probbing-detection` | 16 | Request arguments match SQL injection signature data; `probbing` is the YAML runtime spelling. |
| `crowdsecurity/http-xss-probbing` | 21 | Request arguments match cross-site scripting signature data; `probbing` is the YAML runtime spelling. |
| `crowdsecurity/http-backdoors-attempts` | 21 | Request filename matches CrowdSec's known backdoor filename data. This reports a webshell/backdoor probe, not a claim that one exists on the target. |
| `crowdsecurity/http-cve-2021-41773` | 21 | Apache path matches the CVE-specific traversal signature. |
| `crowdsecurity/http-cve-2021-42013` | 21 | Apache path matches the CVE-specific traversal signature. |
| `crowdsecurity/grafana-cve-2021-43798` | 21 | Request path matches the Grafana file-read probe signature. |
| `crowdsecurity/vmware-vcenter-vmsa-2021-0027` | 21 | Request path matches the VMSA-specific VMware signature. |
| `crowdsecurity/fortinet-cve-2018-13379` | 21 | Request path matches the Fortinet traversal signature. |
| `crowdsecurity/pulse-secure-sslvpn-cve-2019-11510` | 21 | Request path matches the Pulse Secure file-read signature. |
| `crowdsecurity/f5-big-ip-cve-2020-5902` | 21 | Request path matches the BIG-IP TMUI signature. |
| `crowdsecurity/thinkphp-cve-2018-20062` | 21 | Request path matches the ThinkPHP exploit signature. |
| `crowdsecurity/apache_log4j2_cve-2021-44228` | 21 | A request field matches the Log4Shell signature. |
| `crowdsecurity/jira_cve-2021-26086` | 21 | Request path matches the Jira exploit signature. |
| `crowdsecurity/spring4shell_cve-2022-22965` | 21 | Request path matches the Spring4Shell signature. |
| `crowdsecurity/vmware-cve-2022-22954` | 21 | Request path matches the VMware exploit signature. |
| `crowdsecurity/CVE-2022-37042` | 21 | Request path, method, and status match the Zimbra CVE signature. |
| `crowdsecurity/CVE-2022-41082` | 21 | Request path and arguments match the Exchange CVE signature. |
| `crowdsecurity/CVE-2022-35914` | 21 | Request matches the GLPI CVE signature. |
| `crowdsecurity/fortinet-cve-2022-40684` | 21 | Request path matches the Fortinet CVE signature. |
| `crowdsecurity/CVE-2022-26134` | 21 | Request matches the Confluence RCE signature. |
| `crowdsecurity/CVE-2022-42889` | 21 | Request path matches a Text4Shell signature. |
| `crowdsecurity/CVE-2022-46169-cmd` | 21 | Request matches the Cacti command-execution signature. The sibling `-bf` brute-force runtime scenario stays observation-only. |
| `crowdsecurity/CVE-2022-44877` | 21 | Request path, method, status, and arguments match the CentOS Web Panel CVE signature. |
| `crowdsecurity/CVE-2019-18935` | 21 | Request path matches the Telerik CVE signature. |
| `crowdsecurity/netgear_rce` | 21 | Request path matches the Netgear RCE signature. |
| `crowdsecurity/CVE-2023-22515` | 21 | Request path and file metadata match the Confluence CVE signature. |
| `crowdsecurity/CVE-2023-22518` | 21 | Request path and method match the Confluence CVE signature. |
| `crowdsecurity/CVE-2017-9841` | 21 | Request path matches the PHPUnit CVE signature. |
| `crowdsecurity/CVE-2024-38475` | 21 | Request path and error status match the Apache rewrite-rule CVE signature. |
| `crowdsecurity/CVE-2024-0012` | 21 | Request path and status match the PAN-OS CVE signature. |
| `crowdsecurity/CVE-2024-9474` | 21 | Request path, method, and status match the PAN-OS CVE signature. |

### SSH brute force (category 18 + 22)

The runtime names come from the pinned `crowdsecurity/sshd` collection. The
`_user-enum` variants share their parent's install ID and revision, so
`verified_revision` resolves both.

| Runtime scenario name | Category | Evidence rationale |
| --- | ---: | --- |
| `crowdsecurity/ssh-bf` | 18, 22 | Repeated failed SSH authentications from one source within the scenario window. |
| `crowdsecurity/ssh-bf_user-enum` | 18, 22 | The same burst spread over multiple guessed account names. |
| `crowdsecurity/ssh-slow-bf` | 18, 22 | Failed authentications spread over a longer window to evade rate bans. |
| `crowdsecurity/ssh-slow-bf_user-enum` | 18, 22 | Slow burst over multiple guessed account names. |
| `crowdsecurity/ssh-time-based-bf` | 18, 22 | Failed authentications clustered in a short time bucket. |
| `crowdsecurity/ssh-time-based-bf_user-enum` | 18, 22 | Short-burst user enumeration; this is the case observed in production. |

sshd logs the kernel's peer address directly, so there is no forwarded header
to forge, unlike Traefik. Every retained event still has to match the alert IP,
name the `ssh` service and the failed-auth log type, and carry a target user.
Refused connections and the generic test rule stay observation-only: a refused
TCP connection can be a scanner, an expired client, or your own monitoring.

The pinned Hub catalog maps the canonical install ID
`crowdsecurity/CVE-2022-40684` to runtime name
`crowdsecurity/fortinet-cve-2022-40684`. It maps install ID
`crowdsecurity/CVE-2022-46169` to two runtime names: `CVE-2022-46169-bf` and
`CVE-2022-46169-cmd`. Keep the exact runtime names above; do not substitute the
canonical install IDs. The SQLi and XSS YAML runtime names also retain the
`probbing` spelling while their install IDs use `probing`.

## Observation only

The following remain monitored but cannot initiate an abuse report:

- `crowdsecurity/http-cve-probing`: generic status plus URI matches against
  changing CVE data do not establish a specific exploit attempt.
- `crowdsecurity/CVE-2022-41697`: Ghost user enumeration is reconnaissance, not
  an exploit signature.
- `crowdsecurity/CVE-2023-49103`: the ownCloud diagnostics route alone can be an
  ordinary request, so it is insufficient to infer hostile intent.
- `crowdsecurity/CVE-2022-46169-bf`: the separate Cacti brute-force signal is
  credential behavior and can be ambiguous.
- `crowdsecurity/ssh-refused-conn` and `crowdsecurity/ssh-generic-test`: a
  refused connection can be a scanner, an expired client, or your own
  monitoring, and the generic rule is a test fixture.
- `crowdsecurity/ssh-cve-2024-6387`: regreSSHion probing is a specific exploit
  signal, but the scenario counts unauthenticated connection bursts that
  aggressive scanners can mimic. Keep it observation-only until its event
  metadata is reviewed separately.
- Generic crawlers, 4xx probing, user-agent detections, admin/product discovery,
  open-proxy checks, HTTP login failures, and test rules. These rely on rate,
  status, client metadata, or ordinary endpoint guesses rather than a specific
  hostile request signature.

There are no Cloudflare/CDN-specific scenarios in this pinned Traefik collection
that supply a distinct reportable request signal. Edge IPs, shared CDN sources,
and vendor reputation must not be reported as visitor IPs. The backdoor filename
scenario is included because it matches a dedicated known-filename data set and
the Traefik request identifies the originating visitor; it does not assert that
a webshell was present or executed.

AppSec rule names and event sources represent WAF rule evaluations. They do
not share either provenance here and remain outside this allowlist until they
have their own verified source attribution and policy. SSH brute force is in
scope because sshd attribution is kernel-derived; the account names in those
events are counted only and never published.

## Audit sources

The membership and runtime names were checked against these pinned Hub files:
`collections/crowdsecurity/traefik.yaml`,
`collections/crowdsecurity/base-http-scenarios.yaml`,
`collections/crowdsecurity/http-cve.yaml`,
`collections/crowdsecurity/sshd.yaml`, the matching scenario YAML files, and
the pinned runtime-name index. Re-audit on Hub revision, parser, Traefik log
format, sshd log format, source-IP, or AbuseIPDB taxonomy changes.
