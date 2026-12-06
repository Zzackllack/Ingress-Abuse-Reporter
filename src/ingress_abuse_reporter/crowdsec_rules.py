"""CrowdSec alerts safe to report from independently verified evidence."""

from dataclasses import dataclass
from typing import Literal

Evidence = Literal["traefik-http", "sshd"]


@dataclass(frozen=True)
class ReportRule:
    description: str
    categories: tuple[int, ...]
    minimum_events: int = 1
    # Which verifier must accept every retained event. Traefik logs are
    # attacker-influenced (forwarded headers), sshd journal entries are not.
    evidence: Evidence = "traefik-http"


REPORT_RULES: dict[str, ReportRule] = {
    "crowdsecurity/http-sensitive-files": ReportRule(
        description="probing for sensitive files",
        categories=(21,),
    ),
    "crowdsecurity/http-path-traversal-probing": ReportRule(
        description="path traversal probing",
        categories=(21,),
    ),
    "crowdsecurity/http-sqli-probbing-detection": ReportRule(
        description="a SQL injection pattern in HTTP request arguments",
        categories=(16,),
    ),
    "crowdsecurity/http-xss-probbing": ReportRule(
        description="a cross-site scripting pattern in HTTP request arguments",
        categories=(21,),
    ),
    "crowdsecurity/http-backdoors-attempts": ReportRule(
        description="probing for a known backdoor filename",
        categories=(21,),
    ),
    "crowdsecurity/http-cve-2021-41773": ReportRule(
        description="Apache CVE-2021-41773 traversal probing",
        categories=(21,),
    ),
    "crowdsecurity/http-cve-2021-42013": ReportRule(
        description="Apache CVE-2021-42013 traversal probing",
        categories=(21,),
    ),
    "crowdsecurity/grafana-cve-2021-43798": ReportRule(
        description="Grafana CVE-2021-43798 file-read probing",
        categories=(21,),
    ),
    "crowdsecurity/vmware-vcenter-vmsa-2021-0027": ReportRule(
        description="VMware vCenter VMSA-2021-0027 probing",
        categories=(21,),
    ),
    "crowdsecurity/fortinet-cve-2018-13379": ReportRule(
        description="Fortinet CVE-2018-13379 traversal probing",
        categories=(21,),
    ),
    "crowdsecurity/pulse-secure-sslvpn-cve-2019-11510": ReportRule(
        description="Pulse Secure CVE-2019-11510 file-read probing",
        categories=(21,),
    ),
    "crowdsecurity/f5-big-ip-cve-2020-5902": ReportRule(
        description="F5 BIG-IP CVE-2020-5902 TMUI probing",
        categories=(21,),
    ),
    "crowdsecurity/thinkphp-cve-2018-20062": ReportRule(
        description="ThinkPHP CVE-2018-20062 probing",
        categories=(21,),
    ),
    "crowdsecurity/apache_log4j2_cve-2021-44228": ReportRule(
        description="a Log4Shell CVE-2021-44228 signature in an HTTP request field",
        categories=(21,),
    ),
    "crowdsecurity/jira_cve-2021-26086": ReportRule(
        description="Atlassian Jira CVE-2021-26086 probing",
        categories=(21,),
    ),
    "crowdsecurity/spring4shell_cve-2022-22965": ReportRule(
        description="Spring4Shell CVE-2022-22965 probing",
        categories=(21,),
    ),
    "crowdsecurity/vmware-cve-2022-22954": ReportRule(
        description="VMware CVE-2022-22954 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-37042": ReportRule(
        description="Zimbra CVE-2022-37042 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-41082": ReportRule(
        description="Microsoft Exchange CVE-2022-41082 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-35914": ReportRule(
        description="GLPI CVE-2022-35914 probing",
        categories=(21,),
    ),
    "crowdsecurity/fortinet-cve-2022-40684": ReportRule(
        description="Fortinet CVE-2022-40684 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-26134": ReportRule(
        description="Atlassian Confluence CVE-2022-26134 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-42889": ReportRule(
        description="Text4Shell CVE-2022-42889 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-46169-cmd": ReportRule(
        description="Cacti CVE-2022-46169 exploit probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2022-44877": ReportRule(
        description="CentOS Web Panel CVE-2022-44877 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2019-18935": ReportRule(
        description="Telerik CVE-2019-18935 probing",
        categories=(21,),
    ),
    "crowdsecurity/netgear_rce": ReportRule(
        description="Netgear remote-code-execution probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2023-22515": ReportRule(
        description="Atlassian Confluence CVE-2023-22515 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2023-22518": ReportRule(
        description="Atlassian Confluence CVE-2023-22518 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2017-9841": ReportRule(
        description="PHPUnit CVE-2017-9841 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2024-38475": ReportRule(
        description="Apache CVE-2024-38475 rewrite-rule probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2024-0012": ReportRule(
        description="Palo Alto PAN-OS CVE-2024-0012 probing",
        categories=(21,),
    ),
    "crowdsecurity/CVE-2024-9474": ReportRule(
        description="Palo Alto PAN-OS CVE-2024-9474 probing",
        categories=(21,),
    ),
    # SSH authentication failures. AbuseIPDB 18 is Brute-Force, 22 is SSH.
    # The runtime names come from the pinned crowdsecurity/sshd collection.
    "crowdsecurity/ssh-bf": ReportRule(
        description="SSH brute-force login attempts",
        categories=(18, 22),
        evidence="sshd",
    ),
    "crowdsecurity/ssh-bf_user-enum": ReportRule(
        description="SSH brute-force attempts across multiple account names",
        categories=(18, 22),
        evidence="sshd",
    ),
    "crowdsecurity/ssh-slow-bf": ReportRule(
        description="slow SSH brute-force login attempts",
        categories=(18, 22),
        evidence="sshd",
    ),
    "crowdsecurity/ssh-slow-bf_user-enum": ReportRule(
        description="slow SSH brute-force attempts across multiple account names",
        categories=(18, 22),
        evidence="sshd",
    ),
    "crowdsecurity/ssh-time-based-bf": ReportRule(
        description="short-burst SSH brute-force login attempts",
        categories=(18, 22),
        evidence="sshd",
    ),
    "crowdsecurity/ssh-time-based-bf_user-enum": ReportRule(
        description="short-burst SSH brute-force attempts across multiple account names",
        categories=(18, 22),
        evidence="sshd",
    ),
}
