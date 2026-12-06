"""Read the pinned public CrowdSec Hub inventory and render local API profiles."""

import json
from functools import lru_cache
from pathlib import Path

from .crowdsec_rules import REPORT_RULES


@lru_cache(maxsize=1)
def inventory() -> dict:
    return json.loads(Path(__file__).with_name("crowdsec_hub.json").read_text())


def policy_catalog() -> dict:
    return {
        **inventory(),
        "report_rules": {
            name: {
                "description": rule.description,
                "categories": rule.categories,
                "minimum_events": rule.minimum_events,
            }
            for name, rule in sorted(REPORT_RULES.items())
        },
    }


def audit_scenario(scenario: str, kind: str) -> str:
    data = inventory()
    if scenario in REPORT_RULES or any(
        scenario in data[field] for field in ("scenario_ids", "scenarios", "appsec_rules")
    ):
        return scenario
    if kind in {"waf", "bot-detection"} or scenario.startswith("crowdsecurity/appsec-"):
        return "unmapped-appsec"
    return "unmapped-scenario"


def verified_revision(scenario: str, version: object, digest: object) -> bool:
    data = inventory()
    install_ids = data["scenario_ids"].get(scenario, [])
    if isinstance(install_ids, str):
        install_ids = [install_ids]
    return any(
        item["version"] == version and item["digest"] == digest
        for install_id in install_ids
        if (item := data["scenario_versions"].get(install_id)) is not None
    )


def render_profiles(machines: frozenset[str]) -> str:
    if not machines:
        raise ValueError("configure at least one CrowdSec machine with CROWDSEC_MACHINES")
    machines_expr = "Alert.MachineID in " + json.dumps(sorted(machines))
    # Only Traefik alerts break here, after notifying the reporter. SSH alerts
    # must fall through this profile so the default remediation profiles keep
    # banning them; the audit profile below notifies the reporter on the way.
    scenarios = sorted(
        set(inventory()["traefik_scenarios"])
        | {name for name, rule in REPORT_RULES.items() if rule.evidence == "traefik-http"}
    )
    from_traefik = 'any(Alert.Events, {any(.Meta, {.Key == "ingress_request_protocol"})})'
    observe_filter = (
        f"{machines_expr} && (Alert.GetScenario() in {json.dumps(scenarios)} || {from_traefik})"
    )
    observe = _profile("ingress_abuse_traefik_observe", observe_filter, "break")
    # Other locally observed alerts reach the receiver for audit. Existing
    # profiles still decide whether to remediate those non-Traefik alerts.
    audit = _profile("ingress_abuse_audit", machines_expr, "continue")
    return observe + "---\n" + audit


def _profile(name: str, expression: str, on_success: str) -> str:
    return (
        f"name: {name}\n"
        f"filters:\n  - {json.dumps(expression)}\n"
        "decisions: []\nnotifications:\n  - ingress_abuse_reporter\n"
        f"on_success: {on_success}\n"
    )
