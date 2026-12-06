"""Resolve CROWDSEC_LIVE_SCENARIOS into exact runtime scenario names.

The variable accepts the reviewed scenario names, plus selectors that expand
to a group, so adding a case to the policy does not require editing the
environment of every deployment:

- ``all``  every scenario in REPORT_RULES
- ``http`` every reviewed scenario with Traefik HTTP evidence
- ``ssh``  every reviewed scenario with sshd evidence

Selectors stay inside the reviewed allowlist. A hub scenario that is not in
REPORT_RULES still never becomes reportable through a selector.
"""

from .crowdsec_rules import REPORT_RULES

DEFAULT_LIVE_SCENARIOS = frozenset(
    {
        "crowdsecurity/http-sensitive-files",
        "crowdsecurity/http-path-traversal-probing",
    }
)

SELECTOR = "all"
GROUPS: dict[str, frozenset[str]] = {
    "http": frozenset(
        name for name, rule in REPORT_RULES.items() if rule.evidence == "traefik-http"
    ),
    "ssh": frozenset(name for name, rule in REPORT_RULES.items() if rule.evidence == "sshd"),
}


def resolve_live_scenarios(raw: str | None) -> frozenset[str]:
    """Expand the environment value.

    ``None`` keeps the conservative default. An empty string selects nothing,
    which leaves every alert in preview.
    """
    if raw is None:
        return DEFAULT_LIVE_SCENARIOS
    selected: set[str] = set()
    unknown: list[str] = []
    for token in raw.split():
        keyword = token.lower()
        if keyword == SELECTOR:
            selected |= REPORT_RULES.keys()
        elif keyword in GROUPS:
            selected |= GROUPS[keyword]
        elif token in REPORT_RULES:
            selected.add(token)
        else:
            unknown.append(token)
    if unknown:
        allowed = ", ".join(f"{name} ({len(members)})" for name, members in GROUPS.items())
        raise ValueError(
            "CROWDSEC_LIVE_SCENARIOS has cases outside the verified report policy: "
            + ", ".join(unknown)
            + f". Use {SELECTOR} ({len(REPORT_RULES)}), {allowed}, "
            "or exact reviewed scenario names."
        )
    return frozenset(selected)
