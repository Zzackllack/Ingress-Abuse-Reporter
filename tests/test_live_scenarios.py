import pytest

from ingress_abuse_reporter.crowdsec_rules import REPORT_RULES
from ingress_abuse_reporter.live_scenarios import (
    DEFAULT_LIVE_SCENARIOS,
    GROUPS,
    resolve_live_scenarios,
)


def test_unset_value_keeps_the_conservative_default() -> None:
    assert resolve_live_scenarios(None) == DEFAULT_LIVE_SCENARIOS


def test_empty_value_keeps_every_alert_in_preview() -> None:
    assert resolve_live_scenarios("") == frozenset()
    assert resolve_live_scenarios("   ") == frozenset()


def test_all_expands_to_every_reviewed_rule() -> None:
    assert resolve_live_scenarios("all") == frozenset(REPORT_RULES)
    assert resolve_live_scenarios("ALL") == frozenset(REPORT_RULES)


def test_groups_expand_by_evidence_family() -> None:
    http = resolve_live_scenarios("http")
    ssh = resolve_live_scenarios("ssh")
    assert http | ssh == frozenset(REPORT_RULES)
    assert not http & ssh
    assert http <= frozenset(REPORT_RULES)
    assert GROUPS["ssh"] == ssh


def test_selectors_combine_with_exact_names() -> None:
    resolved = resolve_live_scenarios("ssh crowdsecurity/http-sensitive-files")
    assert resolved == GROUPS["ssh"] | {"crowdsecurity/http-sensitive-files"}
    assert resolve_live_scenarios("all all ssh") == frozenset(REPORT_RULES)


def test_unknown_cases_are_rejected_with_guidance() -> None:
    with pytest.raises(ValueError) as error:
        resolve_live_scenarios("crowdsecurity/http-sensitive-files crowdsecurity/http-probing")
    message = str(error.value)
    assert "crowdsecurity/http-probing" in message
    assert "all (39)" in message
    assert "http (" in message and "ssh (" in message


def test_selectors_never_reach_unreviewed_scenarios() -> None:
    # crowdsecurity/http-probing is a hub scenario but deliberately not reviewed.
    with pytest.raises(ValueError):
        resolve_live_scenarios("http crowdsecurity/http-probing")
