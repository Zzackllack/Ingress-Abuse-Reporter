import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "update_crowdsec_catalog", ROOT / "tools/update_crowdsec_catalog.py"
)
assert SPEC is not None and SPEC.loader is not None
CATALOG_TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CATALOG_TOOL)
REVISION = CATALOG_TOOL.REVISION
UNKNOWN = CATALOG_TOOL.UNKNOWN
build = CATALOG_TOOL.build
CATALOG = json.loads(
    (ROOT / "src/ingress_abuse_reporter/crowdsec_hub.json").read_text(encoding="utf-8")
)


def test_catalog_is_complete_and_pinned() -> None:
    assert set(CATALOG) == {
        "revision",
        "scenarios",
        "scenario_ids",
        "scenario_versions",
        "appsec_rules",
        "appsec_configs",
        "traefik_scenarios",
    }
    assert CATALOG["revision"] == REVISION
    assert len(CATALOG["scenarios"]) == 796
    assert len(CATALOG["scenario_ids"]) == 855
    assert CATALOG["scenario_versions"].keys() == CATALOG["scenarios"].keys()
    assert all(len(entry["digest"]) == 64 for entry in CATALOG["scenario_versions"].values())
    assert len(CATALOG["appsec_rules"]) == 246
    assert len(CATALOG["appsec_configs"]) == 29
    mapped_ids = {
        install_id
        for value in CATALOG["scenario_ids"].values()
        for install_id in (value if isinstance(value, list) else [value])
    }
    assert mapped_ids == set(CATALOG["scenarios"])
    assert (
        CATALOG["scenario_ids"]["crowdsecurity/http-sqli-probbing-detection"]
        == "crowdsecurity/http-sqli-probing"
    )
    assert (
        CATALOG["scenario_ids"]["crowdsecurity/http-xss-probbing"]
        == "crowdsecurity/http-xss-probing"
    )
    assert CATALOG["traefik_scenarios"] == sorted(set(CATALOG["traefik_scenarios"]))
    assert all(
        value
        for section in ("scenarios", "appsec_rules", "appsec_configs")
        for value in CATALOG[section].values()
    )
    assert UNKNOWN in CATALOG["appsec_rules"].values()


def test_builder_uses_metadata_families_and_nested_collection_closure() -> None:
    index = {
        "scenarios": {
            "owner/detect": {
                "path": "scenarios/owner/detect.yaml",
                "labels": {"behavior": "http:scan"},
                "version": "0.1",
                "versions": {"0.1": {"digest": "1" * 64}},
            },
            "owner/unclear": {
                "path": "scenarios/owner/unclear.yaml",
                "labels": None,
                "version": "0.2",
                "versions": {"0.2": {"digest": "2" * 64}},
            },
        },
        "appsec-rules": {
            "owner/rule": {"path": "appsec-rules/owner/rule.yaml", "labels": {"type": "exploit"}}
        },
        "appsec-configs": {
            "crowdsecurity/appsec-bot-challenge-exclude-api": {
                "path": "appsec-configs/crowdsecurity/appsec-bot-challenge-exclude-api.yaml"
            }
        },
        "collections": {
            "crowdsecurity/traefik": {"collections": ["owner/http"], "scenarios": []},
            "owner/http": {"collections": [], "scenarios": ["owner/detect"]},
        },
    }

    catalog = build(
        index,
        REVISION,
        previous={
            "revision": REVISION,
            "scenario_ids": {"owner/detect": "owner/detect", "owner/unclear": "owner/unclear"},
        },
    )

    assert catalog["scenarios"] == {"owner/detect": "http:scan", "owner/unclear": UNKNOWN}
    assert catalog["scenario_ids"] == {
        "owner/detect": "owner/detect",
        "owner/unclear": "owner/unclear",
    }
    assert catalog["appsec_rules"] == {"owner/rule": "exploit"}
    assert catalog["appsec_configs"] == {
        "crowdsecurity/appsec-bot-challenge-exclude-api": "bot-challenge/exclusion"
    }
    assert catalog["traefik_scenarios"] == ["owner/detect"]

    assert catalog["scenario_versions"]["owner/detect"] == {"version": "0.1", "digest": "1" * 64}
