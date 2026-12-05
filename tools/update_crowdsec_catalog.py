#!/usr/bin/env python3
"""Build the small runtime catalog from CrowdSec Hub metadata only.

No Hub rule/configuration file contents are read or copied. With --checkout,
the checkout must be at the pinned revision; --index supports a saved metadata
index when its revision is explicitly supplied.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

REVISION = "7f790e23f85e8d919d755d0ad6ef60a447d58006"
INDEX_SHA256 = "4e1df1cfbd4462f9979ece12d00cb8669df8086fe736ecbcb1a87528ba05f750"
INDEX_URL = f"https://raw.githubusercontent.com/crowdsecurity/hub/{REVISION}/.index.json"
ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "src/ingress_abuse_reporter/crowdsec_hub.json"
UNKNOWN = "other/unknown"


def load_metadata(args: argparse.Namespace) -> tuple[dict[str, Any], str, Path | None]:
    checkout = Path(args.checkout).resolve() if args.checkout else None
    if checkout:
        revision = subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True
        ).strip()
        if revision != REVISION:
            raise ValueError(f"checkout revision {revision} does not match pinned {REVISION}")
        index_path = checkout / ".index.json"
        index_bytes = index_path.read_bytes()
    elif args.index:
        if args.revision != REVISION:
            raise ValueError(f"--index requires --revision {REVISION}")
        index_bytes = Path(args.index).read_bytes()
        revision = REVISION
    else:
        with urllib.request.urlopen(INDEX_URL, timeout=30) as response:
            index_bytes = response.read()
        revision = REVISION
    digest = hashlib.sha256(index_bytes).hexdigest()
    if digest != INDEX_SHA256:
        raise ValueError(
            f"Hub index SHA-256 {digest} does not match pinned metadata {INDEX_SHA256}"
        )
    index = json.loads(index_bytes)
    if not isinstance(index, dict):
        raise TypeError("Hub index root must be an object")
    return index, revision, checkout


def scenario_family(entry: dict[str, Any]) -> str:
    labels = entry.get("labels")
    behavior = labels.get("behavior") if isinstance(labels, dict) else None
    return behavior if isinstance(behavior, str) and behavior.strip() else UNKNOWN


def appsec_rule_family(entry: dict[str, Any]) -> str:
    labels = entry.get("labels")
    if isinstance(labels, dict):
        kind = labels.get("type")
        if isinstance(kind, str) and kind.strip():
            return kind.lower()
        behavior = labels.get("behavior")
        if isinstance(behavior, str) and behavior.strip():
            return behavior
    return UNKNOWN


def appsec_config_family(identifier: str) -> str:
    name = identifier.rsplit("/", 1)[-1]
    if name.startswith("appsec-bot-challenge-detect-"):
        return "bot-challenge/detection"
    if name.startswith("appsec-bot-challenge-exclude-"):
        return "bot-challenge/exclusion"
    if name.startswith("appsec-bot-challenge-scoring"):
        return "bot-challenge/scoring"
    if name.startswith("appsec-bot-challenge-warn-"):
        return "bot-challenge/warning"
    if name in {"crs", "crs-4.31", "crs-inband", "crs-4.31-inband"}:
        return "crs/engine-configuration"
    if name.startswith("crs-exclusion-plugin-"):
        return "crs/application-exclusion"
    if name == "virtual-patching":
        return "virtual-patching/configuration"
    if name == "generic-rules":
        return "generic-rules/configuration"
    if name == "appsec-default":
        return "default/configuration"
    return UNKNOWN


def resolve_traefik(index: dict[str, Any]) -> list[str]:
    collections = index.get("collections", {})
    scenarios = index.get("scenarios", {})
    if "crowdsecurity/traefik" not in collections:
        raise ValueError("official crowdsecurity/traefik collection is missing")
    found: set[str] = set()
    pending = ["crowdsecurity/traefik"]
    visited: set[str] = set()
    while pending:
        collection_id = pending.pop()
        if collection_id in visited:
            continue
        visited.add(collection_id)
        item = collections.get(collection_id)
        if not isinstance(item, dict):
            raise TypeError(f"missing or invalid collection reference: {collection_id}")
        for scenario_id in item.get("scenarios", []):
            if scenario_id not in scenarios:
                raise ValueError(f"scenario reference missing from index: {scenario_id}")
            found.add(scenario_id)
        for child in item.get("collections", []):
            if child not in collections:
                raise ValueError(f"nested collection missing from index: {child}")
            pending.append(child)
    return sorted(found)


def runtime_scenario_names(
    items: dict[str, dict[str, Any]],
    checkout: Path | None,
    previous: dict[str, Any] | None = None,
) -> dict[str, str | list[str]]:
    """Map Hub YAML document names to install IDs, reading only anchored name lines."""
    names_by_path: dict[str, list[str]] = {}
    if checkout:
        paths = [entry["path"] for entry in items.values()]
        output = subprocess.check_output(
            ["rg", "--no-heading", "--line-number", "^name:", *paths],
            cwd=checkout,
            text=True,
        )
        for line in output.splitlines():
            path, _line_number, value = line.split(":", 2)
            name = value.partition(":")[2].strip().strip("\"'")
            if name:
                names_by_path.setdefault(path, []).append(name)
    elif previous and previous.get("revision") == REVISION:
        prior_mapping = previous.get("scenario_ids", {})
        mapped = {
            identifier
            for value in prior_mapping.values()
            for identifier in (value if isinstance(value, list) else [value])
        }
        if mapped != set(items):
            raise ValueError(
                "saved runtime-name metadata does not cover the current Hub scenario index"
            )
        return prior_mapping
    else:
        raise ValueError(
            "metadata-only input needs an existing pinned catalog with runtime-name metadata; use --checkout"
        )

    inverted: dict[str, set[str]] = {}
    for install_id, entry in items.items():
        document_names = names_by_path.get(entry["path"], [])
        if not document_names:
            raise ValueError(f"no anchored YAML name metadata found for {entry['path']}")
        for runtime_name in document_names:
            inverted.setdefault(runtime_name, set()).add(install_id)
    return {
        runtime_name: values.pop() if len(values) == 1 else sorted(values)
        for runtime_name, values in sorted(inverted.items())
    }


def validate_category(
    index: dict[str, Any], category: str, checkout: Path | None
) -> dict[str, dict[str, Any]]:
    items = index.get(category)
    if not isinstance(items, dict) or not items:
        raise ValueError(f"Hub index has no {category} mapping")
    paths: set[str] = set()
    for identifier, entry in items.items():
        if not isinstance(identifier, str) or not isinstance(entry, dict):
            raise TypeError(f"invalid {category} entry")
        path = entry.get("path")
        if not isinstance(path, str) or not path.startswith(category + "/"):
            raise ValueError(f"invalid {category} path for {identifier}")
        if path in paths:
            raise ValueError(f"duplicate Hub path: {path}")
        paths.add(path)
        if checkout and not (checkout / path).is_file():
            raise ValueError(f"metadata points to missing Hub file: {path}")
    if checkout:
        tree_paths = subprocess.check_output(
            ["git", "-C", str(checkout), "ls-tree", "-r", "--name-only", "HEAD", category],
            text=True,
        ).splitlines()
        files = {path for path in tree_paths if path.endswith((".yaml", ".yml"))}
        if files != paths:
            raise ValueError(
                f"{category} index/tree mismatch: {len(paths - files)} missing tree entries, "
                f"{len(files - paths)} unindexed tree files"
            )
    return items


def build(
    index: dict[str, Any],
    revision: str,
    checkout: Path | None = None,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    scenario_items = validate_category(index, "scenarios", checkout)
    rule_items = validate_category(index, "appsec-rules", checkout)
    config_items = validate_category(index, "appsec-configs", checkout)
    scenario_ids = runtime_scenario_names(scenario_items, checkout, previous)
    traefik_install_ids = resolve_traefik(index)
    runtime_traefik_ids = sorted(
        runtime_name
        for runtime_name, install_ids in scenario_ids.items()
        if any(
            install_id in traefik_install_ids
            for install_id in (install_ids if isinstance(install_ids, list) else [install_ids])
        )
    )
    return {
        "revision": revision,
        "scenarios": {key: scenario_family(value) for key, value in sorted(scenario_items.items())},
        "scenario_ids": dict(sorted(scenario_ids.items())),
        "scenario_versions": {
            key: {"version": item["version"], "digest": item["versions"][item["version"]]["digest"]}
            for key, item in sorted(scenario_items.items())
        },
        "appsec_rules": {
            key: appsec_rule_family(value) for key, value in sorted(rule_items.items())
        },
        "appsec_configs": {key: appsec_config_family(key) for key in sorted(config_items)},
        "traefik_scenarios": runtime_traefik_ids,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--checkout", help="local Hub git checkout at the pinned revision")
    source.add_argument("--index", help="saved .index.json metadata (no rule files read)")
    parser.add_argument("--revision", help="required pinned revision when using --index")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    index, revision, checkout = load_metadata(args)
    previous = None
    if args.output.is_file():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
    catalog = build(index, revision, checkout, previous)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        f"wrote {args.output}: {len(catalog['scenarios'])} scenarios, "
        f"{len(catalog['appsec_rules'])} AppSec rules, {len(catalog['appsec_configs'])} configs, "
        f"{len(catalog['traefik_scenarios'])} Traefik scenarios"
    )


if __name__ == "__main__":
    main()
