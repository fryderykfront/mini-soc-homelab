from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class ConfigCheckResult:
    path: str
    kind: str
    ok: bool
    detail: str


def validate_all_configs(root: Path = Path(".")) -> list[ConfigCheckResult]:
    """Validate XML, YAML, JSON, Suricata, and auditd lab configs."""
    results: list[ConfigCheckResult] = []

    xml_files = [
        ("configs/siem/wazuh/rules/local_rules.xml", "wazuh_rules"),
        ("configs/siem/wazuh/decoders/local_decoder.xml", "wazuh_decoders"),
        ("configs/siem/wazuh/ossec-soar-integration.xml", "wazuh_integration"),
        ("configs/telemetry/sysmon/sysmon-config.xml", "sysmon_config"),
    ]
    for rel, kind in xml_files:
        path = root / rel
        if not path.exists():
            results.append(ConfigCheckResult(rel, kind, False, "File missing"))
            continue
        try:
            raw = path.read_text(encoding="utf-8")
            # Wazuh decoders/rules can have multiple top-level elements; wrap for strict XML check
            wrapped = f"<root>{raw}</root>" if kind == "wazuh_decoders" else raw
            ET.fromstring(wrapped)
            results.append(ConfigCheckResult(rel, kind, True, "Valid XML"))
        except ET.ParseError as exc:
            results.append(ConfigCheckResult(rel, kind, False, f"XML error: {exc}"))

    yaml_files = [
        ("configs/ids/suricata/suricata.yaml", "suricata_yaml"),
        ("docker-compose.yml", "docker_compose"),
    ]
    for rel, kind in yaml_files:
        path = root / rel
        if not path.exists():
            results.append(ConfigCheckResult(rel, kind, False, "File missing"))
            continue
        try:
            text = path.read_text(encoding="utf-8")
            # Strip YAML 1.1 directive if PyYAML raises on %YAML 1.1
            cleaned = "\n".join(
                line for line in text.splitlines() if not line.strip().startswith("%YAML")
            )
            data = yaml.safe_load(cleaned)
            if not isinstance(data, dict):
                results.append(ConfigCheckResult(rel, kind, False, "Expected top-level mapping"))
            else:
                results.append(ConfigCheckResult(rel, kind, True, "Valid YAML"))
        except yaml.YAMLError as exc:
            results.append(ConfigCheckResult(rel, kind, False, f"YAML error: {exc}"))

    json_files = [
        ("configs/soar/n8n/mini-soc-soar-workflow.json", "n8n_workflow"),
    ]
    for rel, kind in json_files:
        path = root / rel
        if not path.exists():
            results.append(ConfigCheckResult(rel, kind, False, "File missing"))
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            nodes = data.get("nodes", [])
            results.append(
                ConfigCheckResult(rel, kind, bool(nodes), f"Valid JSON ({len(nodes)} nodes)")
            )
        except json.JSONDecodeError as exc:
            results.append(ConfigCheckResult(rel, kind, False, f"JSON error: {exc}"))

    # Suricata rules basic syntax validation
    suricata_rules = root / "configs/ids/suricata/rules/local.rules"
    if suricata_rules.exists():
        lines = [
            ln.strip()
            for ln in suricata_rules.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        bad = [ln for ln in lines if not ln.startswith("alert ") or "sid:" not in ln]
        results.append(
            ConfigCheckResult(
                "configs/ids/suricata/rules/local.rules",
                "suricata_rules",
                len(lines) > 0 and not bad,
                f"{len(lines)} rules valid" if not bad else f"{len(bad)} malformed rules",
            )
        )
    else:
        results.append(
            ConfigCheckResult(
                "configs/ids/suricata/rules/local.rules", "suricata_rules", False, "File missing"
            )
        )

    # auditd rules basic validation
    auditd_rules = root / "configs/telemetry/auditd/mini-soc.rules"
    if auditd_rules.exists():
        lines = [
            ln.strip()
            for ln in auditd_rules.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        has_keys = any("-k " in ln for ln in lines)
        results.append(
            ConfigCheckResult(
                "configs/telemetry/auditd/mini-soc.rules",
                "auditd_rules",
                len(lines) > 0 and has_keys,
                f"{len(lines)} auditd directives",
            )
        )
    else:
        results.append(
            ConfigCheckResult(
                "configs/telemetry/auditd/mini-soc.rules", "auditd_rules", False, "File missing"
            )
        )

    return results
