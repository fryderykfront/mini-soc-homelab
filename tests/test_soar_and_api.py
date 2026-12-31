from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from mini_soc.api import create_app
from mini_soc.config import Settings
from mini_soc.config_validator import validate_all_configs
from mini_soc.playbooks import MiniSocPipeline


def test_allowlist_protects_gateway_and_root_account(tmp_path: Path) -> None:
    settings = Settings(db_path=tmp_path / "soc.db")
    pipeline = MiniSocPipeline(settings=settings)

    ip_action = pipeline.soar.block_ip("127.0.0.1", "Test block")
    assert ip_action.status == "skipped_allowlist"
    assert pipeline.store.list_blocked_ips() == []

    acct_action = pipeline.soar.disable_account("root", "app-srv-01", "Test disable")
    assert acct_action.status == "skipped_allowlist"
    assert pipeline.store.list_disabled_accounts() == []


def test_api_webhooks_and_containment_flow(tmp_path: Path) -> None:
    settings = Settings(db_path=tmp_path / "api_soc.db")
    client = TestClient(create_app(settings))

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # 1. Ingest Wazuh JSON webhook
    wazuh_payload = {
        "rule": {
            "id": "100103",
            "level": 13,
            "description": "Mini-SOC: Credential dumping attempt detected",
            "mitre": {"id": ["T1003.008"], "tactic": ["Credential Access"]},
        },
        "agent": {"name": "app-srv-01"},
        "data": {"srcip": "198.51.100.42", "dstuser": "dev_operator"},
        "full_log": "auditd cred_shadow_access /etc/shadow",
    }
    resp = client.post("/webhooks/wazuh", json=wazuh_payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["alert"]["enrichment"]["reputation"] == "malicious"
    assert any(a["action_type"] == "block_ip" for a in body["alert"]["containment_actions"])
    assert any(a["action_type"] == "disable_account" for a in body["alert"]["containment_actions"])

    # 2. Ingest Suricata EVE JSON webhook from same IP -> triggers correlated incident
    suricata_payload = {
        "src_ip": "198.51.100.42",
        "dest_ip": "10.10.0.25",
        "host": "suricata-sensor-01",
        "alert": {
            "signature_id": 900003,
            "signature": "MINI-SOC C2 Potential DNS Tunneling",
            "category": "Command and Control",
            "severity": 2,
            "metadata": {"mitre_technique_id": ["T1071.004"]},
        },
    }
    resp2 = client.post("/webhooks/suricata", json=suricata_payload)
    assert resp2.status_code == 200
    assert resp2.json()["incident"] is not None

    # 3. Verify containment state endpoints
    assert len(client.get("/containment/blocklist").json()) == 1
    assert len(client.get("/containment/disabled-accounts").json()) == 1
    assert len(client.get("/incidents").json()) >= 1
    assert client.get("/metrics").json()["counts"]["alerts"] == 2


def test_all_lab_configs_are_valid() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    results = validate_all_configs(repo_root)
    assert len(results) == 9
    failed = [r for r in results if not r.ok]
    assert not failed, f"Invalid configs: {failed}"
