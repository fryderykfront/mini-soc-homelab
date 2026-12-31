from __future__ import annotations

from typing import Any

from fastapi import FastAPI

from mini_soc.config import Settings
from mini_soc.detector import normalize_suricata_eve, normalize_wazuh_webhook
from mini_soc.models import BlockIpRequest, TelemetryEvent
from mini_soc.playbooks import MiniSocPipeline


def create_app(settings: Settings | None = None) -> FastAPI:
    pipeline = MiniSocPipeline(settings=settings)
    app = FastAPI(
        title="Mini-SOC Home Lab SOAR Engine",
        version="0.1.0",
        description=(
            "SIEM + IDS + SOAR alert ingestion, enrichment, correlation, and containment API."
        ),
    )
    app.state.pipeline = pipeline

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "stats": pipeline.store.get_stats()}

    @app.post("/webhooks/telemetry")
    def ingest_telemetry(event: TelemetryEvent) -> dict[str, Any]:
        alert, incident = pipeline.ingest_event(event)
        return {
            "detected": alert is not None,
            "alert": alert.model_dump(mode="json") if alert else None,
            "incident": incident.model_dump(mode="json") if incident else None,
        }

    @app.post("/webhooks/wazuh")
    def ingest_wazuh(payload: dict[str, Any]) -> dict[str, Any]:
        alert = normalize_wazuh_webhook(payload)
        enriched, incident = pipeline.ingest_alert(alert)
        return {
            "alert": enriched.model_dump(mode="json"),
            "incident": incident.model_dump(mode="json") if incident else None,
        }

    @app.post("/webhooks/suricata")
    def ingest_suricata(payload: dict[str, Any]) -> dict[str, Any]:
        alert = normalize_suricata_eve(payload)
        enriched, incident = pipeline.ingest_alert(alert)
        return {
            "alert": enriched.model_dump(mode="json"),
            "incident": incident.model_dump(mode="json") if incident else None,
        }

    @app.post("/webhooks/sink")
    def notification_sink(payload: dict[str, Any]) -> dict[str, Any]:
        return {"received": True, "keys": list(payload.keys())}

    @app.get("/alerts")
    def list_alerts(limit: int = 100) -> list[dict[str, Any]]:
        return [a.model_dump(mode="json") for a in pipeline.store.list_alerts(limit=limit)]

    @app.get("/incidents")
    def list_incidents(limit: int = 50) -> list[dict[str, Any]]:
        return [i.model_dump(mode="json") for i in pipeline.store.list_incidents(limit=limit)]

    @app.post("/containment/block-ip")
    def containment_block_ip(req: BlockIpRequest) -> dict[str, Any]:
        action = pipeline.soar.block_ip(req.ip, req.reason)
        return action.model_dump(mode="json")

    @app.get("/containment/blocklist")
    def get_blocklist() -> list[dict[str, str]]:
        return pipeline.store.list_blocked_ips()

    @app.get("/containment/disabled-accounts")
    def get_disabled_accounts() -> list[dict[str, str]]:
        return pipeline.store.list_disabled_accounts()

    @app.get("/containment/isolated-hosts")
    def get_isolated_hosts() -> list[dict[str, str]]:
        return pipeline.store.list_isolated_hosts()

    @app.get("/metrics")
    def metrics() -> dict[str, Any]:
        alerts = pipeline.store.list_alerts(limit=500)
        latencies = [a.latency_ms for a in alerts]
        avg_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0
        return {
            "counts": pipeline.store.get_stats(),
            "avg_alert_latency_ms": avg_latency,
        }

    return app
