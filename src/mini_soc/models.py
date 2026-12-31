from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class TelemetrySource(StrEnum):
    WAZUH = "wazuh"
    SURICATA = "suricata"
    AUDITD = "auditd"
    SYSMON = "sysmon"
    HONEYTOKEN = "honeytoken"


class TelemetryEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"evt-{uuid4().hex[:10]}")
    source: TelemetrySource
    event_type: str
    timestamp: datetime = Field(default_factory=utc_now)
    hostname: str = "lab-endpoint-01"
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    username: str | None = None
    process: str | None = None
    command_line: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class ThreatIntelEnrichment(BaseModel):
    ip: str
    vt_malicious: int = 0
    vt_suspicious: int = 0
    abuseipdb_score: int = 0
    country: str = "UNKNOWN"
    asn: str = "AS0 Unknown"
    reputation: str = "unknown"
    provider_mode: str = "offline_intel"
    tags: list[str] = Field(default_factory=list)


class ContainmentAction(BaseModel):
    action_id: str = Field(default_factory=lambda: f"act-{uuid4().hex[:8]}")
    action_type: str  # block_ip, disable_account, isolate_host, create_case
    target: str
    status: str  # executed, skipped_allowlist, dry_run
    reason: str
    executed_at: datetime = Field(default_factory=utc_now)


class NormalizedAlert(BaseModel):
    alert_id: str = Field(default_factory=lambda: f"alt-{uuid4().hex[:10]}")
    rule_id: str
    rule_name: str
    source: TelemetrySource
    severity: Severity
    mitre_tactic: str
    mitre_techniques: list[str] = Field(default_factory=list)
    src_ip: str | None = None
    dst_ip: str | None = None
    hostname: str = "lab-endpoint-01"
    username: str | None = None
    summary: str
    event_time: datetime
    detected_at: datetime = Field(default_factory=utc_now)
    latency_ms: float = 0.0
    enrichment: ThreatIntelEnrichment | None = None
    containment_actions: list[ContainmentAction] = Field(default_factory=list)
    raw_event: dict[str, Any] = Field(default_factory=dict)


class CorrelatedIncident(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"inc-{uuid4().hex[:8]}")
    title: str
    attacker_ip: str
    severity: Severity = Severity.CRITICAL
    status: str = "contained"
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    containment_actions: list[ContainmentAction] = Field(default_factory=list)
    first_event_time: datetime
    created_at: datetime = Field(default_factory=utc_now)
    contained_at: datetime | None = None
    mttd_ms: float = 0.0
    mttc_ms: float = 0.0


class BlockIpRequest(BaseModel):
    ip: str
    reason: str = "Manual SOC containment"
    alert_id: str | None = None
