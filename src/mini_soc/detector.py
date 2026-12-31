from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import timedelta
from typing import Any

from mini_soc.config import Settings
from mini_soc.models import (
    CorrelatedIncident,
    NormalizedAlert,
    Severity,
    TelemetryEvent,
    TelemetrySource,
    utc_now,
)

SCANNER_UA_RE = re.compile(r"(nuclei|nikto|sqlmap|masscan|gobuster|ffuf|nmap)", re.IGNORECASE)
REVERSE_SHELL_RE = re.compile(
    r"(bash\s+-i|/dev/tcp/|nc\s+-e|python3?\s+-c\s+.*socket|base64\s+-d\s*\|\s*(ba)?sh|"
    r"powershell.*-enc(odedcommand)?)",
    re.IGNORECASE,
)
CRED_DUMP_RE = re.compile(
    r"(/etc/shadow|cred_shadow_access|lsass\.exe|mimikatz|procdump.*lsass|comsvcs\.dll)",
    re.IGNORECASE,
)
CRON_PERSIST_RE = re.compile(
    r"(/etc/crontab|/etc/cron\.d/|/var/spool/cron/|persist_cron|crontab\s+-e)",
    re.IGNORECASE,
)
HONEYTOKEN_URI_RE = re.compile(
    r"(\.env\.bak|/api/v1/internal/canary|/admin/debug-secrets)",
    re.IGNORECASE,
)

BENIGN_DNS_SUFFIXES = (".microsoft.com", ".windowsupdate.com", ".local", ".corp.internal")
BENIGN_CRON_ACTORS = {"root-maintenance", "systemd-timer", "ansible-bot"}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class DetectionEngine:
    """Evaluates telemetry against MITRE-mapped SIEM/IDS rules and correlates kill chains."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._ssh_failures: dict[str, list[Any]] = defaultdict(list)
        self._alerts_by_ip: dict[str, list[NormalizedAlert]] = defaultdict(list)

    def evaluate_event(self, event: TelemetryEvent) -> NormalizedAlert | None:
        """Evaluate a raw telemetry event and return a NormalizedAlert if a rule fires."""
        # False-Positive suppression: authorized internal scanner
        if event.src_ip and event.src_ip in self.settings.authorized_scanner_set:
            return None

        alert: NormalizedAlert | None = None

        if event.event_type == "http_request":
            alert = self._check_http(event)
        elif event.event_type == "dns_query":
            alert = self._check_dns(event)
        elif event.event_type == "ssh_auth_failure":
            alert = self._check_ssh_bruteforce(event)
        elif event.event_type in {"process_exec", "auditd_exec", "sysmon_process_create"}:
            alert = self._check_process_exec(event)
        elif event.event_type in {"file_access", "sysmon_process_access"}:
            alert = self._check_credential_or_persistence(event)
        elif event.event_type == "honeytoken_triggered":
            alert = self._check_honeytoken(event)

        if alert is not None:
            detected = utc_now()
            alert.detected_at = detected
            delta_ms = max(0.0, (detected - event.timestamp).total_seconds() * 1000.0)
            alert.latency_ms = round(delta_ms, 3)

        return alert

    def _check_http(self, event: TelemetryEvent) -> NormalizedAlert | None:
        uri = str(event.payload.get("uri", ""))
        user_agent = str(event.payload.get("user_agent", ""))

        if HONEYTOKEN_URI_RE.search(uri):
            return NormalizedAlert(
                rule_id="900005",
                rule_name="MINI-SOC HONEYTOKEN Decoy Admin/Env Canary Accessed",
                source=TelemetrySource.SURICATA,
                severity=Severity.CRITICAL,
                mitre_tactic="Credential Access",
                mitre_techniques=["T1552.001"],
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                hostname=event.hostname,
                summary=f"Decoy canary URI '{uri}' accessed by {event.src_ip}",
                event_time=event.timestamp,
                raw_event=event.model_dump(mode="json"),
            )

        if SCANNER_UA_RE.search(user_agent):
            return NormalizedAlert(
                rule_id="900001",
                rule_name="MINI-SOC RECON Automated Vulnerability Scanner Detected",
                source=TelemetrySource.SURICATA,
                severity=Severity.MEDIUM,
                mitre_tactic="Reconnaissance",
                mitre_techniques=["T1595.002"],
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                hostname=event.hostname,
                summary=f"Automated scanner '{user_agent}' probed '{uri}' from {event.src_ip}",
                event_time=event.timestamp,
                raw_event=event.model_dump(mode="json"),
            )
        return None

    def _check_dns(self, event: TelemetryEvent) -> NormalizedAlert | None:
        query = str(event.payload.get("query", "")).lower().strip(".")
        if not query or any(query.endswith(suffix) for suffix in BENIGN_DNS_SUFFIXES):
            return None

        labels = query.split(".")
        subdomain = labels[0] if labels else ""
        entropy = shannon_entropy(subdomain)
        if len(subdomain) >= 36 and entropy >= 3.5:
            return NormalizedAlert(
                rule_id="900003",
                rule_name="MINI-SOC C2 Potential DNS Tunneling Long Subdomain Query",
                source=TelemetrySource.SURICATA,
                severity=Severity.HIGH,
                mitre_tactic="Command and Control",
                mitre_techniques=["T1071.004"],
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                hostname=event.hostname,
                summary=(
                    f"High-entropy DNS label (len={len(subdomain)}, H={entropy:.2f}) "
                    f"for query '{query}'"
                ),
                event_time=event.timestamp,
                raw_event=event.model_dump(mode="json"),
            )
        return None

    def _check_ssh_bruteforce(self, event: TelemetryEvent) -> NormalizedAlert | None:
        src = event.src_ip or "unknown"
        window_start = event.timestamp - timedelta(seconds=60)
        attempts = [ts for ts in self._ssh_failures[src] if ts >= window_start]
        attempts.append(event.timestamp)
        self._ssh_failures[src] = attempts

        if len(attempts) >= 5:
            # Reset counter after firing so subsequent bursts re-trigger cleanly
            self._ssh_failures[src] = []
            return NormalizedAlert(
                rule_id="100101",
                rule_name="Mini-SOC: SSH Brute-Force Attack Detected",
                source=TelemetrySource.WAZUH,
                severity=Severity.HIGH,
                mitre_tactic="Credential Access",
                mitre_techniques=["T1110.001"],
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                hostname=event.hostname,
                username=event.username,
                summary=(
                    f"5+ SSH auth failures within 60s from {src} "
                    f"targeting user '{event.username}'"
                ),
                event_time=event.timestamp,
                raw_event=event.model_dump(mode="json"),
            )
        return None

    def _check_process_exec(self, event: TelemetryEvent) -> NormalizedAlert | None:
        cmd = event.command_line or str(event.payload.get("command_line", ""))
        if REVERSE_SHELL_RE.search(cmd):
            return NormalizedAlert(
                rule_id="100102",
                rule_name="Mini-SOC: Suspicious Reverse Shell or Encoded Command Execution",
                source=event.source,
                severity=Severity.CRITICAL,
                mitre_tactic="Execution",
                mitre_techniques=["T1059.004"],
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                hostname=event.hostname,
                username=event.username,
                summary=f"Suspicious command executed on {event.hostname}: {cmd[:120]}",
                event_time=event.timestamp,
                raw_event=event.model_dump(mode="json"),
            )
        if CRED_DUMP_RE.search(cmd):
            return self._build_cred_dump_alert(event, cmd)
        if CRON_PERSIST_RE.search(cmd):
            return self._build_cron_alert(event, cmd)
        return None

    def _check_credential_or_persistence(self, event: TelemetryEvent) -> NormalizedAlert | None:
        target = " ".join(
            [
                str(event.payload.get("path", "")),
                str(event.payload.get("target_image", "")),
                str(event.payload.get("audit_key", "")),
                event.command_line or "",
            ]
        )
        if CRED_DUMP_RE.search(target):
            return self._build_cred_dump_alert(event, target)
        if CRON_PERSIST_RE.search(target):
            return self._build_cron_alert(event, target)
        return None

    def _build_cred_dump_alert(self, event: TelemetryEvent, detail: str) -> NormalizedAlert:
        is_windows = event.source == TelemetrySource.SYSMON or "lsass" in detail.lower()
        techniques = ["T1003.001"] if is_windows else ["T1003.008"]
        return NormalizedAlert(
            rule_id="100103",
            rule_name="Mini-SOC: Credential Dumping Attempt Detected",
            source=event.source,
            severity=Severity.CRITICAL,
            mitre_tactic="Credential Access",
            mitre_techniques=techniques,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            hostname=event.hostname,
            username=event.username,
            summary=(
                f"Credential access on {event.hostname} by '{event.username}': "
                f"{detail.strip()[:100]}"
            ),
            event_time=event.timestamp,
            raw_event=event.model_dump(mode="json"),
        )

    def _build_cron_alert(self, event: TelemetryEvent, detail: str) -> NormalizedAlert | None:
        # False-Positive suppression: known automation accounts performing routine cron updates
        if event.username in BENIGN_CRON_ACTORS:
            return None
        return NormalizedAlert(
            rule_id="100104",
            rule_name="Mini-SOC: Scheduled Task / Cron Persistence Modification",
            source=event.source,
            severity=Severity.HIGH,
            mitre_tactic="Persistence",
            mitre_techniques=["T1053.003"],
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            hostname=event.hostname,
            username=event.username,
            summary=(
                f"Cron persistence modified on {event.hostname} by '{event.username}': "
                f"{detail.strip()[:100]}"
            ),
            event_time=event.timestamp,
            raw_event=event.model_dump(mode="json"),
        )

    def _check_honeytoken(self, event: TelemetryEvent) -> NormalizedAlert:
        token_id = str(event.payload.get("token_id", "unknown-canary"))
        return NormalizedAlert(
            rule_id="100105",
            rule_name="Mini-SOC: Honeytoken Canary Triggered",
            source=TelemetrySource.HONEYTOKEN,
            severity=Severity.CRITICAL,
            mitre_tactic="Credential Access",
            mitre_techniques=["T1552.001"],
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            hostname=event.hostname,
            username=event.username,
            summary=f"Honeytoken '{token_id}' accessed by {event.src_ip}",
            event_time=event.timestamp,
            raw_event=event.model_dump(mode="json"),
        )

    def correlate(self, alert: NormalizedAlert) -> CorrelatedIncident | None:
        """Correlate multi-stage attacks from the same source IP across distinct MITRE tactics."""
        if not alert.src_ip:
            return None

        history = self._alerts_by_ip[alert.src_ip]
        history.append(alert)

        distinct_tactics = sorted({a.mitre_tactic for a in history})
        distinct_techniques = sorted({t for a in history for t in a.mitre_techniques})

        if len(distinct_tactics) >= 2:
            first_event_time = min(a.event_time for a in history)
            now = utc_now()
            mttd_ms = round(max(0.0, (now - first_event_time).total_seconds() * 1000.0), 3)
            return CorrelatedIncident(
                title=(
                    f"Multi-Stage Intrusion from {alert.src_ip} "
                    f"({' -> '.join(distinct_tactics)})"
                ),
                attacker_ip=alert.src_ip,
                severity=Severity.CRITICAL,
                status="open",
                mitre_tactics=distinct_tactics,
                mitre_techniques=distinct_techniques,
                alert_ids=[a.alert_id for a in history],
                first_event_time=first_event_time,
                created_at=now,
                mttd_ms=mttd_ms,
            )
        return None


def normalize_wazuh_webhook(payload: dict[str, Any]) -> NormalizedAlert:
    """Normalize a raw Wazuh Manager JSON alert webhook into NormalizedAlert."""
    rule = payload.get("rule", {})
    level = int(rule.get("level", 5))
    if level >= 12:
        severity = Severity.CRITICAL
    elif level >= 9:
        severity = Severity.HIGH
    elif level >= 6:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW

    mitre = rule.get("mitre", {})
    techniques = list(mitre.get("id", [])) if isinstance(mitre.get("id"), list) else []
    tactics = list(mitre.get("tactic", [])) if isinstance(mitre.get("tactic"), list) else []
    data = payload.get("data", {})
    agent = payload.get("agent", {})

    now = utc_now()
    return NormalizedAlert(
        rule_id=str(rule.get("id", "wazuh-unknown")),
        rule_name=str(rule.get("description", "Wazuh Alert")),
        source=TelemetrySource.WAZUH,
        severity=severity,
        mitre_tactic=tactics[0] if tactics else "Unknown",
        mitre_techniques=techniques,
        src_ip=data.get("srcip") or data.get("src_ip"),
        dst_ip=data.get("dstip") or data.get("dst_ip"),
        hostname=str(agent.get("name", "wazuh-agent")),
        username=data.get("dstuser") or data.get("srcuser"),
        summary=str(payload.get("full_log") or rule.get("description", "Wazuh Alert")),
        event_time=now,
        detected_at=now,
        latency_ms=0.0,
        raw_event=payload,
    )


def normalize_suricata_eve(payload: dict[str, Any]) -> NormalizedAlert:
    """Normalize a Suricata EVE JSON alert event into NormalizedAlert."""
    alert_obj = payload.get("alert", {})
    sev_num = int(alert_obj.get("severity", 3))
    severity = {1: Severity.CRITICAL, 2: Severity.HIGH, 3: Severity.MEDIUM}.get(
        sev_num, Severity.LOW
    )
    meta = alert_obj.get("metadata", {})
    techniques = meta.get("mitre_technique_id", [])
    if isinstance(techniques, str):
        techniques = [techniques]

    now = utc_now()
    return NormalizedAlert(
        rule_id=str(alert_obj.get("signature_id", "suricata-unknown")),
        rule_name=str(alert_obj.get("signature", "Suricata IDS Alert")),
        source=TelemetrySource.SURICATA,
        severity=severity,
        mitre_tactic=str(alert_obj.get("category", "Network Intrusion")),
        mitre_techniques=list(techniques),
        src_ip=payload.get("src_ip"),
        dst_ip=payload.get("dest_ip"),
        hostname=str(payload.get("host", "suricata-sensor")),
        summary=str(alert_obj.get("signature", "Suricata IDS Alert")),
        event_time=now,
        detected_at=now,
        latency_ms=0.0,
        raw_event=payload,
    )
