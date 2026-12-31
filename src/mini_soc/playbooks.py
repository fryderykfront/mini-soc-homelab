from __future__ import annotations

import httpx

from mini_soc.config import Settings
from mini_soc.detector import DetectionEngine
from mini_soc.enrichment import ThreatIntelEnricher
from mini_soc.models import (
    SEVERITY_RANK,
    ContainmentAction,
    CorrelatedIncident,
    NormalizedAlert,
    Severity,
    TelemetryEvent,
    utc_now,
)
from mini_soc.storage import SocStore

PROTECTED_ACCOUNTS = {"root", "Administrator", "SYSTEM", "socadmin"}


class SoarPlaybookEngine:
    """Executes automated SOAR enrichment and active containment playbooks."""

    def __init__(
        self,
        settings: Settings,
        store: SocStore,
        enricher: ThreatIntelEnricher,
    ) -> None:
        self.settings = settings
        self.store = store
        self.enricher = enricher

    def block_ip(self, ip: str, reason: str) -> ContainmentAction:
        if ip in self.settings.allowlist_ip_set:
            action = ContainmentAction(
                action_type="block_ip",
                target=ip,
                status="skipped_allowlist",
                reason=f"IP is in SOC safety allowlist ({reason})",
            )
            self.store.log_containment(action)
            return action

        self.store.add_blocked_ip(ip, reason)
        action = ContainmentAction(
            action_type="block_ip",
            target=ip,
            status="executed",
            reason=reason,
        )
        self.store.log_containment(action)
        return action

    def disable_account(self, username: str, hostname: str, reason: str) -> ContainmentAction:
        if username in PROTECTED_ACCOUNTS:
            action = ContainmentAction(
                action_type="disable_account",
                target=f"{username}@{hostname}",
                status="skipped_allowlist",
                reason=f"Protected system account not auto-disabled ({reason})",
            )
            self.store.log_containment(action)
            return action

        self.store.disable_account(username, hostname, reason)
        action = ContainmentAction(
            action_type="disable_account",
            target=f"{username}@{hostname}",
            status="executed",
            reason=reason,
        )
        self.store.log_containment(action)
        return action

    def isolate_host(self, hostname: str, reason: str) -> ContainmentAction:
        self.store.isolate_host(hostname, reason)
        action = ContainmentAction(
            action_type="isolate_host",
            target=hostname,
            status="executed",
            reason=reason,
        )
        self.store.log_containment(action)
        return action

    def process_alert(
        self,
        alert: NormalizedAlert,
        incident: CorrelatedIncident | None = None,
    ) -> tuple[NormalizedAlert, CorrelatedIncident | None]:
        """Enrich alert with threat intel, run containment playbooks, and persist state."""
        if alert.src_ip:
            alert.enrichment = self.enricher.enrich_ip(alert.src_ip)
            # Elevate severity if threat intel confirms malicious reputation
            if (
                alert.enrichment.reputation == "malicious"
                and alert.severity == Severity.MEDIUM
            ):
                alert.severity = Severity.HIGH

        actions: list[ContainmentAction] = []

        # Playbook 1: Active IP block on HIGH/CRITICAL alerts or AbuseIPDB >= 70
        should_block_ip = bool(alert.src_ip) and (
            SEVERITY_RANK[alert.severity] >= SEVERITY_RANK[Severity.HIGH]
            or (alert.enrichment is not None and alert.enrichment.abuseipdb_score >= 70)
        )
        if should_block_ip and alert.src_ip:
            actions.append(
                self.block_ip(
                    alert.src_ip,
                    f"SOAR auto-block: {alert.rule_name} ({','.join(alert.mitre_techniques)})",
                )
            )

        # Playbook 2: Disable compromised non-system account on credential access / brute-force
        cred_techniques = {"T1003.001", "T1003.008", "T1110.001"}
        if alert.username and any(t in cred_techniques for t in alert.mitre_techniques):
            actions.append(
                self.disable_account(
                    alert.username,
                    alert.hostname,
                    f"SOAR account containment for {alert.rule_name}",
                )
            )

        # Playbook 3: Create SOC incident ticket for HIGH/CRITICAL alerts
        if SEVERITY_RANK[alert.severity] >= SEVERITY_RANK[Severity.HIGH]:
            case_action = ContainmentAction(
                action_type="create_case",
                target=alert.alert_id,
                status="executed",
                reason=f"Opened SOC triage case for {alert.severity.value.upper()} alert",
            )
            self.store.log_containment(case_action)
            actions.append(case_action)

        alert.containment_actions = actions
        self.store.save_alert(alert)

        # Playbook 4: Multi-stage correlated incident escalation & host isolation
        if incident is not None:
            inc_actions = list(actions)
            if (
                "Execution" in incident.mitre_tactics
                and "Credential Access" in incident.mitre_tactics
            ):
                inc_actions.append(
                    self.isolate_host(
                        alert.hostname,
                        f"Multi-stage kill chain detected ({', '.join(incident.mitre_techniques)})",
                    )
                )
            incident.containment_actions = inc_actions
            incident.contained_at = utc_now()
            incident.status = "contained"
            delta = incident.contained_at - incident.first_event_time
            incident.mttc_ms = round(max(0.0, delta.total_seconds() * 1000.0), 3)
            self.store.save_incident(incident)

        self._forward_webhook_best_effort(alert)
        return alert, incident

    def _forward_webhook_best_effort(self, alert: NormalizedAlert) -> None:
        if not self.settings.alert_webhook_url:
            return
        try:
            with httpx.Client(timeout=2.0) as client:
                client.post(self.settings.alert_webhook_url, json=alert.model_dump(mode="json"))
        except httpx.HTTPError:
            # Never fail local containment if external notification sink is unreachable
            return


class MiniSocPipeline:
    """End-to-end Mini-SOC pipeline: Telemetry -> Detection -> SOAR Enrichment & Containment."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()
        self.store = SocStore(self.settings.db_path)
        self.detector = DetectionEngine(self.settings)
        self.enricher = ThreatIntelEnricher(self.settings)
        self.soar = SoarPlaybookEngine(self.settings, self.store, self.enricher)

    def ingest_event(
        self, event: TelemetryEvent
    ) -> tuple[NormalizedAlert | None, CorrelatedIncident | None]:
        alert = self.detector.evaluate_event(event)
        if alert is None:
            return None, None
        incident = self.detector.correlate(alert)
        return self.soar.process_alert(alert, incident)

    def ingest_alert(
        self, alert: NormalizedAlert
    ) -> tuple[NormalizedAlert, CorrelatedIncident | None]:
        incident = self.detector.correlate(alert)
        return self.soar.process_alert(alert, incident)
