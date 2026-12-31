from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from mini_soc.models import ContainmentAction, CorrelatedIncident, NormalizedAlert, utc_now


class SocStore:
    """SQLite persistence layer for alerts, incidents, blocklists, and containment audit logs."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_techniques TEXT NOT NULL,
                    src_ip TEXT,
                    hostname TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    attacker_ip TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    blocked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS disabled_accounts (
                    username TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    disabled_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS isolated_hosts (
                    hostname TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    isolated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS containment_log (
                    action_id TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                );
                """
            )

    def save_alert(self, alert: NormalizedAlert) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO alerts (
                    alert_id, rule_id, rule_name, source, severity,
                    mitre_tactic, mitre_techniques, src_ip, hostname,
                    detected_at, latency_ms, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.rule_name,
                    alert.source.value,
                    alert.severity.value,
                    alert.mitre_tactic,
                    json.dumps(alert.mitre_techniques),
                    alert.src_ip,
                    alert.hostname,
                    alert.detected_at.isoformat(),
                    alert.latency_ms,
                    alert.model_dump_json(),
                ),
            )

    def list_alerts(self, limit: int = 100) -> list[NormalizedAlert]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM alerts ORDER BY detected_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [NormalizedAlert.model_validate_json(row["payload_json"]) for row in rows]

    def save_incident(self, incident: CorrelatedIncident) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, attacker_ip, title, severity, status, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.attacker_ip,
                    incident.title,
                    incident.severity.value,
                    incident.status,
                    incident.created_at.isoformat(),
                    incident.model_dump_json(),
                ),
            )

    def list_incidents(self, limit: int = 50) -> list[CorrelatedIncident]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM incidents ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [CorrelatedIncident.model_validate_json(row["payload_json"]) for row in rows]

    def add_blocked_ip(self, ip: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_at) VALUES (?, ?, ?)",
                (ip, reason, utc_now().isoformat()),
            )

    def list_blocked_ips(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ip, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def disable_account(self, username: str, hostname: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO disabled_accounts (username, hostname, reason, disabled_at)
                VALUES (?, ?, ?, ?)
                """,
                (username, hostname, reason, utc_now().isoformat()),
            )

    def list_disabled_accounts(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT username, hostname, reason, disabled_at "
                "FROM disabled_accounts ORDER BY disabled_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def isolate_host(self, hostname: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO isolated_hosts (hostname, reason, isolated_at)
                VALUES (?, ?, ?)
                """,
                (hostname, reason, utc_now().isoformat()),
            )

    def list_isolated_hosts(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT hostname, reason, isolated_at FROM isolated_hosts ORDER BY isolated_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def log_containment(self, action: ContainmentAction) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO containment_log (
                    action_id, action_type, target, status, reason, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    action.action_id,
                    action.action_type,
                    action.target,
                    action.status,
                    action.reason,
                    action.executed_at.isoformat(),
                ),
            )

    def get_stats(self) -> dict[str, int]:
        with self._connect() as conn:
            alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            blocked = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
            disabled = conn.execute("SELECT COUNT(*) FROM disabled_accounts").fetchone()[0]
            isolated = conn.execute("SELECT COUNT(*) FROM isolated_hosts").fetchone()[0]
        return {
            "alerts": alerts,
            "incidents": incidents,
            "blocked_ips": blocked,
            "disabled_accounts": disabled,
            "isolated_hosts": isolated,
        }
