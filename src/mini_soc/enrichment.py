from __future__ import annotations

import ipaddress

import httpx

from mini_soc.config import Settings
from mini_soc.models import ThreatIntelEnrichment

# Deterministic RFC 5737 / lab threat intel fixture table for offline reproducible demos & CI.
OFFLINE_THREAT_INTEL: dict[str, dict[str, object]] = {
    "198.51.100.42": {
        "vt_malicious": 14,
        "vt_suspicious": 3,
        "abuseipdb_score": 96,
        "country": "NL",
        "asn": "AS49981 WorldStream",
        "reputation": "malicious",
        "tags": ["ssh-bruteforce", "c2-scanner", "bulletproof-vps"],
    },
    "203.0.113.77": {
        "vt_malicious": 9,
        "vt_suspicious": 2,
        "abuseipdb_score": 88,
        "country": "DE",
        "asn": "AS24940 Hetzner",
        "reputation": "malicious",
        "tags": ["automated-recon", "ai-agent-scanner"],
    },
    "192.0.2.155": {
        "vt_malicious": 11,
        "vt_suspicious": 4,
        "abuseipdb_score": 91,
        "country": "RO",
        "asn": "AS9009 M247",
        "reputation": "malicious",
        "tags": ["dns-tunneling", "c2-exit"],
    },
    "198.51.100.99": {
        "vt_malicious": 6,
        "vt_suspicious": 2,
        "abuseipdb_score": 78,
        "country": "US",
        "asn": "AS14061 DigitalOcean",
        "reputation": "suspicious",
        "tags": ["canary-trigger", "credential-stuffing"],
    },
}


RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


class ThreatIntelEnricher:
    """Enriches indicator IPs via VirusTotal, AbuseIPDB, and GeoIP (live or offline fallback)."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self.settings = settings
        self._client = http_client

    def enrich_ip(self, ip: str) -> ThreatIntelEnrichment:
        try:
            addr = ipaddress.ip_address(ip)
            is_rfc1918 = any(addr in net for net in RFC1918_NETWORKS)
            if is_rfc1918 or addr.is_loopback:
                return ThreatIntelEnrichment(
                    ip=ip,
                    country="INTERNAL",
                    asn="RFC1918 Private Network",
                    reputation="internal",
                    provider_mode="local_rfc1918",
                    tags=["internal-network"],
                )
        except ValueError:
            return ThreatIntelEnrichment(ip=ip, reputation="invalid_ip", provider_mode="validation")

        if self.settings.virustotal_api_key or self.settings.abuseipdb_api_key:
            live = self._enrich_live(ip)
            if live is not None:
                return live

        return self._enrich_offline(ip)

    def _enrich_offline(self, ip: str) -> ThreatIntelEnrichment:
        record = OFFLINE_THREAT_INTEL.get(ip)
        if record is None:
            return ThreatIntelEnrichment(
                ip=ip,
                vt_malicious=0,
                vt_suspicious=0,
                abuseipdb_score=5,
                country="US",
                asn="AS15169 Example-Net",
                reputation="benign",
                provider_mode="offline_intel",
                tags=[],
            )
        return ThreatIntelEnrichment(
            ip=ip,
            vt_malicious=int(record["vt_malicious"]),
            vt_suspicious=int(record["vt_suspicious"]),
            abuseipdb_score=int(record["abuseipdb_score"]),
            country=str(record["country"]),
            asn=str(record["asn"]),
            reputation=str(record["reputation"]),
            provider_mode="offline_intel",
            tags=list(record["tags"]),  # type: ignore[arg-type]
        )

    def _enrich_live(self, ip: str) -> ThreatIntelEnrichment | None:
        vt_malicious = 0
        vt_suspicious = 0
        abuse_score = 0
        country = "UNKNOWN"
        asn = "AS0 Unknown"
        tags: list[str] = []

        client = self._client or httpx.Client(timeout=5.0)
        close_after = self._client is None
        try:
            if self.settings.virustotal_api_key:
                resp = client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers={"x-apikey": self.settings.virustotal_api_key},
                )
                if resp.status_code == 200:
                    attrs = resp.json().get("data", {}).get("attributes", {})
                    stats = attrs.get("last_analysis_stats", {})
                    vt_malicious = int(stats.get("malicious", 0))
                    vt_suspicious = int(stats.get("suspicious", 0))
                    country = attrs.get("country", country) or country
                    if attrs.get("asn"):
                        asn = f"AS{attrs['asn']} {attrs.get('as_owner', '')}".strip()

            if self.settings.abuseipdb_api_key:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": "90"},
                    headers={
                        "Key": self.settings.abuseipdb_api_key,
                        "Accept": "application/json",
                    },
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    abuse_score = int(data.get("abuseConfidenceScore", 0))
                    country = data.get("countryCode", country) or country
                    if data.get("isp"):
                        asn = str(data["isp"])
                    if abuse_score >= 75:
                        tags.append("abuseipdb-high-confidence")
        except httpx.HTTPError:
            return None
        finally:
            if close_after:
                client.close()

        reputation = "benign"
        if vt_malicious >= 5 or abuse_score >= 75:
            reputation = "malicious"
        elif vt_malicious >= 1 or abuse_score >= 30:
            reputation = "suspicious"

        return ThreatIntelEnrichment(
            ip=ip,
            vt_malicious=vt_malicious,
            vt_suspicious=vt_suspicious,
            abuseipdb_score=abuse_score,
            country=country,
            asn=asn,
            reputation=reputation,
            provider_mode="live_api",
            tags=tags,
        )
