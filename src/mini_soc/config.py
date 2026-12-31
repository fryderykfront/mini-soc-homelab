from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MINISOC_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 8090
    db_path: Path = Path("data/mini_soc.db")
    allowlist_ips: str = "127.0.0.1,10.0.0.1,10.10.0.1,192.168.1.1"
    authorized_scanners: str = "10.10.0.10"

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""

    wazuh_api_url: str = ""
    wazuh_api_user: str = ""
    wazuh_api_password: str = ""

    alert_webhook_url: str = ""

    @property
    def allowlist_ip_set(self) -> set[str]:
        return {ip.strip() for ip in self.allowlist_ips.split(",") if ip.strip()}

    @property
    def authorized_scanner_set(self) -> set[str]:
        return {ip.strip() for ip in self.authorized_scanners.split(",") if ip.strip()}
