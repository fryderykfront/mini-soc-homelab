# Open-Source Mini-SOC Home Lab (`mini-soc-homelab`)

> A reproducible, Dockerized & IaC **Mini-SOC Home Lab** combining **Endpoint & Network Telemetry** (Sysmon, Linux `auditd`, Suricata IDS), **SIEM** (Wazuh Manager + Indexer + Dashboard with custom MITRE ATT&CK rules), and **SOAR** (n8n workflow + FastAPI Python playbook engine for threat-intel enrichment and active containment), validated end-to-end with an automated **Atomic Red Team** attack replay suite.

---

## Architecture

```mermaid
flowchart LR
    subgraph Telemetry["1. Telemetry & IDS"]
        A[Linux auditd<br/>mini-soc.rules]
        S[Windows Sysmon<br/>sysmon-config.xml]
        N[Suricata 7.0 IDS<br/>EVE JSON + local.rules]
        H[Honeytoken Canary<br/>Deception Signals]
    end

    subgraph SIEM["2. SIEM Layer (Wazuh)"]
        W[Wazuh Manager<br/>local_rules.xml + local_decoder.xml]
        I[Wazuh Indexer & Dashboard]
    end

    subgraph SOAR["3. SOAR Layer (Python + n8n)"]
        API[FastAPI SOAR Engine<br/>Normalization & Kill-Chain Correlator]
        TI[Threat Intel Enricher<br/>VirusTotal / AbuseIPDB / GeoIP]
        PB[Active Containment Playbooks<br/>IP Block / Account Disable / Host Isolate]
        N8N[n8n Visual SOAR Workflow<br/>Notifications & Escalations]
        DB[(SQLite State & Audit Log)]
    end

    A & S & N & H --> W
    W --> I
    W -->|Webhook level >= 7| API
    N -->|EVE JSON| API
    API --> TI --> PB
    PB --> DB
    PB -->|Webhook| N8N
```

---

## Key Capabilities

| Layer | Components Included | Location |
| :--- | :--- | :--- |
| **Endpoint Telemetry** | Linux `auditd` rules (`/etc/shadow`, `crontab`, `execve`) & Windows `Sysmon` XML config (Event IDs 1, 3, 10, 11, 22) | `configs/telemetry/` |
| **Network IDS** | Suricata 7.0 YAML config + custom MITRE-mapped `local.rules` (scanner recon, SYN scan, DNS tunneling, reverse shell, honeytoken URI) | `configs/ids/suricata/` |
| **SIEM** | Wazuh Manager custom XML rules (`100101`–`100190`), custom `honeytoken-sentinel` decoder, and `ossec.conf` SOAR/Active-Response snippet | `configs/siem/wazuh/` |
| **SOAR Automation** | FastAPI SOAR webhook & containment engine (`src/mini_soc/`), VirusTotal/AbuseIPDB/GeoIP enricher (live API + deterministic offline cache), safety allowlist, and importable **n8n** workflow | `src/mini_soc/`, `configs/soar/n8n/` |
| **Attack Validation** | 12-scenario replay suite (8 Atomic Red Team / recon / canary attacks + 4 benign FP-regression baselines) generating Markdown & JSON **Detection Effectiveness Reports** | `src/mini_soc/replay.py`, `reports/` |

---

## Quickstart (One-Command Reproducibility)

### Option A: Local Python Demo & Validation (No 8 GB RAM Required)

```bash
# 1. Install dependencies with uv
make install

# 2. Validate all Wazuh XML, Suricata, Sysmon, auditd, n8n, and Compose configs
make validate-configs

# 3. Run unit & integration test suite
make test

# 4. Execute end-to-end attack replay & generate Detection Effectiveness Report
make demo
```

Outputs:
- `reports/detection_effectiveness_report.md`
- `reports/detection_effectiveness_report.json`

### Option B: Run the Live SOAR Webhook API

```bash
make serve
# OpenAPI docs at http://localhost:8090/docs
```

### Option C: Full Docker Compose Stack (SIEM + IDS + SOAR)

```bash
cp .env.example .env

# Lightweight profile: Python SOAR Engine + n8n + Suricata IDS
docker compose up -d --build

# Full SIEM profile: adds Wazuh Indexer + Wazuh Manager + Wazuh Dashboard (>= 4 GB RAM)
docker compose --profile full-siem up -d --build
```

---

## MITRE ATT&CK Coverage & Validation Metrics

From the latest automated replay run (`reports/detection_effectiveness_report.md`):

- **Scenarios Evaluated:** 12 (8 attack techniques + 4 benign baseline FP checks)
- **Precision / Recall / F1:** `100.0%` / `100.0%` / `100.0%`
- **False Positive Rate (FPR):** `0.0%`
- **Multi-Stage Kill-Chain Correlation:** Automatically correlates Reconnaissance/Brute-Force → Reverse Shell Execution → Credential Dumping from the same source IP into a `CRITICAL` incident and triggers **IP block**, **compromised account disablement**, and **host isolation**.

| MITRE Technique | Tactic | Telemetry Source | Rule ID | Automated SOAR Action |
| :--- | :--- | :--- | :---: | :--- |
| `T1595.002` | Reconnaissance | Suricata IDS | `900001` | Threat Intel enrichment → Severity elevation → IP Block |
| `T1110.001` | Credential Access | Wazuh / Auth | `100101` | IP Block + Compromised Account Disable + Case |
| `T1059.004` | Execution | Linux `auditd` | `100102` | IP Block + Case + Multi-Stage Correlation |
| `T1003.008` | Credential Access | Linux `auditd` | `100103` | IP Block + Account Disable + Host Isolation |
| `T1003.001` | Credential Access | Windows Sysmon | `100103` | IP Block + Account Disable + Case |
| `T1071.004` | Command & Control | Suricata IDS | `900003` | High-Entropy DNS Gate → IP Block + Case |
| `T1053.003` | Persistence | Linux `auditd` | `100104` | IP Block + Case |
| `T1552.001` | Credential Access | Honeytoken Canary | `100105` | Critical IP Block + Case |

---

## False-Positive Tuning & Safety Guardrails

1. **Authorized Internal Scanner Suppression (`100190`):** Scheduled scans from `10.10.0.10` are suppressed from recon/brute-force alerting.
2. **Configuration Management Exclusion:** Routine `/etc/crontab` updates by `ansible-bot`, `systemd-timer`, and `root-maintenance` are filtered to prevent alert fatigue.
3. **DNS Tunneling Dual-Gate:** Requires both subdomain length ≥ 36 characters **and** Shannon entropy ≥ 3.5 bits/char while excluding `.microsoft.com`, `.windowsupdate.com`, and `.local`.
4. **Containment Safety Allowlist:** Loopback (`127.0.0.1`), lab gateways, and privileged system accounts (`root`, `Administrator`, `SYSTEM`) are never auto-blocked or auto-disabled; blocked attempts are logged as `skipped_allowlist` for SOC auditability.

---

## SOAR API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health + live alert/incident/containment counts |
| `POST` | `/webhooks/wazuh` | Ingest raw Wazuh Manager JSON alerts |
| `POST` | `/webhooks/suricata` | Ingest Suricata EVE JSON alerts |
| `POST` | `/webhooks/telemetry` | Ingest normalized `auditd` / `Sysmon` / `honeytoken` telemetry |
| `GET` | `/alerts` | List enriched alerts with latency & containment actions |
| `GET` | `/incidents` | List correlated multi-stage incidents with MTTD/MTTC |
| `POST` | `/containment/block-ip` | Trigger manual or n8n-driven IP firewall block |
| `GET` | `/containment/blocklist` | View active IP blocklist |
| `GET` | `/containment/disabled-accounts` | View disabled user accounts |
| `GET` | `/containment/isolated-hosts` | View isolated endpoints |
| `GET` | `/metrics` | Alert volume & average detection latency |

---

## Repository Structure

```text
mini-soc-homelab/
├── configs/
│   ├── ids/suricata/          # suricata.yaml + custom MITRE local.rules
│   ├── siem/wazuh/            # local_rules.xml, local_decoder.xml, ossec-soar-integration.xml
│   ├── soar/n8n/              # Importable n8n SOAR workflow JSON
│   └── telemetry/             # Linux auditd rules & Windows Sysmon XML config
├── scripts/
│   └── run_lab_demo.py        # End-to-end attack replay demo runner
├── src/mini_soc/
│   ├── api.py                 # FastAPI SOAR webhook & containment server
│   ├── cli.py                 # Typer CLI (serve, validate-configs, replay)
│   ├── config.py              # Pydantic Settings
│   ├── config_validator.py    # Static validator for XML/YAML/JSON/Suricata/auditd configs
│   ├── detector.py            # MITRE rule engine, webhook normalizers & kill-chain correlator
│   ├── enrichment.py          # VirusTotal / AbuseIPDB / GeoIP enricher (live + offline fallback)
│   ├── models.py              # Pydantic v2 telemetry, alert, incident & containment schemas
│   ├── playbooks.py           # SOAR active containment playbooks & pipeline orchestrator
│   ├── replay.py              # Atomic Red Team + benign baseline replay & report generator
│   └── storage.py             # SQLite WAL persistence layer
├── tests/                     # Pytest unit & integration tests
├── reports/                   # Generated Detection Effectiveness Reports (MD + JSON)
├── docker-compose.yml         # Multi-profile SIEM + IDS + SOAR stack
├── Dockerfile
├── Makefile
└── pyproject.toml
```

---

## Limitations & Future Work

- **Simulated vs. Live Host Containment:** In offline/CI mode, active containment updates the SQLite blocklist/account/host registries and audit log; in a live Wazuh deployment, `ossec-soar-integration.xml` triggers Wazuh `firewall-drop`, and future work will add direct `PUT /active-response` Wazuh API calls with mTLS and rollback timers.
- **Offline Threat Intel Cache:** Without `MINISOC_VIRUSTOTAL_API_KEY` or `MINISOC_ABUSEIPDB_API_KEY`, the enricher uses a deterministic RFC 5737 threat-intel fixture table so demos and CI stay fast and reproducible.
- **Sliding-Window Persistence:** In-memory correlation windows (`_ssh_failures`, `_alerts_by_ip`) reset on process restart; moving correlation state to Redis or SQLite time-bucketed queries is planned for multi-worker deployments.
- **Real PCAP & Atomic Red Team Execution:** Future lab iterations will pair this stack with live `Invoke-AtomicTest` runs inside ephemeral victim containers and automated PCAP capture ingestion via `pcap-triage-cli`.
