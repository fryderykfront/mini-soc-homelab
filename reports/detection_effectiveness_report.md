# Mini-SOC Detection Effectiveness Report

**Generated:** `2026-12-31T13:17:28.816225+00:00`

## 1. Executive SOC Metrics

| Metric | Value |
| :--- | :--- |
| **Total Scenarios Evaluated** | 12 (8 Attacks + 4 Benign) |
| **True Positives (TP) / False Negatives (FN)** | 8 / 0 |
| **True Negatives (TN) / False Positives (FP)** | 4 / 0 |
| **Precision / Recall / F1** | 100.0% / 100.0% / 100.0% |
| **False Positive Rate (FPR)** | 0.0% |
| **Mean Alert Latency / MTTD** | 0.03 ms |
| **Mean Time to Contain (MTTC)** | 33.93 ms |

## 2. MITRE ATT&CK Coverage & Validation Matrix

| ID | Scenario | MITRE Tactic | Technique | Source | Outcome | Severity | Containment |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `ATK-01` | Automated Vulnerability Recon (Nuclei Scanner) | Reconnaissance | `T1595.002` | `suricata` | **TP** | HIGH | block_ip:203.0.113.77 (executed), create_case:alt-c09d94e90d (executed) |
| `ATK-02` | SSH Brute-Force Burst (Stage 1 of Kill Chain) | Credential Access | `T1110.001` | `wazuh` | **TP** | HIGH | block_ip:198.51.100.42 (executed), disable_account:dev_operator@app-srv-01 (executed), create_case:alt-b0625f4a26 (executed) |
| `ATK-03` | Interactive Bash Reverse Shell (Stage 2 of Kill Chain) | Execution | `T1059.004` | `auditd` | **TP** | CRITICAL | block_ip:198.51.100.42 (executed), create_case:alt-b8363e2df9 (executed) |
| `ATK-04` | Linux Credential Dumping (/etc/shadow Read — Stage 3) | Credential Access | `T1003.008` | `auditd` | **TP** | CRITICAL | block_ip:198.51.100.42 (executed), disable_account:dev_operator@app-srv-01 (executed), create_case:alt-08ac2432f2 (executed) |
| `ATK-05` | Windows LSASS Memory Access (Sysmon Event ID 10) | Credential Access | `T1003.001` | `sysmon` | **TP** | CRITICAL | block_ip:198.51.100.42 (executed), disable_account:jdoe@win-ws-04 (executed), create_case:alt-aad946d241 (executed) |
| `ATK-06` | DNS Tunneling C2 Exfiltration (High-Entropy Subdomain) | Command and Control | `T1071.004` | `suricata` | **TP** | HIGH | block_ip:192.0.2.155 (executed), create_case:alt-c20b36f33c (executed) |
| `ATK-07` | Unauthorized Cron Persistence Modification | Persistence | `T1053.003` | `auditd` | **TP** | HIGH | block_ip:198.51.100.42 (executed), create_case:alt-cb20d80d68 (executed) |
| `ATK-08` | Honeytoken Canary Credential Triggered (AI/Human Recon) | Credential Access | `T1552.001` | `honeytoken` | **TP** | CRITICAL | block_ip:198.51.100.99 (executed), create_case:alt-262fed0d5d (executed) |
| `BEN-01` | Authorized Internal Vulnerability Scanner (FP Suppression) | Benign Baseline | `N/A` | `suricata` | **TN** | — | — |
| `BEN-02` | Routine System Automation Cron Update (ansible-bot) | Benign Baseline | `N/A` | `auditd` | **TN** | — | — |
| `BEN-03` | Standard Corporate & OS DNS Lookups | Benign Baseline | `N/A` | `suricata` | **TN** | — | — |
| `BEN-04` | Normal SSH Typo (2 Failed Attempts Below Threshold) | Benign Baseline | `N/A` | `wazuh` | **TN** | — | — |

## 3. Correlated Multi-Stage Incidents

- **`inc-bfb98c82`** — Multi-Stage Intrusion from 198.51.100.42 (Credential Access -> Execution -> Persistence) | Status: `contained` | Techniques: `T1003.001, T1003.008, T1053.003, T1059.004, T1110.001` | MTTD: `46.08 ms` | MTTC: `52.60 ms`
- **`inc-1395a120`** — Multi-Stage Intrusion from 198.51.100.42 (Credential Access -> Execution) | Status: `contained` | Techniques: `T1003.001, T1003.008, T1059.004, T1110.001` | MTTD: `28.96 ms` | MTTC: `39.91 ms`
- **`inc-e962e72f`** — Multi-Stage Intrusion from 198.51.100.42 (Credential Access -> Execution) | Status: `contained` | Techniques: `T1003.008, T1059.004, T1110.001` | MTTD: `18.08 ms` | MTTC: `27.59 ms`
- **`inc-6162265f`** — Multi-Stage Intrusion from 198.51.100.42 (Credential Access -> Execution) | Status: `contained` | Techniques: `T1059.004, T1110.001` | MTTD: `6.56 ms` | MTTC: `15.64 ms`

## 4. Active Containment Summary

- **Blocked IPs (4):** `198.51.100.99`, `198.51.100.42`, `192.0.2.155`, `203.0.113.77`
- **Disabled Accounts (2):** `jdoe@win-ws-04`, `dev_operator@app-srv-01`
- **Isolated Hosts (2):** `app-srv-01`, `win-ws-04`

## 5. False-Positive Tuning Notes

- **Authorized Internal Scanners (`BEN-01`):** Internal scanner `10.10.0.10` is suppressed via Wazuh rule `100190` and `MINISOC_AUTHORIZED_SCANNERS`.
- **Automation Accounts (`BEN-02`):** Expected `/etc/crontab` edits by `ansible-bot`, `systemd-timer`, and `root-maintenance` are filtered.
- **DNS Tunneling Entropy Gate (`BEN-03`):** Requires subdomain length >= 36 AND Shannon entropy >= 3.5, excluding `.microsoft.com`, `.windowsupdate.com`, and `.local`.
- **SSH Brute-Force Threshold (`BEN-04`):** Sliding 60s window requires >= 5 failed attempts from the same IP, ignoring normal human typos.
- **Containment Safety Allowlist:** Loopback, gateways, and protected accounts (`root`, `Administrator`, `SYSTEM`) are never auto-blocked or disabled; attempts are logged as `skipped_allowlist`.
