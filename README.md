# Reaper

> **Advanced Linux Threat Hunting & Incident Response Framework**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Shell: Bash](https://img.shields.io/badge/Shell-Bash%204%2B-green.svg)](https://www.gnu.org/software/bash/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-blue.svg)](https://kernel.org)
[![Category: Blue Team](https://img.shields.io/badge/Category-Blue%20Team%20%7C%20DFIR-red.svg)](#)
[![Homelab Integration](https://img.shields.io/badge/Integrated-Security%20Operations%20Homelab-blueviolet.svg)](https://github.com/ComradeCosmos/security-operations-homelab)

Reaper is an enterprise-grade Linux threat hunting and incident response framework built entirely in Bash. It provides security analysts with a modular, menu-driven toolkit to rapidly detect threats, investigate anomalies, and generate structured reports — all without installing heavyweight agents or external daemon dependencies.

---

## Homelab Ecosystem Integration (Project 3)

Reaper serves as **Project 3: Linux Threat Hunting & Live DFIR** within the **[Unified Security Operations Center (SOC) & Cloud Defense Homelab](https://github.com/ComradeCosmos/security-operations-homelab)**:

```
[ Homelab Master Orchestrator (homelab_orchestrator.py) ]
    ├── Project 1: Cloud IR Toolkit (stratus-ir) ──────► Cloud Containment & Forensics
    ├── Project 2: Detection Pipeline ──────────────────► Sigma CI/CD to SIEM
    ├── Project 3: Reaper (Linux Threat Hunter) ────────► Agentless Host Live Triage & Memory Audit
    ├── Project 4: Cloud GRC Collector ─────────────────► CIS AWS & SOC 2 Compliance
    └── Project 5: Malware Sandbox ─────────────────────► Static Windows PE & YARA Triage
```

### Role in the Defense Lifecycle:
* **Host Live Response:** Provides rapid, agentless triage when an alert triggers on Linux servers, container hosts, or Active Directory Samba micro-VMs (`AD-DC01`).
* **SIEM Forwarding:** Emits grepable, timestamped quick-triage logs directly consumable by SIEM ingest pipelines (Wazuh, Elasticsearch, or Splunk).
* **Memory & Persistence Audit:** Inspects `/proc` for unlinked deleted binaries, audits crontabs and systemd unit files, flags shells spawned under web users (`www-data`, `nginx`), and validates package binaries against `dpkg -V` / `rpm -Va`.

---

## Operational Reality & Production Context

* **For quick manual triage, homelabs, VPS maintenance, and CTFs:** Yes, it works. It saves you 20 minutes of typing manual grep, ps, and find commands.
* **For production security or stopping skilled attackers:** No. You would pair or replace this with continuous kernel-level instrumentation such as osquery / FleetDM, Wazuh, Falco / Tetragon (eBPF), or a commercial EDR.

---

## Key Design Principles

* **Portability** — Written in pure Bash with minimal external dependencies.
* **Modularity** — Run individual telemetry sweeps or a full system scan.
* **Structured Output** — Generates timestamped plain-text and structured JSON reports.
* **SIEM Integration** — Included quick triage tool produces grepable timestamped log output.

---

## Features & Detection Capabilities

| Module | Hunt Area & Details |
|--------|----------------------|
| **System Info Baseline** | Basic OS profile metadata, uptime, user accounts audit, and passwordless password checks. |
| **Process & Memory Analysis** | Executables running in RAM that are deleted from disk, masquerading binary names, miner keywords, and shell utilities spawned by web server users. |
| **Network Forensics** | Sockets listening, suspect active connections (common reverse shell ports), promiscuous interface sniffer checks, and hosts file overrides. |
| **Authentication Audit** | SSH brute-force analysis, successful logins, passwordless sudo rules, and user `.ssh/authorized_keys` permission integrity. |
| **Malware & Web Shell Scanning** | Web shell filenames and file signature content matches (e.g. `eval(base64_decode`) in common web roots, and obfuscated base64 processes. |
| **Privilege Escalation Vector Audit** | Linux capabilities, docker/lxd group memberships, NFS `no_root_squash` configurations, and SUID GTFObins audit. |
| **Live Monitor Dashboard** | Real-time monitoring of CPU load, memory utilization, network sockets counts, and tailed authentication event logs. |
| **IOC Hunting** | Automated verification of active connections and process binary hashes against signature blacklists (`malicious_ips.txt`, `malicious_hashes.txt`). |

---

## Repository Directory Structure

```
Reaper/
├── reaper.sh                 # Main entry point and orchestrator
├── install.sh                # Dependency verifier and configuration helper
├── LICENSE                   # MIT License file
├── README.md                 # Technical documentation (this file)
├── baseline/                 # Baseline comparison files snapshot
├── reports/                  # Scan outputs (.txt and .json reports)
├── logs/                     # Operational audit log files
├── iocs/                     # IOC databases
│   ├── malicious_hashes.txt  # Blacklisted file signatures
│   └── malicious_ips.txt     # Blacklisted command-and-control IPs
├── tools/                    # Support scripts & utilities
│   ├── generate_baseline.sh  # System baseline snapshot creator
│   ├── quick_triage.sh       # Fast SIEM-friendly CLI triage script
│   └── demo_test.sh          # Benign threat anomaly simulator
└── modules/                  # Main modular execution engines
    ├── system_info.sh
    ├── process_analysis.sh
    ├── network_forensics.sh
    ├── auth_analysis.sh
    ├── persistence_detection.sh
    ├── filesystem_hunt.sh
    ├── malware_ioc.sh
    ├── privesc_analysis.sh
    ├── rootkit_check.sh
    ├── live_monitor.sh
    └── ioc_hunt.sh
```

---

## Installation & Verification

Audit system dependencies and set up paths:
```bash
sudo ./install.sh
```

---

## Usage Guide

### Interactive Console Mode
Start the interactive dashboard menu framework:
```bash
sudo ./reaper.sh
```

### Headless & Non-Interactive Mode
To run a full sweep scan automatically (ideal for cron tasks or automated deployment):
```bash
sudo ./reaper.sh --all
```

To run the lightweight quick triage utility directly:
```bash
sudo ./reaper.sh --triage
```

### Anomaly Simulation Mode (Demo testing)
Reaper includes a benign threat simulator to showcase detection alerts:
```bash
# Spin up temporary mock anomalies (benign tmp files, cron hooks, base64 args)
sudo ./tools/demo_test.sh --start

# Run scans or view dashboard menu to inspect the alert logs.
# ...

# Remove all temporary modifications cleanly
sudo ./tools/demo_test.sh --cleanup
```
