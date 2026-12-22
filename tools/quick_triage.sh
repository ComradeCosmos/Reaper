#!/usr/bin/env bash
# =============================================================================
# TOOL: SIEM-Friendly Quick Triage Utility
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

set -euo pipefail

# Configuration
REAPER_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Outputs a structured triage summary
log_triage() {
    local level="$1"
    local area="$2"
    local desc="$3"
    # Format: [TIMESTAMP] [LEVEL] [AREA] Description
    echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] [${level}] [${area}] ${desc}"
}

run_triage() {
    log_triage "INFO" "TRIAGE_START" "Starting quick threat triage scan..."
    
    # 1. Accounts check (UID=0)
    local root_accounts
    root_accounts="$(getent passwd 2>/dev/null | awk -F: '$3 == 0 {print $1}' | tr '\n' ' ')"
    local root_count
    root_count="$(echo "$root_accounts" | wc -w)"
    if [ "$root_count" -gt 1 ]; then
        log_triage "CRITICAL" "ACCOUNTS" "Multiple accounts with UID 0: ${root_accounts}"
    else
        log_triage "OK" "ACCOUNTS" "Only root has UID 0 privileges"
    fi
    
    # 2. Memory check (deleted processes)
    local deleted_procs
    deleted_procs="$(find /proc -maxdepth 2 -path '/proc/[0-9]*/exe' -exec readlink {} \; 2>/dev/null | grep ' (deleted)' | sort | uniq | tr '\n' ' ' || echo '')"
    if [ -n "$deleted_procs" ]; then
        log_triage "HIGH" "MEMORY" "Processes running deleted binaries in RAM: ${deleted_procs}"
    else
        log_triage "OK" "MEMORY" "No deleted running process binaries in memory"
    fi
    
    # 3. Connection check (attacker ports)
    if command -v ss >/dev/null || command -v netstat >/dev/null; then
        local connections=""
        if command -v ss >/dev/null; then
            connections="$(ss -tan 2>/dev/null)"
        else
            connections="$(netstat -tan 2>/dev/null)"
        fi
        
        local attacker_ports="4444|1337|9001|9999|9002|5555|7777"
        local hits
        hits="$(echo "$connections" | grep -E ":(${attacker_ports})([[:space:]]|$)" | awk '{print $5}' | tr '\n' ' ' || echo '')"
        if [ -n "$hits" ]; then
            log_triage "HIGH" "NETWORK" "Connections observed on suspicious hacker ports: ${hits}"
        else
            log_triage "OK" "NETWORK" "No active connections on common reverse shell ports"
        fi
    else
        log_triage "WARNING" "NETWORK" "Networking lookup commands not available"
    fi
    
    # 4. Persistence Preload hook
    if [ -f /etc/ld.so.preload ]; then
        local preload_content
        preload_content="$(grep -v '^#' /etc/ld.so.preload 2>/dev/null | tr '\n' ' ' || echo '')"
        if [ -n "$preload_content" ]; then
            log_triage "CRITICAL" "PERSISTENCE" "/etc/ld.so.preload hook is active: ${preload_content}"
        fi
    else
        log_triage "OK" "PERSISTENCE" "No system library injection preload hooks active"
    fi
    
    log_triage "INFO" "TRIAGE_END" "Quick triage scan completed."
}

run_triage