#!/usr/bin/env bash
# =============================================================================
# TOOL: System Baseline Generator
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

set -euo pipefail

# Configuration
REAPER_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASELINE_DIR="${REAPER_ROOT}/baseline"
mkdir -p "$BASELINE_DIR"

# Global colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RESET='\033[0m'

print_info() {
    echo -e "  ${YELLOW}[*]${RESET} $1"
}

print_success() {
    echo -e "  ${GREEN}[+]${RESET} $1"
}

generate_baseline() {
    echo "============================================================================="
    echo "               REAPER SYSTEM BASELINE GENERATOR"
    echo "============================================================================="
    
    # 1. Process baseline
    print_info "Creating process baseline snapshot..."
    ps -eo comm | sort | uniq > "${BASELINE_DIR}/processes.txt"
    
    # 2. Port baseline
    print_info "Creating open listening ports baseline snapshot..."
    if command -v ss >/dev/null; then
        ss -tuln 2>/dev/null | awk '{print $5}' | sort | uniq > "${BASELINE_DIR}/ports.txt"
    elif command -v netstat >/dev/null; then
        netstat -tuln 2>/dev/null | awk '{print $4}' | sort | uniq > "${BASELINE_DIR}/ports.txt"
    fi
    
    # 3. SUID/SGID baseline
    print_info "Creating SUID/SGID file signature baseline..."
    local suid_files
    suid_files="$(find /bin /sbin /usr/bin /usr/sbin -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)"
    
    if [ -n "$suid_files" ]; then
        # Calculate sha256 hashes of all SUID files
        echo -n "" > "${BASELINE_DIR}/suid_hashes.txt"
        while IFS= read -r f; do
            [ ! -f "$f" ] && continue
            sha256sum "$f" >> "${BASELINE_DIR}/suid_hashes.txt" 2>/dev/null || true
        done <<< "$suid_files"
    fi
    
    print_success "Baseline snapshots established successfully under: ${BASELINE_DIR}"
    echo "-----------------------------------------------------------------------------"
    echo "Stats:"
    echo "  - Processes recorded: $(wc -l < "${BASELINE_DIR}/processes.txt")"
    echo "  - Ports recorded: $(wc -l < "${BASELINE_DIR}/ports.txt")"
    echo "  - SUID binary hashes recorded: $(wc -l < "${BASELINE_DIR}/suid_hashes.txt")"
    echo "============================================================================="
}

generate_baseline