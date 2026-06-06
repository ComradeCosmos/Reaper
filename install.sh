#!/usr/bin/env bash
# =============================================================================
# INSTALLER: Reaper Threat Hunting & Incident Response Framework
# =============================================================================

set -euo pipefail

# Configuration
REAPER_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Formatting colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RESET='\033[0m'

print_info() {
    echo -e "${YELLOW}[*]${RESET} $1"
}

print_success() {
    echo -e "${GREEN}[+]${RESET} $1"
}

run_install() {
    echo "============================================================================="
    echo "               REAPER FRAMEWORK INSTALLER & VERIFIER"
    echo "============================================================================="
    
    # 1. Dependency checks
    print_info "Auditing required system utility dependencies..."
    local dependencies=("grep" "awk" "sed" "find" "sha256sum")
    local missing=()
    
    for dep in "${dependencies[@]}"; do
        if ! command -v "$dep" >/dev/null; then
            missing+=("$dep")
        fi
    done
    
    if [ ${#missing[@]} -gt 0 ]; then
        echo -e "${RED}[!] Error: Missing critical core dependencies: ${missing[*]}${RESET}"
        exit 1
    fi
    print_success "All core CLI utilities are available."
    
    # Check optional triage/network dependencies
    local optional=("ss" "netstat" "lsof" "timedatectl")
    for opt in "${optional[@]}"; do
        if ! command -v "$opt" >/dev/null; then
            print_info "Optional utility [${opt}] is not installed (some forensic checks might be skipped)."
        fi
    done
    
    # 2. Folder paths setup
    print_info "Setting up workspace directories (reports, logs, baseline)..."
    mkdir -p "${REAPER_ROOT}/reports" "${REAPER_ROOT}/logs" "${REAPER_ROOT}/baseline"
    print_success "Directories created successfully."
    
    # 3. Execution permissions
    print_info "Assigning executable permissions to framework scripts..."
    chmod +x "${REAPER_ROOT}/reaper.sh"
    chmod +x "${REAPER_ROOT}/tools/"*.sh 2>/dev/null || true
    chmod +x "${REAPER_ROOT}/modules/"*.sh 2>/dev/null || true
    print_success "Permissions set."
    
    # 4. Baseline generation
    print_info "Executing baseline generator to capture initial system state..."
    if [ -f "${REAPER_ROOT}/tools/generate_baseline.sh" ]; then
        bash "${REAPER_ROOT}/tools/generate_baseline.sh"
    fi
    
    echo "============================================================================="
    print_success "Reaper framework installed and verified successfully!"
    echo "To start interactive threat hunting, execute:"
    echo "  sudo ./reaper.sh"
    echo "============================================================================="
}

run_install