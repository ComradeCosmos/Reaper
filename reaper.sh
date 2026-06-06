#!/usr/bin/env bash
# =============================================================================
# Reaper - Advanced Linux Threat Hunting & Incident Response Framework
# Version: 2.0.0
# Description: A comprehensive SOC-grade toolkit for Linux threat hunting,
#              incident response, and security posture assessment.
# =============================================================================

set -euo pipefail

# ─────────────────────────────────────────────────────────────────────────────
# GLOBALS & CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
REAPER_VERSION="2.0.0"
REAPER_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors & Formatting
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
DIM='\033[2m'
RESET='\033[0m'

# Report Paths
TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
mkdir -p "${REAPER_ROOT}/reports" "${REAPER_ROOT}/logs" "${REAPER_ROOT}/baseline"
REPORT_FILE="${REAPER_ROOT}/reports/reaper_report_${TIMESTAMP}.txt"
JSON_REPORT_FILE="${REAPER_ROOT}/reports/reaper_report_${TIMESTAMP}.json"
LOG_FILE="${REAPER_ROOT}/logs/reaper_${TIMESTAMP}.log"

# OS Profile Initialization
OS_NAME="Unknown"
OS_VERSION=""
if [ -f /etc/os-release ]; then
    # Source /etc/os-release safely without overwriting REAPER_VERSION
    # In os-release, variables are NAME, VERSION, ID, etc.
    OS_NAME="$(grep -E '^NAME=' /etc/os-release | cut -d= -f2 | tr -d '"')"
    OS_VERSION="$(grep -E '^VERSION=' /etc/os-release | cut -d= -f2 | tr -d '"')"
else
    OS_NAME="$(uname -s 2>/dev/null || echo 'Unknown')"
    OS_VERSION="$(uname -r 2>/dev/null || echo 'Unknown')"
fi

# Initialize JSON Report
echo -e "{\n  \"timestamp\": \"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\",\n  \"reaper_version\": \"${REAPER_VERSION}\",\n  \"hostname\": \"$(hostname 2>/dev/null || echo 'unknown')\",\n  \"os\": \"${OS_NAME} ${OS_VERSION}\",\n  \"findings\": []\n}" > "$JSON_REPORT_FILE"

# ─────────────────────────────────────────────────────────────────────────────
# UTILITY & REPORTING FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

log_message() {
    local level="$1"
    local msg="$2"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [${level}] ${msg}" >> "$LOG_FILE"
}

tee_report() {
    local msg="$1"
    echo -e "$msg"
    # Strip ANSI color codes before writing to text report
    echo -e "$msg" | sed 's/\x1b\[[0-9;]*m//g' >> "$REPORT_FILE"
}

print_section() {
    local title="$1"
    local width=78
    local padding=$(( (width - ${#title} - 4) / 2 ))
    local left_pad=""
    local right_pad=""
    for ((i=0; i<padding; i++)); do left_pad="${left_pad}═"; done
    for ((i=0; i<padding; i++)); do right_pad="${right_pad}═"; done
    # Adjust for odd length
    if [ $(( (${#title} + 4) % 2 )) -ne 0 ]; then right_pad="${right_pad}═"; fi
    
    tee_report ""
    tee_report "${RED}╔${left_pad}  ${WHITE}${title}${RED}  ${right_pad}╗${RESET}"
    log_message "INFO" "Starting module: ${title}"
}

print_info() {
    local msg="$1"
    echo -e "  ${BLUE}[*]${RESET} ${msg}"
    echo -e "[*] ${msg}" >> "$REPORT_FILE"
}

print_success() {
    local msg="$1"
    echo -e "  ${GREEN}[+]${RESET} ${msg}"
    echo -e "[+] ${msg}" >> "$REPORT_FILE"
}

print_warning() {
    local msg="$1"
    echo -e "  ${YELLOW}[!]${RESET} ${msg}"
    echo -e "[!] ${msg}" >> "$REPORT_FILE"
}

print_finding() {
    local severity="$1"
    local desc="$2"
    local color=""
    case "$severity" in
        CRITICAL) color="${RED}" ;;
        HIGH)     color="${PURPLE}" ;;
        MEDIUM)   color="${YELLOW}" ;;
        LOW)      color="${CYAN}" ;;
        *)        color="${WHITE}" ;;
    esac
    
    tee_report "  ${color}[!] [${severity}] ${desc}${RESET}"
    log_message "FINDING" "[${severity}] ${desc}"
    
    # Append to JSON report before the closing curly brace
    local temp_json
    temp_json="$(mktemp)"
    # Read all lines except the last closing brace
    grep -v '^[[:space:]]*}$' "$JSON_REPORT_FILE" > "$temp_json"
    
    # Check if there are already findings
    if grep -q '"findings": \[' "$temp_json"; then
        # Check if the array is empty or has items
        if grep -q '"findings": \[\s*$' "$temp_json"; then
            # Array is empty, add first item
            sed -i 's/"findings": \[/"findings": [\n    {\n      "severity": "'"${severity}"'",\n      "description": "'"${desc//\"/\\\"}"'",\n      "timestamp": "'"$(date -u '+%Y-%m-%dT%H:%M:%SZ')"\u0022\n    }/' "$temp_json"
        else
            # Array is not empty, add comma and next item
            # Find the line index of findings array and insert at the end of array
            # Let's locate the array close ']' and insert before it
            # For simplicity, replace the end of array marker
            # We will use python or shell utility to safely add it
            python3 -c "
import json
with open('$JSON_REPORT_FILE', 'r') as f:
    d = json.load(f)
d.setdefault('findings', []).append({
    'severity': '${severity}',
    'description': '${desc}',
    'timestamp': '$(date -u '+%Y-%m-%dT%H:%M:%SZ')'
})
with open('$JSON_REPORT_FILE', 'w') as f:
    json.dump(d, f, indent=2)
" 2>/dev/null || echo "    , {\n      \"severity\": \"${severity}\",\n      \"description\": \"${desc//\"/\\\"}\",\n      \"timestamp\": \"$(date -u '+%Y-%m-%dT%H:%M:%SZ')\"\n    }" >> "$REPORT_FILE" # fallback
        fi
    fi
    [ -f "$temp_json" ] && rm -f "$temp_json"
}

# ─────────────────────────────────────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────────────────────────────────────

print_banner() {
    clear
    echo -e "${RED}"
    cat << 'REAPER_ART'
                  :;;:;::;:::::::;,     ;:;=:-                                  
                  =;=;======;;=====;  ;!- ;=;:: ;:::;::  -                      
                   ;;==~            =;;;: -;;=;~  ~;=;;=.=;::;                  
                   =;             .;-;;;;;;;;;==         ,--,;;~;,,,            
                   ~;.           ~;,-;;;;;=:;;;;;-               . ,;;..        
                    ;;          ;;: =;;;;;;;;;;;;;=                    ..,,     
                     ;          ;;; ;;;;;; !;=;;;;=;                        :   
                     ;=         ;=- .;;;;;  ;;;;===;:                           
                     ;;         ;; ;.;=;;       ;  ~=                           
                      =;        ==;= :~ :=    -;;    :                          
                      ;;,       :;;~  .:;;=;;:. ;; :  :                         
                      ,;;      ; ;=:  :   ;-;;        ~                         
                       ;:    :-=,-=- =..;;.~:=;==,   -                          
                       ;;=   =;=;;;  ; --:=;=!.   :;=                           
                        ~=  - .===:  = -..:=;;:  ,.=                            
                        -=-;==. =;   :,!-:;:=,   ~= =.                          
                        ,== ;=;=~.             , ===;;= -                       
                  -;;;== ;==-==             ;==:::===;===~~ =                   
                ==; =;;; === ====;:;:   .=!=;=  =!; =;===;====                  
               !;=;;:=,=  -=:,;:: .;=;;=   ,==  ==;;=;;=;======                 
               = :== ! :=: ~;; =!==;==;== =====;====;~;=;==;=;:=;                
             ;!; :==~;  ;: ;=:;==:   :;:~:    ;=;=.:=!= ;;==,;=,=.              
            :=;.=;===:;  =;;== ==!=;;~ ;   .;; ;~:-;=;=:===;,. -==              
           ~;==.=,=;==;!  - ;=:;==::;~;    :  : =!===;==,=!==: ~==:             
          =.    ~, ~;=      ~=~,===;!;!===.     ~==::~== ==;=: -===             
         =~~~~--==.~;-:.    --    . =;==~  ., = ;-~ .;=- =!=;~.-===.            
       .~=~===!-~= :--.. .:=...,,-. ;;-;~. ,.=~- .,==;:  ==;~=~=.==~            
       ;.!=;=! ==- ~ = =:!=;=   ,!  =;=;=;=;.  = :=:=;  ,==;:=!;=;!-            
      :;;;, ;;;:   ;==  ,=;!; ;;   :,    =   ==!= ;!=;: ,;==:;=,===             
      =;,!= ~=;:~  ~:=.-.;       =!;=;=;== =;== =;=;;   ,== ;; ;;==~            
     ;:=: ~;-;  .,:;;;--  ;    ,==-;=;;;:==; , ;=;=;;   :=; ; :;=;=;            
     ;.=,; ,   ~~==  ;;=;== .    :=:;;=;;    = ==;!:    -; ;..;;;;=             
      ,;,;, .   ;.;;-;;::;;; ,  = ;.;:;;;==;;;;;;;;;~   : ; ~:;;::~.            
    ~:~;-,-, --, ,,;;:;;::;;;    -;: ;=;;;;;;=-:.-;;, .:~...;;;;;-.:            
    ~, ;-.-..,  .,;.-:;=~~~::;    ;;: :;~;=:, ,-,:;;.,~.- :;;;;;; -=            
REAPER_ART
    echo -e "${RESET}${RED}"
    echo '   ██████╗ ██████╗  ██████╗ ██████╗ ███████╗██████╗ '
    echo '   ██╔══██╗██╔══██╗██╔════╝██╔══██╗██╔════╝██╔══██╗'
    echo '   ██████╔╝██████╔╝███████║██████╔╝█████╗  ██████╔╝'
    echo '   ██╔══██╗██╔═══╝ ██╔══██║██╔═══╝ ██╔══╝  ██╔══██╗'
    echo '   ██║  ██║██║     ██║  ██║██║     ███████╗██║  ██║ '
    echo '   ╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝'
    echo -e "${RESET}"
    echo -e "${RED}╔══════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${RED}║${WHITE}   ☠  Advanced Linux Threat Hunting & Incident Response   ☠  ${RED}║${RESET}"
    echo -e "${RED}║${DIM}   v${REAPER_VERSION}  |  $(date '+%Y-%m-%d %H:%M:%S')  |  $(hostname)  ${RED}║${RESET}"
    echo -e "${RED}╚══════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
}

# ─────────────────────────────────────────────────────────────────────────────
# DEPENDENCY & ROOT CHECK
# ─────────────────────────────────────────────────────────────────────────────

check_environment() {
    log_message "INFO" "Initializing environment check..."
    if [ "$EUID" -ne 0 ]; then
        print_warning "Reaper is NOT running as root (EUID=$(id -u)). Many core modules (Process Analysis, Network Forensics, Sudo Audit, Rootkit Check) require root privileges and will return incomplete results."
    fi
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE LOADER
# ─────────────────────────────────────────────────────────────────────────────

# Safe sourcing function
source_module() {
    local mod_file="${REAPER_ROOT}/modules/${1}"
    if [ -f "$mod_file" ]; then
        # Convert CRLF to LF on the fly if needed, or source directly
        # Sourcing shell scripts in bash requires pure LF line endings.
        source "$mod_file"
        log_message "INFO" "Loaded module: ${1}"
    else
        print_warning "Could not locate module: ${1}"
        log_message "ERROR" "Module missing: ${1}"
    fi
}

source_module "system_info.sh"
source_module "auth_analysis.sh"
source_module "process_analysis.sh"
source_module "network_forensics.sh"
source_module "persistence_detection.sh"
source_module "filesystem_hunt.sh"
source_module "malware_ioc.sh"
source_module "privesc_analysis.sh"
source_module "rootkit_check.sh"
source_module "live_monitor.sh"
source_module "ioc_hunt.sh"

# ─────────────────────────────────────────────────────────────────────────────
# MAIN MENU LOOP
# ─────────────────────────────────────────────────────────────────────────────

run_all_modules() {
    tee_report "============================================================================="
    tee_report "               REAPER FULL SYSTEM SCAN: $(date)"
    tee_report "============================================================================="
    
    # Check if functions exist before running
    command -v run_system_info >/dev/null && run_system_info
    command -v run_process_analysis >/dev/null && run_process_analysis
    command -v run_network_forensics >/dev/null && run_network_forensics
    command -v run_auth_analysis >/dev/null && run_auth_analysis
    command -v run_persistence_detection >/dev/null && run_persistence_detection
    command -v run_filesystem_hunt >/dev/null && run_filesystem_hunt
    command -v run_malware_ioc >/dev/null && run_malware_ioc
    command -v run_privesc_analysis >/dev/null && run_privesc_analysis
    command -v run_rootkit_check >/dev/null && run_rootkit_check
    command -v run_ioc_hunt >/dev/null && run_ioc_hunt
    
    tee_report ""
    tee_report "============================================================================="
    tee_report "Scan complete! Report generated at: ${REPORT_FILE}"
    tee_report "JSON Report generated at: ${JSON_REPORT_FILE}"
    tee_report "============================================================================="
}

show_menu() {
    print_banner
    echo -e "${WHITE}Select a module to execute:${RESET}"
    echo -e "  [1]  System Information & Baseline"
    echo -e "  [2]  Process & Memory Analysis"
    echo -e "  [3]  Network Forensics"
    echo -e "  [4]  Authentication & Login Analysis"
    echo -e "  [5]  Persistence Mechanism Detection"
    echo -e "  [6]  Filesystem Threat Hunt"
    echo -e "  [7]  Malware & Web Shell Scanning"
    echo -e "  [8]  Privilege Escalation Vector Audit"
    echo -e "  [9]  Rootkit & Kernel Check"
    echo -e "  [10] Live Network & Log Monitor"
    echo -e "  [11] Custom IOC Scanning (IP & Hash database check)"
    echo -e "  [12] Run Full Scan (All Modules)"
    echo -e "  [13] Establish System Baseline Snapshot"
    echo -e "  [14] Run SIEM-Friendly Quick Triage"
    echo -e "  [15] View Latest Generated Report"
    echo -e "  [0]  Exit"
    echo ""
}

main() {
    check_environment
    
    # Handle command-line arguments for non-interactive triage
    if [ $# -gt 0 ]; then
        case "$1" in
            --all)
                run_all_modules
                exit 0
                ;;
            --triage)
                if [ -f "${REAPER_ROOT}/tools/quick_triage.sh" ]; then
                    bash "${REAPER_ROOT}/tools/quick_triage.sh"
                else
                    echo "quick_triage.sh tool not found."
                fi
                exit 0
                ;;
            --help|-h)
                echo "Usage: $0 [OPTION]"
                echo "Options:"
                echo "  --all       Run all threat hunting modules non-interactively"
                echo "  --triage    Run the quick triage tool in non-interactive mode"
                echo "  -h, --help  Display this help message"
                exit 0
                ;;
        esac
    fi
    
    # Interactive menu loop
    while true; do
        show_menu
        read -rp "Enter option: " opt
        case "$opt" in
            1) run_system_info ;;
            2) run_process_analysis ;;
            3) run_network_forensics ;;
            4) run_auth_analysis ;;
            5) run_persistence_detection ;;
            6) run_filesystem_hunt ;;
            7) run_malware_ioc ;;
            8) run_privesc_analysis ;;
            9) run_rootkit_check ;;
            10) run_live_monitor ;;
            11) run_ioc_hunt ;;
            12) run_all_modules ;;
            13)
                if [ -f "${REAPER_ROOT}/tools/generate_baseline.sh" ]; then
                    bash "${REAPER_ROOT}/tools/generate_baseline.sh"
                else
                    print_warning "generate_baseline.sh tool not found."
                fi
                ;;
            14)
                if [ -f "${REAPER_ROOT}/tools/quick_triage.sh" ]; then
                    bash "${REAPER_ROOT}/tools/quick_triage.sh"
                else
                    print_warning "quick_triage.sh tool not found."
                fi
                ;;
            15)
                if [ -f "$REPORT_FILE" ]; then
                    less -r "$REPORT_FILE" || cat "$REPORT_FILE"
                else
                    print_warning "No report generated yet during this session."
                fi
                ;;
            0)
                echo "Exiting Reaper. Stay secure!"
                log_message "INFO" "Session ended."
                exit 0
                ;;
            *)
                echo -e "${RED}Invalid option! Press Enter to continue.${RESET}"
                read -r
                ;;
        esac
        echo -e "\nPress Enter to return to the menu..."
        read -r
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi