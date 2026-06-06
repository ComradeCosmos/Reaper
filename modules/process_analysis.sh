#!/usr/bin/env bash
# =============================================================================
# MODULE: Process & Memory Analysis
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_process_analysis() {
    print_section "PROCESS & MEMORY ANALYSIS"
    tee_report ""
    tee_report "--- Process Analysis ---"
    
    # ── 1. Deleted executables running in memory ──────────────────────────────
    print_info "Checking for deleted executables running in memory..."
    
    local deleted_processes
    # Read symlinks of processes and look for " (deleted)" in the target
    deleted_processes="$(find /proc -maxdepth 2 -path '/proc/[0-9]*/exe' -exec readlink {} \; 2>/dev/null | grep ' (deleted)' | sort | uniq || echo '')"
    
    if [ -n "$deleted_processes" ]; then
        print_finding "HIGH" "Deleted executables running in memory detected:"
        while IFS= read -r proc_exe; do
            tee_report "    -> $proc_exe"
        done <<< "$deleted_processes"
        
        # Log details about PIDs running deleted binaries
        local pids
        pids="$(find /proc -maxdepth 2 -path '/proc/[0-9]*/exe' -exec ls -l {} \; 2>/dev/null | grep ' (deleted)' | awk -F'/' '{print $3}' | tr '\n' ' ')"
        print_finding "HIGH" "Deleted executables associated PIDs: $pids"
    else
        print_success "No running processes linked to deleted files on disk."
    fi
    
    # ── 2. Suspicious process parentage (e.g. web server spawning shell) ──────
    print_info "Checking for shells spawned by web servers..."
    
    local web_users=("www-data" "apache" "nginx" "lighttpd" "http")
    local web_user_regex
    web_user_regex="$(echo "${web_users[@]}" | sed 's/ /\\|/g')"
    
    # Look for shells or network utilities running under web user accounts
    local web_shells
    web_shells="$(ps -ef 2>/dev/null | grep -i "$web_user_regex" | grep -v 'grep' | grep -E 'sh|bash|nc|netcat|ncat|python|perl|ruby|php|payload' || echo '')"
    
    if [ -n "$web_shells" ]; then
        print_finding "HIGH" "Potential web shell or server shell compromise detected:"
        while IFS= read -r ws; do
            tee_report "    -> $ws"
        done <<< "$web_shells"
    else
        print_success "No suspicious processes spawned by web server users."
    fi
    
    # ── 3. CPU/Memory usage anomalies (Miners) ─────────────────────────────────
    print_info "Checking for high CPU processes (Potential Miners)..."
    
    local miner_proc
    # Get top 5 CPU processes, filter for >50% CPU
    miner_proc="$(ps -eo pcpu,pid,user,comm --sort=-pcpu 2>/dev/null | tail -n +2 | awk '$1 > 50.0 {print $0}' || echo '')"
    
    if [ -n "$miner_proc" ]; then
        print_finding "MEDIUM" "High CPU utilization process detected (Possible Miner):"
        while IFS= read -r mp; do
            tee_report "    -> $mp"
        done <<< "$miner_proc"
    else
        print_success "No processes using excessive CPU (>50%) detected."
    fi
    
    # Search for common miner name keywords in active processes
    local miner_keywords="miner\|xmrig\|minerd\|cryptonight\|stratum\|xmr\|nanopool\|ethermine"
    local keyword_hits
    keyword_hits="$(ps -ef 2>/dev/null | grep -i "$miner_keywords" | grep -v 'grep' || echo '')"
    if [ -n "$keyword_hits" ]; then
        print_finding "HIGH" "Processes matching miner keywords detected:"
        while IFS= read -r hit; do
            tee_report "    -> $hit"
        done <<< "$keyword_hits"
    fi
    
    # ── 4. Process Masquerading / Hidden Processes ────────────────────────────
    print_info "Scanning for process masquerading (e.g. spaces/dots in process names)..."
    
    local hidden_proc
    # Look for processes whose command names start with space or dot, or contain odd spaces
    hidden_proc="$(ps -eo pid,comm 2>/dev/null | tail -n +2 | awk '$2 ~ /^\./ || $2 ~ /^ / {print $0}' || echo '')"
    
    if [ -n "$hidden_proc" ]; then
        print_finding "HIGH" "Hidden or masqueraded processes detected (starting with . or space):"
        while IFS= read -r hp; do
            tee_report "    -> $hp"
        done <<< "$hidden_proc"
    else
        print_success "No obvious hidden or masqueraded process names detected."
    fi
}