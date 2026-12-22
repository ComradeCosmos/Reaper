#!/usr/bin/env bash
# =============================================================================
# MODULE: Network Forensics & Connection Analysis
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_network_forensics() {
    print_section "NETWORK FORENSICS & CONNECTION ANALYSIS"
    tee_report ""
    tee_report "--- Network Forensics ---"
    
    # ── 1. Listening ports audit ──────────────────────────────────────────────
    print_info "Auditing listening ports..."
    
    local listening_output=""
    if command -v ss >/dev/null; then
        listening_output="$(ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null)"
    elif command -v netstat >/dev/null; then
        listening_output="$(netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null)"
    fi
    
    if [ -n "$listening_output" ]; then
        tee_report "Active listening ports:"
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            tee_report "  $line"
        done <<< "$listening_output"
    else
        print_warning "Both ss and netstat are missing or failed to query listening ports."
    fi
    
    # ── 2. Suspicious active connections (Reverse shells) ─────────────────────
    print_info "Scanning active connections for potential reverse shells..."
    
    # Look for common reverse shell targets/ports (e.g. 4444, 1337, 9001, etc.)
    # Or connections associated with shell binaries (sh, bash)
    local conn_data=""
    if command -v ss >/dev/null; then
        conn_data="$(ss -tanp 2>/dev/null || ss -tan 2>/dev/null)"
    elif command -v netstat >/dev/null; then
        conn_data="$(netstat -tanp 2>/dev/null || netstat -tan 2>/dev/null)"
    fi
    
    if [ -n "$conn_data" ]; then
        # Match the exact process name, shown as ("bash",pid=1 by ss and 1/bash by netstat
        local shell_names='(ba|da|z|k|a)?sh|nc(\.[a-z]+)?|netcat|ncat|socat|(python|perl|ruby)[0-9.]*'
        local shell_conns
        shell_conns="$(echo "$conn_data" | grep -E "(\(\"|[[:space:]][0-9]+/)(${shell_names})(\"|[[:space:]]|\$)" || echo '')"
        if [ -n "$shell_conns" ]; then
            print_finding "CRITICAL" "Active network connections associated with shell or interpreter binaries:"
            while IFS= read -r sc; do
                tee_report "    -> $sc"
            done <<< "$shell_conns"
        fi
        
        # Hunt for common reverse shell/attacker ports
        local attacker_ports="4444|1337|9001|9999|8080|9002|9003|5555|7777"
        local suspected_ports
        suspected_ports="$(echo "$conn_data" | grep -E ":(${attacker_ports})([[:space:]]|$)" || echo '')"
        if [ -n "$suspected_ports" ]; then
            print_finding "HIGH" "Connections involving common offensive/attacker ports detected:"
            while IFS= read -r sp; do
                tee_report "    -> $sp"
            done <<< "$suspected_ports"
        fi
    fi
    
    # ── 3. Interface Promiscuous Mode Check ────────────────────────────────────
    print_info "Auditing network interfaces for promiscuous mode (sniffers)..."
    
    local promisc_ifaces
    promisc_ifaces="$(ip link 2>/dev/null | grep -i "PROMISC" | awk -F: '{print $2}' | tr -d ' ' || echo '')"
    if [ -n "$promisc_ifaces" ]; then
        print_finding "HIGH" "Interfaces in PROMISCUOUS mode detected: ${promisc_ifaces}"
    else
        print_success "No network interfaces are running in promiscuous mode."
    fi
    
    # ── 4. DNS Tunneling & /etc/hosts Redirects Audit ─────────────────────────
    print_info "Auditing DNS configuration and /etc/hosts for static redirects..."
    
    if [ -f /etc/hosts ]; then
        local hosts_redirects
        hosts_redirects="$(grep -v '^#\|^[[:space:]]*$\|127.0.0.1\|::1\|localhost' /etc/hosts || echo '')"
        if [ -n "$hosts_redirects" ]; then
            print_finding "MEDIUM" "Static host redirects in /etc/hosts detected:"
            while IFS= read -r hr; do
                tee_report "    -> $hr"
            done <<< "$hosts_redirects"
        fi
    fi
}