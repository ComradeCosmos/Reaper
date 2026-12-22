#!/usr/bin/env bash
# =============================================================================
# MODULE: IOC Scanning & Database Matcher
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_ioc_hunt() {
    print_section "IOC SCANNING & DATABASE MATCHER"
    tee_report ""
    tee_report "--- IOC Database Hunt ---"
    
    local hash_db="${REAPER_ROOT}/iocs/malicious_hashes.txt"
    local ip_db="${REAPER_ROOT}/iocs/malicious_ips.txt"
    
    # ── 1. Hash-based running processes scan ──────────────────────────────────
    print_info "Calculating hashes for all running process binaries..."
    
    if [ -f "$hash_db" ]; then
        local known_hashes
        known_hashes="$(grep -v '^#' "$hash_db" 2>/dev/null | grep -v '^[[:space:]]*$' | awk '{print $1}' || echo '')"
        
        if [ -n "$known_hashes" ]; then
            local running_paths
            running_paths="$(find /proc -maxdepth 2 -path '/proc/[0-9]*/exe' -exec readlink {} \; 2>/dev/null | sort | uniq | grep -v '^[[:space:]]*$' || echo '')"
            
            local hash_matches=0
            if [ -n "$running_paths" ]; then
                while IFS= read -r path; do
                    [ -z "$path" ] && continue
                    [ ! -f "$path" ] && continue
                    
                    local file_sha
                    file_sha="$(sha256sum "$path" 2>/dev/null | awk '{print $1}' || echo '')"
                    [ -z "$file_sha" ] && continue
                    
                    if echo "$known_hashes" | grep -q "$file_sha" 2>/dev/null; then
                        hash_matches=$((hash_matches + 1))
                        print_finding "CRITICAL" "Running process binary matched malicious IOC hash: ${path} (Hash: ${file_sha})"
                    fi
                done <<< "$running_paths"
            fi
            
            [ "$hash_matches" -eq 0 ] && print_success "No running process binaries matched malicious hashes in database."
        else
            print_warning "IOC hash database is empty or has no active signatures."
        fi
    else
        print_warning "IOC hash database file (${hash_db}) not found."
    fi
    
    # ── 2. Network IP matching ────────────────────────────────────────────────
    print_info "Auditing active connections against malicious IP database..."
    
    if [ -f "$ip_db" ]; then
        local known_ips
        known_ips="$(grep -v '^#' "$ip_db" 2>/dev/null | grep -v '^[[:space:]]*$' | awk '{print $1}' || echo '')"
        
        if [ -n "$known_ips" ]; then
            local active_ips
            if command -v ss >/dev/null; then
                active_ips="$(ss -tan 2>/dev/null | awk '{print $5}' | sed -E 's/:[0-9*]+$//; s/[][]//g; s/%.*$//; s/^::ffff://' | sort | uniq | grep -v '^[[:space:]]*$' || echo '')"
            elif command -v netstat >/dev/null; then
                active_ips="$(netstat -tan 2>/dev/null | awk '{print $5}' | sed -E 's/:[0-9*]+$//; s/[][]//g; s/%.*$//; s/^::ffff://' | sort | uniq | grep -v '^[[:space:]]*$' || echo '')"
            else
                active_ips=""
            fi
            
            local ip_matches=0
            if [ -n "$active_ips" ]; then
                while IFS= read -r rip; do
                    [ -z "$rip" ] && continue
                    # Skip local or loopback connections
                    [[ "$rip" =~ ^(127\.|169\.254\.|0\.) ]] && continue
                    
                    if echo "$known_ips" | grep -qxF -- "$rip" 2>/dev/null; then
                        ip_matches=$((ip_matches + 1))
                        print_finding "CRITICAL" "Active network socket connected to blacklisted malicious C2 IP: ${rip}"
                    fi
                done <<< "$active_ips"
            fi
            
            [ "$ip_matches" -eq 0 ] && print_success "No active socket connections matched the C2 IP blacklist."
        else
            print_warning "IOC IP database is empty or has no active signatures."
        fi
    else
        print_warning "IOC IP database file (${ip_db}) not found."
    fi
    
    true
}
