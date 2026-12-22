#!/usr/bin/env bash
# =============================================================================
# MODULE: Persistence Mechanism Detection
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_persistence_detection() {
    print_section "PERSISTENCE MECHANISM DETECTION"
    tee_report ""
    tee_report "--- Persistence Detection ---"
    
    # ── 1. Crontab analysis ───────────────────────────────────────────────────
    print_info "Scanning all crontabs for suspicious entries..."
    
    local cron_locations=(
        "/etc/crontab"
        "/etc/cron.d"
        "/etc/cron.daily"
        "/etc/cron.hourly"
        "/etc/cron.weekly"
        "/etc/cron.monthly"
        "/var/spool/cron"
        "/var/spool/cron/crontabs"
    )
    
    local suspicious_cron_patterns=(
        "/tmp/" "/dev/shm/" "/var/tmp/"  # Temporary folders
        "wget\|curl"                      # Download tools
        "\(^\|[^[:alnum:]_.-]\)\(nc\|ncat\|netcat\) "  # Reverse shells, but not "rsync "
        "base64\|xxd"                    # Obfuscators
        "\(^\|[^[:alnum:]_.-]\)\(ba\|da\|z\|k\)\?sh -i"  # Interactive shells, but not "ssh -i"
        "python.*-c\|perl.*-e\|ruby.*-e" # Python/Perl scripts
    )
    
    local suspicious_cron_count=0
    
    for location in "${cron_locations[@]}"; do
        if [ -d "$location" ]; then
            # Search all files inside the directory
            local files
            files="$(find "$location" -type f 2>/dev/null || echo '')"
            for f in $files; do
                [ ! -f "$f" ] && continue
                local content
                content="$(grep -v '^#\|^[[:space:]]*$' "$f" 2>/dev/null || true)"
                [ -z "$content" ] && continue
                
                for pattern in "${suspicious_cron_patterns[@]}"; do
                    local matched
                    matched="$(echo "$content" | grep -i "$pattern" 2>/dev/null || true)"
                    if [ -n "$matched" ]; then
                        suspicious_cron_count=$((suspicious_cron_count + 1))
                        print_finding "HIGH" "Suspicious crontab entry detected in ${f} (Matches pattern: ${pattern}):"
                        while IFS= read -r m; do
                            [ -z "$m" ] && continue
                            tee_report "    -> $m"
                        done <<< "$matched"
                    fi
                done
            done
        elif [ -f "$location" ]; then
            local content
            content="$(grep -v '^#\|^[[:space:]]*$' "$location" 2>/dev/null || true)"
            [ -z "$content" ] && continue
            
            for pattern in "${suspicious_cron_patterns[@]}"; do
                local matched
                matched="$(echo "$content" | grep -i "$pattern" 2>/dev/null || true)"
                if [ -n "$matched" ]; then
                    suspicious_cron_count=$((suspicious_cron_count + 1))
                    print_finding "HIGH" "Suspicious crontab entry detected in ${location} (Matches pattern: ${pattern}):"
                    while IFS= read -r m; do
                        [ -z "$m" ] && continue
                        tee_report "    -> $m"
                    done <<< "$matched"
                fi
            done
        fi
    done
    
    if [ "$suspicious_cron_count" -eq 0 ]; then
        print_success "No suspicious cron entries detected."
    fi
    
    # ── 2. Systemd Services Audit ─────────────────────────────────────────────
    print_info "Auditing user-defined systemd services for shell execution hooks..."
    
    local service_paths=(
        "/etc/systemd/system"
        "/lib/systemd/system"
        "/usr/lib/systemd/system"
        "/root/.config/systemd/user"
    )
    
    # Match whole command names and paths, so "sync" is not read as "nc"
    local edge='(^|[^[:alnum:]_.-])'
    local suspicious_commands="${edge}((nc|ncat|netcat|curl|wget|base64)([[:space:]]|\$)|(ba|da|z|k)?sh[[:space:]]+-[a-z]*i)|/dev/(tcp|udp)/"
    local temp_paths="${edge}/(tmp|var/tmp|dev/shm)(/|[[:space:]]|\$)"
    
    local systemd_alerts=0
    local real_path checked_paths=" "
    for s_path in "${service_paths[@]}"; do
        [ ! -d "$s_path" ] && continue
        
        # /lib is often a link to /usr/lib, so skip folders already checked
        real_path="$(readlink -f "$s_path")"
        [[ "$checked_paths" == *" $real_path "* ]] && continue
        checked_paths+="$real_path "
        
        # Look for unit files executing binaries out of /tmp, /dev/shm, /var/tmp or running reverse shells
        local suspicious_units
        suspicious_units="$(find "$s_path" -maxdepth 2 -type f -name "*.service" 2>/dev/null || echo '')"
        for unit in $suspicious_units; do
            [ ! -f "$unit" ] && continue
            local exec_start
            exec_start="$(grep -iE '^[[:space:]]*ExecStart' "$unit" 2>/dev/null || true)"
            [ -z "$exec_start" ] && continue
            
            if grep -qE "${suspicious_commands}|${temp_paths}" <<< "$exec_start"; then
                systemd_alerts=$((systemd_alerts + 1))
                print_finding "CRITICAL" "Suspicious systemd service configuration in ${unit}:"
                tee_report "    -> $exec_start"
            fi
        done
    done
    
    if [ "$systemd_alerts" -eq 0 ]; then
        print_success "No suspicious custom systemd units detected."
    fi
    
    # ── 3. Shell Profile Hooks (.bashrc, .profile, etc.) ──────────────────────
    print_info "Scanning system-wide and user shell profiles for backdoors..."
    
    local global_profiles=(
        "/etc/profile"
        "/etc/bash.bashrc"
        "/etc/environment"
    )
    
    # Add files from /etc/profile.d/
    if [ -d /etc/profile.d ]; then
        local files
        files="$(find /etc/profile.d -type f 2>/dev/null || echo '')"
        for f in $files; do
            [ -f "$f" ] && global_profiles+=("$f")
        done
    fi
    
    local profile_hits=0
    for gp in "${global_profiles[@]}"; do
        [ ! -f "$gp" ] && continue
        local hit
        hit="$(grep -v '^#\|^[[:space:]]*$' "$gp" 2>/dev/null | grep -E "$suspicious_commands" 2>/dev/null || true)"
        if [ -n "$hit" ]; then
            profile_hits=$((profile_hits + 1))
            print_finding "HIGH" "Potential persistence hook in global profile ${gp}:"
            while IFS= read -r l; do
                [ -z "$l" ] && continue
                tee_report "    -> $l"
            done <<< "$hit"
        fi
    done
    
    if [ "$profile_hits" -eq 0 ]; then
        print_success "No suspicious global shell profile hooks detected."
    fi
    
    true
}