#!/usr/bin/env bash
# =============================================================================
# MODULE: Authentication & Login Analysis
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_auth_analysis() {
    print_section "AUTHENTICATION & LOGIN ANALYSIS"
    tee_report ""
    tee_report "--- Authentication Analysis ---"
    
    # ── 1. Failed SSH login attempts ─────────────────────────────────────────
    print_info "Analyzing SSH failed login attempts..."
    
    local auth_log=""
    for log_file in /var/log/auth.log /var/log/secure /var/log/messages; do
        [ -f "$log_file" ] && auth_log="$log_file" && break
    done
    
    if [ -n "$auth_log" ]; then
        local failed_ips
        failed_ips="$(grep -i "Failed password\|Invalid user\|authentication failure" "$auth_log" 2>/dev/null | \
                     grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' 2>/dev/null | \
                     sort | uniq -c | sort -rn | head -20 || true)"
        
        if [ -n "$failed_ips" ]; then
            local total_fails
            total_fails="$(grep -ic "Failed password\|Invalid user" "$auth_log" 2>/dev/null || echo 0)"
            print_finding "INFO" "Total failed authentication attempts in log: ${total_fails}"
            
            while IFS= read -r line; do
                [ -z "$line" ] && continue
                local count ip
                count="$(echo "$line" | awk '{print $1}' || echo 0)"
                ip="$(echo "$line" | awk '{print $2}' || echo '')"
                
                [ -z "$ip" ] && continue
                
                if [ "$count" -ge 100 ]; then
                    print_finding "CRITICAL" "Potential brute force attack detected from IP ${ip} (${count} failed attempts)"
                elif [ "$count" -ge 20 ]; then
                    print_finding "HIGH" "High number of failed attempts from IP ${ip} (${count} attempts)"
                else
                    print_finding "MEDIUM" "Failed login attempts from IP ${ip} (${count} attempts)"
                fi
            done <<< "$failed_ips"
        else
            print_success "No failed SSH login attempts detected in log."
        fi
    else
        print_warning "Auth log file (/var/log/auth.log or /var/log/secure) not found or not readable."
    fi
    
    # ── 2. Successful SSH Logins ──────────────────────────────────────────────
    print_info "Checking recent successful logins..."
    if [ -n "$auth_log" ]; then
        local success_logins
        success_logins="$(grep -i "Accepted password\|Accepted publickey\|session opened for user" "$auth_log" 2>/dev/null | tail -10 || true)"
        if [ -n "$success_logins" ]; then
            tee_report "Recent successful login logs:"
            while IFS= read -r log_line; do
                [ -z "$log_line" ] && continue
                tee_report "  - $log_line"
            done <<< "$success_logins"
        fi
    fi
    
    # ── 3. Sudo Audit & Passwordless Sudo ─────────────────────────────────────
    print_info "Auditing sudo permissions & rules..."
    
    local sudoers_files=("/etc/sudoers")
    if [ -d /etc/sudoers.d ]; then
        local files
        files="$(find /etc/sudoers.d -type f 2>/dev/null || echo '')"
        for f in $files; do
            [ -f "$f" ] && sudoers_files+=("$f")
        done
    fi
    
    local found_nopasswd=0
    for file in "${sudoers_files[@]}"; do
        if [ -r "$file" ]; then
            local nopasswd_rules
            nopasswd_rules="$(grep -v '^[[:space:]]*#' "$file" 2>/dev/null | grep -i "NOPASSWD" || true)"
            if [ -n "$nopasswd_rules" ]; then
                found_nopasswd=1
                print_finding "HIGH" "Passwordless sudo rule detected in ${file}:"
                while IFS= read -r rule; do
                    [ -z "$rule" ] && continue
                    tee_report "    -> $rule"
                done <<< "$nopasswd_rules"
            fi
        fi
    done
    [ "$found_nopasswd" -eq 0 ] && print_success "No passwordless sudo rules detected in standard configuration files."
    
    # ── 4. Authorized Keys Audit ──────────────────────────────────────────────
    print_info "Auditing user SSH authorized_keys files..."
    local ssh_keys_found=0
    if [ -f /etc/passwd ]; then
        while IFS=: read -r user _ _ _ _ home shell; do
            # Ignore system accounts with no shell
            [[ "$shell" =~ nologin|false ]] && continue
            [ ! -d "$home" ] && continue
            
            local auth_key_file="${home}/.ssh/authorized_keys"
            if [ -f "$auth_key_file" ]; then
                ssh_keys_found=1
                local keys_count
                keys_count="$(grep -v '^[[:space:]]*#' "$auth_key_file" 2>/dev/null | grep -v '^[[:space:]]*$' | wc -l || echo 0)"
                
                if [ "$keys_count" -gt 0 ]; then
                    print_finding "INFO" "User [${user}] has ${keys_count} SSH key(s) in authorized_keys"
                    # Check permissions
                    local perms
                    perms="$(stat -c "%a" "$auth_key_file" 2>/dev/null || stat -f "%Lp" "$auth_key_file" 2>/dev/null || echo '')"
                    if [ -n "$perms" ] && [ "$perms" -ne 600 ] && [ "$perms" -ne 400 ]; then
                        print_finding "MEDIUM" "User [${user}] authorized_keys file has unsafe permissions: ${perms} (should be 600)"
                    fi
                fi
            fi
        done < /etc/passwd
    fi
    
    if [ "$ssh_keys_found" -eq 0 ]; then
        print_success "No active authorized_keys files found in user home directories."
    fi
    
    true
}