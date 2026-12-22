#!/usr/bin/env bash
# =============================================================================
# MODULE: System Information & Baseline
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_system_info() {
    print_section "SYSTEM INFORMATION & BASELINE"
    tee_report ""
    tee_report "--- System Information ---"
    
    local host_name os_profile kernel_ver arch uptime_info current_time tz
    host_name="$(hostname 2>/dev/null || echo 'Unknown')"
    os_profile="${OS_NAME:-Unknown} ${OS_VERSION:-}"
    kernel_ver="$(uname -r 2>/dev/null || echo 'Unknown')"
    arch="$(uname -m 2>/dev/null || echo 'Unknown')"
    uptime_info="$(uptime -p 2>/dev/null || uptime || echo 'Unknown')"
    current_time="$(date)"
    tz="$(timedatectl 2>/dev/null | grep 'Time zone' | awk '{print $3}' || cat /etc/timezone 2>/dev/null || echo 'Unknown')"

    echo -e "  ${WHITE}┌─── System Profile ───────────────────────────────────────┐${RESET}"
    echo -e "  ${WHITE}│${RESET}  Hostname:     ${host_name}"
    echo -e "  ${WHITE}│${RESET}  OS:           ${os_profile}"
    echo -e "  ${WHITE}│${RESET}  Kernel:       ${kernel_ver}"
    echo -e "  ${WHITE}│${RESET}  Architecture: ${arch}"
    echo -e "  ${WHITE}│${RESET}  Uptime:       ${uptime_info}"
    echo -e "  ${WHITE}│${RESET}  Date/Time:    ${current_time}"
    echo -e "  ${WHITE}│${RESET}  Timezone:     ${tz}"
    echo -e "  ${WHITE}└───────────────────────────────────────────────────────────┘${RESET}"
    echo ""
    
    tee_report "Hostname: ${host_name}"
    tee_report "OS: ${os_profile}"
    tee_report "Kernel: ${kernel_ver}"
    tee_report "Architecture: ${arch}"
    tee_report "Uptime: ${uptime_info}"
    tee_report "Date/Time: ${current_time}"
    tee_report "Timezone: ${tz}"
    
    # ── 1. User accounts ──────────────────────────────────────────────────────
    print_info "Analyzing user accounts..."
    
    local total_users shell_users system_users
    total_users="$(getent passwd 2>/dev/null | wc -l || echo 0)"
    shell_users="$(getent passwd 2>/dev/null | grep -v 'nologin\|false' | wc -l || echo 0)"
    system_users=$((total_users - shell_users))
    
    tee_report "Total Accounts: ${total_users} (Interactive shells: ${shell_users}, System/Service: ${system_users})"
    
    # Find UID=0 accounts
    local uid_zero_users
    uid_zero_users="$(getent passwd 2>/dev/null | awk -F: '$3 == 0 {print $1}')"
    local count_uid_zero
    count_uid_zero="$(echo "$uid_zero_users" | wc -w || echo 0)"
    
    if [ "$count_uid_zero" -gt 1 ]; then
        print_finding "CRITICAL" "Multiple accounts with UID 0 detected: $(echo "$uid_zero_users" | tr '\n' ' ')"
    else
        print_success "Only one UID=0 account detected (root)"
    fi
    
    # List active logged-in users
    print_info "Checking active logged-in users..."
    local active_sessions
    active_sessions="$(who 2>/dev/null || w -h 2>/dev/null || echo '')"
    if [ -n "$active_sessions" ]; then
        tee_report "Active sessions:"
        while IFS= read -r session; do
            tee_report "  - $session"
        done <<< "$active_sessions"
    else
        print_info "No active remote login sessions detected via who/w."
    fi
    
    # Audit passwordless accounts. "*" and "!" mean password login is locked, not blank.
    print_info "Auditing shadow file for accounts with blank passwords..."
    if [ -r /etc/shadow ]; then
        local blank_pwd_accounts
        blank_pwd_accounts="$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null)"
        if [ -n "$blank_pwd_accounts" ]; then
            print_finding "HIGH" "Accounts with blank passwords in shadow: $(echo "$blank_pwd_accounts" | tr '\n' ' ')"
        else
            print_success "No accounts with blank password fields detected."
        fi
    else
        print_warning "Unable to read /etc/shadow. Skipping password integrity checks."
    fi
}