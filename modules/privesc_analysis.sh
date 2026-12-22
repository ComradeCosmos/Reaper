#!/usr/bin/env bash
# =============================================================================
# MODULE: Privilege Escalation Analysis
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_privesc_analysis() {
    print_section "PRIVILEGE ESCALATION ANALYSIS"
    tee_report ""
    tee_report "--- Privilege Escalation Audit ---"
    
    # ── 1. Sudo configurations & current privileges ──────────────────────────
    print_info "Auditing sudo configuration permissions..."
    
    if [ -f /etc/sudoers ]; then
        local sudoers_perms
        sudoers_perms="$(stat -c "%a" /etc/sudoers 2>/dev/null || stat -f "%Lp" /etc/sudoers 2>/dev/null || echo '')"
        if [ -n "$sudoers_perms" ] && [ "$sudoers_perms" -ne 440 ] && [ "$sudoers_perms" -ne 400 ]; then
            print_finding "HIGH" "/etc/sudoers has unsafe file permissions: ${sudoers_perms} (should be 440)"
        else
            print_success "/etc/sudoers has safe permissions (${sudoers_perms:-440})."
        fi
    fi
    
    # ── 2. Capabilities audit ─────────────────────────────────────────────────
    print_info "Scanning for files with Linux capabilities..."
    
    if command -v getcap >/dev/null; then
        local caps_found
        caps_found="$(getcap -r /bin /sbin /usr/bin /usr/sbin /opt 2>/dev/null || echo '')"
        if [ -n "$caps_found" ]; then
            tee_report "Files with capabilities set:"
            while IFS= read -r cap_line; do
                [ -z "$cap_line" ] && continue
                tee_report "  - $cap_line"
            done <<< "$caps_found"
            
            # These capabilities can lead to root. newuidmap and newgidmap need them by design.
            local risky_caps
            risky_caps="$(echo "$caps_found" | grep -E 'cap_(setuid|setgid|setfcap|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner)' | grep -vE '^[^ ]*/new[ug]idmap ' || echo '')"
            if [ -n "$risky_caps" ]; then
                print_finding "HIGH" "Files with capabilities that can lead to root:"
                while IFS= read -r cap_line; do
                    tee_report "    -> $cap_line"
                done <<< "$risky_caps"
            fi
        else
            print_info "No file capabilities detected in standard binary directories."
        fi
    else
        print_warning "getcap utility not found. Skipping capabilities scan."
    fi
    
    # ── 3. Docker/LXD group membership check ──────────────────────────────────
    print_info "Checking for docker/lxd group privileges..."
    
    local docker_members lxd_members
    docker_members="$(getent group docker 2>/dev/null | cut -d: -f4 || echo '')"
    lxd_members="$(getent group lxd 2>/dev/null | cut -d: -f4 || echo '')"
    
    if [ -n "$docker_members" ]; then
        print_finding "HIGH" "Users in 'docker' group can escalate privileges: ${docker_members}"
    fi
    if [ -n "$lxd_members" ]; then
        print_finding "HIGH" "Users in 'lxd' group can escalate privileges: ${lxd_members}"
    fi
    
    [ -z "$docker_members" ] && [ -z "$lxd_members" ] && print_success "No interactive users found in docker or lxd security-sensitive groups."
    
    # ── 4. NFS no_root_squash audit ───────────────────────────────────────────
    print_info "Auditing NFS exports (/etc/exports)..."
    
    if [ -f /etc/exports ]; then
        local root_squash_exports
        root_squash_exports="$(grep -v '^#' /etc/exports 2>/dev/null | grep -i "no_root_squash" 2>/dev/null || echo '')"
        if [ -n "$root_squash_exports" ]; then
            print_finding "HIGH" "NFS exports with 'no_root_squash' detected (allows root escalation on mount):"
            while IFS= read -r re; do
                [ -z "$re" ] && continue
                tee_report "    -> $re"
            done <<< "$root_squash_exports"
        else
            print_success "No NFS exports with 'no_root_squash' detected."
        fi
    else
        print_info "NFS exports file /etc/exports not found."
    fi
    
    # ── 5. GTFOBins SUID candidates ──────────────────────────────────────────
    print_info "Scanning for common SUID binaries vulnerable to GTFOBins escape..."
    
    local gtfo_candidates=(
        "find" "vim" "nano" "python" "perl" "ruby" "ash" "bash" "sh" "zsh"
        "pkexec" "nmap" "strace" "gdb" "tcpdump" "tar" "zip" "cp" "mv" "dd"
    )
    
    local found_gtfo=0
    for binary in "${gtfo_candidates[@]}"; do
        local binary_path
        binary_path="$(which "$binary" 2>/dev/null || echo '')"
        [ -z "$binary_path" ] && continue
        
        # Check SUID bit (perm -4000)
        if [ -u "$binary_path" ]; then
            found_gtfo=1
            print_finding "CRITICAL" "GTFOBins SUID binary detected: ${binary_path} (perm: $(stat -c "%a" "$binary_path" 2>/dev/null || echo 'unknown'))"
        fi
    done
    
    [ "$found_gtfo" -eq 0 ] && print_success "No critical GTFOBins SUID files found."
    
    true
}
