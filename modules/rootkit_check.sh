#!/usr/bin/env bash
# =============================================================================
# MODULE: Rootkit & Kernel Check
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_rootkit_check() {
    print_section "ROOTKIT & KERNEL CHECK"
    tee_report ""
    tee_report "--- Rootkit & Kernel Audit ---"
    
    # ── 1. Library Injection (ld.so.preload) Audit ────────────────────────────
    print_info "Checking for system library injection hooks (/etc/ld.so.preload)..."
    
    if [ -f /etc/ld.so.preload ]; then
        local preload_content
        preload_content="$(grep -v '^#' /etc/ld.so.preload 2>/dev/null || echo '')"
        if [ -n "$preload_content" ]; then
            print_finding "CRITICAL" "/etc/ld.so.preload is present and active! (Potential Userland Rootkit / System Hijack):"
            tee_report "    -> $preload_content"
        else
            print_success "/etc/ld.so.preload is present but empty."
        fi
    else
        print_success "/etc/ld.so.preload is not present (normal configuration)."
    fi
    
    # ── 2. Kernel modules (LKM) audit ─────────────────────────────────────────
    print_info "Auditing loaded kernel modules..."
    
    if [ -f /proc/modules ]; then
        local modules_count
        modules_count="$(wc -l < /proc/modules || echo 0)"
        tee_report "Total loaded kernel modules: ${modules_count}"
        
        # Scan for common rootkit LKM names (diamorphine, reptile, etc.)
        local rootkit_lkms
        rootkit_lkms="$(grep -Ei "diamorphine|reptile|suckit|mafix|kbeast|vlany" /proc/modules 2>/dev/null || echo '')"
        if [ -n "$rootkit_lkms" ]; then
            print_finding "CRITICAL" "Known rootkit kernel module signatures matched in /proc/modules:"
            while IFS= read -r lkm; do
                [ -z "$lkm" ] && continue
                tee_report "    -> $lkm"
            done <<< "$rootkit_lkms"
        else
            print_success "No known rootkit LKM module signatures detected in active modules list."
        fi
    else
        print_warning "/proc/modules is missing or not readable."
    fi
    
    # ── 3. System Binary Package Integrity ────────────────────────────────────
    print_info "Verifying system command binary integrity (dpkg/rpm)..."
    
    # Both tools print "5" in the third column when a file's checksum has changed,
    # for example "??5??????" from dpkg and "S.5....T." from rpm
    local changed_binary='^(..5[^[:space:]]*|missing)[[:space:]]+/(bin|sbin|usr/bin|usr/sbin)/'
    
    # Check if package managers are available to verify binaries
    if command -v dpkg >/dev/null; then
        print_info "dpkg package manager found. Auditing core utilities integrity..."
        local dpkg_changes
        dpkg_changes="$(dpkg -V coreutils procps iproute2 systemd login 2>/dev/null | grep -E "$changed_binary" || echo '')"
        if [ -n "$dpkg_changes" ]; then
            print_finding "HIGH" "Modified system utility files detected via dpkg verification:"
            while IFS= read -r change; do
                [ -z "$change" ] && continue
                tee_report "    -> $change"
            done <<< "$dpkg_changes"
        else
            print_success "Critical system package binaries passed integrity checks."
        fi
    elif command -v rpm >/dev/null; then
        print_info "rpm package manager found. Auditing core utilities integrity..."
        local rpm_changes
        rpm_changes="$(rpm -Va 2>/dev/null | grep -E "$changed_binary" || echo '')"
        if [ -n "$rpm_changes" ]; then
            print_finding "HIGH" "Modified system utility files detected via rpm verification:"
            while IFS= read -r change; do
                [ -z "$change" ] && continue
                tee_report "    -> $change"
            done <<< "$rpm_changes"
        else
            print_success "Critical system binaries passed rpm integrity verification."
        fi
    else
        print_warning "Neither dpkg nor rpm is available to perform binary integrity audits."
    fi
}