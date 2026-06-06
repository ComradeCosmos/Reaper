#!/usr/bin/env bash
# =============================================================================
# MODULE: Filesystem Threat Hunt
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_filesystem_hunt() {
    print_section "FILESYSTEM THREAT HUNT"
    tee_report ""
    tee_report "--- Filesystem Threat Hunt ---"
    
    # ── 1. Hidden & executable files in temp folders ─────────────────────────
    print_info "Scanning /tmp, /dev/shm, /var/tmp for hidden and executable files..."
    
    local temp_dirs=("/tmp" "/dev/shm" "/var/tmp")
    local found_temp_files=0
    
    for t_dir in "${temp_dirs[@]}"; do
        [ ! -d "$t_dir" ] && continue
        
        local files
        files="$(find "$t_dir" -type f \( -name ".*" -o -perm -111 \) 2>/dev/null || echo '')"
        
        if [ -n "$files" ]; then
            found_temp_files=1
            print_finding "HIGH" "Suspicious file(s) found in ${t_dir} (hidden or executable):"
            while IFS= read -r f; do
                [ -z "$f" ] && continue
                local details
                details="$(ls -la "$f" 2>/dev/null || echo "$f")"
                tee_report "    -> $details"
            done <<< "$files"
        fi
    done
    
    [ "$found_temp_files" -eq 0 ] && print_success "No suspicious hidden or executable files detected in temp directories."
    
    # ── 2. SUID/SGID audit ────────────────────────────────────────────────────
    print_info "Auditing SUID/SGID binaries..."
    
    local suid_files
    suid_files="$(find /bin /sbin /usr/bin /usr/sbin /opt -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -50 || echo '')"
    
    if [ -n "$suid_files" ]; then
        tee_report "SUID/SGID files (first 50 shown):"
        while IFS= read -r s_file; do
            [ -z "$s_file" ] && continue
            tee_report "  - $s_file"
        done <<< "$suid_files"
    else
        print_info "No SUID/SGID files detected in standard bin paths."
    fi
    
    # ── 3. World-writable files/directories ──────────────────────────────────
    print_info "Auditing world-writable directories and files..."
    
    local ww_dirs
    ww_dirs="$(find /etc /var /opt /home -type d -perm -0002 2>/dev/null | grep -v 'reports\|logs\|tmp' | head -20 || echo '')"
    if [ -n "$ww_dirs" ]; then
        print_finding "MEDIUM" "World-writable directories detected (excluding temp/reports/logs):"
        while IFS= read -r d; do
            [ -z "$d" ] && continue
            tee_report "    -> $d"
        done <<< "$ww_dirs"
    fi
    
    local ww_files
    ww_files="$(find /etc /opt /home -type f -perm -0002 2>/dev/null | head -20 || echo '')"
    if [ -n "$ww_files" ]; then
        print_finding "HIGH" "World-writable files in system/user directories detected:"
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            tee_report "    -> $f"
        done <<< "$ww_files"
    else
        print_success "No unusual world-writable files found."
    fi
    
    # ── 4. Recently modified system binaries ──────────────────────────────────
    print_info "Scanning for system binaries modified in the last 14 days..."
    
    local modified_binaries
    modified_binaries="$(find /bin /sbin /usr/bin /usr/sbin -type f -mtime -14 2>/dev/null || echo '')"
    
    if [ -n "$modified_binaries" ]; then
        print_finding "HIGH" "System binaries modified in the last 14 days detected:"
        while IFS= read -r mb; do
            [ -z "$mb" ] && continue
            local mb_details
            mb_details="$(ls -la "$mb" 2>/dev/null || echo "$mb")"
            tee_report "    -> $mb_details"
        done <<< "$modified_binaries"
    else
        print_success "No system binaries in /bin or /sbin were modified in the last 14 days."
    fi
}