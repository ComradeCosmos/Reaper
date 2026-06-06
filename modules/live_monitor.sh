#!/usr/bin/env bash
# =============================================================================
# MODULE: Live Network & Log Monitor
# Reaper - Advanced Linux Threat Hunter
# =============================================================================

run_live_monitor() {
    print_section "LIVE NETWORK & LOG MONITOR"
    print_info "Starting live threat monitor dashboard..."
    print_info "Executing 5 sample iterations (press Ctrl+C to abort)..."
    
    local max_iterations=5
    local iteration=1
    
    while [ "$iteration" -le "$max_iterations" ]; do
        echo -e "\n================ [ Iteration ${iteration}/${max_iterations} - $(date '+%H:%M:%S') ] ================"
        
        # 1. CPU / Memory Quick Info
        if command -v uptime >/dev/null; then
            echo -e "  ${WHITE}Load Average:${RESET} $(uptime | awk -F'load average:' '{print $2}')"
        fi
        if [ -f /proc/meminfo ]; then
            local mem_total mem_free
            mem_total="$(grep MemTotal /proc/meminfo | awk '{print $2}')"
            mem_free="$(grep MemFree /proc/meminfo | awk '{print $2}')"
            local mem_used=$((mem_total - mem_free))
            echo -e "  ${WHITE}Memory Usage:${RESET} $((mem_used / 1024)) MB / $((mem_total / 1024)) MB"
        fi
        
        # 2. Top Resource Process
        echo -e "  ${WHITE}Top Process (by CPU):${RESET}"
        ps -eo pcpu,pmem,pid,user,comm --sort=-pcpu 2>/dev/null | head -3 | tail -n +2 | sed 's/^/    /'
        
        # 3. Newly Established Connections
        echo -e "  ${WHITE}Active Connections Count:${RESET}"
        if command -v ss >/dev/null; then
            echo -e "    TCP established: $(ss -t -a state established 2>/dev/null | wc -l || echo 0)"
            echo -e "    UDP connections: $(ss -u -a 2>/dev/null | wc -l || echo 0)"
        fi
        
        # 4. Tail auth log events if available
        local auth_log=""
        for log_file in /var/log/auth.log /var/log/secure; do
            [ -f "$log_file" ] && auth_log="$log_file" && break
        done
        
        if [ -n "$auth_log" ]; then
            echo -e "  ${WHITE}Recent Authentication Logs:${RESET}"
            tail -n 3 "$auth_log" | sed 's/^/    /'
        fi
        
        iteration=$((iteration + 1))
        [ "$iteration" -le "$max_iterations" ] && sleep 2
    done
    
    print_success "Live monitoring session completed."
}