#!/bin/bash
# ==========================================================================
# advanced.sh — Phase 6: Advanced Analysis
#   Multi-indicator correlation, statistical anomaly detection, and an
#   automated executive security summary tying every phase together.
# Depends on _compute_risk_scores() / _build_ip_metrics() from ip_analysis.sh.
# ==========================================================================

# --- Attack Pattern / Multiple Indicator Correlation ---
# An IP is "correlated" when it trips 2+ independent indicator categories —
# a much stronger signal than any single detection alone.
correlate_indicators() {
    section "ATTACK PATTERN CORRELATION"
    _compute_risk_scores

    local out="$WORK_DIR/correlated.tsv"
    awk -F'\t' -v floodT="${FLOOD_T:-100}" -v spikeT="${SPIKE_T:-30}" '
    {
        ip=$1; score=$2; level=$3; total=$4; sec=$7; ua=$8; login=$9; peak=$10
        indicators = 0
        list = ""
        if (sec > 0)        { indicators++; list = list "SecurityPayload," }
        if (ua > 0)         { indicators++; list = list "SuspiciousUA," }
        if (login >= 3)     { indicators++; list = list "LoginAbuse," }
        if (total >= floodT){ indicators++; list = list "Flood," }
        if (peak >= spikeT) { indicators++; list = list "Spike," }
        if (indicators >= 2) {
            sub(/,$/, "", list)
            print ip"\t"score"\t"level"\t"indicators"\t"list
        }
    }' "$RISK_TABLE" | sort -t$'\t' -k4,4 -rn -k2,2 -rn > "$out"

    local total; total=$(wc -l < "$out" | tr -d ' ')
    if [[ "$total" -eq 0 ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No IPs triggered multiple correlated attack indicators."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "ip,risk_score,threat_level,indicator_count,indicators"
        awk -F'\t' '{print $1","$2","$3","$4","$5}' "$out"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' '{printf "%s{\"ip\":\"%s\",\"risk_score\":%s,\"threat_level\":\"%s\",\"indicator_count\":%s,\"indicators\":\"%s\"}", (NR>1?",":""), $1,$2,$3,$4,$5}' "$out"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r ip score level count list; do
        local lc; lc=$(severity_color "$level")
        echo -e "  ${lc}${BOLD}${ip}${RESET}  score=${YELLOW}${score}${RESET}  level=${lc}${level}${RESET}"
        echo -e "    Indicators (${count}): ${MAGENTA}${list}${RESET}"
        echo ""
    done < "$out"
}

# --- Anomaly Detection ---
# Flags statistical outliers not necessarily caught by fixed-threshold
# detectors: request-volume z-score outliers, and IPs whose requests are
# almost entirely errors (near-100% error rate) with meaningful volume.
detect_anomalies() {
    section "ANOMALY DETECTION"
    _compute_risk_scores
    local out="$WORK_DIR/anomalies.tsv"

    awk -F'\t' '{s+=$4; n++; vals[n]=$4} END{
        if(n==0){print "0 0"; exit}
        m=s/n
        for(i=1;i<=n;i++) sq+=(vals[i]-m)^2
        sd=sqrt(sq/n)
        printf "%.4f %.4f", m, sd
    }' "$RISK_TABLE" > "$WORK_DIR/.reqstats"
    read -r mean stddev < "$WORK_DIR/.reqstats"

    awk -F'\t' -v mean="$mean" -v sd="$stddev" '
    {
        ip=$1; score=$2; level=$3; total=$4; uurls=$5; errrate=$6
        reason = ""
        z = (sd > 0) ? (total - mean) / sd : 0
        if (z >= 3)                       reason = reason "VolumeOutlier(z=" sprintf("%.1f", z) "),"
        if (errrate >= 90 && total >= 10) reason = reason "NearTotalErrorRate(" errrate "%),"
        if (uurls == 1 && total >= 200)   reason = reason "SingleURLFlood,"
        if (reason != "") {
            sub(/,$/, "", reason)
            print ip"\t"score"\t"level"\t"total"\t"errrate"\t"reason
        }
    }' "$RISK_TABLE" | sort -t$'\t' -k2,2 -rn > "$out"

    local total; total=$(wc -l < "$out" | tr -d ' ')
    if [[ "$total" -eq 0 ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No statistical anomalies detected."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "ip,risk_score,threat_level,total_requests,error_rate_pct,anomaly_reason"
        cat "$out" | tr '\t' ','
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' '{printf "%s{\"ip\":\"%s\",\"risk_score\":%s,\"threat_level\":\"%s\",\"total_requests\":%s,\"error_rate_pct\":%s,\"reason\":\"%s\"}", (NR>1?",":""), $1,$2,$3,$4,$5,$6}' "$out"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r ip score level total errrate reason; do
        echo -e "  ${YELLOW}[ANOMALY]${RESET} ${CYAN}${ip}${RESET}  requests=${total}  err_rate=${errrate}%"
        echo -e "    Reason: ${MAGENTA}${reason}${RESET}"
    done < "$out"
}

# --- Automated Security Summary ---
summarize_security() {
    section "AUTOMATED SECURITY SUMMARY"
    _compute_risk_scores

    local total_req unique_ips crit high med low
    total_req=$(wc -l < "$PARSED_FILE" | tr -d ' ')
    unique_ips=$(cut -f1 "$PARSED_FILE" | sort -u | wc -l | tr -d ' ')
    crit=$(awk -F'\t' '$3=="CRITICAL"' "$RISK_TABLE" | wc -l | tr -d ' ')
    high=$(awk -F'\t' '$3=="HIGH"' "$RISK_TABLE" | wc -l | tr -d ' ')
    med=$(awk -F'\t' '$3=="MEDIUM"' "$RISK_TABLE" | wc -l | tr -d ' ')
    low=$(awk -F'\t' '$3=="LOW"' "$RISK_TABLE" | wc -l | tr -d ' ')

    local combined="${SQLI_PATTERNS}|${XSS_PATTERNS}|${TRAVERSAL_PATTERNS}|${CMDI_PATTERNS}|${SENSITIVE_FILE_PATTERNS}|${WEBSHELL_PATTERNS}"
    local sqli_c xss_c trav_c cmdi_c sens_c shell_c ua_c
    sqli_c=$(awk -F'\t' -v p="$SQLI_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    xss_c=$(awk -F'\t' -v p="$XSS_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    trav_c=$(awk -F'\t' -v p="$TRAVERSAL_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    cmdi_c=$(awk -F'\t' -v p="$CMDI_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    sens_c=$(awk -F'\t' -v p="$SENSITIVE_FILE_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    shell_c=$(awk -F'\t' -v p="$WEBSHELL_PATTERNS" 'BEGIN{IGNORECASE=1}$4~p' "$PARSED_FILE" | wc -l | tr -d ' ')
    ua_c=$(awk -F'\t' -v p="$SUSPICIOUS_UA_PATTERNS" 'BEGIN{IGNORECASE=1}$9~p' "$PARSED_FILE" | wc -l | tr -d ' ')

    local top3; top3=$(head -3 "$RISK_TABLE")

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        printf '{"total_requests":%s,"unique_ips":%s,"critical_ips":%s,"high_ips":%s,"medium_ips":%s,"low_ips":%s,"sqli_hits":%s,"xss_hits":%s,"traversal_hits":%s,"cmdi_hits":%s,"sensitive_file_hits":%s,"webshell_hits":%s,"suspicious_ua_hits":%s}\n' \
            "$total_req" "$unique_ips" "$crit" "$high" "$med" "$low" "$sqli_c" "$xss_c" "$trav_c" "$cmdi_c" "$sens_c" "$shell_c" "$ua_c"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "metric,value"
        echo "total_requests,$total_req"; echo "unique_ips,$unique_ips"
        echo "critical_ips,$crit"; echo "high_ips,$high"; echo "medium_ips,$med"; echo "low_ips,$low"
        echo "sqli_hits,$sqli_c"; echo "xss_hits,$xss_c"; echo "traversal_hits,$trav_c"
        echo "cmdi_hits,$cmdi_c"; echo "sensitive_file_hits,$sens_c"; echo "webshell_hits,$shell_c"
        echo "suspicious_ua_hits,$ua_c"
        return
    fi

    printf "  %-24s %s\n" "Total Requests:" "$total_req"
    printf "  %-24s %s\n" "Unique IPs:" "$unique_ips"
    echo ""
    printf "  %sCRITICAL:%s %-5s  %sHIGH:%s %-5s  %sMEDIUM:%s %-5s  %sLOW:%s %-5s\n" \
        "${BOLD}${RED}" "$RESET" "$crit" "$RED" "$RESET" "$high" "$YELLOW" "$RESET" "$med" "$GREEN" "$RESET" "$low"
    echo ""
    echo -e "  ${BOLD}Detection Totals${RESET}"
    printf "    %-26s %s\n" "SQL Injection hits:"        "$sqli_c"
    printf "    %-26s %s\n" "XSS hits:"                  "$xss_c"
    printf "    %-26s %s\n" "Path Traversal hits:"       "$trav_c"
    printf "    %-26s %s\n" "Command Injection hits:"    "$cmdi_c"
    printf "    %-26s %s\n" "Sensitive File hits:"       "$sens_c"
    printf "    %-26s %s\n" "Web Shell hits:"             "$shell_c"
    printf "    %-26s %s\n" "Suspicious UA hits:"         "$ua_c"
    echo ""
    echo -e "  ${BOLD}Top 3 Riskiest IPs${RESET}"
    echo "$top3" | while IFS=$'\t' read -r ip score level total uurls errrate sec ua login peak; do
        local lc; lc=$(severity_color "$level")
        printf "    %s%-17s%s score=%-4s level=%s%-8s%s\n" "$CYAN" "$ip" "$RESET" "$score" "$lc" "$level" "$RESET"
    done
    echo ""
    if (( crit > 0 || high > 0 )); then
        echo -e "  ${RED}${BOLD}[!] Overall Assessment: Active malicious activity detected — investigate CRITICAL/HIGH IPs immediately.${RESET}"
    elif (( med > 0 )); then
        echo -e "  ${YELLOW}[!] Overall Assessment: Some suspicious activity present — worth reviewing.${RESET}"
    else
        echo -e "  ${GREEN}[+] Overall Assessment: No significant malicious activity detected.${RESET}"
    fi
}

run_advanced_analysis_all() {
    correlate_indicators
    detect_anomalies
    summarize_security
}
