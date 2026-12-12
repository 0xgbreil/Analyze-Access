#!/bin/bash
# ==========================================================================
# ip_analysis.sh — Phase 4: IP Behavior & Risk Analysis
#   Per-IP statistics, error rates, security-signal aggregation, weighted
#   risk scoring, and threat-level classification (LOW/MEDIUM/HIGH/CRITICAL).
#
# Risk model (0-100, capped):
#   +up to 20  -> error rate (4xx/5xx as % of the IP's own traffic)
#   +up to 30  -> security-pattern hits (SQLi/XSS/traversal/cmdi/etc.)
#   +10        -> any suspicious User-Agent match
#   +10..20    -> login/auth endpoint hammering (login abuse / brute force)
#   +20        -> total request volume over the flood threshold
#   +15        -> single-minute request spike over threshold
# Thresholds: LOW <25, MEDIUM 25-49, HIGH 50-74, CRITICAL 75-100
# ==========================================================================

RISK_SECURITY_PATTERNS_COMBINED="${SQLI_PATTERNS}|${XSS_PATTERNS}|${TRAVERSAL_PATTERNS}|${CMDI_PATTERNS}|${SENSITIVE_FILE_PATTERNS}|${WEBSHELL_PATTERNS}"

# _build_ip_metrics: single (multi-pass but source-file-only) computation of
# every per-IP metric needed for risk scoring. Cheap because each pass is a
# simple awk/sort/uniq over the already-parsed TSV, and results are cached
# to disk so repeated flags (--risk then --profile) don't recompute.
_build_ip_metrics() {
    local d="$WORK_DIR/ipmetrics"
    [[ -f "$d/.done" ]] && return 0
    mkdir -p "$d"

    cut -f1 "$PARSED_FILE" | sort | uniq -c | awk '{print $2"\t"$1}' > "$d/total.tsv"

    awk -F'\t' '$6 ~ /^[45]/ {print $1}' "$PARSED_FILE" | sort | uniq -c | \
        awk '{print $2"\t"$1}' > "$d/errors.tsv"

    awk -F'\t' -v pat="$RISK_SECURITY_PATTERNS_COMBINED" 'BEGIN{IGNORECASE=1} $4 ~ pat {print $1}' "$PARSED_FILE" | \
        sort | uniq -c | awk '{print $2"\t"$1}' > "$d/security.tsv"

    awk -F'\t' -v pat="$SUSPICIOUS_UA_PATTERNS" 'BEGIN{IGNORECASE=1} $9 ~ pat {print $1}' "$PARSED_FILE" | \
        sort | uniq -c | awk '{print $2"\t"$1}' > "$d/ua.tsv"

    awk -F'\t' -v pat="$LOGIN_ENDPOINT_PATTERNS" 'BEGIN{IGNORECASE=1} $4 ~ pat {print $1}' "$PARSED_FILE" | \
        sort | uniq -c | awk '{print $2"\t"$1}' > "$d/login.tsv"

    cut -f1,4 "$PARSED_FILE" | sort -u | cut -f1 | sort | uniq -c | \
        awk '{print $2"\t"$1}' > "$d/urls.tsv"

    awk -F'\t' '{print $1"\t"substr($2,1,17)}' "$PARSED_FILE" | sort | uniq -c | \
        awk '{ if($1+0>max[$2]) max[$2]=$1+0 } END{ for(ip in max) print ip"\t"max[ip] }' > "$d/spike.tsv"

    touch "$d/.done"
}

# _compute_risk_scores: merges the per-IP metric files into a single
# ip -> score/level/detail table, sorted by score descending.
_compute_risk_scores() {
    _build_ip_metrics
    local d="$WORK_DIR/ipmetrics"
    RISK_TABLE="$WORK_DIR/risk_scores.tsv"
    [[ -f "$RISK_TABLE" ]] && return 0

    local median_reqs flood_t spike_t
    median_reqs=$(sort -n -t$'\t' -k2,2 "$d/total.tsv" | awk -F'\t' '{a[NR]=$2} END{ if(NR==0){print 0; exit} mid=int((NR+1)/2); if(NR%2==1) print a[mid]; else print (a[mid]+a[mid+1])/2 }')
    flood_t=$(awk -v m="$median_reqs" -v f="${FLOOD_MULTIPLIER:-8}" 'BEGIN{t=m*f; if(t<100)t=100; printf "%.0f", t}')
    spike_t="${SPIKE_THRESHOLD:-30}"
    # Exposed for other modules (advanced.sh correlation/anomaly detection)
    FLOOD_T="$flood_t"
    SPIKE_T="$spike_t"
    MEDIAN_REQS="$median_reqs"

    awk -F'\t' -v floodT="$flood_t" -v spikeT="$spike_t" '
    {
        ip = $1; val = $2 + 0
        if (FILENAME ~ /total\.tsv$/)    tot[ip]   = val
        else if (FILENAME ~ /errors\.tsv$/)   err[ip]   = val
        else if (FILENAME ~ /security\.tsv$/) sec[ip]   = val
        else if (FILENAME ~ /ua\.tsv$/)       ua[ip]    = val
        else if (FILENAME ~ /login\.tsv$/)    login[ip] = val
        else if (FILENAME ~ /urls\.tsv$/)     urls[ip]  = val
        else if (FILENAME ~ /spike\.tsv$/)    spike[ip] = val
        if (!(ip in seen)) { seen[ip] = 1; order[++n] = ip }
    }
    END {
        for (i = 1; i <= n; i++) {
            ip = order[i]
            t = tot[ip]+0; e = err[ip]+0; s = sec[ip]+0
            u = ua[ip]+0; l = login[ip]+0; ur = urls[ip]+0; sp = spike[ip]+0
            errrate = (t > 0) ? (e / t * 100) : 0

            score = 0
            errpts = errrate * 0.5; if (errpts > 20) errpts = 20
            score += errpts
            secpts = s * 8; if (secpts > 30) secpts = 30
            score += secpts
            if (u > 0) score += 10
            if (l >= 10) score += 20; else if (l >= 3) score += 10
            if (t >= floodT) score += 20
            if (sp >= spikeT) score += 15
            if (score > 100) score = 100

            level = "LOW"
            if (score >= 75) level = "CRITICAL"
            else if (score >= 50) level = "HIGH"
            else if (score >= 25) level = "MEDIUM"

            printf "%s\t%d\t%s\t%d\t%d\t%.1f\t%d\t%d\t%d\t%d\n", ip, score, level, t, ur, errrate, s, u, l, sp
        }
    }' "$d/total.tsv" "$d/errors.tsv" "$d/security.tsv" "$d/ua.tsv" "$d/login.tsv" "$d/urls.tsv" "$d/spike.tsv" | \
    sort -t$'\t' -k2,2 -rn > "$RISK_TABLE"
}
# risk_scores.tsv columns: ip score level total_reqs unique_urls err_rate% sec_hits ua_hits login_hits peak_per_min

# --- IP Behavior Profiling / Per-IP Statistics (single IP deep-dive) ---
profile_ip() {
    local ip="$1"
    [[ -z "$ip" ]] && die "--profile requires --ip <address>"
    _compute_risk_scores
    section "IP PROFILE: $ip"

    local row; row=$(awk -F'\t' -v ip="$ip" '$1==ip{print; found=1} END{if(!found) exit 1}' "$RISK_TABLE")
    if [[ -z "$row" ]]; then
        warn "No traffic found for IP '$ip' in this log."
        return
    fi
    IFS=$'\t' read -r rip score level total uurls errrate sec ua login peak <<< "$row"

    local methods statuses first_ts last_ts top_paths
    methods=$(awk -F'\t' -v ip="$ip" '$1==ip{print $3}' "$PARSED_FILE" | sort | uniq -c | sort -rn | \
        awk '{printf "%s:%s ", $2, $1}')
    statuses=$(awk -F'\t' -v ip="$ip" '$1==ip{print $6}' "$PARSED_FILE" | sort | uniq -c | sort -rn | \
        awk '{printf "%s:%s ", $2, $1}')
    first_ts=$(awk -F'\t' -v ip="$ip" '$1==ip{print $2; exit}' "$PARSED_FILE")
    last_ts=$(awk -F'\t' -v ip="$ip" '$1==ip{print $2}' "$PARSED_FILE" | tail -1)
    top_paths=$(awk -F'\t' -v ip="$ip" '$1==ip{print $4}' "$PARSED_FILE" | sort | uniq -c | sort -rn | head -5)

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        printf '{"ip":"%s","risk_score":%s,"threat_level":"%s","total_requests":%s,"unique_urls":%s,"error_rate_pct":%s,"security_hits":%s,"suspicious_ua_hits":%s,"login_endpoint_hits":%s,"peak_requests_per_minute":%s,"first_seen":"%s","last_seen":"%s"}\n' \
            "$ip" "$score" "$level" "$total" "$uurls" "$errrate" "$sec" "$ua" "$login" "$peak" "$first_ts" "$last_ts"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "ip,risk_score,threat_level,total_requests,unique_urls,error_rate_pct,security_hits,ua_hits,login_hits,peak_per_min,first_seen,last_seen"
        echo "$ip,$score,$level,$total,$uurls,$errrate,$sec,$ua,$login,$peak,$first_ts,$last_ts"
        return
    fi

    local lc; lc=$(severity_color "$level")
    printf "  %-24s %s\n" "IP Address:"          "$ip"
    printf "  %-24s %s%s%s (%s/100)\n" "Threat Level:" "$lc" "$level" "$RESET" "$score"
    printf "  %-24s %s\n" "Total Requests:"       "$total"
    printf "  %-24s %s\n" "Unique URLs:"          "$uurls"
    printf "  %-24s %s%%\n" "Error Rate:"         "$errrate"
    printf "  %-24s %s\n" "Security Pattern Hits:" "$sec"
    printf "  %-24s %s\n" "Suspicious UA Hits:"   "$ua"
    printf "  %-24s %s\n" "Login Endpoint Hits:"  "$login"
    printf "  %-24s %s\n" "Peak Requests/Minute:" "$peak"
    printf "  %-24s %s\n" "First Seen:"           "$first_ts"
    printf "  %-24s %s\n" "Last Seen:"             "$last_ts"
    printf "  %-24s %s\n" "Methods Used:"          "$methods"
    printf "  %-24s %s\n" "Status Codes:"          "$statuses"
    echo -e "\n  ${BOLD}Top Requested Paths:${RESET}"
    echo "$top_paths" | awk -v c="$CYAN" -v r="$RESET" '{cnt=$1; $1=""; sub(/^ /,""); printf "    %s%-6s%s %s\n", c, cnt, r, $0}'
}

# --- Risk Scoring / Top Suspicious IPs table ---
show_risk_table() {
    _compute_risk_scores
    section "IP RISK SCORING"

    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "ip,risk_score,threat_level,total_requests,unique_urls,error_rate_pct,security_hits,ua_hits,login_hits,peak_per_min"
        head -n "$TOP_N" "$RISK_TABLE" | awk -F'\t' '{print $1","$2","$3","$4","$5","$6","$7","$8","$9","$10}'
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; head -n "$TOP_N" "$RISK_TABLE" | awk -F'\t' '{printf "%s{\"ip\":\"%s\",\"risk_score\":%s,\"threat_level\":\"%s\",\"total_requests\":%s,\"unique_urls\":%s,\"error_rate_pct\":%s,\"security_hits\":%s,\"ua_hits\":%s,\"login_hits\":%s,\"peak_per_min\":%s}", (NR>1?",":""), $1,$2,$3,$4,$5,$6,$7,$8,$9,$10}'; echo ']'; }
        return
    fi

    printf "  %-17s %-6s %-9s %-8s %-8s %-9s\n" "IP" "SCORE" "LEVEL" "REQUESTS" "URLS" "ERR%"
    hr
    head -n "$TOP_N" "$RISK_TABLE" | while IFS=$'\t' read -r ip score level total uurls errrate sec ua login peak; do
        local lc; lc=$(severity_color "$level")
        printf "  %-17s %s%-6s%s %s%-9s%s %-8s %-8s %-9s\n" "$ip" "$lc" "$score" "$RESET" "$lc" "$level" "$RESET" "$total" "$uurls" "${errrate}%"
    done
}

# --- Top Threats Ranking (alias view emphasising security signal counts) ---
show_top_threats() {
    _compute_risk_scores
    section "TOP THREATS RANKING"

    local rows; rows=$(awk -F'\t' '$3=="HIGH" || $3=="CRITICAL"' "$RISK_TABLE" | head -n "$TOP_N")
    if [[ -z "$rows" ]]; then
        info "No HIGH or CRITICAL risk IPs identified."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "rank,ip,risk_score,threat_level,security_hits,login_hits,ua_hits"
        echo "$rows" | awk -F'\t' '{print NR","$1","$2","$3","$7","$9","$8}'
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; echo "$rows" | awk -F'\t' '{printf "%s{\"rank\":%s,\"ip\":\"%s\",\"risk_score\":%s,\"threat_level\":\"%s\",\"security_hits\":%s,\"login_hits\":%s,\"ua_hits\":%s}", (NR>1?",":""), NR,$1,$2,$3,$7,$9,$8}'; echo ']'; }
        return
    fi
    local rank=1
    echo "$rows" | while IFS=$'\t' read -r ip score level total uurls errrate sec ua login peak; do
        local lc; lc=$(severity_color "$level")
        printf "  %s#%-3s%s %s%-17s%s score=%s%-4s%s level=%s%-8s%s sec_hits=%-4s login_hits=%-4s ua_hits=%s\n" \
            "$BOLD" "$rank" "$RESET" "$CYAN" "$ip" "$RESET" "$YELLOW" "$score" "$RESET" "$lc" "$level" "$RESET" "$sec" "$login" "$ua"
        rank=$((rank+1))
    done
}
