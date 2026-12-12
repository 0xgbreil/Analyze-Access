#!/bin/bash
# ==========================================================================
# time_analysis.sh — Phase 5: Time Analysis
#   Requests per hour, activity timeline, traffic spikes, attack timeline,
#   and peak activity detection. Hour buckets use the first 14 characters
#   of the Apache timestamp: "DD/Mon/YYYY:HH" — chronological because log
#   lines are written in time order.
# ==========================================================================

_hourly_counts_cache() {
    local cache="$WORK_DIR/hourly_counts.tsv"
    [[ -f "$cache" ]] && { echo "$cache"; return; }
    awk -F'\t' '{ h=substr($2,1,14); print h }' "$PARSED_FILE" | \
        uniq -c | awk '{print $2"\t"$1}' > "$cache"
    # NOTE: uniq (not sort|uniq) on purpose — keeps chronological log order
    # while still merging consecutive same-hour lines, which is both correct
    # (Apache logs are time-ordered) and much cheaper than a full sort.
    echo "$cache"
}

bar() {
    # Renders a simple ASCII bar of length proportional to value/max*width.
    local val="$1" max="$2" width="${3:-40}"
    local len=0
    [[ "$max" -gt 0 ]] && len=$(( val * width / max ))
    printf '%0.s#' $(seq 1 "$len" 2>/dev/null)
}

# --- Requests per Hour ---
analyze_hourly() {
    section "REQUESTS PER HOUR"
    local cache; cache=$(_hourly_counts_cache)
    local max; max=$(cut -f2 "$cache" | sort -rn | head -1)

    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "hour,count"
        cat "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' '{printf "%s{\"hour\":\"%s\",\"count\":%s}", (NR>1?",":""), $1, $2}' "$cache"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r hour count; do
        printf "  %-15s %s%-7s%s %s%s%s\n" "$hour" "$WHITE" "$count" "$RESET" "$GREEN" "$(bar "$count" "$max")" "$RESET"
    done < "$cache"
}

# --- Activity Timeline (alias of hourly, framed as a timeline) ---
analyze_timeline() {
    section "ACTIVITY TIMELINE"
    analyze_hourly
}

# --- Traffic Spikes (global, hour-level) ---
analyze_traffic_spikes() {
    section "TRAFFIC SPIKES (HOURLY)"
    local cache; cache=$(_hourly_counts_cache)
    local mean stddev
    read -r mean stddev <<< "$(awk -F'\t' '{s+=$2; n++; vals[n]=$2} END{
        if(n==0){print "0 0"; exit}
        m=s/n
        for(i=1;i<=n;i++) sq+=(vals[i]-m)^2
        sd=sqrt(sq/n)
        printf "%.2f %.2f", m, sd
    }' "$cache")"

    local threshold; threshold=$(awk -v m="$mean" -v sd="$stddev" 'BEGIN{t=m+2*sd; if(t<m*1.5) t=m*1.5; printf "%.0f", t}')

    local hits; hits=$(awk -F'\t' -v t="$threshold" '$2 >= t' "$cache")
    if [[ -z "$hits" ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No traffic spikes detected (mean ${mean}, threshold ${threshold} req/hr)."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "hour,count"
        echo "$hits" | tr '\t' ','
        return
    fi
    [[ -z "$OUTPUT_FORMAT" ]] && info "Baseline: mean=${mean} req/hr, threshold=${threshold} req/hr"
    echo "$hits" | awk -v y="$YELLOW" -v r="$RESET" -F'\t' '{printf "  %s[SPIKE]%s %-15s %s requests\n", y, r, $1, $2}'
}

# --- Attack Timeline: hourly count of security-pattern matches ---
analyze_attack_timeline() {
    section "ATTACK TIMELINE"
    local combined="${SQLI_PATTERNS}|${XSS_PATTERNS}|${TRAVERSAL_PATTERNS}|${CMDI_PATTERNS}|${SENSITIVE_FILE_PATTERNS}|${WEBSHELL_PATTERNS}"
    local cache="$WORK_DIR/attack_hourly.tsv"
    awk -F'\t' -v pat="$combined" 'BEGIN{IGNORECASE=1} $4 ~ pat { print substr($2,1,14) }' "$PARSED_FILE" | \
        sort | uniq -c | awk '{print $2"\t"$1}' > "$cache"

    local total; total=$(awk -F'\t' '{s+=$2} END{print s+0}' "$cache")
    if [[ "$total" -eq 0 ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No attack-pattern activity found on the timeline."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "hour,attack_requests"
        sort "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; sort "$cache" | awk -F'\t' '{printf "%s{\"hour\":\"%s\",\"attack_requests\":%s}", (NR>1?",":""), $1, $2}'; echo ']'; }
        return
    fi
    local max; max=$(cut -f2 "$cache" | sort -rn | head -1)
    sort "$cache" | while IFS=$'\t' read -r hour count; do
        printf "  %-15s %s%-7s%s %s%s%s\n" "$hour" "$RED" "$count" "$RESET" "$RED" "$(bar "$count" "$max")" "$RESET"
    done
}

# --- Peak Activity Detection ---
analyze_peak_activity() {
    section "PEAK ACTIVITY DETECTION"
    local cache; cache=$(_hourly_counts_cache)
    local peak; peak=$(sort -t$'\t' -k2,2 -rn "$cache" | head -1)
    local peak_hour peak_count
    IFS=$'\t' read -r peak_hour peak_count <<< "$peak"

    local quiet_hour; quiet_hour=$(sort -t$'\t' -k2,2 -n "$cache" | head -1)
    local quiet_h quiet_c
    IFS=$'\t' read -r quiet_h quiet_c <<< "$quiet_hour"

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        printf '{"peak_hour":"%s","peak_requests":%s,"quietest_hour":"%s","quietest_requests":%s}\n' \
            "$peak_hour" "$peak_count" "$quiet_h" "$quiet_c"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "metric,hour,count"
        echo "peak,$peak_hour,$peak_count"
        echo "quietest,$quiet_h,$quiet_c"
        return
    fi
    printf "  %-18s %s%s%s (%s requests)\n" "Peak Hour:"     "$RED" "$peak_hour" "$RESET" "$peak_count"
    printf "  %-18s %s%s%s (%s requests)\n" "Quietest Hour:" "$GREEN" "$quiet_h" "$RESET" "$quiet_c"
}

run_time_analysis_all() {
    analyze_hourly
    analyze_traffic_spikes
    analyze_attack_timeline
    analyze_peak_activity
}
