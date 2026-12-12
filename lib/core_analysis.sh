#!/bin/bash
# ==========================================================================
# core_analysis.sh — Phase 1: Core Analysis
#   Status codes, HTTP methods, request stats, top URLs/IPs/UAs/referrers.
# All functions read from $PARSED_FILE (see parser.sh), never the raw log.
# ==========================================================================

# --- HTTP Status Code Analysis ---
analyze_status() {
    section "HTTP STATUS ANALYSIS"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        cut -f6 "$PARSED_FILE" | sort | uniq -c | sort -rn | \
            awk '{printf "%s{\"status\":\"%s\",\"count\":%s}", (NR>1?",":""), $2, $1} END{}' | \
            { echo -n '{"status_codes":['; cat; echo ']}'; }
        echo ""
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "status,count"
        cut -f6 "$PARSED_FILE" | sort | uniq -c | sort -rn | awk '{print $2","$1}'
        return
    fi
    cut -f6 "$PARSED_FILE" | sort | uniq -c | sort -rn | \
        awk -v g="$GREEN" -v r="$RED" -v y="$YELLOW" -v rs="$RESET" '
        {
            color = g
            if ($2 ~ /^4/) color = y
            if ($2 ~ /^5/) color = r
            printf "  %s%-8s%s %s\n", color, $2, rs, $1
        }'
}

# --- HTTP Methods Analysis ---
analyze_methods() {
    section "HTTP METHODS ANALYSIS"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; cut -f3 "$PARSED_FILE" | sort | uniq -c | sort -rn | \
            awk '{printf "%s{\"method\":\"%s\",\"count\":%s}", (NR>1?",":""), $2, $1}'; echo ']'; }
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "method,count"
        cut -f3 "$PARSED_FILE" | sort | uniq -c | sort -rn | awk '{print $2","$1}'
        return
    fi
    cut -f3 "$PARSED_FILE" | sort | uniq -c | sort -rn | \
        awk -v c="$CYAN" -v rs="$RESET" '{printf "  %s%-10s%s %s\n", c, $2, rs, $1}'
}

# --- Request Statistics ---
analyze_request_stats() {
    section "REQUEST STATISTICS"
    local total unique_ips unique_urls first_ts last_ts avg_size errors4xx errors5xx
    total=$(wc -l < "$PARSED_FILE" | tr -d ' ')
    unique_ips=$(cut -f1 "$PARSED_FILE" | sort -u | wc -l | tr -d ' ')
    unique_urls=$(cut -f4 "$PARSED_FILE" | sort -u | wc -l | tr -d ' ')
    errors4xx=$(cut -f6 "$PARSED_FILE" | grep -c '^4')
    errors5xx=$(cut -f6 "$PARSED_FILE" | grep -c '^5')
    avg_size=$(cut -f7 "$PARSED_FILE" | grep -E '^[0-9]+$' | \
        awk '{s+=$1; n++} END{ if (n>0) printf "%.0f", s/n; else print 0 }')
    first_ts=$(cut -f2 "$PARSED_FILE" | head -1)
    last_ts=$(cut -f2 "$PARSED_FILE" | tail -1)

    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        printf '{"total_requests":%s,"unique_ips":%s,"unique_urls":%s,"errors_4xx":%s,"errors_5xx":%s,"avg_response_size":%s,"first_seen":"%s","last_seen":"%s"}\n' \
            "$total" "$unique_ips" "$unique_urls" "$errors4xx" "$errors5xx" "$avg_size" "$first_ts" "$last_ts"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "metric,value"
        echo "total_requests,$total"
        echo "unique_ips,$unique_ips"
        echo "unique_urls,$unique_urls"
        echo "errors_4xx,$errors4xx"
        echo "errors_5xx,$errors5xx"
        echo "avg_response_size,$avg_size"
        return
    fi

    printf "  %-22s %s%s%s\n" "Total Requests:"    "$WHITE" "$total"      "$RESET"
    printf "  %-22s %s%s%s\n" "Unique IPs:"        "$WHITE" "$unique_ips" "$RESET"
    printf "  %-22s %s%s%s\n" "Unique URLs:"       "$WHITE" "$unique_urls" "$RESET"
    printf "  %-22s %s%s%s\n" "4xx Errors:"        "$YELLOW" "$errors4xx" "$RESET"
    printf "  %-22s %s%s%s\n" "5xx Errors:"        "$RED" "$errors5xx" "$RESET"
    printf "  %-22s %s%s%s\n" "Avg Response Size:" "$WHITE" "${avg_size} bytes" "$RESET"
    printf "  %-22s %s%s%s\n" "First Seen:"        "$DIM" "$first_ts" "$RESET"
    printf "  %-22s %s%s%s\n" "Last Seen:"         "$DIM" "$last_ts"  "$RESET"
}

# --- Top Requested URLs ---
analyze_top_urls() {
    section "TOP $TOP_N REQUESTED URLS"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; cut -f4 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{c=$1; $1=""; sub(/^ /,""); gsub(/"/,"\\\"",$0); printf "%s{\"count\":%s,\"url\":\"%s\"}", (NR>1?",":""), c, $0}'; echo ']'; }
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "count,url"
        cut -f4 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{c=$1; $1=""; sub(/^ /,""); gsub(/"/,"\"\""); print c",\""$0"\""}'
        return
    fi
    cut -f4 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
        awk -v g="$GREEN" -v m="$MAGENTA" -v rs="$RESET" \
        '{c=$1; $1=""; sub(/^ /,""); printf "  %s%-8s%s %s%s%s\n", g, c, rs, m, $0, rs}'
}

# --- Top IP Addresses ---
analyze_top_ips() {
    section "TOP $TOP_N IP ADDRESSES"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; cut -f1 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{printf "%s{\"count\":%s,\"ip\":\"%s\"}", (NR>1?",":""), $1, $2}'; echo ']'; }
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "count,ip"
        cut -f1 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{print $1","$2}'
        return
    fi
    cut -f1 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
        awk -v g="$GREEN" -v b="$BLUE" -v rs="$RESET" '{printf "  %s%-8s%s %s%s%s\n", g, $1, rs, b, $2, rs}'
}

# --- Top User-Agents ---
analyze_top_useragents() {
    section "TOP $TOP_N USER-AGENTS"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; cut -f9 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{c=$1; $1=""; sub(/^ /,""); gsub(/"/,"\\\"",$0); printf "%s{\"count\":%s,\"user_agent\":\"%s\"}", (NR>1?",":""), c, $0}'; echo ']'; }
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "count,user_agent"
        cut -f9 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{c=$1; $1=""; sub(/^ /,""); gsub(/"/,"\"\""); print c",\""$0"\""}'
        return
    fi
    cut -f9 "$PARSED_FILE" | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
        awk -v g="$GREEN" -v r="$RED" -v rs="$RESET" \
        '{c=$1; $1=""; sub(/^ /,""); printf "  %s%-8s%s %s%s%s\n", g, c, rs, r, $0, rs}'
}

# --- Top Referrers ---
analyze_top_referrers() {
    section "TOP $TOP_N REFERRERS"
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; cut -f8 "$PARSED_FILE" | grep -v '^-$' | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{printf "%s{\"count\":%s,\"referrer\":\"%s\"}", (NR>1?",":""), $1, $2}'; echo ']'; }
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "count,referrer"
        cut -f8 "$PARSED_FILE" | grep -v '^-$' | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
            awk '{c=$1; $1=""; sub(/^ /,""); gsub(/"/,"\"\""); print c",\""$0"\""}'
        return
    fi
    cut -f8 "$PARSED_FILE" | grep -v '^-$' | sort | uniq -c | sort -rn | head -n "$TOP_N" | \
        awk -v g="$GREEN" -v b="$BLUE" -v rs="$RESET" '{printf "  %s%-8s%s %s%s%s\n", g, $1, rs, b, $2, rs}'
}

run_core_analysis_all() {
    analyze_status
    analyze_methods
    analyze_request_stats
    analyze_top_urls
    analyze_top_ips
    analyze_top_useragents
    analyze_top_referrers
}
