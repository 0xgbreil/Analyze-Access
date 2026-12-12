#!/bin/bash
# ==========================================================================
# attacks.sh — Phase 3: Attack Detection
#   Brute-force, web scanning, directory enumeration, login abuse,
#   request floods and traffic spikes.
# ==========================================================================

# Endpoint patterns commonly associated with authentication.
LOGIN_ENDPOINT_PATTERNS='login|signin|sign-in|wp-login|logon|authenticate|/auth|admin/login'

# --- Brute-Force Detection ------------------------------------------------
# Flags IPs hammering login-like endpoints with failure statuses (401/403/200
# w/ repeated POSTs) above a threshold.
detect_bruteforce() {
    section "BRUTE-FORCE DETECTION"
    local threshold="${BRUTEFORCE_THRESHOLD:-10}"
    local cache="$WORK_DIR/hits_bruteforce.tsv"

    awk -F'\t' -v pat="$LOGIN_ENDPOINT_PATTERNS" 'BEGIN{IGNORECASE=1}
        $4 ~ pat && ($6 ~ /^40[13]$/ || $3 == "POST") { print $1 }
    ' "$PARSED_FILE" | sort | uniq -c | sort -rn | \
    awk -v t="$threshold" '$1 >= t {print $1"\t"$2}' > "$cache"

    output_ip_count_findings "$cache" "Brute-Force Attempt" "HIGH" \
        "login attempts against authentication endpoints"
}

# --- Login Abuse Detection ------------------------------------------------
# Broader than brute force: any elevated volume of requests to auth
# endpoints regardless of status, which can indicate credential stuffing.
detect_login_abuse() {
    section "LOGIN ABUSE DETECTION"
    local threshold="${LOGIN_ABUSE_THRESHOLD:-20}"
    local cache="$WORK_DIR/hits_login_abuse.tsv"

    awk -F'\t' -v pat="$LOGIN_ENDPOINT_PATTERNS" 'BEGIN{IGNORECASE=1}
        $4 ~ pat { print $1 }
    ' "$PARSED_FILE" | sort | uniq -c | sort -rn | \
    awk -v t="$threshold" '$1 >= t {print $1"\t"$2}' > "$cache"

    output_ip_count_findings "$cache" "Login Abuse" "MEDIUM" \
        "total requests to authentication endpoints"
}

# --- Web Scanning Detection ------------------------------------------------
# IPs generating a large share of 404 responses across many distinct paths —
# classic behaviour of vulnerability/content scanners.
detect_scanning() {
    section "WEB SCANNING DETECTION"
    local threshold="${SCANNING_THRESHOLD:-20}"
    local cache="$WORK_DIR/hits_scanning.tsv"

    awk -F'\t' '$6 == "404" {print $1"\t"$4}' "$PARSED_FILE" | sort -u | \
        cut -f1 | sort | uniq -c | sort -rn | \
        awk -v t="$threshold" '$1 >= t {print $1"\t"$2}' > "$cache"

    output_ip_count_findings "$cache" "Web Scanning" "MEDIUM" \
        "distinct 404 (not found) paths probed"
}

# --- Directory Enumeration Detection ---------------------------------------
# IPs requesting an unusually large number of distinct URLs overall —
# indicative of directory/content brute-forcing (dirbuster/gobuster/ffuf).
detect_enumeration() {
    section "DIRECTORY ENUMERATION DETECTION"
    local threshold="${ENUM_THRESHOLD:-50}"
    local cache="$WORK_DIR/hits_enumeration.tsv"

    awk -F'\t' '{print $1"\t"$4}' "$PARSED_FILE" | sort -u | \
        cut -f1 | sort | uniq -c | sort -rn | \
        awk -v t="$threshold" '$1 >= t {print $1"\t"$2}' > "$cache"

    output_ip_count_findings "$cache" "Directory Enumeration" "MEDIUM" \
        "distinct URLs requested (possible enumeration)"
}

# --- Request Flood Detection -----------------------------------------------
# IPs whose total request volume vastly exceeds normal traffic.
detect_flood() {
    section "REQUEST FLOOD DETECTION"
    local cache="$WORK_DIR/hits_flood.tsv"

    # Dynamic threshold based on the MEDIAN per-IP request count (robust to
    # the very outliers we're trying to detect, unlike a mean-based cutoff),
    # multiplied by a configurable factor, with a sane floor of 100.
    local per_ip_counts="$WORK_DIR/.perip_counts.tsv"
    cut -f1 "$PARSED_FILE" | sort | uniq -c | sort -n > "$per_ip_counts"
    local median_reqs
    median_reqs=$(awk '{a[NR]=$1} END{ if(NR==0){print 0; exit} mid=int((NR+1)/2); if(NR%2==1) print a[mid]; else print (a[mid]+a[mid+1])/2 }' "$per_ip_counts")
    local threshold
    threshold=$(awk -v m="$median_reqs" -v f="${FLOOD_MULTIPLIER:-8}" \
        'BEGIN{ t=m*f; if (t<100) t=100; printf "%.0f", t }')

    sort -rn "$per_ip_counts" | \
        awk -v t="$threshold" '$1 >= t {print $1"\t"$2}' > "$cache"

    [[ -z "$OUTPUT_FORMAT" ]] && info "Flood threshold: >= $threshold requests/IP (median: ${median_reqs})"
    output_ip_count_findings "$cache" "Request Flood" "HIGH" \
        "total requests (well above the ${median_reqs}-median baseline)"
}

# --- Request Spike Detection -----------------------------------------------
# Minute-level bursts: an IP firing far more requests in a single minute
# than its own average minute, indicating scripted/automated bursts.
detect_spikes() {
    section "REQUEST SPIKE DETECTION"
    local threshold="${SPIKE_THRESHOLD:-30}"
    local cache="$WORK_DIR/hits_spikes.tsv"

    # Bucket by ip + minute (first 17 chars of the Apache timestamp = DD/Mon/YYYY:HH:MM)
    awk -F'\t' '{ key=$1"\t"substr($2,1,17); print key }' "$PARSED_FILE" | \
        sort | uniq -c | sort -rn | \
        awk -v t="$threshold" '$1 >= t { print $1"\t"$2"\t"$3 }' > "$WORK_DIR/spikes_raw.tsv"

    # Collapse to per-IP: worst single-minute burst.
    awk -F'\t' '{ if ($1+0 > max[$2]) { max[$2]=$1+0; when[$2]=$3 } }
        END { for (ip in max) print max[ip]"\t"ip"\t"when[ip] }' "$WORK_DIR/spikes_raw.tsv" | \
        sort -rn > "$cache"

    local total; total=$(wc -l < "$cache" | tr -d ' ')
    if [[ "$total" -eq 0 ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No request spikes detected (threshold: $threshold req/min from a single IP)."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "severity,detection,ip,peak_requests_per_minute,minute"
        awk -F'\t' '{print "MEDIUM,Request Spike,"$2","$1","$3}' "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' '{printf "%s{\"severity\":\"MEDIUM\",\"detection\":\"Request Spike\",\"ip\":\"%s\",\"peak_per_minute\":%s,\"minute\":\"%s\"}", (NR>1?",":""), $2, $1, $3}' "$cache"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r cnt ip when; do
        print_finding "MEDIUM" "$ip" "Request Spike" "${cnt} requests within minute ${when}"
    done < "$cache"
}

# --- Shared output helper for simple "ip <TAB> count" style detections ---
output_ip_count_findings() {
    local cache="$1" label="$2" sev="$3" detail_suffix="$4" total
    total=$(wc -l < "$cache" | tr -d ' ')

    if [[ "$total" -eq 0 ]]; then
        [[ -z "$OUTPUT_FORMAT" ]] && info "No $label activity detected."
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "severity,detection,ip,count"
        awk -F'\t' -v sev="$sev" -v label="$label" '{print sev","label","$2","$1}' "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' -v sev="$sev" -v label="$label" '{printf "%s{\"severity\":\"%s\",\"detection\":\"%s\",\"ip\":\"%s\",\"count\":%s}", (NR>1?",":""), sev, label, $2, $1}' "$cache"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r cnt ip; do
        print_finding "$sev" "$ip" "$label" "${cnt} ${detail_suffix}"
    done < "$cache"
}

run_attack_detection_all() {
    detect_bruteforce
    detect_login_abuse
    detect_scanning
    detect_enumeration
    detect_flood
    detect_spikes
}
