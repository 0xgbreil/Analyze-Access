#!/bin/bash
# ==========================================================================
# security.sh — Phase 2: Security Detection
#   Pattern-based detection of common web attack payloads in the request
#   path/query string, plus suspicious User-Agent detection.
#
# Design notes:
#   - Patterns are deliberately specific (word boundaries, known payload
#     shapes) to keep false positives low on normal traffic.
#   - Each detector writes its raw hits to a cache file under $WORK_DIR so
#     Phase 6 (correlation) can reuse them without re-scanning the log.
# ==========================================================================

# --- Pattern sets -----------------------------------------------------

SQLI_PATTERNS='union[[:space:]]+select|select.+from|insert[[:space:]]+into|drop[[:space:]]+table|or[[:space:]]+1=1|%27[[:space:]]*or|sleep\([0-9]|benchmark\(|information_schema|updatexml\(|extractvalue\(|--[[:space:]]|/\*.*\*/|xp_cmdshell|waitfor[[:space:]]+delay'

XSS_PATTERNS='<script|%3cscript|onerror[[:space:]]*=|onload[[:space:]]*=|javascript:|<img[^>]*src[[:space:]]*=|document\.cookie|<svg[^>]*onload|alert\([0-9\x27\"]'

TRAVERSAL_PATTERNS='\.\./|\.\.%2f|%2e%2e%2f|%252e%252e|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|/proc/self/environ|\.\.\\\\'

CMDI_PATTERNS=';[[:space:]]*(cat|ls|id|whoami|uname)[[:space:]]|\|[[:space:]]*(cat|id|whoami)|`[^`]+`|\$\([^)]+\)|&&[[:space:]]*(cat|id|wget|curl)|;[[:space:]]*wget[[:space:]]|;[[:space:]]*curl[[:space:]]|/bin/(ba)?sh'

SENSITIVE_FILE_PATTERNS='\.env($|[^a-zA-Z])|wp-config\.php|config\.php\.bak|\.git/config|\.svn/entries|id_rsa($|\.)|\.htpasswd|phpinfo\.php|backup\.sql|\.sql($|[?"])|\.bak($|[?"])|web\.config|\.DS_Store'

WEBSHELL_PATTERNS='c99\.php|r57\.php|shell\.php|wso\.php|b374k|cmd=|eval\(base64_decode|system\(|passthru\(|assert\(|/uploads/.*\.php|\.php\.jpg|weevely'

SUSPICIOUS_UA_PATTERNS='sqlmap|nikto|nmap|acunetix|nessus|masscan|wpscan|dirbuster|gobuster|ffuf|burpsuite|metasploit|havij|hydra|nuclei|zgrab|libwww-perl|python-requests|^-$|^$'

# --- Generic scan helper -------------------------------------------------
# scan_pattern <label> <pattern> <cache_file>
# Greps the URL(+query) field for the pattern, caches "ip<TAB>path" hits,
# and prints findings unless in json/csv mode (caller handles formatting).
scan_pattern() {
    local label="$1" pattern="$2" cache="$WORK_DIR/$3"
    awk -F'\t' -v pat="$pattern" 'BEGIN{IGNORECASE=1} $4 ~ pat {print $1"\t"$4}' "$PARSED_FILE" \
        | sort -u > "$cache"
    echo "$cache"
}

emit_findings() {
    # emit_findings <label> <severity> <cache_file>
    local label="$1" sev="$2" cache="$3" count
    count=$(wc -l < "$cache" | tr -d ' ')
    [[ "$count" -eq 0 ]] && return 0

    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        while IFS=$'\t' read -r ip path; do
            path="${path//\"/\"\"}"
            echo "$sev,$label,$ip,\"$path\""
        done < "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' -v sev="$sev" -v label="$label" '
        { gsub(/"/,"\\\"",$2); printf "%s{\"severity\":\"%s\",\"detection\":\"%s\",\"ip\":\"%s\",\"request\":\"%s\"}", (NR>1?",":""), sev, label, $1, $2 }
        ' "$cache"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r ip path; do
        print_finding "$sev" "$ip" "$label" "$path"
    done < "$cache"
}

# --- Individual detectors -------------------------------------------------

detect_sqli() {
    section "SQL INJECTION DETECTION"
    local cache; cache=$(scan_pattern "SQL Injection" "$SQLI_PATTERNS" "hits_sqli.tsv")
    emit_findings "SQL Injection" "HIGH" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "SQL Injection"
}

detect_xss() {
    section "CROSS-SITE SCRIPTING (XSS) DETECTION"
    local cache; cache=$(scan_pattern "XSS" "$XSS_PATTERNS" "hits_xss.tsv")
    emit_findings "XSS" "HIGH" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "XSS"
}

detect_traversal() {
    section "PATH TRAVERSAL DETECTION"
    local cache; cache=$(scan_pattern "Path Traversal" "$TRAVERSAL_PATTERNS" "hits_traversal.tsv")
    emit_findings "Path Traversal" "HIGH" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "Path Traversal"
}

detect_cmdi() {
    section "COMMAND INJECTION DETECTION"
    local cache; cache=$(scan_pattern "Command Injection" "$CMDI_PATTERNS" "hits_cmdi.tsv")
    emit_findings "Command Injection" "CRITICAL" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "Command Injection"
}

detect_sensitive_files() {
    section "SENSITIVE FILE ACCESS DETECTION"
    local cache; cache=$(scan_pattern "Sensitive File Access" "$SENSITIVE_FILE_PATTERNS" "hits_sensitive.tsv")
    emit_findings "Sensitive File Access" "MEDIUM" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "Sensitive File Access"
}

detect_webshell() {
    section "WEB SHELL DETECTION"
    local cache; cache=$(scan_pattern "Web Shell" "$WEBSHELL_PATTERNS" "hits_webshell.tsv")
    emit_findings "Web Shell" "CRITICAL" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "Web Shell"
}

detect_suspicious_ua() {
    section "SUSPICIOUS USER-AGENT DETECTION"
    local cache="$WORK_DIR/hits_suspicious_ua.tsv"
    awk -F'\t' -v pat="$SUSPICIOUS_UA_PATTERNS" 'BEGIN{IGNORECASE=1} $9 ~ pat {print $1"\t"$9}' "$PARSED_FILE" \
        | sort -u > "$cache"

    if [[ "$OUTPUT_FORMAT" == "csv" ]]; then
        echo "severity,detection,ip,user_agent"
        awk -F'\t' '{ua=$2; gsub(/"/,"\"\"",ua); print "MEDIUM,Suspicious User-Agent,"$1",\""ua"\""}' "$cache"
        return
    fi
    if [[ "$OUTPUT_FORMAT" == "json" ]]; then
        { echo -n '['; awk -F'\t' '{ gsub(/"/,"\\\"",$2); printf "%s{\"severity\":\"MEDIUM\",\"detection\":\"Suspicious User-Agent\",\"ip\":\"%s\",\"user_agent\":\"%s\"}", (NR>1?",":""), $1, $2 }' "$cache"; echo ']'; }
        return
    fi
    while IFS=$'\t' read -r ip ua; do
        print_finding "MEDIUM" "$ip" "Suspicious User-Agent" "$ua"
    done < "$cache"
    summarize_hits "$cache" "Suspicious User-Agent"
}

# summarize_hits: quick "N hits from M unique IPs" footer for a cache file.
summarize_hits() {
    local cache="$1" label="$2" total uniq_ips
    total=$(wc -l < "$cache" | tr -d ' ')
    uniq_ips=$(cut -f1 "$cache" | sort -u | wc -l | tr -d ' ')
    if [[ "$total" -eq 0 ]]; then
        info "No $label activity detected."
    else
        info "$label: $total request(s) from $uniq_ips unique IP(s)."
    fi
}

# --- Suspicious URL: umbrella detector combining all URL-based patterns ---
detect_suspicious_urls() {
    section "SUSPICIOUS URL DETECTION (COMBINED)"
    local combined="$SQLI_PATTERNS|$XSS_PATTERNS|$TRAVERSAL_PATTERNS|$CMDI_PATTERNS|$SENSITIVE_FILE_PATTERNS|$WEBSHELL_PATTERNS"
    local cache; cache=$(scan_pattern "Suspicious URL" "$combined" "hits_suspicious_url.tsv")
    emit_findings "Suspicious URL" "HIGH" "$cache"
    [[ -z "$OUTPUT_FORMAT" ]] && summarize_hits "$cache" "Suspicious URL"
}

run_security_detection_all() {
    detect_sqli
    detect_xss
    detect_traversal
    detect_cmdi
    detect_sensitive_files
    detect_webshell
    detect_suspicious_ua
}
