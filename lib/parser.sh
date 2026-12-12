#!/bin/bash
# ==========================================================================
# parser.sh — Parses the raw Apache access.log ONCE into a normalized,
# tab-separated intermediate file. Every other module reads from this
# file instead of re-parsing the raw log, which keeps the tool fast even
# on multi-million-line logs.
#
# Normalized field layout (1-indexed, tab-separated):
#   1 ip          2 timestamp        3 method        4 path
#   5 protocol    6 status           7 size          8 referrer
#   9 useragent
# ==========================================================================

parse_log() {
    local raw="$1"
    PARSED_FILE="$WORK_DIR/parsed.tsv"

    # Single-pass AWK parser using '"' as the field separator, mirroring the
    # structure of a standard Apache combined log line:
    #   IP - - [timestamp] "METHOD path PROTO" status size "referrer" "ua"
    #
    # Splitting on '"' gives:
    #   $1 = 'IP - - [timestamp] '   $2 = 'METHOD path PROTO'
    #   $3 = ' status size '         $4 = 'referrer'
    #   $6 = 'user-agent'
    awk -F'"' '
    {
        # --- IP + timestamp from the pre-quote chunk ---
        n = split($1, a, " ")
        ip = a[1]
        ts = ""
        for (i = 1; i <= n; i++) {
            if (a[i] ~ /^\[/) {
                ts = a[i]
                if (i + 1 <= n) ts = ts " " a[i+1]
                break
            }
        }
        gsub(/\[|\]/, "", ts)
        if (ts == "") ts = "-"

        # --- method / path / protocol from the request line ---
        method = "-"; path = "-"; proto = "-"
        if ($2 != "") {
            split($2, r, " ")
            method = (r[1] != "" ? r[1] : "-")
            path   = (r[2] != "" ? r[2] : "-")
            proto  = (r[3] != "" ? r[3] : "-")
        }

        # --- status / size from the third quoted segment ---
        status = "-"; size = "-"
        if ($3 != "") {
            split($3, sc, " ")
            status = (sc[1] != "" ? sc[1] : "-")
            size   = (sc[2] != "" ? sc[2] : "-")
        }

        ref = ($4 != "" ? $4 : "-")
        ua  = ($6 != "" ? $6 : "-")

        if (ip == "") next  # skip unparsable/blank lines

        print ip "\t" ts "\t" method "\t" path "\t" proto "\t" status "\t" size "\t" ref "\t" ua
    }' "$raw" > "$PARSED_FILE"

    LOG_LINE_COUNT=$(wc -l < "$PARSED_FILE" | tr -d ' ')

    if [[ "$LOG_LINE_COUNT" -eq 0 ]]; then
        die "No parsable log lines found in '$raw'."
    fi
}

# hour_bucket: extracts "DD/Mon/YYYY:HH" from a raw Apache timestamp so
# time-based analyses can group by hour cheaply.
# Apache timestamp format: 10/Oct/2000:13:55:36 -0700
hour_key_awk='substr($2,1,14)'   # e.g. 10/Oct/2000:13
