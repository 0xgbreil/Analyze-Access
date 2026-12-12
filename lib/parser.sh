#!/bin/bash

parse_log() {
    local raw="$1"
    PARSED_FILE="$WORK_DIR/parsed.tsv"

    awk -F'"' '
    {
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

        method = "-"; path = "-"; proto = "-"
        if ($2 != "") {
            split($2, r, " ")
            method = (r[1] != "" ? r[1] : "-")
            path   = (r[2] != "" ? r[2] : "-")
            proto  = (r[3] != "" ? r[3] : "-")
        }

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

hour_key_awk='substr($2,1,14)'   # e.g. 10/Oct/2000:13
