#!/bin/bash
# ==========================================================================
# validate.sh — Input validation for the log file and CLI arguments.
# ==========================================================================

validate_log_file() {
    local path="$1"

    if [[ -z "$path" ]]; then
        die "No log file provided. Run '${SCRIPT_NAME} --help' for usage."
    fi
    if [[ ! -e "$path" ]]; then
        die "File does not exist: '$path'"
    fi
    if [[ ! -f "$path" ]]; then
        die "Not a regular file: '$path'"
    fi
    if [[ ! -r "$path" ]]; then
        die "File is not readable (check permissions): '$path'"
    fi
    if [[ ! -s "$path" ]]; then
        die "Log file is empty: '$path'"
    fi

    # Light sanity check: does at least one line look like a combined/common
    # log format entry? Catches "wrong file" mistakes early without blocking.
    if ! grep -qE '^\S+ \S+ \S+ \[[^]]+\] "\S+ \S+ \S+"' "$path" 2>/dev/null; then
        warn "The file doesn't look like a standard Apache combined/common log."
        warn "Parsing will continue, but results may be incomplete or inaccurate."
    fi
}

validate_output_conflicts() {
    local count=0
    [[ "$WANT_JSON" == "1" ]] && ((count++))
    [[ "$WANT_CSV" == "1" ]]  && ((count++))
    if (( count > 1 )); then
        die "Conflicting output options: choose only one of --json / --csv."
    fi
}

validate_ip_format() {
    local ip="$1"
    if [[ -z "$ip" ]]; then
        die "--ip requires an IP address argument, e.g. --ip 192.168.1.10"
    fi
    if [[ ! "$ip" =~ ^[0-9a-fA-F:.]+$ ]]; then
        die "'$ip' does not look like a valid IP address."
    fi
}

ensure_at_least_one_action() {
    if (( ${#ACTIONS[@]} == 0 )); then
        ACTIONS+=("summary")
    fi
}
