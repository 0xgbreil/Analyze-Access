#!/bin/bash

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
SCRIPT_NAME="${0##*/}"
LIB_DIR="$SCRIPT_DIR/lib"

# --- Source shared modules (order matters: common -> validate/parser ->
#     analysis phases -> help. Each phase file only depends on common.sh
#     and, where noted, on data already computed by an earlier module.) ---
# shellcheck source=lib/common.sh
source "$LIB_DIR/common.sh"        || { echo "Fatal: cannot load lib/common.sh" >&2; exit 1; }
source "$LIB_DIR/validate.sh"      || die "cannot load lib/validate.sh"
source "$LIB_DIR/parser.sh"        || die "cannot load lib/parser.sh"
source "$LIB_DIR/core_analysis.sh" || die "cannot load lib/core_analysis.sh"
source "$LIB_DIR/security.sh"      || die "cannot load lib/security.sh"
source "$LIB_DIR/attacks.sh"       || die "cannot load lib/attacks.sh"
source "$LIB_DIR/ip_analysis.sh"   || die "cannot load lib/ip_analysis.sh"
source "$LIB_DIR/time_analysis.sh" || die "cannot load lib/time_analysis.sh"
source "$LIB_DIR/advanced.sh"      || die "cannot load lib/advanced.sh"
source "$LIB_DIR/help.sh"          || die "cannot load lib/help.sh"

# --- Required utilities ---
for cmd in awk grep sed sort uniq cut tr head tail wc; do
    require_cmd "$cmd"
done

# --- Working directory for this run (parsed cache + detection caches) ---
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/analyze-access.XXXXXX")" || die "Could not create temp working directory."
cleanup() { [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]] && rm -rf "$WORK_DIR"; }
trap cleanup EXIT INT TERM

# ==========================================================================
# Argument parsing
# ==========================================================================
LOG_FILE=""
ACTIONS=()
TARGET_IP=""
WANT_JSON="0"
WANT_CSV="0"
WANT_REPORT="0"

# No arguments at all -> show help (per spec).
if [[ $# -eq 0 ]]; then
    source "$LIB_DIR/logo.sh" 2>/dev/null && print_logo
    print_usage
    exit 0
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            source "$LIB_DIR/logo.sh" 2>/dev/null && print_logo
            print_usage
            exit 0
            ;;
        -V|--version)
            print_version
            exit 0
            ;;
        --json) WANT_JSON="1"; shift ;;
        --csv)  WANT_CSV="1";  shift ;;
        --top)
            [[ -z "${2:-}" ]] && die "--top requires a numeric argument."
            [[ "$2" =~ ^[0-9]+$ ]] || die "--top requires a numeric argument, got '$2'."
            TOP_N="$2"; shift 2 ;;
        --ip)
            [[ -z "${2:-}" ]] && die "--ip requires an IP address argument."
            TARGET_IP="$2"; shift 2 ;;

        # Phase 1
        --status)        ACTIONS+=("status");        shift ;;
        --methods)        ACTIONS+=("methods");        shift ;;
        --urls)           ACTIONS+=("urls");           shift ;;
        --ips)            ACTIONS+=("ips");            shift ;;
        --user-agents)    ACTIONS+=("user_agents");    shift ;;
        --referrers)      ACTIONS+=("referrers");      shift ;;
        --core)           ACTIONS+=("core");           shift ;;

        # Phase 2
        --security)         ACTIONS+=("security");         shift ;;
        --sqli)              ACTIONS+=("sqli");              shift ;;
        --xss)               ACTIONS+=("xss");               shift ;;
        --traversal)          ACTIONS+=("traversal");          shift ;;
        --cmd-injection)       ACTIONS+=("cmdi");               shift ;;
        --suspicious-ua)        ACTIONS+=("suspicious_ua");      shift ;;
        --sensitive-files)       ACTIONS+=("sensitive_files");    shift ;;
        --webshell)               ACTIONS+=("webshell");           shift ;;
        --suspicious-urls)         ACTIONS+=("suspicious_urls");     shift ;;

        # Phase 3
        --attacks)      ACTIONS+=("attacks");      shift ;;
        --bruteforce)    ACTIONS+=("bruteforce");    shift ;;
        --scanning)       ACTIONS+=("scanning");       shift ;;
        --enumeration)     ACTIONS+=("enumeration");    shift ;;
        --login-abuse)      ACTIONS+=("login_abuse");    shift ;;
        --flood)             ACTIONS+=("flood");           shift ;;
        --spikes)             ACTIONS+=("spikes");          shift ;;

        # Phase 4
        --profile)  ACTIONS+=("profile");  shift ;;
        --risk)      ACTIONS+=("risk");      shift ;;
        --threats)    ACTIONS+=("threats");    shift ;;

        # Phase 5
        --hourly)          ACTIONS+=("hourly");          shift ;;
        --timeline)          ACTIONS+=("timeline");          shift ;;
        --traffic-spikes)      ACTIONS+=("traffic_spikes");    shift ;;
        --attack-timeline)       ACTIONS+=("attack_timeline");   shift ;;
        --peak)                    ACTIONS+=("peak");                shift ;;

        # Phase 6
        --correlate)   ACTIONS+=("correlate");   shift ;;
        --anomalies)    ACTIONS+=("anomalies");    shift ;;
        --summary)       ACTIONS+=("summary");       shift ;;

        --report) WANT_REPORT="1"; shift ;;

        -*)
            die "Unknown option: '$1'. Run '${SCRIPT_NAME} --help' for usage."
            ;;
        *)
            if [[ -z "$LOG_FILE" ]]; then
                LOG_FILE="$1"
            else
                die "Unexpected extra argument: '$1'. Only one log file may be given."
            fi
            shift
            ;;
    esac
done

# ==========================================================================
# Validation
# ==========================================================================
validate_log_file "$LOG_FILE"
validate_output_conflicts
[[ -n "$TARGET_IP" ]] && validate_ip_format "$TARGET_IP"

if [[ "$WANT_JSON" == "1" ]]; then
    OUTPUT_FORMAT="json"
elif [[ "$WANT_CSV" == "1" ]]; then
    OUTPUT_FORMAT="csv"
fi

if [[ "$WANT_REPORT" == "1" ]]; then
    ACTIONS=("summary" "security" "attacks" "risk")
fi

# --profile without --ip is a usage error; --ip without any consuming
# action is not an error (harmless), but we warn to help the user.
for a in "${ACTIONS[@]:-}"; do
    if [[ "$a" == "profile" && -z "$TARGET_IP" ]]; then
        die "--profile requires --ip <address>, e.g. --ip 192.168.1.50 --profile"
    fi
done

ensure_at_least_one_action

# ==========================================================================
# Banner + parse
# ==========================================================================
source "$LIB_DIR/logo.sh" 2>/dev/null && print_logo

if [[ -z "$OUTPUT_FORMAT" ]]; then
    info "Log File: $LOG_FILE"
fi

parse_log "$LOG_FILE"

if [[ -z "$OUTPUT_FORMAT" ]]; then
    info "Parsed $LOG_LINE_COUNT log line(s)."
fi

# ==========================================================================
# Dispatch
# ==========================================================================
run_action() {
    case "$1" in
        status)            analyze_status ;;
        methods)            analyze_methods ;;
        urls)               analyze_top_urls ;;
        ips)                analyze_top_ips ;;
        user_agents)        analyze_top_useragents ;;
        referrers)          analyze_top_referrers ;;
        core)               run_core_analysis_all ;;

        security)           run_security_detection_all ;;
        sqli)                detect_sqli ;;
        xss)                 detect_xss ;;
        traversal)            detect_traversal ;;
        cmdi)                  detect_cmdi ;;
        suspicious_ua)          detect_suspicious_ua ;;
        sensitive_files)         detect_sensitive_files ;;
        webshell)                  detect_webshell ;;
        suspicious_urls)            detect_suspicious_urls ;;

        attacks)         run_attack_detection_all ;;
        bruteforce)        detect_bruteforce ;;
        scanning)            detect_scanning ;;
        enumeration)          detect_enumeration ;;
        login_abuse)            detect_login_abuse ;;
        flood)                    detect_flood ;;
        spikes)                    detect_spikes ;;

        profile)  profile_ip "$TARGET_IP" ;;
        risk)      show_risk_table ;;
        threats)    show_top_threats ;;

        hourly)          analyze_hourly ;;
        timeline)          analyze_timeline ;;
        traffic_spikes)      analyze_traffic_spikes ;;
        attack_timeline)       analyze_attack_timeline ;;
        peak)                    analyze_peak_activity ;;

        correlate)   correlate_indicators ;;
        anomalies)    detect_anomalies ;;
        summary)       summarize_security ;;

        *) warn "Internal: unknown action '$1' (skipped)." ;;
    esac
}

for action in "${ACTIONS[@]}"; do
    run_action "$action"
done

exit 0
