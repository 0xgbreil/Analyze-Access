#!/bin/bash
# ==========================================================================
# common.sh — Shared colors, globals and generic print helpers.
# Sourced by use.sh and every other lib/*.sh module.
# ==========================================================================

[[ -n "${__AA_COMMON_LOADED:-}" ]] && return 0
__AA_COMMON_LOADED=1

# --- Colors (fall back to empty strings if tput/terminal unavailable) ---
if [[ -t 1 ]] && command -v tput >/dev/null 2>&1; then
    RED=$(tput setaf 1); GREEN=$(tput setaf 2); YELLOW=$(tput setaf 3)
    BLUE=$(tput setaf 4); MAGENTA=$(tput setaf 5); CYAN=$(tput setaf 6)
    WHITE=$(tput setaf 7); BOLD=$(tput bold); DIM=$(tput dim)
    RESET=$(tput sgr0)
else
    RED=""; GREEN=""; YELLOW=""; BLUE=""; MAGENTA=""; CYAN=""; WHITE=""
    BOLD=""; DIM=""; RESET=""
fi

# --- Tool metadata ---
readonly AA_VERSION="2.0.0"
readonly AA_NAME="Analyze-Access"

# --- Runtime globals (populated by use.sh) ---
TOP_N="${TOP_N:-15}"
OUTPUT_FORMAT="${OUTPUT_FORMAT:-}"

hr() {
    printf '%s\n' "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

section() {
    # Prints a professional section header. Skipped in json/csv modes so
    # piped output stays machine-parsable.
    [[ -n "$OUTPUT_FORMAT" ]] && return 0
    local title="$1"
    echo ""
    printf '%s' "$CYAN"
    hr
    printf '%s\n' "  ${BOLD}${title}${RESET}${CYAN}"
    hr
    printf '%s\n' "$RESET"
}

info()  { [[ -z "$OUTPUT_FORMAT" ]] && echo -e "${GREEN}[+]${RESET} $*"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $*" >&2; }
error() { echo -e "${RED}[x]${RESET} $*" >&2; }
die()   { error "$*"; exit 1; }

severity_color() {
    case "$1" in
        LOW)      echo -n "$GREEN"   ;;
        MEDIUM)   echo -n "$YELLOW"  ;;
        HIGH)     echo -n "$RED"     ;;
        CRITICAL) echo -n "${BOLD}${RED}" ;;
        *)        echo -n "$WHITE"  ;;
    esac
}

print_finding() {
    # Usage: print_finding <SEVERITY> <IP> <Detection label> <request/detail>
    local sev="$1" ip="$2" label="$3" detail="$4"
    local color; color=$(severity_color "$sev")
    echo -e "${color}[!] ${sev}${RESET}"
    echo -e "    IP:        ${CYAN}${ip}${RESET}"
    echo -e "    Detection: ${MAGENTA}${label}${RESET}"
    echo -e "    Request:   ${WHITE}${detail}${RESET}"
    echo ""
}

json_array() {
    # Wraps a command's stdout (comma-joined JSON objects with no brackets)
    # into a valid JSON array on stdout, terminated with a newline.
    echo -n '['
    "$@"
    echo ']'
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required utility '$1' not found in PATH."
}
