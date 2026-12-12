#!/bin/bash


print_version() {
    echo "${AA_NAME} v${AA_VERSION}"
}

print_usage() {
    cat << EOF

${BOLD}USAGE${RESET}
  ${0##*/} <access.log> [options]

${BOLD}GENERAL${RESET}
  -h, --help              Show this help message and exit
  -V, --version            Show version information and exit

${BOLD}PHASE 1 — CORE ANALYSIS${RESET}
  --status                 HTTP status code breakdown
  --methods                 HTTP methods breakdown
  --urls                    Top requested URLs
  --ips                     Top IP addresses
  --user-agents             Top User-Agents
  --referrers                Top referrers
  --core                     Run all Phase 1 analyses

${BOLD}PHASE 2 — SECURITY DETECTION${RESET}
  --security                 Run all Phase 2 detectors
  --sqli                     SQL Injection detection
  --xss                      Cross-Site Scripting (XSS) detection
  --traversal                 Path traversal detection
  --cmd-injection              Command injection detection
  --suspicious-ua               Suspicious User-Agent detection
  --sensitive-files              Sensitive file access detection
  --webshell                   Web shell detection
  --suspicious-urls               Combined suspicious URL detection

${BOLD}PHASE 3 — ATTACK DETECTION${RESET}
  --attacks                   Run all Phase 3 detectors
  --bruteforce                 Brute-force login detection
  --scanning                   Web scanning / probing detection
  --enumeration                 Directory enumeration detection
  --login-abuse                 Login endpoint abuse detection
  --flood                      Request flood detection
  --spikes                      Per-IP request spike detection

${BOLD}PHASE 4 — IP BEHAVIOR & RISK ANALYSIS${RESET}
  --ip <address>               Target a specific IP (used with --profile)
  --profile                    Show a full behavior profile for --ip
  --risk                       Risk-scored table of all IPs (top ${TOP_N})
  --threats                     Top HIGH/CRITICAL threat IPs

${BOLD}PHASE 5 — TIME ANALYSIS${RESET}
  --hourly                     Requests per hour
  --timeline                    Activity timeline
  --traffic-spikes               Hourly traffic spike detection
  --attack-timeline               Hourly attack-activity timeline
  --peak                       Peak / quietest activity detection

${BOLD}PHASE 6 — ADVANCED ANALYSIS${RESET}
  --correlate                  Multi-indicator attack correlation
  --anomalies                  Statistical anomaly detection
  --summary                    Automated security summary (recommended default)

${BOLD}OUTPUT${RESET}
  --json                     Emit machine-readable JSON instead of text
  --csv                      Emit CSV instead of text
  --top <N>                   Limit "top" listings to N rows (default: ${TOP_N})
  --report                    Run --summary, --security, --attacks and --risk together

${BOLD}EXAMPLES${RESET}
  ${0##*/} access.log --security
  ${0##*/} access.log --ips --top 25
  ${0##*/} access.log --ip 192.168.1.50 --profile
  ${0##*/} access.log --summary --json
  ${0##*/} access.log --report

Multiple analysis flags may be combined in a single run, e.g.:
  ${0##*/} access.log --status --sqli --risk
EOF
}
