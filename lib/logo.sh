#!/bin/bash

print_logo() {
    # Skip the banner entirely for machine-readable output modes.
    [[ -n "$OUTPUT_FORMAT" ]] && return 0

    echo -e "${RED}"
    cat << 'EOF'
                                                               
    ___                __                    ___                           
   /   |  ____  ____ _/ /_  ______  ___     /   | _____________  __________
  / /| | / __ \/ __ `/ / / / /_  / / _ \   / /| |/ ___/ ___/ _ \/ ___/ ___/
 / ___ |/ / / / /_/ / / /_/ / / /_/  __/  / ___ / /__/ /__/  __(__  |__  ) 
/_/  |_/_/ /_/\__,_/_/\__, / /___/\___/  /_/  |_\___/\___/\___/____/____/  
                     /____/                                                         
EOF
    echo -e "${RESET}"
    echo -e "  ${BOLD}Analyze-Access${RESET} ${DIM}v${AA_VERSION}${RESET} — Apache Access Log Analysis & Security Detection Tool"
    echo -e "  ${DIM}Bash-based | Core Analysis | Security Detection | Attack Detection | Risk Scoring${RESET}"
    echo ""
}
