# Analyze-Access

**Bash-based Apache Access Log Analyzer & Security Detection Tool**

Analyze-Access is a command-line tool for examining Apache access logs, identifying suspicious web requests, detecting common attack patterns, and assessing IP-level risk. It is designed as a practical Blue Team / SOC learning project.

## Features

### Core log analysis
- HTTP status-code and request-method breakdowns
- Request statistics, including total requests and unique IPs and URLs
- Top requested URLs, source IPs, User-Agents, and referrers

### Security detection
- SQL injection indicators
- Cross-Site Scripting (XSS) indicators
- Path traversal attempts
- Command injection indicators
- Suspicious User-Agent strings
- Sensitive-file access attempts
- Web-shell related indicators
- Combined suspicious URL detection

### Attack detection
- Brute-force login activity
- Web scanning and probing
- Directory enumeration
- Login endpoint abuse
- High-volume request floods
- Per-IP request spikes

### IP and time analysis
- Per-IP behavior profiles
- Risk scores and threat levels
- Top suspicious IPs
- Hourly request counts and activity timelines
- Traffic spikes and attack timelines
- Peak and quiet-period analysis

### Advanced analysis and output
- Multi-indicator correlation
- Statistical anomaly detection
- Automated security summary
- Text, JSON, and CSV output modes

## Project structure

```text
Analyze-Access/
├── use.sh
├── README.md
├── sample/
│   └── access.log
├── docs/
│   └── screenshots/
│       ├── 01-help.png
│       ├── 02-summary.png
│       ├── 03-security-detections.png
│       └── 04-ip-risk-analysis.png
└── lib/
    ├── common.sh
    ├── validate.sh
    ├── parser.sh
    ├── core_analysis.sh
    ├── security.sh
    ├── attacks.sh
    ├── ip_analysis.sh
    ├── time_analysis.sh
    ├── advanced.sh
    ├── help.sh
    └── logo.sh
```

## Requirements

- Linux or another Unix-like environment
- Bash
- Common command-line utilities: `awk`, `grep`, `sed`, `sort`, `uniq`, `cut`, `tr`, `head`, `tail`, `wc`, `mktemp`, and `seq`
- `tput` is optional and is used for terminal colors when available

No external Python packages or third-party Bash libraries are required.

## Installation

Clone the repository:

```bash
git clone https://github.com/0xgbreil/Analyze-Access.git
cd Analyze-Access
```

Make the main script executable:

```bash
chmod +x use.sh
```

## Quick start

Run the default security summary:

```bash
./use.sh sample/access.log --summary
```

Show the available options:

```bash
./use.sh --help
```

Display the top 25 source IPs:

```bash
./use.sh sample/access.log --ips --top 25
```

Run all Phase 2 security detectors:

```bash
./use.sh sample/access.log --security
```

Review one IP address:

```bash
./use.sh sample/access.log --ip 192.168.1.50 --profile
```

Generate a combined report:

```bash
./use.sh sample/access.log --report
```

Export an analysis as JSON or CSV:

```bash
./use.sh sample/access.log --summary --json
./use.sh sample/access.log --ips --top 25 --csv
```

Multiple analysis options can be combined in one command:

```bash
./use.sh sample/access.log --status --sqli --risk
```

## Analysis phases

| Phase | Area | Main capabilities |
|---|---|---|
| 1 | Core analysis | HTTP statuses, methods, request statistics, URLs, IPs, User-Agents, referrers |
| 2 | Security detection | SQLi, XSS, traversal, command injection, suspicious User-Agents, sensitive files, web shells |
| 3 | Attack detection | Brute force, scanning, enumeration, login abuse, floods, request spikes |
| 4 | IP behavior and risk | IP profiling, risk scoring, threat levels, suspicious IP ranking |
| 5 | Time analysis | Hourly activity, timelines, traffic spikes, attack timeline, peak activity |
| 6 | Advanced analysis | Indicator correlation, anomaly detection, automated security summary |

## How it works

The tool parses the input log into a normalized, tab-separated working file. The analysis modules then use this parsed data for their respective checks. Temporary working data is created for each run and removed when the script exits.

The parser is intended for Apache access logs using a common/combined-style format. Other formats may not be parsed correctly.

## Risk scoring

The current risk model assigns each IP a score from 0 to 100 using several signals:

- HTTP error rate
- Matches against security-related request patterns
- Suspicious User-Agent matches
- Login and authentication endpoint activity
- Request volume compared with a median-based threshold
- Per-minute request spikes

Threat levels are classified as:

| Score | Threat level |
|---:|---|
| 0–24 | LOW |
| 25–49 | MEDIUM |
| 50–74 | HIGH |
| 75–100 | CRITICAL |

These scores are heuristic indicators intended to help prioritize log review. They should not be treated as proof of compromise.

## Output formats

- **Text:** human-readable terminal output (default).
- **JSON (`--json`):** machine-readable output.
- **CSV (`--csv`):** tabular output suitable for further analysis.

When multiple analysis flags are combined in JSON mode, each selected analysis emits its own JSON value. The combined output is therefore a stream of JSON values rather than one enclosing JSON document.

## Screenshots

### Help menu

```bash
./use.sh --help
```

![Analyze-Access help menu](docs/screenshots/01-help.png)

### Automated security summary

```bash
./use.sh sample/access.log --summary
```

![Automated security summary](docs/screenshots/02-summary.png)

### Security detections

```bash
./use.sh sample/access.log --security
```

![Security detection results](docs/screenshots/03-security-detections.png)

### IP risk analysis

```bash
./use.sh sample/access.log --risk
```

![IP risk analysis](docs/screenshots/04-ip-risk-analysis.png)

## Important notes

- Detection is pattern-based and may produce false positives or miss activity that does not match the configured patterns.
- Review suspicious requests in context before taking action.
- The included `sample/access.log` is provided for demonstration and testing; use authorized log data when analyzing real environments.
- The tool analyzes access-log evidence. It does not validate whether a detected request successfully exploited a vulnerability.

## Contact

- **GitHub:** [0xgbreil](https://github.com/0xgbreil)
- **LinkedIn:** [Add your LinkedIn profile](https://www.linkedin.com/in/YOUR-LINKEDIN-USERNAME/)
- **Email:** `YOUR-EMAIL@example.com`

Replace the LinkedIn and email placeholders with your preferred public contact details before publishing.
