# Analyze-Access v2.0.0

A professional, Bash-based Apache `access.log` analyzer and security
detection tool. Built for learning, DFIR, Blue Team, and SOC-related use
cases — no dependencies beyond standard POSIX/GNU utilities
(`awk`, `grep`, `sed`, `sort`, `uniq`, `cut`, `tr`, `head`, `tail`, `wc`).

## Quick Start

```bash
chmod +x use.sh logo.sh
./use.sh access.log --summary          # recommended default: full security digest
./use.sh access.log --security         # run every Phase 2 detector
./use.sh access.log --ips --top 25     # top 25 IPs by request count
./use.sh access.log --ip 1.2.3.4 --profile   # deep-dive on one IP
./use.sh access.log --report           # summary + security + attacks + risk
./use.sh access.log --summary --json   # machine-readable output
```

Run `./use.sh --help` for the full option list.

## Project Layout

```
use.sh                   Main entry point — CLI parsing & orchestration
logo.sh                  Banner (sourced by use.sh, editable independently)
lib/
  common.sh               Colors, globals, print/severity helpers
  validate.sh              Input & argument validation
  parser.sh                 Single-pass log parser -> normalized TSV cache
  core_analysis.sh           Phase 1: status/methods/urls/ips/UAs/referrers
  security.sh                 Phase 2: SQLi/XSS/traversal/cmdi/webshell/etc.
  attacks.sh                   Phase 3: bruteforce/scanning/enum/flood/spikes
  ip_analysis.sh                 Phase 4: per-IP profiling & risk scoring
  time_analysis.sh                Phase 5: hourly/timeline/spikes/peak
  advanced.sh                      Phase 6: correlation/anomalies/summary
  help.sh                           --help / --version text
```

## How It Works

The raw log is parsed **once** (`lib/parser.sh`) into a tab-separated
intermediate file:

```
ip  timestamp  method  path  protocol  status  size  referrer  useragent
```

Every analysis phase reads from this cache instead of re-parsing the raw
log, which keeps the tool fast even on logs with millions of lines
(~300,000 lines / full security summary in ~3.5s in testing).

## Risk Scoring Model

Each IP gets a 0-100 score combining:

- Error rate (up to 20 pts)
- Security-payload pattern hits — SQLi/XSS/traversal/cmdi/etc. (up to 30 pts)
- Suspicious User-Agent match (10 pts)
- Login/auth endpoint hammering (10-20 pts)
- Total request volume over a dynamic (median-based) flood threshold (20 pts)
- Single-minute request spikes (15 pts)

Thresholds: **LOW** < 25, **MEDIUM** 25-49, **HIGH** 50-74, **CRITICAL** 75-100.

## Extending

- New detection patterns: add to the pattern variables at the top of
  `lib/security.sh` (SQLI_PATTERNS, XSS_PATTERNS, etc.) or `lib/attacks.sh`.
- New CLI flags: add a `case` arm in `use.sh`'s argument loop and dispatch
  table, and implement the corresponding function in the relevant `lib/*.sh`.
- New output formats: each analysis function already branches on
  `$OUTPUT_FORMAT` ("", "json", "csv") — follow the existing pattern.

## Output Formats

- **Text** (default): colored, sectioned terminal output.
- **`--json`**: each invoked analysis prints its own JSON value (object or
  array) to stdout. Combining multiple flags (or `--report`) produces a
  concatenated stream of JSON values, not a single wrapping document.
- **`--csv`**: each analysis prints its own CSV block with a header row.
  Fields that may contain commas/quotes (URLs, User-Agents, referrers) are
  quoted per CSV convention.

## Notes

- `logo.sh` is intentionally separate from `use.sh` — replace it with your
  own banner without touching the main script.
- Detection patterns are tuned for reasonable precision on typical
  Apache combined-log traffic; as with any signature-based tool, review
  findings before taking action and tune thresholds (env vars like
  `BRUTEFORCE_THRESHOLD`, `SCANNING_THRESHOLD`, `ENUM_THRESHOLD`,
  `FLOOD_MULTIPLIER`, `SPIKE_THRESHOLD`) to your own traffic patterns.
