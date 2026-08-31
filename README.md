# Auth Threat Detector

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Auth Threat Detector is a dependency-free Python CLI that correlates authentication events into
investigation-ready findings. It identifies brute-force attempts, password spraying, successful
logins following repeated failures, authentication from blocked networks, and unusual-hour logins.
It produces a standalone HTML analyst report and structured JSON for downstream automation.

> This project is a portfolio-scale detection engine, not a replacement for a SIEM. Its findings
> require analyst validation and should not be treated as proof of compromise.

## Why this project exists

Individual failed logins are usually noise. A sequence of failures against one account, failures
spread across many accounts, or a success after repeated failures can be materially more useful.
This project demonstrates the correlation and reporting stages of a small security-operations
workflow without requiring infrastructure or paid services.

```text
CSV / JSON / JSONL events
            │
            ▼
  Validation and UTC normalization
            │
            ▼
  Sliding-window correlation rules
            │
            ▼
  Severity + MITRE ATT&CK context
            │
            ├──────────────┐
            ▼              ▼
      HTML report      JSON report
```

## Detection coverage

| Rule ID | Behavior | Default severity | MITRE ATT&CK |
|---|---|---:|---|
| `AUTH-BRUTE-FORCE` | Repeated failures against one account from one source | Medium | T1110 Brute Force |
| `AUTH-PASSWORD-SPRAY` | One source fails against multiple distinct accounts | High | T1110.003 Password Spraying |
| `AUTH-FAILURE-THEN-SUCCESS` | A success follows repeated failures for the same source and account | Critical | T1110 Brute Force |
| `AUTH-BLOCKED-SOURCE` | Authentication originates from a configured IP or CIDR | High | T1078 Valid Accounts |
| `AUTH-UNUSUAL-HOUR` | A success occurs in a configured UTC time window | Low | T1078 Valid Accounts |

The ATT&CK mappings add investigation context; they do not imply attribution or confirm malicious
intent.

## Quick start

Requirements: Python 3.11 or newer. Runtime dependencies: none.

```bash
cd auth-threat-detector
python -m pip install -e .
auth-threat-detector sample_logs/auth_events.csv --config config.example.json
```

On Windows, `py -m pip install -e .` can be used instead. If you do not want to install the CLI:

```bash
PYTHONPATH=src python -m auth_threat_detector sample_logs/auth_events.csv
```

PowerShell equivalent:

```powershell
$env:PYTHONPATH = "src"
python -m auth_threat_detector sample_logs/auth_events.csv
```

Expected terminal summary:

```text
Processed 15 events; generated 5 alerts (low=1, medium=1, high=2, critical=1).
Report: .../reports/report.json
Report: .../reports/report.html
```

Open `reports/report.html` in a browser to review findings and their evidence.

## CLI usage

```text
usage: auth-threat-detector [-h] [-c CONFIG] [-o OUTPUT_DIR]
                            [--format {both,html,json}]
                            [--fail-on {low,medium,high,critical}] [-q]
                            [--version]
                            input
```

Examples:

```bash
# Generate HTML and JSON reports with default rules
auth-threat-detector events.csv

# Use a custom configuration and only write JSON
auth-threat-detector events.jsonl -c config.example.json --format json -o build/findings

# Return exit code 2 if a high or critical finding is present
auth-threat-detector events.csv --fail-on high --quiet
```

Exit codes:

- `0`: processing completed and the optional severity gate was not reached;
- `1`: invalid input, invalid configuration, or report-writing failure;
- `2`: processing completed, reports were written, and `--fail-on` was reached.

## Event schema

Every event requires four fields. `event_id` is optional but must be unique when present.

| Field | Type | Rules |
|---|---|---|
| `timestamp` | string | ISO 8601 with an explicit offset or `Z`; normalized to UTC |
| `username` | string | Non-empty account identifier |
| `source_ip` | string | Valid IPv4 or IPv6 address |
| `status` | string | `success` or `failed`, case-insensitive |
| `event_id` | string | Optional unique source-event identifier |

CSV:

```csv
timestamp,event_id,username,source_ip,status
2026-08-23T09:00:00Z,evt-001,admin,192.0.2.44,failed
2026-08-23T09:01:00Z,evt-002,admin,192.0.2.44,success
```

JSON may be an array or an object with an `events` array. JSONL/NDJSON expects one event object per
non-empty line. Files must be UTF-8 encoded.

## Configuration

Copy `config.example.json` and tune it for the environment. Configuration is deliberately strict:
unknown options, missing rules, invalid severities, invalid time ranges, and malformed networks are
rejected instead of silently ignored.

Important behavior:

- `window_minutes` controls all correlation windows.
- Password spraying counts distinct users and excludes usernames whose per-window failure count is
  above `max_failures_per_user`.
- Blocked sources accept individual IPs or IPv4/IPv6 CIDR ranges.
- Unusual hours are evaluated in UTC. A window such as `22` to `5` wraps across midnight.
- Setting a rule's `enabled` value to `false` disables it without removing its configuration.

## Testing

The test suite uses only Python's standard library:

```bash
python -m unittest discover -s tests -v
```

It covers input validation, timezone normalization, IPv4/IPv6 parsing, configuration errors,
sliding-window boundaries, each detection type, severity ordering, HTML escaping, JSON schema,
CLI output, and severity-gate exit codes. GitHub Actions runs the suite on Python 3.11, 3.12, and
3.13 and uploads sample reports from the smoke test.

## Security and privacy

- Processing is local and the program makes no network requests.
- HTML content derived from logs is escaped to prevent report-based script injection.
- Reports contain log-derived usernames and IP addresses; do not publish reports made from real
  organizational data.
- The sample addresses use documentation-only IP ranges.
- Do not use this project to access systems without explicit authorization.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and data-handling guidance.

## Limitations and roadmap

Current rules operate on normalized file input and do not perform geolocation, reputation lookups,
identity-aware baselining, or real-time ingestion. Reasonable next steps are Windows Event ID
4624/4625 parsing, Linux `auth.log` adapters, trusted-source allowlists, and streaming ingestion.

## License

Released under the [MIT License](LICENSE).
