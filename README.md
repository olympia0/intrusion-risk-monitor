# Intrusion Risk Monitor

A Python-based security monitoring tool for identifying
suspicious Windows authentication activity and assessing
potential security risks.

Developed as part of the Applied Script course at
Frans Schartaus Handelsinstitut.

## Project Purpose

The objective is to automate the analysis of Windows
authentication events and support security analysts in
identifying suspicious login patterns.

The tool provides explainable risk scores, severity levels
and recommended actions without exposing sensitive
authentication data in its output.

## Features

- Windows Security Event Log collection.
- Failed and successful login analysis.
- Time-based correlation of authentication events.
- Rule-based risk scoring from 0 to 100.
- Four risk classifications.
- Recommended investigation actions.
- Synthetic demonstration mode.
- Automated unit and integration tests.
- Input validation and controlled error handling.

## Example Output

![Intrusion Risk Monitor demonstration](screenshots/demo.png)

The screenshot uses synthetic authentication events.
No private Windows authentication logs are published.

## Workflow Diagram

```mermaid
flowchart TD
    A[Start] --> B[Validate arguments and environment]
    B --> C{Demo mode?}
    C -->|Yes| D[Generate synthetic events]
    C -->|No| E[Collect Windows Security events]
    D --> F[Validate and group events]
    E --> F
    F --> G[Analyze login patterns]
    G --> H[Calculate risk score]
    H --> I[Classify risk level]
    I --> J[Display findings and recommendations]
    J --> K[End]
```

## Project Structure

| terminal_style.py | Terminal colors and visual risk bar |
| File | Purpose |
|---|---|
| monitor.py | Main application and command-line interface |
| collector.py | Windows Security Event Log collection |
| risk.py | Authentication analysis and risk scoring |
| demo_data.py | Synthetic authentication events |
| test_risk.py | Automated risk assessment tests |
| test_monitor.py | Application integration test |
| AGENTS.md | AI agent instructions and security guardrails |
| VISION.md | Project vision and future development |
| screenshots/ | Demonstration screenshots |

## System Requirements

- Python 3.10 or later.
- Git for cloning the repository.
- Windows and Windows PowerShell for live event collection.
- Sufficient permissions to read the Security event log.
- Demo mode can also be used on other operating systems.

No external Python packages are required.

## Installation

Clone the repository:

```bash
git clone https://github.com/olympia0/intrusion-risk-monitor.git
cd intrusion-risk-monitor
```

## Usage

Run the demonstration mode:

```powershell
py monitor.py --demo
```

Analyze Windows authentication events from the last 24 hours:

```powershell
py monitor.py --hours 24
```

Live collection may require an elevated PowerShell session.
Only analyze systems and logs you are authorized to access.

On systems without the Windows Python launcher, use
`python3` instead of `py` for demo mode and tests.

## Command-Line Flags

| Flag | Description |
|---|---|
| -h, --help | Display help and available arguments |
| --version | Display the application version |
| --demo | Use synthetic authentication events |
| --hours N | Set the live collection time window, 1–168 hours |

The default time window is 24 hours.

## Authentication Events

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

Risk assessment focuses on network logons and remote
interactive logons (Logon Types 3 and 10).

## Risk Assessment

The risk engine groups events by account and source IP
address and evaluates failed authentication attempts
within a ten-minute time window.

| Observed pattern | Base score |
|---|---:|
| Fewer than 5 failed attempts | 0 |
| 5–9 failed attempts | 40 |
| 10–19 failed attempts | 60 |
| 20 or more failed attempts | 70 |

A successful login following a qualifying sequence of
failures for the same account and source adds 30 points.

The maximum score is 100. The overall risk score reflects
the highest-scoring observed pattern.

| Score | Risk level |
|---|---|
| 0–24 | LOW |
| 25–49 | MEDIUM |
| 50–74 | HIGH |
| 75–100 | CRITICAL |

The scoring model is heuristic and is not a standardized
or independently calibrated threat scoring system.

## Testing

Run all automated tests:

```powershell
py -m unittest -v
```

The test suite includes ten unit tests and one application
integration test.

Testing covers:

- Repeated failed authentication attempts.
- Successful logins following failures.
- Risk classification.
- Unrelated account and source correlation.
- Time-window boundaries.
- Empty and invalid events.
- Privacy-preserving output.
- Complete demo execution.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Execution completed successfully |
| 1 | Environment or collection error |
| 2 | Invalid command-line arguments |

A successful exit code does not mean that the system
is free from security threats.

## Security and Privacy

- Real authentication logs remain local.
- Reports display aggregate findings.
- No passwords or authentication secrets are collected.
- No automatic blocking or enforcement actions are taken.
- Synthetic data is used for public demonstrations.

## Known Limitations

- Live event collection currently supports Windows only.
- Collection is limited to 1,000 events per execution.
- Risk analysis is limited to supported network and remote
  interactive authentication events with usable source data.
- Account correlation uses the account name and source IP;
  account domains are not currently distinguished.
- The tool does not confirm actual security incidents.

## Future Development

- MITRE ATT&CK mapping.
- Password-spraying detection.
- Configurable detection thresholds.
- Additional operating system support.
- Continuous monitoring.
- Dashboard and SIEM integration.

## AI-Assisted Development

AI was used to support planning, implementation, automated
testing, code review and troubleshooting.

Changes are documented through GitHub Issues, commits
and Pull Requests with human verification.

## Author

**Olympia Saltas**

IT and Cybersecurity Specialist Student

Frans Schartaus Handelsinstitut