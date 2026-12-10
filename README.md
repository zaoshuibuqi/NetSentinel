# NetSentinel

基于 Python 的网络流量分析与异常行为检测系统。

## Project Version

V0.1 Foundation

## Core Technologies

- Python 3.14
- Scapy
- Flask
- SQLite
- pytest

## Main Features

- Offline PCAP analysis
- Packet normalization
- Bidirectional flow aggregation
- Network traffic statistics
- Basic anomaly detection
- Alert and evidence management
- Web visualization

## Development Environment

Windows 11 + Python virtual environment

## Run

Activate the virtual environment:

    .\.venv\Scripts\Activate.ps1

Install dependencies:

    python -m pip install -r requirements.txt

Start application:

    python app.py

Open the dashboard:

    http://127.0.0.1:5000/

Health endpoint:

    http://127.0.0.1:5000/api/health

The default database is `data/netsentinel.db`. Set
`NETSENTINEL_SECRET_KEY` before deployment if the local development key is not
appropriate for your environment.

## Web Workflow

1. Open **Analyze PCAP**.
2. Select a classic Ethernet PCAP up to 64 MiB and 100,000 records.
3. Optionally adjust Top-N and trend bucket width.
4. NetSentinel validates the capture, parses packets, aggregates flows,
   calculates statistics, runs R001–R003, and saves the completed result.
5. Review the run overview, protocol and DNS statistics, Top IPs, Top flows,
   alerts, and structured evidence.

Uploaded captures are written to `data/uploads` under a generated filename and
removed after analysis. User-provided filenames never determine the stored path.
Alert status changes use POST requests protected by a session CSRF token.

Main pages:

- `/` — operational overview and traffic trend
- `/upload` — PCAP intake and analysis parameters
- `/runs` — analysis history
- `/runs/<run_id>` — capture, data-quality, protocol, DNS, and Top-N details
- `/runs/<run_id>/flows` — filterable bidirectional flow table
- `/alerts` — cross-run alert investigation
- `/alerts/<alert_id>` — structured evidence and alert status actions

## Analyze a PCAP from the CLI

Analyze a local classic PCAP file:

    python -m cli.commands analyze sample.pcap

List analysis runs:

    python -m cli.commands runs

Show saved traffic statistics:

    python -m cli.commands stats <run_id>

Query flows:

    python -m cli.commands flows <run_id>
    python -m cli.commands flows <run_id> --ip 192.168.1.10
    python -m cli.commands flows <run_id> --protocol TCP

Query alerts and evidence:

    python -m cli.commands alerts <run_id>
    python -m cli.commands alerts <run_id> --rule R001
    python -m cli.commands alerts <run_id> --severity high
    python -m cli.commands alerts <run_id> --status open
    python -m cli.commands alert <alert_id>

Update alert status:

    python -m cli.commands alert-status <alert_id> acknowledged
    python -m cli.commands alert-status <alert_id> resolved

The analyze command automatically runs:

- R001: TCP SYN flood suspicion
- R002: TCP/UDP port scan suspicion
- R003: host scan suspicion

Default rule thresholds are configurable through `detection.rules`:

- R001: 10-second window, 100 SYN packets, 5 unique sources
- R002: 30-second window, 20 unique destination ports
- R003: 30-second window, 20 unique destination hosts

These rules report suspicion and observations, not proof of attack success.

Use a different database path by placing `--db` before the command:

    python -m cli.commands --db data/custom.db runs

## Test

    python -m pytest -q

System acceptance and performance reports:

    docs/testing_report.md
    docs/performance_benchmark.md

Regenerate the synthetic performance benchmark:

    python -m tools.benchmark

## Project Structure

    app.py                 Flask development entry point
    web/                   Flask factory, routes, shared AnalysisService
    templates/             Server-rendered dashboard pages
    static/                Local CSS and JavaScript
    core/                  Models, parser, flows, statistics, alerts
    detection/             R001–R003 sliding-window detection engine
    ingestion/             Classic PCAP reader and validation
    storage/               SQLite schema and repositories
    cli/                   argparse analysis and query commands
    tools/                 Repeatable synthetic samples and benchmarks
    docs/                  Requirements, design, testing, and benchmark records
    tests/                 Unit, repository, CLI, Web, and end-to-end tests
