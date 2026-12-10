# NetSentinel

基于 Python 的网络流量分析与异常行为检测系统。

## Project Version

V0.1 Foundation

## Core Technologies

- Python 3.14
- Scapy
- Flask
- SQLite
- ECharts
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

Open:

    http://127.0.0.1:5000/api/health

## Analyze a PCAP from the CLI

The default database is:

    data/netsentinel.db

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
