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

Use a different database path by placing `--db` before the command:

    python -m cli.commands --db data/custom.db runs

## Test

    python -m pytest -q
