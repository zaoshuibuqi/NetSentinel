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

## Test

    python -m pytest -q