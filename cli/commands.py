"""NetSentinel command-line entry points for local analysis and queries."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from uuid import uuid4

from core.alerts import AlertManager
from core.aggregation import aggregate_traffic
from core.parser import parse_capture
from detection.engine import DetectionEngine
from ingestion.pcap_reader import inspect_pcap, iter_pcap_packets
from storage.database import DEFAULT_DATABASE_PATH, Database
from storage.repository import AnalysisRepository, RepositoryError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel",
        description="Analyze authorized offline PCAP files and query local results.",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DATABASE_PATH,
        help=f"SQLite database path (default: {DEFAULT_DATABASE_PATH})",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze",
        help="Analyze one local classic PCAP file",
    )
    analyze.add_argument("pcap", type=Path, help="Path to a classic PCAP file")
    analyze.add_argument("--top-n", type=int, default=10)
    analyze.add_argument(
        "--bucket-seconds",
        type=int,
        default=60,
        help="Time-trend bucket width in seconds",
    )

    runs = subparsers.add_parser("runs", help="List analysis runs")
    runs.add_argument("--limit", type=int, default=100)
    runs.add_argument("--offset", type=int, default=0)

    flows = subparsers.add_parser("flows", help="Query flows for one run")
    flows.add_argument("run_id")
    flows.add_argument("--ip", help="Filter by exact source or destination IP")
    flows.add_argument("--protocol", help="Filter by protocol, such as TCP or UDP")
    flows.add_argument("--start-us", type=int)
    flows.add_argument("--end-us", type=int)
    flows.add_argument("--limit", type=int, default=100)
    flows.add_argument("--offset", type=int, default=0)

    stats = subparsers.add_parser(
        "stats",
        help="Show saved TrafficStatistics for one run",
    )
    stats.add_argument("run_id")

    alerts = subparsers.add_parser(
        "alerts",
        help="List alerts for one analysis run",
    )
    alerts.add_argument("run_id")
    alerts.add_argument("--rule", dest="rule_id")
    alerts.add_argument("--severity")
    alerts.add_argument("--status")
    alerts.add_argument("--limit", type=int, default=100)
    alerts.add_argument("--offset", type=int, default=0)

    alert = subparsers.add_parser("alert", help="Show one alert and its evidence")
    alert.add_argument("alert_id")

    alert_status = subparsers.add_parser(
        "alert-status",
        help="Transition one alert status",
    )
    alert_status.add_argument("alert_id")
    alert_status.add_argument(
        "status",
        choices=("open", "acknowledged", "resolved"),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    database = Database(args.db)
    try:
        database.initialize()
        if args.command == "analyze":
            return _analyze(args, database)
        if args.command == "runs":
            return _runs(args, database)
        if args.command == "flows":
            return _flows(args, database)
        if args.command == "stats":
            return _stats(args, database)
        if args.command == "alerts":
            return _alerts(args, database)
        if args.command == "alert":
            return _alert(args, database)
        if args.command == "alert-status":
            return _alert_status(args, database)
    except (RepositoryError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    parser.error(f"Unsupported command: {args.command}")
    return 2


def _analyze(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    run_id = f"run-{uuid4().hex}"
    run_created = False
    try:
        source = inspect_pcap(args.pcap)
        repository.runs.create_run(
            run_id=run_id,
            source_filename=Path(args.pcap).name,
            source_sha256=source.sha256,
            file_size=source.file_size,
        )
        run_created = True

        captured_packets = iter_pcap_packets(
            args.pcap,
            expected_fingerprint=source.fingerprint,
        )
        observations = list(parse_capture(captured_packets, run_id))
        statistics = aggregate_traffic(
            observations,
            run_id=run_id,
            top_n=args.top_n,
            bucket_width_us=args.bucket_seconds * 1_000_000,
            max_active_flows=10_000,
            max_completed_flows=100_000,
        )
        detection_result = DetectionEngine(run_id).detect(
            observations,
            flow_summaries=statistics.flow_summaries,
        )
        alerts = AlertManager(run_id).ingest_events(detection_result.events)
        repository.save_completed_analysis(run_id, statistics, alerts)
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
        if run_created:
            try:
                repository.runs.mark_failed(run_id, message)
            except Exception as status_exc:
                print(
                    f"Failed to record analysis failure status: {status_exc}",
                    file=sys.stderr,
                )
        print(f"Analysis failed: {message}", file=sys.stderr)
        return 1

    record = repository.runs.get_run(run_id)
    if record is None:
        print("Analysis run disappeared after persistence", file=sys.stderr)
        return 1
    output = record.to_dict()
    output["alerts"] = len(alerts)
    _print_json(output)
    return 0


def _runs(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    records = repository.runs.list_runs(limit=args.limit, offset=args.offset)
    _print_json([record.to_dict() for record in records])
    return 0


def _flows(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    if repository.runs.get_run(args.run_id) is None:
        print(f"Analysis run not found: {args.run_id}", file=sys.stderr)
        return 1
    flows = repository.flows.list_by_run(
        args.run_id,
        ip=args.ip,
        protocol=args.protocol,
        start_us=args.start_us,
        end_us=args.end_us,
        limit=args.limit,
        offset=args.offset,
    )
    _print_json([flow.to_dict() for flow in flows])
    return 0


def _stats(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    if repository.runs.get_run(args.run_id) is None:
        print(f"Analysis run not found: {args.run_id}", file=sys.stderr)
        return 1
    statistics = repository.statistics.get_statistics(args.run_id)
    if statistics is None:
        print(
            f"No statistics stored for analysis run: {args.run_id}",
            file=sys.stderr,
        )
        return 1
    _print_json(statistics)
    return 0


def _alerts(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    if repository.runs.get_run(args.run_id) is None:
        print(f"Analysis run not found: {args.run_id}", file=sys.stderr)
        return 1
    alerts = repository.alerts.list_alerts(
        args.run_id,
        rule_id=args.rule_id,
        severity=args.severity,
        status=args.status,
        limit=args.limit,
        offset=args.offset,
    )
    _print_json([alert.to_dict() for alert in alerts])
    return 0


def _alert(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    alert = repository.alerts.get_alert(args.alert_id)
    if alert is None:
        print(f"Alert not found: {args.alert_id}", file=sys.stderr)
        return 1
    _print_json(alert.to_dict())
    return 0


def _alert_status(args: argparse.Namespace, database: Database) -> int:
    repository = AnalysisRepository(database)
    alert = repository.alerts.update_status(args.alert_id, args.status)
    _print_json(alert.to_dict())
    return 0


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
