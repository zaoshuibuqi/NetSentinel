from __future__ import annotations

import json
from pathlib import Path
import struct

import pytest
from scapy.all import Ether, IP, TCP

from cli.commands import build_parser, main
from storage.database import Database
from storage.repository import AnalysisRepository


def _build_pcap(path: Path, records: list[tuple[bytes, int, int]]) -> None:
    content = bytearray(b"\xd4\xc3\xb2\xa1")
    content.extend(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
    for packet_data, seconds, microseconds in records:
        content.extend(
            struct.pack(
                "<IIII",
                seconds,
                microseconds,
                len(packet_data),
                len(packet_data),
            )
        )
        content.extend(packet_data)
    path.write_bytes(content)


def _sample_pcap(path: Path) -> None:
    forward = bytes(
        Ether()
        / IP(src="192.0.2.1", dst="198.51.100.2")
        / TCP(sport=50000, dport=443, flags="S")
    )
    reverse = bytes(
        Ether()
        / IP(src="198.51.100.2", dst="192.0.2.1")
        / TCP(sport=443, dport=50000, flags="SA")
    )
    _build_pcap(
        path,
        [
            (forward, 1_700_000_000, 100),
            (reverse, 1_700_000_001, 200),
        ],
    )


def _scan_pcap(path: Path) -> None:
    records = []
    for index in range(20):
        packet = bytes(
            Ether()
            / IP(
                src="192.0.2.1",
                dst=f"203.0.113.{index + 1}",
            )
            / TCP(sport=50000, dport=80, flags="S")
        )
        records.append((packet, 1_700_000_000, index * 1000))
    _build_pcap(path, records)


def _json_output(capsys: pytest.CaptureFixture[str]):
    output = capsys.readouterr()
    return json.loads(output.out)


def test_cli_parser_accepts_filters() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "--db",
            "custom.db",
            "flows",
            "run-1",
            "--ip",
            "192.0.2.1",
            "--protocol",
            "TCP",
            "--limit",
            "5",
        ]
    )

    assert args.command == "flows"
    assert args.db == Path("custom.db")
    assert args.run_id == "run-1"
    assert args.ip == "192.0.2.1"
    assert args.protocol == "TCP"
    assert args.limit == 5


def test_cli_argument_error_is_reported(capsys) -> None:
    with pytest.raises(SystemExit) as error:
        main(["flows"])

    assert error.value.code == 2
    assert "required" in capsys.readouterr().err


def test_cli_analyze_success_and_queries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "cli.db"
    pcap_path = tmp_path / "sample.pcap"
    _sample_pcap(pcap_path)

    exit_code = main(
        ["--db", str(database_path), "analyze", str(pcap_path)]
    )
    assert exit_code == 0
    analyzed = _json_output(capsys)
    run_id = analyzed["run_id"]
    assert analyzed["status"] == "completed"
    assert analyzed["total_packets"] == 2
    assert analyzed["total_flows"] == 1

    assert main(["--db", str(database_path), "runs"]) == 0
    runs = _json_output(capsys)
    assert runs[0]["run_id"] == run_id

    assert (
        main(
            [
                "--db",
                str(database_path),
                "flows",
                run_id,
                "--ip",
                "192.0.2.1",
                "--protocol",
                "TCP",
            ]
        )
        == 0
    )
    flows = _json_output(capsys)
    assert len(flows) == 1
    assert flows[0]["packet_count"] == 2
    assert flows[0]["a_to_b_packets"] == 1
    assert flows[0]["b_to_a_packets"] == 1

    assert main(["--db", str(database_path), "stats", run_id]) == 0
    statistics = _json_output(capsys)
    assert statistics["run_id"] == run_id
    assert statistics["global_stats"]["total_packets"] == 2
    assert statistics["global_stats"]["total_flows"] == 1


def test_cli_failure_marks_run_failed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "failed.db"
    pcap_path = tmp_path / "sample.pcap"
    _sample_pcap(pcap_path)

    exit_code = main(
        [
            "--db",
            str(database_path),
            "analyze",
            str(pcap_path),
            "--bucket-seconds",
            "0",
        ]
    )

    output = capsys.readouterr()
    assert exit_code == 1
    assert "Analysis failed" in output.err

    database = Database(database_path)
    repository = AnalysisRepository(database)
    runs = repository.runs.list_runs()
    assert len(runs) == 1
    assert runs[0].status == "failed"
    assert runs[0].error_message is not None
    assert repository.statistics.get_statistics(runs[0].run_id) is None
    assert repository.flows.list_by_run(runs[0].run_id) == []


def test_cli_invalid_pcap_does_not_create_completed_run(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "invalid.db"
    empty_pcap = tmp_path / "empty.pcap"
    empty_pcap.write_bytes(b"")

    exit_code = main(
        ["--db", str(database_path), "analyze", str(empty_pcap)]
    )

    output = capsys.readouterr()
    assert exit_code == 1
    assert "Analysis failed" in output.err
    repository = AnalysisRepository(Database(database_path))
    assert all(run.status != "completed" for run in repository.runs.list_runs())


def test_cli_header_only_empty_capture_completes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "header-only.db"
    pcap_path = tmp_path / "header-only.pcap"
    _build_pcap(pcap_path, [])

    assert (
        main(["--db", str(database_path), "analyze", str(pcap_path)])
        == 0
    )
    result = _json_output(capsys)

    assert result["status"] == "completed"
    assert result["total_packets"] == 0
    assert result["total_flows"] == 0
    assert result["alerts"] == 0


def test_cli_missing_run_queries_return_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "missing.db"

    assert (
        main(["--db", str(database_path), "stats", "missing-run"])
        == 1
    )
    assert "not found" in capsys.readouterr().err

    assert (
        main(["--db", str(database_path), "flows", "missing-run"])
        == 1
    )
    assert "not found" in capsys.readouterr().err


def test_cli_detection_alert_queries_and_status(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "alerts.db"
    pcap_path = tmp_path / "scan.pcap"
    _scan_pcap(pcap_path)

    assert (
        main(["--db", str(database_path), "analyze", str(pcap_path)])
        == 0
    )
    analyzed = _json_output(capsys)
    run_id = analyzed["run_id"]
    assert analyzed["status"] == "completed"
    assert analyzed["alerts"] >= 1

    assert (
        main(
            [
                "--db",
                str(database_path),
                "alerts",
                run_id,
                "--rule",
                "R003",
                "--severity",
                "medium",
                "--status",
                "open",
            ]
        )
        == 0
    )
    alerts = _json_output(capsys)
    assert len(alerts) == 1
    alert_id = alerts[0]["alert_id"]
    assert alerts[0]["rule_id"] == "R003"
    assert len(alerts[0]["evidence"]["destination_ips"]) == 20

    assert main(["--db", str(database_path), "alert", alert_id]) == 0
    detail = _json_output(capsys)
    assert detail["alert_id"] == alert_id
    assert detail["evidence"]["packet_indices"]

    assert (
        main(
            [
                "--db",
                str(database_path),
                "alert-status",
                alert_id,
                "acknowledged",
            ]
        )
        == 0
    )
    acknowledged = _json_output(capsys)
    assert acknowledged["status"] == "acknowledged"

    assert (
        main(
            [
                "--db",
                str(database_path),
                "alert-status",
                alert_id,
                "resolved",
            ]
        )
        == 0
    )
    resolved = _json_output(capsys)
    assert resolved["status"] == "resolved"


def test_cli_alert_status_rejects_illegal_transition(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database_path = tmp_path / "illegal.db"
    pcap_path = tmp_path / "scan.pcap"
    _scan_pcap(pcap_path)
    assert main(["--db", str(database_path), "analyze", str(pcap_path)]) == 0
    run_id = _json_output(capsys)["run_id"]
    assert main(["--db", str(database_path), "alerts", run_id]) == 0
    alert_id = _json_output(capsys)[0]["alert_id"]

    assert main(["--db", str(database_path), "alert-status", alert_id, "resolved"]) == 0
    capsys.readouterr()
    assert (
        main(
            [
                "--db",
                str(database_path),
                "alert-status",
                alert_id,
                "open",
            ]
        )
        == 1
    )
    assert "Illegal alert status transition" in capsys.readouterr().err
