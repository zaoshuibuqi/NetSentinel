from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sqlite3

import pytest

from core.aggregation import aggregate_traffic
from core.models import PacketObservation
from storage.database import Database, SCHEMA_VERSION
from storage.repository import (
    AnalysisRepository,
    DuplicateRunError,
    RunNotFoundError,
    RunRepository,
)


RUN_ID = "storage-run"


def _database(tmp_path: Path) -> Database:
    database = Database(tmp_path / "netsentinel.db")
    database.initialize()
    return database


def _packet(
    *,
    src_ip: str,
    dst_ip: str,
    src_port: int | None,
    dst_port: int | None,
    protocol_number: int,
    timestamp_us: int,
    packet_index: int,
    wire_len: int,
    dns: bool = False,
) -> PacketObservation:
    return PacketObservation(
        run_id=RUN_ID,
        packet_index=packet_index,
        timestamp_us=timestamp_us,
        captured_len=wire_len - 10,
        wire_len=wire_len,
        ip_version=4,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        dns_id=1 if dns else None,
        dns_is_response=False if dns else None,
        dns_qname="example.test" if dns else None,
        dns_qtype=1 if dns else None,
        parse_status="success",
    )


def _statistics():
    packets = [
        _packet(
            src_ip="192.0.2.1",
            dst_ip="198.51.100.2",
            src_port=50000,
            dst_port=443,
            protocol_number=6,
            timestamp_us=100,
            packet_index=1,
            wire_len=100,
        ),
        _packet(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            protocol_number=6,
            timestamp_us=200,
            packet_index=2,
            wire_len=50,
        ),
        _packet(
            src_ip="192.0.2.1",
            dst_ip="203.0.113.3",
            src_port=53000,
            dst_port=53,
            protocol_number=17,
            timestamp_us=300,
            packet_index=3,
            wire_len=30,
            dns=True,
        ),
    ]
    return aggregate_traffic(packets, run_id=RUN_ID)


def _create_run(repository: RunRepository, run_id: str = RUN_ID):
    return repository.create_run(
        run_id=run_id,
        source_filename="sample.pcap",
        source_sha256="abc123",
        file_size=1000,
        started_at="2026-01-01T00:00:00+00:00",
    )


def test_schema_initialization_is_repeatable(tmp_path: Path) -> None:
    database = Database(tmp_path / "schema.db")
    database.initialize()
    database.initialize()

    connection = database.connect()
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()

    assert version == SCHEMA_VERSION
    assert {"analysis_runs", "flows", "traffic_statistics"} <= tables


def test_run_create_query_and_list(tmp_path: Path) -> None:
    repository = RunRepository(_database(tmp_path))
    created = _create_run(repository)

    loaded = repository.get_run(RUN_ID)
    listed = repository.list_runs()

    assert created.status == "running"
    assert loaded == created
    assert [record.run_id for record in listed] == [RUN_ID]


def test_duplicate_run_is_rejected(tmp_path: Path) -> None:
    repository = RunRepository(_database(tmp_path))
    _create_run(repository)

    with pytest.raises(DuplicateRunError):
        _create_run(repository)


def test_run_status_update_and_missing_run(tmp_path: Path) -> None:
    repository = RunRepository(_database(tmp_path))
    _create_run(repository)

    updated = repository.mark_failed(RUN_ID, "synthetic failure")

    assert updated.status == "failed"
    assert updated.error_message == "synthetic failure"
    assert updated.completed_at is not None
    with pytest.raises(RunNotFoundError):
        repository.mark_failed("missing-run", "failure")


def test_atomic_completed_analysis_and_statistics_roundtrip(tmp_path: Path) -> None:
    database = _database(tmp_path)
    repository = AnalysisRepository(database)
    _create_run(repository.runs)
    statistics = _statistics()

    repository.save_completed_analysis(RUN_ID, statistics)

    run = repository.runs.get_run(RUN_ID)
    stored_statistics = repository.statistics.get_statistics(RUN_ID)
    flows = repository.flows.list_by_run(RUN_ID)

    assert run is not None
    assert run.status == "completed"
    assert run.total_packets == 3
    assert run.total_bytes == 180
    assert run.total_flows == 2
    assert stored_statistics == json.loads(json.dumps(statistics.to_dict()))
    assert len(flows) == 2


def test_flow_filters_and_pagination(tmp_path: Path) -> None:
    database = _database(tmp_path)
    repository = AnalysisRepository(database)
    _create_run(repository.runs)
    repository.save_completed_analysis(RUN_ID, _statistics())

    all_flows = repository.flows.list_by_run(RUN_ID)
    ip_flows = repository.flows.list_by_run(RUN_ID, ip="192.0.2.1")
    tcp_flows = repository.flows.list_by_run(RUN_ID, protocol="tcp")
    time_flows = repository.flows.list_by_run(
        RUN_ID,
        start_us=250,
        end_us=350,
    )
    first_page = repository.flows.list_by_run(RUN_ID, limit=1, offset=0)
    second_page = repository.flows.list_by_run(RUN_ID, limit=1, offset=1)

    assert len(all_flows) == 2
    assert len(ip_flows) == 2
    assert len(tcp_flows) == 1
    assert tcp_flows[0].protocol == "tcp"
    assert len(time_flows) == 1
    assert time_flows[0].protocol == "udp"
    assert first_page[0].flow_id != second_page[0].flow_id


def test_parameterized_ip_filter_does_not_inject_sql(tmp_path: Path) -> None:
    database = _database(tmp_path)
    repository = AnalysisRepository(database)
    _create_run(repository.runs)
    repository.save_completed_analysis(RUN_ID, _statistics())

    flows = repository.flows.list_by_run(
        RUN_ID,
        ip="192.0.2.1' OR 1=1 --",
    )
    all_flows = repository.flows.list_by_run(RUN_ID)

    assert flows == []
    assert len(all_flows) == 2


def test_completed_analysis_transaction_rolls_back_on_flow_failure(
    tmp_path: Path,
) -> None:
    database = _database(tmp_path)
    repository = AnalysisRepository(database)
    _create_run(repository.runs)
    statistics = _statistics()
    duplicate_flow = statistics.flow_summaries[0]
    invalid_statistics = replace(
        statistics,
        flow_summaries=[duplicate_flow, duplicate_flow],
    )

    with pytest.raises(sqlite3.IntegrityError):
        repository.save_completed_analysis(RUN_ID, invalid_statistics)

    run = repository.runs.get_run(RUN_ID)
    assert run is not None
    assert run.status == "running"
    assert repository.flows.list_by_run(RUN_ID) == []
    assert repository.statistics.get_statistics(RUN_ID) is None


def test_delete_run_cascades_flows_and_statistics(tmp_path: Path) -> None:
    database = _database(tmp_path)
    repository = AnalysisRepository(database)
    _create_run(repository.runs)
    repository.save_completed_analysis(RUN_ID, _statistics())

    deleted = repository.runs.delete_run(RUN_ID)

    assert deleted is True
    assert repository.runs.get_run(RUN_ID) is None
    assert repository.flows.list_by_run(RUN_ID) == []
    assert repository.statistics.get_statistics(RUN_ID) is None


def test_foreign_keys_are_enabled(tmp_path: Path) -> None:
    database = _database(tmp_path)
    connection = database.connect()
    try:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO traffic_statistics (
                    run_id, statistics_json, created_at
                ) VALUES ('missing-run', '{}', 'now')
                """
            )
    finally:
        connection.close()
