from __future__ import annotations

from pathlib import Path

import pytest

from storage.database import Database, SCHEMA_VERSION
from storage.repository import AnalysisRepository
from tools.pcap_samples import (
    ScenarioSample,
    build_pcap,
    dns_sample,
    malformed_sample,
    normal_tcp_udp_sample,
    partial_sample,
    r001_sample,
    r002_sample,
    r003_sample,
    write_pcap,
)
from web.services import AnalysisService, AnalysisServiceError


@pytest.mark.parametrize(
    "sample_factory",
    [
        normal_tcp_udp_sample,
        dns_sample,
        r001_sample,
        r002_sample,
        r003_sample,
        malformed_sample,
        partial_sample,
    ],
    ids=lambda factory: factory().name,
)
def test_system_scenario_end_to_end(
    sample_factory,
    tmp_path: Path,
) -> None:
    sample: ScenarioSample = sample_factory()
    pcap_path = write_pcap(tmp_path / f"{sample.name}.pcap", list(sample.records))
    database = Database(tmp_path / f"{sample.name}.db")
    run_id = f"system-{sample.name}"

    outcome = AnalysisService(database).analyze_path(
        pcap_path,
        run_id=run_id,
    )
    repository = AnalysisRepository(database)
    stored_statistics = repository.statistics.get_statistics(run_id)
    alerts = repository.alerts.list_alerts(run_id)

    assert outcome.run.status == "completed"
    assert outcome.statistics.global_stats.total_packets == sample.expected_packets
    assert outcome.statistics.global_stats.total_flows == sample.expected_flows
    assert tuple(alert.rule_id for alert in alerts) == sample.expected_rules
    assert stored_statistics is not None
    assert stored_statistics["global_stats"]["total_packets"] == (
        sample.expected_packets
    )
    assert len(repository.flows.list_by_run(run_id)) == sample.expected_flows

    if sample.name == "dns_query_response":
        assert stored_statistics["l7"]["dns_query_packets"] == 1
        assert stored_statistics["l7"]["dns_response_packets"] == 1
        assert stored_statistics["l7"]["unique_query_names"] == ["example.test"]
    if sample.name == "malformed":
        assert stored_statistics["global_stats"]["malformed_packets"] == 1
        assert stored_statistics["global_stats"]["unassigned_packets"] == 1
    if sample.name == "partial":
        assert stored_statistics["global_stats"]["partial_packets"] == 1
        assert stored_statistics["global_stats"]["assigned_packets"] == 1


def test_empty_pcap_is_rejected_without_completed_run(tmp_path: Path) -> None:
    pcap_path = tmp_path / "empty.pcap"
    pcap_path.write_bytes(b"")
    database = Database(tmp_path / "empty.db")

    with pytest.raises(AnalysisServiceError):
        AnalysisService(database).analyze_path(
            pcap_path,
            run_id="empty-run",
        )

    assert AnalysisRepository(database).runs.list_runs() == []


def test_header_only_empty_capture_completes_with_zero_results(
    tmp_path: Path,
) -> None:
    pcap_path = tmp_path / "header-only.pcap"
    pcap_path.write_bytes(build_pcap([]))
    database = Database(tmp_path / "header-only.db")

    outcome = AnalysisService(database).analyze_path(
        pcap_path,
        run_id="header-only-run",
    )

    assert outcome.run.status == "completed"
    assert outcome.statistics.global_stats.total_packets == 0
    assert outcome.statistics.global_stats.total_flows == 0
    assert outcome.alerts == ()
    assert AnalysisRepository(database).flows.list_by_run(
        "header-only-run"
    ) == []


def test_invalid_pcap_is_rejected_without_completed_run(tmp_path: Path) -> None:
    pcap_path = tmp_path / "invalid.pcap"
    pcap_path.write_bytes(b"not-a-pcap")
    database = Database(tmp_path / "invalid.db")

    with pytest.raises(AnalysisServiceError):
        AnalysisService(database).analyze_path(
            pcap_path,
            run_id="invalid-run",
        )

    assert AnalysisRepository(database).runs.list_runs() == []


def test_persisted_analysis_is_recovered_after_database_reopen(
    tmp_path: Path,
) -> None:
    sample = normal_tcp_udp_sample()
    pcap_path = write_pcap(tmp_path / "reopen.pcap", list(sample.records))
    database_path = tmp_path / "reopen.db"
    run_id = "reopen-run"
    AnalysisService(Database(database_path)).analyze_path(
        pcap_path,
        run_id=run_id,
    )

    reopened = Database(database_path)
    reopened.initialize()
    repository = AnalysisRepository(reopened)
    run = repository.runs.get_run(run_id)
    statistics = repository.statistics.get_statistics(run_id)
    flows = repository.flows.list_by_run(run_id)

    assert run is not None
    assert run.status == "completed"
    assert run.total_packets == sample.expected_packets
    assert statistics is not None
    assert len(flows) == sample.expected_flows

    connection = reopened.connect()
    try:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == (
            SCHEMA_VERSION
        )
    finally:
        connection.close()
