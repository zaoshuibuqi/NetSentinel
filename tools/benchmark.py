"""Repeatable end-to-end benchmark for the V0.1 offline analysis pipeline."""

from __future__ import annotations

from importlib.metadata import version
import json
import os
import platform
from pathlib import Path
import tempfile
import time
import tracemalloc

from core.alerts import AlertManager
from core.flow_manager import FlowManager
from core.parser import parse_capture
from core.statistics import FlowStatisticsSource, build_statistics
from detection.engine import DetectionEngine
from ingestion.pcap_reader import inspect_pcap, iter_pcap_packets
from storage.database import Database
from storage.repository import AnalysisRepository
from tools.pcap_samples import benchmark_records, write_pcap
from web.services import AnalysisService


SAMPLE_SIZES = (("small", 1_000), ("medium", 10_000), ("large", 100_000))


def main() -> None:
    results = {
        "environment": environment(),
        "method": {
            "timer": "time.perf_counter",
            "memory": "tracemalloc Python allocation peak",
            "packet_shape": (
                "One repeated TCP ACK flow; 1 ms timestamp spacing; "
                "default detection thresholds."
            ),
            "phases": (
                "Inspect includes file validation and SHA-256. Parse includes "
                "iter_pcap_packets plus protocol parsing. Flow includes stable "
                "sort and FlowManager. Statistics and Detection are measured "
                "separately. SQLite includes creating one Run and atomically "
                "saving Run/Flow/Statistics/Alerts. Complete analysis uses "
                "AnalysisService in a separate database."
            ),
            "timing_isolation": (
                "Complete analysis timing is measured without tracemalloc. "
                "A second traced run measures Python peak memory because "
                "tracemalloc materially slows allocation-heavy workloads."
            ),
        },
        "samples": [],
    }
    for label, count in SAMPLE_SIZES:
        results["samples"].append(run_sample(label, count))
    print(json.dumps(results, ensure_ascii=False, indent=2))


def run_sample(label: str, packet_count: int) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix=f"netsentinel-benchmark-{label}-") as temp:
        root = Path(temp)
        pcap_path = root / f"{label}.pcap"
        write_pcap(pcap_path, benchmark_records(packet_count))

        started = time.perf_counter()
        source = inspect_pcap(pcap_path)
        inspect_seconds = time.perf_counter() - started

        started = time.perf_counter()
        observations = list(
            parse_capture(
                iter_pcap_packets(
                    pcap_path,
                    expected_fingerprint=source.fingerprint,
                ),
                f"benchmark-{label}",
            )
        )
        parse_seconds = time.perf_counter() - started

        manager = FlowManager(f"benchmark-{label}")
        started = time.perf_counter()
        manager.process_packets(observations)
        manager.finish()
        flow_seconds = time.perf_counter() - started

        started = time.perf_counter()
        statistics = build_statistics(
            observations,
            FlowStatisticsSource.from_manager(manager),
            run_id=f"benchmark-{label}",
        )
        statistics_seconds = time.perf_counter() - started

        started = time.perf_counter()
        detection_result = DetectionEngine(f"benchmark-{label}").detect(
            observations,
            flow_summaries=statistics.flow_summaries,
        )
        alerts = AlertManager(f"benchmark-{label}").ingest_events(
            detection_result.events
        )
        detection_seconds = time.perf_counter() - started

        database = Database(root / "phase.db")
        database.initialize()
        repository = AnalysisRepository(database)
        repository.runs.create_run(
            run_id=f"benchmark-{label}",
            source_filename=pcap_path.name,
            source_sha256=source.sha256,
            file_size=source.file_size,
        )
        started = time.perf_counter()
        repository.save_completed_analysis(
            f"benchmark-{label}",
            statistics,
            alerts,
        )
        sqlite_seconds = time.perf_counter() - started

        timed_database = Database(root / "timed-full.db")
        started = time.perf_counter()
        timed_outcome = AnalysisService(timed_database).analyze_path(
            pcap_path,
            run_id=f"benchmark-timed-{label}",
        )
        full_seconds = time.perf_counter() - started

        memory_database = Database(root / "memory-full.db")
        tracemalloc.start()
        started = time.perf_counter()
        AnalysisService(memory_database).analyze_path(
            pcap_path,
            run_id=f"benchmark-memory-{label}",
        )
        traced_seconds = time.perf_counter() - started
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        return {
            "label": label,
            "packet_count": packet_count,
            "file_size_bytes": pcap_path.stat().st_size,
            "sha256": source.sha256,
            "inspect_seconds": round(inspect_seconds, 6),
            "parse_seconds": round(parse_seconds, 6),
            "flow_seconds": round(flow_seconds, 6),
            "statistics_seconds": round(statistics_seconds, 6),
            "detection_seconds": round(detection_seconds, 6),
            "sqlite_seconds": round(sqlite_seconds, 6),
            "complete_analysis_seconds": round(full_seconds, 6),
            "traced_analysis_seconds": round(traced_seconds, 6),
            "peak_python_memory_bytes": peak_bytes,
            "flow_count": timed_outcome.statistics.global_stats.total_flows,
            "alert_count": len(timed_outcome.alerts),
            "status": timed_outcome.run.status,
        }


def environment() -> dict[str, object]:
    return {
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "operating_system": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "logical_cpu_count": os.cpu_count(),
        "flask": version("Flask"),
        "scapy": version("scapy"),
        "pytest": version("pytest"),
    }


if __name__ == "__main__":
    main()
