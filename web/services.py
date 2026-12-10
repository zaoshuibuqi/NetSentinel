"""Shared application service for CLI and Web PCAP analysis."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from core.alerts import Alert, AlertManager
from core.aggregation import aggregate_traffic
from core.parser import parse_capture
from core.statistics import TrafficStatistics
from detection.engine import DetectionEngine
from ingestion.pcap_reader import inspect_pcap, iter_pcap_packets
from storage.database import Database
from storage.repository import AnalysisRepository, AnalysisRunRecord


class AnalysisServiceError(RuntimeError):
    """Raised when a PCAP analysis cannot be completed."""

    def __init__(self, message: str, *, run_id: str | None = None) -> None:
        super().__init__(message)
        self.run_id = run_id


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:
    run: AnalysisRunRecord
    statistics: TrafficStatistics
    alerts: tuple[Alert, ...]


class AnalysisService:
    """Execute the full offline analysis pipeline exactly once."""

    def __init__(self, database: Database) -> None:
        self.database = database
        self.repository = AnalysisRepository(database)

    def analyze_path(
        self,
        pcap_path: str | Path,
        *,
        source_filename: str | None = None,
        run_id: str | None = None,
        top_n: int = 10,
        bucket_width_us: int = 60_000_000,
        max_active_flows: int = 10_000,
        max_completed_flows: int = 100_000,
    ) -> AnalysisOutcome:
        self.database.initialize()
        path = Path(pcap_path)
        analysis_run_id = run_id or f"run-{uuid4().hex}"
        display_name = Path(source_filename or path.name).name
        run_created = False

        try:
            source = inspect_pcap(path)
            self.repository.runs.create_run(
                run_id=analysis_run_id,
                source_filename=display_name,
                source_sha256=source.sha256,
                file_size=source.file_size,
            )
            run_created = True

            captured_packets = iter_pcap_packets(
                path,
                expected_fingerprint=source.fingerprint,
            )
            observations = list(
                parse_capture(captured_packets, analysis_run_id)
            )
            statistics = aggregate_traffic(
                observations,
                run_id=analysis_run_id,
                top_n=top_n,
                bucket_width_us=bucket_width_us,
                max_active_flows=max_active_flows,
                max_completed_flows=max_completed_flows,
            )
            detection_result = DetectionEngine(analysis_run_id).detect(
                observations,
                flow_summaries=statistics.flow_summaries,
            )
            alerts = AlertManager(analysis_run_id).ingest_events(
                detection_result.events
            )
            self.repository.save_completed_analysis(
                analysis_run_id,
                statistics,
                alerts,
            )
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if run_created:
                try:
                    self.repository.runs.mark_failed(
                        analysis_run_id,
                        message,
                    )
                except Exception:
                    pass
            raise AnalysisServiceError(
                message,
                run_id=analysis_run_id if run_created else None,
            ) from exc

        run = self.repository.runs.get_run(analysis_run_id)
        if run is None:
            raise AnalysisServiceError(
                "Analysis run disappeared after persistence",
                run_id=analysis_run_id,
            )
        return AnalysisOutcome(
            run=run,
            statistics=statistics,
            alerts=tuple(alerts),
        )
