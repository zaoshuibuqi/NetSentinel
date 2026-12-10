"""Parameterized SQLite repositories for runs, flows, and statistics."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import sqlite3
from typing import Iterable, Sequence

from core.alerts import Alert, AlertError
from core.statistics import EndpointSummary, FlowSummary, TrafficStatistics
from storage.database import Database


VALID_RUN_STATUSES = ("running", "completed", "failed")


class RepositoryError(RuntimeError):
    """Base class for repository input and persistence errors."""


class DuplicateRunError(RepositoryError):
    """Raised when a run_id already exists."""


class RunNotFoundError(RepositoryError):
    """Raised when an operation requires a missing analysis run."""


@dataclass(frozen=True, slots=True)
class AnalysisRunRecord:
    run_id: str
    source_filename: str
    source_sha256: str
    file_size: int
    started_at: str
    completed_at: str | None
    status: str
    total_packets: int
    total_bytes: int
    total_flows: int
    error_message: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class StoredFlow:
    flow_id: str
    run_id: str
    protocol: str
    endpoint_a: str
    endpoint_b: str
    packet_count: int
    byte_count: int
    a_to_b_packets: int
    b_to_a_packets: int
    a_to_b_bytes: int
    b_to_a_bytes: int
    first_seen_us: int
    last_seen_us: int
    duration_us: int
    initiator_endpoint: str | None
    initiator_basis: str
    end_reason: str | None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RunListItem:
    run: AnalysisRunRecord
    alert_count: int


class RunRepository:
    """Create, update, list, query, and delete analysis runs."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def create_run(
        self,
        *,
        run_id: str,
        source_filename: str,
        source_sha256: str,
        file_size: int,
        started_at: str | None = None,
    ) -> AnalysisRunRecord:
        if not run_id or not source_filename or not source_sha256:
            raise RepositoryError("Run identifiers and source metadata are required")
        if file_size < 0:
            raise RepositoryError("file_size must be non-negative")
        started = started_at or utc_now_iso()
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO analysis_runs (
                        run_id, source_filename, source_sha256, file_size,
                        started_at, status
                    ) VALUES (?, ?, ?, ?, ?, 'running')
                    """,
                    (
                        run_id,
                        source_filename,
                        source_sha256,
                        file_size,
                        started,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise DuplicateRunError(f"Analysis run already exists: {run_id}") from exc
        record = self.get_run(run_id)
        if record is None:
            raise RepositoryError("Created run could not be read back")
        return record

    def update_status(
        self,
        run_id: str,
        status: str,
        *,
        completed_at: str | None = None,
        total_packets: int | None = None,
        total_bytes: int | None = None,
        total_flows: int | None = None,
        error_message: str | None = None,
    ) -> AnalysisRunRecord:
        if status not in VALID_RUN_STATUSES:
            raise RepositoryError(f"Invalid run status: {status!r}")
        for value, name in (
            (total_packets, "total_packets"),
            (total_bytes, "total_bytes"),
            (total_flows, "total_flows"),
        ):
            if value is not None and value < 0:
                raise RepositoryError(f"{name} must be non-negative")
        with self.database.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE analysis_runs
                SET status = ?,
                    completed_at = COALESCE(?, completed_at),
                    total_packets = COALESCE(?, total_packets),
                    total_bytes = COALESCE(?, total_bytes),
                    total_flows = COALESCE(?, total_flows),
                    error_message = CASE
                        WHEN ? IS NULL THEN error_message ELSE ?
                    END
                WHERE run_id = ?
                """,
                (
                    status,
                    completed_at,
                    total_packets,
                    total_bytes,
                    total_flows,
                    error_message,
                    error_message,
                    run_id,
                ),
            )
            if cursor.rowcount != 1:
                raise RunNotFoundError(f"Analysis run not found: {run_id}")
        record = self.get_run(run_id)
        if record is None:
            raise RunNotFoundError(f"Analysis run not found: {run_id}")
        return record

    def mark_failed(self, run_id: str, error_message: str) -> AnalysisRunRecord:
        return self.update_status(
            run_id,
            "failed",
            completed_at=utc_now_iso(),
            error_message=error_message,
        )

    def get_run(self, run_id: str) -> AnalysisRunRecord | None:
        connection = self.database.connect()
        try:
            row = connection.execute(
                "SELECT * FROM analysis_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        finally:
            connection.close()
        return _run_from_row(row) if row is not None else None

    def list_runs(self, *, limit: int = 100, offset: int = 0) -> list[AnalysisRunRecord]:
        _validate_page(limit, offset)
        connection = self.database.connect()
        try:
            rows = connection.execute(
                """
                SELECT * FROM analysis_runs
                ORDER BY started_at DESC, run_id ASC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        finally:
            connection.close()
        return [_run_from_row(row) for row in rows]

    def count_runs(self) -> int:
        connection = self.database.connect()
        try:
            return int(
                connection.execute(
                    "SELECT COUNT(*) FROM analysis_runs"
                ).fetchone()[0]
            )
        finally:
            connection.close()

    def list_run_items(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RunListItem]:
        _validate_page(limit, offset)
        connection = self.database.connect()
        try:
            rows = connection.execute(
                """
                SELECT
                    analysis_runs.*,
                    COUNT(alerts.alert_id) AS alert_count
                FROM analysis_runs
                LEFT JOIN alerts ON alerts.run_id = analysis_runs.run_id
                GROUP BY analysis_runs.run_id
                ORDER BY analysis_runs.started_at DESC, analysis_runs.run_id ASC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        finally:
            connection.close()
        return [
            RunListItem(
                run=_run_from_row(row),
                alert_count=row["alert_count"],
            )
            for row in rows
        ]

    def delete_run(self, run_id: str) -> bool:
        with self.database.transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM analysis_runs WHERE run_id = ?",
                (run_id,),
            )
        return cursor.rowcount == 1

    def _complete_with_connection(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        statistics: TrafficStatistics,
    ) -> None:
        row = connection.execute(
            "SELECT status FROM analysis_runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise RunNotFoundError(f"Analysis run not found: {run_id}")
        if row["status"] == "completed":
            raise RepositoryError(f"Analysis run already completed: {run_id}")
        globals_ = statistics.global_stats
        connection.execute(
            """
            UPDATE analysis_runs
            SET status = 'completed',
                completed_at = ?,
                total_packets = ?,
                total_bytes = ?,
                total_flows = ?,
                error_message = NULL
            WHERE run_id = ?
            """,
            (
                utc_now_iso(),
                globals_.total_packets,
                globals_.total_bytes,
                globals_.total_flows,
                run_id,
            ),
        )


class FlowRepository:
    """Persist and query completed flow summaries."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def save_flows(self, run_id: str, flows: Iterable[FlowSummary]) -> None:
        with self.database.transaction() as connection:
            self._save_with_connection(connection, run_id, tuple(flows))

    def _save_with_connection(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        flows: Sequence[FlowSummary],
    ) -> None:
        connection.execute("DELETE FROM flows WHERE run_id = ?", (run_id,))
        rows = []
        for flow in flows:
            if flow.run_id != run_id:
                raise RepositoryError(
                    f"Flow {flow.flow_id} belongs to a different run"
                )
            rows.append(
                (
                    flow.flow_id,
                    run_id,
                    flow.protocol,
                    _endpoint_text(flow.endpoint_a),
                    _endpoint_text(flow.endpoint_b),
                    flow.endpoint_a.ip,
                    flow.endpoint_a.port,
                    flow.endpoint_b.ip,
                    flow.endpoint_b.port,
                    flow.packet_count,
                    flow.byte_count,
                    flow.a_to_b_packets,
                    flow.b_to_a_packets,
                    flow.a_to_b_bytes,
                    flow.b_to_a_bytes,
                    flow.first_seen_us,
                    flow.last_seen_us,
                    flow.duration_us,
                    (
                        _endpoint_text(flow.initiator_endpoint)
                        if flow.initiator_endpoint is not None
                        else None
                    ),
                    flow.initiator_basis,
                    flow.end_reason,
                )
            )
        if rows:
            connection.executemany(
                """
                INSERT INTO flows (
                    flow_id, run_id, protocol, endpoint_a, endpoint_b,
                    endpoint_a_ip, endpoint_a_port, endpoint_b_ip,
                    endpoint_b_port, packet_count, byte_count,
                    a_to_b_packets, b_to_a_packets, a_to_b_bytes,
                    b_to_a_bytes, first_seen_us, last_seen_us, duration_us,
                    initiator_endpoint, initiator_basis, end_reason
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                rows,
            )

    def list_by_run(
        self,
        run_id: str,
        *,
        ip: str | None = None,
        protocol: str | None = None,
        start_us: int | None = None,
        end_us: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[StoredFlow]:
        _validate_page(limit, offset)
        if start_us is not None and end_us is not None and start_us > end_us:
            raise RepositoryError("start_us must not exceed end_us")

        clauses = ["run_id = ?"]
        parameters: list[object] = [run_id]
        if ip is not None:
            clauses.append("(endpoint_a_ip = ? OR endpoint_b_ip = ?)")
            parameters.extend((ip, ip))
        if protocol is not None:
            clauses.append("LOWER(protocol) = LOWER(?)")
            parameters.append(protocol)
        if start_us is not None:
            clauses.append("last_seen_us >= ?")
            parameters.append(start_us)
        if end_us is not None:
            clauses.append("first_seen_us <= ?")
            parameters.append(end_us)
        parameters.extend((limit, offset))

        query = f"""
            SELECT * FROM flows
            WHERE {' AND '.join(clauses)}
            ORDER BY first_seen_us ASC, flow_id ASC
            LIMIT ? OFFSET ?
        """
        connection = self.database.connect()
        try:
            rows = connection.execute(query, parameters).fetchall()
        finally:
            connection.close()
        return [_flow_from_row(row) for row in rows]

    def count_by_run(
        self,
        run_id: str,
        *,
        ip: str | None = None,
        protocol: str | None = None,
        start_us: int | None = None,
        end_us: int | None = None,
    ) -> int:
        if start_us is not None and end_us is not None and start_us > end_us:
            raise RepositoryError("start_us must not exceed end_us")
        clauses, parameters = _flow_filter_clauses(
            run_id,
            ip=ip,
            protocol=protocol,
            start_us=start_us,
            end_us=end_us,
        )
        query = (
            "SELECT COUNT(*) FROM flows WHERE "
            + " AND ".join(clauses)
        )
        connection = self.database.connect()
        try:
            return int(connection.execute(query, parameters).fetchone()[0])
        finally:
            connection.close()

    def get_flow(self, flow_id: str) -> StoredFlow | None:
        connection = self.database.connect()
        try:
            row = connection.execute(
                "SELECT * FROM flows WHERE flow_id = ?",
                (flow_id,),
            ).fetchone()
        finally:
            connection.close()
        return _flow_from_row(row) if row is not None else None


class StatisticsRepository:
    """Persist and retrieve complete TrafficStatistics JSON documents."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def save_statistics(self, statistics: TrafficStatistics) -> None:
        with self.database.transaction() as connection:
            self._save_with_connection(connection, statistics)

    def _save_with_connection(
        self,
        connection: sqlite3.Connection,
        statistics: TrafficStatistics,
    ) -> None:
        payload = json.dumps(
            statistics.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        connection.execute(
            """
            INSERT INTO traffic_statistics (run_id, statistics_json, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                statistics_json = excluded.statistics_json,
                created_at = excluded.created_at
            """,
            (statistics.run_id, payload, utc_now_iso()),
        )

    def get_statistics(self, run_id: str) -> dict[str, object] | None:
        connection = self.database.connect()
        try:
            row = connection.execute(
                """
                SELECT statistics_json FROM traffic_statistics
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
        finally:
            connection.close()
        if row is None:
            return None
        return json.loads(row["statistics_json"])


class AlertRepository:
    """Persist, query, and transition detection alerts."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def save_alerts(self, run_id: str, alerts: Iterable[Alert]) -> None:
        with self.database.transaction() as connection:
            self._save_with_connection(connection, run_id, tuple(alerts))

    def _save_with_connection(
        self,
        connection: sqlite3.Connection,
        run_id: str,
        alerts: Sequence[Alert],
    ) -> None:
        connection.execute("DELETE FROM alerts WHERE run_id = ?", (run_id,))
        rows = []
        for alert in alerts:
            if alert.run_id != run_id:
                raise RepositoryError(
                    f"Alert {alert.alert_id} belongs to a different run"
                )
            rows.append(
                (
                    alert.alert_id,
                    alert.run_id,
                    alert.rule_id,
                    alert.rule_name,
                    alert.severity,
                    alert.status,
                    alert.source_ip,
                    alert.destination_ip,
                    alert.protocol,
                    alert.first_seen_us,
                    alert.last_seen_us,
                    alert.created_at,
                    alert.updated_at,
                    alert.title,
                    alert.description,
                    alert.observed_count,
                    alert.threshold,
                    json.dumps(
                        alert.evidence,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                )
            )
        if rows:
            connection.executemany(
                """
                INSERT INTO alerts (
                    alert_id, run_id, rule_id, rule_name, severity, status,
                    source_ip, destination_ip, protocol, first_seen_us,
                    last_seen_us, created_at, updated_at, title, description,
                    observed_count, threshold, evidence_json
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                rows,
            )

    def get_alert(self, alert_id: str) -> Alert | None:
        connection = self.database.connect()
        try:
            row = connection.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
        finally:
            connection.close()
        return _alert_from_row(row) if row is not None else None

    def list_alerts(
        self,
        run_id: str | None = None,
        *,
        rule_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        source_ip: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Alert]:
        _validate_page(limit, offset)
        clauses: list[str] = []
        parameters: list[object] = []
        if run_id is not None:
            clauses.append("run_id = ?")
            parameters.append(run_id)
        for value, column in (
            (rule_id, "rule_id"),
            (severity, "severity"),
            (status, "status"),
            (source_ip, "source_ip"),
        ):
            if value is not None:
                clauses.append(f"{column} = ?")
                parameters.append(value)
        parameters.extend((limit, offset))
        where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT * FROM alerts
            {where_clause}
            ORDER BY first_seen_us ASC, alert_id ASC
            LIMIT ? OFFSET ?
        """
        connection = self.database.connect()
        try:
            rows = connection.execute(query, parameters).fetchall()
        finally:
            connection.close()
        return [_alert_from_row(row) for row in rows]

    def count_alerts(
        self,
        *,
        run_id: str | None = None,
        rule_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        source_ip: str | None = None,
    ) -> int:
        clauses, parameters = _alert_filter_clauses(
            run_id=run_id,
            rule_id=rule_id,
            severity=severity,
            status=status,
            source_ip=source_ip,
        )
        where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        connection = self.database.connect()
        try:
            return int(
                connection.execute(
                    f"SELECT COUNT(*) FROM alerts {where_clause}",
                    parameters,
                ).fetchone()[0]
            )
        finally:
            connection.close()

    def list_recent_alerts(self, *, limit: int = 5) -> list[Alert]:
        _validate_page(limit, 0)
        connection = self.database.connect()
        try:
            rows = connection.execute(
                """
                SELECT * FROM alerts
                ORDER BY last_seen_us DESC, alert_id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        finally:
            connection.close()
        return [_alert_from_row(row) for row in rows]

    def update_status(self, alert_id: str, new_status: str) -> Alert:
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                raise RepositoryError(f"Alert not found: {alert_id}")
            alert = _alert_from_row(row)
            try:
                alert.update_status(new_status)
            except AlertError as exc:
                raise RepositoryError(str(exc)) from exc
            connection.execute(
                """
                UPDATE alerts
                SET status = ?, updated_at = ?
                WHERE alert_id = ?
                """,
                (alert.status, alert.updated_at, alert_id),
            )
        loaded = self.get_alert(alert_id)
        if loaded is None:
            raise RepositoryError(f"Alert not found after update: {alert_id}")
        return loaded

    def delete_alert(self, alert_id: str) -> bool:
        with self.database.transaction() as connection:
            cursor = connection.execute(
                "DELETE FROM alerts WHERE alert_id = ?",
                (alert_id,),
            )
        return cursor.rowcount == 1


class AnalysisRepository:
    """Atomic persistence facade for one completed analysis."""

    def __init__(self, database: Database) -> None:
        self.database = database
        self.runs = RunRepository(database)
        self.flows = FlowRepository(database)
        self.statistics = StatisticsRepository(database)
        self.alerts = AlertRepository(database)

    def save_completed_analysis(
        self,
        run_id: str,
        statistics: TrafficStatistics,
        alerts: Iterable[Alert] = (),
    ) -> None:
        if statistics.run_id != run_id:
            raise RepositoryError("Statistics run_id does not match run_id")
        alert_records = tuple(alerts)
        with self.database.transaction() as connection:
            self.runs._complete_with_connection(
                connection,
                run_id,
                statistics,
            )
            self.flows._save_with_connection(
                connection,
                run_id,
                statistics.flow_summaries,
            )
            self.statistics._save_with_connection(connection, statistics)
            self.alerts._save_with_connection(
                connection,
                run_id,
                alert_records,
            )


class DashboardRepository:
    """Read-only aggregate queries used by the dashboard."""

    def __init__(self, database: Database) -> None:
        self.database = database
        self.runs = RunRepository(database)
        self.flows = FlowRepository(database)
        self.alerts = AlertRepository(database)

    def overview(self) -> dict[str, object]:
        connection = self.database.connect()
        try:
            totals = connection.execute(
                """
                SELECT
                    COALESCE(SUM(total_packets), 0) AS total_packets,
                    COALESCE(SUM(total_bytes), 0) AS total_bytes,
                    COALESCE(SUM(total_flows), 0) AS total_flows
                FROM analysis_runs
                WHERE status = 'completed'
                """
            ).fetchone()
            alert_counts = connection.execute(
                """
                SELECT
                    COUNT(*) AS total_alerts,
                    COALESCE(
                        SUM(severity IN ('high', 'critical')),
                        0
                    ) AS high_alerts,
                    COALESCE(SUM(status = 'open'), 0) AS open_alerts
                FROM alerts
                """
            ).fetchone()
            severity_rows = connection.execute(
                """
                SELECT severity, COUNT(*) AS count
                FROM alerts
                GROUP BY severity
                ORDER BY severity
                """
            ).fetchall()
            statistics_rows = connection.execute(
                """
                SELECT traffic_statistics.statistics_json
                FROM traffic_statistics
                JOIN analysis_runs USING (run_id)
                WHERE analysis_runs.status = 'completed'
                ORDER BY analysis_runs.started_at ASC
                """
            ).fetchall()
        finally:
            connection.close()

        trend: dict[int, dict[str, int]] = {}
        protocols = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0, "unknown": 0}
        for row in statistics_rows:
            statistics = json.loads(row["statistics_json"])
            l4 = statistics.get("l4", {})
            protocols["tcp"] += int(l4.get("tcp_packets", 0))
            protocols["udp"] += int(l4.get("udp_packets", 0))
            protocols["icmp"] += int(l4.get("icmp_packets", 0))
            protocols["other"] += int(l4.get("other_ip_protocol_packets", 0))
            protocols["unknown"] += int(l4.get("unknown_packets", 0))
            for bucket in statistics.get("time_trend", []):
                start = int(bucket["bucket_start_us"])
                aggregate = trend.setdefault(
                    start,
                    {"packet_count": 0, "byte_count": 0},
                )
                aggregate["packet_count"] += int(bucket["packet_count"])
                aggregate["byte_count"] += int(bucket["byte_count"])

        return {
            "total_packets": int(totals["total_packets"]),
            "total_bytes": int(totals["total_bytes"]),
            "total_flows": int(totals["total_flows"]),
            "total_alerts": int(alert_counts["total_alerts"]),
            "high_alerts": int(alert_counts["high_alerts"]),
            "open_alerts": int(alert_counts["open_alerts"]),
            "severity_distribution": {
                row["severity"]: row["count"] for row in severity_rows
            },
            "protocol_distribution": protocols,
            "time_trend": [
                {
                    "bucket_start_us": start,
                    "packet_count": values["packet_count"],
                    "byte_count": values["byte_count"],
                }
                for start, values in sorted(trend.items())
            ],
            "recent_runs": self.runs.list_runs(limit=5),
            "recent_alerts": self.alerts.list_recent_alerts(limit=5),
        }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _flow_filter_clauses(
    run_id: str,
    *,
    ip: str | None,
    protocol: str | None,
    start_us: int | None,
    end_us: int | None,
) -> tuple[list[str], list[object]]:
    clauses = ["run_id = ?"]
    parameters: list[object] = [run_id]
    if ip is not None:
        clauses.append("(endpoint_a_ip = ? OR endpoint_b_ip = ?)")
        parameters.extend((ip, ip))
    if protocol is not None:
        clauses.append("LOWER(protocol) = LOWER(?)")
        parameters.append(protocol)
    if start_us is not None:
        clauses.append("last_seen_us >= ?")
        parameters.append(start_us)
    if end_us is not None:
        clauses.append("first_seen_us <= ?")
        parameters.append(end_us)
    return clauses, parameters


def _alert_filter_clauses(
    *,
    run_id: str | None,
    rule_id: str | None,
    severity: str | None,
    status: str | None,
    source_ip: str | None,
) -> tuple[list[str], list[object]]:
    clauses: list[str] = []
    parameters: list[object] = []
    for value, column in (
        (run_id, "run_id"),
        (rule_id, "rule_id"),
        (severity, "severity"),
        (status, "status"),
        (source_ip, "source_ip"),
    ):
        if value is not None:
            clauses.append(f"{column} = ?")
            parameters.append(value)
    return clauses, parameters


def _run_from_row(row: sqlite3.Row) -> AnalysisRunRecord:
    return AnalysisRunRecord(
        run_id=row["run_id"],
        source_filename=row["source_filename"],
        source_sha256=row["source_sha256"],
        file_size=row["file_size"],
        started_at=row["started_at"],
        completed_at=row["completed_at"],
        status=row["status"],
        total_packets=row["total_packets"],
        total_bytes=row["total_bytes"],
        total_flows=row["total_flows"],
        error_message=row["error_message"],
    )


def _flow_from_row(row: sqlite3.Row) -> StoredFlow:
    return StoredFlow(
        flow_id=row["flow_id"],
        run_id=row["run_id"],
        protocol=row["protocol"],
        endpoint_a=row["endpoint_a"],
        endpoint_b=row["endpoint_b"],
        packet_count=row["packet_count"],
        byte_count=row["byte_count"],
        a_to_b_packets=row["a_to_b_packets"],
        b_to_a_packets=row["b_to_a_packets"],
        a_to_b_bytes=row["a_to_b_bytes"],
        b_to_a_bytes=row["b_to_a_bytes"],
        first_seen_us=row["first_seen_us"],
        last_seen_us=row["last_seen_us"],
        duration_us=row["duration_us"],
        initiator_endpoint=row["initiator_endpoint"],
        initiator_basis=row["initiator_basis"],
        end_reason=row["end_reason"],
    )


def _alert_from_row(row: sqlite3.Row) -> Alert:
    return Alert(
        alert_id=row["alert_id"],
        run_id=row["run_id"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        severity=row["severity"],
        status=row["status"],
        source_ip=row["source_ip"],
        destination_ip=row["destination_ip"],
        protocol=row["protocol"],
        first_seen_us=row["first_seen_us"],
        last_seen_us=row["last_seen_us"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        title=row["title"],
        description=row["description"],
        observed_count=row["observed_count"],
        threshold=row["threshold"],
        evidence=json.loads(row["evidence_json"]),
    )


def _endpoint_text(endpoint: EndpointSummary) -> str:
    if endpoint.port is None:
        return endpoint.ip
    return f"{endpoint.ip}:{endpoint.port}"


def _validate_page(limit: int, offset: int) -> None:
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or limit < 0
    ):
        raise RepositoryError("limit must be a non-negative integer")
    if (
        not isinstance(offset, int)
        or isinstance(offset, bool)
        or offset < 0
    ):
        raise RepositoryError("offset must be a non-negative integer")
