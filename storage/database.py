"""SQLite connection, schema, transaction, and version management."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Iterator


SCHEMA_VERSION = 2
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "netsentinel.db"


SCHEMA_V1_SQL = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    source_filename TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL CHECK (file_size >= 0),
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
    total_packets INTEGER NOT NULL DEFAULT 0 CHECK (total_packets >= 0),
    total_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    total_flows INTEGER NOT NULL DEFAULT 0 CHECK (total_flows >= 0),
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS flows (
    flow_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    endpoint_a TEXT NOT NULL,
    endpoint_b TEXT NOT NULL,
    endpoint_a_ip TEXT NOT NULL,
    endpoint_a_port INTEGER,
    endpoint_b_ip TEXT NOT NULL,
    endpoint_b_port INTEGER,
    packet_count INTEGER NOT NULL CHECK (packet_count >= 0),
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0),
    a_to_b_packets INTEGER NOT NULL CHECK (a_to_b_packets >= 0),
    b_to_a_packets INTEGER NOT NULL CHECK (b_to_a_packets >= 0),
    a_to_b_bytes INTEGER NOT NULL CHECK (a_to_b_bytes >= 0),
    b_to_a_bytes INTEGER NOT NULL CHECK (b_to_a_bytes >= 0),
    first_seen_us INTEGER NOT NULL,
    last_seen_us INTEGER NOT NULL,
    duration_us INTEGER NOT NULL CHECK (duration_us >= 0),
    initiator_endpoint TEXT,
    initiator_basis TEXT NOT NULL,
    end_reason TEXT,
    FOREIGN KEY (run_id) REFERENCES analysis_runs(run_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS traffic_statistics (
    run_id TEXT PRIMARY KEY,
    statistics_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES analysis_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_analysis_runs_started_at
    ON analysis_runs(started_at);
CREATE INDEX IF NOT EXISTS idx_flows_run_id
    ON flows(run_id);
CREATE INDEX IF NOT EXISTS idx_flows_protocol
    ON flows(protocol);
CREATE INDEX IF NOT EXISTS idx_flows_endpoint_a_ip
    ON flows(endpoint_a_ip);
CREATE INDEX IF NOT EXISTS idx_flows_endpoint_b_ip
    ON flows(endpoint_b_ip);
CREATE INDEX IF NOT EXISTS idx_flows_first_seen_us
    ON flows(first_seen_us);
"""

SCHEMA_V2_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('open', 'acknowledged', 'resolved')
    ),
    source_ip TEXT,
    destination_ip TEXT,
    protocol TEXT,
    first_seen_us INTEGER NOT NULL,
    last_seen_us INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    observed_count INTEGER NOT NULL CHECK (observed_count >= 0),
    threshold INTEGER NOT NULL CHECK (threshold >= 0),
    evidence_json TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES analysis_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_alerts_run_id ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_first_seen_us
    ON alerts(first_seen_us);
"""


class DatabaseError(RuntimeError):
    """Base class for database lifecycle errors."""


class DatabaseVersionError(DatabaseError):
    """Raised when the database schema version is unsupported."""


class Database:
    """Own a SQLite database path and its schema lifecycle."""

    def __init__(self, path: str | Path = DEFAULT_DATABASE_PATH) -> None:
        self.path = Path(path)

    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self) -> None:
        """Create or validate the current schema and record its version."""

        connection = self.connect()
        try:
            version = int(
                connection.execute("PRAGMA user_version").fetchone()[0]
            )
            if version > SCHEMA_VERSION:
                raise DatabaseVersionError(
                    f"Database schema version {version} is newer than "
                    f"supported version {SCHEMA_VERSION}"
                )
            connection.execute("BEGIN IMMEDIATE")
            _execute_sql_script(connection, SCHEMA_V1_SQL)
            _execute_sql_script(connection, SCHEMA_V2_SQL)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run one atomic write transaction using a dedicated connection."""

        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()


def _execute_sql_script(
    connection: sqlite3.Connection,
    script: str,
) -> None:
    for statement in script.split(";"):
        if statement.strip():
            connection.execute(statement)
