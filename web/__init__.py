"""Flask application factory for the NetSentinel local dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import os
from pathlib import Path
import secrets

from flask import Flask, abort, request, session

from ingestion.pcap_reader import MAX_FILE_SIZE_BYTES
from storage.database import DEFAULT_DATABASE_PATH, Database
from web.localization import (
    alert_description,
    alert_status_label,
    alert_title,
    end_reason_label,
    initiator_basis_label,
    localize_analysis_error,
    parse_status_label,
    protocol_label,
    rule_name,
    run_status_label,
    severity_label,
)
from web.routes import ui
from web.services import AnalysisService


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_UPLOAD_FOLDER = PROJECT_ROOT / "data" / "uploads"


def create_app(test_config: dict[str, object] | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
        static_folder=str(PROJECT_ROOT / "static"),
    )
    app.config.from_mapping(
        SECRET_KEY=(
            os.environ.get("NETSENTINEL_SECRET_KEY")
            or secrets.token_hex(32)
        ),
        DATABASE_PATH=os.environ.get(
            "NETSENTINEL_DATABASE_PATH",
            str(DEFAULT_DATABASE_PATH),
        ),
        UPLOAD_FOLDER=os.environ.get(
            "NETSENTINEL_UPLOAD_FOLDER",
            str(DEFAULT_UPLOAD_FOLDER),
        ),
        MAX_CONTENT_LENGTH=MAX_FILE_SIZE_BYTES + 1024 * 1024,
        MAX_PCAP_BYTES=MAX_FILE_SIZE_BYTES,
        PER_PAGE=20,
    )
    if test_config is not None:
        app.config.update(test_config)

    database = Database(app.config["DATABASE_PATH"])
    database.initialize()
    app.extensions["netsentinel_database"] = database
    app.extensions["netsentinel_analysis_service"] = AnalysisService(database)

    @app.before_request
    def protect_post_requests() -> None:
        if request.method != "POST":
            return
        expected = session.get("_csrf_token")
        supplied = request.form.get("csrf_token") or request.headers.get(
            "X-CSRF-Token"
        )
        if not expected or not supplied or not hmac.compare_digest(
            expected,
            supplied,
        ):
            abort(400, description="CSRF 校验失败，请刷新页面后重试。")

    @app.context_processor
    def inject_template_values() -> dict[str, object]:
        token = session.get("_csrf_token")
        if token is None:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return {
            "csrf_token": token,
            "project_version": "0.1.0",
        }

    app.jinja_env.filters["format_bytes"] = format_bytes
    app.jinja_env.filters["format_iso_timestamp"] = format_iso_timestamp
    app.jinja_env.filters["format_timestamp_us"] = format_timestamp_us
    app.jinja_env.filters["format_duration_us"] = format_duration_us
    app.jinja_env.filters["format_number"] = format_number
    app.jinja_env.filters["run_status_label"] = run_status_label
    app.jinja_env.filters["alert_status_label"] = alert_status_label
    app.jinja_env.filters["severity_label"] = severity_label
    app.jinja_env.filters["parse_status_label"] = parse_status_label
    app.jinja_env.filters["end_reason_label"] = end_reason_label
    app.jinja_env.filters["initiator_basis_label"] = initiator_basis_label
    app.jinja_env.filters["rule_name"] = rule_name
    app.jinja_env.filters["protocol_label"] = protocol_label
    app.jinja_env.filters["alert_title"] = alert_title
    app.jinja_env.filters["alert_description"] = alert_description
    app.jinja_env.filters["analysis_error_label"] = localize_analysis_error
    app.jinja_env.globals["alert_title"] = alert_title
    app.jinja_env.globals["alert_description"] = alert_description
    app.register_blueprint(ui)
    return app


def format_bytes(value: object) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "0 B"
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    index = 0
    while abs(size) >= 1024 and index < len(units) - 1:
        size /= 1024
        index += 1
    return f"{size:.1f} {units[index]}" if index else f"{int(size)} B"


def format_timestamp_us(value: object) -> str:
    try:
        timestamp = int(value)
        moment = datetime.fromtimestamp(timestamp / 1_000_000, timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return "—"
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def format_iso_timestamp(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "—"
    try:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        moment = moment.astimezone(timezone.utc)
    except ValueError:
        return value
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def format_duration_us(value: object) -> str:
    try:
        microseconds = int(value)
    except (TypeError, ValueError):
        return "—"
    if microseconds < 1_000:
        return f"{microseconds} µs"
    if microseconds < 1_000_000:
        return f"{microseconds / 1_000:.1f} ms"
    if microseconds < 60_000_000:
        return f"{microseconds / 1_000_000:.2f} s"
    return f"{microseconds / 60_000_000:.1f} min"


def format_number(value: object) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"
