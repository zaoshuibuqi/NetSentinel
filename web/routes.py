"""Flask routes for the NetSentinel analysis dashboard."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.utils import secure_filename

from storage.repository import AnalysisRepository, DashboardRepository, RepositoryError
from web.localization import localize_analysis_error
from web.services import AnalysisServiceError


ui = Blueprint("ui", __name__)


@ui.get("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "project": "NetSentinel",
        "version": "0.1.0",
    })


@ui.get("/")
def dashboard():
    overview = _dashboard_repository().overview()
    chart_data = {
        "trend": overview["time_trend"],
        "protocols": overview["protocol_distribution"],
        "severity": overview["severity_distribution"],
    }
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        overview=overview,
        chart_data=chart_data,
        has_data=bool(overview["recent_runs"]),
    )


@ui.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "GET":
        return render_template(
            "upload.html",
            active_page="upload",
            max_size=current_app.config["MAX_PCAP_BYTES"],
        )

    uploaded = request.files.get("pcap")
    if uploaded is None or not uploaded.filename:
        return _upload_error("请选择要分析的经典 PCAP 文件。")
    safe_name = secure_filename(uploaded.filename)
    if not safe_name.lower().endswith(".pcap"):
        return _upload_error("仅支持扩展名为 .pcap 的经典 PCAP 文件。")

    try:
        top_n = _form_int("top_n", 10, minimum=0, maximum=100)
        bucket_seconds = _form_int(
            "bucket_seconds",
            60,
            minimum=1,
            maximum=86_400,
        )
    except ValueError as exc:
        return _upload_error(str(exc))

    upload_directory = Path(current_app.config["UPLOAD_FOLDER"])
    upload_directory.mkdir(parents=True, exist_ok=True)
    stored_path = upload_directory / f"{uuid4().hex}.pcap"
    try:
        uploaded.save(stored_path)
        outcome = current_app.extensions[
            "netsentinel_analysis_service"
        ].analyze_path(
            stored_path,
            source_filename=safe_name,
            top_n=top_n,
            bucket_width_us=bucket_seconds * 1_000_000,
        )
    except AnalysisServiceError as exc:
        return _upload_error(
            f"分析失败：{localize_analysis_error(str(exc))}",
            failed_run_id=exc.run_id,
        )
    except (OSError, ValueError) as exc:
        return _upload_error(
            f"文件导入失败：{exc}"
        )
    finally:
        stored_path.unlink(missing_ok=True)

    flash(
        f"分析已完成，共产生 {len(outcome.alerts)} 条安全告警。",
        "success",
    )
    return redirect(url_for("ui.run_detail", run_id=outcome.run.run_id))


@ui.get("/runs")
def runs():
    page = _page()
    per_page = _per_page()
    repository = _analysis_repository()
    total = repository.runs.count_runs()
    items = repository.runs.list_run_items(
        limit=per_page,
        offset=(page - 1) * per_page,
    )
    return render_template(
        "runs.html",
        active_page="runs",
        items=items,
        page=page,
        total_pages=_total_pages(total, per_page),
        total=total,
    )


@ui.post("/runs/<run_id>/delete")
def delete_run(run_id):
    repository = _analysis_repository()

    # 1. 查询任务是否存在
    run = repository.runs.get_run(run_id)

    if run is None:
        flash("分析任务不存在，可能已经被删除。", "warning")
        return redirect(url_for("ui.runs"))

    # 2. 不允许删除正在执行的任务
    if run.status == "running":
        flash("正在执行的分析任务不能删除。", "warning")
        return redirect(url_for("ui.runs"))

    # 3. 执行删除
    try:
        deleted = repository.runs.delete_run(run_id)
    except RepositoryError:
        current_app.logger.exception(
            "Failed to delete analysis run: %s", run_id
        )
        flash("删除失败，请检查服务器日志。", "danger")
        return redirect(url_for("ui.runs"))

    # 4. 根据结果反馈
    if deleted:
        flash(
            f"分析任务 {run.source_filename} 已删除。",
            "success",
        )
    else:
        flash("分析任务不存在或已经被删除。", "warning")

    return redirect(url_for("ui.runs"))


@ui.get("/runs/<run_id>")
def run_detail(run_id: str):
    repository = _analysis_repository()
    run = repository.runs.get_run(run_id)
    if run is None:
        abort(404)
    statistics = repository.statistics.get_statistics(run_id)
    alert_count = repository.alerts.count_alerts(run_id=run_id)
    flow_count = repository.flows.count_by_run(run_id)
    recent_alerts = repository.alerts.list_alerts(
        run_id,
        limit=5,
        offset=0,
    )
    return render_template(
        "run_detail.html",
        active_page="runs",
        run=run,
        statistics=statistics,
        alert_count=alert_count,
        flow_count=flow_count,
        recent_alerts=recent_alerts,
    )


@ui.get("/runs/<run_id>/flows")
def flows(run_id: str):
    repository = _analysis_repository()
    if repository.runs.get_run(run_id) is None:
        abort(404)
    page = _page()
    per_page = _per_page()
    filters = _flow_filters()
    offset = (page - 1) * per_page
    total = repository.flows.count_by_run(run_id, **filters)
    records = repository.flows.list_by_run(
        run_id,
        **filters,
        limit=per_page,
        offset=offset,
    )
    return render_template(
        "flows.html",
        active_page="runs",
        run_id=run_id,
        flows=records,
        filters=filters,
        page=page,
        total_pages=_total_pages(total, per_page),
        total=total,
    )


@ui.get("/alerts")
def alerts():
    repository = _analysis_repository()
    page = _page()
    per_page = _per_page()
    filters = _alert_filters()
    total = repository.alerts.count_alerts(**filters)
    records = repository.alerts.list_alerts(
        filters.get("run_id"),
        rule_id=filters.get("rule_id"),
        severity=filters.get("severity"),
        status=filters.get("status"),
        source_ip=filters.get("source_ip"),
        limit=per_page,
        offset=(page - 1) * per_page,
    )
    return render_template(
        "alerts.html",
        active_page="alerts",
        alerts=records,
        filters=filters,
        page=page,
        total_pages=_total_pages(total, per_page),
        total=total,
    )


@ui.get("/alerts/<alert_id>")
def alert_detail(alert_id: str):
    repository = _analysis_repository()
    alert = repository.alerts.get_alert(alert_id)
    if alert is None:
        abort(404)
    flow_ids = list(alert.evidence.get("flow_ids", []))[:10]
    related_flows = [
        flow
        for flow_id in flow_ids
        if (flow := repository.flows.get_flow(str(flow_id))) is not None
    ]
    return render_template(
        "alert_detail.html",
        active_page="alerts",
        alert=alert,
        related_flows=related_flows,
    )


@ui.post("/alerts/<alert_id>/status/<status>")
def alert_status(alert_id: str, status: str):
    if status not in ("acknowledged", "resolved"):
        abort(400, description="不支持该告警状态操作。")
    repository = _analysis_repository()
    try:
        repository.alerts.update_status(alert_id, status)
    except RepositoryError as exc:
        flash("当前告警状态不允许执行此操作。", "error")
        return redirect(url_for("ui.alert_detail", alert_id=alert_id))
    labels = {"acknowledged": "已确认", "resolved": "已处理"}
    flash(f"告警状态已更新为“{labels[status]}”。", "success")
    return redirect(url_for("ui.alert_detail", alert_id=alert_id))


@ui.app_errorhandler(404)
def not_found(_error):
    return render_template(
        "error.html",
        active_page="",
        status_code=404,
        message="未找到请求的记录或页面。",
    ), 404


@ui.app_errorhandler(400)
def bad_request(error):
    description = getattr(error, "description", "")
    if not description or description == "Bad Request":
        description = "请求参数无效。"
    return render_template(
        "error.html",
        active_page="",
        status_code=400,
        message=description,
    ), 400


@ui.app_errorhandler(413)
def upload_too_large(_error):
    return render_template(
        "error.html",
        active_page="upload",
        status_code=413,
        message="上传请求超过配置的 PCAP 大小限制。",
    ), 413


def _analysis_repository() -> AnalysisRepository:
    return AnalysisRepository(
        current_app.extensions["netsentinel_database"]
    )


def _dashboard_repository() -> DashboardRepository:
    return DashboardRepository(
        current_app.extensions["netsentinel_database"]
    )


def _page() -> int:
    value = request.args.get("page", "1")
    try:
        page = int(value)
    except ValueError as exc:
        abort(400, description="页码必须为正整数。")
        raise exc
    if page < 1:
        abort(400, description="页码必须为正整数。")
    return page


def _per_page() -> int:
    return int(current_app.config["PER_PAGE"])


def _total_pages(total: int, per_page: int) -> int:
    return max(1, (total + per_page - 1) // per_page)


def _optional_int_arg(name: str) -> int | None:
    value = request.args.get(name, "").strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        labels = {
            "start_us": "起始时间",
            "end_us": "结束时间",
        }
        abort(400, description=f"{labels.get(name, name)}必须为整数。")


def _form_int(
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = request.form.get(name, str(default)).strip()
    labels = {
        "top_n": "Top N 数量",
        "bucket_seconds": "趋势时间桶（秒）",
    }
    label = labels.get(name, name)
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{label}必须为整数") from exc
    if not minimum <= parsed <= maximum:
        raise ValueError(
            f"{label}必须在 {minimum} 到 {maximum} 之间"
        )
    return parsed


def _flow_filters() -> dict[str, object]:
    return {
        "ip": request.args.get("ip", "").strip() or None,
        "protocol": request.args.get("protocol", "").strip() or None,
        "start_us": _optional_int_arg("start_us"),
        "end_us": _optional_int_arg("end_us"),
    }


def _alert_filters() -> dict[str, object]:
    return {
        "run_id": request.args.get("run_id", "").strip() or None,
        "rule_id": request.args.get("rule_id", "").strip() or None,
        "severity": request.args.get("severity", "").strip() or None,
        "status": request.args.get("status", "").strip() or None,
        "source_ip": request.args.get("source_ip", "").strip() or None,
    }


def _upload_error(
    message: str,
    *,
    failed_run_id: str | None = None,
):
    return render_template(
        "upload.html",
        active_page="upload",
        max_size=current_app.config["MAX_PCAP_BYTES"],
        error=message,
        failed_run_id=failed_run_id,
    ), 400
