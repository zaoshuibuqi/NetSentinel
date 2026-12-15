from __future__ import annotations

import io
import json
from pathlib import Path
import struct

import pytest
from scapy.all import Ether, IP, TCP

from storage.database import Database
from storage.repository import AnalysisRepository
from web import create_app
from web.localization import (
    alert_status_label,
    parse_status_label,
    rule_name,
    run_status_label,
    severity_label,
)


def _build_scan_pcap(path: Path) -> bytes:
    content = bytearray(b"\xd4\xc3\xb2\xa1")
    content.extend(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
    base = 1_700_000_000
    for index in range(20):
        packet = bytes(
            Ether()
            / IP(src="192.0.2.1", dst=f"203.0.113.{index + 1}")
            / TCP(sport=50000, dport=80, flags="S")
        )
        content.extend(
            struct.pack(
                "<IIII",
                base,
                index * 1000,
                len(packet),
                len(packet),
            )
        )
        content.extend(packet)
    path.write_bytes(content)
    return bytes(content)


def _empty_capture_bytes() -> bytes:
    return b"\xd4\xc3\xb2\xa1" + struct.pack(
        "<HHiIII",
        2,
        4,
        0,
        0,
        65535,
        1,
    )


@pytest.fixture
def web_app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "web-test-secret",
            "DATABASE_PATH": str(tmp_path / "web.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "PER_PAGE": 5,
            "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
            "MAX_PCAP_BYTES": 1024 * 1024,
        }
    )
    return app


@pytest.fixture
def client(web_app):
    return web_app.test_client()


def _csrf_token(client) -> str:
    client.get("/upload")
    with client.session_transaction() as session:
        return session["_csrf_token"]


def _upload_scan(client, tmp_path: Path, filename="scan.pcap"):
    pcap_path = tmp_path / "source.pcap"
    content = _build_scan_pcap(pcap_path)
    token = _csrf_token(client)
    return client.post(
        "/upload",
        data={
            "csrf_token": token,
            "pcap": (io.BytesIO(content), filename),
            "top_n": "10",
            "bucket_seconds": "60",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )


def _single_run(web_app):
    repository = AnalysisRepository(
        web_app.extensions["netsentinel_database"]
    )
    return repository.runs.list_runs()[0]


def test_dashboard_empty_state(client) -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "暂无分析数据".encode() in response.data
    assert "导入经典 PCAP 文件".encode() in response.data


def test_chinese_document_and_enum_display_mappings(client) -> None:
    response = client.get("/")
    assert b'<html lang="zh-CN">' in response.data
    assert b'<meta charset="utf-8">' in response.data

    assert run_status_label("running") == "分析中"
    assert run_status_label("completed") == "已完成"
    assert run_status_label("failed") == "分析失败"
    assert alert_status_label("open") == "待处理"
    assert alert_status_label("acknowledged") == "已确认"
    assert alert_status_label("resolved") == "已处理"
    assert severity_label("critical") == "严重"
    assert parse_status_label("malformed") == "报文异常"
    assert rule_name("R001") == "疑似 TCP SYN 洪泛"
    assert rule_name("R002") == "疑似端口扫描"
    assert rule_name("R003") == "疑似主机扫描"

    javascript = client.get("/static/js/dashboard.js")
    assert "尚未选择文件".encode() in javascript.data
    assert "正在分析流量".encode() in javascript.data


def test_upload_get_page(client) -> None:
    response = client.get("/upload")

    assert response.status_code == 200
    assert "选择经典 PCAP 文件".encode() in response.data
    assert b"csrf_token" in response.data


def test_upload_rejects_invalid_extension(client) -> None:
    token = _csrf_token(client)
    response = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "pcap": (io.BytesIO(b"data"), "capture.txt"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "仅支持扩展名为 .pcap".encode() in response.data


def test_upload_rejects_corrupt_pcap(client, tmp_path: Path) -> None:
    token = _csrf_token(client)
    response = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "pcap": (io.BytesIO(b"not-a-pcap"), "broken.pcap"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert "分析失败".encode() in response.data
    repository = AnalysisRepository(
        client.application.extensions["netsentinel_database"]
    )
    assert all(run.status != "completed" for run in repository.runs.list_runs())


def test_upload_header_only_empty_capture_completes(
    client,
    web_app,
) -> None:
    token = _csrf_token(client)
    response = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "pcap": (io.BytesIO(_empty_capture_bytes()), "empty-capture.pcap"),
            "top_n": "10",
            "bucket_seconds": "60",
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )

    assert response.status_code == 302
    run = _single_run(web_app)
    assert run.status == "completed"
    assert run.total_packets == 0
    assert run.total_flows == 0

    detail = client.get(f"/runs/{run.run_id}")
    assert detail.status_code == 200
    assert "已完成".encode() in detail.data


def test_csrf_is_required(client, tmp_path: Path) -> None:
    response = client.post(
        "/upload",
        data={
            "pcap": (io.BytesIO(b"data"), "capture.pcap"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert b"CSRF" in response.data


def test_upload_success_dashboard_and_run_detail(
    client,
    web_app,
    tmp_path: Path,
) -> None:
    response = _upload_scan(client, tmp_path)

    assert response.status_code == 302
    run = _single_run(web_app)
    assert run.status == "completed"
    assert run.source_filename == "scan.pcap"
    assert response.headers["Location"].endswith(run.run_id)

    dashboard = client.get("/")
    assert dashboard.status_code == 200
    assert "数据包总数".encode() in dashboard.data
    assert "流量变化趋势".encode() in dashboard.data
    assert "最近分析任务".encode() in dashboard.data

    detail = client.get(f"/runs/{run.run_id}")
    assert detail.status_code == 200
    assert "数据质量".encode() in detail.data
    assert "IP 流量排行".encode() in detail.data
    assert "DNS 活动".encode() in detail.data


def test_runs_and_missing_run_pages(client, web_app, tmp_path: Path) -> None:
    _upload_scan(client, tmp_path)
    run = _single_run(web_app)

    response = client.get("/runs")
    assert response.status_code == 200
    assert run.run_id.encode() in response.data

    missing = client.get("/runs/missing-run")
    assert missing.status_code == 404
    assert "未找到请求的记录".encode() in missing.data


def test_flow_page_filters_and_pagination(
    client,
    web_app,
    tmp_path: Path,
) -> None:
    _upload_scan(client, tmp_path)
    run = _single_run(web_app)

    first_page = client.get(f"/runs/{run.run_id}/flows")
    second_page = client.get(f"/runs/{run.run_id}/flows?page=2")
    ip_filter = client.get(
        f"/runs/{run.run_id}/flows?ip=192.0.2.1"
    )
    protocol_filter = client.get(
        f"/runs/{run.run_id}/flows?protocol=TCP"
    )

    assert first_page.status_code == 200
    assert "20 条网络流记录".encode() in first_page.data
    assert "第 1 / 4 页".encode() in first_page.data
    assert second_page.status_code == 200
    assert "第 2 / 4 页".encode() in second_page.data
    assert "20 条网络流记录".encode() in ip_filter.data
    assert "20 条网络流记录".encode() in protocol_filter.data


def test_alerts_filters_detail_and_status(
    client,
    web_app,
    tmp_path: Path,
) -> None:
    _upload_scan(client, tmp_path)
    run = _single_run(web_app)
    repository = AnalysisRepository(
        web_app.extensions["netsentinel_database"]
    )
    alerts = repository.alerts.list_alerts(run.run_id)
    assert len(alerts) == 1
    alert = alerts[0]

    listing = client.get(f"/alerts?run_id={run.run_id}&rule_id=R003")
    detail = client.get(f"/alerts/{alert.alert_id}")
    missing = client.get("/alerts/missing-alert")

    assert listing.status_code == 200
    assert alert.alert_id.encode() in listing.data
    assert detail.status_code == 200
    assert "结构化检测证据".encode() in detail.data
    assert "关联网络流".encode() in detail.data
    assert "疑似主机扫描".encode() in detail.data
    assert b"21 unique destination IPv4 hosts" not in detail.data
    assert missing.status_code == 404

    token = _csrf_token(client)
    acknowledged = client.post(
        f"/alerts/{alert.alert_id}/status/acknowledged",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert acknowledged.status_code == 200
    assert "告警状态已更新为“已确认”".encode() in acknowledged.data
    resolved = client.post(
        f"/alerts/{alert.alert_id}/status/resolved",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert "告警状态已更新为“已处理”".encode() in resolved.data
    illegal = client.post(
        f"/alerts/{alert.alert_id}/status/acknowledged",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert "当前告警状态不允许执行此操作".encode() in illegal.data


def test_uploaded_filename_is_safe(
    client,
    web_app,
    tmp_path: Path,
) -> None:
    response = _upload_scan(
        client,
        tmp_path,
        filename="../../outside/evil.pcap",
    )

    assert response.status_code == 302
    run = _single_run(web_app)
    assert run.source_filename.endswith("evil.pcap")
    assert "/" not in run.source_filename
    assert "\\" not in run.source_filename
    upload_directory = Path(web_app.config["UPLOAD_FOLDER"])
    assert list(upload_directory.iterdir()) == []
    assert not (tmp_path / "outside").exists()


def test_upload_content_length_limit(tmp_path: Path) -> None:
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "limit-secret",
            "DATABASE_PATH": str(tmp_path / "limit.db"),
            "UPLOAD_FOLDER": str(tmp_path / "uploads"),
            "MAX_CONTENT_LENGTH": 256,
        }
    )
    client = app.test_client()
    token = _csrf_token(client)

    response = client.post(
        "/upload",
        data={
            "csrf_token": token,
            "pcap": (io.BytesIO(b"x" * 1000), "large.pcap"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert "PCAP 大小限制".encode() in response.data


def test_statistics_json_is_rendered_without_mocking(
    client,
    web_app,
    tmp_path: Path,
) -> None:
    _upload_scan(client, tmp_path)
    run = _single_run(web_app)
    repository = AnalysisRepository(
        web_app.extensions["netsentinel_database"]
    )
    statistics = repository.statistics.get_statistics(run.run_id)

    assert statistics is not None
    response = client.get(f"/runs/{run.run_id}")
    assert str(statistics["global_stats"]["total_packets"]).encode() in response.data
    assert json.dumps(statistics, ensure_ascii=False)  # JSON-ready persisted payload.
