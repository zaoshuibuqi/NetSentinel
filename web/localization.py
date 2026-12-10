"""Centralized Chinese display mappings for the NetSentinel Web UI."""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from core.alerts import Alert


RUN_STATUS_LABELS = MappingProxyType(
    {
        "running": "分析中",
        "completed": "已完成",
        "failed": "分析失败",
    }
)
ALERT_STATUS_LABELS = MappingProxyType(
    {
        "open": "待处理",
        "acknowledged": "已确认",
        "resolved": "已处理",
    }
)
SEVERITY_LABELS = MappingProxyType(
    {
        "low": "低危",
        "medium": "中危",
        "high": "高危",
        "critical": "严重",
    }
)
PARSE_STATUS_LABELS = MappingProxyType(
    {
        "success": "解析成功",
        "partial": "部分解析",
        "malformed": "报文异常",
        "unsupported": "暂不支持",
    }
)
END_REASON_LABELS = MappingProxyType(
    {
        "idle_timeout": "空闲超时",
        "input_exhausted": "输入结束",
    }
)
INITIATOR_BASIS_LABELS = MappingProxyType(
    {
        "unknown": "未知",
        "tcp_syn_no_ack": "TCP SYN 证据",
        "tcp_syn_conflict": "SYN 证据冲突",
    }
)
RULE_NAMES = MappingProxyType(
    {
        "R001": "疑似 TCP SYN 洪泛",
        "R002": "疑似端口扫描",
        "R003": "疑似主机扫描",
    }
)


def run_status_label(value: object) -> str:
    return RUN_STATUS_LABELS.get(str(value), str(value or "未知"))


def alert_status_label(value: object) -> str:
    return ALERT_STATUS_LABELS.get(str(value), str(value or "未知"))


def severity_label(value: object) -> str:
    return SEVERITY_LABELS.get(str(value), str(value or "未知"))


def parse_status_label(value: object) -> str:
    return PARSE_STATUS_LABELS.get(str(value), str(value or "未知"))


def end_reason_label(value: object) -> str:
    if value is None:
        return "—"
    return END_REASON_LABELS.get(str(value), str(value))


def initiator_basis_label(value: object) -> str:
    return INITIATOR_BASIS_LABELS.get(str(value), str(value or "未知"))


def rule_name(rule_id: object) -> str:
    key = str(rule_id)
    return RULE_NAMES.get(key, f"检测规则 {key}")


def protocol_label(value: object) -> str:
    text = str(value or "").lower()
    if text in {"tcp", "udp", "icmp", "dns", "ipv4"}:
        return text.upper()
    if text == "other":
        return "其他"
    if text == "unknown":
        return "未知"
    if text.startswith("ip:"):
        return f"IP 协议 {text.split(':', 1)[1]}"
    return str(value or "未知")


def alert_title(alert: Alert) -> str:
    name = rule_name(alert.rule_id)
    if alert.source_ip and alert.destination_ip:
        entity = f"{alert.source_ip} → {alert.destination_ip}"
    elif alert.source_ip:
        entity = f"源 IP {alert.source_ip}"
    elif alert.destination_ip:
        entity = f"目的 IP {alert.destination_ip}"
    else:
        entity = "多个通信端点"
    return f"{name}：{entity}"


def alert_description(alert: Alert) -> str:
    observed = f"{alert.observed_count:,}"
    threshold = f"{alert.threshold:,}"
    evidence = alert.evidence
    if alert.rule_id == "R001":
        destination = alert.destination_ip or "未知目的 IP"
        source_count = len(evidence.get("source_ips", []))
        return (
            f"在告警观测时间范围内检测到 {observed} 个 TCP SYN 数据包，"
            f"达到触发阈值 {threshold}；目标为 {destination}，"
            f"代表性证据中包含 {source_count} 个源 IP。该结果表示疑似异常，"
            "不代表已确认攻击成功。"
        )
    if alert.rule_id == "R002":
        source = alert.source_ip or "未知源 IP"
        destination = alert.destination_ip or "未知目的 IP"
        protocol = (alert.protocol or "TCP/UDP").upper()
        return (
            f"在告警观测时间范围内，{source} 访问 {destination} 的 "
            f"{protocol} 不同目的端口数量达到触发阈值 {threshold}，"
            f"实际观测到 {observed} 个不同端口。该结果表示疑似端口扫描，"
            "不代表已确认攻击行为。"
        )
    if alert.rule_id == "R003":
        source = alert.source_ip or "未知源 IP"
        destinations = len(evidence.get("destination_ips", []))
        return (
            f"在告警观测时间范围内，{source} 通过 TCP/UDP 访问的不同 IPv4 "
            f"目标主机数量达到触发阈值 {threshold}，实际观测到 {observed} 个目标；"
            f"代表性证据中包含 {destinations} 个目标 IP。该结果表示疑似主机扫描，"
            "不代表已确认攻击行为。"
        )
    return (
        f"{rule_name(alert.rule_id)}在观测时间范围内达到触发阈值 {threshold}，"
        f"实际观测值为 {observed}。该结果仅表示检测规则命中。"
    )


def localize_analysis_error(message: str) -> str:
    text = str(message)
    mappings = (
        ("PcapEmptyError", "PCAP 文件为空。"),
        ("PcapUnsupportedLinkTypeError", "暂不支持该 PCAP 链路类型。"),
        ("PcapUnsupportedFormatError", "文件不是受支持的经典 PCAP 格式。"),
        ("PcapUnsupportedVersionError", "暂不支持该 PCAP 版本。"),
        ("PcapTooLargeError", "PCAP 文件超过允许的大小限制。"),
        ("PcapPacketLimitError", "PCAP 数据包数量超过允许上限。"),
        ("PcapFileChangedError", "分析期间 PCAP 文件发生变化。"),
        ("PcapCorruptError", "PCAP 文件结构损坏或记录不完整。"),
        ("AnalysisServiceError", "分析未能完成，请检查文件格式和完整性。"),
    )
    for marker, localized in mappings:
        if marker in text:
            return localized
    return "分析未能完成，请检查输入文件和参数设置。"
