from __future__ import annotations

from dataclasses import asdict
import json

import pytest

from core.aggregation import aggregate_traffic
from core.flow_manager import FlowManager
from core.models import PacketObservation
from core.statistics import (
    FlowStatisticsSource,
    StatisticsInputError,
    build_statistics,
)


RUN_ID = "stats-run"


def _packet(
    *,
    run_id: str = RUN_ID,
    src_ip: str | None = "192.0.2.1",
    dst_ip: str | None = "198.51.100.2",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    protocol_number: int | None = 6,
    timestamp_us: int = 0,
    packet_index: int = 1,
    captured_len: int = 80,
    wire_len: int | None = 100,
    parse_status: str = "success",
    ip_version: int | None = 4,
    dns_id: int | None = None,
    dns_is_response: bool | None = None,
    dns_qname: str | None = None,
    dns_qtype: int | None = None,
) -> PacketObservation:
    return PacketObservation(
        run_id=run_id,
        packet_index=packet_index,
        timestamp_us=timestamp_us,
        captured_len=captured_len,
        wire_len=wire_len,
        ip_version=ip_version,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        dns_id=dns_id,
        dns_is_response=dns_is_response,
        dns_qname=dns_qname,
        dns_qtype=dns_qtype,
        parse_status=parse_status,
    )


def _reverse(
    packet: PacketObservation,
    *,
    timestamp_us: int,
    packet_index: int,
) -> PacketObservation:
    has_dns = any(
        value is not None
        for value in (packet.dns_id, packet.dns_qname, packet.dns_qtype)
    )
    return _packet(
        src_ip=packet.dst_ip,
        dst_ip=packet.src_ip,
        src_port=packet.dst_port,
        dst_port=packet.src_port,
        protocol_number=packet.ip_protocol_number,
        timestamp_us=timestamp_us,
        packet_index=packet_index,
        captured_len=packet.captured_len,
        wire_len=packet.wire_len,
        parse_status=packet.parse_status,
        dns_id=packet.dns_id,
        dns_is_response=True if has_dns else None,
        dns_qname=packet.dns_qname,
        dns_qtype=packet.dns_qtype,
    )


def test_empty_input_returns_zero_statistics() -> None:
    statistics = aggregate_traffic([], run_id=RUN_ID)

    assert statistics.global_stats.total_packets == 0
    assert statistics.global_stats.total_bytes == 0
    assert statistics.global_stats.total_flows == 0
    assert statistics.l3.ipv4_packets == 0
    assert statistics.l4.tcp_packets == 0
    assert statistics.l7.unknown_packets == 0
    assert statistics.time_trend == []
    assert statistics.top_ips == []
    assert statistics.top_flows == []
    assert statistics.flow_summaries == []


def test_single_packet_statistics() -> None:
    statistics = aggregate_traffic(
        [_packet()],
        run_id=RUN_ID,
    )

    globals_ = statistics.global_stats
    assert globals_.total_packets == 1
    assert globals_.total_bytes == 100
    assert globals_.captured_bytes == 80
    assert globals_.wire_bytes == 100
    assert globals_.wire_len_fallback_packets == 0
    assert globals_.ipv4_packets == 1
    assert globals_.ipv4_hosts == 2
    assert globals_.total_flows == 1
    assert globals_.unidirectional_flows == 1
    assert globals_.bidirectional_flows == 0
    assert globals_.assigned_packets == 1
    assert globals_.unassigned_packets == 0


def test_multi_protocol_layers_are_independent() -> None:
    packets = [
        _packet(packet_index=1, timestamp_us=1),
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            packet_index=2,
            timestamp_us=2,
        ),
        _packet(
            protocol_number=1,
            src_port=None,
            dst_port=None,
            packet_index=3,
            timestamp_us=3,
        ),
        _packet(
            protocol_number=132,
            src_port=None,
            dst_port=None,
            packet_index=4,
            timestamp_us=4,
            parse_status="unsupported",
        ),
        _packet(
            ip_version=6,
            protocol_number=58,
            src_port=None,
            dst_port=None,
            packet_index=5,
            timestamp_us=5,
            parse_status="unsupported",
        ),
        _packet(
            ip_version=None,
            src_ip=None,
            dst_ip=None,
            protocol_number=None,
            src_port=None,
            dst_port=None,
            packet_index=6,
            timestamp_us=6,
            parse_status="unsupported",
        ),
    ]

    statistics = aggregate_traffic(packets, run_id=RUN_ID)

    assert statistics.l3.ipv4_packets == 4
    assert statistics.l3.other_recognized_packets == 1
    assert statistics.l3.unknown_packets == 1
    assert sum(asdict(statistics.l3).values()) == 6
    assert statistics.l4.tcp_packets == 1
    assert statistics.l4.udp_packets == 1
    assert statistics.l4.icmp_packets == 1
    assert statistics.l4.other_ip_protocol_packets == 2
    assert statistics.l4.unknown_packets == 1
    assert sum(asdict(statistics.l4).values()) == 6
    assert statistics.l7.dns_packets == 0
    assert statistics.l7.other_packets == 0
    assert statistics.l7.unknown_packets == 6


def test_dns_is_l7_and_udp_remains_l4() -> None:
    query = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        dns_id=1,
        dns_is_response=False,
        dns_qname="example.test",
        dns_qtype=1,
    )

    statistics = aggregate_traffic([query], run_id=RUN_ID)

    assert statistics.l4.udp_packets == 1
    assert statistics.l3.ipv4_packets == 1
    assert statistics.l7.dns_packets == 1
    assert statistics.l7.unknown_packets == 0
    assert statistics.l7.dns_query_packets == 1
    assert statistics.l7.dns_response_packets == 0


def test_dns_query_names_and_types_are_aggregated() -> None:
    query_one = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        packet_index=1,
        timestamp_us=1,
        dns_is_response=False,
        dns_qname="Example.Test.",
        dns_qtype=1,
    )
    query_two = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        packet_index=2,
        timestamp_us=2,
        dns_is_response=False,
        dns_qname="example.test",
        dns_qtype=1,
    )
    query_three = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        packet_index=3,
        timestamp_us=3,
        dns_is_response=False,
        dns_qname="other.test",
        dns_qtype=28,
    )
    response = _reverse(query_one, timestamp_us=4, packet_index=4)

    statistics = aggregate_traffic(
        [response, query_three, query_one, query_two],
        run_id=RUN_ID,
    )

    assert statistics.l7.dns_packets == 4
    assert statistics.l7.dns_query_packets == 3
    assert statistics.l7.dns_response_packets == 1
    assert statistics.l7.unique_query_names == [
        "example.test",
        "other.test",
    ]
    assert statistics.l7.query_type_distribution == {1: 2, 28: 1}


def test_wire_length_precedence_and_fallback_counts() -> None:
    known_wire = _packet(
        captured_len=70,
        wire_len=120,
        packet_index=1,
        timestamp_us=1,
    )
    missing_wire = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        captured_len=50,
        wire_len=None,
        packet_index=2,
        timestamp_us=2,
    )

    statistics = aggregate_traffic(
        [known_wire, missing_wire],
        run_id=RUN_ID,
    )

    globals_ = statistics.global_stats
    assert globals_.total_bytes == 170
    assert globals_.captured_bytes == 120
    assert globals_.wire_bytes == 120
    assert globals_.wire_len_fallback_packets == 1
    assert globals_.wire_len_fallback_bytes == 50


def test_default_60_second_time_buckets() -> None:
    packets = [
        _packet(timestamp_us=59_999_999, packet_index=2),
        _packet(timestamp_us=60_000_000, packet_index=1),
    ]

    statistics = aggregate_traffic(packets, run_id=RUN_ID)

    assert [
        (bucket.bucket_start_us, bucket.packet_count, bucket.byte_count)
        for bucket in statistics.time_trend
    ] == [
        (0, 1, 100),
        (60_000_000, 1, 100),
    ]


def test_custom_time_bucket_width_and_unsorted_input() -> None:
    packets = [
        _packet(timestamp_us=250, packet_index=3),
        _packet(timestamp_us=99, packet_index=2),
        _packet(timestamp_us=100, packet_index=1),
    ]

    statistics = aggregate_traffic(
        packets,
        run_id=RUN_ID,
        bucket_width_us=100,
    )

    assert [
        (bucket.bucket_start_us, bucket.packet_count)
        for bucket in statistics.time_trend
    ] == [
        (0, 1),
        (100, 1),
        (200, 1),
    ]


def test_top_ip_uses_endpoint_involvement() -> None:
    packets = [
        _packet(
            src_ip="192.0.2.1",
            dst_ip="198.51.100.2",
            timestamp_us=1,
            packet_index=1,
            wire_len=100,
        ),
        _packet(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            timestamp_us=2,
            packet_index=2,
            wire_len=50,
        ),
        _packet(
            src_ip="192.0.2.1",
            dst_ip="203.0.113.3",
            src_port=50001,
            timestamp_us=3,
            packet_index=3,
            wire_len=30,
        ),
    ]

    statistics = aggregate_traffic(
        packets,
        run_id=RUN_ID,
        top_n=2,
    )

    assert statistics.top_ip_basis == "endpoint_involvement"
    assert [
        (
            item.ip,
            item.packet_count,
            item.participated_bytes,
            item.sent_bytes,
            item.received_bytes,
        )
        for item in statistics.top_ips
    ] == [
        ("192.0.2.1", 3, 180, 130, 50),
        ("198.51.100.2", 2, 150, 50, 100),
    ]
    assert sum(item.participated_bytes for item in statistics.top_ips) == 330
    assert statistics.global_stats.total_bytes == 180


def test_top_flows_and_direction_summary() -> None:
    first = _packet(timestamp_us=10, packet_index=1, wire_len=100)
    reverse = _reverse(first, timestamp_us=20, packet_index=2)
    reverse.wire_len = 50
    second = _packet(
        src_ip="192.0.2.1",
        dst_ip="203.0.113.3",
        src_port=50001,
        timestamp_us=30,
        packet_index=3,
        wire_len=30,
    )

    statistics = aggregate_traffic(
        [second, reverse, first],
        run_id=RUN_ID,
        top_n=1,
    )

    assert statistics.global_stats.total_flows == 2
    assert statistics.global_stats.bidirectional_flows == 1
    assert statistics.global_stats.unidirectional_flows == 1
    top = statistics.top_flows[0]
    assert top.packet_count == 2
    assert top.byte_count == 150
    assert top.a_to_b_packets == 1
    assert top.b_to_a_packets == 1
    assert top.a_to_b_bytes == 100
    assert top.b_to_a_bytes == 50
    assert top.duration_us == 10


def test_top_flow_sorting_is_stable_on_ties() -> None:
    packets = [
        _packet(
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            src_port=51000,
            timestamp_us=10,
            packet_index=2,
            wire_len=100,
        ),
        _packet(
            src_ip="192.0.2.20",
            dst_ip="198.51.100.20",
            src_port=52000,
            timestamp_us=10,
            packet_index=1,
            wire_len=100,
        ),
    ]

    statistics = aggregate_traffic(packets, run_id=RUN_ID)
    flow_ids = [summary.flow_id for summary in statistics.top_flows]

    assert flow_ids == sorted(flow_ids)
    assert [summary.first_seen_us for summary in statistics.top_flows] == [10, 10]


def test_fallback_packet_and_malformed_unassigned_counts() -> None:
    malformed = _packet(
        packet_index=1,
        timestamp_us=1,
        parse_status="malformed",
    )
    partial_without_key = _packet(
        packet_index=2,
        timestamp_us=2,
        src_port=None,
        parse_status="partial",
        wire_len=None,
    )
    unsupported_without_ip = _packet(
        ip_version=None,
        src_ip=None,
        dst_ip=None,
        src_port=None,
        dst_port=None,
        protocol_number=132,
        wire_len=None,
        packet_index=3,
        timestamp_us=3,
        parse_status="unsupported",
    )

    statistics = aggregate_traffic(
        [malformed, partial_without_key, unsupported_without_ip],
        run_id=RUN_ID,
    )

    globals_ = statistics.global_stats
    assert globals_.total_packets == 3
    assert globals_.malformed_packets == 1
    assert globals_.partial_packets == 1
    assert globals_.unsupported_packets == 1
    assert globals_.unassigned_packets == 3
    assert globals_.assigned_packets == 0
    assert globals_.wire_len_fallback_packets == 2
    assert globals_.total_flows == 0


def test_packet_and_flow_sources_do_not_double_count() -> None:
    packets = [
        _packet(packet_index=1, timestamp_us=1),
        _packet(packet_index=2, timestamp_us=2),
        _packet(
            packet_index=3,
            timestamp_us=3,
            parse_status="malformed",
        ),
    ]

    statistics = aggregate_traffic(packets, run_id=RUN_ID)
    globals_ = statistics.global_stats
    flow_packet_sum = sum(
        summary.packet_count for summary in statistics.flow_summaries
    )

    assert globals_.total_packets == len(packets) == 3
    assert globals_.assigned_packets == flow_packet_sum == 2
    assert (
        globals_.assigned_packets + globals_.unassigned_packets
        == globals_.total_packets
    )
    assert (
        globals_.assigned_bytes + globals_.unassigned_bytes
        == globals_.total_bytes
    )


def test_duplicate_packet_input_is_rejected() -> None:
    packet = _packet()

    with pytest.raises(StatisticsInputError, match="Duplicate packet_index"):
        aggregate_traffic([packet, packet], run_id=RUN_ID)


def test_statistics_can_consume_completed_manager_source_directly() -> None:
    packets = [
        _packet(packet_index=1, timestamp_us=1),
        _packet(packet_index=2, timestamp_us=2),
    ]
    manager = FlowManager(RUN_ID)
    manager.process_packets(packets)
    manager.finish()

    statistics = build_statistics(
        packets,
        FlowStatisticsSource.from_manager(manager),
        run_id=RUN_ID,
    )

    assert statistics.global_stats.total_packets == 2
    assert statistics.global_stats.assigned_packets == 2
    assert statistics.global_stats.total_flows == 1
    assert statistics.flow_summaries[0].packet_count == 2


def test_result_is_json_serializable() -> None:
    packet = _packet(
        protocol_number=17,
        src_port=53000,
        dst_port=53,
        dns_id=1,
        dns_is_response=False,
        dns_qname="example.test",
        dns_qtype=1,
    )

    statistics = aggregate_traffic([packet], run_id=RUN_ID)
    payload = json.loads(json.dumps(statistics.to_dict()))

    assert payload["run_id"] == RUN_ID
    assert payload["global_stats"]["total_packets"] == 1
    assert payload["l7"]["unique_query_names"] == ["example.test"]


def test_flow_summary_contains_required_serializable_fields() -> None:
    packet = _packet(timestamp_us=10, packet_index=1)
    statistics = aggregate_traffic([packet], run_id=RUN_ID)
    summary = statistics.flow_summaries[0]
    payload = asdict(summary)

    required_fields = {
        "flow_id",
        "run_id",
        "protocol",
        "endpoint_a",
        "endpoint_b",
        "packet_count",
        "byte_count",
        "a_to_b_packets",
        "b_to_a_packets",
        "a_to_b_bytes",
        "b_to_a_bytes",
        "first_seen_us",
        "last_seen_us",
        "duration_us",
        "initiator_endpoint",
        "initiator_basis",
        "end_reason",
    }
    assert required_fields <= payload.keys()
    assert summary.end_reason == "input_exhausted"
    assert summary.endpoint_a.port is not None
    assert summary.endpoint_b.port is not None


def test_only_nonempty_sparse_buckets_are_returned() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1),
        _packet(timestamp_us=10_020_000_000, packet_index=2),
    ]

    statistics = aggregate_traffic(packets, run_id=RUN_ID)

    assert len(statistics.time_trend) == 2
    assert statistics.time_trend[0].bucket_start_us == 0
    assert statistics.time_trend[1].bucket_start_us == 10_020_000_000
