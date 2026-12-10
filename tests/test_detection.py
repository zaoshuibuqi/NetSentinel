from __future__ import annotations

import pytest

from core.models import PacketObservation
from core.statistics import EndpointSummary, FlowSummary
from detection.engine import DetectionEngine, DetectionInputError
from detection.rules import (
    DetectionConfig,
    HostScanRuleConfig,
    PortScanRuleConfig,
    SynFloodRuleConfig,
)


RUN_ID = "detection-run"


def _packet(
    *,
    run_id: str = RUN_ID,
    src_ip: str = "192.0.2.1",
    dst_ip: str = "198.51.100.2",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    protocol_number: int = 6,
    timestamp_us: int = 0,
    packet_index: int = 1,
    tcp_flags_raw: int | None = 0x02,
    parse_status: str = "success",
    fragment_offset: int = 0,
) -> PacketObservation:
    return PacketObservation(
        run_id=run_id,
        packet_index=packet_index,
        timestamp_us=timestamp_us,
        captured_len=80,
        wire_len=100,
        ip_version=4,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags_raw=tcp_flags_raw,
        ipv4_fragment_offset=fragment_offset,
        ipv4_more_fragments=fragment_offset > 0,
        parse_status=parse_status,
    )


def _config(
    *,
    syn_threshold: int = 3,
    unique_sources: int = 2,
    port_threshold: int = 2,
    host_threshold: int = 2,
    window_us: int = 10,
) -> DetectionConfig:
    return DetectionConfig(
        r001=SynFloodRuleConfig(
            window_us=window_us,
            syn_threshold=syn_threshold,
            unique_source_threshold=unique_sources,
        ),
        r002=PortScanRuleConfig(
            window_us=window_us,
            unique_port_threshold=port_threshold,
        ),
        r003=HostScanRuleConfig(
            window_us=window_us,
            unique_host_threshold=host_threshold,
        ),
    )


def _events_by_rule(events):
    return {event.rule_id: event for event in events}


def test_r001_normal_traffic_does_not_trigger() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1),
        _packet(
            src_ip="192.0.2.2",
            timestamp_us=1,
            packet_index=2,
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)

    assert not any(event.rule_id == "R001" for event in result.events)


def test_r001_threshold_and_unique_sources_trigger() -> None:
    packets = [
        _packet(src_ip="192.0.2.1", timestamp_us=0, packet_index=1),
        _packet(src_ip="192.0.2.2", timestamp_us=1, packet_index=2),
        _packet(src_ip="192.0.2.1", timestamp_us=2, packet_index=3),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)
    event = _events_by_rule(result.events)["R001"]

    assert event.destination_ip == "198.51.100.2"
    assert event.observed_count == 3
    assert event.threshold == 3
    assert set(event.evidence.source_ips) == {"192.0.2.1", "192.0.2.2"}


def test_r001_ignores_syn_ack() -> None:
    packets = [
        _packet(tcp_flags_raw=0x12, timestamp_us=0, packet_index=1),
        _packet(
            src_ip="192.0.2.2",
            tcp_flags_raw=0x12,
            timestamp_us=1,
            packet_index=2,
        ),
        _packet(
            src_ip="192.0.2.3",
            tcp_flags_raw=0x12,
            timestamp_us=2,
            packet_index=3,
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)

    assert not any(event.rule_id == "R001" for event in result.events)


def test_r002_unique_destination_ports_trigger() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=1, packet_index=2, dst_port=443),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)
    event = _events_by_rule(result.events)["R002"]

    assert event.protocol == "tcp"
    assert event.observed_count == 2
    assert event.evidence.destination_ports == [80, 443]


def test_r002_repeated_port_does_not_increase_unique_count() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=1, packet_index=2, dst_port=80),
        _packet(timestamp_us=2, packet_index=3, dst_port=443),
    ]

    result = DetectionEngine(RUN_ID, config=_config(port_threshold=3)).detect(
        packets
    )

    assert not any(event.rule_id == "R002" for event in result.events)


def test_r002_different_destinations_are_separate_groups() -> None:
    packets = [
        _packet(
            dst_ip="198.51.100.2",
            dst_port=80,
            timestamp_us=0,
            packet_index=1,
        ),
        _packet(
            dst_ip="203.0.113.3",
            dst_port=443,
            timestamp_us=1,
            packet_index=2,
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)

    assert not any(event.rule_id == "R002" for event in result.events)


def test_r003_unique_destination_hosts_trigger() -> None:
    packets = [
        _packet(
            dst_ip="198.51.100.2",
            protocol_number=6,
            timestamp_us=0,
            packet_index=1,
        ),
        _packet(
            dst_ip="203.0.113.3",
            protocol_number=17,
            dst_port=53,
            tcp_flags_raw=None,
            timestamp_us=1,
            packet_index=2,
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)
    event = _events_by_rule(result.events)["R003"]

    assert event.source_ip == "192.0.2.1"
    assert event.observed_count == 2
    assert set(event.evidence.destination_ips) == {
        "198.51.100.2",
        "203.0.113.3",
    }


def test_r003_repeated_destination_does_not_increase_unique_count() -> None:
    packets = [
        _packet(dst_ip="198.51.100.2", timestamp_us=0, packet_index=1),
        _packet(dst_ip="198.51.100.2", timestamp_us=1, packet_index=2),
        _packet(dst_ip="203.0.113.3", timestamp_us=2, packet_index=3),
    ]

    result = DetectionEngine(RUN_ID, config=_config(host_threshold=3)).detect(
        packets
    )

    assert not any(event.rule_id == "R003" for event in result.events)


def test_window_left_boundary_is_inclusive() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=10, packet_index=2, dst_port=443),
    ]

    result = DetectionEngine(
        RUN_ID,
        config=_config(window_us=10),
    ).detect(packets)

    assert any(event.rule_id == "R002" for event in result.events)


def test_expired_packet_is_removed_from_window() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=11, packet_index=2, dst_port=443),
    ]

    result = DetectionEngine(
        RUN_ID,
        config=_config(window_us=10),
    ).detect(packets)

    assert not any(event.rule_id == "R002" for event in result.events)


def test_detection_sorts_out_of_order_input() -> None:
    packets = [
        _packet(timestamp_us=2, packet_index=3, dst_port=443),
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=1, packet_index=2, dst_port=81),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)
    event = _events_by_rule(result.events)["R002"]

    assert event.evidence.packet_indices == [1, 2, 3]


def test_same_timestamp_is_processed_by_packet_index() -> None:
    packets = [
        _packet(timestamp_us=5, packet_index=3, dst_port=443),
        _packet(timestamp_us=5, packet_index=1, dst_port=80),
        _packet(timestamp_us=5, packet_index=2, dst_port=81),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)
    event = _events_by_rule(result.events)["R002"]

    assert event.evidence.packet_indices == [1, 2, 3]


def test_threshold_boundary_uses_greater_or_equal() -> None:
    packets = [
        _packet(timestamp_us=0, packet_index=1, dst_port=80),
        _packet(timestamp_us=1, packet_index=2, dst_port=81),
    ]

    result = DetectionEngine(
        RUN_ID,
        config=_config(port_threshold=2),
    ).detect(packets)

    assert _events_by_rule(result.events)["R002"].observed_count == 2


def test_malformed_packet_is_skipped_and_counted() -> None:
    result = DetectionEngine(RUN_ID, config=_config()).detect(
        [_packet(parse_status="malformed")]
    )

    assert result.events == []
    assert result.skipped_counts["R001:malformed"] == 1
    assert result.skipped_counts["R002:malformed"] == 1
    assert result.skipped_counts["R003:malformed"] == 1


def test_partial_packet_with_reliable_fields_can_trigger() -> None:
    packets = [
        _packet(
            timestamp_us=0,
            packet_index=1,
            dst_port=80,
            parse_status="partial",
        ),
        _packet(
            timestamp_us=1,
            packet_index=2,
            dst_port=81,
            parse_status="partial",
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)

    assert any(event.rule_id == "R002" for event in result.events)


def test_non_initial_fragment_does_not_enter_port_scan() -> None:
    packets = [
        _packet(
            timestamp_us=0,
            packet_index=1,
            dst_port=80,
            fragment_offset=10,
            parse_status="partial",
        ),
        _packet(
            timestamp_us=1,
            packet_index=2,
            dst_port=81,
            fragment_offset=10,
            parse_status="partial",
        ),
    ]

    result = DetectionEngine(RUN_ID, config=_config()).detect(packets)

    assert not any(event.rule_id == "R002" for event in result.events)
    assert result.skipped_counts["R002:non_initial_fragment"] == 2


def test_different_run_is_rejected() -> None:
    with pytest.raises(DetectionInputError):
        DetectionEngine(RUN_ID).detect(
            [_packet(run_id="other-run")]
        )


def test_detection_evidence_can_link_one_completed_flow() -> None:
    packet = _packet(timestamp_us=50, packet_index=1, dst_port=80)
    flow_summary = FlowSummary(
        flow_id="flow-1",
        run_id=RUN_ID,
        protocol="tcp",
        endpoint_a=EndpointSummary("192.0.2.1", 50000),
        endpoint_b=EndpointSummary("198.51.100.2", 80),
        packet_count=1,
        byte_count=100,
        a_to_b_packets=1,
        b_to_a_packets=0,
        a_to_b_bytes=100,
        b_to_a_bytes=0,
        first_seen_us=0,
        last_seen_us=100,
        duration_us=100,
        initiator_endpoint=None,
        initiator_basis="unknown",
        end_reason="input_exhausted",
    )

    result = DetectionEngine(
        RUN_ID,
        config=_config(syn_threshold=1, unique_sources=1),
    ).detect([packet], flow_summaries=[flow_summary])

    event = _events_by_rule(result.events)["R001"]
    assert event.evidence.flow_ids == ["flow-1"]
