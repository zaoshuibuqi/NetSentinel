from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from core.flow import (
    FlowEndpoint,
    FlowEndpointMismatchError,
    FlowKey,
    FlowModelError,
    FlowRecord,
    IdenticalFlowEndpointsError,
    InvalidFlowEndpointError,
    InvalidFlowKeyError,
)
from core.models import PacketObservation


RUN_ID = "flow-run"


def _endpoint(ip: str, port: int | None) -> FlowEndpoint:
    return FlowEndpoint(ip=ip, port=port)


def _key(
    *,
    run_id: str = RUN_ID,
    protocol_number: int = 6,
    key_scope: str = "transport",
    source: FlowEndpoint | None = None,
    destination: FlowEndpoint | None = None,
) -> FlowKey:
    first = source or _endpoint("192.0.2.1", 50000)
    second = destination or _endpoint("198.51.100.2", 443)
    return FlowKey.from_endpoints(
        run_id=run_id,
        ip_version=4,
        protocol_number=protocol_number,
        source=first,
        destination=second,
        key_scope=key_scope,
    )


def _observation(
    *,
    src_ip: str = "192.0.2.1",
    dst_ip: str = "198.51.100.2",
    src_port: int | None = 50000,
    dst_port: int | None = 443,
    protocol_number: int = 6,
    timestamp_us: int = 100,
    packet_index: int = 1,
    captured_len: int = 80,
    wire_len: int | None = 100,
    parse_status: str = "success",
    tcp_flags_raw: int | None = None,
    ipv4_fragment_offset: int | None = 0,
    ipv4_more_fragments: bool | None = False,
    dns_is_response: bool | None = None,
    run_id: str = RUN_ID,
) -> PacketObservation:
    return PacketObservation(
        run_id=run_id,
        packet_index=packet_index,
        timestamp_us=timestamp_us,
        captured_len=captured_len,
        wire_len=wire_len,
        ip_version=4,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags_raw=tcp_flags_raw,
        ipv4_fragment_offset=ipv4_fragment_offset,
        ipv4_more_fragments=ipv4_more_fragments,
        dns_is_response=dns_is_response,
        parse_status=parse_status,
    )


def _start(
    key: FlowKey,
    observation: PacketObservation,
    *,
    flow_id: str = "flow-1",
) -> FlowRecord:
    source = _endpoint(
        observation.src_ip or "",
        observation.src_port if key.key_scope == "transport" else None,
    )
    direction = key.direction_for(source)
    effective_bytes = (
        observation.wire_len
        if observation.wire_len is not None
        else observation.captured_len
    )
    return FlowRecord.start(
        flow_id=flow_id,
        key=key,
        initial_direction=direction,
        observation=observation,
        effective_bytes=effective_bytes,
    )


def _update(record: FlowRecord, observation: PacketObservation) -> None:
    source = _endpoint(
        observation.src_ip or "",
        observation.src_port if record.key.key_scope == "transport" else None,
    )
    direction = record.key.direction_for(source)
    effective_bytes = (
        observation.wire_len
        if observation.wire_len is not None
        else observation.captured_len
    )
    record.update_observation(observation, direction, effective_bytes)


def test_ipv4_flow_endpoint_is_normalized_and_frozen() -> None:
    endpoint = FlowEndpoint(ip="192.0.2.1", port=443)

    assert endpoint.ip == "192.0.2.1"
    assert endpoint.port == 443
    assert endpoint.sort_key == (int.from_bytes(b"\xc0\x00\x02\x01", "big"), 443)
    with pytest.raises(FrozenInstanceError):
        endpoint.ip = "198.51.100.1"


@pytest.mark.parametrize(
    "invalid_ip",
    ["", "not-an-ip", "2001:db8::1", "192.0.2.999", None],
)
def test_invalid_ipv4_endpoint_is_rejected(invalid_ip: object) -> None:
    with pytest.raises(InvalidFlowEndpointError):
        FlowEndpoint(ip=invalid_ip, port=443)  # type: ignore[arg-type]


@pytest.mark.parametrize("invalid_port", [-1, 65536, "443", 1.5, True])
def test_invalid_flow_endpoint_port_is_rejected(invalid_port: object) -> None:
    with pytest.raises(InvalidFlowEndpointError):
        FlowEndpoint(ip="192.0.2.1", port=invalid_port)  # type: ignore[arg-type]


def test_none_flow_endpoint_port_is_allowed() -> None:
    endpoint = FlowEndpoint(ip="192.0.2.1", port=None)

    assert endpoint.port is None


def test_forward_and_reverse_packets_build_the_same_flow_key() -> None:
    client = _endpoint("192.0.2.1", 50000)
    server = _endpoint("198.51.100.2", 443)

    forward = _key(source=client, destination=server)
    reverse = _key(source=server, destination=client)

    assert forward == reverse
    assert forward.endpoint_a == client
    assert forward.endpoint_b == server


def test_different_run_ids_produce_different_flow_keys() -> None:
    first = _key(run_id="run-a")
    second = _key(run_id="run-b")

    assert first != second


def test_different_protocol_numbers_produce_different_flow_keys() -> None:
    tcp_key = _key(protocol_number=6)
    udp_key = _key(protocol_number=17)

    assert tcp_key != udp_key


def test_transport_and_ip_scope_produce_different_flow_keys() -> None:
    transport_key = _key()
    ip_key = _key(
        key_scope="ip",
        source=_endpoint("192.0.2.1", None),
        destination=_endpoint("198.51.100.2", None),
    )

    assert transport_key != ip_key
    assert transport_key.key_scope == "transport"
    assert ip_key.key_scope == "ip"


def test_a_to_b_direction_uses_source_endpoint() -> None:
    key = _key()

    assert key.direction_for(key.endpoint_a) == "a_to_b"


def test_b_to_a_direction_uses_source_endpoint() -> None:
    key = _key()

    assert key.direction_for(key.endpoint_b) == "b_to_a"


def test_unknown_source_endpoint_is_rejected() -> None:
    key = _key()

    with pytest.raises(FlowEndpointMismatchError):
        key.direction_for(_endpoint("203.0.113.10", 12345))


def test_update_rejects_observation_that_does_not_match_full_key() -> None:
    key = _key()
    record = _start(key, _observation())
    wrong_destination = _observation(
        dst_ip="203.0.113.50",
        packet_index=2,
    )
    wrong_protocol = _observation(
        protocol_number=17,
        packet_index=2,
    )

    with pytest.raises(FlowModelError):
        _update(record, wrong_destination)
    with pytest.raises(FlowModelError):
        _update(record, wrong_protocol)


def test_identical_endpoints_do_not_form_a_flow_key() -> None:
    endpoint = _endpoint("192.0.2.1", 50000)

    with pytest.raises(IdenticalFlowEndpointsError):
        _key(source=endpoint, destination=endpoint)


def test_direct_flow_key_requires_canonical_endpoint_order() -> None:
    lower = _endpoint("192.0.2.1", 443)
    higher = _endpoint("198.51.100.2", 50000)

    with pytest.raises(InvalidFlowKeyError):
        FlowKey(
            run_id=RUN_ID,
            ip_version=4,
            protocol_number=6,
            endpoint_a=higher,
            endpoint_b=lower,
            key_scope="transport",
        )


def test_transport_key_requires_two_ports_and_ip_key_forbids_ports() -> None:
    with pytest.raises(InvalidFlowKeyError):
        _key(
            source=_endpoint("192.0.2.1", None),
            destination=_endpoint("198.51.100.2", 443),
        )
    with pytest.raises(InvalidFlowKeyError):
        _key(
            key_scope="ip",
            source=_endpoint("192.0.2.1", 50),
            destination=_endpoint("198.51.100.2", None),
        )


def test_packet_count_is_derived_from_both_directions() -> None:
    key = _key()
    record = _start(key, _observation(packet_index=1))
    _update(
        record,
        _observation(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            packet_index=2,
        ),
    )

    assert record.a_to_b_packets == 1
    assert record.b_to_a_packets == 1
    assert record.packet_count == 2


def test_byte_count_uses_effective_bytes_for_both_directions() -> None:
    key = _key()
    record = _start(key, _observation(wire_len=120, captured_len=80))
    _update(
        record,
        _observation(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            wire_len=60,
            captured_len=40,
            packet_index=2,
        ),
    )

    assert record.a_to_b_bytes == 120
    assert record.b_to_a_bytes == 60
    assert record.byte_count == 180


def test_duration_uses_first_and_last_observation_timestamps() -> None:
    key = _key()
    record = _start(key, _observation(timestamp_us=1_000, packet_index=1))
    _update(
        record,
        _observation(timestamp_us=1_050, packet_index=2),
    )

    assert record.first_seen_us == 1_000
    assert record.last_seen_us == 1_050
    assert record.duration_us == 50


def test_one_way_flow_is_not_bidirectional() -> None:
    key = _key()
    record = _start(key, _observation())
    _update(record, _observation(packet_index=2))

    assert record.a_to_b_packets == 2
    assert record.b_to_a_packets == 0
    assert record.is_bidirectional is False


def test_reverse_traffic_makes_flow_bidirectional() -> None:
    key = _key()
    record = _start(key, _observation())
    _update(
        record,
        _observation(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            packet_index=2,
        ),
    )

    assert record.is_bidirectional is True


def test_wire_len_is_preferred_over_captured_len() -> None:
    key = _key()
    record = _start(key, _observation(wire_len=120, captured_len=70))

    assert record.byte_count == 120
    assert record.wire_len_fallback_packets == 0
    assert record.wire_len_fallback_bytes == 0


def test_missing_wire_len_falls_back_to_captured_len() -> None:
    key = _key()
    record = _start(key, _observation(wire_len=None, captured_len=72))

    assert record.byte_count == 72
    assert record.wire_len_fallback_packets == 1
    assert record.wire_len_fallback_bytes == 72


def test_tcp_syn_without_ack_records_initiator() -> None:
    key = _key()
    record = _start(key, _observation(tcp_flags_raw=0x02))

    assert record.tcp_syn_packets == 1
    assert record.initiator_endpoint == key.endpoint_a
    assert record.initiator_basis == "tcp_syn_no_ack"
    assert record.initial_direction == "a_to_b"


def test_tcp_syn_ack_is_not_initiator_evidence() -> None:
    key = _key()
    record = _start(key, _observation(tcp_flags_raw=0x12))

    assert record.tcp_syn_packets == 1
    assert record.initiator_endpoint is None
    assert record.initiator_basis == "unknown"


def test_conflicting_tcp_syn_evidence_clears_initiator() -> None:
    key = _key()
    record = _start(key, _observation(tcp_flags_raw=0x02))
    _update(
        record,
        _observation(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            tcp_flags_raw=0x02,
            packet_index=2,
        ),
    )

    assert record.tcp_syn_packets == 2
    assert record.initiator_endpoint is None
    assert record.initiator_basis == "tcp_syn_conflict"


def test_udp_does_not_infer_initiator() -> None:
    key = _key(protocol_number=17)
    observation = _observation(protocol_number=17, tcp_flags_raw=None)
    record = _start(key, observation)

    assert record.initial_direction == "a_to_b"
    assert record.initiator_endpoint is None
    assert record.initiator_basis == "unknown"


def test_fin_and_rst_only_increment_counters() -> None:
    key = _key()
    record = _start(key, _observation(tcp_flags_raw=0x05))

    assert record.tcp_fin_packets == 1
    assert record.tcp_rst_packets == 1
    assert record.end_reason is None
    assert record.finished_at_us is None


def test_partial_unsupported_and_fragment_counts_are_recorded() -> None:
    key = _key()
    record = _start(
        key,
        _observation(
            parse_status="partial",
            ipv4_more_fragments=True,
        ),
    )
    _update(
        record,
        _observation(
            parse_status="unsupported",
            ipv4_fragment_offset=3,
            ipv4_more_fragments=False,
            packet_index=2,
        ),
    )

    assert record.partial_packets == 1
    assert record.unsupported_packets == 1
    assert record.fragment_packets == 2


def test_dns_query_and_response_counts_are_recorded() -> None:
    key = _key(protocol_number=17)
    query = _observation(
        protocol_number=17,
        dns_is_response=False,
    )
    record = _start(key, query)
    _update(
        record,
        _observation(
            src_ip="198.51.100.2",
            dst_ip="192.0.2.1",
            src_port=443,
            dst_port=50000,
            protocol_number=17,
            dns_is_response=True,
            packet_index=2,
        ),
    )

    assert record.dns_query_packets == 1
    assert record.dns_response_packets == 1
