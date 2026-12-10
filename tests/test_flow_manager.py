from __future__ import annotations

import pytest

from core.flow_manager import (
    FlowCapacityError,
    FlowManager,
    FlowManagerClosedError,
    OutOfOrderPacketError,
    RunIsolationError,
)
from core.models import PacketObservation


RUN_ID = "manager-run"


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
    tcp_flags_raw: int | None = None,
    fragment_offset: int | None = 0,
    more_fragments: bool | None = False,
) -> PacketObservation:
    return PacketObservation(
        run_id=run_id,
        packet_index=packet_index,
        timestamp_us=timestamp_us,
        captured_len=captured_len,
        wire_len=wire_len,
        ip_version=4 if src_ip is not None else None,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_protocol_number=protocol_number,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags_raw=tcp_flags_raw,
        ipv4_fragment_offset=fragment_offset,
        ipv4_more_fragments=more_fragments,
        parse_status=parse_status,
    )


def _reverse_tcp(
    *,
    timestamp_us: int = 0,
    packet_index: int = 2,
) -> PacketObservation:
    return _packet(
        src_ip="198.51.100.2",
        dst_ip="192.0.2.1",
        src_port=443,
        dst_port=50000,
        timestamp_us=timestamp_us,
        packet_index=packet_index,
    )


def _active_record(manager: FlowManager):
    return next(iter(manager.active_flows.values()))


def test_new_flow_is_created() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(_packet())

    assert record is not None
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0
    assert record.run_id == RUN_ID
    assert record.key.run_id == RUN_ID
    assert record.packet_count == 1
    assert record.byte_count == 100


def test_same_forward_packet_updates_existing_flow() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(packet_index=1))
    record = manager.process_packet(
        _packet(timestamp_us=1_000_000, packet_index=2)
    )

    assert record is not None
    assert manager.active_flow_count == 1
    assert record.a_to_b_packets == 2
    assert record.a_to_b_bytes == 200


def test_reverse_packet_enters_same_flow() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet())
    record = manager.process_packet(_reverse_tcp(timestamp_us=1))

    assert record is not None
    assert manager.active_flow_count == 1
    assert record.a_to_b_packets == 1
    assert record.b_to_a_packets == 1
    assert record.is_bidirectional is True


def test_different_tuple_creates_second_flow() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet())
    manager.process_packet(
        _packet(
            src_port=50001,
            packet_index=2,
        )
    )

    assert manager.active_flow_count == 2


def test_runs_are_strictly_isolated() -> None:
    first_manager = FlowManager("run-a")
    second_manager = FlowManager("run-b")

    first_manager.process_packet(_packet(run_id="run-a"))
    second_manager.process_packet(_packet(run_id="run-b"))

    assert first_manager.active_flow_count == 1
    assert second_manager.active_flow_count == 1
    assert next(iter(first_manager.active_flows)).run_id == "run-a"
    assert next(iter(second_manager.active_flows)).run_id == "run-b"

    with pytest.raises(RunIsolationError):
        first_manager.process_packet(
            _packet(run_id="run-b", packet_index=2)
        )


def test_tcp_updates_within_119_seconds() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(timestamp_us=0))
    record = manager.process_packet(
        _packet(timestamp_us=119_000_000, packet_index=2)
    )

    assert record is not None
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0
    assert record.packet_count == 2


def test_tcp_expires_at_exact_120_seconds() -> None:
    manager = FlowManager(RUN_ID)
    old_record = manager.process_packet(_packet(timestamp_us=0))
    new_record = manager.process_packet(
        _packet(timestamp_us=120_000_000, packet_index=2)
    )

    assert old_record is not None
    assert new_record is not None
    assert old_record is not new_record
    assert manager.completed_flow_count == 1
    assert manager.active_flow_count == 1
    completed = manager.completed_flows[0]
    assert completed.end_reason == "idle_timeout"
    assert completed.finished_at_us == 120_000_000


def test_same_key_after_timeout_creates_new_flow_id() -> None:
    manager = FlowManager(RUN_ID)
    old_record = manager.process_packet(_packet(timestamp_us=0))
    new_record = manager.process_packet(
        _packet(timestamp_us=120_000_000, packet_index=2)
    )

    assert old_record is not None
    assert new_record is not None
    assert old_record.flow_id != new_record.flow_id


def test_stale_timeout_node_does_not_close_updated_flow() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(timestamp_us=0))
    manager.process_packet(_packet(timestamp_us=100_000_000, packet_index=2))
    record = manager.process_packet(
        _packet(timestamp_us=200_000_000, packet_index=3)
    )

    assert record is not None
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0
    assert record.packet_count == 3


def test_multiple_flows_expire_by_deadline() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            timestamp_us=0,
            packet_index=1,
        )
    )
    manager.process_packet(
        _packet(
            protocol_number=1,
            src_port=None,
            dst_port=None,
            timestamp_us=0,
            packet_index=2,
        )
    )
    manager.process_packet(
        _packet(
            src_port=50100,
            timestamp_us=30_000_000,
            packet_index=3,
        )
    )

    assert manager.completed_flow_count == 1
    assert manager.completed_flows[0].key.protocol_number == 17
    assert manager.active_flow_count == 2


def test_udp_updates_within_29_seconds() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            timestamp_us=0,
        )
    )
    record = manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            timestamp_us=29_000_000,
            packet_index=2,
        )
    )

    assert record is not None
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0


def test_udp_expires_at_exact_30_seconds() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            timestamp_us=0,
        )
    )
    manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            timestamp_us=30_000_000,
            packet_index=2,
        )
    )

    assert manager.completed_flow_count == 1
    assert manager.completed_flows[0].finished_at_us == 30_000_000


def test_icmp_uses_ip_scope_and_120_second_timeout() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(
        _packet(
            protocol_number=1,
            src_port=None,
            dst_port=None,
            timestamp_us=0,
        )
    )
    manager.process_packet(
        _packet(
            protocol_number=1,
            src_port=None,
            dst_port=None,
            timestamp_us=119_000_000,
            packet_index=2,
        )
    )
    manager.process_packet(
        _packet(
            protocol_number=1,
            src_port=None,
            dst_port=None,
            timestamp_us=239_000_000,
            packet_index=3,
        )
    )

    assert manager.completed_flow_count == 1
    assert manager.completed_flows[0].key.key_scope == "ip"
    assert manager.active_flow_count == 1


def test_unknown_protocols_use_independent_ip_only_keys() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(
        _packet(
            protocol_number=132,
            src_port=None,
            dst_port=None,
            parse_status="unsupported",
        )
    )
    manager.process_packet(
        _packet(
            protocol_number=47,
            src_port=None,
            dst_port=None,
            parse_status="unsupported",
            packet_index=2,
        )
    )

    keys = list(manager.active_flows)
    assert manager.active_flow_count == 2
    assert {key.protocol_number for key in keys} == {47, 132}
    assert all(key.key_scope == "ip" for key in keys)


def test_process_packets_stably_sorts_out_of_order_input() -> None:
    manager = FlowManager(RUN_ID)
    packets = [
        _reverse_tcp(timestamp_us=200, packet_index=2),
        _packet(timestamp_us=100, packet_index=1),
    ]

    manager.process_packets(packets)

    record = _active_record(manager)
    assert record.first_seen_us == 100
    assert record.last_seen_us == 200
    assert record.initial_direction == "a_to_b"


def test_same_timestamp_is_ordered_by_packet_index() -> None:
    manager = FlowManager(RUN_ID)
    packets = [
        _reverse_tcp(timestamp_us=100, packet_index=3),
        _packet(timestamp_us=100, packet_index=1),
    ]

    manager.process_packets(packets)

    record = _active_record(manager)
    assert record.first_packet_index == 1
    assert record.last_packet_index == 3
    assert record.initial_direction == "a_to_b"


def test_process_packet_rejects_time_regression() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(timestamp_us=200, packet_index=2))

    with pytest.raises(OutOfOrderPacketError):
        manager.process_packet(_packet(timestamp_us=100, packet_index=1))


def test_finish_closes_all_active_flows_at_last_observation() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(timestamp_us=10, packet_index=1))
    manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=54000,
            dst_port=53,
            timestamp_us=20,
            packet_index=2,
        )
    )

    completed = manager.finish()

    assert len(completed) == 2
    assert manager.active_flow_count == 0
    assert manager.completed_flow_count == 2
    assert all(record.finished_at_us == 20 for record in completed)
    assert all(record.end_reason == "input_exhausted" for record in completed)


def test_repeated_finish_is_idempotent() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet())
    assert len(manager.finish()) == 1
    assert manager.finish() == ()
    assert manager.completed_flow_count == 1

    with pytest.raises(FlowManagerClosedError):
        manager.process_packet(_packet(packet_index=2))


def test_active_flow_capacity_is_enforced() -> None:
    manager = FlowManager(RUN_ID, max_active_flows=1)
    manager.process_packet(_packet())

    with pytest.raises(FlowCapacityError) as error:
        manager.process_packet(_packet(src_port=50001, packet_index=2))

    assert error.value.resource == "active_flows"
    assert error.value.current == 1
    assert error.value.capacity == 1
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0


def test_completed_flow_capacity_is_enforced_without_partial_close() -> None:
    manager = FlowManager(
        RUN_ID,
        max_active_flows=10,
        max_completed_flows=1,
    )
    manager.process_packet(_packet(timestamp_us=0))
    manager.process_packet(_packet(timestamp_us=120_000_000, packet_index=2))

    with pytest.raises(FlowCapacityError) as error:
        manager.process_packet(
            _packet(timestamp_us=240_000_000, packet_index=3)
        )

    assert error.value.resource == "completed_flows"
    assert error.value.current == 1
    assert error.value.capacity == 1
    assert manager.completed_flow_count == 1
    assert manager.active_flow_count == 1


def test_flow_ids_are_unique_across_timeout_instances() -> None:
    manager = FlowManager(RUN_ID)
    manager.process_packet(_packet(timestamp_us=0, packet_index=1))
    manager.process_packet(
        _packet(timestamp_us=120_000_000, packet_index=2)
    )
    manager.process_packet(
        _packet(timestamp_us=240_000_000, packet_index=3)
    )
    final = manager.finish()

    records = manager.completed_flows
    flow_ids = [record.flow_id for record in records]
    assert len(flow_ids) == 3
    assert len(set(flow_ids)) == 3
    assert final[0].flow_id == flow_ids[-1]


def test_malformed_packet_is_excluded_and_counted() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(_packet(parse_status="malformed"))

    assert record is None
    assert manager.active_flow_count == 0
    assert manager.processed_packets == 1
    assert manager.unassigned_packets == 1
    assert manager.malformed_packets == 1
    assert manager.assigned_packets == 0


def test_partial_packet_without_reliable_key_is_unassigned() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(
        _packet(
            src_port=None,
            parse_status="partial",
        )
    )

    assert record is None
    assert manager.active_flow_count == 0
    assert manager.unassigned_packets == 1
    assert manager.partial_unassigned_packets == 1


def test_unsupported_packet_without_ip_is_unassigned() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(
        _packet(
            src_ip=None,
            dst_ip=None,
            src_port=None,
            dst_port=None,
            protocol_number=132,
            parse_status="unsupported",
        )
    )

    assert record is None
    assert manager.active_flow_count == 0
    assert manager.unassigned_packets == 1
    assert manager.unsupported_unassigned_packets == 1


def test_partial_packet_with_reliable_key_enters_flow() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(_packet(parse_status="partial"))

    assert record is not None
    assert manager.active_flow_count == 1
    assert manager.partial_unassigned_packets == 0
    assert record.partial_packets == 1


def test_non_initial_fragment_uses_ip_only_scope() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            fragment_offset=10,
            more_fragments=True,
            parse_status="partial",
        )
    )

    assert record is not None
    assert record.key.key_scope == "ip"
    assert record.key.endpoint_a.port is None
    assert record.key.endpoint_b.port is None
    assert record.fragment_packets == 1


def test_first_fragment_with_reliable_ports_uses_transport_scope() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(
        _packet(
            protocol_number=17,
            src_port=53000,
            dst_port=53,
            fragment_offset=0,
            more_fragments=True,
            parse_status="partial",
        )
    )

    assert record is not None
    assert record.key.key_scope == "transport"
    assert record.key.endpoint_a.port is not None
    assert record.key.endpoint_b.port is not None
    assert record.fragment_packets == 1


def test_tcp_fin_and_rst_do_not_close_flow() -> None:
    manager = FlowManager(RUN_ID)

    record = manager.process_packet(_packet(tcp_flags_raw=0x05))

    assert record is not None
    assert record.tcp_fin_packets == 1
    assert record.tcp_rst_packets == 1
    assert record.end_reason is None
    assert manager.active_flow_count == 1
    assert manager.completed_flow_count == 0


def test_empty_input_finish_is_safe() -> None:
    manager = FlowManager(RUN_ID)

    assert manager.finish() == ()
    assert manager.finish() == ()
    assert manager.active_flow_count == 0
    assert manager.completed_flow_count == 0
