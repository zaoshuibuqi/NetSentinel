"""End-to-end packet-to-flow traffic aggregation."""

from __future__ import annotations

from typing import Iterable

from core.flow_manager import (
    DEFAULT_MAX_ACTIVE_FLOWS,
    DEFAULT_MAX_COMPLETED_FLOWS,
    OTHER_IDLE_TIMEOUT_US,
    TCP_IDLE_TIMEOUT_US,
    UDP_IDLE_TIMEOUT_US,
    FlowManager,
)
from core.models import PacketObservation
from core.statistics import (
    DEFAULT_BUCKET_WIDTH_US,
    DEFAULT_TOP_N,
    FlowStatisticsSource,
    StatisticsInputError,
    TrafficStatistics,
    build_statistics,
)


def aggregate_traffic(
    observations: Iterable[PacketObservation],
    *,
    run_id: str,
    top_n: int = DEFAULT_TOP_N,
    bucket_width_us: int = DEFAULT_BUCKET_WIDTH_US,
    tcp_idle_timeout_us: int = TCP_IDLE_TIMEOUT_US,
    udp_idle_timeout_us: int = UDP_IDLE_TIMEOUT_US,
    other_idle_timeout_us: int = OTHER_IDLE_TIMEOUT_US,
    max_active_flows: int = DEFAULT_MAX_ACTIVE_FLOWS,
    max_completed_flows: int = DEFAULT_MAX_COMPLETED_FLOWS,
) -> TrafficStatistics:
    """Build one run's packet statistics and completed bidirectional flows."""

    packets = _materialize_unique_observations(observations, run_id)
    manager = FlowManager(
        run_id,
        tcp_idle_timeout_us=tcp_idle_timeout_us,
        udp_idle_timeout_us=udp_idle_timeout_us,
        other_idle_timeout_us=other_idle_timeout_us,
        max_active_flows=max_active_flows,
        max_completed_flows=max_completed_flows,
    )
    manager.process_packets(packets)
    manager.finish()

    return build_statistics(
        packets,
        FlowStatisticsSource.from_manager(manager),
        run_id=run_id,
        top_n=top_n,
        bucket_width_us=bucket_width_us,
    )


def _materialize_unique_observations(
    observations: Iterable[PacketObservation],
    run_id: str,
) -> list[PacketObservation]:
    if not isinstance(run_id, str) or not run_id.strip():
        raise StatisticsInputError("run_id must be a non-empty string")

    packets = list(observations)
    packet_indexes: set[int] = set()
    for packet in packets:
        if packet.run_id != run_id:
            raise StatisticsInputError(
                "Aggregation input contains a different run_id"
            )
        if packet.packet_index in packet_indexes:
            raise StatisticsInputError(
                f"Duplicate packet_index in aggregation input: "
                f"{packet.packet_index}"
            )
        packet_indexes.add(packet.packet_index)
    return packets
