"""Traffic statistics built from normalized packets and completed flows."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Iterable, Sequence

from core.flow import FlowEndpoint, FlowRecord
from core.models import PacketObservation

if TYPE_CHECKING:
    from core.flow_manager import FlowManager


DEFAULT_BUCKET_WIDTH_US = 60_000_000
DEFAULT_TOP_N = 10


class StatisticsInputError(ValueError):
    """Raised when packet and flow statistics inputs are inconsistent."""


@dataclass(frozen=True, slots=True)
class FlowStatisticsSource:
    """Flow-level values supplied by a completed FlowManager."""

    flow_records: tuple[FlowRecord, ...]
    processed_packets: int
    assigned_packets: int
    unassigned_packets: int
    malformed_packets: int
    unsupported_unassigned_packets: int
    partial_unassigned_packets: int

    def __post_init__(self) -> None:
        counters = (
            self.processed_packets,
            self.assigned_packets,
            self.unassigned_packets,
            self.malformed_packets,
            self.unsupported_unassigned_packets,
            self.partial_unassigned_packets,
        )
        if any(
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
            for value in counters
        ):
            raise StatisticsInputError(
                "Flow statistics counters must be non-negative integers"
            )
        if self.processed_packets != (
            self.assigned_packets + self.unassigned_packets
        ):
            raise StatisticsInputError(
                "Flow source packet counts do not add up"
            )
        if self.unsupported_unassigned_packets > self.unassigned_packets:
            raise StatisticsInputError(
                "Unsupported-unassigned count exceeds unassigned packets"
            )
        if self.partial_unassigned_packets > self.unassigned_packets:
            raise StatisticsInputError(
                "Partial-unassigned count exceeds unassigned packets"
            )
        if self.malformed_packets > self.unassigned_packets:
            raise StatisticsInputError(
                "Malformed count exceeds unassigned packets"
            )

    @classmethod
    def from_manager(cls, manager: FlowManager) -> FlowStatisticsSource:
        """Capture a completed manager without retaining the mutable manager."""

        if manager.active_flow_count != 0:
            raise StatisticsInputError(
                "FlowManager must be finished before statistics are built"
            )
        return cls(
            flow_records=manager.completed_flows,
            processed_packets=manager.processed_packets,
            assigned_packets=manager.assigned_packets,
            unassigned_packets=manager.unassigned_packets,
            malformed_packets=manager.malformed_packets,
            unsupported_unassigned_packets=(
                manager.unsupported_unassigned_packets
            ),
            partial_unassigned_packets=manager.partial_unassigned_packets,
        )


@dataclass(frozen=True, slots=True)
class EndpointSummary:
    ip: str
    port: int | None


@dataclass(frozen=True, slots=True)
class L3Statistics:
    ipv4_packets: int
    other_recognized_packets: int
    unknown_packets: int


@dataclass(frozen=True, slots=True)
class L4Statistics:
    tcp_packets: int
    udp_packets: int
    icmp_packets: int
    other_ip_protocol_packets: int
    unknown_packets: int


@dataclass(frozen=True, slots=True)
class L7Statistics:
    dns_packets: int
    other_packets: int
    unknown_packets: int
    dns_query_packets: int
    dns_response_packets: int
    unique_query_names: list[str] = field(default_factory=list)
    query_type_distribution: dict[int, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TimeBucket:
    bucket_start_us: int
    packet_count: int
    byte_count: int


@dataclass(frozen=True, slots=True)
class IpTraffic:
    ip: str
    packet_count: int
    participated_bytes: int
    sent_bytes: int
    received_bytes: int


@dataclass(frozen=True, slots=True)
class FlowSummary:
    flow_id: str
    run_id: str
    protocol: str
    endpoint_a: EndpointSummary
    endpoint_b: EndpointSummary
    packet_count: int
    byte_count: int
    a_to_b_packets: int
    b_to_a_packets: int
    a_to_b_bytes: int
    b_to_a_bytes: int
    first_seen_us: int
    last_seen_us: int
    duration_us: int
    initiator_endpoint: EndpointSummary | None
    initiator_basis: str
    end_reason: str | None


@dataclass(frozen=True, slots=True)
class GlobalStatistics:
    total_packets: int
    total_bytes: int
    captured_bytes: int
    wire_bytes: int
    wire_len_fallback_packets: int
    wire_len_fallback_bytes: int
    ipv4_packets: int
    ipv4_hosts: int
    total_flows: int
    bidirectional_flows: int
    unidirectional_flows: int
    malformed_packets: int
    partial_packets: int
    unsupported_packets: int
    unassigned_packets: int
    assigned_packets: int
    assigned_bytes: int
    unassigned_bytes: int


@dataclass(frozen=True, slots=True)
class TrafficStatistics:
    run_id: str
    global_stats: GlobalStatistics
    l3: L3Statistics
    l4: L4Statistics
    l7: L7Statistics
    time_trend: list[TimeBucket]
    top_ips: list[IpTraffic]
    top_ip_basis: str
    top_flows: list[FlowSummary]
    flow_summaries: list[FlowSummary]
    bucket_width_us: int
    top_n: int

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-compatible dictionary representation."""

        return asdict(self)


@dataclass(slots=True)
class _MutableIpTraffic:
    packet_count: int = 0
    participated_bytes: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0


def build_statistics(
    observations: Iterable[PacketObservation],
    flow_source: FlowStatisticsSource,
    *,
    run_id: str,
    top_n: int = DEFAULT_TOP_N,
    bucket_width_us: int = DEFAULT_BUCKET_WIDTH_US,
) -> TrafficStatistics:
    """Build packet-level, protocol, trend, and flow-level statistics."""

    _validate_limit(top_n, "top_n", allow_zero=True)
    _validate_limit(bucket_width_us, "bucket_width_us", allow_zero=False)
    packets = list(observations)
    _validate_packet_input(packets, flow_source, run_id)

    total_packets = len(packets)
    total_bytes = 0
    captured_bytes = 0
    wire_bytes = 0
    fallback_packets = 0
    fallback_bytes = 0
    ipv4_packets = 0
    malformed_packets = 0
    partial_packets = 0
    unsupported_packets = 0
    ipv4_hosts: set[str] = set()

    l3 = {"ipv4": 0, "other": 0, "unknown": 0}
    l4 = {
        "tcp": 0,
        "udp": 0,
        "icmp": 0,
        "other": 0,
        "unknown": 0,
    }
    dns_packets = 0
    dns_queries = 0
    dns_responses = 0
    query_names: set[str] = set()
    query_types: dict[int, int] = {}
    trend: dict[int, list[int]] = {}
    ip_traffic: dict[str, _MutableIpTraffic] = {}

    for packet in packets:
        effective_bytes = (
            packet.wire_len
            if packet.wire_len is not None
            else packet.captured_len
        )
        total_bytes += effective_bytes
        captured_bytes += packet.captured_len
        if packet.wire_len is not None:
            wire_bytes += packet.wire_len
        else:
            fallback_packets += 1
            fallback_bytes += effective_bytes

        if packet.parse_status == "malformed":
            malformed_packets += 1
        elif packet.parse_status == "partial":
            partial_packets += 1
        elif packet.parse_status == "unsupported":
            unsupported_packets += 1

        if packet.ip_version == 4:
            ipv4_packets += 1
            l3["ipv4"] += 1
        elif packet.ip_version is None:
            l3["unknown"] += 1
        else:
            l3["other"] += 1

        protocol_number = packet.ip_protocol_number
        if protocol_number == 6:
            l4["tcp"] += 1
        elif protocol_number == 17:
            l4["udp"] += 1
        elif protocol_number == 1:
            l4["icmp"] += 1
        elif protocol_number is None:
            l4["unknown"] += 1
        else:
            l4["other"] += 1

        if _is_dns_packet(packet):
            dns_packets += 1
            if packet.dns_is_response is False:
                dns_queries += 1
                if packet.dns_qname is not None:
                    query_names.add(_normalize_dns_name(packet.dns_qname))
                if packet.dns_qtype is not None:
                    query_types[packet.dns_qtype] = (
                        query_types.get(packet.dns_qtype, 0) + 1
                    )
            elif packet.dns_is_response is True:
                dns_responses += 1

        bucket_start = (
            packet.timestamp_us // bucket_width_us
        ) * bucket_width_us
        bucket = trend.setdefault(bucket_start, [0, 0])
        bucket[0] += 1
        bucket[1] += effective_bytes

        _add_ip_traffic(
            ip_traffic,
            packet,
            effective_bytes,
            ipv4_hosts,
        )

    flow_summaries = [
        _flow_summary(record)
        for record in sorted(
            flow_source.flow_records,
            key=lambda record: (record.first_seen_us, record.flow_id),
        )
    ]
    bidirectional_flows = sum(
        record.is_bidirectional for record in flow_source.flow_records
    )
    assigned_bytes = sum(
        record.byte_count for record in flow_source.flow_records
    )

    global_stats = GlobalStatistics(
        total_packets=total_packets,
        total_bytes=total_bytes,
        captured_bytes=captured_bytes,
        wire_bytes=wire_bytes,
        wire_len_fallback_packets=fallback_packets,
        wire_len_fallback_bytes=fallback_bytes,
        ipv4_packets=ipv4_packets,
        ipv4_hosts=len(ipv4_hosts),
        total_flows=len(flow_summaries),
        bidirectional_flows=bidirectional_flows,
        unidirectional_flows=len(flow_summaries) - bidirectional_flows,
        malformed_packets=malformed_packets,
        partial_packets=partial_packets,
        unsupported_packets=unsupported_packets,
        unassigned_packets=flow_source.unassigned_packets,
        assigned_packets=flow_source.assigned_packets,
        assigned_bytes=assigned_bytes,
        unassigned_bytes=total_bytes - assigned_bytes,
    )

    top_ips = [
        IpTraffic(
            ip=ip,
            packet_count=stats.packet_count,
            participated_bytes=stats.participated_bytes,
            sent_bytes=stats.sent_bytes,
            received_bytes=stats.received_bytes,
        )
        for ip, stats in sorted(
            ip_traffic.items(),
            key=lambda item: (
                -item[1].participated_bytes,
                -item[1].packet_count,
                item[0],
            ),
        )[:top_n]
    ]
    top_flows = sorted(
        flow_summaries,
        key=lambda summary: (
            -summary.byte_count,
            -summary.packet_count,
            summary.first_seen_us,
            summary.flow_id,
        ),
    )[:top_n]

    return TrafficStatistics(
        run_id=run_id,
        global_stats=global_stats,
        l3=L3Statistics(
            ipv4_packets=l3["ipv4"],
            other_recognized_packets=l3["other"],
            unknown_packets=l3["unknown"],
        ),
        l4=L4Statistics(
            tcp_packets=l4["tcp"],
            udp_packets=l4["udp"],
            icmp_packets=l4["icmp"],
            other_ip_protocol_packets=l4["other"],
            unknown_packets=l4["unknown"],
        ),
        l7=L7Statistics(
            dns_packets=dns_packets,
            other_packets=0,
            unknown_packets=total_packets - dns_packets,
            dns_query_packets=dns_queries,
            dns_response_packets=dns_responses,
            unique_query_names=sorted(query_names),
            query_type_distribution=dict(sorted(query_types.items())),
        ),
        time_trend=[
            TimeBucket(
                bucket_start_us=start,
                packet_count=values[0],
                byte_count=values[1],
            )
            for start, values in sorted(trend.items())
        ],
        top_ips=top_ips,
        top_ip_basis="endpoint_involvement",
        top_flows=top_flows,
        flow_summaries=flow_summaries,
        bucket_width_us=bucket_width_us,
        top_n=top_n,
    )


def _validate_packet_input(
    packets: Sequence[PacketObservation],
    flow_source: FlowStatisticsSource,
    run_id: str,
) -> None:
    if not isinstance(run_id, str) or not run_id.strip():
        raise StatisticsInputError("run_id must be a non-empty string")
    packet_indexes: set[int] = set()
    for packet in packets:
        if packet.run_id != run_id:
            raise StatisticsInputError(
                "Packet observations contain a different run_id"
            )
        if packet.packet_index in packet_indexes:
            raise StatisticsInputError(
                f"Duplicate packet_index in statistics input: "
                f"{packet.packet_index}"
            )
        packet_indexes.add(packet.packet_index)
    if len(packets) != flow_source.processed_packets:
        raise StatisticsInputError(
            "Packet count does not match FlowManager processed count"
        )

    flow_ids: set[str] = set()
    flow_packet_count = 0
    for record in flow_source.flow_records:
        if record.run_id != run_id:
            raise StatisticsInputError(
                "FlowRecord belongs to a different run_id"
            )
        if record.flow_id in flow_ids:
            raise StatisticsInputError(
                f"Duplicate flow_id in flow statistics: {record.flow_id}"
            )
        flow_ids.add(record.flow_id)
        if record.end_reason is None or record.finished_at_us is None:
            raise StatisticsInputError(
                "Statistics require completed FlowRecord instances"
            )
        flow_packet_count += record.packet_count
    if flow_packet_count != flow_source.assigned_packets:
        raise StatisticsInputError(
            "Flow packet totals do not match assigned packet count"
        )

    malformed_packets = sum(
        packet.parse_status == "malformed" for packet in packets
    )
    if malformed_packets != flow_source.malformed_packets:
        raise StatisticsInputError(
            "Malformed packet count does not match FlowManager count"
        )


def _add_ip_traffic(
    ip_traffic: dict[str, _MutableIpTraffic],
    packet: PacketObservation,
    effective_bytes: int,
    ipv4_hosts: set[str],
) -> None:
    endpoints: set[str] = set()
    if packet.src_ip is not None:
        endpoints.add(packet.src_ip)
    if packet.dst_ip is not None:
        endpoints.add(packet.dst_ip)
    if not endpoints or packet.ip_version != 4:
        return

    for ip in endpoints:
        ipv4_hosts.add(ip)
        stats = ip_traffic.setdefault(ip, _MutableIpTraffic())
        stats.packet_count += 1
        stats.participated_bytes += effective_bytes
    if packet.src_ip is not None:
        ip_traffic[packet.src_ip].sent_bytes += effective_bytes
    if packet.dst_ip is not None:
        ip_traffic[packet.dst_ip].received_bytes += effective_bytes


def _flow_summary(record: FlowRecord) -> FlowSummary:
    return FlowSummary(
        flow_id=record.flow_id,
        run_id=record.run_id,
        protocol=_protocol_name(record.key.protocol_number),
        endpoint_a=_endpoint_summary(record.key.endpoint_a),
        endpoint_b=_endpoint_summary(record.key.endpoint_b),
        packet_count=record.packet_count,
        byte_count=record.byte_count,
        a_to_b_packets=record.a_to_b_packets,
        b_to_a_packets=record.b_to_a_packets,
        a_to_b_bytes=record.a_to_b_bytes,
        b_to_a_bytes=record.b_to_a_bytes,
        first_seen_us=record.first_seen_us,
        last_seen_us=record.last_seen_us,
        duration_us=record.duration_us,
        initiator_endpoint=(
            _endpoint_summary(record.initiator_endpoint)
            if record.initiator_endpoint is not None
            else None
        ),
        initiator_basis=record.initiator_basis,
        end_reason=record.end_reason,
    )


def _endpoint_summary(endpoint: FlowEndpoint) -> EndpointSummary:
    return EndpointSummary(ip=endpoint.ip, port=endpoint.port)


def _protocol_name(protocol_number: int) -> str:
    if protocol_number == 6:
        return "tcp"
    if protocol_number == 17:
        return "udp"
    if protocol_number == 1:
        return "icmp"
    return f"ip:{protocol_number}"


def _is_dns_packet(packet: PacketObservation) -> bool:
    return any(
        value is not None
        for value in (
            packet.dns_id,
            packet.dns_is_response,
            packet.dns_qname,
            packet.dns_qtype,
        )
    )


def _normalize_dns_name(name: str) -> str:
    normalized = name.rstrip(".").casefold()
    return normalized or "."


def _validate_limit(value: int, name: str, *, allow_zero: bool) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < (0 if allow_zero else 1)
    ):
        qualifier = "non-negative" if allow_zero else "positive"
        raise StatisticsInputError(
            f"{name} must be a {qualifier} integer"
        )
