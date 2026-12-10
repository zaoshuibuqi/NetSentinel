"""Bidirectional flow lifecycle management for normalized packet observations."""

from __future__ import annotations

from dataclasses import dataclass
import heapq
from types import MappingProxyType
from typing import Iterable, Mapping

from core.flow import (
    FlowEndpoint,
    FlowEndReason,
    FlowKey,
    FlowModelError,
    FlowRecord,
)
from core.models import PacketObservation


TCP_IDLE_TIMEOUT_US = 120_000_000
UDP_IDLE_TIMEOUT_US = 30_000_000
OTHER_IDLE_TIMEOUT_US = 120_000_000
DEFAULT_MAX_ACTIVE_FLOWS = 10_000
DEFAULT_MAX_COMPLETED_FLOWS = 100_000

_TimeoutEvent = tuple[int, int, str, int, FlowKey]


class FlowManagerError(ValueError):
    """Base class for flow manager input and state errors."""


class RunIsolationError(FlowManagerError):
    """Raised when observations from another analysis run are supplied."""


class OutOfOrderPacketError(FlowManagerError):
    """Raised when process_packet receives a timestamp ordering regression."""


class FlowManagerClosedError(FlowManagerError):
    """Raised when packets are submitted after end-of-input."""


class FlowCapacityError(FlowManagerError):
    """Raised when an active or completed flow limit would be exceeded."""

    def __init__(self, resource: str, current: int, capacity: int) -> None:
        self.resource = resource
        self.current = current
        self.capacity = capacity
        super().__init__(
            f"{resource} capacity exceeded: current={current}, capacity={capacity}"
        )


@dataclass(frozen=True, slots=True, order=True)
class _TimeoutEvent:
    deadline_us: int
    sequence: int
    flow_id: str
    version: int
    flow_key: FlowKey


class FlowManager:
    """Manage active and completed bidirectional flows for one analysis run."""

    def __init__(
        self,
        run_id: str,
        *,
        tcp_idle_timeout_us: int = TCP_IDLE_TIMEOUT_US,
        udp_idle_timeout_us: int = UDP_IDLE_TIMEOUT_US,
        other_idle_timeout_us: int = OTHER_IDLE_TIMEOUT_US,
        max_active_flows: int = DEFAULT_MAX_ACTIVE_FLOWS,
        max_completed_flows: int = DEFAULT_MAX_COMPLETED_FLOWS,
    ) -> None:
        if not isinstance(run_id, str) or not run_id.strip():
            raise FlowManagerError("run_id must be a non-empty string")
        self._validate_non_negative_int(
            tcp_idle_timeout_us,
            "tcp_idle_timeout_us",
        )
        self._validate_non_negative_int(
            udp_idle_timeout_us,
            "udp_idle_timeout_us",
        )
        self._validate_non_negative_int(
            other_idle_timeout_us,
            "other_idle_timeout_us",
        )
        self._validate_positive_int(max_active_flows, "max_active_flows")
        self._validate_positive_int(
            max_completed_flows,
            "max_completed_flows",
        )

        self.run_id = run_id
        self.tcp_idle_timeout_us = tcp_idle_timeout_us
        self.udp_idle_timeout_us = udp_idle_timeout_us
        self.other_idle_timeout_us = other_idle_timeout_us
        self.max_active_flows = max_active_flows
        self.max_completed_flows = max_completed_flows

        self._active_flows: dict[FlowKey, FlowRecord] = {}
        self._completed_flows: list[FlowRecord] = []
        self._timeout_heap: list[_TimeoutEvent] = []
        self._flow_versions: dict[FlowKey, int] = {}

        self._next_flow_sequence = 1
        self._next_heap_sequence = 1
        self._last_order: tuple[int, int] | None = None
        self._last_timestamp_us: int | None = None
        self._input_finished = False

        self._processed_packets = 0
        self._malformed_packets = 0
        self._unassigned_packets = 0
        self._unsupported_unassigned_packets = 0
        self._partial_unassigned_packets = 0

    @property
    def active_flows(self) -> Mapping[FlowKey, FlowRecord]:
        """Read-only live view of the active flow table."""

        return MappingProxyType(self._active_flows)

    @property
    def completed_flows(self) -> tuple[FlowRecord, ...]:
        return tuple(self._completed_flows)

    @property
    def active_flow_count(self) -> int:
        return len(self._active_flows)

    @property
    def completed_flow_count(self) -> int:
        return len(self._completed_flows)

    @property
    def processed_packets(self) -> int:
        return self._processed_packets

    @property
    def assigned_packets(self) -> int:
        return self._processed_packets - self._unassigned_packets

    @property
    def malformed_packets(self) -> int:
        return self._malformed_packets

    @property
    def unassigned_packets(self) -> int:
        return self._unassigned_packets

    @property
    def unsupported_unassigned_packets(self) -> int:
        return self._unsupported_unassigned_packets

    @property
    def partial_unassigned_packets(self) -> int:
        return self._partial_unassigned_packets

    def process_packet(self, packet: PacketObservation) -> FlowRecord | None:
        """Process one packet that is already in stable event-time order."""

        if self._input_finished:
            raise FlowManagerClosedError(
                "Cannot process packets after end-of-input"
            )
        self._validate_run(packet)

        order = (packet.timestamp_us, packet.packet_index)
        if self._last_order is not None and order < self._last_order:
            raise OutOfOrderPacketError(
                "Packet order regressed: "
                f"received {order}, previous {self._last_order}"
            )

        self._expire_flows(packet.timestamp_us)
        flow_key = self._build_flow_key(packet)
        if flow_key is None:
            self._record_unassigned(packet)
            self._processed_packets += 1
            self._last_order = order
            self._last_timestamp_us = packet.timestamp_us
            return None

        try:
            source_endpoint, destination_endpoint = _observation_endpoints(
                packet,
                flow_key,
            )
            direction = flow_key.direction_for(source_endpoint)
            expected_destination = (
                flow_key.endpoint_b
                if direction == "a_to_b"
                else flow_key.endpoint_a
            )
            if destination_endpoint != expected_destination:
                raise FlowManagerError(
                    "Destination endpoint does not match flow direction"
                )
        except (FlowModelError, FlowManagerError):
            self._record_unassigned(packet)
            self._processed_packets += 1
            self._last_order = order
            self._last_timestamp_us = packet.timestamp_us
            return None

        effective_bytes = _effective_bytes(packet)
        record = self._active_flows.get(flow_key)
        if record is None:
            if self.active_flow_count >= self.max_active_flows:
                raise FlowCapacityError(
                    "active_flows",
                    self.active_flow_count,
                    self.max_active_flows,
                )
            flow_id = self._allocate_flow_id()
            record = FlowRecord.start(
                flow_id=flow_id,
                key=flow_key,
                initial_direction=direction,
                observation=packet,
                effective_bytes=effective_bytes,
            )
            self._active_flows[flow_key] = record
            self._flow_versions[flow_key] = 1
            self._schedule_timeout(record, version=1)
        else:
            record.update_observation(packet, direction, effective_bytes)
            version = self._flow_versions[flow_key] + 1
            self._flow_versions[flow_key] = version
            self._schedule_timeout(record, version=version)

        self._processed_packets += 1
        self._last_order = order
        self._last_timestamp_us = packet.timestamp_us
        return record

    def process_packets(
        self,
        packets: Iterable[PacketObservation],
    ) -> None:
        """Stable-sort and process a finite batch of packet observations."""

        if self._input_finished:
            raise FlowManagerClosedError(
                "Cannot process packets after end-of-input"
            )
        ordered = list(packets)
        for packet in ordered:
            self._validate_run(packet)

        ordered.sort(key=lambda packet: (packet.timestamp_us, packet.packet_index))
        if ordered and self._last_order is not None:
            first_order = (ordered[0].timestamp_us, ordered[0].packet_index)
            if first_order < self._last_order:
                raise OutOfOrderPacketError(
                    "Batch begins before the last processed packet: "
                    f"received {first_order}, previous {self._last_order}"
                )

        for packet in ordered:
            self.process_packet(packet)

    def finish(self) -> tuple[FlowRecord, ...]:
        """Close all active flows at end-of-input and return newly closed flows."""

        if self._input_finished:
            return ()
        if not self._active_flows:
            self._input_finished = True
            self._timeout_heap.clear()
            return ()
        if (
            self.completed_flow_count + self.active_flow_count
            > self.max_completed_flows
        ):
            raise FlowCapacityError(
                "completed_flows",
                self.completed_flow_count + self.active_flow_count,
                self.max_completed_flows,
            )

        finished_at_us = self._last_timestamp_us
        if finished_at_us is None:
            raise FlowManagerError(
                "Cannot finish active flows without an observation time"
            )

        newly_completed: list[FlowRecord] = []
        for flow_key, record in list(self._active_flows.items()):
            record.finished_at_us = finished_at_us
            record.end_reason = "input_exhausted"
            del self._active_flows[flow_key]
            self._flow_versions.pop(flow_key, None)
            self._completed_flows.append(record)
            newly_completed.append(record)

        self._timeout_heap.clear()
        self._input_finished = True
        return tuple(newly_completed)

    def _build_flow_key(self, packet: PacketObservation) -> FlowKey | None:
        if packet.parse_status == "malformed":
            return None
        if packet.ip_version != 4:
            return None
        if (
            packet.src_ip is None
            or packet.dst_ip is None
            or packet.ip_protocol_number is None
        ):
            return None

        protocol_number = packet.ip_protocol_number
        if packet.parse_status == "unsupported":
            key_scope = "ip"
        elif protocol_number in (6, 17):
            if (packet.ipv4_fragment_offset or 0) > 0:
                key_scope = "ip"
            elif packet.src_port is not None and packet.dst_port is not None:
                key_scope = "transport"
            else:
                return None
        else:
            key_scope = "ip"

        ports = (
            (packet.src_port, packet.dst_port)
            if key_scope == "transport"
            else (None, None)
        )
        try:
            return FlowKey.from_endpoints(
                run_id=self.run_id,
                ip_version=packet.ip_version,
                protocol_number=protocol_number,
                source=FlowEndpoint(packet.src_ip, ports[0]),
                destination=FlowEndpoint(packet.dst_ip, ports[1]),
                key_scope=key_scope,
            )
        except FlowModelError:
            return None

    def _expire_flows(self, current_timestamp_us: int) -> None:
        while (
            self._timeout_heap
            and self._timeout_heap[0].deadline_us <= current_timestamp_us
        ):
            event = heapq.heappop(self._timeout_heap)
            record = self._active_flows.get(event.flow_key)
            if record is None:
                continue
            if record.flow_id != event.flow_id:
                continue
            if self._flow_versions.get(event.flow_key) != event.version:
                continue
            current_deadline = (
                record.last_seen_us + self._idle_timeout(record.key)
            )
            if current_deadline != event.deadline_us:
                continue

            try:
                self._close_flow(
                    record,
                    finished_at_us=event.deadline_us,
                    end_reason="idle_timeout",
                )
            except FlowCapacityError:
                heapq.heappush(self._timeout_heap, event)
                raise

    def _close_flow(
        self,
        record: FlowRecord,
        *,
        finished_at_us: int,
        end_reason: FlowEndReason,
    ) -> None:
        if self.completed_flow_count >= self.max_completed_flows:
            raise FlowCapacityError(
                "completed_flows",
                self.completed_flow_count,
                self.max_completed_flows,
            )

        record.finished_at_us = finished_at_us
        record.end_reason = end_reason
        del self._active_flows[record.key]
        self._flow_versions.pop(record.key, None)
        self._completed_flows.append(record)

    def _schedule_timeout(self, record: FlowRecord, *, version: int) -> None:
        deadline_us = record.last_seen_us + self._idle_timeout(record.key)
        event = _TimeoutEvent(
            deadline_us=deadline_us,
            sequence=self._next_heap_sequence,
            flow_id=record.flow_id,
            version=version,
            flow_key=record.key,
        )
        self._next_heap_sequence += 1
        heapq.heappush(self._timeout_heap, event)

    def _idle_timeout(self, flow_key: FlowKey) -> int:
        if flow_key.protocol_number == 6:
            return self.tcp_idle_timeout_us
        if flow_key.protocol_number == 17:
            return self.udp_idle_timeout_us
        return self.other_idle_timeout_us

    def _allocate_flow_id(self) -> str:
        sequence = self._next_flow_sequence
        self._next_flow_sequence += 1
        return f"{self.run_id}:{sequence:08d}"

    def _record_unassigned(self, packet: PacketObservation) -> None:
        self._unassigned_packets += 1
        if packet.parse_status == "malformed":
            self._malformed_packets += 1
        elif packet.parse_status == "unsupported":
            self._unsupported_unassigned_packets += 1
        elif packet.parse_status == "partial":
            self._partial_unassigned_packets += 1

    def _validate_run(self, packet: PacketObservation) -> None:
        if packet.run_id != self.run_id:
            raise RunIsolationError(
                "Observation run_id does not match FlowManager run_id: "
                f"{packet.run_id!r} != {self.run_id!r}"
            )

    @staticmethod
    def _validate_non_negative_int(value: int, name: str) -> None:
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            raise FlowManagerError(f"{name} must be a non-negative integer")

    @staticmethod
    def _validate_positive_int(value: int, name: str) -> None:
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value <= 0
        ):
            raise FlowManagerError(f"{name} must be a positive integer")


def _effective_bytes(packet: PacketObservation) -> int:
    return packet.wire_len if packet.wire_len is not None else packet.captured_len


def _observation_endpoints(
    packet: PacketObservation,
    flow_key: FlowKey,
) -> tuple[FlowEndpoint, FlowEndpoint]:
    if packet.src_ip is None or packet.dst_ip is None:
        raise FlowManagerError(
            "Assigned observations require source and destination IP addresses"
        )
    ports = (
        (packet.src_port, packet.dst_port)
        if flow_key.key_scope == "transport"
        else (None, None)
    )
    if flow_key.key_scope == "transport" and (
        ports[0] is None or ports[1] is None
    ):
        raise FlowManagerError(
            "Transport-scope observations require both ports"
        )
    return (
        FlowEndpoint(packet.src_ip, ports[0]),
        FlowEndpoint(packet.dst_ip, ports[1]),
    )
