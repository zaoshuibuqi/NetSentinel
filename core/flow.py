"""Core bidirectional flow models and direction semantics."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import AddressValueError, IPv4Address
from typing import Literal

from core.models import PacketObservation


FlowDirection = Literal["a_to_b", "b_to_a"]
FlowKeyScope = Literal["transport", "ip"]
FlowEndReason = Literal["idle_timeout", "input_exhausted"]
InitiatorBasis = Literal[
    "unknown",
    "tcp_syn_no_ack",
    "tcp_syn_conflict",
]

TCP_FIN_FLAG = 0x01
TCP_SYN_FLAG = 0x02
TCP_RST_FLAG = 0x04
TCP_ACK_FLAG = 0x10


class FlowModelError(ValueError):
    """Base class for invalid flow model input."""


class InvalidFlowEndpointError(FlowModelError):
    """Raised when a flow endpoint cannot be normalized."""


class InvalidFlowKeyError(FlowModelError):
    """Raised when a flow key violates canonicalization rules."""


class IdenticalFlowEndpointsError(InvalidFlowKeyError):
    """Raised when both canonical endpoints are identical."""


class FlowEndpointMismatchError(FlowModelError):
    """Raised when an endpoint cannot be mapped to a flow key."""


class ClosedFlowRecordError(FlowModelError):
    """Raised when observations are added to an already closed flow."""


@dataclass(frozen=True, slots=True)
class FlowEndpoint:
    """One normalized IPv4 transport endpoint."""

    ip: str
    port: int | None

    def __post_init__(self) -> None:
        if not isinstance(self.ip, str):
            raise InvalidFlowEndpointError("Flow endpoint IP must be a string")
        try:
            normalized_ip = str(IPv4Address(self.ip))
        except AddressValueError as exc:
            raise InvalidFlowEndpointError(
                f"Invalid IPv4 flow endpoint: {self.ip!r}"
            ) from exc
        object.__setattr__(self, "ip", normalized_ip)

        if self.port is not None:
            if (
                not isinstance(self.port, int)
                or isinstance(self.port, bool)
                or not 0 <= self.port <= 65535
            ):
                raise InvalidFlowEndpointError(
                    f"Invalid flow endpoint port: {self.port!r}"
                )

    @property
    def sort_key(self) -> tuple[int, int]:
        """Return a stable total ordering key for canonical endpoint sorting."""

        port_order = -1 if self.port is None else self.port
        return int(IPv4Address(self.ip)), port_order


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Canonical, run-isolated bidirectional flow identity."""

    run_id: str
    ip_version: int
    protocol_number: int
    endpoint_a: FlowEndpoint
    endpoint_b: FlowEndpoint
    key_scope: FlowKeyScope

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise InvalidFlowKeyError("Flow key run_id must be a non-empty string")
        if (
            not isinstance(self.ip_version, int)
            or isinstance(self.ip_version, bool)
            or self.ip_version != 4
        ):
            raise InvalidFlowKeyError("V0.1 flow keys require ip_version=4")
        if (
            not isinstance(self.protocol_number, int)
            or isinstance(self.protocol_number, bool)
            or not 0 <= self.protocol_number <= 255
        ):
            raise InvalidFlowKeyError(
                f"Invalid IP protocol number: {self.protocol_number!r}"
            )
        if self.key_scope not in ("transport", "ip"):
            raise InvalidFlowKeyError(f"Invalid flow key scope: {self.key_scope!r}")
        if not isinstance(self.endpoint_a, FlowEndpoint) or not isinstance(
            self.endpoint_b, FlowEndpoint
        ):
            raise InvalidFlowKeyError("Flow key endpoints must be FlowEndpoint")
        if self.endpoint_a == self.endpoint_b:
            raise IdenticalFlowEndpointsError(
                "A flow key requires two distinct endpoints"
            )
        if self.endpoint_a.sort_key > self.endpoint_b.sort_key:
            raise InvalidFlowKeyError(
                "Flow key endpoint_a must not sort after endpoint_b"
            )

        ports = (self.endpoint_a.port, self.endpoint_b.port)
        if self.key_scope == "transport" and any(port is None for port in ports):
            raise InvalidFlowKeyError(
                "Transport flow keys require two valid ports"
            )
        if self.key_scope == "ip" and any(port is not None for port in ports):
            raise InvalidFlowKeyError("IP-only flow keys require ports to be None")

    @classmethod
    def from_endpoints(
        cls,
        *,
        run_id: str,
        ip_version: int,
        protocol_number: int,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        key_scope: FlowKeyScope,
    ) -> FlowKey:
        """Build a key from source/destination endpoints without manual sorting."""

        if source == destination:
            raise IdenticalFlowEndpointsError(
                "A flow key requires two distinct endpoints"
            )
        endpoint_a, endpoint_b = sorted(
            (source, destination),
            key=lambda endpoint: endpoint.sort_key,
        )
        return cls(
            run_id=run_id,
            ip_version=ip_version,
            protocol_number=protocol_number,
            endpoint_a=endpoint_a,
            endpoint_b=endpoint_b,
            key_scope=key_scope,
        )

    def direction_for(self, source: FlowEndpoint) -> FlowDirection:
        """Return direction using the original packet's source endpoint."""

        if source == self.endpoint_a:
            return "a_to_b"
        if source == self.endpoint_b:
            return "b_to_a"
        raise FlowEndpointMismatchError(
            f"Source endpoint {source!r} does not belong to this flow key"
        )


@dataclass(slots=True)
class FlowRecord:
    """Mutable aggregate for one flow instance within one analysis run."""

    flow_id: str
    run_id: str
    key: FlowKey
    first_seen_us: int
    last_seen_us: int
    first_packet_index: int
    last_packet_index: int
    initial_direction: FlowDirection
    finished_at_us: int | None = None
    end_reason: FlowEndReason | None = None
    initiator_endpoint: FlowEndpoint | None = None
    initiator_basis: InitiatorBasis = "unknown"
    a_to_b_packets: int = 0
    a_to_b_bytes: int = 0
    b_to_a_packets: int = 0
    b_to_a_bytes: int = 0
    wire_len_fallback_packets: int = 0
    wire_len_fallback_bytes: int = 0
    partial_packets: int = 0
    unsupported_packets: int = 0
    fragment_packets: int = 0
    tcp_syn_packets: int = 0
    tcp_fin_packets: int = 0
    tcp_rst_packets: int = 0
    dns_query_packets: int = 0
    dns_response_packets: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.flow_id, str) or not self.flow_id.strip():
            raise FlowModelError("flow_id must be a non-empty string")
        if self.run_id != self.key.run_id:
            raise FlowModelError("FlowRecord run_id must match FlowKey run_id")
        if self.initial_direction not in ("a_to_b", "b_to_a"):
            raise FlowModelError(
                f"Invalid initial flow direction: {self.initial_direction!r}"
            )
        if (
            self.first_seen_us,
            self.first_packet_index,
        ) > (
            self.last_seen_us,
            self.last_packet_index,
        ):
            raise FlowModelError(
                "First observation must not follow the last observation"
            )
        if (self.finished_at_us is None) != (self.end_reason is None):
            raise FlowModelError(
                "finished_at_us and end_reason must either both be set or both be None"
            )
        if self.end_reason not in (None, "idle_timeout", "input_exhausted"):
            raise FlowModelError(f"Invalid flow end reason: {self.end_reason!r}")
        if self.initiator_basis not in (
            "unknown",
            "tcp_syn_no_ack",
            "tcp_syn_conflict",
        ):
            raise FlowModelError(
                f"Invalid initiator basis: {self.initiator_basis!r}"
            )
        if self.initiator_endpoint not in (
            None,
            self.key.endpoint_a,
            self.key.endpoint_b,
        ):
            raise FlowModelError(
                "Initiator endpoint must belong to the flow key"
            )
        if self.initiator_basis == "tcp_syn_no_ack":
            if self.initiator_endpoint is None:
                raise FlowModelError(
                    "A known TCP initiator requires an initiator endpoint"
                )
        elif self.initiator_endpoint is not None:
            raise FlowModelError(
                "Unknown or conflicting initiator basis cannot name an endpoint"
            )

        counter_names = (
            "a_to_b_packets",
            "a_to_b_bytes",
            "b_to_a_packets",
            "b_to_a_bytes",
            "wire_len_fallback_packets",
            "wire_len_fallback_bytes",
            "partial_packets",
            "unsupported_packets",
            "fragment_packets",
            "tcp_syn_packets",
            "tcp_fin_packets",
            "tcp_rst_packets",
            "dns_query_packets",
            "dns_response_packets",
        )
        for name in counter_names:
            value = getattr(self, name)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
            ):
                raise FlowModelError(f"{name} must be a non-negative integer")

    @classmethod
    def start(
        cls,
        *,
        flow_id: str,
        key: FlowKey,
        initial_direction: FlowDirection,
        observation: PacketObservation,
        effective_bytes: int,
    ) -> FlowRecord:
        """Create a flow record and account for its first observation."""

        record = cls(
            flow_id=flow_id,
            run_id=key.run_id,
            key=key,
            first_seen_us=observation.timestamp_us,
            last_seen_us=observation.timestamp_us,
            first_packet_index=observation.packet_index,
            last_packet_index=observation.packet_index,
            initial_direction=initial_direction,
        )
        record.update_observation(
            observation,
            initial_direction,
            effective_bytes,
        )
        return record

    @property
    def packet_count(self) -> int:
        return self.a_to_b_packets + self.b_to_a_packets

    @property
    def byte_count(self) -> int:
        return self.a_to_b_bytes + self.b_to_a_bytes

    @property
    def duration_us(self) -> int:
        return self.last_seen_us - self.first_seen_us

    @property
    def is_bidirectional(self) -> bool:
        return self.a_to_b_packets > 0 and self.b_to_a_packets > 0

    def update_observation(
        self,
        observation: PacketObservation,
        direction: FlowDirection,
        effective_bytes: int,
    ) -> None:
        """Add one assigned packet observation to this flow instance."""

        if self.end_reason is not None:
            raise ClosedFlowRecordError(
                f"Flow {self.flow_id} is already closed"
            )
        if observation.run_id != self.run_id:
            raise FlowModelError(
                "Observation run_id does not match FlowRecord run_id"
            )
        if direction not in ("a_to_b", "b_to_a"):
            raise FlowModelError(f"Invalid flow direction: {direction!r}")
        if (
            not isinstance(effective_bytes, int)
            or isinstance(effective_bytes, bool)
            or effective_bytes < 0
        ):
            raise FlowModelError(
                "effective_bytes must be a non-negative integer"
            )

        expected_bytes = (
            observation.wire_len
            if observation.wire_len is not None
            else observation.captured_len
        )
        if effective_bytes != expected_bytes:
            raise FlowModelError(
                "effective_bytes does not match the observation byte rule"
            )

        if observation.ip_version != self.key.ip_version:
            raise FlowModelError(
                "Observation IP version does not match FlowKey"
            )
        if observation.ip_protocol_number != self.key.protocol_number:
            raise FlowModelError(
                "Observation protocol number does not match FlowKey"
            )

        source_endpoint, destination_endpoint = _observation_endpoints(
            observation,
            key_scope=self.key.key_scope,
        )
        expected_direction = self.key.direction_for(source_endpoint)
        if direction != expected_direction:
            raise FlowModelError(
                "Flow direction does not match the observation source endpoint"
            )
        expected_destination = (
            self.key.endpoint_b
            if direction == "a_to_b"
            else self.key.endpoint_a
        )
        if destination_endpoint != expected_destination:
            raise FlowModelError(
                "Observation destination endpoint does not match FlowKey"
            )

        order = (observation.timestamp_us, observation.packet_index)
        first_order = (self.first_seen_us, self.first_packet_index)
        last_order = (self.last_seen_us, self.last_packet_index)
        if order < first_order:
            self.first_seen_us = observation.timestamp_us
            self.first_packet_index = observation.packet_index
            self.initial_direction = direction
        if order > last_order:
            self.last_seen_us = observation.timestamp_us
            self.last_packet_index = observation.packet_index

        if direction == "a_to_b":
            self.a_to_b_packets += 1
            self.a_to_b_bytes += effective_bytes
        else:
            self.b_to_a_packets += 1
            self.b_to_a_bytes += effective_bytes

        if observation.wire_len is None:
            self.wire_len_fallback_packets += 1
            self.wire_len_fallback_bytes += effective_bytes
        if observation.parse_status == "partial":
            self.partial_packets += 1
        elif observation.parse_status == "unsupported":
            self.unsupported_packets += 1
        if (
            (observation.ipv4_fragment_offset or 0) > 0
            or observation.ipv4_more_fragments is True
        ):
            self.fragment_packets += 1

        flags = observation.tcp_flags_raw
        if flags is not None and self.key.protocol_number == 6:
            if flags & TCP_SYN_FLAG:
                self.tcp_syn_packets += 1
            if flags & TCP_FIN_FLAG:
                self.tcp_fin_packets += 1
            if flags & TCP_RST_FLAG:
                self.tcp_rst_packets += 1

            syn_without_ack = (
                self.key.protocol_number == 6
                and bool(flags & TCP_SYN_FLAG)
                and not bool(flags & TCP_ACK_FLAG)
            )
            if syn_without_ack:
                self._record_tcp_initiator(source_endpoint)

        if observation.dns_is_response is False:
            self.dns_query_packets += 1
        elif observation.dns_is_response is True:
            self.dns_response_packets += 1

    def _record_tcp_initiator(self, source: FlowEndpoint) -> None:
        if self.initiator_basis == "tcp_syn_conflict":
            return
        if self.initiator_basis == "unknown":
            self.initiator_endpoint = source
            self.initiator_basis = "tcp_syn_no_ack"
            return
        if self.initiator_endpoint != source:
            self.initiator_endpoint = None
            self.initiator_basis = "tcp_syn_conflict"


def _observation_endpoints(
    observation: PacketObservation,
    *,
    key_scope: FlowKeyScope,
) -> tuple[FlowEndpoint, FlowEndpoint]:
    if observation.src_ip is None or observation.dst_ip is None:
        raise FlowModelError(
            "Assigned observations require source and destination IP endpoints"
        )
    ports = (
        (observation.src_port, observation.dst_port)
        if key_scope == "transport"
        else (None, None)
    )
    if key_scope == "transport" and (
        ports[0] is None or ports[1] is None
    ):
        raise FlowModelError(
            "Transport-scope observations require source and destination ports"
        )
    return (
        FlowEndpoint(observation.src_ip, ports[0]),
        FlowEndpoint(observation.dst_ip, ports[1]),
    )
