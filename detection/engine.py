"""Configurable sliding-window detection for T08 rules R001-R003."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Iterable, Sequence

from core.models import PacketObservation
from core.statistics import EndpointSummary, FlowSummary
from detection.evidence import DEFAULT_EVIDENCE_LIMIT, DetectionEvidence
from detection.rules import DetectionConfig, Severity


TCP_SYN_FLAG = 0x02
TCP_ACK_FLAG = 0x10


class DetectionInputError(ValueError):
    """Raised when detection input cannot be processed consistently."""


@dataclass(slots=True)
class DetectionEvent:
    rule_id: str
    rule_name: str
    severity: Severity
    source_ip: str | None
    destination_ip: str | None
    protocol: str | None
    first_seen_us: int
    last_seen_us: int
    observed_count: int
    threshold: int
    description: str
    evidence: DetectionEvidence

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DetectionResult:
    run_id: str
    processed_packets: int
    events: list[DetectionEvent]
    skipped_counts: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _PacketFact:
    timestamp_us: int
    packet_index: int
    parse_status: str
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol_number: int | None
    tcp_flags_raw: int | None
    fragment_offset: int | None
    flow_id: str | None


@dataclass(slots=True)
class _SynState:
    items: deque[_PacketFact] = field(default_factory=deque)
    source_counts: Counter[str] = field(default_factory=Counter)
    event: DetectionEvent | None = None


@dataclass(slots=True)
class _PortState:
    items: deque[_PacketFact] = field(default_factory=deque)
    port_counts: Counter[int] = field(default_factory=Counter)
    event: DetectionEvent | None = None


@dataclass(slots=True)
class _HostState:
    items: deque[_PacketFact] = field(default_factory=deque)
    destination_counts: Counter[str] = field(default_factory=Counter)
    event: DetectionEvent | None = None


class DetectionEngine:
    """Run R001, R002, and R003 over one analysis run's observations."""

    def __init__(
        self,
        run_id: str,
        *,
        config: DetectionConfig | None = None,
        evidence_limit: int = DEFAULT_EVIDENCE_LIMIT,
    ) -> None:
        if not isinstance(run_id, str) or not run_id.strip():
            raise DetectionInputError("run_id must be a non-empty string")
        if evidence_limit <= 0:
            raise DetectionInputError("evidence_limit must be positive")
        self.run_id = run_id
        self.config = config or DetectionConfig()
        self.config.validate()
        self.evidence_limit = evidence_limit

    def detect(
        self,
        observations: Iterable[PacketObservation],
        *,
        flow_summaries: Sequence[FlowSummary] = (),
    ) -> DetectionResult:
        packets = _sorted_unique_packets(observations, self.run_id)
        flow_index = _FlowIndex(flow_summaries, self.run_id)
        facts = [
            _packet_fact(packet, flow_index.find(packet))
            for packet in packets
        ]
        skipped: Counter[str] = Counter()
        events = []
        events.extend(self._detect_syn_flood(facts, skipped))
        events.extend(self._detect_port_scan(facts, skipped))
        events.extend(self._detect_host_scan(facts, skipped))
        events.sort(
            key=lambda event: (
                event.rule_id,
                event.first_seen_us,
                event.last_seen_us,
                event.source_ip or "",
                event.destination_ip or "",
                event.protocol or "",
            )
        )
        return DetectionResult(
            run_id=self.run_id,
            processed_packets=len(facts),
            events=events,
            skipped_counts=dict(sorted(skipped.items())),
        )

    def _detect_syn_flood(
        self,
        facts: Sequence[_PacketFact],
        skipped: Counter[str],
    ) -> list[DetectionEvent]:
        config = self.config.r001
        states: dict[str, _SynState] = {}
        events: list[DetectionEvent] = []

        for fact in facts:
            skip_reason = _basic_skip_reason(fact, "R001")
            if skip_reason is not None:
                skipped[skip_reason] += 1
                continue
            if fact.protocol_number != 6:
                continue
            if fact.tcp_flags_raw is None:
                skipped["R001:missing_tcp_flags"] += 1
                continue
            flags = fact.tcp_flags_raw
            if not flags & TCP_SYN_FLAG or flags & TCP_ACK_FLAG:
                continue
            if fact.src_ip is None or fact.dst_ip is None:
                skipped["R001:missing_ip"] += 1
                continue

            state = states.setdefault(fact.dst_ip, _SynState())
            _prune_syn_state(state, fact.timestamp_us - config.window_us)
            state.items.append(fact)
            state.source_counts[fact.src_ip] += 1
            unique_sources = len(state.source_counts)
            qualifies = (
                len(state.items) >= config.syn_threshold
                and unique_sources >= config.unique_source_threshold
            )
            if not qualifies:
                state.event = None
                continue

            evidence = _build_evidence(
                state.items,
                matched_count=len(state.items),
                evidence_limit=self.evidence_limit,
                source_ips=state.source_counts.keys(),
                destination_ips=(fact.dst_ip,),
            )
            if state.event is None:
                state.event = DetectionEvent(
                    rule_id="R001",
                    rule_name="TCP SYN Flood Suspicion",
                    severity=config.severity,
                    source_ip=None,
                    destination_ip=fact.dst_ip,
                    protocol="tcp",
                    first_seen_us=state.items[0].timestamp_us,
                    last_seen_us=fact.timestamp_us,
                    observed_count=len(state.items),
                    threshold=config.syn_threshold,
                    description=(
                        f"{len(state.items)} TCP SYN packets from "
                        f"{unique_sources} unique sources toward "
                        f"{fact.dst_ip}"
                    ),
                    evidence=evidence,
                )
                events.append(state.event)
            else:
                state.event.last_seen_us = fact.timestamp_us
                state.event.observed_count = len(state.items)
                state.event.description = (
                    f"{len(state.items)} TCP SYN packets from "
                    f"{unique_sources} unique sources toward {fact.dst_ip}"
                )
                state.event.evidence = evidence
        return events

    def _detect_port_scan(
        self,
        facts: Sequence[_PacketFact],
        skipped: Counter[str],
    ) -> list[DetectionEvent]:
        config = self.config.r002
        states: dict[tuple[str, str, int], _PortState] = {}
        events: list[DetectionEvent] = []

        for fact in facts:
            skip_reason = _basic_skip_reason(fact, "R002")
            if skip_reason is not None:
                skipped[skip_reason] += 1
                continue
            if fact.protocol_number not in (6, 17):
                continue
            if fact.src_ip is None or fact.dst_ip is None:
                skipped["R002:missing_ip"] += 1
                continue
            if (fact.fragment_offset or 0) > 0:
                skipped["R002:non_initial_fragment"] += 1
                continue
            if fact.dst_port is None:
                skipped["R002:missing_destination_port"] += 1
                continue

            group = (fact.src_ip, fact.dst_ip, fact.protocol_number)
            state = states.setdefault(group, _PortState())
            _prune_port_state(state, fact.timestamp_us - config.window_us)
            state.items.append(fact)
            state.port_counts[fact.dst_port] += 1
            unique_ports = len(state.port_counts)
            if unique_ports < config.unique_port_threshold:
                state.event = None
                continue

            protocol = "tcp" if fact.protocol_number == 6 else "udp"
            evidence = _build_evidence(
                state.items,
                matched_count=unique_ports,
                evidence_limit=self.evidence_limit,
                source_ips=(fact.src_ip,),
                destination_ips=(fact.dst_ip,),
                destination_ports=state.port_counts.keys(),
            )
            description = (
                f"{unique_ports} unique {protocol.upper()} destination ports "
                f"from {fact.src_ip} toward {fact.dst_ip}"
            )
            if state.event is None:
                state.event = DetectionEvent(
                    rule_id="R002",
                    rule_name="Port Scan Suspicion",
                    severity=config.severity,
                    source_ip=fact.src_ip,
                    destination_ip=fact.dst_ip,
                    protocol=protocol,
                    first_seen_us=state.items[0].timestamp_us,
                    last_seen_us=fact.timestamp_us,
                    observed_count=unique_ports,
                    threshold=config.unique_port_threshold,
                    description=description,
                    evidence=evidence,
                )
                events.append(state.event)
            else:
                state.event.last_seen_us = fact.timestamp_us
                state.event.observed_count = unique_ports
                state.event.description = description
                state.event.evidence = evidence
        return events

    def _detect_host_scan(
        self,
        facts: Sequence[_PacketFact],
        skipped: Counter[str],
    ) -> list[DetectionEvent]:
        config = self.config.r003
        states: dict[str, _HostState] = {}
        events: list[DetectionEvent] = []

        for fact in facts:
            skip_reason = _basic_skip_reason(fact, "R003")
            if skip_reason is not None:
                skipped[skip_reason] += 1
                continue
            if fact.protocol_number not in (6, 17):
                continue
            if fact.src_ip is None or fact.dst_ip is None:
                skipped["R003:missing_ip"] += 1
                continue

            state = states.setdefault(fact.src_ip, _HostState())
            _prune_host_state(state, fact.timestamp_us - config.window_us)
            state.items.append(fact)
            state.destination_counts[fact.dst_ip] += 1
            unique_hosts = len(state.destination_counts)
            if unique_hosts < config.unique_host_threshold:
                state.event = None
                continue

            evidence = _build_evidence(
                state.items,
                matched_count=unique_hosts,
                evidence_limit=self.evidence_limit,
                source_ips=(fact.src_ip,),
                destination_ips=state.destination_counts.keys(),
            )
            description = (
                f"{unique_hosts} unique destination IPv4 hosts contacted "
                f"by {fact.src_ip} using TCP/UDP"
            )
            if state.event is None:
                state.event = DetectionEvent(
                    rule_id="R003",
                    rule_name="Host Scan Suspicion",
                    severity=config.severity,
                    source_ip=fact.src_ip,
                    destination_ip=None,
                    protocol=None,
                    first_seen_us=state.items[0].timestamp_us,
                    last_seen_us=fact.timestamp_us,
                    observed_count=unique_hosts,
                    threshold=config.unique_host_threshold,
                    description=description,
                    evidence=evidence,
                )
                events.append(state.event)
            else:
                state.event.last_seen_us = fact.timestamp_us
                state.event.observed_count = unique_hosts
                state.event.description = description
                state.event.evidence = evidence
        return events


class _FlowIndex:
    def __init__(
        self,
        summaries: Sequence[FlowSummary],
        run_id: str,
    ) -> None:
        self._flows: dict[
            tuple[str, tuple[tuple[str, int], ...]],
            list[FlowSummary],
        ] = {}
        for summary in summaries:
            if summary.run_id != run_id:
                raise DetectionInputError(
                    "FlowSummary belongs to a different run_id"
                )
            key = (
                summary.protocol,
                _endpoint_pair(
                    summary.endpoint_a.ip,
                    summary.endpoint_a.port,
                    summary.endpoint_b.ip,
                    summary.endpoint_b.port,
                ),
            )
            self._flows.setdefault(key, []).append(summary)

    def find(self, packet: PacketObservation) -> str | None:
        if (
            packet.src_ip is None
            or packet.dst_ip is None
            or packet.ip_protocol_number is None
        ):
            return None
        protocol = _protocol_name(packet.ip_protocol_number)
        use_ports = (
            packet.ip_protocol_number in (6, 17)
            and packet.src_port is not None
            and packet.dst_port is not None
            and (packet.ipv4_fragment_offset or 0) == 0
        )
        src_port = packet.src_port if use_ports else None
        dst_port = packet.dst_port if use_ports else None
        key = (
            protocol,
            _endpoint_pair(
                packet.src_ip,
                src_port,
                packet.dst_ip,
                dst_port,
            ),
        )
        candidates = [
            summary
            for summary in self._flows.get(key, ())
            if summary.first_seen_us
            <= packet.timestamp_us
            <= summary.last_seen_us
        ]
        return candidates[0].flow_id if len(candidates) == 1 else None


def _sorted_unique_packets(
    observations: Iterable[PacketObservation],
    run_id: str,
) -> list[PacketObservation]:
    packets = list(observations)
    indexes: set[int] = set()
    for packet in packets:
        if packet.run_id != run_id:
            raise DetectionInputError(
                "Detection input contains a different run_id"
            )
        if packet.packet_index in indexes:
            raise DetectionInputError(
                f"Duplicate packet_index in detection input: "
                f"{packet.packet_index}"
            )
        indexes.add(packet.packet_index)
    packets.sort(key=lambda packet: (packet.timestamp_us, packet.packet_index))
    return packets


def _packet_fact(
    packet: PacketObservation,
    flow_id: str | None,
) -> _PacketFact:
    return _PacketFact(
        timestamp_us=packet.timestamp_us,
        packet_index=packet.packet_index,
        parse_status=packet.parse_status,
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        protocol_number=packet.ip_protocol_number,
        tcp_flags_raw=packet.tcp_flags_raw,
        fragment_offset=packet.ipv4_fragment_offset,
        flow_id=flow_id,
    )


def _basic_skip_reason(fact: _PacketFact, rule_id: str) -> str | None:
    if fact.parse_status == "malformed":
        return f"{rule_id}:malformed"
    if fact.parse_status == "unsupported":
        return f"{rule_id}:unsupported"
    if fact.protocol_number is None:
        return f"{rule_id}:missing_protocol"
    return None


def _prune_syn_state(state: _SynState, left_boundary_us: int) -> None:
    while state.items and state.items[0].timestamp_us < left_boundary_us:
        removed = state.items.popleft()
        if removed.src_ip is not None:
            _decrement(state.source_counts, removed.src_ip)


def _prune_port_state(state: _PortState, left_boundary_us: int) -> None:
    while state.items and state.items[0].timestamp_us < left_boundary_us:
        removed = state.items.popleft()
        if removed.dst_port is not None:
            _decrement(state.port_counts, removed.dst_port)


def _prune_host_state(state: _HostState, left_boundary_us: int) -> None:
    while state.items and state.items[0].timestamp_us < left_boundary_us:
        removed = state.items.popleft()
        if removed.dst_ip is not None:
            _decrement(state.destination_counts, removed.dst_ip)


def _decrement(counter: Counter, key: object) -> None:
    counter[key] -= 1
    if counter[key] <= 0:
        del counter[key]


def _build_evidence(
    facts: Iterable[_PacketFact],
    *,
    matched_count: int,
    evidence_limit: int,
    source_ips: Iterable[str] = (),
    destination_ips: Iterable[str] = (),
    destination_ports: Iterable[int] = (),
) -> DetectionEvidence:
    packet_indices: list[int] = []
    flow_ids: list[str] = []
    fact_count = 0
    for fact in facts:
        fact_count += 1
        if len(packet_indices) < evidence_limit:
            packet_indices.append(fact.packet_index)
        if (
            fact.flow_id is not None
            and fact.flow_id not in flow_ids
            and len(flow_ids) < evidence_limit
        ):
            flow_ids.append(fact.flow_id)

    bounded_sources = list(source_ips)[:evidence_limit]
    bounded_destinations = list(destination_ips)[:evidence_limit]
    bounded_ports = list(destination_ports)[:evidence_limit]
    return DetectionEvidence(
        packet_indices=packet_indices,
        flow_ids=flow_ids,
        source_ips=bounded_sources,
        destination_ips=bounded_destinations,
        destination_ports=bounded_ports,
        matched_count=matched_count,
        saved_packet_count=len(packet_indices),
        truncated=(
            fact_count > len(packet_indices)
            or matched_count > evidence_limit
        ),
    )


def _protocol_name(protocol_number: int) -> str:
    if protocol_number == 6:
        return "tcp"
    if protocol_number == 17:
        return "udp"
    if protocol_number == 1:
        return "icmp"
    return f"ip:{protocol_number}"


def _endpoint_pair(
    ip_a: str,
    port_a: int | None,
    ip_b: str,
    port_b: int | None,
) -> tuple[tuple[str, int], ...]:
    endpoints = sorted(
        (
            (ip_a, -1 if port_a is None else port_a),
            (ip_b, -1 if port_b is None else port_b),
        )
    )
    return tuple(endpoints)
