"""Normalize captured Ethernet/IPv4 traffic into ``PacketObservation`` objects."""

from __future__ import annotations

from ipaddress import IPv4Address
from types import MappingProxyType
from typing import Iterable, Iterator, Mapping

from core.models import PacketObservation, ParseStatus
from ingestion.pcap_reader import CapturedPacket, LINKTYPE_ETHERNET


ETHERTYPE_IPV4 = 0x0800
ETHERNET_HEADER_LEN = 14
IP_PROTOCOL_ICMP = 1
IP_PROTOCOL_TCP = 6
IP_PROTOCOL_UDP = 17

_IP_PROTOCOL_NAMES: Mapping[int, str] = MappingProxyType(
    {
        IP_PROTOCOL_ICMP: "icmp",
        IP_PROTOCOL_TCP: "tcp",
        IP_PROTOCOL_UDP: "udp",
    }
)
_STATUS_PRIORITY: Mapping[ParseStatus, int] = MappingProxyType(
    {
        "success": 0,
        "partial": 1,
        "unsupported": 2,
        "malformed": 3,
    }
)
_TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


def parse_packet(captured: CapturedPacket, run_id: str) -> PacketObservation:
    """Convert one captured record into a normalized packet observation."""

    observation = PacketObservation(
        run_id=run_id,
        packet_index=captured.packet_index,
        timestamp_us=captured.timestamp_us,
        timestamp_ns=captured.timestamp_ns,
        timestamp_precision=captured.timestamp_precision,
        captured_len=captured.captured_len,
        wire_len=captured.wire_len,
        link_type=captured.link_type,
        parse_status="success",
    )

    if len(captured.data) != captured.captured_len:
        _mark(
            observation,
            "malformed",
            "capture_length_mismatch",
        )
    if captured.wire_len > captured.captured_len:
        _mark(
            observation,
            "partial",
            "captured_data_truncated",
        )
    if captured.wire_len < captured.captured_len:
        _mark(
            observation,
            "malformed",
            "wire_length_smaller_than_captured_length",
        )

    if captured.link_type != LINKTYPE_ETHERNET:
        observation.protocol = "unknown"
        _mark(
            observation,
            "unsupported",
            f"unsupported_link_type:{captured.link_type}",
        )
        return observation

    try:
        _parse_ethernet(observation, captured.data)
    except Exception as exc:  # Defensive boundary for untrusted packet bytes.
        _mark(
            observation,
            "malformed",
            f"unexpected_parse_error:{type(exc).__name__}",
        )

    return observation


def parse_capture(
    packets: Iterable[CapturedPacket],
    run_id: str,
) -> Iterator[PacketObservation]:
    """Lazily normalize a sequence of captured packets."""

    for captured in packets:
        yield parse_packet(captured, run_id)


def _parse_ethernet(observation: PacketObservation, frame: bytes) -> None:
    if not _require(
        observation,
        len(frame),
        ETHERNET_HEADER_LEN,
        "ethernet_header",
    ):
        return

    observation.dst_mac = _format_mac(frame[0:6])
    observation.src_mac = _format_mac(frame[6:12])
    observation.eth_type = int.from_bytes(frame[12:14], "big")

    if observation.eth_type != ETHERTYPE_IPV4:
        observation.protocol = "unknown"
        _mark(
            observation,
            "unsupported",
            f"unsupported_ethertype:0x{observation.eth_type:04x}",
        )
        return

    _parse_ipv4(observation, frame[ETHERNET_HEADER_LEN:])


def _parse_ipv4(observation: PacketObservation, packet: bytes) -> None:
    if not _require(observation, len(packet), 1, "ipv4_header"):
        return

    observation.ip_version = packet[0] >> 4
    header_len = (packet[0] & 0x0F) * 4

    if observation.ip_version != 4:
        _mark(
            observation,
            "malformed",
            f"unexpected_ip_version:{observation.ip_version}",
        )
        return

    if len(packet) >= 10:
        observation.ip_protocol_number = packet[9]
        observation.protocol = _IP_PROTOCOL_NAMES.get(
            observation.ip_protocol_number, "unknown"
        )

    if not _require(observation, len(packet), 20, "ipv4_header"):
        return

    observation.ip_total_len = int.from_bytes(packet[2:4], "big")
    observation.src_ip = str(IPv4Address(packet[12:16]))
    observation.dst_ip = str(IPv4Address(packet[16:20]))
    fragment_field = int.from_bytes(packet[6:8], "big")
    observation.ipv4_fragment_offset = fragment_field & 0x1FFF
    observation.ipv4_more_fragments = bool(fragment_field & 0x2000)
    is_fragmented = bool(
        observation.ipv4_fragment_offset or observation.ipv4_more_fragments
    )

    if header_len < 20:
        _mark(observation, "malformed", "invalid_ipv4_header_length")
        return
    if observation.ip_total_len < header_len:
        _mark(observation, "malformed", "invalid_ipv4_total_length")
        return
    if header_len > len(packet):
        _require(observation, len(packet), header_len, "ipv4_header")
        return

    if is_fragmented:
        _mark(observation, "partial", "ipv4_fragmented")

    expected_payload_len = observation.ip_total_len - header_len
    wire_ip_capacity = (
        observation.wire_len - ETHERNET_HEADER_LEN
        if observation.wire_len is not None
        else None
    )
    if (
        wire_ip_capacity is not None
        and observation.ip_total_len > wire_ip_capacity
    ):
        _mark(
            observation,
            "malformed",
            "ipv4_total_length_exceeds_wire_length",
        )
    elif expected_payload_len > len(packet) - header_len:
        if _is_capture_truncated(observation):
            _mark(observation, "partial", "truncated_ipv4_payload")
        else:
            _mark(observation, "malformed", "invalid_ipv4_payload_length")

    protocol_number = observation.ip_protocol_number
    if protocol_number not in _IP_PROTOCOL_NAMES:
        _mark(
            observation,
            "unsupported",
            f"unsupported_ip_protocol:{protocol_number}",
        )
        return

    if observation.ipv4_fragment_offset:
        # A non-initial fragment does not contain a reliable transport header.
        return

    payload_end = min(observation.ip_total_len, len(packet))
    transport = packet[header_len:payload_end]

    if protocol_number == IP_PROTOCOL_TCP:
        _parse_tcp(
            observation,
            transport,
            expected_payload_len,
            fragmented=is_fragmented,
        )
    elif protocol_number == IP_PROTOCOL_UDP:
        _parse_udp(
            observation,
            transport,
            expected_payload_len,
            fragmented=is_fragmented,
        )
    elif protocol_number == IP_PROTOCOL_ICMP:
        _parse_icmp(
            observation,
            transport,
            fragmented=is_fragmented,
        )


def _parse_tcp(
    observation: PacketObservation,
    transport: bytes,
    expected_payload_len: int,
    *,
    fragmented: bool,
) -> None:
    if len(transport) >= 4:
        observation.src_port = int.from_bytes(transport[0:2], "big")
        observation.dst_port = int.from_bytes(transport[2:4], "big")

    if not _require(
        observation,
        len(transport),
        20,
        "tcp_header",
        incomplete_due_to_fragmentation=fragmented,
    ):
        return

    data_offset = (transport[12] >> 4) * 4
    observation.tcp_flags_raw = ((transport[12] & 0x01) << 8) | transport[13]
    observation.tcp_flags = _format_tcp_flags(observation.tcp_flags_raw)

    if data_offset < 20:
        _mark(observation, "malformed", "invalid_tcp_header_length")
        return
    if data_offset > expected_payload_len:
        if fragmented:
            _mark(observation, "partial", "truncated_tcp_header")
        else:
            _mark(observation, "malformed", "invalid_tcp_header_length")
        return
    if data_offset > len(transport):
        if _is_capture_truncated(observation):
            _mark(observation, "partial", "truncated_tcp_header")
        else:
            _mark(
                observation,
                "malformed",
                "tcp_header_exceeds_ip_payload",
            )
        return


def _parse_udp(
    observation: PacketObservation,
    transport: bytes,
    expected_payload_len: int,
    *,
    fragmented: bool,
) -> None:
    if len(transport) >= 4:
        observation.src_port = int.from_bytes(transport[0:2], "big")
        observation.dst_port = int.from_bytes(transport[2:4], "big")

    if not _require(
        observation,
        len(transport),
        8,
        "udp_header",
        incomplete_due_to_fragmentation=fragmented,
    ):
        return

    udp_len = int.from_bytes(transport[4:6], "big")
    if udp_len < 8:
        _mark(observation, "malformed", "invalid_udp_length")
        return

    declared_payload_len = udp_len - 8
    payload = transport[8 : min(udp_len, len(transport))]
    payload_truncated = declared_payload_len > len(payload)

    if not fragmented:
        if udp_len > expected_payload_len:
            _mark(
                observation,
                "malformed",
                "udp_length_exceeds_ip_payload",
            )
            return
        if udp_len < expected_payload_len:
            _mark(
                observation,
                "malformed",
                "udp_length_mismatch",
            )

    if payload_truncated:
        if _is_capture_truncated(observation):
            _mark(observation, "partial", "truncated_udp_payload")
        elif fragmented:
            _mark(observation, "partial", "truncated_udp_payload")
        else:
            _mark(observation, "malformed", "invalid_udp_length")

    if 53 in (observation.src_port, observation.dst_port):
        _parse_dns(observation, payload, payload_truncated)


def _parse_icmp(
    observation: PacketObservation,
    transport: bytes,
    *,
    fragmented: bool,
) -> None:
    if len(transport) >= 1:
        observation.icmp_type = transport[0]
    if len(transport) >= 2:
        observation.icmp_code = transport[1]

    _require(
        observation,
        len(transport),
        8,
        "icmp_header",
        incomplete_due_to_fragmentation=fragmented,
    )


def _parse_dns(
    observation: PacketObservation,
    payload: bytes,
    payload_truncated: bool,
) -> None:
    if len(payload) >= 2:
        observation.dns_id = int.from_bytes(payload[0:2], "big")
    if len(payload) >= 4:
        observation.dns_is_response = bool(
            int.from_bytes(payload[2:4], "big") & 0x8000
        )
    if len(payload) < 12:
        _mark(
            observation,
            "partial" if payload_truncated else "malformed",
            "truncated_dns_header" if payload_truncated else "invalid_dns_header",
        )
        return

    question_count = int.from_bytes(payload[4:6], "big")
    if question_count == 0:
        return

    try:
        qname, next_offset = _decode_dns_name(payload, 12)
        if next_offset + 4 > len(payload):
            raise _DnsParseError("invalid_dns_question", truncated=True)
        qtype = int.from_bytes(payload[next_offset : next_offset + 2], "big")
    except _DnsParseError as exc:
        if exc.truncated and not payload_truncated:
            _mark(observation, "malformed", exc.code)
        elif exc.truncated:
            _mark(observation, "partial", exc.code)
        else:
            _mark(observation, "malformed", exc.code)
        return

    observation.dns_qname = qname
    observation.dns_qtype = qtype


def _decode_dns_name(payload: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    current = offset
    next_offset: int | None = None
    visited_pointers: set[int] = set()
    wire_name_length = 1

    while True:
        if current >= len(payload):
            raise _DnsParseError("truncated_dns_name", truncated=True)

        label_length = payload[current]
        if label_length & 0xC0 == 0xC0:
            if current + 1 >= len(payload):
                raise _DnsParseError("truncated_dns_pointer", truncated=True)
            pointer = ((label_length & 0x3F) << 8) | payload[current + 1]
            if pointer >= len(payload):
                raise _DnsParseError("invalid_dns_pointer")
            if pointer in visited_pointers:
                raise _DnsParseError("dns_pointer_loop")
            visited_pointers.add(pointer)
            if next_offset is None:
                next_offset = current + 2
            current = pointer
            continue

        if label_length & 0xC0:
            raise _DnsParseError("invalid_dns_label_type")
        if label_length == 0:
            return ".".join(labels) or ".", next_offset or current + 1

        label_end = current + 1 + label_length
        if label_end > len(payload):
            raise _DnsParseError("truncated_dns_label", truncated=True)

        raw_label = payload[current + 1 : label_end]
        labels.append(raw_label.decode("ascii", errors="backslashreplace"))
        wire_name_length += label_length + 1
        if wire_name_length > 255:
            raise _DnsParseError("dns_name_too_long")
        current = label_end


class _DnsParseError(ValueError):
    def __init__(self, code: str, *, truncated: bool = False) -> None:
        super().__init__(code)
        self.code = code
        self.truncated = truncated


def _is_capture_truncated(observation: PacketObservation) -> bool:
    return (
        observation.wire_len is not None
        and observation.wire_len > observation.captured_len
    )


def _require(
    observation: PacketObservation,
    available: int,
    needed: int,
    layer_name: str,
    *,
    incomplete_due_to_fragmentation: bool = False,
) -> bool:
    if available >= needed:
        return True
    if _is_capture_truncated(observation) or incomplete_due_to_fragmentation:
        _mark(observation, "partial", f"truncated_{layer_name}")
    else:
        _mark(observation, "malformed", f"invalid_{layer_name}")
    return False


def _mark(
    observation: PacketObservation,
    status: ParseStatus,
    error: str,
) -> None:
    if error not in observation.parse_errors:
        observation.parse_errors.append(error)
    if _STATUS_PRIORITY[status] > _STATUS_PRIORITY[observation.parse_status]:
        observation.parse_status = status


def _format_mac(raw_mac: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw_mac)


def _format_tcp_flags(flags: int) -> str:
    names = [name for bit, name in _TCP_FLAG_NAMES if flags & bit]
    if flags & 0x100:
        names.append("NS")
    return ",".join(names) if names else "NONE"
