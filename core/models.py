"""Core, library-neutral data models used by NetSentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


ParseStatus = Literal["success", "partial", "unsupported", "malformed"]
TimestampPrecision = Literal["microseconds", "nanoseconds"]


@dataclass(slots=True)
class PacketObservation:
    """Normalized metadata for one original capture record.

    The model contains no Scapy object and no complete application-layer
    payload.  Fields that do not apply to a packet are ``None`` rather than
    fabricated zero values.  ``ipv4_fragment_offset`` uses the 13-bit units in
    the IPv4 header (multiples of eight bytes), matching the wire representation.
    """

    run_id: str
    packet_index: int
    timestamp_us: int
    timestamp_ns: int | None = None
    timestamp_precision: TimestampPrecision = "microseconds"

    captured_len: int = 0
    wire_len: int | None = None
    link_type: int = 1

    src_mac: str | None = None
    dst_mac: str | None = None
    eth_type: int | None = None

    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_protocol_number: int | None = None
    ip_total_len: int | None = None
    ipv4_fragment_offset: int | None = None
    ipv4_more_fragments: bool | None = None

    protocol: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    tcp_flags_raw: int | None = None

    icmp_type: int | None = None
    icmp_code: int | None = None

    dns_id: int | None = None
    dns_is_response: bool | None = None
    dns_qname: str | None = None
    dns_qtype: int | None = None

    parse_status: ParseStatus = "partial"
    parse_errors: list[str] = field(default_factory=list)

