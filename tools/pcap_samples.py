"""Deterministic synthetic PCAP generation for system tests and benchmarks."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct

from scapy.all import DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP


@dataclass(frozen=True, slots=True)
class SampleRecord:
    data: bytes
    timestamp_us: int
    wire_len: int | None = None


@dataclass(frozen=True, slots=True)
class ScenarioSample:
    name: str
    records: tuple[SampleRecord, ...]
    expected_packets: int
    expected_flows: int
    expected_rules: tuple[str, ...]
    description: str


def build_pcap(records: list[SampleRecord]) -> bytes:
    content = bytearray(b"\xd4\xc3\xb2\xa1")
    content.extend(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
    for record in records:
        seconds, microseconds = divmod(record.timestamp_us, 1_000_000)
        wire_len = (
            len(record.data) if record.wire_len is None else record.wire_len
        )
        content.extend(
            struct.pack(
                "<IIII",
                seconds,
                microseconds,
                len(record.data),
                wire_len,
            )
        )
        content.extend(record.data)
    return bytes(content)


def write_pcap(path: str | Path, records: list[SampleRecord]) -> Path:
    target = Path(path)
    target.write_bytes(build_pcap(records))
    return target


def normal_tcp_udp_sample() -> ScenarioSample:
    timestamp = 1_700_000_000_000_000
    request = bytes(
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50000, dport=8080, flags="A")
        / Raw(b"synthetic-request")
    )
    response = bytes(
        Ether()
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / TCP(sport=8080, dport=50000, flags="A")
        / Raw(b"synthetic-response")
    )
    udp_query = bytes(
        Ether()
        / IP(src="192.0.2.11", dst="198.51.100.21")
        / UDP(sport=40000, dport=9000)
        / Raw(b"synthetic-udp")
    )
    udp_response = bytes(
        Ether()
        / IP(src="198.51.100.21", dst="192.0.2.11")
        / UDP(sport=9000, dport=40000)
        / Raw(b"synthetic-udp-reply")
    )
    records = tuple(
        SampleRecord(data, timestamp + index * 1_000)
        for index, data in enumerate(
            (request, response, udp_query, udp_response)
        )
    )
    return ScenarioSample(
        "normal_tcp_udp",
        records,
        4,
        2,
        (),
        "Normal bidirectional TCP and UDP traffic below detection thresholds.",
    )


def dns_sample() -> ScenarioSample:
    timestamp = 1_700_000_001_000_000
    query = bytes(
        Ether()
        / IP(src="192.0.2.30", dst="198.51.100.53")
        / UDP(sport=53000, dport=53)
        / DNS(
            id=0x1234,
            qr=0,
            qd=DNSQR(qname="example.test", qtype="A"),
        )
    )
    response = bytes(
        Ether()
        / IP(src="198.51.100.53", dst="192.0.2.30")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=0x1234,
            qr=1,
            qd=DNSQR(qname="example.test", qtype="A"),
            an=DNSRR(rrname="example.test", type="A", rdata="192.0.2.30"),
        )
    )
    return ScenarioSample(
        "dns_query_response",
        (
            SampleRecord(query, timestamp),
            SampleRecord(response, timestamp + 1_000),
        ),
        2,
        1,
        (),
        "One DNS query and matching response.",
    )


def r001_sample() -> ScenarioSample:
    timestamp = 1_700_000_002_000_000
    records = []
    for index in range(120):
        source = f"192.0.2.{1 + index % 5}"
        packet = bytes(
            Ether()
            / IP(src=source, dst="198.51.100.2")
            / TCP(sport=50000, dport=443, flags="S")
        )
        records.append(
            SampleRecord(packet, timestamp + index * 50_000)
        )
    return ScenarioSample(
        "r001_syn_flood",
        tuple(records),
        120,
        5,
        ("R001",),
        "120 TCP SYN packets from five sources within ten seconds.",
    )


def r002_sample() -> ScenarioSample:
    timestamp = 1_700_000_003_000_000
    records = []
    for index in range(20):
        packet = bytes(
            Ether()
            / IP(src="192.0.2.40", dst="198.51.100.40")
            / TCP(sport=50000, dport=8000 + index, flags="S")
        )
        records.append(
            SampleRecord(packet, timestamp + index * 100_000)
        )
    return ScenarioSample(
        "r002_port_scan",
        tuple(records),
        20,
        20,
        ("R002",),
        "Twenty distinct TCP destination ports from one source.",
    )


def r003_sample() -> ScenarioSample:
    timestamp = 1_700_000_004_000_000
    records = []
    for index in range(20):
        packet = bytes(
            Ether()
            / IP(
                src="192.0.2.50",
                dst=f"203.0.113.{index + 1}",
            )
            / TCP(sport=50000, dport=80, flags="A")
        )
        records.append(
            SampleRecord(packet, timestamp + index * 100_000)
        )
    return ScenarioSample(
        "r003_host_scan",
        tuple(records),
        20,
        20,
        ("R003",),
        "Twenty distinct destination IPv4 hosts from one source.",
    )


def malformed_sample() -> ScenarioSample:
    timestamp = 1_700_000_005_000_000
    return ScenarioSample(
        "malformed",
        (SampleRecord(b"\x00" * 10, timestamp),),
        1,
        0,
        (),
        "A structurally incomplete Ethernet frame.",
    )


def partial_sample() -> ScenarioSample:
    timestamp = 1_700_000_006_000_000
    full = bytes(
        Ether()
        / IP(src="192.0.2.60", dst="198.51.100.60")
        / TCP(sport=50000, dport=8080)
        / Raw(b"synthetic-payload")
    )
    captured = full[: 14 + 20 + 10]
    return ScenarioSample(
        "partial",
        (
            SampleRecord(
                captured,
                timestamp,
                wire_len=len(full),
            ),
        ),
        1,
        1,
        (),
        "Capture truncation after the TCP ports but before a complete header.",
    )


def scenario_samples() -> tuple[ScenarioSample, ...]:
    return (
        normal_tcp_udp_sample(),
        dns_sample(),
        r001_sample(),
        r002_sample(),
        r003_sample(),
        malformed_sample(),
        partial_sample(),
    )


def benchmark_records(packet_count: int) -> list[SampleRecord]:
    timestamp = 1_700_000_000_000_000
    packet = bytes(
        Ether()
        / IP(src="192.0.2.70", dst="198.51.100.70")
        / TCP(sport=50000, dport=8080, flags="A")
        / Raw(b"benchmark-payload")
    )
    return [
        SampleRecord(packet, timestamp + index * 1_000)
        for index in range(packet_count)
    ]
