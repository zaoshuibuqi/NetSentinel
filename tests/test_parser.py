from __future__ import annotations

from scapy.all import DNS, DNSQR, Ether, ICMP, IP, Raw, TCP, UDP

from core.models import PacketObservation
from core.parser import parse_capture, parse_packet
from ingestion.pcap_reader import CapturedPacket


RUN_ID = "synthetic-run"


def _capture(
    packet: object,
    *,
    data: bytes | None = None,
    packet_index: int = 1,
    wire_len: int | None = None,
    link_type: int = 1,
):
    full_frame = bytes(packet)
    captured_data = full_frame if data is None else data
    return CapturedPacket(
        packet_index=packet_index,
        timestamp_us=1_700_000_000_123_456,
        timestamp_ns=None,
        timestamp_precision="microseconds",
        captured_len=len(captured_data),
        wire_len=len(full_frame) if wire_len is None else wire_len,
        link_type=link_type,
        data=captured_data,
    )


def _dns_packet(payload: bytes):
    return Ether() / IP() / UDP(sport=53000, dport=53) / Raw(payload)


def _with_udp_length(frame: object, udp_length: int) -> bytes:
    raw_frame = bytearray(bytes(frame))
    raw_frame[14 + 20 + 4 : 14 + 20 + 6] = udp_length.to_bytes(2, "big")
    return bytes(raw_frame)


def test_ethernet_ipv4_tcp_fields_and_timestamp_are_normalized() -> None:
    frame = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.1", dst="198.51.100.2", ttl=63)
        / TCP(sport=49152, dport=443, flags="SA")
        / Raw(b"synthetic")
    )

    observation = parse_packet(_capture(frame, packet_index=7), RUN_ID)

    assert observation.run_id == RUN_ID
    assert observation.packet_index == 7
    assert observation.timestamp_us == 1_700_000_000_123_456
    assert observation.timestamp_ns is None
    assert observation.timestamp_precision == "microseconds"
    assert observation.src_mac == "02:00:00:00:00:01"
    assert observation.dst_mac == "02:00:00:00:00:02"
    assert observation.eth_type == 0x0800
    assert observation.ip_version == 4
    assert observation.src_ip == "192.0.2.1"
    assert observation.dst_ip == "198.51.100.2"
    assert observation.ip_protocol_number == 6
    assert observation.protocol == "tcp"
    assert observation.src_port == 49152
    assert observation.dst_port == 443
    assert observation.tcp_flags == "SYN,ACK"
    assert observation.tcp_flags_raw == 0x12
    assert observation.parse_status == "success"
    assert observation.parse_errors == []


def test_udp_ports_are_parsed() -> None:
    frame = Ether() / IP() / UDP(sport=40000, dport=5353) / Raw(b"udp")

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.protocol == "udp"
    assert observation.src_port == 40000
    assert observation.dst_port == 5353
    assert observation.tcp_flags is None
    assert observation.parse_status == "success"


def test_udp_invalid_and_mismatched_lengths_are_malformed() -> None:
    frame = Ether() / IP() / UDP(sport=40001, dport=40002) / Raw(b"payload")
    too_small = parse_packet(
        _capture(_with_udp_length(frame, 4)),
        RUN_ID,
    )
    too_large = parse_packet(
        _capture(_with_udp_length(frame, 1000)),
        RUN_ID,
    )
    too_short_for_ip = parse_packet(
        _capture(_with_udp_length(frame, 8)),
        RUN_ID,
    )

    assert too_small.src_port == 40001
    assert too_small.dst_port == 40002
    assert too_small.parse_status == "malformed"
    assert "invalid_udp_length" in too_small.parse_errors

    assert too_large.parse_status == "malformed"
    assert "udp_length_exceeds_ip_payload" in too_large.parse_errors

    assert too_short_for_ip.parse_status == "malformed"
    assert "udp_length_mismatch" in too_short_for_ip.parse_errors


def test_capture_truncated_udp_header_is_partial() -> None:
    full_frame = bytes(
        Ether()
        / IP()
        / UDP(sport=40100, dport=40101)
        / Raw(b"payload")
    )
    truncated = full_frame[: 14 + 20 + 6]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(full_frame)),
        RUN_ID,
    )

    assert observation.src_port == 40100
    assert observation.dst_port == 40101
    assert observation.parse_status == "partial"
    assert "truncated_udp_header" in observation.parse_errors


def test_icmp_type_and_code_are_parsed_without_fake_ports() -> None:
    frame = Ether() / IP() / ICMP(type=3, code=1) / Raw(b"icmp")

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.protocol == "icmp"
    assert observation.icmp_type == 3
    assert observation.icmp_code == 1
    assert observation.src_port is None
    assert observation.dst_port is None
    assert observation.parse_status == "success"


def test_icmp_header_length_boundaries() -> None:
    short_four = Ether() / IP(proto=1) / Raw(b"\x08\x00\x00\x00")
    short_seven = Ether() / IP(proto=1) / Raw(b"\x08\x00\x00\x00\x00\x01\x00")
    complete_eight = Ether() / IP(proto=1) / Raw(
        b"\x08\x00\x00\x00\x00\x01\x00\x01"
    )

    four_observation = parse_packet(_capture(short_four), RUN_ID)
    seven_observation = parse_packet(_capture(short_seven), RUN_ID)
    eight_observation = parse_packet(_capture(complete_eight), RUN_ID)

    assert four_observation.icmp_type == 8
    assert four_observation.icmp_code == 0
    assert four_observation.parse_status == "malformed"
    assert "invalid_icmp_header" in four_observation.parse_errors

    assert seven_observation.icmp_type == 8
    assert seven_observation.icmp_code == 0
    assert seven_observation.parse_status == "malformed"
    assert "invalid_icmp_header" in seven_observation.parse_errors

    assert eight_observation.icmp_type == 8
    assert eight_observation.icmp_code == 0
    assert eight_observation.parse_status == "success"


def test_capture_truncated_icmp_header_is_partial() -> None:
    full_frame = bytes(
        Ether()
        / IP(proto=1)
        / Raw(b"\x08\x00\x00\x00\x00\x01\x00\x01")
    )
    truncated = full_frame[: 14 + 20 + 4]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(full_frame)),
        RUN_ID,
    )

    assert observation.icmp_type == 8
    assert observation.icmp_code == 0
    assert observation.parse_status == "partial"
    assert "truncated_icmp_header" in observation.parse_errors


def test_dns_query_metadata_is_parsed() -> None:
    dns = DNS(
        id=0x1234,
        qr=0,
        qd=DNSQR(qname="example.test", qtype="A"),
    )
    frame = Ether() / IP() / UDP(sport=53000, dport=53) / dns

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.protocol == "udp"
    assert observation.dns_id == 0x1234
    assert observation.dns_is_response is False
    assert observation.dns_qname == "example.test"
    assert observation.dns_qtype == 1
    assert observation.parse_status == "success"


def test_dns_response_metadata_is_parsed() -> None:
    dns = DNS(
        id=0xBEEF,
        qr=1,
        qd=DNSQR(qname="response.test", qtype="AAAA"),
    )
    frame = Ether() / IP() / UDP(sport=53, dport=53000) / dns

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.dns_id == 0xBEEF
    assert observation.dns_is_response is True
    assert observation.dns_qname == "response.test"
    assert observation.dns_qtype == 28


def test_dns_compression_pointer_loop_is_malformed() -> None:
    header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    observation = parse_packet(
        _capture(_dns_packet(header + b"\xc0\x0c")),
        RUN_ID,
    )

    assert observation.dns_id == 0x1234
    assert observation.dns_is_response is False
    assert observation.parse_status == "malformed"
    assert "dns_pointer_loop" in observation.parse_errors


def test_dns_out_of_bounds_pointer_is_malformed() -> None:
    header = b"\x43\x21\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    observation = parse_packet(
        _capture(_dns_packet(header + b"\xc0\xff")),
        RUN_ID,
    )

    assert observation.dns_id == 0x4321
    assert observation.parse_status == "malformed"
    assert "invalid_dns_pointer" in observation.parse_errors


def test_dns_truncated_question_is_malformed_without_crashing() -> None:
    header = b"\x11\x22\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"

    observation = parse_packet(
        _capture(_dns_packet(header + b"\x03ab")),
        RUN_ID,
    )

    assert observation.dns_id == 0x1122
    assert observation.dns_is_response is False
    assert observation.parse_status == "malformed"
    assert "truncated_dns_label" in observation.parse_errors


def test_unknown_ip_protocol_is_preserved_as_unsupported() -> None:
    frame = Ether() / IP(proto=132) / Raw(b"unknown-protocol")

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.ip_protocol_number == 132
    assert observation.protocol == "unknown"
    assert observation.src_port is None
    assert observation.dst_port is None
    assert observation.parse_status == "unsupported"
    assert "unsupported_ip_protocol:132" in observation.parse_errors


def test_unknown_ethertype_is_preserved_as_unsupported() -> None:
    frame = Ether(type=0x88B5) / Raw(b"unknown-ethertype")

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.eth_type == 0x88B5
    assert observation.protocol == "unknown"
    assert observation.parse_status == "unsupported"
    assert "unsupported_ethertype:0x88b5" in observation.parse_errors


def test_ipv4_fragments_are_marked_partial_not_malformed() -> None:
    first_fragment = Ether() / IP(flags="MF", frag=0) / UDP(
        sport=41000, dport=42000
    ) / Raw(b"first")
    later_fragment = Ether() / IP(
        proto=17,
        flags="MF",
        frag=10,
    ) / Raw(b"later")

    first = parse_packet(_capture(first_fragment), RUN_ID)
    later = parse_packet(_capture(later_fragment), RUN_ID)

    assert first.parse_status == "partial"
    assert first.ipv4_fragment_offset == 0
    assert first.ipv4_more_fragments is True
    assert first.src_port == 41000
    assert first.dst_port == 42000
    assert "ipv4_fragmented" in first.parse_errors

    assert later.parse_status == "partial"
    assert later.ipv4_fragment_offset == 10
    assert later.src_port is None
    assert later.dst_port is None
    assert "ipv4_fragmented" in later.parse_errors


def test_non_initial_fragment_with_unknown_protocol_is_unsupported() -> None:
    frame = Ether() / IP(proto=132, flags="MF", frag=10) / Raw(b"unknown")

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.ip_protocol_number == 132
    assert observation.protocol == "unknown"
    assert observation.parse_status == "unsupported"
    assert "unsupported_ip_protocol:132" in observation.parse_errors
    assert observation.src_port is None
    assert observation.dst_port is None


def test_large_udp_datagram_spanning_fragment_is_not_malformed() -> None:
    udp_datagram = bytes(
        UDP(sport=43000, dport=44000) / Raw(b"x" * 200)
    )
    first_fragment = (
        Ether()
        / IP(proto=17, flags="MF", frag=0)
        / Raw(udp_datagram[:16])
    )

    observation = parse_packet(_capture(first_fragment), RUN_ID)

    assert observation.protocol == "udp"
    assert observation.src_port == 43000
    assert observation.dst_port == 44000
    assert observation.parse_status == "partial"
    assert "ipv4_fragmented" in observation.parse_errors
    assert "truncated_udp_payload" in observation.parse_errors
    assert not any(error.startswith("invalid_") for error in observation.parse_errors)


def test_fragment_with_incomplete_udp_header_is_partial() -> None:
    udp_header = bytes(UDP(sport=45000, dport=46000))
    first_fragment = (
        Ether()
        / IP(proto=17, flags="MF", frag=0)
        / Raw(udp_header[:6])
    )

    observation = parse_packet(_capture(first_fragment), RUN_ID)

    assert observation.src_port == 45000
    assert observation.dst_port == 46000
    assert observation.parse_status == "partial"
    assert "truncated_udp_header" in observation.parse_errors


def test_ipv4_payload_capture_truncation_is_partial() -> None:
    full_frame = bytes(
        Ether()
        / IP(proto=6)
        / TCP(sport=1234, dport=80)
        / Raw(b"x" * 100)
    )
    truncated = full_frame[: 14 + 20 + 10]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(full_frame)),
        RUN_ID,
    )

    assert observation.parse_status == "partial"
    assert "truncated_ipv4_payload" in observation.parse_errors
    assert "ipv4_total_length_exceeds_wire_length" not in observation.parse_errors


def test_ipv4_total_length_exceeding_wire_length_is_malformed() -> None:
    full_frame = bytes(
        Ether()
        / IP(proto=6)
        / TCP(sport=1234, dport=80)
        / Raw(b"x" * 100)
    )
    truncated = full_frame[: 14 + 20 + 10]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(truncated)),
        RUN_ID,
    )

    assert observation.parse_status == "malformed"
    assert "ipv4_total_length_exceeds_wire_length" in observation.parse_errors


def test_ipv4_options_are_included_in_length_validation() -> None:
    frame = (
        Ether()
        / IP(options=b"\x01\x01\x00\x00")
        / UDP(sport=32100, dport=32101)
        / Raw(b"options")
    )

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.protocol == "udp"
    assert observation.src_port == 32100
    assert observation.dst_port == 32101
    assert observation.parse_status == "success"


def test_truncated_tcp_header_retains_available_fields() -> None:
    full_frame = bytes(Ether() / IP() / TCP(sport=45123, dport=80, flags="S"))
    truncated = full_frame[: 14 + 20 + 10]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(full_frame)),
        RUN_ID,
    )

    assert observation.protocol == "tcp"
    assert observation.src_port == 45123
    assert observation.dst_port == 80
    assert observation.tcp_flags is None
    assert observation.parse_status == "partial"
    assert "captured_data_truncated" in observation.parse_errors
    assert "truncated_tcp_header" in observation.parse_errors
    assert observation.wire_len > observation.captured_len


def test_capture_truncation_is_partial_when_headers_remain_available() -> None:
    full_frame = bytes(Ether() / IP() / UDP(sport=1, dport=2) / Raw(b"x" * 50))
    truncated = full_frame[: 14 + 20 + 8 + 5]

    observation = parse_packet(
        _capture(full_frame, data=truncated, wire_len=len(full_frame)),
        RUN_ID,
    )

    assert observation.src_port == 1
    assert observation.dst_port == 2
    assert observation.parse_status == "partial"
    assert "captured_data_truncated" in observation.parse_errors


def test_tcp_ns_flag_is_preserved_in_raw_and_text_flags() -> None:
    frame = bytearray(
        bytes(
            Ether()
            / IP()
            / TCP(sport=40200, dport=40201, flags=0)
        )
    )
    frame[14 + 20 + 12] |= 0x01

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.tcp_flags_raw == 0x100
    assert observation.tcp_flags == "NS"
    assert observation.parse_status == "success"


def test_packet_observation_wire_len_defaults_to_none() -> None:
    observation = PacketObservation(
        run_id=RUN_ID,
        packet_index=1,
        timestamp_us=1_700_000_000_000_000,
    )

    assert observation.wire_len is None
    assert observation.tcp_flags_raw is None


def test_malformed_ipv4_header_retains_network_fields() -> None:
    frame = bytearray(bytes(Ether() / IP(src="192.0.2.9", dst="198.51.100.9")))
    frame[14] = (frame[14] & 0xF0) | 4

    observation = parse_packet(_capture(frame), RUN_ID)

    assert observation.src_ip == "192.0.2.9"
    assert observation.dst_ip == "198.51.100.9"
    assert observation.parse_status == "malformed"
    assert "invalid_ipv4_header_length" in observation.parse_errors


def test_unsupported_link_type_is_an_observation() -> None:
    observation = parse_packet(
        _capture(b"not-ethernet", link_type=113),
        RUN_ID,
    )

    assert observation.link_type == 113
    assert observation.src_mac is None
    assert observation.protocol == "unknown"
    assert observation.parse_status == "unsupported"
    assert "unsupported_link_type:113" in observation.parse_errors


def test_parse_capture_is_lazy_and_preserves_order() -> None:
    packets = [
        _capture(Ether() / IP() / UDP(sport=1, dport=2), packet_index=1),
        _capture(Ether() / IP() / UDP(sport=3, dport=4), packet_index=2),
    ]

    observations = parse_capture(iter(packets), RUN_ID)
    first = next(observations)
    second = next(observations)

    assert first.packet_index == 1
    assert second.packet_index == 2
    assert first.run_id == second.run_id == RUN_ID
