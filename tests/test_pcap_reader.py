from __future__ import annotations

import hashlib
from pathlib import Path
import struct

import pytest
from scapy.all import Ether, IP, Raw, UDP

import ingestion.pcap_reader as pcap_reader
from ingestion.pcap_reader import (
    FileFingerprint,
    MAX_FILE_SIZE_BYTES,
    MAX_PACKET_COUNT,
    PcapCorruptError,
    PcapEmptyError,
    PcapFileChangedError,
    PcapFileNotFoundError,
    PcapNotAFileError,
    PcapPacketLimitError,
    PcapTooLargeError,
    PcapUnsupportedFormatError,
    PcapUnsupportedLinkTypeError,
    calculate_sha256,
    inspect_pcap,
    iter_pcap_packets,
)


def _build_pcap(
    records: list[tuple[bytes, int, int, int | None]],
    *,
    nano: bool = False,
    endian: str = "<",
    link_type: int = 1,
) -> bytes:
    if nano:
        magic = b"\x4d\x3c\xb2\xa1" if endian == "<" else b"\xa1\xb2\x3c\x4d"
    else:
        magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"

    content = bytearray(magic)
    content.extend(struct.pack(f"{endian}HHiIII", 2, 4, 0, 0, 65535, link_type))

    for packet_data, seconds, fraction, wire_len in records:
        content.extend(
            _record_bytes(
                packet_data,
                seconds,
                fraction,
                wire_len,
                endian=endian,
            )
        )
    return bytes(content)


def _record_bytes(
    packet_data: bytes,
    seconds: int,
    fraction: int,
    wire_len: int | None,
    *,
    endian: str = "<",
) -> bytes:
    original_len = len(packet_data) if wire_len is None else wire_len
    return struct.pack(
        f"{endian}IIII",
        seconds,
        fraction,
        len(packet_data),
        original_len,
    ) + packet_data


def _write_packet_count_pcap(path: Path, packet_count: int) -> None:
    with path.open("wb") as file_handle:
        file_handle.write(b"\xd4\xc3\xb2\xa1")
        file_handle.write(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
        empty_record = struct.pack("<IIII", 0, 0, 0, 0)
        for _ in range(packet_count):
            file_handle.write(empty_record)


def _write_64mib_boundary_pcap(path: Path) -> None:
    packet_count = 1024
    full_payload_len = 65520
    final_payload_len = 65496

    with path.open("wb") as file_handle:
        file_handle.write(b"\xd4\xc3\xb2\xa1")
        file_handle.write(struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
        for index in range(packet_count):
            payload_len = (
                final_payload_len
                if index == packet_count - 1
                else full_payload_len
            )
            file_handle.write(
                struct.pack(
                    "<IIII",
                    index,
                    0,
                    payload_len,
                    payload_len,
                )
            )
            file_handle.write(bytes(payload_len))


def _sample_packets() -> list[tuple[bytes, int, int, int | None]]:
    first = bytes(
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / UDP(sport=52000, dport=53)
        / Raw(b"synthetic-one")
    )
    second = bytes(
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / Raw(b"synthetic-two")
    )
    return [
        (first, 1_700_000_000, 123_456, len(first) + 4),
        (second, 1_700_000_001, 654_321, None),
    ]


def _fingerprint(
    *,
    source: pcap_reader.StatSource,
    ctime_ns: int = 200,
) -> FileFingerprint:
    return FileFingerprint(
        device=1,
        inode=2,
        size=100,
        mtime_ns=150,
        ctime_ns=ctime_ns,
        source=source,
    )


def test_windows_path_and_fd_ctime_semantics_are_not_compared(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pcap_reader, "_WINDOWS", True)

    pcap_reader._ensure_same_file(
        _fingerprint(source="path", ctime_ns=100),
        _fingerprint(source="fd", ctime_ns=200),
        tmp_path / "sample.pcap",
    )


def test_windows_fd_to_fd_ctime_change_is_still_detected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pcap_reader, "_WINDOWS", True)

    with pytest.raises(PcapFileChangedError, match="changed"):
        pcap_reader._ensure_same_file(
            _fingerprint(source="fd", ctime_ns=100),
            _fingerprint(source="fd", ctime_ns=200),
            tmp_path / "sample.pcap",
        )


def test_non_windows_path_and_fd_ctime_change_is_detected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pcap_reader, "_WINDOWS", False)

    with pytest.raises(PcapFileChangedError, match="changed"):
        pcap_reader._ensure_same_file(
            _fingerprint(source="path", ctime_ns=100),
            _fingerprint(source="fd", ctime_ns=200),
            tmp_path / "sample.pcap",
        )


def test_valid_pcap_metadata_and_iteration(tmp_path: Path) -> None:
    content = _build_pcap(_sample_packets())
    pcap_path = tmp_path / "sample.pcap"
    pcap_path.write_bytes(content)

    source = inspect_pcap(pcap_path)
    packets = list(iter_pcap_packets(pcap_path))

    assert source.packet_count == 2
    assert source.file_size == len(content)
    assert source.sha256 == hashlib.sha256(content).hexdigest()
    assert source.link_type == 1
    assert source.link_type_name == "Ethernet"
    assert source.timestamp_precision == "microseconds"
    assert [packet.packet_index for packet in packets] == [1, 2]
    assert packets[0].timestamp_us == 1_700_000_000_123_456
    assert packets[0].timestamp_ns is None
    assert packets[0].timestamp_precision == "microseconds"
    assert packets[0].captured_len == len(packets[0].data)
    assert packets[0].wire_len == packets[0].captured_len + 4
    assert packets[1].timestamp_us == 1_700_000_001_654_321


def test_nanosecond_timestamp_precision_is_preserved(tmp_path: Path) -> None:
    packet = bytes(Ether() / IP() / Raw(b"nano"))
    pcap_path = tmp_path / "nano.pcap"
    pcap_path.write_bytes(
        _build_pcap(
            [(packet, 1_700_000_000, 123_456_789, None)],
            nano=True,
        )
    )

    source = inspect_pcap(pcap_path)
    captured = list(iter_pcap_packets(pcap_path))[0]

    assert source.timestamp_precision == "nanoseconds"
    assert captured.timestamp_precision == "nanoseconds"
    assert captured.timestamp_us == 1_700_000_000_123_456
    assert captured.timestamp_ns == 1_700_000_000_123_456_789


@pytest.mark.parametrize(
    ("nano", "fraction", "expected_us", "expected_ns"),
    [
        (False, 123_456, 1_700_000_000_123_456, None),
        (True, 123_456_789, 1_700_000_000_123_456, 1_700_000_000_123_456_789),
    ],
)
def test_big_endian_timestamp_precision(
    tmp_path: Path,
    nano: bool,
    fraction: int,
    expected_us: int,
    expected_ns: int | None,
) -> None:
    packet = bytes(Ether() / IP() / Raw(b"big-endian"))
    pcap_path = tmp_path / ("big-nano.pcap" if nano else "big-micro.pcap")
    pcap_path.write_bytes(
        _build_pcap(
            [(packet, 1_700_000_000, fraction, None)],
            nano=nano,
            endian=">",
        )
    )

    captured = list(iter_pcap_packets(pcap_path))[0]

    assert captured.timestamp_us == expected_us
    assert captured.timestamp_ns == expected_ns
    assert captured.timestamp_precision == (
        "nanoseconds" if nano else "microseconds"
    )


def test_sha256_uses_file_content(tmp_path: Path) -> None:
    content = _build_pcap(_sample_packets())
    pcap_path = tmp_path / "hash.pcap"
    pcap_path.write_bytes(content)

    assert calculate_sha256(pcap_path, chunk_size=7) == hashlib.sha256(
        content
    ).hexdigest()


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PcapFileNotFoundError, match="does not exist"):
        inspect_pcap(tmp_path / "missing.pcap")


def test_directory_input_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PcapNotAFileError, match="not a regular file"):
        inspect_pcap(tmp_path)


def test_empty_file_is_rejected(tmp_path: Path) -> None:
    pcap_path = tmp_path / "empty.pcap"
    pcap_path.write_bytes(b"")

    with pytest.raises(PcapEmptyError, match="empty"):
        inspect_pcap(pcap_path)


def test_header_only_empty_capture_is_valid(tmp_path: Path) -> None:
    content = _build_pcap([])
    pcap_path = tmp_path / "header-only.pcap"
    pcap_path.write_bytes(content)

    source = inspect_pcap(pcap_path)
    packets = list(iter_pcap_packets(pcap_path))

    assert source.packet_count == 0
    assert source.file_size == len(content)
    assert source.sha256 == hashlib.sha256(content).hexdigest()
    assert packets == []


def test_unsupported_format_is_rejected(tmp_path: Path) -> None:
    pcap_path = tmp_path / "capture.pcapng"
    pcap_path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 32)

    with pytest.raises(PcapUnsupportedFormatError, match="classic PCAP"):
        inspect_pcap(pcap_path)


def test_truncated_packet_record_is_rejected(tmp_path: Path) -> None:
    content = _build_pcap([(b"not-a-real-ethernet-frame", 1, 2, None)])
    pcap_path = tmp_path / "truncated.pcap"
    pcap_path.write_bytes(content[:-3])

    with pytest.raises(PcapCorruptError, match="payload is truncated"):
        list(iter_pcap_packets(pcap_path))


def test_file_size_limit_is_enforced(tmp_path: Path) -> None:
    content = _build_pcap(_sample_packets())
    pcap_path = tmp_path / "too-large.pcap"
    pcap_path.write_bytes(content)

    with pytest.raises(PcapTooLargeError, match="maximum allowed"):
        inspect_pcap(pcap_path, max_file_size=len(content) - 1)
    assert MAX_FILE_SIZE_BYTES == 64 * 1024 * 1024


def test_packet_count_limit_is_not_silent(tmp_path: Path) -> None:
    content = _build_pcap(_sample_packets())
    pcap_path = tmp_path / "too-many.pcap"
    pcap_path.write_bytes(content)

    with pytest.raises(PcapPacketLimitError, match="more than 1 packets"):
        inspect_pcap(pcap_path, max_packets=1)
    with pytest.raises(PcapPacketLimitError, match="more than 1 packets"):
        list(iter_pcap_packets(pcap_path, max_packets=1))
    assert MAX_PACKET_COUNT == 100_000


def test_packet_count_exact_limit_and_over_limit(tmp_path: Path) -> None:
    pcap_path = tmp_path / "packet-limit.pcap"
    _write_packet_count_pcap(pcap_path, MAX_PACKET_COUNT)

    source = inspect_pcap(pcap_path)
    assert source.packet_count == MAX_PACKET_COUNT

    with pcap_path.open("ab") as file_handle:
        file_handle.write(struct.pack("<IIII", 0, 0, 0, 0))

    with pytest.raises(PcapPacketLimitError, match="100,000 packets"):
        inspect_pcap(pcap_path)


def test_unsupported_link_type_is_rejected(tmp_path: Path) -> None:
    packet = bytes(Ether() / IP() / Raw(b"link-type"))
    pcap_path = tmp_path / "unsupported-link.pcap"
    pcap_path.write_bytes(
        _build_pcap([(packet, 1, 2, None)], link_type=113)
    )

    with pytest.raises(PcapUnsupportedLinkTypeError, match="link type 113"):
        inspect_pcap(pcap_path)


def test_file_size_exact_limit_and_over_limit(tmp_path: Path) -> None:
    pcap_path = tmp_path / "64mib.pcap"
    _write_64mib_boundary_pcap(pcap_path)

    source = inspect_pcap(pcap_path)
    assert source.file_size == MAX_FILE_SIZE_BYTES
    assert pcap_path.stat().st_size == MAX_FILE_SIZE_BYTES

    with pcap_path.open("ab") as file_handle:
        file_handle.write(b"\x00")

    with pytest.raises(PcapTooLargeError, match="maximum allowed"):
        inspect_pcap(pcap_path)


def test_file_growth_during_iteration_is_detected(tmp_path: Path) -> None:
    first = bytes(Ether() / IP() / Raw(b"first"))
    second = bytes(Ether() / IP() / Raw(b"second"))
    third = bytes(Ether() / IP() / Raw(b"third"))
    pcap_path = tmp_path / "growing.pcap"
    pcap_path.write_bytes(
        _build_pcap(
            [
                (first, 1, 1, None),
                (second, 1, 2, None),
            ]
        )
    )

    packets = iter_pcap_packets(pcap_path)
    assert next(packets).packet_index == 1

    with pcap_path.open("ab") as file_handle:
        file_handle.write(_record_bytes(third, 1, 3, None))

    with pytest.raises(PcapFileChangedError, match="changed"):
        list(packets)


def test_file_shrink_during_iteration_is_detected(tmp_path: Path) -> None:
    first = bytes(Ether() / IP() / Raw(b"first"))
    second = bytes(Ether() / IP() / Raw(b"second"))
    content = _build_pcap(
        [
            (first, 1, 1, None),
            (second, 1, 2, None),
        ]
    )
    pcap_path = tmp_path / "shrinking.pcap"
    pcap_path.write_bytes(content)

    packets = iter_pcap_packets(pcap_path)
    assert next(packets).packet_index == 1
    pcap_path.write_bytes(content[:-1])

    with pytest.raises(PcapFileChangedError, match="changed"):
        list(packets)


def test_inspect_then_iter_rejects_modified_file(tmp_path: Path) -> None:
    pcap_path = tmp_path / "versioned.pcap"
    original_content = _build_pcap(_sample_packets())
    pcap_path.write_bytes(original_content)

    source = inspect_pcap(pcap_path)
    matching_packets = list(
        iter_pcap_packets(
            pcap_path,
            expected_fingerprint=source.fingerprint,
        )
    )
    assert [packet.packet_index for packet in matching_packets] == [1, 2]

    modified_content = original_content[:-1] + bytes([original_content[-1] ^ 0x01])
    pcap_path.write_bytes(modified_content)

    with pytest.raises(PcapFileChangedError, match="changed"):
        list(
            iter_pcap_packets(
                pcap_path,
                expected_fingerprint=source.fingerprint,
            )
        )

