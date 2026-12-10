"""Read and validate classic PCAP capture files.

The reader intentionally supports only the classic PCAP container format and
Ethernet link type.  PCAPNG, platform-specific link types, and unusual capture
formats are rejected before packets are handed to the parser.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path
import struct
from types import MappingProxyType
from typing import BinaryIO, Iterator, Literal, Mapping


MAX_FILE_SIZE_BYTES = 64 * 1024 * 1024
MAX_PACKET_COUNT = 100_000
PCAP_GLOBAL_HEADER_SIZE = 24
PCAP_PACKET_HEADER_SIZE = 16
LINKTYPE_ETHERNET = 1

TimestampPrecision = Literal["microseconds", "nanoseconds"]
ByteOrder = Literal["little", "big"]
StatSource = Literal["path", "fd"]

_WINDOWS = os.name == "nt"

_MAGIC_VARIANTS: Mapping[bytes, tuple[ByteOrder, TimestampPrecision]] = (
    MappingProxyType(
        {
            b"\xd4\xc3\xb2\xa1": ("little", "microseconds"),
            b"\xa1\xb2\xc3\xd4": ("big", "microseconds"),
            b"\x4d\x3c\xb2\xa1": ("little", "nanoseconds"),
            b"\xa1\xb2\x3c\x4d": ("big", "nanoseconds"),
        }
    )
)
_SUPPORTED_LINK_TYPES: Mapping[int, str] = MappingProxyType(
    {LINKTYPE_ETHERNET: "Ethernet"}
)


class PcapError(Exception):
    """Base class for deterministic PCAP input failures."""


class PcapFileNotFoundError(PcapError, FileNotFoundError):
    """Raised when the capture path does not exist."""


class PcapNotAFileError(PcapError, OSError):
    """Raised when the capture path is not a regular file."""


class PcapEmptyError(PcapError, ValueError):
    """Raised when a capture file contains no bytes."""


class PcapTooLargeError(PcapError, ValueError):
    """Raised when a capture exceeds the configured file-size limit."""


class PcapUnsupportedFormatError(PcapError, ValueError):
    """Raised when the input is not a supported classic PCAP file."""


class PcapUnsupportedVersionError(PcapUnsupportedFormatError):
    """Raised when a PCAP version is outside the supported range."""


class PcapUnsupportedLinkTypeError(PcapError, ValueError):
    """Raised when a PCAP link type is not supported."""


class PcapCorruptError(PcapError, ValueError):
    """Raised when the PCAP container or a record is structurally invalid."""


class PcapPacketLimitError(PcapError, ValueError):
    """Raised when a capture exceeds the configured packet-count limit."""


class PcapFileChangedError(PcapError, RuntimeError):
    """Raised when a capture changes while it is being inspected or read."""


@dataclass(frozen=True, slots=True)
class FileFingerprint:
    """Stable identifying metadata captured from an opened file."""

    device: int | None
    inode: int | None
    size: int
    mtime_ns: int
    ctime_ns: int
    source: StatSource
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class CaptureSource:
    """Validated metadata describing a classic PCAP data source."""

    path: Path
    file_size: int
    sha256: str
    link_type: int
    link_type_name: str
    version_major: int
    version_minor: int
    thiszone: int
    snaplen: int
    byte_order: ByteOrder
    timestamp_precision: TimestampPrecision
    packet_count: int
    fingerprint: FileFingerprint


@dataclass(frozen=True, slots=True)
class CapturedPacket:
    """One raw packet record from a PCAP file.

    ``data`` contains only the bytes captured for this record.  ``wire_len``
    is the original on-wire length recorded by the capture source and must not
    be confused with ``captured_len`` or ``len(data)``.
    """

    packet_index: int
    timestamp_us: int
    timestamp_ns: int | None
    timestamp_precision: TimestampPrecision
    captured_len: int
    wire_len: int
    link_type: int
    data: bytes


@dataclass(frozen=True, slots=True)
class _PcapHeader:
    version_major: int
    version_minor: int
    thiszone: int
    snaplen: int
    link_type: int
    byte_order: ByteOrder
    timestamp_precision: TimestampPrecision


@dataclass(frozen=True, slots=True)
class _PcapRecordHeader:
    timestamp_seconds: int
    timestamp_fraction: int
    captured_len: int
    wire_len: int


def inspect_pcap(
    path: str | Path,
    *,
    max_file_size: int = MAX_FILE_SIZE_BYTES,
    max_packets: int = MAX_PACKET_COUNT,
) -> CaptureSource:
    """Validate a classic PCAP file and return its source metadata.

    The file is scanned record by record to detect truncation and limit
    violations.  Its SHA-256 digest is calculated during the same pass, and
    file identity metadata is checked before, during, and after reading.
    """

    capture_path, path_fingerprint = _validate_file(path, max_file_size)
    _validate_limit(max_packets, "max_packets")

    digest = hashlib.sha256()
    packet_count = 0

    try:
        with capture_path.open("rb") as file_handle:
            open_fingerprint = _open_fingerprint(file_handle)
            _ensure_same_file(path_fingerprint, open_fingerprint, capture_path)
            _validate_opened_size(open_fingerprint, max_file_size)
            bytes_read = 0

            raw_header = _read_with_budget(
                file_handle,
                PCAP_GLOBAL_HEADER_SIZE,
                bytes_read,
                max_file_size,
            )
            bytes_read += len(raw_header)
            if not raw_header:
                raise PcapEmptyError(f"PCAP file is empty: {capture_path}")
            if len(raw_header) < PCAP_GLOBAL_HEADER_SIZE:
                _ensure_file_still_same(
                    capture_path,
                    file_handle,
                    open_fingerprint,
                )
                raise PcapCorruptError(
                    f"PCAP global header is truncated: expected "
                    f"{PCAP_GLOBAL_HEADER_SIZE} bytes, got {len(raw_header)}"
                )

            digest.update(raw_header)
            try:
                header = _parse_header(raw_header)
            except PcapError:
                _ensure_file_still_same(
                    capture_path,
                    file_handle,
                    open_fingerprint,
                )
                raise

            while True:
                raw_packet_header = _read_with_budget(
                    file_handle,
                    PCAP_PACKET_HEADER_SIZE,
                    bytes_read,
                    max_file_size,
                )
                bytes_read += len(raw_packet_header)
                if not raw_packet_header:
                    break
                if len(raw_packet_header) < PCAP_PACKET_HEADER_SIZE:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise PcapCorruptError(
                        "PCAP packet header is truncated at packet "
                        f"{packet_count + 1}"
                    )

                digest.update(raw_packet_header)
                try:
                    record = _parse_record_header(
                        raw_packet_header, packet_count + 1, header
                    )
                except PcapError:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise

                if packet_count >= max_packets:
                    raise PcapPacketLimitError(
                        f"PCAP contains more than {max_packets:,} packets"
                    )

                packet_data = _read_with_budget(
                    file_handle,
                    record.captured_len,
                    bytes_read,
                    max_file_size,
                )
                bytes_read += len(packet_data)
                if len(packet_data) != record.captured_len:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise PcapCorruptError(
                        "PCAP packet payload is truncated at packet "
                        f"{packet_count + 1}: expected {record.captured_len} bytes, "
                        f"got {len(packet_data)}"
                    )
                digest.update(packet_data)
                packet_count += 1

            _finish_file_check(
                capture_path,
                file_handle,
                open_fingerprint,
            )
    except PermissionError as exc:
        raise PcapError(f"PCAP file is not readable: {capture_path}") from exc
    except OSError as exc:
        if isinstance(exc, PcapError):
            raise
        raise PcapError(f"Failed to read PCAP file {capture_path}: {exc}") from exc

    digest_hex = digest.hexdigest()
    source_fingerprint = replace(open_fingerprint, sha256=digest_hex)

    return CaptureSource(
        path=capture_path,
        file_size=open_fingerprint.size,
        sha256=digest_hex,
        link_type=header.link_type,
        link_type_name=_SUPPORTED_LINK_TYPES[header.link_type],
        version_major=header.version_major,
        version_minor=header.version_minor,
        thiszone=header.thiszone,
        snaplen=header.snaplen,
        byte_order=header.byte_order,
        timestamp_precision=header.timestamp_precision,
        packet_count=packet_count,
        fingerprint=source_fingerprint,
    )


def iter_pcap_packets(
    path: str | Path,
    *,
    max_file_size: int = MAX_FILE_SIZE_BYTES,
    max_packets: int = MAX_PACKET_COUNT,
    expected_fingerprint: FileFingerprint | None = None,
) -> Iterator[CapturedPacket]:
    """Yield raw packet records from a classic PCAP file one at a time.

    The input is opened read-only and each packet's captured bytes are loaded
    only for the duration needed to produce the current record.  Exceeding the
    configured packet count raises ``PcapPacketLimitError`` rather than ending
    iteration as if the capture had been read successfully.  Pass
    ``expected_fingerprint`` from an earlier ``CaptureSource`` to require that
    this iteration reads the same file version.
    """

    capture_path, path_fingerprint = _validate_file(path, max_file_size)
    _validate_limit(max_packets, "max_packets")

    try:
        with capture_path.open("rb") as file_handle:
            open_fingerprint = _open_fingerprint(file_handle)
            _ensure_same_file(path_fingerprint, open_fingerprint, capture_path)
            _validate_opened_size(open_fingerprint, max_file_size)
            if expected_fingerprint is not None:
                _ensure_same_file(
                    expected_fingerprint,
                    open_fingerprint,
                    capture_path,
                )
            bytes_read = 0
            digest = hashlib.sha256() if expected_fingerprint is not None else None

            raw_header = _read_with_budget(
                file_handle,
                PCAP_GLOBAL_HEADER_SIZE,
                bytes_read,
                max_file_size,
            )
            bytes_read += len(raw_header)
            if digest is not None:
                digest.update(raw_header)
            if not raw_header:
                raise PcapEmptyError(f"PCAP file is empty: {capture_path}")
            if len(raw_header) < PCAP_GLOBAL_HEADER_SIZE:
                _ensure_file_still_same(
                    capture_path,
                    file_handle,
                    open_fingerprint,
                )
                raise PcapCorruptError(
                    f"PCAP global header is truncated: expected "
                    f"{PCAP_GLOBAL_HEADER_SIZE} bytes, got {len(raw_header)}"
                )
            try:
                header = _parse_header(raw_header)
            except PcapError:
                _ensure_file_still_same(
                    capture_path,
                    file_handle,
                    open_fingerprint,
                )
                raise

            packet_index = 1
            while True:
                raw_packet_header = _read_with_budget(
                    file_handle,
                    PCAP_PACKET_HEADER_SIZE,
                    bytes_read,
                    max_file_size,
                )
                bytes_read += len(raw_packet_header)
                if digest is not None:
                    digest.update(raw_packet_header)
                if not raw_packet_header:
                    break
                if len(raw_packet_header) < PCAP_PACKET_HEADER_SIZE:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise PcapCorruptError(
                        f"PCAP packet header is truncated at packet {packet_index}"
                    )
                if packet_index > max_packets:
                    raise PcapPacketLimitError(
                        f"PCAP contains more than {max_packets:,} packets"
                    )

                try:
                    record = _parse_record_header(
                        raw_packet_header, packet_index, header
                    )
                except PcapError:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise
                packet_data = _read_with_budget(
                    file_handle,
                    record.captured_len,
                    bytes_read,
                    max_file_size,
                )
                bytes_read += len(packet_data)
                if digest is not None:
                    digest.update(packet_data)
                if len(packet_data) != record.captured_len:
                    _ensure_file_still_same(
                        capture_path,
                        file_handle,
                        open_fingerprint,
                    )
                    raise PcapCorruptError(
                        "PCAP packet payload is truncated at packet "
                        f"{packet_index}: expected {record.captured_len} bytes, "
                        f"got {len(packet_data)}"
                    )

                if header.timestamp_precision == "nanoseconds":
                    timestamp_ns = (
                        record.timestamp_seconds * 1_000_000_000
                        + record.timestamp_fraction
                    )
                    timestamp_us = timestamp_ns // 1_000
                else:
                    timestamp_us = (
                        record.timestamp_seconds * 1_000_000
                        + record.timestamp_fraction
                    )
                    timestamp_ns = None

                yield CapturedPacket(
                    packet_index=packet_index,
                    timestamp_us=timestamp_us,
                    timestamp_ns=timestamp_ns,
                    timestamp_precision=header.timestamp_precision,
                    captured_len=record.captured_len,
                    wire_len=record.wire_len,
                    link_type=header.link_type,
                    data=packet_data,
                )
                packet_index += 1

            _finish_file_check(
                capture_path,
                file_handle,
                open_fingerprint,
            )
            if (
                expected_fingerprint is not None
                and expected_fingerprint.sha256 is not None
                and digest is not None
                and digest.hexdigest() != expected_fingerprint.sha256
            ):
                raise PcapFileChangedError(
                    f"PCAP content changed while being read: {capture_path}"
                )
    except PermissionError as exc:
        raise PcapError(f"PCAP file is not readable: {capture_path}") from exc
    except OSError as exc:
        if isinstance(exc, PcapError):
            raise
        raise PcapError(f"Failed to read PCAP file {capture_path}: {exc}") from exc


def calculate_sha256(
    path: str | Path,
    *,
    chunk_size: int = 1024 * 1024,
    max_file_size: int = MAX_FILE_SIZE_BYTES,
) -> str:
    """Calculate a capture file's SHA-256 digest using bounded chunks."""

    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    capture_path, path_fingerprint = _validate_file(path, max_file_size)
    digest = hashlib.sha256()

    try:
        with capture_path.open("rb") as file_handle:
            open_fingerprint = _open_fingerprint(file_handle)
            _ensure_same_file(path_fingerprint, open_fingerprint, capture_path)
            _validate_opened_size(open_fingerprint, max_file_size)
            bytes_read = 0

            while True:
                chunk = _read_with_budget(
                    file_handle,
                    chunk_size,
                    bytes_read,
                    max_file_size,
                )
                if not chunk:
                    break
                bytes_read += len(chunk)
                digest.update(chunk)

            _finish_file_check(
                capture_path,
                file_handle,
                open_fingerprint,
            )
    except PermissionError as exc:
        raise PcapError(f"PCAP file is not readable: {capture_path}") from exc
    except OSError as exc:
        raise PcapError(f"Failed to read PCAP file {capture_path}: {exc}") from exc

    return digest.hexdigest()


def _validate_file(
    path: str | Path,
    max_file_size: int,
) -> tuple[Path, FileFingerprint]:
    _validate_limit(max_file_size, "max_file_size")
    capture_path = Path(path)

    if not capture_path.exists():
        raise PcapFileNotFoundError(f"PCAP file does not exist: {capture_path}")
    if not capture_path.is_file():
        raise PcapNotAFileError(f"PCAP input is not a regular file: {capture_path}")

    try:
        path_stat = capture_path.stat()
    except OSError as exc:
        raise PcapError(f"Cannot access PCAP file {capture_path}: {exc}") from exc

    if path_stat.st_size == 0:
        raise PcapEmptyError(f"PCAP file is empty: {capture_path}")
    if path_stat.st_size > max_file_size:
        raise PcapTooLargeError(
            f"PCAP file is {path_stat.st_size:,} bytes; maximum allowed is "
            f"{max_file_size:,} bytes"
        )
    return capture_path, _fingerprint_from_stat(path_stat, source="path")


def _open_fingerprint(file_handle: BinaryIO) -> FileFingerprint:
    return _fingerprint_from_stat(os.fstat(file_handle.fileno()), source="fd")


def _fingerprint_from_stat(
    stat_result: os.stat_result,
    *,
    source: StatSource,
) -> FileFingerprint:
    device = getattr(stat_result, "st_dev", None)
    inode = getattr(stat_result, "st_ino", None)
    return FileFingerprint(
        device=device if device else None,
        inode=inode if inode else None,
        size=stat_result.st_size,
        mtime_ns=stat_result.st_mtime_ns,
        ctime_ns=stat_result.st_ctime_ns,
        source=source,
    )


def _ensure_same_file(
    expected: FileFingerprint,
    actual: FileFingerprint,
    capture_path: Path,
) -> None:
    if not _same_file_identity(expected, actual):
        raise PcapFileChangedError(
            f"PCAP file identity changed while being accessed: {capture_path}"
        )
    if not _same_file_version(expected, actual):
        raise PcapFileChangedError(
            f"PCAP file changed while being accessed: {capture_path}"
        )


def _same_file_identity(
    expected: FileFingerprint,
    actual: FileFingerprint,
) -> bool:
    return (
        expected.device == actual.device
        and expected.inode == actual.inode
    )


def _same_file_version(
    expected: FileFingerprint,
    actual: FileFingerprint,
) -> bool:
    comparable_ctime = (
        expected.source == actual.source
        or not _WINDOWS
    )
    return (
        expected.size == actual.size
        and expected.mtime_ns == actual.mtime_ns
        and (
            not comparable_ctime
            or expected.ctime_ns == actual.ctime_ns
        )
    )


def _validate_opened_size(
    fingerprint: FileFingerprint,
    max_file_size: int,
) -> None:
    if fingerprint.size > max_file_size:
        raise PcapTooLargeError(
            f"Opened PCAP file is {fingerprint.size:,} bytes; maximum "
            f"allowed is {max_file_size:,} bytes"
        )


def _read_with_budget(
    file_handle: BinaryIO,
    requested_size: int,
    bytes_read: int,
    max_file_size: int,
) -> bytes:
    remaining = max_file_size - bytes_read
    data = file_handle.read(min(requested_size, remaining + 1))
    if len(data) > remaining:
        raise PcapTooLargeError(
            f"PCAP data exceeded maximum allowed size of "
            f"{max_file_size:,} bytes"
        )
    return data


def _finish_file_check(
    capture_path: Path,
    file_handle: BinaryIO,
    initial_fingerprint: FileFingerprint,
) -> None:
    _ensure_file_still_same(
        capture_path,
        file_handle,
        initial_fingerprint,
    )


def _ensure_file_still_same(
    capture_path: Path,
    file_handle: BinaryIO,
    initial_fingerprint: FileFingerprint,
) -> None:
    final_fingerprint = _open_fingerprint(file_handle)
    _ensure_same_file(initial_fingerprint, final_fingerprint, capture_path)
    try:
        path_status = capture_path.stat()
    except OSError as exc:
        raise PcapFileChangedError(
            f"PCAP path changed while being accessed: {capture_path}"
        ) from exc
    path_fingerprint = _fingerprint_from_stat(path_status, source="path")
    _ensure_same_file(initial_fingerprint, path_fingerprint, capture_path)


def _validate_limit(value: int, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")


def _parse_header(raw_header: bytes) -> _PcapHeader:
    magic = raw_header[:4]
    magic_config = _MAGIC_VARIANTS.get(magic)
    if magic_config is None:
        raise PcapUnsupportedFormatError(
            "Unsupported capture format: expected a classic PCAP header"
        )

    byte_order, timestamp_precision = magic_config
    endian = "<" if byte_order == "little" else ">"
    (
        version_major,
        version_minor,
        thiszone,
        _sigfigs,
        snaplen,
        link_type,
    ) = struct.unpack(f"{endian}HHiIII", raw_header[4:])

    if version_major != 2 or version_minor not in (3, 4):
        raise PcapUnsupportedVersionError(
            f"Unsupported PCAP version {version_major}.{version_minor}; "
            "supported versions are 2.3 and 2.4"
        )
    if snaplen == 0:
        raise PcapCorruptError("PCAP global header has a zero snapshot length")
    if link_type not in _SUPPORTED_LINK_TYPES:
        raise PcapUnsupportedLinkTypeError(
            f"Unsupported PCAP link type {link_type}; only Ethernet "
            f"({LINKTYPE_ETHERNET}) is supported"
        )

    return _PcapHeader(
        version_major=version_major,
        version_minor=version_minor,
        thiszone=thiszone,
        snaplen=snaplen,
        link_type=link_type,
        byte_order=byte_order,
        timestamp_precision=timestamp_precision,
    )


def _parse_record_header(
    raw_header: bytes,
    packet_index: int,
    pcap_header: _PcapHeader,
) -> _PcapRecordHeader:
    endian = "<" if pcap_header.byte_order == "little" else ">"
    timestamp_seconds, timestamp_fraction, captured_len, wire_len = struct.unpack(
        f"{endian}IIII", raw_header
    )
    timestamp_scale = (
        1_000_000_000
        if pcap_header.timestamp_precision == "nanoseconds"
        else 1_000_000
    )

    if timestamp_fraction >= timestamp_scale:
        raise PcapCorruptError(
            f"Invalid timestamp fraction at packet {packet_index}: "
            f"{timestamp_fraction}"
        )
    if captured_len > pcap_header.snaplen:
        raise PcapCorruptError(
            f"Captured length {captured_len} exceeds snapshot length "
            f"{pcap_header.snaplen} at packet {packet_index}"
        )
    if wire_len < captured_len:
        raise PcapCorruptError(
            f"Wire length {wire_len} is smaller than captured length "
            f"{captured_len} at packet {packet_index}"
        )

    return _PcapRecordHeader(
        timestamp_seconds=timestamp_seconds,
        timestamp_fraction=timestamp_fraction,
        captured_len=captured_len,
        wire_len=wire_len,
    )
