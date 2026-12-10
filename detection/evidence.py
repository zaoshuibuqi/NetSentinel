"""Structured, bounded evidence for detection and alert records."""

from __future__ import annotations

from dataclasses import asdict, dataclass


DEFAULT_EVIDENCE_LIMIT = 100


@dataclass(frozen=True, slots=True)
class DetectionEvidence:
    packet_indices: list[int]
    flow_ids: list[str]
    source_ips: list[str]
    destination_ips: list[str]
    destination_ports: list[int]
    matched_count: int
    saved_packet_count: int
    truncated: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)
