"""Configurable V0.1 detection rule definitions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class SynFloodRuleConfig:
    window_us: int = 10_000_000
    syn_threshold: int = 100
    unique_source_threshold: int = 5
    severity: Severity = "high"


@dataclass(frozen=True, slots=True)
class PortScanRuleConfig:
    window_us: int = 30_000_000
    unique_port_threshold: int = 20
    severity: Severity = "medium"


@dataclass(frozen=True, slots=True)
class HostScanRuleConfig:
    window_us: int = 30_000_000
    unique_host_threshold: int = 20
    severity: Severity = "medium"


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    r001: SynFloodRuleConfig = SynFloodRuleConfig()
    r002: PortScanRuleConfig = PortScanRuleConfig()
    r003: HostScanRuleConfig = HostScanRuleConfig()

    def validate(self) -> None:
        for name, config in (
            ("R001", self.r001),
            ("R002", self.r002),
            ("R003", self.r003),
        ):
            if config.window_us <= 0:
                raise ValueError(f"{name} window_us must be positive")
            if name == "R001":
                if config.syn_threshold <= 0:
                    raise ValueError("R001 syn_threshold must be positive")
                if config.unique_source_threshold <= 0:
                    raise ValueError(
                        "R001 unique_source_threshold must be positive"
                    )
            elif name == "R002":
                if config.unique_port_threshold <= 0:
                    raise ValueError(
                        "R002 unique_port_threshold must be positive"
                    )
            elif config.unique_host_threshold <= 0:
                raise ValueError(
                    "R003 unique_host_threshold must be positive"
                )
            if config.severity not in (
                "low",
                "medium",
                "high",
                "critical",
            ):
                raise ValueError(f"{name} has invalid severity")
