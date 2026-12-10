"""Persistent alert model, status transitions, and detection deduplication."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import TYPE_CHECKING, Iterable, Literal

if TYPE_CHECKING:
    from detection.engine import DetectionEvent


AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]
VALID_ALERT_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_ALERT_STATUSES = {"open", "acknowledged", "resolved"}
_STATUS_TRANSITIONS = {
    "open": {"acknowledged", "resolved"},
    "acknowledged": {"resolved"},
    "resolved": set(),
}


class AlertError(ValueError):
    """Raised for invalid alert data or state transitions."""


@dataclass(slots=True)
class Alert:
    alert_id: str
    run_id: str
    rule_id: str
    rule_name: str
    severity: AlertSeverity
    status: AlertStatus
    source_ip: str | None
    destination_ip: str | None
    created_at: str
    updated_at: str
    title: str
    description: str
    observed_count: int
    threshold: int
    evidence: dict[str, object]
    protocol: str | None = None
    first_seen_us: int = 0
    last_seen_us: int = 0

    def __post_init__(self) -> None:
        if not self.alert_id or not self.run_id or not self.rule_id:
            raise AlertError("Alert identifiers are required")
        if self.severity not in VALID_ALERT_SEVERITIES:
            raise AlertError(f"Invalid alert severity: {self.severity!r}")
        if self.status not in VALID_ALERT_STATUSES:
            raise AlertError(f"Invalid alert status: {self.status!r}")
        if self.observed_count < 0 or self.threshold < 0:
            raise AlertError("Alert counts must be non-negative")
        if self.first_seen_us > self.last_seen_us:
            raise AlertError("Alert first_seen_us must not exceed last_seen_us")

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def update_status(self, new_status: str) -> None:
        if new_status not in VALID_ALERT_STATUSES:
            raise AlertError(f"Invalid alert status: {new_status!r}")
        if new_status == self.status:
            return
        if new_status not in _STATUS_TRANSITIONS[self.status]:
            raise AlertError(
                f"Illegal alert status transition: "
                f"{self.status} -> {new_status}"
            )
        self.status = new_status
        self.updated_at = utc_now_iso()

    def merge_detection_event(
        self,
        event: DetectionEvent,
        *,
        evidence_limit: int,
    ) -> None:
        if event.rule_id != self.rule_id:
            raise AlertError("Detection event rule does not match alert")

        self.first_seen_us = min(self.first_seen_us, event.first_seen_us)
        self.last_seen_us = max(self.last_seen_us, event.last_seen_us)
        self.observed_count = max(self.observed_count, event.observed_count)
        self.threshold = event.threshold
        self.description = event.description
        self.updated_at = utc_now_iso()
        self.evidence = _merge_evidence(
            self.evidence,
            event.evidence.to_dict(),
            evidence_limit,
        )


class AlertManager:
    """Deduplicate detection events into alerts for one analysis run."""

    def __init__(
        self,
        run_id: str,
        *,
        evidence_limit: int = 100,
    ) -> None:
        if not run_id:
            raise AlertError("run_id is required")
        if evidence_limit <= 0:
            raise AlertError("evidence_limit must be positive")
        self.run_id = run_id
        self.evidence_limit = evidence_limit
        self._alerts: dict[str, Alert] = {}
        self._dedup_keys: dict[tuple[object, ...], str] = {}

    @property
    def alerts(self) -> tuple[Alert, ...]:
        return tuple(
            sorted(
                self._alerts.values(),
                key=lambda alert: (
                    alert.first_seen_us,
                    alert.rule_id,
                    alert.alert_id,
                ),
            )
        )

    def ingest_events(
        self,
        events: Iterable[DetectionEvent],
    ) -> tuple[Alert, ...]:
        touched: dict[str, Alert] = {}
        for event in events:
            dedup_key = (
                event.rule_id,
                event.source_ip,
                event.destination_ip,
                event.protocol,
            )
            alert_id = self._dedup_keys.get(dedup_key)
            if alert_id is None:
                alert_id = _make_alert_id(self.run_id, dedup_key)
                now = utc_now_iso()
                alert = Alert(
                    alert_id=alert_id,
                    run_id=self.run_id,
                    rule_id=event.rule_id,
                    rule_name=event.rule_name,
                    severity=event.severity,
                    status="open",
                    source_ip=event.source_ip,
                    destination_ip=event.destination_ip,
                    protocol=event.protocol,
                    first_seen_us=event.first_seen_us,
                    last_seen_us=event.last_seen_us,
                    created_at=now,
                    updated_at=now,
                    title=_alert_title(event),
                    description=event.description,
                    observed_count=event.observed_count,
                    threshold=event.threshold,
                    evidence=_merge_evidence(
                        {},
                        event.evidence.to_dict(),
                        self.evidence_limit,
                    ),
                )
                self._alerts[alert_id] = alert
                self._dedup_keys[dedup_key] = alert_id
            else:
                alert = self._alerts[alert_id]
                alert.merge_detection_event(
                    event,
                    evidence_limit=self.evidence_limit,
                )
            touched[alert_id] = alert
        return tuple(touched.values())


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _make_alert_id(
    run_id: str,
    dedup_key: tuple[object, ...],
) -> str:
    digest = hashlib.sha256(repr(dedup_key).encode("utf-8")).hexdigest()[:32]
    return f"{run_id}:alert:{digest}"


def _alert_title(event: DetectionEvent) -> str:
    if event.source_ip and event.destination_ip:
        return (
            f"{event.rule_name}: {event.source_ip} -> "
            f"{event.destination_ip}"
        )
    if event.destination_ip:
        return f"{event.rule_name}: destination {event.destination_ip}"
    if event.source_ip:
        return f"{event.rule_name}: source {event.source_ip}"
    return event.rule_name


def _merge_evidence(
    existing: dict[str, object],
    incoming: dict[str, object],
    limit: int,
) -> dict[str, object]:
    merged = dict(incoming)
    for key in (
        "packet_indices",
        "flow_ids",
        "source_ips",
        "destination_ips",
        "destination_ports",
    ):
        existing_values = existing.get(key, [])
        incoming_values = incoming.get(key, [])
        values = []
        for value in list(incoming_values) + list(existing_values):
            if value not in values:
                values.append(value)
            if len(values) >= limit:
                break
        merged[key] = values
    merged["saved_packet_count"] = len(merged["packet_indices"])
    merged["matched_count"] = max(
        int(existing.get("matched_count", 0)),
        int(incoming.get("matched_count", 0)),
    )
    merged["truncated"] = bool(
        existing.get("truncated", False)
        or incoming.get("truncated", False)
        or int(merged["matched_count"]) > limit
    )
    return merged
