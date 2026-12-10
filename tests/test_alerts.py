from __future__ import annotations

import json

import pytest

from core.alerts import AlertError, AlertManager
from detection.engine import DetectionEvent
from detection.evidence import DetectionEvidence


RUN_ID = "alert-run"


def _event(
    *,
    rule_id: str = "R002",
    source_ip: str | None = "192.0.2.1",
    destination_ip: str | None = "198.51.100.2",
    protocol: str | None = "tcp",
    first_seen_us: int = 10,
    last_seen_us: int = 20,
    observed_count: int = 2,
    packet_indices: list[int] | None = None,
) -> DetectionEvent:
    return DetectionEvent(
        rule_id=rule_id,
        rule_name="Port Scan Suspicion",
        severity="medium",
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        first_seen_us=first_seen_us,
        last_seen_us=last_seen_us,
        observed_count=observed_count,
        threshold=2,
        description="Synthetic detection event",
        evidence=DetectionEvidence(
            packet_indices=packet_indices or [1, 2],
            flow_ids=["flow-1"],
            source_ips=[source_ip] if source_ip else [],
            destination_ips=[destination_ip] if destination_ip else [],
            destination_ports=[80, 443],
            matched_count=observed_count,
            saved_packet_count=2,
            truncated=False,
        ),
    )


def test_alert_manager_creates_alert() -> None:
    manager = AlertManager(RUN_ID)

    alerts = manager.ingest_events([_event()])

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.run_id == RUN_ID
    assert alert.rule_id == "R002"
    assert alert.status == "open"
    assert alert.severity == "medium"
    assert alert.first_seen_us == 10
    assert alert.last_seen_us == 20


def test_alert_is_json_serializable() -> None:
    alert = AlertManager(RUN_ID).ingest_events([_event()])[0]

    payload = json.loads(json.dumps(alert.to_dict()))

    assert payload["alert_id"] == alert.alert_id
    assert payload["evidence"]["packet_indices"] == [1, 2]


def test_alert_manager_deduplicates_entity_events() -> None:
    manager = AlertManager(RUN_ID)

    first = manager.ingest_events([_event()])
    second = manager.ingest_events(
        [
            _event(
                first_seen_us=5,
                last_seen_us=30,
                observed_count=3,
                packet_indices=[3],
            )
        ]
    )

    assert len(first) == 1
    assert len(second) == 1
    assert first[0].alert_id == second[0].alert_id
    assert len(manager.alerts) == 1


def test_alert_update_preserves_first_and_updates_last() -> None:
    manager = AlertManager(RUN_ID)
    alert = manager.ingest_events([_event()])[0]
    manager.ingest_events(
        [
            _event(
                first_seen_us=5,
                last_seen_us=40,
                observed_count=4,
            )
        ]
    )

    assert alert.first_seen_us == 5
    assert alert.last_seen_us == 40
    assert alert.observed_count == 4


def test_alert_evidence_is_bounded_and_keeps_full_count() -> None:
    manager = AlertManager(RUN_ID, evidence_limit=3)
    alert = manager.ingest_events(
        [
            _event(
                observed_count=50,
                packet_indices=[1, 2, 3, 4, 5],
            )
        ]
    )[0]

    evidence = alert.evidence
    assert len(evidence["packet_indices"]) <= 3
    assert evidence["matched_count"] == 50
    assert evidence["saved_packet_count"] <= 3
    assert evidence["truncated"] is True


def test_alert_status_transitions_are_validated() -> None:
    alert = AlertManager(RUN_ID).ingest_events([_event()])[0]

    alert.update_status("acknowledged")
    assert alert.status == "acknowledged"
    alert.update_status("resolved")
    assert alert.status == "resolved"

    with pytest.raises(AlertError):
        alert.update_status("open")
    with pytest.raises(AlertError):
        alert.update_status("invalid")
