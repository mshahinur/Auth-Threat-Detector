"""Core immutable data models used by the detector."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered alert severities."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(item.label for item in cls)
            raise ValueError(f"Unknown severity '{value}'. Expected one of: {choices}") from exc


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """A normalized authentication event."""

    timestamp: datetime
    username: str
    source_ip: str
    status: str
    event_id: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "username": self.username,
            "source_ip": self.source_ip,
            "status": self.status,
            "event_id": self.event_id,
        }


@dataclass(frozen=True, slots=True)
class Alert:
    """A correlated security finding with supporting evidence."""

    alert_id: str
    rule_id: str
    title: str
    severity: Severity
    description: str
    username: str | None
    source_ip: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    mitre_attack_id: str
    mitre_attack_name: str
    recommendation: str
    evidence: tuple[AuthEvent, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "description": self.description,
            "username": self.username,
            "source_ip": self.source_ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": self.event_count,
            "mitre_attack": {
                "technique_id": self.mitre_attack_id,
                "technique_name": self.mitre_attack_name,
            },
            "recommendation": self.recommendation,
            "evidence": [event.to_dict() for event in self.evidence],
        }


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Complete result of one detector run."""

    events_processed: int
    alerts: tuple[Alert, ...]

    @property
    def highest_severity(self) -> Severity:
        return max((alert.severity for alert in self.alerts), default=Severity.INFO)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {severity.label: 0 for severity in Severity if severity is not Severity.INFO}
        for alert in self.alerts:
            if alert.severity is not Severity.INFO:
                counts[alert.severity.label] += 1
        return counts
