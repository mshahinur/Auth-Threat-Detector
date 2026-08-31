"""Shared test fixtures."""

from datetime import datetime, timezone

from auth_threat_detector.models import AuthEvent


def event(
    minute: int,
    *,
    username: str = "admin",
    source_ip: str = "192.0.2.10",
    status: str = "failed",
    hour: int = 12,
    event_id: str | None = None,
) -> AuthEvent:
    return AuthEvent(
        timestamp=datetime(2026, 8, 23, hour, minute, tzinfo=timezone.utc),
        username=username,
        source_ip=source_ip,
        status=status,
        event_id=event_id,
    )
