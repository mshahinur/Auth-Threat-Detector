"""Correlation-based authentication threat detections."""

from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter, defaultdict, deque
from datetime import timedelta
from typing import Iterable

from .config import DetectorConfig
from .models import Alert, AuthEvent, DetectionResult, Severity


def _alert_id(rule_id: str, entity: str, first_event: AuthEvent) -> str:
    value = f"{rule_id}|{entity}|{first_event.timestamp.isoformat()}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _alert(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    username: str | None,
    source_ip: str,
    events: Iterable[AuthEvent],
    mitre_id: str,
    mitre_name: str,
    recommendation: str,
) -> Alert:
    evidence = tuple(events)
    entity = f"{source_ip}|{username or '*'}"
    return Alert(
        alert_id=_alert_id(rule_id, entity, evidence[0]),
        rule_id=rule_id,
        title=title,
        severity=severity,
        description=description,
        username=username,
        source_ip=source_ip,
        first_seen=evidence[0].timestamp,
        last_seen=evidence[-1].timestamp,
        event_count=len(evidence),
        mitre_attack_id=mitre_id,
        mitre_attack_name=mitre_name,
        recommendation=recommendation,
        evidence=evidence,
    )


def _threshold_windows(
    events: list[AuthEvent], threshold: int, window: timedelta
) -> list[tuple[AuthEvent, ...]]:
    recent: deque[AuthEvent] = deque()
    detections: list[tuple[AuthEvent, ...]] = []
    last_alert = None
    for event in events:
        while recent and event.timestamp - recent[0].timestamp > window:
            recent.popleft()
        recent.append(event)
        if len(recent) >= threshold and (
            last_alert is None or event.timestamp - last_alert > window
        ):
            detections.append(tuple(recent))
            last_alert = event.timestamp
    return detections


def _detect_brute_force(
    events: list[AuthEvent], config: DetectorConfig, window: timedelta
) -> list[Alert]:
    if not config.brute_force.enabled:
        return []
    groups: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            groups[(event.source_ip, event.username)].append(event)

    alerts: list[Alert] = []
    for (source_ip, username), group in groups.items():
        for evidence in _threshold_windows(group, config.brute_force.threshold, window):
            alerts.append(
                _alert(
                    rule_id="AUTH-BRUTE-FORCE",
                    title="Repeated authentication failures",
                    severity=config.brute_force.severity,
                    description=(
                        f"{len(evidence)} failed logins targeted '{username}' from "
                        f"{source_ip} within {config.window_minutes} minutes."
                    ),
                    username=username,
                    source_ip=source_ip,
                    events=evidence,
                    mitre_id="T1110",
                    mitre_name="Brute Force",
                    recommendation=(
                        "Review the source and account activity, rate-limit authentication, "
                        "and temporarily lock the account if the attempts are unauthorized."
                    ),
                )
            )
    return alerts


def _detect_password_spray(
    events: list[AuthEvent], config: DetectorConfig, window: timedelta
) -> list[Alert]:
    if not config.password_spray.enabled:
        return []
    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            groups[event.source_ip].append(event)

    alerts: list[Alert] = []
    for source_ip, group in groups.items():
        recent: deque[AuthEvent] = deque()
        last_alert = None
        for event in group:
            while recent and event.timestamp - recent[0].timestamp > window:
                recent.popleft()
            recent.append(event)
            counts = Counter(item.username for item in recent)
            spray_users = {
                username
                for username, count in counts.items()
                if count <= config.password_spray.max_failures_per_user
            }
            if len(spray_users) >= config.password_spray.distinct_users and (
                last_alert is None or event.timestamp - last_alert > window
            ):
                evidence = tuple(item for item in recent if item.username in spray_users)
                alerts.append(
                    _alert(
                        rule_id="AUTH-PASSWORD-SPRAY",
                        title="Possible password-spraying activity",
                        severity=config.password_spray.severity,
                        description=(
                            f"{source_ip} attempted authentication against "
                            f"{len(spray_users)} distinct accounts within "
                            f"{config.window_minutes} minutes."
                        ),
                        username=None,
                        source_ip=source_ip,
                        events=evidence,
                        mitre_id="T1110.003",
                        mitre_name="Password Spraying",
                        recommendation=(
                            "Block or challenge the source, review targeted accounts, enforce MFA, "
                            "and check for successful logins from the same source."
                        ),
                    )
                )
                last_alert = event.timestamp
    return alerts


def _detect_compromise(
    events: list[AuthEvent], config: DetectorConfig, window: timedelta
) -> list[Alert]:
    if not config.compromise.enabled:
        return []
    failures: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
    last_alerts: dict[tuple[str, str], object] = {}
    alerts: list[Alert] = []
    for event in events:
        key = (event.source_ip, event.username)
        recent = failures[key]
        while recent and event.timestamp - recent[0].timestamp > window:
            recent.popleft()
        if event.status == "failed":
            recent.append(event)
            continue
        if len(recent) < config.compromise.threshold:
            continue
        last_alert = last_alerts.get(key)
        if last_alert is not None and event.timestamp - last_alert <= window:  # type: ignore[operator]
            continue
        evidence = (*recent, event)
        alerts.append(
            _alert(
                rule_id="AUTH-FAILURE-THEN-SUCCESS",
                title="Successful login following repeated failures",
                severity=config.compromise.severity,
                description=(
                    f"A successful login to '{event.username}' from {event.source_ip} followed "
                    f"{len(recent)} recent failures."
                ),
                username=event.username,
                source_ip=event.source_ip,
                events=evidence,
                mitre_id="T1110",
                mitre_name="Brute Force",
                recommendation=(
                    "Treat as a possible account compromise: terminate active sessions, reset "
                    "credentials, confirm the login with the user, and review post-login activity."
                ),
            )
        )
        last_alerts[key] = event.timestamp
    return alerts


def _detect_blocked_sources(events: list[AuthEvent], config: DetectorConfig) -> list[Alert]:
    if not config.blocked_source.enabled or not config.blocked_source.networks:
        return []
    groups: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        address = ipaddress.ip_address(event.source_ip)
        if any(address in network for network in config.blocked_source.networks):
            groups[event.source_ip].append(event)
    return [
        _alert(
            rule_id="AUTH-BLOCKED-SOURCE",
            title="Authentication from a blocked source",
            severity=config.blocked_source.severity,
            description=f"Observed {len(group)} authentication event(s) from blocked source {source_ip}.",
            username=group[-1].username,
            source_ip=source_ip,
            events=group,
            mitre_id="T1078",
            mitre_name="Valid Accounts",
            recommendation=(
                "Confirm the blocklist entry, block the source at the appropriate control, and "
                "review affected accounts for unauthorized access."
            ),
        )
        for source_ip, group in groups.items()
    ]


def _hour_is_unusual(hour: int, start: int, end: int) -> bool:
    if start == end:
        return True
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def _detect_unusual_hours(events: list[AuthEvent], config: DetectorConfig) -> list[Alert]:
    if not config.unusual_hour.enabled:
        return []
    groups: dict[tuple[str, str, object], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "success" and _hour_is_unusual(
            event.timestamp.hour,
            config.unusual_hour.start_hour,
            config.unusual_hour.end_hour,
        ):
            groups[(event.source_ip, event.username, event.timestamp.date())].append(event)
    return [
        _alert(
            rule_id="AUTH-UNUSUAL-HOUR",
            title="Successful login during unusual hours",
            severity=config.unusual_hour.severity,
            description=(
                f"'{username}' successfully authenticated from {source_ip} during the configured "
                "unusual-hours window (evaluated in UTC)."
            ),
            username=username,
            source_ip=source_ip,
            events=group,
            mitre_id="T1078",
            mitre_name="Valid Accounts",
            recommendation=(
                "Validate the login with the account owner and compare it with the user's normal "
                "working hours and source locations before escalating."
            ),
        )
        for (source_ip, username, _date), group in groups.items()
    ]


def detect_threats(
    events: Iterable[AuthEvent], config: DetectorConfig | None = None
) -> DetectionResult:
    """Run all enabled rules over chronologically normalized events."""

    selected_config = config or DetectorConfig()
    normalized = sorted(events, key=lambda event: event.timestamp)
    window = timedelta(minutes=selected_config.window_minutes)
    alerts = [
        *_detect_brute_force(normalized, selected_config, window),
        *_detect_password_spray(normalized, selected_config, window),
        *_detect_compromise(normalized, selected_config, window),
        *_detect_blocked_sources(normalized, selected_config),
        *_detect_unusual_hours(normalized, selected_config),
    ]
    alerts.sort(key=lambda alert: (-int(alert.severity), alert.first_seen, alert.rule_id))
    return DetectionResult(events_processed=len(normalized), alerts=tuple(alerts))
