"""Configuration loading and validation."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity


class ConfigError(ValueError):
    """Raised when detector configuration is invalid."""


@dataclass(frozen=True, slots=True)
class ThresholdRule:
    enabled: bool
    threshold: int
    severity: Severity


@dataclass(frozen=True, slots=True)
class PasswordSprayRule:
    enabled: bool
    distinct_users: int
    max_failures_per_user: int
    severity: Severity


@dataclass(frozen=True, slots=True)
class BlockedSourceRule:
    enabled: bool
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    severity: Severity


@dataclass(frozen=True, slots=True)
class UnusualHourRule:
    enabled: bool
    start_hour: int
    end_hour: int
    severity: Severity


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    window_minutes: int = 10
    brute_force: ThresholdRule = field(
        default_factory=lambda: ThresholdRule(True, 5, Severity.MEDIUM)
    )
    password_spray: PasswordSprayRule = field(
        default_factory=lambda: PasswordSprayRule(True, 5, 3, Severity.HIGH)
    )
    compromise: ThresholdRule = field(
        default_factory=lambda: ThresholdRule(True, 3, Severity.CRITICAL)
    )
    blocked_source: BlockedSourceRule = field(
        default_factory=lambda: BlockedSourceRule(
            True,
            (ipaddress.ip_network("203.0.113.0/24"),),
            Severity.HIGH,
        )
    )
    unusual_hour: UnusualHourRule = field(
        default_factory=lambda: UnusualHourRule(True, 0, 5, Severity.LOW)
    )


def _expect_keys(data: dict[str, Any], allowed: set[str], context: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"Unknown {context} option(s): {', '.join(sorted(unknown))}")


def _required_bool(data: dict[str, Any], key: str, context: str) -> bool:
    value = data.get(key)
    if not isinstance(value, bool):
        raise ConfigError(f"{context}.{key} must be true or false")
    return value


def _required_int(
    data: dict[str, Any], key: str, context: str, minimum: int, maximum: int | None = None
) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{context}.{key} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        suffix = f" and at most {maximum}" if maximum is not None else ""
        raise ConfigError(f"{context}.{key} must be at least {minimum}{suffix}")
    return value


def _severity(data: dict[str, Any], context: str) -> Severity:
    value = data.get("severity")
    if not isinstance(value, str):
        raise ConfigError(f"{context}.severity must be a string")
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc


def _rule_dict(rules: dict[str, Any], name: str) -> dict[str, Any]:
    value = rules.get(name)
    if not isinstance(value, dict):
        raise ConfigError(f"rules.{name} must be an object")
    return value


def load_config(path: str | Path | None = None) -> DetectorConfig:
    """Load a strict JSON configuration, or return safe defaults."""

    if path is None:
        return DetectorConfig()

    config_path = Path(path)
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"Could not read configuration '{config_path}': {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"Invalid JSON in configuration '{config_path}' at line {exc.lineno}: {exc.msg}"
        ) from exc

    if not isinstance(raw, dict):
        raise ConfigError("Configuration root must be a JSON object")
    _expect_keys(raw, {"window_minutes", "rules"}, "top-level")
    window = _required_int(raw, "window_minutes", "configuration", 1, 1440)
    rules = raw.get("rules")
    if not isinstance(rules, dict):
        raise ConfigError("rules must be an object")
    expected_rules = {
        "brute_force",
        "password_spray",
        "compromise",
        "blocked_source",
        "unusual_hour",
    }
    _expect_keys(rules, expected_rules, "rules")
    missing = expected_rules - set(rules)
    if missing:
        raise ConfigError(f"Missing rule configuration(s): {', '.join(sorted(missing))}")

    brute = _rule_dict(rules, "brute_force")
    _expect_keys(brute, {"enabled", "threshold", "severity"}, "rules.brute_force")
    compromise = _rule_dict(rules, "compromise")
    _expect_keys(compromise, {"enabled", "threshold", "severity"}, "rules.compromise")
    spray = _rule_dict(rules, "password_spray")
    _expect_keys(
        spray,
        {"enabled", "distinct_users", "max_failures_per_user", "severity"},
        "rules.password_spray",
    )
    blocked = _rule_dict(rules, "blocked_source")
    _expect_keys(blocked, {"enabled", "networks", "severity"}, "rules.blocked_source")
    unusual = _rule_dict(rules, "unusual_hour")
    _expect_keys(
        unusual,
        {"enabled", "start_hour", "end_hour", "severity"},
        "rules.unusual_hour",
    )

    network_values = blocked.get("networks")
    if not isinstance(network_values, list) or not all(
        isinstance(value, str) for value in network_values
    ):
        raise ConfigError("rules.blocked_source.networks must be a list of IPs or CIDR strings")
    try:
        networks = tuple(ipaddress.ip_network(value, strict=False) for value in network_values)
    except ValueError as exc:
        raise ConfigError(f"Invalid blocked network: {exc}") from exc

    return DetectorConfig(
        window_minutes=window,
        brute_force=ThresholdRule(
            _required_bool(brute, "enabled", "rules.brute_force"),
            _required_int(brute, "threshold", "rules.brute_force", 2),
            _severity(brute, "rules.brute_force"),
        ),
        password_spray=PasswordSprayRule(
            _required_bool(spray, "enabled", "rules.password_spray"),
            _required_int(spray, "distinct_users", "rules.password_spray", 2),
            _required_int(
                spray, "max_failures_per_user", "rules.password_spray", 1
            ),
            _severity(spray, "rules.password_spray"),
        ),
        compromise=ThresholdRule(
            _required_bool(compromise, "enabled", "rules.compromise"),
            _required_int(compromise, "threshold", "rules.compromise", 1),
            _severity(compromise, "rules.compromise"),
        ),
        blocked_source=BlockedSourceRule(
            _required_bool(blocked, "enabled", "rules.blocked_source"),
            networks,
            _severity(blocked, "rules.blocked_source"),
        ),
        unusual_hour=UnusualHourRule(
            _required_bool(unusual, "enabled", "rules.unusual_hour"),
            _required_int(unusual, "start_hour", "rules.unusual_hour", 0, 23),
            _required_int(unusual, "end_hour", "rules.unusual_hour", 0, 23),
            _severity(unusual, "rules.unusual_hour"),
        ),
    )
