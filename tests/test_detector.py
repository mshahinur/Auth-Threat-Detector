import ipaddress
import unittest

from auth_threat_detector.config import (
    BlockedSourceRule,
    DetectorConfig,
    PasswordSprayRule,
    ThresholdRule,
    UnusualHourRule,
)
from auth_threat_detector.detector import detect_threats
from auth_threat_detector.models import Severity

from tests.helpers import event


class DetectorTests(unittest.TestCase):
    def quiet_config(self, **changes: object) -> DetectorConfig:
        values = {
            "window_minutes": 10,
            "brute_force": ThresholdRule(False, 5, Severity.MEDIUM),
            "password_spray": PasswordSprayRule(False, 5, 3, Severity.HIGH),
            "compromise": ThresholdRule(False, 3, Severity.CRITICAL),
            "blocked_source": BlockedSourceRule(False, (), Severity.HIGH),
            "unusual_hour": UnusualHourRule(False, 0, 5, Severity.LOW),
        }
        values.update(changes)
        return DetectorConfig(**values)  # type: ignore[arg-type]

    def test_detects_brute_force_at_threshold(self) -> None:
        events = [event(minute) for minute in range(5)]
        config = self.quiet_config(brute_force=ThresholdRule(True, 5, Severity.MEDIUM))
        result = detect_threats(events, config)
        self.assertEqual(len(result.alerts), 1)
        self.assertEqual(result.alerts[0].rule_id, "AUTH-BRUTE-FORCE")
        self.assertEqual(result.alerts[0].event_count, 5)

    def test_does_not_detect_failures_outside_window(self) -> None:
        events = [event(0), event(4), event(8), event(12), event(16)]
        config = self.quiet_config(brute_force=ThresholdRule(True, 5, Severity.MEDIUM))
        self.assertFalse(detect_threats(events, config).alerts)

    def test_detects_password_spray_across_distinct_users(self) -> None:
        events = [event(i, username=f"user-{i}", source_ip="198.51.100.7") for i in range(5)]
        config = self.quiet_config(
            password_spray=PasswordSprayRule(True, 5, 2, Severity.HIGH)
        )
        alert = detect_threats(events, config).alerts[0]
        self.assertEqual(alert.rule_id, "AUTH-PASSWORD-SPRAY")
        self.assertIsNone(alert.username)

    def test_repeated_failures_then_success_is_critical(self) -> None:
        events = [event(i) for i in range(3)] + [event(3, status="success")]
        config = self.quiet_config(compromise=ThresholdRule(True, 3, Severity.CRITICAL))
        alert = detect_threats(events, config).alerts[0]
        self.assertEqual(alert.rule_id, "AUTH-FAILURE-THEN-SUCCESS")
        self.assertEqual(alert.severity, Severity.CRITICAL)
        self.assertEqual(alert.event_count, 4)

    def test_blocked_cidr_matches_ipv4_source(self) -> None:
        config = self.quiet_config(
            blocked_source=BlockedSourceRule(
                True, (ipaddress.ip_network("203.0.113.0/24"),), Severity.HIGH
            )
        )
        result = detect_threats([event(0, source_ip="203.0.113.25")], config)
        self.assertEqual(result.alerts[0].rule_id, "AUTH-BLOCKED-SOURCE")

    def test_unusual_hour_supports_midnight_wrapping_window(self) -> None:
        config = self.quiet_config(unusual_hour=UnusualHourRule(True, 22, 5, Severity.LOW))
        events = [event(0, hour=23, status="success"), event(0, hour=12, status="success")]
        result = detect_threats(events, config)
        self.assertEqual(len(result.alerts), 1)
        self.assertEqual(result.alerts[0].rule_id, "AUTH-UNUSUAL-HOUR")

    def test_alerts_are_sorted_by_severity(self) -> None:
        config = self.quiet_config(
            blocked_source=BlockedSourceRule(
                True, (ipaddress.ip_network("203.0.113.0/24"),), Severity.HIGH
            ),
            unusual_hour=UnusualHourRule(True, 0, 5, Severity.LOW),
        )
        events = [
            event(0, hour=1, status="success", source_ip="198.51.100.1"),
            event(0, hour=12, source_ip="203.0.113.4"),
        ]
        result = detect_threats(events, config)
        self.assertEqual([alert.severity for alert in result.alerts], [Severity.HIGH, Severity.LOW])
        self.assertEqual(result.highest_severity, Severity.HIGH)


if __name__ == "__main__":
    unittest.main()
