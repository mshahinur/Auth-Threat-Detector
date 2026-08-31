import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from auth_threat_detector.config import DetectorConfig
from auth_threat_detector.detector import detect_threats
from auth_threat_detector.report import render_html_report, write_json_report

from tests.helpers import event


class ReportTests(unittest.TestCase):
    def test_html_escapes_untrusted_log_values(self) -> None:
        events = [
            event(i, username="<script>alert(1)</script>", source_ip="192.0.2.8")
            for i in range(5)
        ]
        report = render_html_report(
            detect_threats(events, DetectorConfig()),
            "<untrusted>.csv",
            datetime(2026, 8, 23, tzinfo=timezone.utc),
        )
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
        self.assertIn("&lt;untrusted&gt;.csv", report)

    def test_json_report_has_stable_schema(self) -> None:
        events = [event(i) for i in range(5)]
        result = detect_threats(events)
        with tempfile.TemporaryDirectory() as directory:
            path = write_json_report(
                result,
                Path(directory) / "report.json",
                "events.csv",
                datetime(2026, 8, 23, tzinfo=timezone.utc),
            )
            document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["report"]["events_processed"], 5)
        self.assertEqual(document["alerts"][0]["rule_id"], "AUTH-BRUTE-FORCE")
        self.assertIn("evidence", document["alerts"][0])


if __name__ == "__main__":
    unittest.main()
