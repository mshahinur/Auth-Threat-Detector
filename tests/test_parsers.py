import json
import tempfile
import unittest
from pathlib import Path

from auth_threat_detector.parsers import ParseError, ensure_unique_event_ids, parse_events


class ParserTests(unittest.TestCase):
    def test_parses_csv_and_sorts_chronologically(self) -> None:
        text = (
            "timestamp,username,source_ip,status,event_id\n"
            "2026-08-23T12:01:00+00:00,admin,192.0.2.1,success,2\n"
            "2026-08-23T12:00:00Z,admin,192.0.2.1,FAILED,1\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(text, encoding="utf-8")
            events = parse_events(path)
        self.assertEqual([item.event_id for item in events], ["1", "2"])
        self.assertEqual(events[0].status, "failed")

    def test_parses_json_object_and_jsonl(self) -> None:
        record = {
            "timestamp": "2026-08-23T12:00:00+06:00",
            "username": "alice",
            "source_ip": "2001:db8::1",
            "status": "success",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            json_path = root / "events.json"
            json_path.write_text(json.dumps({"events": [record]}), encoding="utf-8")
            jsonl_path = root / "events.jsonl"
            jsonl_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            json_events = parse_events(json_path)
            jsonl_events = parse_events(jsonl_path)
        self.assertEqual(json_events, jsonl_events)
        self.assertEqual(json_events[0].timestamp.hour, 6)

    def test_rejects_naive_timestamp(self) -> None:
        text = "timestamp,username,source_ip,status\n2026-08-23T12:00:00,admin,192.0.2.1,failed\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(ParseError, "UTC offset"):
                parse_events(path)

    def test_rejects_invalid_ip(self) -> None:
        text = "timestamp,username,source_ip,status\n2026-08-23T12:00:00Z,admin,not-an-ip,failed\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(ParseError, "invalid source IP"):
                parse_events(path)

    def test_rejects_duplicate_explicit_event_ids(self) -> None:
        text = (
            "timestamp,username,source_ip,status,event_id\n"
            "2026-08-23T12:00:00Z,admin,192.0.2.1,failed,duplicate\n"
            "2026-08-23T12:01:00Z,admin,192.0.2.1,failed,duplicate\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(ParseError, "Duplicate event_id"):
                ensure_unique_event_ids(parse_events(path))


if __name__ == "__main__":
    unittest.main()
