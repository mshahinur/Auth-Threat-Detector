import json
import tempfile
import unittest
from pathlib import Path

from auth_threat_detector.config import ConfigError, DetectorConfig, load_config
from auth_threat_detector.models import Severity


class ConfigTests(unittest.TestCase):
    def test_defaults_are_safe_and_documented(self) -> None:
        config = load_config()
        self.assertIsInstance(config, DetectorConfig)
        self.assertEqual(config.window_minutes, 10)
        self.assertEqual(config.compromise.severity, Severity.CRITICAL)

    def test_example_configuration_loads(self) -> None:
        config = load_config(Path(__file__).parents[1] / "config.example.json")
        self.assertEqual(config.password_spray.distinct_users, 5)
        self.assertEqual(str(config.blocked_source.networks[0]), "203.0.113.0/24")

    def test_unknown_options_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text(json.dumps({"window_minutes": 10, "rules": {}, "typo": True}))
            with self.assertRaisesRegex(ConfigError, "Unknown top-level"):
                load_config(path)

    def test_invalid_network_is_rejected(self) -> None:
        base = json.loads(
            (Path(__file__).parents[1] / "config.example.json").read_text(encoding="utf-8")
        )
        base["rules"]["blocked_source"]["networks"] = ["999.1.1.1"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad-network.json"
            path.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "Invalid blocked network"):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
