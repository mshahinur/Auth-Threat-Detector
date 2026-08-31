import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from auth_threat_detector.cli import main


class CliTests(unittest.TestCase):
    def test_end_to_end_writes_both_reports(self) -> None:
        source = Path(__file__).parents[1] / "sample_logs" / "auth_events.csv"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports"
            stream = StringIO()
            with redirect_stdout(stream):
                exit_code = main([str(source), "--output-dir", str(output)])
            self.assertEqual(exit_code, 0)
            self.assertTrue((output / "report.html").is_file())
            self.assertTrue((output / "report.json").is_file())
            self.assertIn("Processed 15 events", stream.getvalue())

    def test_fail_on_returns_two_after_writing_report(self) -> None:
        source = Path(__file__).parents[1] / "sample_logs" / "auth_events.csv"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports"
            with redirect_stdout(StringIO()):
                exit_code = main(
                    [str(source), "--output-dir", str(output), "--fail-on", "high"]
                )
            self.assertEqual(exit_code, 2)
            self.assertTrue((output / "report.json").is_file())

    def test_bad_input_returns_one_without_traceback(self) -> None:
        with redirect_stderr(StringIO()) as stream:
            exit_code = main(["missing.csv"])
        self.assertEqual(exit_code, 1)
        self.assertIn("error:", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
