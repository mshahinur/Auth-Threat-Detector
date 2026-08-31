"""Command-line entry point for the authentication threat detector."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import ConfigError, load_config
from .detector import detect_threats
from .models import Severity
from .parsers import ParseError, ensure_unique_event_ids, parse_events
from .report import write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auth-threat-detector",
        description="Correlate authentication logs and generate incident-ready reports.",
    )
    parser.add_argument("input", help="Path to a UTF-8 CSV, JSON, JSONL, or NDJSON event file")
    parser.add_argument("-c", "--config", help="Path to a strict JSON rule configuration")
    parser.add_argument(
        "-o", "--output-dir", default="reports", help="Report directory (default: reports)"
    )
    parser.add_argument(
        "--format",
        choices=("both", "html", "json"),
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        help="Return exit code 2 when an alert meets or exceeds this severity",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress normal terminal output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        events = parse_events(args.input)
        ensure_unique_event_ids(events)
        config = load_config(args.config)
        result = detect_threats(events, config)
        output_dir = Path(args.output_dir)
        source_name = Path(args.input).name
        written: list[Path] = []
        if args.format in {"both", "json"}:
            written.append(write_json_report(result, output_dir / "report.json", source_name))
        if args.format in {"both", "html"}:
            written.append(write_html_report(result, output_dir / "report.html", source_name))
    except (ConfigError, ParseError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if not args.quiet:
        counts = result.severity_counts
        summary = ", ".join(f"{name}={count}" for name, count in counts.items())
        print(f"Processed {result.events_processed} events; generated {len(result.alerts)} alerts ({summary}).")
        for path in written:
            print(f"Report: {path.resolve()}")

    if args.fail_on and result.highest_severity >= Severity.parse(args.fail_on):
        return 2
    return 0
