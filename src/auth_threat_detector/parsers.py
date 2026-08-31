"""CSV, JSON, and JSON Lines authentication-event parsers."""

from __future__ import annotations

import csv
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import AuthEvent


class ParseError(ValueError):
    """Raised when an input log cannot be parsed safely."""


REQUIRED_FIELDS = {"timestamp", "username", "source_ip", "status"}
VALID_STATUSES = {"failed", "success"}


def _timestamp(value: Any, location: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ParseError(f"{location}: timestamp must be a non-empty ISO 8601 string")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ParseError(f"{location}: invalid ISO 8601 timestamp '{value}'") from exc
    if parsed.tzinfo is None:
        raise ParseError(f"{location}: timestamp must include a UTC offset or Z suffix")
    return parsed.astimezone(timezone.utc)


def _event(record: Any, location: str) -> AuthEvent:
    if not isinstance(record, dict):
        raise ParseError(f"{location}: event must be an object")
    missing = REQUIRED_FIELDS - set(record)
    if missing:
        raise ParseError(f"{location}: missing field(s): {', '.join(sorted(missing))}")

    username = record["username"]
    if not isinstance(username, str) or not username.strip():
        raise ParseError(f"{location}: username must be a non-empty string")

    source_ip = record["source_ip"]
    if not isinstance(source_ip, str):
        raise ParseError(f"{location}: source_ip must be a string")
    try:
        normalized_ip = str(ipaddress.ip_address(source_ip.strip()))
    except ValueError as exc:
        raise ParseError(f"{location}: invalid source IP '{source_ip}'") from exc

    status = record["status"]
    if not isinstance(status, str) or status.strip().lower() not in VALID_STATUSES:
        raise ParseError(f"{location}: status must be 'success' or 'failed'")

    event_id = record.get("event_id")
    if event_id is not None and not isinstance(event_id, str):
        raise ParseError(f"{location}: event_id must be a string when provided")

    return AuthEvent(
        timestamp=_timestamp(record["timestamp"], location),
        username=username.strip(),
        source_ip=normalized_ip,
        status=status.strip().lower(),
        event_id=event_id.strip() if isinstance(event_id, str) and event_id.strip() else None,
    )


def _parse_csv(path: Path) -> list[AuthEvent]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise ParseError("CSV file is empty or has no header")
            missing = REQUIRED_FIELDS - set(reader.fieldnames)
            if missing:
                raise ParseError(f"CSV header missing field(s): {', '.join(sorted(missing))}")
            return [_event(row, f"CSV row {index}") for index, row in enumerate(reader, start=2)]
    except UnicodeDecodeError as exc:
        raise ParseError(f"Input file '{path}' is not valid UTF-8") from exc
    except OSError as exc:
        raise ParseError(f"Could not read input file '{path}': {exc}") from exc


def _parse_json(path: Path) -> list[AuthEvent]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ParseError(f"Could not read input file '{path}': {exc}") from exc

    records = data.get("events") if isinstance(data, dict) else data
    if not isinstance(records, list):
        raise ParseError("JSON input must be an array or an object containing an 'events' array")
    return [_event(record, f"JSON event {index}") for index, record in enumerate(records, start=1)]


def _parse_jsonl(path: Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ParseError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc
                events.append(_event(record, f"JSONL line {line_number}"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ParseError(f"Could not read input file '{path}': {exc}") from exc
    return events


def parse_events(path: str | Path) -> list[AuthEvent]:
    """Parse and chronologically sort supported authentication log files."""

    input_path = Path(path)
    suffix = input_path.suffix.lower()
    if suffix == ".csv":
        events = _parse_csv(input_path)
    elif suffix == ".json":
        events = _parse_json(input_path)
    elif suffix in {".jsonl", ".ndjson"}:
        events = _parse_jsonl(input_path)
    else:
        raise ParseError("Unsupported input format. Use .csv, .json, .jsonl, or .ndjson")
    if not events:
        raise ParseError("Input file contains no authentication events")
    return sorted(events, key=lambda event: event.timestamp)


def ensure_unique_event_ids(events: Iterable[AuthEvent]) -> None:
    """Reject duplicate explicit event identifiers when identifiers are present."""

    seen: set[str] = set()
    for event in events:
        if event.event_id is None:
            continue
        if event.event_id in seen:
            raise ParseError(f"Duplicate event_id '{event.event_id}'")
        seen.add(event.event_id)
