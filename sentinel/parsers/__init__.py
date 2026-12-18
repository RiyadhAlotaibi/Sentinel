# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Log parsers with automatic format detection."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sentinel.models import Event
from sentinel.parsers import linux_auth, web_access, windows_events

PARSERS = {
    "auth": linux_auth,
    "web": web_access,
    "windows": windows_events,
}


def detect_format(lines: Iterable[str]) -> str | None:
    """Guess the log format from the first non-empty lines."""
    sample = [line for line in lines if line.strip()][:20]
    for name, parser in PARSERS.items():
        if sample and sum(parser.looks_like(line) for line in sample) >= max(1, len(sample) // 2):
            return name
    return None


def parse_lines(lines: list[str], fmt: str = "auto", year: int | None = None) -> tuple[str | None, list[Event]]:
    if fmt == "auto":
        fmt = detect_format(lines)
    if fmt is None or fmt not in PARSERS:
        return None, []
    parser = PARSERS[fmt]
    events = [event for line in lines if line.strip() and (event := parser.parse_line(line, year))]
    events.sort(key=lambda event: event.timestamp)
    return fmt, events


def parse_file(path: str | Path, fmt: str = "auto", year: int | None = None) -> tuple[str | None, list[Event]]:
    text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    return parse_lines(text.splitlines(), fmt, year)
