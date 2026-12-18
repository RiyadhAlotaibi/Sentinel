# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Parser for Nginx and Apache access logs in the combined format."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote_plus

from sentinel.models import Event

_COMBINED = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>HTTP/[\d.]+))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


def looks_like(line: str) -> bool:
    return bool(_COMBINED.match(line))


def parse_line(line: str, year: int | None = None) -> Event | None:
    match = _COMBINED.match(line.strip())
    if not match:
        return None
    timestamp = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    user = match.group("user")
    return Event(
        timestamp=timestamp,
        source="web",
        action="http_request",
        src_ip=match.group("ip"),
        user=None if user == "-" else user,
        status=int(match.group("status")),
        path=unquote_plus(match.group("path")),
        user_agent=match.group("agent") or None,
        raw=line.strip(),
        extra={"method": match.group("method")},
    )
