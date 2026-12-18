# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Parser for Linux auth logs (/var/log/auth.log, /var/log/secure)."""

from __future__ import annotations

import re
from datetime import datetime

from sentinel.models import Event

_PREFIX = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$")


def looks_like(line: str) -> bool:
    match = _PREFIX.match(line)
    return bool(match and match.group("proc") in {"sshd", "sudo", "su", "login"})


def parse_line(line: str, year: int | None = None) -> Event | None:
    match = _PREFIX.match(line.strip())
    if not match:
        return None
    year = year or datetime.now().year
    timestamp = datetime.strptime(f"{year} {match.group('ts')}", "%Y %b %d %H:%M:%S")
    host, proc, msg = match.group("host"), match.group("proc"), match.group("msg")

    if proc == "sshd":
        if m := _FAILED.search(msg):
            return Event(timestamp, "ssh", "auth_failure", host, m.group("ip"), m.group("user"), raw=line.strip())
        if m := _ACCEPTED.search(msg):
            return Event(
                timestamp, "ssh", "auth_success", host, m.group("ip"), m.group("user"),
                raw=line.strip(), extra={"method": m.group("method")},
            )
        if m := _INVALID.search(msg):
            return Event(timestamp, "ssh", "invalid_user", host, m.group("ip"), m.group("user") or None, raw=line.strip())
        return None

    if proc == "sudo" and (m := _SUDO.match(msg)):
        return Event(
            timestamp, "ssh", "sudo", host, None, m.group("user"), raw=line.strip(),
            extra={"target_user": m.group("target"), "command": m.group("cmd").strip()},
        )
    return None
