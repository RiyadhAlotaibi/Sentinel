# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Parser for Windows Security events exported as JSON lines.

Export example (PowerShell, run as administrator):

    Get-WinEvent -LogName Security -MaxEvents 5000 |
      ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        [pscustomobject]@{ TimeCreated = $_.TimeCreated.ToString('o'); Id = $_.Id;
          Computer = $_.MachineName; Data = $d } | ConvertTo-Json -Compress } |
      Out-File security.jsonl -Encoding utf8
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sentinel.models import Event

_ACTIONS = {
    4624: "logon_success",
    4625: "logon_failure",
    4688: "process_start",
    4720: "user_created",
    4732: "group_member_added",
    1102: "log_cleared",
}


def looks_like(line: str) -> bool:
    line = line.strip()
    if not line.startswith("{"):
        return False
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return False
    return "Id" in data and "TimeCreated" in data


def _parse_time(value: str) -> datetime:
    value = value.strip()
    if value.startswith("/Date("):  # ConvertTo-Json on Windows PowerShell 5.1
        millis = int(value[6:].split(")")[0].split("+")[0].split("-")[0])
        return datetime.fromtimestamp(millis / 1000)
    value = value.replace("Z", "+00:00")
    if "." in value:  # Python 3.10 accepts exactly 6 fractional digits
        head, _, tail = value.partition(".")
        digits = tail[: len(tail) - len(tail.lstrip("0123456789"))]
        zone = tail[len(digits):]
        value = f"{head}.{digits[:6].ljust(6, '0')}{zone}"
    return datetime.fromisoformat(value).replace(tzinfo=None)


def _clean(value: Any) -> str | None:
    if value in (None, "", "-", "::1", "127.0.0.1"):
        return None
    return str(value)


def parse_line(line: str, year: int | None = None) -> Event | None:
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    event_id = int(record.get("Id", 0))
    action = _ACTIONS.get(event_id)
    if action is None:
        return None
    data = record.get("Data") or {}
    # In 4732 TargetUserName is the group; the acting account is SubjectUserName.
    user = data.get("SubjectUserName") if event_id in (4732, 1102) else data.get("TargetUserName") or data.get("SubjectUserName")
    return Event(
        timestamp=_parse_time(str(record["TimeCreated"])),
        source="windows",
        action=action,
        host=record.get("Computer"),
        src_ip=_clean(data.get("IpAddress")),
        user=_clean(user),
        raw=line.strip(),
        extra={
            "event_id": event_id,
            "process": data.get("NewProcessName"),
            "command_line": data.get("CommandLine"),
            "group": data.get("TargetUserName") if event_id == 4732 else None,
            "member": data.get("MemberName"),
            "logon_type": data.get("LogonType"),
        },
    )
