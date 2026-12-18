# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Signature and threshold rules. Each rule maps events to alerts and carries a MITRE ATT&CK technique."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import timedelta

from sentinel.models import Alert, Event, Severity

FAILURE_ACTIONS = {"auth_failure", "invalid_user", "logon_failure"}
SUCCESS_ACTIONS = {"auth_success", "logon_success"}

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_GAP = timedelta(minutes=5)
SPRAY_DISTINCT_USERS = 5
ENUM_404_THRESHOLD = 20
ENUM_GAP = timedelta(minutes=2)
COMPROMISE_WINDOW = timedelta(minutes=30)

SCANNER_AGENTS = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wpscan|nuclei|acunetix|nessus|openvas|hydra|wfuzz|ffuf",
    re.IGNORECASE,
)

WEB_PAYLOADS: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(r"union(\s|\+)+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|benchmark\(|information_schema|;\s*drop\s+table", re.I),
    "Cross-site scripting": re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=", re.I),
    "Path traversal": re.compile(r"\.\./|\.\.\\|%2e%2e%2f", re.I),
    "Local file inclusion": re.compile(r"/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://filter|file://", re.I),
    "Command injection": re.compile(r";\s*(wget|curl|nc|bash|sh)\b|\|\s*(sh|bash)\b|\$\(\s*\w+|`\w+`", re.I),
}

SENSITIVE_PATHS = re.compile(
    r"/\.env\b|/\.git/|/wp-config\.php|/phpmyadmin|/\.aws/|/id_rsa|/server-status|/\.htpasswd|/config\.json|/backup\.(zip|sql|tar)",
    re.I,
)

PROCESS_SIGNATURES: list[tuple[str, re.Pattern[str], Severity, str]] = [
    ("Credential dumping tool", re.compile(r"mimikatz|sekurlsa|lsadump|procdump.*lsass", re.I), Severity.CRITICAL, "T1003"),
    ("Shadow copy deletion", re.compile(r"vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled\s+no", re.I), Severity.CRITICAL, "T1490"),
    ("Reverse shell", re.compile(r"bash\s+-i\s+>&\s*/dev/tcp|nc(\.exe)?\s+.*-e\s+\S*(sh|cmd)", re.I), Severity.CRITICAL, "T1059.004"),
    ("Encoded PowerShell", re.compile(r"powershell.*\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}", re.I), Severity.HIGH, "T1059.001"),
    ("Hidden PowerShell download", re.compile(r"powershell.*(-w(indowstyle)?\s+hidden|iex\s*\(|downloadstring|invoke-webrequest)", re.I), Severity.HIGH, "T1059.001"),
    ("Remote file download", re.compile(r"certutil.*-urlcache|bitsadmin.*/transfer|(curl|wget)\s+\S+.*\|\s*(ba)?sh", re.I), Severity.HIGH, "T1105"),
    ("Signed binary proxy execution", re.compile(r"rundll32.*javascript:|regsvr32.*/i:https?|mshta\s+https?", re.I), Severity.HIGH, "T1218"),
    ("Local account created from shell", re.compile(r"net\s+user\s+\S+\s+\S+\s+/add|useradd\s+", re.I), Severity.MEDIUM, "T1136.001"),
]

ADMIN_GROUPS = re.compile(r"administrators|domain admins|enterprise admins|sudo|wheel", re.I)


def _sessions(events: list[Event], gap: timedelta) -> Iterable[list[Event]]:
    """Split time-sorted events into bursts separated by more than `gap`."""
    current: list[Event] = []
    for event in events:
        if current and event.timestamp - current[-1].timestamp > gap:
            yield current
            current = []
        current.append(event)
    if current:
        yield current


def _by_ip(events: Iterable[Event], predicate: Callable[[Event], bool]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.src_ip and predicate(event):
            groups[event.src_ip].append(event)
    return groups


def _evidence(events: list[Event], limit: int = 5) -> list[str]:
    return [event.raw for event in events[:limit]]


def brute_force(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    failures = _by_ip(events, lambda e: e.action in FAILURE_ACTIONS)
    successes = _by_ip(events, lambda e: e.action in SUCCESS_ACTIONS)

    for ip, ip_failures in failures.items():
        for burst in _sessions(ip_failures, BRUTE_FORCE_GAP):
            if len(burst) < BRUTE_FORCE_THRESHOLD:
                continue
            users = sorted({e.user for e in burst if e.user})
            start, end = burst[0].timestamp, burst[-1].timestamp
            if len(users) >= SPRAY_DISTINCT_USERS:
                alerts.append(Alert(
                    "password_spray", "Password spraying", Severity.HIGH,
                    f"{len(burst)} failed logins against {len(users)} different accounts from {ip}.",
                    start, end, src_ip=ip, count=len(burst), mitre="T1110.003", evidence=_evidence(burst),
                ))
            else:
                alerts.append(Alert(
                    "brute_force", "Brute-force login attempt", Severity.HIGH,
                    f"{len(burst)} failed logins in {_minutes(start, end)} from {ip} targeting {', '.join(users) or 'unknown users'}.",
                    start, end, src_ip=ip, user=users[0] if len(users) == 1 else None,
                    count=len(burst), mitre="T1110.001", evidence=_evidence(burst),
                ))
            for success in successes.get(ip, []):
                if start <= success.timestamp <= end + COMPROMISE_WINDOW:
                    alerts.append(Alert(
                        "compromised_login", "Successful login after brute force", Severity.CRITICAL,
                        f"{ip} logged in as '{success.user}' after {len(burst)} failed attempts. Treat this account as compromised.",
                        success.timestamp, success.timestamp, src_ip=ip, user=success.user,
                        mitre="T1078", evidence=[*_evidence(burst, 2), success.raw],
                    ))
                    break
    return alerts


def web_scanners(events: list[Event]) -> list[Alert]:
    alerts = []
    groups = _by_ip(events, lambda e: e.source == "web" and bool(e.user_agent and SCANNER_AGENTS.search(e.user_agent)))
    for ip, hits in groups.items():
        tool = SCANNER_AGENTS.search(hits[0].user_agent or "").group(0)  # type: ignore[union-attr]
        alerts.append(Alert(
            "web_scanner", f"Vulnerability scanner detected ({tool})", Severity.MEDIUM,
            f"{len(hits)} requests from {ip} identified as {tool} by user agent.",
            hits[0].timestamp, hits[-1].timestamp, src_ip=ip, count=len(hits), mitre="T1595.002", evidence=_evidence(hits),
        ))
    return alerts


def web_payloads(events: list[Event]) -> list[Alert]:
    alerts = []
    matched: dict[str, list[tuple[Event, str]]] = defaultdict(list)
    for event in events:
        if event.source != "web" or not event.path or not event.src_ip:
            continue
        for category, pattern in WEB_PAYLOADS.items():
            if pattern.search(event.path):
                matched[event.src_ip].append((event, category))
                break
    for ip, hits in matched.items():
        categories = sorted({category for _, category in hits})
        hit_events = [event for event, _ in hits]
        succeeded = [e for e in hit_events if e.status and 200 <= e.status < 300]
        severity = Severity.CRITICAL if succeeded else Severity.HIGH
        note = f" {len(succeeded)} returned HTTP 2xx and need review." if succeeded else ""
        alerts.append(Alert(
            "web_attack", "Web application attack", severity,
            f"{len(hits)} malicious requests from {ip}: {', '.join(categories)}.{note}",
            hit_events[0].timestamp, hit_events[-1].timestamp, src_ip=ip, count=len(hits),
            mitre="T1190", evidence=_evidence(hit_events),
        ))
    return alerts


def web_enumeration(events: list[Event]) -> list[Alert]:
    alerts = []
    not_found = _by_ip(events, lambda e: e.source == "web" and e.status == 404)
    for ip, hits in not_found.items():
        for burst in _sessions(hits, ENUM_GAP):
            if len(burst) >= ENUM_404_THRESHOLD:
                alerts.append(Alert(
                    "web_enumeration", "Directory and file enumeration", Severity.MEDIUM,
                    f"{len(burst)} requests to missing resources from {ip} in {_minutes(burst[0].timestamp, burst[-1].timestamp)}.",
                    burst[0].timestamp, burst[-1].timestamp, src_ip=ip, count=len(burst),
                    mitre="T1595.003", evidence=_evidence(burst),
                ))
    return alerts


def sensitive_files(events: list[Event]) -> list[Alert]:
    alerts = []
    groups = _by_ip(events, lambda e: e.source == "web" and bool(e.path and SENSITIVE_PATHS.search(e.path)))
    for ip, hits in groups.items():
        exposed = [e for e in hits if e.status == 200]
        severity = Severity.HIGH if exposed else Severity.MEDIUM
        note = f" {len(exposed)} returned HTTP 200: the file may be exposed." if exposed else ""
        alerts.append(Alert(
            "sensitive_file_probe", "Probe for sensitive files", severity,
            f"{ip} requested {len(hits)} sensitive paths such as {hits[0].path}.{note}",
            hits[0].timestamp, hits[-1].timestamp, src_ip=ip, count=len(hits), mitre="T1083", evidence=_evidence(hits),
        ))
    return alerts


def suspicious_processes(events: list[Event]) -> list[Alert]:
    alerts = []
    for event in events:
        command = event.extra.get("command_line") or event.extra.get("command") or ""
        if not command:
            continue
        for title, pattern, severity, technique in PROCESS_SIGNATURES:
            if pattern.search(command):
                alerts.append(Alert(
                    "suspicious_process", title, severity,
                    f"{event.user or 'Unknown user'} ran a suspicious command on {event.host or 'unknown host'}: {command[:200]}",
                    event.timestamp, event.timestamp, src_ip=event.src_ip, user=event.user,
                    mitre=technique, evidence=[event.raw],
                ))
                break
    return alerts


def account_changes(events: list[Event]) -> list[Alert]:
    alerts = []
    for event in events:
        if event.action == "user_created":
            alerts.append(Alert(
                "user_created", "New local account created", Severity.MEDIUM,
                f"Account '{event.user}' was created on {event.host}.",
                event.timestamp, event.timestamp, user=event.user, mitre="T1136.001", evidence=[event.raw],
            ))
        elif event.action == "group_member_added" and ADMIN_GROUPS.search(event.extra.get("group") or ""):
            alerts.append(Alert(
                "admin_group_change", "Account added to an admin group", Severity.HIGH,
                f"{event.extra.get('member') or 'An account'} was added to '{event.extra.get('group')}' on {event.host}.",
                event.timestamp, event.timestamp, user=event.user, mitre="T1098", evidence=[event.raw],
            ))
        elif event.action == "log_cleared":
            alerts.append(Alert(
                "log_cleared", "Security log cleared", Severity.CRITICAL,
                f"The security event log was cleared on {event.host} by {event.user or 'an unknown user'}.",
                event.timestamp, event.timestamp, user=event.user, mitre="T1070.001", evidence=[event.raw],
            ))
        elif event.action == "sudo" and re.search(r"/(ba|z|da)?sh$|\bsu\b", event.extra.get("command", "")):
            alerts.append(Alert(
                "root_shell", "Root shell opened with sudo", Severity.LOW,
                f"{event.user} opened a root shell on {event.host}: {event.extra.get('command')}",
                event.timestamp, event.timestamp, user=event.user, mitre="T1548.003", evidence=[event.raw],
            ))
    return alerts


def _minutes(start, end) -> str:
    seconds = int((end - start).total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    return f"{seconds // 60}m {seconds % 60}s"


ALL_RULES = [
    brute_force,
    web_scanners,
    web_payloads,
    web_enumeration,
    sensitive_files,
    suspicious_processes,
    account_changes,
]
