# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

from sentinel.parsers import detect_format, linux_auth, parse_lines, web_access, windows_events

AUTH_FAIL = "Dec 17 04:02:01 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2"
AUTH_OK = "Dec 17 04:05:00 web01 sshd[2212]: Accepted publickey for riyadh from 10.0.0.15 port 51000 ssh2"
SUDO = "Dec 17 10:12:00 web01 sudo[99]:   riyadh : TTY=pts/0 ; PWD=/home/riyadh ; USER=root ; COMMAND=/bin/bash"
WEB = '192.0.2.77 - - [17/Dec/2026:02:14:03 +0300] "GET /api/products?id=1%20UNION%20SELECT%201 HTTP/1.1" 500 210 "-" "sqlmap/1.8"'
WIN = '{"TimeCreated": "2026-12-17T01:20:00.1234567+03:00", "Id": 4625, "Computer": "FS01", "Data": {"TargetUserName": "administrator", "IpAddress": "203.0.113.99"}}'


def test_auth_failure():
    event = linux_auth.parse_line(AUTH_FAIL, year=2026)
    assert event.action == "auth_failure"
    assert event.src_ip == "203.0.113.45"
    assert event.user == "admin"
    assert event.timestamp.year == 2026 and event.timestamp.hour == 4


def test_auth_success_and_sudo():
    assert linux_auth.parse_line(AUTH_OK).action == "auth_success"
    sudo = linux_auth.parse_line(SUDO)
    assert sudo.action == "sudo"
    assert sudo.extra["command"] == "/bin/bash"


def test_web_line_is_decoded():
    event = web_access.parse_line(WEB)
    assert event.status == 500
    assert "UNION SELECT" in event.path
    assert event.user_agent.startswith("sqlmap")


def test_windows_json_and_legacy_date():
    event = windows_events.parse_line(WIN)
    assert event.action == "logon_failure"
    assert event.src_ip == "203.0.113.99"
    legacy = '{"TimeCreated": "/Date(1797480000000)/", "Id": 1102, "Computer": "FS01", "Data": {"SubjectUserName": "bob"}}'
    assert windows_events.parse_line(legacy).action == "log_cleared"


def test_unknown_lines_are_skipped():
    assert linux_auth.parse_line("Dec 17 04:02:01 web01 cron[1]: job started") is None
    assert windows_events.parse_line('{"TimeCreated": "2026-12-17T00:00:00", "Id": 9999}') is None


def test_format_detection():
    assert detect_format([AUTH_FAIL, AUTH_OK]) == "auth"
    assert detect_format([WEB]) == "web"
    assert detect_format([WIN]) == "windows"
    assert detect_format(["hello world"]) is None
    fmt, events = parse_lines([AUTH_OK, AUTH_FAIL])
    assert fmt == "auth" and [e.action for e in events] == ["auth_failure", "auth_success"]
