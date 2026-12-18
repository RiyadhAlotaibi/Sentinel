# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

from datetime import datetime, timedelta

from sentinel.detection import detect
from sentinel.detection.anomaly import detect_anomalies
from sentinel.detection.rules import brute_force, suspicious_processes, web_payloads, web_scanners
from sentinel.models import Event, Severity

T0 = datetime(2026, 12, 17, 4, 0, 0)


def fail(ip: str, seconds: int, user: str = "root") -> Event:
    return Event(T0 + timedelta(seconds=seconds), "ssh", "auth_failure", "web01", ip, user, raw=f"fail {ip}")


def web(ip: str, path: str, status: int = 200, agent: str = "Mozilla/5.0", seconds: int = 0) -> Event:
    return Event(T0 + timedelta(seconds=seconds), "web", "http_request", None, ip, None, status, path, agent, raw=path)


def test_few_failures_do_not_alert():
    assert brute_force([fail("203.0.113.1", i * 10) for i in range(4)]) == []


def test_brute_force_then_success_is_critical():
    events = [fail("203.0.113.1", i * 5) for i in range(10)]
    events.append(Event(T0 + timedelta(seconds=60), "ssh", "auth_success", "web01", "203.0.113.1", "root", raw="ok"))
    alerts = {a.rule_id: a for a in brute_force(events)}
    assert alerts["brute_force"].count == 10
    assert alerts["brute_force"].mitre == "T1110.001"
    assert alerts["compromised_login"].severity is Severity.CRITICAL


def test_failures_spread_out_are_not_a_burst():
    assert brute_force([fail("203.0.113.1", i * 600) for i in range(10)]) == []


def test_password_spray():
    events = [fail("198.51.100.5", i * 3, user=f"user{i}") for i in range(8)]
    (alert,) = brute_force(events)
    assert alert.rule_id == "password_spray"


def test_sql_injection_with_success_is_critical():
    (alert,) = web_payloads([web("192.0.2.9", "/item?id=1 UNION SELECT password FROM users", 200)])
    assert "SQL injection" in alert.description
    assert alert.severity is Severity.CRITICAL


def test_scanner_user_agent():
    (alert,) = web_scanners([web("192.0.2.9", "/", agent="Nikto/2.5.0")])
    assert "Nikto" in alert.title


def test_suspicious_processes():
    event = Event(T0, "windows", "process_start", "FS01", None, "bob",
                  extra={"command_line": "vssadmin.exe delete shadows /all /quiet"})
    (alert,) = suspicious_processes([event])
    assert alert.severity is Severity.CRITICAL and alert.mitre == "T1490"
    benign = Event(T0, "windows", "process_start", "FS01", None, "bob", extra={"command_line": "notepad.exe notes.txt"})
    assert suspicious_processes([benign]) == []


def test_anomaly_needs_enough_sources():
    assert detect_anomalies([web(f"100.64.0.{i}", "/") for i in range(3)]) == []


def test_anomaly_flags_outlier():
    events = []
    for i in range(30):
        for j in range(6):
            events.append(web(f"100.64.0.{i}", f"/page{j % 3}", seconds=3600 * 10 + i * 60 + j * 20))
    for k in range(300):
        events.append(web("198.51.100.200", f"/api?page={k}", seconds=3600 + k))
    alerts = detect_anomalies(events)
    assert [a.src_ip for a in alerts] == ["198.51.100.200"]
    assert alerts[0].detector == "ml"


def test_anomaly_ignores_normal_variation(tmp_path):
    from sentinel.demo import generate
    from sentinel.parsers import parse_file

    windows = parse_file(generate(tmp_path)[2])[1]
    flagged = {a.src_ip for a in detect_anomalies(windows, exclude_ips={"203.0.113.99"})}
    assert not any(ip.startswith("10.") for ip in flagged)


def test_full_demo_scenario(tmp_path):
    from sentinel.demo import generate
    from sentinel.parsers import parse_file

    events = []
    for path in generate(tmp_path):
        events.extend(parse_file(path)[1])
    rules = {alert.rule_id for alert in detect(events)}
    assert {"brute_force", "compromised_login", "password_spray", "web_attack", "web_scanner",
            "web_enumeration", "sensitive_file_probe", "suspicious_process", "user_created",
            "admin_group_change", "log_cleared", "ml_anomaly"} <= rules
