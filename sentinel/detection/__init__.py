# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Detection engine: runs every rule, then the anomaly model, and returns ranked alerts."""

from __future__ import annotations

from sentinel.detection.anomaly import detect_anomalies
from sentinel.detection.rules import ALL_RULES
from sentinel.models import Alert, Event


def detect(events: list[Event], use_ml: bool = True) -> list[Alert]:
    events = sorted(events, key=lambda event: event.timestamp)
    alerts: list[Alert] = []
    for rule in ALL_RULES:
        alerts.extend(rule(events))
    if use_ml:
        flagged = {alert.src_ip for alert in alerts if alert.src_ip}
        alerts.extend(detect_anomalies(events, exclude_ips=flagged))
    alerts.sort(key=lambda alert: (-alert.severity.rank, alert.first_seen))
    return alerts
