# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Unsupervised anomaly detection over per-IP behavior profiles.

Rules catch known attack patterns. This model catches what the rules miss:
an IP whose overall behavior looks unlike everyone else in the same log window.
"""

from __future__ import annotations

from collections import defaultdict

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from sentinel.models import Alert, Event, Severity
from sentinel.detection.rules import FAILURE_ACTIONS

FEATURES = [
    "events",
    "events_per_minute",
    "failure_ratio",
    "error_ratio",
    "distinct_users",
    "distinct_paths",
    "distinct_agents",
    "night_ratio",
]
FEATURE_LABELS = {
    "events": "request volume",
    "events_per_minute": "request rate",
    "failure_ratio": "login failure rate",
    "error_ratio": "HTTP error rate",
    "distinct_users": "number of accounts tried",
    "distinct_paths": "number of distinct URLs",
    "distinct_agents": "number of user agents",
    "night_ratio": "activity between 00:00 and 06:00",
}
MIN_ENTITIES = 8
# decision_function < 0 already means "more isolated than average"; requiring a margin
# keeps ordinary variation (a busy but normal client) from becoming an alert.
SCORE_THRESHOLD = -0.2
HIGH_SEVERITY_SCORE = -0.3


def build_profiles(events: list[Event]) -> dict[str, dict[str, float]]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.src_ip:
            by_ip[event.src_ip].append(event)

    profiles = {}
    for ip, items in by_ip.items():
        n = len(items)
        span_minutes = max((items[-1].timestamp - items[0].timestamp).total_seconds() / 60, 1.0)
        auth = [e for e in items if e.action in FAILURE_ACTIONS | {"auth_success", "logon_success"}]
        web = [e for e in items if e.source == "web"]
        profiles[ip] = {
            "events": n,
            "events_per_minute": n / span_minutes,
            "failure_ratio": sum(e.action in FAILURE_ACTIONS for e in auth) / len(auth) if auth else 0.0,
            "error_ratio": sum((e.status or 0) >= 400 for e in web) / len(web) if web else 0.0,
            "distinct_users": len({e.user for e in items if e.user}),
            "distinct_paths": len({e.path for e in web if e.path}),
            "distinct_agents": len({e.user_agent for e in web if e.user_agent}),
            "night_ratio": sum(e.timestamp.hour < 6 for e in items) / n,
        }
    return profiles


def detect_anomalies(events: list[Event], exclude_ips: set[str] | None = None, threshold: float = SCORE_THRESHOLD) -> list[Alert]:
    profiles = build_profiles(events)
    if len(profiles) < MIN_ENTITIES:
        return []

    ips = list(profiles)
    raw = np.array([[profiles[ip][f] for f in FEATURES] for ip in ips], dtype=float)
    matrix = StandardScaler().fit_transform(np.log1p(raw))
    model = IsolationForest(n_estimators=200, contamination="auto", random_state=42).fit(matrix)
    scores = model.decision_function(matrix)

    by_ip = defaultdict(list)
    for event in events:
        if event.src_ip:
            by_ip[event.src_ip].append(event)

    alerts = []
    exclude_ips = exclude_ips or set()
    for index, ip in enumerate(ips):
        if scores[index] >= threshold or ip in exclude_ips:
            continue
        top = np.argsort(-np.abs(matrix[index]))[:2]
        reasons = ", ".join(
            f"{'unusually high' if matrix[index][i] > 0 else 'unusually low'} {FEATURE_LABELS[FEATURES[i]]}"
            for i in top
        )
        items = by_ip[ip]
        severity = Severity.HIGH if scores[index] < HIGH_SEVERITY_SCORE else Severity.MEDIUM
        alerts.append(Alert(
            "ml_anomaly", "Anomalous behavior", severity,
            f"{ip} behaves unlike other sources in this log: {reasons}. Anomaly score {scores[index]:.3f}.",
            items[0].timestamp, items[-1].timestamp, src_ip=ip, count=len(items),
            evidence=[e.raw for e in items[:5]], detector="ml",
        ))
    return alerts
