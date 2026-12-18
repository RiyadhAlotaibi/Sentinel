# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Core data types shared by parsers, detectors, storage and the API."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


@dataclass
class Event:
    """A single normalized log record."""

    timestamp: datetime
    source: str  # "ssh", "web" or "windows"
    action: str  # e.g. "auth_failure", "http_request", "process_start"
    host: str | None = None
    src_ip: str | None = None
    user: str | None = None
    status: int | None = None
    path: str | None = None
    user_agent: str | None = None
    raw: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


@dataclass
class Alert:
    """A detection produced by a rule or the anomaly model."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    first_seen: datetime
    last_seen: datetime
    src_ip: str | None = None
    user: str | None = None
    count: int = 1
    mitre: str | None = None
    evidence: list[str] = field(default_factory=list)
    detector: str = "rule"  # "rule" or "ml"

    @property
    def fingerprint(self) -> str:
        key = f"{self.rule_id}|{self.src_ip}|{self.user}|{self.first_seen.isoformat()}"
        return hashlib.sha1(key.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        data["fingerprint"] = self.fingerprint
        return data
