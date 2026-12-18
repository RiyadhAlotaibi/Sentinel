# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""Push notifications to Telegram and Discord.

Configure with environment variables:
    SENTINEL_TELEGRAM_TOKEN, SENTINEL_TELEGRAM_CHAT_ID
    SENTINEL_DISCORD_WEBHOOK
    SENTINEL_NOTIFY_MIN_SEVERITY  (low, medium, high, critical; default: high)
"""

from __future__ import annotations

import logging
import os

import httpx

from sentinel.models import Alert, Severity

log = logging.getLogger("sentinel.notify")


def _format(alert: Alert) -> str:
    lines = [
        f"[{alert.severity.value.upper()}] {alert.title}",
        alert.description,
        f"Source IP: {alert.src_ip or 'n/a'}   MITRE: {alert.mitre or 'n/a'}",
        f"Seen: {alert.first_seen:%Y-%m-%d %H:%M:%S}",
    ]
    return "\n".join(lines)


def notify(alerts: list[Alert]) -> int:
    minimum = Severity(os.getenv("SENTINEL_NOTIFY_MIN_SEVERITY", "high"))
    selected = [a for a in alerts if a.severity.rank >= minimum.rank]
    token = os.getenv("SENTINEL_TELEGRAM_TOKEN")
    chat_id = os.getenv("SENTINEL_TELEGRAM_CHAT_ID")
    webhook = os.getenv("SENTINEL_DISCORD_WEBHOOK")
    if not selected or not (webhook or (token and chat_id)):
        return 0

    sent = 0
    with httpx.Client(timeout=10) as client:
        for alert in selected[:20]:
            text = _format(alert)
            try:
                if token and chat_id:
                    client.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": text})
                if webhook:
                    client.post(webhook, json={"content": f"```\n{text}\n```"})
                sent += 1
            except httpx.HTTPError as exc:
                log.warning("Notification failed: %s", exc)
    return sent
