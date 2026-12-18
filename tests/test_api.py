# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

import pytest
from fastapi.testclient import TestClient

from sentinel.api import create_app
from sentinel.demo import generate


@pytest.fixture()
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "test.db"))) as test_client:
        yield test_client


@pytest.fixture()
def samples(tmp_path):
    return {path.name: path for path in generate(tmp_path / "samples")}


def upload(client, path, **headers):
    with open(path, "rb") as handle:
        return client.post("/api/ingest", files={"file": (path.name, handle)}, headers=headers)


def test_health_and_dashboard(client):
    assert client.get("/api/health").json()["status"] == "ok"
    page = client.get("/")
    assert page.status_code == 200 and "SENTINEL" in page.text


def test_ingest_stores_events_and_alerts(client, samples):
    result = upload(client, samples["auth.log"]).json()
    assert result["format"] == "auth"
    assert result["by_severity"]["critical"] >= 1

    stats = client.get("/api/stats").json()
    assert stats["events"] == result["events"]
    assert stats["alerts"] == result["alerts"]

    critical = client.get("/api/alerts", params={"severity": "critical"}).json()
    assert critical and all(a["severity"] == "critical" for a in critical)
    detail = client.get(f"/api/alerts/{critical[0]['id']}").json()
    assert detail["evidence"]


def test_reingest_does_not_duplicate_alerts(client, samples):
    first = upload(client, samples["security.jsonl"]).json()
    second = upload(client, samples["security.jsonl"]).json()
    assert first["new_alerts"] > 0 and second["new_alerts"] == 0


def test_rejects_unknown_content(client, tmp_path):
    junk = tmp_path / "junk.txt"
    junk.write_text("nothing to see here\n")
    assert upload(client, junk).status_code == 422


def test_api_key_required_when_configured(client, samples, monkeypatch):
    monkeypatch.setenv("SENTINEL_API_KEY", "s3cret")
    assert upload(client, samples["auth.log"]).status_code == 401
    assert upload(client, samples["auth.log"], **{"X-API-Key": "s3cret"}).status_code == 200


def test_missing_alert_returns_404(client):
    assert client.get("/api/alerts/999").status_code == 404
