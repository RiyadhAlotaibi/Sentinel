# Sentinel - AI-assisted threat detection
# Copyright (c) 2026 Riyadh Alotaibi (https://github.com/RiyadhAlotaibi)
# Licensed under the MIT License. See LICENSE in the project root.

"""REST API and dashboard server."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import BackgroundTasks, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from sentinel import __version__
from sentinel.detection import detect
from sentinel.notify import notify
from sentinel.parsers import PARSERS, parse_lines
from sentinel.storage import Store

STATIC_DIR = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


def create_app(db_path: str | None = None) -> FastAPI:
    db_path = db_path or os.getenv("SENTINEL_DB", "sentinel.db")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store = Store(db_path)
        yield
        app.state.store.close()

    app = FastAPI(
        title="Sentinel",
        version=__version__,
        description="AI-assisted threat detection for Linux, Windows and web server logs. Built by Riyadh Alotaibi.",
        contact={"name": "Riyadh Alotaibi", "url": "https://github.com/RiyadhAlotaibi"},
        license_info={"name": "MIT", "url": "https://github.com/RiyadhAlotaibi/sentinel/blob/main/LICENSE"},
        lifespan=lifespan,
    )

    def store() -> Store:
        return app.state.store

    def require_key(x_api_key: str | None) -> None:
        expected = os.getenv("SENTINEL_API_KEY")
        if expected and x_api_key != expected:
            raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/stats")
    def stats():
        return store().stats()

    @app.get("/api/alerts")
    def alerts(
        severity: Annotated[str | None, Query(pattern="^(low|medium|high|critical)$")] = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    ):
        return store().list_alerts(severity, limit)

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: int):
        found = store().get_alert(alert_id)
        if not found:
            raise HTTPException(status_code=404, detail="Alert not found")
        return found

    @app.get("/api/events")
    def events(
        source: Annotated[str | None, Query(pattern="^(ssh|web|windows)$")] = None,
        ip: str | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    ):
        return store().list_events(source, ip, limit)

    @app.post("/api/ingest")
    async def ingest(
        background: BackgroundTasks,
        file: Annotated[UploadFile, File()],
        fmt: Annotated[str, Form()] = "auto",
        use_ml: Annotated[bool, Form()] = True,
        x_api_key: Annotated[str | None, Header()] = None,
    ):
        require_key(x_api_key)
        if fmt != "auto" and fmt not in PARSERS:
            raise HTTPException(status_code=400, detail=f"Unknown format. Use auto, {', '.join(PARSERS)}")
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="File larger than 50 MB")
        detected, parsed = parse_lines(data.decode("utf-8-sig", errors="replace").splitlines(), fmt)
        if not parsed:
            raise HTTPException(status_code=422, detail="No supported log lines found in the file")

        found = detect(parsed, use_ml=use_ml)
        store().add_events(parsed)
        new_alerts = store().add_alerts(found)
        background.add_task(notify, new_alerts)
        return {
            "file": file.filename,
            "format": detected,
            "events": len(parsed),
            "alerts": len(found),
            "new_alerts": len(new_alerts),
            "by_severity": {
                level: sum(a.severity.value == level for a in found) for level in ("critical", "high", "medium", "low")
            },
        }

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    return app


app = create_app()
