from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Cookie, FastAPI, HTTPException, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import db
from app.cli.generator import generate_commands
from app.cli.validator import validate_change
from app.config import settings
from app.models import ChangeRequest, ConfirmRequest, ConnectRequest, DeviceCreate, LoginRequest
from app.ssh.factory import create_session
from app.state import runtime

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

app = FastAPI(title="Palo Alto Console", version="1.0.0")


@app.on_event("startup")
def startup() -> None:
    db.init_db()


def require_app(session_token: str | None) -> None:
    if not runtime.valid_app_session(session_token):
        raise HTTPException(status_code=401, detail="Hay que iniciar sesión en la aplicación")


def require_device():
    if runtime.device_session is None:
        raise HTTPException(status_code=409, detail="No hay un firewall o Panorama conectado")
    return runtime.device_session


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "mock_ssh": settings.mock_ssh,
        "auth_required": bool(settings.app_password),
    }


@app.post("/api/login")
def login(payload: LoginRequest, response: Response) -> dict[str, Any]:
    if settings.app_password and payload.password != settings.app_password:
        raise HTTPException(status_code=401, detail="Password de aplicación incorrecto")
    token = runtime.login()
    response.set_cookie("pa_session", token, httponly=True, samesite="lax")
    return {"ok": True, "auth_required": bool(settings.app_password)}


@app.post("/api/logout")
def logout(response: Response, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    runtime.logout(pa_session)
    runtime.disconnect_device()
    response.delete_cookie("pa_session")
    return {"ok": True}


@app.get("/api/devices")
def devices(pa_session: str | None = Cookie(default=None)) -> list[dict[str, Any]]:
    require_app(pa_session)
    return db.list_devices()


@app.post("/api/devices")
def add_device(payload: DeviceCreate, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    return db.create_device(payload.name, payload.host, payload.port, payload.username, payload.kind)


@app.delete("/api/devices/{device_id}")
def remove_device(device_id: int, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    if not db.delete_device(device_id):
        raise HTTPException(status_code=404, detail="Dispositivo no encontrado")
    return {"ok": True}


@app.post("/api/session/connect")
def connect_device(payload: ConnectRequest, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    device = db.get_device(payload.device_id) if payload.device_id else None
    host = device["host"] if device else payload.host
    username = device["username"] if device else payload.username
    port = device["port"] if device else payload.port
    kind = device["kind"] if device else payload.kind
    if not host or not username:
        raise HTTPException(status_code=400, detail="Faltan host y usuario SSH")
    session = create_session(host=host, username=username, password=payload.password, port=port, kind=kind)
    try:
        summary = session.connect()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    meta = {
        **summary,
        "device_id": device["id"] if device else None,
        "device_name": device["name"] if device else host,
    }
    runtime.attach_device(session, meta)
    return meta


@app.post("/api/session/disconnect")
def disconnect_device(pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    runtime.disconnect_device()
    return {"ok": True}


@app.get("/api/session/status")
def session_status(pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    if runtime.device_session is None:
        return {"connected": False, "mock_ssh": settings.mock_ssh}
    return {"connected": True, "mock_ssh": settings.mock_ssh, **runtime.device_meta}


@app.get("/api/inventory")
def inventory(
    vsys: str | None = Query(default=None),
    location: str = Query(default="local"),
    device_group: str | None = Query(default=None),
    rulebase: str = Query(default="rulebase"),
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    try:
        data = session.fetch_inventory(
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    runtime.last_inventory = data
    return data


@app.post("/api/changes/preview")
def preview_change(payload: ChangeRequest, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    inventory_data = runtime.last_inventory
    if inventory_data is None:
        inventory_data = session.fetch_inventory(
            vsys=payload.context.vsys,
            location=payload.context.location,
            device_group=payload.context.device_group,
            rulebase=payload.context.rulebase,
        )
        runtime.last_inventory = inventory_data
    try:
        warnings = validate_change(payload, inventory_data)
        commands = generate_commands(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    job = db.create_job(
        device_id=runtime.device_meta.get("device_id"),
        device_name=runtime.device_meta.get("device_name"),
        host=runtime.device_meta.get("host"),
        username=runtime.device_meta.get("username"),
        context=payload.context.model_dump(),
        action=payload.action,
        object_kind=payload.object_kind,
        object_name=payload.name,
        commands=commands,
        warnings=warnings,
    )
    return job


@app.post("/api/changes/{job_id}/apply")
def apply_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    job = _job_or_404(job_id)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Hay que confirmar la aplicación al candidate")
    if job["status"] not in {"preview", "failed"}:
        raise HTTPException(status_code=409, detail="Este cambio ya no está pendiente de aplicar")
    try:
        result = session.apply_commands(job["commands"])
    except Exception as exc:  # noqa: BLE001
        db.update_job(job_id, "failed", str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    runtime.last_inventory = None
    updated = db.update_job(job_id, "applied", result)
    return updated or job


@app.post("/api/changes/{job_id}/commit")
def commit_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    job = _job_or_404(job_id)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Hay que confirmar el commit")
    if job["status"] != "applied":
        raise HTTPException(status_code=409, detail="Primero hay que aplicar el cambio al candidate")
    try:
        result = session.commit(description=f"console job {job_id}")
    except Exception as exc:  # noqa: BLE001
        db.update_job(job_id, "failed", str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    runtime.last_inventory = None
    updated = db.update_job(job_id, "committed", result)
    return updated or job


@app.post("/api/changes/{job_id}/push")
def push_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    job = _job_or_404(job_id)
    if not payload.confirm:
        raise HTTPException(status_code=400, detail="Hay que confirmar el push a los firewalls")
    if runtime.device_meta.get("kind") != "panorama":
        raise HTTPException(status_code=400, detail="El push solo aplica a Panorama")
    if job["status"] != "committed":
        raise HTTPException(status_code=409, detail="Primero hay que hacer commit en Panorama")
    device_group = payload.device_group or job["context"].get("device_group")
    if not device_group:
        raise HTTPException(status_code=400, detail="Indica el device-group a empujar")
    try:
        result = session.commit_all(device_group)
    except Exception as exc:  # noqa: BLE001
        db.update_job(job_id, "failed", str(exc))
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    updated = db.update_job(job_id, "pushed", result)
    return updated or job


@app.get("/api/history")
def history(pa_session: str | None = Cookie(default=None)) -> list[dict[str, Any]]:
    require_app(pa_session)
    return db.list_jobs()


def _job_or_404(job_id: int) -> dict[str, Any]:
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Trabajo no encontrado")
    return job


if FRONTEND_DIR.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIR), name="assets")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")
