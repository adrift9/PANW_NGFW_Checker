from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote

from fastapi import Cookie, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from app import db
from app.cli.generator import generate_commands
from app.cli.validator import validate_change
from app.config import settings
from app.file_session import READ_ONLY_MESSAGE, FileConfigSession
from app.inventory_draft import DraftError, network_scope_key, object_scope_key, prepare_export_inventory
from app.models import (
    ChangeRequest,
    ConfirmRequest,
    ConnectRequest,
    DeviceCreate,
    InventoryDraftDiscardRequest,
    InventoryEditRequest,
    InventorySelectionRequest,
    LoginRequest,
)
from app.parsers.config_file import ConfigFileError, parse_config_file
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


def file_session() -> FileConfigSession | None:
    session = runtime.device_session
    return session if isinstance(session, FileConfigSession) else None


def require_writable_device(job_id: int):
    if file_session() is not None or job_id < 0:
        raise HTTPException(status_code=403, detail=READ_ONLY_MESSAGE)
    return require_device()


def _max_upload_bytes() -> int:
    return max(1, settings.max_config_upload_mb) * 1024 * 1024


def _too_large() -> HTTPException:
    return HTTPException(
        status_code=413,
        detail=f"El fichero supera el tamaño máximo de {max(1, settings.max_config_upload_mb)} MB",
    )


def _clean_filename(raw: str | None) -> str:
    name = PurePosixPath(unquote(raw or "").replace("\\", "/")).name
    name = "".join(char for char in name if char.isprintable()).strip()
    return name[:120] or "configuracion"


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "ok": True,
        "mock_ssh": settings.mock_ssh,
        "auth_required": bool(settings.app_password),
        "max_upload_bytes": _max_upload_bytes(),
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


@app.post("/api/session/upload")
async def upload_config(request: Request, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    """Load a configuration sent as the raw request body. Nothing is written to disk."""
    require_app(pa_session)
    # A non-simple content type forces a CORS preflight, so other sites can't post here.
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/octet-stream":
        raise HTTPException(status_code=415, detail="Envía el fichero como application/octet-stream")

    limit = _max_upload_bytes()
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise _too_large()
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise _too_large()
        body.extend(chunk)

    filename = _clean_filename(request.headers.get("x-config-filename"))
    kind = request.headers.get("x-config-kind") or None
    try:
        config = await run_in_threadpool(parse_config_file, bytes(body), kind)
    except ConfigFileError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception:  # noqa: BLE001
        # Never let an unexpected error carry file contents into logs or responses.
        raise HTTPException(status_code=400, detail="No se pudo procesar el fichero de configuración") from None
    finally:
        body.clear()

    session = FileConfigSession(config, filename)
    meta = {**session.connect(), "device_id": None, "device_name": filename}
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


@app.get("/api/export/set")
def export_set(
    scope: str = Query(default="context"),
    vsys: str | None = Query(default=None),
    location: str = Query(default="local"),
    device_group: str | None = Query(default=None),
    rulebase: str = Query(default="rulebase"),
    template: str | None = Query(default=None),
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    if scope not in {"context", "full"}:
        raise HTTPException(status_code=400, detail="El alcance del export debe ser context o full")
    session = require_device()
    exporter = getattr(session, "export_set", None)
    if exporter is None:
        raise HTTPException(status_code=400, detail="Esta sesión no puede exportar la configuración")
    kind = runtime.device_meta.get("kind") or getattr(session, "kind", "firewall")

    def prepare(inventory, **kwargs):
        return prepare_export_inventory(runtime.draft, inventory, **kwargs)

    try:
        payload = exporter(
            scope=scope,
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
            prepare=prepare,
        )
    except TypeError:
        payload = exporter(
            scope=scope,
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
        )
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if runtime.draft.is_dirty():
        payload.setdefault("warnings", []).insert(
            0,
            "El export usa el borrador local de la sesión (ediciones y selección). No se ha escrito nada en el equipo de origen.",
        )
    payload["kind"] = payload.get("kind") or kind
    return payload


@app.get("/api/inventory")
def inventory(
    vsys: str | None = Query(default=None),
    location: str = Query(default="local"),
    device_group: str | None = Query(default=None),
    rulebase: str = Query(default="rulebase"),
    template: str | None = Query(default=None),
    discard_draft: bool = False,
    reload: bool = False,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    kept_notice = ""
    if discard_draft:
        runtime.draft.clear()
    elif reload and runtime.draft.is_dirty():
        kept_notice = (
            "Se conservó el borrador local de la sesión. "
            "Las ediciones y la selección de export no se han descartado."
        )
    try:
        data = session.fetch_inventory(
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
            reload=reload,
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    context = data.get("context") or {}
    presented = runtime.draft.present(
        data,
        kind=data.get("kind") or runtime.device_meta.get("kind") or "firewall",
        vsys=context.get("vsys") or vsys,
        location=context.get("location") or location,
        device_group=context.get("device_group") or device_group,
        rulebase=context.get("rulebase") or rulebase,
        template=context.get("template") or template,
        kept_notice=kept_notice,
    )
    runtime.last_inventory = presented
    return presented


def _inventory_scope(payload_kind: str | None, **fields: Any) -> str:
    kind = payload_kind or runtime.device_meta.get("kind") or "firewall"
    return object_scope_key(
        kind=kind,
        vsys=fields.get("vsys"),
        location=fields.get("location") or "local",
        device_group=fields.get("device_group"),
        template=fields.get("template"),
    )


def _source_inventory(session, payload) -> dict[str, Any]:
    return session.fetch_inventory(
        vsys=payload.vsys,
        location=payload.location,
        device_group=payload.device_group,
        rulebase=payload.rulebase,
        template=payload.template,
    )


@app.post("/api/inventory/edit")
def edit_inventory(payload: InventoryEditRequest, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    try:
        source = _source_inventory(session, payload)
        kind = source.get("kind") or runtime.device_meta.get("kind") or "firewall"
        scope = _inventory_scope(kind, **payload.model_dump())
        runtime.draft.record_edit(
            scope,
            source,
            payload.model_dump(),
            network_scope_key(kind=kind, template=payload.template or (source.get("context") or {}).get("template")),
        )
    except DraftError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return inventory(
        vsys=payload.vsys,
        location=payload.location,
        device_group=payload.device_group,
        rulebase=payload.rulebase,
        template=payload.template,
        discard_draft=False,
        reload=False,
        pa_session=pa_session,
    )


@app.post("/api/inventory/selection")
def select_inventory(payload: InventorySelectionRequest, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    try:
        source = _source_inventory(session, payload)
        kind = source.get("kind") or runtime.device_meta.get("kind") or "firewall"
        scope = _inventory_scope(kind, **payload.model_dump())
        net_scope = network_scope_key(
            kind=kind, template=payload.template or (source.get("context") or {}).get("template")
        )
        presented = runtime.draft.apply_edits(source, scope, net_scope)
        runtime.draft.set_selection(
            presented,
            scope=scope,
            rulebase=payload.rulebase,
            ids=payload.ids,
            section=payload.section,
            selected=payload.selected,
            network_scope=net_scope,
        )
    except DraftError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return inventory(
        vsys=payload.vsys,
        location=payload.location,
        device_group=payload.device_group,
        rulebase=payload.rulebase,
        template=payload.template,
        discard_draft=False,
        reload=False,
        pa_session=pa_session,
    )


@app.post("/api/inventory/draft/discard")
def discard_inventory_draft(
    payload: InventoryDraftDiscardRequest, pa_session: str | None = Cookie(default=None)
) -> dict[str, Any]:
    require_app(pa_session)
    require_device()
    runtime.draft.clear()
    return inventory(
        vsys=payload.vsys,
        location=payload.location,
        device_group=payload.device_group,
        rulebase=payload.rulebase,
        template=payload.template,
        discard_draft=True,
        pa_session=pa_session,
    )


@app.post("/api/inventory/draft/undo")
def undo_inventory_draft(
    payload: InventoryDraftDiscardRequest, pa_session: str | None = Cookie(default=None)
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    try:
        source = _source_inventory(session, payload)
        kind = source.get("kind") or runtime.device_meta.get("kind") or "firewall"
        scope = _inventory_scope(kind, **payload.model_dump())
        net_scope = network_scope_key(
            kind=kind, template=payload.template or (source.get("context") or {}).get("template")
        )
        runtime.draft.undo_last(source, scope, net_scope)
    except DraftError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return inventory(
        vsys=payload.vsys,
        location=payload.location,
        device_group=payload.device_group,
        rulebase=payload.rulebase,
        template=payload.template,
        discard_draft=False,
        reload=False,
        pa_session=pa_session,
    )


@app.post("/api/changes/preview")
def preview_change(payload: ChangeRequest, pa_session: str | None = Cookie(default=None)) -> dict[str, Any]:
    require_app(pa_session)
    session = require_device()
    offline = file_session()
    if offline is not None:
        return _preview_offline(offline, payload)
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


def _preview_offline(session: FileConfigSession, payload: ChangeRequest) -> dict[str, Any]:
    try:
        context = session.resolve_context(
            vsys=payload.context.vsys,
            location=payload.context.location,
            device_group=payload.context.device_group,
            rulebase=payload.context.rulebase,
        )
        if not (context.vsys or context.device_group or "").isprintable():
            raise ValueError("El nombre del vsys o device-group contiene caracteres no válidos")
        change = payload.model_copy(update={"context": context})
        inventory_data = session.fetch_inventory(
            vsys=context.vsys,
            location=context.location,
            device_group=context.device_group,
            rulebase=context.rulebase,
        )
        warnings = validate_change(change, inventory_data)
        commands = generate_commands(change)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return session.add_job(
        context=context.model_dump(),
        action=change.action,
        object_kind=change.object_kind,
        object_name=change.name,
        commands=commands,
        warnings=warnings,
    )


@app.post("/api/changes/{job_id}/apply")
def apply_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_writable_device(job_id)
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
    runtime.draft.clear()
    updated = db.update_job(job_id, "applied", result)
    return updated or job


@app.post("/api/changes/{job_id}/commit")
def commit_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_writable_device(job_id)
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
    runtime.draft.clear()
    updated = db.update_job(job_id, "committed", result)
    return updated or job


@app.post("/api/changes/{job_id}/push")
def push_change(
    job_id: int,
    payload: ConfirmRequest,
    pa_session: str | None = Cookie(default=None),
) -> dict[str, Any]:
    require_app(pa_session)
    session = require_writable_device(job_id)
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
    runtime.last_inventory = None
    runtime.draft.clear()
    updated = db.update_job(job_id, "pushed", result)
    return updated or job


@app.get("/api/history")
def history(pa_session: str | None = Cookie(default=None)) -> list[dict[str, Any]]:
    require_app(pa_session)
    offline = file_session()
    if offline is not None:
        return [*offline.jobs, *db.list_jobs()]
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
