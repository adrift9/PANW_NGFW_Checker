import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import settings


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    path = Path(settings.database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                username TEXT NOT NULL,
                kind TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER,
                device_name TEXT,
                host TEXT,
                username TEXT,
                context_json TEXT NOT NULL,
                action TEXT NOT NULL,
                object_kind TEXT NOT NULL,
                object_name TEXT NOT NULL,
                commands_json TEXT NOT NULL,
                warnings_json TEXT NOT NULL,
                status TEXT NOT NULL,
                result TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(settings.database_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def list_devices() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, name, host, port, username, kind, created_at FROM devices ORDER BY name"
        ).fetchall()
    return [dict(row) for row in rows]


def get_device(device_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT id, name, host, port, username, kind, created_at FROM devices WHERE id = ?",
            (device_id,),
        ).fetchone()
    return dict(row) if row else None


def create_device(name: str, host: str, port: int, username: str, kind: str) -> dict[str, Any]:
    created_at = _utcnow()
    with connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO devices (name, host, port, username, kind, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (name, host, port, username, kind, created_at),
        )
        device_id = cursor.lastrowid
    device = get_device(int(device_id))
    assert device is not None
    return device


def delete_device(device_id: int) -> bool:
    with connect() as conn:
        cursor = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
        return cursor.rowcount > 0


def create_job(
    *,
    device_id: int | None,
    device_name: str | None,
    host: str | None,
    username: str | None,
    context: dict[str, Any],
    action: str,
    object_kind: str,
    object_name: str,
    commands: list[str],
    warnings: list[str],
) -> dict[str, Any]:
    now = _utcnow()
    with connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO jobs (
                device_id, device_name, host, username, context_json, action,
                object_kind, object_name, commands_json, warnings_json, status,
                result, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                device_id,
                device_name,
                host,
                username,
                json.dumps(context),
                action,
                object_kind,
                object_name,
                json.dumps(commands),
                json.dumps(warnings),
                "preview",
                None,
                now,
                now,
            ),
        )
        job_id = int(cursor.lastrowid)
    job = get_job(job_id)
    assert job is not None
    return job


def get_job(job_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return _job_from_row(row) if row else None


def update_job(job_id: int, status: str, result: str | None = None) -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute(
            "UPDATE jobs SET status = ?, result = ?, updated_at = ? WHERE id = ?",
            (status, result, _utcnow(), job_id),
        )
    return get_job(job_id)


def list_jobs(limit: int = 100) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM jobs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_job_from_row(row) for row in rows]


def _job_from_row(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["context"] = json.loads(data.pop("context_json"))
    data["commands"] = json.loads(data.pop("commands_json"))
    data["warnings"] = json.loads(data.pop("warnings_json"))
    return data
