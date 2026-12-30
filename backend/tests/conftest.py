import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

os.environ["MOCK_SSH"] = "true"
os.environ["APP_PASSWORD"] = ""
os.environ["DATABASE_PATH"] = str(Path(__file__).resolve().parent / "test.db")

from app.config import settings
from app.main import app
from app.state import runtime


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setattr(settings, "database_path", str(db_path))
    monkeypatch.setattr(settings, "mock_ssh", True)
    monkeypatch.setattr(settings, "app_password", "")
    runtime.disconnect_device()
    from app import db

    db.init_db()
    with TestClient(app) as test_client:
        yield test_client
    runtime.disconnect_device()
    if db_path.exists():
        db_path.unlink()
