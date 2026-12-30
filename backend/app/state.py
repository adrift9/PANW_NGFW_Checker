from __future__ import annotations

import secrets
import time
from typing import Any

from app.config import settings
from app.inventory_draft import InventoryDraft
from app.ssh.session import PanosSession


class RuntimeState:
    def __init__(self) -> None:
        self.app_sessions: dict[str, float] = {}
        self.device_session: PanosSession | None = None
        self.device_meta: dict[str, Any] = {}
        self.last_inventory: dict[str, Any] | None = None
        self.draft = InventoryDraft()

    def login(self) -> str:
        token = secrets.token_urlsafe(32)
        self.app_sessions[token] = time.time() + settings.session_ttl_seconds
        return token

    def valid_app_session(self, token: str | None) -> bool:
        if not settings.app_password:
            return True
        if not token:
            return False
        expires = self.app_sessions.get(token)
        if not expires:
            return False
        if expires < time.time():
            self.app_sessions.pop(token, None)
            return False
        return True

    def logout(self, token: str | None) -> None:
        if token:
            self.app_sessions.pop(token, None)

    def attach_device(self, session: PanosSession, meta: dict[str, Any]) -> None:
        self.disconnect_device()
        self.device_session = session
        self.device_meta = meta
        self.last_inventory = None
        self.draft.clear()

    def disconnect_device(self) -> None:
        if self.device_session is not None:
            try:
                self.device_session.disconnect()
            finally:
                self.device_session = None
                self.device_meta = {}
                self.last_inventory = None
                self.draft.clear()
        else:
            self.draft.clear()


runtime = RuntimeState()
