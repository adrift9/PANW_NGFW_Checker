from __future__ import annotations

from typing import Any, Protocol


class PanosSession(Protocol):
    host: str
    username: str
    kind: str

    def connect(self) -> dict[str, Any]:
        ...

    def disconnect(self) -> None:
        ...

    def fetch_inventory(
        self,
        *,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
        reload: bool = False,
    ) -> dict[str, Any]:
        ...

    def export_set(
        self,
        *,
        scope: str = "context",
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
        prepare=None,
    ) -> dict[str, Any]:
        ...

    def apply_commands(self, commands: list[str]) -> str:
        ...

    def commit(self, description: str | None = None) -> str:
        ...

    def commit_all(self, device_group: str) -> str:
        ...
