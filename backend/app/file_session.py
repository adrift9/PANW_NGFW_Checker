"""Read-only session backed by an uploaded configuration file, kept in memory only."""

from __future__ import annotations

import itertools
from datetime import datetime, timezone
from typing import Any

from app.models import ChangeContext
from app.parsers.config_file import PANORAMA_RULEBASES, ParsedConfig
from app.parsers.set_config import empty_inventory

READ_ONLY_MESSAGE = (
    "Modo fichero: aplicar, commit y push están desactivados. "
    "Conecta por SSH para aplicar cambios en un equipo"
)
MAX_JOBS = 100
BUCKETS = ("addresses", "address_groups", "services", "service_groups", "security_rules", "nat_rules")

# Negative ids never collide with the jobs stored in SQLite.
_job_ids = itertools.count(-1, -1)


class FileConfigSession:
    source = "file"
    host = ""
    username = ""

    def __init__(self, config: ParsedConfig, filename: str) -> None:
        self.config = config
        self.kind = config.kind
        self.filename = filename
        self.jobs: list[dict[str, Any]] = []

    def connect(self) -> dict[str, Any]:
        totals = dict.fromkeys(BUCKETS, 0)
        for buckets in self.config.scopes.values():
            for inventory in buckets.values():
                for bucket in BUCKETS:
                    totals[bucket] += len(inventory[bucket])
        default_scope = next(iter(self.config.scopes), "")
        if self.kind == "panorama":
            filled = [
                scope for scope, buckets in self.config.scopes.items()
                if any(inventory[bucket] for inventory in buckets.values() for bucket in BUCKETS)
            ]
            default_scope = filled[0] if filled else "shared"
        return {
            "source": self.source,
            "default_scope": default_scope,
            "read_only": True,
            "filename": self.filename,
            "format": self.config.format,
            "host": "",
            "username": "",
            "kind": self.kind,
            "system": self.config.system,
            "vsys": self.config.vsys,
            "device_groups": self.config.device_groups,
            "multi_vsys": self.config.multi_vsys,
            "mock": False,
            "totals": totals,
            "notices": self.config.notices,
        }

    def disconnect(self) -> None:
        self.config.scopes.clear()
        self.jobs.clear()

    def resolve_context(
        self,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
    ) -> ChangeContext:
        if self.kind == "panorama":
            if rulebase == "rulebase":
                rulebase = "pre-rulebase"
            if rulebase not in PANORAMA_RULEBASES:
                raise ValueError("Rulebase no válida: usa pre-rulebase o post-rulebase")
            if location == "device-group" or (location == "local" and device_group):
                if not device_group:
                    raise ValueError("Selecciona un device-group")
                if device_group not in self.config.device_groups:
                    raise ValueError("Ese device-group no existe en el fichero cargado")
                return ChangeContext(
                    device_kind="panorama", location="device-group", device_group=device_group, rulebase=rulebase
                )
            if location not in ("shared", "local"):
                raise ValueError("Ubicación no válida: usa shared o device-group")
            return ChangeContext(device_kind="panorama", location="shared", rulebase=rulebase)

        if not self.config.vsys:
            raise ValueError("No hay ningún fichero cargado")
        vsys = vsys or self.config.vsys[0]
        if vsys not in self.config.vsys:
            raise ValueError("Ese vsys no existe en el fichero cargado")
        return ChangeContext(
            device_kind="firewall", vsys=vsys, multi_vsys=self.config.multi_vsys,
            location="local", rulebase="rulebase",
        )

    def fetch_inventory(
        self,
        *,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
    ) -> dict[str, Any]:
        context = self.resolve_context(vsys, location, device_group, rulebase)
        if self.kind == "panorama":
            scope = "shared" if context.location == "shared" else f"dg:{context.device_group}"
            buckets = self.config.scopes.get(scope, {})
            objects = buckets.get("") or empty_inventory()
            rules = buckets.get(context.rulebase) or empty_inventory()
            inventory = {**objects, "security_rules": rules["security_rules"], "nat_rules": rules["nat_rules"]}
            inventory["zones"] = sorted({*objects["zones"], *rules["zones"]})
        else:
            inventory = dict(self.config.scopes.get(context.vsys, {}).get("") or empty_inventory())
        inventory["context"] = {
            "vsys": context.vsys,
            "location": context.location,
            "device_group": context.device_group,
            "rulebase": context.rulebase,
        }
        inventory["system"] = self.config.system
        inventory["kind"] = self.kind
        inventory["source"] = self.source
        return inventory

    def add_job(self, **fields: Any) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        job = {
            "id": next(_job_ids),
            "source": self.source,
            "read_only": True,
            "device_id": None,
            "device_name": self.filename,
            "host": "",
            "username": "",
            **fields,
            "status": "offline",
            "result": None,
            "created_at": now,
            "updated_at": now,
        }
        self.jobs.insert(0, job)
        del self.jobs[MAX_JOBS:]
        return job

    def apply_commands(self, commands: list[str]) -> str:
        raise RuntimeError(READ_ONLY_MESSAGE)

    def commit(self, description: str | None = None) -> str:
        raise RuntimeError(READ_ONLY_MESSAGE)

    def commit_all(self, device_group: str) -> str:
        raise RuntimeError(READ_ONLY_MESSAGE)
