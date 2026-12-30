"""Read-only session backed by an uploaded configuration file, kept in memory only."""

from __future__ import annotations

import itertools
from datetime import datetime, timezone
from typing import Any

from app.cli.export import build_export_payload, export_from_inventory, merge_exports
from app.models import ChangeContext
from app.parsers.config_file import PANORAMA_RULEBASES, ParsedConfig
from app.parsers.network import NETWORK_BUCKETS
from app.parsers.set_config import empty_inventory

READ_ONLY_MESSAGE = (
    "Modo fichero: aplicar, commit y push están desactivados. "
    "Conecta por SSH para aplicar cambios en un equipo"
)
MAX_JOBS = 100
BUCKETS = ("addresses", "address_groups", "services", "service_groups", "security_rules", "nat_rules")
NETWORK_COUNT_BUCKETS = (
    "zone_details", "interfaces", "virtual_routers", "ipsec_tunnels", "ike_gateways", "sdwan_interfaces",
)

# Negative ids never collide with the jobs stored in SQLite.
_job_ids = itertools.count(-1, -1)


def _merge_network(target: dict[str, Any], source: dict[str, Any]) -> None:
    target["zones"] = sorted({*(target.get("zones") or []), *(source.get("zones") or [])})
    for bucket in NETWORK_BUCKETS:
        target[bucket] = source.get(bucket) or {}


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
        totals = dict.fromkeys((*BUCKETS, *NETWORK_COUNT_BUCKETS), 0)
        for scope, buckets in self.config.scopes.items():
            if self.kind == "panorama" and scope.startswith("tpl:"):
                inventory = buckets.get("") or empty_inventory()
                for bucket in NETWORK_COUNT_BUCKETS:
                    totals[bucket] += len(inventory.get(bucket) or {})
                continue
            for inventory in buckets.values():
                for bucket in BUCKETS:
                    totals[bucket] += len(inventory[bucket])
                if self.kind != "panorama":
                    for bucket in NETWORK_COUNT_BUCKETS:
                        totals[bucket] += len(inventory.get(bucket) or {})
        default_scope = next(iter(self.config.scopes), "")
        if self.kind == "panorama":
            filled = [
                scope for scope, buckets in self.config.scopes.items()
                if not scope.startswith("tpl:")
                and any(inventory[bucket] for inventory in buckets.values() for bucket in BUCKETS)
            ]
            default_scope = filled[0] if filled else "shared"
        return {
            "source": self.source,
            "default_scope": default_scope,
            "default_template": self.config.templates[0] if self.config.templates else "",
            "read_only": True,
            "filename": self.filename,
            "format": self.config.format,
            "host": "",
            "username": "",
            "kind": self.kind,
            "system": self.config.system,
            "vsys": self.config.vsys,
            "device_groups": self.config.device_groups,
            "templates": self.config.templates,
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
        template: str | None = None,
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
        template: str | None = None,
        reload: bool = False,
    ) -> dict[str, Any]:
        del reload
        context = self.resolve_context(vsys, location, device_group, rulebase)
        selected_template = self._resolve_template(template)
        if self.kind == "panorama":
            scope = "shared" if context.location == "shared" else f"dg:{context.device_group}"
            buckets = self.config.scopes.get(scope, {})
            objects = buckets.get("") or empty_inventory()
            rules = buckets.get(context.rulebase) or empty_inventory()
            inventory = {**objects, "security_rules": rules["security_rules"], "nat_rules": rules["nat_rules"]}
            inventory["zones"] = sorted({*objects["zones"], *rules["zones"]})
            if selected_template:
                network = self.config.scopes.get(f"tpl:{selected_template}", {}).get("") or empty_inventory()
                _merge_network(inventory, network)
        else:
            inventory = dict(self.config.scopes.get(context.vsys, {}).get("") or empty_inventory())
        inventory["context"] = {
            "vsys": context.vsys,
            "location": context.location,
            "device_group": context.device_group,
            "rulebase": context.rulebase,
            "template": selected_template,
        }
        inventory["system"] = self.config.system
        inventory["kind"] = self.kind
        inventory["source"] = self.source
        inventory["templates"] = list(self.config.templates)
        return inventory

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
        selected = self._resolve_template(template)
        parts: list[tuple[list[str], list[str]]] = []
        if self.kind == "panorama":
            if scope == "full":
                targets: list[tuple[str, str | None]] = [
                    ("shared", None),
                    *[("device-group", name) for name in self.config.device_groups],
                ]
            else:
                context = self.resolve_context(vsys, location, device_group, rulebase)
                targets = [(context.location, context.device_group)]
            include_network = True
            extra_warnings: list[str] = []
            for loc, group in targets:
                pre = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="pre-rulebase", template=selected
                )
                post = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="post-rulebase", template=selected
                )
                if prepare is not None:
                    pre, pre_warns = prepare(
                        pre,
                        kind="panorama",
                        location=loc,
                        device_group=group,
                        rulebase="pre-rulebase",
                        template=selected,
                    )
                    post, post_warns = prepare(
                        post,
                        kind="panorama",
                        location=loc,
                        device_group=group,
                        rulebase="post-rulebase",
                        template=selected,
                    )
                    extra_warnings.extend(pre_warns)
                    extra_warnings.extend(post_warns)
                parts.append(
                    export_from_inventory(
                        pre,
                        kind="panorama",
                        location=loc,
                        device_group=group,
                        template=selected,
                        include_network=include_network,
                        extra_rule_inventories=[("pre-rulebase", pre), ("post-rulebase", post)],
                    )
                )
                include_network = False
        else:
            names = list(self.config.vsys) if scope == "full" else None
            if names is None:
                context = self.resolve_context(vsys, location, device_group, rulebase)
                names = [context.vsys or "vsys1"]
            include_network = True
            extra_warnings = []
            for name in names:
                inventory = self.fetch_inventory(vsys=name)
                if prepare is not None:
                    inventory, warns = prepare(
                        inventory,
                        kind="firewall",
                        vsys=name,
                        rulebase="rulebase",
                    )
                    extra_warnings.extend(warns)
                parts.append(
                    export_from_inventory(
                        inventory,
                        kind="firewall",
                        vsys=name,
                        multi_vsys=self.config.multi_vsys,
                        include_network=include_network,
                    )
                )
                include_network = False
        commands, warnings = merge_exports(parts)
        for warning in extra_warnings:
            if warning not in warnings:
                warnings.append(warning)
        if self.source == "file":
            warnings.insert(
                0,
                "Modo fichero: el export se regenera a partir del inventario parseado. Los secretos no se incluyen.",
            )
        else:
            warnings.insert(
                0,
                "El export se regenera a partir de la running-config importada. Los secretos no se incluyen.",
            )
        return build_export_payload(
            commands=commands,
            warnings=warnings,
            scope=scope,
            source=self.source,
            method="inventory",
            kind=self.kind,
            system=self.config.system,
        )

    def _resolve_template(self, template: str | None) -> str | None:
        if self.kind != "panorama":
            return None
        if not self.config.templates:
            return None
        if template:
            if template not in self.config.templates:
                raise ValueError("Ese template no existe en el fichero cargado")
            return template
        return self.config.templates[0]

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
