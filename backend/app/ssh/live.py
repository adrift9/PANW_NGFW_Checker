from __future__ import annotations

from typing import Any

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from app.cli.export import build_export_payload, export_from_inventory, export_from_show, merge_exports
from app.parsers.set_config import (
    detect_kind,
    parse_device_groups,
    parse_set_config,
    parse_system_info,
    parse_templates,
    parse_vsys_list,
    require_system_identity,
)


class LivePanosSession:
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 22,
        kind: str | None = None,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.kind = kind or "firewall"
        self._conn = None
        self.system_info: dict[str, str] = {}
        self.vsys: list[str] = []
        self.device_groups: list[str] = []
        self.templates: list[str] = []

    def connect(self) -> dict[str, Any]:
        try:
            self._conn = ConnectHandler(
                device_type="paloalto_panos",
                host=self.host,
                username=self.username,
                password=self.password,
                port=self.port,
                fast_cli=False,
                conn_timeout=15,
            )
        except NetmikoAuthenticationException as exc:
            raise RuntimeError("Autenticación SSH rechazada") from exc
        except NetmikoTimeoutException as exc:
            raise RuntimeError("Tiempo de espera agotado al conectar por SSH") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"No se pudo abrir la sesión SSH: {exc}") from exc

        try:
            self._prepare()
            info_out = self._op("show system info")
            self.system_info = require_system_identity(info_out)
        except Exception:
            self.disconnect()
            raise
        detected = detect_kind(self.system_info)
        self.kind = detected
        if self.kind == "panorama":
            self.device_groups = parse_device_groups(self._op("show devicegroups name"))
            try:
                self.templates = parse_templates(self._op("show templates name"))
            except Exception:  # noqa: BLE001
                self.templates = []
            if not self.templates:
                try:
                    self._enter_config()
                    self.templates = parse_templates(self._config("show template"))
                except Exception:  # noqa: BLE001
                    self.templates = []
                finally:
                    self._exit_config()
            self.vsys = []
        else:
            try:
                self.vsys = parse_vsys_list(self._op("show vsys"))
            except Exception:  # noqa: BLE001
                self.vsys = ["vsys1"]
        return self.summary()

    def disconnect(self) -> None:
        if self._conn is not None:
            try:
                self._conn.disconnect()
            finally:
                self._conn = None

    def summary(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "username": self.username,
            "kind": self.kind,
            "system": self.system_info,
            "vsys": self.vsys,
            "device_groups": self.device_groups,
            "templates": self.templates,
            "default_template": self.templates[0] if self.templates else "",
            "multi_vsys": len(self.vsys) > 1,
            "mock": False,
        }

    def fetch_inventory(
        self,
        *,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
    ) -> dict[str, Any]:
        self._ensure()
        selected = self._resolve_template(template)
        commands = self._show_commands(vsys, location, device_group, rulebase, selected)
        chunks: list[str] = []
        self._enter_config()
        try:
            for command in commands:
                chunks.append(self._config(command))
        finally:
            self._exit_config()
        inventory = parse_set_config("\n".join(chunks))
        inventory["context"] = {
            "vsys": vsys,
            "location": location,
            "device_group": device_group,
            "rulebase": rulebase,
            "template": selected,
        }
        inventory["system"] = self.system_info
        inventory["kind"] = self.kind
        inventory["templates"] = list(self.templates)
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
    ) -> dict[str, Any]:
        self._ensure()
        selected = self._resolve_template(template)
        method = "show"
        warnings: list[str] = []
        try:
            raw = self._fetch_export_show(scope, vsys, location, device_group, selected)
            commands, warnings = export_from_show(raw)
            if not commands:
                raise RuntimeError("La salida show no contenía comandos set")
        except Exception:  # noqa: BLE001
            method = "inventory"
            commands, warnings = self._export_from_inventories(
                scope, vsys, location, device_group, rulebase, selected
            )
            warnings.insert(
                0,
                "No se pudo leer la configuración en formato set; el export se regeneró desde el inventario.",
            )
        return build_export_payload(
            commands=commands,
            warnings=warnings,
            scope=scope,
            source="ssh",
            method=method,
            kind=self.kind,
            system=self.system_info,
        )

    def _fetch_export_show(
        self,
        scope: str,
        vsys: str | None,
        location: str,
        device_group: str | None,
        template: str | None,
    ) -> str:
        commands = self._export_show_commands(scope, vsys, location, device_group, template)
        chunks: list[str] = []
        self._enter_config()
        try:
            for command in commands:
                output = self._config(command)
                if _looks_like_error(output):
                    continue
                chunks.append(output)
        finally:
            self._exit_config()
        return "\n".join(chunks)

    def _export_from_inventories(
        self,
        scope: str,
        vsys: str | None,
        location: str,
        device_group: str | None,
        rulebase: str,
        template: str | None,
    ) -> tuple[list[str], list[str]]:
        parts: list[tuple[list[str], list[str]]] = []
        if self.kind == "panorama":
            targets: list[tuple[str, str | None]]
            if scope == "full":
                targets = [("shared", None), *[("device-group", name) for name in self.device_groups]]
            elif location == "shared":
                targets = [("shared", None)]
            else:
                if not device_group:
                    raise RuntimeError("Selecciona un device-group")
                targets = [("device-group", device_group)]
            include_network = True
            for loc, group in targets:
                pre = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="pre-rulebase", template=template
                )
                post = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="post-rulebase", template=template
                )
                parts.append(
                    export_from_inventory(
                        pre,
                        kind="panorama",
                        location=loc,
                        device_group=group,
                        template=template,
                        include_network=include_network,
                        extra_rule_inventories=[("pre-rulebase", pre), ("post-rulebase", post)],
                    )
                )
                include_network = False
        else:
            names = list(self.vsys) if scope == "full" and self.vsys else [vsys or (self.vsys[0] if self.vsys else "vsys1")]
            include_network = True
            for name in names:
                inventory = self.fetch_inventory(vsys=name, template=template)
                parts.append(
                    export_from_inventory(
                        inventory,
                        kind="firewall",
                        vsys=name,
                        multi_vsys=len(self.vsys) > 1,
                        include_network=include_network,
                    )
                )
                include_network = False
        return merge_exports(parts)

    def _export_show_commands(
        self,
        scope: str,
        vsys: str | None,
        location: str,
        device_group: str | None,
        template: str | None,
    ) -> list[str]:
        commands: list[str] = []
        if self.kind == "panorama":
            prefixes = ["shared"]
            if scope == "full":
                prefixes.extend(f"device-group {name}" for name in self.device_groups)
            elif location == "device-group":
                if not device_group:
                    raise RuntimeError("Selecciona un device-group")
                prefixes = [f"device-group {device_group}"]
            elif location != "shared" and device_group:
                prefixes = [f"device-group {device_group}"]
            for prefix in prefixes:
                commands.extend(
                    [
                        f"show {prefix} tag",
                        f"show {prefix} address",
                        f"show {prefix} address-group",
                        f"show {prefix} service",
                        f"show {prefix} service-group",
                        f"show {prefix} pre-rulebase security rules",
                        f"show {prefix} post-rulebase security rules",
                        f"show {prefix} pre-rulebase nat rules",
                        f"show {prefix} post-rulebase nat rules",
                    ]
                )
            if template:
                commands.extend(_panorama_network_shows(template))
            return commands

        names = list(self.vsys) if scope == "full" and len(self.vsys) > 1 else [vsys]
        multi = len(self.vsys) > 1
        if multi:
            for name in names:
                if not name:
                    continue
                prefix = f"vsys {name}"
                commands.extend(
                    [
                        f"show {prefix} tag",
                        f"show {prefix} address",
                        f"show {prefix} address-group",
                        f"show {prefix} service",
                        f"show {prefix} service-group",
                        f"show {prefix} zone",
                        f"show {prefix} rulebase security rules",
                        f"show {prefix} rulebase nat rules",
                    ]
                )
        else:
            commands.extend(
                [
                    "show tag",
                    "show address",
                    "show address-group",
                    "show service",
                    "show service-group",
                    "show zone",
                    "show rulebase security rules",
                    "show rulebase nat rules",
                ]
            )
        commands.extend(_firewall_network_shows())
        return commands

    def _resolve_template(self, template: str | None) -> str | None:
        if self.kind != "panorama":
            return None
        if not self.templates:
            return template
        if template:
            if template not in self.templates:
                raise RuntimeError("Ese template no existe en Panorama")
            return template
        return self.templates[0]

    def apply_commands(self, commands: list[str]) -> str:
        self._ensure()
        outputs: list[str] = []
        self._enter_config()
        try:
            for command in commands:
                output = self._config(command)
                outputs.append(f"{command}\n{output}".strip())
                if _looks_like_error(output):
                    raise RuntimeError(f"El firewall rechazó el comando: {command}\n{output}")
        finally:
            self._exit_config()
        return "\n\n".join(outputs)

    def commit(self, description: str | None = None) -> str:
        self._ensure()
        command = "commit"
        if description:
            safe = description.replace('"', "")
            command = f'commit description "{safe}"'
        output = self._op(command)
        if _looks_like_error(output):
            raise RuntimeError(output)
        return output

    def commit_all(self, device_group: str) -> str:
        self._ensure()
        if self.kind != "panorama":
            raise RuntimeError("commit-all solo está disponible en Panorama")
        output = self._op(f"commit-all shared-policy device-group {device_group}")
        if _looks_like_error(output):
            raise RuntimeError(output)
        return output

    def _prepare(self) -> None:
        for command in ("set cli pager off", "set cli scripting-mode on", "set cli config-output-format set"):
            output = self._op(command)
            if _looks_like_error(output):
                raise RuntimeError(f"El equipo rechazó '{command}'. No se considera conectado.")

    def _show_commands(
        self,
        vsys: str | None,
        location: str,
        device_group: str | None,
        rulebase: str,
        template: str | None = None,
    ) -> list[str]:
        if self.kind == "panorama":
            if location == "shared":
                prefix = "shared"
            else:
                if not device_group:
                    raise RuntimeError("Selecciona un device-group")
                prefix = f"device-group {device_group}"
            rb = rulebase if rulebase != "rulebase" else "pre-rulebase"
            commands = [
                f"show {prefix} address",
                f"show {prefix} address-group",
                f"show {prefix} service",
                f"show {prefix} service-group",
                f"show {prefix} {rb} security rules",
                f"show {prefix} {rb} nat rules",
            ]
            if template:
                commands.extend(_panorama_network_shows(template))
            return commands
        network = _firewall_network_shows()
        if vsys and len(self.vsys) > 1:
            prefix = f"vsys {vsys}"
            return [
                f"show {prefix} address",
                f"show {prefix} address-group",
                f"show {prefix} service",
                f"show {prefix} service-group",
                f"show {prefix} zone",
                f"show {prefix} rulebase security rules",
                f"show {prefix} rulebase nat rules",
                *network,
            ]
        return [
            "show address",
            "show address-group",
            "show service",
            "show service-group",
            "show zone",
            "show rulebase security rules",
            "show rulebase nat rules",
            *network,
        ]

    def _enter_config(self) -> None:
        self._ensure()
        self._conn.config_mode()  # type: ignore[union-attr]

    def _exit_config(self) -> None:
        if self._conn is not None:
            try:
                self._conn.exit_config_mode()
            except Exception:  # noqa: BLE001
                self._conn.send_command("exit", expect_string=r"[>#]")

    def _op(self, command: str) -> str:
        self._ensure()
        return str(self._conn.send_command(command, expect_string=r">", read_timeout=90))  # type: ignore[union-attr]

    def _config(self, command: str) -> str:
        self._ensure()
        return str(self._conn.send_command(command, expect_string=r"#", read_timeout=90))  # type: ignore[union-attr]

    def _ensure(self) -> None:
        if self._conn is None:
            raise RuntimeError("No hay sesión SSH activa")


def _firewall_network_shows() -> list[str]:
    return [
        "show network interface",
        "show network virtual-router",
        "show network ike gateway",
        "show network ike crypto-profiles",
        "show network tunnel",
        "show network profiles",
    ]


def _panorama_network_shows(template: str) -> list[str]:
    prefix = f"template {template} config"
    return [
        f"show {prefix} network interface",
        f"show {prefix} network virtual-router",
        f"show {prefix} network ike gateway",
        f"show {prefix} network ike crypto-profiles",
        f"show {prefix} network tunnel",
        f"show {prefix} network profiles",
        f"show {prefix} vsys vsys1 zone",
    ]


def _looks_like_error(output: str) -> bool:
    lowered = output.lower()
    markers = (
        "invalid syntax",
        "unknown command",
        "server error",
        "validation error",
        "is invalid",
        "should be in the range",
    )
    return any(marker in lowered for marker in markers)
