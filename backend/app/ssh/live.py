from __future__ import annotations

from typing import Any

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from app.parsers.set_config import (
    detect_kind,
    parse_device_groups,
    parse_templates,
    parse_vsys_list,
    require_system_identity,
)
from app.ssh.running_config import (
    RunningConfigImportMixin,
    braces_are_balanced,
    classify_running_payload,
    describe_running_kind,
    extract_running_payload,
    payload_is_brace_format,
)


class LivePanosSession(RunningConfigImportMixin):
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
        self.imported = None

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
        try:
            self.refresh_running_config()
        except Exception:
            self.disconnect()
            raise
        return self.summary()

    def disconnect(self) -> None:
        self.clear_imported_config()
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
            "config_source": "running-config",
            "imported": self.imported is not None,
        }

    def read_running_config(self) -> str:
        """Read the committed running-config. Candidate `show` in configure mode is not used."""
        self._ensure()
        self._ensure_operational()
        self._prepare()
        output = self._op_long("show config running")
        payload = extract_running_payload(output)
        kind = classify_running_payload(payload)
        if kind == "brace" or payload_is_brace_format(payload):
            if not braces_are_balanced(payload):
                raise RuntimeError(
                    "No se pudo leer la running-config del equipo: la lectura quedó incompleta; "
                    "el formato de llaves no está cerrado. El inventario no se puede importar."
                )
            return output
        if kind in {"set", "xml"}:
            return output
        if kind == "rejected":
            raise RuntimeError("El equipo rechazó 'show config running'. No se pudo leer la running-config.")

        xml_output = ""
        try:
            self._op("set cli config-output-format xml")
            xml_output = self._op_long("show config running")
        finally:
            try:
                self._op("set cli config-output-format set")
            except Exception:  # noqa: BLE001
                pass
        xml_payload = extract_running_payload(xml_output)
        xml_kind = classify_running_payload(xml_payload)
        if xml_kind == "brace" or payload_is_brace_format(xml_payload):
            if not braces_are_balanced(xml_payload):
                raise RuntimeError(
                    "No se pudo leer la running-config del equipo: la lectura quedó incompleta; "
                    "el formato de llaves no está cerrado. El inventario no se puede importar."
                )
            return xml_output
        if xml_kind in {"set", "xml"}:
            return xml_output
        received = xml_kind if xml_kind != "unknown" else kind
        raise RuntimeError(
            "No se pudo leer la running-config: se recibió "
            f"{describe_running_kind(received)}. El inventario no se puede importar."
        )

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
        self.clear_imported_config()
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
        self.clear_imported_config()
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

    def _ensure_operational(self) -> None:
        self._ensure()
        try:
            if self._conn.check_config_mode():  # type: ignore[union-attr]
                self._exit_config()
        except Exception:  # noqa: BLE001
            self._exit_config()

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

    def _op_long(self, command: str) -> str:
        """Read a long operational command until the device prompt, not the first '>'."""
        self._ensure()
        return str(
            self._conn.send_command(  # type: ignore[union-attr]
                command,
                read_timeout=300,
                cmd_verify=False,
            )
        )

    def _config(self, command: str) -> str:
        self._ensure()
        return str(self._conn.send_command(command, expect_string=r"#", read_timeout=90))  # type: ignore[union-attr]

    def _ensure(self) -> None:
        if self._conn is None:
            raise RuntimeError("No hay sesión SSH activa")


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
