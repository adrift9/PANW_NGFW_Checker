"""Import a PAN-OS running-config fetched over SSH with the same parser as a file.

The raw CLI text can contain secrets. It stays in memory only long enough to
parse, is never written to disk or logs, and is discarded after the inventory
parser drops keys, hashes, passwords and communities.
"""

from __future__ import annotations

import re
from typing import Any

from app.file_session import FileConfigSession
from app.parsers.config_file import ConfigFileError, parse_config_file

IMPORT_ERROR = "No se pudo importar la running-config del equipo"
READ_ERROR = "No se pudo leer la running-config del equipo"

_PROMPT_RE = re.compile(r"^\S+@\S+?(?:\([^)]*\))?[>#]\s*")
_XML_START_RE = re.compile(r"<(?:\?xml|response|config)\b", re.IGNORECASE)
_BRACE_RE = re.compile(r"^\s*(?:config|rulebase|vsys|devices)\s*\{", re.MULTILINE)
_ERROR_MARKERS = (
    "invalid syntax",
    "unknown command",
    "server error",
    "validation error",
    "permission denied",
    "need to be in configuration mode",
)


def looks_like_cli_error(output: str) -> bool:
    lowered = output.lower()
    return any(marker in lowered for marker in _ERROR_MARKERS)


def extract_running_payload(output: str) -> str:
    """Strip prompts and the command echo; keep XML, set lines or brace text."""
    text = (output or "").replace("\r\n", "\n").replace("\r", "\n")
    xml = _XML_START_RE.search(text)
    if xml:
        payload = text[xml.start() :]
        end = max(payload.rfind("</config>"), payload.rfind("</response>"))
        if end >= 0:
            close = "</config>" if payload.rfind("</config>") >= payload.rfind("</response>") else "</response>"
            payload = payload[: end + len(close)]
        return payload.strip()

    lines: list[str] = []
    for raw in text.splitlines():
        line = _PROMPT_RE.sub("", raw).strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered in {"show config running", "run show config running"}:
            continue
        if lowered.startswith("set cli "):
            continue
        lines.append(line)
    return "\n".join(lines).strip()


def payload_is_importable(payload: str) -> bool:
    sample = payload.lstrip()
    if not sample:
        return False
    if sample.startswith("<"):
        return True
    if any(line.startswith("set ") for line in sample.splitlines()):
        return True
    return False


def payload_is_brace_format(payload: str) -> bool:
    return bool(_BRACE_RE.search(payload[:200_000]))


def import_running_config(
    output: str,
    *,
    kind_hint: str | None = None,
    system: dict[str, str] | None = None,
) -> FileConfigSession:
    """Parse CLI running-config text with the uploaded-file importer."""
    payload = extract_running_payload(output)
    if looks_like_cli_error(payload) and not payload_is_importable(payload):
        raise RuntimeError(f"{READ_ERROR}: el equipo rechazó 'show config running'.")
    if not payload:
        raise RuntimeError(f"{READ_ERROR}: la salida estaba vacía.")
    if payload_is_brace_format(payload) and not payload_is_importable(payload):
        raise RuntimeError(
            f"{IMPORT_ERROR}: el CLI devolvió el formato de llaves. "
            "Hace falta la running-config en XML o en comandos set."
        )
    try:
        parsed = parse_config_file(payload.encode("utf-8"), kind_hint)
    except ConfigFileError as exc:
        raise RuntimeError(f"{IMPORT_ERROR}: {exc}") from None
    except Exception:  # noqa: BLE001
        raise RuntimeError(f"{IMPORT_ERROR}.") from None
    finally:
        payload = ""

    if system:
        parsed.system = {**parsed.system, **system}
    session = FileConfigSession(parsed, "running-config")
    session.source = "ssh"
    return session


class RunningConfigImportMixin:
    """Serve inventory and SET export from the latest imported running-config."""

    kind: str
    system_info: dict[str, str]
    vsys: list[str]
    device_groups: list[str]
    templates: list[str]
    imported: FileConfigSession | None

    def read_running_config(self) -> str:
        raise NotImplementedError

    def refresh_running_config(self) -> FileConfigSession:
        raw = ""
        try:
            raw = self.read_running_config()
            imported = import_running_config(raw, kind_hint=self.kind, system=self.system_info)
            self._sync_identity_from_import(imported)
            previous = getattr(self, "imported", None)
            if previous is not None:
                previous.disconnect()
            self.imported = imported
            return imported
        finally:
            raw = ""

    def _sync_identity_from_import(self, imported: FileConfigSession) -> None:
        config = imported.config
        if config.vsys:
            self.vsys = list(config.vsys)
        groups = list(dict.fromkeys([*(self.device_groups or []), *config.device_groups]))
        templates = list(dict.fromkeys([*(self.templates or []), *config.templates]))
        if groups:
            self.device_groups = groups
            config.device_groups = groups
        if templates:
            self.templates = templates
            config.templates = templates
        if self.system_info:
            config.system = {**config.system, **self.system_info}
        imported.kind = self.kind or config.kind
        config.kind = imported.kind
        config.multi_vsys = bool(config.multi_vsys or len(self.vsys) > 1)

    def _require_imported(self) -> FileConfigSession:
        imported = getattr(self, "imported", None)
        if imported is None:
            imported = self.refresh_running_config()
        return imported

    def fetch_inventory(
        self,
        *,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
    ) -> dict[str, Any]:
        imported = self.refresh_running_config()
        data = imported.fetch_inventory(
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
        )
        data["source"] = "ssh"
        data["system"] = self.system_info or data.get("system") or {}
        data["kind"] = self.kind
        data["templates"] = list(self.templates)
        data["config_source"] = "running-config"
        return data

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
        imported = self.refresh_running_config()
        payload = imported.export_set(
            scope=scope,
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
        )
        payload["source"] = "ssh"
        payload["system"] = self.system_info
        payload["warnings"] = [
            warning
            for warning in payload.get("warnings") or []
            if not str(warning).startswith("Modo fichero:")
        ]
        if payload.get("system"):
            hostname = str(self.system_info.get("hostname") or "config")
            safe_host = "".join(char if char.isalnum() or char in "._-" else "-" for char in hostname)[:60]
            payload["filename"] = f"export-set-{safe_host or 'config'}.txt"
        return payload

    def clear_imported_config(self) -> None:
        imported = getattr(self, "imported", None)
        if imported is not None:
            imported.disconnect()
        self.imported = None
