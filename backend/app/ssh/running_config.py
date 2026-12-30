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

_PROMPT_RE = re.compile(
    r"^(?:"
    r"\S+@\S+?(?:\([^)]*\))?"  # admin@fw or admin@fw(active)
    r"|\S+"  # fw01>
    r")?>\s*"
)
_CONFIG_START_RE = re.compile(r"(?m)^\s*config\s*\{")
_PANOS_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_XML_START_RE = re.compile(r"<(?:\?xml|response|config)\b", re.IGNORECASE)
_BRACE_OPEN_RE = re.compile(r"(?:^|\n)\s*[\w./:-]+\s*\{")
_ERROR_MARKERS = (
    "invalid syntax",
    "unknown command",
    "server error",
    "validation error",
    "permission denied",
    "need to be in configuration mode",
)
_KIND_LABELS = {
    "set": "formato set",
    "xml": "XML",
    "brace": "formato de llaves",
    "empty": "salida vacía",
    "rejected": "comando rechazado",
    "unknown": "un formato no reconocido",
}


class BraceConfigError(ValueError):
    """Brace-format running-config could not be converted. The message is safe to show."""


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
    payload = "\n".join(lines).strip()
    return _slice_brace_config(payload)


def _slice_brace_config(payload: str) -> str:
    """Drop CLI preamble and anything after the closing brace of `config`."""
    start = _CONFIG_START_RE.search(payload)
    if not start:
        return payload
    body = payload[start.start() :]
    end = _balanced_brace_end(body)
    if end is None:
        return body.strip()
    return body[:end].strip()


def braces_are_balanced(text: str) -> bool:
    return _balanced_brace_end(text) is not None


def _balanced_brace_end(text: str) -> int | None:
    depth = 0
    started = False
    quote = ""
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if quote:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            continue
        if char == "#" and _hash_starts_comment(text, index):
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "{":
            depth += 1
            started = True
        elif char == "}":
            depth -= 1
            if started and depth == 0:
                return index + 1
            if depth < 0:
                return None
        index += 1
    return None


def _hash_starts_comment(text: str, index: int) -> bool:
    cursor = index - 1
    while cursor >= 0 and text[cursor] in " \t":
        cursor -= 1
    return cursor < 0 or text[cursor] == "\n"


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
    sample = payload[:200_000]
    if "{" not in sample:
        return False
    if payload_is_importable(payload):
        return False
    if "}" not in sample and not _CONFIG_START_RE.search(sample):
        return False
    return bool(_BRACE_OPEN_RE.search(sample) or _CONFIG_START_RE.search(sample))


def classify_running_payload(payload: str) -> str:
    """Name the CLI shape without returning any configuration text."""
    sample = (payload or "").strip()
    if not sample:
        return "empty"
    if sample.startswith("<") or _XML_START_RE.search(sample[:4000]):
        return "xml"
    if any(line.startswith("set ") for line in sample.splitlines()):
        return "set"
    if payload_is_brace_format(sample):
        return "brace"
    if looks_like_cli_error(sample):
        return "rejected"
    return "unknown"


def describe_running_kind(kind: str) -> str:
    return _KIND_LABELS.get(kind, _KIND_LABELS["unknown"])


def brace_config_to_set(text: str) -> str:
    """Turn PAN-OS brace-format `show` output into `set` commands."""
    tokens = _tokenize_braces(text)
    if not tokens:
        raise BraceConfigError("el formato de llaves estaba vacío")
    commands: list[str] = []
    index = 0

    def parse_block(path: list[str]) -> None:
        nonlocal index
        while index < len(tokens) and tokens[index] != "}":
            head = tokens[index]
            if head in {"{", "}", ";", "[", "]"}:
                raise BraceConfigError("el formato de llaves está incompleto o no es válido")
            index += 1
            # PAN-OS may emit unquoted names with spaces: `Allow Web {`.
            extra_name: list[str] = []
            look = index
            while look < len(tokens) and tokens[look] not in {"{", "}", ";", "[", "]"}:
                extra_name.append(tokens[look])
                look += 1
            if extra_name and look < len(tokens) and tokens[look] == "{":
                head = _brace_object_name(head, extra_name)
                index = look
            nxt = tokens[index] if index < len(tokens) else ""
            if nxt == "{":
                index += 1
                child = path if head == "config" and not path else [*path, head]
                parse_block(child)
                if index >= len(tokens) or tokens[index] != "}":
                    raise BraceConfigError("el formato de llaves está incompleto")
                index += 1
                continue
            values: list[str] = []
            if nxt == "[":
                index += 1
                while index < len(tokens) and tokens[index] != "]":
                    if tokens[index] in {"{", "}", ";"}:
                        raise BraceConfigError("el formato de llaves está incompleto o no es válido")
                    values.append(tokens[index])
                    index += 1
                if index >= len(tokens) or tokens[index] != "]":
                    raise BraceConfigError("el formato de llaves está incompleto")
                index += 1
            else:
                while index < len(tokens) and tokens[index] != ";":
                    if tokens[index] in {"{", "}", "[", "]"}:
                        raise BraceConfigError("el formato de llaves está incompleto o no es válido")
                    values.append(tokens[index])
                    index += 1
            if index < len(tokens) and tokens[index] == ";":
                index += 1
            elif nxt != "[":
                raise BraceConfigError("el formato de llaves está incompleto")
            if head == "member":
                commands.append(_set_command(path, values))
            else:
                commands.append(_set_command([*path, head], values))

    if tokens[0] == "config" and len(tokens) > 1 and tokens[1] == "{":
        index = 2
        parse_block([])
        if index >= len(tokens) or tokens[index] != "}":
            raise BraceConfigError("el formato de llaves está incompleto")
        index += 1
    else:
        parse_block([])
    if index != len(tokens):
        raise BraceConfigError("el formato de llaves tiene texto sobrante")
    lines = [line for line in commands if line]
    if not lines:
        raise BraceConfigError("el formato de llaves no contenía configuración reconocible")
    return "\n".join(lines)


def _is_panos_uuid(token: str) -> bool:
    return bool(_PANOS_UUID_RE.fullmatch(token))


def _brace_object_name(head: str, extra_name: list[str]) -> str:
    """Join unquoted name tokens; drop a trailing PAN-OS 11 object UUID.

    PAN-OS 11 brace dumps open named blocks as `name uuid {`. The UUID is not
    part of the object name and does not belong in `set` commands. A block
    whose only name token is a UUID keeps that UUID.
    """
    parts = [head, *extra_name]
    if len(parts) >= 2 and _is_panos_uuid(parts[-1]):
        parts = parts[:-1]
    return " ".join(parts)


def _tokenize_braces(text: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char == "#" and _hash_starts_comment(text, index):
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char in "{}[];":
            tokens.append(char)
            index += 1
            continue
        if char in "\"'":
            quote = char
            index += 1
            buf: list[str] = []
            while index < length:
                if text[index] == "\\" and index + 1 < length:
                    buf.append(text[index + 1])
                    index += 2
                    continue
                if text[index] == quote:
                    index += 1
                    break
                buf.append(text[index])
                index += 1
            else:
                raise BraceConfigError("el formato de llaves tiene un texto sin cerrar")
            tokens.append("".join(buf))
            continue
        end = index
        while end < length and not text[end].isspace() and text[end] not in "{}[];\"'":
            end += 1
        tokens.append(text[index:end])
        index = end
    return tokens


def _set_command(path: list[str], values: list[str]) -> str:
    parts = ["set", *(_quote_set(part) for part in path), *(_quote_set(value) for value in values if value != "")]
    if len(parts) < 2:
        return ""
    return " ".join(parts)


def _quote_set(value: str) -> str:
    if value and all(char not in value for char in " \t\"'\\"):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def import_running_config(
    output: str,
    *,
    kind_hint: str | None = None,
    system: dict[str, str] | None = None,
) -> FileConfigSession:
    """Parse CLI running-config text with the uploaded-file importer."""
    payload = extract_running_payload(output)
    kind = classify_running_payload(payload)
    if kind == "rejected":
        raise RuntimeError(f"{READ_ERROR}: el equipo rechazó 'show config running'.")
    if kind == "empty":
        raise RuntimeError(f"{READ_ERROR}: la salida estaba vacía.")
    if kind == "brace" or (_CONFIG_START_RE.search(payload) and not payload_is_importable(payload)):
        if not braces_are_balanced(payload):
            raise RuntimeError(
                f"{READ_ERROR}: la lectura quedó incompleta; el formato de llaves no está cerrado. "
                "El inventario no se puede importar."
            )
        kind = "brace"
        try:
            payload = brace_config_to_set(payload)
        except BraceConfigError as exc:
            raise RuntimeError(f"{IMPORT_ERROR}: se recibió formato de llaves; {exc}.") from None
        kind = "set"
    if kind not in {"set", "xml"}:
        raise RuntimeError(
            f"{IMPORT_ERROR}: se recibió {describe_running_kind(kind)}. "
            "Hace falta la running-config en set, XML o formato de llaves."
        )
    try:
        parsed = parse_config_file(payload.encode("utf-8"), kind_hint)
    except ConfigFileError:
        raise RuntimeError(
            f"{IMPORT_ERROR}: se recibió {describe_running_kind(kind)}, pero no se pudo interpretar."
        ) from None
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
        reload: bool = False,
    ) -> dict[str, Any]:
        imported = self.refresh_running_config() if reload else self._require_imported()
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
        prepare=None,
    ) -> dict[str, Any]:
        imported = self._require_imported()
        payload = imported.export_set(
            scope=scope,
            vsys=vsys,
            location=location,
            device_group=device_group,
            rulebase=rulebase,
            template=template,
            prepare=prepare,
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
