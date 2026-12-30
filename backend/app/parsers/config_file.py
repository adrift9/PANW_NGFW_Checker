"""Parse an uploaded PAN-OS configuration (XML export or `set` CLI) into inventories.

Only the fields needed for the inventory are kept. Everything else in the file
(admin hashes, keys, network settings) is discarded while parsing.
"""

from __future__ import annotations

import codecs
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

from app.parsers.set_config import LIST_FIELDS, parse_set_tokens

MAX_XML_DEPTH = 100
MAX_XML_ELEMENTS = 3_000_000
MAX_SET_LINE = 1_000_000

OBJECT_KINDS = ("address", "address-group", "service", "service-group")
PANORAMA_RULEBASES = ("pre-rulebase", "post-rulebase")
RULEBASES = ("rulebase", *PANORAMA_RULEBASES)
RULE_TYPES = ("security", "nat")
TRANSLATION_FIELDS = ("source-translation", "destination-translation", "dynamic-destination-translation")

# Fields copied from each XML entry. Anything else is ignored.
OBJECT_FIELDS = {
    "address": ("ip-netmask", "ip-range", "fqdn", "ip-wildcard", "description", "tag"),
    "address-group": ("static", "dynamic", "description", "tag"),
    "service": ("protocol", "description", "tag"),
    "service-group": ("members", "description", "tag"),
}
RULE_FIELDS = {
    "security": (
        "from", "to", "source", "destination", "source-user", "application", "service",
        "category", "action", "description", "tag", "disabled", "log-start", "log-end",
        "log-setting", "rule-type", "negate-source", "negate-destination", "schedule",
        "group-tag", "profile-setting",
    ),
    "nat": (
        "from", "to", "source", "destination", "service", "to-interface", "nat-type",
        *TRANSLATION_FIELDS, "description", "tag", "disabled",
    ),
}

# Root-level `set` keywords that identify a PAN-OS configuration.
PANOS_SET_ROOTS = {
    *OBJECT_KINDS, *RULEBASES, "zone", "vsys", "shared", "device-group", "template",
    "template-stack", "deviceconfig", "network", "mgt-config", "tag", "profiles",
    "profile-group", "application", "application-group", "application-filter",
    "external-list", "schedule", "log-collector-group", "readonly", "import",
    "display-name", "devices",
}
PANORAMA_SET_ROOTS = {"device-group", "template", "template-stack", "log-collector-group", "readonly"}
FIREWALL_SET_ROOTS = {*OBJECT_KINDS, "zone", "vsys", "rulebase", "network"}

_PROMPT_RE = re.compile(r"^\S+@\S+?(?:\([^)]*\))?[#>] ?(?=set )")
_SPECIAL_RE = re.compile(r"[\"'\\]")


class ConfigFileError(ValueError):
    """The uploaded file cannot be used. The message is safe to show to the user."""


@dataclass
class ParsedConfig:
    kind: str
    format: str
    system: dict[str, str] = field(default_factory=dict)
    vsys: list[str] = field(default_factory=list)
    multi_vsys: bool = False
    device_groups: list[str] = field(default_factory=list)
    # firewall: {vsys: {"": inventory}}; panorama: {scope: {"": objects, rulebase: rules}}
    scopes: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    notices: list[str] = field(default_factory=list)


# Commands grouped by scope and rulebase ("" holds objects and zones).
Commands = dict[str, dict[str, list[list[str]]]]


def parse_config_file(data: bytes, kind_hint: str | None = None) -> ParsedConfig:
    if kind_hint not in (None, "", "auto", "firewall", "panorama"):
        raise ConfigFileError("Tipo de configuración no válido: usa auto, firewall o panorama")
    hint = kind_hint if kind_hint in ("firewall", "panorama") else None

    if not data or not data.strip():
        raise ConfigFileError("El fichero está vacío")
    if data[:2] == b"\x1f\x8b" or data[:4] == b"PK\x03\x04":
        raise ConfigFileError(
            "El fichero está comprimido. Descomprímelo y sube el XML de configuración (running-config.xml)"
        )

    head = _sniff(data)
    if head.startswith("<"):
        return _parse_xml(data, hint)
    return _parse_set(_decode_text(data), hint)


def _sniff(data: bytes) -> str:
    sample = data[:4096]
    if sample.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = sample[: len(sample) // 2 * 2].decode("utf-16", errors="ignore")
    else:
        text = sample.decode("utf-8-sig", errors="ignore")
    return text.lstrip()


def _decode_text(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    else:
        encoding = "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        raise ConfigFileError(
            "No se reconoce el fichero. Sube un XML de PAN-OS o un fichero de texto UTF-8 con comandos set"
        ) from None
    if "\x00" in text:
        raise ConfigFileError(
            "El fichero parece binario. Sube un XML de PAN-OS o un fichero de texto con comandos set"
        )
    return text


# --------------------------------------------------------------------------- XML


def safe_xml_root(data: bytes) -> Element:
    """Parse XML rejecting any DTD, which rules out XXE and entity expansion."""
    builder = TreeBuilder()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    depth = 0
    count = 0

    def forbid(*_args: Any) -> None:
        raise ConfigFileError(
            "El XML contiene declaraciones DOCTYPE o ENTITY, que no se admiten por seguridad"
        )

    def start(tag: str, attrs: dict[str, str]) -> None:
        nonlocal depth, count
        depth += 1
        count += 1
        if depth > MAX_XML_DEPTH:
            raise ConfigFileError("El XML tiene demasiados niveles anidados")
        if count > MAX_XML_ELEMENTS:
            raise ConfigFileError("El XML tiene demasiados elementos")
        builder.start(tag, attrs)

    def end(tag: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(tag)

    parser.StartDoctypeDeclHandler = forbid
    parser.EntityDeclHandler = forbid
    parser.UnparsedEntityDeclHandler = forbid
    parser.ExternalEntityRefHandler = forbid
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        reason = expat.ErrorString(exc.code)
        raise ConfigFileError(
            f"El XML no es válido (línea {exc.lineno}, columna {exc.offset + 1}): {reason}"
        ) from None
    except (LookupError, ValueError) as exc:
        if isinstance(exc, ConfigFileError):
            raise
        raise ConfigFileError("La codificación del XML no está soportada. Usa UTF-8") from None
    return builder.close()


def _text(node: Element | None, path: str | None = None) -> str:
    if node is not None and path is not None:
        node = node.find(path)
    if node is None or node.text is None:
        return ""
    return node.text.strip()


def _entries(node: Element | None, path: str) -> list[tuple[str, Element]]:
    if node is None:
        return []
    container = node.find(path)
    if container is None:
        return []
    return [(entry.get("name", ""), entry) for entry in container.findall("entry") if entry.get("name")]


def _members(node: Element) -> list[str]:
    members = node.findall("member")
    if members:
        return [value for value in (_text(member) for member in members) if value]
    value = _text(node)
    return [value] if value else []


def _flatten(node: Element, path: list[str]) -> list[list[str]]:
    """Return one token path per leaf below `node`, in `set` CLI order."""
    children = list(node)
    if not children:
        value = _text(node)
        return [[*path, value]] if value else ([list(path)] if path else [])
    if all(child.tag == "member" for child in children):
        return [[*path, *_members(node)]]
    result: list[list[str]] = []
    for child in children:
        step = [child.get("name", "")] if child.tag == "entry" else [child.tag]
        result.extend(_flatten(child, [*path, *step]))
    return result


def _entry_commands(prefix: list[str], entry: Element, fields: tuple[str, ...]) -> list[list[str]]:
    commands: list[list[str]] = [list(prefix)]
    for name in fields:
        node = entry.find(name)
        if node is None:
            continue
        if name == "protocol":
            for proto in node:
                port = _text(proto, "port")
                commands.append([*prefix, "protocol", proto.tag, *(["port", port] if port else [])])
                break
        elif name in TRANSLATION_FIELDS:
            merged = _merge_paths(_flatten(node, []))
            if merged:
                commands.append([*prefix, name, *merged])
        elif name in LIST_FIELDS:
            values = _members(node)
            if values:
                commands.append([*prefix, name, *values])
        else:
            paths = _flatten(node, [])
            if paths:
                commands.append([*prefix, name, *_merge_paths(paths)])
    return commands


def _merge_paths(paths: list[list[str]]) -> list[str]:
    """Join several paths that share a prefix, e.g. two NAT translation settings."""
    merged: list[str] = []
    previous: list[str] = []
    for path in paths:
        common = 0
        limit = min(len(previous), len(path)) - 1
        while common < limit and previous[common] == path[common]:
            common += 1
        merged.extend(path[common:])
        previous = path
    return merged


def _scope_commands(node: Element | None, rulebases: tuple[str, ...], zones: bool = False) -> dict[str, list[list[str]]]:
    scope: dict[str, list[list[str]]] = {"": []}
    if node is None:
        return scope
    if zones:
        scope[""].extend(["zone", name] for name, _ in _entries(node, "zone"))
    for kind in OBJECT_KINDS:
        for name, entry in _entries(node, kind):
            scope[""].extend(_entry_commands([kind, name], entry, OBJECT_FIELDS[kind]))
    for rulebase in rulebases:
        target = scope[""] if rulebase == "rulebase" else scope.setdefault(rulebase, [])
        for rule_type in RULE_TYPES:
            for name, entry in _entries(node, f"{rulebase}/{rule_type}/rules"):
                prefix = [rulebase, rule_type, "rules", name]
                target.extend(_entry_commands(prefix, entry, RULE_FIELDS[rule_type]))
    return scope


def _config_root(root: Element) -> Element:
    if root.tag == "response":
        inner = root.find("result/config")
        if inner is not None:
            return inner
    if root.tag != "config":
        raise ConfigFileError(
            "El XML no parece una configuración de PAN-OS: falta el elemento raíz <config>"
        )
    return root


def _parse_xml(data: bytes, hint: str | None) -> ParsedConfig:
    root = _config_root(safe_xml_root(data))
    devices = [entry for _, entry in _entries(root, "devices")]
    device = devices[0] if devices else None
    shared = root.find("shared")

    def has(path: str) -> bool:
        return device is not None and device.find(path) is not None

    if device is None and shared is None and root.find("mgt-config") is None and root.find("readonly") is None:
        raise ConfigFileError(
            "El XML no parece una configuración de PAN-OS: no contiene <devices>, <shared> ni <mgt-config>"
        )

    vsys_entries = _entries(device, "vsys")
    group_entries = _entries(device, "device-group")
    panorama_markers = (
        has("device-group")
        or has("template")
        or has("template-stack")
        or has("log-collector-group")
        or has("deviceconfig/system/panorama")
        or root.find("readonly") is not None
        or root.find("panorama") is not None
        or (shared is not None and any(shared.find(rb) is not None for rb in PANORAMA_RULEBASES))
    )
    firewall_markers = has("vsys") or has("network")
    if has("vsys") and not has("device-group"):
        panorama_markers = False
    elif has("device-group"):
        firewall_markers = False
    kind = _resolve_kind(panorama_markers, firewall_markers, hint)

    system: dict[str, str] = {}
    for key in ("hostname", "ip-address"):
        value = _text(device, f"deviceconfig/system/{key}")
        if value:
            system[key] = value
    version = root.get("detail-version") or root.get("version")
    if version:
        system["sw-version"] = version

    parsed = ParsedConfig(kind=kind, format="xml", system=system)
    commands: Commands = {}
    if kind == "panorama":
        commands["shared"] = _scope_commands(shared, PANORAMA_RULEBASES)
        for name, entry in group_entries:
            parsed.device_groups.append(name)
            commands[f"dg:{name}"] = _scope_commands(entry, PANORAMA_RULEBASES)
    else:
        for name, entry in vsys_entries:
            parsed.vsys.append(name)
            commands[name] = _scope_commands(entry, ("rulebase",), zones=True)
        if not parsed.vsys:
            parsed.vsys = ["vsys1"]
            commands["vsys1"] = {"": []}
        flag = _text(device, "deviceconfig/setting/management/multi-vsys") == "yes"
        parsed.multi_vsys = flag or len(parsed.vsys) > 1
        skipped = sum(len(_entries(shared, kind_)) for kind_ in OBJECT_KINDS)
        if skipped:
            parsed.notices.append(_shared_notice(skipped))
    return _finish(parsed, commands)


# --------------------------------------------------------------------------- set


def _tokenize(line: str) -> list[str]:
    if not _SPECIAL_RE.search(line):
        return line.split()
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _set_tokens(raw: str) -> list[str] | None:
    line = raw.strip()
    if not line.startswith("set "):
        if "set " not in line[:200]:
            return None
        stripped = _PROMPT_RE.sub("", line, count=1)
        if stripped == line:
            return None
        line = stripped
    if len(line) > MAX_SET_LINE:
        raise ConfigFileError("El fichero contiene una línea set demasiado larga")
    tokens = _tokenize(line)[1:]
    if len(tokens) > 2 and tokens[0] == "devices":
        tokens = tokens[2:]
    return tokens or None


def _parse_set(text: str, hint: str | None) -> ParsedConfig:
    system: dict[str, str] = {}
    recognized = False
    panorama_markers = False
    firewall_markers = False
    # (scope, rulebase, tokens) where scope is ("shared"|"dg"|"vsys"|"local", name)
    items: list[tuple[str, str, str, list[str]]] = []
    groups: dict[str, None] = {}
    vsys_names: dict[str, None] = {}

    for raw in text.splitlines():
        tokens = _set_tokens(raw)
        if not tokens:
            continue
        head = tokens[0]
        if head not in PANOS_SET_ROOTS:
            continue
        recognized = True
        if head == "deviceconfig":
            if len(tokens) >= 4 and tokens[1] == "system" and tokens[2] in ("hostname", "ip-address"):
                system[tokens[2]] = tokens[3]
            elif len(tokens) >= 3 and tokens[1] == "system" and tokens[2] == "panorama":
                panorama_markers = True
            continue
        if head in PANORAMA_SET_ROOTS:
            panorama_markers = True
        if head in FIREWALL_SET_ROOTS:
            firewall_markers = True

        if head == "shared":
            scope, name, rest = "shared", "", tokens[1:]
            if rest and rest[0] in PANORAMA_RULEBASES:
                panorama_markers = True
        elif head == "device-group" and len(tokens) >= 2:
            scope, name, rest = "dg", tokens[1], tokens[2:]
            groups[name] = None
        elif head == "vsys" and len(tokens) >= 2:
            scope, name, rest = "vsys", tokens[1], tokens[2:]
            vsys_names[name] = None
        else:
            scope, name, rest = "local", "", tokens

        rulebase = _relevant(rest)
        if rulebase is not None:
            items.append((scope, name, rulebase, rest))

    if not recognized:
        if re.search(r"^\s*(config|rulebase|vsys)\s*\{", text[:200_000], re.MULTILINE):
            raise ConfigFileError(
                "El fichero usa el formato de llaves de PAN-OS. Exporta el XML o usa "
                "'set cli config-output-format set' antes de copiar la configuración"
            )
        raise ConfigFileError(
            "No se reconoce el formato. Sube un XML de PAN-OS (running-config.xml) "
            "o un fichero de texto con comandos set"
        )

    if groups:
        firewall_markers = False
    elif vsys_names:
        panorama_markers = False
    kind = _resolve_kind(panorama_markers, firewall_markers, hint)
    parsed = ParsedConfig(kind=kind, format="set", system=system)
    commands: Commands = {}

    if kind == "panorama":
        commands["shared"] = {"": []}
        parsed.device_groups = list(groups)
        for name in groups:
            commands[f"dg:{name}"] = {"": []}
        for scope, name, rulebase, rest in items:
            if rest[0] == "zone" or rulebase == "rulebase":
                continue
            if scope == "shared":
                commands["shared"].setdefault(rulebase, []).append(rest)
            elif scope == "dg":
                commands[f"dg:{name}"].setdefault(rulebase, []).append(rest)
    else:
        parsed.vsys = list(vsys_names) or ["vsys1"]
        parsed.multi_vsys = bool(vsys_names)
        commands = {name: {"": []} for name in parsed.vsys}
        skipped: set[tuple[str, str]] = set()
        for scope, name, rulebase, rest in items:
            if scope == "shared":
                if rest[0] in OBJECT_KINDS:
                    skipped.add((rest[0], rest[1]))
            elif rulebase in ("", "rulebase"):
                target = name if scope == "vsys" else parsed.vsys[0]
                commands[target][""].append(rest)
        if skipped:
            parsed.notices.append(_shared_notice(len(skipped)))
    return _finish(parsed, commands)


def _relevant(rest: list[str]) -> str | None:
    """Return the rulebase bucket for an inventory command, or None to drop it."""
    if len(rest) < 2:
        return None
    head = rest[0]
    if head == "zone":
        return ""
    if head in OBJECT_KINDS:
        if len(rest) > 2 and rest[2] not in OBJECT_FIELDS[head]:
            return None
        if head == "service" and len(rest) > 4 and rest[2] == "protocol" and rest[4] != "port":
            return None
        return ""
    if head in RULEBASES and len(rest) >= 4 and rest[1] in RULE_TYPES and rest[2] == "rules":
        if len(rest) > 4 and rest[4] not in RULE_FIELDS[rest[1]]:
            return None
        return head
    return None


def _merge_translations(commands: list[list[str]]) -> list[list[str]]:
    """Combine repeated NAT translation lines so later ones don't hide earlier ones."""
    result: list[list[str]] = []
    grouped: dict[tuple[str, ...], tuple[int, list[list[str]]]] = {}
    for tokens in commands:
        if len(tokens) > 5 and tokens[0] in RULEBASES and tokens[4] in TRANSLATION_FIELDS:
            key = tuple(tokens[:5])
            if key in grouped:
                grouped[key][1].append(tokens[5:])
                continue
            grouped[key] = (len(result), [tokens[5:]])
        result.append(tokens)
    for key, (index, paths) in grouped.items():
        if len(paths) > 1:
            result[index] = [*key, *_merge_paths(paths)]
    return result


# ------------------------------------------------------------------------ common


def _resolve_kind(panorama: bool, firewall: bool, hint: str | None) -> str:
    if panorama and not firewall:
        detected = "panorama"
    elif firewall and not panorama:
        detected = "firewall"
    elif panorama and firewall:
        detected = hint or "panorama"
    else:
        detected = None
    if detected is None:
        if hint:
            return hint
        raise ConfigFileError(
            "No se puede determinar si la configuración es de un firewall o de Panorama. "
            "Elige el tipo y vuelve a cargarla"
        )
    if hint and hint != detected:
        label = {"firewall": "un firewall", "panorama": "Panorama"}[detected]
        raise ConfigFileError(f"La configuración parece de {label}. Cambia el tipo o usa la detección automática")
    return detected


def _shared_notice(count: int) -> str:
    return f"Se han omitido {count} objetos de la ubicación shared del firewall; solo se muestran los del vsys."


def _finish(parsed: ParsedConfig, commands: Commands) -> ParsedConfig:
    total = 0
    for scope, buckets in commands.items():
        parsed.scopes[scope] = {}
        for bucket, tokens in buckets.items():
            total += len(tokens)
            parsed.scopes[scope][bucket] = parse_set_tokens(_merge_translations(tokens))
    if not total:
        parsed.notices.append("El fichero no contiene objetos, reglas de seguridad ni reglas NAT.")
    return parsed
