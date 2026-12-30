from __future__ import annotations

import re
import shlex
from typing import Any, Iterable

from app.parsers.network import contains_secret, empty_network, finalize_network, ingest_network_tokens


LIST_FIELDS = {
    "from",
    "to",
    "source",
    "destination",
    "application",
    "service",
    "source-user",
    "category",
    "static",
    "members",
    "tag",
}


def tokenize(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def parse_system_info(output: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        info[key.strip()] = value.strip()
    return info


def require_system_identity(output: str, system_info: dict[str, str] | None = None) -> dict[str, str]:
    """Fail the SSH session when the device did not identify itself."""
    info = system_info if system_info is not None else parse_system_info(output)
    lowered = output.lower()
    markers = (
        "invalid syntax",
        "unknown command",
        "server error",
        "validation error",
        "is invalid",
        "should be in the range",
    )
    if any(marker in lowered for marker in markers):
        raise RuntimeError("El equipo rechazó 'show system info'. No se considera conectado.")
    hostname = (info.get("hostname") or "").strip()
    if not hostname:
        raise RuntimeError(
            "show system info no devolvió un hostname. No se considera conectado al equipo."
        )
    return info


def detect_kind(system_info: dict[str, str]) -> str:
    mode = system_info.get("system-mode", "").lower()
    model = system_info.get("model", "").lower()
    family = system_info.get("family", "").lower()
    if "panorama" in mode or "panorama" in model or family == "m":
        return "panorama"
    return "firewall"


def parse_vsys_list(output: str) -> list[str]:
    names: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("vsys") and "name" in line.lower():
            continue
        match = re.search(r"\b(vsys\d+)\b", line, re.IGNORECASE)
        if match:
            name = match.group(1)
            if name not in names:
                names.append(name)
    return names or ["vsys1"]


def parse_device_groups(output: str) -> list[str]:
    groups: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if (
            lowered.startswith("device-group")
            or lowered.startswith("device group")
            or lowered.startswith("name")
            or set(line) <= {"-", "="}
        ):
            continue
        token = line.split()[0].strip(":")
        if token and token not in groups and token.lower() not in {"shared", "total"}:
            groups.append(token)
    return groups


def parse_templates(output: str) -> list[str]:
    names: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if (
            lowered.startswith("template")
            or lowered.startswith("name")
            or lowered.startswith("templates")
            or set(line) <= {"-", "="}
        ):
            continue
        parts = line.split()
        if parts[0].lower() == "set" and len(parts) >= 3 and parts[1].lower() == "template":
            token = parts[2].strip("\"'")
        else:
            token = parts[0].strip(":")
        if token and token not in names and token.lower() not in {"shared", "total", "none", "config"}:
            names.append(token)
    return names


def empty_inventory() -> dict[str, Any]:
    inventory = {
        "addresses": {},
        "address_groups": {},
        "services": {},
        "service_groups": {},
        "security_rules": {},
        "nat_rules": {},
        "zones": [],
        "raw": [],
    }
    inventory.update(empty_network())
    return inventory


def parse_set_tokens(commands: Iterable[list[str]]) -> dict[str, Any]:
    """Build an inventory from already tokenized `set` commands (without the `set` verb)."""
    inventory = empty_inventory()
    zones: set[str] = set()
    # Membership index so very large member lists from uploaded files stay linear.
    seen: dict[tuple[int, str], set[str]] = {}
    for tokens in commands:
        if len(tokens) >= 2:
            if contains_secret(tokens):
                ingest_network_tokens(tokens, inventory, zones)
                continue
            _ingest_tokens(tokens, inventory, zones, seen)
    inventory["zones"] = sorted(zones)
    finalize_network(inventory)
    return inventory


def parse_set_config(output: str) -> dict[str, Any]:
    inventory = empty_inventory()
    zones: set[str] = set()

    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("set "):
            continue
        tokens = tokenize(line)
        if len(tokens) < 3:
            continue
        if contains_secret(tokens[1:]):
            ingest_network_tokens(tokens[1:], inventory, zones)
            continue
        inventory["raw"].append(line)
        _ingest_tokens(tokens[1:], inventory, zones)

    inventory["zones"] = sorted(zones)
    finalize_network(inventory)
    return inventory


def _ingest_tokens(
    tokens: list[str],
    inventory: dict[str, Any],
    zones: set[str],
    seen: dict[tuple[int, str], set[str]] | None = None,
) -> None:
    idx = 0
    if tokens[idx] == "template" and len(tokens) > 3 and tokens[2] == "config":
        idx = 3
    if idx < len(tokens) and tokens[idx] == "vsys" and len(tokens) > idx + 2:
        idx += 2
    elif idx < len(tokens) and tokens[idx] == "shared":
        idx += 1
    elif idx < len(tokens) and tokens[idx] == "device-group" and len(tokens) > idx + 2:
        idx += 2

    if idx >= len(tokens):
        return

    head = tokens[idx]
    rest = tokens[idx + 1 :]

    if head in {"zone", "network"}:
        ingest_network_tokens(tokens, inventory, zones)
        return

    if head == "address" and rest:
        _upsert_object(inventory["addresses"], rest[0], rest[1:], seen)
        return
    if head == "address-group" and rest:
        _upsert_object(inventory["address_groups"], rest[0], rest[1:], seen)
        return
    if head == "service" and rest:
        _upsert_object(inventory["services"], rest[0], rest[1:], seen)
        return
    if head == "service-group" and rest:
        _upsert_object(inventory["service_groups"], rest[0], rest[1:], seen)
        return
    if head in {"rulebase", "pre-rulebase", "post-rulebase"} and len(rest) >= 3:
        rule_type = rest[0]
        if rest[1] != "rules":
            return
        rule_name = rest[2]
        fields = rest[3:]
        bucket = "security_rules" if rule_type == "security" else "nat_rules" if rule_type == "nat" else None
        if not bucket:
            return
        rule = _upsert_object(inventory[bucket], rule_name, fields, seen)
        rule["rulebase"] = head
        for zone_field in ("from", "to"):
            for zone in _as_list(rule.get(zone_field)):
                if zone and zone != "any":
                    zones.add(zone)


def _upsert_object(
    bucket: dict[str, Any],
    name: str,
    fields: list[str],
    seen: dict[tuple[int, str], set[str]] | None = None,
) -> dict[str, Any]:
    obj = bucket.setdefault(name, {"name": name})
    if not fields:
        return obj
    key = fields[0]
    values = fields[1:]
    if key == "protocol" and values:
        proto = values[0]
        obj["protocol"] = proto
        if len(values) >= 3 and values[1] == "port":
            obj["port"] = values[2]
        elif len(values) >= 2:
            obj["port"] = values[1]
        return obj
    if key in {"ip-netmask", "ip-range", "fqdn", "ip-wildcard"} and values:
        obj["type"] = key
        obj["value"] = values[0]
        return obj
    if key in LIST_FIELDS:
        if seen is not None:
            current = obj.setdefault(key, [])
            index = seen.setdefault((id(obj), key), set())
            for value in values:
                if value not in {"[", "]"} and value not in index:
                    index.add(value)
                    current.append(value)
            return obj
        current = _as_list(obj.get(key))
        for value in values:
            if value in {"[", "]"}:
                continue
            if value not in current:
                current.append(value)
        obj[key] = current
        return obj
    if key in {"source-translation", "destination-translation"}:
        obj[key] = " ".join(values)
        return obj
    if key in {"description", "action", "disabled", "log-end", "log-start", "service"}:
        obj[key] = " ".join(values) if values else ""
        return obj
    obj[key] = values[0] if len(values) == 1 else values
    return obj


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]
