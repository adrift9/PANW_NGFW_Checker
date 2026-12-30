from __future__ import annotations

from typing import Any

from app.models import ChangeContext, ChangeRequest


NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/:@")
LIST_FIELDS = {
    "from",
    "to",
    "source",
    "destination",
    "application",
    "service",
    "static",
    "members",
    "tag",
}


def quote(value: str) -> str:
    if value and all(char in NAME_OK for char in value):
        return value
    escaped = value.replace('"', '\\"')
    return f'"{escaped}"'


def format_list(values: list[str]) -> str:
    quoted = [quote(item) for item in values]
    if len(quoted) == 1:
        return quoted[0]
    return "[ " + " ".join(quoted) + " ]"


def object_prefix(context: ChangeContext) -> str:
    if context.device_kind == "panorama":
        if context.location == "shared":
            return "shared"
        if not context.device_group:
            raise ValueError("Hay que indicar el device-group de Panorama")
        return f"device-group {quote(context.device_group)}"
    if context.multi_vsys and context.vsys:
        return f"vsys {quote(context.vsys)}"
    return ""


def rule_prefix(context: ChangeContext) -> str:
    base = object_prefix(context)
    if context.device_kind == "panorama":
        rulebase = context.rulebase if context.rulebase != "rulebase" else "pre-rulebase"
        return f"{base} {rulebase}".strip()
    if base:
        return f"{base} rulebase"
    return "rulebase"


def generate_commands(change: ChangeRequest) -> list[str]:
    prefix = object_prefix(change.context)
    rules = rule_prefix(change.context)
    name = quote(change.name)
    payload = change.payload or {}

    if change.action == "delete":
        return [_delete_command(change.object_kind, prefix, rules, name)]

    if change.object_kind == "address":
        return _address_commands(prefix, name, payload, change.action)
    if change.object_kind == "address-group":
        return _group_commands(prefix, "address-group", name, payload, "static")
    if change.object_kind == "service":
        return _service_commands(prefix, name, payload)
    if change.object_kind == "service-group":
        return _group_commands(prefix, "service-group", name, payload, "members")
    if change.object_kind == "security-rule":
        return _security_commands(rules, name, payload, change.action)
    if change.object_kind == "nat-rule":
        return _nat_commands(rules, name, payload, change.action)
    raise ValueError(f"Tipo de objeto no soportado: {change.object_kind}")


def _delete_command(kind: str, prefix: str, rules: str, name: str) -> str:
    mapping = {
        "address": f"delete {_join(prefix, 'address', name)}",
        "address-group": f"delete {_join(prefix, 'address-group', name)}",
        "service": f"delete {_join(prefix, 'service', name)}",
        "service-group": f"delete {_join(prefix, 'service-group', name)}",
        "security-rule": f"delete {_join(rules, 'security rules', name)}",
        "nat-rule": f"delete {_join(rules, 'nat rules', name)}",
    }
    return mapping[kind]


def _address_commands(prefix: str, name: str, payload: dict[str, Any], action: str) -> list[str]:
    commands: list[str] = []
    addr_type = str(payload.get("type") or "ip-netmask")
    value = str(payload.get("value") or "").strip()
    if value:
        commands.append(f"set {_join(prefix, 'address', name, addr_type, quote(value))}")
    elif action == "create":
        raise ValueError("Un objeto de dirección necesita un valor")
    description = str(payload.get("description") or "").strip()
    if description:
        commands.append(f"set {_join(prefix, 'address', name, 'description', quote(description))}")
    tags = _listify(payload.get("tag"))
    if tags:
        commands.append(f"set {_join(prefix, 'address', name, 'tag', format_list(tags))}")
    return commands


def _group_commands(
    prefix: str,
    kind: str,
    name: str,
    payload: dict[str, Any],
    member_field: str,
) -> list[str]:
    members = _listify(payload.get(member_field) or payload.get("members"))
    if not members:
        raise ValueError("El grupo necesita al menos un miembro")
    commands = [f"set {_join(prefix, kind, name, member_field, format_list(members))}"]
    description = str(payload.get("description") or "").strip()
    if description:
        commands.append(f"set {_join(prefix, kind, name, 'description', quote(description))}")
    return commands


def _service_commands(prefix: str, name: str, payload: dict[str, Any]) -> list[str]:
    protocol = str(payload.get("protocol") or "tcp").lower()
    port = str(payload.get("port") or "").strip()
    if protocol not in {"tcp", "udp"}:
        raise ValueError("El protocolo del servicio debe ser tcp o udp")
    if not port:
        raise ValueError("El servicio necesita un puerto")
    commands = [f"set {_join(prefix, 'service', name, 'protocol', protocol, 'port', quote(port))}"]
    description = str(payload.get("description") or "").strip()
    if description:
        commands.append(f"set {_join(prefix, 'service', name, 'description', quote(description))}")
    return commands


def _security_commands(rules: str, name: str, payload: dict[str, Any], action: str) -> list[str]:
    defaults = {
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "application": ["any"],
        "service": ["application-default"],
        "action": "allow",
    }
    data = {**defaults, **payload} if action == "create" else payload
    commands: list[str] = []
    for field in ("from", "to", "source", "destination", "application", "service"):
        if field in data:
            values = _listify(data[field]) or ["any"]
            if action == "update":
                commands.append(f"delete {_join(rules, 'security rules', name, field)}")
            commands.append(
                f"set {_join(rules, 'security rules', name, field, format_list(values))}"
            )
    if "action" in data:
        commands.append(
            f"set {_join(rules, 'security rules', name, 'action', quote(str(data['action'])))}"
        )
    for field in ("description", "log-end", "log-start", "disabled"):
        if field in data and str(data[field]).strip() != "":
            commands.append(
                f"set {_join(rules, 'security rules', name, field, quote(str(data[field])))}"
            )
    if action == "create" and "log-end" not in data:
        commands.append(f"set {_join(rules, 'security rules', name, 'log-end yes')}")
    if not commands:
        raise ValueError("No hay campos para generar la regla de seguridad")
    return commands


def _nat_commands(rules: str, name: str, payload: dict[str, Any], action: str) -> list[str]:
    defaults = {
        "from": ["any"],
        "to": ["any"],
        "source": ["any"],
        "destination": ["any"],
        "service": "any",
    }
    data = {**defaults, **payload} if action == "create" else payload
    commands: list[str] = []
    for field in ("from", "to", "source", "destination"):
        if field in data:
            values = _listify(data[field]) or ["any"]
            if action == "update":
                commands.append(f"delete {_join(rules, 'nat rules', name, field)}")
            commands.append(f"set {_join(rules, 'nat rules', name, field, format_list(values))}")
    if "service" in data:
        commands.append(
            f"set {_join(rules, 'nat rules', name, 'service', quote(str(data['service'])))}"
        )
    if data.get("source_translation"):
        commands.append(
            f"set {_join(rules, 'nat rules', name, 'source-translation', str(data['source_translation']))}"
        )
    if data.get("destination_translation"):
        commands.append(
            f"set {_join(rules, 'nat rules', name, 'destination-translation', str(data['destination_translation']))}"
        )
    if data.get("description"):
        commands.append(
            f"set {_join(rules, 'nat rules', name, 'description', quote(str(data['description'])))}"
        )
    if not commands:
        raise ValueError("No hay campos para generar la regla NAT")
    return commands


def _join(*parts: str) -> str:
    return " ".join(part for part in parts if part)


def _listify(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    if not text:
        return []
    if "," in text:
        return [item.strip() for item in text.split(",") if item.strip()]
    return [text]
