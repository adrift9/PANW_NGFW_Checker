from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.models import ChangeRequest


NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,63}$")
PORT_RE = re.compile(r"^(\d{1,5})(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
ALLOWED_ACTIONS = {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both"}
ALLOWED_ADDR_TYPES = {"ip-netmask", "ip-range", "fqdn"}


def validate_change(change: ChangeRequest, inventory: dict[str, Any] | None = None) -> list[str]:
    errors: list[str] = []
    warnings: list[str] = []
    inventory = inventory or {}

    if not NAME_RE.match(change.name):
        errors.append("El nombre solo puede contener letras, números, punto, guion y guion bajo")

    if change.context.device_kind == "panorama" and change.context.location == "device-group":
        if not change.context.device_group:
            errors.append("Selecciona un device-group de Panorama")

    if change.action != "delete":
        _validate_payload(change, errors)

    if errors:
        raise ValueError("; ".join(errors))

    warnings.extend(_warnings(change, inventory))
    return warnings


def _validate_payload(change: ChangeRequest, errors: list[str]) -> None:
    payload = change.payload or {}
    if change.object_kind == "address" and change.action == "create":
        addr_type = str(payload.get("type") or "")
        value = str(payload.get("value") or "").strip()
        if addr_type not in ALLOWED_ADDR_TYPES:
            errors.append("El tipo de dirección debe ser ip-netmask, ip-range o fqdn")
        if not value:
            errors.append("Falta el valor de la dirección")
        elif addr_type == "ip-netmask":
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                errors.append("El valor ip-netmask no es una red o IP válida")
        elif addr_type == "ip-range" and "-" not in value:
            errors.append("El rango debe tener el formato inicio-fin")
    if change.object_kind == "service" and change.action == "create":
        port = str(payload.get("port") or "")
        if not PORT_RE.match(port):
            errors.append("El puerto del servicio no es válido")
    if change.object_kind == "security-rule" and "action" in payload:
        if str(payload["action"]) not in ALLOWED_ACTIONS:
            errors.append("La acción de la regla de seguridad no es válida")


def _warnings(change: ChangeRequest, inventory: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    payload = change.payload or {}
    known = set()
    known.update((inventory.get("addresses") or {}).keys())
    known.update((inventory.get("address_groups") or {}).keys())
    known.add("any")

    if change.object_kind in {"security-rule", "nat-rule"} and change.action != "delete":
        for field in ("source", "destination"):
            for item in _listify(payload.get(field)):
                if item not in known and not _looks_like_ip(item):
                    warnings.append(f"{field} '{item}' no aparece en los objetos leídos")
        if change.object_kind == "security-rule":
            sources = _listify(payload.get("source") or ["any"])
            destinations = _listify(payload.get("destination") or ["any"])
            action = str(payload.get("action") or "allow")
            if action == "allow" and sources == ["any"] and destinations == ["any"]:
                warnings.append("La regla permite tráfico any/any; revisa el alcance")
            if str(payload.get("log-end") or "yes") == "no":
                warnings.append("La regla no registra al final de sesión")
    if change.action == "delete":
        warnings.append("El borrado se escribirá en candidate y no será efectivo hasta el commit")
    return warnings


def _listify(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    text = str(value).strip()
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return "-" in value
