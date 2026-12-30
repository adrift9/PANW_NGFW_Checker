"""Session-local inventory draft: edits, reference cascade and export selection.

Changes stay in memory for the current session. They are never written to the
source firewall, Panorama or uploaded file, and they never trigger apply,
commit or push.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Callable

from app.parsers.network import finalize_network

BUILTIN_REFS = {
    "any",
    "application-default",
    "service-http",
    "service-https",
}

EDITABLE_KINDS = {
    "zone",
    "interface",
    "address",
    "address-group",
    "service",
    "service-group",
}

KIND_BUCKET = {
    "zone": "zone_details",
    "interface": "interfaces",
    "address": "addresses",
    "address-group": "address_groups",
    "service": "services",
    "service-group": "service_groups",
}

KIND_LABEL = {
    "zone": "zona",
    "interface": "interfaz",
    "address": "objeto de dirección",
    "address-group": "grupo de direcciones",
    "service": "servicio",
    "service-group": "grupo de servicios",
}

PROFILE_BUCKETS = (
    ("interface_mgmt_profiles", "interface-management"),
    ("zone_protection_profiles", "zone-protection"),
    ("monitor_profiles", "monitor"),
    ("ike_crypto_profiles", "ike-crypto"),
    ("ipsec_crypto_profiles", "ipsec-crypto"),
    ("sdwan_path_quality_profiles", "sdwan-path-quality"),
    ("sdwan_traffic_distribution_profiles", "sdwan-traffic-distribution"),
    ("sdwan_saas_quality_profiles", "sdwan-saas-quality"),
    ("sdwan_error_correction_profiles", "sdwan-error-correction"),
)

OBJECT_BUCKETS = (
    "addresses",
    "address_groups",
    "services",
    "service_groups",
)

RULE_BUCKETS = ("security_rules", "nat_rules")

SECTION_IDS = (
    "addresses",
    "groups-services",
    "security",
    "nat",
    "zones",
    "interfaces",
    "virtual-routers",
    "static-routes",
    "bgp",
    "ospf",
    "ipsec",
    "ike",
    "tunnel-ifaces",
    "profiles",
    "sdwan",
)

_NAME_OK = re.compile(r"^[A-Za-z0-9._\-/:@ ]+$")


class DraftError(ValueError):
    """The draft change cannot be applied. The message is safe to show."""


def copy_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(inventory)


def object_scope_key(
    *,
    kind: str,
    vsys: str | None = None,
    location: str = "local",
    device_group: str | None = None,
    template: str | None = None,
) -> str:
    if kind == "panorama":
        loc = "shared" if location == "shared" else f"dg:{device_group or ''}"
        return f"pano:{loc}"
    return f"fw:{vsys or 'vsys1'}"


def network_scope_key(*, kind: str, template: str | None = None) -> str:
    if kind == "panorama":
        return f"pano:tpl:{template or ''}"
    return "fw:network"


def edit_scope_key(edit_kind: str, *, kind: str, vsys: str | None = None, location: str = "local",
                   device_group: str | None = None, template: str | None = None) -> str:
    if edit_kind in {"interface", "zone"}:
        return network_scope_key(kind=kind, template=template)
    return object_scope_key(
        kind=kind, vsys=vsys, location=location, device_group=device_group, template=template
    )


def rule_scope_key(object_scope: str, rulebase: str) -> str:
    return f"{object_scope}:rb:{rulebase or 'rulebase'}"


def item_id(kind: str, name: str, extra: str = "") -> str:
    if extra:
        return f"{kind}:{extra}:{name}"
    return f"{kind}:{name}"


def parse_item_id(raw: str) -> tuple[str, str, str]:
    parts = str(raw).split(":")
    if len(parts) == 2:
        return parts[0], "", parts[1]
    if len(parts) >= 3:
        return parts[0], parts[1], ":".join(parts[2:])
    raise DraftError("Identificador de inventario no válido")


class InventoryDraft:
    def __init__(self) -> None:
        self.edits: dict[str, list[dict[str, Any]]] = {}
        self.deselected: dict[str, set[str]] = {}
        self.modified: dict[str, set[str]] = {}
        self.updated_by: dict[str, dict[str, str]] = {}
        self.order: list[str] = []
        self.notice: str = ""
        self.warnings: list[str] = []

    def clear(self) -> None:
        self.edits.clear()
        self.deselected.clear()
        self.modified.clear()
        self.updated_by.clear()
        self.order.clear()
        self.notice = ""
        self.warnings = []

    def is_dirty(self) -> bool:
        return bool(self.edits or any(self.deselected.values()) or any(self.modified.values()))

    def edits_for(self, scope: str) -> list[dict[str, Any]]:
        return list(self.edits.get(scope) or [])

    def apply_edits(self, inventory: dict[str, Any], scope: str, network_scope: str | None = None) -> dict[str, Any]:
        data = copy_inventory(inventory)
        for current in (scope, network_scope or ""):
            if not current:
                continue
            for edit in self.edits_for(current):
                apply_edit(data, edit, record=False)
        if str(scope).startswith("pano:dg:"):
            self._apply_shared_object_refs(data)
        return data

    def _apply_shared_object_refs(self, inventory: dict[str, Any]) -> None:
        """Replay shared object renames onto DG name-references (rules and groups)."""
        for edit in self.edits_for("pano:shared"):
            old = str(edit.get("name") or "")
            new = str(edit.get("new_name") or old)
            if not old or old == new:
                continue
            kind = str(edit.get("kind") or "")
            if kind in {"address", "address-group"}:
                if old in (inventory.get("addresses") or {}) or old in (inventory.get("address_groups") or {}):
                    continue
                _apply_address_refs(inventory, old, new)
            elif kind in {"service", "service-group"}:
                if old in (inventory.get("services") or {}) or old in (inventory.get("service_groups") or {}):
                    continue
                _apply_service_refs(inventory, old, new)

    def present(
        self,
        inventory: dict[str, Any],
        *,
        kind: str,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
        kept_notice: str = "",
    ) -> dict[str, Any]:
        scope = object_scope_key(
            kind=kind, vsys=vsys, location=location, device_group=device_group, template=template
        )
        net_scope = network_scope_key(kind=kind, template=template)
        data = self.apply_edits(inventory, scope, net_scope)
        data["draft"] = self.metadata(
            data,
            scope=scope,
            network_scope=net_scope,
            rulebase=rulebase,
            kept_notice=kept_notice,
        )
        return data

    def metadata(
        self,
        inventory: dict[str, Any],
        *,
        scope: str,
        rulebase: str,
        kept_notice: str = "",
        network_scope: str = "",
    ) -> dict[str, Any]:
        ids = selectable_ids(inventory)
        selected = {item: item not in self._off_ids(scope, rulebase, network_scope) for item in ids}
        modified = sorted({*(self.modified.get(scope) or []), *(self.modified.get(network_scope) or [])})
        updated_by: dict[str, str] = {}
        for bucket in (scope, network_scope):
            if bucket:
                updated_by.update(self.updated_by.get(bucket) or {})
        for item in modified:
            updated_by.pop(item, None)
        notice = kept_notice or self.notice
        can_undo = bool(self.edits_for(scope) or (network_scope and self.edits_for(network_scope)))
        return {
            "active": self.is_dirty(),
            "dirty": self.is_dirty(),
            "modified": modified,
            "updated_by": updated_by,
            "selected": selected,
            "deselected": sorted(item for item, on in selected.items() if not on),
            "notice": notice,
            "warnings": list(self.warnings),
            "can_undo": can_undo,
            "sections": list(SECTION_IDS),
        }

    def record_edit(
        self,
        scope: str,
        inventory: dict[str, Any],
        payload: dict[str, Any],
        network_scope: str | None = None,
    ) -> dict[str, Any]:
        data = self.apply_edits(inventory, scope, network_scope)
        result = apply_edit(data, payload, record=True)
        stored = {
            "kind": payload["kind"],
            "name": payload["name"],
            "new_name": result.get("new_name") or payload["name"],
            "value": payload.get("value"),
            "members": payload.get("members"),
            "interfaces": payload.get("interfaces"),
            "renames": result.get("renames") or {},
        }
        target = network_scope if payload["kind"] in {"interface", "zone"} and network_scope else scope
        self.edits.setdefault(target, []).append(stored)
        self.order.append(target)
        marked = self.modified.setdefault(target, set())
        marked.update(result.get("modified") or [])
        by_map = self.updated_by.setdefault(target, {})
        for item, label in (result.get("updated_by") or {}).items():
            if item not in marked:
                by_map[item] = label
        self._rename_selection(scope, payload["kind"], payload["name"], stored["new_name"], result.get("renames") or {}, network_scope)
        self.warnings = list(result.get("warnings") or [])
        self.notice = _save_notice(payload["kind"], stored["new_name"], result)
        return data

    def undo_last(self, inventory: dict[str, Any], scope: str, network_scope: str | None = None) -> dict[str, Any]:
        allowed = {item for item in (scope, network_scope or "") if item}
        target = None
        index = None
        for idx in range(len(self.order) - 1, -1, -1):
            candidate = self.order[idx]
            if candidate in allowed and self.edits.get(candidate):
                target = candidate
                index = idx
                break
        if target is None:
            for candidate in (network_scope or "", scope):
                if candidate and self.edits.get(candidate):
                    target = candidate
                    break
        if not target:
            raise DraftError("No hay un cambio de borrador que deshacer en este contexto")
        popped = self.edits[target].pop()
        if not self.edits[target]:
            self.edits.pop(target, None)
        if index is not None:
            self.order.pop(index)
        else:
            for idx in range(len(self.order) - 1, -1, -1):
                if self.order[idx] == target:
                    self.order.pop(idx)
                    break
        old = str(popped.get("name") or "")
        new = str(popped.get("new_name") or old)
        if old and new and old != new:
            self._rename_selection(
                scope,
                str(popped.get("kind") or ""),
                new,
                old,
                {dst: src for src, dst in (popped.get("renames") or {}).items()},
                network_scope,
            )
        self._rebuild_marks(target, inventory)
        self.warnings = []
        self.notice = "Se deshizo el último cambio del borrador local. No se ha escrito en el equipo ni en el fichero."
        return self.apply_edits(inventory, scope, network_scope)

    def _rebuild_marks(self, target: str, inventory: dict[str, Any]) -> None:
        self.modified[target] = set()
        self.updated_by[target] = {}
        data = copy_inventory(inventory)
        for edit in self.edits_for(target):
            result = apply_edit(data, edit, record=True)
            self.modified.setdefault(target, set()).update(result.get("modified") or [])
            for item, label in (result.get("updated_by") or {}).items():
                if item not in (self.modified.get(target) or set()):
                    self.updated_by.setdefault(target, {})[item] = label
        if not self.modified[target]:
            self.modified.pop(target, None)
        if not self.updated_by[target]:
            self.updated_by.pop(target, None)

    def set_selection(
        self,
        inventory: dict[str, Any],
        *,
        scope: str,
        rulebase: str,
        ids: list[str] | None = None,
        section: str | None = None,
        selected: bool = True,
        network_scope: str = "",
    ) -> None:
        known = set(selectable_ids(inventory))
        targets: list[str] = []
        if section:
            if section not in SECTION_IDS:
                raise DraftError("Sección de inventario no válida")
            targets = section_ids(inventory, section)
        elif ids:
            targets = list(ids)
        else:
            raise DraftError("Indica elementos o una sección para cambiar la selección")
        for item in targets:
            if item not in known:
                raise DraftError(f"El elemento {item} no está en el inventario reconocido")
            bucket = self._selection_bucket(scope, rulebase, item, network_scope)
            current = self.deselected.setdefault(bucket, set())
            if selected:
                current.discard(item)
            else:
                current.add(item)
        self.notice = "Selección de export actualizada en el borrador local."

    def filter_for_export(
        self,
        inventory: dict[str, Any],
        *,
        scope: str,
        rulebase: str,
        network_scope: str = "",
    ) -> tuple[dict[str, Any], list[str]]:
        data = copy_inventory(inventory)
        selected = lambda item: self.is_selected(scope, rulebase, item, network_scope)
        warnings = reference_warnings(data, selected)
        _drop_unselected(data, selected)
        return data, warnings

    def is_selected(self, scope: str, rulebase: str, item: str, network_scope: str = "") -> bool:
        return item not in self._off_ids(scope, rulebase, network_scope)

    def _off_ids(self, scope: str, rulebase: str, network_scope: str = "") -> set[str]:
        off = set(self.deselected.get(scope) or [])
        off.update(self.deselected.get(rule_scope_key(scope, rulebase)) or [])
        if network_scope:
            off.update(self.deselected.get(network_scope) or [])
        return off

    def _selection_bucket(self, scope: str, rulebase: str, item: str, network_scope: str = "") -> str:
        kind, _, _ = parse_item_id(item)
        if kind in {"security-rule", "nat-rule"}:
            return rule_scope_key(scope, rulebase)
        if network_scope and kind in {
            "zone", "interface", "virtual-router", "static-route", "bgp", "ospf", "ipsec", "ike",
            "profile", "sdwan", "sdwan-profile",
        }:
            return network_scope
        return scope

    def _rename_selection(
        self,
        scope: str,
        kind: str,
        old: str,
        new: str,
        extra_renames: dict[str, str],
        network_scope: str | None = None,
    ) -> None:
        mapping = {item_id(kind, old): item_id(kind, new)}
        if kind == "zone":
            mapping[item_id("zone", old)] = item_id("zone", new)
        if kind == "interface":
            mapping[item_id("interface", old)] = item_id("interface", new)
            mapping[item_id("sdwan", old)] = item_id("sdwan", new)
            for src, dst in extra_renames.items():
                mapping[item_id("interface", src)] = item_id("interface", dst)
                mapping[item_id("sdwan", src)] = item_id("sdwan", dst)
        prefixes = {scope, network_scope or ""}
        for bucket, values in list(self.deselected.items()):
            if bucket not in prefixes and not any(bucket.startswith(f"{prefix}:") for prefix in prefixes if prefix):
                continue
            updated = {mapping.get(item, item) for item in values}
            self.deselected[bucket] = updated
        for marked_scope in {scope, network_scope or ""}:
            marked = self.modified.get(marked_scope)
            if marked:
                self.modified[marked_scope] = {mapping.get(item, item) for item in marked}
            updated = self.updated_by.get(marked_scope)
            if updated:
                self.updated_by[marked_scope] = {mapping.get(item, item): label for item, label in updated.items()}


def selectable_ids(inventory: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for name in inventory.get("addresses") or {}:
        ids.append(item_id("address", name))
    for name in inventory.get("address_groups") or {}:
        ids.append(item_id("address-group", name))
    for name in inventory.get("services") or {}:
        ids.append(item_id("service", name))
    for name in inventory.get("service_groups") or {}:
        ids.append(item_id("service-group", name))
    for name in inventory.get("security_rules") or {}:
        ids.append(item_id("security-rule", name))
    for name in inventory.get("nat_rules") or {}:
        ids.append(item_id("nat-rule", name))
    for name in inventory.get("zone_details") or {}:
        ids.append(item_id("zone", name))
    for name in inventory.get("interfaces") or {}:
        ids.append(item_id("interface", name))
    for name in inventory.get("virtual_routers") or {}:
        ids.append(item_id("virtual-router", name))
    for key, route in (inventory.get("static_routes") or {}).items():
        ids.append(item_id("static-route", str(route.get("name") or key), str(route.get("virtual_router") or "")))
    for key, peer in (inventory.get("bgp_peers") or {}).items():
        ids.append(item_id("bgp", str(peer.get("name") or key), str(peer.get("virtual_router") or "")))
    for key, area in (inventory.get("ospf_areas") or {}).items():
        ids.append(item_id("ospf", str(area.get("name") or key), str(area.get("virtual_router") or "")))
    for name in inventory.get("ipsec_tunnels") or {}:
        ids.append(item_id("ipsec", name))
    for name in inventory.get("ike_gateways") or {}:
        ids.append(item_id("ike", name))
    for bucket, kind in PROFILE_BUCKETS:
        for name in inventory.get(bucket) or {}:
            ids.append(item_id("profile", name, kind))
    for name in inventory.get("sdwan_interface_profiles") or {}:
        ids.append(item_id("sdwan-profile", name))
    for name in inventory.get("sdwan_interfaces") or {}:
        ids.append(item_id("sdwan", name))
    return ids


def section_ids(inventory: dict[str, Any], section: str) -> list[str]:
    mapping = {
        "addresses": [item_id("address", name) for name in inventory.get("addresses") or {}],
        "groups-services": [
            *[item_id("address-group", name) for name in inventory.get("address_groups") or {}],
            *[item_id("service", name) for name in inventory.get("services") or {}],
            *[item_id("service-group", name) for name in inventory.get("service_groups") or {}],
        ],
        "security": [item_id("security-rule", name) for name in inventory.get("security_rules") or {}],
        "nat": [item_id("nat-rule", name) for name in inventory.get("nat_rules") or {}],
        "zones": [item_id("zone", name) for name in inventory.get("zone_details") or {}],
        "interfaces": [item_id("interface", name) for name in inventory.get("interfaces") or {}],
        "virtual-routers": [item_id("virtual-router", name) for name in inventory.get("virtual_routers") or {}],
        "static-routes": [
            item_id("static-route", str(route.get("name") or key), str(route.get("virtual_router") or ""))
            for key, route in (inventory.get("static_routes") or {}).items()
        ],
        "bgp": [
            item_id("bgp", str(peer.get("name") or key), str(peer.get("virtual_router") or ""))
            for key, peer in (inventory.get("bgp_peers") or {}).items()
        ],
        "ospf": [
            item_id("ospf", str(area.get("name") or key), str(area.get("virtual_router") or ""))
            for key, area in (inventory.get("ospf_areas") or {}).items()
        ],
        "ipsec": [item_id("ipsec", name) for name in inventory.get("ipsec_tunnels") or {}],
        "ike": [item_id("ike", name) for name in inventory.get("ike_gateways") or {}],
        "tunnel-ifaces": [
            item_id("interface", name)
            for name, iface in (inventory.get("interfaces") or {}).items()
            if iface.get("kind") == "tunnel" or str(name).startswith("tunnel")
        ],
        "profiles": [
            item_id("profile", name, kind)
            for bucket, kind in PROFILE_BUCKETS
            for name in inventory.get(bucket) or {}
        ],
        "sdwan": [
            *[item_id("sdwan", name) for name in inventory.get("sdwan_interfaces") or {}],
            *[item_id("sdwan-profile", name) for name in inventory.get("sdwan_interface_profiles") or {}],
        ],
    }
    return mapping.get(section) or []


def apply_edit(inventory: dict[str, Any], payload: dict[str, Any], *, record: bool = True) -> dict[str, Any]:
    kind = str(payload.get("kind") or "")
    name = str(payload.get("name") or "").strip()
    if kind not in EDITABLE_KINDS:
        raise DraftError("Este tipo de objeto no se puede editar en el borrador")
    if not name:
        raise DraftError("Falta el nombre del objeto a editar")
    bucket = inventory.setdefault(KIND_BUCKET[kind], {})
    if name not in bucket:
        raise DraftError(f"No existe el {KIND_LABEL[kind]} '{name}' en el inventario")

    new_name = payload.get("new_name")
    new_name = str(new_name).strip() if new_name is not None else name
    if not new_name:
        raise DraftError("El nombre no puede estar vacío")
    if not _NAME_OK.match(new_name):
        raise DraftError("El nombre contiene caracteres no válidos")

    modified: list[str] = []
    warnings: list[str] = []
    cascade = _Cascade(_cascade_label(kind, new_name if new_name != name else name))
    renames: dict[str, str] = {}
    if new_name != name:
        _reject_duplicate(inventory, kind, new_name)
        cascade.label = _cascade_label(kind, new_name)
        if kind == "interface":
            renames = _rename_interface(inventory, name, new_name, cascade)
        elif kind == "zone":
            _rename_zone(inventory, name, new_name, cascade)
        elif kind == "address":
            _rename_address(inventory, name, new_name, cascade)
        elif kind == "address-group":
            _rename_address_group(inventory, name, new_name, cascade)
        elif kind == "service":
            _rename_service(inventory, name, new_name, cascade)
        elif kind == "service-group":
            _rename_service_group(inventory, name, new_name, cascade)
        modified.append(item_id(kind if kind != "zone" else "zone", new_name))
        name = new_name
        bucket = inventory.setdefault(KIND_BUCKET[kind], {})

    item = bucket[name]
    if kind == "address" and payload.get("value") is not None:
        value = str(payload.get("value") or "").strip()
        if not value:
            raise DraftError("El valor del objeto de dirección no puede estar vacío")
        old_value = str(item.get("value") or "")
        item["value"] = value
        modified.append(item_id("address", name))
        if old_value != value:
            warnings.extend(_literal_ip_warnings(inventory, old_value, value))
    if kind == "address-group" and payload.get("members") is not None:
        members = _clean_members(payload.get("members"))
        if item.get("dynamic") and not item.get("static"):
            raise DraftError(
                "Este grupo de direcciones es dinámico; el filtro no se edita con el campo de miembros."
            )
        item["static"] = members
        modified.append(item_id("address-group", name))
        warnings.extend(_missing_member_warnings(members, _known_address_names(inventory), "miembro"))
    if kind == "service-group" and payload.get("members") is not None:
        members = _clean_members(payload.get("members"))
        item["members"] = members
        modified.append(item_id("service-group", name))
        warnings.extend(_missing_member_warnings(members, _known_service_names(inventory), "miembro"))
    if kind == "zone" and payload.get("interfaces") is not None:
        interfaces = _clean_members(payload.get("interfaces"))
        _reject_duplicate_zone_interfaces(inventory, name, interfaces)
        item["interfaces"] = interfaces
        modified.append(item_id("zone", name))
        _sync_zone_membership(inventory)
        warnings.extend(
            _missing_member_warnings(interfaces, _known_interface_names(inventory), "interfaz")
        )

    if kind in {"zone", "interface"}:
        finalize_network(inventory)
        inventory["zones"] = sorted(inventory.get("zone_details") or {})

    unique_modified = _unique(modified)
    updated_by = {item: cascade.label for item in cascade.ids if item not in unique_modified}
    return {
        "inventory": inventory,
        "new_name": name,
        "modified": unique_modified,
        "touched": _unique([*unique_modified, *cascade.ids]),
        "updated_by": updated_by,
        "renames": renames,
        "warnings": _unique(warnings),
    }


def reference_warnings(inventory: dict[str, Any], selected: Callable[[str], bool]) -> list[str]:
    warnings: list[str] = []
    addresses = inventory.get("addresses") or {}
    groups = inventory.get("address_groups") or {}
    services = inventory.get("services") or {}
    service_groups = inventory.get("service_groups") or {}

    def warn(owner: str, ref: str, ref_kind: str) -> None:
        warnings.append(
            f"{owner} referencia {ref_kind} '{ref}', que no está seleccionado para exportar. "
            "El export no crea ese objeto."
        )

    def check_address_ref(owner: str, ref: str) -> None:
        if not ref or ref in BUILTIN_REFS:
            return
        if ref in addresses and not selected(item_id("address", ref)):
            warn(owner, ref, "el objeto de dirección")
        elif ref in groups and not selected(item_id("address-group", ref)):
            warn(owner, ref, "el grupo de direcciones")

    def check_service_ref(owner: str, ref: str) -> None:
        if not ref or ref in BUILTIN_REFS:
            return
        if ref in services and not selected(item_id("service", ref)):
            warn(owner, ref, "el servicio")
        elif ref in service_groups and not selected(item_id("service-group", ref)):
            warn(owner, ref, "el grupo de servicios")

    def check_zone_ref(owner: str, ref: str) -> None:
        if not ref or ref in BUILTIN_REFS:
            return
        if ref in (inventory.get("zone_details") or {}) and not selected(item_id("zone", ref)):
            warn(owner, ref, "la zona")

    def check_iface_ref(owner: str, ref: str) -> None:
        if not ref or ref in BUILTIN_REFS:
            return
        if ref in (inventory.get("interfaces") or {}) and not selected(item_id("interface", ref)):
            warn(owner, ref, "la interfaz")

    for name, group in groups.items():
        if not selected(item_id("address-group", name)):
            continue
        owner = f"El grupo de direcciones {name}"
        for member in _as_list(group.get("static") or group.get("members")):
            check_address_ref(owner, member)

    for name, group in service_groups.items():
        if not selected(item_id("service-group", name)):
            continue
        owner = f"El grupo de servicios {name}"
        for member in _as_list(group.get("members")):
            check_service_ref(owner, member)

    for name, rule in (inventory.get("security_rules") or {}).items():
        if not selected(item_id("security-rule", name)):
            continue
        owner = f"La regla de seguridad {name}"
        for field in ("from", "to"):
            for ref in _as_list(rule.get(field)):
                check_zone_ref(owner, ref)
        for field in ("source", "destination"):
            for ref in _as_list(rule.get(field)):
                check_address_ref(owner, ref)
        for ref in _as_list(rule.get("service")):
            check_service_ref(owner, ref)

    for name, rule in (inventory.get("nat_rules") or {}).items():
        if not selected(item_id("nat-rule", name)):
            continue
        owner = f"La regla NAT {name}"
        for field in ("from", "to"):
            for ref in _as_list(rule.get(field)):
                check_zone_ref(owner, ref)
        for field in ("source", "destination"):
            for ref in _as_list(rule.get(field)):
                check_address_ref(owner, ref)
        for ref in _as_list(rule.get("service")):
            check_service_ref(owner, ref)
        for field in ("source-translation", "destination-translation", "dynamic-destination-translation"):
            for token in str(rule.get(field) or "").split():
                check_address_ref(owner, token)
        if rule.get("to-interface"):
            check_iface_ref(owner, str(rule["to-interface"]))

    for name, zone in (inventory.get("zone_details") or {}).items():
        if not selected(item_id("zone", name)):
            continue
        owner = f"La zona {name}"
        for member in _as_list(zone.get("interfaces")):
            check_iface_ref(owner, member)

    for name, router in (inventory.get("virtual_routers") or {}).items():
        if not selected(item_id("virtual-router", name)):
            continue
        owner = f"El virtual router {name}"
        for member in _as_list(router.get("interfaces")):
            check_iface_ref(owner, member)

    for key, route in (inventory.get("static_routes") or {}).items():
        route_id = item_id("static-route", str(route.get("name") or key), str(route.get("virtual_router") or ""))
        if not selected(route_id):
            continue
        owner = f"La ruta {route.get('name') or key}"
        if route.get("interface"):
            check_iface_ref(owner, str(route["interface"]))

    for key, peer in (inventory.get("bgp_peers") or {}).items():
        peer_id = item_id("bgp", str(peer.get("name") or key), str(peer.get("virtual_router") or ""))
        if not selected(peer_id):
            continue
        owner = f"El peer BGP {peer.get('name') or key}"
        if peer.get("local_interface"):
            check_iface_ref(owner, str(peer["local_interface"]))

    for key, area in (inventory.get("ospf_areas") or {}).items():
        area_id = item_id("ospf", str(area.get("name") or key), str(area.get("virtual_router") or ""))
        if not selected(area_id):
            continue
        owner = f"El área OSPF {area.get('name') or key}"
        for member in _as_list(area.get("interfaces")):
            check_iface_ref(owner, member)

    for name, gateway in (inventory.get("ike_gateways") or {}).items():
        if not selected(item_id("ike", name)):
            continue
        owner = f"El gateway IKE {name}"
        if gateway.get("local_interface"):
            check_iface_ref(owner, str(gateway["local_interface"]))

    for name, tunnel in (inventory.get("ipsec_tunnels") or {}).items():
        if not selected(item_id("ipsec", name)):
            continue
        owner = f"El túnel IPSec {name}"
        if tunnel.get("tunnel_interface"):
            check_iface_ref(owner, str(tunnel["tunnel_interface"]))

    return _unique(warnings)


def prepare_export_inventory(
    draft: InventoryDraft,
    inventory: dict[str, Any],
    *,
    kind: str,
    vsys: str | None = None,
    location: str = "local",
    device_group: str | None = None,
    rulebase: str = "rulebase",
    template: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    scope = object_scope_key(
        kind=kind, vsys=vsys, location=location, device_group=device_group, template=template
    )
    net_scope = network_scope_key(kind=kind, template=template)
    edited = draft.apply_edits(inventory, scope, net_scope)
    return draft.filter_for_export(edited, scope=scope, rulebase=rulebase, network_scope=net_scope)


def _reject_duplicate(inventory: dict[str, Any], kind: str, new_name: str) -> None:
    bucket = inventory.get(KIND_BUCKET[kind]) or {}
    if new_name in bucket:
        raise DraftError(f"Ya existe un {KIND_LABEL[kind]} llamado '{new_name}'")
    if kind == "interface":
        tunnels = inventory.get("tunnel_interfaces") or {}
        if new_name in tunnels:
            raise DraftError(f"Ya existe una interfaz llamada '{new_name}'")


def _rename_keyed(bucket: dict[str, Any], old: str, new: str) -> None:
    item = bucket.pop(old)
    item["name"] = new
    bucket[new] = item


def _rename_zone(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    zones = inventory.setdefault("zone_details", {})
    _rename_keyed(zones, old, new)
    inventory["zones"] = [new if zone == old else zone for zone in (inventory.get("zones") or [])]
    if new not in inventory["zones"]:
        inventory["zones"] = sorted({*inventory["zones"], new})
    for name, iface in (inventory.get("interfaces") or {}).items():
        if iface.get("zone") == old:
            iface["zone"] = new
            if cascade:
                cascade.mark(item_id("interface", name))
    for name, tunnel in (inventory.get("tunnel_interfaces") or {}).items():
        if tunnel.get("zone") == old:
            tunnel["zone"] = new
            if cascade:
                cascade.mark(item_id("interface", name))
    _apply_zone_rule_refs(inventory, old, new, cascade)
    _walk_replace_zone(inventory, old, new)


def _apply_zone_rule_refs(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    for name, rule in (inventory.get("security_rules") or {}).items():
        if _replace_fields(rule, ("from", "to"), old, new) and cascade:
            cascade.mark(item_id("security-rule", name))
    for name, rule in (inventory.get("nat_rules") or {}).items():
        if _replace_fields(rule, ("from", "to"), old, new) and cascade:
            cascade.mark(item_id("nat-rule", name))


def _rename_address(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    _rename_keyed(inventory.setdefault("addresses", {}), old, new)
    _apply_address_refs(inventory, old, new, cascade)


def _rename_address_group(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    _rename_keyed(inventory.setdefault("address_groups", {}), old, new)
    _apply_address_refs(inventory, old, new, cascade)


def _apply_address_refs(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    for name, group in (inventory.get("address_groups") or {}).items():
        changed = False
        if "static" in group and _assign_replaced(group, "static", old, new):
            changed = True
        if "members" in group and _assign_replaced(group, "members", old, new):
            changed = True
        if changed and cascade:
            cascade.mark(item_id("address-group", name))
    for name, rule in (inventory.get("security_rules") or {}).items():
        if _replace_fields(rule, ("source", "destination"), old, new) and cascade:
            cascade.mark(item_id("security-rule", name))
    for name, rule in (inventory.get("nat_rules") or {}).items():
        changed = _replace_fields(rule, ("source", "destination"), old, new)
        for field in ("source-translation", "destination-translation", "dynamic-destination-translation"):
            if rule.get(field):
                updated = _replace_tokens(str(rule[field]), old, new)
                if updated != rule[field]:
                    rule[field] = updated
                    changed = True
        if changed and cascade:
            cascade.mark(item_id("nat-rule", name))


def _rename_service(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    _rename_keyed(inventory.setdefault("services", {}), old, new)
    _apply_service_refs(inventory, old, new, cascade)


def _rename_service_group(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    _rename_keyed(inventory.setdefault("service_groups", {}), old, new)
    _apply_service_refs(inventory, old, new, cascade)


def _apply_service_refs(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> None:
    for name, group in (inventory.get("service_groups") or {}).items():
        if _assign_replaced(group, "members", old, new) and cascade:
            cascade.mark(item_id("service-group", name))
    for name, rule in (inventory.get("security_rules") or {}).items():
        before = rule.get("service")
        rule["service"] = _replace_service_field(before, old, new)
        if before != rule["service"] and cascade:
            cascade.mark(item_id("security-rule", name))
    for name, rule in (inventory.get("nat_rules") or {}).items():
        before = rule.get("service")
        rule["service"] = _replace_service_field(before, old, new)
        if before != rule["service"] and cascade:
            cascade.mark(item_id("nat-rule", name))


def _rename_interface(inventory: dict[str, Any], old: str, new: str, cascade: _Cascade | None = None) -> dict[str, str]:
    interfaces = inventory.setdefault("interfaces", {})
    mapping = {old: new}
    for name in list(interfaces):
        if name.startswith(old + "."):
            mapping[name] = new + name[len(old) :]
    for src, dst in mapping.items():
        if src != old and dst in interfaces and dst not in mapping:
            raise DraftError(f"Ya existe una interfaz llamada '{dst}'")
        if dst in interfaces and dst != src and dst not in mapping.values():
            raise DraftError(f"Ya existe una interfaz llamada '{dst}'")
    # Detect collisions among targets.
    targets = list(mapping.values())
    if len(targets) != len(set(targets)):
        raise DraftError("El nuevo identificador de interfaz choca con otra interfaz existente")
    for dst in targets:
        if dst in interfaces and dst not in mapping:
            raise DraftError(f"Ya existe una interfaz llamada '{dst}'")

    rebuilt: dict[str, Any] = {}
    for name, item in interfaces.items():
        renamed = mapping.get(name, name)
        item = dict(item)
        item["name"] = renamed
        if item.get("parent") in mapping:
            item["parent"] = mapping[item["parent"]]
        elif str(item.get("parent") or "") == old:
            item["parent"] = new
        if item.get("aggregate") in mapping:
            item["aggregate"] = mapping[item["aggregate"]]
        item["members"] = [mapping.get(member, member) for member in _as_list(item.get("members"))]
        rebuilt[renamed] = item
    inventory["interfaces"] = rebuilt

    def remap(value: str) -> str:
        return mapping.get(value, value)

    for name, zone in (inventory.get("zone_details") or {}).items():
        before = _as_list(zone.get("interfaces"))
        zone["interfaces"] = [remap(member) for member in before]
        if zone["interfaces"] != before and cascade:
            cascade.mark(item_id("zone", name))
    for name, router in (inventory.get("virtual_routers") or {}).items():
        before = _as_list(router.get("interfaces"))
        router["interfaces"] = [remap(member) for member in before]
        if router["interfaces"] != before and cascade:
            cascade.mark(item_id("virtual-router", name))
    for key, route in (inventory.get("static_routes") or {}).items():
        if route.get("interface"):
            updated = remap(str(route["interface"]))
            if updated != route["interface"] and cascade:
                cascade.mark(
                    item_id("static-route", str(route.get("name") or key), str(route.get("virtual_router") or ""))
                )
            route["interface"] = updated
    for key, peer in (inventory.get("bgp_peers") or {}).items():
        if peer.get("local_interface"):
            updated = remap(str(peer["local_interface"]))
            if updated != peer["local_interface"] and cascade:
                cascade.mark(item_id("bgp", str(peer.get("name") or key), str(peer.get("virtual_router") or "")))
            peer["local_interface"] = updated
    for key, area in (inventory.get("ospf_areas") or {}).items():
        before = _as_list(area.get("interfaces"))
        area["interfaces"] = [remap(member) for member in before]
        if area["interfaces"] != before and cascade:
            cascade.mark(item_id("ospf", str(area.get("name") or key), str(area.get("virtual_router") or "")))
    for name, gateway in (inventory.get("ike_gateways") or {}).items():
        if gateway.get("local_interface"):
            updated = remap(str(gateway["local_interface"]))
            if updated != gateway["local_interface"] and cascade:
                cascade.mark(item_id("ike", name))
            gateway["local_interface"] = updated
    for name, tunnel in (inventory.get("ipsec_tunnels") or {}).items():
        if tunnel.get("tunnel_interface"):
            updated = remap(str(tunnel["tunnel_interface"]))
            if updated != tunnel["tunnel_interface"] and cascade:
                cascade.mark(item_id("ipsec", name))
            tunnel["tunnel_interface"] = updated
    for name, rule in (inventory.get("nat_rules") or {}).items():
        changed = False
        if rule.get("to-interface"):
            updated = remap(str(rule["to-interface"]))
            if updated != rule["to-interface"]:
                changed = True
            rule["to-interface"] = updated
        for field in ("source-translation", "destination-translation", "dynamic-destination-translation"):
            if rule.get(field):
                text = str(rule[field])
                original = text
                for src, dst in mapping.items():
                    text = _replace_tokens(text, src, dst)
                if text != original:
                    changed = True
                rule[field] = text
        if changed and cascade:
            cascade.mark(item_id("nat-rule", name))
    sdwan = inventory.get("sdwan_interfaces") or {}
    for name in list(sdwan):
        renamed = mapping.get(name, name)
        if renamed != name and cascade:
            cascade.mark(item_id("sdwan", renamed))
    inventory["sdwan_interfaces"] = {
        mapping.get(name, name): {**item, "name": mapping.get(name, name)} for name, item in sdwan.items()
    }
    tunnels = inventory.get("tunnel_interfaces") or {}
    inventory["tunnel_interfaces"] = {
        mapping.get(name, name): {**item, "name": mapping.get(name, name)} for name, item in tunnels.items()
    }
    extra = {src: dst for src, dst in mapping.items() if src != old}
    if cascade:
        for dst in extra.values():
            cascade.mark(item_id("interface", dst))
    return extra


def _sync_zone_membership(inventory: dict[str, Any]) -> None:
    membership: dict[str, str] = {}
    for zone in (inventory.get("zone_details") or {}).values():
        for member in _as_list(zone.get("interfaces")):
            membership[member] = zone.get("name") or ""
    for name, iface in (inventory.get("interfaces") or {}).items():
        iface["zone"] = membership.get(name, "")
    for name, tunnel in (inventory.get("tunnel_interfaces") or {}).items():
        tunnel["zone"] = membership.get(name, "")


def _walk_replace_zone(inventory: dict[str, Any], old: str, new: str) -> None:
    """Replace leftover zone-name fields that are not lists."""
    skip = {"addresses", "address_groups", "services", "service_groups", "raw", "system", "draft"}
    for key, value in inventory.items():
        if key in skip or not isinstance(value, dict):
            continue
        for item in value.values():
            if isinstance(item, dict) and item.get("zone") == old:
                item["zone"] = new


def _drop_unselected(inventory: dict[str, Any], selected: Callable[[str], bool]) -> None:
    def keep_named(bucket: str, kind: str) -> None:
        items = inventory.get(bucket) or {}
        inventory[bucket] = {name: item for name, item in items.items() if selected(item_id(kind, name))}

    keep_named("addresses", "address")
    keep_named("address_groups", "address-group")
    keep_named("services", "service")
    keep_named("service_groups", "service-group")
    keep_named("security_rules", "security-rule")
    keep_named("nat_rules", "nat-rule")
    keep_named("zone_details", "zone")
    keep_named("interfaces", "interface")
    keep_named("virtual_routers", "virtual-router")
    keep_named("ipsec_tunnels", "ipsec")
    keep_named("ike_gateways", "ike")

    routes = inventory.get("static_routes") or {}
    inventory["static_routes"] = {
        key: route
        for key, route in routes.items()
        if selected(item_id("static-route", str(route.get("name") or key), str(route.get("virtual_router") or "")))
    }
    peers = inventory.get("bgp_peers") or {}
    inventory["bgp_peers"] = {
        key: peer
        for key, peer in peers.items()
        if selected(item_id("bgp", str(peer.get("name") or key), str(peer.get("virtual_router") or "")))
    }
    areas = inventory.get("ospf_areas") or {}
    inventory["ospf_areas"] = {
        key: area
        for key, area in areas.items()
        if selected(item_id("ospf", str(area.get("name") or key), str(area.get("virtual_router") or "")))
    }
    for bucket, kind in PROFILE_BUCKETS:
        items = inventory.get(bucket) or {}
        inventory[bucket] = {
            name: item for name, item in items.items() if selected(item_id("profile", name, kind))
        }
    profiles = inventory.get("sdwan_interface_profiles") or {}
    inventory["sdwan_interface_profiles"] = {
        name: item for name, item in profiles.items() if selected(item_id("sdwan-profile", name))
    }
    sdwan = inventory.get("sdwan_interfaces") or {}
    inventory["sdwan_interfaces"] = {
        name: item
        for name, item in sdwan.items()
        if selected(item_id("sdwan", name)) and selected(item_id("interface", name))
    }
    # Drop SD-WAN settings from interfaces that remain but whose SD-WAN row is off.
    for name, iface in (inventory.get("interfaces") or {}).items():
        if name in (inventory.get("sdwan_interfaces") or {}):
            continue
        if iface.get("sdwan_profile") or iface.get("sdwan_enable"):
            if not selected(item_id("sdwan", name)):
                iface["sdwan_profile"] = ""
                iface["sdwan_enable"] = ""

    inventory["zones"] = sorted(inventory.get("zone_details") or {})
    interfaces = inventory.get("interfaces") or {}
    inventory["tunnel_interfaces"] = {
        name: item
        for name, item in (inventory.get("tunnel_interfaces") or {}).items()
        if name in interfaces
    }
    # Keep virtual-router nested protocol blocks only when the VR itself is exported.
    for name, router in list((inventory.get("virtual_routers") or {}).items()):
        if not selected(item_id("virtual-router", name)):
            inventory["virtual_routers"].pop(name, None)


class _Cascade:
    def __init__(self, label: str) -> None:
        self.label = label
        self.ids: list[str] = []

    def mark(self, item: str) -> None:
        if item and item not in self.ids:
            self.ids.append(item)


def _cascade_label(kind: str, name: str) -> str:
    return f"{KIND_LABEL.get(kind, kind)} {name}"


def _save_notice(kind: str, name: str, result: dict[str, Any]) -> str:
    parts = [
        "Cambio guardado en el borrador local. No se ha escrito en el equipo ni en el fichero.",
    ]
    edited = set(result.get("modified") or [])
    deps = [describe_item(item) for item in (result.get("touched") or []) if item not in edited]
    if deps:
        parts.append("Dependencias actualizadas: " + ", ".join(deps) + ".")
    parts.extend(result.get("warnings") or [])
    return " ".join(parts)


def describe_item(raw: str) -> str:
    kind, extra, name = parse_item_id(raw)
    labels = {
        "zone": "zona",
        "interface": "interfaz",
        "address": "objeto de dirección",
        "address-group": "grupo de direcciones",
        "service": "servicio",
        "service-group": "grupo de servicios",
        "security-rule": "regla de seguridad",
        "nat-rule": "regla NAT",
        "virtual-router": "virtual router",
        "static-route": "ruta estática",
        "bgp": "peer BGP",
        "ospf": "área OSPF",
        "ipsec": "túnel IPSec",
        "ike": "gateway IKE",
        "sdwan": "interfaz SD-WAN",
        "sdwan-profile": "perfil SD-WAN",
        "profile": "perfil",
    }
    return f"{labels.get(kind, kind)} {name}".strip()


def _replace_fields(obj: dict[str, Any], fields: tuple[str, ...], old: str, new: str) -> bool:
    changed = False
    for field in fields:
        if field not in obj:
            continue
        updated = _replace_list(obj.get(field), old, new)
        if updated != obj.get(field):
            changed = True
        obj[field] = updated
    return changed


def _assign_replaced(obj: dict[str, Any], field: str, old: str, new: str) -> bool:
    before = obj.get(field)
    updated = _replace_list(before, old, new)
    obj[field] = updated
    return updated != before


def _reject_duplicate_zone_interfaces(inventory: dict[str, Any], zone_name: str, interfaces: list[str]) -> None:
    for other_name, zone in (inventory.get("zone_details") or {}).items():
        if other_name == zone_name:
            continue
        owned = set(_as_list(zone.get("interfaces")))
        for member in interfaces:
            if member in owned:
                raise DraftError(
                    f"La interfaz '{member}' ya pertenece a la zona '{other_name}'"
                )


def _known_address_names(inventory: dict[str, Any]) -> set[str]:
    return set(inventory.get("addresses") or {}) | set(inventory.get("address_groups") or {}) | set(BUILTIN_REFS)


def _known_service_names(inventory: dict[str, Any]) -> set[str]:
    return set(inventory.get("services") or {}) | set(inventory.get("service_groups") or {}) | set(BUILTIN_REFS)


def _known_interface_names(inventory: dict[str, Any]) -> set[str]:
    return set(inventory.get("interfaces") or {}) | set(inventory.get("tunnel_interfaces") or {})


def _missing_member_warnings(members: list[str], known: set[str], noun: str) -> list[str]:
    warnings: list[str] = []
    for member in members:
        if member not in known:
            warnings.append(f"El {noun} '{member}' no existe en el inventario.")
    return warnings


def _ip_forms(value: str) -> set[str]:
    text = str(value or "").strip()
    if not text:
        return set()
    forms = {text}
    if "/" in text:
        forms.add(text.split("/", 1)[0])
    return {part for part in forms if part}


def _value_has_ip(value: Any, needles: set[str]) -> bool:
    if not needles:
        return False
    if isinstance(value, list):
        tokens = [str(item) for item in value if str(item)]
    else:
        tokens = str(value or "").split()
    return any(token in needles for token in tokens)


def _literal_ip_warnings(inventory: dict[str, Any], old_value: str, new_value: str) -> list[str]:
    needles = _ip_forms(old_value) | _ip_forms(new_value)
    if not needles:
        return []
    hits: list[str] = []
    for key, route in (inventory.get("static_routes") or {}).items():
        for field, label in (("destination", "destino"), ("nexthop", "next-hop")):
            if _value_has_ip(route.get(field), needles):
                hits.append(f"ruta {route.get('name') or key} ({label})")
    for name, gateway in (inventory.get("ike_gateways") or {}).items():
        for field, label in (("peer_address", "peer"), ("local_ip", "IP local")):
            if _value_has_ip(gateway.get(field), needles):
                hits.append(f"gateway IKE {name} ({label})")
    for name, rule in (inventory.get("nat_rules") or {}).items():
        fields = (
            "source",
            "destination",
            "source-translation",
            "destination-translation",
            "dynamic-destination-translation",
        )
        if any(_value_has_ip(rule.get(field), needles) for field in fields):
            hits.append(f"regla NAT {name}")
    for key, peer in (inventory.get("bgp_peers") or {}).items():
        if _value_has_ip(peer.get("peer_address"), needles) or _value_has_ip(peer.get("local_ip"), needles):
            hits.append(f"peer BGP {peer.get('name') or key}")
    hits = _unique(hits)
    if not hits:
        return []
    shown = old_value or new_value
    return [
        f"El valor {shown} coincide con una IP literal en {', '.join(hits)}. "
        "El borrador no reescribe esos literales."
    ]


def _clean_members(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = [part.strip() for part in value.split(",")]
    else:
        parts = [str(part).strip() for part in value]
    result: list[str] = []
    for part in parts:
        if part and part not in result:
            result.append(part)
    return result


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    text = str(value).strip()
    return [text] if text else []


def _replace_list(value: Any, old: str, new: str) -> Any:
    if value is None:
        return value
    if isinstance(value, list):
        return [new if str(item) == old else item for item in value]
    if str(value) == old:
        return new
    return value


def _replace_service_field(value: Any, old: str, new: str) -> Any:
    if value is None:
        return value
    if isinstance(value, list):
        return [new if str(item) == old else item for item in value]
    return _replace_tokens(str(value), old, new)


def _replace_tokens(text: str, old: str, new: str) -> str:
    if not text:
        return text
    parts = text.split()
    return " ".join(new if part == old else part for part in parts)


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result
