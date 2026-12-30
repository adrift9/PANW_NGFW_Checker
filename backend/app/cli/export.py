"""Export inventoried PAN-OS configuration as `set` commands for migration.

Secrets (pre-shared keys, passwords, hashes, private keys, certificate contents,
SNMP communities) are never written. When a secret is required to apply the
configuration, a commented `# PENDIENTE:` placeholder is emitted instead.
"""

from __future__ import annotations

from typing import Any, Iterable

from app.cli.generator import format_list, quote
from app.parsers.network import SECRET_MARKERS, contains_secret
from app.parsers.set_config import tokenize

PLACEHOLDER_KEY = "<INTRODUCIR_CLAVE_PRECOMPARTIDA>"
PSK_WARNING = (
    "Hay gateways IKE con clave precompartida. Sustituye las líneas '# PENDIENTE:' "
    "por la clave real antes de aplicar el export en el equipo destino."
)

# Apply order requested for migration.
SECTION_TAGS = 0
SECTION_ADDRESS = 1
SECTION_ADDRESS_GROUP = 2
SECTION_SERVICE = 3
SECTION_SERVICE_GROUP = 4
SECTION_PROFILES = 5
SECTION_INTERFACES = 6
SECTION_ZONES = 7
SECTION_VIRTUAL_ROUTERS = 8
SECTION_IKE_GATEWAYS = 9
SECTION_IPSEC_TUNNELS = 10
SECTION_SDWAN_IFACES = 11
SECTION_SECURITY = 12
SECTION_NAT = 13
SECTION_OTHER = 14

OBJECT_SECTIONS = {
    "tag": SECTION_TAGS,
    "address": SECTION_ADDRESS,
    "address-group": SECTION_ADDRESS_GROUP,
    "service": SECTION_SERVICE,
    "service-group": SECTION_SERVICE_GROUP,
    "zone": SECTION_ZONES,
}

PROFILE_HEADS = {
    "profiles",
}
IKE_CRYPTO = {"crypto-profiles"}

SECURITY_FIELDS = (
    "from", "to", "source", "destination", "source-user", "application", "service",
    "category", "action", "description", "tag", "disabled", "log-start", "log-end",
    "log-setting", "rule-type", "negate-source", "negate-destination", "schedule",
    "group-tag", "profile-setting",
)
NAT_FIELDS = (
    "from", "to", "source", "destination", "service", "to-interface", "nat-type",
    "source-translation", "destination-translation", "dynamic-destination-translation",
    "description", "tag", "disabled",
)
LISTISH = {
    "from", "to", "source", "destination", "source-user", "application", "service",
    "category", "static", "members", "tag", "dynamic",
}


def join_cmd(*parts: str) -> str:
    return "set " + " ".join(part for part in parts if part)


def object_prefix(*, kind: str, vsys: str | None, multi_vsys: bool, location: str, device_group: str | None) -> str:
    if kind == "panorama":
        if location == "shared":
            return "shared"
        if not device_group:
            raise ValueError("Hay que indicar el device-group de Panorama")
        return f"device-group {quote(device_group)}"
    if multi_vsys and vsys:
        return f"vsys {quote(vsys)}"
    return ""


def rule_prefix(base: str, *, kind: str, rulebase: str) -> str:
    if kind == "panorama":
        rb = rulebase if rulebase != "rulebase" else "pre-rulebase"
        return f"{base} {rb}".strip()
    if base:
        return f"{base} rulebase"
    return "rulebase"


def network_prefix(*, kind: str, template: str | None) -> str:
    if kind == "panorama":
        if not template:
            return ""
        return f"template {quote(template)} config"
    return ""


def zone_prefix(*, kind: str, vsys: str | None, multi_vsys: bool, template: str | None) -> str:
    if kind == "panorama":
        net = network_prefix(kind=kind, template=template)
        return f"{net} vsys vsys1".strip() if net else "vsys vsys1"
    if multi_vsys and vsys:
        return f"vsys {quote(vsys)}"
    return ""


def export_from_inventory(
    inventory: dict[str, Any],
    *,
    kind: str,
    vsys: str | None = None,
    multi_vsys: bool = False,
    location: str = "local",
    device_group: str | None = None,
    rulebase: str = "rulebase",
    template: str | None = None,
    include_network: bool = True,
    extra_rule_inventories: list[tuple[str, dict[str, Any]]] | None = None,
) -> tuple[list[str], list[str]]:
    """Regenerate SET commands from a parsed inventory. Returns (commands, warnings)."""
    warnings: list[str] = []
    commands: list[str] = []
    obj = object_prefix(
        kind=kind, vsys=vsys, multi_vsys=multi_vsys, location=location, device_group=device_group
    )
    net = network_prefix(kind=kind, template=template)
    zones = zone_prefix(kind=kind, vsys=vsys, multi_vsys=multi_vsys, template=template)

    commands.extend(_tag_commands(obj, inventory))
    commands.extend(_address_commands(obj, inventory.get("addresses") or {}))
    commands.extend(_group_commands(obj, "address-group", inventory.get("address_groups") or {}, "static"))
    commands.extend(_service_commands(obj, inventory.get("services") or {}))
    commands.extend(_group_commands(obj, "service-group", inventory.get("service_groups") or {}, "members"))

    if include_network:
        commands.extend(_profile_commands(net, inventory))
        commands.extend(_interface_commands(net, inventory.get("interfaces") or {}, sdwan=False))
        commands.extend(_zone_commands(zones, inventory.get("zone_details") or {}))
        commands.extend(_virtual_router_commands(net, inventory))
        gw_cmds, gw_warns = _ike_gateway_commands(net, inventory.get("ike_gateways") or {})
        commands.extend(gw_cmds)
        warnings.extend(gw_warns)
        commands.extend(_ipsec_commands(net, inventory.get("ipsec_tunnels") or {}))
        commands.extend(_interface_commands(net, inventory.get("interfaces") or {}, sdwan=True))

    rule_sets = extra_rule_inventories or [(rulebase, inventory)]
    for rb, data in rule_sets:
        prefix = rule_prefix(obj, kind=kind, rulebase=rb)
        commands.extend(_rule_commands(prefix, "security", data.get("security_rules") or {}, SECURITY_FIELDS))
    for rb, data in rule_sets:
        prefix = rule_prefix(obj, kind=kind, rulebase=rb)
        commands.extend(_rule_commands(prefix, "nat", data.get("nat_rules") or {}, NAT_FIELDS))

    if any(line.startswith("# PENDIENTE:") for line in commands) and PSK_WARNING not in warnings:
        warnings.append(PSK_WARNING)
    return commands, warnings


def export_from_show(raw: str) -> tuple[list[str], list[str]]:
    """Sanitize and reorder `show` output already in set format."""
    kept: list[tuple[int, int, str]] = []
    warnings: list[str] = []
    pending_psk: set[str] = set()
    index = 0
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line.startswith("set "):
            continue
        tokens = tokenize(line)
        if len(tokens) < 2:
            continue
        body = tokens[1:]
        if contains_secret(body) or _line_has_secret(body):
            placeholder, warning, gateway = _secret_placeholder(tokens)
            if placeholder:
                kept.append((SECTION_IKE_GATEWAYS, index, placeholder))
                index += 1
                if gateway:
                    pending_psk.add(gateway)
            if warning:
                warnings.append(warning)
            # Keep non-secret auth type for IKE PSK so the gateway still exists.
            safe = _safe_secret_command(tokens)
            if safe:
                kept.append((_section_for(tokenize(safe)[1:]), index, safe))
                index += 1
            continue
        rebuilt = _rebuild_set(tokens)
        kept.append((_section_for(body), index, rebuilt))
        index += 1
    kept.sort(key=lambda item: (item[0], item[1]))
    commands = [line for _, _, line in kept]
    if pending_psk and PSK_WARNING not in warnings:
        warnings.append(PSK_WARNING)
    return commands, _unique(warnings)


def build_export_payload(
    *,
    commands: list[str],
    warnings: list[str],
    scope: str,
    source: str,
    method: str,
    kind: str,
    system: dict[str, Any] | None = None,
) -> dict[str, Any]:
    text = "\n".join(commands)
    if text:
        text += "\n"
    hostname = str((system or {}).get("hostname") or "config").strip() or "config"
    safe_host = "".join(char if char.isalnum() or char in "._-" else "-" for char in hostname)[:60]
    return {
        "scope": scope,
        "source": source,
        "method": method,
        "kind": kind,
        "commands": commands,
        "text": text,
        "warnings": warnings,
        "filename": f"export-set-{safe_host}.txt",
    }


def merge_exports(parts: Iterable[tuple[list[str], list[str]]]) -> tuple[list[str], list[str]]:
    commands: list[str] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for cmds, warns in parts:
        for command in cmds:
            if command not in seen:
                seen.add(command)
                commands.append(command)
        warnings.extend(warns)
    # Reorder the merged command list so concatenated contexts still follow apply order.
    ranked = [(_section_for_line(command), index, command) for index, command in enumerate(commands)]
    ranked.sort(key=lambda item: (item[0], item[1]))
    return [command for _, _, command in ranked], _unique(warnings)


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _line_has_secret(tokens: list[str]) -> bool:
    lowered = [token.lower() for token in tokens]
    if any(token in SECRET_MARKERS for token in lowered):
        return True
    if any("community" in token for token in lowered):
        return True
    if "pre-shared-key" in lowered and "key" in lowered:
        return True
    return False


def _secret_placeholder(tokens: list[str]) -> tuple[str | None, str | None, str | None]:
    body = tokens[1:]
    lowered = [token.lower() for token in body]
    if "ike" in lowered and "gateway" in lowered and "pre-shared-key" in lowered:
        try:
            gateway = body[body.index("gateway") + 1]
        except (ValueError, IndexError):
            gateway = "gateway"
        prefix = _prefix_before(body, "network")
        command = join_cmd(
            prefix, "network", "ike", "gateway", quote(gateway),
            "authentication", "pre-shared-key", "key", PLACEHOLDER_KEY,
        )
        warning = f"El gateway IKE {gateway} usa clave precompartida; el export incluye un marcador PENDIENTE."
        return f"# PENDIENTE: {command}", warning, gateway
    warning = "Se omitió un comando con un secreto (password, hash, clave, certificado o comunidad SNMP)."
    return None, warning, None


def _safe_secret_command(tokens: list[str]) -> str | None:
    body = tokens[1:]
    if "ike" in body and "gateway" in body and "pre-shared-key" in body:
        cut = body.index("pre-shared-key") + 1
        return _rebuild_set(["set", *body[:cut]])
    return None


def _prefix_before(tokens: list[str], marker: str) -> str:
    if marker not in tokens:
        return ""
    return " ".join(quote(token) if _needs_quote(token) else token for token in tokens[: tokens.index(marker)])


def _needs_quote(token: str) -> bool:
    return quote(token) != token


def _rebuild_set(tokens: list[str]) -> str:
    parts = ["set"]
    for token in tokens[1:]:
        if token in {"[", "]"}:
            parts.append(token)
        else:
            parts.append(quote(token))
    return " ".join(parts)


def _section_for_line(line: str) -> int:
    if line.startswith("# PENDIENTE:"):
        return SECTION_IKE_GATEWAYS
    tokens = tokenize(line)
    if len(tokens) < 2:
        return SECTION_OTHER
    return _section_for(tokens[1:])


def _section_for(tokens: list[str]) -> int:
    rest = _strip_wrappers(tokens)
    if not rest:
        return SECTION_OTHER
    head = rest[0]
    if head in OBJECT_SECTIONS:
        return OBJECT_SECTIONS[head]
    if head in {"rulebase", "pre-rulebase", "post-rulebase"} and len(rest) >= 2:
        return SECTION_NAT if rest[1] == "nat" else SECTION_SECURITY
    if head != "network" or len(rest) < 2:
        return SECTION_OTHER
    kind = rest[1]
    if kind == "profiles" or (kind == "ike" and len(rest) > 2 and rest[2] == "crypto-profiles"):
        return SECTION_PROFILES
    if kind == "interface":
        if "sdwan-link-settings" in rest:
            return SECTION_SDWAN_IFACES
        return SECTION_INTERFACES
    if kind == "virtual-router":
        return SECTION_VIRTUAL_ROUTERS
    if kind == "ike" and len(rest) > 2 and rest[2] == "gateway":
        return SECTION_IKE_GATEWAYS
    if kind == "tunnel":
        return SECTION_IPSEC_TUNNELS
    return SECTION_OTHER


def _strip_wrappers(tokens: list[str]) -> list[str]:
    idx = 0
    if len(tokens) >= 4 and tokens[0] == "template" and tokens[2] == "config":
        idx = 3
    if idx < len(tokens) and tokens[idx] == "vsys" and len(tokens) > idx + 2:
        idx += 2
    elif idx < len(tokens) and tokens[idx] == "shared":
        idx += 1
    elif idx < len(tokens) and tokens[idx] == "device-group" and len(tokens) > idx + 2:
        idx += 2
    return tokens[idx:]


def _tag_commands(prefix: str, inventory: dict[str, Any]) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for bucket in ("addresses", "address_groups", "services", "service_groups", "security_rules", "nat_rules"):
        for item in (inventory.get(bucket) or {}).values():
            for tag in _as_list(item.get("tag")):
                if tag and tag not in seen:
                    seen.add(tag)
                    names.append(tag)
    return [join_cmd(prefix, "tag", quote(name)) for name in names]


def _address_commands(prefix: str, addresses: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for name, item in addresses.items():
        quoted = quote(name)
        addr_type = str(item.get("type") or "ip-netmask")
        value = str(item.get("value") or "").strip()
        if value:
            commands.append(join_cmd(prefix, "address", quoted, addr_type, quote(value)))
        else:
            commands.append(join_cmd(prefix, "address", quoted))
        commands.extend(_common_object_fields(prefix, "address", quoted, item))
    return commands


def _service_commands(prefix: str, services: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for name, item in services.items():
        quoted = quote(name)
        protocol = str(item.get("protocol") or "").strip()
        port = str(item.get("port") or "").strip()
        if protocol and port:
            commands.append(join_cmd(prefix, "service", quoted, "protocol", protocol, "port", quote(port)))
        elif protocol:
            commands.append(join_cmd(prefix, "service", quoted, "protocol", protocol))
        else:
            commands.append(join_cmd(prefix, "service", quoted))
        commands.extend(_common_object_fields(prefix, "service", quoted, item))
    return commands


def _group_commands(prefix: str, kind: str, groups: dict[str, Any], member_field: str) -> list[str]:
    commands: list[str] = []
    for name, item in groups.items():
        quoted = quote(name)
        members = _as_list(item.get(member_field) or item.get("members"))
        if members:
            commands.append(join_cmd(prefix, kind, quoted, member_field, format_list(members)))
        dynamic = item.get("dynamic")
        if dynamic:
            values = _as_list(dynamic)
            commands.append(join_cmd(prefix, kind, quoted, "dynamic", " ".join(quote(value) for value in values)))
        if not members and not dynamic:
            commands.append(join_cmd(prefix, kind, quoted))
        commands.extend(_common_object_fields(prefix, kind, quoted, item))
    return commands


def _common_object_fields(prefix: str, kind: str, name: str, item: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    description = str(item.get("description") or "").strip()
    if description:
        commands.append(join_cmd(prefix, kind, name, "description", quote(description)))
    tags = _as_list(item.get("tag"))
    if tags:
        commands.append(join_cmd(prefix, kind, name, "tag", format_list(tags)))
    return commands


def _rule_commands(prefix: str, rule_type: str, rules: dict[str, Any], fields: tuple[str, ...]) -> list[str]:
    commands: list[str] = []
    for name, item in rules.items():
        quoted = quote(name)
        emitted = False
        for field in fields:
            if field not in item or item[field] in (None, "", []):
                continue
            value = item[field]
            if field in LISTISH or isinstance(value, list):
                values = _as_list(value)
                if not values:
                    continue
                commands.append(join_cmd(prefix, f"{rule_type} rules", quoted, field, format_list(values)))
            else:
                commands.append(join_cmd(prefix, f"{rule_type} rules", quoted, field, quote(str(value))))
            emitted = True
        if not emitted:
            commands.append(join_cmd(prefix, f"{rule_type} rules", quoted))
    return commands


def _profile_commands(prefix: str, inventory: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    commands.extend(_mgmt_profile_commands(prefix, inventory.get("interface_mgmt_profiles") or {}))
    commands.extend(_summary_profile_commands(prefix, "zone-protection-profile", inventory.get("zone_protection_profiles") or {}))
    for name, item in (inventory.get("ike_crypto_profiles") or {}).items():
        commands.extend(_ike_crypto_commands(prefix, name, item))
    for name, item in (inventory.get("ipsec_crypto_profiles") or {}).items():
        commands.extend(_ipsec_crypto_commands(prefix, name, item))
    for name, item in (inventory.get("monitor_profiles") or {}).items():
        quoted = quote(name)
        for field in ("interval", "threshold", "action"):
            if item.get(field):
                commands.append(join_cmd(prefix, "network", "profiles", "monitor-profile", quoted, field, quote(str(item[field]))))
    commands.extend(_sdwan_profile_commands(prefix, inventory.get("sdwan_interface_profiles") or {}))
    for bucket, cli_name in (
        ("sdwan_path_quality_profiles", "sdwan-path-quality-profile"),
        ("sdwan_traffic_distribution_profiles", "sdwan-traffic-distribution-profile"),
        ("sdwan_saas_quality_profiles", "sdwan-saas-quality-profile"),
        ("sdwan_error_correction_profiles", "sdwan-error-correction-profile"),
    ):
        commands.extend(_summary_profile_commands(prefix, cli_name, inventory.get(bucket) or {}))
    return commands


def _mgmt_profile_commands(prefix: str, profiles: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    services = (
        "ping", "telnet", "ssh", "http", "https", "snmp", "response-pages", "userid-service",
        "userid-syslog-listener-ssl", "userid-syslog-listener-udp",
    )
    for name, item in profiles.items():
        quoted = quote(name)
        emitted = False
        for service in services:
            if item.get(service):
                commands.append(
                    join_cmd(prefix, "network", "profiles", "interface-management-profile", quoted, service, quote(str(item[service])))
                )
                emitted = True
        permitted = _as_list(item.get("permitted_ip"))
        if permitted:
            commands.append(
                join_cmd(prefix, "network", "profiles", "interface-management-profile", quoted, "permitted-ip", format_list(permitted))
            )
            emitted = True
        if not emitted:
            commands.append(join_cmd(prefix, "network", "profiles", "interface-management-profile", quoted))
    return commands


def _summary_profile_commands(prefix: str, cli_name: str, profiles: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for name, item in profiles.items():
        quoted = quote(name)
        summary = item.get("summary") or []
        if summary:
            for line in summary:
                commands.append(join_cmd(prefix, "network", "profiles", cli_name, quoted, str(line)))
        else:
            commands.append(join_cmd(prefix, "network", "profiles", cli_name, quoted))
    return commands


def _ike_crypto_commands(prefix: str, name: str, item: dict[str, Any]) -> list[str]:
    quoted = quote(name)
    base = (prefix, "network", "ike", "crypto-profiles", "ike-crypto-profiles", quoted)
    commands: list[str] = []
    if item.get("encryption"):
        commands.append(join_cmd(*base, "encryption", format_list(_as_list(item["encryption"]))))
    if item.get("hash"):
        commands.append(join_cmd(*base, "hash", format_list(_as_list(item["hash"]))))
    if item.get("dh_group"):
        commands.append(join_cmd(*base, "dh-group", format_list(_as_list(item["dh_group"]))))
    if item.get("lifetime"):
        commands.append(join_cmd(*base, "lifetime", str(item["lifetime"])))
    if item.get("lifesize"):
        commands.append(join_cmd(*base, "lifesize", str(item["lifesize"])))
    return commands or [join_cmd(*base)]


def _ipsec_crypto_commands(prefix: str, name: str, item: dict[str, Any]) -> list[str]:
    quoted = quote(name)
    proto = str(item.get("protocol") or "esp")
    base = (prefix, "network", "ike", "crypto-profiles", "ipsec-crypto-profiles", quoted)
    commands: list[str] = []
    if item.get("encryption"):
        commands.append(join_cmd(*base, proto, "encryption", format_list(_as_list(item["encryption"]))))
    auth = item.get("authentication") or item.get("hash")
    if auth:
        commands.append(join_cmd(*base, proto, "authentication", format_list(_as_list(auth))))
    if item.get("dh_group"):
        commands.append(join_cmd(*base, "dh-group", format_list(_as_list(item["dh_group"]))))
    if item.get("lifetime"):
        commands.append(join_cmd(*base, "lifetime", str(item["lifetime"])))
    if item.get("lifesize"):
        commands.append(join_cmd(*base, "lifesize", str(item["lifesize"])))
    return commands or [join_cmd(*base)]


def _sdwan_profile_commands(prefix: str, profiles: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    mapping = (
        ("link_tag", "link-tag"),
        ("link_type", "link-type"),
        ("download", "maximum-download"),
        ("upload", "maximum-upload"),
        ("path_monitoring", "path-monitoring"),
        ("vpn_data_tunnel", "vpn-data-tunnel-support"),
        ("failback_hold_time", "failback-hold-time"),
    )
    for name, item in profiles.items():
        quoted = quote(name)
        emitted = False
        for field, cli in mapping:
            if item.get(field):
                commands.append(
                    join_cmd(prefix, "network", "profiles", "sdwan-interface-profile", quoted, cli, quote(str(item[field])))
                )
                emitted = True
        if not emitted:
            commands.append(join_cmd(prefix, "network", "profiles", "sdwan-interface-profile", quoted))
    return commands


def _interface_commands(prefix: str, interfaces: dict[str, Any], *, sdwan: bool) -> list[str]:
    commands: list[str] = []
    # Parents before units so subinterfaces can be applied.
    ordered = sorted(
        interfaces.values(),
        key=lambda item: (1 if item.get("kind") == "subinterface" or "." in str(item.get("name") or "") else 0, str(item.get("name") or "")),
    )
    for item in ordered:
        name = str(item.get("name") or "")
        if name in {"loopback", "tunnel", "vlan", "units"}:
            continue
        commands.extend(_one_interface(prefix, item, sdwan=sdwan))
    return commands


def _one_interface(prefix: str, item: dict[str, Any], *, sdwan: bool) -> list[str]:
    name = str(item.get("name") or "")
    kind = str(item.get("kind") or "")
    parent = str(item.get("parent") or "")
    mode = str(item.get("mode") or "layer3")
    path = _interface_path(kind, name, parent, mode)
    if not path:
        return []
    commands: list[str] = []
    if sdwan:
        if item.get("sdwan_enable"):
            commands.append(join_cmd(prefix, "network", "interface", *path, "sdwan-link-settings", "enable", quote(str(item["sdwan_enable"]))))
        if item.get("sdwan_profile"):
            commands.append(
                join_cmd(prefix, "network", "interface", *path, "sdwan-link-settings", "sdwan-interface-profile", quote(str(item["sdwan_profile"])))
            )
        return commands

    if item.get("aggregate") and kind != "aggregate-ethernet":
        commands.append(join_cmd(prefix, "network", "interface", "ethernet", quote(name), "aggregate-group", quote(str(item["aggregate"]))))
        return commands

    if item.get("tag") and (kind == "subinterface" or "." in name):
        commands.append(join_cmd(prefix, "network", "interface", *path, "tag", quote(str(item["tag"]))))
    for ip in _as_list(item.get("ip")):
        if ip == "dhcp-client":
            commands.append(join_cmd(prefix, "network", "interface", *path, "dhcp-client"))
        else:
            commands.append(join_cmd(prefix, "network", "interface", *path, "ip", quote(ip)))
    if item.get("mtu"):
        commands.append(join_cmd(prefix, "network", "interface", *path, "mtu", quote(str(item["mtu"]))))
    if item.get("management_profile"):
        commands.append(
            join_cmd(prefix, "network", "interface", *path, "interface-management-profile", quote(str(item["management_profile"])))
        )
    if item.get("comment"):
        comment_path = _interface_comment_path(kind, name, parent)
        commands.append(join_cmd(prefix, "network", "interface", *comment_path, "comment", quote(str(item["comment"]))))
    for field, cli in (("link_speed", "link-speed"), ("link_duplex", "link-duplex"), ("link_state", "link-state")):
        if item.get(field):
            comment_path = _interface_comment_path(kind, name, parent)
            commands.append(join_cmd(prefix, "network", "interface", *comment_path, cli, quote(str(item[field]))))
    if not commands:
        commands.append(join_cmd(prefix, "network", "interface", *path))
    return commands


def _interface_path(kind: str, name: str, parent: str, mode: str) -> list[str]:
    mode = mode if mode and mode != "aggregate-ethernet" else "layer3"
    if kind == "subinterface" or ("." in name and parent):
        parent = parent or name.rsplit(".", 1)[0]
        if parent.startswith("loopback"):
            return ["loopback", "units", quote(name)]
        if parent.startswith("tunnel"):
            return ["tunnel", "units", quote(name)]
        if parent.startswith("vlan"):
            return ["vlan", "units", quote(name)]
        if parent.startswith("ae"):
            return ["aggregate-ethernet", quote(parent), mode, "units", quote(name)]
        return ["ethernet", quote(parent), mode, "units", quote(name)]
    if kind == "loopback" or name.startswith("loopback"):
        return ["loopback", "units", quote(name)]
    if kind == "tunnel" or name.startswith("tunnel"):
        return ["tunnel", "units", quote(name)]
    if kind == "vlan" or name.startswith("vlan"):
        return ["vlan", "units", quote(name)]
    if kind == "aggregate-ethernet" or name.startswith("ae"):
        return ["aggregate-ethernet", quote(name), mode]
    return ["ethernet", quote(name), mode]


def _interface_comment_path(kind: str, name: str, parent: str) -> list[str]:
    if kind == "subinterface" or ("." in name and parent):
        return _interface_path(kind, name, parent, "layer3")
    if kind in {"loopback", "tunnel", "vlan"} or name.startswith(("loopback", "tunnel", "vlan")):
        return _interface_path(kind, name, parent, "layer3")
    if kind == "aggregate-ethernet" or name.startswith("ae"):
        return ["aggregate-ethernet", quote(name)]
    return ["ethernet", quote(name)]


def _zone_commands(prefix: str, zones: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for name, item in zones.items():
        quoted = quote(name)
        zone_type = str(item.get("type") or "").strip()
        members = _as_list(item.get("interfaces"))
        if zone_type and members:
            commands.append(join_cmd(prefix, "zone", quoted, "network", zone_type, format_list(members)))
        elif zone_type:
            commands.append(join_cmd(prefix, "zone", quoted, "network", zone_type))
        else:
            commands.append(join_cmd(prefix, "zone", quoted))
        if item.get("zone_protection_profile"):
            commands.append(join_cmd(prefix, "zone", quoted, "network", "zone-protection-profile", quote(str(item["zone_protection_profile"]))))
        if item.get("log_setting"):
            commands.append(join_cmd(prefix, "zone", quoted, "network", "log-setting", quote(str(item["log_setting"]))))
        if item.get("user_id"):
            commands.append(join_cmd(prefix, "zone", quoted, "enable-user-identification", quote(str(item["user_id"]))))
    return commands


def _virtual_router_commands(prefix: str, inventory: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    routers = inventory.get("virtual_routers") or {}
    routes = inventory.get("static_routes") or {}
    peers = inventory.get("bgp_peers") or {}
    areas = inventory.get("ospf_areas") or {}
    for name, item in routers.items():
        quoted = quote(name)
        members = _as_list(item.get("interfaces"))
        if members:
            commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "interface", format_list(members)))
        else:
            commands.append(join_cmd(prefix, "network", "virtual-router", quoted))
        for route in routes.values():
            if route.get("virtual_router") != name:
                continue
            commands.extend(_static_route_commands(prefix, quoted, route))
        bgp = item.get("bgp") or {}
        if bgp:
            if bgp.get("enable"):
                commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "protocol", "bgp", "enable", quote(str(bgp["enable"]))))
            if bgp.get("router_id"):
                commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "protocol", "bgp", "router-id", quote(str(bgp["router_id"]))))
            if bgp.get("local_as"):
                commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "protocol", "bgp", "local-as", quote(str(bgp["local_as"]))))
        for peer in peers.values():
            if peer.get("virtual_router") != name:
                continue
            group = quote(str(peer.get("peer_group") or "default"))
            peer_name = quote(str(peer.get("name") or ""))
            if peer.get("peer_address"):
                commands.append(
                    join_cmd(
                        prefix, "network", "virtual-router", quoted, "protocol", "bgp",
                        "peer-group", group, "peer", peer_name, "peer-address", "ip", quote(str(peer["peer_address"])),
                    )
                )
            if peer.get("remote_as"):
                commands.append(
                    join_cmd(
                        prefix, "network", "virtual-router", quoted, "protocol", "bgp",
                        "peer-group", group, "peer", peer_name, "peer-as", quote(str(peer["remote_as"])),
                    )
                )
            if peer.get("local_interface"):
                parts = [
                    prefix, "network", "virtual-router", quoted, "protocol", "bgp",
                    "peer-group", group, "peer", peer_name, "local-address", "interface",
                    quote(str(peer["local_interface"])),
                ]
                if peer.get("local_ip"):
                    parts.extend(["ip", quote(str(peer["local_ip"]))])
                commands.append(join_cmd(*parts))
            elif peer.get("local_ip"):
                commands.append(
                    join_cmd(
                        prefix, "network", "virtual-router", quoted, "protocol", "bgp",
                        "peer-group", group, "peer", peer_name, "local-address", "ip",
                        quote(str(peer["local_ip"])),
                    )
                )
        ospf = item.get("ospf") or {}
        if ospf:
            if ospf.get("enable"):
                commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "protocol", "ospf", "enable", quote(str(ospf["enable"]))))
            if ospf.get("router_id"):
                commands.append(join_cmd(prefix, "network", "virtual-router", quoted, "protocol", "ospf", "router-id", quote(str(ospf["router_id"]))))
        for area in areas.values():
            if area.get("virtual_router") != name:
                continue
            for iface in _as_list(area.get("interfaces")):
                commands.append(
                    join_cmd(
                        prefix, "network", "virtual-router", quoted, "protocol", "ospf",
                        "area", quote(str(area.get("name") or "")), "interface", quote(iface),
                    )
                )
    return commands


def _static_route_commands(prefix: str, router: str, route: dict[str, Any]) -> list[str]:
    name = quote(str(route.get("name") or ""))
    base = (prefix, "network", "virtual-router", router, "routing-table", "ip", "static-route", name)
    commands: list[str] = []
    if route.get("destination"):
        commands.append(join_cmd(*base, "destination", quote(str(route["destination"]))))
    if route.get("nexthop"):
        hop_type = str(route.get("nexthop_type") or "ip-address")
        commands.append(join_cmd(*base, "nexthop", hop_type, quote(str(route["nexthop"]))))
    elif route.get("nexthop_type") in {"discard", "receive", "none"}:
        commands.append(join_cmd(*base, "nexthop", str(route["nexthop_type"])))
    if route.get("interface"):
        commands.append(join_cmd(*base, "interface", quote(str(route["interface"]))))
    if route.get("metric"):
        commands.append(join_cmd(*base, "metric", quote(str(route["metric"]))))
    if route.get("admin_dist"):
        commands.append(join_cmd(*base, "admin-dist", quote(str(route["admin_dist"]))))
    return commands or [join_cmd(*base)]


def _ike_gateway_commands(prefix: str, gateways: dict[str, Any]) -> tuple[list[str], list[str]]:
    commands: list[str] = []
    warnings: list[str] = []
    for name, item in gateways.items():
        quoted = quote(name)
        if item.get("peer_address"):
            peer = str(item["peer_address"])
            if peer == "dynamic":
                commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "peer-address", "dynamic"))
            else:
                commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "peer-address", "ip", quote(peer)))
        if item.get("local_interface"):
            parts = [prefix, "network", "ike", "gateway", quoted, "local-address", "interface", quote(str(item["local_interface"]))]
            if item.get("local_ip"):
                parts.extend(["ip", quote(str(item["local_ip"]))])
            commands.append(join_cmd(*parts))
        elif item.get("local_ip"):
            commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "local-address", "ip", quote(str(item["local_ip"]))))
        auth = str(item.get("auth_type") or "")
        if auth == "pre-shared-key":
            commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "authentication", "pre-shared-key"))
            placeholder = join_cmd(
                prefix, "network", "ike", "gateway", quoted,
                "authentication", "pre-shared-key", "key", PLACEHOLDER_KEY,
            )
            commands.append(f"# PENDIENTE: {placeholder}")
            warnings.append(f"El gateway IKE {name} usa clave precompartida; el export incluye un marcador PENDIENTE.")
        elif auth:
            commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "authentication", quote(auth)))
        protocol = str(item.get("protocol") or "")
        if protocol and item.get("ike_crypto_profile"):
            commands.append(
                join_cmd(
                    prefix, "network", "ike", "gateway", quoted, "protocol", protocol,
                    "ike-crypto-profile", quote(str(item["ike_crypto_profile"])),
                )
            )
        elif protocol:
            commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted, "protocol", protocol))
        elif not any(item.get(field) for field in ("peer_address", "local_interface", "local_ip", "auth_type")):
            commands.append(join_cmd(prefix, "network", "ike", "gateway", quoted))
    return commands, warnings


def _ipsec_commands(prefix: str, tunnels: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    for name, item in tunnels.items():
        quoted = quote(name)
        if item.get("tunnel_interface"):
            commands.append(join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "tunnel-interface", quote(str(item["tunnel_interface"]))))
        if item.get("ike_gateway"):
            commands.append(join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "auto-key", "ike-gateway", quote(str(item["ike_gateway"]))))
        if item.get("crypto_profile"):
            commands.append(
                join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "auto-key", "ipsec-crypto-profile", quote(str(item["crypto_profile"])))
            )
        for proxy in (item.get("proxy_ids") or {}).values():
            proxy_name = quote(str(proxy.get("name") or ""))
            if proxy.get("local"):
                commands.append(
                    join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "auto-key", "proxy-id", proxy_name, "local", quote(str(proxy["local"])))
                )
            if proxy.get("remote"):
                commands.append(
                    join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "auto-key", "proxy-id", proxy_name, "remote", quote(str(proxy["remote"])))
                )
            if proxy.get("protocol"):
                commands.append(
                    join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "auto-key", "proxy-id", proxy_name, "protocol", quote(str(proxy["protocol"])))
                )
        if item.get("tunnel_monitor"):
            commands.append(join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "tunnel-monitor", "enable", quote(str(item["tunnel_monitor"]))))
        if item.get("tunnel_monitor_dest"):
            commands.append(
                join_cmd(prefix, "network", "tunnel", "ipsec", quoted, "tunnel-monitor", "destination-ip", quote(str(item["tunnel_monitor_dest"])))
            )
        if item.get("tunnel_monitor_profile"):
            commands.append(
                join_cmd(
                    prefix, "network", "tunnel", "ipsec", quoted, "tunnel-monitor",
                    "tunnel-monitor-profile", quote(str(item["tunnel_monitor_profile"])),
                )
            )
        if not commands or not any(quoted in command for command in commands[-8:]):
            if not any(f"ipsec {quoted} " in command or command.endswith(f"ipsec {quoted}") for command in commands):
                commands.append(join_cmd(prefix, "network", "tunnel", "ipsec", quoted))
    return commands


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    text = str(value).strip()
    return [text] if text else []
