"""Collect PAN-OS network inventory from tokenized `set` commands.

Only fields useful to review or migrate a firewall are kept. Secrets such as
pre-shared keys, passwords, private keys, certificate contents, SNMP community
strings and hashes are never copied into the inventory.
"""

from __future__ import annotations

from typing import Any

NETWORK_BUCKETS = (
    "zone_details",
    "interfaces",
    "virtual_routers",
    "static_routes",
    "bgp_peers",
    "ospf_areas",
    "ike_gateways",
    "ike_crypto_profiles",
    "ipsec_crypto_profiles",
    "ipsec_tunnels",
    "tunnel_interfaces",
    "interface_mgmt_profiles",
    "zone_protection_profiles",
    "monitor_profiles",
    "sdwan_interface_profiles",
    "sdwan_path_quality_profiles",
    "sdwan_traffic_distribution_profiles",
    "sdwan_saas_quality_profiles",
    "sdwan_error_correction_profiles",
    "sdwan_interfaces",
)

INTERFACE_KINDS = ("ethernet", "aggregate-ethernet", "loopback", "tunnel", "vlan")
ZONE_TYPES = ("layer3", "layer2", "virtual-wire", "tap", "tunnel", "external")
INTERFACE_MODES = ("layer3", "layer2", "virtual-wire", "tap", "ha", "decrypt-mirror", "aggregate-group")
NEXTHOP_TYPES = ("ip-address", "ipv6-address", "next-vr", "fqdn", "discard", "receive", "none")
LINK_FIELDS = ("link-speed", "link-duplex", "link-state")
MGMT_SERVICES = (
    "ping", "telnet", "ssh", "http", "https", "snmp", "response-pages", "userid-service", "userid-syslog-listener-ssl",
    "userid-syslog-listener-udp",
)

SECRET_MARKERS = {
    "phash",
    "password",
    "passwd",
    "secret",
    "private-key",
    "passphrase",
    "community",
    "bind-password",
    "authentication-key",
    "encryption-key",
}
HASH_ALGORITHMS = {"md5", "sha1", "sha256", "sha384", "sha512"}


def empty_network() -> dict[str, Any]:
    return {name: {} for name in NETWORK_BUCKETS}


def contains_secret(tokens: list[str]) -> bool:
    """True when a command carries a secret value that must not be inventoried."""
    lowered = [token.lower() for token in tokens]
    if any(token in SECRET_MARKERS for token in lowered):
        return True
    # Algorithm names such as sha256 are not secrets; a following digest or key is.
    for index, token in enumerate(lowered):
        if token in HASH_ALGORITHMS and index + 1 < len(tokens):
            nxt = tokens[index + 1]
            if nxt.lower() not in HASH_ALGORITHMS and len(nxt) > 16:
                return True
    if "pre-shared-key" in lowered and "key" in lowered:
        return True
    if any(token.startswith("-----begin") for token in lowered):
        return True
    # Certificate PEMs and public keys, not the certificate object name used by IKE.
    if "public-key" in lowered or ("certificate" in lowered and "local-certificate" not in lowered and "ca" not in lowered):
        if any(len(token) > 80 for token in tokens):
            return True
    return False


def strip_config_prefix(tokens: list[str]) -> list[str]:
    """Drop vsys / template wrappers so network and zone commands share one shape."""
    idx = 0
    if len(tokens) >= 4 and tokens[0] == "template" and tokens[2] == "config":
        idx = 3
    if idx < len(tokens) and tokens[idx] == "vsys" and len(tokens) > idx + 2:
        idx += 2
    return tokens[idx:]


def is_network_command(tokens: list[str]) -> bool:
    rest = strip_config_prefix(tokens)
    return bool(rest) and rest[0] in {"zone", "network"}


def ingest_network_tokens(tokens: list[str], inventory: dict[str, Any], zones: set[str]) -> bool:
    """Parse one command. Returns True when the command belongs to the network inventory."""
    rest = strip_config_prefix(tokens)
    if not rest:
        return False
    if contains_secret(rest):
        # Keep the fact that PSK auth is configured, without the key.
        if rest[0] == "network":
            _ingest_secret_safe_auth(rest, inventory)
        return rest[0] in {"zone", "network"}
    if rest[0] == "zone" and len(rest) >= 2:
        _ingest_zone(rest[1:], inventory, zones)
        return True
    if rest[0] == "network" and len(rest) >= 2:
        _ingest_network(rest[1:], inventory)
        return True
    return False


def finalize_network(inventory: dict[str, Any]) -> None:
    """Fill derived interface fields and build the SD-WAN interface table."""
    interfaces: dict[str, dict[str, Any]] = inventory.setdefault("interfaces", {})
    zones: dict[str, dict[str, Any]] = inventory.setdefault("zone_details", {})
    routers: dict[str, dict[str, Any]] = inventory.setdefault("virtual_routers", {})

    for zone in zones.values():
        for member in zone.get("interfaces") or []:
            iface = _iface(interfaces, member)
            if not iface.get("zone"):
                iface["zone"] = zone["name"]
            if not iface.get("mode") and zone.get("type") in ZONE_TYPES:
                iface["mode"] = zone["type"]

    for router in routers.values():
        for member in router.get("interfaces") or []:
            iface = _iface(interfaces, member)
            if not iface.get("virtual_router"):
                iface["virtual_router"] = router["name"]

    for iface in list(interfaces.values()):
        parent = iface.get("aggregate")
        if parent:
            ae = _iface(interfaces, parent, kind="aggregate-ethernet")
            members = ae.setdefault("members", [])
            if iface["name"] not in members:
                members.append(iface["name"])

    tunnels = inventory.setdefault("tunnel_interfaces", {})
    for iface in interfaces.values():
        if iface.get("kind") == "tunnel" or str(iface.get("name", "")).startswith("tunnel"):
            row = tunnels.setdefault(iface["name"], {"name": iface["name"]})
            row["ip"] = list(iface.get("ip") or [])
            row["zone"] = iface.get("zone") or ""
            row["virtual_router"] = iface.get("virtual_router") or ""
            row["comment"] = iface.get("comment") or ""
            row["mtu"] = iface.get("mtu") or ""
            row["management_profile"] = iface.get("management_profile") or ""

    profiles = inventory.get("sdwan_interface_profiles") or {}
    sdwan = inventory.setdefault("sdwan_interfaces", {})
    for iface in interfaces.values():
        if not (iface.get("sdwan_profile") or iface.get("sdwan_enable")):
            continue
        profile = profiles.get(iface.get("sdwan_profile") or "", {})
        sdwan[iface["name"]] = {
            "name": iface["name"],
            "profile": iface.get("sdwan_profile") or "",
            "enable": iface.get("sdwan_enable") or "",
            "link_tag": profile.get("link_tag") or "",
            "link_type": profile.get("link_type") or "",
            "upload": profile.get("upload") or "",
            "download": profile.get("download") or "",
        }

    inventory["zones"] = sorted({*(inventory.get("zones") or []), *zones})
    for name, iface in list(interfaces.items()):
        if name in {"loopback", "tunnel", "vlan", "units"} and not (
            iface.get("ip") or iface.get("comment") or iface.get("zone") or iface.get("virtual_router")
        ):
            interfaces.pop(name, None)


def _ingest_secret_safe_auth(tokens: list[str], inventory: dict[str, Any]) -> None:
    if len(tokens) >= 5 and tokens[1] == "ike" and tokens[2] == "gateway" and "pre-shared-key" in tokens:
        gateway = _named(inventory["ike_gateways"], tokens[3])
        gateway["auth_type"] = "pre-shared-key"


def _ingest_zone(tokens: list[str], inventory: dict[str, Any], zones: set[str]) -> None:
    name = tokens[0]
    zones.add(name)
    zone = _named(inventory["zone_details"], name)
    rest = tokens[1:]
    if not rest:
        return
    if rest[0] == "enable-user-identification" and len(rest) > 1:
        zone["user_id"] = rest[1]
        return
    if rest[0] != "network" or len(rest) < 2:
        return
    kind = rest[1]
    values = [value for value in rest[2:] if value not in {"[", "]"}]
    if kind in ZONE_TYPES:
        zone["type"] = kind
        _extend(zone, "interfaces", values)
        return
    if kind == "zone-protection-profile" and values:
        zone["zone_protection_profile"] = values[0]
        return
    if kind == "log-setting" and values:
        zone["log_setting"] = values[0]
        return
    if kind == "enable-user-identification" and values:
        zone["user_id"] = values[0]


def _ingest_network(tokens: list[str], inventory: dict[str, Any]) -> None:
    head = tokens[0]
    rest = tokens[1:]
    if head == "interface" and rest:
        _ingest_interface(rest, inventory)
        return
    if head == "virtual-router" and rest:
        _ingest_virtual_router(rest, inventory)
        return
    if head == "ike" and rest:
        _ingest_ike(rest, inventory)
        return
    if head == "tunnel" and rest:
        _ingest_tunnel(rest, inventory)
        return
    if head == "profiles" and rest:
        _ingest_profiles(rest, inventory)


def _ingest_interface(tokens: list[str], inventory: dict[str, Any]) -> None:
    kind = tokens[0]
    if kind not in INTERFACE_KINDS:
        return
    # loopback, tunnel and vlan are unnamed containers; their units carry the real names.
    if kind in {"loopback", "tunnel", "vlan"}:
        name = kind
        rest = tokens[1:]
        iface = _iface(inventory["interfaces"], name, kind=kind)
    else:
        if len(tokens) < 2:
            return
        name = tokens[1]
        rest = tokens[2:]
        iface = _iface(inventory["interfaces"], name, kind=kind)

    if not rest:
        return

    if rest[0] == "units" and len(rest) >= 2:
        _ingest_unit(inventory, iface, name, rest[1], rest[2:])
        return

    if rest[0] == "aggregate-group" and len(rest) > 1:
        iface["aggregate"] = rest[1]
        iface["mode"] = iface.get("mode") or "aggregate-ethernet"
        return

    if rest[0] in INTERFACE_MODES:
        iface["mode"] = rest[0] if rest[0] != "aggregate-group" else iface.get("mode") or ""
        if rest[0] == "aggregate-group" and len(rest) > 1:
            iface["aggregate"] = rest[1]
            return
        if len(rest) >= 3 and rest[1] == "units":
            _ingest_unit(inventory, iface, name, rest[2], rest[3:])
            return
        _apply_interface_fields(iface, rest[1:], inventory, name)
        return

    _apply_interface_fields(iface, rest, inventory, name)


def _ingest_unit(
    inventory: dict[str, Any],
    parent_iface: dict[str, Any],
    parent: str,
    unit_name: str,
    fields: list[str],
) -> None:
    unit = _iface(inventory["interfaces"], unit_name, kind="subinterface", parent=parent)
    unit["parent"] = parent
    if not unit.get("mode") and parent_iface.get("mode"):
        unit["mode"] = parent_iface["mode"]
    _apply_interface_fields(unit, fields, inventory, unit_name)


def _apply_interface_fields(
    iface: dict[str, Any],
    tokens: list[str],
    inventory: dict[str, Any] | None = None,
    parent: str = "",
) -> None:
    if not tokens:
        return
    key = tokens[0]
    values = [value for value in tokens[1:] if value not in {"[", "]"}]
    if key == "units" and values and inventory is not None:
        _ingest_unit(inventory, iface, parent or iface.get("name") or "", values[0], values[1:])
        return
    if key == "ip":
        _extend(iface, "ip", values)
        return
    if key in {"ipv6",} and values:
        # `ipv6 address <addr>` or `ipv6 enabled yes`
        if values[0] == "address":
            _extend(iface, "ip", values[1:2] or values[1:])
        return
    if key == "mtu" and values:
        iface["mtu"] = values[0]
        return
    if key == "comment" and values:
        iface["comment"] = " ".join(values)
        return
    if key == "interface-management-profile" and values:
        iface["management_profile"] = values[0]
        return
    if key == "tag" and values:
        iface["tag"] = values[0]
        return
    if key in LINK_FIELDS and values:
        iface[key.replace("-", "_")] = values[0]
        return
    if key == "sdwan-link-settings":
        _apply_sdwan_link(iface, values)
        return
    if key == "dhcp-client":
        iface.setdefault("ip", [])
        if "dhcp-client" not in iface["ip"]:
            iface["ip"].append("dhcp-client")
        return
    if key in INTERFACE_MODES:
        iface["mode"] = key
        _apply_interface_fields(iface, tokens[1:])


def _apply_sdwan_link(iface: dict[str, Any], tokens: list[str]) -> None:
    if not tokens:
        return
    if tokens[0] == "enable" and len(tokens) > 1:
        iface["sdwan_enable"] = tokens[1]
        return
    if tokens[0] == "sdwan-interface-profile" and len(tokens) > 1:
        iface["sdwan_profile"] = tokens[1]
        return
    if tokens[0] in {"upstream-nat", "link-tag", "link-type"}:
        return


def _ingest_virtual_router(tokens: list[str], inventory: dict[str, Any]) -> None:
    name = tokens[0]
    router = _named(inventory["virtual_routers"], name)
    rest = tokens[1:]
    if not rest:
        return
    if rest[0] == "interface":
        _extend(router, "interfaces", [value for value in rest[1:] if value not in {"[", "]"}])
        return
    if rest[0] == "routing-table":
        _ingest_static_route(name, rest[1:], inventory)
        return
    if rest[0] == "protocol" and len(rest) > 1:
        if rest[1] == "bgp":
            _ingest_bgp(name, router, rest[2:], inventory)
        elif rest[1] == "ospf":
            _ingest_ospf(name, router, rest[2:], inventory)


def _ingest_static_route(router: str, tokens: list[str], inventory: dict[str, Any]) -> None:
    # routing-table ip|ipv6 static-route NAME ...
    if len(tokens) < 3 or tokens[1] != "static-route":
        return
    route_name = tokens[2]
    key = f"{router}/{route_name}"
    route = inventory["static_routes"].setdefault(
        key,
        {
            "name": route_name,
            "virtual_router": router,
            "destination": "",
            "nexthop_type": "",
            "nexthop": "",
            "interface": "",
            "metric": "",
            "admin_dist": "",
            "enabled": "",
        },
    )
    rest = tokens[3:]
    if not rest:
        return
    field = rest[0]
    values = rest[1:]
    if field == "destination" and values:
        route["destination"] = values[0]
    elif field == "nexthop" and values:
        route["nexthop_type"] = values[0] if values[0] in NEXTHOP_TYPES else ""
        if values[0] in NEXTHOP_TYPES and len(values) > 1:
            route["nexthop"] = values[1]
        elif values[0] not in NEXTHOP_TYPES:
            route["nexthop"] = values[0]
            route["nexthop_type"] = route["nexthop_type"] or "ip-address"
    elif field == "interface" and values:
        route["interface"] = values[0]
    elif field == "metric" and values:
        route["metric"] = values[0]
    elif field in {"admin-dist", "admin_dist"} and values:
        route["admin_dist"] = values[0]
    elif field in {"enable", "enabled"} and values:
        route["enabled"] = values[0]
    elif field == "no-install":
        route["enabled"] = "no" if not values or values[0] == "yes" else route.get("enabled") or ""


def _ingest_bgp(router_name: str, router: dict[str, Any], tokens: list[str], inventory: dict[str, Any]) -> None:
    bgp = router.setdefault("bgp", {"router_id": "", "local_as": "", "enable": ""})
    if not tokens:
        return
    if tokens[0] == "router-id" and len(tokens) > 1:
        bgp["router_id"] = tokens[1]
        return
    if tokens[0] in {"local-as", "as"} and len(tokens) > 1:
        bgp["local_as"] = tokens[1]
        return
    if tokens[0] == "enable" and len(tokens) > 1:
        bgp["enable"] = tokens[1]
        return
    if tokens[0] == "peer-group" and len(tokens) >= 4 and tokens[2] == "peer":
        peer_name = tokens[3]
        key = f"{router_name}/{peer_name}"
        peer = inventory["bgp_peers"].setdefault(
            key,
            {
                "name": peer_name,
                "virtual_router": router_name,
                "peer_group": tokens[1],
                "peer_address": "",
                "remote_as": "",
                "local_interface": "",
                "local_ip": "",
            },
        )
        rest = tokens[4:]
        if rest[:2] == ["peer-address", "ip"] and len(rest) > 2:
            peer["peer_address"] = rest[2]
        elif rest[:1] == ["peer-address"] and len(rest) > 1:
            peer["peer_address"] = rest[-1]
        elif rest[:1] == ["peer-as"] and len(rest) > 1:
            peer["remote_as"] = rest[1]
        elif rest[:1] == ["local-address"] and len(rest) > 1:
            if rest[1] == "interface" and len(rest) > 2:
                peer["local_interface"] = rest[2]
                if "ip" in rest[3:]:
                    idx = rest.index("ip")
                    if idx + 1 < len(rest):
                        peer["local_ip"] = rest[idx + 1]
            elif rest[1] == "ip" and len(rest) > 2:
                peer["local_ip"] = rest[2]


def _ingest_ospf(router_name: str, router: dict[str, Any], tokens: list[str], inventory: dict[str, Any]) -> None:
    ospf = router.setdefault("ospf", {"router_id": "", "enable": ""})
    if not tokens:
        return
    if tokens[0] == "router-id" and len(tokens) > 1:
        ospf["router_id"] = tokens[1]
        return
    if tokens[0] == "enable" and len(tokens) > 1:
        ospf["enable"] = tokens[1]
        return
    if tokens[0] == "area" and len(tokens) > 1:
        area_id = tokens[1]
        key = f"{router_name}/{area_id}"
        area = inventory["ospf_areas"].setdefault(
            key, {"name": area_id, "virtual_router": router_name, "interfaces": []}
        )
        if len(tokens) >= 4 and tokens[2] == "interface":
            _extend(area, "interfaces", [tokens[3]])


def _ingest_ike(tokens: list[str], inventory: dict[str, Any]) -> None:
    if tokens[0] == "gateway" and len(tokens) > 1:
        _ingest_ike_gateway(tokens[1:], inventory)
        return
    if tokens[0] == "crypto-profiles" and len(tokens) > 2:
        kind = tokens[1]
        name = tokens[2]
        rest = tokens[3:]
        if kind == "ike-crypto-profiles":
            profile = _named(inventory["ike_crypto_profiles"], name)
            _collect_crypto(profile, rest, ike=True)
        elif kind == "ipsec-crypto-profiles":
            profile = _named(inventory["ipsec_crypto_profiles"], name)
            _collect_crypto(profile, rest, ike=False)


def _ingest_ike_gateway(tokens: list[str], inventory: dict[str, Any]) -> None:
    gateway = _named(inventory["ike_gateways"], tokens[0])
    rest = tokens[1:]
    if not rest:
        return
    if rest[0] == "peer-address" and len(rest) > 1:
        gateway["peer_address"] = rest[-1] if rest[1] in {"ip", "fqdn", "dynamic"} else rest[1]
        if rest[1] == "dynamic":
            gateway["peer_address"] = "dynamic"
        return
    if rest[0] == "local-address" and len(rest) > 1:
        if rest[1] == "interface" and len(rest) > 2:
            gateway["local_interface"] = rest[2]
            if "ip" in rest[3:]:
                idx = rest.index("ip")
                if idx + 1 < len(rest):
                    gateway["local_ip"] = rest[idx + 1]
        elif rest[1] == "ip" and len(rest) > 2:
            gateway["local_ip"] = rest[2]
        return
    if rest[0] == "authentication" and len(rest) > 1:
        if rest[1] == "pre-shared-key":
            gateway["auth_type"] = "pre-shared-key"
        elif rest[1] == "certificate":
            gateway["auth_type"] = "certificate"
        else:
            gateway["auth_type"] = rest[1]
        return
    if rest[0] == "protocol" and len(rest) > 1:
        gateway["protocol"] = rest[1] if rest[1] in {"ikev1", "ikev2", "ikev2-preferred"} else gateway.get("protocol") or ""
        if "ike-crypto-profile" in rest:
            idx = rest.index("ike-crypto-profile")
            if idx + 1 < len(rest):
                gateway["ike_crypto_profile"] = rest[idx + 1]
        return
    if rest[0] == "protocol-common":
        return


def _collect_crypto(profile: dict[str, Any], tokens: list[str], *, ike: bool) -> None:
    if not tokens:
        return
    # ipsec profiles nest algorithms under esp/ah.
    if not ike and tokens[0] in {"esp", "ah"}:
        profile["protocol"] = tokens[0]
        tokens = tokens[1:]
        if not tokens:
            return
    key = tokens[0]
    values = [value for value in tokens[1:] if value not in {"[", "]"}]
    if key in {"encryption", "hash", "authentication"}:
        field = "encryption" if key == "encryption" else "authentication" if not ike else "hash"
        if ike and key == "hash":
            field = "hash"
        _extend(profile, field, values)
        return
    if key == "dh-group":
        _extend(profile, "dh_group", values)
        return
    if key == "lifetime" and values:
        profile["lifetime"] = " ".join(values)
        return
    if key == "lifesize" and values:
        profile["lifesize"] = " ".join(values)


def _ingest_tunnel(tokens: list[str], inventory: dict[str, Any]) -> None:
    if tokens[0] != "ipsec" or len(tokens) < 2:
        return
    tunnel = _named(inventory["ipsec_tunnels"], tokens[1])
    rest = tokens[2:]
    if not rest:
        return
    if rest[0] == "tunnel-interface" and len(rest) > 1:
        tunnel["tunnel_interface"] = rest[1]
        return
    if rest[0] == "auto-key" and len(rest) > 1:
        if rest[1] == "ike-gateway" and len(rest) > 2:
            tunnel["ike_gateway"] = rest[2]
        elif rest[1] == "ipsec-crypto-profile" and len(rest) > 2:
            tunnel["crypto_profile"] = rest[2]
        elif rest[1] == "proxy-id" and len(rest) > 2:
            proxy = tunnel.setdefault("proxy_ids", {})
            entry = proxy.setdefault(rest[2], {"name": rest[2], "local": "", "remote": "", "protocol": ""})
            extra = rest[3:]
            if extra[:1] == ["local"] and len(extra) > 1:
                entry["local"] = extra[1]
            elif extra[:1] == ["remote"] and len(extra) > 1:
                entry["remote"] = extra[1]
            elif extra[:1] == ["protocol"] and len(extra) > 1:
                entry["protocol"] = extra[1]
        return
    if rest[0] == "tunnel-monitor" and len(rest) > 1:
        if rest[1] == "enable" and len(rest) > 2:
            tunnel["tunnel_monitor"] = rest[2]
        elif rest[1] == "destination-ip" and len(rest) > 2:
            tunnel["tunnel_monitor_dest"] = rest[2]
        elif rest[1] in {"tunnel-monitor-profile", "profile"} and len(rest) > 2:
            tunnel["tunnel_monitor_profile"] = rest[2]
        else:
            tunnel["tunnel_monitor"] = tunnel.get("tunnel_monitor") or "yes"


def _ingest_profiles(tokens: list[str], inventory: dict[str, Any]) -> None:
    kind = tokens[0]
    if len(tokens) < 2:
        return
    name = tokens[1]
    rest = tokens[2:]
    mapping = {
        "interface-management-profile": "interface_mgmt_profiles",
        "zone-protection-profile": "zone_protection_profiles",
        "monitor-profile": "monitor_profiles",
        "sdwan-interface-profile": "sdwan_interface_profiles",
        "sdwan-path-quality-profile": "sdwan_path_quality_profiles",
        "sdwan-traffic-distribution-profile": "sdwan_traffic_distribution_profiles",
        "sdwan-saas-quality-profile": "sdwan_saas_quality_profiles",
        "sdwan-error-correction-profile": "sdwan_error_correction_profiles",
    }
    bucket = mapping.get(kind)
    if not bucket:
        return
    profile = _named(inventory[bucket], name)
    if kind == "interface-management-profile":
        _ingest_mgmt_profile(profile, rest)
    elif kind == "zone-protection-profile":
        _ingest_zone_protection(profile, rest)
    elif kind == "monitor-profile":
        _ingest_monitor(profile, rest)
    elif kind == "sdwan-interface-profile":
        _ingest_sdwan_if_profile(profile, rest)
    else:
        _ingest_generic_profile(profile, rest)


def _ingest_mgmt_profile(profile: dict[str, Any], tokens: list[str]) -> None:
    if not tokens:
        return
    if tokens[0] in MGMT_SERVICES and len(tokens) > 1:
        profile[tokens[0]] = tokens[1]
        enabled = profile.setdefault("services", [])
        if tokens[1] == "yes" and tokens[0] not in enabled:
            enabled.append(tokens[0])
        return
    if tokens[0] == "permitted-ip":
        _extend(profile, "permitted_ip", [value for value in tokens[1:] if value not in {"[", "]"}])


def _ingest_zone_protection(profile: dict[str, Any], tokens: list[str]) -> None:
    if not tokens:
        return
    summary = profile.setdefault("summary", [])
    text = " ".join(tokens)
    if text not in summary:
        summary.append(text)
    if tokens[0] == "flood" and len(tokens) > 1:
        profile.setdefault("flood", [])
        if tokens[1] not in profile["flood"]:
            profile["flood"].append(tokens[1])
    if tokens[0] == "scan" and len(tokens) > 1:
        profile.setdefault("scan", [])
        if tokens[1] not in profile["scan"]:
            profile["scan"].append(tokens[1])


def _ingest_monitor(profile: dict[str, Any], tokens: list[str]) -> None:
    if len(tokens) < 2:
        return
    if tokens[0] in {"interval", "threshold", "action"}:
        profile[tokens[0]] = tokens[1]


def _ingest_sdwan_if_profile(profile: dict[str, Any], tokens: list[str]) -> None:
    if len(tokens) < 2:
        return
    mapping = {
        "link-tag": "link_tag",
        "link-type": "link_type",
        "maximum-upload": "upload",
        "maximum-download": "download",
        "path-monitoring": "path_monitoring",
        "vpn-data-tunnel-support": "vpn_data_tunnel",
        "failback-hold-time": "failback_hold_time",
    }
    field = mapping.get(tokens[0])
    if field:
        profile[field] = tokens[1]


def _ingest_generic_profile(profile: dict[str, Any], tokens: list[str]) -> None:
    if not tokens:
        return
    summary = profile.setdefault("summary", [])
    text = " ".join(tokens)
    if text not in summary:
        summary.append(text)
    if len(tokens) >= 2 and tokens[0] not in SECRET_MARKERS:
        profile[tokens[0].replace("-", "_")] = " ".join(tokens[1:])


def _iface(
    bucket: dict[str, dict[str, Any]],
    name: str,
    kind: str = "",
    parent: str = "",
) -> dict[str, Any]:
    iface = bucket.setdefault(
        name,
        {
            "name": name,
            "kind": kind or _guess_kind(name),
            "parent": parent,
            "mode": "",
            "ip": [],
            "zone": "",
            "virtual_router": "",
            "management_profile": "",
            "mtu": "",
            "link_speed": "",
            "link_duplex": "",
            "link_state": "",
            "comment": "",
            "aggregate": "",
            "members": [],
            "tag": "",
            "sdwan_enable": "",
            "sdwan_profile": "",
        },
    )
    if kind and not iface.get("kind"):
        iface["kind"] = kind
    if parent and not iface.get("parent"):
        iface["parent"] = parent
    return iface


def _guess_kind(name: str) -> str:
    if name.startswith("ae"):
        return "aggregate-ethernet"
    if name.startswith("loopback"):
        return "loopback" if "." not in name else "subinterface"
    if name.startswith("tunnel"):
        return "tunnel" if "." not in name else "subinterface"
    if name.startswith("vlan"):
        return "vlan" if "." not in name else "subinterface"
    if "." in name:
        return "subinterface"
    return "ethernet"


def _named(bucket: dict[str, dict[str, Any]], name: str) -> dict[str, Any]:
    return bucket.setdefault(name, {"name": name})


def _extend(obj: dict[str, Any], key: str, values: list[str]) -> None:
    current = obj.setdefault(key, [])
    for value in values:
        if value and value not in current:
            current.append(value)
