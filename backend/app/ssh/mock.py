from __future__ import annotations

from typing import Any

from app.cli.export import build_export_payload, export_from_inventory, export_from_show, merge_exports
from app.parsers.set_config import parse_set_config, require_system_identity


FIREWALL_RUNNING = """
set zone trust network layer3 ethernet1/2
set zone untrust network layer3 ethernet1/1
set zone dmz network layer3 ethernet1/3
set address WEB-01 ip-netmask 10.10.10.10/32
set address WEB-01 description servidor web
set address DNS-01 ip-netmask 10.10.10.53/32
set address-group WEB-SERVERS static WEB-01
set service SVC-HTTPS protocol tcp port 443
set service SVC-DNS protocol udp port 53
set service-group SG-WEB members SVC-HTTPS
set rulebase security rules Allow-DNS from trust
set rulebase security rules Allow-DNS to untrust
set rulebase security rules Allow-DNS source any
set rulebase security rules Allow-DNS destination DNS-01
set rulebase security rules Allow-DNS application dns
set rulebase security rules Allow-DNS service application-default
set rulebase security rules Allow-DNS action allow
set rulebase security rules Allow-DNS log-end yes
set rulebase nat rules Outbound-NAT from trust
set rulebase nat rules Outbound-NAT to untrust
set rulebase nat rules Outbound-NAT source any
set rulebase nat rules Outbound-NAT destination any
set rulebase nat rules Outbound-NAT service any
set rulebase nat rules Outbound-NAT source-translation dynamic-ip-and-port interface-address interface ethernet1/1
set zone trust enable-user-identification yes
set zone trust network zone-protection-profile ZP-Default
set zone trust network log-setting default
set zone untrust network zone-protection-profile ZP-Untrust
set zone dmz network log-setting default
set network interface ethernet ethernet1/1 layer3 ip 203.0.113.1/24
set network interface ethernet ethernet1/1 layer3 mtu 1500
set network interface ethernet ethernet1/1 layer3 interface-management-profile MGMT-PING
set network interface ethernet ethernet1/1 layer3 sdwan-link-settings enable yes
set network interface ethernet ethernet1/1 layer3 sdwan-link-settings sdwan-interface-profile SDWAN-INET
set network interface ethernet ethernet1/1 comment WAN
set network interface ethernet ethernet1/1 link-speed auto
set network interface ethernet ethernet1/1 link-duplex auto
set network interface ethernet ethernet1/1 link-state auto
set network interface ethernet ethernet1/2 layer3 ip 10.10.10.1/24
set network interface ethernet ethernet1/2 comment LAN
set network interface ethernet ethernet1/3 layer3 ip 10.10.20.1/24
set network interface ethernet ethernet1/4 aggregate-group ae1
set network interface ethernet ethernet1/5 aggregate-group ae1
set network interface aggregate-ethernet ae1 layer3 ip 10.10.30.1/24
set network interface aggregate-ethernet ae1 comment LAG-LAN
set network interface ethernet ethernet1/2 layer3 units ethernet1/2.100 tag 100
set network interface ethernet ethernet1/2 layer3 units ethernet1/2.100 ip 10.10.100.1/24
set network interface ethernet ethernet1/2 layer3 units ethernet1/2.100 comment VLAN-100
set network interface loopback units loopback.1 ip 10.255.0.1/32
set network interface tunnel units tunnel.1 ip 10.255.1.1/30
set network interface tunnel units tunnel.1 comment IPSec-HQ
set network interface vlan units vlan.10 ip 10.10.10.254/24
set network interface vlan units vlan.10 comment VLAN-usuarios
set network virtual-router default interface ethernet1/1
set network virtual-router default interface ethernet1/2
set network virtual-router default interface ethernet1/3
set network virtual-router default interface ae1
set network virtual-router default interface tunnel.1
set network virtual-router default interface loopback.1
set network virtual-router default routing-table ip static-route default destination 0.0.0.0/0
set network virtual-router default routing-table ip static-route default nexthop ip-address 203.0.113.254
set network virtual-router default routing-table ip static-route default interface ethernet1/1
set network virtual-router default routing-table ip static-route default metric 10
set network virtual-router default routing-table ip static-route default admin-dist 10
set network virtual-router default protocol bgp enable yes
set network virtual-router default protocol bgp router-id 10.255.0.1
set network virtual-router default protocol bgp local-as 65000
set network virtual-router default protocol bgp peer-group IBGP peer PEER-HQ peer-address ip 198.51.100.1
set network virtual-router default protocol bgp peer-group IBGP peer PEER-HQ peer-as 65001
set network virtual-router default protocol ospf enable yes
set network virtual-router default protocol ospf router-id 10.255.0.1
set network virtual-router default protocol ospf area 0.0.0.0 interface ethernet1/2
set network ike crypto-profiles ike-crypto-profiles IKE-AES encryption aes-256-cbc
set network ike crypto-profiles ike-crypto-profiles IKE-AES hash sha256
set network ike crypto-profiles ike-crypto-profiles IKE-AES dh-group group14
set network ike crypto-profiles ike-crypto-profiles IKE-AES lifetime hours 8
set network ike crypto-profiles ipsec-crypto-profiles IPSEC-AES esp encryption aes-256-cbc
set network ike crypto-profiles ipsec-crypto-profiles IPSEC-AES esp authentication sha256
set network ike crypto-profiles ipsec-crypto-profiles IPSEC-AES dh-group group14
set network ike crypto-profiles ipsec-crypto-profiles IPSEC-AES lifetime hours 1
set network ike gateway GW-HQ peer-address ip 198.51.100.1
set network ike gateway GW-HQ local-address interface ethernet1/1
set network ike gateway GW-HQ local-address ip 203.0.113.1/24
set network ike gateway GW-HQ authentication pre-shared-key key SYNTHETIC-PSK-MARKER
set network ike gateway GW-HQ protocol ikev2 ike-crypto-profile IKE-AES
set network tunnel ipsec IPSEC-HQ tunnel-interface tunnel.1
set network tunnel ipsec IPSEC-HQ auto-key ike-gateway GW-HQ
set network tunnel ipsec IPSEC-HQ auto-key ipsec-crypto-profile IPSEC-AES
set network tunnel ipsec IPSEC-HQ auto-key proxy-id PROXY-HQ local 10.10.10.0/24
set network tunnel ipsec IPSEC-HQ auto-key proxy-id PROXY-HQ remote 10.20.20.0/24
set network tunnel ipsec IPSEC-HQ tunnel-monitor enable yes
set network tunnel ipsec IPSEC-HQ tunnel-monitor destination-ip 10.20.20.1
set network tunnel ipsec IPSEC-HQ tunnel-monitor tunnel-monitor-profile default
set network profiles interface-management-profile MGMT-PING ping yes
set network profiles interface-management-profile MGMT-PING https yes
set network profiles interface-management-profile MGMT-PING ssh yes
set network profiles zone-protection-profile ZP-Default flood tcp-syn enable yes
set network profiles zone-protection-profile ZP-Untrust flood udp enable yes
set network profiles monitor-profile default interval 3
set network profiles monitor-profile default threshold 5
set network profiles monitor-profile default action wait-recover
set network profiles sdwan-interface-profile SDWAN-INET link-tag INET
set network profiles sdwan-interface-profile SDWAN-INET link-type ADSL/DSL
set network profiles sdwan-interface-profile SDWAN-INET maximum-download 100
set network profiles sdwan-interface-profile SDWAN-INET maximum-upload 20
set network profiles sdwan-path-quality-profile PQ-Default latency 100
set network profiles sdwan-traffic-distribution-profile TD-Default traffic-distribution best-available-path
""".strip()

PANORAMA_SHARED = """
set shared address NTP-01 ip-netmask 192.0.2.10/32
set shared service SVC-NTP protocol udp port 123
set shared pre-rulebase security rules Shared-NTP from any
set shared pre-rulebase security rules Shared-NTP to any
set shared pre-rulebase security rules Shared-NTP source any
set shared pre-rulebase security rules Shared-NTP destination NTP-01
set shared pre-rulebase security rules Shared-NTP application ntp
set shared pre-rulebase security rules Shared-NTP service application-default
set shared pre-rulebase security rules Shared-NTP action allow
""".strip()

PANORAMA_BRANCH = """
set device-group Branch address APP-01 ip-netmask 10.20.20.20/32
set device-group Branch pre-rulebase security rules Allow-App from trust
set device-group Branch pre-rulebase security rules Allow-App to dmz
set device-group Branch pre-rulebase security rules Allow-App source any
set device-group Branch pre-rulebase security rules Allow-App destination APP-01
set device-group Branch pre-rulebase security rules Allow-App application ssl
set device-group Branch pre-rulebase security rules Allow-App service application-default
set device-group Branch pre-rulebase security rules Allow-App action allow
set device-group Branch post-rulebase security rules Deny-Rest from any
set device-group Branch post-rulebase security rules Deny-Rest to any
set device-group Branch post-rulebase security rules Deny-Rest source any
set device-group Branch post-rulebase security rules Deny-Rest destination any
set device-group Branch post-rulebase security rules Deny-Rest application any
set device-group Branch post-rulebase security rules Deny-Rest service any
set device-group Branch post-rulebase security rules Deny-Rest action deny
""".strip()

PANORAMA_TEMPLATE = """
set template TPL-Branch config vsys vsys1 zone trust network layer3 ethernet1/2
set template TPL-Branch config vsys vsys1 zone untrust network layer3 ethernet1/1
set template TPL-Branch config vsys vsys1 zone trust enable-user-identification yes
set template TPL-Branch config vsys vsys1 zone trust network log-setting default
set template TPL-Branch config network interface ethernet ethernet1/1 layer3 ip 198.51.100.10/24
set template TPL-Branch config network interface ethernet ethernet1/1 comment WAN-Sucursal
set template TPL-Branch config network interface ethernet ethernet1/1 layer3 sdwan-link-settings enable yes
set template TPL-Branch config network interface ethernet ethernet1/1 layer3 sdwan-link-settings sdwan-interface-profile SDWAN-BB
set template TPL-Branch config network interface ethernet ethernet1/2 layer3 ip 10.20.20.1/24
set template TPL-Branch config network interface tunnel units tunnel.1 comment IPSec-CPD
set template TPL-Branch config network virtual-router default interface ethernet1/1
set template TPL-Branch config network virtual-router default interface ethernet1/2
set template TPL-Branch config network virtual-router default interface tunnel.1
set template TPL-Branch config network virtual-router default routing-table ip static-route default destination 0.0.0.0/0
set template TPL-Branch config network virtual-router default routing-table ip static-route default nexthop ip-address 198.51.100.1
set template TPL-Branch config network virtual-router default routing-table ip static-route default interface ethernet1/1
set template TPL-Branch config network ike crypto-profiles ike-crypto-profiles IKE-BR encryption aes-256-cbc
set template TPL-Branch config network ike crypto-profiles ike-crypto-profiles IKE-BR hash sha256
set template TPL-Branch config network ike crypto-profiles ipsec-crypto-profiles IPSEC-BR esp encryption aes-256-cbc
set template TPL-Branch config network ike crypto-profiles ipsec-crypto-profiles IPSEC-BR esp authentication sha256
set template TPL-Branch config network ike gateway GW-CPD peer-address ip 203.0.113.1
set template TPL-Branch config network ike gateway GW-CPD local-address interface ethernet1/1
set template TPL-Branch config network ike gateway GW-CPD authentication pre-shared-key key SYNTHETIC-PSK-MARKER
set template TPL-Branch config network ike gateway GW-CPD protocol ikev2 ike-crypto-profile IKE-BR
set template TPL-Branch config network tunnel ipsec IPSEC-CPD tunnel-interface tunnel.1
set template TPL-Branch config network tunnel ipsec IPSEC-CPD auto-key ike-gateway GW-CPD
set template TPL-Branch config network tunnel ipsec IPSEC-CPD auto-key ipsec-crypto-profile IPSEC-BR
set template TPL-Branch config network profiles interface-management-profile MGMT-BR ping yes
set template TPL-Branch config network profiles sdwan-interface-profile SDWAN-BB link-tag BB
set template TPL-Branch config network profiles sdwan-interface-profile SDWAN-BB link-type ADSL/DSL
set template TPL-Branch config network profiles sdwan-interface-profile SDWAN-BB maximum-download 50
set template TPL-Branch config network profiles sdwan-interface-profile SDWAN-BB maximum-upload 10
""".strip()


class MockPanosSession:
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
        self.kind = kind or ("panorama" if "pano" in host.lower() else "firewall")
        self.connected = False
        self.system_info: dict[str, str] = {}
        self.vsys: list[str] = []
        self.device_groups: list[str] = []
        self.templates: list[str] = []
        self.running = ""
        self.candidate = ""

    def connect(self) -> dict[str, Any]:
        if not self.password:
            raise RuntimeError("Autenticación SSH rechazada")
        self.connected = True
        if self.kind == "panorama":
            self.system_info = {
                "hostname": "panorama-lab",
                "model": "Panorama",
                "system-mode": "panorama",
                "sw-version": "11.1.0",
                "serial": "PANOMOCK01",
            }
            self.device_groups = ["Branch", "Datacenter"]
            self.templates = ["TPL-Branch"]
            self.running = "\n".join([PANORAMA_SHARED, PANORAMA_BRANCH, PANORAMA_TEMPLATE])
        else:
            self.system_info = {
                "hostname": "pa-lab",
                "ip-address": self.host,
                "model": "PA-VM",
                "sw-version": "11.1.0",
                "serial": "FWMOCK01",
            }
            self.vsys = ["vsys1"]
            self.running = FIREWALL_RUNNING
        require_system_identity(
            "\n".join(f"{key}: {value}" for key, value in self.system_info.items()),
            self.system_info,
        )
        self.candidate = self.running
        return self.summary()

    def disconnect(self) -> None:
        self.connected = False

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
            "mock": True,
        }

    def fetch_inventory(
        self,
        *,
        vsys: str | None = None,
        location: str = "local",
        device_group: str | None = None,
        rulebase: str = "rulebase",
        template: str | None = None,
    ) -> dict[str, Any]:
        self._ensure()
        selected = None
        if self.kind == "panorama":
            if template:
                if template not in self.templates:
                    raise RuntimeError("Ese template no existe en Panorama")
                selected = template
            elif self.templates:
                selected = self.templates[0]
        inventory = parse_set_config(self.candidate)
        if self.kind == "panorama":
            inventory = _filter_panorama(inventory, location, device_group, rulebase, selected, self.candidate)
        inventory["context"] = {
            "vsys": vsys,
            "location": location,
            "device_group": device_group,
            "rulebase": rulebase,
            "template": selected,
        }
        inventory["system"] = self.system_info
        inventory["kind"] = self.kind
        inventory["templates"] = list(self.templates)
        return inventory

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
        self._ensure()
        selected = None
        if self.kind == "panorama":
            if template:
                if template not in self.templates:
                    raise RuntimeError("Ese template no existe en Panorama")
                selected = template
            elif self.templates:
                selected = self.templates[0]
        raw = self._raw_for_export(scope, location, device_group, selected)
        commands, warnings = export_from_show(raw)
        method = "show"
        if not commands:
            method = "inventory"
            commands, warnings = self._export_from_inventories(
                scope, vsys, location, device_group, rulebase, selected
            )
        return build_export_payload(
            commands=commands,
            warnings=warnings,
            scope=scope,
            source="ssh",
            method=method,
            kind=self.kind,
            system=self.system_info,
        )

    def _raw_for_export(
        self,
        scope: str,
        location: str,
        device_group: str | None,
        template: str | None,
    ) -> str:
        lines: list[str] = []
        for raw in self.candidate.splitlines():
            stripped = raw.strip()
            if not stripped.startswith("set "):
                continue
            if self.kind != "panorama":
                lines.append(stripped)
                continue
            if scope == "full":
                if stripped.startswith("set shared ") or stripped.startswith("set device-group "):
                    lines.append(stripped)
                elif template and stripped.startswith(f"set template {template} "):
                    lines.append(stripped)
                continue
            if location in {"shared", "local"} and not device_group and stripped.startswith("set shared "):
                lines.append(stripped)
            elif location == "device-group" and device_group and f"device-group {device_group} " in stripped:
                lines.append(stripped)
            elif template and stripped.startswith(f"set template {template} "):
                lines.append(stripped)
        return "\n".join(lines)

    def _export_from_inventories(
        self,
        scope: str,
        vsys: str | None,
        location: str,
        device_group: str | None,
        rulebase: str,
        template: str | None,
    ) -> tuple[list[str], list[str]]:
        parts: list[tuple[list[str], list[str]]] = []
        if self.kind == "panorama":
            if scope == "full":
                targets = [("shared", None), *[("device-group", name) for name in self.device_groups]]
            elif location == "device-group" and device_group:
                targets = [("device-group", device_group)]
            else:
                targets = [("shared", None)]
            include_network = True
            for loc, group in targets:
                pre = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="pre-rulebase", template=template
                )
                post = self.fetch_inventory(
                    location=loc, device_group=group, rulebase="post-rulebase", template=template
                )
                parts.append(
                    export_from_inventory(
                        pre,
                        kind="panorama",
                        location=loc,
                        device_group=group,
                        template=template,
                        include_network=include_network,
                        extra_rule_inventories=[("pre-rulebase", pre), ("post-rulebase", post)],
                    )
                )
                include_network = False
        else:
            inventory = self.fetch_inventory(vsys=vsys, template=template)
            parts.append(
                export_from_inventory(
                    inventory,
                    kind="firewall",
                    vsys=vsys or "vsys1",
                    multi_vsys=len(self.vsys) > 1,
                )
            )
        return merge_exports(parts)

    def apply_commands(self, commands: list[str]) -> str:
        self._ensure()
        lines = [line for line in self.candidate.splitlines() if line.strip()]
        for command in commands:
            command = command.strip()
            if command.startswith("delete "):
                needle = command[len("delete ") :]
                lines = [line for line in lines if needle not in line]
            elif command.startswith("set "):
                lines = [line for line in lines if not _same_set_key(line, command)]
                lines.append(command)
            else:
                raise RuntimeError(f"Comando no soportado en mock: {command}")
        self.candidate = "\n".join(lines)
        return "\n".join(commands)

    def commit(self, description: str | None = None) -> str:
        self._ensure()
        self.running = self.candidate
        suffix = f" ({description})" if description else ""
        return f"Commit succeeded{suffix}"

    def commit_all(self, device_group: str) -> str:
        self._ensure()
        if self.kind != "panorama":
            raise RuntimeError("commit-all solo está disponible en Panorama")
        return f"Pushed shared policy to device-group {device_group}"

    def _ensure(self) -> None:
        if not self.connected:
            raise RuntimeError("No hay sesión SSH activa")


def _same_set_key(existing: str, incoming: str) -> bool:
    existing_tokens = existing.split()
    incoming_tokens = incoming.split()
    if len(existing_tokens) < 3 or len(incoming_tokens) < 3:
        return existing == incoming
    # Replace previous set for the same object field when the field is scalar-like.
    key_len = min(len(existing_tokens), len(incoming_tokens), 8)
    return existing_tokens[: key_len - 1] == incoming_tokens[: key_len - 1] and existing != incoming


def _filter_panorama(
    inventory: dict[str, Any],
    location: str,
    device_group: str | None,
    rulebase: str,
    template: str | None,
    candidate: str,
) -> dict[str, Any]:
    rb = rulebase if rulebase != "rulebase" else "pre-rulebase"
    raw = []
    for line in candidate.splitlines():
        stripped = line.strip()
        if location == "shared" and stripped.startswith("set shared "):
            if "pre-rulebase" in stripped or "post-rulebase" in stripped:
                if rb in stripped:
                    raw.append(stripped)
            else:
                raw.append(stripped)
        elif location == "device-group" and device_group and f"device-group {device_group} " in stripped:
            if "pre-rulebase" in stripped or "post-rulebase" in stripped:
                if rb in stripped:
                    raw.append(stripped)
            else:
                raw.append(stripped)
        elif template and stripped.startswith(f"set template {template} "):
            raw.append(stripped)
    parsed = parse_set_config("\n".join(raw))
    if not parsed.get("zones"):
        parsed["zones"] = []
    return parsed
