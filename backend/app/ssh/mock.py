from __future__ import annotations

from copy import deepcopy
from typing import Any

from app.parsers.set_config import parse_set_config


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
            self.running = "\n".join([PANORAMA_SHARED, PANORAMA_BRANCH])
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
    ) -> dict[str, Any]:
        self._ensure()
        inventory = parse_set_config(self.candidate)
        if self.kind == "panorama":
            inventory = _filter_panorama(inventory, location, device_group, rulebase)
        inventory["context"] = {
            "vsys": vsys,
            "location": location,
            "device_group": device_group,
            "rulebase": rulebase,
        }
        inventory["system"] = self.system_info
        inventory["kind"] = self.kind
        return inventory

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
) -> dict[str, Any]:
    filtered = deepcopy(inventory)
    rb = rulebase if rulebase != "rulebase" else "pre-rulebase"
    raw = []
    for line in inventory.get("raw", []):
        if location == "shared" and line.startswith("set shared "):
            if "pre-rulebase" in line or "post-rulebase" in line:
                if rb in line:
                    raw.append(line)
            else:
                raw.append(line)
        elif location == "device-group" and device_group and f"device-group {device_group} " in line:
            if "pre-rulebase" in line or "post-rulebase" in line:
                if rb in line:
                    raw.append(line)
            else:
                raw.append(line)
    parsed = parse_set_config("\n".join(raw))
    parsed["zones"] = inventory.get("zones", [])
    return parsed
