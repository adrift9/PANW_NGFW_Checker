from pathlib import Path

from app.cli.export import PLACEHOLDER_KEY, export_from_inventory, export_from_show
from app.file_session import FileConfigSession
from app.parsers.config_file import parse_config_file
from app.parsers.set_config import parse_set_config, require_system_identity
from app.ssh.mock import FIREWALL_RUNNING, MockPanosSession

FIXTURES = Path(__file__).parent / "fixtures"
PSK = "SYNTHETIC-PSK-MARKER"
HASH = "SYNTHETIC-HASH-MARKER"

MULTI_VSYS_XML = b"""<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system><hostname>fw-multi</hostname></system>
        <setting><management><multi-vsys>yes</multi-vsys></management></setting>
      </deviceconfig>
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1"><layer3><ip><entry name="203.0.113.1/24"/></ip></layer3></entry>
          </ethernet>
        </interface>
      </network>
      <vsys>
        <entry name="vsys1">
          <address><entry name="A-ONE"><ip-netmask>10.0.0.1/32</ip-netmask></entry></address>
          <zone><entry name="trust"><network><layer3><member>ethernet1/2</member></layer3></network></entry></zone>
          <rulebase><security><rules>
            <entry name="Allow-One">
              <from><member>trust</member></from><to><member>untrust</member></to>
              <source><member>any</member></source><destination><member>any</member></destination>
              <application><member>any</member></application><service><member>any</member></service>
              <action>allow</action>
            </entry>
          </rules></security></rulebase>
        </entry>
        <entry name="vsys2">
          <address><entry name="A-TWO"><ip-netmask>10.0.0.2/32</ip-netmask></entry></address>
          <zone><entry name="dmz"><network><layer3><member>ethernet1/3</member></layer3></network></entry></zone>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
"""


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def session_for(data: bytes, kind=None) -> FileConfigSession:
    return FileConfigSession(parse_config_file(data, kind), "test.xml")


def _index(commands: list[str], needle: str) -> int:
    for index, command in enumerate(commands):
        if needle in command:
            return index
    raise AssertionError(f"No aparece {needle!r} en el export")


def _assert_order(commands: list[str]) -> None:
    address = _index(commands, " address ")
    group = _index(commands, " address-group ")
    service = _index(commands, " service ")
    profiles = _index(commands, " network profiles ")
    interface = _index(commands, " network interface ")
    zone = _index(commands, " zone ")
    router = _index(commands, " network virtual-router ")
    ike = _index(commands, " network ike gateway ")
    ipsec = _index(commands, " network tunnel ipsec ")
    security = _index(commands, " security rules ")
    nat = _index(commands, " nat rules ")
    assert address < group < service < profiles < interface < zone < router < ike < ipsec < security < nat
    sdwan = [i for i, command in enumerate(commands) if "sdwan-link-settings" in command]
    if sdwan:
        assert ipsec < sdwan[0] < security


def _assert_no_secrets(payload) -> None:
    text = payload["text"] if isinstance(payload, dict) else "\n".join(payload)
    blob = repr(payload)
    assert PSK not in text and PSK not in blob
    assert HASH not in text and HASH not in blob
    assert "phash" not in text.lower()
    assert "SYNTHETIC" not in text


def test_file_firewall_export_order_and_secrets():
    session = session_for(fixture("firewall.xml"))
    session.connect()
    exported = session.export_set(scope="context")
    commands = exported["commands"]
    _assert_order(commands)
    _assert_no_secrets(exported)
    assert any(command.startswith("# PENDIENTE:") and PLACEHOLDER_KEY in command for command in commands)
    assert any("PENDIENTE" in warning or "precompartida" in warning for warning in exported["warnings"])
    assert any("WEB-01" in command and "Servidor web" in command for command in commands)
    assert exported["method"] == "inventory"
    assert exported["source"] == "file"
    # Single-vsys firewall: no vsys prefix.
    assert not any(command.startswith("set vsys ") for command in commands)


def test_file_panorama_prefixes_and_full_export():
    session = session_for(fixture("panorama.xml"))
    session.connect()
    context = session.export_set(
        scope="context", location="device-group", device_group="Sucursales", rulebase="pre-rulebase", template="TPL-Base"
    )
    commands = context["commands"]
    _assert_no_secrets(context)
    assert any(command.startswith("set device-group Sucursales address APP-01") for command in commands)
    assert any("device-group Sucursales pre-rulebase security rules Allow-App" in command for command in commands)
    assert any("device-group Sucursales post-rulebase security rules Deny-Sucursal" in command for command in commands)
    assert any(command.startswith("set template TPL-Base config network interface") for command in commands)
    assert any("template TPL-Base config vsys vsys1 zone trust" in command for command in commands)
    assert any(command.startswith("# PENDIENTE:") for command in commands)
    assert "IGNORED-TPL" not in context["text"]

    full = session.export_set(scope="full", location="shared", rulebase="pre-rulebase", template="TPL-Base")
    text = full["text"]
    _assert_no_secrets(full)
    assert "set shared address NTP-CORP" in text
    assert "set shared pre-rulebase security rules Shared-NTP" in text
    assert "set shared post-rulebase security rules Shared-Deny" in text
    assert 'set device-group "CPD Norte" address DB-01' in text or "set device-group CPD Norte address DB-01" in text
    assert "set device-group Sucursales address APP-01" in text
    assert "set template TPL-Base config" in text


def test_file_multi_vsys_prefixes():
    session = session_for(MULTI_VSYS_XML)
    summary = session.connect()
    assert summary["multi_vsys"] is True
    context = session.export_set(scope="context", vsys="vsys2")
    assert any(command.startswith("set vsys vsys2 address A-TWO") for command in context["commands"])
    assert not any("A-ONE" in command for command in context["commands"])
    full = session.export_set(scope="full")
    assert any(command.startswith("set vsys vsys1 address A-ONE") for command in full["commands"])
    assert any(command.startswith("set vsys vsys2 address A-TWO") for command in full["commands"])
    assert any(command.startswith("set vsys vsys1 zone trust") for command in full["commands"])
    # Network stays device-level.
    assert any(command.startswith("set network interface ethernet ethernet1/1") for command in full["commands"])


def test_ssh_mock_export_strips_psk_and_keeps_order():
    session = MockPanosSession(host="fw-lab", username="admin", password="x")
    summary = session.connect()
    assert summary["mock"] is True
    exported = session.export_set(scope="context")
    commands = exported["commands"]
    _assert_order(commands)
    _assert_no_secrets(exported)
    assert exported["method"] == "inventory"
    assert exported["source"] == "ssh"
    assert any(command.startswith("# PENDIENTE:") and "GW-HQ" in command for command in commands)
    assert any("Allow-DNS" in command for command in commands)
    assert any("Outbound-NAT" in command for command in commands)

    pano = MockPanosSession(host="panorama-lab", username="admin", password="x", kind="panorama")
    pano.connect()
    exported_pano = pano.export_set(
        scope="full", location="device-group", device_group="Branch", rulebase="pre-rulebase", template="TPL-Branch"
    )
    _assert_no_secrets(exported_pano)
    text = exported_pano["text"]
    assert "set shared address NTP-01" in text
    assert "set device-group Branch address APP-01" in text
    assert "set template TPL-Branch config" in text
    assert any(command.startswith("# PENDIENTE:") for command in exported_pano["commands"])


def test_show_sanitizer_drops_hash_and_community():
    raw = "\n".join(
        [
            "set mgt-config users admin phash SYNTHETIC-HASH-MARKER",
            "set deviceconfig system snmp-setting access-setting version v2c snmp-community-string public",
            "set network snmp-setting community SECRET-COMM",
            "set address WEB-01 ip-netmask 10.0.0.10/32",
            FIREWALL_RUNNING,
        ]
    )
    commands, warnings = export_from_show(raw)
    text = "\n".join(commands)
    assert HASH not in text
    assert "SECRET-COMM" not in text
    assert PSK not in text
    assert any("WEB-01" in command for command in commands)
    assert warnings


def test_require_system_identity():
    info = require_system_identity("hostname: pa-lab\nmodel: PA-VM\n")
    assert info["hostname"] == "pa-lab"
    try:
        require_system_identity("model: PA-VM\n")
        raise AssertionError("debía fallar sin hostname")
    except RuntimeError as exc:
        assert "hostname" in str(exc)
    try:
        require_system_identity("Unknown command: show system info")
        raise AssertionError("debía fallar si el equipo rechaza el comando")
    except RuntimeError as exc:
        assert "rechazó" in str(exc)


def test_api_export_and_mock_flag(client):
    uploaded = client.post(
        "/api/session/upload",
        content=fixture("firewall.xml"),
        headers={
            "Content-Type": "application/octet-stream",
            "X-Config-Filename": "fw.xml",
            "X-Config-Kind": "auto",
        },
    )
    assert uploaded.status_code == 200
    exported = client.get("/api/export/set?scope=context")
    assert exported.status_code == 200
    body = exported.json()
    _assert_order(body["commands"])
    _assert_no_secrets(body)
    assert body["source"] == "file"

    created = client.post(
        "/api/devices",
        json={"name": "Lab FW", "host": "192.0.2.10", "username": "admin", "kind": "firewall"},
    ).json()
    connected = client.post("/api/session/connect", json={"device_id": created["id"], "password": "lab"})
    assert connected.status_code == 200
    data = connected.json()
    assert data["mock"] is True
    assert data["system"]["hostname"] == "pa-lab"
    assert data["system"]["model"] == "PA-VM"
    assert data["system"]["serial"] == "FWMOCK01"
    assert data["system"]["sw-version"] == "11.1.0"

    ssh_export = client.get("/api/export/set?scope=full")
    assert ssh_export.status_code == 200
    ssh_body = ssh_export.json()
    _assert_no_secrets(ssh_body)
    _assert_order(ssh_body["commands"])
    assert ssh_body["source"] == "ssh"

    missing = client.get("/api/export/set?scope=other")
    assert missing.status_code == 400


def test_inventory_regeneration_quotes_names():
    inventory = parse_set_config('set address "WEB 01" ip-netmask 10.0.0.10/32\nset address "WEB 01" description "Servidor web"')
    commands, _ = export_from_inventory(inventory, kind="firewall")
    assert any('address "WEB 01"' in command for command in commands)
    assert any('description "Servidor web"' in command for command in commands)
