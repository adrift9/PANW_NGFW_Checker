from pathlib import Path

from app.file_session import FileConfigSession
from app.parsers.config_file import parse_config_file
from app.parsers.set_config import parse_set_config, parse_templates
from app.ssh.mock import FIREWALL_RUNNING, PANORAMA_TEMPLATE

FIXTURES = Path(__file__).parent / "fixtures"
PSK = "SYNTHETIC-PSK-MARKER"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def session_for(data: bytes, kind=None) -> FileConfigSession:
    return FileConfigSession(parse_config_file(data, kind), "test.xml")


def _assert_no_psk(payload) -> None:
    assert PSK not in repr(payload)


def _assert_firewall_network(inv: dict) -> None:
    trust = inv["zone_details"]["trust"]
    assert trust["type"] == "layer3"
    assert "ethernet1/2" in trust["interfaces"]
    assert trust["user_id"] == "yes"
    assert inv["interfaces"]["ethernet1/1"]["mode"] == "layer3"
    assert "203.0.113.1/24" in inv["interfaces"]["ethernet1/1"]["ip"]
    assert inv["interfaces"]["ethernet1/1"]["comment"] == "WAN"
    assert inv["interfaces"]["ae1"]["kind"] == "aggregate-ethernet"
    assert "ethernet1/4" in inv["interfaces"]["ae1"]["members"]
    assert inv["interfaces"]["ethernet1/2.100"]["tag"] == "100"
    assert "loopback.1" in inv["interfaces"]
    assert "tunnel.1" in inv["interfaces"]
    assert "vlan.10" in inv["interfaces"]
    route = inv["static_routes"]["default/default"]
    assert route["destination"] == "0.0.0.0/0"
    assert route["nexthop"] == "203.0.113.254"
    assert inv["bgp_peers"]["default/PEER-HQ"]["peer_address"] == "198.51.100.1"
    assert inv["bgp_peers"]["default/PEER-HQ"]["remote_as"] == "65001"
    assert inv["bgp_peers"]["default/PEER-HQ"]["local_interface"] == "ethernet1/1"
    assert "ethernet1/2" in inv["ospf_areas"]["default/0.0.0.0"]["interfaces"]
    gateway = inv["ike_gateways"]["GW-HQ"]
    assert gateway["peer_address"] == "198.51.100.1"
    assert gateway["auth_type"] == "pre-shared-key"
    assert gateway["ike_crypto_profile"] == "IKE-AES"
    assert inv["ipsec_tunnels"]["IPSEC-HQ"]["tunnel_interface"] == "tunnel.1"
    assert inv["ipsec_tunnels"]["IPSEC-HQ"]["crypto_profile"] == "IPSEC-AES"
    assert "IKE-AES" in inv["ike_crypto_profiles"]
    assert "sha256" in (inv["ike_crypto_profiles"]["IKE-AES"].get("hash") or [])
    assert "IPSEC-AES" in inv["ipsec_crypto_profiles"]
    assert "sha256" in (inv["ipsec_crypto_profiles"]["IPSEC-AES"].get("authentication") or [])
    assert "MGMT-PING" in inv["interface_mgmt_profiles"]
    assert inv["sdwan_interfaces"]["ethernet1/1"]["link_tag"] == "INET"
    assert inv["sdwan_interface_profiles"]["SDWAN-INET"]["download"] == "100"
    _assert_no_psk(inv)


def test_parse_templates_helper():
    assert parse_templates("Templates\nTPL-Base\nTPL-Branch\n") == ["TPL-Base", "TPL-Branch"]
    assert parse_templates("set template TPL-Branch config network interface") == ["TPL-Branch"]


def test_mock_firewall_and_panorama_network():
    fw = parse_set_config(FIREWALL_RUNNING)
    _assert_firewall_network(fw)
    pano = parse_set_config(PANORAMA_TEMPLATE)
    assert pano["zone_details"]["trust"]["type"] == "layer3"
    assert pano["ike_gateways"]["GW-CPD"]["auth_type"] == "pre-shared-key"
    assert pano["sdwan_interfaces"]["ethernet1/1"]["profile"] == "SDWAN-BB"
    _assert_no_psk(pano)


def test_firewall_xml_network():
    inv = session_for(fixture("firewall.xml")).fetch_inventory()
    _assert_firewall_network(inv)
    assert inv["zone_details"]["trust"]["zone_protection_profile"] == "ZP-Default"
    assert inv["zone_details"]["trust"]["log_setting"] == "default"
    assert inv["interfaces"]["ethernet1/1"]["management_profile"] == "MGMT-PING"
    assert inv["interfaces"]["ethernet1/1"]["mtu"] == "1500"


def test_firewall_set_network():
    inv = session_for(fixture("firewall.set")).fetch_inventory()
    _assert_firewall_network(inv)
    _assert_no_psk(session_for(fixture("firewall.set")).config)


def test_panorama_xml_template_network():
    session = session_for(fixture("panorama.xml"))
    summary = session.connect()
    assert summary["templates"] == ["TPL-Base"]
    inv = session.fetch_inventory(location="shared", rulebase="pre-rulebase", template="TPL-Base")
    assert "NTP-CORP" in inv["addresses"]
    assert inv["interfaces"]["ethernet1/1"]["comment"] == "WAN-Sucursal"
    assert inv["zone_details"]["trust"]["user_id"] == "yes"
    assert inv["ike_gateways"]["GW-CPD"]["auth_type"] == "pre-shared-key"
    assert inv["ipsec_tunnels"]["IPSEC-CPD"]["ike_gateway"] == "GW-CPD"
    assert inv["sdwan_interfaces"]["ethernet1/1"]["link_tag"] == "BB"
    assert "IGNORED-TPL" not in inv["addresses"]
    _assert_no_psk(inv)
    _assert_no_psk(session.config)


def test_panorama_set_template_network():
    session = session_for(fixture("panorama.set"))
    assert session.connect()["templates"] == ["TPL-Base"]
    inv = session.fetch_inventory(location="device-group", device_group="Sucursales", rulebase="pre-rulebase")
    assert "APP-01" in inv["addresses"]
    assert inv["interfaces"]["ethernet1/1"]["ip"] == ["198.51.100.10/24"]
    assert inv["static_routes"]["default/default"]["nexthop"] == "198.51.100.1"
    _assert_no_psk(inv)


def test_api_file_and_ssh_network(client):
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
    inv = client.get("/api/inventory").json()
    _assert_firewall_network(inv)
    _assert_no_psk(inv)

    client.post(
        "/api/session/upload",
        content=fixture("panorama.xml"),
        headers={
            "Content-Type": "application/octet-stream",
            "X-Config-Filename": "pano.xml",
            "X-Config-Kind": "auto",
        },
    )
    pano = client.get("/api/inventory?location=shared&rulebase=pre-rulebase&template=TPL-Base").json()
    assert pano["context"]["template"] == "TPL-Base"
    assert "ethernet1/1" in pano["interfaces"]
    _assert_no_psk(pano)
    assert client.get("/api/inventory?location=shared&template=NOPE").status_code == 400

    client.post("/api/session/connect", json={"host": "fw-lab", "username": "admin", "password": "x"})
    ssh_fw = client.get("/api/inventory").json()
    _assert_firewall_network(ssh_fw)
    _assert_no_psk(ssh_fw)

    connected = client.post(
        "/api/session/connect",
        json={"host": "panorama-lab", "username": "admin", "password": "x", "kind": "panorama"},
    )
    assert connected.json()["templates"] == ["TPL-Branch"]
    ssh_pano = client.get(
        "/api/inventory?location=device-group&device_group=Branch&rulebase=pre-rulebase&template=TPL-Branch"
    ).json()
    assert "APP-01" in ssh_pano["addresses"]
    assert ssh_pano["ike_gateways"]["GW-CPD"]["auth_type"] == "pre-shared-key"
    assert ssh_pano["interfaces"]["ethernet1/1"]["comment"] == "WAN-Sucursal"
    _assert_no_psk(ssh_pano)
