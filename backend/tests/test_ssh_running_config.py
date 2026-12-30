from pathlib import Path

from app.parsers.config_file import parse_config_file
from app.ssh.live import LivePanosSession
from app.ssh.mock import FIREWALL_RUNNING, PANORAMA_BRANCH, PANORAMA_SHARED, PANORAMA_TEMPLATE, MockPanosSession
from app.ssh.running_config import extract_running_payload, import_running_config

FIXTURES = Path(__file__).parent / "fixtures"
PSK = "SYNTHETIC-PSK-MARKER"
HASH = "SYNTHETIC-HASH-MARKER"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_cli_set_running_config_parses_like_a_file():
    raw = "\n".join(
        [
            "admin@pa-lab> show config running",
            "set mgt-config users admin phash SYNTHETIC-HASH-MARKER",
            FIREWALL_RUNNING,
            "admin@pa-lab>",
        ]
    )
    payload = extract_running_payload(raw)
    assert payload.startswith("set ")
    assert "show config running" not in payload
    imported = import_running_config(raw, kind_hint="firewall", system={"hostname": "pa-lab"})
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert "Allow-DNS" in inventory["security_rules"]
    assert inventory["interfaces"]["ethernet1/1"]["comment"] == "WAN"
    assert inventory["ike_gateways"]["GW-HQ"]["auth_type"] == "pre-shared-key"
    blob = repr(inventory)
    assert PSK not in blob
    assert HASH not in blob
    exported = imported.export_set(scope="full")
    assert PSK not in exported["text"]
    assert HASH not in exported["text"]


def test_cli_xml_running_config_parses_like_a_file():
    xml = fixture("firewall.xml").decode()
    raw = f"admin@pa-lab> show config running\n{xml}\nadmin@pa-lab>"
    imported = import_running_config(raw, kind_hint="firewall")
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert PSK not in repr(inventory)
    assert HASH not in repr(inventory)


def test_brace_running_config_is_rejected():
    raw = "admin@pa-lab> show config running\nconfig {\n  devices {\n    localhost.localdomain {\n    }\n  }\n}\n"
    try:
        import_running_config(raw, kind_hint="firewall")
        raise AssertionError("el formato de llaves no debería importarse")
    except RuntimeError as exc:
        assert "llaves" in str(exc) or "running-config" in str(exc)


def test_mock_ssh_imports_running_config_inventory(client):
    connected = client.post(
        "/api/session/connect",
        json={"host": "fw-lab", "username": "admin", "password": "x"},
    )
    assert connected.status_code == 200
    body = connected.json()
    assert body["imported"] is True
    assert body["config_source"] == "running-config"

    inventory = client.get("/api/inventory")
    assert inventory.status_code == 200
    data = inventory.json()
    assert data["source"] == "ssh"
    assert data["config_source"] == "running-config"
    assert "WEB-01" in data["addresses"]
    assert "DNS-01" in data["addresses"]
    assert "Allow-DNS" in data["security_rules"]
    assert "Outbound-NAT" in data["nat_rules"]
    assert data["interfaces"]["ethernet1/1"]["comment"] == "WAN"
    assert data["ike_gateways"]["GW-HQ"]["auth_type"] == "pre-shared-key"
    assert PSK not in inventory.text
    assert HASH not in inventory.text

    exported = client.get("/api/export/set?scope=full")
    assert exported.status_code == 200
    assert PSK not in exported.text
    assert "WEB-01" in exported.json()["text"]


def test_mock_panorama_running_config_contexts(client):
    connected = client.post(
        "/api/session/connect",
        json={"host": "panorama-lab", "username": "admin", "password": "x", "kind": "panorama"},
    )
    assert connected.status_code == 200
    assert "Branch" in connected.json()["device_groups"]
    inventory = client.get(
        "/api/inventory?location=device-group&device_group=Branch&rulebase=pre-rulebase&template=TPL-Branch"
    )
    assert inventory.status_code == 200
    data = inventory.json()
    assert "APP-01" in data["addresses"]
    assert data["interfaces"]["ethernet1/1"]["comment"] == "WAN-Sucursal"
    assert PSK not in inventory.text


def test_running_config_read_failure_returns_error(client, monkeypatch):
    def boom(self):
        raise RuntimeError("No se pudo leer la running-config del equipo.")

    monkeypatch.setattr(MockPanosSession, "read_running_config", boom)
    failed = client.post(
        "/api/session/connect",
        json={"host": "fw-lab", "username": "admin", "password": "x"},
    )
    assert failed.status_code == 400
    assert "running-config" in failed.json()["detail"]
    assert client.get("/api/inventory").status_code == 409


def test_inventory_refresh_failure_returns_error(client, monkeypatch):
    connected = client.post(
        "/api/session/connect",
        json={"host": "fw-lab", "username": "admin", "password": "x"},
    )
    assert connected.status_code == 200

    def boom(self):
        raise RuntimeError("No se pudo leer la running-config del equipo.")

    monkeypatch.setattr(MockPanosSession, "read_running_config", boom)
    failed = client.get("/api/inventory")
    assert failed.status_code == 400
    assert "running-config" in failed.json()["detail"]


def test_inventory_follows_running_config_after_commit(client):
    client.post("/api/session/connect", json={"host": "fw-lab", "username": "admin", "password": "x"})
    preview = client.post(
        "/api/changes/preview",
        json={
            "action": "create",
            "object_kind": "address",
            "name": "WEB-99",
            "context": {"device_kind": "firewall", "location": "local", "rulebase": "rulebase"},
            "payload": {"type": "ip-netmask", "value": "10.10.10.99/32"},
        },
    )
    job_id = preview.json()["id"]
    client.post(f"/api/changes/{job_id}/apply", json={"confirm": True})
    before = client.get("/api/inventory").json()
    assert "WEB-99" not in before["addresses"]

    client.post(f"/api/changes/{job_id}/commit", json={"confirm": True})
    after = client.get("/api/inventory").json()
    assert "WEB-99" in after["addresses"]
    assert PSK not in repr(after)


def test_live_session_reads_show_config_running_xml():
    xml = fixture("firewall.xml").decode()

    class FakeConn:
        def __init__(self) -> None:
            self.commands: list[str] = []

        def send_command(self, command, **_kwargs):
            self.commands.append(command)
            if command == "show config running":
                return f"admin@pa-lab> show config running\n{xml}\n"
            if command == "show system info":
                return "hostname: pa-lab\nmodel: PA-VM\nserial: FWMOCK01\nsw-version: 11.1.0\n"
            if command == "show vsys":
                return "vsys1\n"
            return ""

        def check_config_mode(self):
            return False

        def config_mode(self):
            return ""

        def exit_config_mode(self):
            return ""

        def disconnect(self):
            return None

    session = LivePanosSession(host="192.0.2.10", username="admin", password="x")
    fake = FakeConn()
    session._conn = fake
    session._prepare()
    session.system_info = {"hostname": "pa-lab", "model": "PA-VM", "serial": "FWMOCK01", "sw-version": "11.1.0"}
    session.kind = "firewall"
    session.vsys = ["vsys1"]
    session.refresh_running_config()
    inventory = session.fetch_inventory()
    assert "show config running" in fake.commands
    assert "WEB-01" in inventory["addresses"]
    assert inventory["config_source"] == "running-config"
    assert PSK not in repr(inventory)


def test_live_session_retries_xml_when_running_config_is_braces():
    xml = fixture("firewall.xml").decode()

    class FakeConn:
        def __init__(self) -> None:
            self.format = "set"
            self.commands: list[str] = []

        def send_command(self, command, **_kwargs):
            self.commands.append(command)
            if command == "set cli config-output-format xml":
                self.format = "xml"
                return ""
            if command == "set cli config-output-format set":
                self.format = "set"
                return ""
            if command == "show config running":
                if self.format == "xml":
                    return xml
                return "config {\n  devices {\n  }\n}\n"
            return ""

        def check_config_mode(self):
            return False

        def disconnect(self):
            return None

    session = LivePanosSession(host="192.0.2.10", username="admin", password="x")
    session._conn = FakeConn()
    session.kind = "firewall"
    session.system_info = {"hostname": "pa-lab"}
    text = session.read_running_config()
    assert "<config" in text
    parsed = parse_config_file(extract_running_payload(text).encode(), "firewall")
    assert "WEB-01" in parsed.scopes["vsys1"][""]["addresses"]


def test_panorama_set_dump_import():
    raw = "\n".join(
        [
            "admin@panorama-lab> show config running",
            PANORAMA_SHARED,
            PANORAMA_BRANCH,
            PANORAMA_TEMPLATE,
        ]
    )
    imported = import_running_config(raw, kind_hint="panorama")
    inventory = imported.fetch_inventory(
        location="device-group", device_group="Branch", rulebase="pre-rulebase", template="TPL-Branch"
    )
    assert "APP-01" in inventory["addresses"]
    assert PSK not in repr(inventory)
