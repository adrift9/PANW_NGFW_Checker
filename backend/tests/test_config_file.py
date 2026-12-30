import logging
from pathlib import Path

import pytest

from app import db
from app.config import settings
from app.file_session import FileConfigSession
from app.parsers.config_file import ConfigFileError, parse_config_file
from app.state import runtime

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def upload(client, data: bytes, filename: str = "running-config.xml", kind: str = "auto"):
    return client.post(
        "/api/session/upload",
        content=data,
        headers={
            "Content-Type": "application/octet-stream",
            "X-Config-Filename": filename,
            "X-Config-Kind": kind,
        },
    )


def preview(client, context=None, **overrides):
    body = {
        "action": "create",
        "object_kind": "address",
        "name": "NEW-01",
        "context": context or {"device_kind": "firewall"},
        "payload": {"type": "ip-netmask", "value": "10.0.0.99/32"},
        **overrides,
    }
    return client.post("/api/changes/preview", json=body)


def session_for(data: bytes, kind=None) -> FileConfigSession:
    return FileConfigSession(parse_config_file(data, kind), "test.xml")


def test_firewall_xml_inventory():
    session = session_for(fixture("firewall.xml"))
    summary = session.connect()
    assert summary["kind"] == "firewall"
    assert summary["format"] == "xml"
    assert summary["system"] == {"hostname": "fw-sintetico", "ip-address": "192.0.2.1", "sw-version": "11.1.2"}
    assert summary["vsys"] == ["vsys1"] and summary["multi_vsys"] is False
    assert summary["totals"]["security_rules"] == 3

    inv = session.fetch_inventory()
    assert inv["addresses"]["WEB-01"] == {
        "name": "WEB-01", "type": "ip-netmask", "value": "10.0.0.10/32",
        "description": 'Servidor web "principal" & backup', "tag": ["prod"],
    }
    assert inv["addresses"]["CLIENTES"]["type"] == "ip-range"
    assert inv["addresses"]["UPDATES"]["value"] == "updates.example.com"
    assert inv["address_groups"]["GRP-WEB"]["static"] == ["WEB-01", "WEB-02"]
    assert inv["address_groups"]["GRP-PROD"]["dynamic"] == ["filter", "'prod'"]
    assert inv["services"]["SVC-8443"]["port"] == "8443"
    assert inv["services"]["SVC-DNS"]["protocol"] == "udp"
    assert inv["service_groups"]["SG-APP"]["members"] == ["SVC-8443", "SVC-DNS"]
    assert list(inv["security_rules"]) == ["Allow-Web", "Allow-Updates", "Deny-All"]
    rule = inv["security_rules"]["Allow-Web"]
    assert rule["application"] == ["ssl", "web-browsing"]
    assert rule["action"] == "allow" and rule["rulebase"] == "rulebase"
    assert inv["security_rules"]["Allow-Updates"]["disabled"] == "yes"
    assert inv["nat_rules"]["SNAT-Internet"]["source-translation"] == (
        "dynamic-ip-and-port interface-address interface ethernet1/1"
    )
    assert inv["nat_rules"]["SNAT-Internet"]["service"] == ["any"]
    assert inv["nat_rules"]["DNAT-Web"]["destination-translation"] == "translated-address WEB-01 translated-port 8443"
    assert inv["zones"] == ["dmz", "trust", "untrust"]
    assert "SYNTHETIC-HASH-MARKER" not in repr(session.config)


def test_panorama_xml_scopes():
    session = session_for(fixture("panorama.xml"))
    summary = session.connect()
    assert summary["kind"] == "panorama"
    assert summary["device_groups"] == ["Sucursales", "CPD Norte"]
    assert summary["vsys"] == []

    shared = session.fetch_inventory(location="shared", rulebase="pre-rulebase")
    assert list(shared["addresses"]) == ["NTP-CORP"]
    assert list(shared["security_rules"]) == ["Shared-NTP"]
    post = session.fetch_inventory(location="shared", rulebase="post-rulebase")
    assert list(post["security_rules"]) == ["Shared-Deny"]
    assert "NTP-CORP" in post["addresses"]

    dg = session.fetch_inventory(location="device-group", device_group="Sucursales", rulebase="pre-rulebase")
    assert list(dg["addresses"]) == ["APP-01"]
    assert dg["security_rules"]["Allow-App"]["rulebase"] == "pre-rulebase"
    assert dg["nat_rules"]["NAT-Sucursal"]["source-translation"] == "dynamic-ip-and-port translated-address 198.51.100.5"
    dg_post = session.fetch_inventory(location="device-group", device_group="Sucursales", rulebase="post-rulebase")
    assert list(dg_post["security_rules"]) == ["Deny-Sucursal"]
    assert dg_post["nat_rules"] == {}
    assert "IGNORED-TPL" not in repr(session.config)
    assert summary["templates"] == ["TPL-Base"]
    assert "SYNTHETIC-PSK-MARKER" not in repr(session.config)


def test_multi_vsys_and_api_wrapper():
    xml = b"""<response status="success"><result><config version="10.2.0">
      <shared><address><entry name="S"><ip-netmask>10.9.9.9</ip-netmask></entry></address></shared>
      <devices><entry name="localhost.localdomain"><vsys>
        <entry name="vsys1"><address><entry name="A"><ip-netmask>10.0.0.1</ip-netmask></entry></address></entry>
        <entry name="vsys2"><address><entry name="B"><ip-netmask>10.0.0.2</ip-netmask></entry></address></entry>
      </vsys></entry></devices></config></result></response>"""
    session = session_for(xml)
    assert session.connect()["multi_vsys"] is True
    assert list(session.fetch_inventory(vsys="vsys2")["addresses"]) == ["B"]
    assert "shared" in session.connect()["notices"][0]


def test_set_format():
    fw = session_for(fixture("firewall.set"))
    assert fw.connect()["format"] == "set"
    assert fw.connect()["system"]["hostname"] == "fw-set"
    inv = fw.fetch_inventory()
    assert inv["addresses"]["WEB-01"]["description"] == "Servidor web"
    assert inv["address_groups"]["GRP-WEB"]["static"] == ["WEB-01", "WEB-02"]
    assert inv["services"]["SVC-8443"]["port"] == "8443"
    assert inv["nat_rules"]["DNAT-Web"]["destination-translation"] == "translated-address WEB-01 translated-port 8443"
    assert "SYNTHETIC-HASH-MARKER" not in repr(fw.config)

    pano = session_for(fixture("panorama.set"))
    assert pano.connect()["device_groups"] == ["Sucursales", "CPD Norte"]
    shared = pano.fetch_inventory(location="shared", rulebase="post-rulebase")
    assert "NTP-CORP" in shared["addresses"] and "Shared-Deny" in shared["security_rules"]
    cpd = pano.fetch_inventory(location="device-group", device_group="CPD Norte", rulebase="post-rulebase")
    assert "NAT-CPD" in cpd["nat_rules"]


def test_kind_detection_override():
    ambiguous = b'<config><shared><address><entry name="A"><ip-netmask>10.0.0.1</ip-netmask></entry></address></shared></config>'
    with pytest.raises(ConfigFileError, match="Elige el tipo"):
        parse_config_file(ambiguous)
    assert parse_config_file(ambiguous, "panorama").kind == "panorama"
    with pytest.raises(ConfigFileError, match="parece de un firewall"):
        parse_config_file(fixture("firewall.xml"), "panorama")


XXE = b'<?xml version="1.0"?><!DOCTYPE config [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><config><shared>&xxe;</shared></config>'
BOMB = b'<?xml version="1.0"?><!DOCTYPE config [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><config>&b;</config>'


@pytest.mark.parametrize(
    "data, message",
    [
        (b"", "vacío"),
        (b"   \n", "vacío"),
        (b"<config><devices></config>", "línea 1"),
        (b"<html><body/></html>", "<config>"),
        (b"<config><foo/></config>", "no parece"),
        (b"esto no es una configuracion", "No se reconoce el formato"),
        (b"set system host-name junos", "No se reconoce el formato"),
        (b"config {\n  devices {\n  }\n}", "llaves"),
        (b"\x1f\x8b\x08\x00", "comprimido"),
        (b"\x89PNG\r\n\x1a\n\xff", "No se reconoce"),
        (XXE, "DOCTYPE"),
        (BOMB, "DOCTYPE"),
        (XXE.decode().replace('version="1.0"', 'version="1.0" encoding="UTF-16"').encode("utf-16"), "DOCTYPE"),
        (b'<!DOCTYPE config SYSTEM "http://127.0.0.1/x.dtd"><config/>', "DOCTYPE"),
        (b"<config>" + b"<a>" * 200 + b"</a>" * 200 + b"</config>", "niveles"),
        (b'<?xml version="1.0" encoding="nope"?><config/>', "codificación"),
    ],
)
def test_invalid_files(data, message):
    with pytest.raises(ConfigFileError, match=message):
        parse_config_file(data)


def test_upload_inventory_and_preview(client):
    response = upload(client, fixture("firewall.xml"), "C%3A%5Ctmp%5Cfw%20uno.xml")
    assert response.status_code == 200
    assert response.json()["filename"] == "fw uno.xml"
    assert response.json()["read_only"] is True

    status = client.get("/api/session/status").json()
    assert status["connected"] is True and status["source"] == "file"
    assert "WEB-01" in client.get("/api/inventory").json()["addresses"]

    job = preview(
        client, object_kind="security-rule", name="R1",
        payload={"source": ["WEB-01"], "destination": ["MISSING"]},
    ).json()
    assert "set rulebase security rules R1 source WEB-01" in job["commands"]
    assert job["warnings"] == ["destination 'MISSING' no aparece en los objetos leídos"]
    assert job["status"] == "offline"

    assert client.get("/api/history").json()[0]["object_name"] == "R1"
    assert db.list_jobs() == []

    client.post("/api/session/disconnect")
    assert client.get("/api/inventory").status_code == 409
    assert client.get("/api/history").json() == []


def test_panorama_preview_uses_file_context(client):
    upload(client, fixture("panorama.xml"))
    context = {"device_kind": "firewall", "location": "device-group", "device_group": "CPD Norte", "rulebase": "post-rulebase"}
    job = preview(client, context, action="delete", object_kind="security-rule", name="R1").json()
    assert job["commands"] == ['delete device-group "CPD Norte" post-rulebase security rules R1']
    assert preview(client, {**context, "device_group": "Nope"}).status_code == 400
    assert client.get("/api/inventory?location=device-group&device_group=Nope").status_code == 400


def test_write_operations_blocked_in_file_mode(client):
    client.post("/api/session/connect", json={"host": "pano", "username": "admin", "password": "x", "kind": "panorama"})
    ssh_job = preview(client, {"device_kind": "panorama", "location": "shared"}).json()

    upload(client, fixture("panorama.xml"))
    file_job = preview(client, {"device_kind": "panorama", "location": "shared"}).json()
    for job_id in (file_job["id"], ssh_job["id"]):
        for step in ("apply", "commit", "push"):
            response = client.post(f"/api/changes/{job_id}/{step}", json={"confirm": True, "device_group": "Sucursales"})
            assert response.status_code == 403
    assert db.get_job(ssh_job["id"])["status"] == "preview"

    session = runtime.device_session
    for call in (lambda: session.apply_commands([]), session.commit, lambda: session.commit_all("x")):
        with pytest.raises(RuntimeError):
            call()

    # A file-mode preview can't be applied after switching back to SSH.
    client.post("/api/session/connect", json={"host": "fw", "username": "admin", "password": "x"})
    assert client.post(f"/api/changes/{file_job['id']}/apply", json={"confirm": True}).status_code == 403
    assert "WEB-01" in client.get("/api/inventory").json()["addresses"]


def test_upload_limits_and_errors(client, monkeypatch, caplog):
    upload(client, fixture("firewall.xml"))
    caplog.set_level(logging.DEBUG)
    bad = upload(client, b"<config><LEAKMARKER></config>")
    assert bad.status_code == 400 and "LEAKMARKER" not in bad.text
    assert "LEAKMARKER" not in caplog.text
    # A failed upload keeps the previously loaded configuration.
    assert client.get("/api/session/status").json()["source"] == "file"

    assert client.post("/api/session/upload", content=b"x", headers={"Content-Type": "text/plain"}).status_code == 415

    monkeypatch.setattr(settings, "max_config_upload_mb", 1)
    big = b"a" * (1024 * 1024 + 1)
    assert upload(client, big).status_code == 413
    streamed = client.post(
        "/api/session/upload",
        content=iter([big[:600_000], big[600_000:]]),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert streamed.status_code == 413


def test_upload_requires_login(client, monkeypatch):
    monkeypatch.setattr(settings, "app_password", "secret")
    assert upload(client, fixture("firewall.xml")).status_code == 401
