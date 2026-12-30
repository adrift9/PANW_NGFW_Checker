from pathlib import Path

from app.file_session import FileConfigSession
from app.inventory_draft import DraftError, InventoryDraft, apply_edit, prepare_export_inventory
from app.parsers.config_file import parse_config_file

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def session_for(data: bytes, kind=None) -> FileConfigSession:
    session = FileConfigSession(parse_config_file(data, kind), "test.xml")
    session.connect()
    return session


def inventory_of(session: FileConfigSession) -> dict:
    return session.fetch_inventory()


def test_rename_zone_cascades_to_rules_and_nat():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    result = apply_edit(inventory, {"kind": "zone", "name": "trust", "new_name": "trust-lan"})
    data = result["inventory"]
    assert "trust-lan" in data["zone_details"]
    assert "trust" not in data["zone_details"]
    assert data["security_rules"]["Allow-Updates"]["from"] == ["trust-lan"]
    assert data["nat_rules"]["SNAT-Internet"]["from"] == ["trust-lan"]
    assert data["interfaces"]["ethernet1/2"]["zone"] == "trust-lan"


def test_rename_interface_cascades_network_nat_and_subinterfaces():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    apply_edit(inventory, {"kind": "interface", "name": "ethernet1/1", "new_name": "ethernet1/9"})
    assert "ethernet1/9" in inventory["interfaces"]
    assert "ethernet1/1" not in inventory["interfaces"]
    assert "ethernet1/9" in inventory["zone_details"]["untrust"]["interfaces"]
    assert "ethernet1/9" in inventory["virtual_routers"]["default"]["interfaces"]
    assert inventory["static_routes"]["default/default"]["interface"] == "ethernet1/9" or any(
        route.get("interface") == "ethernet1/9" for route in inventory["static_routes"].values()
    )
    assert inventory["ike_gateways"]["GW-HQ"]["local_interface"] == "ethernet1/9"
    assert "ethernet1/9" in inventory["nat_rules"]["SNAT-Internet"]["source-translation"]
    assert inventory["sdwan_interfaces"]["ethernet1/9"]["name"] == "ethernet1/9"

    apply_edit(inventory, {"kind": "interface", "name": "ethernet1/2", "new_name": "ethernet1/8"})
    assert "ethernet1/8.100" in inventory["interfaces"]
    assert inventory["interfaces"]["ethernet1/8.100"]["parent"] == "ethernet1/8"
    assert "ethernet1/2.100" not in inventory["interfaces"]


def test_duplicate_rename_is_rejected():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    try:
        apply_edit(inventory, {"kind": "zone", "name": "trust", "new_name": "untrust"})
        raise AssertionError("debía rechazar el nombre duplicado")
    except DraftError as exc:
        assert "Ya existe" in str(exc)
        assert "untrust" in str(exc)
    try:
        apply_edit(inventory, {"kind": "address", "name": "WEB-01", "new_name": "WEB-02"})
        raise AssertionError("debía rechazar el objeto duplicado")
    except DraftError as exc:
        assert "WEB-02" in str(exc)
    try:
        apply_edit(inventory, {"kind": "interface", "name": "ethernet1/1", "new_name": "ethernet1/2"})
        raise AssertionError("debía rechazar la interfaz duplicada")
    except DraftError as exc:
        assert "ethernet1/2" in str(exc)


def test_edit_address_value_group_members_and_zone_interfaces():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    apply_edit(inventory, {"kind": "address", "name": "WEB-01", "value": "10.0.0.99/32"})
    assert inventory["addresses"]["WEB-01"]["value"] == "10.0.0.99/32"
    apply_edit(inventory, {"kind": "address-group", "name": "GRP-WEB", "members": ["WEB-01"]})
    assert inventory["address_groups"]["GRP-WEB"]["static"] == ["WEB-01"]
    apply_edit(inventory, {"kind": "service-group", "name": "SG-APP", "members": ["SVC-DNS"]})
    assert inventory["service_groups"]["SG-APP"]["members"] == ["SVC-DNS"]
    apply_edit(inventory, {"kind": "zone", "name": "dmz", "interfaces": ["ethernet1/3", "ethernet1/2.100"]})
    assert inventory["zone_details"]["dmz"]["interfaces"] == ["ethernet1/3", "ethernet1/2.100"]
    apply_edit(inventory, {"kind": "address", "name": "WEB-01", "new_name": "WEB-APP"})
    assert "WEB-APP" in inventory["addresses"]
    assert "WEB-APP" in inventory["address_groups"]["GRP-WEB"]["static"]
    assert "WEB-APP" in inventory["nat_rules"]["DNAT-Web"]["destination-translation"]
    apply_edit(inventory, {"kind": "service", "name": "SVC-DNS", "new_name": "SVC-DNS-NEW"})
    assert "SVC-DNS-NEW" in inventory["service_groups"]["SG-APP"]["members"]
    assert inventory["security_rules"]["Allow-Updates"]["service"] == ["SG-APP"]


def test_export_omits_unselected_and_warns_on_excluded_refs():
    session = session_for(fixture("firewall.xml"))
    draft = InventoryDraft()
    source = inventory_of(session)
    draft.record_edit("fw:vsys1", source, {"kind": "address", "name": "WEB-01", "value": "10.9.9.9/32"})
    edited = draft.apply_edits(source, "fw:vsys1", "fw:network")
    draft.set_selection(
        edited,
        scope="fw:vsys1",
        rulebase="rulebase",
        ids=["address:WEB-02"],
        selected=False,
        network_scope="fw:network",
    )

    def prepare(inventory, **kwargs):
        return prepare_export_inventory(draft, inventory, **kwargs)

    exported = session.export_set(scope="context", prepare=prepare)
    text = exported["text"]
    assert "10.9.9.9/32" in text
    assert "set address WEB-02 " not in text
    assert any("GRP-WEB" in warning and "WEB-02" in warning for warning in exported["warnings"])
    assert "SYNTHETIC-PSK-MARKER" not in text
    assert "SYNTHETIC-HASH-MARKER" not in text


def test_api_edit_selection_reload_keeps_draft(client):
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
    inventory = client.get("/api/inventory")
    assert inventory.status_code == 200
    body = inventory.json()
    assert body["draft"]["selected"]["address:WEB-01"] is True
    assert "interface:ethernet1/1" in body["draft"]["selected"]
    assert "zone:trust" in body["draft"]["selected"]

    renamed = client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust", "new_name": "trust-lan", "location": "local", "rulebase": "rulebase"},
    )
    assert renamed.status_code == 200
    data = renamed.json()
    assert "trust-lan" in data["zone_details"]
    assert data["security_rules"]["Allow-Updates"]["from"] == ["trust-lan"]
    assert "zone:trust-lan" in data["draft"]["modified"]

    duplicate = client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust-lan", "new_name": "untrust", "location": "local", "rulebase": "rulebase"},
    )
    assert duplicate.status_code == 400
    assert "Ya existe" in duplicate.json()["detail"]

    iface = client.post(
        "/api/inventory/edit",
        json={
            "kind": "interface",
            "name": "ethernet1/1",
            "new_name": "ethernet1/9",
            "location": "local",
            "rulebase": "rulebase",
        },
    )
    assert iface.status_code == 200
    assert "ethernet1/9" in iface.json()["interfaces"]

    ip_edit = client.post(
        "/api/inventory/edit",
        json={
            "kind": "address",
            "name": "WEB-01",
            "value": "10.8.8.8/32",
            "location": "local",
            "rulebase": "rulebase",
        },
    )
    assert ip_edit.status_code == 200
    assert ip_edit.json()["addresses"]["WEB-01"]["value"] == "10.8.8.8/32"

    deselected = client.post(
        "/api/inventory/selection",
        json={"ids": ["address:WEB-02"], "selected": False, "location": "local", "rulebase": "rulebase"},
    )
    assert deselected.status_code == 200
    assert deselected.json()["draft"]["selected"]["address:WEB-02"] is False
    assert "WEB-02" in deselected.json()["addresses"]

    kept = client.get("/api/inventory?reload=true")
    assert kept.status_code == 200
    kept_body = kept.json()
    assert kept_body["addresses"]["WEB-01"]["value"] == "10.8.8.8/32"
    assert "trust-lan" in kept_body["zone_details"]
    assert "conservó el borrador" in (kept_body["draft"]["notice"] or "")

    exported = client.get("/api/export/set?scope=context")
    assert exported.status_code == 200
    export_body = exported.json()
    text = export_body["text"]
    assert "zone trust-lan" in text
    assert "ethernet1/9" in text
    assert "10.8.8.8/32" in text
    assert "set address WEB-02 " not in text
    assert any("WEB-02" in warning for warning in export_body["warnings"])
    assert "SYNTHETIC-PSK-MARKER" not in text

    discarded = client.post(
        "/api/inventory/draft/discard",
        json={"location": "local", "rulebase": "rulebase"},
    )
    assert discarded.status_code == 200
    assert "trust" in discarded.json()["zone_details"]
    assert discarded.json()["addresses"]["WEB-01"]["value"] == "10.0.0.10/32"
