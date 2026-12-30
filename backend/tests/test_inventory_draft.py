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
    assert inventory["bgp_peers"]["default/PEER-HQ"]["local_interface"] == "ethernet1/9"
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


def test_save_marks_dependencies_and_undo_restores():
    session = session_for(fixture("firewall.xml"))
    source = inventory_of(session)
    draft = InventoryDraft()
    draft.record_edit("fw:vsys1", source, {"kind": "zone", "name": "trust", "new_name": "trust-lan"}, "fw:network")
    presented = draft.present(source, kind="firewall")
    assert presented["draft"]["can_undo"] is True
    assert "zone:trust-lan" in presented["draft"]["modified"]
    assert presented["draft"]["updated_by"]["security-rule:Allow-Updates"] == "zona trust-lan"
    assert presented["draft"]["updated_by"]["nat-rule:SNAT-Internet"] == "zona trust-lan"
    assert "Dependencias actualizadas" in presented["draft"]["notice"]
    assert "regla de seguridad Allow-Updates" in presented["draft"]["notice"]

    draft.undo_last(source, "fw:vsys1", "fw:network")
    restored = draft.present(source, kind="firewall")
    assert "trust" in restored["zone_details"]
    assert "trust-lan" not in restored["zone_details"]
    assert restored["security_rules"]["Allow-Updates"]["from"] == ["trust"]
    assert restored["draft"]["can_undo"] is False


def test_zone_interface_uniqueness_dynamic_group_and_missing_members():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    try:
        apply_edit(inventory, {"kind": "zone", "name": "trust", "interfaces": ["ethernet1/1"]})
        raise AssertionError("debía rechazar la interfaz que ya está en otra zona")
    except DraftError as exc:
        assert "ethernet1/1" in str(exc)
        assert "untrust" in str(exc)
    try:
        apply_edit(inventory, {"kind": "address-group", "name": "GRP-PROD", "members": ["WEB-01"]})
        raise AssertionError("no debía pisar el filtro dinámico")
    except DraftError as exc:
        assert "dinámico" in str(exc)
    result = apply_edit(inventory, {"kind": "address-group", "name": "GRP-WEB", "members": ["WEB-01", "NO-EXISTE"]})
    assert inventory["address_groups"]["GRP-WEB"]["static"] == ["WEB-01", "NO-EXISTE"]
    assert any("NO-EXISTE" in warning for warning in result["warnings"])
    assert inventory["address_groups"]["GRP-PROD"]["dynamic"] == ["filter", "'prod'"]


def test_address_value_warns_on_literal_ip_without_rewriting():
    session = session_for(fixture("firewall.xml"))
    inventory = inventory_of(session)
    inventory["nat_rules"]["DNAT-Web"]["destination"] = ["10.0.0.10"]
    result = apply_edit(inventory, {"kind": "address", "name": "WEB-01", "value": "10.0.0.99/32"})
    assert inventory["addresses"]["WEB-01"]["value"] == "10.0.0.99/32"
    assert inventory["nat_rules"]["DNAT-Web"]["destination"] == ["10.0.0.10"]
    assert any("IP literal" in warning and "DNAT-Web" in warning for warning in result["warnings"])
    assert any("no reescribe" in warning for warning in result["warnings"])


def test_export_warns_when_selected_network_cites_deselected_interface():
    session = session_for(fixture("firewall.xml"))
    draft = InventoryDraft()
    source = inventory_of(session)
    edited = draft.apply_edits(source, "fw:vsys1", "fw:network")
    draft.set_selection(
        edited,
        scope="fw:vsys1",
        rulebase="rulebase",
        ids=["interface:ethernet1/1"],
        selected=False,
        network_scope="fw:network",
    )

    def prepare(inventory, **kwargs):
        return prepare_export_inventory(draft, inventory, **kwargs)

    exported = session.export_set(scope="context", prepare=prepare)
    assert "set network interface ethernet ethernet1/1 " not in exported["text"]
    assert any("virtual router" in warning.lower() and "ethernet1/1" in warning for warning in exported["warnings"])
    assert any("IKE" in warning and "ethernet1/1" in warning for warning in exported["warnings"])
    assert any("zona untrust" in warning.lower() or "La zona untrust" in warning for warning in exported["warnings"])


def test_panorama_zone_rename_uses_template_scope_in_full_export():
    session = session_for(fixture("panorama.xml"))
    session.connect()
    draft = InventoryDraft()
    source = session.fetch_inventory(location="shared", rulebase="pre-rulebase", template="TPL-Base")
    draft.record_edit(
        "pano:shared",
        source,
        {"kind": "zone", "name": "trust", "new_name": "trust-lan"},
        "pano:tpl:TPL-Base",
    )
    presented = draft.present(
        source, kind="panorama", location="shared", rulebase="pre-rulebase", template="TPL-Base"
    )
    assert "trust-lan" in presented["zone_details"]
    assert presented["draft"]["modified"] == ["zone:trust-lan"] or "zone:trust-lan" in presented["draft"]["modified"]

    dg_source = session.fetch_inventory(
        location="device-group", device_group="Sucursales", rulebase="pre-rulebase", template="TPL-Base"
    )
    dg = draft.present(
        dg_source,
        kind="panorama",
        location="device-group",
        device_group="Sucursales",
        rulebase="pre-rulebase",
        template="TPL-Base",
    )
    assert "trust-lan" in dg["zone_details"]
    assert dg["security_rules"]["Allow-App"]["from"] == ["trust-lan"]
    assert dg["nat_rules"]["NAT-Sucursal"]["from"] == ["trust-lan"]

    def prepare(inventory, **kwargs):
        return prepare_export_inventory(draft, inventory, **kwargs)

    exported = session.export_set(scope="full", template="TPL-Base", prepare=prepare)
    text = exported["text"]
    assert "zone trust-lan" in text
    assert "from trust-lan" in text or "from [ trust-lan ]" in text or "from trust-lan" in text.replace("[ ", "").replace(" ]", "")
    assert "set template TPL-Base" in text
    assert "Allow-App" in text


def test_panorama_shared_address_rename_updates_device_group_export():
    session = session_for(fixture("panorama.xml"))
    session.connect()
    draft = InventoryDraft()
    shared = session.fetch_inventory(location="shared", rulebase="pre-rulebase", template="TPL-Base")
    draft.record_edit(
        "pano:shared",
        shared,
        {"kind": "address", "name": "NTP-CORP", "new_name": "NTP-CORE"},
        "pano:tpl:TPL-Base",
    )
    draft.record_edit(
        "pano:shared",
        shared,
        {"kind": "service", "name": "SVC-NTP", "new_name": "SVC-NTP-UDP"},
        "pano:tpl:TPL-Base",
    )
    dg_source = session.fetch_inventory(
        location="device-group", device_group="Sucursales", rulebase="pre-rulebase", template="TPL-Base"
    )
    dg = draft.apply_edits(dg_source, "pano:dg:Sucursales", "pano:tpl:TPL-Base")
    assert dg["security_rules"]["Allow-NTP"]["destination"] == ["NTP-CORE"]
    assert dg["security_rules"]["Allow-NTP"]["service"] == ["SVC-NTP-UDP"]
    assert "NTP-CORP" not in dg["addresses"]
    assert "APP-01" in dg["addresses"]

    def prepare(inventory, **kwargs):
        return prepare_export_inventory(draft, inventory, **kwargs)

    exported = session.export_set(scope="full", template="TPL-Base", prepare=prepare)
    text = exported["text"]
    assert "address NTP-CORE" in text
    assert "destination NTP-CORE" in text or "NTP-CORE" in text
    assert "SVC-NTP-UDP" in text


def test_api_undo_and_integrity(client):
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
    renamed = client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust", "new_name": "trust-lan", "location": "local", "rulebase": "rulebase"},
    )
    assert renamed.status_code == 200
    body = renamed.json()
    assert body["draft"]["updated_by"]["security-rule:Allow-Updates"] == "zona trust-lan"
    assert body["draft"]["can_undo"] is True

    conflict = client.post(
        "/api/inventory/edit",
        json={
            "kind": "zone",
            "name": "trust-lan",
            "interfaces": ["ethernet1/1"],
            "location": "local",
            "rulebase": "rulebase",
        },
    )
    assert conflict.status_code == 400
    assert "ethernet1/1" in conflict.json()["detail"]

    undone = client.post("/api/inventory/draft/undo", json={"location": "local", "rulebase": "rulebase"})
    assert undone.status_code == 200
    assert "trust" in undone.json()["zone_details"]
    assert undone.json()["draft"]["can_undo"] is False
