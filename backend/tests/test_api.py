def test_health_and_device_flow(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["mock_ssh"] is True

    created = client.post(
        "/api/devices",
        json={
            "name": "Lab FW",
            "host": "192.0.2.10",
            "port": 22,
            "username": "admin",
            "kind": "firewall",
        },
    )
    assert created.status_code == 200
    device_id = created.json()["id"]

    connected = client.post("/api/session/connect", json={"device_id": device_id, "password": "admin"})
    assert connected.status_code == 200
    assert connected.json()["kind"] == "firewall"

    inventory = client.get("/api/inventory")
    assert inventory.status_code == 200
    assert "WEB-01" in inventory.json()["addresses"]
    assert "Allow-DNS" in inventory.json()["security_rules"]


def test_preview_apply_commit_requires_confirmation(client):
    device = client.post(
        "/api/devices",
        json={"name": "Lab FW", "host": "192.0.2.10", "username": "admin", "kind": "firewall"},
    ).json()
    client.post("/api/session/connect", json={"device_id": device["id"], "password": "lab"})
    client.get("/api/inventory")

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
    assert preview.status_code == 200
    job_id = preview.json()["id"]
    assert preview.json()["commands"] == ["set address WEB-99 ip-netmask 10.10.10.99/32"]

    denied = client.post(f"/api/changes/{job_id}/apply", json={"confirm": False})
    assert denied.status_code == 400

    applied = client.post(f"/api/changes/{job_id}/apply", json={"confirm": True})
    assert applied.status_code == 200
    assert applied.json()["status"] == "applied"

    committed = client.post(f"/api/changes/{job_id}/commit", json={"confirm": True})
    assert committed.status_code == 200
    assert committed.json()["status"] == "committed"

    inventory = client.get("/api/inventory")
    assert "WEB-99" in inventory.json()["addresses"]


def test_panorama_inventory_and_push(client):
    device = client.post(
        "/api/devices",
        json={"name": "Lab Pano", "host": "panorama-lab", "username": "admin", "kind": "panorama"},
    ).json()
    connected = client.post("/api/session/connect", json={"device_id": device["id"], "password": "lab"})
    assert connected.json()["kind"] == "panorama"

    inventory = client.get("/api/inventory?location=device-group&device_group=Branch&rulebase=pre-rulebase")
    assert inventory.status_code == 200
    assert "APP-01" in inventory.json()["addresses"]
    assert "Allow-App" in inventory.json()["security_rules"]

    preview = client.post(
        "/api/changes/preview",
        json={
            "action": "create",
            "object_kind": "address",
            "name": "APP-02",
            "context": {
                "device_kind": "panorama",
                "location": "device-group",
                "device_group": "Branch",
                "rulebase": "pre-rulebase",
            },
            "payload": {"type": "ip-netmask", "value": "10.20.20.21/32"},
        },
    )
    job_id = preview.json()["id"]
    assert preview.json()["commands"] == ["set device-group Branch address APP-02 ip-netmask 10.20.20.21/32"]
    client.post(f"/api/changes/{job_id}/apply", json={"confirm": True})
    client.post(f"/api/changes/{job_id}/commit", json={"confirm": True})
    pushed = client.post(
        f"/api/changes/{job_id}/push",
        json={"confirm": True, "device_group": "Branch"},
    )
    assert pushed.status_code == 200
    assert pushed.json()["status"] == "pushed"
