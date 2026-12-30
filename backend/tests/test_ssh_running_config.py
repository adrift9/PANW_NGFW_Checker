from pathlib import Path

from app.ssh.live import LivePanosSession
from app.ssh.mock import FIREWALL_RUNNING, PANORAMA_BRANCH, PANORAMA_SHARED, PANORAMA_TEMPLATE, MockPanosSession
from app.ssh.running_config import (
    brace_config_to_set,
    classify_running_payload,
    extract_running_payload,
    import_running_config,
)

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


FIREWALL_BRACE = """
config {
  mgt-config {
    users {
      admin {
        phash SYNTHETIC-HASH-MARKER;
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname pa-brace;
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip 203.0.113.1/24;
              }
              comment WAN;
            }
            ethernet1/2 {
              layer3 {
                ip 10.10.10.1/24;
              }
            }
          }
        }
        virtual-router {
          default {
            interface [ ethernet1/1 ethernet1/2 ];
          }
        }
        ike {
          gateway {
            GW-HQ {
              authentication {
                pre-shared-key {
                  key SYNTHETIC-PSK-MARKER;
                }
              }
            }
          }
        }
      }
      vsys {
        vsys1 {
          zone {
            trust {
              network {
                layer3 ethernet1/2;
              }
            }
            untrust {
              network {
                layer3 ethernet1/1;
              }
            }
          }
          address {
            WEB-01 {
              ip-netmask 10.10.10.10/32;
              description "servidor web";
            }
          }
          rulebase {
            security {
              rules {
                Allow-Web {
                  from trust;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()


def test_brace_running_config_imports_inventory():
    raw = f"admin@pa-lab> show config running\n{FIREWALL_BRACE}\nadmin@pa-lab>"
    payload = extract_running_payload(raw)
    assert classify_running_payload(payload) == "brace"
    converted = brace_config_to_set(payload)
    assert converted.startswith("set ")
    assert "SYNTHETIC-PSK-MARKER" in converted
    imported = import_running_config(raw, kind_hint="firewall", system={"hostname": "pa-lab"})
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert inventory["addresses"]["WEB-01"]["value"] == "10.10.10.10/32"
    assert "Allow-Web" in inventory["security_rules"]
    assert inventory["interfaces"]["ethernet1/1"]["comment"] == "WAN"
    assert "ethernet1/1" in inventory["virtual_routers"]["default"]["interfaces"]
    assert inventory["ike_gateways"]["GW-HQ"]["auth_type"] == "pre-shared-key"
    blob = repr(inventory)
    assert PSK not in blob
    assert HASH not in blob
    exported = imported.export_set(scope="full")
    assert PSK not in exported["text"]
    assert HASH not in exported["text"]


PUBLIC_STYLE_BRACE = """
config {
  # laboratorio
  mgt-config {
    users {
      admin {
        phash $5$ab#cdSYNTHETIC-HASH-MARKER;
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname pa-brace;
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1;
            ethernet1/1 {
              layer3 {
                ip {
                  203.0.113.1/24;
                }
              }
              comment "WAN > core";
            }
            ethernet1/2 {
              layer3 {
                ip 10.10.10.1/24;
              }
            }
          }
          loopback {
            units;
          }
          tunnel {
            units;
          }
          vlan;
        }
        virtual-router {
          default {
            interface [
              ethernet1/1
              ethernet1/2
            ];
          }
        }
        vlan;
        virtual-wire;
        ike {
          gateway {
            GW-HQ {
              authentication {
                pre-shared-key {
                  key SYNTHETIC-PSK-MARKER;
                }
              }
            }
          }
        }
      }
      vsys {
        vsys1 {
          application;
          zone {
            trust {
              network {
                layer3 [
                  ethernet1/2
                ];
              }
            }
            untrust {
              network {
                layer3 ethernet1/1;
              }
            }
          }
          address {
            WEB-01 {
              ip-netmask 10.10.10.10/32;
              description "servidor web";
            }
          }
          rulebase {
            security {
              rules {
                "Allow Web" {
                  from [ trust ];
                  to [ untrust ];
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()


def test_public_style_brace_dump_imports_with_cli_preamble():
    raw = "\n".join(
        [
            "Last login: Tue Dec 30 10:00:00 2026",
            "> show config running",
            PUBLIC_STYLE_BRACE,
            "fw01>",
        ]
    )
    payload = extract_running_payload(raw)
    assert payload.startswith("config {")
    assert "Last login" not in payload
    assert "show config running" not in payload
    converted = brace_config_to_set(payload)
    assert 'rules "Allow Web"' in converted
    assert "phash" not in converted or "SYNTHETIC-HASH-MARKER" in converted
    imported = import_running_config(raw, kind_hint="firewall", system={"hostname": "pa-brace"})
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert "Allow Web" in inventory["security_rules"]
    assert inventory["interfaces"]["ethernet1/1"]["comment"] == "WAN > core"
    assert "203.0.113.1/24" in inventory["interfaces"]["ethernet1/1"]["ip"]
    assert "ethernet1/1" in inventory["virtual_routers"]["default"]["interfaces"]
    blob = repr(inventory)
    assert PSK not in blob
    assert HASH not in blob
    exported = imported.export_set(scope="full")
    assert PSK not in exported["text"]
    assert HASH not in exported["text"]


def test_brace_preamble_without_user_at_host_does_not_break_conversion():
    for preamble in (
        "> show config running",
        "fw01> show config running",
        "admin@pa-lab(active)> show config running",
        "Last login: Tue Dec 30 10:00:00 2026",
    ):
        raw = f"{preamble}\n{FIREWALL_BRACE}\nfw01>"
        imported = import_running_config(raw, kind_hint="firewall")
        assert "WEB-01" in imported.fetch_inventory()["addresses"]


UNQUOTED_SPACED_NAME_BRACE = """
config {
  mgt-config {
    users {
      admin {
        phash SYNTHETIC-HASH-MARKER;
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname pa-brace;
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip 203.0.113.1/24;
              }
            }
          }
        }
        ike {
          gateway {
            GW-HQ {
              authentication {
                pre-shared-key {
                  key SYNTHETIC-PSK-MARKER;
                }
              }
            }
          }
        }
      }
      vsys {
        vsys1 {
          address {
            WEB-01 {
              ip-netmask 10.10.10.10/32;
            }
          }
          rulebase {
            security {
              rules {
                Allow Web {
                  from trust;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
              }
            }
            nat {
              rules {
                Outbound NAT {
                  from trust;
                  to untrust;
                  source any;
                  destination any;
                  service any;
                }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()


def test_unquoted_spaced_brace_names_import():
    raw = f"admin@pa-lab> show config running\n{UNQUOTED_SPACED_NAME_BRACE}\nadmin@pa-lab>"
    payload = extract_running_payload(raw)
    converted = brace_config_to_set(payload)
    assert 'rules "Allow Web"' in converted
    assert 'rules "Outbound NAT"' in converted
    imported = import_running_config(raw, kind_hint="firewall", system={"hostname": "pa-brace"})
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert "Allow Web" in inventory["security_rules"]
    assert "Outbound NAT" in inventory["nat_rules"]
    blob = repr(inventory)
    assert PSK not in blob
    assert HASH not in blob
    exported = imported.export_set(scope="full")
    assert PSK not in exported["text"]
    assert HASH not in exported["text"]


PANOS11_RULE_UUID_BRACE = """
config {
  mgt-config {
    users {
      admin {
        phash SYNTHETIC-HASH-MARKER;
      }
    }
  }
  devices {
    localhost.localdomain {
      deviceconfig {
        system {
          hostname pa-brace;
        }
      }
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip 203.0.113.1/24;
              }
            }
          }
        }
        ike {
          gateway {
            GW-HQ {
              authentication {
                pre-shared-key {
                  key SYNTHETIC-PSK-MARKER;
                }
              }
            }
          }
        }
      }
      vsys {
        vsys1 {
          address {
            WEB-01 {
              ip-netmask 10.10.10.10/32;
            }
          }
          rulebase {
            security {
              rules {
                allow aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee {
                  from LAN;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
                Allow Web {
                  from trust;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
                "Allow Web Quoted" 11111111-2222-4333-8444-555555555555 {
                  from trust;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
                Allow Web UUID 22222222-3333-4444-8555-666666666666 {
                  from trust;
                  to untrust;
                  source any;
                  destination WEB-01;
                  application any;
                  service application-default;
                  action allow;
                }
                99999999-aaaa-4bbb-8ccc-dddddddddddd {
                  from trust;
                  to untrust;
                  source any;
                  destination any;
                  application any;
                  service application-default;
                  action deny;
                }
              }
            }
            nat {
              rules {
                snat bbbbbbbb-cccc-4ddd-8eee-ffffffffffff {
                  from LAN;
                  to untrust;
                  source any;
                  destination any;
                  service any;
                }
                snat2 cccccccc-dddd-4eee-8fff-000000000000 {
                  from LAN;
                  to untrust;
                  source any;
                  destination any;
                  service any;
                }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()


def test_panos11_rule_uuid_is_not_part_of_the_name():
    raw = f"admin@pa-lab> show config running\n{PANOS11_RULE_UUID_BRACE}\nadmin@pa-lab>"
    payload = extract_running_payload(raw)
    converted = brace_config_to_set(payload)
    assert "rules allow from LAN" in converted
    assert "rules snat from LAN" in converted
    assert "rules snat2 from LAN" in converted
    assert 'rules "Allow Web"' in converted
    assert 'rules "Allow Web Quoted"' in converted
    assert 'rules "Allow Web UUID"' in converted
    assert "rules 99999999-aaaa-4bbb-8ccc-dddddddddddd" in converted
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" not in converted
    assert "11111111-2222-4333-8444-555555555555" not in converted
    assert "22222222-3333-4444-8555-666666666666" not in converted
    assert "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff" not in converted
    assert "cccccccc-dddd-4eee-8fff-000000000000" not in converted
    assert '"allow aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"' not in converted
    imported = import_running_config(raw, kind_hint="firewall", system={"hostname": "pa-brace"})
    inventory = imported.fetch_inventory()
    assert list(inventory["security_rules"]) == [
        "allow",
        "Allow Web",
        "Allow Web Quoted",
        "Allow Web UUID",
        "99999999-aaaa-4bbb-8ccc-dddddddddddd",
    ]
    assert list(inventory["nat_rules"]) == ["snat", "snat2"]
    blob = repr(inventory)
    assert PSK not in blob
    assert HASH not in blob
    exported = imported.export_set(scope="full")
    text = exported["text"]
    assert "rules allow from LAN" in text
    assert "rules snat from LAN" in text
    assert "rules snat2 from LAN" in text
    assert 'rules "Allow Web"' in text
    assert 'rules "Allow Web Quoted"' in text
    assert 'rules "Allow Web UUID"' in text
    assert "rules 99999999-aaaa-4bbb-8ccc-dddddddddddd" in text
    assert "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee" not in text
    assert "11111111-2222-4333-8444-555555555555" not in text
    assert "22222222-3333-4444-8555-666666666666" not in text
    assert PSK not in text
    assert HASH not in text


def test_quoted_spaced_name_with_uuid_keeps_the_name():
    raw = """
config {
  devices {
    localhost.localdomain {
      vsys {
        vsys1 {
          rulebase {
            security {
              rules {
                "Allow Web" 11111111-2222-4333-8444-555555555555 {
                  from trust;
                  to untrust;
                  source any;
                  destination any;
                  application any;
                  service application-default;
                  action allow;
                }
              }
            }
          }
        }
      }
    }
  }
}
""".strip()
    converted = brace_config_to_set(raw)
    assert 'rules "Allow Web"' in converted
    assert "11111111-2222-4333-8444-555555555555" not in converted
    imported = import_running_config(raw, kind_hint="firewall")
    assert list(imported.fetch_inventory()["security_rules"]) == ["Allow Web"]


def test_hash_inside_brace_value_is_not_a_comment():
    raw = FIREWALL_BRACE.replace(
        "phash SYNTHETIC-HASH-MARKER;",
        "phash $5$ab#cdSYNTHETIC-HASH-MARKER;",
    )
    imported = import_running_config(f"admin@pa-lab> show config running\n{raw}\n", kind_hint="firewall")
    inventory = imported.fetch_inventory()
    assert "WEB-01" in inventory["addresses"]
    assert HASH not in repr(inventory)


def test_incomplete_brace_running_config_reports_format_without_contents():
    raw = "admin@pa-lab> show config running\nconfig {\n  devices {\n    localhost.localdomain {\n"
    try:
        import_running_config(raw, kind_hint="firewall")
        raise AssertionError("unas llaves incompletas no deberían importarse")
    except RuntimeError as exc:
        message = str(exc)
        assert "llaves" in message
        assert "localhost.localdomain" not in message
        assert "devices" not in message


def test_unrecognized_running_config_names_the_format_only():
    raw = "admin@pa-lab> show config running\nnot-a-config WEB-SECRET-VALUE\n"
    try:
        import_running_config(raw, kind_hint="firewall")
        raise AssertionError("un formato desconocido no debería importarse")
    except RuntimeError as exc:
        message = str(exc)
        assert "formato no reconocido" in message
        assert "WEB-SECRET-VALUE" not in message
        assert "not-a-config" not in message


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
    cached = client.get("/api/inventory")
    assert cached.status_code == 200
    assert "WEB-01" in cached.json()["addresses"]
    failed = client.get("/api/inventory?reload=true")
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


def test_discard_draft_reload_rereads_running_config(client, monkeypatch):
    reads = {"n": 0}
    original = MockPanosSession.read_running_config

    def counted(self):
        reads["n"] += 1
        return original(self)

    monkeypatch.setattr(MockPanosSession, "read_running_config", counted)
    connected = client.post("/api/session/connect", json={"host": "fw-lab", "username": "admin", "password": "x"})
    assert connected.status_code == 200
    after_connect = reads["n"]
    assert after_connect >= 1

    renamed = client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust", "new_name": "trust-lan", "location": "local", "rulebase": "rulebase"},
    )
    assert renamed.status_code == 200
    assert "trust-lan" in renamed.json()["zone_details"]
    assert reads["n"] == after_connect
    assert client.get("/api/inventory").json()["zone_details"]["trust-lan"]
    assert reads["n"] == after_connect

    discarded = client.get("/api/inventory?discard_draft=true")
    assert discarded.status_code == 200
    assert "trust" in discarded.json()["zone_details"]
    assert "trust-lan" not in discarded.json()["zone_details"]
    assert reads["n"] == after_connect

    client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust", "new_name": "trust-lan", "location": "local", "rulebase": "rulebase"},
    )
    reread = client.get("/api/inventory?discard_draft=true&reload=true")
    assert reread.status_code == 200
    body = reread.json()
    assert "trust" in body["zone_details"]
    assert "trust-lan" not in body["zone_details"]
    assert body["draft"]["dirty"] is False
    assert reads["n"] == after_connect + 1


def test_apply_commit_push_discard_inventory_draft(client):
    client.post("/api/session/connect", json={"host": "fw-lab", "username": "admin", "password": "x"})
    renamed = client.post(
        "/api/inventory/edit",
        json={"kind": "zone", "name": "trust", "new_name": "trust-lan", "location": "local", "rulebase": "rulebase"},
    )
    assert "trust-lan" in renamed.json()["zone_details"]
    assert "zone trust-lan" in client.get("/api/export/set?scope=context").json()["text"]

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
    applied = client.post(f"/api/changes/{job_id}/apply", json={"confirm": True})
    assert applied.status_code == 200

    after_apply = client.get("/api/inventory").json()
    assert "trust" in after_apply["zone_details"]
    assert "trust-lan" not in after_apply["zone_details"]
    assert after_apply["draft"]["dirty"] is False
    assert "WEB-99" not in after_apply["addresses"]
    export_after_apply = client.get("/api/export/set?scope=context").json()["text"]
    assert "zone trust-lan" not in export_after_apply
    assert "zone trust " in export_after_apply or "zone trust\n" in export_after_apply or "set zone trust" in export_after_apply

    committed = client.post(f"/api/changes/{job_id}/commit", json={"confirm": True})
    assert committed.status_code == 200
    after_commit = client.get("/api/inventory").json()
    assert "trust" in after_commit["zone_details"]
    assert "WEB-99" in after_commit["addresses"]
    assert after_commit["draft"]["dirty"] is False

    client.post("/api/session/disconnect")
    connected = client.post(
        "/api/session/connect",
        json={"host": "panorama-lab", "username": "admin", "password": "x", "kind": "panorama"},
    )
    assert connected.status_code == 200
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
    client.post(f"/api/changes/{job_id}/apply", json={"confirm": True})
    client.post(f"/api/changes/{job_id}/commit", json={"confirm": True})
    client.post(
        "/api/inventory/edit",
        json={
            "kind": "address",
            "name": "APP-01",
            "new_name": "APP-RENAMED",
            "location": "device-group",
            "device_group": "Branch",
            "rulebase": "pre-rulebase",
        },
    )
    assert "APP-RENAMED" in client.get(
        "/api/inventory?location=device-group&device_group=Branch&rulebase=pre-rulebase"
    ).json()["addresses"]
    pushed = client.post(
        f"/api/changes/{job_id}/push",
        json={"confirm": True, "device_group": "Branch"},
    )
    assert pushed.status_code == 200
    after_push = client.get(
        "/api/inventory?location=device-group&device_group=Branch&rulebase=pre-rulebase"
    ).json()
    assert "APP-01" in after_push["addresses"]
    assert "APP-RENAMED" not in after_push["addresses"]
    assert after_push["draft"]["dirty"] is False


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
    assert fake.commands.count("show config running") == 1
    assert "WEB-01" in inventory["addresses"]
    assert inventory["config_source"] == "running-config"
    assert PSK not in repr(inventory)
    session.fetch_inventory()
    assert fake.commands.count("show config running") == 1
    session.fetch_inventory(reload=True)
    assert fake.commands.count("show config running") == 2


def test_live_session_imports_brace_running_config_even_if_xml_format_is_ignored():
    class FakeConn:
        def __init__(self) -> None:
            self.commands: list[str] = []
            self.running_kwargs: dict = {}

        def send_command(self, command, **kwargs):
            self.commands.append(command)
            if command == "show config running":
                self.running_kwargs = kwargs
                return f"admin@pa-lab(active)> show config running\n{FIREWALL_BRACE}\n"
            return ""

        def check_config_mode(self):
            return False

        def disconnect(self):
            return None

    session = LivePanosSession(host="192.0.2.10", username="admin", password="x")
    fake = FakeConn()
    session._conn = fake
    session.kind = "firewall"
    session.system_info = {"hostname": "pa-lab"}
    session.refresh_running_config()
    inventory = session.fetch_inventory()
    assert "show config running" in fake.commands
    assert "set cli config-output-format xml" not in fake.commands
    assert "expect_string" not in fake.running_kwargs
    assert "WEB-01" in inventory["addresses"]
    assert PSK not in repr(inventory)


def test_live_session_reports_truncated_brace_read_without_contents():
    class FakeConn:
        def send_command(self, command, **_kwargs):
            if command == "show config running":
                return (
                    "admin@pa-lab> show config running\n"
                    "config {\n"
                    "  devices {\n"
                    "    localhost.localdomain {\n"
                    "      vsys {\n"
                    "        vsys1 {\n"
                    "          address {\n"
                    "            WEB-SECRET-VALUE {\n"
                )
            return ""

        def check_config_mode(self):
            return False

        def disconnect(self):
            return None

    session = LivePanosSession(host="192.0.2.10", username="admin", password="x")
    session._conn = FakeConn()
    session.kind = "firewall"
    session.system_info = {"hostname": "pa-lab"}
    try:
        session.read_running_config()
        raise AssertionError("una lectura cortada no debería aceptarse")
    except RuntimeError as exc:
        message = str(exc)
        assert "incompleta" in message
        assert "llaves" in message
        assert "WEB-SECRET-VALUE" not in message
        assert "localhost.localdomain" not in message


def test_live_session_reports_unrecognized_running_config_without_contents():
    class FakeConn:
        def send_command(self, command, **_kwargs):
            if command == "show config running":
                return "admin@pa-lab> show config running\nnot-a-config WEB-SECRET-VALUE\n"
            return ""

        def check_config_mode(self):
            return False

        def disconnect(self):
            return None

    session = LivePanosSession(host="192.0.2.10", username="admin", password="x")
    session._conn = FakeConn()
    session.kind = "firewall"
    session.system_info = {"hostname": "pa-lab"}
    try:
        session.read_running_config()
        raise AssertionError("debía fallar con un formato no reconocido")
    except RuntimeError as exc:
        message = str(exc)
        assert "formato no reconocido" in message
        assert "WEB-SECRET-VALUE" not in message
        assert "not-a-config" not in message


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
