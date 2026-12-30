import pytest

from app.cli.generator import generate_commands
from app.cli.validator import validate_change
from app.models import ChangeContext, ChangeRequest


def test_firewall_address_and_security_rule():
    address = ChangeRequest(
        action="create",
        object_kind="address",
        name="WEB-02",
        context=ChangeContext(),
        payload={"type": "ip-netmask", "value": "10.10.10.11/32"},
    )
    assert generate_commands(address) == ["set address WEB-02 ip-netmask 10.10.10.11/32"]

    rule = ChangeRequest(
        action="create",
        object_kind="security-rule",
        name="Allow-Web",
        context=ChangeContext(),
        payload={
            "from": ["trust"],
            "to": ["untrust"],
            "source": ["WEB-02"],
            "destination": ["any"],
            "application": ["ssl"],
            "service": ["application-default"],
            "action": "allow",
        },
    )
    commands = generate_commands(rule)
    assert commands[0] == "set rulebase security rules Allow-Web from trust"
    assert "set rulebase security rules Allow-Web action allow" in commands
    assert "set rulebase security rules Allow-Web log-end yes" in commands


def test_multivsys_and_panorama_prefixes():
    vsys_change = ChangeRequest(
        action="create",
        object_kind="address",
        name="APP-01",
        context=ChangeContext(multi_vsys=True, vsys="vsys2"),
        payload={"type": "ip-netmask", "value": "10.0.0.8/32"},
    )
    assert generate_commands(vsys_change) == ["set vsys vsys2 address APP-01 ip-netmask 10.0.0.8/32"]

    pano = ChangeRequest(
        action="create",
        object_kind="security-rule",
        name="Allow-App",
        context=ChangeContext(
            device_kind="panorama",
            location="device-group",
            device_group="Branch",
            rulebase="pre-rulebase",
        ),
        payload={"from": ["trust"], "to": ["dmz"], "action": "allow"},
    )
    commands = generate_commands(pano)
    assert commands[0].startswith("set device-group Branch pre-rulebase security rules Allow-App")

    shared = ChangeRequest(
        action="delete",
        object_kind="address",
        name="NTP-01",
        context=ChangeContext(device_kind="panorama", location="shared"),
    )
    assert generate_commands(shared) == ["delete shared address NTP-01"]


def test_validator_rejects_bad_name_and_warns_any_any():
    bad = ChangeRequest(
        action="create",
        object_kind="address",
        name="bad name",
        context=ChangeContext(),
        payload={"type": "ip-netmask", "value": "10.0.0.1/32"},
    )
    with pytest.raises(ValueError):
        validate_change(bad)

    rule = ChangeRequest(
        action="create",
        object_kind="security-rule",
        name="Allow-Any",
        context=ChangeContext(),
        payload={"source": ["any"], "destination": ["any"], "action": "allow"},
    )
    warnings = validate_change(rule, {"addresses": {}, "address_groups": {}})
    assert any("any/any" in item for item in warnings)
