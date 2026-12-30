from app.parsers.set_config import parse_device_groups, parse_set_config, parse_system_info, parse_vsys_list


SAMPLE = """
set zone trust network layer3 ethernet1/2
set address WEB-01 ip-netmask 10.10.10.10/32
set address WEB-01 description servidor web
set address-group WEB-SERVERS static [ WEB-01 DNS-01 ]
set service SVC-HTTPS protocol tcp port 443
set service-group SG-WEB members [ SVC-HTTPS ]
set rulebase security rules Allow-DNS from trust
set rulebase security rules Allow-DNS to untrust
set rulebase security rules Allow-DNS source any
set rulebase security rules Allow-DNS destination DNS-01
set rulebase security rules Allow-DNS application dns
set rulebase security rules Allow-DNS service application-default
set rulebase security rules Allow-DNS action allow
set rulebase nat rules Outbound-NAT from trust
set rulebase nat rules Outbound-NAT source-translation dynamic-ip-and-port interface-address interface ethernet1/1
"""


def test_parse_set_config_objects_and_rules():
    inventory = parse_set_config(SAMPLE)
    assert inventory["addresses"]["WEB-01"]["value"] == "10.10.10.10/32"
    assert inventory["addresses"]["WEB-01"]["description"] == "servidor web"
    assert inventory["address_groups"]["WEB-SERVERS"]["static"] == ["WEB-01", "DNS-01"]
    assert inventory["services"]["SVC-HTTPS"]["port"] == "443"
    assert inventory["security_rules"]["Allow-DNS"]["action"] == "allow"
    assert inventory["security_rules"]["Allow-DNS"]["from"] == ["trust"]
    assert "ethernet1/1" in inventory["nat_rules"]["Outbound-NAT"]["source-translation"]
    assert "trust" in inventory["zones"]
    assert "untrust" in inventory["zones"]


def test_parse_system_info_and_kind_helpers():
    info = parse_system_info("hostname: pa-lab\nmodel: PA-VM\nsw-version: 11.1.0\n")
    assert info["hostname"] == "pa-lab"
    assert parse_vsys_list("vsys1\nvsys2\n") == ["vsys1", "vsys2"]
    assert parse_device_groups("Device Group\nBranch\nDatacenter\n") == ["Branch", "Datacenter"]
