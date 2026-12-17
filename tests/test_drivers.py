"""Los cinco drivers parsean el laboratorio simulado."""

from __future__ import annotations

import pytest

from backend.drivers.base import DeviceSpec
from backend.drivers.registry import available_drivers, get_driver
from backend.mock_lab.loader import device_specs

EXPECTED = {
    "FW-EDGE-FORTI01": ("fortinet", "FortiOS", "7.2.4"),
    "RTR-ISP-MK01": ("mikrotik", "RouterOS", "7.12"),
    "CORE-CISCO-01": ("cisco", "IOS-XE", "17.6.3"),
    "DIST-HUAWEI-01": ("huawei", "VRP", "8.180"),
    "ACC-ARUBA-01": ("aruba", "AOS-CX", "10.10.0002"),
    "ACC-CISCO-02": ("cisco", "IOS", "15.2(4)E10"),
    "BRANCH-MK-02": ("mikrotik", "RouterOS", "7.10"),
    "SRV-APP-LNX01": ("linux", "Linux", "6.8.0-45-generic"),
}


def _collect(device_id: str):
    entry = next(d for d in device_specs() if d["id"] == device_id)
    driver = get_driver(entry["vendor"])
    return driver.collect(
        DeviceSpec(
            id=entry["id"],
            vendor=entry["vendor"],
            role=entry.get("role", "access_switch"),
            model=entry.get("model", ""),
            mgmt_ip=entry.get("mgmt_ip", ""),
            site=entry.get("site", ""),
            mode="mock_lab",
        )
    )


def test_registro_de_drivers():
    drivers = available_drivers()
    for vendor in ("cisco", "fortinet", "huawei", "aruba", "mikrotik"):
        assert vendor in drivers
    assert "paloalto" in drivers
    assert "linux" in drivers


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_version(device_id):
    vendor, os_name, version = EXPECTED[device_id]
    snapshot = _collect(device_id)
    assert snapshot.device.vendor.value == vendor
    assert snapshot.device.os_name == os_name
    assert snapshot.device.os_version == version
    assert snapshot.device.hostname == device_id


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_interfaces(device_id):
    snapshot = _collect(device_id)
    assert len(snapshot.interfaces) >= 1
    for interface in snapshot.interfaces:
        assert interface.device_id == device_id
        assert interface.name


@pytest.mark.parametrize("device_id", sorted(EXPECTED))
def test_driver_parsea_vecinos(device_id):
    snapshot = _collect(device_id)
    for neighbor in snapshot.neighbors:
        assert neighbor.local_device_id == device_id
        assert neighbor.protocol


def test_fortinet_parsea_politicas():
    snapshot = _collect("FW-EDGE-FORTI01")
    assert len(snapshot.firewall_policies) == 2
    policy = snapshot.firewall_policies[0]
    assert policy.src == "any"
    assert policy.dst == "any"
    assert policy.action == "accept"
    assert not policy.utm_enabled
    assert not policy.ips_enabled


def test_cisco_parsea_vlans_y_stp():
    snapshot = _collect("CORE-CISCO-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "GigabitEthernet1/0/24")
    assert trunk.mode.value == "trunk"
    assert trunk.native_vlan == 1
    assert trunk.allowed_vlans == [1, 10, 20, 30]
    assert trunk.stp_mode == "pvst"
    routed = next(i for i in snapshot.interfaces if i.name == "TenGigabitEthernet1/1/1")
    assert routed.mode.value == "routed"
    assert routed.ip_address == "198.51.100.1"
    assert routed.prefix_len == 30
    assert routed.ospf_hello == 10
    assert routed.ospf_dead == 40
    assert routed.ospf_area == "0.0.0.10"


def test_huawei_parsea_pvid_y_mtu():
    snapshot = _collect("DIST-HUAWEI-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "XGE1/0/24")
    assert trunk.mode.value == "trunk"
    assert trunk.native_vlan == 99
    assert trunk.allowed_vlans == [1, 10, 30, 99]
    assert trunk.mtu == 9000
    assert trunk.stp_mode == "mstp"
    lldp_off = next(i for i in snapshot.interfaces if i.name == "XGE1/0/23")
    assert lldp_off.lldp_enabled is False


def test_aruba_parsea_trunk_y_velocidad():
    snapshot = _collect("ACC-ARUBA-01")
    trunk = next(i for i in snapshot.interfaces if i.name == "1/1/49")
    assert trunk.mode.value == "trunk"
    assert trunk.allowed_vlans == [10, 20]
    assert trunk.mtu == 1500
    half = next(i for i in snapshot.interfaces if i.name == "1/1/50")
    assert half.duplex == "half"
    unprotected = next(i for i in snapshot.interfaces if i.name == "1/1/48")
    assert unprotected.bpdu_guard is False
    assert unprotected.loop_protect is False


def test_mikrotik_parsea_bridge_pvid_y_ospf():
    snapshot = _collect("BRANCH-MK-02")
    bridge_port = next(i for i in snapshot.interfaces if i.name == "ether2")
    assert bridge_port.mode.value == "bridge"
    assert bridge_port.native_vlan == 10
    routed = next(i for i in snapshot.interfaces if i.name == "ether3")
    assert routed.ip_address == "192.0.2.5"
    assert routed.prefix_len == 30
    isp = _collect("RTR-ISP-MK01")
    ospf = next(i for i in isp.interfaces if i.name == "sfp-sfpplus1")
    assert ospf.ospf_hello == 30
    assert ospf.ospf_dead == 120
    assert ospf.ospf_area == "0.0.0.0"


def test_linux_parsea_hostname_interfaces_y_vecinos():
    snapshot = _collect("SRV-APP-LNX01")
    assert snapshot.device.vendor.value == "linux"
    assert snapshot.device.hostname == "SRV-APP-LNX01"
    assert snapshot.device.role.value == "server"
    assert snapshot.device.model == "ProLiant DL360 Gen10"
    eth0 = next(i for i in snapshot.interfaces if i.name == "eth0")
    assert eth0.mode.value == "routed"
    assert eth0.ip_address == "10.20.0.60"
    assert eth0.prefix_len == 24
    assert eth0.mtu == 1500
    assert eth0.speed_mbps == 1000
    assert eth0.duplex == "full"
    assert eth0.is_up is True
    neighbor = next(n for n in snapshot.neighbors if n.remote_hostname == "CORE-CISCO-01")
    assert neighbor.local_interface == "eth0"
    assert neighbor.remote_interface == "GigabitEthernet1/0/25"


def test_configuracion_sanitizada():
    snapshot = _collect("DIST-HUAWEI-01")
    assert "public" not in snapshot.device.raw_config
    assert REDACTED_EXPECTED in snapshot.device.raw_config


REDACTED_EXPECTED = "***REDACTED***"
