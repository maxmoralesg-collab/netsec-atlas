"""Driver Cisco IOS-XE / NX-OS.

Parsea la sintaxis clasica de IOS: bloques "interface", spanning-tree global, OSPF con
areas y vecinos CDP/LLDP con marcas de seccion que identifican el protocolo usado.
"""

from __future__ import annotations

import ipaddress
import re

from ..models.schemas import DiscoveryProtocol, Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver

_SPEED_RE = re.compile(r"^(\d+)$")


class CiscoDriver(BaseDeviceDriver):
    vendor = "cisco"
    family = "cisco_ios"
    os_name = "IOS"
    supported_methods = ("restconf", "netconf", "ssh")
    cli_commands = (
        "show version",
        "show running-config",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show spanning-tree detail",
        "show interfaces status",
        "show ip route",
        "show ip ospf neighbor",
    )
    api_endpoints = (
        "/restconf/data/ietf-interfaces:interfaces",
        "/restconf/data/native",
    )
    netconf_supported = True

    # ------------------------------------------------------------------
    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        if "IOS XE" in output:
            data["os_name"] = "IOS-XE"
            match = re.search(r"IOS XE Software, Version ([\w.()]+)", output)
        else:
            data["os_name"] = "IOS"
            match = re.search(r"Version ([\w.()]+),", output)
        if match:
            data["os_version"] = match.group(1)
        model = re.search(r"^Model Number\s*:\s*(.+)$", output, re.MULTILINE)
        if model:
            data["model"] = model.group(1).strip()
        serial = re.search(r"^System Serial Number\s*:\s*(\S+)", output, re.MULTILINE)
        if serial:
            data["serial"] = serial.group(1).strip()
        return data

    # ------------------------------------------------------------------
    def parse_interfaces(self, config: str) -> list[Interface]:
        lines = (config or "").splitlines()
        global_stp_mode = ""
        stp_priority: int | None = None
        ospf_networks: list[tuple[str, int, str]] = []
        for line in lines:
            stripped = line.strip()
            if stripped.startswith("spanning-tree mode "):
                global_stp_mode = stripped.split()[-1].lower()
            elif stripped.startswith("spanning-tree vlan ") and "priority" in stripped:
                parts = stripped.split()
                try:
                    stp_priority = int(parts[-1])
                except ValueError:
                    pass
            elif stripped.startswith("network ") and "area" in stripped:
                parts = stripped.split()
                if len(parts) >= 5:
                    ospf_networks.append((parts[1], parts[2], parts[4]))

        interfaces: list[Interface] = []
        current: Interface | None = None
        for raw in lines:
            if raw.startswith("interface "):
                if current is not None:
                    interfaces.append(current)
                current = Interface(
                    device_id="",
                    name=raw.split(None, 1)[1].strip(),
                    mode=InterfaceMode.UNKNOWN,
                    stp_mode=global_stp_mode,
                    stp_priority=stp_priority,
                )
                continue
            if current is None:
                continue
            if raw.strip() == "!" or raw.startswith("!"):
                interfaces.append(current)
                current = None
                continue
            self._apply_line(current, raw.strip())

        if current is not None:
            interfaces.append(current)

        for interface in interfaces:
            if interface.ospf_area:
                continue
            for network, wildcard, area in ospf_networks:
                if not interface.ip_address:
                    continue
                try:
                    net = ipaddress.ip_network(f"{network}/{ipaddress.IPv4Network('0.0.0.0/' + wildcard).prefixlen}", strict=False)
                except ValueError:
                    continue
                try:
                    if ipaddress.ip_address(interface.ip_address) in net:
                        interface.ospf_area = area
                        break
                except ValueError:
                    continue
        return interfaces

    def _apply_line(self, interface: Interface, line: str) -> None:
        if line.startswith("description "):
            interface.description = line.split(None, 1)[1].strip()
            interface.alias = interface.description
        elif line == "no switchport":
            interface.mode = InterfaceMode.ROUTED
        elif line.startswith("switchport mode trunk"):
            interface.mode = InterfaceMode.TRUNK
        elif line.startswith("switchport mode access"):
            interface.mode = InterfaceMode.ACCESS
        elif line.startswith("switchport trunk native vlan "):
            interface.native_vlan = _int_or_none(line.split()[-1])
        elif line.startswith("switchport trunk allowed vlan "):
            interface.allowed_vlans = _parse_vlan_list(line.split()[-1])
        elif line.startswith("switchport access vlan "):
            interface.mode = InterfaceMode.ACCESS
            interface.native_vlan = _int_or_none(line.split()[-1])
        elif line.startswith("speed "):
            value = line.split()[-1]
            interface.speed_mbps = _int_or_none(value)
        elif line.startswith("duplex "):
            interface.duplex = line.split()[-1].lower()
        elif line.startswith("mtu "):
            interface.mtu = _int_or_none(line.split()[-1])
        elif line.startswith("ip address "):
            parts = line.split()
            interface.ip_address = parts[2]
            interface.prefix_len = _prefix_from_mask(parts[3])
            if interface.mode is InterfaceMode.UNKNOWN:
                interface.mode = InterfaceMode.ROUTED
        elif line.startswith("ip ospf timer hello "):
            interface.ospf_hello = _int_or_none(line.split()[-1])
        elif line.startswith("ip ospf timer dead "):
            interface.ospf_dead = _int_or_none(line.split()[-1])
        elif line == "spanning-tree bpduguard enable":
            interface.bpdu_guard = True
        elif line == "no spanning-tree bpduguard enable":
            interface.bpdu_guard = False
        elif "loopguard" in line:
            interface.loop_protect = True
        elif line == "shutdown":
            interface.is_up = False
        elif line == "no shutdown":
            interface.is_up = True

    # ------------------------------------------------------------------
    def parse_neighbors(self, output: str) -> list[Neighbor]:
        neighbors: list[Neighbor] = []
        protocol = DiscoveryProtocol.LLDP
        hostname = ""
        ip_address = ""
        local_if = ""
        remote_if = ""

        def flush() -> None:
            nonlocal hostname, ip_address, local_if, remote_if
            if hostname and local_if:
                neighbors.append(
                    Neighbor(
                        local_device_id="",
                        local_interface=local_if,
                        remote_hostname=hostname.split(".")[0],
                        remote_ip=ip_address,
                        remote_interface=remote_if,
                        protocol=protocol,
                    )
                )
            hostname = ip_address = local_if = remote_if = ""

        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("!") or line.lower().startswith("show "):
                flush()
                low = line.lower()
                protocol = (
                    DiscoveryProtocol.CDP if "cdp" in low else DiscoveryProtocol.LLDP
                )
                continue
            if line.startswith("Device ID:"):
                hostname = line.split(":", 1)[1].strip()
            elif line.startswith("IP address:"):
                ip_address = line.split(":", 1)[1].strip()
            elif line.startswith("Interface:"):
                rest = line.split(":", 1)[1].strip()
                if "Port ID (outgoing port):" in rest:
                    local_part, remote_part = rest.split("Port ID (outgoing port):", 1)
                else:
                    local_part, remote_part = rest.split("Port ID:", 1)
                local_if = local_part.strip().rstrip(",")
                remote_if = remote_part.strip()
        flush()
        return neighbors


def _int_or_none(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _prefix_from_mask(mask: str) -> int | None:
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def _parse_vlan_list(value: str) -> list[int]:
    if value.lower() == "all":
        return []
    vlans: list[int] = []
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            try:
                vlans.extend(range(int(start), int(end) + 1))
            except ValueError:
                continue
        else:
            try:
                vlans.append(int(chunk))
            except ValueError:
                continue
    return sorted(set(vlans))
