"""Driver HPE Aruba AOS-CX.

La configuracion es jerarquica: los subcomandos van indentados bajo "interface". El acceso
se declara con "vlan <id>" y el trunk con "vlan trunk allowed".
"""

from __future__ import annotations

import ipaddress
import re

from ..models.schemas import DiscoveryProtocol, Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver


class ArubaDriver(BaseDeviceDriver):
    vendor = "aruba"
    family = "aruba_aoscx"
    os_name = "AOS-CX"
    supported_methods = ("restapi", "ssh")
    cli_commands = (
        "show version",
        "show running-config",
        "show lldp neighbor-info detail",
        "show spanning-tree detail",
        "show interface brief",
        "show vlan",
        "show ip route",
    )
    api_endpoints = (
        "/rest/v10.04/system/interfaces/%2A/lldp_neighbors?attributes=neighbor_info&depth=2",
        "/rest/v10.04/system/vlans",
    )

    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        match = re.search(r"Software Version:\s*([\w.()]+)", output)
        if match:
            data["os_version"] = match.group(1)
        model = re.search(r"^Aruba\s+(.+?)\s*\(", output, re.MULTILINE)
        if model:
            data["model"] = model.group(1)
        serial = re.search(r"^Serial Number:\s*(\S+)", output, re.MULTILINE)
        if serial:
            data["serial"] = serial.group(1)
        return data

    def parse_interfaces(self, config: str) -> list[Interface]:
        interfaces: list[Interface] = []
        current: Interface | None = None
        for raw in (config or "").splitlines():
            if raw.startswith("interface "):
                if current is not None:
                    interfaces.append(current)
                current = Interface(
                    device_id="",
                    name=raw.split(None, 1)[1].strip(),
                    mode=InterfaceMode.UNKNOWN,
                )
                continue
            if current is None:
                continue
            stripped = raw.strip()
            if not stripped or stripped == "!":
                continue
            self._apply_line(current, stripped)
        if current is not None:
            interfaces.append(current)
        return interfaces

    def _apply_line(self, interface: Interface, line: str) -> None:
        if line.startswith("description "):
            interface.description = line.split(None, 1)[1].strip()
            interface.alias = interface.description
        elif line.startswith("vlan trunk native "):
            interface.mode = InterfaceMode.TRUNK
            interface.native_vlan = _int_or_none(line.split()[-1])
        elif line.startswith("vlan trunk allowed "):
            interface.mode = InterfaceMode.TRUNK
            interface.allowed_vlans = _parse_vlan_list(line.split("allowed", 1)[1])
        elif line.startswith("vlan "):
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
        elif line.startswith("spanning-tree mode "):
            interface.stp_mode = line.split()[-1].lower()
        elif line == "spanning-tree bpdu-guard enable":
            interface.bpdu_guard = True
        elif line == "no spanning-tree bpdu-guard":
            interface.bpdu_guard = False
        elif line.startswith("spanning-tree loop-protect"):
            interface.loop_protect = True
        elif line == "no shutdown":
            interface.is_up = True
        elif line == "shutdown":
            interface.is_up = False

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        neighbors: list[Neighbor] = []
        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line or line.lower().startswith("local intf"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            neighbor = Neighbor(
                local_device_id="",
                local_interface=parts[0],
                remote_hostname=parts[1],
                protocol=DiscoveryProtocol.LLDP,
            )
            if len(parts) >= 3:
                neighbor.remote_interface = parts[2]
            if len(parts) >= 4:
                neighbor.remote_ip = parts[3]
            neighbors.append(neighbor)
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
    vlans: list[int] = []
    for chunk in value.replace(" ", ",").split(","):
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
