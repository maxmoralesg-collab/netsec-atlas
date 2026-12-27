"""Driver Huawei VRP.

Distingue la VLAN nativa por "port trunk pvid vlan", el separador de VLANs por espacio,
los bloques terminados en # y el modo STP por interfaz.
"""

from __future__ import annotations

import ipaddress
import re

from ..models.schemas import DiscoveryProtocol, Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver


class HuaweiDriver(BaseDeviceDriver):
    vendor = "huawei"
    family = "huawei_vrp"
    os_name = "VRP"
    # Huawei VRP se recoge por NETCONF o por SSH: no expone un API REST
    # propio, asi que el metodo restapi no se declara como soportado.
    supported_methods = ("netconf", "ssh")
    cli_commands = (
        "display version",
        "display current-configuration",
        "display lldp neighbor brief",
        "display stp brief",
        "display interface brief",
        "display eth-trunk",
        "display ip routing-table",
    )
    netconf_supported = True

    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        match = re.search(r"Version ([\w.]+)", output)
        if match:
            data["os_version"] = match.group(1)
        model = re.search(r"HUAWEI\s+(\S+)\s+Routing Switch", output)
        if model:
            data["model"] = model.group(1)
        serial = re.search(r"^Device serial number\s*:\s*(\S+)", output, re.MULTILINE)
        if serial:
            data["serial"] = serial.group(1)
        return data

    def parse_interfaces(self, config: str) -> list[Interface]:
        interfaces: list[Interface] = []
        current: Interface | None = None
        for raw in (config or "").splitlines():
            stripped = raw.strip()
            if stripped.startswith("interface "):
                if current is not None:
                    interfaces.append(current)
                current = Interface(
                    device_id="",
                    name=stripped.split(None, 1)[1].strip(),
                    mode=InterfaceMode.UNKNOWN,
                )
                continue
            if current is None:
                continue
            if stripped == "#" or stripped == "!":
                interfaces.append(current)
                current = None
                continue
            self._apply_line(current, stripped)
        if current is not None:
            interfaces.append(current)
        return interfaces

    def _apply_line(self, interface: Interface, line: str) -> None:
        if line.startswith("description "):
            interface.description = line.split(None, 1)[1].strip()
            interface.alias = interface.description
        elif line.startswith("port link-type trunk"):
            interface.mode = InterfaceMode.TRUNK
        elif line.startswith("port link-type access"):
            interface.mode = InterfaceMode.ACCESS
        elif line.startswith("port trunk allow-pass vlan "):
            interface.allowed_vlans = _parse_vlan_space_list(line.split("vlan", 1)[1])
        elif line.startswith("port trunk pvid vlan "):
            interface.native_vlan = _int_or_none(line.split()[-1])
        elif line.startswith("port default vlan "):
            interface.mode = InterfaceMode.ACCESS
            interface.native_vlan = _int_or_none(line.split()[-1])
        elif line.startswith("port mtu "):
            interface.mtu = _int_or_none(line.split()[-1])
        elif line.startswith("speed "):
            interface.speed_mbps = _int_or_none(line.split()[-1])
        elif line.startswith("duplex "):
            interface.duplex = line.split()[-1].lower()
        elif line.startswith("stp mode "):
            interface.stp_mode = line.split()[-1].lower()
        elif line.startswith("stp root-protection"):
            interface.loop_protect = True
        elif line.startswith("stp edged-port enable"):
            interface.stp_enabled = True
            interface.loop_protect = True
        elif line.startswith("lldp disable"):
            interface.lldp_enabled = False
        elif line.startswith("ip address "):
            parts = line.split()
            interface.ip_address = parts[2]
            interface.prefix_len = _prefix_from_mask(parts[3])
            if interface.mode is InterfaceMode.UNKNOWN:
                interface.mode = InterfaceMode.ROUTED
        elif line == "shutdown":
            interface.is_up = False
        elif line == "undo shutdown":
            interface.is_up = True

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        neighbors: list[Neighbor] = []
        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line or line.lower().startswith("interface"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            local_if, neighbor_id, _ne_vlan, _time, proto = parts[0], parts[1], parts[2], parts[3], parts[4]
            protocol = (
                DiscoveryProtocol.CDP if proto.upper() == "CDP" else DiscoveryProtocol.LLDP
            )
            neighbors.append(
                Neighbor(
                    local_device_id="",
                    local_interface=local_if,
                    remote_hostname=neighbor_id,
                    remote_interface="",
                    protocol=protocol,
                )
            )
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


def _parse_vlan_space_list(value: str) -> list[int]:
    vlans: list[int] = []
    for chunk in value.split():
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
