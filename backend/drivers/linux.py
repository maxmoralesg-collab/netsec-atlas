"""Driver de hosts Linux (servidores y endpoints del laboratorio).

El fixture usa un formato de host Linux simplificado: bloques "interface" con los
atributos por linea y los vecinos en texto LLDP, el mismo que usan los switches.
"""

from __future__ import annotations

import re

from ..models.schemas import Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver
from .lldp import parse_lldp_neighbors


class LinuxDriver(BaseDeviceDriver):
    vendor = "linux"
    family = "linux_host"
    os_name = "Linux"
    supported_methods = ("ssh",)
    cli_commands = (
        "uname -a",
        "ip -brief address",
        "ip link show",
        "lldpcli show neighbors",
    )
    api_endpoints = ()
    netconf_supported = False

    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        match = re.search(r"^Linux\s+(\S+)\s+(\S+)", output or "", re.MULTILINE)
        if match:
            data["hostname"] = match.group(1)
            data["os_version"] = match.group(2)
        model = re.search(r"^Model:\s*(.+)$", output or "", re.MULTILINE)
        if model:
            data["model"] = model.group(1).strip()
        serial = re.search(r"^Serial:\s*(.+)$", output or "", re.MULTILINE)
        if serial:
            data["serial"] = serial.group(1).strip()
        return data

    def parse_interfaces(self, config: str) -> list[Interface]:
        interfaces: list[Interface] = []
        current: Interface | None = None
        for raw in (config or "").splitlines():
            line = raw.strip()
            if line.startswith("interface "):
                if current is not None:
                    interfaces.append(current)
                current = Interface(
                    device_id="",
                    name=line.split(None, 1)[1].strip(),
                    mode=InterfaceMode.ROUTED,
                )
                continue
            if current is None:
                continue
            if line.startswith("address "):
                value = line.split(None, 1)[1].strip()
                ip, _, prefix = value.partition("/")
                current.ip_address = ip
                current.prefix_len = int(prefix) if prefix.isdigit() else None
            elif line.startswith("mtu "):
                current.mtu = int(line.split()[-1])
            elif line.startswith("speed "):
                current.speed_mbps = int(line.split()[-1])
            elif line.startswith("duplex "):
                current.duplex = line.split()[-1].lower()
            elif line.startswith("state "):
                current.is_up = line.split()[-1].lower() == "up"
        if current is not None:
            interfaces.append(current)
        return interfaces

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        return parse_lldp_neighbors(output)
