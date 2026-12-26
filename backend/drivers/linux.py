"""Driver de hosts Linux (servidores y endpoints del laboratorio).

El fixture del laboratorio usa un formato de host Linux simplificado: bloques
"interface" con los atributos por linea. Ademas se reconocen los formatos reales
de iproute2 que devuelve el equipo:

- "ip -brief address": "eth0 UP 10.20.0.60/24"
- "ip link show": "2: eth0: <BROADCAST,UP,LOWER_UP> mtu 1500 ... state UP"

Los vecinos se leen en texto LLDP, con el mismo parser que usan los switches.
"""

from __future__ import annotations

import re

from ..models.schemas import Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver
from .lldp import parse_lldp_neighbors

# "ip -brief address": nombre, estado y direccion con prefijo.
_BRIEF_RE = re.compile(r"^(?P<name>\S+)\s+(?P<state>UP|DOWN|UNKNOWN)\b(?P<rest>.*)$")
# "ip link show": indice, nombre, flags y resto de la linea.
_LINK_RE = re.compile(
    r"^(?P<index>\d+):\s+(?P<name>[^:@]+):\s*(?:<(?P<flags>[^>]*)>)?\s*(?P<rest>.*)$"
)
_IPV4_CIDR = re.compile(r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})/(?P<prefix>\d{1,2})\b")
_MTU_RE = re.compile(r"\bmtu\s+(?P<mtu>\d+)")
_STATE_RE = re.compile(r"\bstate\s+(?P<state>\w+)")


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
    netconf_supported: bool = False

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

        def upsert(name: str) -> Interface:
            for iface in interfaces:
                if iface.name == name:
                    return iface
            iface = Interface(device_id="", name=name, mode=InterfaceMode.ROUTED)
            interfaces.append(iface)
            return iface

        for raw in (config or "").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            # Bloque simplificado del laboratorio: "interface eth0".
            if line.startswith("interface "):
                current = upsert(line.split(None, 1)[1].strip())
                continue
            if current is not None and self._apply_attribute(current, line):
                continue

            # "ip -brief address".
            brief = _BRIEF_RE.match(line)
            if brief:
                current = upsert(brief.group("name"))
                current.is_up = brief.group("state") == "UP"
                address = _IPV4_CIDR.search(brief.group("rest"))
                if address:
                    current.ip_address = address.group("ip")
                    current.prefix_len = int(address.group("prefix"))
                continue

            # "ip link show".
            link = _LINK_RE.match(line)
            if link:
                current = upsert(link.group("name"))
                mtu = _MTU_RE.search(link.group("rest"))
                if mtu:
                    current.mtu = int(mtu.group("mtu"))
                state = _STATE_RE.search(link.group("rest"))
                flags = (link.group("flags") or "").split(",")
                if state:
                    valor = state.group("state")
                    current.is_up = valor == "UP" or (valor != "DOWN" and "UP" in flags)
                elif "UP" in flags:
                    current.is_up = True
                elif "DOWN" in flags:
                    current.is_up = False
                continue
        return interfaces

    def _apply_attribute(self, interface: Interface, line: str) -> bool:
        """Aplica una linea de atributo del bloque simplificado del laboratorio."""
        if line.startswith("address "):
            value = line.split(None, 1)[1].strip()
            ip, _, prefix = value.partition("/")
            interface.ip_address = ip
            interface.prefix_len = int(prefix) if prefix.isdigit() else None
            return True
        if line.startswith("mtu "):
            interface.mtu = int(line.split()[-1])
            return True
        if line.startswith("speed "):
            interface.speed_mbps = int(line.split()[-1])
            return True
        if line.startswith("duplex "):
            interface.duplex = line.split()[-1].lower()
            return True
        if line.startswith("state "):
            interface.is_up = line.split()[-1].lower() == "up"
            return True
        return False

    def _interface_source(self, outputs: dict[str, str], config: str) -> str:
        """Las interfaces salen de "ip -brief address" e "ip link show"."""
        partes = [
            outputs[cmd] for cmd in self.cli_commands if cmd.startswith("ip ") and outputs.get(cmd)
        ]
        return "\n".join(partes) if partes else config

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        return parse_lldp_neighbors(output)
