"""Driver MikroTik RouterOS v7.

Trabaja sobre el formato /export terse: secciones que empiezan con "/" y lineas
add/set con pares clave=valor. El protocolo de descubrimiento se infiere de la plataforma
del vecino: RouterOS anuncia MNDP, en cambio Cisco se ve por CDP.
"""

from __future__ import annotations

import ipaddress
import re

from ..models.schemas import DiscoveryProtocol, Interface, InterfaceMode, Neighbor
from .base import BaseDeviceDriver

_KV_RE = re.compile(r'([A-Za-z][\w-]*)=("[^"]*"|\S+)')
_SPEED_MAP = {
    "1gbps": 1000,
    "100mbps": 100,
    "10mbps": 10,
    "1mbps": 1,
}


class MikroTikDriver(BaseDeviceDriver):
    vendor = "mikrotik"
    family = "mikrotik_routeros"
    os_name = "RouterOS"
    supported_methods = ("restapi", "ssh")
    cli_commands = (
        "/system/resource/print",
        "/export terse",
        "/ip/neighbor/print detail",
        "/interface/bridge/port/print",
        "/ip/firewall/filter/print",
        "/ip/route/print",
    )
    api_endpoints = (
        "/rest/system/resource",
        "/rest/ip/neighbor",
        "/rest/interface/bridge/port",
        "/rest/ip/firewall/filter",
        "/rest/ip/route",
    )

    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        version = re.search(r"version:\s*([\w.()]+)", output)
        if version:
            data["os_version"] = version.group(1)
        board = re.search(r"board-name:\s*(\S+)", output)
        if board:
            data["model"] = board.group(1)
        serial = re.search(r"serial-number:\s*(\S+)", output)
        if serial:
            data["serial"] = serial.group(1)
        return data

    # ------------------------------------------------------------------
    @staticmethod
    def _sections(text: str) -> list[tuple[str, list[str]]]:
        sections: list[tuple[str, list[str]]] = []
        current_path = ""
        current_lines: list[str] = []
        for raw in (text or "").splitlines():
            line = raw.rstrip()
            if line.startswith("/"):
                if current_path:
                    sections.append((current_path, current_lines))
                current_path = line.strip()
                current_lines = []
            elif current_path:
                current_lines.append(line.strip())
        if current_path:
            sections.append((current_path, current_lines))
        return sections

    @staticmethod
    def _kv(line: str) -> dict[str, str]:
        return {m.group(1): m.group(2).strip('"') for m in _KV_RE.finditer(line)}

    def parse_interfaces(self, config: str) -> list[Interface]:
        interfaces: dict[str, Interface] = {}
        ospf_instance: dict[str, str] = {}

        for path, lines in self._sections(config):
            if path == "/interface ethernet" or path == "/interface wireless":
                for line in lines:
                    if not line.startswith(("add ", "set ")):
                        continue
                    kv = self._kv(line)
                    name = kv.get("name")
                    if not name:
                        continue
                    interface = interfaces.setdefault(
                        name, Interface(device_id="", name=name, mode=InterfaceMode.UNKNOWN)
                    )
                    if "mtu" in kv:
                        interface.mtu = _int_or_none(kv["mtu"])
                    if "advertise-speed" in kv:
                        interface.speed_mbps = _SPEED_MAP.get(
                            kv["advertise-speed"].lower()
                        )
                    if "comment" in kv:
                        interface.description = kv["comment"]
                        interface.alias = kv["comment"]
                    if "disabled" in kv:
                        interface.is_up = kv["disabled"].lower() != "yes"
                    if "type" in kv and kv["type"] == "bridge":
                        interface.mode = InterfaceMode.BRIDGE
            elif path == "/interface bridge port":
                for line in lines:
                    if not line.startswith(("add ", "set ")):
                        continue
                    kv = self._kv(line)
                    name = kv.get("interface")
                    if not name:
                        continue
                    interface = interfaces.setdefault(
                        name, Interface(device_id="", name=name, mode=InterfaceMode.BRIDGE)
                    )
                    interface.mode = InterfaceMode.BRIDGE
                    if "pvid" in kv:
                        interface.native_vlan = _int_or_none(kv["pvid"])
            elif path == "/ip address":
                for line in lines:
                    if not line.startswith(("add ", "set ")):
                        continue
                    kv = self._kv(line)
                    address = kv.get("address", "")
                    name = kv.get("interface", "")
                    if "/" not in address or not name:
                        continue
                    ip, _, prefix = address.partition("/")
                    interface = interfaces.setdefault(
                        name, Interface(device_id="", name=name, mode=InterfaceMode.UNKNOWN)
                    )
                    interface.ip_address = ip
                    interface.prefix_len = _int_or_none(prefix)
                    if interface.mode is InterfaceMode.UNKNOWN:
                        interface.mode = InterfaceMode.ROUTED
            elif path == "/routing ospf instance":
                for line in lines:
                    if not line.startswith(("add ", "set ")):
                        continue
                    ospf_instance = self._kv(line)
            elif path == "/routing ospf interface-template":
                for line in lines:
                    if not line.startswith(("add ", "set ")):
                        continue
                    kv = self._kv(line)
                    name = kv.get("interface")
                    if not name:
                        continue
                    interface = interfaces.setdefault(
                        name, Interface(device_id="", name=name, mode=InterfaceMode.UNKNOWN)
                    )
                    interface.ospf_area = kv.get("area", "")
                    if ospf_instance.get("hello-interval"):
                        interface.ospf_hello = _int_or_none(
                            ospf_instance["hello-interval"].rstrip("s")
                        )
                    if ospf_instance.get("dead-interval"):
                        interface.ospf_dead = _int_or_none(
                            ospf_instance["dead-interval"].rstrip("s")
                        )
                    if ospf_instance.get("area") and not interface.ospf_area:
                        interface.ospf_area = ospf_instance["area"]

        return list(interfaces.values())

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        neighbors: list[Neighbor] = []
        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line or not ("interface=" in line or "address=" in line):
                continue
            kv = self._kv(line)
            local_if = kv.get("interface", "")
            if not local_if:
                continue
            platform = kv.get("platform", "")
            if "mikrotik" in platform.lower() or "routeros" in platform.lower():
                protocol = DiscoveryProtocol.MNDP
            elif "cisco" in platform.lower():
                protocol = DiscoveryProtocol.CDP
            else:
                protocol = DiscoveryProtocol.LLDP
            neighbors.append(
                Neighbor(
                    local_device_id="",
                    local_interface=local_if,
                    remote_hostname=kv.get("identity", "").split(".")[0],
                    remote_ip=kv.get("address", ""),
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
