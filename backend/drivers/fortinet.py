"""Driver Fortinet FortiOS 7.x.

La configuracion se lee de bloques "config ... / edit <id> / set <clave> <valor>". Las
politicas de firewall llegan en JSON desde el endpoint CMDB o en texto plano.
"""

from __future__ import annotations

import json
import re

from ..models.schemas import (
    DiscoveryProtocol,
    FirewallPolicy,
    Interface,
    InterfaceMode,
    Neighbor,
)
from .base import WEAK_SNMP_COMMUNITIES, BaseDeviceDriver


class FortinetDriver(BaseDeviceDriver):
    vendor = "fortinet"
    family = "fortinet_fortios"
    os_name = "FortiOS"
    supported_methods = ("restapi", "ssh")
    # El firewall siempre publica politicas: si el fixture falta, es un error.
    optional_mock_keys: tuple[str, ...] = ()
    cli_commands = (
        "get system status",
        "show full-configuration",
        "get router info routing-table all",
        "diagnose lldprx neighbor summary",
        "show firewall policy",
    )
    api_endpoints = (
        "/api/v2/cmdb/system/interface",
        "/api/v2/cmdb/firewall/policy",
        "/api/v2/monitor/system/status",
        "/api/v2/monitor/router/ipv4",
        "/api/v2/monitor/system/config/backup?scope=global",
    )

    def parse_version(self, output: str) -> dict[str, str]:
        data: dict[str, str] = {}
        version = re.search(r"Version:\s*(\S+)\s+v([\w.]+)", output)
        if version:
            data["model"] = version.group(1)
            data["os_version"] = version.group(2)
        serial = re.search(r"Serial-Number:\s*(\S+)", output)
        if serial:
            data["serial"] = serial.group(1)
        hostname = re.search(r"Host Name:\s*(\S+)", output)
        if hostname:
            data["hostname"] = hostname.group(1)
        return data

    # ------------------------------------------------------------------
    def parse_interfaces(self, config: str) -> list[Interface]:
        interfaces: list[Interface] = []
        current: Interface | None = None
        section = ""
        for raw in (config or "").splitlines():
            stripped = raw.strip()
            if stripped.startswith("config "):
                section = stripped
                if current is not None:
                    interfaces.append(current)
                    current = None
                continue
            if stripped == "end":
                section = ""
                if current is not None:
                    interfaces.append(current)
                    current = None
                continue
            if stripped.startswith("edit "):
                if section != "config system interface":
                    continue
                if current is not None:
                    interfaces.append(current)
                name = stripped.split(None, 1)[1].strip().strip('"')
                current = Interface(
                    device_id="",
                    name=name,
                    mode=InterfaceMode.ROUTED,
                    description="",
                )
                continue
            if current is None:
                continue
            if stripped.startswith("set ip "):
                parts = stripped.split()
                current.ip_address = parts[2]
                current.prefix_len = _prefix_from_mask(parts[3])
            elif stripped.startswith("set allowaccess "):
                current.description = ""
                current.alias = "allowaccess " + stripped.split()[-1]
            elif stripped.startswith("set interface "):
                current.alias = current.alias or stripped.split("set interface", 1)[1].strip().strip('"')
        if current is not None:
            interfaces.append(current)
        return interfaces

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        """Lee el bloque de diagnose lldprx neighbor summary.

        Cada vecino ocupa un bloque con Chassis id, Port e IP: el registro se completa
        cuando empieza el siguiente bloque, no en la linea del puerto.
        """
        neighbors: list[Neighbor] = []
        chassis = ""
        port = ""
        ip_address = ""

        def flush() -> None:
            nonlocal chassis, port, ip_address
            if chassis and port:
                neighbors.append(
                    Neighbor(
                        local_device_id="",
                        local_interface="",
                        remote_hostname=chassis.split(".")[0],
                        remote_ip=ip_address,
                        remote_interface=port,
                        protocol=DiscoveryProtocol.LLDP,
                    )
                )
            chassis = port = ip_address = ""

        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("Chassis id:"):
                flush()
                chassis = line.split(":", 1)[1].strip()
            elif line.startswith("Port:"):
                port = line.split(":", 1)[1].strip()
            elif line.startswith("IP:"):
                ip_address = line.split(":", 1)[1].strip()
        flush()
        return neighbors

    def detect_snmp_community(self, config: str) -> tuple[bool, bool]:
        """Veredicto sobre la community SNMP de FortiOS.

        Ademas de las formas genericas, FortiOS declara la community en un
        bloque propio: "config system snmp community / edit 1 / set community".
        """
        presente, debil = super().detect_snmp_community(config)
        if presente:
            return presente, debil
        section = ""
        for raw in (config or "").splitlines():
            line = raw.strip()
            if line.startswith("config "):
                section = line
                continue
            if line == "end":
                section = ""
                continue
            if section != "config system snmp community":
                continue
            match = re.match(r"(?i)set\s+(?:name|community)\s+(.+)$", line)
            if not match:
                continue
            value = match.group(1).strip().strip('"').strip("'")
            if not value:
                continue
            presente = True
            if value.lower() in WEAK_SNMP_COMMUNITIES:
                debil = True
        return presente, debil

    def parse_firewall_policies(self, output: str) -> list[FirewallPolicy]:
        text = (output or "").strip()
        if not text:
            return []
        if text.startswith("{"):
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                return []
            return [self._policy_from_json(item) for item in data.get("results", [])]
        return self._policies_from_text(text)

    def _policy_from_json(self, item: dict) -> FirewallPolicy:
        services = item.get("service", [])
        if isinstance(services, list):
            service_names = [
                s.get("name", "") if isinstance(s, dict) else str(s) for s in services
            ]
        else:
            service_names = [str(services)]
        src = item.get("srcintf", [])
        dst = item.get("dstintf", [])
        srcaddr = item.get("srcaddr", [])
        dstaddr = item.get("dstaddr", [])
        return FirewallPolicy(
            device_id="",
            policy_id=str(item.get("policyid", "")),
            name=item.get("name", ""),
            src=_join(src),
            dst=_join(dst),
            srcaddr=_join_values(srcaddr),
            dstaddr=_join_values(dstaddr),
            srcintf=_join_values(src),
            dstintf=_join_values(dst),
            action=item.get("action", "accept"),
            service=" ".join(n for n in service_names if n) or "ALL",
            schedule=item.get("schedule", "always"),
            utm_enabled=bool(item.get("utm-profile")),
            ips_enabled=bool(item.get("ips-sensor")),
            log_enabled=str(item.get("logtraffic", "")).lower() in {"all", "enable"},
            nat=str(item.get("nat", "")).lower() == "enable",
        )

    def _policies_from_text(self, text: str) -> list[FirewallPolicy]:
        policies: list[FirewallPolicy] = []
        current: dict[str, str] = {}
        policy_id = ""
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("edit "):
                if current:
                    policies.append(self._policy_from_flat(policy_id, current))
                policy_id = line.split(None, 1)[1].strip()
                current = {}
                continue
            if line.startswith("set ") and policy_id:
                key, _, value = line[4:].partition(" ")
                current[key.strip()] = value.strip().strip('"')
        if current:
            policies.append(self._policy_from_flat(policy_id, current))
        return policies

    def _policy_from_flat(self, policy_id: str, flat: dict[str, str]) -> FirewallPolicy:
        return FirewallPolicy(
            device_id="",
            policy_id=policy_id,
            name=flat.get("name", ""),
            src=flat.get("srcintf", "any"),
            dst=flat.get("dstintf", "any"),
            srcaddr=flat.get("srcaddr", ""),
            dstaddr=flat.get("dstaddr", ""),
            srcintf=flat.get("srcintf", ""),
            dstintf=flat.get("dstintf", ""),
            action=flat.get("action", "accept"),
            service=flat.get("service", "ALL"),
            schedule=flat.get("schedule", "always"),
            utm_enabled=bool(flat.get("utm-profile")),
            ips_enabled=bool(flat.get("ips-sensor")),
            log_enabled=flat.get("logtraffic", "").lower() == "all",
            nat=flat.get("nat", "").lower() == "enable",
        )


def _join(values) -> str:
    if isinstance(values, str):
        return values
    return " ".join(str(v) for v in values) if values else "any"


def _join_values(values) -> str:
    """Une una lista de valores de la politica; cadena vacia si no hay ninguno."""
    if isinstance(values, str):
        return values
    return " ".join(str(v) for v in values if v)


def _prefix_from_mask(mask: str) -> int | None:
    import ipaddress

    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None
