"""Auditor de hardening de CLI y de servicios de gestion.

Cubre Telnet, SNMP con community debil, servicios de administracion expuestos en la WAN y
resolvers DNS abiertos.
"""

from __future__ import annotations

import re

from ..auditor_context import AuditContext

RULE_TELNET = "cli.telnet_enabled"
RULE_SNMP = "cli.snmp_weak_community"
RULE_MGMT_WAN = "cli.management_exposed_on_wan"
RULE_OPEN_DNS = "cli.open_dns_resolver"

WEAK_COMMUNITIES = {"public", "private", "cisco", "community", "admin", "monitor"}
MANAGEMENT_SERVICES = {"winbox", "api", "www", "www-ssl", "ftp", "telnet", "ssh"}


def _is_wan(interface) -> bool:
    haystack = f"{interface.name} {interface.description} {interface.alias}".lower()
    return "wan" in haystack or interface.name.lower().startswith("wan")


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []
    for device_id, device in ctx.devices.items():
        config = ctx.config_of(device_id)
        if not config:
            continue

        if re.search(r"(?im)^\s*transport\s+input[^\n]*\btelnet\b", config) or re.search(
            r"(?im)^\s*telnet\s+\d", config
        ):
            findings.append(
                {
                    "rule": RULE_TELNET,
                    "title": "Telnet habilitado: las credenciales viajan en texto plano",
                    "description": (
                        f"{device_id} acepta sesiones Telnet. Los usuarios y contrasenas "
                        "viajan sin cifrar y quedan expuestos a cualquier captura en la red."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": _evidence(config, r"(?im)^\s*transport\s+input[^\n]*telnet[^\n]*"),
                    "context": {},
                }
            )

        snmp = re.search(
            r"(?im)^\s*snmp-(?:server|agent)\s+community\s+(?:(?:read|write)\s+)?(\S+)",
            config,
        )
        if snmp:
            findings.append(
                {
                    "rule": RULE_SNMP,
                    "title": "SNMP v1/v2c habilitado con community en texto plano",
                    "description": (
                        f"{device_id} tiene una community SNMP v1/v2c configurada en texto "
                        "plano. Es un secreto trivial de adivinar, viaja sin cifrar y permite "
                        "recolectar informacion del equipo. Debe migrarse a SNMPv3."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": _evidence(
                        config, r"(?im)^\s*snmp-(?:server|agent)\s+community[^\n]*"
                    ),
                    "context": {"community": snmp.group(1)},
                }
            )

        services = re.findall(
            r"(?im)^\s*add\s+name=([\w-]+)\s+disabled=(no|yes)\s+port=(\d+)", config
        )
        enabled_ports = {
            int(port): name
            for name, disabled, port in services
            if disabled.lower() == "no" and name.lower() in MANAGEMENT_SERVICES
        }
        if enabled_ports:
            for line in re.findall(r"(?im)^\s*add\s+chain=input\s+action=accept[^\n]*", config):
                dst = re.search(r"dst-port=([^\s]+)", line)
                if not dst:
                    continue
                ports = {int(p) for p in dst.group(1).split(",") if p.isdigit()}
                matched = ports & set(enabled_ports)
                if not matched:
                    continue
                in_interface = re.search(r"in-interface=([^\s]+)", line)
                interface = None
                if in_interface:
                    interface = ctx.interface_of(device_id, in_interface.group(1))
                on_wan = bool(interface and _is_wan(interface))
                names = ", ".join(sorted(enabled_ports[port] for port in matched))
                findings.append(
                    {
                        "rule": RULE_MGMT_WAN,
                        "title": (
                            "Servicios de administracion expuestos en la interfaz WAN"
                            if on_wan
                            else "Servicios de administracion accesibles sin restriccion"
                        ),
                        "description": (
                            f"{device_id} acepta trafico hacia {names} "
                            + (
                                f"desde la interfaz {interface.name} ({interface.description or 'sin descripcion'}) "
                                if interface
                                else ""
                            )
                            + "sin filtro de origen. La administracion del equipo queda "
                            "expuesta a cualquier host que alcance esa red."
                        ),
                        "devices": [device_id],
                        "link_id": None,
                        "evidence": [line.strip(), f"servicios habilitados: {names}"],
                        "context": {"services": names},
                    }
                )
                break

        if re.search(r"(?i)allow-remote-requests\s*=\s*yes", config) or re.search(
            r"(?im)^\s*set\s+allow-remote-requests\s+yes", config
        ):
            findings.append(
                {
                    "rule": RULE_OPEN_DNS,
                    "title": "Resolutor DNS abierto: el equipo resuelve para cualquier origen",
                    "description": (
                        f"{device_id} permite consultas DNS recursivas desde cualquier origen. "
                        "Se puede usar para amplificacion de ataques y para la exfiltracion "
                        "de informacion a traves de consultas."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": _evidence(
                        config, r"(?i)[^\n]*allow-remote-requests[^\n]*"
                    ),
                    "context": {},
                }
            )
    return findings


def _evidence(config: str, pattern: str) -> list[str]:
    return [match.strip() for match in re.findall(pattern, config)][:4]
