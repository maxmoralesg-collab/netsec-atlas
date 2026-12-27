"""Auditor de hardening de CLI y de servicios de gestion.

Cubre Telnet, SNMP con community debil, servicios de administracion expuestos en la WAN y
resolvers DNS abiertos.

Notas de evidencia:
- El juicio "community debil vs community fuerte" usa el veredicto que el driver
  calcula antes de sanear la configuracion (Device.snmp_community_present y
  Device.snmp_community_weak). El valor literal de la community nunca llega aqui.
- La severidad de "administracion expuesta" depende de la interfaz: CRITICAL cuando
  la interfaz es WAN y HIGH cuando solo esta expuesta a la red interna.
- La sintaxis de RouterOS se interpreta como pares clave=valor, sin asumir el orden en
  que el fabricante imprime las claves.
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

# Severidad segun el alcance de la exposicion: Internet o solo la red interna.
SEVERITY_WAN = "CRITICAL"
SEVERITY_LAN = "HIGH"

_SNMP_COMMUNITY_RE = re.compile(r"(?im)^\s*snmp-(?:server|agent)\s+community\b")
_SNMP_VALUE_RE = re.compile(
    r"(?im)^\s*snmp-(?:server|agent)\s+community\s+(?:(?:read|write)\s+)?(\S+)"
)
_REDACTED_RE = re.compile(r"\*+REDACTED\*+|\*{3,}")
_KV_RE = re.compile(r'([A-Za-z][\w-]*)=("([^"]*)"|\S+)')


def _is_wan(interface) -> bool:
    haystack = f"{interface.name} {interface.description} {interface.alias}".lower()
    return "wan" in haystack or interface.name.lower().startswith("wan")


def _kv(line: str) -> dict[str, str]:
    """Interpreta una linea de RouterOS como pares clave=valor, sin asumir el orden."""
    values: dict[str, str] = {}
    for match in _KV_RE.finditer(line or ""):
        key = match.group(1).lower()
        quoted = match.group(3)
        values[key] = quoted if quoted is not None else match.group(2)
    return values


def _community_verdict(device, config: str) -> tuple[bool, bool, str]:
    """Veredicto sobre la community SNMP: (presente, debil, origen).

    El driver calcula el veredicto antes de sanear la configuracion, asi que es la
    fuente de verdad. Cuando el driver no aporta veredicto se usa la linea de
    configuracion: si el valor sigue visible se compara con WEAK_COMMUNITIES y si
    esta enmascarado se asume debil (no se puede probar que sea fuerte).
    """
    if getattr(device, "snmp_community_present", False):
        return True, bool(getattr(device, "snmp_community_weak", False)), "dispositivo"
    match = _SNMP_COMMUNITY_RE.search(config or "")
    if not match:
        return False, False, "ninguno"
    value_match = _SNMP_VALUE_RE.search(config or "")
    value = value_match.group(1) if value_match else ""
    if value and not _REDACTED_RE.search(value):
        return True, value.lower() in WEAK_COMMUNITIES, "configuracion"
    return True, True, "configuracion-enmascarada"


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []
    for device_id, device in ctx.devices.items():
        config = ctx.config_of(device_id)
        if not config:
            config = ""

        if config and (
            re.search(r"(?im)^\s*transport\s+input[^\n]*\btelnet\b", config)
            or re.search(r"(?im)^\s*telnet\s+\d", config)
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

        present, weak, _origin = _community_verdict(device, config)
        if present and weak:
            findings.append(
                {
                    "rule": RULE_SNMP,
                    "title": "SNMP v1/v2c habilitado con community debil",
                    "description": (
                        f"{device_id} tiene una community SNMP v1/v2c debil en texto plano. "
                        "Es un secreto trivial de adivinar, viaja sin cifrar y permite "
                        "recolectar informacion del equipo. Debe migrarse a SNMPv3."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": _evidence(
                        config, r"(?im)^\s*snmp-(?:server|agent)\s+community[^\n]*"
                    )
                    or [f"{device_id}: community SNMP presente (veredicto: debil)"],
                    "context": {"community_present": True, "community_weak": True},
                }
            )

        services = _enabled_services(config)
        if services:
            reported: set[tuple[str, tuple[int, ...]]] = set()
            for line in _accept_input_rules(config):
                dst = re.search(r"dst-port=([^\s]+)", line)
                if not dst:
                    continue
                ports = {int(p) for p in dst.group(1).split(",") if p.isdigit()}
                matched = ports & set(services)
                if not matched:
                    continue
                in_interface = re.search(r"in-interface=([^\s]+)", line)
                interface = None
                if in_interface:
                    interface = ctx.interface_of(device_id, in_interface.group(1))
                on_wan = bool(interface and _is_wan(interface))
                key = (
                    in_interface.group(1) if in_interface else "",
                    tuple(sorted(matched)),
                )
                if key in reported:
                    continue
                reported.add(key)
                names = ", ".join(sorted(services[port] for port in matched))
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
                                f"desde la interfaz {interface.name} "
                                f"({interface.description or 'sin descripcion'}) "
                                if interface
                                else ""
                            )
                            + "sin filtro de origen. La administracion del equipo queda "
                            "expuesta a cualquier host que alcance esa red."
                        ),
                        "devices": [device_id],
                        "link_id": None,
                        "evidence": [line.strip(), f"servicios habilitados: {names}"],
                        "context": {"services": names, "on_wan": on_wan},
                        "severity": SEVERITY_WAN if on_wan else SEVERITY_LAN,
                    }
                )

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


def _enabled_services(config: str) -> dict[int, str]:
    """Servicios de administracion habilitados: puerto -> nombre.

    La sintaxis de RouterOS no tiene un orden fijo de claves, asi que cada linea se
    interpreta como un conjunto de pares clave=valor.
    """
    services: dict[int, str] = {}
    for raw in (config or "").splitlines():
        line = raw.strip()
        if not line.startswith("add "):
            continue
        values = _kv(line)
        name = values.get("name", "")
        if name.lower() not in MANAGEMENT_SERVICES:
            continue
        if values.get("disabled", "no").lower() != "no":
            continue
        port = values.get("port", "")
        if not port.isdigit():
            continue
        services[int(port)] = name
    return services


def _accept_input_rules(config: str) -> list[str]:
    """Lineas de regla del firewall que aceptan trafico en la cadena input."""
    rules: list[str] = []
    for raw in (config or "").splitlines():
        line = raw.strip()
        if not line.startswith("add "):
            continue
        values = _kv(line)
        if values.get("chain", "").lower() != "input":
            continue
        if values.get("action", "").lower() != "accept":
            continue
        rules.append(line)
    return rules


def _evidence(config: str, pattern: str) -> list[str]:
    return [match.strip() for match in re.findall(pattern, config)][:4]
