"""Auditor de politicas de firewall.

Detecta reglas any-any sin inspeccion UTM/IPS y la exposicion de servicios de
administracion hacia la interfaz WAN.

El alcance de una politica se lee en los campos de direcciones (srcaddr/dstaddr) y de
interfaces (srcintf/dstintf). Un valor "all" (o vacio) significa "sin restriccion"; un
valor concreto como 10.0.0.0/8 restringe el trafico y por tanto no es any-any.
"""

from __future__ import annotations

from ..auditor_context import AuditContext

RULE_ANY_ANY = "fw.any_any_policy"
RULE_ADMIN_WAN = "fw.admin_exposed_on_wan"

ADMIN_SERVICES = ("SSH", "HTTPS", "HTTP", "TELNET", "PING", "GUI")

# Valores que significan "sin restriccion" en los campos de una politica.
UNRESTRICTED = {"", "any", "all", "*"}


def _is_unrestricted(value: str) -> bool:
    return (value or "").strip().lower() in UNRESTRICTED


def _addresses_unrestricted(policy) -> bool:
    """True si origen y destino no restringen ningun prefijo o direccion."""
    return _is_unrestricted(policy.srcaddr) and _is_unrestricted(policy.dstaddr)


def _interfaces_unrestricted(policy) -> bool:
    """True si origen y destino no restringen ninguna zona o interfaz."""
    src_interface = policy.srcintf or policy.src or ""
    dst_interface = policy.dstintf or policy.dst or ""
    return _is_unrestricted(src_interface) and _is_unrestricted(dst_interface)


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []
    for device_id, policies in ctx.policies.items():
        device = ctx.devices.get(device_id)
        wan_interfaces = {
            interface.name
            for interface in ctx.interfaces.get(device_id, [])
            if _is_wan(interface)
        }
        for policy in policies:
            if policy.action.lower() != "accept":
                continue
            src = (policy.src or "").lower()
            dst = (policy.dst or "").lower()
            service = (policy.service or "").upper()
            src_interface = (policy.srcintf or policy.src or "").lower()
            dst_interface = (policy.dstintf or policy.dst or "").lower()

            if (
                _addresses_unrestricted(policy)
                and _interfaces_unrestricted(policy)
                and not policy.utm_enabled
                and not policy.ips_enabled
            ):
                findings.append(
                    {
                        "rule": RULE_ANY_ANY,
                        "title": "Politica any-any sin inspeccion UTM ni IPS",
                        "description": (
                            f"La politica {policy.policy_id} ({policy.name or 'sin nombre'}) de "
                            f"{device_id} acepta trafico desde cualquier origen hacia cualquier "
                            "destino sin inspeccion UTM ni IPS. Es el camino directo para "
                            "movimiento lateral dentro de la red."
                        ),
                        "devices": [device_id],
                        "link_id": None,
                        "evidence": [
                            f"policy {policy.policy_id}: src={policy.src} dst={policy.dst} "
                            f"action={policy.action} service={policy.service}",
                            f"policy {policy.policy_id}: srcaddr={policy.srcaddr or 'all'} "
                            f"dstaddr={policy.dstaddr or 'all'} srcintf={policy.srcintf or src_interface} "
                            f"dstintf={policy.dstintf or dst_interface}",
                            f"policy {policy.policy_id}: utm={policy.utm_enabled} "
                            f"ips={policy.ips_enabled}",
                        ],
                        "context": {
                            "policy": policy.policy_id,
                            "srcaddr": policy.srcaddr,
                            "dstaddr": policy.dstaddr,
                            "srcintf": policy.srcintf,
                            "dstintf": policy.dstintf,
                        },
                    }
                )

            targets_wan = (
                dst_interface in {"any", "all", "wan"}
                or dst_interface in {name.lower() for name in wan_interfaces}
                or dst in {name.lower() for name in wan_interfaces}
            )
            exposes_admin = any(name in service for name in ADMIN_SERVICES)
            source_unrestricted = _is_unrestricted(policy.srcaddr) and _is_unrestricted(
                src_interface
            )
            if targets_wan and exposes_admin and source_unrestricted:
                findings.append(
                    {
                        "rule": RULE_ADMIN_WAN,
                        "title": "Administracion del firewall expuesta hacia la WAN",
                        "description": (
                            f"La politica {policy.policy_id} ({policy.name or 'sin nombre'}) de "
                            f"{device_id} permite {policy.service} hacia {policy.dst} desde "
                            "cualquier origen. El panel de administracion queda alcanzable "
                            "desde Internet."
                        ),
                        "devices": [device_id],
                        "link_id": None,
                        "evidence": [
                            f"policy {policy.policy_id}: src={policy.src} dst={policy.dst} "
                            f"service={policy.service}",
                            f"policy {policy.policy_id}: srcaddr={policy.srcaddr or 'all'} "
                            f"dstaddr={policy.dstaddr or 'all'} srcintf={policy.srcintf or src_interface} "
                            f"dstintf={policy.dstintf or dst_interface}",
                        ],
                        "context": {
                            "policy": policy.policy_id,
                            "srcaddr": policy.srcaddr,
                            "dstaddr": policy.dstaddr,
                            "srcintf": policy.srcintf,
                            "dstintf": policy.dstintf,
                        },
                    }
                )
    return findings


def _is_wan(interface) -> bool:
    haystack = f"{interface.name} {interface.description} {interface.alias}".lower()
    return "wan" in haystack or interface.name.lower().startswith("wan")
