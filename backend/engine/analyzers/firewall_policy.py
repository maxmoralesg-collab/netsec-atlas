"""Auditor de politicas de firewall.

Detecta reglas any-any sin inspeccion UTM/IPS y la exposicion de servicios de
administracion hacia la interfaz WAN.
"""

from __future__ import annotations

from ..auditor_context import AuditContext

RULE_ANY_ANY = "fw.any_any_policy"
RULE_ADMIN_WAN = "fw.admin_exposed_on_wan"

ADMIN_SERVICES = ("SSH", "HTTPS", "HTTP", "TELNET", "PING", "GUI")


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

            if src == "any" and dst == "any" and not policy.utm_enabled and not policy.ips_enabled:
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
                        ],
                        "context": {"policy": policy.policy_id},
                    }
                )

            targets_wan = dst in {"any", "wan"} or dst in wan_interfaces
            exposes_admin = any(name in service for name in ADMIN_SERVICES)
            if targets_wan and exposes_admin and policy.src.lower() in {"any", "all"}:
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
                        ],
                        "context": {"policy": policy.policy_id},
                    }
                )
    return findings


def _is_wan(interface) -> bool:
    haystack = f"{interface.name} {interface.description} {interface.alias}".lower()
    return "wan" in haystack or interface.name.lower().startswith("wan")
