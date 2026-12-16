"""Detector de incompatibilidades entre vecinos.

Cubre VLAN nativa, allowed-VLAN, MTU, velocidad/duplex, descubrimiento asimetrico,
timers y area OSPF y subredes L3 inconsistentes.
"""

from __future__ import annotations

from ..auditor_context import AuditContext

RULE_NATIVE_VLAN = "link.native_vlan_mismatch"
RULE_ALLOWED_VLAN = "link.allowed_vlan_mismatch"
RULE_MTU = "link.mtu_mismatch"
RULE_SPEED = "link.speed_duplex_mismatch"
RULE_ASYMMETRIC = "link.asymmetric_discovery"
RULE_OSPF = "link.ospf_mismatch"
RULE_SUBNET = "link.subnet_mismatch"


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []
    for link in ctx.links:
        a = ctx.interface_of(link.a_device_id, link.a_interface)
        b = ctx.interface_of(link.b_device_id, link.b_interface)
        devices = [link.a_device_id, link.b_device_id]

        if a and b:
            if (
                a.native_vlan is not None
                and b.native_vlan is not None
                and a.native_vlan != b.native_vlan
            ):
                findings.append(
                    {
                        "rule": RULE_NATIVE_VLAN,
                        "title": "VLAN nativa de trunk divergente entre los extremos",
                        "description": (
                            f"El enlace {a.name} ({a.device_id}) usa VLAN nativa "
                            f"{a.native_vlan} mientras {b.name} ({b.device_id}) usa {b.native_vlan}. "
                            "El trafico sin etiqueta viaja en VLANes distintas y se pierde."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: {a.name} native vlan {a.native_vlan}",
                            f"{b.device_id}: {b.name} native vlan {b.native_vlan}",
                        ],
                        "context": {"a_value": a.native_vlan, "b_value": b.native_vlan},
                    }
                )

            if a.allowed_vlans and b.allowed_vlans and set(a.allowed_vlans) != set(
                b.allowed_vlans
            ):
                findings.append(
                    {
                        "rule": RULE_ALLOWED_VLAN,
                        "title": "Listas de VLANs permitidas divergentes en el trunk",
                        "description": (
                            f"{a.device_id} permite {a.allowed_vlans} y {b.device_id} permite "
                            f"{b.allowed_vlans}. Las VLANs no comunes generan cortes de servicio "
                            "en un extremo."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: allowed vlan {a.allowed_vlans}",
                            f"{b.device_id}: allowed vlan {b.allowed_vlans}",
                        ],
                        "context": {"a_value": a.allowed_vlans, "b_value": b.allowed_vlans},
                    }
                )

            if a.mtu and b.mtu and a.mtu != b.mtu:
                findings.append(
                    {
                        "rule": RULE_MTU,
                        "title": "MTU divergente entre los extremos del enlace",
                        "description": (
                            f"{a.name} ({a.device_id}) opera con MTU {a.mtu} y {b.name} "
                            f"({b.device_id}) con MTU {b.mtu}. Los paquetes grandes se descartan "
                            "de forma intermitente."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: {a.name} mtu {a.mtu}",
                            f"{b.device_id}: {b.name} mtu {b.mtu}",
                        ],
                        "context": {"a_value": a.mtu, "b_value": b.mtu},
                    }
                )

            speed_differs = (
                a.speed_mbps is not None
                and b.speed_mbps is not None
                and a.speed_mbps != b.speed_mbps
            )
            duplex_differs = (
                a.duplex
                and b.duplex
                and a.duplex.lower() != b.duplex.lower()
            )
            if speed_differs or duplex_differs:
                findings.append(
                    {
                        "rule": RULE_SPEED,
                        "title": "Velocidad o duplex divergentes en el enlace",
                        "description": (
                            f"{a.name} ({a.device_id}) reporta {a.speed_mbps or 'auto'}/"
                            f"{a.duplex or 'auto'} y {b.name} ({b.device_id}) reporta "
                            f"{b.speed_mbps or 'auto'}/{b.duplex or 'auto'}. Un duplex "
                            "desajustado produce colisiones y drops en el lado lento."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: {a.name} speed {a.speed_mbps or 'auto'} duplex {a.duplex or 'auto'}",
                            f"{b.device_id}: {b.name} speed {b.speed_mbps or 'auto'} duplex {b.duplex or 'auto'}",
                        ],
                        "context": {},
                    }
                )

            if a.ospf_hello or b.ospf_hello:
                hello_a = a.ospf_hello or 0
                hello_b = b.ospf_hello or 0
                dead_a = a.ospf_dead or 0
                dead_b = b.ospf_dead or 0
                area_a = a.ospf_area or ""
                area_b = b.ospf_area or ""
                if hello_a != hello_b or dead_a != dead_b or (area_a and area_b and area_a != area_b):
                    findings.append(
                        {
                            "rule": RULE_OSPF,
                            "title": "Parametros OSPF divergentes entre los extremos",
                            "description": (
                                f"{a.device_id} usa hello/dead {hello_a}/{dead_a} en el area "
                                f"{area_a or 'sin definir'} y {b.device_id} usa "
                                f"{hello_b}/{dead_b} en el area {area_b or 'sin definir'}. "
                                "Los temporizadores incompatibles provocan adyacencias "
                                "intermitentes."
                            ),
                            "devices": devices,
                            "link_id": link.id,
                            "evidence": [
                                f"{a.device_id}: hello {hello_a} dead {dead_a} area {area_a}",
                                f"{b.device_id}: hello {hello_b} dead {dead_b} area {area_b}",
                            ],
                            "context": {
                                "a_hello": hello_a,
                                "a_dead": dead_a,
                                "a_area": area_a,
                                "b_hello": hello_b,
                                "b_dead": dead_b,
                                "b_area": area_b,
                            },
                        }
                    )

            if a.ip_address and b.ip_address and a.prefix_len and b.prefix_len:
                if link.subnet_a and link.subnet_b and link.subnet_a != link.subnet_b:
                    findings.append(
                        {
                            "rule": RULE_SUBNET,
                            "title": "Subredes L3 inconsistentes en el enlace",
                            "description": (
                                f"{a.device_id} ({a.ip_address}/{a.prefix_len}) pertenece a "
                                f"{link.subnet_a} y {b.device_id} ({b.ip_address}/{b.prefix_len}) "
                                f"a {link.subnet_b}. El vecindario OSPF no se forma."
                            ),
                            "devices": devices,
                            "link_id": link.id,
                            "evidence": [
                                f"{a.device_id}: {a.ip_address}/{a.prefix_len} ({link.subnet_a})",
                                f"{b.device_id}: {b.ip_address}/{b.prefix_len} ({link.subnet_b})",
                            ],
                            "context": {},
                        }
                    )

        if link.one_sided:
            a_reports = ctx.reported(link.a_device_id, link.a_interface, link.b_device_id)
            silent_device = link.b_device_id if a_reports else link.a_device_id
            silent_interface = link.b_interface if a_reports else link.a_interface
            silent = ctx.interface_of(silent_device, silent_interface)
            if silent is not None and not silent.lldp_enabled:
                findings.append(
                    {
                        "rule": RULE_ASYMMETRIC,
                        "title": "Descubrimiento asimetrico: un extremo no reporta al vecino",
                        "description": (
                            f"{silent_device} tiene LLDP deshabilitado en {silent_interface} y "
                            "no anuncia ni descubre al vecino, mientras el otro extremo si lo "
                            "detecta. La visibilidad de la red queda incompleta y el cambio de "
                            "enlace no se detecta."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{silent_device}: {silent_interface} con LLDP deshabilitado",
                            f"vecino detectado solo desde un extremo del enlace",
                        ],
                        "context": {},
                    }
                )
    return findings
