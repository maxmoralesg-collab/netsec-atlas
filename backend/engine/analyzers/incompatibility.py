"""Detector de incompatibilidades entre vecinos.

Cubre VLAN nativa, allowed-VLAN, MTU, velocidad/duplex, descubrimiento asimetrico,
timers y area OSPF y subredes L3 inconsistentes.
"""

from __future__ import annotations

from ..auditor_context import AuditContext
from ...models.schemas import InterfaceMode, LinkLayer

RULE_NATIVE_VLAN = "link.native_vlan_mismatch"
RULE_ALLOWED_VLAN = "link.allowed_vlan_mismatch"
RULE_MTU = "link.mtu_mismatch"
RULE_SPEED = "link.speed_duplex_mismatch"
RULE_ASYMMETRIC = "link.asymmetric_discovery"
RULE_OSPF = "link.ospf_mismatch"
RULE_SUBNET = "link.subnet_mismatch"

# MTU efectivo de Ethernet cuando el fabricante no declara ninguno.
DEFAULT_MTU = 1500
# PVID por defecto de VRP (Huawei): la VLAN 1 si no hay "port trunk pvid vlan".
VRP_DEFAULT_PVID = 1
# Prefijos de un solo host (/31 y /32): compatibles por diseno en enlaces punto a punto.
POINT_TO_POINT_PREFIXES = {31, 32}


def _effective_native_vlan(ctx: AuditContext, device_id: str, interface) -> int | None:
    """VLAN nativa efectiva del puerto, o None si se desconoce.

    En VRP el PVID por defecto es la VLAN 1 y la instruccion "port trunk pvid vlan"
    puede omitirse, asi que ese valor por defecto se materializa. En el resto de
    fabricantes un valor ausente significa "no declarado" y no se puede comparar.
    """
    if interface.native_vlan is not None:
        return interface.native_vlan
    device = ctx.devices.get(device_id)
    if (
        device is not None
        and device.vendor.value == "huawei"
        and interface.mode is InterfaceMode.TRUNK
    ):
        return VRP_DEFAULT_PVID
    return None


def _effective_mtu(interface) -> int:
    """MTU efectivo del puerto: el declarado o el valor por defecto de Ethernet."""
    if interface.mtu is not None:
        return interface.mtu
    return DEFAULT_MTU


def _is_point_to_point(*prefixes: int | None) -> bool:
    """True si alguno de los prefijos es /31 o /32 (enlace punto a punto)."""
    return any(prefix in POINT_TO_POINT_PREFIXES for prefix in prefixes if prefix)


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []
    for link in ctx.links:
        a = ctx.interface_of(link.a_device_id, link.a_interface)
        b = ctx.interface_of(link.b_device_id, link.b_interface)
        devices = [link.a_device_id, link.b_device_id]

        if a and b:
            native_a = _effective_native_vlan(ctx, link.a_device_id, a)
            native_b = _effective_native_vlan(ctx, link.b_device_id, b)
            if native_a is not None and native_b is not None and native_a != native_b:
                findings.append(
                    {
                        "rule": RULE_NATIVE_VLAN,
                        "title": "VLAN nativa de trunk divergente entre los extremos",
                        "description": (
                            f"El enlace {a.name} ({a.device_id}) usa VLAN nativa "
                            f"{native_a} mientras {b.name} ({b.device_id}) usa {native_b}. "
                            "El trafico sin etiqueta viaja en VLANes distintas y se pierde."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: {a.name} native vlan {native_a}"
                            + ("" if a.native_vlan is not None else " (PVID por defecto)"),
                            f"{b.device_id}: {b.name} native vlan {native_b}"
                            + ("" if b.native_vlan is not None else " (PVID por defecto)"),
                        ],
                        "context": {"a_value": native_a, "b_value": native_b},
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

            mtu_a = _effective_mtu(a)
            mtu_b = _effective_mtu(b)
            if mtu_a != mtu_b:
                findings.append(
                    {
                        "rule": RULE_MTU,
                        "title": "MTU divergente entre los extremos del enlace",
                        "description": (
                            f"{a.name} ({a.device_id}) opera con MTU {mtu_a} y {b.name} "
                            f"({b.device_id}) con MTU {mtu_b}. Los paquetes grandes se descartan "
                            "de forma intermitente."
                        ),
                        "devices": devices,
                        "link_id": link.id,
                        "evidence": [
                            f"{a.device_id}: {a.name} mtu {mtu_a}"
                            + ("" if a.mtu is not None else " (por defecto)"),
                            f"{b.device_id}: {b.name} mtu {mtu_b}"
                            + ("" if b.mtu is not None else " (por defecto)"),
                        ],
                        "context": {"a_value": mtu_a, "b_value": mtu_b},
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

            if (
                link.layer is LinkLayer.L3
                and a.ip_address
                and b.ip_address
                and a.prefix_len
                and b.prefix_len
                and not _is_point_to_point(a.prefix_len, b.prefix_len)
            ):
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
                            "context": {
                                "a_value": link.subnet_a,
                                "b_value": link.subnet_b,
                            },
                        }
                    )

        if link.one_sided:
            # Un enlace con una sola punta descubierta es asimetrico, sea cual sea el
            # fabricante: no se exige que el extremo silencioso tenga LLDP deshabilitado.
            a_reports = ctx.reported(link.a_device_id, link.a_interface, link.b_device_id)
            silent_device = link.b_device_id if a_reports else link.a_device_id
            silent_interface = link.b_interface if a_reports else link.a_interface
            reporting_device = link.a_device_id if a_reports else link.b_device_id
            reporting_interface = link.a_interface if a_reports else link.b_interface
            silent = ctx.interface_of(silent_device, silent_interface)
            discovery_off = silent is not None and not silent.lldp_enabled
            reason = (
                f"tiene el descubrimiento deshabilitado en {silent_interface}"
                if discovery_off
                else f"no anuncia ni descubre al vecino desde {silent_interface}"
            )
            findings.append(
                {
                    "rule": RULE_ASYMMETRIC,
                    "title": "Descubrimiento asimetrico: un extremo no reporta al vecino",
                    "description": (
                        f"El enlace {link.id} se descubre solo desde {reporting_device}: "
                        f"{silent_device} {reason}, mientras el otro extremo si lo detecta. "
                        "La visibilidad de la red queda incompleta y el cambio de enlace "
                        "no se detecta."
                    ),
                    "devices": devices,
                    "link_id": link.id,
                    "evidence": [
                        f"{reporting_device}: reporta al vecino desde {reporting_interface}",
                        f"{silent_device}: {silent_interface} sin reportar al vecino"
                        + (" (descubrimiento deshabilitado)" if discovery_off else ""),
                    ],
                    "context": {
                        "silent_device": silent_device,
                        "silent_interface": silent_interface,
                        "discovery_disabled": discovery_off,
                    },
                }
            )
    return findings
