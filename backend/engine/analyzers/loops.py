"""Detector de bucles L2 y L3.

Cubre conflicto de modo STP entre fabricantes, Root Bridge mal configurado en un switch
de acceso, puertos de acceso sin proteccion y ciclos en el grafo L2 sin puerto bloqueado.
"""

from __future__ import annotations

from ..auditor_context import AuditContext
from ...models.schemas import InterfaceMode, LinkLayer

RULE_MODE_CONFLICT = "stp.mode_conflict"
RULE_ACCESS_ROOT = "stp.access_switch_is_root"
RULE_ACCESS_PORT = "stp.access_port_without_protection"
RULE_CYCLE = "l2.cycle_without_blocked_port"


def _normalize_stp(mode: str) -> str:
    value = (mode or "").strip().lower().replace("+", "")
    if value.startswith("pvst"):
        return "pvst"
    if value.startswith("mst"):
        return "mstp"
    if value.startswith("rstp"):
        return "rstp"
    return value


def analyze(ctx: AuditContext) -> list[dict]:
    findings: list[dict] = []

    # 1) Conflicto de modo STP entre los extremos de un enlace
    for link in ctx.links:
        a = ctx.interface_of(link.a_device_id, link.a_interface)
        b = ctx.interface_of(link.b_device_id, link.b_interface)
        if not a or not b or not a.stp_mode or not b.stp_mode:
            continue
        mode_a = _normalize_stp(a.stp_mode)
        mode_b = _normalize_stp(b.stp_mode)
        if {mode_a, mode_b} == {"pvst", "mstp"}:
            findings.append(
                {
                    "rule": RULE_MODE_CONFLICT,
                    "title": "Conflicto de modo STP entre fabricantes (PVST+ contra MSTP)",
                    "description": (
                        f"{a.device_id} opera en {a.stp_mode.upper()} y {b.device_id} en "
                        f"{b.stp_mode.upper()}. PVST+ y MSTP no intercambian BPDUs de forma "
                        "compatible: el dominio L2 pierde el control de bucles."
                    ),
                    "devices": [a.device_id, b.device_id],
                    "link_id": link.id,
                    "evidence": [
                        f"{a.device_id}: {a.name} spanning-tree mode {a.stp_mode}",
                        f"{b.device_id}: {b.name} stp mode {b.stp_mode}",
                    ],
                    "context": {"a_mode": a.stp_mode, "b_mode": b.stp_mode},
                }
            )

    # 2) Switch de acceso elected Root Bridge
    for device_id, device in ctx.devices.items():
        if device.role.value != "access_switch":
            continue
        priorities = [
            (i.name, i.stp_priority)
            for i in ctx.interfaces.get(device_id, [])
            if i.stp_priority is not None
        ]
        if priorities:
            name, priority = min(priorities, key=lambda item: item[1])
            findings.append(
                {
                    "rule": RULE_ACCESS_ROOT,
                    "title": "Switch de acceso configurado como Root Bridge",
                    "description": (
                        f"{device_id} es un switch de acceso y tiene la prioridad STP {priority} "
                        f"en {name}. Si gana la eleccion se convierte en Root Bridge y todos "
                        "los traficos del dominio L2 pasan por un access switch."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": [
                        f"{device_id}: spanning-tree vlan priority {priority} en {name}"
                    ],
                    "context": {"priority": priority},
                }
            )

    # 3) Puertos de acceso sin proteccion contra bucles
    for device_id, interfaces in ctx.interfaces.items():
        for interface in interfaces:
            if interface.mode is not InterfaceMode.ACCESS:
                continue
            if interface.bpdu_guard or interface.loop_protect:
                continue
            findings.append(
                {
                    "rule": RULE_ACCESS_PORT,
                    "title": "Puerto de acceso sin proteccion BPDU ni deteccion de loop",
                    "description": (
                        f"{interface.name} ({device_id}) es un puerto de acceso sin bpdu-guard "
                        "ni loop-protect. Un equipo final malicioso o un cable en bucle puede "
                        "provocar un bucle L2 en el dominio de la VLAN."
                    ),
                    "devices": [device_id],
                    "link_id": None,
                    "evidence": [
                        f"{device_id}: {interface.name} mode access sin bpdu-guard"
                    ],
                    "context": {"interface": interface.name},
                }
            )

    # 4) Ciclo L2 sin puerto bloqueado
    cycle_links = _find_l2_cycle(ctx)
    if cycle_links:
        devices = sorted({d for link in cycle_links for d in (link.a_device_id, link.b_device_id)})
        findings.append(
            {
                "rule": RULE_CYCLE,
                "title": "Ciclo en el dominio L2 sin puerto bloqueado por STP",
                "description": (
                    "El grafo L2 contiene un ciclo entre "
                    + ", ".join(devices)
                    + ". Ninguna interfaz del ciclo figura como bloqueada por STP, por lo "
                    "que un fallo de un enlace puede provocar una tormenta de difusion."
                ),
                "devices": devices,
                "link_id": cycle_links[0].id,
                "evidence": [f"ciclo: {link.id}" for link in cycle_links],
                "context": {"devices": devices},
            }
        )
    return findings


def _find_l2_cycle(ctx: AuditContext) -> list:
    """Detecta un ciclo en el subgrafo L2 mediante DFS."""
    adjacency: dict[str, list[tuple[str, object]]] = {}
    for link in ctx.links:
        if link.layer is not LinkLayer.L2:
            continue
        adjacency.setdefault(link.a_device_id, []).append((link.b_device_id, link))
        adjacency.setdefault(link.b_device_id, []).append((link.a_device_id, link))

    visited: set[str] = set()
    stack: list[tuple[str, object]] = []

    def dfs(node: str, parent: str | None):
        visited.add(node)
        for neighbour, link in adjacency.get(node, []):
            if neighbour == parent:
                continue
            if neighbour in visited:
                return link
            stack.append((neighbour, link))
            closing = dfs(neighbour, node)
            if closing is not None:
                return closing
            stack.pop()
        return None

    for node in sorted(adjacency):
        if node in visited:
            continue
        stack.append((node, None))
        closing = dfs(node, None)
        if closing is not None:
            return [link for _node, link in stack if link is not None] + [closing]
        stack.clear()
    return []
