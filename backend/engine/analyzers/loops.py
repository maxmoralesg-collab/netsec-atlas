"""Detector de bucles L2 y L3.

Cubre conflicto de modo STP entre fabricantes, Root Bridge mal configurado en un switch
de acceso, puertos de acceso sin proteccion y ciclos en el grafo L2 sin puerto bloqueado.

Notas de evidencia:
- El modo STP se normaliza por familia: cualquier modo que contenga "pvst" (pvst,
  pvst+, rapid-pvst) es PVST+, porque "rapid-pvst" es el modo real de Cisco.
- El switch de acceso solo es hallazgo si su prioridad es MAS prioritaria que la del
  nucleo de la red; con el valor por defecto (32768) no gana la eleccion.
- El ciclo L2 solo afirma que no hay puerto bloqueado cuando el estado de puerto STP
  es conocido en todas las interfaces del ciclo.
"""

from __future__ import annotations

from ..auditor_context import AuditContext
from ...models.schemas import InterfaceMode, LinkLayer

RULE_MODE_CONFLICT = "stp.mode_conflict"
RULE_ACCESS_ROOT = "stp.access_switch_is_root"
RULE_ACCESS_PORT = "stp.access_port_without_protection"
RULE_CYCLE = "l2.cycle_without_blocked_port"

# Prioridad STP por defecto de IEEE 802.1D cuando el fabricante no declara otra.
DEFAULT_STP_PRIORITY = 32768

# Estados de puerto que indican que STP esta bloqueando el trafico del enlace.
BLOCKING_PORT_STATES = {"blocking", "blocked", "discarding", "discard"}


def _normalize_stp(mode: str) -> str:
    """Normaliza el modo STP declarado por el fabricante.

    Cualquier modo que contenga "pvst" cuenta como PVST+: el modo real de Cisco
    "rapid-pvst" es PVST con reconvergeneracion rapida y sigue siendo incompatible
    con MSTP.
    """
    value = (mode or "").strip().lower().replace("+", "")
    if "pvst" in value:
        return "pvst"
    if "mst" in value:
        return "mstp"
    if "rstp" in value:
        return "rstp"
    return value


def _core_priority(ctx: AuditContext) -> int:
    """Mejor (mas prioritaria) prioridad STP del nucleo de la red.

    Solo se consideran los equipos que NO son switch de acceso: el Root Bridge debe
    quedarse en el core. Los equipos que no declaran prioridad usan el valor por
    defecto de IEEE 802.1D (32768).
    """
    best = DEFAULT_STP_PRIORITY
    for device_id, device in ctx.devices.items():
        if device.role.value == "access_switch":
            continue
        for interface in ctx.interfaces.get(device_id, []):
            if interface.stp_priority is not None:
                best = min(best, interface.stp_priority)
    return best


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
    core_priority = _core_priority(ctx)
    for device_id, device in ctx.devices.items():
        if device.role.value != "access_switch":
            continue
        priorities = [
            (i.name, i.stp_priority)
            for i in ctx.interfaces.get(device_id, [])
            if i.stp_priority is not None
        ]
        if not priorities:
            continue
        name, priority = min(priorities, key=lambda item: item[1])
        if priority >= core_priority:
            # El acceso no gana la eleccion contra el nucleo: no es Root Bridge.
            continue
        findings.append(
            {
                "rule": RULE_ACCESS_ROOT,
                "title": "Switch de acceso configurado como Root Bridge",
                "description": (
                    f"{device_id} es un switch de acceso y tiene la prioridad STP {priority} "
                    f"en {name}, mas prioritaria que {core_priority} del nucleo de la red. "
                    "Si gana la eleccion se convierte en Root Bridge y todos los traficos "
                    "del dominio L2 pasan por un access switch."
                ),
                "devices": [device_id],
                "link_id": None,
                "evidence": [
                    f"{device_id}: spanning-tree vlan priority {priority} en {name}",
                    f"prioridad del nucleo comparada: {core_priority}",
                ],
                "context": {"priority": priority, "core_priority": core_priority},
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
        ports = _cycle_ports(ctx, cycle_links)
        blocked = [port for port in ports if port["state"] in BLOCKING_PORT_STATES]
        if not blocked:
            devices = sorted(
                {d for link in cycle_links for d in (link.a_device_id, link.b_device_id)}
            )
            unknown = [port for port in ports if not port["state"]]
            if unknown:
                title = "Ciclo en el dominio L2 sin confirmacion de puerto bloqueado por STP"
                description = (
                    "El grafo L2 contiene un ciclo entre "
                    + ", ".join(devices)
                    + ". El estado de puerto STP es desconocido en "
                    + str(len(unknown))
                    + " de "
                    + str(len(ports))
                    + " interfaces del ciclo, por lo que no se puede confirmar que STP "
                    "bloquee un puerto: un fallo de un enlace puede provocar una tormenta "
                    "de difusion."
                )
            else:
                title = "Ciclo en el dominio L2 sin puerto bloqueado por STP"
                description = (
                    "El grafo L2 contiene un ciclo entre "
                    + ", ".join(devices)
                    + ". Ninguna interfaz del ciclo figura como bloqueada por STP, por lo "
                    "que un fallo de un enlace puede provocar una tormenta de difusion."
                )
            findings.append(
                {
                    "rule": RULE_CYCLE,
                    "title": title,
                    "description": description,
                    "devices": devices,
                    "link_id": cycle_links[0].id,
                    "evidence": [f"ciclo: {link.id}" for link in cycle_links]
                    + [
                        f"{port['device']}: {port['interface']} estado STP "
                        + (port["state"] or "desconocido")
                        for port in ports
                    ],
                    "context": {
                        "devices": devices,
                        "ports": [
                            {
                                "device": port["device"],
                                "interface": port["interface"],
                                "state": port["state"],
                            }
                            for port in ports
                        ],
                        "unknown_ports": len(unknown),
                    },
                }
            )
    return findings


def _cycle_ports(ctx: AuditContext, cycle_links: list) -> list[dict]:
    """Interfaces del ciclo con su estado de puerto STP."""
    ports: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for link in cycle_links:
        for device_id, name in (
            (link.a_device_id, link.a_interface),
            (link.b_device_id, link.b_interface),
        ):
            key = (device_id, (name or "").lower())
            if key in seen:
                continue
            seen.add(key)
            interface = ctx.interface_of(device_id, name)
            state = ((interface.stp_port_state if interface else "") or "").strip().lower()
            ports.append(
                {"device": device_id, "interface": name, "state": state}
            )
    return ports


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
