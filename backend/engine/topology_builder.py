"""Construccion del grafo normalizado de topologia.

Normaliza los vecinos LLDP, CDP y MNDP, correlaciona los registros reciprocos en un
unico enlace, infiere la capa (L2 o L3) y calcula las subredes de cada extremo.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from ..models.schemas import (
    Device,
    DeviceNode,
    Interface,
    InterfaceMode,
    Link,
    LinkLayer,
    Neighbor,
    Severity,
    TopologyGraph,
)

SEVERITY_ORDER = {
    "none": 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


@dataclass
class LinkAccumulator:
    """Acumula la informacion de un enlace mientras se recorren los vecinos.

    La correlacion se hace por par de dispositivos: cada lado aporta su interfaz local
    y, cuando el vecino la informa, la remota. Asi los registros reciprocos de un
    enlace se fusionan en un unico nodo del grafo.
    """

    sides: dict[str, str] = field(default_factory=dict)
    protocols: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)
    reported_by: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, ...]:
        return tuple(sorted(self.sides))

    def interface_of(self, device_id: str) -> str:
        return self.sides.get(device_id, "")


def _subnet_of(interface: Interface | None) -> str:
    if not interface or not interface.ip_address or not interface.prefix_len:
        return ""
    try:
        network = ipaddress.ip_network(
            f"{interface.ip_address}/{interface.prefix_len}", strict=False
        )
    except ValueError:
        return ""
    return str(network)


def _link_up(a_interface: Interface | None, b_interface: Interface | None) -> bool:
    """Estado real del enlace deducido del estado de sus interfaces.

    Un puerto en shutdown deja el enlace caido. Si no se conoce el estado de
    ningun extremo, el enlace se considera activo.
    """
    estados = [i.is_up for i in (a_interface, b_interface) if i is not None]
    if not estados:
        return True
    return all(estados)


def _infer_layer(
    a_interface: Interface | None, b_interface: Interface | None, protocols: set[str]
) -> LinkLayer:
    if "ospf" in protocols:
        return LinkLayer.L3
    for interface in (a_interface, b_interface):
        if interface is None:
            continue
        if interface.mode is InterfaceMode.ROUTED:
            return LinkLayer.L3
        if interface.ip_address and interface.mode in (
            InterfaceMode.ACCESS,
            InterfaceMode.TRUNK,
        ):
            return LinkLayer.L2
    return LinkLayer.L2


def _resolve_remote(
    hostname: str,
    remote_ip: str,
    devices: dict[str, Device],
    by_hostname: dict[str, str],
    by_ip: dict[str, str],
) -> tuple[str, bool]:
    """Resuelve el vecino a un device_id. Devuelve (id, es_desconocido)."""
    clean = (hostname or "").split(".")[0].strip()
    if clean:
        match = by_hostname.get(clean.lower())
        if match:
            return match, False
    if remote_ip:
        match = by_ip.get(remote_ip)
        if match:
            return match, False
    placeholder = f"unresolved-{clean or remote_ip or 'desconocido'}"
    return placeholder, True


def build_graph(
    devices: dict[str, Device],
    interfaces: dict[str, list[Interface]],
    neighbors: dict[str, list[Neighbor]],
    links_hint: dict[str, list[Link]] | None = None,
) -> TopologyGraph:
    """Construye el grafo de topologia a partir de los datos recolectados."""
    by_hostname: dict[str, str] = {}
    by_ip: dict[str, str] = {}
    for device in devices.values():
        if device.hostname:
            by_hostname.setdefault(device.hostname.split(".")[0].lower(), device.id)
        if device.mgmt_ip:
            by_ip.setdefault(device.mgmt_ip, device.id)

    accumulators: dict[tuple[str, ...], LinkAccumulator] = {}

    for device_id, device_neighbors in neighbors.items():
        for neighbor in device_neighbors:
            remote_id, unknown = _resolve_remote(
                neighbor.remote_hostname, neighbor.remote_ip, devices, by_hostname, by_ip
            )
            local_interface = neighbor.local_interface
            if not local_interface and neighbor.remote_ip:
                local_interface = _infer_local_interface(
                    interfaces.get(device_id, []), neighbor.remote_ip
                )
            key = tuple(sorted([device_id, remote_id]))
            accumulator = accumulators.get(key)
            if accumulator is None:
                accumulator = LinkAccumulator()
                accumulators[key] = accumulator
            accumulator.protocols.add(neighbor.protocol.value)
            accumulator.reported_by.add(device_id)
            if local_interface:
                accumulator.sides[device_id] = local_interface
            if neighbor.remote_interface:
                accumulator.sides[remote_id] = neighbor.remote_interface
            if unknown:
                note = (
                    "Vecino no identificado en el inventario: "
                    f"{neighbor.remote_hostname or neighbor.remote_ip}"
                )
                if note not in accumulator.notes:
                    accumulator.notes.append(note)

    links: list[Link] = []
    for key in sorted(accumulators):
        accumulator = accumulators[key]
        a_device_id, b_device_id = key[0], key[1]
        a_name = accumulator.interface_of(a_device_id)
        b_name = accumulator.interface_of(b_device_id)
        a_interface = _find_interface(interfaces, a_device_id, a_name)
        b_interface = _find_interface(interfaces, b_device_id, b_name)
        layer = _infer_layer(a_interface, b_interface, accumulator.protocols)
        links.append(
            Link(
                id=f"{a_device_id}~{a_name}--{b_device_id}~{b_name}",
                a_device_id=a_device_id,
                a_interface=a_name,
                b_device_id=b_device_id,
                b_interface=b_name,
                layer=layer,
                up=_link_up(a_interface, b_interface),
                discovery_protocol="/".join(sorted(accumulator.protocols)),
                speed_mbps=(a_interface.speed_mbps if a_interface else None),
                mtu_a=a_interface.mtu if a_interface else None,
                mtu_b=b_interface.mtu if b_interface else None,
                vlan_native_a=a_interface.native_vlan if a_interface else None,
                vlan_native_b=b_interface.native_vlan if b_interface else None,
                subnet_a=_subnet_of(a_interface),
                subnet_b=_subnet_of(b_interface),
                notes="; ".join(accumulator.notes),
                one_sided=len(accumulator.reported_by) < 2,
            )
        )

    nodes = [
        DeviceNode(
            id=device.id,
            label=device.hostname or device.id,
            vendor=device.vendor.value,
            role=device.role.value,
            model=device.model,
            os_version=device.os_version,
            mgmt_ip=device.mgmt_ip,
            severity="none",
            services_count=len(device.services),
        )
        for device in sorted(devices.values(), key=lambda d: d.id)
    ]
    unresolved = sorted(
        {enlace.b_device_id for enlace in links if enlace.b_device_id.startswith("unresolved-")}
    )
    for node_id in unresolved:
        nodes.append(
            DeviceNode(
                id=node_id,
                label=node_id.replace("unresolved-", ""),
                vendor="desconocido",
                role="desconocido",
                unresolved=True,
            )
        )

    graph = TopologyGraph(nodes=nodes, edges=links, mode="mock_lab")
    return graph


def resolve_neighbor_edges(
    devices: dict[str, Device],
    neighbors: dict[str, list[Neighbor]],
) -> set[tuple[str, str, str]]:
    """Devuelve el conjunto de aristas dirigidas (equipo, interfaz, vecino remoto)."""
    by_hostname: dict[str, str] = {}
    by_ip: dict[str, str] = {}
    for device in devices.values():
        if device.hostname:
            by_hostname.setdefault(device.hostname.split(".")[0].lower(), device.id)
        if device.mgmt_ip:
            by_ip.setdefault(device.mgmt_ip, device.id)
    edges: set[tuple[str, str, str]] = set()
    for device_id, device_neighbors in neighbors.items():
        for neighbor in device_neighbors:
            remote_id, _unknown = _resolve_remote(
                neighbor.remote_hostname, neighbor.remote_ip, devices, by_hostname, by_ip
            )
            edges.add((device_id, neighbor.local_interface.lower(), remote_id))
    return edges


def _find_interface(
    interfaces: dict[str, list[Interface]], device_id: str, name: str
) -> Interface | None:
    if not name:
        return None
    for interface in interfaces.get(device_id, []):
        if interface.name.lower() == name.lower():
            return interface
    return None


def _infer_local_interface(candidates: list[Interface], remote_ip: str) -> str:
    """Deduce la interfaz local a partir de la subred del vecino."""
    try:
        address = ipaddress.ip_address(remote_ip)
    except ValueError:
        return ""
    for interface in candidates:
        if not interface.ip_address or not interface.prefix_len:
            continue
        try:
            network = ipaddress.ip_network(
                f"{interface.ip_address}/{interface.prefix_len}", strict=False
            )
        except ValueError:
            continue
        if address in network:
            return interface.name
    return ""


def apply_alert_severity(graph: TopologyGraph, findings: list) -> TopologyGraph:
    """Actualiza el grafo con la severidad agregada de los hallazgos."""
    severity_by_device: dict[str, str] = {}
    counts: dict[str, int] = {}
    criticals: dict[str, int] = {}
    for finding in findings:
        severity = finding.severity.value
        for device_id in finding.devices:
            current = severity_by_device.get(device_id, "none")
            if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(current, 0):
                severity_by_device[device_id] = severity
            counts[device_id] = counts.get(device_id, 0) + 1
            if severity == Severity.CRITICAL.value:
                criticals[device_id] = criticals.get(device_id, 0) + 1
    for node in graph.nodes:
        node.severity = severity_by_device.get(node.id, "none")
        node.alert_count = counts.get(node.id, 0)
        node.critical_count = criticals.get(node.id, 0)
    return graph
