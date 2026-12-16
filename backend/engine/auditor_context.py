"""Contexto compartido por los analizadores."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models.schemas import (
    CVEAlert,
    Device,
    FirewallPolicy,
    Interface,
    Link,
    Neighbor,
)


@dataclass
class AuditContext:
    """Datos normalizados sobre los que corren los analizadores."""

    devices: dict[str, Device] = field(default_factory=dict)
    interfaces: dict[str, list[Interface]] = field(default_factory=dict)
    neighbors: dict[str, list[Neighbor]] = field(default_factory=dict)
    links: list[Link] = field(default_factory=list)
    policies: dict[str, list[FirewallPolicy]] = field(default_factory=dict)
    configs: dict[str, str] = field(default_factory=dict)
    directed_edges: set[tuple[str, str, str]] = field(default_factory=set)
    cve_alerts: list[CVEAlert] = field(default_factory=list)

    def interface_of(self, device_id: str, name: str) -> Interface | None:
        if not name:
            return None
        for interface in self.interfaces.get(device_id, []):
            if interface.name.lower() == name.lower():
                return interface
        return None

    def config_of(self, device_id: str) -> str:
        return self.configs.get(device_id, "")

    def reported(self, device_id: str, local_interface: str, remote_device_id: str) -> bool:
        """True si el equipo reporta al vecino desde esa interfaz."""
        if not local_interface:
            return False
        return (device_id, local_interface.lower(), remote_device_id) in self.directed_edges

    def links_of(self, device_id: str) -> list[Link]:
        return [
            link
            for link in self.links
            if device_id in (link.a_device_id, link.b_device_id)
        ]
