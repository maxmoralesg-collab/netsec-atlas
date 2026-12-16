"""Punto de extension para Palo Alto PAN-OS.

El driver queda registrado y documentado, pero sin transporte activo: la entrega actual
solo certifica los cinco drivers del plan. Implementar el transporte es trabajo del
siguiente ciclo.
"""

from __future__ import annotations

from ..models.schemas import Interface, Neighbor
from .base import BaseDeviceDriver


class PaloAltoDriver(BaseDeviceDriver):
    vendor = "paloalto"
    family = "panos"
    os_name = "PAN-OS"
    supported_methods = ("restapi",)
    cli_commands = (
        "show system info",
        "show config running",
        "show lldp neighbors",
        "show interface all",
        "show routing route",
    )
    api_endpoints = (
        "/api/?type=op&cmd=show",
        "/api/?type=config&action=get&xpath=/config",
    )
    netconf_supported = False

    def parse_version(self, output: str) -> dict[str, str]:
        return {}

    def parse_interfaces(self, config: str) -> list[Interface]:
        return []

    def parse_neighbors(self, output: str) -> list[Neighbor]:
        return []

    def collect(self, spec):
        raise NotImplementedError(
            "El driver PAN-OS es un punto de extension: el transporte se implementa en el "
            "siguiente ciclo."
        )
