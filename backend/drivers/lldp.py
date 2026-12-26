"""Parser compartido de vecinos LLDP y CDP.

Ambos formatos se parecen: una seccion por vecino con el identificador del equipo,
la direccion IP y el par de interfaces (local y remota). El protocolo se deduce
del propio bloque y no de la cabecera: un bloque con "Port ID (outgoing port):"
es CDP y uno con "Local Interface:" o con la forma de lldpcli es LLDP. La
cabecera ("! show cdp neighbors detail") solo sirve de pista para los bloques
que no traen ninguna marca propia.

El parser es tolerante: un bloque incompleto o con una forma no prevista no tumba
el escaneo, simplemente no aporta vecino.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models.schemas import DiscoveryProtocol, Neighbor

# Separadores de puerto: el de CDP trae el puerto saliente entre parentesis.
_CDP_PORT_SPLIT = re.compile(r"(?i)port\s+id\s*\(outgoing\s+port\)\s*:")
_PORT_SPLIT = re.compile(r"(?i)port\s+id\s*:")


@dataclass
class _Block:
    """Datos de un bloque de vecino en curso."""

    hostname: str = ""
    ip_address: str = ""
    local_if: str = ""
    remote_if: str = ""
    protocol: DiscoveryProtocol | None = None
    hint: DiscoveryProtocol = DiscoveryProtocol.LLDP

    def has_content(self) -> bool:
        return bool(self.hostname or self.ip_address or self.local_if or self.remote_if)


def _clean(value: str) -> str:
    """Limpia comillas, espacios y comas finales de un valor."""
    text = value.strip().strip('"').strip("'").strip()
    return text.rstrip(",").strip()


def _first_token(value: str) -> str:
    """Primera parte antes de una coma: sirve para la forma "Interface: eth0, ..."."""
    return value.split(",", 1)[0].strip()


def parse_lldp_neighbors(output: str) -> list[Neighbor]:
    """Extrae TODOS los vecinos reportados en texto LLDP, CDP o lldpcli."""
    neighbors: list[Neighbor] = []
    block = _Block()
    hint = DiscoveryProtocol.LLDP

    def flush() -> None:
        nonlocal block
        if block.local_if and (block.hostname or block.ip_address):
            neighbors.append(
                Neighbor(
                    local_device_id="",
                    local_interface=block.local_if,
                    remote_hostname=block.hostname.split(".")[0],
                    remote_ip=block.ip_address,
                    remote_interface=block.remote_if,
                    protocol=block.protocol or block.hint,
                )
            )
        block = _Block(hint=hint)

    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        low = line.lower()

        # Cabecera de seccion: solo aporta una pista de protocolo.
        if line.startswith("!") or low.startswith("show "):
            if "cdp" in low:
                hint = DiscoveryProtocol.CDP
            elif "lldp" in low:
                hint = DiscoveryProtocol.LLDP
            flush()
            continue

        # Forma LLDP con "Local Interface:" (abre bloque de vecino).
        if low.startswith("local interface:"):
            if block.local_if:
                flush()
            block.local_if = _clean(line.split(":", 1)[1])
            block.protocol = DiscoveryProtocol.LLDP
            continue

        # Identidad del vecino: "Device ID:" abre un bloque nuevo.
        if low.startswith("device id:"):
            if block.hostname:
                flush()
            block.hostname = _clean(line.split(":", 1)[1])
            continue

        if low.startswith("system name:"):
            if not block.hostname:
                block.hostname = _clean(line.split(":", 1)[1])
            continue

        if low.startswith("chassis id:"):
            if not block.hostname:
                block.hostname = _clean(line.split(":", 1)[1])
            continue

        if low.startswith("ip address:"):
            block.ip_address = _clean(line.split(":", 1)[1])
            continue

        # "Interface:" con puerto en la misma linea (detalle de Cisco) o sin
        # puerto (forma lldpcli, donde la linea abre el bloque).
        if low.startswith("interface:"):
            rest = line.split(":", 1)[1]
            match = _CDP_PORT_SPLIT.search(rest)
            if match:
                block.local_if = _clean(rest[: match.start()])
                block.remote_if = _clean(rest[match.end():])
                block.protocol = DiscoveryProtocol.CDP
                continue
            match = _PORT_SPLIT.search(rest)
            if match:
                block.local_if = _clean(rest[: match.start()])
                block.remote_if = _clean(rest[match.end():])
                continue
            if block.local_if:
                flush()
            block.local_if = _first_token(rest)
            block.protocol = DiscoveryProtocol.LLDP
            continue

        if low.startswith("port id:"):
            block.remote_if = _clean(line.split(":", 1)[1])
            continue

    flush()
    return neighbors
