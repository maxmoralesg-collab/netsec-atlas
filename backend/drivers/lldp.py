"""Parser compartido de vecinos LLDP y CDP.

Ambos formatos se parecen: una seccion por vecino con el identificador del equipo,
la direccion IP y el par de interfaces (local y remota). La unica diferencia es la
cabecera de la seccion, que indica si el vecindario vino por CDP o por LLDP.

Se separa del driver Cisco para que otros drivers (por ejemplo el de hosts Linux)
reutilicen el mismo parser sin duplicar la logica.
"""

from __future__ import annotations

from ..models.schemas import DiscoveryProtocol, Neighbor


def parse_lldp_neighbors(output: str) -> list[Neighbor]:
    """Extrae los vecinos reportados en texto LLDP o CDP."""
    neighbors: list[Neighbor] = []
    protocol = DiscoveryProtocol.LLDP
    hostname = ""
    ip_address = ""
    local_if = ""
    remote_if = ""

    def flush() -> None:
        nonlocal hostname, ip_address, local_if, remote_if
        if hostname and local_if:
            neighbors.append(
                Neighbor(
                    local_device_id="",
                    local_interface=local_if,
                    remote_hostname=hostname.split(".")[0],
                    remote_ip=ip_address,
                    remote_interface=remote_if,
                    protocol=protocol,
                )
            )
        hostname = ip_address = local_if = remote_if = ""

    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("!") or line.lower().startswith("show "):
            flush()
            low = line.lower()
            protocol = (
                DiscoveryProtocol.CDP if "cdp" in low else DiscoveryProtocol.LLDP
            )
            continue
        if line.startswith("Device ID:"):
            hostname = line.split(":", 1)[1].strip()
        elif line.startswith("IP address:"):
            ip_address = line.split(":", 1)[1].strip()
        elif line.startswith("Interface:"):
            rest = line.split(":", 1)[1].strip()
            if "Port ID (outgoing port):" in rest:
                local_part, remote_part = rest.split("Port ID (outgoing port):", 1)
            else:
                local_part, remote_part = rest.split("Port ID:", 1)
            local_if = local_part.strip().rstrip(",")
            remote_if = remote_part.strip()
    flush()
    return neighbors
