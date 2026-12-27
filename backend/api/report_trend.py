"""Tendencia entre dos snapshots: que ha cambiado.

Reutiliza el drift que ya calcula ``Storage.drift`` (el mismo que sirve
``/api/drift``) y lo enriquece con el detalle de interfaces, enlaces y
hallazgos.
"""

from __future__ import annotations

from .report_data import _device_brief, _link_brief, _snapshot_brief, _vlans

# Campos de interfaz que se comparan entre snapshots.
INTERFACE_FIELDS = (
    "mode",
    "native_vlan",
    "allowed_vlans",
    "speed_mbps",
    "duplex",
    "mtu",
    "ip_address",
    "prefix_len",
    "bpdu_guard",
    "loop_protect",
    "stp_mode",
    "stp_priority",
)

# Campos de enlace que se comparan entre snapshots.
LINK_FIELDS = (
    "a_interface",
    "b_interface",
    "layer",
    "discovery_protocol",
    "up",
    "speed_mbps",
    "mtu_a",
    "mtu_b",
    "vlan_native_a",
    "vlan_native_b",
    "subnet_a",
    "subnet_b",
)


# -------------------------------------------------------------------- tendencia
def _interface_changes(storage, from_id: int, to_id: int) -> list[dict]:
    """Interfaces que aparecieron, desaparecieron o cambiaron entre snapshots."""
    antes = {(f.get("device_id"), f.get("name")): f for f in storage.get_interfaces(from_id)}
    despues = {
        (f.get("device_id"), f.get("name")): f for f in storage.get_interfaces(to_id)
    }
    cambios: list[dict] = []
    for clave in sorted(set(antes) | set(despues), key=lambda c: (str(c[0]), str(c[1]))):
        viejo = antes.get(clave)
        nuevo = despues.get(clave)
        diferencias: dict[str, dict] = {}
        if viejo is None:
            diferencias["existencia"] = {"from": "ausente", "to": "presente"}
        elif nuevo is None:
            diferencias["existencia"] = {"from": "presente", "to": "ausente"}
        else:
            for campo in INTERFACE_FIELDS:
                valor_antes = viejo.get(campo)
                valor_nuevo = nuevo.get(campo)
                if campo == "allowed_vlans":
                    valor_antes = _vlans(valor_antes)
                    valor_nuevo = _vlans(valor_nuevo)
                if valor_antes != valor_nuevo:
                    diferencias[campo] = {"from": valor_antes, "to": valor_nuevo}
        if diferencias:
            cambios.append(
                {"device_id": clave[0], "name": clave[1], "changes": diferencias}
            )
    return cambios


def _link_changes(storage, from_id: int, to_id: int) -> list[dict]:
    """Enlaces que cambiaron de atributos entre snapshots."""
    antes = {f.get("link_id"): f for f in storage.get_links(from_id)}
    despues = {f.get("link_id"): f for f in storage.get_links(to_id)}
    cambios: list[dict] = []
    for link_id in sorted(set(antes) & set(despues), key=lambda v: str(v)):
        diferencias: dict[str, dict] = {}
        for campo in LINK_FIELDS:
            valor_antes = antes[link_id].get(campo)
            valor_nuevo = despues[link_id].get(campo)
            if valor_antes != valor_nuevo:
                diferencias[campo] = {"from": valor_antes, "to": valor_nuevo}
        if diferencias:
            cambios.append({"link_id": link_id, "changes": diferencias})
    return cambios


def _finding_details(rows: list[dict], ids: list[str]) -> list[dict]:
    """Detalle de los hallazgos indicados, con severidad, categoria y titulo."""
    por_id = {fila.get("finding_id"): fila for fila in rows}
    detalle: list[dict[str, object]] = []
    for finding_id in ids:
        fila = por_id.get(finding_id)
        if fila is None:
            detalle.append(
                {"finding_id": finding_id, "severity": "", "category": "", "title": ""}
            )
            continue
        detalle.append(
            {
                "finding_id": finding_id,
                "severity": str(fila.get("severity") or "").upper(),
                "category": fila.get("category") or "",
                "title": fila.get("title") or "",
                "devices": [
                    p.strip()
                    for p in str(fila.get("devices") or "").split(",")
                    if p.strip()
                ],
            }
        )
    return detalle


def build_trend(storage, from_id: int, to_id: int) -> dict:
    """Compara dos snapshots y devuelve la tendencia (drift) enriquecida.

    Reutiliza ``Storage.drift``, el calculo que ya sirve ``GET /api/drift``, y
    lo completa con el detalle de interfaces, enlaces y hallazgos.
    """
    if from_id == to_id:
        raise ValueError("Los snapshots deben ser distintos")
    if storage.snapshot_summary(from_id) is None:
        raise LookupError(f"Snapshot inexistente: {from_id}")
    if storage.snapshot_summary(to_id) is None:
        raise LookupError(f"Snapshot inexistente: {to_id}")

    base = storage.drift(from_id, to_id)
    dispositivos_antes = {f["device_id"]: f for f in storage.get_devices(from_id)}
    dispositivos_despues = {f["device_id"]: f for f in storage.get_devices(to_id)}
    hallazgos_antes = storage.get_findings(from_id)
    hallazgos_despues = storage.get_findings(to_id)
    enlaces_antes = {f.get("link_id"): f for f in storage.get_links(from_id)}
    enlaces_despues = {f.get("link_id"): f for f in storage.get_links(to_id)}

    equipos_nuevos = [
        _device_brief(dispositivos_despues[device_id]) for device_id in base["devices_added"]
    ]
    equipos_fuera = [
        _device_brief(dispositivos_antes[device_id]) for device_id in base["devices_removed"]
    ]
    enlaces_nuevos = [
        _link_brief(enlaces_despues.get(link_id, {})) for link_id in base["links_added"]
    ]
    enlaces_fuera = [
        _link_brief(enlaces_antes.get(link_id, {})) for link_id in base["links_removed"]
    ]

    interfaces = _interface_changes(storage, from_id, to_id)
    enlaces_cambiados = _link_changes(storage, from_id, to_id)
    hallazgos_nuevos = _finding_details(hallazgos_despues, base["findings_new"])
    hallazgos_resueltos = _finding_details(hallazgos_antes, base["findings_resolved"])

    cambios = (
        len(equipos_nuevos)
        + len(equipos_fuera)
        + len(base["config_changes"])
        + len(interfaces)
        + len(enlaces_nuevos)
        + len(enlaces_fuera)
        + len(enlaces_cambiados)
        + len(hallazgos_nuevos)
        + len(hallazgos_resueltos)
    )

    return {
        "from_snapshot": _snapshot_brief(storage.snapshot_summary(from_id)),
        "to_snapshot": _snapshot_brief(storage.snapshot_summary(to_id)),
        "devices_added": equipos_nuevos,
        "devices_removed": equipos_fuera,
        "config_changes": base["config_changes"],
        "interface_changes": interfaces,
        "links_added": enlaces_nuevos,
        "links_removed": enlaces_fuera,
        "links_changed": enlaces_cambiados,
        "findings_new": hallazgos_nuevos,
        "findings_resolved": hallazgos_resueltos,
        "changes": cambios,
    }


