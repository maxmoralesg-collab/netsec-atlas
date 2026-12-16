"""Rutas de detalle de dispositivos."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..models.schemas import EvidenceLine
from .deps import get_state

router = APIRouter(prefix="/api/devices", tags=["dispositivos"])


@router.get("")
def list_devices() -> list[dict]:
    """Listado resumido de los equipos del ultimo escaneo."""
    state = get_state()
    if state.graph is None:
        raise HTTPException(
            status_code=404,
            detail="No hay topologia disponible. Ejecuta un escaneo con POST /api/scan.",
        )
    return [node.model_dump() for node in state.graph.nodes]


@router.get("/{device_id}")
def get_device(device_id: str) -> dict:
    """Ficha completa: version, interfaces, vecinos, config sanitizada, alertas y CVEs."""
    state = get_state()
    graph = state.graph
    if graph is None:
        raise HTTPException(
            status_code=404,
            detail="No hay topologia disponible. Ejecuta un escaneo con POST /api/scan.",
        )
    node = next((n for n in graph.nodes if n.id == device_id), None)
    if node is None:
        raise HTTPException(status_code=404, detail=f"Equipo inexistente: {device_id}")

    snapshot = next(
        (s for s in state.scanner_snapshot_devices() if s.id == device_id), None
    )
    device = snapshot.model_dump() if snapshot else node.model_dump()
    interfaces = state.interfaces_of(device_id)
    neighbors = state.neighbors_of(device_id)
    config = state.config_of(device_id)

    findings = [f for f in graph.findings if device_id in f.devices]
    alerts = [a for a in graph.cve_alerts if device_id in a.devices]
    evidence_lines = _evidence_lines(config, findings)

    links = []
    for edge in graph.edges:
        if device_id in (edge.a_device_id, edge.b_device_id):
            links.append(edge.model_dump())

    return {
        "device": device,
        "node": node.model_dump(),
        "interfaces": [i.model_dump() for i in interfaces],
        "neighbors": [n.model_dump() for n in neighbors],
        "links": links,
        "config": config,
        "evidence_lines": [line.model_dump() for line in evidence_lines],
        "findings": [f.model_dump() for f in findings],
        "cve_alerts": [a.model_dump() for a in alerts],
        "remediation": [f.remediation for f in findings if f.remediation],
    }


def _evidence_lines(config: str, findings: list) -> list[EvidenceLine]:
    """Ubica en el numero de linea las evidencias citadas por los hallazgos."""
    if not config:
        return []
    lines = config.splitlines()
    found: dict[int, str] = {}
    for finding in findings:
        for item in finding.evidence_cli:
            needle = item.strip()
            if not needle or len(needle) < 6:
                continue
            for index, line in enumerate(lines, start=1):
                if needle in line:
                    found[index] = line.strip()
                    break
    return [EvidenceLine(line_no=number, text=text) for number, text in sorted(found.items())]
