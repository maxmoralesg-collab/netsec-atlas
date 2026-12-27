"""Rutas de topologia y salud del servicio."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..core.config import API_VERSION, API_VERSIONED_PATHS
from ..core.events import event_counters
from ..models.schemas import TopologyGraph
from .deps import get_state

router = APIRouter(prefix="/api", tags=["topologia"])


@router.get("/health")
def health() -> dict:
    """Estado del servicio, modo activo y conteos del ultimo snapshot."""
    state = get_state()
    graph = state.graph
    counts = {
        "nodes": len(graph.nodes) if graph else 0,
        "links": len(graph.edges) if graph else 0,
        "findings": len(graph.findings) if graph else 0,
        "cve_alerts": len(graph.cve_alerts) if graph else 0,
    }
    critical = (
        len([f for f in graph.findings if f.severity.value == "CRITICAL"]) if graph else 0
    )
    token_configurado = bool(getattr(state.settings, "api_token", ""))
    return {
        "status": "ok",
        "mode": state.settings.mode,
        "scan_status": state.last_scan_status,
        "last_scan_at": state.last_scan_at.isoformat() if state.last_scan_at else None,
        "snapshot_id": graph.snapshot_id if graph else None,
        "counts": counts,
        "critical": critical,
        "errors": state.last_scan_errors,
        "auth": {
            "mode": "session+token" if token_configurado else "session",
            # La clave del contrato publico es en ingles: el frontend la lee.
            "token_configured": token_configurado,
            "write_access": "session de navegador o token X-NetSec-Token",
        },
        "events": event_counters(),
        "data_source": state.data_source,
        # Version del contrato: un cliente puede fijarse a ella y detectar con
        # que version habla por la cabecera X-API-Version.
        "api_version": API_VERSION,
        "api_versioned_paths": API_VERSIONED_PATHS,
        "api_version_policy": {
            "version": API_VERSION,
            "versioned_prefix": API_VERSIONED_PATHS[0],
            "legacy_prefix": "/api",
            "legacy_status": "alias compatible",
            "header": "X-API-Version",
            "policy": (
                "Las rutas /api/... se mantienen como alias compatible y no se "
                "rompen: siguen respondiendo igual que antes. Los clientes que "
                "quieren fijarse al contrato usan /api/v1/... y comprueban la "
                "cabecera X-API-Version en cada respuesta."
            ),
        },
        # Estado del cifrado del servidor: TLS lo termina uvicorn.
        "tls": {
            "enabled": bool(state.settings.tls_configured),
            "required": bool(state.settings.require_tls),
        },
    }


@router.get("/topology", response_model=TopologyGraph)
def topology() -> TopologyGraph:
    """Grafo completo con nodos, enlaces y alertas agregadas."""
    state = get_state()
    if state.graph is None:
        raise HTTPException(
            status_code=404,
            detail="No hay topologia disponible. Ejecuta un escaneo con POST /api/scan.",
        )
    return state.graph


@router.get("/snapshots")
def snapshots(limit: int = 50) -> list[dict]:
    """Historial de escaneos."""
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="El limite debe estar entre 1 y 500")
    return get_state().storage.list_snapshots(limit)


@router.get("/drift")
def drift(from_id: int, to_id: int) -> dict:
    """Diferencias de configuracion entre dos snapshots."""
    state = get_state()
    if from_id == to_id:
        raise HTTPException(status_code=400, detail="Los snapshots deben ser distintos")
    for snapshot_id in (from_id, to_id):
        if state.storage.snapshot_summary(snapshot_id) is None:
            raise HTTPException(
                status_code=404, detail=f"Snapshot inexistente: {snapshot_id}"
            )
    return state.storage.drift(from_id, to_id)
