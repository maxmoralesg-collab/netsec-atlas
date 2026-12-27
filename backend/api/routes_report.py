"""Rutas de informes y tendencia.

La logica vive en tres modulos: ``report_data`` (lectura del historico),
``report_html`` (generador del informe) y ``report_trend`` (comparativa entre
snapshots). Aqui solo se exponen.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from .deps import get_state
from .report_data import _snapshot_brief, collect_report
from .report_html import build_report_html
from .report_trend import build_trend

router = APIRouter(prefix="/api/report", tags=["informes"])

__all__ = ["build_report_html", "build_trend", "collect_report", "router"]


# ---------------------------------------------------------------------- rutas
@router.get("/snapshots")
def report_snapshots(limit: int = 20) -> dict:
    """Snapshots disponibles con su fecha, para elegir la comparacion."""
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=400, detail="El limite debe estar entre 1 y 200")
    filas = get_state().storage.list_snapshots(limit)
    return {
        "snapshots": [_snapshot_brief(fila) for fila in filas],
        "total": len(filas),
    }


@router.get("/trend")
def report_trend(from_id: int, to_id: int) -> dict:
    """Tendencia entre dos snapshots: drift enriquecido con el detalle."""
    state = get_state()
    if from_id == to_id:
        raise HTTPException(status_code=400, detail="Los snapshots deben ser distintos")
    for snapshot_id in (from_id, to_id):
        if state.storage.snapshot_summary(snapshot_id) is None:
            raise HTTPException(
                status_code=404, detail=f"Snapshot inexistente: {snapshot_id}"
            )
    try:
        return build_trend(state.storage, from_id, to_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
