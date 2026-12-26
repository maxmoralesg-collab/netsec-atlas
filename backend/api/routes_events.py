"""Rutas del registro de eventos de seguridad.

El despliegue en servidor usa este registro como bitacora viva: lo que hizo el
operador, los errores y las alertas de ciberseguridad quedan disponibles para el
SOC, ademas de entregarse a los colectores configurados.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..core.events import event_counters, recent_events

router = APIRouter(prefix="/api/events", tags=["eventos"])


@router.get("")
def events(kind: str | None = None, limit: int = 100) -> dict:
    """Ultimos eventos registrados, filtrables por familia."""
    if kind is not None and kind not in {"session", "error", "security"}:
        raise HTTPException(
            status_code=400,
            detail="Familia invalida. Validas: session, error, security",
        )
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="El limite debe estar entre 1 y 500")
    return {
        "total": len(recent_events(kind, limit)),
        "counters": event_counters(),
        "events": recent_events(kind, limit),
    }
