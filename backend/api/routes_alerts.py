"""Rutas de alertas con filtros."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..models.schemas import FindingCategory, Severity
from .deps import get_state

router = APIRouter(prefix="/api", tags=["alertas"])

VALID_SEVERITIES = {s.value for s in Severity}
VALID_CATEGORIES = {c.value for c in FindingCategory}


@router.get("/alerts")
def alerts(
    severity: str | None = None,
    category: str | None = None,
    device_id: str | None = None,
    link_id: str | None = None,
) -> dict:
    """Alertas filtradas. Los filtros de categoria son excluyentes."""
    state = get_state()
    graph = state.graph
    if graph is None:
        raise HTTPException(
            status_code=404,
            detail="No hay topologia disponible. Ejecuta un escaneo con POST /api/scan.",
        )
    if severity and severity.upper() not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail=f"Severidad invalida: {severity}. Validas: {sorted(VALID_SEVERITIES)}",
        )
    if category and category not in VALID_CATEGORIES:
        raise HTTPException(
            status_code=400,
            detail=f"Categoria invalida: {category}. Validas: {sorted(VALID_CATEGORIES)}",
        )

    selected = []
    for finding in graph.findings:
        if severity and finding.severity.value != severity.upper():
            continue
        if category and finding.category.value != category:
            continue
        if device_id and device_id not in finding.devices:
            continue
        if link_id and finding.link_id != link_id:
            continue
        selected.append(finding)

    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for finding in selected:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
        by_category[finding.category.value] = by_category.get(finding.category.value, 0) + 1
    return {
        "total": len(selected),
        "by_severity": by_severity,
        "by_category": by_category,
        "alerts": [finding.model_dump() for finding in selected],
    }
