"""Ruta del copiloto NetSec."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..copilot.agent import Copilot
from .deps import get_state

router = APIRouter(prefix="/api/copilot", tags=["copiloto"])


class CopilotRequest(BaseModel):
    """Pregunta del ingeniero y contexto opcional."""

    question: str = Field(min_length=3, description="Pregunta de diagnostico")
    device_id: str | None = None
    finding_id: str | None = None


@router.post("/analyze")
def analyze(payload: CopilotRequest) -> dict:
    """Analiza la topologia y las alertas vigentes para responder al ingeniero."""
    state = get_state()
    graph = state.graph
    if graph is None:
        raise HTTPException(
            status_code=404,
            detail="No hay topologia disponible. Ejecuta un escaneo con POST /api/scan.",
        )
    device_config = ""
    device_label = ""
    if payload.device_id:
        device_label = payload.device_id
        device_config = state.config_of(payload.device_id)
    copilot = Copilot(state.settings)
    answer = copilot.analyze(
        question=payload.question,
        graph=graph,
        findings=graph.findings,
        device_id=payload.device_id,
        finding_id=payload.finding_id,
        device_config=device_config,
        device_label=device_label,
    )
    return answer.as_dict()
