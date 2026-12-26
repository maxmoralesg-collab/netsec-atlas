"""Ruta del copiloto NetSec."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..copilot.agent import Copilot
from ..core.events import emit_session
from .deps import auth_method, get_state, require_write_access

router = APIRouter(prefix="/api/copilot", tags=["copiloto"])

MAX_QUESTION_LENGTH = 500


class CopilotRequest(BaseModel):
    """Pregunta del ingeniero y contexto opcional."""

    question: str = Field(
        min_length=3,
        max_length=MAX_QUESTION_LENGTH,
        description="Pregunta de diagnostico",
    )
    device_id: str | None = Field(default=None, max_length=64)
    finding_id: str | None = Field(default=None, max_length=64)


@router.post("/analyze", dependencies=[Depends(require_write_access)])
def analyze(payload: CopilotRequest, request: Request) -> dict:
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
        if payload.device_id not in {node.id for node in graph.nodes}:
            raise HTTPException(
                status_code=404, detail=f"Equipo inexistente: {payload.device_id}"
            )
        device_label = payload.device_id
        device_config = state.config_of(payload.device_id)
    if payload.finding_id:
        if payload.finding_id not in {finding.id for finding in graph.findings}:
            raise HTTPException(
                status_code=404, detail=f"Hallazgo inexistente: {payload.finding_id}"
            )
    emit_session(
        "copilot.query",
        question_length=len(payload.question),
        device_id=payload.device_id,
        finding_id=payload.finding_id,
        auth=auth_method(request),
    )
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
    emit_session(
        "copilot.answered",
        mode=answer.mode,
        degraded=answer.degraded,
        sources=len(answer.sources),
    )
    return answer.as_dict()
