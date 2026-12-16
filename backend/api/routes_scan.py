"""Rutas de escaneo."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..core.logging import get_logger
from .deps import get_state

LOGGER = get_logger(__name__)
router = APIRouter(prefix="/api", tags=["escaneo"])


class ScanRequest(BaseModel):
    """Parametros del escaneo."""

    mode: str = Field(default="mock_lab", description="mock_lab o inventory")
    force: bool = Field(default=False, description="Ignorar la ventana de cache")
    inventory: str | None = Field(default=None, description="Ruta del inventario real")


@router.post("/scan")
async def post_scan(payload: ScanRequest) -> dict:
    """Lanza el descubrimiento y persiste el snapshot resultante."""
    if payload.mode not in {"mock_lab", "inventory"}:
        raise HTTPException(
            status_code=400, detail="El modo debe ser mock_lab o inventory"
        )
    state = get_state()
    if state.scan_lock.locked():
        raise HTTPException(
            status_code=409, detail="Ya hay un escaneo en ejecucion. Espera a que termine."
        )

    async with state.scan_lock:
        if not payload.force and state.last_scan_at and state.graph is not None:
            ttl = timedelta(minutes=state.settings.scan_ttl_min)
            if datetime.now(timezone.utc) - state.last_scan_at < ttl:
                return {
                    "status": "cached",
                    "snapshot_id": state.graph.snapshot_id,
                    "message": (
                        f"El ultimo escaneo es reciente (ventana de {state.settings.scan_ttl_min} "
                        "minutos). Usa force=true para relanzarlo."
                    ),
                    "stats": state.graph.stats,
                }
        try:
            result = await asyncio.to_thread(
                state.scanner.scan, payload.mode, payload.inventory
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:  # pragma: no cover - defensivo
            LOGGER.error("Fallo del escaneo: %s", exc)
            raise HTTPException(status_code=500, detail="Fallo interno del escaneo") from exc

        state.graph = result.graph
        state.graph.snapshot_id = result.snapshot_id
        state._scanner_result = result
        state.last_scan_at = datetime.now(timezone.utc)
        state.last_scan_status = result.status
        state.last_scan_errors = result.errors
        return {
            "status": result.status,
            "snapshot_id": result.snapshot_id,
            "stats": result.graph.stats,
            "errors": result.errors,
        }
