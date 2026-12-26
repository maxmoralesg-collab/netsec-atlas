"""Rutas de escaneo."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from ..core.events import emit_session
from ..core.logging import get_logger
from ..core.safety import UnsupportedMethodError
from .deps import auth_method, get_state, require_write_access

LOGGER = get_logger(__name__)
router = APIRouter(prefix="/api", tags=["escaneo"])


class ScanRequest(BaseModel):
    """Parametros del escaneo.

    El inventario no se acepta desde el cuerpo: solo se usa el configurado en
    el servidor (NETSEC_INVENTORY). Aceptarlo permitia leer cualquier fichero
    del disco y conectar con hosts ajenos usando las credenciales del
    operador, por eso los campos extra se rechazan.
    """

    model_config = ConfigDict(extra="forbid")

    mode: str = Field(default="mock_lab", description="mock_lab o inventory")
    force: bool = Field(default=False, description="Ignorar la ventana de cache")


@router.post("/scan", dependencies=[Depends(require_write_access)])
async def post_scan(payload: ScanRequest, request: Request) -> dict:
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

    emit_session(
        "scan.requested",
        mode=payload.mode,
        force=payload.force,
        auth=auth_method(request),
        client=request.client.host if request.client else "",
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
            # El escaneo es concurrente por debajo (semáforo de equipos a la vez),
            # pero la ruta sigue siendo sincrona para el cliente.
            result = await asyncio.to_thread(state.scanner.scan, payload.mode)
        except FileNotFoundError:
            raise HTTPException(
                status_code=400, detail="El inventario configurado no existe o no es legible."
            ) from None
        except UnsupportedMethodError as exc:
            # Metodo de transporte no admitido: se rechaza la peticion entera,
            # nunca se intenta SSH ni se devuelve un escaneo parcial en silencio.
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        except Exception as exc:  # pragma: no cover - defensivo
            LOGGER.error("Fallo del escaneo: %s", exc)
            raise HTTPException(status_code=500, detail="Fallo interno del escaneo") from exc

        state.graph = result.graph
        state.graph.snapshot_id = result.snapshot_id
        state._scanner_result = result
        state.last_scan_at = datetime.now(timezone.utc)
        state.last_scan_status = result.status
        state.last_scan_errors = result.errors
        emit_session(
            "scan.completed",
            mode=payload.mode,
            status=result.status,
            snapshot_id=result.snapshot_id,
            nodes=len(result.graph.nodes),
            findings=len(result.graph.findings),
            critical=result.graph.stats.get("critical", 0),
            errors=len(result.errors),
        )
        return {
            "status": result.status,
            "snapshot_id": result.snapshot_id,
            "stats": result.graph.stats,
            "errors": result.errors,
        }
