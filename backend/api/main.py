"""Aplicacion FastAPI de NetSec Atlas.

Se sirve en 127.0.0.1 con cabeceras de seguridad estrictas y el frontend estatico.
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..core.config import get_settings
from ..core.logging import configure_logging, get_logger
from .deps import get_state
from .routes_alerts import router as alerts_router
from .routes_copilot import router as copilot_router
from .routes_devices import router as devices_router
from .routes_scan import router as scan_router
from .routes_topology import router as topology_router

LOGGER = get_logger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'self'; object-src 'none'"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-XSS-Protection": "0",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Si no hay snapshot, lanza un escaneo del laboratorio para tener datos."""
    settings = get_settings()
    state = get_state()
    if state.graph is None:
        try:
            result = state.scanner.scan("mock_lab")
        except Exception as exc:  # pragma: no cover - defensivo
            LOGGER.error("No se pudo ejecutar el escaneo inicial: %s", exc)
        else:
            state.graph = result.graph
            state.graph.snapshot_id = result.snapshot_id
            state._scanner_result = result
            state.last_scan_status = result.status
            state.last_scan_errors = result.errors
            LOGGER.info(
                "Escaneo inicial listo: %s nodos, %s enlaces, %s hallazgos",
                len(result.graph.nodes),
                len(result.graph.edges),
                len(result.graph.findings),
            )
    yield


def create_app() -> FastAPI:
    """Construye la aplicacion FastAPI."""
    configure_logging(logging.INFO)
    app = FastAPI(
        lifespan=lifespan,
        title="NetSec Atlas",
        version="0.1.0",
        description=(
            "Plataforma de auditoria de red en modo solo lectura para Cisco, Fortinet, "
            "Huawei, HPE Aruba y MikroTik."
        ),
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "status_code": exc.status_code},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "detail": "El cuerpo de la peticion no cumple el contrato de la API",
                "errors": [
                    {"field": ".".join(str(part) for part in error.get("loc", [])), "message": error.get("msg", "")}
                    for error in exc.errors()
                ],
                "status_code": 422,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        correlation_id = f"err-{id(exc)}"
        LOGGER.error("Error no controlado [%s] en %s", correlation_id, request.url.path)
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Error interno. Revisa el log del servidor para el detalle.",
                "correlation_id": correlation_id,
                "status_code": 500,
            },
        )

    app.include_router(topology_router)
    app.include_router(devices_router)
    app.include_router(scan_router)
    app.include_router(alerts_router)
    app.include_router(copilot_router)

    if FRONTEND_DIR.exists():
        app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

    return app


app = create_app()
