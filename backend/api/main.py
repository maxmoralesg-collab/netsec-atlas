"""Aplicacion FastAPI de NetSec Atlas.

Se sirve en 127.0.0.1 con cabeceras de seguridad estrictas y el frontend estatico.

Despliegue en un servidor de la empresa (Fase 12, T12.1):

- TLS lo termina uvicorn, no la aplicacion. Se arranca con
  `uvicorn backend.api.main:app --host 0.0.0.0 --port 8000 --ssl-keyfile CLAVE --ssl-certfile CERTIFICADO`.
  Las rutas de esos ficheros se declaran en NETSEC_SSL_KEYFILE y
  NETSEC_SSL_CERTFILE para que la app compruebe al arrancar que existen y
  sean legibles, y para que el aviso indique la orden exacta que hay que usar.
- Si el servidor se enlaza a una direccion que no sea de bucle local y no hay
  TLS, el arranque registra un aviso (WARNING): el trafico viaja en claro.
- Con NETSEC_REQUIRE_TLS=1 el arranque falla si no hay TLS configurado.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..core.config import API_VERSION, API_VERSIONED_PATHS, get_settings
from ..core.events import emit_error
from ..core.logging import configure_logging, get_logger
from ..engine.snapshot_restore import restore_graph
from .deps import SESSION_COOKIE, get_state
from .routes_alerts import router as alerts_router
from .routes_copilot import router as copilot_router
from .routes_devices import router as devices_router
from .routes_events import router as events_router
from .routes_report import router as report_router
from .routes_scan import router as scan_router
from .routes_topology import router as topology_router

LOGGER = get_logger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"

# El hash sha256 corresponde a la unica hoja de estilos que inyecta Cytoscape
# (".__________cytoscape_container { position: relative; }"). Se autoriza ese valor
# concreto para no tener que ceder con 'unsafe-inline'.
CYTOSTOSCAPE_STYLE_HASH = "sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8="

CSP = (
    "default-src 'self'; script-src 'self'; "
    f"style-src 'self' '{CYTOSTOSCAPE_STYLE_HASH}'; "
    "img-src 'self' data:; "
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

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Prefijo versionado del contrato: /api/v1/... se enruta como /api/...
API_VERSION_PREFIX = API_VERSIONED_PATHS[0]

# Direcciones de bucle local: el trafico no sale de la maquina.
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def is_loopback_host(host: str) -> bool:
    """True si el host es de bucle local (el trafico no sale de la maquina).

    "0.0.0.0" y "::" NO son de bucle local: enlazan todas las interfaces, asi
    que el servidor queda accesible desde la red.
    """
    value = (host or "").strip().lower()
    if value.startswith("127."):
        return True
    if value in {"::1", "0:0:0:0:0:0:0:1"}:
        return True
    return value in LOOPBACK_HOSTS


def tls_startup_errors(settings) -> list[str]:
    """Problemas de TLS de la configuracion, en texto listo para el log.

    TLS lo termina uvicorn: la app solo comprueba que las rutas declaradas
    apunten a ficheros que existen y se pueden leer.
    """
    errores: list[str] = []
    clave = settings.ssl_keyfile
    certificado = settings.ssl_certfile
    if bool(clave) != bool(certificado):
        falta = "NETSEC_SSL_CERTFILE" if clave else "NETSEC_SSL_KEYFILE"
        errores.append(
            f"TLS configurado a medias: falta {falta}. "
            "Declara las dos variables (NETSEC_SSL_KEYFILE y NETSEC_SSL_CERTFILE) o ninguna."
        )
    if clave and certificado:
        for etiqueta, ruta in (("la clave privada", clave), ("el certificado", certificado)):
            if not Path(ruta).exists():
                errores.append(f"El fichero de {etiqueta} no existe: {ruta}")
            elif not os.access(ruta, os.R_OK):
                errores.append(f"El fichero de {etiqueta} no es legible: {ruta}")
    return errores


def enforce_startup_security(settings) -> None:
    """Revisa el arranque: aborta si el TLS esta mal o es obligatorio, avisa si va en claro.

    Un arranque a medias (con TLS a medias) es peor que no arrancar: aqui se
    corta el proceso con un mensaje explicito.
    """
    errores = tls_startup_errors(settings)
    if errores:
        for error in errores:
            LOGGER.error("Arranque abortado: %s", error)
        raise RuntimeError(
            "Arranque abortado por la configuracion de TLS: " + "; ".join(errores)
        )

    if settings.require_tls and not settings.tls_configured:
        mensaje = (
            "NETSEC_REQUIRE_TLS=1 y no hay TLS configurado. Declara "
            "NETSEC_SSL_KEYFILE y NETSEC_SSL_CERTFILE y arranca con: "
            f"uvicorn backend.api.main:app --host {settings.host} "
            f"--port {settings.port} "
            "--ssl-keyfile <CLAVE> --ssl-certfile <CERTIFICADO>"
        )
        LOGGER.error("Arranque abortado: %s", mensaje)
        raise RuntimeError(mensaje)

    if is_loopback_host(settings.host):
        if settings.tls_configured:
            LOGGER.info(
                "Servidor local en %s:%s con TLS configurado (clave %s, certificado %s).",
                settings.host,
                settings.port,
                settings.ssl_keyfile,
                settings.ssl_certfile,
            )
        return

    if settings.tls_configured:
        LOGGER.warning(
            "El servidor se enlaza a %s, que no es una direccion de bucle local: "
            "el trafico sale de esta maquina. TLS esta configurado (clave %s, "
            "certificado %s): comprueba que uvicorn arranca con --ssl-keyfile y "
            "--ssl-certfile, porque si no el trafico se sirve sin cifrar.",
            settings.host,
            settings.ssl_keyfile,
            settings.ssl_certfile,
        )
        return

    LOGGER.warning(
        "El servidor se enlaza a %s, que no es una direccion de bucle local, y "
        "sirve EN CLARO: todo el trafico viaja sin cifrar, incluidas las "
        "creenciales de los equipos. Para cifrarlo, define NETSEC_SSL_KEYFILE y "
        "NETSEC_SSL_CERTFILE y arranca con: uvicorn backend.api.main:app --host %s "
        "--port %s --ssl-keyfile <CLAVE> --ssl-certfile <CERTIFICADO>. Con "
        "NETSEC_REQUIRE_TLS=1 el arranque falla si no hay TLS. Si solo lo usa la "
        "plataforma en local, deja NETSEC_HOST=127.0.0.1.",
        settings.host,
        settings.host,
        settings.port,
    )


def apply_security_headers(response):
    """Anade las cabeceras de seguridad a cualquier respuesta de la API."""
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    return response


def allowed_origins(request: Request) -> set[tuple[str, int]]:
    """Origenes admitidos: los del propio servidor, no los que dice el cliente.

    El host y el puerto salen del scope de la conexion (la direccion a la que
    esta enlazado el servidor), nunca de la cabecera Host, que elige el
    cliente. Asi un ataque de DNS rebinding no puede colarse.
    """
    server = request.scope.get("server") or ("127.0.0.1", 0)
    host, port = str(server[0]), int(server[1])
    hosts = {host}
    if host in {"0.0.0.0", "::", ""}:
        hosts |= {"127.0.0.1", "localhost"}
    if host in {"127.0.0.1", "localhost"}:
        hosts.add("localhost")
    return {(nombre.lower(), port) for nombre in hosts}


def origin_is_allowed(request: Request) -> bool:
    """Valida el header Origin en las peticiones que modifican estado.

    Sin header Origin se acepta la peticion: llega desde un cliente no navegador
    (PowerShell, curl, scripts), que tiene que aportar el token de API. Con
    header, solo se admite un origen que sirva el propio servidor.
    """
    origin = request.headers.get("origin")
    if not origin:
        return True
    if origin == "null":
        return False
    parsed = urlsplit(origin)
    if parsed.scheme not in {"http", "https"}:
        return False
    puerto = parsed.port or (443 if parsed.scheme == "https" else 80)
    return ((parsed.hostname or "").lower(), puerto) in allowed_origins(request)


def fetch_site_is_local(request: Request) -> bool:
    """Sec-Fetch-Site: solo 'same-origin' puede modificar estado.

    'cross-site' y 'same-site' (otro puerto u otro host del mismo sitio) quedan
    fuera; 'none' es la navegacion directa y solo llega en peticiones GET.
    """
    sitio = request.headers.get("sec-fetch-site")
    if not sitio:
        return True
    return sitio == "same-origin"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Arranque sin re-escanear: restaura el ultimo snapshot o escanea una vez.

    En un servidor con acceso a la red, re-escanear todo al arrancar es
    excepcionalmente caro. Si la base de datos tiene un snapshot, se restaura el
    grafo tal cual. Solo si no hay ninguno se lanza un escaneo, y se hace en el
    modo configurado (NETSEC_MODE), no siempre en el laboratorio.
    """
    settings = get_settings()
    state = get_state()

    snapshot_id = None
    try:
        snapshot_id = state.storage.latest_snapshot_id()
    except Exception as exc:  # pragma: no cover - defensivo
        LOGGER.warning("No se pudo leer el ultimo snapshot: %s", exc)

    if snapshot_id:
        try:
            payload = state.storage.snapshot_payload(snapshot_id)
            graph = restore_graph(payload)
        except Exception as exc:  # pragma: no cover - defensivo
            LOGGER.warning("No se pudo restaurar el snapshot %s: %s", snapshot_id, exc)
        else:
            state.graph = graph
            state.graph.snapshot_id = snapshot_id
            state.last_scan_status = "restored"
            state.data_source = "restaurado"
            LOGGER.info(
                "Snapshot %s restaurado: %s nodos, %s enlaces, %s hallazgos",
                snapshot_id,
                len(graph.nodes),
                len(graph.edges),
                len(graph.findings),
            )

    if state.graph is None:
        modo = (settings.mode or "mock_lab").strip()
        try:
            if modo == "inventory":
                result = state.scanner.scan("inventory", settings.inventory_path)
            else:
                result = state.scanner.scan("mock_lab")
        except Exception as exc:  # pragma: no cover - defensivo
            LOGGER.error("No se pudo ejecutar el escaneo inicial: %s", exc)
        else:
            state.graph = result.graph
            state.graph.snapshot_id = result.snapshot_id
            state._scanner_result = result
            state.last_scan_status = result.status
            state.last_scan_errors = result.errors
            state.data_source = "escaneado"
            LOGGER.info(
                "Escaneo inicial listo (%s): %s nodos, %s enlaces, %s hallazgos",
                modo,
                len(result.graph.nodes),
                len(result.graph.edges),
                len(result.graph.findings),
            )
    yield


def create_app() -> FastAPI:
    """Construye la aplicacion FastAPI."""
    configure_logging(logging.INFO)
    enforce_startup_security(get_settings())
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
    async def origin_guard(request: Request, call_next):
        """Bloquea el envio desde paginas de otro origen hacia las rutas POST."""
        if request.method in STATE_CHANGING_METHODS and (
            not origin_is_allowed(request) or not fetch_site_is_local(request)
        ):
            return apply_security_headers(
                JSONResponse(
                    status_code=403,
                    content={
                        "detail": "Origen no permitido para una peticion que modifica estado",
                        "status_code": 403,
                    },
                )
            )
        return await call_next(request)

    @app.middleware("http")
    async def session_cookie(request: Request, call_next):
        """Entrega la cookie de sesion al cargar la interfaz.

        La cookie es HttpOnly y SameSite=Strict: el navegador la envia sola en
        las peticiones del mismo sitio y no viaja a ningun otro. Las rutas que
        modifican estado la exigen.
        """
        response = await call_next(request)
        if response.headers.get("content-type", "").startswith("text/html"):
            state = get_state()
            actual = request.cookies.get(SESSION_COOKIE, "")
            if not state.sessions.valid(actual):
                response.set_cookie(
                    SESSION_COOKIE,
                    state.sessions.create(),
                    httponly=True,
                    samesite="strict",
                    path="/",
                )
        return response

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        return apply_security_headers(response)

    @app.middleware("http")
    async def api_version(request: Request, call_next):
        """Normaliza /api/v1/... a /api/... y marca la version del contrato.

        El prefijo versionado es un alias: se reescribe la ruta antes del
        enrutado y el resto de la aplicacion no cambia. Las rutas /api/...
        siguen funcionando igual (alias compatible) y los ficheros estaticos del
        frontend y /api/docs no se tocan: solo se reescriben las que empiezan
        por /api/v1/.
        """
        path = request.scope.get("path", "")
        if path.startswith(API_VERSION_PREFIX + "/"):
            request.scope["path"] = "/api" + path[len(API_VERSION_PREFIX) :]
            raw_path = request.scope.get("raw_path")
            if isinstance(raw_path, (bytes, bytearray)):
                request.scope["raw_path"] = b"/api" + bytes(raw_path)[len(API_VERSION_PREFIX) :]
        response = await call_next(request)
        if path.startswith("/api"):
            response.headers["X-API-Version"] = API_VERSION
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
        emit_error(
            str(exc) or exc.__class__.__name__,
            action="api.unhandled_error",
            correlation_id=correlation_id,
            path=request.url.path,
            method=request.method,
        )
        return apply_security_headers(
            JSONResponse(
                status_code=500,
                content={
                    "detail": "Error interno. Revisa el log del servidor para el detalle.",
                    "correlation_id": correlation_id,
                    "status_code": 500,
                },
            )
        )

    # El Host lo elige el cliente: se acota a los nombres locales reales.
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "testserver", "[::1]"],
    )

    app.include_router(topology_router)
    app.include_router(devices_router)
    app.include_router(scan_router)
    app.include_router(alerts_router)
    app.include_router(copilot_router)
    app.include_router(events_router)
    app.include_router(report_router)

    if FRONTEND_DIR.exists():
        app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

    return app


app = create_app()
