"""Estado de la aplicacion y dependencias compartidas.

Incluye el almacen de sesiones de navegador: las rutas que modifican estado
(escaneo y copiloto) exigen una sesion vigente o el token de API, de modo que
un POST suplantado desde otro sitio no llega a ejecutarse.
"""

from __future__ import annotations

import asyncio
import hmac
import secrets
import time
from collections import OrderedDict
from datetime import datetime

from fastapi import HTTPException, Request

from ..core.config import get_settings
from ..db.storage import Storage
from ..engine.scanner import Scanner, ScanResult
from ..models.schemas import TopologyGraph

SESSION_COOKIE = "netsec_session"
MAX_SESSIONS = 8


class SessionStore:
    """Sesiones de navegador activas, en memoria.

    Cada sesion es un valor aleatorio que viaja en una cookie HttpOnly y
    SameSite=Strict. No protege frente a un proceso local que pueda leer la
    pagina servida: protege frente a peticiones suplantadas desde otro sitio.
    """

    def __init__(self, limite: int = MAX_SESSIONS) -> None:
        self._tokens: OrderedDict[str, float] = OrderedDict()
        self._limite = limite

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        self._tokens[token] = time.time()
        while len(self._tokens) > self._limite:
            self._tokens.popitem(last=False)
        return token

    def valid(self, token: str | None) -> bool:
        return bool(token) and token in self._tokens

    def clear(self) -> None:
        self._tokens.clear()


class AppState:
    """Estado global: storage, scanner, ultimo grafo, sesiones y lock de escaneo."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._storage: Storage | None = None
        self._scanner: Scanner | None = None
        self.graph: TopologyGraph | None = None
        self._scanner_result: ScanResult | None = None
        self.scan_lock = asyncio.Lock()
        self.last_scan_at: datetime | None = None
        self.last_scan_status: str = "idle"
        self.last_scan_errors: list[dict] = []
        # De donde sale el grafo que se sirve: "restaurado", "escaneado" o "ninguno".
        self.data_source: str = "ninguno"
        self.sessions = SessionStore()

    @property
    def storage(self) -> Storage:
        if self._storage is None:
            self._storage = Storage(self.settings.db_path)
        return self._storage

    @property
    def scanner(self) -> Scanner:
        if self._scanner is None:
            self._scanner = Scanner(storage=self.storage)
        return self._scanner

    def _last_scan(self) -> ScanResult | None:
        return self._scanner_result

    def scanner_snapshot_devices(self) -> list:
        """Equipos del ultimo escaneo (modelos Device completos)."""
        result = self._last_scan()
        return [snapshot.device for snapshot in result.snapshots] if result else []

    def interfaces_of(self, device_id: str) -> list:
        result = self._last_scan()
        if not result:
            return []
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.interfaces
        return []

    def neighbors_of(self, device_id: str) -> list:
        result = self._last_scan()
        if not result:
            return []
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.neighbors
        return []

    def config_of(self, device_id: str) -> str:
        result = self._last_scan()
        if not result:
            return ""
        for snapshot in result.snapshots:
            if snapshot.device.id == device_id:
                return snapshot.device.raw_config
        return ""

    def reset(self) -> None:
        """Reinicia el estado en memoria (usado por los tests)."""
        if self._storage is not None:
            self._storage.close()
        self._storage = None
        self._scanner = None
        self.graph = None
        self.last_scan_at = None
        self.last_scan_status = "idle"
        self.last_scan_errors = []
        self.data_source = "ninguno"
        self.sessions.clear()


_state = AppState()


def get_state() -> AppState:
    return _state


def auth_method(request: Request) -> str:
    """Como se autentico la peticion: sesion, token o ninguna."""
    state = get_state()
    cookie = request.cookies.get(SESSION_COOKIE, "")
    if state.sessions.valid(cookie):
        return "session"
    esperado = getattr(state.settings, "api_token", "")
    aportado = request.headers.get("x-netsec-token", "")
    if esperado and aportado and hmac.compare_digest(aportado, esperado):
        return "token"
    return "none"


def require_write_access(request: Request) -> None:
    """Exige credencial para las rutas que modifican estado.

    Se acepta una sesion de navegador (cookie HttpOnly) o el token de API en la
    cabecera X-NetSec-Token. Sin ninguna de las dos, la peticion responde 401.
    """
    state = get_state()
    cookie = request.cookies.get(SESSION_COOKIE, "")
    if state.sessions.valid(cookie):
        return
    esperado = getattr(state.settings, "api_token", "")
    aportado = request.headers.get("x-netsec-token", "")
    if esperado and aportado and hmac.compare_digest(aportado, esperado):
        return
    raise HTTPException(
        status_code=401,
        detail=(
            "Se requiere una sesion valida del navegador o el token de API "
            "en la cabecera X-NetSec-Token."
        ),
    )
