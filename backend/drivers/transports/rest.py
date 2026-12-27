"""Cliente HTTP seguro: solo GET y HEAD hacia dispositivos.

Ninguna peticion de escritura sale nunca: los verbos bloqueados se rechazan
antes de tocar el cliente HTTP, asi que no sale ni un byte hacia el equipo. La
conexion HTTP se mantiene abierta para todas las peticiones de un equipo, y los
tiempos de espera y los reintentos vienen de la configuracion. Solo se
reintenta ante errores de red, nunca ante un error de estado del dispositivo.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urljoin

import httpx

from ...core.safety import SafetyError, check_http

# Espera entre reintentos ante error de red (segundos).
RETRY_BACKOFF: tuple[float, ...] = (0.5, 1.5)

# Verbos que nunca salen hacia un dispositivo.
BLOCKED_METHODS: tuple[str, ...] = ("POST", "PUT", "DELETE", "PATCH")


def _dormir(segundos: float) -> None:
    """Espera entre reintentos. Es una funcion para poder sustituirla en tests."""
    time.sleep(segundos)


class SafeHttpClient:
    """Envoltura de httpx que aplica la politica de solo lectura.

    - Solo admite GET y HEAD.
    - Reintenta solo en errores de red, con backoff corto.
    - Nunca envia cuerpo ni cabeceras de escritura.
    """

    def __init__(
        self,
        base_url: str,
        token: str = "",
        timeout: float | None = None,
        verify: bool = True,
        max_retries: int | None = None,
        transport: httpx.BaseTransport | None = None,
        client_factory: Callable[..., httpx.Client] | None = None,
    ) -> None:
        from ...core.config import get_settings

        settings = get_settings()
        self.base_url = base_url.rstrip("/") + "/"
        self.token = token
        self.timeout = float(settings.conn_timeout if timeout is None else timeout)
        self.verify = verify
        self.max_retries = int(settings.conn_retries if max_retries is None else max_retries)
        self.transport = transport
        self._client_factory = client_factory
        self._client: httpx.Client | None = None

    # ------------------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json, text/plain"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _url(self, path: str, params: dict[str, Any] | None = None) -> str:
        url = urljoin(self.base_url, path.lstrip("/"))
        if params:
            query = "&".join(f"{k}={v}" for k, v in params.items())
            url = f"{url}{'&' if '?' in url else '?'}{query}"
        return url

    def _new_client(self) -> httpx.Client:
        """Crea el cliente HTTP. Una sola conexion por equipo.

        El factor se puede sustituir (para tests) y recibe el timeout, la
        verificacion del certificado y el transporte, de modo que nada se
        pierde al sustituirlo.
        """
        if self._client_factory is not None:
            if self._acepta_configuracion():
                return self._client_factory(
                    timeout=self.timeout, verify=self.verify, transport=self.transport
                )
            return self._client_factory()
        return httpx.Client(timeout=self.timeout, verify=self.verify, transport=self.transport)

    def _acepta_configuracion(self) -> bool:
        """True si el factor admite timeout, verify y transport.

        Un factor de test puede no admitirlos: en ese caso se llama sin
        argumentos y el cliente se construye con la configuracion del objeto.
        """
        import inspect

        factory = self._client_factory
        if factory is None:
            return False
        try:
            parametros = inspect.signature(factory).parameters
        except (TypeError, ValueError):  # pragma: no cover - factor sin firma
            return False
        if any(p.kind is p.VAR_KEYWORD for p in parametros.values()):
            return True
        return {"timeout", "verify", "transport"} <= set(parametros)

    def _client_or_new(self) -> httpx.Client:
        if self._client is None:
            self._client = self._new_client()
        return self._client

    def close(self) -> None:
        """Cierra la conexion HTTP. Es idempotente."""
        client, self._client = self._client, None
        if client is not None:
            client.close()

    def __enter__(self) -> SafeHttpClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Verbos de escritura: se rechazan sin tocar el cliente
    # ------------------------------------------------------------------
    def _bloqueado(self, metodo: str, path: str) -> None:
        """Rechaza un verbo de escritura antes de abrir la conexion."""
        url = self._url(path)
        check_http(metodo, url, self.base_url)
        raise SafetyError(f"Metodo HTTP bloqueado (solo lectura): {metodo.upper()}")

    def post(self, path: str, json: Any = None) -> None:
        """POST bloqueado: no sale ninguna peticion."""
        self._bloqueado("POST", path)

    def put(self, path: str, json: Any = None) -> None:
        """PUT bloqueado: no sale ninguna peticion."""
        self._bloqueado("PUT", path)

    def delete(self, path: str) -> None:
        """DELETE bloqueado: no sale ninguna peticion."""
        self._bloqueado("DELETE", path)

    def patch(self, path: str, json: Any = None) -> None:
        """PATCH bloqueado: no sale ninguna peticion."""
        self._bloqueado("PATCH", path)

    # ------------------------------------------------------------------
    # Lectura
    # ------------------------------------------------------------------
    def _read(self, metodo: str, path: str, params: dict[str, Any] | None) -> Any:
        """Ejecuta una lectura (GET o HEAD) y devuelve el cuerpo parseado."""
        url = self._url(path, params)
        # El base_url se pasa para que el host del URL final no pueda
        # salirse del equipo (SSRF) aunque el verbo sea GET.
        check_http(metodo, url, self.base_url)

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                client = self._client_or_new()
                if metodo == "GET":
                    response = client.get(url, headers=self._headers())
                else:
                    response = client.head(url, headers=self._headers())
                response.raise_for_status()
                text = response.text
                if not text:
                    return None
                try:
                    return response.json()
                except ValueError:
                    return text
            except httpx.HTTPStatusError as exc:
                # El equipo respondio: un 4xx/5xx no se reintenta.
                raise SafetyError(f"{metodo} fallido en {url}: {exc}") from exc
            except httpx.TransportError as exc:
                # Fallo de red: se reintenta con backoff corto.
                last_error = exc
                if attempt < self.max_retries:
                    _dormir(RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)])
        raise SafetyError(f"{metodo} fallido tras reintentos: {url} ({last_error})")

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Realiza un GET de solo lectura y devuelve el cuerpo parseado."""
        return self._read("GET", path, params)

    def head(self, path: str) -> Any:
        """Realiza un HEAD de solo lectura y devuelve el cuerpo parseado."""
        return self._read("HEAD", path, None)
