"""Cliente HTTP seguro: solo GET y HEAD hacia dispositivos."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urljoin

import httpx

from ...core.safety import SafetyError, check_http

RETRY_BACKOFF = (1.0, 3.0)


class SafeHttpClient:
    """Envoltura de httpx que aplica la politica de solo lectura.

    - Solo admite GET y HEAD.
    - Reintenta solo en errores de red, con backoff.
    - Nunca envia cuerpo ni cabeceras de escritura.
    """

    def __init__(
        self,
        base_url: str,
        token: str = "",
        timeout: float = 15.0,
        verify: bool = True,
        max_retries: int = 2,
    ) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.token = token
        self.timeout = timeout
        self.verify = verify
        self.max_retries = max_retries

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json, text/plain"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """Realiza un GET de solo lectura y devuelve el cuerpo parseado."""
        url = urljoin(self.base_url, path.lstrip("/"))
        if params:
            query = "&".join(f"{k}={v}" for k, v in params.items())
            url = f"{url}{'&' if '?' in url else '?'}{query}"
        # El base_url se pasa para que el host del URL final no pueda
        # salirse del equipo (SSRF) aunque el verbo sea GET.
        check_http("GET", url, self.base_url)

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(timeout=self.timeout, verify=self.verify) as client:
                    response = client.get(url, headers=self._headers())
                    response.raise_for_status()
                    text = response.text
                if not text:
                    return None
                try:
                    return response.json()
                except ValueError:
                    return text
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < self.max_retries:
                    time.sleep(RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)])
        raise SafetyError(f"GET fallido tras reintentos: {url} ({last_error})")
