"""Transporte SSH seguro via netmiko: una sesion por equipo.

Cada orden se revalida con safety.check_cli ANTES de abrir el handshake, de modo
que un comando de escritura nunca llega a tocar el equipo. La sesion se abre una
sola vez y se reutiliza para todos los comandos del equipo: es la diferencia
entre un escaneo de un minuto y uno de diez minutos cuando hay muchos equipos.

El timeout de conexion y el numero de reintentos vienen de la configuracion
(NETSEC_CONN_TIMEOUT, NETSEC_CONN_RETRIES). Solo se reintenta ante errores de
red, con una espera corta, y nunca ante un SafetyError.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from ...core.safety import SafetyError, check_cli

# Espera corta entre reintentos de conexion (segundos).
RETRY_BACKOFF: tuple[float, ...] = (0.5, 1.5)

# Nombres de excepcion que netmiko/paramiko usan para los fallos de red.
_NETWORK_ERROR_NAMES = frozenset(
    {"NetmikoTimeoutException", "ConnectionException", "TimeoutError", "ConnectionError"}
)


def _dormir(segundos: float) -> None:
    """Espera entre reintentos. Es una funcion para poder sustituirla en tests."""
    time.sleep(segundos)


def _es_error_de_red(exc: BaseException) -> bool:
    """True si el fallo es de red (reintentable) y no de Politica o de codigo.

    Los errores de autenticacion quedan fuera: reintentar una contrasena
    incorrecta solo multiplica el riesgo de bloqueo de la cuenta.
    """
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return True
    try:
        from paramiko.ssh_exception import AuthenticationException, SSHException
    except Exception:  # pragma: no cover - paramiko siempre accompanya a netmiko
        return type(exc).__name__ in _NETWORK_ERROR_NAMES
    if isinstance(exc, AuthenticationException):
        return False
    if isinstance(exc, SSHException):
        # Fallos de transporte SSH (banner ilegible, canal caido, timeout).
        return True
    return type(exc).__name__ in _NETWORK_ERROR_NAMES


def _conector_netmiko(**kwargs: Any) -> Any:
    """Conector por defecto: abre una conexion netmiko."""
    from netmiko import ConnectHandler

    return ConnectHandler(**kwargs)


class SafeSshSession:
    """Ejecuta comandos de solo lectura sobre SSH con una sesion por equipo.

    Uso tipico:

        with SafeSshSession(host, port, username, password, vendor="cisco") as sesion:
            salida = sesion.run("show version")

    La conexion se abre de forma perezosa en el primer comando valido: un
    comando de escritura se rechaza antes del handshake.
    """

    def __init__(
        self,
        host: str,
        port: int = 22,
        username: str = "",
        password: str = "",
        vendor: str = "",
        device_type: str = "",
        timeout: int | None = None,
        max_retries: int | None = None,
        connector: Callable[..., Any] | None = None,
    ) -> None:
        from ...core.config import get_settings

        settings = get_settings()
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.vendor = vendor
        self.device_type = device_type
        self.timeout = int(settings.conn_timeout if timeout is None else timeout)
        self.max_retries = int(settings.conn_retries if max_retries is None else max_retries)
        self._connector = connector or _conector_netmiko
        self._connection: Any | None = None

    # ------------------------------------------------------------------
    # Conexion
    # ------------------------------------------------------------------
    @property
    def is_open(self) -> bool:
        """True si la sesion ya esta conectada."""
        return self._connection is not None

    def open(self) -> None:
        """Abre la conexion si no lo esta. Reintenta solo ante errores de red."""
        if self._connection is not None:
            return
        for intento in range(self.max_retries + 1):
            try:
                self._connection = self._connector(
                    device_type=self.device_type or "autodetect",
                    host=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password,
                    conn_timeout=self.timeout,
                    fast_cli=False,
                )
                return
            except SafetyError:
                raise
            except Exception as exc:
                reintentable = _es_error_de_red(exc)
                if not reintentable or intento >= self.max_retries:
                    raise RuntimeError(f"Error SSH en {self.host}: {exc}") from exc
                _dormir(RETRY_BACKOFF[min(intento, len(RETRY_BACKOFF) - 1)])

    def close(self) -> None:
        """Cierra la sesion. Es idempotente: cerrar dos veces no falla."""
        conexion, self._connection = self._connection, None
        if conexion is None:
            return
        cerrar = getattr(conexion, "disconnect", None)
        if callable(cerrar):
            # Un cierre fallido no rompe la app.
            with suppress(Exception):
                cerrar()

    def __enter__(self) -> SafeSshSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Comandos
    # ------------------------------------------------------------------
    def run(self, command: str) -> str:
        """Envia un comando de solo lectura y devuelve su salida.

        La politica se aplica antes de cualquier handshake: un comando de
        escritura no abre la conexion.
        """
        safe_command = check_cli(self.vendor, command)
        self.open()
        conexion = self._connection
        if conexion is None:
            raise RuntimeError(f"No se pudo abrir la sesion SSH en {self.host}")
        try:
            return conexion.send_command(safe_command)
        except SafetyError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Error SSH en {self.host}: {exc}") from exc
