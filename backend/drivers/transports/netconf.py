"""Sesion NETCONF segura: solo operaciones de lectura.

La verificacion de host key se hace ANTES del handshake: si el equipo no
figura en known_hosts la sesion se rechaza sin abrir conexion. Las entradas
con hash no se pueden comprobar localmente, asi que en ese caso la decision
la toma el propio ncclient con hostkey_verify=True.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from ...core.safety import SafetyError

ALLOWED_OPERATIONS = ("get", "get-config")
KNOWN_HOSTS_ENV = "NETSEC_KNOWN_HOSTS"
DEFAULT_KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"


class NetconfHostKeyError(SafetyError):
    """El equipo no figura en known_hosts o su huella no coincide."""


def known_hosts_path() -> Path:
    """Ruta del known_hosts: NETSEC_KNOWN_HOSTS o, por defecto, ~/.ssh/known_hosts."""
    raw = os.environ.get(KNOWN_HOSTS_ENV, "").strip()
    if raw:
        return Path(raw).expanduser()
    return DEFAULT_KNOWN_HOSTS


def read_known_hosts(path: Path) -> tuple[set[str], bool]:
    """Lee el known_hosts y devuelve (hosts declarados, hay entradas con hash).

    Las entradas con hash ("|1|...") no se pueden verificar localmente: se
    informa aparte para que la decision la tome el cliente SSH.
    """
    hosts: set[str] = set()
    con_hash = False
    try:
        texto = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return hosts, con_hash
    for linea in texto.splitlines():
        limpia = linea.strip()
        if not limpia or limpia.startswith("#"):
            continue
        campos = limpia.split()
        if not campos:
            continue
        primer = campos[0]
        if primer.startswith("|"):
            con_hash = True
            continue
        # Una linea puede declarar varios hosts: "a,b ssh-rsa AAA...".
        for host in primer.split(","):
            hosts.add(host.strip())
    return hosts, con_hash


def host_en_known_hosts(host: str, port: int, path: Path) -> bool | None:
    """True si el host esta declarado, False si no, None si no es decidible.

    None corresponde a un known_hosts con entradas con hash: la verificacion
    la hace el cliente SSH durante el handshake.
    """
    hosts, con_hash = read_known_hosts(path)
    if con_hash:
        return None
    candidatos = {host, f"[{host}]:{port}"}
    return bool(hosts & candidatos)


def _conectar_ncclient(**kwargs: Any) -> Any:
    """Conector por defecto: abre la sesion NETCONF con ncclient."""
    from ncclient import manager

    return manager.connect_ssh(**kwargs)


class SafeNetconfSession:
    """Envoltura de ncclient que habilita unicamente get y get-config."""

    def __init__(
        self,
        host: str,
        port: int = 830,
        username: str = "",
        password: str = "",
        device_type: str = "huawei",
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
        self.device_type = device_type
        self.timeout = int(settings.conn_timeout if timeout is None else timeout)
        self.max_retries = int(settings.conn_retries if max_retries is None else max_retries)
        self._connector = connector or _conectar_ncclient
        self._device: Any | None = None

    # --- known_hosts ----------------------------------------------------
    def _unknown_host_cb(self, host: str, fingerprint: str) -> bool:
        """ncclient avisa cuando la huella del equipo no esta en known_hosts."""
        known_hosts = known_hosts_path()
        raise NetconfHostKeyError(
            f"El equipo {host}:{self.port} no esta en known_hosts ({known_hosts}). "
            f"Huella presentada por el equipo: {fingerprint}. "
            f"Verifica la huella por un canal seguro y agregala con: "
            f"ssh-keyscan -p {self.port} {host} >> {known_hosts}"
        )

    def _write_ssh_config(self, known_hosts: Path) -> Path:
        """Escribe una config SSH temporal que apunta al known_hosts configurado."""
        contenido = f"Host *\n    UserKnownHostsFile {known_hosts.as_posix()}\n"
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".sshconfig", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(contenido)
        return Path(handle.name)

    # --- sesion ---------------------------------------------------------
    @property
    def is_open(self) -> bool:
        """True si la sesion NETCONF ya esta conectada."""
        return self._device is not None

    def open(self) -> None:
        """Abre la sesion si no lo esta, tras verificar la host key."""
        if self._device is not None:
            return
        known_hosts = known_hosts_path()
        if not known_hosts.exists():
            raise NetconfHostKeyError(
                f"No existe el archivo known_hosts ({known_hosts}). "
                f"Crealo y agrega la huella del equipo {self.host}:{self.port} "
                f"verificandola por un canal seguro."
            )
        # Verificacion previa: un host desconocido no llega al handshake.
        estado = host_en_known_hosts(self.host, self.port, known_hosts)
        if estado is False:
            raise NetconfHostKeyError(
                f"El equipo {self.host}:{self.port} no esta en known_hosts ({known_hosts}). "
                f"Verifica la huella por un canal seguro y agregala con: "
                f"ssh-keyscan -p {self.port} {self.host} >> {known_hosts}"
            )
        ssh_config = self._write_ssh_config(known_hosts)
        try:
            device = self._connector(
                host=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                device_params={"name": self.device_type},
                hostkey_verify=True,
                unknown_host_cb=self._unknown_host_cb,
                ssh_config=str(ssh_config),
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                manager_params={"timeout": self.timeout},
            )
        finally:
            ssh_config.unlink(missing_ok=True)
        device.timeout = self.timeout
        self._device = device

    def close(self) -> None:
        """Cierra la sesion. Es idempotente: cerrar dos veces no falla."""
        device, self._device = self._device, None
        if device is None:
            return
        self._close(device)

    def __enter__(self) -> SafeNetconfSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @staticmethod
    def _close(device) -> None:
        """Cierra el transporte SSH de forma determinista, sin RPC al equipo."""
        session = getattr(device, "_session", None)
        close = getattr(session, "close", None)
        if callable(close):
            # El cierre nunca debe romper la app.
            with suppress(Exception):
                close()

    @staticmethod
    def _filter_spec(filter: str | None) -> Any:
        """Normaliza el filtro al formato de ncclient (subtree XML o xpath)."""
        if filter is None:
            return None
        text = filter.strip()
        if not text:
            return None
        if text.startswith("<"):
            return ("subtree", text)
        return ("xpath", text)

    # --- operaciones de solo lectura ------------------------------------
    def get(self, filter: str | None = None) -> str:
        """Ejecuta get o get-config y devuelve el XML.

        El filtro de configuracion se envia como argumento propio (filter=),
        nunca como source: el source queda siempre en "running".
        """
        operation = "get" if filter is None else "get-config"
        if operation not in ALLOWED_OPERATIONS:
            raise SafetyError(f"Operacion NETCONF no permitida: {operation}")
        self.open()
        device = self._device
        if device is None:
            raise RuntimeError(f"No se pudo abrir la sesion NETCONF en {self.host}")
        try:
            if operation == "get":
                reply = device.get()
            else:
                reply = device.get_config(
                    source="running", filter=self._filter_spec(filter)
                )
        except SafetyError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Error NETCONF en {self.host}: {exc}") from exc
        return str(reply)

    def get_config(self, filter: str | None = None, source: str = "running") -> str:
        """Ejecuta get-config sobre la fuente indicada y devuelve el XML.

        El filtro se envia como argumento propio (filter=), nunca como source.
        """
        if source != "running":
            raise SafetyError(f"Fuente NETCONF no permitida: {source}")
        self.open()
        device = self._device
        if device is None:
            raise RuntimeError(f"No se pudo abrir la sesion NETCONF en {self.host}")
        try:
            reply = device.get_config(
                source="running", filter=self._filter_spec(filter)
            )
        except SafetyError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Error NETCONF en {self.host}: {exc}") from exc
        return str(reply)

    def get_capabilities(self) -> Any:
        """Devuelve las capacidades YANG declaradas por el equipo."""
        self.open()
        device = self._device
        if device is None:
            raise RuntimeError(f"No se pudo abrir la sesion NETCONF en {self.host}")
        try:
            return device.server_capabilities
        except SafetyError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Error NETCONF en {self.host}: {exc}") from exc
