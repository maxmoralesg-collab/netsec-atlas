"""Sesion NETCONF segura: solo operaciones de lectura."""

from __future__ import annotations

import os
import tempfile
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


class SafeNetconfSession:
    """Envoltura de ncclient que habilita unicamente get y get-config."""

    def __init__(
        self,
        host: str,
        port: int = 830,
        username: str = "",
        password: str = "",
        device_type: str = "huawei",
        timeout: int = 30,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.device_type = device_type
        self.timeout = timeout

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
        contenido = "Host *\n    UserKnownHostsFile {}\n".format(known_hosts.as_posix())
        handle = tempfile.NamedTemporaryFile(
            mode="w", suffix=".sshconfig", delete=False, encoding="utf-8"
        )
        try:
            handle.write(contenido)
        finally:
            handle.close()
        return Path(handle.name)

    # --- sesion ---------------------------------------------------------
    def _connect(self):
        from ncclient import manager

        known_hosts = known_hosts_path()
        if not known_hosts.exists():
            raise NetconfHostKeyError(
                f"No existe el archivo known_hosts ({known_hosts}). "
                f"Crealo y agrega la huella del equipo {self.host}:{self.port} "
                f"verificandola por un canal seguro."
            )
        ssh_config = self._write_ssh_config(known_hosts)
        try:
            device = manager.connect_ssh(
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
        return device

    @staticmethod
    def _close(device) -> None:
        """Cierra el transporte SSH de forma determinista, sin RPC al equipo."""
        session = getattr(device, "_session", None)
        close = getattr(session, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # pragma: no cover - el cierre nunca debe romper la app
                pass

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
        device = self._connect()
        try:
            if operation == "get":
                reply = device.get()
            else:
                reply = device.get_config(
                    source="running", filter=self._filter_spec(filter)
                )
        finally:
            self._close(device)
        return str(reply)

    def get_capabilities(self) -> Any:
        """Devuelve las capacidades YANG declaradas por el equipo."""
        device = self._connect()
        try:
            return device.server_capabilities
        finally:
            self._close(device)
