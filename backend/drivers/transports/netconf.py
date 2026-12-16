"""Sesion NETCONF segura: solo operaciones de lectura."""

from __future__ import annotations

from typing import Any

from ...core.safety import SafetyError

ALLOWED_OPERATIONS = ("get", "get-config")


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

    def _connect(self):
        from ncclient import manager

        return manager.connect_ssh(
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            device_params={"name": self.device_type},
            hostkey_verify=False,
            timeout=self.timeout,
        )

    def get(self, filter: str | None = None) -> str:
        """Ejecuta get o get-config y devuelve el XML."""
        operation = "get" if filter is None else "get-config"
        if operation not in ALLOWED_OPERATIONS:
            raise SafetyError(f"Operacion NETCONF no permitida: {operation}")
        with self._connect() as device:
            if operation == "get":
                reply = device.get()
            else:
                reply = device.get_config(source=filter or "running")
        return str(reply)

    def get_capabilities(self) -> Any:
        """Devuelve las capacidades YANG declaradas por el equipo."""
        with self._connect() as device:
            return device.server_capabilities
