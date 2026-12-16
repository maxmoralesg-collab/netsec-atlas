"""Transporte SSH seguro via netmiko: cada linea se revalida antes de enviarse."""

from __future__ import annotations

from ...core.safety import SafetyError, check_cli


class SafeSshSession:
    """Ejecuta comandos de solo lectura sobre SSH revalidando cada orden."""

    def __init__(
        self,
        host: str,
        port: int = 22,
        username: str = "",
        password: str = "",
        vendor: str = "",
        device_type: str = "",
        timeout: int = 30,
    ) -> None:
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.vendor = vendor
        self.device_type = device_type
        self.timeout = timeout

    def run(self, command: str) -> str:
        """Envia un comando de solo lectura y devuelve su salida."""
        safe_command = check_cli(self.vendor, command)
        from netmiko import ConnectHandler

        try:
            with ConnectHandler(
                device_type=self.device_type or "autodetect",
                host=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                conn_timeout=self.timeout,
                fast_cli=False,
            ) as connection:
                return connection.send_command(safe_command)
        except SafetyError:
            raise
        except Exception as exc:  # pragma: no cover - depende de hardware real
            raise RuntimeError(f"Error SSH en {self.host}: {exc}") from exc
