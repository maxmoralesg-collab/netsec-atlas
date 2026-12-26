"""Contrato comun de todos los drivers de dispositivo.

Un driver traduce la sintaxis nativa de una familia a los modelos normalizados
(Device, Interface, Neighbor, FirewallPolicy). El transporte lo decide el modo:

- mock_lab: los drivers leen los fixtures del laboratorio simulado.
- real: API nativa, NETCONF o SSH, siempre a traves de los transportes seguros.

Toda orden saliente pasa por safety.check_cli antes de ejecutarse.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..core.safety import sanitize_secrets
from ..models.schemas import (
    Device,
    DeviceRole,
    DeviceSnapshot,
    FirewallPolicy,
    Interface,
    Neighbor,
    Vendor,
)

_HOSTNAME_PATTERNS = (
    re.compile(r"(?im)^hostname\s+(\S+)"),
    re.compile(r"(?im)^sysname\s+(\S+)"),
    re.compile(r"(?im)^set\s+hostname\s+(\S+)"),
    re.compile(r"(?im)^set\s+name=(\S+)"),
)

# Campos de texto de los modelos normalizados: toda la configuracion que sale
# del driver pasa por el sanitizador antes de persistirse o mostrarse.
INTERFACE_TEXT_FIELDS = ("name", "alias", "description")
NEIGHBOR_TEXT_FIELDS = ("raw",)
POLICY_TEXT_FIELDS = (
    "policy_id",
    "name",
    "src",
    "dst",
    "action",
    "service",
    "schedule",
)


@dataclass
class DeviceSpec:
    """Descripcion de un equipo a recopilar, sin credenciales en claro."""

    id: str
    vendor: str
    host: str = ""
    port: int = 0
    method: str = "ssh"
    username: str = ""
    password: str = ""
    role: str = DeviceRole.ACCESS_SWITCH.value
    model: str = ""
    mgmt_ip: str = ""
    site: str = ""
    mode: str = "mock_lab"
    extra: dict = field(default_factory=dict)



def _sanitize_fields(model, fields: tuple[str, ...]):
    """Enmascara los secretos de los campos de texto de un modelo normalizado."""
    updates: dict = {}
    for field in fields:
        value = getattr(model, field, "")
        if isinstance(value, str) and value:
            sanitized = sanitize_secrets(value)
            if sanitized != value:
                updates[field] = sanitized
    return model.model_copy(update=updates) if updates else model

class BaseDeviceDriver(ABC):
    """Interfaz comun a los drivers multi-vendor."""

    vendor: str = ""
    family: str = ""
    os_name: str = ""
    supported_methods: tuple[str, ...] = ("ssh",)
    cli_commands: tuple[str, ...] = ()
    api_endpoints: tuple[str, ...] = ()
    netconf_supported: bool = False

    # ------------------------------------------------------------------
    # Parsers por familia
    # ------------------------------------------------------------------
    @abstractmethod
    def parse_version(self, output: str) -> dict[str, str]:
        """Extrae os_name, os_version, model, hostname y serial."""

    @abstractmethod
    def parse_interfaces(self, config: str) -> list[Interface]:
        """Extrae las interfaces configuradas del running-config."""

    @abstractmethod
    def parse_neighbors(self, output: str) -> list[Neighbor]:
        """Extrae los vecinos reportados (LLDP, CDP o MNDP)."""

    def parse_firewall_policies(self, output: str) -> list[FirewallPolicy]:
        """Solo los firewalls exponen politicas; el resto devuelve lista vacia."""
        return []

    def parse_hostname(self, config: str) -> str:
        """Hostname del equipo cuando no viene en la salida de version."""
        for pattern in _HOSTNAME_PATTERNS:
            match = pattern.search(config or "")
            if match:
                return match.group(1).strip().strip('"')
        return ""

    # ------------------------------------------------------------------
    # Transporte
    # ------------------------------------------------------------------
    def _mock_output(self, device_id: str, key: str) -> str:
        from ..mock_lab.loader import get_output

        return get_output(device_id, key)

    def run_cli(self, spec: DeviceSpec, commands: list[str]) -> dict[str, str]:
        """Ejecuta comandos de solo lectura y devuelve su salida por comando."""
        if spec.mode == "mock_lab":
            return {cmd: self._mock_output(spec.id, cmd) for cmd in commands}

        from .transports.ssh import SafeSshSession

        session = SafeSshSession(
            host=spec.host,
            port=spec.port or 22,
            username=spec.username,
            password=spec.password,
            vendor=self.vendor,
            device_type=spec.extra.get("netmiko_device_type", ""),
        )
        return {cmd: session.run(cmd) for cmd in commands}

    def collect(self, spec: DeviceSpec) -> DeviceSnapshot:
        """Recopila la informacion del equipo y la normaliza."""
        if spec.mode == "mock_lab":
            version_out = self._mock_output(spec.id, "version")
            config = self._mock_output(spec.id, "config")
            neighbors_out = self._mock_output(spec.id, "neighbors")
            policies_out = self._mock_output(spec.id, "policies")
        else:
            outputs = self.run_cli(spec, list(self.cli_commands))
            version_out = outputs.get(self.cli_commands[0], "")
            config = outputs.get(self._config_command(), "")
            neighbors_out = outputs.get(self._neighbors_command(), "")
            policies_out = outputs.get(self._policies_command(), "")

        version_data = self.parse_version(version_out)
        hostname = version_data.get("hostname") or self.parse_hostname(config)
        known_vendors = {v.value for v in Vendor}
        known_roles = {r.value for r in DeviceRole}
        device = Device(
            id=spec.id,
            hostname=hostname or spec.id,
            vendor=Vendor(spec.vendor) if spec.vendor in known_vendors else Vendor.CISCO,
            model=version_data.get("model", spec.model),
            os_name=version_data.get("os_name", self.os_name),
            os_version=version_data.get("os_version", ""),
            role=DeviceRole(spec.role) if spec.role in known_roles else DeviceRole.ACCESS_SWITCH,
            mgmt_ip=version_data.get("mgmt_ip", spec.mgmt_ip),
            site=spec.site,
            serial=version_data.get("serial", ""),
            source_mode=spec.mode,
            raw_config=sanitize_secrets(config),
        )
        interfaces = [
            _sanitize_fields(
                i.model_copy(update={"device_id": device.id}), INTERFACE_TEXT_FIELDS
            )
            for i in self.parse_interfaces(config)
        ]
        neighbors = [
            _sanitize_fields(
                n.model_copy(update={"local_device_id": device.id}), NEIGHBOR_TEXT_FIELDS
            )
            for n in self.parse_neighbors(neighbors_out)
        ]
        policies = [
            _sanitize_fields(
                p.model_copy(update={"device_id": device.id}), POLICY_TEXT_FIELDS
            )
            for p in self.parse_firewall_policies(policies_out)
        ]
        return DeviceSnapshot(
            device=device,
            interfaces=interfaces,
            neighbors=neighbors,
            firewall_policies=policies,
        )

    # ------------------------------------------------------------------
    # Utilidades
    # ------------------------------------------------------------------
    def _config_command(self) -> str:
        for cmd in self.cli_commands:
            if "config" in cmd:
                return cmd
        return self.cli_commands[0]

    def _neighbors_command(self) -> str:
        for cmd in self.cli_commands:
            if "neighbor" in cmd:
                return cmd
        return self.cli_commands[0]

    def _policies_command(self) -> str:
        for cmd in self.cli_commands:
            if "policy" in cmd:
                return cmd
        return self.cli_commands[0]
