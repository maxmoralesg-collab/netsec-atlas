"""Contrato comun de todos los drivers de dispositivo.

Un driver traduce la sintaxis nativa de una familia a los modelos normalizados
(Device, Interface, Neighbor, FirewallPolicy). El transporte lo decide el modo:

- mock_lab: los drivers leen los fixtures del laboratorio simulado.
- real: API nativa, NETCONF o SSH, siempre a traves de los transportes seguros.

Toda orden saliente pasa por safety.check_cli antes de ejecutarse.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from ..core.logging import get_logger
from ..core.safety import SUPPORTED_METHODS, UnsupportedMethodError, sanitize_secrets
from ..models.schemas import (
    Device,
    DeviceRole,
    DeviceSnapshot,
    FirewallPolicy,
    Interface,
    Neighbor,
    Vendor,
)

LOGGER = get_logger(__name__)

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

# -----------------------------------------------------------------------
# Community SNMP
# -----------------------------------------------------------------------
# El sanitizador enmascara TODO el valor que sigue a una clave sensible, asi que
# el veredicto sobre la community se calcula ANTES de sanear: al modelo solo
# llega el booleano, nunca el valor.
SNMP_COMMUNITY_PATTERNS = (
    re.compile(r"(?im)^\s*snmp-server\s+community\s+(?P<value>.+)$"),
    re.compile(r"(?im)^\s*snmp-agent\s+community\s+(?P<value>.+)$"),
    re.compile(r"(?im)^\s*snmp\s+community\s+(?P<value>.+)$"),
)

# Palabras de modo de acceso que acompanan a la community y no son el valor.
SNMP_ACCESS_TOKENS = frozenset(
    {"ro", "rw", "read", "write", "access", "cipher", "encrypted", "auth", "priv"}
)

# Valores de community habituales: cualquier auditoria debe marcarlos como debiles.
WEAK_SNMP_COMMUNITIES = frozenset(
    {
        "public",
        "private",
        "community",
        "cisco",
        "secret",
        "admin",
        "manager",
        "monitor",
        "default",
    }
)

# -----------------------------------------------------------------------
# Validacion de la salida de version
# -----------------------------------------------------------------------
# Si la salida de version no encaja con el patron de su familia, el equipo no
# puede darse por bueno: queda con status "error" y un error_kind explicito.
VERSION_PATTERNS: dict[str, str] = {
    "cisco": r"(?i)\bversion\s+\S",
    "fortinet": r"(?i)\bversion\s*:",
    "huawei": r"(?i)\bversion\s+\d",
    "aruba": r"(?i)\bsoftware\s+version\b",
    "mikrotik": r"(?im)^\s*version\s*:",
    "linux": r"(?im)^\s*linux\s+\S",
    "paloalto": r"(?i)\bversion\b",
}

# Mensajes de rechazo tipicos de un CLI cuando falta privileges.
VERSION_ERROR_MARKERS = r"(?i)permission denied|invalid input|authorization failed"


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


def scan_snmp_community(config: str) -> tuple[bool, bool]:
    """Detecta la community SNMP sin copiar su valor.

    Devuelve (presente, debil). El valor literal nunca sale de esta funcion.
    """
    presente = False
    debil = False
    for pattern in SNMP_COMMUNITY_PATTERNS:
        for match in pattern.finditer(config or ""):
            presente = True
            value = _snmp_community_value(match.group("value"))
            if value and _is_weak_community(value):
                debil = True
    return presente, debil


def _snmp_community_value(rest: str) -> str:
    """Extrae la community de la cola de la linea, saltando el modo de acceso."""
    tokens = [token.strip().strip('"').strip("'") for token in rest.split()]
    candidatos = [token for token in tokens if token and token.lower() not in SNMP_ACCESS_TOKENS]
    return candidatos[0] if candidatos else ""


def _is_weak_community(value: str) -> bool:
    """True si la community es de las tipicas o repite el nombre de la clave."""
    low = value.lower()
    if low in WEAK_SNMP_COMMUNITIES:
        return True
    return low in {"snmp-server", "snmp-agent", "snmp", "community"}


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

def _como_texto(valor: Any) -> str:
    """Convierte la respuesta de un API en texto plano.

    Un API puede devolver JSON o texto; el driver trabaja siempre con texto.
    """
    if valor is None:
        return ""
    if isinstance(valor, str):
        return valor
    if isinstance(valor, (bytes, bytearray)):
        return valor.decode("utf-8", errors="replace")
    try:
        return json.dumps(valor, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(valor)


class BaseDeviceDriver(ABC):
    """Interfaz comun a los drivers multi-vendor."""

    vendor: str = ""
    family: str = ""
    os_name: str = ""
    supported_methods: tuple[str, ...] = ("ssh",)
    cli_commands: tuple[str, ...] = ()
    api_endpoints: tuple[str, ...] = ()
    netconf_supported: bool = False
    # Claves del laboratorio que pueden faltar legitimamente: solo los firewalls
    # publican politicas.
    optional_mock_keys: tuple[str, ...] = ("policies",)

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

    def validate_version(self, output: str) -> bool:
        """Indica si la salida de version es legible para esta familia."""
        text = output or ""
        if re.search(VERSION_ERROR_MARKERS, text):
            return False
        pattern = VERSION_PATTERNS.get(self.vendor)
        if not pattern:
            return True
        return bool(re.search(pattern, text))

    def detect_snmp_community(self, config: str) -> tuple[bool, bool]:
        """Veredicto sobre la community SNMP: (presente, debil)."""
        return scan_snmp_community(config)

    # ------------------------------------------------------------------
    # Transporte
    # ------------------------------------------------------------------
    def _mock_output(self, device_id: str, key: str, required: bool = True) -> str:
        from ..mock_lab.loader import get_output

        return get_output(device_id, key, required=required)

    def run_cli(self, spec: DeviceSpec, commands: list[str]) -> dict[str, str]:
        """Ejecuta comandos de solo lectura y devuelve su salida por comando.

        El transporte lo decide spec.method: ssh, restapi o netconf. Un metodo
        que la plataforma no admite se rechaza antes de abrir cualquier
        conexion, y con restapi o netconf nunca se abre una sesion SSH (aunque
        el puerto del inventario sea el 22).
        """
        if spec.mode == "mock_lab":
            return {cmd: self._mock_output(spec.id, cmd, required=False) for cmd in commands}

        metodo = (spec.method or "ssh").strip().lower()
        if metodo not in SUPPORTED_METHODS:
            raise UnsupportedMethodError(metodo, spec.id)
        if metodo == "restapi":
            return self._run_restapi(spec, commands)
        if metodo == "netconf":
            return self._run_netconf(spec, commands)
        return self._run_ssh(spec, commands)

    # ------------------------------------------------------------------
    # Transportes
    # ------------------------------------------------------------------
    def _run_ssh(self, spec: DeviceSpec, commands: list[str]) -> dict[str, str]:
        """Ejecuta los comandos por UNA sola sesion SSH abierta para el equipo.

        Antes se abria una conexion por comando: con ocho comandos eso son ocho
        handshakes por equipo. Ahora la sesion se abre una vez (de forma
        perezosa, en el primer comando valido) y se reutiliza para todos.
        """
        from .transports.ssh import SafeSshSession

        session = SafeSshSession(
            host=spec.host,
            port=spec.port or 22,
            username=spec.username,
            password=spec.password,
            vendor=self.vendor,
            device_type=spec.extra.get("netmiko_device_type", ""),
        )
        with session:
            return {cmd: session.run(cmd) for cmd in commands}

    def _run_restapi(self, spec: DeviceSpec, commands: list[str]) -> dict[str, str]:
        """Lee por API REST. Nunca abre una sesion SSH.

        Cada comando es una ruta relativa del API del equipo. verify_ssl llega
        desde spec.extra, igual que el token.
        """
        from .transports.rest import SafeHttpClient

        cliente = SafeHttpClient(
            base_url=self._api_base_url(spec),
            token=str(spec.extra.get("api_token", "") or ""),
            verify=bool(spec.extra.get("verify_ssl", True)),
        )
        with cliente:
            return {ruta: _como_texto(cliente.get(ruta)) for ruta in commands}

    def _run_netconf(self, spec: DeviceSpec, commands: list[str]) -> dict[str, str]:
        """Lee por NETCONF. Nunca abre una sesion SSH."""
        from .transports.netconf import SafeNetconfSession

        sesion = SafeNetconfSession(
            host=spec.host,
            port=spec.port or 830,
            username=spec.username,
            password=spec.password,
            device_type=str(spec.extra.get("netconf_device_type", "") or self.vendor),
        )
        with sesion:
            return {cmd: sesion.get_config() for cmd in commands}

    def _api_base_url(self, spec: DeviceSpec) -> str:
        """Base URL del API REST del equipo."""
        esquema = str(spec.extra.get("api_scheme", "") or "https")
        puerto = spec.port or 443
        return f"{esquema}://{spec.host}:{puerto}/"

    def collect(self, spec: DeviceSpec) -> DeviceSnapshot:
        """Recopila la informacion del equipo y la normaliza."""
        outputs: dict[str, str] = {}
        if spec.mode == "mock_lab":
            try:
                version_out = self._mock_output(spec.id, "version")
                config = self._mock_output(spec.id, "config")
                neighbors_out = self._mock_output(spec.id, "neighbors")
                policies_out = self._mock_output(
                    spec.id, "policies", required="policies" not in self.optional_mock_keys
                )
            except FileNotFoundError as exc:
                LOGGER.warning("Fixture ausente en %s: %s", spec.id, exc)
                return self._error_snapshot(spec, "fixture_missing")
        else:
            outputs = self.run_cli(spec, self._requests_for(spec))
            metodo = (spec.method or "ssh").strip().lower()
            if metodo == "ssh":
                version_out = outputs.get(self.cli_commands[0], "")
                config = outputs.get(self._config_command(), "")
                neighbors_out = outputs.get(self._neighbors_command(), "")
                policies_out = outputs.get(self._policies_command(), "")
            else:
                # REST y NETCONF devuelven material estructurado: la respuesta
                # cruda se conserva como configuracion del equipo y no se
                # inventa una version que el parser de la familia no entiende.
                config = "\n".join(outputs.values())
                version_out = ""
                neighbors_out = ""
                policies_out = ""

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
        # El veredicto de la community se calcula sobre el texto original: el
        # sanitizador ya enmascaro el valor y el modelo solo recibe booleanos.
        device.snmp_community_present, device.snmp_community_weak = self.detect_snmp_community(
            config
        )
        if not self.validate_version(version_out):
            device.status = "error"
            device.error_kind = "version_unreadable"
        interfaces = [
            _sanitize_fields(
                i.model_copy(update={"device_id": device.id}), INTERFACE_TEXT_FIELDS
            )
            for i in self.parse_interfaces(self._interface_source(outputs, config))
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
    def _new_device(self, spec: DeviceSpec) -> Device:
        """Equipo con los campos comunes, antes de aplicar el parseo."""
        known_vendors = {v.value for v in Vendor}
        known_roles = {r.value for r in DeviceRole}
        return Device(
            id=spec.id,
            hostname=spec.id,
            vendor=Vendor(spec.vendor) if spec.vendor in known_vendors else Vendor.CISCO,
            model=spec.model,
            role=DeviceRole(spec.role) if spec.role in known_roles else DeviceRole.ACCESS_SWITCH,
            mgmt_ip=spec.mgmt_ip,
            site=spec.site,
            source_mode=spec.mode,
        )

    def _error_snapshot(self, spec: DeviceSpec, error_kind: str) -> DeviceSnapshot:
        """Snapshot minimo de un equipo que no se pudo recopilar."""
        device = self._new_device(spec)
        device.status = "error"
        device.error_kind = error_kind
        return DeviceSnapshot(device=device)

    def _interface_source(self, outputs: dict[str, str], config: str) -> str:
        """Texto del que se extraen las interfaces. Por defecto, la configuracion."""
        return config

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
