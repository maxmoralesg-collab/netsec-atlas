"""Despacho por metodo de transporte.

Un unico lugar decide que transporte se usa para un equipo, segun el metodo
declarado en el inventario:

- ssh: una sesion SSH por equipo, reutilizada para todos sus comandos.
- restapi: el cliente HTTP seguro, que solo admite GET y HEAD.
- netconf: la sesion NETCONF segura, que solo admite get y get-config.

Un metodo que la plataforma no admite se rechaza antes de abrir cualquier
conexion, y con restapi o netconf nunca se abre una sesion SSH (aunque el
puerto del inventario sea el 22).
"""

from __future__ import annotations

from ...core.safety import SUPPORTED_METHODS, UnsupportedMethodError


def metodo_de(spec_metodo: str, device_id: str = "") -> str:
    """Normaliza el metodo declarado y lo valida.

    Lanza UnsupportedMethodError si la plataforma no admite ese metodo: es un
    SafetyError, asi que la decision se toma antes de abrir nada.
    """
    metodo = (spec_metodo or "ssh").strip().lower()
    if metodo not in SUPPORTED_METHODS:
        raise UnsupportedMethodError(metodo, device_id)
    return metodo


def run_transport(
    metodo: str,
    host: str,
    port: int,
    username: str,
    password: str,
    vendor: str,
    commands: list[str],
    extra: dict | None = None,
) -> dict[str, str]:
    """Ejecuta las peticiones del equipo por su transporte declarado."""
    datos = dict(extra or {})
    if metodo == "restapi":
        return _run_restapi(host, port, username, password, datos, commands)
    if metodo == "netconf":
        return _run_netconf(host, port, username, password, vendor, datos, commands)
    return _run_ssh(host, port, username, password, vendor, datos, commands)


# ----------------------------------------------------------------------
# SSH: una sesion por equipo
# ----------------------------------------------------------------------
def _run_ssh(
    host: str,
    port: int,
    username: str,
    password: str,
    vendor: str,
    extra: dict,
    commands: list[str],
) -> dict[str, str]:
    """Ejecuta los comandos por UNA sola sesion SSH abierta para el equipo.

    Antes se abria una conexion por comando: con ocho comandos eso son ocho
    handshakes por equipo. Ahora la sesion se abre una vez (de forma perezosa,
    en el primer comando valido) y se reutiliza para todos.
    """
    from .ssh import SafeSshSession

    session = SafeSshSession(
        host=host,
        port=port or 22,
        username=username,
        password=password,
        vendor=vendor,
        device_type=str(extra.get("netmiko_device_type", "") or ""),
    )
    with session:
        return {cmd: session.run(cmd) for cmd in commands}


# ----------------------------------------------------------------------
# REST: nunca una sesion SSH
# ----------------------------------------------------------------------
def _run_restapi(
    host: str,
    port: int,
    username: str,
    password: str,
    extra: dict,
    commands: list[str],
) -> dict[str, str]:
    """Lee por API REST. Nunca abre una sesion SSH.

    Cada comando es una ruta relativa del API del equipo. verify_ssl llega
    desde spec.extra, igual que el token.
    """
    from ..base import _como_texto
    from .rest import SafeHttpClient

    cliente = SafeHttpClient(
        base_url=_api_base_url(host, port, extra),
        token=str(extra.get("api_token", "") or password or ""),
        verify=bool(extra.get("verify_ssl", True)),
    )
    with cliente:
        return {ruta: _como_texto(cliente.get(ruta)) for ruta in commands}


def _api_base_url(host: str, port: int, extra: dict) -> str:
    """Base URL del API REST del equipo."""
    esquema = str(extra.get("api_scheme", "") or "https")
    puerto = port or 443
    return f"{esquema}://{host}:{puerto}/"


# ----------------------------------------------------------------------
# NETCONF: nunca una sesion SSH
# ----------------------------------------------------------------------
def _run_netconf(
    host: str,
    port: int,
    username: str,
    password: str,
    vendor: str,
    extra: dict,
    commands: list[str],
) -> dict[str, str]:
    """Lee por NETCONF. Nunca abre una sesion SSH."""
    from .netconf import SafeNetconfSession

    sesion = SafeNetconfSession(
        host=host,
        port=port or 830,
        username=username,
        password=password,
        device_type=str(extra.get("netconf_device_type", "") or vendor),
    )
    with sesion:
        # NETCONF entrega la configuracion en ejecucion de una sola vez: se
        # pide una vez por equipo y se reparte entre las claves pedidas.
        xml = sesion.get_config()
        return {cmd: xml for cmd in commands}
