"""Servicios que expone un equipo e infraestructura que lo sostiene.

Los datos son **declarativos**: los declara el operador en el inventario (o en
el laboratorio simulado) y la plataforma los valida, los sanea y los expone en
la API, la interfaz y el informe. No se deducen ni se verifican contra el
equipo: la plataforma es de solo lectura y no sondea puertos ni procesos.

El origen de verdad es el inventario, de modo que la informacion que se entrega
al cliente sale de una fuente auditable y no de una suposicion del motor.
"""

from __future__ import annotations

from typing import Any

from ..models.schemas import DeviceInfrastructure, DeviceService, ServiceExposure
from .safety import sanitize_secrets

# Exposiciones que el modelo reconoce.
EXPOSICIONES = frozenset(item.value for item in ServiceExposure)

# Texto que puede llevar un valor sensible: pasa por el sanitizador antes de
# persistirse, mostrarse o enviarse al copiloto.
CAMPOS_INFRAESTRUCTURA = (
    "platform",
    "platform_detail",
    "os",
    "os_detail",
    "hosting",
    "location",
    "provider",
    "notes",
)

# Valores que se interpretan como verdadero en el inventario.
VERDADEROS = frozenset({"1", "true", "yes", "on", "si", "sí"})


def _texto(valor: Any) -> str:
    """Texto limpio: sin caracteres de control y sin secretos."""
    if valor is None:
        return ""
    limpio = sanitize_secrets(str(valor))
    return "".join(c for c in limpio if c == " " or c == "\n" or not c.isspace()).strip()


def _booleano(valor: Any) -> bool:
    """Interpreta el valor booleano del inventario."""
    if isinstance(valor, bool):
        return valor
    if valor is None:
        return False
    return str(valor).strip().lower() in VERDADEROS


def _puerto(valor: Any, device_id: str, indice: int) -> int | None:
    """Puerto del servicio: entero entre 1 y 65535, o ninguno."""
    if valor is None or valor == "":
        return None
    try:
        puerto = int(valor)
    except (TypeError, ValueError):
        raise ValueError(
            f"El servicio {indice + 1} del equipo {device_id} declara un puerto no numerico: {valor!r}."
        ) from None
    if not 1 <= puerto <= 65535:
        raise ValueError(
            f"El servicio {indice + 1} del equipo {device_id} declara un puerto fuera de rango: {puerto}."
        )
    return puerto


def _exposicion(valor: Any, device_id: str, indice: int) -> ServiceExposure:
    """Zona de exposicion del servicio."""
    if valor is None or valor == "":
        return ServiceExposure.UNKNOWN
    texto = str(valor).strip().lower()
    try:
        return ServiceExposure(texto)
    except ValueError:
        admitidas = ", ".join(sorted(EXPOSICIONES))
        raise ValueError(
            f"El servicio {indice + 1} del equipo {device_id} declara una exposicion invalida: "
            f"{valor!r}. Valores admitidos: {admitidas}."
        ) from None


def parse_services(raw: Any, device_id: str) -> list[DeviceService]:
    """Convierte la declaracion de servicios del inventario en el modelo.

    Un servicio sin nombre, con un puerto invalido, con una exposicion
    desconocida o repetido dentro del mismo equipo es un error de inventario:
    se rechaza con un mensaje que nombra el equipo y el servicio, nunca se
    descarta en silencio.
    """
    if raw is None or raw == "":
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(
            f"La lista de servicios del equipo {device_id} debe ser una lista de bloques."
        )
    servicios: list[DeviceService] = []
    vistos: set[str] = set()
    for indice, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(
                f"El servicio {indice + 1} del equipo {device_id} no es un bloque con campos."
            )
        nombre = _texto(item.get("name", ""))
        if not nombre:
            raise ValueError(
                f"El servicio {indice + 1} del equipo {device_id} no declara 'name'."
            )
        clave = nombre.lower()
        if clave in vistos:
            raise ValueError(
                f"El equipo {device_id} declara dos veces el servicio {nombre!r}."
            )
        vistos.add(clave)
        servicios.append(
            DeviceService(
                name=nombre,
                port=_puerto(item.get("port"), device_id, indice),
                protocol=_texto(item.get("protocol", "")),
                description=_texto(item.get("description", "")),
                exposure=_exposicion(item.get("exposure"), device_id, indice),
                critical=_booleano(item.get("critical", False)),
                owner=_texto(item.get("owner", "")),
            )
        )
    return servicios


def parse_infrastructure(raw: Any, device_id: str) -> DeviceInfrastructure:
    """Convierte la declaracion de infraestructura del inventario en el modelo."""
    if raw is None or raw == "":
        return DeviceInfrastructure()
    if not isinstance(raw, dict):
        raise ValueError(
            f"La infraestructura del equipo {device_id} debe ser un bloque con campos."
        )
    valores = {campo: _texto(raw.get(campo, "")) for campo in CAMPOS_INFRAESTRUCTURA}
    return DeviceInfrastructure(**valores)
