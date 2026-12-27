"""Orquestacion de un escaneo completo.

Recorre el inventario, recolecta los snapshots con los drivers, construye el grafo,
ejecuta la auditoria y persiste el resultado. Un fallo por equipo no detiene el escaneo:
se registra y el snapshot queda marcado como parcial. Lo mismo ocurre con un analizador
que falla: el resto de la auditoria sigue y el detalle del fallo queda en el snapshot.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from ..core.config import get_settings
from ..core.logging import get_logger
from ..core.safety import SUPPORTED_METHODS, UnsupportedMethodError
from ..core.services import parse_infrastructure, parse_services
from ..drivers.base import DeviceSpec
from ..drivers.registry import get_driver
from ..mock_lab.loader import device_specs
from ..models.schemas import Device, DeviceRole, DeviceSnapshot, TopologyGraph, Vendor
from .auditor import Auditor
from .concurrency import gather_blocking, resolve_concurrency, run_coroutine
from .topology_builder import apply_alert_severity, build_graph

LOGGER = get_logger(__name__)


@dataclass
class ScanResult:
    graph: TopologyGraph
    snapshots: list[DeviceSnapshot] = field(default_factory=list)
    snapshot_id: int | None = None
    status: str = "ok"
    errors: list[dict] = field(default_factory=list)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _vendor_de(valor: str) -> Vendor:
    """Convierte el texto de fabricante del inventario en el enum del dominio."""
    try:
        return Vendor(valor)
    except ValueError:
        return Vendor.LINUX


def _role_de(valor: str) -> DeviceRole:
    """Convierte el texto de rol del inventario en el enum del dominio."""
    try:
        return DeviceRole(valor)
    except ValueError:
        return DeviceRole.HOST


def _describe_error(entry: dict) -> str:
    """Resume un fallo de escaneo (de equipo o de analizador) para la nota."""
    origen = entry.get("device_id") or entry.get("rule") or "escaneo"
    return f"{origen}: {entry.get('error', '')}"


def mock_lab_specs() -> list[DeviceSpec]:
    """Construye las especificaciones del laboratorio simulado."""
    specs = []
    for entry in device_specs():
        specs.append(
            DeviceSpec(
                id=entry["id"],
                vendor=entry["vendor"],
                model=entry.get("model", ""),
                role=entry.get("role", "access_switch"),
                mgmt_ip=entry.get("mgmt_ip", ""),
                site=entry.get("site", ""),
                mode="mock_lab",
                services=parse_services(entry.get("services"), entry["id"]),
                infrastructure=parse_infrastructure(entry.get("infrastructure"), entry["id"]),
            )
        )
    return specs


def allowed_networks(csv: str) -> list:
    """Redes autorizadas segun NETSEC_ALLOWED_SUBNETS (lista de CIDR)."""
    redes = []
    for item in (csv or "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            redes.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return redes


def resolve_inventory_path(path: str | Path) -> Path:
    """Resuelve el inventario dentro del directorio configurado.

    El archivo tiene que estar dentro de NETSEC_INVENTORY_DIR (por defecto el
    raiz del proyecto): un POST no puede elegir que fichero se lee.
    """
    settings = get_settings()
    raiz = Path(settings.inventory_dir).resolve()
    candidato = Path(path)
    if not candidato.is_absolute():
        candidato = raiz / candidato
    candidato = candidato.resolve()
    if raiz != candidato and raiz not in candidato.parents:
        raise ValueError(
            "El inventario debe estar dentro del directorio de inventarios configurado."
        )
    return candidato


def _valor_entorno(nombre: str) -> str | None:
    """Valor de una variable de entorno del proceso o del archivo .env."""
    if nombre in os.environ:
        return os.environ[nombre]
    from ..core.config import load_env_file

    return load_env_file().get(nombre)


def _como_bool(valor, por_defecto: bool = False) -> bool:
    """Interpreta un booleano de YAML/JSON sin confundir "false" con True."""
    if valor is None:
        return por_defecto
    if isinstance(valor, bool):
        return valor
    if isinstance(valor, (int, float)):
        return bool(valor)
    texto = str(valor).strip().lower()
    if texto in {"1", "true", "yes", "on", "si"}:
        return True
    if texto in {"0", "false", "no", "off"}:
        return False
    return por_defecto


def _credenciales(entry: dict, device_id: str) -> dict[str, str]:
    """Resuelve usuario y contrasena desde las variables declaradas.

    Si la variable de entorno no existe, el fallo es rapido y explicito: se
    nombra la variable que falta y el equipo. Nunca se sigue con credenciales
    vacias ni se adivina ningun valor.
    """
    valores: dict[str, str] = {"username": "", "password": ""}
    for clave, destino in (("username_env", "username"), ("password_env", "password")):
        variable = entry.get(clave)
        if not variable:
            continue
        nombre = str(variable)
        valor = _valor_entorno(nombre)
        if valor is None or valor == "":
            raise ValueError(
                f"El equipo {device_id} del inventario referencia la variable de entorno "
                f"{nombre}, que no esta definida o esta vacia. Define {nombre} en el "
                f"entorno o en el archivo .env antes de escanear."
            )
        valores[destino] = valor
    return valores


def _extra_de_equipo(entry: dict) -> dict:
    """Campos extra del equipo: netmiko_device_type y verify_ssl."""
    extra = dict(entry.get("extra", {}) or {})
    extra["netmiko_device_type"] = str(entry.get("netmiko_device_type", "") or "")
    extra["verify_ssl"] = _como_bool(entry.get("verify_ssl"), True)
    return extra


def load_inventory(path: str | Path) -> list[DeviceSpec]:
    """Carga un inventario YAML o JSON. Las claves se resuelven por variable de entorno.

    El metodo de transporte se valida antes de cualquier conexion: un metodo
    que la plataforma no admite se rechaza entero (UnsupportedMethodError), nunca
    se degrada a SSH en silencio. Las variables de entorno de credenciales tienen
    que existir: si falta alguna, el error es explicito y nombra la variable.
    """
    settings = get_settings()
    inventory_path = resolve_inventory_path(path)
    if not inventory_path.exists():
        raise FileNotFoundError("El inventario configurado no existe o no es legible.")
    text = inventory_path.read_text(encoding="utf-8")
    if inventory_path.suffix.lower() in (".yaml", ".yml"):
        import yaml

        data = yaml.safe_load(text) or {}
    else:
        import json

        data = json.loads(text)

    redes = allowed_networks(getattr(settings, "allowed_subnets", ""))
    specs: list[DeviceSpec] = []
    for entry in data.get("devices", []):
        device_id = str(entry.get("id", "") or "")
        metodo = str(entry.get("method", "ssh") or "ssh").strip().lower()
        if metodo not in SUPPORTED_METHODS:
            raise UnsupportedMethodError(metodo, device_id)

        host = str(entry.get("host", "") or "")
        if redes:
            try:
                direccion = ipaddress.ip_address(host)
            except ValueError:
                raise ValueError(
                    "No se puede validar el host del inventario contra las subredes autorizadas."
                ) from None
            if not any(direccion in red for red in redes):
                raise ValueError(
                    "El inventario declara un host fuera de las subredes autorizadas."
                )
        credenciales = _credenciales(entry, device_id)
        specs.append(
            DeviceSpec(
                id=entry["id"],
                vendor=entry["vendor"],
                host=entry.get("host", ""),
                port=int(entry.get("port", 0) or 0),
                method=metodo,
                username=credenciales["username"],
                password=credenciales["password"],
                role=entry.get("role", "access_switch"),
                model=entry.get("model", ""),
                mgmt_ip=entry.get("host", ""),
                site=entry.get("site", ""),
                mode="real",
                extra=_extra_de_equipo(entry),
                services=parse_services(entry.get("services"), device_id),
                infrastructure=parse_infrastructure(entry.get("infrastructure"), device_id),
            )
        )
    return specs


class UnsupportedDriverMethodError(Exception):
    """El driver no sabe recoger con el metodo de transporte declarado.

    El equipo queda en error: nunca se intenta SSH contra un puerto de API.
    """


class Scanner:
    """Ejecuta escaneos y los persiste en SQLite."""

    def __init__(
        self,
        storage=None,
        auditor: Auditor | None = None,
        concurrency: int | None = None,
    ) -> None:
        from ..db.storage import Storage

        self.storage = storage or Storage(get_settings().db_path)
        self.auditor = auditor or Auditor()
        # Equipos a la vez: el configurado (NETSEC_SCAN_CONCURRENCY), 1..16.
        self.concurrency = resolve_concurrency(concurrency)

    # ------------------------------------------------------------------
    def scan(self, mode: str = "mock_lab", inventory_path: str | None = None) -> ScanResult:
        if mode == "mock_lab":
            specs = mock_lab_specs()
        else:
            # El inventario sale siempre del servidor: la ruta viene de la
            # configuracion y no del pedido.
            settings = get_settings()
            specs = load_inventory(inventory_path or settings.inventory_path)
        snapshots, errors = self._collect(specs)
        graph, analyzer_errors = self._build(snapshots, errors, mode)
        fallos = list(errors) + list(analyzer_errors)
        status = "partial" if fallos else "ok"
        snapshot_id = self.storage.save_snapshot(
            graph,
            mode=mode,
            status=status,
            devices=[s.device for s in snapshots],
            interfaces={s.device.id: s.interfaces for s in snapshots},
            neighbors={s.device.id: s.neighbors for s in snapshots},
            policies={s.device.id: s.firewall_policies for s in snapshots},
            configs={s.device.id: s.device.raw_config for s in snapshots},
            note="; ".join(_describe_error(e) for e in fallos),
        )
        return ScanResult(
            graph=graph,
            snapshots=snapshots,
            snapshot_id=snapshot_id,
            status=status,
            errors=fallos,
        )

    def _collect(self, specs: list[DeviceSpec]) -> tuple[list[DeviceSnapshot], list[dict]]:
        """Recorre los equipos de forma concurrente.

        El trabajo del driver es bloqueante, asi que cada equipo se atiende en
        un hilo con un tope de equipos simultaneos (settings.scan_concurrency).
        El resultado es identico al del recorrido en serie: mismo orden, mismos
        snapshots y mismos errores.
        """
        trabajos = [partial(self._collect_one, spec) for spec in specs]
        resultados = run_coroutine(gather_blocking(trabajos, self.concurrency))
        snapshots: list[DeviceSnapshot] = []
        errors: list[dict] = []
        for snapshot, error in resultados:
            if snapshot is not None:
                snapshots.append(snapshot)
            if error is not None:
                errors.append(error)
        return snapshots, errors

    def _collect_one(self, spec: DeviceSpec) -> tuple[DeviceSnapshot | None, dict | None]:
        """Recopila un equipo. Un fallo no se propaga: se devuelve como error."""
        try:
            metodo = (spec.method or "ssh").strip().lower()
            if metodo not in SUPPORTED_METHODS:
                raise UnsupportedMethodError(metodo, spec.id)
            driver = get_driver(spec.vendor)
            return self._dispatch(driver, spec, metodo), None
        except NotImplementedError as exc:
            return None, {"device_id": spec.id, "error": str(exc), "kind": "not_implemented"}
        except UnsupportedMethodError as exc:
            LOGGER.warning("Metodo no soportado en %s: %s", spec.id, exc)
            return self._error_snapshot(spec, "unsupported_method"), {
                "device_id": spec.id,
                "error": str(exc),
                "kind": "unsupported_method",
            }
        except UnsupportedDriverMethodError as exc:
            LOGGER.warning("El driver no admite el metodo en %s: %s", spec.id, exc)
            return self._error_snapshot(spec, "unsupported_method"), {
                "device_id": spec.id,
                "error": str(exc),
                "kind": "unsupported_method",
            }
        except Exception as exc:
            LOGGER.warning("Fallo al recopilar %s: %s", spec.id, exc)
            return self._error_snapshot(spec, "collection"), {
                "device_id": spec.id,
                "error": str(exc),
                "kind": "collection",
            }

    def _dispatch(self, driver, spec: DeviceSpec, metodo: str) -> DeviceSnapshot:
        """Elige el camino de recogida segun el metodo de transporte declarado.

        Con SSH manda el driver. Con REST o NETCONF se usa el recolector
        especifico del driver si lo publica; si el driver declara el metodo
        entre los soportados se le llama igualmente, porque entonces es quien
        decide el transporte. Si el driver no puede recoger ese metodo, el
        equipo queda en error: nunca se intenta SSH contra un puerto de API.
        """
        if metodo == "ssh":
            return driver.collect(spec)
        recolector = self._recolector_por_metodo(driver, metodo)
        if recolector is not None:
            return recolector(spec)
        soportados = tuple(getattr(driver, "supported_methods", ()) or ())
        if metodo in soportados:
            return driver.collect(spec)
        raise UnsupportedDriverMethodError(
            f"El driver de {spec.vendor} no admite el metodo de transporte {metodo!r} "
            f"para el equipo {spec.id}. Metodos admitidos: {', '.join(SUPPORTED_METHODS)}."
        )

    @staticmethod
    def _recolector_por_metodo(driver, metodo: str):
        """Recolector especifico del driver para el metodo, si lo publica."""
        for nombre in (f"collect_{metodo}", "collect_by_method"):
            funcion = getattr(driver, nombre, None)
            if callable(funcion):
                return funcion
        return None

    @staticmethod
    def _error_snapshot(spec: DeviceSpec, error_kind: str) -> DeviceSnapshot:
        """Snapshot minimo de un equipo que no se pudo recopilar."""
        return DeviceSnapshot(
            device=Device(
                id=spec.id,
                hostname=spec.id,
                vendor=_vendor_de(spec.vendor),
                model=spec.model,
                role=_role_de(spec.role),
                mgmt_ip=spec.mgmt_ip,
                site=spec.site,
                source_mode=spec.mode,
                status="error",
                error_kind=error_kind,
                discovered_at=_now(),
            )
        )

    def _build(
        self, snapshots: list[DeviceSnapshot], errors: list[dict], mode: str
    ) -> tuple[TopologyGraph, list[dict]]:
        devices = {s.device.id: s.device for s in snapshots}
        interfaces = {s.device.id: s.interfaces for s in snapshots}
        neighbors = {s.device.id: s.neighbors for s in snapshots}
        graph = build_graph(devices, interfaces, neighbors)
        ctx = self.auditor.build_context(snapshots)
        findings: list = []
        alerts: list = []
        analyzer_errors: list[dict] = []
        try:
            resultado = self.auditor.audit(ctx, graph.edges)
            if isinstance(resultado, tuple) and len(resultado) == 3:
                findings, alerts, analyzer_errors = resultado
            else:
                findings, alerts = resultado
        except Exception as exc:
            # Un fallo de la auditoria no puede perder el snapshot: se registra
            # y el resto del escaneo se persiste igual.
            LOGGER.warning("La auditoria fallo: %s", exc)
            analyzer_errors.append(
                {"rule": "auditor", "error": str(exc) or exc.__class__.__name__, "kind": "analyzer"}
            )
        graph.findings = findings
        graph.cve_alerts = alerts
        graph.mode = mode
        graph.generated_at = _now()
        apply_alert_severity(graph, findings)
        graph.stats = {
            "nodes": len(graph.nodes),
            "links": len(graph.edges),
            "findings": len(findings),
            "critical": len([f for f in findings if f.severity.value == "CRITICAL"]),
            "cve_alerts": len(alerts),
            "errors": len(errors) + len(analyzer_errors),
        }
        return graph, analyzer_errors
