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
from datetime import datetime, timezone
from pathlib import Path

from ..core.config import get_settings
from ..core.logging import get_logger
from ..drivers.base import DeviceSpec
from ..drivers.registry import get_driver
from ..mock_lab.loader import device_specs
from ..models.schemas import Device, DeviceSnapshot, TopologyGraph
from .auditor import Auditor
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
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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


def load_inventory(path: str | Path) -> list[DeviceSpec]:
    """Carga un inventario YAML o JSON. Las claves se resuelven por variable de entorno."""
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
        username = ""
        password = ""
        if entry.get("username_env"):
            username = os.environ.get(entry["username_env"], "")
        if entry.get("password_env"):
            password = os.environ.get(entry["password_env"], "")
        specs.append(
            DeviceSpec(
                id=entry["id"],
                vendor=entry["vendor"],
                host=entry.get("host", ""),
                port=int(entry.get("port", 0) or 0),
                method=entry.get("method", "ssh"),
                username=username,
                password=password,
                role=entry.get("role", "access_switch"),
                model=entry.get("model", ""),
                mgmt_ip=entry.get("host", ""),
                site=entry.get("site", ""),
                mode="real",
                extra=entry.get("extra", {}),
            )
        )
    return specs


class Scanner:
    """Ejecuta escaneos y los persiste en SQLite."""

    def __init__(self, storage=None, auditor: Auditor | None = None) -> None:
        from ..db.storage import Storage

        self.storage = storage or Storage(get_settings().db_path)
        self.auditor = auditor or Auditor()

    # ------------------------------------------------------------------
    def scan(self, mode: str = "mock_lab", inventory_path: str | None = None) -> ScanResult:
        if mode == "mock_lab":
            specs = mock_lab_specs()
        else:
            specs = load_inventory(
                inventory_path or getattr(get_settings(), "inventory_path", "inventory.yaml")
            )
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
        snapshots: list[DeviceSnapshot] = []
        errors: list[dict] = []
        for spec in specs:
            try:
                driver = get_driver(spec.vendor)
                snapshots.append(driver.collect(spec))
            except NotImplementedError as exc:
                errors.append({"device_id": spec.id, "error": str(exc), "kind": "not_implemented"})
            except Exception as exc:
                LOGGER.warning("Fallo al recopilar %s: %s", spec.id, exc)
                errors.append({"device_id": spec.id, "error": str(exc), "kind": "collection"})
                snapshots.append(
                    DeviceSnapshot(
                        device=Device(
                            id=spec.id,
                            hostname=spec.id,
                            vendor=spec.vendor,
                            model=spec.model,
                            role=spec.role,
                            mgmt_ip=spec.mgmt_ip,
                            site=spec.site,
                            source_mode=spec.mode,
                            status="error",
                            error_kind="collection",
                            discovered_at=_now(),
                        )
                    )
                )
        return snapshots, errors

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
