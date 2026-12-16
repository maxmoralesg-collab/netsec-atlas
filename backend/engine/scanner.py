"""Orquestacion de un escaneo completo.

Recorre el inventario, recolecta los snapshots con los drivers, construye el grafo,
ejecuta la auditoria y persiste el resultado. Un fallo por equipo no detiene el escaneo:
se registra y el snapshot queda marcado como parcial.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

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


def load_inventory(path: str | Path) -> list[DeviceSpec]:
    """Carga un inventario YAML o JSON. Las claves se resuelven por variable de entorno."""
    inventory_path = Path(path)
    if not inventory_path.exists():
        raise FileNotFoundError(f"Inventario no encontrado: {inventory_path}")
    text = inventory_path.read_text(encoding="utf-8")
    if inventory_path.suffix.lower() in (".yaml", ".yml"):
        import yaml

        data = yaml.safe_load(text) or {}
    else:
        import json

        data = json.loads(text)

    specs: list[DeviceSpec] = []
    for entry in data.get("devices", []):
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

        self.storage = storage or Storage("data/netsec_atlas.db")
        self.auditor = auditor or Auditor()

    # ------------------------------------------------------------------
    def scan(self, mode: str = "mock_lab", inventory_path: str | None = None) -> ScanResult:
        if mode == "mock_lab":
            specs = mock_lab_specs()
        else:
            specs = load_inventory(inventory_path or "inventory.yaml")
        snapshots, errors = self._collect(specs)
        graph = self._build(snapshots, errors, mode)
        snapshot_id = self.storage.save_snapshot(
            graph,
            mode=mode,
            status="partial" if errors else "ok",
            devices=[s.device for s in snapshots],
            interfaces={s.device.id: s.interfaces for s in snapshots},
            neighbors={s.device.id: s.neighbors for s in snapshots},
            policies={s.device.id: s.firewall_policies for s in snapshots},
            configs={s.device.id: s.device.raw_config for s in snapshots},
            note="; ".join(f"{e['device_id']}: {e['error']}" for e in errors),
        )
        return ScanResult(
            graph=graph,
            snapshots=snapshots,
            snapshot_id=snapshot_id,
            status="partial" if errors else "ok",
            errors=errors,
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
    ) -> TopologyGraph:
        devices = {s.device.id: s.device for s in snapshots}
        interfaces = {s.device.id: s.interfaces for s in snapshots}
        neighbors = {s.device.id: s.neighbors for s in snapshots}
        graph = build_graph(devices, interfaces, neighbors)
        ctx = self.auditor.build_context(snapshots)
        findings, alerts = self.auditor.audit(ctx, graph.edges)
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
            "errors": len(errors),
        }
        return graph
