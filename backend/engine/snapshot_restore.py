"""Restauracion de un snapshot desde SQLite para reconstruir el grafo.

El servidor no tiene por que re-escanear la red al arrancar: si la base de
datos tiene un snapshot, se restaura el grafo tal cual estaba. La restauracion
usa los mismos modelos que el escaneo en vivo, de modo que el frontend no
distingue un grafo restaurado de uno recien generado.
"""

from __future__ import annotations

import json
from typing import Any

from ..models.schemas import (
    CVEAlert,
    DeviceNode,
    Finding,
    FindingCategory,
    Link,
    LinkLayer,
    Severity,
    TopologyGraph,
)


def _texto(valor: Any) -> str:
    if valor is None:
        return ""
    return str(valor)


def _lista(valor: Any) -> list[str]:
    """Los equipos Affected se guardan como texto separado por comas."""
    if not valor:
        return []
    if isinstance(valor, (list, tuple)):
        return [str(item) for item in valor if str(item)]
    return [parte.strip() for parte in str(valor).split(",") if parte.strip()]


def _entero(valor: Any) -> int | None:
    if valor is None or valor == "":
        return None
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


def _severidad(valor: Any) -> Severity:
    try:
        return Severity(_texto(valor) or Severity.LOW.value)
    except ValueError:
        return Severity.LOW


def _categoria(valor: Any) -> FindingCategory:
    try:
        return FindingCategory(_texto(valor) or FindingCategory.INCOMPATIBILITY.value)
    except ValueError:
        return FindingCategory.INCOMPATIBILITY


def _capa(valor: Any) -> LinkLayer:
    try:
        return LinkLayer(_texto(valor) or LinkLayer.L2.value)
    except ValueError:
        return LinkLayer.L2


def _evidencia(valor: Any) -> list[str]:
    if not valor:
        return []
    if isinstance(valor, (list, tuple)):
        return [str(item) for item in valor]
    try:
        datos = json.loads(valor)
    except (TypeError, ValueError):
        return [str(valor)]
    if isinstance(datos, list):
        return [str(item) for item in datos]
    return []


def restore_graph(payload: dict[str, Any]) -> TopologyGraph:
    """Reconstruye el grafo de un snapshot guardado en SQLite."""
    snapshot = payload.get("snapshot") or {}

    nodes = [
        DeviceNode(
            id=_texto(row.get("device_id")),
            label=_texto(row.get("hostname")) or _texto(row.get("device_id")),
            vendor=_texto(row.get("vendor")),
            role=_texto(row.get("role")),
            model=_texto(row.get("model")),
            os_version=_texto(row.get("os_version")),
            mgmt_ip=_texto(row.get("mgmt_ip")),
            # Los servicios declarados viajan en el snapshot: el contador se
            # restaura igual que el resto del grafo.
            services_count=len(row.get("services") or []),
        )
        for row in payload.get("devices") or []
    ]

    edges = [
        Link(
            id=_texto(row.get("link_id")),
            a_device_id=_texto(row.get("a_device_id")),
            a_interface=_texto(row.get("a_interface")),
            b_device_id=_texto(row.get("b_device_id")),
            b_interface=_texto(row.get("b_interface")),
            layer=_capa(row.get("layer")),
            discovery_protocol=_texto(row.get("discovery_protocol")),
            up=bool(row.get("up", 1)),
            speed_mbps=_entero(row.get("speed_mbps")),
            mtu_a=_entero(row.get("mtu_a")),
            mtu_b=_entero(row.get("mtu_b")),
            vlan_native_a=_entero(row.get("vlan_native_a")),
            vlan_native_b=_entero(row.get("vlan_native_b")),
            subnet_a=_texto(row.get("subnet_a")),
            subnet_b=_texto(row.get("subnet_b")),
            notes=_texto(row.get("notes")),
        )
        for row in payload.get("links") or []
    ]

    findings = [
        Finding(
            id=_texto(row.get("finding_id")),
            category=_categoria(row.get("category")),
            severity=_severidad(row.get("severity")),
            title=_texto(row.get("title")),
            description=_texto(row.get("description")),
            devices=_lista(row.get("devices")),
            link_id=_texto(row.get("link_id")) or None,
            evidence_cli=_evidencia(row.get("evidence")),
            remediation=_texto(row.get("remediation")),
            reference=_texto(row.get("reference")),
            detected_at=_texto(row.get("detected_at")),
        )
        for row in payload.get("findings") or []
    ]

    alerts = [
        CVEAlert(
            cve_id=_texto(row.get("cve_id")),
            devices=_lista(row.get("devices") or row.get("device_id")),
            vendor=_texto(row.get("vendor")),
            product=_texto(row.get("product")),
            severity=_severidad(row.get("severity")),
            cvss=(float(row["cvss"]) if row.get("cvss") not in (None, "") else None),
            affected_version=_texto(row.get("affected_version")),
            fixed_version=_texto(row.get("fixed_version")),
            known_exploited=bool(row.get("known_exploited")),
            summary=_texto(row.get("summary")),
            url=_texto(row.get("url")),
            source=_texto(row.get("source")) or "seed",
            detected_at=_texto(row.get("detected_at")),
        )
        for row in payload.get("cve_alerts") or []
    ]

    grafo = TopologyGraph(
        nodes=nodes,
        edges=edges,
        findings=findings,
        cve_alerts=alerts,
        generated_at=_texto(snapshot.get("finished_at")) or _texto(snapshot.get("started_at")),
        snapshot_id=_entero(snapshot.get("id")),
        mode=_texto(snapshot.get("mode")) or "mock_lab",
    )
    grafo.stats = {
        "nodes": len(grafo.nodes),
        "links": len(grafo.edges),
        "findings": len(grafo.findings),
        "critical": len([f for f in grafo.findings if f.severity == Severity.CRITICAL]),
        "cve_alerts": len(grafo.cve_alerts),
        "errors": 0,
    }
    _aplicar_severidad(grafo)
    return grafo


def _aplicar_severidad(grafo: TopologyGraph) -> None:
    """Reparte la severidad de cada equipo, igual que hace el escaneo en vivo."""
    from .topology_builder import apply_alert_severity

    apply_alert_severity(grafo, grafo.findings)
