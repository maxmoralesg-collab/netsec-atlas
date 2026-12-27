"""Tests del informe exportable y de la vista de tendencia (T12.4).

El informe se genera desde un snapshot real del laboratorio simulado: el
mismo camino que usa el script ``scripts/export_report.py`` en produccion.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from backend.api.routes_report import build_report_html, build_trend, collect_report
from backend.db.storage import Storage
from backend.models.schemas import (
    Device,
    DeviceNode,
    Finding,
    FindingCategory,
    Interface,
    Severity,
    TopologyGraph,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = PROJECT_ROOT / "scripts" / "export_report.py"


# --------------------------------------------------------------------- informe
def test_informe_tiene_una_seccion_por_equipo(storage, scan_result):
    """Cada equipo del snapshot tiene su seccion en el informe."""
    html = build_report_html(storage, scan_result.snapshot_id, client_name="Cliente de prueba")
    equipos = storage.get_devices(scan_result.snapshot_id)
    assert equipos, "el snapshot del laboratorio no tiene equipos"
    for equipo in equipos:
        assert f'id="equipo-{equipo["device_id"]}"' in html
        assert equipo["device_id"] in html


def test_informe_incluye_evidencia_y_remediacion(storage, scan_result):
    """Cada hallazgo se entrega con su evidencia y su remediacion."""
    html = build_report_html(storage, scan_result.snapshot_id)
    hallazgos = storage.get_findings(scan_result.snapshot_id)
    assert hallazgos, "el snapshot del laboratorio no tiene hallazgos"
    assert "Evidencia" in html
    assert "Remediaci" in html
    # La evidencia de un hallazgo aparece con sus lineas de comando.
    con_evidencia = next(
        (h for h in hallazgos if json.loads(h["evidence"] or "[]")), None
    )
    assert con_evidencia is not None, "ningun hallazgo trae lineas de evidencia"
    lineas = json.loads(con_evidencia["evidence"])
    assert lineas[0] in html
    # La remediacion que propone el motor viaja en el informe.
    con_remediacion = next((h for h in hallazgos if h["remediation"]), None)
    assert con_remediacion is not None
    assert con_remediacion["remediation"].split("\n")[0] in html


def test_informe_no_tiene_referencias_externas(storage, scan_result):
    """El informe es autocontenido: ni una URL hacia fuera."""
    html = build_report_html(storage, scan_result.snapshot_id)
    assert "http://" not in html
    assert "https://" not in html
    assert "<script" not in html


def test_informe_ordena_los_equipos_por_severidad(storage, scan_result):
    """Los equipos van en el informe de mayor a menor severidad."""
    html = build_report_html(storage, scan_result.snapshot_id)
    datos = collect_report(storage, scan_result.snapshot_id)
    orden = [equipo["device_id"] for equipo in datos["devices"]]
    posiciones = [html.index(f'id="equipo-{device_id}"') for device_id in orden]
    assert posiciones == sorted(posiciones), "las secciones no siguen el orden calculado"

    rangos = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    severidades = [
        equipo["findings"][0]["severity"] if equipo["findings"] else ""
        for equipo in datos["devices"]
    ]
    valores = [rangos.get(severidad, 9) for severidad in severidades]
    assert valores == sorted(valores), "los equipos no estan ordenados por severidad"
    assert "CRITICAL" in severidades, "el laboratorio deberia tener hallazgos criticos"


# ------------------------------------------------------------------- exporting
def test_script_exporta_el_informe(tmp_path, scan_result):
    """El script escribe un HTML autocontenido a partir del ultimo snapshot."""
    destino = tmp_path / "informe.html"
    entorno = dict(os.environ)
    resultado = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--last",
            "--out",
            str(destino),
            "--cliente",
            "Cliente de prueba",
        ],
        cwd=str(PROJECT_ROOT),
        env=entorno,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert resultado.returncode == 0, resultado.stderr
    assert destino.exists()
    html = destino.read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html
    assert 'id="equipo-' in html
    assert "Evidencia" in html


def test_script_falla_con_snapshot_inexistente(tmp_path):
    """Un snapshot que no existe se reporta con un mensaje claro."""
    destino = tmp_path / "no-debe-existir.html"
    entorno = dict(os.environ)
    resultado = subprocess.run(
        [sys.executable, str(SCRIPT), "--snapshot", "999999", "--out", str(destino)],
        cwd=str(PROJECT_ROOT),
        env=entorno,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert resultado.returncode != 0
    assert "999999" in (resultado.stderr + resultado.stdout)
    assert not destino.exists()


# ------------------------------------------------------------------- tendencia
def _equipo(device_id: str, hostname: str) -> Device:
    return Device(
        id=device_id,
        hostname=hostname,
        vendor="cisco",
        model="Catalyst 9300",
        os_name="IOS-XE",
        os_version="17.6.3",
        role="core_switch",
        mgmt_ip="198.51.100.10",
        site="TEST",
    )


def _interfaz(device_id: str, nombre: str, modo: str, vlan: int) -> Interface:
    return Interface(
        device_id=device_id,
        name=nombre,
        mode=modo,
        native_vlan=vlan,
        allowed_vlans=[vlan],
    )


def _hallazgo(finding_id: str, devices: list[str], titulo: str) -> Finding:
    return Finding(
        id=finding_id,
        category=FindingCategory.LOOP,
        severity=Severity.HIGH,
        title=titulo,
        description="Descripcion del hallazgo",
        devices=devices,
        evidence_cli=["show spanning-tree"],
        remediation="Unificar el modo STP en ambos extremos.",
    )


def _guardar(storage, equipos, interfaces, configs, hallazgos) -> int:
    grafo = TopologyGraph(
        nodes=[
            DeviceNode(
                id=equipo.id,
                label=equipo.hostname,
                vendor=equipo.vendor.value,
                role=equipo.role.value,
                model=equipo.model,
                os_version=equipo.os_version,
                mgmt_ip=equipo.mgmt_ip,
            )
            for equipo in equipos
        ],
        findings=hallazgos,
    )
    return storage.save_snapshot(
        grafo,
        mode="mock_lab",
        status="ok",
        devices=equipos,
        interfaces=interfaces,
        configs=configs,
    )


def test_tendencia_detecta_equipos_config_interfaces_y_hallazgos():
    """La tendencia ve equipos nuevos, cambios de config, interfaces y hallazgos."""
    storage = Storage(":memory:")
    try:
        equipo_a = _equipo("DEV-A", "dev-a")
        primero = _guardar(
            storage,
            [equipo_a],
            {"DEV-A": [_interfaz("DEV-A", "Gi0/1", "access", 10)]},
            {"DEV-A": "hostname dev-a\ninterface Gi0/1\n switchport mode access\n"},
            [_hallazgo("F-1", ["DEV-A"], "Bucle de STP")],
        )
        equipo_b = _equipo("DEV-B", "dev-b")
        segundo = _guardar(
            storage,
            [equipo_a, equipo_b],
            {
                "DEV-A": [_interfaz("DEV-A", "Gi0/1", "trunk", 20)],
                "DEV-B": [_interfaz("DEV-B", "Gi0/1", "access", 30)],
            },
            {"DEV-A": "hostname dev-a\ninterface Gi0/1\n switchport mode trunk\n"},
            [
                _hallazgo("F-1", ["DEV-A"], "Bucle de STP"),
                _hallazgo("F-2", ["DEV-B"], "STP sin proteccion"),
            ],
        )

        tendencia = build_trend(storage, primero, segundo)
        assert [e["device_id"] for e in tendencia["devices_added"]] == ["DEV-B"]
        assert tendencia["devices_removed"] == []
        assert [c["device_id"] for c in tendencia["config_changes"]] == ["DEV-A"]
        cambios_interfaz = tendencia["interface_changes"]
        assert cambios_interfaz
        assert cambios_interfaz[0]["device_id"] == "DEV-A"
        assert "mode" in cambios_interfaz[0]["changes"]
        assert tendencia["links_added"] == []
        assert [f["finding_id"] for f in tendencia["findings_new"]] == ["F-2"]
        assert tendencia["findings_resolved"] == []
        assert tendencia["changes"] > 0

        with pytest.raises(ValueError):
            build_trend(storage, primero, primero)
    finally:
        storage.close()


def test_tendencia_de_un_snapshot_inexistente_falla():
    """Un snapshot que no existe se distingue de un error de calculo."""
    storage = Storage(":memory:")
    try:
        with pytest.raises(LookupError):
            build_trend(storage, 1, 2)
    finally:
        storage.close()
