"""Matriz golden: las detecciones del laboratorio no pueden moverse sin querer.

La matriz (tests/golden/mock_lab_matrix.json) congela lo que el motor detecta
en el laboratorio simulado: numero de hallazgos por categoria y severidad, equipo
y titulo de cada deteccion. Se regenera a mano con
scripts/regenerate_golden.py cuando un cambio de regla es correcto.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.engine.scanner import Scanner
from backend.models.schemas import FindingCategory, Severity

GOLDEN_PATH = Path(__file__).resolve().parent / "golden" / "mock_lab_matrix.json"

CATEGORIAS_VALIDAS = {categoria.value for categoria in FindingCategory}
SEVERIDADES_VALIDAS = {severidad.value for severidad in Severity}


@pytest.fixture(scope="module")
def golden() -> dict:
    assert GOLDEN_PATH.exists(), (
        "Falta la matriz golden. Generala con scripts/regenerate_golden.py"
    )
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def grafo():
    import tempfile

    from backend.db.storage import Storage

    ruta = Path(tempfile.gettempdir()) / "netsec_atlas_golden.db"
    if ruta.exists():
        ruta.unlink()
    storage = Storage(str(ruta))
    try:
        yield Scanner(storage=storage).scan("mock_lab").graph
    finally:
        storage.close()
        if ruta.exists():
            ruta.unlink()


# ------------------------------------------------------------------ matriz


def test_los_conteos_coinciden_con_la_matriz(grafo, golden):
    assert len(grafo.nodes) == golden["conteos"]["equipos"]
    assert len(grafo.edges) == golden["conteos"]["enlaces"]
    assert len(grafo.findings) == golden["conteos"]["hallazgos"]
    assert len(grafo.cve_alerts) == golden["conteos"]["alertas_cve"]


def test_el_reparto_por_categoria_coincide(grafo, golden):
    actual = {}
    for finding in grafo.findings:
        actual[finding.category.value] = actual.get(finding.category.value, 0) + 1
    assert actual == golden["por_categoria"]


def test_el_reparto_por_severidad_coincide(grafo, golden):
    actual = {}
    for finding in grafo.findings:
        actual[finding.severity.value] = actual.get(finding.severity.value, 0) + 1
    assert actual == golden["por_severidad"]


def test_cada_deteccion_conserva_identificador_titulo_y_equipo(grafo, golden):
    esperado = {
        item["id"]: item for item in golden["hallazgos"]
    }
    actual = {finding.id: finding for finding in grafo.findings}
    assert set(actual) == set(esperado)
    for identificador, finding in actual.items():
        item = esperado[identificador]
        assert finding.title == item["titulo"]
        assert sorted(finding.devices) == item["equipos"]
        assert finding.severity.value == item["severidad"]
        assert finding.category.value == item["categoria"]


# ------------------------------------------------------------------ invariantes


def test_no_hay_identificadores_repetidos(grafo):
    ids = [finding.id for finding in grafo.findings]
    assert len(ids) == len(set(ids))


def test_todo_hallazgo_tiene_categoria_severidad_y_remediacion(grafo):
    for finding in grafo.findings:
        assert finding.category.value in CATEGORIAS_VALIDAS
        assert finding.severity.value in SEVERIDADES_VALIDAS
        assert finding.title.strip()
        assert finding.remediation.strip(), f"El hallazgo {finding.id} no explica como remediarlo"


def test_todo_hallazgo_apunta_a_equipos_del_grafo(grafo):
    equipos = {nodo.id for nodo in grafo.nodes}
    for finding in grafo.findings:
        for equipo in finding.devices:
            assert equipo in equipos, f"El hallazgo {finding.id} cita un equipo desconocido: {equipo}"


def test_no_hay_enlaces_duplicados_ni_bucle(grafo):
    vistos = set()
    for edge in grafo.edges:
        par = tuple(sorted((edge.a_device_id, edge.b_device_id)))
        assert par not in vistos, f"Enlace duplicado: {par}"
        assert edge.a_device_id != edge.b_device_id, f"Bucle en el grafo: {edge.a_device_id}"
        vistos.add(par)


def test_el_id_de_un_hallazgo_no_cambia_entre_escaneos(tmp_path):
    """El identificador es por contenido: dos escaneos dan los mismos IDs."""
    from backend.db.storage import Storage

    storage = Storage(str(tmp_path / "estabilidad.db"))
    try:
        primero = Scanner(storage=storage).scan("mock_lab").graph
        segundo = Scanner(storage=storage).scan("mock_lab").graph
    finally:
        storage.close()
    assert [f.id for f in primero.findings] == [f.id for f in segundo.findings]


def test_la_matriz_guardada_no_tiene_detecciones_vacias(golden):
    assert golden["hallazgos"], "La matriz golden esta vacia"
    for item in golden["hallazgos"]:
        assert item["id"]
        assert item["titulo"].strip()
        assert item["categoria"] in CATEGORIAS_VALIDAS
        assert item["severidad"] in SEVERIDADES_VALIDAS
