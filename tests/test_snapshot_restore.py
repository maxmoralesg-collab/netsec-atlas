"""Restauracion del ultimo snapshot al arrancar (T11.9).

El servidor no debe re-escanear la red al arrancar: si hay un snapshot en la
base de datos, se restaura el grafo tal cual estaba.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from backend.api.deps import get_state
from backend.core.config import get_settings
from backend.engine.snapshot_restore import restore_graph


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    """Apunta la aplicacion a una base de datos temporal."""
    ruta = str(tmp_path / "restauracion.db")
    settings = get_settings()
    object.__setattr__(settings, "db_path", ruta)
    state = get_state()
    state.reset()
    yield ruta
    state.reset()


def _app():
    from backend.api.main import create_app

    return create_app()


def test_el_grafo_se_restaura_desde_la_base(db_path):
    with TestClient(_app()) as cliente:
        cliente.post("/api/scan", json={"mode": "mock_lab", "force": True})
        estado = get_state()
        grafo_original = estado.graph
        assert grafo_original is not None
        nodos = len(grafo_original.nodes)
        hallazgos = len(grafo_original.findings)
        snapshot_id = grafo_original.snapshot_id

    # Segundo arranque: el servidor restaura, no vuelve a escanear.
    get_state().reset()
    with TestClient(_app()) as cliente:
        estado = get_state()
        assert estado.graph is not None
        assert estado.data_source == "restaurado"
        assert len(estado.graph.nodes) == nodos
        assert len(estado.graph.findings) == hallazgos
        assert estado.graph.snapshot_id == snapshot_id

        respuesta = cliente.get("/api/topology")
        assert respuesta.status_code == 200
        cuerpo = respuesta.json()
        assert len(cuerpo["nodes"]) == nodos
        assert len(cuerpo["findings"]) == hallazgos


def test_reiniciar_no_crea_un_snapshot_nuevo(db_path):
    with TestClient(_app()) as cliente:
        cliente.post("/api/scan", json={"mode": "mock_lab", "force": True})
        antes = len(get_state().storage.list_snapshots(limit=100))

    get_state().reset()
    with TestClient(_app()) as cliente:
        despues = len(get_state().storage.list_snapshots(limit=100))
    assert despues == antes, "el arranque no debe escanear si ya hay un snapshot"


def test_el_health_informa_del_origen_de_los_datos(db_path):
    with TestClient(_app()) as cliente:
        respuesta = cliente.get("/api/health")
        assert respuesta.status_code == 200
        assert respuesta.json()["data_source"] in {"escaneado", "restaurado"}


def test_restore_graph_reconstruye_el_grafo(db_path):
    with TestClient(_app()) as cliente:
        cliente.post("/api/scan", json={"mode": "mock_lab", "force": True})
        estado = get_state()
        original = estado.graph
        payload = estado.storage.snapshot_payload(original.snapshot_id)

    restaurado = restore_graph(payload)
    assert len(restaurado.nodes) == len(original.nodes)
    assert len(restaurado.edges) == len(original.edges)
    assert len(restaurado.findings) == len(original.findings)
    assert len(restaurado.cve_alerts) == len(original.cve_alerts)
    assert {n.id for n in restaurado.nodes} == {n.id for n in original.nodes}
    assert {f.id for f in restaurado.findings} == {f.id for f in original.findings}
    assert restaurado.stats["findings"] == len(original.findings)
    # La severidad agregada por equipo se recalcula igual que en el escaneo.
    severidades = {n.id: n.severity for n in restaurado.nodes}
    for nodo in original.nodes:
        assert severidades[nodo.id] == nodo.severity
