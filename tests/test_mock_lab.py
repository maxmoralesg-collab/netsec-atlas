"""Pruebas del laboratorio simulado y del round trip completo."""

from __future__ import annotations

import pytest

from backend.mock_lab.loader import device_specs, expected_links, injected_faults


def test_topologia_declara_9_equipos():
    assert len(device_specs()) == 9


def test_topologia_declara_10_enlaces():
    assert len(expected_links()) == 10


def test_matriz_de_fallas_tiene_18_entradas():
    faults = injected_faults()
    assert len(faults) == 18
    ids = [fault["id"] for fault in faults]
    assert len(ids) == len(set(ids))


def test_fixtures_existen_para_cada_equipo():
    for entry in device_specs():
        for key in ("version", "config", "neighbors"):
            from backend.mock_lab.loader import get_output

            assert get_output(entry["id"], key), f"Falta {key} de {entry['id']}"


def test_round_trip_scan_storage_graph(storage):
    from backend.engine.scanner import Scanner

    scanner = Scanner(storage=storage)
    result = scanner.scan("mock_lab")
    assert result.status == "ok"
    assert result.snapshot_id
    assert not result.errors
    summary = storage.snapshot_summary(result.snapshot_id)
    assert summary["device_count"] == 9
    assert summary["link_count"] == 10
    devices = storage.get_devices(result.snapshot_id)
    assert len(devices) == 9
    assert storage.get_config(result.snapshot_id, "CORE-CISCO-01")


def test_los_equipos_nuevos_no_generan_hallazgos(graph):
    nuevos = {"SRV-APP-LNX01", "CLOUD-ISP-PE01"}
    assert not [f for f in graph.findings if nuevos & set(f.devices)]


def test_el_conteo_de_hallazgos_no_cambia(graph):
    # 32 hallazgos: el descubrimiento asimetrico ahora es generico (no solo Huawei)
    # y suma el enlace ACC-ARUBA-01 ~ BRANCH-MK-02 detectado por una sola punta;
    # con la tabla de avisos recompletada, ACC-CISCO-02 (IOS 15.2) recibe ademas
    # el aviso de firmware pendiente.
    assert len(graph.findings) == 32
    # F-16: la politica any-any del firewall ahora es detectable porque el
    # driver entrega srcaddr/dstaddr/srcintf/dstintf.
    assert any(f.id.startswith("F-16") for f in graph.findings)


def test_los_roles_nuevos_llegan_al_grafo(graph):
    roles = {node.id: node.role for node in graph.nodes}
    assert roles["SRV-APP-LNX01"] == "server"
    assert roles["CLOUD-ISP-PE01"] == "cloud"


# ----------------------------------------------------------------------
# Fixtures ausentes
# ----------------------------------------------------------------------
def test_fixture_ausente_lanza_un_error_explicito():
    from backend.mock_lab.loader import get_output

    with pytest.raises(FileNotFoundError) as error:
        get_output("EQUIPO-QUE-NO-EXISTE", "version")
    assert "EQUIPO-QUE-NO-EXISTE" in str(error.value)


def test_un_fixture_opcional_ausente_no_es_error():
    from backend.mock_lab.loader import get_output

    assert get_output("CORE-CISCO-01", "policies", required=False) == ""


def test_collect_con_fixture_ausente_deja_el_equipo_en_error():
    from backend.drivers.base import DeviceSpec
    from backend.drivers.registry import get_driver

    snapshot = get_driver("cisco").collect(
        DeviceSpec(id="EQUIPO-QUE-NO-EXISTE", vendor="cisco", mode="mock_lab")
    )
    assert snapshot.device.status == "error"
    assert snapshot.device.error_kind == "fixture_missing"
    assert snapshot.interfaces == []
    assert snapshot.neighbors == []


def test_el_laboratorio_completo_no_deja_equipos_en_error(storage):
    from backend.engine.scanner import Scanner

    result = Scanner(storage=storage).scan("mock_lab")
    assert result.status == "ok"
    for snapshot in result.snapshots:
        assert snapshot.device.status == "ok"
        assert snapshot.device.error_kind is None


def test_drift_entre_snapshots(storage):
    from backend.engine.scanner import Scanner

    scanner = Scanner(storage=storage)
    first = scanner.scan("mock_lab")
    second = scanner.scan("mock_lab")
    drift = storage.drift(first.snapshot_id, second.snapshot_id)
    assert drift["from_snapshot"] == first.snapshot_id
    assert drift["devices_added"] == []
    assert drift["config_changes"] == []
    assert drift["findings_new"] == []
