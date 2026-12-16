"""Pruebas del laboratorio simulado y del round trip completo."""

from __future__ import annotations

from backend.mock_lab.loader import device_specs, expected_links, injected_faults


def test_topologia_declara_7_equipos():
    assert len(device_specs()) == 7


def test_topologia_declara_8_enlaces():
    assert len(expected_links()) == 8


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
    assert summary["device_count"] == 7
    assert summary["link_count"] == 8
    devices = storage.get_devices(result.snapshot_id)
    assert len(devices) == 7
    assert storage.get_config(result.snapshot_id, "CORE-CISCO-01")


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
