"""Pruebas del verificador de CVEs y de firmware pendiente."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.core.versioning import compare_versions, version_in_ranges
from backend.engine.cve_checker import CveChecker
from backend.models.schemas import Device, Severity, Vendor

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def checker():
    return CveChecker()


def _device(vendor: str, os_name: str, version: str, device_id: str = "TEST-01") -> Device:
    return Device(
        id=device_id,
        hostname=device_id,
        vendor=Vendor(vendor),
        os_name=os_name,
        os_version=version,
    )


def test_fortios_724_afectado_por_cve_2024_21762(checker):
    alerts = checker.check(_device("fortinet", "FortiOS", "7.2.4"))
    cves = [a.cve_id for a in alerts]
    assert "CVE-2024-21762" in cves
    alert = next(a for a in alerts if a.cve_id == "CVE-2024-21762")
    assert alert.severity is Severity.CRITICAL
    assert alert.cvss == 9.8


def test_routeros_710_afectado_y_712_no(checker):
    afectado = checker.check(_device("mikrotik", "RouterOS", "7.10"))
    cves = [a.cve_id for a in afectado]
    assert "CVE-2023-41570" in cves
    no_afectado = checker.check(_device("mikrotik", "RouterOS", "7.12"))
    cves12 = [a.cve_id for a in no_afectado]
    assert "CVE-2023-41570" not in cves12


def test_aoscx_1010_afectado_por_cve_2022_23679(checker):
    alerts = checker.check(_device("aruba", "AOS-CX", "10.10.0002"))
    cves = [a.cve_id for a in alerts]
    assert "CVE-2022-23679" in cves


def test_aoscx_10041_no_afectado_por_cve_2022_23679(checker):
    alerts = checker.check(_device("aruba", "AOS-CX", "10.04.1"))
    cves = [a.cve_id for a in alerts]
    assert "CVE-2022-23679" not in cves


def test_iosxe_1763_afectado_por_cve_2023_20198(checker):
    alerts = checker.check(_device("cisco", "IOS-XE", "17.6.3"))
    cves = [a.cve_id for a in alerts]
    assert "CVE-2023-20198" in cves


def test_firmware_pendiente_por_plataforma(checker):
    for vendor, os_name, version in (
        ("fortinet", "FortiOS", "7.2.4"),
        ("mikrotik", "RouterOS", "7.12"),
        ("cisco", "IOS-XE", "17.6.3"),
        ("aruba", "AOS-CX", "10.10.0002"),
        ("huawei", "VRP", "8.180"),
    ):
        alerts = checker.check(_device(vendor, os_name, version))
        updates = [a for a in alerts if a.cve_id.startswith("UPDATE-")]
        assert updates, f"Sin aviso de firmware pendiente para {os_name} {version}"
        assert updates[0].severity is Severity.MEDIUM


def test_sem_clave_de_api_no_hay_errores(checker):
    alerts = checker.check(_device("huawei", "VRP", "8.180"))
    assert all(a.cve_id for a in alerts)


def test_semilla_verificada_contiene_rangos():
    import json

    seed_path = PROJECT_ROOT / "data" / "cve_seed.json"
    assert seed_path.exists()
    seed = json.loads(seed_path.read_text(encoding="utf-8"))
    entries = seed.get("entries", [])
    assert len(entries) >= 5
    for entry in entries:
        assert entry["verified"] is True
        assert entry["affected_ranges"]
        assert entry["url"].startswith("https://nvd.nist.gov/vuln/detail/")


def test_rangos_de_version():
    ranges = [{"introduced": "7.2.0", "fixed_exclusive": "7.2.6"}]
    assert version_in_ranges("7.2.4", ranges) is True
    assert version_in_ranges("7.2.0", ranges) is True
    assert version_in_ranges("7.2.6", ranges) is False
    assert version_in_ranges("7.1.9", ranges) is False
    assert version_in_ranges("7.2.7", ranges) is False


def test_rango_exacto():
    assert version_in_ranges("7.10", [{"exact": "7.10"}]) is True
    assert version_in_ranges("7.12", [{"exact": "7.10"}]) is False


def test_comparador_por_tren_iosxe():
    assert compare_versions("17.6.3", "17.12.4") == -1
    assert compare_versions("17.12.4", "17.6.3") == 1
    assert compare_versions("17.6.3", "17.6.3") == 0


def test_comparador_vrp():
    assert compare_versions("V200R019C00", "V200R021C00", "vrp") == -1
    assert compare_versions("V200R021C00", "V200R019C00", "vrp") == 1


def test_kev_eleva_la_severidad(checker):
    alerts = checker.check(_device("cisco", "IOS-XE", "17.6.3"))
    alert = next(a for a in alerts if a.cve_id == "CVE-2023-20198")
    assert alert.known_exploited is True
    assert alert.severity is Severity.CRITICAL
