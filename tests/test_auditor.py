"""Pruebas del motor de auditoria: las 18 fallas inyectadas."""

from __future__ import annotations

import pytest

from backend.engine.auditor import RULES

# Regla -> (severidad esperada, equipos esperados, enlace esperado o None)
EXPECTED_FINDINGS = {
    "F-01": ("HIGH", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "trunk"),
    "F-02": ("MEDIUM", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "trunk"),
    "F-03": ("MEDIUM", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "mtu"),
    "F-04": ("MEDIUM", {"ACC-ARUBA-01", "ACC-CISCO-02"}, "duplex"),
    "F-05": ("LOW", {"DIST-HUAWEI-01", "ACC-ARUBA-01"}, "asimetrico"),
    "F-06": ("HIGH", {"CORE-CISCO-01", "RTR-ISP-MK01"}, "ospf"),
    "F-07": ("HIGH", {"ACC-CISCO-02", "BRANCH-MK-02"}, "subred"),
    "F-08": ("CRITICAL", {"CORE-CISCO-01", "DIST-HUAWEI-01"}, "stp"),
    "F-09": ("HIGH", {"ACC-CISCO-02"}, "root"),
    "F-10": ("MEDIUM", {"ACC-ARUBA-01"}, "acceso"),
    "F-11": ("HIGH", None, "ciclo"),
    "F-12": ("HIGH", {"ACC-CISCO-02"}, "telnet"),
    "F-13": ("HIGH", {"DIST-HUAWEI-01"}, "snmp"),
    "F-14": ("CRITICAL", {"BRANCH-MK-02"}, "winbox"),
    "F-15": ("MEDIUM", {"RTR-ISP-MK01"}, "dns"),
    "F-16": ("CRITICAL", {"FW-EDGE-FORTI01"}, "any-any"),
    "F-17": ("HIGH", {"FW-EDGE-FORTI01"}, "admin"),
}


def _by_id(graph):
    return {finding.id: finding for finding in graph.findings}


@pytest.mark.parametrize("finding_id", sorted(EXPECTED_FINDINGS))
def test_falla_inyectada_detectada(graph, finding_id):
    findings = _by_id(graph)
    assert finding_id in findings, f"No se detecto la falla {finding_id}"
    finding = findings[finding_id]
    severity, devices, marker = EXPECTED_FINDINGS[finding_id]
    assert finding.severity.value == severity
    if devices is not None:
        assert set(finding.devices) == devices
    blob = (finding.title + " " + finding.description).lower()
    assert marker.lower() in blob, f"La evidencia de {finding_id} no menciona {marker}"
    assert finding.remediation
    assert "no ejecuta" in finding.remediation.lower()


def test_reglas_cubren_las_18_fallas():
    assert len(RULES) == 18
    assert "cve.vulnerable_or_outdated" in RULES


def test_categorias_de_las_alertas(graph):
    categorias = {finding.category.value for finding in graph.findings}
    for expected in (
        "incompatibility",
        "loop",
        "cli_hardening",
        "firewall_policy",
        "cve_update",
    ):
        assert expected in categorias


def test_evidencia_cli_presente(graph):
    for finding in graph.findings:
        assert finding.evidence_cli, f"{finding.id} sin evidencia CLI"


def test_alertas_cve_con_id_F18(graph):
    cve_findings = [f for f in graph.findings if f.id.startswith("F-18")]
    assert cve_findings
    assert any("CVE-2024-21762" in f.title for f in cve_findings)


def test_severidad_por_nodo(graph):
    severities = {node.id: node.severity for node in graph.nodes}
    assert severities["FW-EDGE-FORTI01"] == "CRITICAL"
    assert severities["BRANCH-MK-02"] == "CRITICAL"
    assert severities["ACC-ARUBA-01"] in {"CRITICAL", "HIGH"}


def test_ciclo_l2_detectado_con_los_cuatro_equipos(graph):
    ciclo = next(f for f in graph.findings if f.id == "F-11")
    assert set(ciclo.devices) == {
        "CORE-CISCO-01",
        "DIST-HUAWEI-01",
        "ACC-ARUBA-01",
        "ACC-CISCO-02",
    }
