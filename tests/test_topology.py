"""Pruebas del motor de topologia."""

from __future__ import annotations

from backend.engine.topology_builder import build_graph
from backend.models.schemas import LinkLayer


def test_grafo_tiene_9_nodos_y_10_enlaces(graph):
    assert len(graph.nodes) == 9
    assert len(graph.edges) == 10


def test_no_hay_enlaces_duplicados(graph):
    pairs = []
    for edge in graph.edges:
        pairs.append(tuple(sorted([edge.a_device_id, edge.b_device_id])))
    assert len(pairs) == len(set(pairs))


def test_todos_los_equipos_estan_en_el_grafo(graph):
    ids = {node.id for node in graph.nodes}
    for expected in (
        "FW-EDGE-FORTI01",
        "RTR-ISP-MK01",
        "CORE-CISCO-01",
        "DIST-HUAWEI-01",
        "ACC-ARUBA-01",
        "ACC-CISCO-02",
        "BRANCH-MK-02",
        "SRV-APP-LNX01",
        "CLOUD-ISP-PE01",
    ):
        assert expected in ids


def test_capas_l2_y_l3_detectadas(graph):
    layers = [edge.layer for edge in graph.edges]
    assert LinkLayer.L2 in layers
    assert LinkLayer.L3 in layers
    l3 = [edge for edge in graph.edges if edge.layer is LinkLayer.L3]
    assert any(edge.a_device_id == "FW-EDGE-FORTI01" for edge in l3)


def test_subredes_calculadas(graph):
    enlace = next(
        edge
        for edge in graph.edges
        if {edge.a_device_id, edge.b_device_id} == {"ACC-CISCO-02", "BRANCH-MK-02"}
    )
    assert enlace.subnet_a and enlace.subnet_b
    assert enlace.subnet_a != enlace.subnet_b


def test_interfaz_local_deducida_por_subred(graph):
    enlace = next(
        edge
        for edge in graph.edges
        if {edge.a_device_id, edge.b_device_id} == {"FW-EDGE-FORTI01", "RTR-ISP-MK01"}
    )
    lado_fortigate = (
        enlace.a_interface if enlace.a_device_id == "FW-EDGE-FORTI01" else enlace.b_interface
    )
    assert lado_fortigate == "wan1"


def test_descubrimiento_asimetrico_marcado(graph):
    asimetricos = [edge for edge in graph.edges if edge.one_sided]
    assert asimetricos
    enlace = next(
        edge
        for edge in graph.edges
        if {edge.a_device_id, edge.b_device_id} == {"DIST-HUAWEI-01", "ACC-ARUBA-01"}
    )
    assert enlace.one_sided is True


def test_grafo_se_reconstruye_de_forma_estable(scan_result):
    devices = {s.device.id: s.device for s in scan_result.snapshots}
    interfaces = {s.device.id: s.interfaces for s in scan_result.snapshots}
    neighbors = {s.device.id: s.neighbors for s in scan_result.snapshots}
    rebuilt = build_graph(devices, interfaces, neighbors)
    assert len(rebuilt.edges) == len(scan_result.graph.edges)
