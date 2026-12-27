"""Pruebas de la persistencia durable del catalogo.

Cubren las migraciones versionadas con ``PRAGMA user_version``, los indices de consulta,
la concurrencia entre lectores y escritores, la politica de retencion y la API de
restauracion (``snapshot_payload``).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from backend.db.storage import SCHEMA_PATH, SCHEMA_VERSION, Storage
from backend.models.schemas import (
    CVEAlert,
    Device,
    DeviceNode,
    DeviceRole,
    DiscoveryProtocol,
    Finding,
    FindingCategory,
    FirewallPolicy,
    Interface,
    InterfaceMode,
    Link,
    LinkLayer,
    Neighbor,
    Severity,
    TopologyGraph,
    Vendor,
)

TABLAS_HIJAS = (
    "devices",
    "configs",
    "interfaces",
    "neighbors",
    "links",
    "firewall_policies",
    "findings",
    "cve_alerts",
)


# --------------------------------------------------------------- utilidades
def _datos_de_prueba(
    link_up: bool = True, speed_mbps: int | None = 1000
) -> tuple[TopologyGraph, dict]:
    """Grafo minimo con todos los tipos de fila que guarda un snapshot."""
    device = Device(
        id="CORE-01",
        hostname="core-01",
        vendor=Vendor.CISCO,
        model="C9300",
        os_name="IOS",
        os_version="17.6",
        role=DeviceRole.CORE_SWITCH,
        mgmt_ip="10.0.0.1",
    )
    interface = Interface(
        device_id="CORE-01",
        name="Gi0/1",
        mode=InterfaceMode.TRUNK,
        native_vlan=10,
        allowed_vlans=[10, 20],
        speed_mbps=1000,
        mtu=1500,
    )
    neighbor = Neighbor(
        local_device_id="CORE-01",
        local_interface="Gi0/1",
        remote_hostname="acc-01",
        remote_ip="10.0.0.2",
        remote_interface="Gi0/2",
        protocol=DiscoveryProtocol.LLDP,
    )
    policy = FirewallPolicy(
        device_id="CORE-01",
        policy_id="P-1",
        name="permitir",
        src="any",
        dst="any",
        action="accept",
        service="ALL",
        schedule="always",
        utm_enabled=True,
        nat=True,
    )
    link = Link(
        id="L-1",
        a_device_id="CORE-01",
        a_interface="Gi0/1",
        b_device_id="ACC-01",
        b_interface="Gi0/2",
        layer=LinkLayer.L2,
        discovery_protocol="lldp",
        up=link_up,
        speed_mbps=speed_mbps,
        mtu_a=1500,
    )
    finding = Finding(
        id="F-1",
        category=FindingCategory.CLI_HARDENING,
        severity=Severity.HIGH,
        title="Falta hardening",
        description="sin hardening de CLI",
        devices=["CORE-01"],
        evidence_cli=["linea 1"],
        remediation="activar hardening",
        detected_at="2024-01-01T00:00:00+00:00",
    )
    alert = CVEAlert(
        cve_id="CVE-2024-0001",
        devices=["CORE-01"],
        vendor="cisco",
        product="ios",
        severity=Severity.CRITICAL,
        cvss=9.8,
        affected_version="17.0",
        fixed_version="17.6.5",
        known_exploited=True,
        summary="Ejecucion remota",
        url="https://example.invalid/cve",
        source="seed",
        detected_at="2024-01-01T00:00:00+00:00",
    )
    node = DeviceNode(
        id="CORE-01",
        label="core-01",
        vendor="cisco",
        role="core_switch",
        model="C9300",
        os_version="17.6",
        mgmt_ip="10.0.0.1",
    )
    graph = TopologyGraph(
        nodes=[node],
        edges=[link],
        findings=[finding],
        cve_alerts=[alert],
        generated_at="2024-01-01T00:00:00+00:00",
        mode="mock_lab",
    )
    extras = {
        "devices": [device],
        "interfaces": {"CORE-01": [interface]},
        "neighbors": {"CORE-01": [neighbor]},
        "policies": {"CORE-01": [policy]},
        "configs": {"CORE-01": "hostname core-01\n"},
    }
    return graph, extras


def _guardar_snapshot(
    store: Storage, link_up: bool = True, speed_mbps: int | None = 1000
) -> int:
    """Guarda un snapshot de prueba y devuelve su identificador."""
    graph, extras = _datos_de_prueba(link_up, speed_mbps)
    return store.save_snapshot(graph, mode="mock_lab", status="ok", **extras)


def _crear_base_version_0(ruta: Path) -> None:
    """Crea una base con el esquema v0 (schema.sql) y datos ya sembrados."""
    conn = sqlite3.connect(str(ruta))
    try:
        conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        conn.execute("PRAGMA user_version = 0")
        conn.execute(
            "INSERT INTO snapshots (id, started_at, finished_at, mode, status, device_count,"
            " link_count, finding_count, note) VALUES (1, ?, ?, 'mock_lab', 'ok', 1, 1, 1, '')",
            ("2024-01-01T00:00:00+00:00", "2024-01-01T00:01:00+00:00"),
        )
        conn.execute(
            "INSERT INTO snapshots (id, started_at, mode, status) VALUES"
            " (2, '2024-01-02T00:00:00+00:00', 'mock_lab', 'ok')"
        )
        conn.execute(
            "INSERT INTO devices (snapshot_id, device_id, hostname, vendor, model, os_name,"
            " os_version, role, mgmt_ip, site, serial, status, error_kind) VALUES"
            " (1, 'CORE-01', 'core-01', 'cisco', 'C9300', 'IOS', '17.6', 'core_switch',"
            " '10.0.0.1', 'HQ', 'SER1', 'ok', NULL)"
        )
        conn.execute(
            "INSERT INTO links (snapshot_id, link_id, a_device_id, a_interface, b_device_id,"
            " b_interface, layer, discovery_protocol, notes) VALUES"
            " (1, 'L-1', 'CORE-01', 'Gi0/1', 'ACC-01', 'Gi0/2', 'L2', 'lldp', '')"
        )
        conn.execute(
            "INSERT INTO findings (snapshot_id, finding_id, category, severity, title, description,"
            " devices, link_id, evidence, remediation, reference, detected_at) VALUES"
            " (1, 'F-1', 'cli_hardening', 'HIGH', 'Falta hardening', '', 'CORE-01', '',"
            " ?, '', '', '2024-01-01T00:01:00+00:00')",
            (json.dumps(["linea 1"]),),
        )
        conn.execute(
            "INSERT INTO cve_alerts (snapshot_id, cve_id, device_id, vendor, product, severity,"
            " cvss, affected_version, fixed_version, known_exploited, summary, url, source,"
            " detected_at) VALUES (1, 'CVE-2024-0001', 'CORE-01', 'cisco', 'ios', 'CRITICAL',"
            " 9.8, '', '17.6.5', 1, 'Ejecucion remota', 'https://example.invalid/cve', 'seed',"
            " '2024-01-01T00:01:00+00:00')"
        )
        conn.commit()
    finally:
        conn.close()


def _plan(conn: sqlite3.Connection, sql: str, params: tuple) -> list[str]:
    """Devuelve el texto del plan de ejecucion de una consulta."""
    return [
        row[3]
        for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    ]


# ------------------------------------------------------------- migraciones
def test_una_base_en_version_0_se_migra_conservando_los_datos(tmp_path):
    ruta = tmp_path / "v0.db"
    _crear_base_version_0(ruta)
    store = Storage(str(ruta))
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert len(store.list_snapshots()) == 2
        assert store.snapshot_summary(1)["device_count"] == 1
        assert store.get_devices(1)[0]["hostname"] == "core-01"
        assert store.get_findings(1)[0]["title"] == "Falta hardening"
        assert store.get_cve_alerts(1)[0]["cve_id"] == "CVE-2024-0001"
    finally:
        store.close()


def test_una_base_nueva_queda_en_la_version_actual(tmp_path):
    store = Storage(str(tmp_path / "nueva.db"))
    try:
        assert store.schema_version() == SCHEMA_VERSION
    finally:
        store.close()


def test_migrar_dos_veces_no_rompe_nada(tmp_path):
    ruta = tmp_path / "doble.db"
    _crear_base_version_0(ruta)
    store = Storage(str(ruta))
    store.close()
    store = Storage(str(ruta))
    try:
        assert store.schema_version() == SCHEMA_VERSION
        assert len(store.list_snapshots()) == 2
        assert len(store.get_findings(1)) == 1
    finally:
        store.close()


def test_la_migracion_agrega_las_columnas_de_links_con_valores_por_defecto(tmp_path):
    ruta = tmp_path / "columnas.db"
    _crear_base_version_0(ruta)
    store = Storage(str(ruta))
    try:
        enlace = store.get_links(1)[0]
        assert enlace["up"] == 1
        assert enlace["speed_mbps"] is None
    finally:
        store.close()


def test_la_migracion_hace_una_copia_de_seguridad(tmp_path):
    ruta = tmp_path / "backup.db"
    _crear_base_version_0(ruta)
    store = Storage(str(ruta))
    try:
        copia = Path(f"{ruta}.v0.bak")
        assert copia.exists()
        conn = sqlite3.connect(str(copia))
        try:
            assert conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 2
        finally:
            conn.close()
    finally:
        store.close()


# ----------------------------------------------------------------- indices
def test_las_consultas_de_hallazgos_y_alertas_usan_indice(tmp_path):
    ruta = tmp_path / "indices.db"
    store = Storage(str(ruta))
    snapshot_id = _guardar_snapshot(store)
    store.close()
    conn = sqlite3.connect(str(ruta))
    try:
        plan_hallazgos = _plan(
            conn, "SELECT * FROM findings WHERE snapshot_id = ?", (snapshot_id,)
        )
        plan_alertas = _plan(
            conn, "SELECT * FROM cve_alerts WHERE snapshot_id = ?", (snapshot_id,)
        )
        assert plan_hallazgos and plan_alertas
        for plan in plan_hallazgos + plan_alertas:
            assert "SCAN" not in plan.upper()
            assert "SEARCH" in plan.upper()
        assert any("idx_cve_alerts_snapshot" in plan for plan in plan_alertas)
        indices = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            ).fetchall()
        }
        assert "idx_cve_alerts_snapshot" in indices
        assert "idx_neighbors_snapshot_device" in indices
        assert "idx_firewall_policies_snapshot_device" in indices
    finally:
        conn.close()


def test_las_consultas_de_vecinos_y_politicas_usan_indice(tmp_path):
    ruta = tmp_path / "indices2.db"
    store = Storage(str(ruta))
    snapshot_id = _guardar_snapshot(store)
    store.close()
    conn = sqlite3.connect(str(ruta))
    try:
        for sql, indice in (
            (
                "SELECT * FROM neighbors WHERE snapshot_id = ? AND device_id = ?",
                "idx_neighbors_snapshot_device",
            ),
            (
                "SELECT * FROM firewall_policies WHERE snapshot_id = ? AND device_id = ?",
                "idx_firewall_policies_snapshot_device",
            ),
        ):
            plan = _plan(conn, sql, (snapshot_id, "CORE-01"))
            assert plan
            for linea in plan:
                assert "SCAN" not in linea.upper()
            assert any(indice in linea for linea in plan)
    finally:
        conn.close()


# ------------------------------------------------------------- concurrencia
def test_una_lectura_responde_mientras_hay_una_escritura_en_curso(tmp_path):
    ruta = tmp_path / "concurrencia.db"
    store = Storage(str(ruta))
    snapshot_id = _guardar_snapshot(store)
    escritor = sqlite3.connect(str(ruta), isolation_level=None)
    try:
        escritor.execute("PRAGMA busy_timeout=10000")
        escritor.execute("BEGIN IMMEDIATE")
        escritor.execute(
            "INSERT INTO snapshots (started_at, mode, status) VALUES ('2024-01-01', 'mock_lab', 'ok')"
        )
        inicio = time.monotonic()
        hallazgos = store.get_findings(snapshot_id)
        demora = time.monotonic() - inicio
        assert [f["finding_id"] for f in hallazgos] == ["F-1"]
        assert demora < 5
    finally:
        escritor.execute("ROLLBACK")
        escritor.close()
        store.close()


def test_una_escritura_espera_en_vez_de_fallar_con_la_base_bloqueada(tmp_path):
    ruta = tmp_path / "bloqueo.db"
    store = Storage(str(ruta))
    liberado = threading.Event()
    tomado = threading.Event()

    def _bloquear() -> None:
        conn = sqlite3.connect(str(ruta), isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO snapshots (started_at, mode, status)"
                " VALUES ('2024-01-01', 'mock_lab', 'ok')"
            )
            tomado.set()
            liberado.wait(1.0)
            conn.execute("ROLLBACK")
        finally:
            conn.close()

    hilo = threading.Thread(target=_bloquear)
    hilo.start()
    assert tomado.wait(5)
    try:
        inicio = time.monotonic()
        snapshot_id = _guardar_snapshot(store)
        demora = time.monotonic() - inicio
        assert snapshot_id > 0
        assert demora >= 0.5
    finally:
        liberado.set()
        hilo.join(5)
        store.close()


# --------------------------------------------------------------- retencion
def test_purge_deja_los_dos_mas_recientes_sin_filas_huerfanas(tmp_path):
    ruta = tmp_path / "purga.db"
    store = Storage(str(ruta))
    ids = [_guardar_snapshot(store) for _ in range(4)]
    borrados = store.purge_snapshots(keep=2)
    assert borrados == 2
    restantes = store.list_snapshots()
    assert len(restantes) == 2
    assert {s["id"] for s in restantes} == {ids[2], ids[3]}
    conn = sqlite3.connect(str(ruta))
    try:
        assert conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 2
        for tabla in TABLAS_HIJAS:
            filas = conn.execute(f"SELECT snapshot_id FROM {tabla}").fetchall()
            assert filas, tabla
            for fila in filas:
                assert fila[0] in {ids[2], ids[3]}, (tabla, fila[0])
    finally:
        conn.close()
        store.close()


def test_la_retencion_se_aplica_al_guardar_un_nuevo_snapshot(tmp_path):
    store = Storage(str(tmp_path / "retencion.db"), retention=2)
    try:
        for _ in range(4):
            _guardar_snapshot(store)
        assert len(store.list_snapshots()) == 2
    finally:
        store.close()


def test_la_retencion_por_defecto_usa_la_configuracion(tmp_path):
    from backend.core.config import get_settings

    store = Storage(str(tmp_path / "config.db"))
    try:
        assert store._retention() == get_settings().snapshot_retention
    finally:
        store.close()


# ------------------------------------------------------------ restauracion
def test_snapshot_payload_devuelve_las_nueve_secciones(tmp_path):
    store = Storage(str(tmp_path / "payload.db"))
    snapshot_id = _guardar_snapshot(store)
    try:
        payload = store.snapshot_payload(snapshot_id)
        assert set(payload) == {
            "snapshot",
            "devices",
            "interfaces",
            "neighbors",
            "links",
            "policies",
            "findings",
            "cve_alerts",
            "configs",
        }
        assert payload["snapshot"]["id"] == snapshot_id
        assert payload["devices"][0]["id"] == "CORE-01"
        assert payload["interfaces"][0]["allowed_vlans"] == [10, 20]
        assert payload["neighbors"][0]["local_device_id"] == "CORE-01"
        assert payload["links"][0]["id"] == "L-1"
        assert payload["policies"][0]["policy_id"] == "P-1"
        assert payload["findings"][0]["devices"] == ["CORE-01"]
        assert payload["cve_alerts"][0]["cve_id"] == "CVE-2024-0001"
        assert payload["configs"] == {"CORE-01": "hostname core-01\n"}
    finally:
        store.close()


def test_el_payload_conserva_los_nombres_de_columna_y_los_alias_del_modelo(tmp_path):
    """Cada fila se puede leer como columna de la tabla y como modelo del dominio."""
    store = Storage(str(tmp_path / "alias.db"))
    snapshot_id = _guardar_snapshot(store)
    try:
        payload = store.snapshot_payload(snapshot_id)
        assert payload["devices"][0]["device_id"] == payload["devices"][0]["id"] == "CORE-01"
        assert payload["links"][0]["link_id"] == payload["links"][0]["id"] == "L-1"
        assert payload["findings"][0]["finding_id"] == payload["findings"][0]["id"] == "F-1"
        assert payload["neighbors"][0]["device_id"] == "CORE-01"
        assert payload["neighbors"][0]["local_device_id"] == "CORE-01"
        assert payload["cve_alerts"][0]["device_id"] == "CORE-01"
        assert payload["cve_alerts"][0]["devices"] == ["CORE-01"]
        assert json.loads(payload["findings"][0]["evidence"]) == ["linea 1"]
        assert payload["findings"][0]["evidence_cli"] == ["linea 1"]
    finally:
        store.close()


def test_el_grafo_se_puede_reconstruir_desde_el_payload(tmp_path):
    store = Storage(str(tmp_path / "grafo.db"))
    snapshot_id = _guardar_snapshot(store)
    try:
        payload = store.snapshot_payload(snapshot_id)
        grafo = TopologyGraph(
            nodes=[
                DeviceNode(
                    id=equipo["id"],
                    label=equipo["hostname"] or equipo["id"],
                    vendor=equipo["vendor"],
                    role=equipo["role"],
                    model=equipo["model"],
                    os_version=equipo["os_version"],
                    mgmt_ip=equipo["mgmt_ip"],
                )
                for equipo in payload["devices"]
            ],
            edges=[Link(**enlace) for enlace in payload["links"]],
            findings=[Finding(**hallazgo) for hallazgo in payload["findings"]],
            cve_alerts=[CVEAlert(**alerta) for alerta in payload["cve_alerts"]],
            snapshot_id=payload["snapshot"]["id"],
        )
        assert len(grafo.nodes) == 1
        assert grafo.nodes[0].id == "CORE-01"
        assert grafo.edges[0].a_device_id == "CORE-01"
        assert grafo.edges[0].b_device_id == "ACC-01"
        assert grafo.findings[0].severity is Severity.HIGH
        assert grafo.findings[0].devices == ["CORE-01"]
        assert grafo.cve_alerts[0].cve_id == "CVE-2024-0001"
        assert grafo.cve_alerts[0].known_exploited is True
    finally:
        store.close()


def test_un_enlace_guardado_conserva_up_y_speed_mbps(tmp_path):
    store = Storage(str(tmp_path / "enlace.db"))
    try:
        snapshot_id = _guardar_snapshot(store, link_up=False, speed_mbps=1000)
        enlace = store.get_links(snapshot_id)[0]
        assert enlace["up"] == 0
        assert enlace["speed_mbps"] == 1000
        payload = store.snapshot_payload(snapshot_id)
        assert payload["links"][0]["up"] is False
        assert payload["links"][0]["speed_mbps"] == 1000
        assert Link(**payload["links"][0]).up is False
        assert Link(**payload["links"][0]).speed_mbps == 1000
    finally:
        store.close()
