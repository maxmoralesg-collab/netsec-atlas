"""Servicios e infraestructura declarados por equipo (Fase 13).

Los datos son declarativos: los declara el operador en el inventario y la
plataforma los valida, los sanea y los expone. Esta suite comprueba el
contrato entero: el parseo, el inventario, el motor, la persistencia, la API y
el informe.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
import yaml

from backend.api.report_data import collect_report
from backend.api.report_html import build_report_html
from backend.core.config import get_settings
from backend.core.safety import REDACTED
from backend.core.services import parse_infrastructure, parse_services
from backend.db.storage import SCHEMA_VERSION, Storage
from backend.engine.scanner import load_inventory, mock_lab_specs
from backend.models.schemas import ServiceExposure

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def dir_inventario(tmp_path, monkeypatch):
    """Directorio de inventarios aislado para la prueba."""
    monkeypatch.setenv("NETSEC_INVENTORY_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _escribir(directorio, devices: list[dict], nombre: str = "inventario.yaml") -> str:
    ruta = directorio / nombre
    ruta.write_text(yaml.safe_dump({"devices": devices}, sort_keys=False), encoding="utf-8")
    return str(ruta)


# ------------------------------------------------------------------ parseo
def test_un_servicio_se_convierte_en_el_modelo():
    servicios = parse_services(
        [
            {
                "name": "API de negocio",
                "port": 8443,
                "protocol": "https",
                "description": "API de pedidos",
                "exposure": "dmz",
                "critical": True,
                "owner": "Equipo de aplicaciones",
            }
        ],
        "SRV-01",
    )

    assert len(servicios) == 1
    servicio = servicios[0]
    assert servicio.name == "API de negocio"
    assert servicio.port == 8443
    assert servicio.protocol == "https"
    assert servicio.exposure is ServiceExposure.DMZ
    assert servicio.critical is True
    assert servicio.owner == "Equipo de aplicaciones"


def test_sin_declaracion_no_hay_servicios():
    assert parse_services(None, "SRV-01") == []
    assert parse_services([], "SRV-01") == []
    assert parse_infrastructure(None, "SRV-01").platform == ""


def test_un_servicio_sin_nombre_es_un_error_explicito():
    with pytest.raises(ValueError) as error:
        parse_services([{"port": 443}], "SRV-01")

    mensaje = str(error.value)
    assert "SRV-01" in mensaje
    assert "name" in mensaje


def test_un_servicio_repetido_es_un_error_explicito():
    with pytest.raises(ValueError) as error:
        parse_services([{"name": "ssh"}, {"name": "SSH"}], "SRV-01")

    assert "SRV-01" in str(error.value)


@pytest.mark.parametrize("puerto", [0, 65536, "no-es-un-puerto"])
def test_un_puerto_invalido_es_un_error_explicito(puerto):
    with pytest.raises(ValueError) as error:
        parse_services([{"name": "ssh", "port": puerto}], "SRV-01")

    assert "SRV-01" in str(error.value)


def test_una_exposicion_desconocida_es_un_error_explicito():
    with pytest.raises(ValueError) as error:
        parse_services([{"name": "ssh", "exposure": "galaxia"}], "SRV-01")

    mensaje = str(error.value)
    assert "galaxia" in mensaje
    assert "wan" in mensaje


def test_una_forma_que_no_es_una_lista_es_un_error_explicito():
    with pytest.raises(ValueError) as error:
        parse_services({"name": "ssh"}, "SRV-01")

    assert "SRV-01" in str(error.value)


def test_los_secretos_de_un_servicio_quedan_enmascarados():
    servicios = parse_services(
        [{"name": "ssh", "description": "con clave password=SuperSecreto1"}],
        "SRV-01",
    )

    assert REDACTED in servicios[0].description
    assert "SuperSecreto1" not in servicios[0].description


def test_la_infraestructura_se_convierte_en_el_modelo():
    infra = parse_infrastructure(
        {
            "platform": "vmware",
            "platform_detail": "vSphere 8.0",
            "os": "ubuntu",
            "os_detail": "24.04 LTS",
            "hosting": "Datacenter Santiago",
            "location": "Rack A2 - U18",
            "provider": "Cliente",
            "notes": "Maquina virtual",
        },
        "SRV-01",
    )

    assert infra.platform == "vmware"
    assert infra.platform_detail == "vSphere 8.0"
    assert infra.os == "ubuntu"
    assert infra.os_detail == "24.04 LTS"
    assert infra.hosting == "Datacenter Santiago"
    assert infra.location == "Rack A2 - U18"
    assert infra.provider == "Cliente"
    assert infra.notes == "Maquina virtual"


def test_la_infraestructura_que_no_es_un_bloque_es_un_error_explicito():
    with pytest.raises(ValueError) as error:
        parse_infrastructure(["vmware"], "SRV-01")

    assert "SRV-01" in str(error.value)


# -------------------------------------------------------------- inventario
def test_el_inventario_carga_los_servicios_y_la_infraestructura(dir_inventario):
    ruta = _escribir(
        dir_inventario,
        [
            {
                "id": "SRV-01",
                "vendor": "linux",
                "host": "198.51.100.17",
                "method": "ssh",
                "services": [
                    {
                        "name": "PostgreSQL",
                        "port": 5432,
                        "protocol": "tcp",
                        "exposure": "internal",
                        "description": "Base de datos",
                        "critical": True,
                    }
                ],
                "infrastructure": {
                    "platform": "vmware",
                    "os": "ubuntu",
                    "location": "Rack A2 - U18",
                },
            }
        ],
    )

    spec = load_inventory(ruta)[0]

    assert len(spec.services) == 1
    assert spec.services[0].name == "PostgreSQL"
    assert spec.services[0].port == 5432
    assert spec.services[0].critical is True
    assert spec.infrastructure.platform == "vmware"
    assert spec.infrastructure.location == "Rack A2 - U18"


def test_un_inventario_con_un_servicio_invalido_se_rechaza_entero(dir_inventario):
    ruta = _escribir(
        dir_inventario,
        [
            {
                "id": "SRV-01",
                "vendor": "linux",
                "host": "198.51.100.17",
                "method": "ssh",
                "services": [{"name": "ssh", "port": 70000}],
            }
        ],
    )

    with pytest.raises(ValueError) as error:
        load_inventory(ruta)

    mensaje = str(error.value)
    assert "SRV-01" in mensaje
    assert "puerto" in mensaje


def test_el_laboratorio_declara_servicios_e_infraestructura():
    specs = mock_lab_specs()

    assert len(specs) == 9
    for spec in specs:
        assert spec.services, f"{spec.id} no declara servicios en el laboratorio"
        assert spec.infrastructure.platform, f"{spec.id} no declara plataforma"
        assert spec.infrastructure.location, f"{spec.id} no declara ubicacion"


# ------------------------------------------------------------------ motor
def test_el_escaneo_lleva_los_servicios_al_equipo(scan_result):
    equipos = {snapshot.device.id: snapshot.device for snapshot in scan_result.snapshots}

    servidor = equipos["SRV-APP-LNX01"]
    assert servidor.services, "el servidor del laboratorio no tiene servicios"
    nombres = {servicio.name for servicio in servidor.services}
    assert "API de negocio" in nombres
    assert servidor.infrastructure.platform == "vmware"
    assert servidor.infrastructure.os == "ubuntu"


def test_el_grafo_lleva_el_numero_de_servicios(graph):
    nodos = {node.id: node for node in graph.nodes}

    assert nodos["SRV-APP-LNX01"].services_count == 4
    assert nodos["CORE-CISCO-01"].services_count == 3


# ------------------------------------------------------------ persistencia
def test_los_servicios_se_guardan_y_se_leen_de_la_base(storage, scan_result):
    fila = next(
        item
        for item in storage.get_devices(scan_result.snapshot_id)
        if item["device_id"] == "SRV-APP-LNX01"
    )

    assert isinstance(fila["services"], list)
    assert fila["services"], "los servicios no se guardaron"
    assert fila["services"][0]["name"]
    assert fila["infrastructure"]["platform"] == "vmware"


def test_una_base_v1_se_migra_a_v2_sin_perder_datos(tmp_path):
    """Una base ya desplegada gana las columnas nuevas sin perder los equipos."""
    ruta = tmp_path / "base_v1.db"
    esquema = (PROJECT_ROOT / "backend" / "db" / "schema.sql").read_text(encoding="utf-8")
    conexion = sqlite3.connect(ruta)
    conexion.executescript(esquema)
    conexion.execute(
        "INSERT INTO devices (snapshot_id, device_id, hostname, vendor, model, os_name,"
        " os_version, role, mgmt_ip, site, serial, status, error_kind)"
        " VALUES (1, 'SRV-01', 'srv-01', 'linux', 'm', 'Linux', '6.8', 'server',"
        " '198.51.100.17', 'SANTIAGO', '', 'ok', '')"
    )
    conexion.execute("PRAGMA user_version = 1")
    conexion.commit()
    conexion.close()

    store = Storage(str(ruta))
    try:
        assert store.schema_version() == SCHEMA_VERSION
        filas = store.get_devices(1)
        assert len(filas) == 1
        assert filas[0]["device_id"] == "SRV-01"
        assert filas[0]["services"] == []
        assert filas[0]["infrastructure"] == {}
    finally:
        store.close()


def test_el_esquema_de_la_base_es_la_version_2(storage):
    assert storage.schema_version() == 2
    assert SCHEMA_VERSION == 2


# ------------------------------------------------------------------- API
def test_la_api_devuelve_los_servicios_del_equipo(client):
    respuesta = client.get("/api/devices/SRV-APP-LNX01")

    assert respuesta.status_code == 200
    equipo = respuesta.json()["device"]
    assert equipo["services"], "la API no devuelve los servicios"
    assert equipo["infrastructure"]["platform"] == "vmware"
    nombres = {servicio["name"] for servicio in equipo["services"]}
    assert "API de negocio" in nombres


def test_la_api_devuelve_el_numero_de_servicios_en_el_listado(client):
    respuesta = client.get("/api/devices")

    assert respuesta.status_code == 200
    nodos = {nodo["id"]: nodo for nodo in respuesta.json()}
    assert nodos["SRV-APP-LNX01"]["services_count"] == 4


# ---------------------------------------------------------------- informe
def test_el_informe_incluye_los_servicios_y_la_infraestructura(storage, scan_result):
    html = build_report_html(storage, scan_result.snapshot_id)

    assert "Servicios e infraestructura" in html
    assert "API de negocio" in html
    assert "vmware" in html
    assert "Rack A2 - U18" in html


def test_el_informe_no_pierde_los_servicios_al_coleccionarlos(storage, scan_result):
    datos = collect_report(storage, scan_result.snapshot_id)

    servidor = next(
        equipo for equipo in datos["devices"] if equipo["device_id"] == "SRV-APP-LNX01"
    )
    assert len(servidor["services"]) == 4
    assert servidor["infrastructure"]["platform"] == "vmware"
    assert json.dumps(servidor["services"], ensure_ascii=False)

def test_la_ficha_restaurada_del_snapshot_trae_los_datos_del_equipo(client):
    """Tras un reinicio la ficha se arma con lo que quedo guardado.

    El servidor arranca restaurando el ultimo snapshot: no hay escaneo en
    memoria, pero los servicios, la infraestructura y los metadatos del equipo
    estan guardados y la ficha los devuelve igual.
    """
    from backend.api.deps import get_state

    estado = get_state()
    guardado = estado._scanner_result
    estado._scanner_result = None
    try:
        respuesta = client.get("/api/devices/SRV-APP-LNX01")
    finally:
        estado._scanner_result = guardado

    assert respuesta.status_code == 200
    equipo = respuesta.json()["device"]
    assert equipo["services"], "los servicios no se leen del snapshot"
    assert equipo["infrastructure"]["platform"] == "vmware"
    assert equipo["os_name"] == "Linux"
    assert equipo["site"] == "SANTIAGO-CENTRO"

