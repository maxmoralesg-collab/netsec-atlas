"""Pruebas de la carga del inventario: metodo, credenciales y campos extra."""

from __future__ import annotations

import pytest
import yaml

from backend.core.config import get_settings
from backend.core.safety import SUPPORTED_METHODS, UnsupportedMethodError
from backend.engine.scanner import load_inventory


@pytest.fixture
def dir_inventario(tmp_path, monkeypatch):
    """Directorio de inventarios aislado para la prueba."""
    monkeypatch.setenv("NETSEC_INVENTORY_DIR", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


def _escribir(directorio, nombre: str, devices: list[dict]) -> str:
    """Escribe un inventario YAML y devuelve su ruta."""
    ruta = directorio / nombre
    ruta.write_text(yaml.safe_dump({"devices": devices}, sort_keys=False), encoding="utf-8")
    return str(ruta)


def test_netmiko_device_type_y_verify_ssl_llegan_al_equipo(dir_inventario, monkeypatch):
    monkeypatch.setenv("NETSEC_TEST_USUARIO", "operador")
    monkeypatch.setenv("NETSEC_TEST_CLAVE", "secreto-de-prueba")
    ruta = _escribir(
        dir_inventario,
        "inventario.yaml",
        [
            {
                "id": "CORE-01",
                "vendor": "cisco",
                "host": "198.51.100.11",
                "port": 22,
                "method": "ssh",
                "netmiko_device_type": "cisco_xe",
                "verify_ssl": False,
                "username_env": "NETSEC_TEST_USUARIO",
                "password_env": "NETSEC_TEST_CLAVE",
            }
        ],
    )

    specs = load_inventory(ruta)

    assert len(specs) == 1
    spec = specs[0]
    assert spec.extra["netmiko_device_type"] == "cisco_xe"
    assert spec.extra["verify_ssl"] is False
    assert spec.username == "operador"
    assert spec.password == "secreto-de-prueba"


def test_verify_ssl_por_defecto_se_verifica(dir_inventario):
    ruta = _escribir(
        dir_inventario,
        "inventario.yaml",
        [{"id": "CORE-01", "vendor": "cisco", "host": "198.51.100.11", "method": "ssh"}],
    )

    spec = load_inventory(ruta)[0]

    assert spec.extra["verify_ssl"] is True
    assert spec.extra["netmiko_device_type"] == ""


def test_una_variable_de_entorno_inexistente_falla_de_forma_explicita(dir_inventario):
    """Si falta la credencial, el fallo es rapido y nombra la variable y el equipo."""
    ruta = _escribir(
        dir_inventario,
        "inventario.yaml",
        [
            {
                "id": "CORE-01",
                "vendor": "cisco",
                "host": "198.51.100.11",
                "method": "ssh",
                "password_env": "NETSEC_TEST_CLAVE_QUE_NO_EXISTE",
            }
        ],
    )

    with pytest.raises(ValueError) as exc:
        load_inventory(ruta)

    mensaje = str(exc.value)
    assert "NETSEC_TEST_CLAVE_QUE_NO_EXISTE" in mensaje
    assert "CORE-01" in mensaje


def test_un_metodo_no_soportado_rechaza_el_inventario(dir_inventario):
    ruta = _escribir(
        dir_inventario,
        "inventario.yaml",
        [
            {
                "id": "CORE-01",
                "vendor": "cisco",
                "host": "198.51.100.11",
                "method": "telnet",
            }
        ],
    )

    with pytest.raises(UnsupportedMethodError) as exc:
        load_inventory(ruta)

    mensaje = str(exc.value)
    assert "telnet" in mensaje
    for metodo in SUPPORTED_METHODS:
        assert metodo in mensaje


def test_la_api_responde_400_con_un_metodo_no_soportado(tmp_path, monkeypatch, client):
    """La peticion se rechaza entera: no hay escaneo parcial en silencio."""
    ruta = _escribir(
        tmp_path,
        "inventario.yaml",
        [
            {
                "id": "CORE-01",
                "vendor": "cisco",
                "host": "198.51.100.11",
                "method": "telnet",
            }
        ],
    )
    monkeypatch.setenv("NETSEC_INVENTORY_DIR", str(tmp_path))
    monkeypatch.setenv("NETSEC_INVENTORY", ruta)
    get_settings.cache_clear()
    try:
        response = client.post("/api/scan", json={"mode": "inventory", "force": True})
    finally:
        get_settings.cache_clear()

    assert response.status_code == 400
    cuerpo = response.json()
    detalle = cuerpo["detail"]
    assert "telnet" in detalle
    for metodo in SUPPORTED_METHODS:
        assert metodo in detalle
    assert "stats" not in cuerpo


def test_el_inventario_no_puede_salir_del_directorio_configurado(
    dir_inventario, tmp_path_factory
):
    """El confinement del inventario se mantiene."""
    fuera = tmp_path_factory.mktemp("fuera") / "inventario.yaml"
    fuera.write_text("devices: []", encoding="utf-8")

    with pytest.raises(ValueError) as exc:
        load_inventory(str(fuera))

    assert "directorio de inventarios" in str(exc.value)


def test_se_validan_las_subredes_autorizadas(dir_inventario, monkeypatch):
    monkeypatch.setenv("NETSEC_ALLOWED_SUBNETS", "198.51.100.0/24")
    get_settings.cache_clear()

    ruta = _escribir(
        dir_inventario,
        "inventario.yaml",
        [{"id": "FUERA-01", "vendor": "cisco", "host": "10.0.0.1", "method": "ssh"}],
    )
    with pytest.raises(ValueError) as exc:
        load_inventory(ruta)
    assert "subredes autorizadas" in str(exc.value)

    dentro = _escribir(
        dir_inventario,
        "inventario-dentro.yaml",
        [{"id": "DENTRO-01", "vendor": "cisco", "host": "198.51.100.11", "method": "ssh"}],
    )
    assert load_inventory(dentro)[0].id == "DENTRO-01"
